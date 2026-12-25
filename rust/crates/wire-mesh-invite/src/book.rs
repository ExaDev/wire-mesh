//! The inviter's side: the invitations a member has made, each redeemed once.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use wire_mesh_kernel::domain::mint::{mint_revocation_entry, MintError, MintRefusal};
use wire_mesh_kernel::domain::{
    bytes_from_hex, device_id_from_hex, device_id_to_hex, RevocationError, RevocationStore,
};
use wire_mesh_kernel::ports::{Clock, CoreError, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageError, ManageOutcome, RevocationEntry};
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_relay::mint_relay_ticket_as;
use wire_mesh_tokio::domain::session::{IncomingManageRequest, ManageRequestHandler};

use crate::certificate::{
    after, device_certificate_id, issue_device_certificate, verify_device_certificate,
};
use crate::command::{Ask, Credentials};
use crate::credential::CredentialRefusal;
use crate::grant::mint_peer_grant;
use crate::invitation::{is_group_name, Invitation, InvitationId, Purpose, Route, Secret};

const KEY_PREFIX: &str = "invitations/";

/// How long an invitation's relay ticket outlasts its secret, so that a secret presented late is refused by the inviter, who then sees it, and not by the relay on the way.
const TICKET_MARGIN: Duration = Duration::from_secs(60 * 60);

/// Precedes an invitation's id in what the token-id of its relay tickets is made from.
const TICKET_ID_DOMAIN: &[u8] = b"wire-mesh invitation relay ticket";

/// The token-id of every relay ticket that the invitation `id` gives, its own and those of the device that redeems it, so that one revocation ends them all.
fn ticket_id(id: &InvitationId) -> Vec<u8> {
    let hash = Sha256::new()
        .chain_update(TICKET_ID_DOMAIN)
        .chain_update(id.0)
        .finalize();
    hash[..16].to_vec()
}

/// Who was removed from the groups that invitations name.
#[async_trait::async_trait]
pub trait Removals: Send + Sync {
    /// Whether `member` was removed from the group whose name is `group` and is not back in it. Someone invited whom nobody has admitted yet was not removed. A group this does not know has removed nobody.
    async fn is_removed(&self, group: &str, member: DeviceId) -> bool;
}

/// For a member whose invitations name no group that keeps records.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGroups;

#[async_trait::async_trait]
impl Removals for NoGroups {
    async fn is_removed(&self, _group: &str, _member: DeviceId) -> bool {
        false
    }
}

/// A relay the inviter's device may use and give tickets for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRelay {
    /// The relay's `host:port`.
    pub address: String,
    /// The relay's device.
    pub relay: DeviceId,
    /// The relay's grant to the inviter's device, which must permit two delegations in a row: one to the invitation and one to the device that redeems it.
    pub grant: CoseSign1,
}

/// What an [`InvitationBook`] works with.
pub struct BookOptions {
    /// Where the invitations are kept. One book at a time may use it.
    pub storage: Arc<dyn KeyValueStorage>,
    /// The member's key, which signs grants and certificates.
    pub member: Arc<dyn Identity>,
    /// The key of this device, which redeems secrets and bears the relays' grants.
    pub device: Arc<dyn Identity>,
    /// The time invitations and what they give are dated by.
    pub clock: Arc<dyn Clock>,
    /// The revocations this member has made and those it has been told of.
    pub revocations: Arc<RevocationStore>,
    /// Asked before anything is given or renewed for an invitation into a group. A member removed from it is given nothing more.
    pub removals: Arc<dyn Removals>,
    /// How long a device certificate lasts.
    pub certificate_lifetime: Duration,
    /// How long a peer grant and a relay ticket last. Both are renewed while the device keeps asking.
    pub grant_lifetime: Duration,
    /// The `host:port` addresses this device can be reached on.
    pub addresses: Vec<String>,
    /// The relays it can be reached through.
    pub relays: Vec<HeldRelay>,
    /// Told of everything that happens to an invitation.
    pub log: BookLog,
}

/// Takes each [`BookEvent`] as it happens.
pub type BookLog = Arc<dyn Fn(BookEvent) + Send + Sync>;

/// A device asked something of the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookEvent {
    /// The device, as its connection authenticated it.
    pub device: DeviceId,
    /// The invitation it was about, when the secret or the device named one.
    pub invitation: Option<InvitationId>,
    /// What came of it.
    pub outcome: Outcome,
}

/// What came of a device's request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It redeemed the invitation, for the member named.
    Redeemed {
        /// The member the device belongs to.
        member: DeviceId,
    },
    /// It was given again what it had been given before, renewed.
    Renewed,
    /// It was given nothing.
    Refused(Refusal),
}

/// Why a device is given nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The request is not one the book understands.
    Malformed(String),
    /// No invitation has the secret.
    Unknown,
    /// The invitation expired before it was redeemed.
    Expired,
    /// Another device redeemed the invitation.
    AlreadyRedeemed,
    /// The inviter withdrew the invitation, or what it gave, or the member was removed from the group it was for.
    Withdrawn,
    /// The device brought no certificate where it needs one.
    NoCertificate,
    /// The device's certificate does not hold.
    Certificate(CredentialRefusal),
    /// The device certificate is the inviter's own, and the invitation is for another member.
    OwnMember,
    /// The device asks to renew what it was never given.
    NotInvited,
    /// The book could not be read or written, or something could not be signed.
    Failed(String),
}

impl Refusal {
    /// The `manage-error` code that names this refusal.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Malformed(_) => "malformed",
            Refusal::Unknown => "unknown_invitation",
            Refusal::Expired => "invitation_expired",
            Refusal::AlreadyRedeemed => "already_redeemed",
            Refusal::Withdrawn => "withdrawn",
            Refusal::NoCertificate => "certificate_required",
            Refusal::Certificate(refusal) => refusal.code(),
            Refusal::OwnMember => "own_member",
            Refusal::NotInvited => "not_invited",
            Refusal::Failed(_) => "failed",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Malformed(why) => write!(f, "the request is malformed: {why}"),
            Refusal::Unknown => f.write_str("no invitation has that secret"),
            Refusal::Expired => f.write_str("the invitation has expired"),
            Refusal::AlreadyRedeemed => f.write_str("another device redeemed the invitation"),
            Refusal::Withdrawn => {
                f.write_str("the invitation, or what it gave, was withdrawn, or the member removed")
            }
            Refusal::NoCertificate => f.write_str("the device brought no certificate"),
            Refusal::Certificate(refusal) => write!(f, "the device's certificate: {refusal}"),
            Refusal::OwnMember => f.write_str(
                "the device is the inviter's own, and the invitation is for another member",
            ),
            Refusal::NotInvited => f.write_str("the device redeemed no invitation here"),
            Refusal::Failed(why) => f.write_str(why),
        }
    }
}

/// Why the inviter could not do as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BookError {
    /// This device has no address and no relay, so nobody could redeem an invitation.
    NoRoute,
    /// The group's name cannot be one: it is empty, too long, or has a `.` or `..` part.
    GroupName,
    /// There is no such invitation.
    Unknown,
    /// The grant of the relay at `address` does not permit two delegations in a row, which an invitation takes. Only the relay's owner can give one that does.
    RelayGrant {
        /// The relay's `host:port`.
        address: String,
    },
    /// A token could not be made.
    Mint(MintError),
    /// Storage or signing failed.
    Core(CoreError),
    /// A revocation could not be kept.
    Revocation(RevocationError),
    /// What storage holds is not an invitation.
    Corrupt(String),
}

impl std::fmt::Display for BookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BookError::NoRoute => {
                f.write_str("this device has no address and no relay to be reached through")
            }
            BookError::GroupName => f.write_str("that cannot be the name of a group"),
            BookError::Unknown => f.write_str("there is no such invitation"),
            BookError::RelayGrant { address } => write!(
                f,
                "the grant for the relay at {address} permits too few delegations to invite anyone: ask the relay's owner for one that permits two"
            ),
            BookError::Mint(error) => write!(f, "{error}"),
            BookError::Core(error) => write!(f, "{error}"),
            BookError::Revocation(error) => write!(f, "{error}"),
            BookError::Corrupt(why) => write!(f, "a stored invitation cannot be read: {why}"),
        }
    }
}

impl std::error::Error for BookError {}

impl From<MintError> for BookError {
    fn from(error: MintError) -> Self {
        BookError::Mint(error)
    }
}

impl From<CoreError> for BookError {
    fn from(error: CoreError) -> Self {
        BookError::Core(error)
    }
}

impl From<RevocationError> for BookError {
    fn from(error: RevocationError) -> Self {
        BookError::Revocation(error)
    }
}

impl From<BookError> for Refusal {
    fn from(error: BookError) -> Self {
        Refusal::Failed(error.to_string())
    }
}

/// An invitation as it is kept: everything but its secret, of which only the hash in its key remains.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    own_device: bool,
    group: Option<String>,
    expires: u64,
    redeemed: Option<StoredRedemption>,
    withdrawn: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRedemption {
    device: String,
    member: String,
    at: u64,
}

impl Stored {
    fn purpose(&self) -> Purpose {
        if self.own_device {
            Purpose::OwnDevice
        } else {
            Purpose::Peer {
                group: self.group.clone(),
            }
        }
    }

    fn redeemer(&self) -> Result<Option<Redeemer>, BookError> {
        let Some(redemption) = &self.redeemed else {
            return Ok(None);
        };
        let read = |text: &str| {
            device_id_from_hex(text)
                .ok_or_else(|| BookError::Corrupt(format!("{text} is not a device-id")))
        };
        Ok(Some(Redeemer {
            device: read(&redemption.device)?,
            member: read(&redemption.member)?,
            at: redemption.at,
        }))
    }
}

/// Who redeemed an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Redeemer {
    device: DeviceId,
    member: DeviceId,
    at: u64,
}

/// Where an invitation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationState {
    /// It can be redeemed.
    Open,
    /// It expired unredeemed.
    Expired,
    /// It was redeemed.
    Redeemed {
        /// The device that redeemed it.
        device: DeviceId,
        /// The member the device belongs to.
        member: DeviceId,
        /// When, in milliseconds since the Unix epoch.
        at: u64,
    },
    /// It was withdrawn, and what it gave with it.
    Withdrawn,
}

/// An invitation as its inviter may see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationSummary {
    /// Its id.
    pub id: InvitationId,
    /// What it is for.
    pub purpose: Purpose,
    /// When its secret stops working, in milliseconds since the Unix epoch.
    pub expires: u64,
    /// Where it stands.
    pub state: InvitationState,
}

/// The invitations one member's device has made. Only it redeems them.
pub struct InvitationBook {
    options: BookOptions,
    /// Held while an invitation is read and changed, since storage cannot do both in one step.
    changing: Mutex<()>,
}

fn key(id: &InvitationId) -> String {
    format!("{KEY_PREFIX}{id}")
}

impl InvitationBook {
    /// The book kept in `options.storage`.
    #[must_use]
    pub fn new(options: BookOptions) -> Self {
        Self {
            options,
            changing: Mutex::new(()),
        }
    }

    /// The member who invites.
    #[must_use]
    pub fn member(&self) -> DeviceId {
        *self.options.member.device_id()
    }

    async fn read(&self, id: &InvitationId) -> Result<Option<Stored>, BookError> {
        let Some(bytes) = self.options.storage.get(&key(id)).await? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| BookError::Corrupt(error.to_string()))
    }

    async fn write(&self, id: &InvitationId, stored: &Stored) -> Result<(), BookError> {
        let bytes =
            serde_json::to_vec(stored).map_err(|error| BookError::Corrupt(error.to_string()))?;
        Ok(self.options.storage.set(&key(id), bytes).await?)
    }

    async fn all(&self) -> Result<Vec<(InvitationId, Stored)>, BookError> {
        let mut all = Vec::new();
        for key in self.options.storage.keys(KEY_PREFIX).await? {
            let id = bytes_from_hex(&key[KEY_PREFIX.len()..])
                .and_then(|bytes| bytes.try_into().ok())
                .map(InvitationId)
                .ok_or_else(|| BookError::Corrupt(format!("{key} names no invitation")))?;
            if let Some(stored) = self.read(&id).await? {
                all.push((id, stored));
            }
        }
        Ok(all)
    }

    /// The ways to reach this device, with tickets of the invitation `id` borne by `bearer` that end `lifetime` from now or with the relay's grant, and permit `delegations` more. A relay whose grant has ended is no way any more, and is left out.
    async fn routes(
        &self,
        id: &InvitationId,
        bearer: DeviceId,
        lifetime: Duration,
        delegations: u64,
    ) -> Result<Vec<Route>, BookError> {
        let options = &self.options;
        let mut routes: Vec<Route> = options
            .addresses
            .iter()
            .map(|address| Route::Direct {
                address: address.clone(),
            })
            .collect();
        for held in &options.relays {
            let ends = held
                .grant
                .decode_claims()
                .map_err(|error| CoreError::Crypto(error.to_string()))?
                .expires;
            if ends <= options.clock.now_unix_ms() {
                continue;
            }
            routes.push(Route::Relay {
                address: held.address.clone(),
                relay: held.relay,
                ticket: mint_relay_ticket_as(
                    &*options.device,
                    &*options.clock,
                    ticket_id(id),
                    &held.grant,
                    bearer,
                    after(&*options.clock, lifetime).min(ends),
                    delegations,
                )
                .await
                .map_err(|error| match error {
                    MintError::Refused(MintRefusal::DelegationExceedsParent) => {
                        BookError::RelayGrant {
                            address: held.address.clone(),
                        }
                    }
                    other => BookError::Mint(other),
                })?,
            });
        }
        Ok(routes)
    }

    /// Makes an invitation whose secret works once within `lifetime` from now.
    ///
    /// # Errors
    ///
    /// [`BookError`], as when this device cannot be reached.
    pub async fn invite(
        &self,
        purpose: Purpose,
        lifetime: Duration,
    ) -> Result<Invitation, BookError> {
        let group = match &purpose {
            Purpose::Peer { group } => group.clone(),
            Purpose::OwnDevice => None,
        };
        if group.as_deref().is_some_and(|group| !is_group_name(group)) {
            return Err(BookError::GroupName);
        }
        let secret = Secret::generate();
        let expires = after(&*self.options.clock, lifetime);
        let routes = self
            .routes(
                &secret.id(),
                *secret.ticket_key()?.device_id(),
                lifetime.saturating_add(TICKET_MARGIN),
                1,
            )
            .await?;
        if routes.is_empty() {
            return Err(BookError::NoRoute);
        }
        let stored = Stored {
            own_device: purpose == Purpose::OwnDevice,
            group,
            expires,
            redeemed: None,
            withdrawn: false,
        };
        self.write(&secret.id(), &stored).await?;
        Ok(Invitation {
            member: self.member(),
            device: *self.options.device.device_id(),
            secret,
            expires,
            purpose,
            routes,
        })
    }

    /// Every invitation this device has made, by id.
    ///
    /// # Errors
    ///
    /// [`BookError`] when storage cannot be read.
    pub async fn invitations(&self) -> Result<Vec<InvitationSummary>, BookError> {
        let now = self.options.clock.now_unix_ms();
        self.all()
            .await?
            .into_iter()
            .map(|(id, stored)| {
                let state = match stored.redeemer()? {
                    _ if stored.withdrawn => InvitationState::Withdrawn,
                    Some(Redeemer { device, member, at }) => {
                        InvitationState::Redeemed { device, member, at }
                    }
                    None if stored.expires <= now => InvitationState::Expired,
                    None => InvitationState::Open,
                };
                Ok(InvitationSummary {
                    id,
                    purpose: stored.purpose(),
                    expires: stored.expires,
                    state,
                })
            })
            .collect()
    }

    /// Withdraws an invitation, and revokes what it gave: its relay tickets, and once it was redeemed the grant or the certificate. The entries that say so are kept with this member's revocations and returned so others can be told. A relay goes on admitting a ticket until its owner knows of the revocation or the ticket ends.
    ///
    /// # Errors
    ///
    /// [`BookError`].
    pub async fn withdraw(&self, id: &InvitationId) -> Result<Vec<RevocationEntry>, BookError> {
        let _changing = self.changing.lock().await;
        let mut stored = self.read(id).await?.ok_or(BookError::Unknown)?;
        // First, so that what fails below is not given out again meanwhile.
        stored.withdrawn = true;
        self.write(id, &stored).await?;
        match stored.redeemer()? {
            Some(redeemer) if stored.own_device => self.revoke_device(redeemer.device).await,
            Some(_) => Ok(vec![
                self.revoke(id.0.to_vec()).await?,
                self.revoke_tickets(id).await?,
            ]),
            None => Ok(vec![self.revoke_tickets(id).await?]),
        }
    }

    /// Revokes the certificate this member gave `device`, and with it every one it could be given later: a device revoked needs a new key to be this member's again. The relay tickets of the invitations it redeemed as this member's own are revoked with it.
    ///
    /// # Errors
    ///
    /// [`BookError`].
    pub async fn revoke_device(&self, device: DeviceId) -> Result<Vec<RevocationEntry>, BookError> {
        let certificate = device_certificate_id(&self.member(), &device);
        let mut entries = vec![self.revoke(certificate).await?];
        for (id, stored) in self.all().await? {
            let redeemed = stored.redeemer()?.is_some_and(|by| by.device == device);
            if stored.own_device && redeemed {
                entries.push(self.revoke_tickets(&id).await?);
            }
        }
        Ok(entries)
    }

    /// Revokes what the member's key signed.
    async fn revoke(&self, token_id: Vec<u8>) -> Result<RevocationEntry, BookError> {
        self.revoke_as(&*self.options.member, token_id).await
    }

    /// Revokes the relay tickets of the invitation `id`. This device's key signed them, and only their signer can.
    async fn revoke_tickets(&self, id: &InvitationId) -> Result<RevocationEntry, BookError> {
        self.revoke_as(&*self.options.device, ticket_id(id)).await
    }

    async fn revoke_as(
        &self,
        signer: &dyn Identity,
        token_id: Vec<u8>,
    ) -> Result<RevocationEntry, BookError> {
        let options = &self.options;
        let entry = mint_revocation_entry(signer, token_id, options.clock.now_unix_ms()).await?;
        options
            .revocations
            .admit_and_persist(&*options.member, entry.clone())
            .await?;
        Ok(entry)
    }

    async fn is_revoked(&self, token_id: &[u8]) -> bool {
        self.options
            .revocations
            .view_snapshot()
            .await
            .entries_for(token_id)
            .iter()
            .any(|entry| entry.issuer == self.member())
    }

    /// The member `device` belongs to, as an invitation for `purpose` needs it proved.
    async fn member_of(
        &self,
        purpose: &Purpose,
        device: DeviceId,
        certificate: Option<&CoseSign1>,
    ) -> Result<DeviceId, Refusal> {
        if *purpose == Purpose::OwnDevice {
            return Ok(self.member());
        }
        let certificate = certificate.ok_or(Refusal::NoCertificate)?;
        let options = &self.options;
        let certified = verify_device_certificate(
            &*options.member,
            &*options.clock,
            &*options.revocations,
            certificate,
            device,
        )
        .await
        .map_err(Refusal::Certificate)?;
        if certified.member == self.member() {
            return Err(Refusal::OwnMember);
        }
        Ok(certified.member)
    }

    /// The token-id of what the invitation `id` gives `device` of `member`, unless that has ended.
    async fn stands(
        &self,
        id: InvitationId,
        stored: &Stored,
        member: DeviceId,
        device: DeviceId,
    ) -> Result<Vec<u8>, Refusal> {
        let token_id = if stored.own_device {
            device_certificate_id(&self.member(), &device)
        } else {
            id.0.to_vec()
        };
        let removed = match &stored.group {
            Some(group) => self.options.removals.is_removed(group, member).await,
            None => false,
        };
        if stored.withdrawn || removed || self.is_revoked(&token_id).await {
            return Err(Refusal::Withdrawn);
        }
        Ok(token_id)
    }

    /// What the invitation `id`, redeemed by `member`, gives `device` now.
    async fn credentials(
        &self,
        id: InvitationId,
        stored: &Stored,
        member: DeviceId,
        device: DeviceId,
    ) -> Result<Credentials, Refusal> {
        let options = &self.options;
        let token_id = self.stands(id, stored, member, device).await?;
        let certify = |device| {
            issue_device_certificate(
                &*options.member,
                &*options.clock,
                device,
                options.certificate_lifetime,
            )
        };
        let (grant, certificate) = if stored.own_device {
            (None, Some(certify(device).await.map_err(BookError::from)?))
        } else {
            let grant = mint_peer_grant(
                &*options.member,
                &*options.clock,
                token_id,
                member,
                stored.group.clone(),
                after(&*options.clock, options.grant_lifetime),
            )
            .await
            .map_err(BookError::from)?;
            (Some(grant), None)
        };
        Ok(Credentials {
            inviter_certificate: certify(*options.device.device_id())
                .await
                .map_err(BookError::from)?,
            grant,
            certificate,
            routes: self.routes(&id, device, options.grant_lifetime, 0).await?,
        })
    }

    async fn redeem(
        &self,
        id: InvitationId,
        device: DeviceId,
        certificate: Option<&CoseSign1>,
    ) -> Result<(Outcome, Credentials), Refusal> {
        let _changing = self.changing.lock().await;
        let mut stored = self.read(&id).await?.ok_or(Refusal::Unknown)?;
        if stored.withdrawn {
            return Err(Refusal::Withdrawn);
        }
        let earlier = stored.redeemer()?;
        if earlier.is_some_and(|by| by.device != device) {
            return Err(Refusal::AlreadyRedeemed);
        }
        let now = self.options.clock.now_unix_ms();
        if earlier.is_none() && stored.expires <= now {
            return Err(Refusal::Expired);
        }
        let member = self
            .member_of(&stored.purpose(), device, certificate)
            .await?;
        let outcome = match earlier {
            // The device whose answer was lost asks again, and gets no more than it was given.
            Some(by) if by.member == member => Outcome::Renewed,
            Some(_) => return Err(Refusal::AlreadyRedeemed),
            None => Outcome::Redeemed { member },
        };
        // Before the secret is spent, because a refusal must not use it up.
        self.stands(id, &stored, member, device).await?;
        if earlier.is_none() {
            stored.redeemed = Some(StoredRedemption {
                device: device_id_to_hex(&device),
                member: device_id_to_hex(&member),
                at: now,
            });
            // Kept before anything is issued, so a crash between the two can lose an answer and never redeem twice.
            self.write(&id, &stored).await?;
        }
        let credentials = self.credentials(id, &stored, member, device).await?;
        Ok((outcome, credentials))
    }

    async fn renew(
        &self,
        device: DeviceId,
        certificate: Option<&CoseSign1>,
        named: &mut Option<InvitationId>,
    ) -> Result<(Outcome, Credentials), Refusal> {
        let _changing = self.changing.lock().await;
        // Any device of the member that redeemed an invitation may renew its grant, for the grant is the member's.
        let member = self
            .member_of(&Purpose::Peer { group: None }, device, certificate)
            .await;
        let mut refusal = Refusal::NotInvited;
        for (id, stored) in self.all().await? {
            let Some(redeemer) = stored.redeemer()? else {
                continue;
            };
            let given = match &member {
                _ if stored.own_device => redeemer.device == device,
                Ok(member) => redeemer.member == *member,
                Err(why) => {
                    if redeemer.device == device {
                        *named = Some(id);
                        refusal = why.clone();
                    }
                    false
                }
            };
            if !given {
                continue;
            }
            *named = Some(id);
            match self.credentials(id, &stored, redeemer.member, device).await {
                Ok(credentials) => return Ok((Outcome::Renewed, credentials)),
                // Another invitation may still stand.
                Err(why) => refusal = why,
            }
        }
        Err(refusal)
    }

    /// Answers `device`, which its connection authenticated.
    async fn answer(
        &self,
        device: DeviceId,
        request: &IncomingManageRequest,
    ) -> Result<Credentials, Refusal> {
        let mut invitation = None;
        let result = match Ask::from_command(&request.command) {
            Err(why) => Err(Refusal::Malformed(why)),
            Ok(Ask::Redeem {
                secret,
                certificate,
            }) => {
                let id = secret.id();
                let result = self.redeem(id, device, certificate.as_ref()).await;
                if result.as_ref().err() != Some(&Refusal::Unknown) {
                    invitation = Some(id);
                }
                result
            }
            Ok(Ask::Renew { certificate }) => {
                self.renew(device, certificate.as_ref(), &mut invitation)
                    .await
            }
        };
        let (outcome, answer) = match result {
            Ok((outcome, credentials)) => (outcome, Ok(credentials)),
            Err(refusal) => (Outcome::Refused(refusal.clone()), Err(refusal)),
        };
        (self.options.log)(BookEvent {
            device,
            invitation,
            outcome,
        });
        answer
    }
}

/// Answers a session's invitation requests from `book`. Register it under [`INVITATION_VERB`](crate::INVITATION_VERB).
pub struct InvitationHandler {
    /// The book.
    pub book: Arc<InvitationBook>,
    /// The device a direct connection authenticated, or `None` on a session with a relay, whose own requests are then refused.
    pub peer: Option<DeviceId>,
}

#[async_trait::async_trait]
impl ManageRequestHandler for InvitationHandler {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        // A relayed request names the device its secure channel authenticated.
        let answer = match request.from_device.or(self.peer) {
            Some(device) => self.book.answer(device, &request).await,
            None => Err(Refusal::Malformed("it names no device".to_owned())),
        };
        match answer {
            Ok(credentials) => ManageOutcome::Ok(credentials.to_ok()),
            Err(refusal) => ManageOutcome::Error(ManageError {
                code: refusal.code().to_owned(),
                message: None,
            }),
        }
    }
}
