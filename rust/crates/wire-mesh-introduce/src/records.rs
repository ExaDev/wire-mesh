//! What a host has been passed, and what follows from it under its rules.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use wire_mesh_group::{Freshness, Group, Standing};
use wire_mesh_invite::{device_certificate_id, verify_device_certificate, CredentialRefusal};
use wire_mesh_kernel::domain::gossip_directory::{is_admissible_length, MAX_DIRECTORY_DEVICES};
use wire_mesh_kernel::domain::mint::MAX_EXACT_INTEGER;
use wire_mesh_kernel::domain::{verify_peer_advert, PeerAdvertVerdict, RevocationCheck};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::transport::PeerAdvert;

use crate::passed::{read_introduction, Passed};
use crate::rules::{Introducer, Peer, Rules};

/// Why a host does not take what it is passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The host blocks the member or the device.
    Blocked,
    /// The advert is too long or the device it names did not sign it.
    Advert,
    /// The certificate does not hold for the advert's device.
    Certificate(CredentialRefusal),
    /// The introduction does not hold.
    Vouch,
    /// The introduction is of another member than the certificate's.
    VouchForAnother,
    /// No more is held.
    Full,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Blocked => f.write_str("the host blocks that peer"),
            Refusal::Advert => f.write_str("the advert is not one its device signed"),
            Refusal::Certificate(refusal) => write!(f, "the device's certificate: {refusal}"),
            Refusal::Vouch => f.write_str("the introduction does not hold"),
            Refusal::VouchForAnother => f.write_str("the introduction is of another member"),
            Refusal::Full => f.write_str("no more peers are held"),
        }
    }
}

impl std::error::Error for Refusal {}

/// The most devices held, and the most introductions.
pub const MAX_HELD: usize = MAX_DIRECTORY_DEVICES;

/// The most introductions held that one member made.
pub const MAX_VOUCHES_PER_VOUCHER: usize = MAX_HELD / 8;

/// The most devices held of one member. With [`MAX_VOUCHES_PER_VOUCHER`], those one introducer vouches for itself take at most half the room.
pub const MAX_DEVICES_PER_MEMBER: usize = 4;

/// The introductions of one member by one member, by token-id.
type Vouches = BTreeMap<VouchKey, (u64, CoseSign1)>;

/// The voucher, the member introduced and the token-id.
type VouchKey = (DeviceId, DeviceId, Vec<u8>);

#[derive(Debug, Clone)]
struct Device {
    certificate: CoseSign1,
    expires: u64,
    advert: PeerAdvert,
}

/// The records a host holds about peers passed to it: at most [`MAX_HELD`] devices and as many introductions, [`MAX_DEVICES_PER_MEMBER`] devices of one member and [`MAX_VOUCHES_PER_VOUCHER`] introductions by one.
///
/// A new record beyond what one member or one voucher may hold takes the place of one of theirs that has expired or been revoked, or is refused. When all the room is taken, whatever has expired or been revoked is dropped, and then what counts for nothing under the rules as they are: devices of members nobody reaches, and introductions by members whose introductions reach nobody. No signature is checked again for that, except on a record that someone other than its issuer claims to have revoked.
#[derive(Debug, Clone, Default)]
pub struct Records {
    vouches: Vouches,
    /// By member and device.
    devices: BTreeMap<(DeviceId, DeviceId), Device>,
}

/// What one path of introductions gives each member it reaches.
type Reached<P> = BTreeMap<DeviceId, BTreeSet<P>>;

/// Whom each member introduces.
type Vouched = BTreeMap<DeviceId, BTreeSet<DeviceId>>;

/// Where one introducer's path leads.
struct Path<P> {
    introducer: Introducer,
    reached: Reached<P>,
    /// Those reached whose own introductions the path follows. At its last hop it follows none.
    followed: BTreeSet<DeviceId>,
}

/// Everyone reached from `first` in at most `depth` introductions, each with no more than `cap` or than the member that introduced it holds.
fn walk<P: Ord + Clone>(
    rules: &Rules<P>,
    vouched: &Vouched,
    introducer: Introducer,
    first: &BTreeSet<DeviceId>,
    cap: &BTreeSet<P>,
    depth: NonZeroU8,
) -> Path<P> {
    let mut path = Path {
        introducer,
        reached: Reached::new(),
        followed: BTreeSet::new(),
    };
    let mut hop: Reached<P> = first
        .iter()
        .filter(|member| !rules.blocked.contains(member))
        .map(|member| (*member, cap.clone()))
        .collect();
    for left in (0..depth.get()).rev() {
        let mut next = Reached::new();
        for (member, rights) in hop {
            if left > 0 {
                path.followed.insert(member);
                let holds = rules.direct.get(&member).unwrap_or(&rights);
                let passes: BTreeSet<P> = cap.intersection(holds).cloned().collect();
                for introduced in vouched.get(&member).into_iter().flatten() {
                    if !rules.blocked.contains(introduced) {
                        next.entry(*introduced).or_default().extend(passes.clone());
                    }
                }
            }
            path.reached.entry(member).or_default().extend(rights);
        }
        hop = next;
    }
    path
}

/// The path of every introducer that `rules` mark and do not block. A group's starts from its members, and only if it is among `groups`.
fn paths<P: Ord + Clone>(rules: &Rules<P>, vouched: &Vouched, groups: &[Group]) -> Vec<Path<P>> {
    let mut paths = Vec::new();
    for (introducer, marked) in &rules.introducers {
        let Some(first) = vouched.get(introducer) else {
            continue;
        };
        if rules.blocked.contains(introducer) {
            continue;
        }
        let cap = match rules.direct.get(introducer) {
            Some(holds) => marked.rights.intersection(holds).cloned().collect(),
            None => BTreeSet::new(),
        };
        let introducer = Introducer::Peer(*introducer);
        paths.push(walk(rules, vouched, introducer, first, &cap, marked.depth));
    }
    for group in groups {
        let Some(rule) = rules.groups.get(&group.id()) else {
            continue;
        };
        let marked = &rule.introduced;
        let cap = marked.rights.intersection(&rule.holds).cloned().collect();
        let introducer = Introducer::Group(group.id());
        let first = group.members();
        paths.push(walk(rules, vouched, introducer, &first, &cap, marked.depth));
    }
    paths
}

/// What the revocations say of a token whose own signature was checked when it was taken.
enum Revoked {
    No,
    ByItsIssuer,
    /// Another says so on authority of its own, which only a check of the whole token can tell.
    ByAnother,
}

async fn revoked(revocations: &dyn RevocationCheck, issuer: DeviceId, token_id: &[u8]) -> Revoked {
    // A store that cannot answer is no reason to forget a record. It is asked again before the record is relied on.
    let Ok(entries) = revocations.entries_for(token_id).await else {
        return Revoked::No;
    };
    if entries.iter().any(|entry| entry.issuer == issuer) {
        Revoked::ByItsIssuer
    } else if entries.iter().any(|entry| entry.authorization.is_some()) {
        Revoked::ByAnother
    } else {
        Revoked::No
    }
}

impl Records {
    /// Takes what `passed` holds if it proves itself, whoever passed it on. Whether it introduces anyone is for [`Records::peers`]. `verifier` lends its signature check and nothing of its own. `groups` say which records to keep when there is no room, for which a group's records need not be current.
    ///
    /// Returns the member it is about.
    ///
    /// # Errors
    ///
    /// [`Refusal`], which leaves the records as they were.
    pub async fn take<P: Ord + Clone>(
        &mut self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        rules: &Rules<P>,
        groups: &[&Freshness],
        passed: Passed,
    ) -> Result<DeviceId, Refusal> {
        let Passed {
            vouch,
            certificate,
            advert,
        } = passed;
        let device = advert.device;
        if rules.blocked.contains(&device) {
            return Err(Refusal::Blocked);
        }
        if advert.snapshot_seconds.unsigned_abs() > MAX_EXACT_INTEGER
            || !is_admissible_length(&advert)
            || verify_peer_advert(verifier, &advert).await != PeerAdvertVerdict::Valid
        {
            return Err(Refusal::Advert);
        }
        let certified =
            verify_device_certificate(verifier, clock, revocations, &certificate, device)
                .await
                .map_err(Refusal::Certificate)?;
        let member = certified.member;
        if rules.blocked.contains(&member) {
            return Err(Refusal::Blocked);
        }
        let vouch = match vouch {
            None => None,
            Some(token) => {
                let read = read_introduction(verifier, clock, revocations, &token)
                    .await
                    .ok_or(Refusal::Vouch)?;
                if read.introduced != member {
                    return Err(Refusal::VouchForAnother);
                }
                Some(((read.voucher, member, read.token_id), (read.expires, token)))
            }
        };
        let vouch_key = vouch.as_ref().map(|(key, _)| key);
        let blocked = &rules.blocked;
        if !self.within_own_limits(member, device, vouch_key) {
            // What others hold is no reason to refuse this, so it is left alone.
            let own = |of: &DeviceId| *of == member || vouch_key.is_some_and(|key| key.0 == *of);
            self.drop_lapsed(verifier, clock, revocations, blocked, own)
                .await;
            if !self.within_own_limits(member, device, vouch_key) {
                return Err(Refusal::Full);
            }
        }
        if !self.has_room(member, device, vouch_key) {
            self.drop_lapsed(verifier, clock, revocations, blocked, |_| true)
                .await;
            self.drop_unfollowed(rules, groups).await;
            if !self.has_room(member, device, vouch_key) {
                return Err(Refusal::Full);
            }
        }

        if let Some((key, (expires, token))) = vouch {
            if self.vouches.get(&key).is_none_or(|held| held.0 < expires) {
                self.vouches.insert(key, (expires, token));
            }
        }
        // The newest of each wins, by what its signer says and never by arrival.
        let held = self
            .devices
            .entry((member, device))
            .or_insert_with(|| Device {
                certificate: certificate.clone(),
                expires: certified.expires,
                advert: advert.clone(),
            });
        if certified.expires > held.expires {
            held.certificate = certificate;
            held.expires = certified.expires;
        }
        if advert.snapshot_seconds >= held.advert.snapshot_seconds {
            held.advert = advert;
        }
        Ok(member)
    }

    /// Whether `device` of `member` and the introduction `vouch` keep to what one member and one voucher may hold.
    fn within_own_limits(
        &self,
        member: DeviceId,
        device: DeviceId,
        vouch: Option<&VouchKey>,
    ) -> bool {
        let device_fits = self.devices.contains_key(&(member, device))
            || self.devices.keys().filter(|key| key.0 == member).count() < MAX_DEVICES_PER_MEMBER;
        let vouch_fits = vouch.is_none_or(|new| {
            self.vouches.contains_key(new)
                || self.vouches.keys().filter(|key| key.0 == new.0).count()
                    < MAX_VOUCHES_PER_VOUCHER
        });
        device_fits && vouch_fits
    }

    /// Whether there is room for them beside everyone else's.
    fn has_room(&self, member: DeviceId, device: DeviceId, vouch: Option<&VouchKey>) -> bool {
        (self.devices.len() < MAX_HELD || self.devices.contains_key(&(member, device)))
            && vouch
                .is_none_or(|new| self.vouches.len() < MAX_HELD || self.vouches.contains_key(new))
    }

    /// Drops what has expired, was revoked or is blocked: of the devices of members that `of` picks, and of the introductions by them.
    async fn drop_lapsed(
        &mut self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        blocked: &BTreeSet<DeviceId>,
        of: impl Fn(&DeviceId) -> bool,
    ) {
        let now = clock.now_unix_ms();
        let mut lapsed = Vec::new();
        for (key, (expires, token)) in self.vouches.iter().filter(|(key, _)| of(&key.0)) {
            if *expires <= now
                || blocked.contains(&key.0)
                || blocked.contains(&key.1)
                || match revoked(revocations, key.0, &key.2).await {
                    Revoked::No => false,
                    Revoked::ByItsIssuer => true,
                    Revoked::ByAnother => read_introduction(verifier, clock, revocations, token)
                        .await
                        .is_none(),
                }
            {
                lapsed.push(key.clone());
            }
        }
        for key in lapsed {
            self.vouches.remove(&key);
        }
        let mut lapsed = Vec::new();
        for (key, held) in self.devices.iter().filter(|(key, _)| of(&key.0)) {
            let (member, device) = *key;
            let token_id = device_certificate_id(&member, &device);
            if held.expires <= now
                || blocked.contains(&member)
                || blocked.contains(&device)
                || match revoked(revocations, member, &token_id).await {
                    Revoked::No => false,
                    Revoked::ByItsIssuer => true,
                    Revoked::ByAnother => verify_device_certificate(
                        verifier,
                        clock,
                        revocations,
                        &held.certificate,
                        device,
                    )
                    .await
                    .is_err(),
                }
            {
                lapsed.push(*key);
            }
        }
        for key in lapsed {
            self.devices.remove(&key);
        }
    }

    /// Drops what counts for nothing under `rules`.
    async fn drop_unfollowed<P: Ord + Clone>(&mut self, rules: &Rules<P>, groups: &[&Freshness]) {
        let mut vouched = Vouched::new();
        for (voucher, introduced, _) in self.vouches.keys() {
            vouched.entry(*voucher).or_default().insert(*introduced);
        }
        let mut held = Vec::new();
        for freshness in groups {
            held.push(freshness.standing_group().await.0);
        }
        let mut reached: BTreeSet<DeviceId> = rules.direct.keys().copied().collect();
        let mut followed: BTreeSet<DeviceId> = rules.introducers.keys().copied().collect();
        for path in paths(rules, &vouched, &held) {
            reached.extend(path.reached.into_keys());
            followed.extend(path.followed);
        }
        self.devices
            .retain(|(member, _), _| reached.contains(member));
        self.vouches
            .retain(|(voucher, _, _), _| followed.contains(voucher));
    }

    /// The members the host may deal with now under `rules`: those it set rights for, and those a marked introducer reaches. A group introduces nobody unless it is among `groups` and its records are known to be current ([`Standing::Current`]).
    ///
    /// A member named in [`Rules::direct`] has exactly those rights. Another has what the paths that reach it give together, and is listed only while a device of its own can be shown. A revocation store that cannot answer leaves whatever it was asked about out.
    pub async fn peers<P: Ord + Clone>(
        &self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        rules: &Rules<P>,
        groups: &[&Freshness],
    ) -> BTreeMap<DeviceId, Peer<P>> {
        let mut vouched = Vouched::new();
        for (_, token) in self.vouches.values() {
            if let Some(vouch) = read_introduction(verifier, clock, revocations, token).await {
                if !rules.blocked.contains(&vouch.voucher) {
                    vouched
                        .entry(vouch.voucher)
                        .or_default()
                        .insert(vouch.introduced);
                }
            }
        }

        let mut current = Vec::new();
        for freshness in groups {
            if let (group, Standing::Current { .. }) = freshness.standing_group().await {
                current.push(group);
            }
        }
        let paths = paths(rules, &vouched, &current);

        let mut adverts: BTreeMap<DeviceId, Vec<PeerAdvert>> = BTreeMap::new();
        for ((member, device), held) in &self.devices {
            if rules.blocked.contains(member) || rules.blocked.contains(device) {
                continue;
            }
            let certified =
                verify_device_certificate(verifier, clock, revocations, &held.certificate, *device);
            if certified.await.is_ok() {
                adverts
                    .entry(*member)
                    .or_default()
                    .push(held.advert.clone());
            }
        }

        let mut peers: BTreeMap<DeviceId, Peer<P>> = BTreeMap::new();
        for path in paths {
            for (member, rights) in path.reached {
                if !adverts.contains_key(&member) {
                    continue;
                }
                let peer = peers.entry(member).or_insert_with(|| Peer {
                    rights: BTreeSet::new(),
                    introduced_by: BTreeSet::new(),
                    adverts: Vec::new(),
                });
                peer.rights.extend(rights);
                peer.introduced_by.insert(path.introducer);
            }
        }
        for (member, rights) in &rules.direct {
            if rules.blocked.contains(member) {
                continue;
            }
            peers
                .entry(*member)
                .or_insert_with(|| Peer {
                    rights: BTreeSet::new(),
                    introduced_by: BTreeSet::new(),
                    adverts: Vec::new(),
                })
                .rights
                .clone_from(rights);
        }
        for (member, peer) in &mut peers {
            peer.adverts = adverts.remove(member).unwrap_or_default();
        }
        peers
    }
}
