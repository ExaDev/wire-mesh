//! Passing a group's records, and what its signers signed, between two devices that hold them (`conformance/spec/freshness.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use wire_mesh_invite::{verify_device_certificate, Via};
use wire_mesh_kernel::domain::RevocationCheck;
use wire_mesh_kernel::wire::fields::{bytes, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_tokio::domain::session::{IncomingManageRequest, ManageRequestHandler};

use crate::federation::{Federation, Right};
use crate::freshness::{Freshness, FreshnessError, SignerRefusal};
use crate::grant::Credential;
use crate::group::{Accepted, Group};
use crate::record::{
    hashes, record_hashes, GroupId, Record, RecordError, RecordHash, MAX_RECORD_BYTES,
};
use crate::signer::{Signer, SignerError};
use crate::signer_record::{SignerClaims, SignerRecord};
use crate::store::{GroupStore, StoreError};

/// The capability verb these commands are sent under. It names no authority: records prove themselves, and are shown to those the group names.
pub const GROUP_RECORDS_VERB: &str = "group:records";

const EXCHANGE: &str = "group.exchange";
const STATE: &str = "group.state";

/// How long a peer has to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// The bytes of records after which the rest waits for the next message. A message is at most this and one record, which every transport carries.
const MESSAGE_BYTES: usize = 4 * MAX_RECORD_BYTES;

/// The most bytes of records that a message may bring.
const MAX_MESSAGE_BYTES: usize = MESSAGE_BYTES + MAX_RECORD_BYTES;

/// The most records that a message may bring. Each holds a signature and its key and names a group, so none is as short as 128 bytes and the bytes allow no more.
const MAX_MESSAGE_RECORDS: usize = MAX_MESSAGE_BYTES / 128;

const UNKNOWN_GROUP: &str = "unknown_group";
const MALFORMED: &str = "malformed";
const NOT_SIGNED: &str = "not_signed";
const FAILED: &str = "failed";

/// Why two devices did not finish an exchange. What was taken until then stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    /// The peer refused, with the code of its answer. `unknown_group` is that of a device that does not keep the group.
    Refused(String),
    /// The connection ended, or nothing answered in time.
    NoAnswer(String),
    /// The answer cannot be read.
    BadAnswer(String),
    /// This device is no signer, or its signer signs no statement now.
    Signer(SignerError),
    /// The statement was not signed by enough signers.
    Statement(SignerRefusal),
    /// This device's storage failed.
    Store(StoreError),
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExchangeError::Refused(code) => write!(f, "the peer refused: {code}"),
            ExchangeError::NoAnswer(why) => write!(f, "the peer did not answer: {why}"),
            ExchangeError::BadAnswer(why) => {
                write!(f, "the peer's answer cannot be read: {why}")
            }
            ExchangeError::Signer(error) => write!(f, "{error}"),
            ExchangeError::Statement(refusal) => write!(f, "{refusal}"),
            ExchangeError::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<StoreError> for ExchangeError {
    fn from(error: StoreError) -> Self {
        ExchangeError::Store(error)
    }
}

impl From<SignerError> for ExchangeError {
    fn from(error: SignerError) -> Self {
        ExchangeError::Signer(error)
    }
}

type Params = CanonicalMap<String, CborValue>;

fn params<const N: usize>(entries: [(&str, Option<CborValue>); N]) -> Params {
    entries
        .into_iter()
        .filter_map(|(key, value)| Some((key.to_owned(), value?)))
        .collect()
}

fn fields(params: &Params) -> Result<Fields, RecordError> {
    let mut map = CanonicalMap::new();
    for (key, value) in params.iter() {
        map.insert(CborValue::Text(key.clone()), value.clone())
            .map_err(|error| RecordError::Malformed(error.to_string()))?;
    }
    Ok(Fields::of(CborValue::Map(map))?)
}

/// The SHA-256 of an encoded signer record. Unlike [`SignerRecord::hash`] it tells copies with different signatures apart.
type CopyHash = [u8; 32];

fn copy_hash(encoded: &[u8]) -> CopyHash {
    Sha256::digest(encoded).into()
}

/// What a device holds, in few enough bytes to say in every message. The peer finds in it the records that both have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Held {
    /// Some of the records held, which stand for all before them.
    records: BTreeSet<RecordHash>,
    signer_records: BTreeSet<CopyHash>,
}

/// What crossed so far in one exchange.
#[derive(Debug, Default)]
struct Progress {
    sent: BTreeSet<CopyHash>,
    /// The records the peer sent that hold, which it therefore has.
    received: BTreeSet<RecordHash>,
}

/// What came of a peer's message.
struct Taken {
    /// Whether any of it was new.
    gained: bool,
    /// The records in it that hold, new or not. One that holds already still tells the peer where to go on from. One that was refused does not count, for anybody can make those without end.
    records: Vec<RecordHash>,
}

/// One side of an exchange, in the request and in the answer alike.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Message {
    held: Held,
    records: Vec<Vec<u8>>,
    signer_records: Vec<Vec<u8>>,
    certificate: Option<CoseSign1>,
    /// By which the sender may see the records, when it is no device of the group's.
    grant: Option<Credential>,
}

impl Message {
    fn to_params(&self, verb: Option<&str>, group: Option<GroupId>) -> Params {
        let list = |all: &[Vec<u8>]| CborValue::Array(all.iter().map(|one| bytes(one)).collect());
        params([
            ("verb", verb.map(|verb| CborValue::Text(verb.to_owned()))),
            ("group", group.map(|group| bytes(&group.0))),
            (
                "held",
                Some(hashes(self.held.records.iter().map(|hash| &hash.0))),
            ),
            ("held-signed", Some(hashes(&self.held.signer_records))),
            ("records", Some(list(&self.records))),
            ("signer-records", Some(list(&self.signer_records))),
            ("certificate", certificate_value(self.certificate.as_ref())),
            (
                "grant",
                self.grant
                    .as_ref()
                    .map(|grant| CborValue::Bytes(grant.encode())),
            ),
        ])
    }

    fn read(fields: &mut Fields) -> Result<Self, RecordError> {
        let records = byte_strings(fields, "records")?;
        let signer_records = byte_strings(fields, "signer-records")?;
        let size: usize = records.iter().chain(&signer_records).map(Vec::len).sum();
        if size > MAX_MESSAGE_BYTES || records.len() + signer_records.len() > MAX_MESSAGE_RECORDS {
            let why = "it brings more records than a message may";
            return Err(RecordError::Malformed(why.to_owned()));
        }
        Ok(Message {
            held: Held {
                records: record_hashes(fields, "held")?,
                signer_records: record_hashes(fields, "held-signed")?
                    .into_iter()
                    .map(|hash| hash.0)
                    .collect(),
            },
            records,
            signer_records,
            certificate: read_certificate(fields)?,
            grant: fields
                .has("grant")
                .then(|| Credential::decode(&fields.bytes("grant")?))
                .transpose()?,
        })
    }
}

fn byte_strings(fields: &mut Fields, key: &str) -> Result<Vec<Vec<u8>>, RecordError> {
    fields
        .array(key)?
        .into_iter()
        .map(|value| match value {
            CborValue::Bytes(bytes) => Ok(bytes),
            _ => Err(RecordError::Malformed(format!(
                "{key} holds something else than byte strings"
            ))),
        })
        .collect()
}

fn certificate_value(certificate: Option<&CoseSign1>) -> Option<CborValue> {
    certificate.map(|certificate| CborValue::Bytes(certificate.encode_to_vec()))
}

fn read_certificate(fields: &mut Fields) -> Result<Option<CoseSign1>, RecordError> {
    if !fields.has("certificate") {
        return Ok(None);
    }
    CoseSign1::decode_bytes(&fields.bytes("certificate")?)
        .map(Some)
        .map_err(|error| RecordError::Malformed(format!("certificate: {error}")))
}

/// What one device asks of another.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ask {
    Exchange(Message),
    /// To sign a statement. The record carries the asker's own signature.
    State {
        statement: SignerRecord,
        certificate: Option<CoseSign1>,
    },
}

impl Ask {
    fn to_command(&self, group: GroupId) -> ManageCommand {
        let params = match self {
            Ask::Exchange(message) => message.to_params(Some(EXCHANGE), Some(group)),
            Ask::State {
                statement,
                certificate,
            } => params([
                ("verb", Some(CborValue::Text(STATE.to_owned()))),
                ("group", Some(bytes(&group.0))),
                ("statement", Some(CborValue::Bytes(statement.encode()))),
                ("certificate", certificate_value(certificate.as_ref())),
            ]),
        };
        ManageCommand {
            verb: CapabilityVerb(GROUP_RECORDS_VERB.to_owned()),
            params: ManageParams::Json(params),
        }
    }

    fn from_command(command: &ManageCommand) -> Result<(GroupId, Self), RecordError> {
        let ManageParams::Json(params) = &command.params else {
            return Err(RecordError::Malformed("it is another command".to_owned()));
        };
        let mut fields = fields(params)?;
        let verb = fields.text("verb")?;
        let group = GroupId(fields.hash("group")?);
        let ask = match verb.as_str() {
            EXCHANGE => Ask::Exchange(Message::read(&mut fields)?),
            STATE => Ask::State {
                statement: SignerRecord::decode(&fields.bytes("statement")?)?,
                certificate: read_certificate(&mut fields)?,
            },
            _ => return Err(RecordError::Malformed("it is another command".to_owned())),
        };
        fields.finish()?;
        Ok((group, ask))
    }
}

fn scope(group: GroupId) -> CapabilityScope {
    CapabilityScope {
        kind: "group".to_owned(),
        path: Some(group.to_string()),
    }
}

/// What a [`GroupGrant`](crate::GroupGrant) of `group` grants to those who may be shown its records and are not in it. A group needs it to know whom another one it deals with has removed.
#[must_use]
pub fn records_right(group: GroupId) -> Right {
    Right {
        capability: CapabilityVerb(GROUP_RECORDS_VERB.to_owned()),
        scope: scope(group),
    }
}

/// One group's records as this device passes them to others and takes them from others.
///
/// A device that takes a record tells its peers at once, and they theirs, so a removal reaches every device that is connected to another. An application runs [`Exchange::keep_up`] for each peer it is connected to, and answers with an [`ExchangeHandler`].
///
/// It takes records from anyone, for they prove themselves. It shows the group's records only to devices of those the group names: its members, its admins and its signers, and to those the group has granted [`records_right`].
pub struct Exchange {
    freshness: Arc<Freshness>,
    revocations: Arc<dyn RevocationCheck>,
    signer: Option<Signer>,
    certificate: Mutex<Option<CoseSign1>>,
    grant: Mutex<Option<Credential>>,
    federation: Option<Arc<Federation>>,
    /// The changes that the store counted when the signer last did all that was asked of it.
    attended: Mutex<Option<u64>>,
    /// What peers showed that let them see the records, for the next exchange to begin with. Only devices that the records let in are here.
    shown: Mutex<BTreeMap<DeviceId, Shown>>,
}

/// What a peer shows to be let see the records.
#[derive(Debug, Clone, Default)]
struct Shown {
    certificate: Option<CoseSign1>,
    grant: Option<Credential>,
}

impl Exchange {
    /// The exchange of the group that `freshness` keeps. `revocations` ends device certificates. `signer` is this device's when it is one: it then acknowledges removals as it learns of them, stops for a change of the signers and signs others' statements.
    #[must_use]
    pub fn new(
        freshness: Arc<Freshness>,
        revocations: Arc<dyn RevocationCheck>,
        signer: Option<Signer>,
    ) -> Self {
        Exchange {
            freshness,
            revocations,
            signer,
            certificate: Mutex::new(None),
            grant: Mutex::new(None),
            federation: None,
            attended: Mutex::new(None),
            shown: Mutex::new(BTreeMap::new()),
        }
    }

    /// Also shows the records to whoever bears a grant of [`records_right`] that this group made. `federation` keeps this group and those that its grants name.
    #[must_use]
    pub fn across(self, federation: Arc<Federation>) -> Self {
        Exchange {
            federation: Some(federation),
            ..self
        }
    }

    /// Shows `grant` to peers from now on, by which this device may see the records of a group it is not in. Set it again whenever it is renewed.
    pub async fn show_grant(&self, grant: Credential) {
        *self.grant.lock().await = Some(grant);
    }

    /// Shows `certificate` to peers from now on, so that they see whose device this is. A device that connects with the very key the group names needs none. Set it again whenever it is renewed.
    pub async fn show_certificate(&self, certificate: CoseSign1) {
        *self.certificate.lock().await = Some(certificate);
    }

    fn store(&self) -> &Arc<GroupStore> {
        self.freshness.store()
    }

    /// Whether the group's records may be shown to `device`, by the records held here. That does not depend on a current statement: a device without one has to be able to get it.
    async fn may_show(&self, device: DeviceId, shows: &Shown) -> bool {
        // A device is its own key's, and its member's by the certificate.
        let mut whose = vec![device];
        if let Some(certificate) = &shows.certificate {
            let certified = verify_device_certificate(
                self.store().verifier(),
                self.freshness.clock(),
                &*self.revocations,
                certificate,
                device,
            )
            .await;
            whose.extend(certified.ok().map(|certified| certified.member));
        }
        let (_, named) = self.freshness.named().await;
        if whose.iter().any(|one| named.contains(one)) {
            return true;
        }
        let (Some(federation), Some(grant)) = (&self.federation, &shows.grant) else {
            return false;
        };
        let group = self.store().id();
        for bearer in whose {
            if federation
                .shows_records(grant, bearer, group, &records_right(group))
                .await
            {
                return true;
            }
        }
        false
    }

    /// Takes what a peer sent and does what it asks of this device's signer.
    async fn take(&self, message: &Message) -> Result<Taken, StoreError> {
        let (mut gained, mut records) = (false, Vec::new());
        let new = |accepted: &Accepted| *accepted != Accepted::Known;
        let outcomes = self.store().accept_all(&message.records).await?;
        for (encoded, outcome) in message.records.iter().zip(outcomes) {
            if let Ok(accepted) = outcome {
                gained |= new(&accepted);
                records.push(Record::decode(encoded)?.hash());
            }
        }
        for record in &message.signer_records {
            match self.freshness.accept(record).await {
                Ok(accepted) => gained |= new(&accepted),
                Err(FreshnessError::Store(error)) => return Err(error),
                // Whatever does not hold here changes nothing. What named a record that is not held comes again once it is.
                Err(FreshnessError::Record(_) | FreshnessError::Refused(_)) => {}
            }
        }
        self.attend().await?;
        Ok(Taken { gained, records })
    }

    /// Has this device's signer do what the records ask of it, unless they are the same as when it last did.
    async fn attend(&self) -> Result<(), StoreError> {
        let Some(signer) = &self.signer else {
            return Ok(());
        };
        let mut attended = self.attended.lock().await;
        // Read first, so that what comes meanwhile, its own records too, has it look again.
        let changes = *self.store().changes().borrow();
        if *attended == Some(changes) {
            return Ok(());
        }
        match signer.attend().await {
            Err(SignerError::Store(error)) => return Err(error),
            // Any other error says that it lacks a record it has to start from, and that is a change once it comes.
            Ok(()) | Err(_) => *attended = Some(changes),
        }
        Ok(())
    }

    /// What this device shows to a peer that may not see the records: whose device this is, and which records the peer itself sent in this exchange, for it to go on from there.
    async fn introduction(&self, progress: &Progress) -> Message {
        Message {
            held: Held {
                records: progress.received.clone(),
                ..Held::default()
            },
            certificate: self.certificate.lock().await.clone(),
            grant: self.grant.lock().await.clone(),
            ..Message::default()
        }
    }

    /// What this device holds, and what of that a peer that holds `theirs` lacks, except what was sent already. For a peer that may see the records.
    async fn message(&self, theirs: Option<&Held>, progress: &Progress) -> Message {
        let (group, _) = self.freshness.view().await;
        let done_with = self.freshness.done_with().await;
        let vouched: Vec<(CopyHash, Vec<u8>)> = self
            .freshness
            .signer_records()
            .await
            .iter()
            .map(SignerRecord::encode)
            .map(|encoded| (copy_hash(&encoded), encoded))
            .collect();
        let mut message = Message {
            held: Held {
                records: &group.landmarks(&done_with) | &progress.received,
                signer_records: vouched.iter().map(|(hash, _)| *hash).collect(),
            },
            ..self.introduction(progress).await
        };
        let Some(theirs) = theirs else {
            return message;
        };
        let (records, mut size) = lacking(&group, &done_with, &theirs.records, &progress.sent);
        message.records = records;
        // They name records, so none comes before the last of those, and one of these is left for the next message once the size is reached.
        for (hash, encoded) in vouched {
            if size >= MESSAGE_BYTES {
                break;
            }
            if !theirs.signer_records.contains(&hash) && !progress.sent.contains(&hash) {
                size += encoded.len();
                message.signer_records.push(encoded);
            }
        }
        message
    }

    async fn ask(&self, via: &Via<'_>, ask: &Ask) -> Result<ManageOk, ExchangeError> {
        let group = self.store().id();
        let (command, scope, timeout) = (ask.to_command(group), scope(group), Some(ANSWER_TIMEOUT));
        let outcome = match via.through_relay_to {
            None => {
                via.session
                    .send_manage_request(command, scope, None, timeout)
                    .await
            }
            Some(device) => {
                via.session
                    .send_manage_request_via(device, command, scope, None, timeout)
                    .await
            }
        };
        match outcome {
            Err(error) => Err(ExchangeError::NoAnswer(error.to_string())),
            Ok(ManageOutcome::Error(error)) if error.code == "timeout" => {
                Err(ExchangeError::NoAnswer("no answer in time".to_owned()))
            }
            Ok(ManageOutcome::Error(error)) => Err(ExchangeError::Refused(error.code)),
            Ok(ManageOutcome::Ok(ok)) => Ok(ok),
        }
    }

    /// Exchanges with `peer`, the device that the connection of `via` authenticated, until neither has anything the other lacks. Afterwards both hold the same records, and a removal is complete here if the peer knows it to be.
    ///
    /// A peer that this device may not show the group to is only listened to. One that shows by a certificate or a grant that it may is not known to until it has answered, so the first exchange with it can bring records that are held already.
    ///
    /// # Errors
    ///
    /// [`ExchangeError`].
    pub async fn exchange(&self, peer: DeviceId, via: &Via<'_>) -> Result<(), ExchangeError> {
        let mut progress = Progress::default();
        let known = self.shown.lock().await.get(&peer).cloned();
        let mut message = if self.may_show(peer, &known.unwrap_or_default()).await {
            self.message(None, &progress).await
        } else {
            self.introduction(&progress).await
        };
        loop {
            let ok = self.ask(via, &Ask::Exchange(message)).await?;
            let answer = fields(&ok.extra)
                .and_then(|mut fields| Message::read(&mut fields))
                .map_err(|error| ExchangeError::BadAnswer(error.to_string()))?;
            let taken = self.take(&answer).await?;
            let before = progress.received.len();
            progress.received.extend(taken.records);
            let further = progress.received.len() > before;
            let shows = Shown {
                certificate: answer.certificate,
                grant: answer.grant,
            };
            message = if self.may_show(peer, &shows).await {
                self.shown.lock().await.insert(peer, shows);
                self.message(Some(&answer.held), &progress).await
            } else {
                self.shown.lock().await.remove(&peer);
                self.introduction(&progress).await
            };
            if !taken.gained
                && !further
                && message.records.is_empty()
                && message.signer_records.is_empty()
            {
                return Ok(());
            }
            // Each is sent once, so a peer that never takes one does not keep this going.
            progress.sent.extend(
                message
                    .records
                    .iter()
                    .chain(&message.signer_records)
                    .map(|encoded| copy_hash(encoded)),
            );
        }
    }

    /// Exchanges with `peer` now and whenever this device holds something new, until that fails, and returns why. Run it for as long as the connection lasts, and again on the next one. It does not notice by itself that a connection has ended.
    pub async fn keep_up(&self, peer: DeviceId, via: &Via<'_>) -> ExchangeError {
        let mut changes = self.store().changes();
        loop {
            changes.borrow_and_update();
            if let Err(error) = self.exchange(peer, via).await {
                return error;
            }
            if changes.changed().await.is_err() {
                unreachable!("this holds the store that sends them");
            }
        }
    }

    /// Makes a statement that the records held here are the last, has it signed by the signers among `peers`, asked in turn until enough have, and accepts it. A device that runs [`Exchange::keep_up`] then passes it on. Any signer can do this, well before the last statement ends.
    ///
    /// # Errors
    ///
    /// [`ExchangeError::Statement`] when too few signed.
    pub async fn state(&self, peers: &[(DeviceId, Via<'_>)]) -> Result<(), ExchangeError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or(ExchangeError::Signer(SignerError::NotInOffice))?;
        for (peer, via) in peers {
            // A signer signs what it holds, and whoever cannot be reached now signs nothing below.
            if let Err(ExchangeError::Store(error)) = self.exchange(*peer, via).await {
                return Err(error.into());
            }
        }
        let claims = signer.propose().await?;
        let mut statement = signer.sign(&claims).await?;
        let mut peers = peers.iter();
        loop {
            let refusal = match self.freshness.accept(&statement.encode()).await {
                Ok(_) => return Ok(()),
                Err(FreshnessError::Refused(refusal)) => refusal,
                Err(FreshnessError::Store(error)) => return Err(error.into()),
                Err(FreshnessError::Record(error)) => return Err(StoreError::from(error).into()),
            };
            let Some((_, via)) = peers.next() else {
                return Err(ExchangeError::Statement(refusal));
            };
            if let Some(signed) = self.signed_by(via, &statement).await {
                statement.merge(&signed);
            }
        }
    }

    /// The signatures of signers in office that the peer adds to `statement`, or `None` when it gives none.
    async fn signed_by(&self, via: &Via<'_>, statement: &SignerRecord) -> Option<SignerRecord> {
        let certificate = self.certificate.lock().await.clone();
        let ask = Ask::State {
            statement: statement.clone(),
            certificate,
        };
        let ok = self.ask(via, &ask).await.ok()?;
        let encoded = fields(&ok.extra).and_then(|mut fields| Ok(fields.bytes("statement")?));
        let signed = SignerRecord::decode(&encoded.ok()?).ok()?;
        let (_, service) = self.freshness.view().await;
        // One that does not verify would take the place of the signer's own.
        let verifier = self.store().verifier();
        Some(signed.verified(verifier, &service.current.signers).await)
    }

    /// Answers `device`, which its connection authenticated.
    async fn answer(&self, device: DeviceId, ask: &Ask) -> Result<ManageOk, Refused> {
        match ask {
            Ask::Exchange(message) => {
                // First, because what it brings can be its own admission.
                self.take(message).await?;
                let shows = Shown {
                    certificate: message.certificate.clone(),
                    grant: message.grant.clone(),
                };
                let progress = Progress::default();
                let answer = if self.may_show(device, &shows).await {
                    self.message(Some(&message.held), &progress).await
                } else {
                    // It learns whose device this is, to bring what shows that it may see more.
                    self.introduction(&progress).await
                };
                Ok(ManageOk {
                    extra: answer.to_params(None, None),
                })
            }
            Ask::State {
                statement,
                certificate,
            } => {
                let refused = |why: String| Refused {
                    code: NOT_SIGNED,
                    why: Some(why),
                };
                let SignerClaims::Statement(claims) = statement.claims() else {
                    return Err(refused("it is no statement".to_owned()));
                };
                // Whoever is only granted sight of the records has no part in stating them.
                let shows = Shown {
                    certificate: certificate.clone(),
                    grant: None,
                };
                if !self.may_show(device, &shows).await {
                    return Err(refused("the group does not name the device".to_owned()));
                }
                let Some(signer) = &self.signer else {
                    return Err(refused(SignerError::NotInOffice.to_string()));
                };
                match signer.sign(claims).await {
                    Ok(signed) => Ok(ManageOk {
                        extra: params([("statement", Some(CborValue::Bytes(signed.encode())))]),
                    }),
                    Err(SignerError::Store(error)) => Err(error.into()),
                    Err(error) => Err(refused(error.to_string())),
                }
            }
        }
    }
}

/// The encoded records of `group`, but for `done_with`, that a device lacks whose last ones are `theirs`, in the order to take them and as many as one message holds, and their size.
fn lacking(
    group: &Group,
    done_with: &BTreeSet<RecordHash>,
    theirs: &BTreeSet<RecordHash>,
    sent: &BTreeSet<CopyHash>,
) -> (Vec<Vec<u8>>, usize) {
    let known = group.before(theirs);
    let (mut records, mut size) = (Vec::new(), 0);
    for record in group.records() {
        if known.contains(&record.hash()) || done_with.contains(&record.hash()) {
            continue;
        }
        let encoded = record.encode();
        if sent.contains(&copy_hash(&encoded)) {
            continue;
        }
        if size >= MESSAGE_BYTES {
            break;
        }
        size += encoded.len();
        records.push(encoded);
    }
    (records, size)
}

struct Refused {
    code: &'static str,
    why: Option<String>,
}

impl From<StoreError> for Refused {
    fn from(_: StoreError) -> Self {
        Refused {
            code: FAILED,
            why: None,
        }
    }
}

/// Answers a session's requests for the records of groups. Register it under [`GROUP_RECORDS_VERB`].
pub struct ExchangeHandler {
    /// One for each group this device keeps.
    pub groups: Vec<Arc<Exchange>>,
    /// The device a direct connection authenticated, or `None` on a session with a relay, whose own requests are then refused.
    pub peer: Option<DeviceId>,
}

#[async_trait::async_trait]
impl ManageRequestHandler for ExchangeHandler {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let malformed = |why: String| Refused {
            code: MALFORMED,
            why: Some(why),
        };
        // A relayed request names the device its secure channel authenticated.
        let device = request.from_device.or(self.peer);
        let answer = match (device, Ask::from_command(&request.command)) {
            (None, _) => Err(malformed("it names no device".to_owned())),
            (_, Err(error)) => Err(malformed(error.to_string())),
            (Some(device), Ok((id, ask))) => {
                match self.groups.iter().find(|group| group.store().id() == id) {
                    Some(group) => group.answer(device, &ask).await,
                    None => Err(Refused {
                        code: UNKNOWN_GROUP,
                        why: None,
                    }),
                }
            }
        };
        match answer {
            Ok(ok) => ManageOutcome::Ok(ok),
            Err(refused) => ManageOutcome::Error(ManageError {
                code: refused.code.to_owned(),
                message: refused.why,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Admin, AdminClaims, Terms};
    use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
    use wire_mesh_kernel::domain::{bytes_from_hex, RevocationView};
    use wire_mesh_kernel::ports::{CoreError, Identity, KeyValueStorage};
    use wire_mesh_kernel::wire::{decode_frame, Frame};

    /// A group whose one admin is its one signer as well.
    async fn founded() -> (Arc<NodeIdentity>, Record) {
        let key = Arc::new(NodeIdentity::generate_ed25519());
        let terms = Terms::new([key.identity_key().clone()], 1, [*key.device_id()]);
        let founding = Record::sign(&*key, AdminClaims::founding([5; 16], terms).into())
            .await
            .expect("sign");
        (key, founding)
    }

    /// Storage that notes which keys are read.
    #[derive(Default)]
    struct Watched {
        storage: MemoryStorage,
        read: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl KeyValueStorage for Watched {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
            self.read.lock().expect("lock").push(key.to_owned());
            self.storage.get(key).await
        }

        async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
            self.storage.set(key, value).await
        }

        async fn delete(&self, key: &str) -> Result<(), CoreError> {
            self.storage.delete(key).await
        }

        async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
            self.storage.keys(prefix).await
        }
    }

    #[tokio::test]
    async fn a_message_that_brings_nothing_asks_nothing_of_the_signer() {
        let (key, founding) = founded().await;
        let storage = Arc::new(Watched::default());
        let store = GroupStore::found(
            Arc::clone(&storage) as _,
            Arc::clone(&key) as _,
            founding.group(),
            founding.clone(),
        )
        .await
        .expect("store");
        let store = Arc::new(store);
        let freshness = Freshness::open(Arc::clone(&store), Arc::new(SystemClock)).await;
        let freshness = Arc::new(freshness.expect("open"));
        let day = Duration::from_secs(24 * 60 * 60);
        let signer = Signer::new(Arc::clone(&key) as _, Arc::clone(&freshness), day);
        let revocations = Arc::new(RevocationView::new());
        let exchange = Exchange::new(freshness, revocations, Some(signer));
        let read = |storage: &Watched| std::mem::take(&mut *storage.read.lock().expect("lock"));
        for _ in 0..2 {
            exchange.take(&Message::default()).await.expect("taken");
        }
        read(&storage);
        exchange.take(&Message::default()).await.expect("taken");
        // Only whether a step was left unfinished, which every message looks at.
        assert_eq!(
            read(&storage),
            [format!("groups/{}/unfinished", store.id())]
        );
        // A removal made on this device came in no message, and the signer acknowledges it with the next.
        let admin = Admin::new(Arc::clone(&key) as _, Arc::clone(&store));
        let removal = admin.remove(DeviceId([1; 32])).await.expect("remove");
        exchange.take(&Message::default()).await.expect("taken");
        assert_eq!(
            exchange.freshness.completion(&removal.hash()).await,
            Some(crate::Completion::Complete)
        );
    }

    async fn keeping(key: &Arc<NodeIdentity>, founding: &Record) -> Exchange {
        let verifier: Arc<dyn Identity> = Arc::clone(key) as _;
        let store = GroupStore::found(
            Arc::new(MemoryStorage::new()),
            verifier,
            founding.group(),
            founding.clone(),
        )
        .await
        .expect("store");
        let freshness = Freshness::open(Arc::new(store), Arc::new(SystemClock))
            .await
            .expect("open");
        Exchange::new(Arc::new(freshness), Arc::new(RevocationView::new()), None)
    }

    #[tokio::test]
    async fn a_device_is_not_sent_what_both_have() {
        let (key, founding) = founded().await;
        let (ahead, behind) = (
            keeping(&key, &founding).await,
            keeping(&key, &founding).await,
        );
        let admin = Admin::new(Arc::clone(&key) as _, Arc::clone(ahead.store()));
        let mut log = Vec::new();
        for n in 0..20 {
            let entry = admin
                .admit(DeviceId([n; 32]), &BTreeSet::new())
                .await
                .expect("admit");
            log.push(entry.encode());
        }
        let shared = 16;
        behind
            .store()
            .accept_all(&log[..shared])
            .await
            .expect("taken");
        let start = Progress::default();
        let (theirs, own) = (
            behind.message(None, &start).await.held,
            ahead.message(None, &start).await.held,
        );
        // One that lacks the last is sent those and nothing else.
        let message = ahead.message(Some(&theirs), &start).await;
        assert_eq!(message.records, log[shared..]);
        // One that is ahead by four names the third and the seventh back, so it gets four it has and not the log.
        let message = behind.message(Some(&own), &start).await;
        assert_eq!(message.records, log[13..shared]);
    }

    #[tokio::test]
    async fn an_acknowledgement_that_a_later_one_covers_is_offered_no_more() {
        let (key, founding) = founded().await;
        let desk = keeping(&key, &founding).await;
        let admin = Admin::new(Arc::clone(&key) as _, Arc::clone(desk.store()));
        let signer = Signer::new(
            Arc::clone(&key) as _,
            Arc::clone(&desk.freshness),
            ANSWER_TIMEOUT,
        );
        for n in 0..3 {
            admin.remove(DeviceId([n; 32])).await.expect("remove");
            signer.attend().await.expect("acknowledge");
            let held = desk.message(None, &Progress::default()).await.held;
            assert_eq!(held.signer_records.len(), 1);
        }
        assert!(desk.freshness.incomplete_removals().await.is_empty());
    }

    #[test]
    fn the_commands_are_the_ones_the_vectors_hold() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../conformance/frames.v1.json"))
                .expect("json");
        for name in [
            "manage_request_v1_group_exchange",
            "manage_request_v1_group_exchange_by_a_grant",
            "manage_request_v1_group_state",
        ] {
            let wire = vectors["vectors"]
                .as_array()
                .expect("vectors")
                .iter()
                .find(|vector| vector["name"] == name)
                .and_then(|vector| vector["wire_hex"].as_str())
                .and_then(bytes_from_hex)
                .expect("the vector");
            let Frame::ManageRequest(request) = decode_frame(&wire).expect("frame") else {
                panic!("not a manage-request");
            };
            let (group, ask) = Ask::from_command(&request.command).expect(name);
            assert_eq!(matches!(ask, Ask::State { .. }), name.ends_with("state"));
            let shows_a_grant = matches!(&ask, Ask::Exchange(message) if message.grant.is_some());
            assert_eq!(shows_a_grant, name.ends_with("grant"));
            assert_eq!(ask.to_command(group), request.command);
            assert_eq!(request.scope, scope(group));
        }
    }
}
