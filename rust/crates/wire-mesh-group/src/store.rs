//! A group kept in storage.

use std::collections::BTreeSet;
use std::sync::Arc;

use tokio::sync::{watch, Mutex, MutexGuard};
use wire_mesh_kernel::domain::{device_id_from_hex, device_id_to_hex};
use wire_mesh_kernel::ports::{CoreError, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{decode_exact, to_vec};

use crate::group::{Accepted, Group, Refusal};
use crate::record::{Claims, GroupId, Record, RecordError, RecordHash};

/// Why a kept group could not do as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The bytes are not a record.
    Record(RecordError),
    /// The record is not one to take.
    Refused(Refusal),
    /// Storage failed.
    Core(CoreError),
    /// What storage holds is not a group that was kept there.
    Corrupt(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Record(error) => write!(f, "{error}"),
            StoreError::Refused(refusal) => write!(f, "{refusal}"),
            StoreError::Core(error) => write!(f, "{error}"),
            StoreError::Corrupt(why) => write!(f, "the stored group cannot be read: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<RecordError> for StoreError {
    fn from(error: RecordError) -> Self {
        StoreError::Record(error)
    }
}

impl From<Refusal> for StoreError {
    fn from(refusal: Refusal) -> Self {
        StoreError::Refused(refusal)
    }
}

impl From<CoreError> for StoreError {
    fn from(error: CoreError) -> Self {
        StoreError::Core(error)
    }
}

/// One group's records, kept in storage. One store at a time may use a group's part of it.
pub struct GroupStore {
    storage: Arc<dyn KeyValueStorage>,
    verifier: Arc<dyn Identity>,
    id: GroupId,
    group: Mutex<Group>,
    /// Held while an admin of this device decides what to sign and until that is kept.
    signing: Mutex<()>,
    /// Counts what was newly kept, by the group or by its signers' part.
    changes: watch::Sender<u64>,
}

fn records_prefix(id: &GroupId) -> String {
    format!("groups/{id}/record/")
}

fn record_key(id: &GroupId, hash: &RecordHash) -> String {
    format!("{}{hash}", records_prefix(id))
}

fn kept_key(id: &GroupId) -> String {
    format!("groups/{id}/kept-in-conflict")
}

fn settled_key(id: &GroupId) -> String {
    format!("groups/{id}/settled")
}

fn unfinished_key(id: &GroupId) -> String {
    format!("groups/{id}/unfinished")
}

fn signed_key(id: &GroupId, admin: &DeviceId, number: u64) -> String {
    format!("groups/{id}/signed/{}/{number}", device_id_to_hex(admin))
}

/// The encoded records of a step that storage did not finish.
async fn unfinished(
    storage: &dyn KeyValueStorage,
    id: &GroupId,
) -> Result<Vec<Vec<u8>>, StoreError> {
    let key = unfinished_key(id);
    let Some(step) = storage.get(&key).await? else {
        return Ok(Vec::new());
    };
    let Ok(CborValue::Array(records)) = decode_exact(&step) else {
        return Err(StoreError::Corrupt(format!("{key} is not a list")));
    };
    records
        .into_iter()
        .map(|record| match record {
            CborValue::Bytes(bytes) => Ok(bytes),
            _ => Err(StoreError::Corrupt(format!(
                "{key} holds something else than records"
            ))),
        })
        .collect()
}

impl GroupStore {
    /// Starts keeping the group `id`, which `founding` founds. `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`StoreError`], as when `founding` is another group's.
    pub async fn found(
        storage: Arc<dyn KeyValueStorage>,
        verifier: Arc<dyn Identity>,
        id: GroupId,
        founding: Record,
    ) -> Result<Self, StoreError> {
        if let Some(store) = Self::open(Arc::clone(&storage), Arc::clone(&verifier), id).await? {
            return Ok(store);
        }
        let group = Group::found(&*verifier, id, founding).await?;
        let store = Self::new(storage, verifier, group);
        let founding = store.group().await.records()[0].clone();
        store.keep(&founding).await?;
        Ok(store)
    }

    /// The group `id` as it was kept, or `None` when it never was.
    ///
    /// # Errors
    ///
    /// [`StoreError`], as when a stored record is damaged.
    pub async fn open(
        storage: Arc<dyn KeyValueStorage>,
        verifier: Arc<dyn Identity>,
        id: GroupId,
    ) -> Result<Option<Self>, StoreError> {
        let corrupt = |why: String| StoreError::Corrupt(why);
        let mut stored = Vec::new();
        for key in storage.keys(&records_prefix(&id)).await? {
            let Some(bytes) = storage.get(&key).await? else {
                return Err(corrupt(format!("{key} is gone")));
            };
            stored.push((key, bytes));
        }
        // Taking one twice does nothing, and an interrupted step has some of its records above.
        for bytes in unfinished(&*storage, &id).await? {
            stored.push((unfinished_key(&id), bytes));
        }
        let mut chain = Vec::new();
        let mut entries = Vec::new();
        for (key, bytes) in stored {
            let record =
                Record::decode(&bytes).map_err(|error| corrupt(format!("{key}: {error}")))?;
            match record.claims() {
                Claims::Admin(claims) => chain.push((claims.number(), record)),
                Claims::Entry(claims) => entries.push((claims.number, record)),
            }
        }
        chain.sort_by_key(|(number, _)| *number);
        entries.sort_by_key(|(number, _)| *number);
        let mut records = chain.into_iter().chain(entries).map(|(_, record)| record);
        let Some(founding) = records.next() else {
            return Ok(None);
        };
        let damaged = |refusal: Refusal| corrupt(refusal.to_string());
        let mut group = Group::found(&*verifier, id, founding)
            .await
            .map_err(damaged)?;
        for record in records {
            group.insert(&*verifier, record).await.map_err(damaged)?;
        }
        if let Some(settled) = storage.get(&settled_key(&id)).await? {
            let settled = settled
                .try_into()
                .map(RecordHash)
                .map_err(|_| corrupt("what is settled is not a hash".to_owned()))?;
            if group.record(&settled).is_none() {
                return Err(corrupt("the settled record is gone".to_owned()));
            }
            // A crash can leave some of the rivals in storage.
            for gone in group.settle(settled).into_iter().flatten() {
                storage.delete(&record_key(&id, &gone)).await?;
            }
        }
        if group.conflict().is_some() {
            let kept = storage
                .get(&kept_key(&id))
                .await?
                .and_then(|text| {
                    std::str::from_utf8(&text)
                        .ok()?
                        .lines()
                        .map(device_id_from_hex)
                        .collect::<Option<BTreeSet<_>>>()
                })
                .ok_or_else(|| corrupt("it has a conflict and no list of members".to_owned()))?;
            group.restore_kept(kept);
        }
        Ok(Some(Self::new(storage, verifier, group)))
    }

    fn new(storage: Arc<dyn KeyValueStorage>, verifier: Arc<dyn Identity>, group: Group) -> Self {
        GroupStore {
            storage,
            verifier,
            id: group.id(),
            group: Mutex::new(group),
            signing: Mutex::new(()),
            changes: watch::Sender::new(0),
        }
    }

    async fn keep(&self, record: &Record) -> Result<(), CoreError> {
        let key = record_key(&self.id, &record.hash());
        self.storage.set(&key, record.encode()).await
    }

    /// Notes that a stop of `signers` names `missing`, and has peers asked again if that is news.
    pub(crate) async fn await_entries(
        &self,
        signers: impl Iterator<Item = DeviceId>,
        missing: &BTreeSet<RecordHash>,
    ) {
        if self.group.lock().await.await_entries(signers, missing) {
            self.changed();
        }
    }

    pub(crate) async fn await_nothing(&self) {
        self.group.lock().await.await_nothing();
    }

    /// Settles `record` as [`Group::settle`] does, and has stored that when it returns. Says whether it changed anything.
    pub(crate) async fn settle(&self, record: RecordHash) -> Result<bool, StoreError> {
        let mut held = self.group.lock().await;
        let mut group = held.clone();
        let Some(gone) = group.settle(record) else {
            return Ok(false);
        };
        // Before the rivals go, because opening the group then finishes the step.
        self.storage
            .set(&settled_key(&self.id), record.0.to_vec())
            .await?;
        for gone in gone {
            self.storage.delete(&record_key(&self.id, &gone)).await?;
        }
        *held = group;
        self.changed();
        Ok(true)
    }

    /// The group as it stands.
    pub async fn group(&self) -> Group {
        self.group.lock().await.clone()
    }

    /// Takes an encoded record if it proves itself, whoever passed it on, and has stored it when it returns.
    ///
    /// A host that has several to take uses [`GroupStore::accept_all`].
    ///
    /// # Errors
    ///
    /// [`StoreError`], which leaves the group as it was.
    pub async fn accept(&self, encoded: &[u8]) -> Result<Accepted, StoreError> {
        let outcome = self.accept_all(&[encoded]).await?.pop();
        outcome.unwrap_or_else(|| unreachable!("each record has an outcome"))
    }

    /// Takes encoded records as one step, and gives the outcome of each. A record that is refused changes nothing and does not stop the others, which are taken in the order given.
    ///
    /// Nobody sees the group with only some of them, now or after a crash. That matters when a record voids a removal that another entry makes again: between the two the one removed would be a member.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when storage fails, which leaves [`GroupStore::group`] as it was. What was stored by then is taken when the group is opened again.
    pub async fn accept_all(
        &self,
        encoded: &[impl AsRef<[u8]>],
    ) -> Result<Vec<Result<Accepted, StoreError>>, StoreError> {
        let mut held = self.group.lock().await;
        let mut group = held.clone();
        let mut changed = BTreeSet::new();
        let mut outcomes = Vec::new();
        for encoded in encoded {
            let outcome = match Record::decode(encoded.as_ref()) {
                Ok(record) => {
                    let hash = record.hash();
                    let outcome = group.accept(&*self.verifier, record).await;
                    if matches!(outcome, Ok(Accepted::New | Accepted::MoreSignatures)) {
                        changed.insert(hash);
                    }
                    outcome.map_err(StoreError::Refused)
                }
                Err(error) => Err(StoreError::Record(error)),
            };
            outcomes.push(outcome);
        }
        let changed: Vec<&Record> = changed
            .iter()
            .filter_map(|hash| group.record(hash))
            .collect();
        // Before the records, because a stored conflict with no list of members could not be opened.
        if let (Some(kept), false) = (group.kept(), changed.is_empty()) {
            let list: Vec<String> = kept.iter().map(device_id_to_hex).collect();
            self.storage
                .set(&kept_key(&self.id), list.join("\n").into_bytes())
                .await?;
        }
        // Storage writes one key at a time, so several records are first written under one, from which an interrupted step is finished: by opening the group, or by the next step, which takes them over.
        let mut step = unfinished(&*self.storage, &self.id).await?;
        step.extend(changed.iter().map(|record| record.encode()));
        if step.len() > 1 {
            let list = step.iter().cloned().map(CborValue::Bytes).collect();
            self.storage
                .set(&unfinished_key(&self.id), to_vec(&CborValue::Array(list)))
                .await?;
        }
        for encoded in &step {
            self.keep(&Record::decode(encoded)?).await?;
        }
        if step.len() > 1 {
            self.storage.delete(&unfinished_key(&self.id)).await?;
        }
        let any = !changed.is_empty();
        *held = group;
        if any {
            self.changed();
        }
        Ok(outcomes)
    }

    /// Tells whoever waits whenever something new is kept: a record of the group, or something its freshness signers signed.
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(crate) fn changed(&self) {
        self.changes.send_modify(|count| *count += 1);
    }

    /// The group whose records these are.
    #[must_use]
    pub fn id(&self) -> GroupId {
        self.id
    }

    pub(crate) fn storage(&self) -> &dyn KeyValueStorage {
        &*self.storage
    }

    pub(crate) fn verifier(&self) -> &dyn Identity {
        &*self.verifier
    }

    pub(crate) async fn sign_one_at_a_time(&self) -> MutexGuard<'_, ()> {
        self.signing.lock().await
    }

    /// The record of the admin chain that `admin` signed at `number` on this device.
    pub(crate) async fn signed(
        &self,
        admin: &DeviceId,
        number: u64,
    ) -> Result<Option<RecordHash>, StoreError> {
        let key = signed_key(&self.id, admin, number);
        self.storage
            .get(&key)
            .await?
            .map(|bytes| {
                bytes
                    .try_into()
                    .map(RecordHash)
                    .map_err(|_| StoreError::Corrupt(format!("{key} is not a hash")))
            })
            .transpose()
    }

    pub(crate) async fn remember_signing(
        &self,
        admin: &DeviceId,
        number: u64,
        hash: &RecordHash,
    ) -> Result<(), CoreError> {
        self.storage
            .set(&signed_key(&self.id, admin, number), hash.0.to_vec())
            .await
    }
}
