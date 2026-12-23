//! The hub's relay role (`conformance/spec/transport.md`), mirrored from
//! the TypeScript core's `domain/relay-hub.ts`.
//!
//! Expressed purely against core's [`Transport`]/[`Connection`] ports and wire
//! frames, with no runtime-specific types so it compiles in `no_default_features`
//! and `wasm32` builds as well as native Tokio runtimes.

use core::future::poll_fn;
use core::pin::Pin;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures_core::Stream;
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::transport::{
    DeviceChallengeFrame, DeviceProofFrame, GossipFrame, PeerAdvert, PongFrame, RelayConnectFrame,
    RelayDataFrame, RelayInboundFrame, DEVICE_CHALLENGE_BYTES,
};
use wire_mesh_wire::{decode_frame, encode_frame, Frame, ANY_ITEMS_MESSAGE_BYTES};

use crate::domain::advert_extension_policy::{
    check_advert_extensions, AdvertExtensionPolicy, AdvertExtensionVerdict,
};
use crate::domain::device_proof::{prove_device, verify_device_proof, DeviceProofRejection};
use crate::domain::gossip_directory::{
    encoded_length, is_admissible_length, MAX_DIRECTORY_DEVICES,
};
use crate::domain::hub_mailbox::{is_data_frame, HubMailbox, MailboxRefusalReason, MailboxSender};
use crate::domain::peer_advert::{verify_peer_advert, PeerAdvertVerdict};
use crate::domain::proven_devices::{ProvenBy, ProvenDevices, Unrecorded};
use crate::domain::room_path::{device_id_from_hex, device_id_to_hex};
use crate::ports::{Clock, Connection, CoreError, Identity, SourceTag};

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Opaque handle to a connection registered with [`RelayHub`]. Using a
/// monotonically assigned ID avoids ZST pointer aliasing and vtable comparison
/// pitfalls while staying `Clone + Eq + Hash`.
#[derive(Clone)]
pub struct HubConnection {
    id: u64,
    conn: Arc<dyn Connection>,
}

impl HubConnection {
    /// Wraps an `Arc<dyn Connection>` with a fresh unique handle ID.
    #[must_use]
    pub fn new(conn: Arc<dyn Connection>) -> Self {
        Self {
            id: NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed),
            conn,
        }
    }

    /// Sends `frame` over the underlying connection.
    ///
    /// # Errors
    ///
    /// Propagates any transport error from [`Connection::send`].
    pub async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.conn.send(frame).await
    }

    /// Unique identifier for this registered handle.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl From<Arc<dyn Connection>> for HubConnection {
    fn from(conn: Arc<dyn Connection>) -> Self {
        Self::new(conn)
    }
}

impl core::fmt::Debug for HubConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HubConnection")
            .field("id", &self.id)
            .finish()
    }
}

impl PartialEq for HubConnection {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for HubConnection {}

impl core::hash::Hash for HubConnection {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// Serialisable relay state for one connection, for handover across hub restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConnectionState {
    /// The device the connection goes by, or `None` before it has announced one.
    pub device: Option<DeviceId>,
    pub adverts: Vec<PeerAdvert>,
    pub paired_devices: Vec<DeviceId>,
    pub most_recent_device: Option<DeviceId>,
    /// What the hub challenged it with, if it has.
    pub challenge: Option<[u8; DEVICE_CHALLENGE_BYTES]>,
    /// The devices it has proven it speaks for.
    pub proven_devices: Vec<DeviceId>,
}

/// One surviving connection paired with the state a prior hub instance held for it.
#[derive(Clone, Debug)]
pub struct RelayConnectionRestore {
    pub connection: HubConnection,
    pub state: RelayConnectionState,
}

/// Why a hub did not take an advert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvertRefusalReason {
    /// The extension policy refuses the entry under this key.
    Extension(String),
    /// Its encoding is longer than a session's directory admits.
    TooLong,
    /// Its connection has sent as many adverts, or announced as many devices, as its [`AdvertLimits`] allow.
    OverLimit {
        /// How many adverts of the frame this refusal stands for.
        adverts: usize,
    },
    /// Its device has proven itself to the hub, and this connection has not proven it speaks for the device.
    Unproven,
}

/// An advert the hub did not take, or the first of those of one frame that it did not take because their connection was over its limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertRefusal {
    pub device: DeviceId,
    pub reason: AdvertRefusalReason,
}

/// How much one connection may gossip. What is beyond a limit is ignored and the connection stays open: a device advertises itself again and again, so what was ignored is made good by a later advert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvertLimits {
    /// How many devices may be registered to it at once, and how many adverts of one frame are read. A connection that has them all can still announce another once one of them has not been heard from for [`STALE_DEVICE_MS`], which it replaces, so a gateway outlives the devices behind it.
    pub max_devices: usize,
    /// How many adverts it may send at once after a quiet spell.
    pub burst: u32,
    /// How many adverts a second it may send without end.
    pub per_second: u32,
}

impl Default for AdvertLimits {
    /// Enough for a gateway whose every device advertises itself every 20 seconds, twice over, and announces them all together when it connects.
    fn default() -> Self {
        Self {
            max_devices: 128,
            burst: 256,
            per_second: 16,
        }
    }
}

/// How long a device goes unheard before another may take its place on a full connection: several times the interval at which clients advertise.
pub const STALE_DEVICE_MS: u64 = 120_000;

const MS_PER_SECOND: u64 = 1_000;

/// A `core/data` frame refused by the hub's mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxRefusal {
    pub device: Option<DeviceId>,
    pub reason: MailboxRefusalReason,
}

/// Why a hub did not take a proof, or not wholly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofRefusalReason {
    /// The hub has not challenged the connection.
    NotChallenged,
    /// The connection has proven as many devices, or sent as many proofs, as its [`AdvertLimits`] allow it to announce.
    OverLimit,
    /// The proof does not hold.
    Rejected(DeviceProofRejection),
    /// It holds, and protects the device while this connection lasts, but the hub's record does not take the device.
    NotRemembered(Unrecorded),
}

/// How a hub has each connection prove which devices it speaks for (`conformance/spec/transport.md`). A device that has done so is from then on taken, as the subject of an advert or the writer of a log, only from a connection that has too. The hub's own uplink is the exception: it may announce such a device while no connection here proves it.
///
/// A connection whose transport authenticates its device ([`Connection::peer_device_id`]) has proven that one and is sent no challenge. Any other is challenged, which needs clients that pass over a frame they do not know: every release does over WebSocket, while `wire-mesh-core` 0.1.0 ends a TCP or TLS connection on one.
#[derive(Debug, Clone)]
pub struct DeviceProofOptions {
    /// The names clients reach the hub by, as [`hub_name`](crate::domain::device_proof::hub_name) gives them. A proof that names another hub is refused.
    pub hub_names: Vec<String>,
    /// The record of the devices that have proven themselves.
    pub proven: ProvenDevices,
    /// Whether every log is written only by a connection that has proven its device, and not only the logs of devices that have.
    pub required_for_writes: bool,
}

/// How much of what a connection sends is held until it proves its device. A frame counts as no less than [`HELD_FRAME_FLOOR`], so this bounds their number too.
const HELD_BYTES: usize = 256 * 1024;
const HELD_FRAME_FLOOR: usize = 1024;

/// How much is held for all the connections together. When it is reached, whoever holds the most makes room.
const HELD_BYTES_IN_ALL: usize = 64 * HELD_BYTES;

pub type ProofRefusedHook = Arc<dyn Fn(ProofRefusalReason) + Send + Sync>;
pub type AdvertRefusedHook = Arc<dyn Fn(AdvertRefusal) + Send + Sync>;
pub type MailboxRefusedHook = Arc<dyn Fn(MailboxRefusal) + Send + Sync>;
pub type ConnectionStateHook = Arc<dyn Fn(&HubConnection) + Send + Sync>;

/// Construction options for [`RelayHub`].
#[derive(Clone)]
pub struct RelayHubOptions {
    pub identity: Arc<dyn Identity>,
    /// What the adverts of a connection and the use of a log are timed by. Only differences are read, so any clock that moves with real time will do, except with a mailbox or a record of proven devices whose storage outlives the clock: they need the time of day.
    pub clock: Arc<dyn Clock>,
    /// What each connection but the uplink may gossip. An uplink announces a whole hub's devices: it may have as many as a session's directory holds, at any rate.
    pub advert_limits: AdvertLimits,
    pub extension_policy: Option<AdvertExtensionPolicy>,
    pub on_advert_refused: Option<AdvertRefusedHook>,
    pub mailbox: Option<HubMailbox>,
    pub on_mailbox_refused: Option<MailboxRefusedHook>,
    /// Without it no connection is challenged, and one speaks for the first device it announces.
    pub device_proof: Option<DeviceProofOptions>,
    pub on_proof_refused: Option<ProofRefusedHook>,
    pub on_connection_state_changed: Option<ConnectionStateHook>,
}

impl RelayHubOptions {
    /// Creates default hub options with `identity` for advert signature verification and `clock` for the rate at which connections gossip.
    #[must_use]
    pub fn new(identity: Arc<dyn Identity>, clock: Arc<dyn Clock>) -> Self {
        Self {
            identity,
            clock,
            advert_limits: AdvertLimits::default(),
            extension_policy: None,
            on_advert_refused: None,
            mailbox: None,
            on_mailbox_refused: None,
            device_proof: None,
            on_proof_refused: None,
            on_connection_state_changed: None,
        }
    }
}

#[derive(Clone)]
struct Registration {
    connection: HubConnection,
    advert: PeerAdvert,
    heard_at_ms: u64,
}

/// What a connection may still gossip, in thousandths of an advert, as it was at `at_ms`.
struct Allowance {
    thousandths: u64,
    at_ms: u64,
}

/// What a held frame says of its device. A later one that says the same takes its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldKind {
    /// An advert, in a frame of its own.
    Advert,
    /// The length of a log.
    LogLength,
    /// Anything else, which nothing replaces.
    Other,
}

/// A frame that waits for a proof. It is kept encoded, so what it takes is what it is counted as.
struct HeldFrame {
    kind: HeldKind,
    /// The device it is sent for, when it names one.
    speaker: Option<DeviceId>,
    bytes: Vec<u8>,
}

impl HeldFrame {
    fn of(frame: &Frame) -> Self {
        Self {
            kind: match frame {
                Frame::Gossip(_) => HeldKind::Advert,
                Frame::DataHave(_) => HeldKind::LogLength,
                _ => HeldKind::Other,
            },
            speaker: match frame {
                Frame::Gossip(gossip) => gossip.peers.first().map(|advert| advert.device),
                Frame::RelayConnect(rc) => rc.source_device,
                Frame::RelayData(rd) => rd.from_device,
                Frame::DataHave(have) => Some(have.peer),
                Frame::DataEntries(entries) => Some(entries.peer),
                Frame::DataReset(reset) => Some(reset.peer),
                _ => None,
            },
            bytes: encode_frame(frame),
        }
    }

    fn size(&self) -> usize {
        self.bytes.len().max(HELD_FRAME_FLOOR)
    }

    fn is_advert_of(&self, device: &DeviceId) -> bool {
        self.kind == HeldKind::Advert && self.speaker == Some(*device)
    }

    fn restates(&self, earlier: &Self) -> bool {
        self.kind != HeldKind::Other && self.kind == earlier.kind && self.speaker == earlier.speaker
    }
}

/// What a connection has been asked to prove, what it has proven, and what it sent before it did.
#[derive(Default)]
struct ConnectionProofs {
    /// `None` for a connection its transport authenticates.
    challenge: Option<[u8; DEVICE_CHALLENGE_BYTES]>,
    devices: Vec<DeviceId>,
    source: Option<SourceTag>,
    /// Frames that wait for a proof, in the order they came. A client sends its first frames before it has seen the challenge.
    held: Vec<HeldFrame>,
    /// The size of them all.
    held_bytes: usize,
}

impl ConnectionProofs {
    fn holds_advert_of(&self, device: &DeviceId) -> bool {
        self.held.iter().any(|held| held.is_advert_of(device))
    }

    fn holds_advert(&self) -> bool {
        self.held.iter().any(|held| held.kind == HeldKind::Advert)
    }
}

/// Whose held frames are counted together: those of one source, or of one connection whose source is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Holder {
    Source(SourceTag),
    Connection(u64),
}

impl Holder {
    fn of(conn_id: u64, source: Option<SourceTag>) -> Self {
        source.map_or(Self::Connection(conn_id), Self::Source)
    }
}

/// What became of a frame that needs a proof its connection has not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// It waits for the proof.
    Waits,
    /// It waits in place of an earlier one that said the same of its device, so the connection has gone on without answering.
    Again,
    /// It is dropped: no proof can come, or too much waits already.
    Dropped,
}

#[derive(Default)]
struct HubState {
    // Ordered connection list preserving registration order for deterministic fan-out.
    connections: Vec<HubConnection>,
    connection_ids: HashSet<u64>,
    uplink: Option<HubConnection>,
    // Ordered map of device-hex -> registration (preserving JS Map insertion order).
    device_order: Vec<String>,
    devices: HashMap<String, Registration>,
    connection_device: HashMap<u64, DeviceId>,
    pairings: HashMap<u64, HashMap<String, HubConnection>>,
    most_recent_pairing: HashMap<u64, HubConnection>,
    allowances: HashMap<u64, Allowance>,
    proofs: HashMap<u64, ConnectionProofs>,
    /// The size of every frame that waits for a proof.
    held_bytes: usize,
    /// Whether connections were restored whose devices have yet to be looked up in the record of proven ones.
    restored_unchecked: bool,
}

impl HubState {
    fn is_uplink(&self, conn_id: u64) -> bool {
        self.uplink.as_ref().is_some_and(|u| u.id == conn_id)
    }

    /// How many of `offered` adverts are read from `conn_id`, which are then counted against what it may gossip.
    fn take_allowance(
        &mut self,
        conn_id: u64,
        offered: usize,
        limits: AdvertLimits,
        now_ms: u64,
    ) -> usize {
        if self.is_uplink(conn_id) {
            return offered.min(MAX_DIRECTORY_DEVICES);
        }
        let most = u64::from(limits.burst) * MS_PER_SECOND;
        let allowance = self.allowances.entry(conn_id).or_insert(Allowance {
            thousandths: most,
            at_ms: now_ms,
        });
        // One advert a second is a thousandth of an advert each millisecond.
        let earned = now_ms
            .saturating_sub(allowance.at_ms)
            .saturating_mul(u64::from(limits.per_second));
        allowance.thousandths = allowance.thousandths.saturating_add(earned).min(most);
        allowance.at_ms = now_ms;
        let read = usize::try_from(allowance.thousandths / MS_PER_SECOND)
            .unwrap_or(usize::MAX)
            .min(limits.max_devices)
            .min(offered);
        allowance.thousandths -= read as u64 * MS_PER_SECOND;
        read
    }

    fn devices_of(&self, conn_id: u64) -> usize {
        self.devices
            .values()
            .filter(|reg| reg.connection.id == conn_id)
            .count()
    }

    /// The device of `conn_id` that has gone unheard longest, when that is long enough for another to take its place. The device the connection itself goes by is never one.
    fn stale_device_of(&self, conn_id: u64, now_ms: u64) -> Option<String> {
        let own = self.connection_device.get(&conn_id);
        self.devices
            .iter()
            .filter(|(_, reg)| reg.connection.id == conn_id && own != Some(&reg.advert.device))
            .min_by_key(|(_, reg)| reg.heard_at_ms)
            .filter(|(_, reg)| now_ms.saturating_sub(reg.heard_at_ms) >= STALE_DEVICE_MS)
            .map(|(key, _)| key.clone())
    }

    fn has_proven(&self, conn_id: u64, device: &DeviceId) -> bool {
        self.proofs
            .get(&conn_id)
            .is_some_and(|proofs| proofs.devices.contains(device))
    }

    /// Whether any connection here has proven it speaks for `device`.
    fn is_proven(&self, device: &DeviceId) -> bool {
        self.proofs
            .values()
            .any(|proofs| proofs.devices.contains(device))
    }

    /// Holds `frame` until `conn_id` proves the device it is about.
    fn hold(&mut self, conn_id: u64, frame: &Frame) -> Held {
        let Some(proofs) = self
            .proofs
            .get(&conn_id)
            .filter(|proofs| proofs.challenge.is_some())
        else {
            return Held::Dropped;
        };
        let frame = HeldFrame::of(frame);
        let earlier = proofs.held.iter().position(|held| frame.restates(held));
        let replaced = earlier.map_or(0, |at| proofs.held[at].size());
        let size = frame.size();
        if proofs.held_bytes - replaced + size > HELD_BYTES
            || !self.make_room(conn_id, proofs.source, size.saturating_sub(replaced))
        {
            return Held::Dropped;
        }
        let Some(proofs) = self.proofs.get_mut(&conn_id) else {
            return Held::Dropped;
        };
        self.held_bytes = self.held_bytes - replaced + size;
        proofs.held_bytes = proofs.held_bytes - replaced + size;
        match earlier {
            Some(at) => {
                proofs.held[at] = frame;
                Held::Again
            }
            None => {
                proofs.held.push(frame);
                Held::Waits
            }
        }
    }

    /// Whether `more` can be held for `conn_id`, once whoever holds more than it then would has lost what one of its connections holds, as often as it takes.
    fn make_room(&mut self, conn_id: u64, source: Option<SourceTag>, more: usize) -> bool {
        let own = Holder::of(conn_id, source);
        while self.held_bytes + more > HELD_BYTES_IN_ALL {
            let mut by_holder: HashMap<Holder, usize> = HashMap::new();
            for (id, proofs) in self.proofs.iter().filter(|(_, p)| p.held_bytes > 0) {
                *by_holder.entry(Holder::of(*id, proofs.source)).or_default() += proofs.held_bytes;
            }
            let own_bytes = by_holder.get(&own).map_or(0, |bytes| *bytes) + more;
            let Some(most) = by_holder
                .into_iter()
                .filter(|(holder, bytes)| *holder != own && *bytes > own_bytes)
                .max_by_key(|(_, bytes)| *bytes)
                .map(|(holder, _)| holder)
            else {
                return false;
            };
            let largest = self
                .proofs
                .iter()
                .filter(|(id, proofs)| Holder::of(**id, proofs.source) == most)
                .max_by_key(|(_, proofs)| proofs.held_bytes)
                .map(|(id, _)| *id);
            let Some(largest) = largest else {
                return false;
            };
            self.drop_held(largest, |_| true);
        }
        true
    }

    /// Drops the frames held for `conn_id` that `dropped` says to.
    fn drop_held(&mut self, conn_id: u64, dropped: impl Fn(&HeldFrame) -> bool) {
        let Some(proofs) = self.proofs.get_mut(&conn_id) else {
            return;
        };
        proofs.held.retain(|held| !dropped(held));
        let left = proofs.held.iter().map(HeldFrame::size).sum();
        self.held_bytes -= proofs.held_bytes - left;
        proofs.held_bytes = left;
    }

    /// Takes the first frame held for `conn_id` that has nothing left to wait for now that `device` is proven: one sent for the device, or one that names none once the connection goes by a device.
    fn take_ready(&mut self, conn_id: u64, device: &DeviceId) -> Option<HeldFrame> {
        let speaks = self.connection_device.contains_key(&conn_id);
        let proofs = self.proofs.get_mut(&conn_id)?;
        let unnamed_is_ready = speaks || !proofs.holds_advert();
        let at = proofs.held.iter().position(|held| {
            held.speaker
                .map_or(unnamed_is_ready, |speaker| speaker == *device)
        })?;
        let ready = proofs.held.remove(at);
        proofs.held_bytes -= ready.size();
        self.held_bytes -= ready.size();
        Some(ready)
    }

    /// Whether `frame` is sent for a device whose advert `conn_id` has waiting, so that it would be lost if it did not wait too.
    fn follows_held_advert(&self, conn_id: u64, frame: &Frame) -> bool {
        let Some(proofs) = self.proofs.get(&conn_id) else {
            return false;
        };
        let speaker = match frame {
            Frame::RelayConnect(rc) => rc.source_device,
            Frame::RelayData(rd) => rd.from_device,
            Frame::DataHave(have) => Some(have.peer),
            Frame::DataEntries(entries) => Some(entries.peer),
            Frame::DataReset(reset) => Some(reset.peer),
            Frame::DataRequest(_) => None,
            _ => return false,
        };
        match speaker {
            Some(device) => proofs.holds_advert_of(&device),
            None => !self.connection_device.contains_key(&conn_id) && proofs.holds_advert(),
        }
    }

    /// The devices that connections here are taken to speak for without having proven it, the uplink's aside.
    fn unproven_devices(&self) -> HashSet<DeviceId> {
        let registered = self
            .devices
            .values()
            .map(|reg| (reg.connection.id, reg.advert.device));
        let gone_by = self
            .connection_device
            .iter()
            .map(|(id, device)| (*id, *device));
        registered
            .chain(gone_by)
            .filter(|(id, device)| !self.is_uplink(*id) && !self.has_proven(*id, device))
            .map(|(_, device)| device)
            .collect()
    }

    /// Takes `device`, which has proven itself, from every connection that has not proven it speaks for it. Returns the connections whose state that changed.
    fn take_from_unproven(&mut self, device: &DeviceId) -> Vec<HubConnection> {
        let key = device_id_to_hex(device);
        let registered = self.devices.get(&key).map(|reg| reg.connection.id);
        // One that has lost the device to a later advert can still have pairings with it.
        let unproven: Vec<HubConnection> = self
            .connections
            .iter()
            .filter(|connection| !self.has_proven(connection.id, device))
            .cloned()
            .collect();
        let mut changed = Vec::new();
        for claimant in unproven {
            let had = registered == Some(claimant.id)
                || self.connection_device.get(&claimant.id) == Some(device);
            if registered == Some(claimant.id) {
                self.remove_device_key(&key);
            }
            changed.extend(self.end_pairings_with(&key, claimant.id));
            if self.connection_device.get(&claimant.id) == Some(device) {
                let next = self.device_order.iter().find_map(|key| {
                    let reg = self.devices.get(key)?;
                    (reg.connection.id == claimant.id).then_some(reg.advert.device)
                });
                match next {
                    Some(next) => {
                        self.connection_device.insert(claimant.id, next);
                    }
                    None => {
                        self.connection_device.remove(&claimant.id);
                        self.pairings.remove(&claimant.id);
                        self.most_recent_pairing.remove(&claimant.id);
                    }
                }
            }
            if had {
                changed.push(claimant);
            }
        }
        changed
    }

    /// Forgets the device under `key`, registered to `conn_id`, and every pairing with it. Returns the connections that lost one.
    fn retire_device(&mut self, key: &str, conn_id: u64) -> Vec<HubConnection> {
        self.remove_device_key(key);
        self.end_pairings_with(key, conn_id)
    }

    /// Ends every pairing with the device under `key` that goes to `conn_id`. Returns the connections that lost one.
    fn end_pairings_with(&mut self, key: &str, conn_id: u64) -> Vec<HubConnection> {
        let mut lost = HashSet::new();
        for (id, own) in &mut self.pairings {
            if own.get(key).is_some_and(|target| target.id == conn_id) {
                own.remove(key);
                lost.insert(*id);
                let still_paired = own.values().any(|target| target.id == conn_id);
                let recent = self.most_recent_pairing.get(id);
                if !still_paired && recent.is_some_and(|target| target.id == conn_id) {
                    self.most_recent_pairing.remove(id);
                }
            }
        }
        self.connections
            .iter()
            .filter(|connection| lost.contains(&connection.id))
            .cloned()
            .collect()
    }

    fn ensure_connection(&mut self, conn: &HubConnection) {
        if self.connection_ids.insert(conn.id) {
            self.connections.push(conn.clone());
        }
    }

    fn set_device_registration(&mut self, key: String, reg: Registration) {
        if !self.devices.contains_key(&key) {
            self.device_order.push(key.clone());
        }
        self.devices.insert(key, reg);
    }

    fn remove_device_key(&mut self, key: &str) {
        self.devices.remove(key);
        self.device_order.retain(|existing| existing != key);
    }

    fn add_pairing(
        &mut self,
        a: &HubConnection,
        a_device: &DeviceId,
        b: &HubConnection,
        b_device: &DeviceId,
    ) {
        self.pairings
            .entry(a.id)
            .or_default()
            .insert(device_id_to_hex(b_device), b.clone());
        self.pairings
            .entry(b.id)
            .or_default()
            .insert(device_id_to_hex(a_device), a.clone());
        self.most_recent_pairing.insert(a.id, b.clone());
        self.most_recent_pairing.insert(b.id, a.clone());
    }

    fn forget_connection(&mut self, conn_id: u64) -> Vec<HubConnection> {
        self.connection_ids.remove(&conn_id);
        self.connections.retain(|c| c.id != conn_id);
        let dropped_keys: Vec<String> = self
            .device_order
            .iter()
            .filter(|k| {
                self.devices
                    .get(k.as_str())
                    .is_some_and(|reg| reg.connection.id == conn_id)
            })
            .cloned()
            .collect();
        for key in dropped_keys {
            self.remove_device_key(&key);
        }
        self.connection_device.remove(&conn_id);
        self.most_recent_pairing.remove(&conn_id);
        self.allowances.remove(&conn_id);
        self.drop_held(conn_id, |_| true);
        self.proofs.remove(&conn_id);
        if self.uplink.as_ref().is_some_and(|u| u.id == conn_id) {
            self.uplink = None;
        }
        let mut notify_peers = Vec::new();
        if let Some(own) = self.pairings.remove(&conn_id) {
            let mut seen = HashSet::new();
            for peer in own.into_values() {
                if let Some(peer_own) = self.pairings.get_mut(&peer.id) {
                    peer_own.retain(|_, target| target.id != conn_id);
                }
                if self
                    .most_recent_pairing
                    .get(&peer.id)
                    .is_some_and(|p| p.id == conn_id)
                {
                    self.most_recent_pairing.remove(&peer.id);
                }
                if seen.insert(peer.id) {
                    notify_peers.push(peer);
                }
            }
        }
        notify_peers
    }

    fn initiator_of(&self, conn_id: u64, claimed: Option<&DeviceId>) -> Option<DeviceId> {
        match claimed {
            None => self.connection_device.get(&conn_id).copied(),
            Some(device) => self
                .devices
                .get(&device_id_to_hex(device))
                .filter(|reg| reg.connection.id == conn_id)
                .map(|_| *device),
        }
    }
}

fn supersedes(registered: &Registration, advert: &PeerAdvert, conn_id: u64) -> bool {
    if registered.connection.id == conn_id {
        advert.snapshot_seconds >= registered.advert.snapshot_seconds
    } else {
        advert.snapshot_seconds > registered.advert.snapshot_seconds
    }
}

async fn next_frame(stream: &mut Pin<Box<dyn Stream<Item = Frame> + Send>>) -> Option<Frame> {
    poll_fn(|cx| stream.as_mut().poll_next(cx)).await
}

/// Sends `frame` on to `target`, dropping it when `target`'s connection has died. That death is not the sender's, whose connection must outlive it, and it is seen where `target`'s own frames are received, which is where its state is cleaned up.
async fn forward(target: &HubConnection, frame: Frame) {
    let _ = target.send(frame).await;
}

/// `adverts` in order, in frames of at most `most` of them that any receiver decodes: each advert was accepted in a frame its sender made, and this keeps the ones made here as acceptable.
fn gossip_frames(adverts: Vec<PeerAdvert>, most: usize) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut peers = Vec::new();
    let mut length = 0;
    for advert in adverts {
        // Each is measured with a frame of its own around it, so the sum is no less than the length of the frame they share.
        let added = encoded_length(&advert);
        if !peers.is_empty() && (peers.len() == most || length + added > ANY_ITEMS_MESSAGE_BYTES) {
            frames.push(Frame::Gossip(GossipFrame {
                peers: std::mem::take(&mut peers),
            }));
            length = 0;
        }
        length += added;
        peers.push(advert);
    }
    if !peers.is_empty() {
        frames.push(Frame::Gossip(GossipFrame { peers }));
    }
    frames
}

/// Transport-independent star relay hub and directory forwarder.
pub struct RelayHub {
    options: RelayHubOptions,
    state: Mutex<HubState>,
    /// Written while a proof is recorded, and read while a device is looked up and what depends on the answer is done, so that no connection takes a device in between.
    proving: tokio::sync::RwLock<()>,
}

impl RelayHub {
    /// Creates a new relay hub with `options`.
    #[must_use]
    pub fn new(options: RelayHubOptions) -> Self {
        Self {
            options,
            state: Mutex::new(HubState::default()),
            proving: tokio::sync::RwLock::default(),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, HubState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn state_changed(&self, conn: &HubConnection) {
        if let Some(cb) = &self.options.on_connection_state_changed {
            cb(conn);
        }
    }

    /// Registers a shared connection for callers that run their own `receive()` loop.
    #[must_use]
    pub fn register_connection(&self, conn: Arc<dyn Connection>) -> HubConnection {
        let handle = HubConnection::new(conn);
        self.lock_state().ensure_connection(&handle);
        handle
    }

    /// Asks `conn` to prove which devices it speaks for, once, when the hub has connections do that ([`RelayHubOptions::device_proof`]). [`RelayHub::handle_connection`] does it at once and [`RelayHub::on_frame`] before the first frame, so a caller with a receive loop of its own calls this only to challenge a client that has yet to send anything.
    ///
    /// # Errors
    ///
    /// Propagates storage failures. A challenge that cannot be sent is lost with the connection.
    pub async fn challenge(&self, conn: &HubConnection) -> Result<(), CoreError> {
        if self.options.device_proof.is_none() {
            return Ok(());
        }
        self.check_restored().await?;
        let authenticated = conn.conn.peer_device_id();
        let nonce: [u8; DEVICE_CHALLENGE_BYTES] = rand::random();
        {
            let mut st = self.lock_state();
            if st.is_uplink(conn.id)
                || !st.connection_ids.contains(&conn.id)
                || st.proofs.contains_key(&conn.id)
            {
                return Ok(());
            }
            st.proofs.insert(
                conn.id,
                ConnectionProofs {
                    challenge: authenticated.is_none().then_some(nonce),
                    source: conn.conn.source(),
                    ..ConnectionProofs::default()
                },
            );
        }
        if let Some(device) = authenticated {
            return self.record_proof(conn, device).await;
        }
        self.state_changed(conn);
        forward(conn, Frame::DeviceChallenge(DeviceChallengeFrame { nonce })).await;
        Ok(())
    }

    /// Takes the devices that have proven themselves from the restored connections that have not proven they speak for them, before any frame is handled: the hub that kept the state may not have known.
    async fn check_restored(&self) -> Result<(), CoreError> {
        let Some(options) = &self.options.device_proof else {
            return Ok(());
        };
        if !self.lock_state().restored_unchecked {
            return Ok(());
        }
        let changed = {
            let _proving = self.proving.write().await;
            let unproven = {
                let st = self.lock_state();
                if !st.restored_unchecked {
                    return Ok(());
                }
                st.unproven_devices()
            };
            let mut changed = HashSet::new();
            for device in unproven {
                let proven_here = self.lock_state().is_proven(&device);
                if proven_here || options.proven.contains(&device).await? {
                    changed.extend(self.lock_state().take_from_unproven(&device));
                }
            }
            self.lock_state().restored_unchecked = false;
            changed
        };
        for connection in changed {
            self.state_changed(&connection);
        }
        Ok(())
    }

    /// Cleans up registry and pairing state for `conn`.
    pub fn on_disconnect(&self, conn: &HubConnection) {
        let peers = self.lock_state().forget_connection(conn.id);
        for peer in peers {
            self.state_changed(&peer);
        }
    }

    /// Drives one accepted connection until its receive stream ends, then cleans up.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if taking the receive stream fails.
    pub async fn handle_connection(&self, mut conn: Box<dyn Connection>) -> Result<(), CoreError> {
        let stream = conn.receive()?;
        let shared: Arc<dyn Connection> = Arc::from(conn);
        let handle = self.register_connection(shared);
        if self.challenge(&handle).await.is_ok() {
            self.serve_stream(&handle, stream).await;
        }
        self.on_disconnect(&handle);
        Ok(())
    }

    /// Drives a connection to an upstream hub as this hub's uplink. If that hub asks, it proves the device of [`RelayHubOptions::identity`], which matters when this hub's own device is among those it announces; it cannot prove the others.
    ///
    /// # Errors
    ///
    /// Returns an error immediately if an uplink is already attached or if `receive()` fails.
    pub async fn handle_uplink(&self, mut conn: Box<dyn Connection>) -> Result<(), CoreError> {
        let stream = conn.receive()?;
        let shared: Arc<dyn Connection> = Arc::from(conn);
        let handle = HubConnection::new(shared);
        let local_adverts = {
            let mut st = self.lock_state();
            if st.uplink.is_some() {
                return Err(CoreError::Transport(
                    "this relay hub already has an uplink".to_owned(),
                ));
            }
            st.uplink = Some(handle.clone());
            st.ensure_connection(&handle);
            let mut adverts = Vec::new();
            for key in &st.device_order {
                if let Some(reg) = st.devices.get(key) {
                    adverts.push(reg.advert.clone());
                }
            }
            adverts
        };
        // No more in a frame than a hub reads of one.
        for frame in gossip_frames(local_adverts, AdvertLimits::default().max_devices) {
            let _ = handle.send(frame).await;
        }
        self.serve_stream(&handle, stream).await;
        self.on_disconnect(&handle);
        Ok(())
    }

    async fn serve_stream(
        &self,
        handle: &HubConnection,
        mut stream: Pin<Box<dyn Stream<Item = Frame> + Send>>,
    ) {
        while let Some(frame) = next_frame(&mut stream).await {
            if self.on_frame(handle, &frame).await.is_err() {
                break;
            }
        }
    }

    /// Processes one inbound `frame` on `conn`.
    ///
    /// # Errors
    ///
    /// Propagates mailbox storage failures. A frame that cannot be forwarded is dropped, since the connection that died is the receiver's and not `conn`.
    pub async fn on_frame(&self, conn: &HubConnection, frame: &Frame) -> Result<(), CoreError> {
        self.challenge(conn).await?;
        match frame {
            Frame::DeviceProof(proof) => self.handle_device_proof(conn, proof).await,
            Frame::DeviceChallenge(challenge) => {
                self.answer_upstream(conn, challenge).await;
                Ok(())
            }
            other => self.dispatch(conn, other).await,
        }
    }

    async fn dispatch(&self, conn: &HubConnection, frame: &Frame) -> Result<(), CoreError> {
        let held = {
            let mut st = self.lock_state();
            st.follows_held_advert(conn.id, frame)
                .then(|| st.hold(conn.id, frame))
        };
        if let Some(held) = held {
            if held != Held::Waits && is_data_frame(frame) {
                self.report_unproven_write(conn);
            }
            return Ok(());
        }
        match frame {
            Frame::Gossip(gossip) => self.handle_gossip(conn, gossip).await,
            Frame::RelayConnect(rc) => self.handle_relay_connect(conn, rc).await,
            Frame::RelayInbound(ri) => self.handle_uplink_inbound(conn, ri).await,
            Frame::RelayData(rd) => self.handle_relay_data(conn, rd).await,
            Frame::Ping(_) => {
                let _ = conn.send(Frame::Pong(PongFrame)).await;
                Ok(())
            }
            other if is_data_frame(other) => self.handle_mailbox_frame(conn, other).await,
            _ => Ok(()),
        }
    }

    fn report_proof(&self, reason: ProofRefusalReason) {
        if let Some(cb) = &self.options.on_proof_refused {
            cb(reason);
        }
    }

    fn report_unproven_write(&self, conn: &HubConnection) {
        if let Some(cb) = &self.options.on_mailbox_refused {
            let device = self.lock_state().connection_device.get(&conn.id).copied();
            cb(MailboxRefusal {
                device,
                reason: MailboxRefusalReason::Unproven,
            });
        }
    }

    /// Answers the challenge of the hub this one's uplink reaches, for this hub's own device.
    async fn answer_upstream(&self, conn: &HubConnection, challenge: &DeviceChallengeFrame) {
        if !self.lock_state().is_uplink(conn.id) {
            return;
        }
        let Some(address) = conn.conn.dialled_address() else {
            return;
        };
        // An identity that only verifies has no device of its own to prove.
        if let Ok(proof) = prove_device(self.options.identity.as_ref(), challenge, address).await {
            forward(conn, Frame::DeviceProof(proof)).await;
        }
    }

    async fn handle_device_proof(
        &self,
        conn: &HubConnection,
        proof: &DeviceProofFrame,
    ) -> Result<(), CoreError> {
        let Some(options) = &self.options.device_proof else {
            return Ok(());
        };
        let now_ms = self.options.clock.now_unix_ms();
        let limits = self.options.advert_limits;
        let challenge = {
            let mut st = self.lock_state();
            let asked = st
                .proofs
                .get(&conn.id)
                .and_then(|proofs| Some((proofs.challenge?, proofs.devices.len())));
            match asked {
                None => Err(ProofRefusalReason::NotChallenged),
                // A proof costs what an advert does: a signature check, whether or not it holds.
                Some((_, proven))
                    if proven >= limits.max_devices
                        || st.take_allowance(conn.id, 1, limits, now_ms) == 0 =>
                {
                    Err(ProofRefusalReason::OverLimit)
                }
                Some((challenge, _)) => Ok(challenge),
            }
        };
        let challenge = match challenge {
            Ok(challenge) => challenge,
            Err(reason) => {
                self.report_proof(reason);
                return Ok(());
            }
        };
        let identity = self.options.identity.as_ref();
        let device =
            match verify_device_proof(identity, &challenge, &options.hub_names, proof).await {
                Ok(device) => device,
                Err(rejection) => {
                    self.report_proof(ProofRefusalReason::Rejected(rejection));
                    return Ok(());
                }
            };
        self.record_proof(conn, device).await?;
        loop {
            let Some(held) = self.lock_state().take_ready(conn.id, &device) else {
                return Ok(());
            };
            match decode_frame(&held.bytes)? {
                // It was verified, and counted against what the connection may gossip, before it was held.
                Frame::Gossip(gossip) => self.register_adverts(conn, gossip.peers).await?,
                frame => self.dispatch(conn, &frame).await?,
            }
        }
    }

    /// Takes it that `conn` speaks for `device`, and that nothing unproven does from now on.
    async fn record_proof(&self, conn: &HubConnection, device: DeviceId) -> Result<(), CoreError> {
        let Some(options) = &self.options.device_proof else {
            return Ok(());
        };
        let changed = {
            let _proving = self.proving.write().await;
            let by = {
                let st = self.lock_state();
                let Some(proofs) = st.proofs.get(&conn.id) else {
                    return Ok(());
                };
                ProvenBy {
                    others: proofs.devices.len(),
                    source: proofs.source,
                    now_ms: self.options.clock.now_unix_ms(),
                }
            };
            if let Some(reason) = options.proven.remember(&device, &by).await? {
                let owns_log = match &self.options.mailbox {
                    Some(mailbox) => mailbox.holds_log_of(&device).await?,
                    None => false,
                };
                if owns_log {
                    options.proven.remember_owner(&device).await?;
                } else {
                    self.report_proof(ProofRefusalReason::NotRemembered(reason));
                }
            }
            let mut st = self.lock_state();
            let Some(proofs) = st.proofs.get_mut(&conn.id) else {
                return Ok(());
            };
            if proofs.devices.contains(&device) {
                return Ok(());
            }
            proofs.devices.push(device);
            st.take_from_unproven(&device)
        };
        self.state_changed(conn);
        for other in changed {
            self.state_changed(&other);
        }
        Ok(())
    }

    fn report_refused(&self, refused: impl IntoIterator<Item = AdvertRefusal>) {
        if let Some(cb) = &self.options.on_advert_refused {
            refused.into_iter().for_each(|refusal| cb(refusal));
        }
    }

    async fn handle_gossip(
        &self,
        conn: &HubConnection,
        gossip: &GossipFrame,
    ) -> Result<(), CoreError> {
        let now_ms = self.options.clock.now_unix_ms();
        let limits = self.options.advert_limits;
        // An advert costs a signature check whether or not it verifies, so all that are read count.
        let read = self
            .lock_state()
            .take_allowance(conn.id, gossip.peers.len(), limits, now_ms);
        let (offered, unread) = gossip.peers.split_at(read);
        let mut verified = Vec::with_capacity(offered.len());
        let mut refused = Vec::new();
        if let Some(first) = unread.first() {
            refused.push(AdvertRefusal {
                device: first.device,
                reason: AdvertRefusalReason::OverLimit {
                    adverts: unread.len(),
                },
            });
        }
        for advert in offered {
            if !is_admissible_length(advert) {
                refused.push(AdvertRefusal {
                    device: advert.device,
                    reason: AdvertRefusalReason::TooLong,
                });
                continue;
            }
            if verify_peer_advert(self.options.identity.as_ref(), advert).await
                != PeerAdvertVerdict::Valid
            {
                continue;
            }
            if let Some(policy) = &self.options.extension_policy {
                if let AdvertExtensionVerdict::Refused { key } =
                    check_advert_extensions(advert, policy)
                {
                    refused.push(AdvertRefusal {
                        device: advert.device,
                        reason: AdvertRefusalReason::Extension(key),
                    });
                    continue;
                }
            }
            verified.push(advert.clone());
        }
        self.report_refused(refused);
        self.register_adverts(conn, verified).await
    }

    /// Registers `verified`, adverts whose signatures hold and which the policy allows, to `conn` and sends them on, holding or refusing those of devices it has to prove first.
    async fn register_adverts(
        &self,
        conn: &HubConnection,
        verified: Vec<PeerAdvert>,
    ) -> Result<(), CoreError> {
        if verified.is_empty() {
            return Ok(());
        }
        let now_ms = self.options.clock.now_unix_ms();
        let limits = self.options.advert_limits;
        let proving = self.proving.read().await;
        let is_uplink = self.lock_state().is_uplink(conn.id);
        let mut protected = HashSet::new();
        if let Some(options) = self.options.device_proof.as_ref().filter(|_| !is_uplink) {
            for advert in &verified {
                if options.proven.contains(&advert.device).await? {
                    protected.insert(advert.device);
                }
            }
        }

        let (accepted, over_limit, unproven, changed, forward_targets, catch_up) = {
            let mut st = self.lock_state();
            let mut accepted = Vec::new();
            let mut unproven = Vec::new();
            let mut over_limit: Option<(DeviceId, usize)> = None;
            let mut changed: HashSet<HubConnection> = HashSet::new();
            let max_devices = if st.is_uplink(conn.id) {
                MAX_DIRECTORY_DEVICES
            } else {
                limits.max_devices
            };
            let mut held = st.devices_of(conn.id);

            for advert in verified {
                let key = device_id_to_hex(&advert.device);
                let device = advert.device;
                let proven = st.has_proven(conn.id, &device);
                let alone = |advert| {
                    Frame::Gossip(GossipFrame {
                        peers: vec![advert],
                    })
                };
                if !proven && (protected.contains(&device) || st.is_proven(&device)) {
                    if st.hold(conn.id, &alone(advert)) != Held::Waits {
                        unproven.push(device);
                    }
                    continue;
                }
                let previous = st.devices.get(&key);
                if let Some(prev) = previous.filter(|prev| !supersedes(prev, &advert, conn.id)) {
                    // Another connection announced the device first. If this one proves it, its advert counts after all.
                    if !proven && prev.connection.id != conn.id {
                        st.hold(conn.id, &alone(advert));
                    }
                    continue;
                }
                let supplanted = previous
                    .map(|prev| prev.connection.clone())
                    .filter(|connection| connection.id != conn.id);
                if previous.is_none() || supplanted.is_some() {
                    if held < max_devices {
                        held += 1;
                    } else if let Some(stale) = st.stale_device_of(conn.id, now_ms) {
                        changed.extend(st.retire_device(&stale, conn.id));
                    } else {
                        over_limit.get_or_insert((advert.device, 0)).1 += 1;
                        continue;
                    }
                }
                changed.extend(supplanted);
                // One that waited while another connection had the device has nothing left to wait for.
                st.drop_held(conn.id, |held| held.is_advert_of(&device));
                st.set_device_registration(
                    key,
                    Registration {
                        connection: conn.clone(),
                        advert: advert.clone(),
                        heard_at_ms: now_ms,
                    },
                );
                accepted.push(advert);
            }
            let first_dev = st.device_order.iter().find_map(|key| {
                st.devices
                    .get(key)
                    .filter(|reg| reg.connection.id == conn.id)
                    .map(|reg| reg.advert.device)
            });
            // A frame that registered nothing leaves the connection going by the device it did.
            if let Some(dev) = first_dev.filter(|_| !accepted.is_empty()) {
                st.connection_device.insert(conn.id, dev);
            }
            let forward_targets: Vec<HubConnection> = st
                .connections
                .iter()
                .filter(|c| c.id != conn.id)
                .cloned()
                .collect();
            let catch_up: Vec<PeerAdvert> = if st.is_uplink(conn.id) {
                Vec::new()
            } else {
                st.device_order
                    .iter()
                    .filter_map(|k| st.devices.get(k))
                    .filter(|reg| reg.connection.id != conn.id)
                    .map(|reg| reg.advert.clone())
                    .collect()
            };
            (
                accepted,
                over_limit,
                unproven,
                changed,
                forward_targets,
                catch_up,
            )
        };
        drop(proving);

        self.report_refused(over_limit.map(|(device, adverts)| AdvertRefusal {
            device,
            reason: AdvertRefusalReason::OverLimit { adverts },
        }));
        self.report_refused(unproven.into_iter().map(|device| AdvertRefusal {
            device,
            reason: AdvertRefusalReason::Unproven,
        }));
        if accepted.is_empty() {
            return Ok(());
        }
        self.state_changed(conn);
        for other in changed {
            self.state_changed(&other);
        }

        let announced: Vec<DeviceId> = accepted.iter().map(|advert| advert.device).collect();
        let forwarded = gossip_frames(accepted, MAX_DIRECTORY_DEVICES);
        for target in forward_targets {
            for frame in &forwarded {
                let _ = target.send(frame.clone()).await;
            }
        }
        // No more in a frame than a session's directory holds, or a hub reads of its uplink's.
        for frame in gossip_frames(catch_up, MAX_DIRECTORY_DEVICES) {
            let _ = conn.send(frame).await;
        }
        if let Some(mailbox) = &self.options.mailbox {
            mailbox.heard_from(&announced, now_ms).await?;
        }
        Ok(())
    }

    async fn handle_relay_connect(
        &self,
        conn: &HubConnection,
        rc: &RelayConnectFrame,
    ) -> Result<(), CoreError> {
        let planned = {
            let mut st = self.lock_state();
            let target_key = device_id_to_hex(&rc.target_device);
            let Some(reg) = st.devices.get(&target_key).cloned() else {
                return Ok(());
            };
            if reg.connection.id == conn.id {
                return Ok(());
            }
            let Some(initiator) = st.initiator_of(conn.id, rc.source_device.as_ref()) else {
                return Ok(());
            };
            if st.uplink.as_ref().is_some_and(|u| u.id == conn.id) {
                return Ok(());
            }
            st.add_pairing(conn, &initiator, &reg.connection, &reg.advert.device);
            let frame = if st
                .uplink
                .as_ref()
                .is_some_and(|u| u.id == reg.connection.id)
            {
                Frame::RelayConnect(RelayConnectFrame {
                    target_device: reg.advert.device,
                    source_device: Some(initiator),
                })
            } else {
                Frame::RelayInbound(RelayInboundFrame {
                    source_device: initiator,
                    target_device: Some(reg.advert.device),
                })
            };
            (reg.connection, frame)
        };
        self.state_changed(conn);
        self.state_changed(&planned.0);
        forward(&planned.0, planned.1).await;
        Ok(())
    }

    async fn handle_uplink_inbound(
        &self,
        conn: &HubConnection,
        ri: &RelayInboundFrame,
    ) -> Result<(), CoreError> {
        let Some(target) = ri.target_device else {
            return Ok(());
        };
        let planned = {
            let mut st = self.lock_state();
            if st.uplink.as_ref().is_none_or(|u| u.id != conn.id) {
                return Ok(());
            }
            let Some(local) = st.devices.get(&device_id_to_hex(&target)).cloned() else {
                return Ok(());
            };
            let source_ok = st
                .devices
                .get(&device_id_to_hex(&ri.source_device))
                .is_some_and(|src| src.connection.id == conn.id);
            if local.connection.id == conn.id || !source_ok {
                return Ok(());
            }
            st.add_pairing(&local.connection, &target, conn, &ri.source_device);
            local.connection
        };
        self.state_changed(&planned);
        self.state_changed(conn);
        forward(
            &planned,
            Frame::RelayInbound(RelayInboundFrame {
                source_device: ri.source_device,
                target_device: Some(target),
            }),
        )
        .await;
        Ok(())
    }

    async fn handle_relay_data(
        &self,
        conn: &HubConnection,
        rd: &RelayDataFrame,
    ) -> Result<(), CoreError> {
        let delivery = {
            let st = self.lock_state();
            let peer = match rd.to_device {
                Some(to_dev) => st
                    .pairings
                    .get(&conn.id)
                    .and_then(|own| own.get(&device_id_to_hex(&to_dev)))
                    .cloned(),
                None => st.most_recent_pairing.get(&conn.id).cloned(),
            };
            let Some(peer) = peer else {
                return Ok(());
            };
            let Some(sender_device) = st.initiator_of(conn.id, rd.from_device.as_ref()) else {
                return Ok(());
            };
            if let Some(claimed_from) = rd.from_device {
                let reciprocal_matches = st
                    .pairings
                    .get(&peer.id)
                    .and_then(|p_own| p_own.get(&device_id_to_hex(&claimed_from)))
                    .is_some_and(|target| target.id == conn.id);
                if !reciprocal_matches {
                    return Ok(());
                }
            }
            (
                peer,
                Frame::RelayData(RelayDataFrame {
                    payload: rd.payload.clone(),
                    to_device: rd.to_device,
                    from_device: Some(sender_device),
                }),
            )
        };
        forward(&delivery.0, delivery.1).await;
        Ok(())
    }

    async fn handle_mailbox_frame(
        &self,
        conn: &HubConnection,
        frame: &Frame,
    ) -> Result<(), CoreError> {
        let Some(mailbox) = &self.options.mailbox else {
            return Ok(());
        };
        let proving = self.proving.read().await;
        let written = match frame {
            Frame::DataHave(have) => Some(have.peer),
            Frame::DataEntries(entries) => Some(entries.peer),
            Frame::DataReset(reset) => Some(reset.peer),
            _ => None,
        };
        // Whatever the settings, only its owner empties a log.
        let resets = matches!(frame, Frame::DataReset(_));
        let (own, proven) = {
            let st = self.lock_state();
            let proven: Vec<DeviceId> = st
                .proofs
                .get(&conn.id)
                .map(|proofs| proofs.devices.clone())
                .unwrap_or_default();
            (st.connection_device.get(&conn.id).copied(), proven)
        };
        // A device this connection has proven is its own whatever it has announced.
        let sender = written
            .filter(|device| proven.contains(device))
            .or(own)
            .or(proven.first().copied());
        if let Some(written) = written.filter(|device| !proven.contains(device)) {
            let refused = match &self.options.device_proof {
                _ if resets => true,
                Some(options) if sender == Some(written) => {
                    options.required_for_writes
                        || self.lock_state().is_proven(&written)
                        || options.proven.contains(&written).await?
                }
                _ => false,
            };
            if refused {
                let held = self.lock_state().hold(conn.id, frame);
                if held != Held::Waits {
                    self.report_unproven_write(conn);
                }
                return Ok(());
            }
        }
        let mut added = matches!(frame, Frame::DataEntries(entries) if !entries.entries.is_empty());
        let from = sender.map(|device| MailboxSender {
            device,
            source: conn.conn.source(),
            now_ms: self.options.clock.now_unix_ms(),
            proven: self.options.device_proof.as_ref().map(|o| &o.proven),
        });
        let reply = mailbox
            .handle(from.as_ref(), frame, |reason| {
                added = false;
                if let Some(cb) = &self.options.on_mailbox_refused {
                    cb(MailboxRefusal {
                        device: sender,
                        reason,
                    });
                }
            })
            .await?;
        // Whoever has a log here stays protected, however many devices have proven themselves.
        if let (Some(options), Some(owner)) = (&self.options.device_proof, sender) {
            if added && proven.contains(&owner) {
                options.proven.remember_owner(&owner).await?;
            }
        }
        drop(proving);
        if let Some(reply_frame) = reply {
            let _ = conn.send(reply_frame).await;
        }
        Ok(())
    }

    /// Exports the serialisable relay state for `conn`, or `None` when it has
    /// neither gossiped an advert nor been challenged. Frames that wait for a proof are not part of it.
    #[must_use]
    pub fn export_connection(&self, conn: &HubConnection) -> Option<RelayConnectionState> {
        let st = self.lock_state();
        let device = st.connection_device.get(&conn.id).copied();
        let proofs = st.proofs.get(&conn.id);
        if device.is_none() && proofs.is_none() {
            return None;
        }
        let mut adverts = Vec::new();
        for key in &st.device_order {
            if let Some(reg) = st.devices.get(key) {
                if reg.connection.id == conn.id {
                    adverts.push(reg.advert.clone());
                }
            }
        }
        let own = st.pairings.get(&conn.id);
        let mut paired_devices = Vec::new();
        let mut most_recent_device = None;
        let recent_peer = st.most_recent_pairing.get(&conn.id);
        if let Some(map) = own {
            for (hex, peer) in map {
                if let Some(dev) = device_id_from_hex(hex) {
                    paired_devices.push(dev);
                    if most_recent_device.is_none()
                        && recent_peer.is_some_and(|rp| rp.id == peer.id)
                    {
                        most_recent_device = Some(dev);
                    }
                }
            }
        }
        Some(RelayConnectionState {
            device,
            adverts,
            paired_devices,
            most_recent_device,
            challenge: proofs.and_then(|proofs| proofs.challenge),
            proven_devices: proofs
                .map(|proofs| proofs.devices.clone())
                .unwrap_or_default(),
        })
    }

    /// Restores connections and pairings persisted from an earlier hub instance. Before the hub handles its next frame, a device that has proven itself is taken from every connection whose state does not say that it has proven the device.
    pub fn restore_connections(&self, entries: &[RelayConnectionRestore]) {
        let now_ms = self.options.clock.now_unix_ms();
        let mut st = self.lock_state();
        st.restored_unchecked = true;
        let mut by_device: HashMap<String, HubConnection> = HashMap::new();
        for entry in entries {
            st.ensure_connection(&entry.connection);
            // One that was never challenged is on its next frame.
            if entry.state.challenge.is_some() || !entry.state.proven_devices.is_empty() {
                st.proofs.insert(
                    entry.connection.id,
                    ConnectionProofs {
                        challenge: entry.state.challenge,
                        devices: entry.state.proven_devices.clone(),
                        source: entry.connection.conn.source(),
                        ..ConnectionProofs::default()
                    },
                );
            }
            if let Some(device) = entry.state.device {
                st.connection_device.insert(entry.connection.id, device);
                by_device.insert(device_id_to_hex(&device), entry.connection.clone());
            }
            for advert in &entry.state.adverts {
                st.set_device_registration(
                    device_id_to_hex(&advert.device),
                    Registration {
                        connection: entry.connection.clone(),
                        advert: advert.clone(),
                        heard_at_ms: now_ms,
                    },
                );
            }
        }
        for entry in entries {
            for advert in &entry.state.adverts {
                let key = device_id_to_hex(&advert.device);
                by_device
                    .entry(key)
                    .or_insert_with(|| entry.connection.clone());
            }
        }
        for entry in entries {
            for paired in &entry.state.paired_devices {
                let key = device_id_to_hex(paired);
                if let Some(peer) = by_device.get(&key) {
                    st.pairings
                        .entry(entry.connection.id)
                        .or_default()
                        .insert(key, peer.clone());
                }
            }
        }
        for entry in entries {
            if let Some(recent) = &entry.state.most_recent_device {
                if let Some(peer) = by_device.get(&device_id_to_hex(recent)) {
                    st.most_recent_pairing
                        .insert(entry.connection.id, peer.clone());
                }
            }
        }
    }

    /// Clears all in-memory registry and pairing state.
    pub fn stop(&self) {
        let mut st = self.lock_state();
        *st = HubState::default();
    }
}

#[cfg(all(test, feature = "net"))]
mod tests {
    use super::*;
    use crate::adapters::memory_storage::MemoryStorage;
    use crate::adapters::node_identity::NodeIdentity;
    use crate::adapters::system_clock::SystemClock;
    use crate::adapters::tcp_transport::TcpTransport;
    use crate::domain::advert_extension_policy::AdvertExtensionPolicy;
    use crate::domain::hub_mailbox::{HubMailbox, MailboxLimits};
    use crate::domain::peer_advert::sign_peer_advert;
    use crate::domain::proven_devices::ProvenLimits;
    use crate::domain::self_advert::{build_self_advert, EARLIEST_PLAUSIBLE_SECONDS};
    use crate::domain::session::{HandlerRegistry, Session, SessionEvent};
    use crate::ports::{ListenGuard, Transport};
    use tokio::sync::mpsc;
    use wire_mesh_wire::data::{DataHaveFrame, DataRequestFrame};
    use wire_mesh_wire::introspection::TopologyPeers;
    use wire_mesh_wire::transport::PingFrame;
    use wire_mesh_wire::value::{CanonicalMap, CborValue};

    async fn make_advert(
        id: &NodeIdentity,
        snapshot_seconds: i64,
        extra_key: Option<(&str, &str)>,
    ) -> PeerAdvert {
        let mut extra = CanonicalMap::new();
        if let Some((k, v)) = extra_key {
            extra
                .insert(k.to_owned(), CborValue::Text(v.to_owned()))
                .expect("insert extra");
        }
        let mut advert = PeerAdvert {
            device: *id.device_id(),
            addresses: vec!["127.0.0.1:4000".to_owned()],
            snapshot_seconds,
            identity_key: id.identity_key().clone(),
            signature: vec![0; 64],
            extra,
        };
        sign_peer_advert(id, &mut advert)
            .await
            .expect("sign advert");
        advert
    }

    #[tokio::test]
    async fn gossip_catch_up_freshness_extension_policy_and_ping() {
        let hub_id = Arc::new(NodeIdentity::generate_ed25519());
        let refused = Arc::new(Mutex::new(Vec::new()));
        let refused_hook = Arc::clone(&refused);
        let policy = AdvertExtensionPolicy::new().allow(
            "presence/status",
            Arc::new(|v| matches!(v, CborValue::Text(_))),
        );
        let mut opts = RelayHubOptions::new(hub_id, Arc::new(SystemClock));
        opts.extension_policy = Some(policy);
        opts.on_advert_refused = Some(Arc::new(move |r| {
            refused_hook.lock().expect("lock").push(r);
        }));
        let hub = Arc::new(RelayHub::new(opts));

        let tcp = TcpTransport::new();
        let hub_clone = Arc::clone(&hub);
        let guard: Box<dyn ListenGuard> = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let h = Arc::clone(&hub_clone);
                    tokio::spawn(async move {
                        let _ = h.handle_connection(conn).await;
                    });
                }),
            )
            .await
            .expect("listen");

        let alice_id = NodeIdentity::generate_ed25519();
        let bob_id = NodeIdentity::generate_ed25519();

        let mut alice_conn = tcp.connect(&guard.address()).await.expect("alice connect");
        let mut alice_rx = alice_conn.receive().expect("alice rx");

        // Send a disallowed extension first -> refused and nothing registered.
        let bad_advert = make_advert(&alice_id, 10, Some(("custom/bad", "nope"))).await;
        alice_conn
            .send(Frame::Gossip(GossipFrame {
                peers: vec![bad_advert],
            }))
            .await
            .expect("send bad advert");
        // Verify bare Ping replies with Pong while connection stays open.
        alice_conn.send(Frame::Ping(PingFrame)).await.expect("ping");
        assert_eq!(
            next_frame(&mut alice_rx).await,
            Some(Frame::Pong(PongFrame))
        );
        assert_eq!(refused.lock().expect("lock").len(), 1);

        // Send valid advert for Alice.
        let alice_advert = make_advert(&alice_id, 11, Some(("presence/status", "ok"))).await;
        alice_conn
            .send(Frame::Gossip(GossipFrame {
                peers: vec![alice_advert.clone()],
            }))
            .await
            .expect("send alice advert");

        // Bob connects later and should receive catch-up containing Alice, while Alice receives Bob.
        let mut bob_conn = tcp.connect(&guard.address()).await.expect("bob connect");
        let mut bob_rx = bob_conn.receive().expect("bob rx");
        let bob_advert = make_advert(&bob_id, 20, None).await;
        bob_conn
            .send(Frame::Gossip(GossipFrame {
                peers: vec![bob_advert.clone()],
            }))
            .await
            .expect("send bob advert");

        assert_eq!(
            next_frame(&mut alice_rx).await,
            Some(Frame::Gossip(GossipFrame {
                peers: vec![bob_advert],
            }))
        );
        assert_eq!(
            next_frame(&mut bob_rx).await,
            Some(Frame::Gossip(GossipFrame {
                peers: vec![alice_advert],
            }))
        );

        alice_conn.close().await.expect("close alice");
        bob_conn.close().await.expect("close bob");
    }

    /// A connection whose peer has gone once `gone` is set, though the hub has not noticed yet: every send then fails.
    struct Leaving {
        gone: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl Connection for Leaving {
        async fn send(&self, _frame: Frame) -> Result<(), CoreError> {
            if self.gone.load(Ordering::SeqCst) {
                return Err(CoreError::Transport("the peer has gone".to_owned()));
            }
            Ok(())
        }

        fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
            Err(CoreError::Transport("not received from here".to_owned()))
        }

        async fn close(&mut self) -> Result<(), CoreError> {
            Ok(())
        }
    }

    /// A device that is still sending to one that has just left keeps its own connection, and with it its place in the directory and its other pairings.
    #[tokio::test]
    async fn a_sender_keeps_its_connection_when_the_device_it_reaches_has_gone() {
        let hub = Arc::new(plain_hub());
        let leaving_id = NodeIdentity::generate_ed25519();
        let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let leaving = hub.register_connection(Arc::new(Leaving {
            gone: Arc::clone(&gone),
        }));
        let gossip = |advert| {
            Frame::Gossip(GossipFrame {
                peers: vec![advert],
            })
        };
        hub.on_frame(&leaving, &gossip(make_advert(&leaving_id, 10, None).await))
            .await
            .expect("register");

        let tcp = TcpTransport::new();
        let serving = Arc::clone(&hub);
        let guard = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let hub = Arc::clone(&serving);
                    tokio::spawn(async move {
                        let _ = hub.handle_connection(conn).await;
                    });
                }),
            )
            .await
            .expect("listen");
        let sender_id = NodeIdentity::generate_ed25519();
        let mut sender = tcp.connect(&guard.address()).await.expect("connect");
        let mut received = sender.receive().expect("receive");
        let connect = Frame::RelayConnect(RelayConnectFrame {
            target_device: *leaving_id.device_id(),
            source_device: None,
        });
        let data = Frame::RelayData(RelayDataFrame {
            payload: vec![1],
            to_device: Some(*leaving_id.device_id()),
            from_device: None,
        });
        for frame in [
            gossip(make_advert(&sender_id, 10, None).await),
            connect.clone(),
            Frame::Ping(PingFrame),
        ] {
            sender.send(frame).await.expect("send");
        }
        // The answer to the ping shows the pairing was made while the device was still there.
        while next_frame(&mut received).await.expect("open") != Frame::Pong(PongFrame) {}

        gone.store(true, Ordering::SeqCst);
        for frame in [data, connect] {
            sender.send(frame).await.expect("send");
            sender.send(Frame::Ping(PingFrame)).await.expect("ping");
            assert_eq!(
                next_frame(&mut received).await,
                Some(Frame::Pong(PongFrame)),
                "the hub closed the sender's connection"
            );
        }
    }

    #[tokio::test]
    async fn live_two_peer_session_relayed_and_mailbox_catchup() {
        let hub_id = Arc::new(NodeIdentity::generate_ed25519());
        let hub_storage = Arc::new(MemoryStorage::new());
        let mut opts = RelayHubOptions::new(hub_id, Arc::new(SystemClock));
        opts.mailbox = Some(HubMailbox::new(
            Arc::clone(&hub_storage) as Arc<dyn crate::ports::KeyValueStorage>,
            MailboxLimits::default(),
        ));
        let hub = Arc::new(RelayHub::new(opts));

        let tcp = TcpTransport::new();
        let hub_clone = Arc::clone(&hub);
        let guard = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let h = Arc::clone(&hub_clone);
                    tokio::spawn(async move {
                        let _ = h.handle_connection(conn).await;
                    });
                }),
            )
            .await
            .expect("listen");

        // Alice stores an entry into the hub mailbox and relays data to Bob.
        let alice_id = Arc::new(NodeIdentity::generate_ed25519());
        let bob_id = Arc::new(NodeIdentity::generate_ed25519());
        let alice_dev = *alice_id.device_id();
        let bob_dev = *bob_id.device_id();

        let mut alice_c = tcp.connect(&guard.address()).await.expect("alice connect");
        let mut a_rx = alice_c.receive().expect("a rx");

        // Gossip Alice first and wait for Ping/Pong so her registration completes before Bob connects, avoiding an interleaved forward-plus-catchup duplicate.
        let topo = TopologyPeers::default();
        let a_adv = build_self_advert(
            alice_id.as_ref(),
            &[],
            EARLIEST_PLAUSIBLE_SECONDS + 100,
            &[],
            &topo,
        )
        .await
        .expect("a adv");
        let b_adv = build_self_advert(
            bob_id.as_ref(),
            &[],
            EARLIEST_PLAUSIBLE_SECONDS + 100,
            &[],
            &topo,
        )
        .await
        .expect("b adv");

        alice_c
            .send(Frame::Gossip(GossipFrame { peers: vec![a_adv] }))
            .await
            .expect("a gossip");
        alice_c.send(Frame::Ping(PingFrame)).await.expect("a ping");
        assert_eq!(next_frame(&mut a_rx).await, Some(Frame::Pong(PongFrame)));

        let mut bob_c = tcp.connect(&guard.address()).await.expect("bob connect");
        let mut b_rx = bob_c.receive().expect("b rx");
        bob_c
            .send(Frame::Gossip(GossipFrame { peers: vec![b_adv] }))
            .await
            .expect("b gossip");
        // Drain initial cross-gossip/catch-up frames.
        assert!(matches!(
            next_frame(&mut a_rx).await,
            Some(Frame::Gossip(_))
        ));
        assert!(matches!(
            next_frame(&mut b_rx).await,
            Some(Frame::Gossip(_))
        ));

        // Alice pairs to Bob and sends relay-data, then Alice deposits a DataHave to the hub mailbox.
        alice_c
            .send(Frame::RelayConnect(RelayConnectFrame {
                target_device: bob_dev,
                source_device: None,
            }))
            .await
            .expect("relay-connect");
        assert_eq!(
            next_frame(&mut b_rx).await,
            Some(Frame::RelayInbound(RelayInboundFrame {
                source_device: alice_dev,
                target_device: Some(bob_dev),
            }))
        );
        alice_c
            .send(Frame::RelayData(RelayDataFrame {
                payload: b"cipher-bytes".to_vec(),
                to_device: Some(bob_dev),
                from_device: None,
            }))
            .await
            .expect("relay-data");
        assert_eq!(
            next_frame(&mut b_rx).await,
            Some(Frame::RelayData(RelayDataFrame {
                payload: b"cipher-bytes".to_vec(),
                to_device: Some(bob_dev),
                from_device: Some(alice_dev),
            }))
        );

        // Alice announces her entry to the hub mailbox and receives DataRequest back.
        alice_c
            .send(Frame::DataHave(DataHaveFrame {
                peer: alice_dev,
                head_seq: 1,
            }))
            .await
            .expect("data-have");
        assert_eq!(
            next_frame(&mut a_rx).await,
            Some(Frame::DataRequest(DataRequestFrame {
                peer: alice_dev,
                from_seq: 0,
            }))
        );
        alice_c
            .send(Frame::DataEntries(wire_mesh_wire::data::DataEntriesFrame {
                peer: alice_dev,
                from_seq: 0,
                entries: vec![b"offline-msg".to_vec()],
            }))
            .await
            .expect("data-entries");
        alice_c.close().await.expect("close alice");

        // Bob fetches Alice's log from the hub mailbox even after Alice disconnected.
        bob_c
            .send(Frame::DataRequest(DataRequestFrame {
                peer: alice_dev,
                from_seq: 0,
            }))
            .await
            .expect("bob data-request");
        assert_eq!(
            next_frame(&mut b_rx).await,
            Some(Frame::DataEntries(wire_mesh_wire::data::DataEntriesFrame {
                peer: alice_dev,
                from_seq: 0,
                entries: vec![b"offline-msg".to_vec()],
            }))
        );
        bob_c.close().await.expect("close bob");

        // Also test full Session -> TcpTransport round-trip handshake over direct connection works cleanly alongside RelayHub.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let direct_guard = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");
        let c_conn = tcp.connect(&direct_guard.address()).await.expect("c conn");
        let s_conn = rx.recv().await.expect("s conn");
        let domains = vec!["core/management".to_owned()];
        let (s_sess, mut s_events) =
            Session::accept(s_conn, domains.clone(), HandlerRegistry::new())
                .await
                .expect("s sess");
        let (c_sess, mut c_events) = Session::accept(c_conn, domains, HandlerRegistry::new())
            .await
            .expect("c sess");
        assert!(matches!(
            s_events.recv().await,
            Some(SessionEvent::HandshakeNegotiated { .. })
        ));
        assert!(matches!(
            c_events.recv().await,
            Some(SessionEvent::HandshakeNegotiated { .. })
        ));
        drop((s_sess, c_sess));
    }

    #[tokio::test]
    async fn export_and_restore_connections_and_fronting_uplink() {
        let hub_id = Arc::new(NodeIdentity::generate_ed25519());
        let upstream = Arc::new(RelayHub::new(RelayHubOptions::new(
            Arc::clone(&hub_id) as Arc<dyn Identity>,
            Arc::new(SystemClock),
        )));
        let gateway = Arc::new(RelayHub::new(RelayHubOptions::new(
            hub_id,
            Arc::new(SystemClock),
        )));

        let tcp = TcpTransport::new();
        let up_clone = Arc::clone(&upstream);
        let up_guard = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let h = Arc::clone(&up_clone);
                    tokio::spawn(async move {
                        let _ = h.handle_connection(conn).await;
                    });
                }),
            )
            .await
            .expect("up listen");

        let gw_clone = Arc::clone(&gateway);
        let gw_guard = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let h = Arc::clone(&gw_clone);
                    tokio::spawn(async move {
                        let _ = h.handle_connection(conn).await;
                    });
                }),
            )
            .await
            .expect("gw listen");

        let remote_id = NodeIdentity::generate_ed25519();
        let local_id = NodeIdentity::generate_ed25519();

        let mut remote_c = tcp
            .connect(&up_guard.address())
            .await
            .expect("remote connect");
        let mut remote_rx = remote_c.receive().expect("remote rx");
        remote_c
            .send(Frame::Gossip(GossipFrame {
                peers: vec![make_advert(&remote_id, 1, None).await],
            }))
            .await
            .expect("remote gossip");

        let gw_uplink = tcp
            .connect(&up_guard.address())
            .await
            .expect("uplink connect");
        let gw_for_task = Arc::clone(&gateway);
        let uplink_task = tokio::spawn(async move { gw_for_task.handle_uplink(gw_uplink).await });

        let mut local_c = tcp
            .connect(&gw_guard.address())
            .await
            .expect("local connect");
        let mut local_rx = local_c.receive().expect("local rx");
        local_c
            .send(Frame::Gossip(GossipFrame {
                peers: vec![make_advert(&local_id, 2, None).await],
            }))
            .await
            .expect("local gossip");

        // Wait until remote hears local via uplink forwarding, and local hears remote.
        assert_eq!(
            next_frame(&mut remote_rx).await.map(|f| match f {
                Frame::Gossip(g) => g.peers[0].device,
                _ => DeviceId([0; 32]),
            }),
            Some(*local_id.device_id())
        );
        assert_eq!(
            next_frame(&mut local_rx).await.map(|f| match f {
                Frame::Gossip(g) => g.peers[0].device,
                _ => DeviceId([0; 32]),
            }),
            Some(*remote_id.device_id())
        );

        // Local connects to Remote across the gateway uplink.
        local_c
            .send(Frame::RelayConnect(RelayConnectFrame {
                target_device: *remote_id.device_id(),
                source_device: None,
            }))
            .await
            .expect("connect remote");
        assert_eq!(
            next_frame(&mut remote_rx).await,
            Some(Frame::RelayInbound(RelayInboundFrame {
                source_device: *local_id.device_id(),
                target_device: Some(*remote_id.device_id()),
            }))
        );
        local_c
            .send(Frame::RelayData(RelayDataFrame {
                payload: b"across-uplink".to_vec(),
                to_device: Some(*remote_id.device_id()),
                from_device: None,
            }))
            .await
            .expect("send across uplink");
        assert_eq!(
            next_frame(&mut remote_rx).await,
            Some(Frame::RelayData(RelayDataFrame {
                payload: b"across-uplink".to_vec(),
                to_device: Some(*remote_id.device_id()),
                from_device: Some(*local_id.device_id()),
            }))
        );

        // Verify export/restore preserves state in a successor hub.
        let dummy1: Arc<dyn Connection> =
            Arc::from(tcp.connect(&up_guard.address()).await.expect("d1"));
        let dummy2: Arc<dyn Connection> =
            Arc::from(tcp.connect(&up_guard.address()).await.expect("d2"));
        let hub1 = plain_hub();
        let h1 = hub1.register_connection(Arc::clone(&dummy1));
        let h2 = hub1.register_connection(Arc::clone(&dummy2));
        let adv1 = make_advert(&local_id, 5, None).await;
        let adv2 = make_advert(&remote_id, 5, None).await;
        hub1.on_frame(&h1, &Frame::Gossip(GossipFrame { peers: vec![adv1] }))
            .await
            .expect("g1");
        hub1.on_frame(&h2, &Frame::Gossip(GossipFrame { peers: vec![adv2] }))
            .await
            .expect("g2");
        hub1.on_frame(
            &h1,
            &Frame::RelayConnect(RelayConnectFrame {
                target_device: *remote_id.device_id(),
                source_device: None,
            }),
        )
        .await
        .expect("rc");

        let s1 = hub1.export_connection(&h1).expect("s1");
        let s2 = hub1.export_connection(&h2).expect("s2");
        let hub2 = plain_hub();
        hub2.restore_connections(&[
            RelayConnectionRestore {
                connection: h1.clone(),
                state: s1,
            },
            RelayConnectionRestore {
                connection: h2.clone(),
                state: s2,
            },
        ]);
        let exported2 = hub2.export_connection(&h1).expect("re-exported");
        assert_eq!(exported2.paired_devices, vec![*remote_id.device_id()]);

        local_c.close().await.expect("close local");
        remote_c.close().await.expect("close remote");
        uplink_task.abort();
    }

    /// A connection that records what the hub sends it.
    #[derive(Clone, Default)]
    struct Recorded(Arc<Mutex<Vec<Frame>>>);

    #[async_trait::async_trait]
    impl Connection for Recorded {
        async fn send(&self, frame: Frame) -> Result<(), CoreError> {
            self.0.lock().expect("frames").push(frame);
            Ok(())
        }

        fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
            Err(CoreError::Transport("not received from here".to_owned()))
        }

        async fn close(&mut self) -> Result<(), CoreError> {
            Ok(())
        }
    }

    impl Recorded {
        /// The adverts sent here since this was last asked.
        fn adverts(&self) -> Vec<PeerAdvert> {
            std::mem::take(&mut *self.0.lock().expect("frames"))
                .into_iter()
                .filter_map(|frame| match frame {
                    Frame::Gossip(gossip) => Some(gossip.peers),
                    _ => None,
                })
                .flatten()
                .collect()
        }
    }

    async fn adverts_of(devices: usize) -> Vec<PeerAdvert> {
        let mut adverts = Vec::new();
        for _ in 0..devices {
            adverts.push(make_advert(&NodeIdentity::generate_ed25519(), 10, None).await);
        }
        adverts
    }

    fn plain_hub() -> RelayHub {
        hub_at(Arc::new(SystemClock))
    }

    fn hub_at(clock: Arc<dyn Clock>) -> RelayHub {
        let identity = Arc::new(NodeIdentity::generate_ed25519());
        RelayHub::new(RelayHubOptions::new(identity, clock))
    }

    /// A clock that moves only when it is told to.
    #[derive(Default)]
    struct Stopped(AtomicU64);

    impl Clock for Stopped {
        fn now_unix_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    const LIMITS: fn() -> AdvertLimits = AdvertLimits::default;

    async fn gossip(hub: &RelayHub, from: &HubConnection, peers: Vec<PeerAdvert>) {
        hub.on_frame(from, &Frame::Gossip(GossipFrame { peers }))
            .await
            .expect("gossip");
    }

    fn held(hub: &RelayHub, by: &HubConnection) -> Vec<PeerAdvert> {
        hub.export_connection(by).expect("registered").adverts
    }

    #[tokio::test]
    async fn one_frame_registers_a_bounded_number_of_devices() {
        let hub = plain_hub();
        let receiver = Recorded::default();
        let sending = hub.register_connection(Arc::new(Recorded::default()));
        let _receiving = hub.register_connection(Arc::new(receiver.clone()));
        let peers = adverts_of(300).await;
        gossip(&hub, &sending, peers.clone()).await;
        assert_eq!(receiver.adverts(), peers[..LIMITS().max_devices]);
    }

    #[tokio::test]
    async fn one_connection_registers_a_bounded_number_of_devices() {
        let clock = Arc::new(Stopped::default());
        let hub = hub_at(clock.clone());
        let sending = hub.register_connection(Arc::new(Recorded::default()));
        let peers = adverts_of(LIMITS().max_devices + 2).await;
        for advert in &peers {
            gossip(&hub, &sending, vec![advert.clone()]).await;
        }
        let most = LIMITS().max_devices;
        assert_eq!(held(&hub, &sending), peers[..most]);

        // Once the others have gone quiet, one of them gives way, and never the device the connection goes by.
        clock.0.store(STALE_DEVICE_MS, Ordering::SeqCst);
        gossip(&hub, &sending, vec![peers[most].clone()]).await;
        let now_held = held(&hub, &sending);
        assert_eq!(now_held.len(), most);
        assert_eq!(now_held.first(), peers.first());
        assert_eq!(now_held.last(), Some(&peers[most]));
        // A device already registered is always heard.
        for advert in &now_held {
            gossip(&hub, &sending, vec![advert.clone()]).await;
        }
        gossip(&hub, &sending, vec![peers[most + 1].clone()]).await;
        assert_eq!(held(&hub, &sending), now_held);
    }

    #[tokio::test]
    async fn a_device_that_gives_way_takes_its_pairings_with_it() {
        let clock = Arc::new(Stopped::default());
        let hub = hub_at(clock.clone());
        let gateway = hub.register_connection(Arc::new(Recorded::default()));
        let client = hub.register_connection(Arc::new(Recorded::default()));
        let peers = adverts_of(LIMITS().max_devices + 1).await;
        let (last, behind) = peers.split_last().expect("devices");
        gossip(&hub, &client, adverts_of(1).await).await;
        gossip(&hub, &gateway, behind[..1].to_vec()).await;
        gossip(&hub, &gateway, behind[1..2].to_vec()).await;
        clock.0.store(1, Ordering::SeqCst);
        gossip(&hub, &gateway, behind[2..].to_vec()).await;
        for paired in &behind[..2] {
            hub.on_frame(
                &client,
                &Frame::RelayConnect(RelayConnectFrame {
                    target_device: paired.device,
                    source_device: None,
                }),
            )
            .await
            .expect("pair");
        }
        clock.0.store(STALE_DEVICE_MS, Ordering::SeqCst);
        gossip(&hub, &gateway, vec![last.clone()]).await;
        let state = hub.export_connection(&client).expect("registered");
        assert_eq!(state.paired_devices, [behind[0].device]);
        assert_eq!(state.most_recent_device, Some(behind[0].device));
    }

    #[tokio::test]
    async fn an_advert_longer_than_a_directory_admits_is_not_forwarded() {
        let hub = plain_hub();
        let receiver = Recorded::default();
        let sending = hub.register_connection(Arc::new(Recorded::default()));
        let _receiving = hub.register_connection(Arc::new(receiver.clone()));
        let id = NodeIdentity::generate_ed25519();
        let long = "x".repeat(crate::domain::gossip_directory::MAX_ADVERT_BYTES);
        let peers = vec![
            make_advert(&id, 10, Some(("test/note", &long))).await,
            make_advert(&NodeIdentity::generate_ed25519(), 10, None).await,
        ];
        gossip(&hub, &sending, peers.clone()).await;
        assert_eq!(receiver.adverts(), peers[1..]);
    }

    #[tokio::test]
    async fn one_connection_is_heard_at_a_bounded_rate() {
        let clock = Arc::new(Stopped::default());
        let hub = hub_at(clock.clone());
        let receiver = Recorded::default();
        let sending = hub.register_connection(Arc::new(Recorded::default()));
        let _receiving = hub.register_connection(Arc::new(receiver.clone()));
        let (burst, per_second) = (LIMITS().burst as usize, LIMITS().per_second as usize);
        let advert = make_advert(&NodeIdentity::generate_ed25519(), 10, None).await;
        for (seconds, heard) in [(0, burst), (1, per_second), (3_600, burst)] {
            clock.0.fetch_add(seconds * MS_PER_SECOND, Ordering::SeqCst);
            for _ in 0..burst + 10 {
                gossip(&hub, &sending, vec![advert.clone()]).await;
            }
            assert_eq!(receiver.adverts().len(), heard, "after {seconds}s");
        }
    }

    /// Whether a client can read every frame `connection` was sent.
    fn all_readable(connection: &Recorded) -> bool {
        let frames = connection.0.lock().expect("frames");
        assert!(!frames.is_empty());
        frames
            .iter()
            .all(|frame| decode_frame(&encode_frame(frame)).as_ref() == Ok(frame))
    }

    #[tokio::test]
    async fn adverts_that_are_each_readable_are_sent_on_in_frames_that_are() {
        let hub = plain_hub();
        let (early, late) = (Recorded::default(), Recorded::default());
        let sending = hub.register_connection(Arc::new(Recorded::default()));
        let _early = hub.register_connection(Arc::new(early.clone()));
        // As many items as an admissible advert can hold.
        let mut peers = Vec::new();
        for _ in 0..8 {
            let id = NodeIdentity::generate_ed25519();
            let mut advert = make_advert(&id, 10, None).await;
            advert.addresses = vec![String::new(); 16_000];
            sign_peer_advert(&id, &mut advert).await.expect("sign");
            peers.push(advert);
        }
        for advert in &peers[..4] {
            gossip(&hub, &sending, vec![advert.clone()]).await;
        }
        gossip(&hub, &sending, peers[4..].to_vec()).await;
        assert!(all_readable(&early));
        assert_eq!(early.adverts(), peers);

        let joining = hub.register_connection(Arc::new(late.clone()));
        gossip(&hub, &joining, adverts_of(1).await).await;
        assert!(all_readable(&late));
        assert_eq!(late.adverts(), peers);

        let uplink = Recorded::default();
        let _ = hub.handle_uplink(Box::new(Upstream(uplink.clone()))).await;
        assert!(all_readable(&uplink));
        assert_eq!(uplink.adverts().len(), peers.len() + 1);
    }

    /// An uplink that is recorded as it is announced to, and then ends.
    struct Upstream(Recorded);

    #[async_trait::async_trait]
    impl Connection for Upstream {
        async fn send(&self, frame: Frame) -> Result<(), CoreError> {
            self.0.send(frame).await
        }

        fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
            Ok(Box::pin(tokio_stream::empty()))
        }

        async fn close(&mut self) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn an_uplink_announces_as_many_devices_as_a_directory_holds() {
        let hub = plain_hub();
        let uplink = HubConnection::new(Arc::new(Recorded::default()));
        {
            let mut state = hub.lock_state();
            state.uplink = Some(uplink.clone());
            state.ensure_connection(&uplink);
        }
        let peers = adverts_of(LIMITS().burst as usize + 1).await;
        gossip(&hub, &uplink, peers.clone()).await;
        assert_eq!(held(&hub, &uplink), peers);
    }

    const HUB: &str = "hub.example.com";

    /// A hub that has its clients prove their devices, and its record of those that have.
    fn proving_hub(limits: ProvenLimits, mailbox: MailboxLimits) -> (RelayHub, ProvenDevices) {
        let storage = Arc::new(MemoryStorage::new());
        let proven = ProvenDevices::new(storage.clone(), limits);
        let mut options = RelayHubOptions::new(
            Arc::new(NodeIdentity::generate_ed25519()),
            // It stands still, so a connection has its burst of adverts and no more.
            Arc::new(Stopped::default()),
        );
        options.mailbox = Some(HubMailbox::new(storage, mailbox));
        options.device_proof = Some(DeviceProofOptions {
            hub_names: vec![HUB.to_owned()],
            proven: proven.clone(),
            required_for_writes: false,
        });
        (RelayHub::new(options), proven)
    }

    const NOTHING_NEW: fn() -> ProvenLimits = || ProvenLimits {
        devices: 0,
        ..ProvenLimits::default()
    };

    /// A recorded connection that comes from somewhere.
    #[derive(Clone)]
    struct Placed(Recorded, Option<SourceTag>);

    #[async_trait::async_trait]
    impl Connection for Placed {
        async fn send(&self, frame: Frame) -> Result<(), CoreError> {
            self.0.send(frame).await
        }

        fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
            self.0.receive()
        }

        async fn close(&mut self) -> Result<(), CoreError> {
            Ok(())
        }

        fn source(&self) -> Option<SourceTag> {
            self.1
        }
    }

    /// A connection the hub has challenged.
    struct Challenged {
        connection: HubConnection,
        sent: Recorded,
        challenge: DeviceChallengeFrame,
    }

    impl Challenged {
        async fn by(hub: &RelayHub, source: Option<SourceTag>) -> Self {
            let sent = Recorded::default();
            let connection = hub.register_connection(Arc::new(Placed(sent.clone(), source)));
            hub.challenge(&connection).await.expect("challenge");
            let first = sent.0.lock().expect("frames").pop();
            let Some(Frame::DeviceChallenge(challenge)) = first else {
                panic!("no challenge but {first:?}");
            };
            Self {
                connection,
                sent,
                challenge,
            }
        }

        async fn send(&self, hub: &RelayHub, frame: Frame) {
            hub.on_frame(&self.connection, &frame).await.expect("frame");
        }

        async fn prove(&self, hub: &RelayHub, identity: &NodeIdentity) {
            let proof = prove_device(identity, &self.challenge, HUB).await;
            self.send(hub, Frame::DeviceProof(proof.expect("prove")))
                .await;
        }

        /// Everything but gossip sent here since this was last asked.
        fn answers(&self) -> Vec<Frame> {
            std::mem::take(&mut *self.sent.0.lock().expect("frames"))
                .into_iter()
                .filter(|frame| !matches!(frame, Frame::Gossip(_)))
                .collect()
        }
    }

    fn entries(of: &NodeIdentity, from_seq: u64, entry: &[u8]) -> Frame {
        Frame::DataEntries(wire_mesh_wire::data::DataEntriesFrame {
            peer: *of.device_id(),
            from_seq,
            entries: vec![entry.to_vec()],
        })
    }

    fn reset(of: &NodeIdentity) -> Frame {
        Frame::DataReset(wire_mesh_wire::data::DataResetFrame {
            peer: *of.device_id(),
        })
    }

    fn have(of: &NodeIdentity, head_seq: u64) -> Frame {
        Frame::DataHave(DataHaveFrame {
            peer: *of.device_id(),
            head_seq,
        })
    }

    #[tokio::test]
    async fn a_connection_registers_every_device_it_announced_and_proves() {
        let (hub, proven) = proving_hub(ProvenLimits::default(), MailboxLimits::default());
        // As many as it can both announce and prove at once.
        let identities: Vec<_> = (0..LIMITS().max_devices)
            .map(|_| NodeIdentity::generate_ed25519())
            .collect();
        let mut adverts = Vec::new();
        for identity in &identities {
            let device = identity.device_id();
            proven.remember_owner(device).await.expect("remember");
            adverts.push(make_advert(identity, 10, None).await);
        }
        let client = Challenged::by(&hub, None).await;
        gossip(&hub, &client.connection, adverts.clone()).await;
        assert!(held(&hub, &client.connection).is_empty());
        for (at, identity) in identities.iter().enumerate() {
            client.prove(&hub, identity).await;
            assert_eq!(held(&hub, &client.connection), adverts[..=at]);
        }
        assert_eq!(hub.lock_state().held_bytes, 0);
    }

    #[tokio::test]
    async fn a_device_whose_log_is_held_is_recorded_as_soon_as_it_proves_itself() {
        let (hub, proven) = proving_hub(NOTHING_NEW(), MailboxLimits::default());
        let device = NodeIdentity::generate_ed25519();
        let client = Challenged::by(&hub, None).await;
        gossip(
            &hub,
            &client.connection,
            vec![make_advert(&device, 10, None).await],
        )
        .await;
        client.send(&hub, entries(&device, 0, b"entry")).await;
        assert_eq!(proven.contains(device.device_id()).await, Ok(false));
        client.prove(&hub, &device).await;
        assert_eq!(proven.contains(device.device_id()).await, Ok(true));
    }

    #[tokio::test]
    async fn a_restored_connection_keeps_only_what_it_may() {
        let (hub, proven) = proving_hub(ProvenLimits::default(), MailboxLimits::default());
        let [protected, never_proven, here] = [(); 3].map(|()| NodeIdentity::generate_ed25519());
        proven
            .remember_owner(protected.device_id())
            .await
            .expect("remember");
        let other = Challenged::by(&hub, None).await;
        gossip(
            &hub,
            &other.connection,
            vec![make_advert(&here, 10, None).await],
        )
        .await;
        let first = make_advert(&protected, 10, None).await;
        let second = make_advert(&never_proven, 10, None).await;
        for (proven_devices, kept) in [
            (Vec::new(), vec![second.clone()]),
            (
                vec![*protected.device_id()],
                vec![first.clone(), second.clone()],
            ),
        ] {
            let connection = hub.register_connection(Arc::new(Recorded::default()));
            hub.restore_connections(&[RelayConnectionRestore {
                connection: connection.clone(),
                state: RelayConnectionState {
                    device: Some(first.device),
                    adverts: vec![first.clone(), second.clone()],
                    paired_devices: Vec::new(),
                    most_recent_device: None,
                    challenge: Some([7; DEVICE_CHALLENGE_BYTES]),
                    proven_devices,
                },
            }]);
            // Whoever is heard from first.
            other.send(&hub, Frame::Ping(PingFrame)).await;
            let state = hub.export_connection(&connection).expect("state");
            assert_eq!(state.device, kept.first().map(|advert| advert.device));
            assert_eq!(state.adverts, kept);
            assert_eq!(held(&hub, &other.connection).len(), 1);
            hub.on_disconnect(&connection);
        }
    }

    #[tokio::test]
    async fn what_waits_for_proofs_is_bounded_and_whoever_holds_most_makes_room() {
        let (hub, proven) = proving_hub(ProvenLimits::default(), MailboxLimits::default());
        let source = |address: &str| Some(SourceTag::of(address.parse().expect("an address")));
        let [large, small] = [(); 2].map(|()| NodeIdentity::generate_ed25519());
        for identity in [&large, &small] {
            let device = identity.device_id();
            proven.remember_owner(device).await.expect("remember");
        }
        let advert = make_advert(&large, 10, None).await;
        let client = Challenged::by(&hub, source("192.0.2.1")).await;
        gossip(
            &hub,
            &client.connection,
            vec![make_advert(&small, 10, None).await],
        )
        .await;
        client.send(&hub, have(&small, 1)).await;
        let waiting = hub.lock_state().held_bytes;

        let entry = vec![0; HELD_BYTES / 2];
        let mut most = 0;
        for at in 0..HELD_BYTES_IN_ALL / HELD_BYTES * 3 {
            // One source with ever more connections, and some that do not say where they come from.
            let from = source("192.0.2.2").filter(|_| at % 4 != 0);
            let many = Challenged::by(&hub, from).await;
            gossip(&hub, &many.connection, vec![advert.clone()]).await;
            for from_seq in 0..3 {
                many.send(&hub, entries(&large, from_seq, &entry)).await;
            }
            let state = hub.lock_state();
            let counted: usize = state.proofs.values().map(|proofs| proofs.held_bytes).sum();
            assert_eq!(state.held_bytes, counted);
            assert!(state.held_bytes <= HELD_BYTES_IN_ALL);
            most = most.max(state.held_bytes);
        }
        assert!(most > HELD_BYTES_IN_ALL / 2, "{most}");
        assert_eq!(
            hub.lock_state().proofs[&client.connection.id].held_bytes,
            waiting
        );
        client.prove(&hub, &small).await;
        assert_eq!(held(&hub, &client.connection).len(), 1);
        assert!(matches!(client.answers()[..], [Frame::DataRequest(_)]));

        let everyone: Vec<_> = hub.lock_state().connections.clone();
        for connection in everyone {
            hub.on_disconnect(&connection);
        }
        assert_eq!(hub.lock_state().held_bytes, 0);
    }

    #[tokio::test]
    async fn only_its_proven_owner_empties_a_log() {
        let (hub, _) = proving_hub(ProvenLimits::default(), MailboxLimits::default());
        let device = NodeIdentity::generate_ed25519();
        let read = Frame::DataRequest(DataRequestFrame {
            peer: *device.device_id(),
            from_seq: 0,
        });
        let advert = make_advert(&device, 10, None).await;
        let other = Challenged::by(&hub, None).await;
        gossip(&hub, &other.connection, vec![advert.clone()]).await;
        other
            .send(&hub, entries(&device, 0, b"before the proof"))
            .await;
        other.send(&hub, reset(&device)).await;
        other.send(&hub, read.clone()).await;
        assert_eq!(other.answers(), [entries(&device, 0, b"before the proof")]);

        // Proving the device leaves the log as it is, and a reset sent before the proof waits for it.
        let owner = Challenged::by(&hub, None).await;
        owner.send(&hub, reset(&device)).await;
        assert!(owner.answers().is_empty());
        owner.prove(&hub, &device).await;
        assert_eq!(owner.answers(), [have(&device, 0)]);
        owner.send(&hub, entries(&device, 0, b"its own")).await;
        owner.send(&hub, read.clone()).await;
        assert_eq!(owner.answers(), [entries(&device, 0, b"its own")]);
        other.send(&hub, reset(&device)).await;
        owner.send(&hub, read.clone()).await;
        assert_eq!(owner.answers(), [entries(&device, 0, b"its own")]);

        // A hub that has nobody prove anything empties no log.
        let mut options = RelayHubOptions::new(
            Arc::new(NodeIdentity::generate_ed25519()),
            Arc::new(SystemClock),
        );
        options.mailbox = Some(HubMailbox::new(
            Arc::new(MemoryStorage::new()),
            MailboxLimits::default(),
        ));
        let hub = RelayHub::new(options);
        let sent = Recorded::default();
        let connection = hub.register_connection(Arc::new(sent.clone()));
        gossip(&hub, &connection, vec![advert]).await;
        for frame in [entries(&device, 0, b"kept"), reset(&device), read] {
            hub.on_frame(&connection, &frame).await.expect("frame");
        }
        assert_eq!(
            *sent.0.lock().expect("frames"),
            [entries(&device, 0, b"kept")]
        );
    }

    #[tokio::test]
    async fn a_device_that_only_announces_itself_keeps_its_log() {
        const IDLE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
        for announces in [false, true] {
            let clock = Arc::new(Stopped::default());
            let mailbox = HubMailbox::new(
                Arc::new(MemoryStorage::new()),
                MailboxLimits {
                    max_logs: 1,
                    idle_ms: IDLE_MS,
                    ..MailboxLimits::default()
                },
            );
            let identity = Arc::new(NodeIdentity::generate_ed25519());
            let mut options = RelayHubOptions::new(identity, clock.clone());
            options.mailbox = Some(mailbox.clone());
            let hub = RelayHub::new(options);
            let [first, second] = [(); 2].map(|()| NodeIdentity::generate_ed25519());
            let [a, b] = [(); 2].map(|()| hub.register_connection(Arc::new(Recorded::default())));
            gossip(&hub, &a, vec![make_advert(&first, 10, None).await]).await;
            hub.on_frame(&a, &entries(&first, 0, b"kept"))
                .await
                .expect("entries");
            if announces {
                clock.0.store(IDLE_MS - 1, Ordering::SeqCst);
                gossip(&hub, &a, vec![make_advert(&first, 11, None).await]).await;
            }
            clock.0.store(IDLE_MS, Ordering::SeqCst);
            gossip(&hub, &b, vec![make_advert(&second, 10, None).await]).await;
            hub.on_frame(&b, &entries(&second, 0, b"new"))
                .await
                .expect("entries");
            let kept = mailbox.holds_log_of(first.device_id()).await;
            assert_eq!(kept, Ok(announces));
        }
    }

    #[tokio::test]
    async fn a_full_record_admits_only_the_devices_whose_logs_are_held() {
        let (hub, proven) = proving_hub(
            NOTHING_NEW(),
            MailboxLimits {
                max_logs: 1,
                ..MailboxLimits::default()
            },
        );
        for (added, recorded) in [
            (Vec::new(), false),
            (vec![b"held".to_vec()], true),
            (vec![b"one log too many".to_vec()], false),
        ] {
            let identity = NodeIdentity::generate_ed25519();
            let device = *identity.device_id();
            let client = Challenged::by(&hub, None).await;
            client.prove(&hub, &identity).await;
            client
                .send(
                    &hub,
                    Frame::DataEntries(wire_mesh_wire::data::DataEntriesFrame {
                        peer: device,
                        from_seq: 0,
                        entries: added,
                    }),
                )
                .await;
            assert_eq!(proven.contains(&device).await, Ok(recorded));
        }
    }
}
