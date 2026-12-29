//! The hub's relay role (`conformance/spec/transport.md`), mirrored from
//! the TypeScript core's `domain/relay-hub.ts`.
//!
//! It sees only the [`Transport`](crate::ports::Transport) and [`Connection`] ports and wire frames, never a runtime's own types, so it builds for `wasm32-unknown-unknown` as it does for a native target.

use core::future::poll_fn;
use core::pin::Pin;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::wire::identity::DeviceId;
use crate::wire::transport::{
    DeviceChallengeFrame, DeviceProofFrame, GossipFrame, PeerAdvert, PongFrame, RelayConnectFrame,
    RelayDataFrame, RelayInboundFrame, DEVICE_CHALLENGE_BYTES,
};
use crate::wire::{decode_frame, encode_frame, Frame, ANY_ITEMS_MESSAGE_BYTES};
use futures_core::Stream;

use crate::domain::advert_extension_policy::{
    check_advert_extensions, AdvertExtensionPolicy, AdvertExtensionVerdict,
};
use crate::domain::advert_memory::advert_memory;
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
    /// Its connection has sent as many adverts, or announced as many devices, as its [`AdvertLimits`] allow, or the [`DirectoryLimits`] leave no room for it.
    OverLimit {
        /// How many adverts of the frame this refusal stands for.
        adverts: usize,
    },
    /// Its device has proven itself to the hub, and this connection has not proven it speaks for the device.
    Unproven,
    /// Its device is one of [`RelayHubOptions::banned`].
    Banned,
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

/// How much of the hub's memory adverts may take, whoever sends them, in bytes as [`advert_memory`](crate::domain::advert_memory) counts them. One that finds no room takes the place of devices of its connection that have not been heard from for [`STALE_DEVICE_MS`], or is ignored like one beyond the [`AdvertLimits`]. An advert that takes no more than the one of the same device and source that it replaces always finds room. What is restored is held to this too. An uplink is not, but what it announces counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryLimits {
    /// The most for all connections together.
    pub max_bytes: usize,
    /// The most for the connections of one [`source`](Connection::source). Those of an unknown one share only the limits for all.
    pub max_source_bytes: usize,
    /// What a connection may have when the others of its source have used up `max_source_bytes`.
    pub spared_connection_bytes: usize,
    /// The most that goes beyond `max_source_bytes` for that.
    pub max_source_spared_bytes: usize,
    /// What a source may have when the others have used up `max_bytes`.
    pub spared_source_bytes: usize,
    /// The most that goes beyond `max_bytes` for that.
    pub max_spared_bytes: usize,
}

impl Default for DirectoryLimits {
    /// Room for thousands of devices, a quarter of it for one place, and for a few devices each of many places more. A hub holds all of it twice while it tells a connection what the others announced.
    fn default() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024,
            max_source_bytes: 1536 * 1024,
            spared_connection_bytes: 32 * 1024,
            max_source_spared_bytes: 512 * 1024,
            spared_source_bytes: 32 * 1024,
            max_spared_bytes: 2 * 1024 * 1024,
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
    /// It holds, for one of [`RelayHubOptions::banned`].
    Banned,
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
const HELD_BYTES_IN_ALL: usize = 16 * HELD_BYTES;

pub type ProofRefusedHook = Arc<dyn Fn(ProofRefusalReason) + Send + Sync>;
pub type AdvertRefusedHook = Arc<dyn Fn(AdvertRefusal) + Send + Sync>;
pub type MailboxRefusedHook = Arc<dyn Fn(MailboxRefusal) + Send + Sync>;
pub type ConnectionStateHook = Arc<dyn Fn(&HubConnection) + Send + Sync>;
pub type PairingHook = Arc<dyn Fn(&Pairing) -> bool + Send + Sync>;

/// A pairing that a relay-connect asks for.
#[derive(Clone)]
pub struct Pairing {
    /// The connection the relay-connect came over.
    pub from: HubConnection,
    /// The device of that connection it is for.
    pub initiator: DeviceId,
    /// The connection of the device it names.
    pub to: HubConnection,
    pub target: DeviceId,
}

/// Construction options for [`RelayHub`].
#[derive(Clone)]
pub struct RelayHubOptions {
    pub identity: Arc<dyn Identity>,
    /// What the adverts of a connection and the use of a log are timed by. Only differences are read, so any clock that moves with real time will do, except with a mailbox or a record of proven devices whose storage outlives the clock: they need the time of day.
    pub clock: Arc<dyn Clock>,
    /// What each connection but the uplink may gossip. An uplink announces a whole hub's devices: it may have as many as a session's directory holds, at any rate.
    pub advert_limits: AdvertLimits,
    /// What all of them may have announced together.
    pub directory_limits: DirectoryLimits,
    pub extension_policy: Option<AdvertExtensionPolicy>,
    /// Devices this hub does not announce, pair or keep a log of, whichever connection speaks for them. The connection itself stays open and is served for its other devices. A device id is a key anyone can make another of, so this ends the use of one identity and does not keep out whoever holds it.
    pub banned: HashSet<DeviceId>,
    pub on_advert_refused: Option<AdvertRefusedHook>,
    pub mailbox: Option<HubMailbox>,
    pub on_mailbox_refused: Option<MailboxRefusedHook>,
    /// Without it no connection is challenged, and one speaks for the first device it announces.
    pub device_proof: Option<DeviceProofOptions>,
    pub on_proof_refused: Option<ProofRefusedHook>,
    /// Asked before a relay-connect, held for a proof or not, pairs two connections, also when they are paired already. If it says no, the relay-connect is ignored: to its client it is one that got no answer. If it says yes, [`Self::on_connection_state_changed`] is called for the connection the relay-connect came over and then for the other, with nothing awaited from the question on. Where frames are handled on several threads, an end can be gone or have moved by then, and then nothing is paired and neither call is made.
    pub may_pair: Option<PairingHook>,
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
            directory_limits: DirectoryLimits::default(),
            extension_policy: None,
            banned: HashSet::new(),
            on_advert_refused: None,
            mailbox: None,
            on_mailbox_refused: None,
            device_proof: None,
            on_proof_refused: None,
            may_pair: None,
            on_connection_state_changed: None,
        }
    }
}

#[derive(Clone)]
struct Registration {
    connection: HubConnection,
    advert: PeerAdvert,
    heard_at_ms: u64,
    /// What it counts for in the [`DirectoryLimits`].
    bytes: usize,
}

impl Registration {
    fn new(connection: HubConnection, advert: PeerAdvert, heard_at_ms: u64) -> Self {
        let bytes = advert_memory(&advert);
        Self {
            connection,
            advert,
            heard_at_ms,
            bytes,
        }
    }

    fn source(&self) -> Option<SourceTag> {
        self.connection.conn.source()
    }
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

    /// Whether `frame` is too long to be held, as far as can be told without encoding it, which takes its length once more.
    fn is_too_long(frame: &Frame) -> bool {
        let carried = match frame {
            Frame::RelayData(rd) => rd.payload.len(),
            Frame::DataEntries(entries) => entries.entries.iter().map(Vec::len).sum(),
            _ => 0,
        };
        carried > HELD_BYTES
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
    /// What `devices` count for in the [`DirectoryLimits`], in all, by source and by connection.
    directory_bytes: usize,
    source_bytes: HashMap<SourceTag, usize>,
    connection_bytes: HashMap<u64, usize>,
    connection_device: HashMap<u64, DeviceId>,
    /// By device in an order of its own, so that a state exported before a restart and after it is the same.
    pairings: HashMap<u64, BTreeMap<String, HubConnection>>,
    most_recent_pairing: HashMap<u64, HubConnection>,
    allowances: HashMap<u64, Allowance>,
    proofs: HashMap<u64, ConnectionProofs>,
    /// The size of every frame that waits for a proof.
    held_bytes: usize,
    /// Whether connections were restored whose devices have yet to be looked up in the record of proven ones.
    restored_unchecked: bool,
    /// The devices that were restored without their adverts, for which there was no room. They can have pairings, so this check is theirs too.
    restored_without_room: HashSet<DeviceId>,
}

/// Counts `gone` fewer bytes for `of`, and forgets it when none are left.
fn take_from<K: Eq + std::hash::Hash>(counts: &mut HashMap<K, usize>, of: &K, gone: usize) {
    if let Some(bytes) = counts.get_mut(of) {
        *bytes -= gone;
        if *bytes == 0 {
            counts.remove(of);
        }
    }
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

    /// Which devices of its connection make way for `reg`, under `key`: none when there is room, else those unheard of for [`STALE_DEVICE_MS`], longest first, until there is. `None` when all of them would not do. With `takes_place` it needs the place of at least one. The device the connection itself goes by is never one of them.
    fn making_way_for(
        &self,
        key: &str,
        reg: &Registration,
        takes_place: bool,
        limits: DirectoryLimits,
    ) -> Option<Vec<String>> {
        if !takes_place && self.has_room_for(key, reg, 0, limits) {
            return Some(Vec::new());
        }
        let conn_id = reg.connection.id;
        let own = self.connection_device.get(&conn_id);
        let mut stale: Vec<(&String, &Registration)> = self
            .devices
            .iter()
            .filter(|(stale_key, stale)| {
                stale.connection.id == conn_id
                    && stale_key.as_str() != key
                    && own != Some(&stale.advert.device)
                    && reg.heard_at_ms.saturating_sub(stale.heard_at_ms) >= STALE_DEVICE_MS
            })
            .collect();
        stale.sort_by_key(|(_, stale)| stale.heard_at_ms);
        let mut freed = 0;
        let mut making_way = Vec::new();
        for (stale_key, stale) in stale {
            freed += stale.bytes;
            making_way.push(stale_key.clone());
            if self.has_room_for(key, reg, freed, limits) {
                return Some(making_way);
            }
        }
        None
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
        if HeldFrame::is_too_long(frame) {
            return Held::Dropped;
        }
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
            .chain(self.restored_without_room.iter().copied())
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
        self.directory_bytes += reg.bytes;
        *self.connection_bytes.entry(reg.connection.id).or_default() += reg.bytes;
        if let Some(source) = reg.source() {
            *self.source_bytes.entry(source).or_default() += reg.bytes;
        }
        match self.devices.insert(key.clone(), reg) {
            Some(previous) => self.discount(&previous),
            None => self.device_order.push(key),
        }
    }

    fn discount(&mut self, gone: &Registration) {
        self.directory_bytes -= gone.bytes;
        take_from(&mut self.connection_bytes, &gone.connection.id, gone.bytes);
        if let Some(source) = gone.source() {
            take_from(&mut self.source_bytes, &source, gone.bytes);
        }
    }

    /// Whether the directory has room for `reg` in place of what it holds under `key`, once other devices of its connection have freed `freed` bytes.
    fn has_room_for(
        &self,
        key: &str,
        reg: &Registration,
        freed: usize,
        limits: DirectoryLimits,
    ) -> bool {
        let conn_id = reg.connection.id;
        if self.is_uplink(conn_id) {
            return true;
        }
        let previous = self.devices.get(key);
        let source = reg.source();
        let bytes_if = |counts: bool| previous.filter(|_| counts).map_or(0, |prev| prev.bytes);
        let of_same_source = bytes_if(previous.is_some_and(|prev| prev.source() == source));
        // A source that has a device keeps it, also when others have taken the rest.
        if reg.bytes <= of_same_source {
            return true;
        }
        let total = self.directory_bytes - bytes_if(true) - freed + reg.bytes;
        let Some(source) = source else {
            return total <= limits.max_bytes;
        };
        let held = self.source_bytes.get(&source).copied().unwrap_or_default();
        let of_source = held - of_same_source - freed + reg.bytes;
        if total > limits.max_bytes {
            return total <= limits.max_bytes.saturating_add(limits.max_spared_bytes)
                && of_source <= limits.spared_source_bytes;
        }
        if of_source <= limits.max_source_bytes {
            return true;
        }
        let of_same_connection =
            bytes_if(previous.is_some_and(|prev| prev.connection.id == conn_id));
        let held = self.connection_bytes.get(&conn_id).copied();
        let of_connection = held.unwrap_or_default() - of_same_connection - freed + reg.bytes;
        of_source
            <= limits
                .max_source_bytes
                .saturating_add(limits.max_source_spared_bytes)
            && of_connection <= limits.spared_connection_bytes
    }

    fn remove_device_key(&mut self, key: &str) {
        if let Some(gone) = self.devices.remove(key) {
            self.discount(&gone);
        }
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

    /// The pairing that `rc` asks for, or `None` when it can make none.
    fn pairing_asked_for(&self, conn: &HubConnection, rc: &RelayConnectFrame) -> Option<Pairing> {
        let target = self.devices.get(&device_id_to_hex(&rc.target_device))?;
        let to = &target.connection;
        if to.id == conn.id || self.uplink.as_ref().is_some_and(|u| u.id == conn.id) {
            return None;
        }
        Some(Pairing {
            from: conn.clone(),
            initiator: self.initiator_of(conn.id, rc.source_device.as_ref())?,
            to: to.clone(),
            target: target.advert.device,
        })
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
            if self.options.banned.contains(&device) {
                self.report_proof(ProofRefusalReason::Banned);
                return Ok(());
            }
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
            let mut st = self.lock_state();
            st.restored_unchecked = false;
            st.restored_without_room.clear();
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
            if self.on_frame(handle, frame).await.is_err() {
                break;
            }
        }
    }

    /// Processes one inbound `frame` on `conn`. It is taken whole so that what is relayed need not be copied, as it can be long.
    ///
    /// # Errors
    ///
    /// Propagates mailbox storage failures. A frame that cannot be forwarded is dropped, since the connection that died is the receiver's and not `conn`.
    pub async fn on_frame(&self, conn: &HubConnection, frame: Frame) -> Result<(), CoreError> {
        self.challenge(conn).await?;
        match frame {
            Frame::DeviceProof(proof) => self.handle_device_proof(conn, &proof).await,
            Frame::DeviceChallenge(challenge) => {
                self.answer_upstream(conn, &challenge).await;
                Ok(())
            }
            other => self.dispatch(conn, other).await,
        }
    }

    async fn dispatch(&self, conn: &HubConnection, frame: Frame) -> Result<(), CoreError> {
        let held = {
            let mut st = self.lock_state();
            st.follows_held_advert(conn.id, &frame)
                .then(|| st.hold(conn.id, &frame))
        };
        if let Some(held) = held {
            if held != Held::Waits && is_data_frame(&frame) {
                self.report_unproven_write(conn);
            }
            return Ok(());
        }
        match frame {
            Frame::Gossip(gossip) => self.handle_gossip(conn, gossip).await,
            Frame::RelayConnect(rc) => self.handle_relay_connect(conn, &rc).await,
            Frame::RelayInbound(ri) => self.handle_uplink_inbound(conn, &ri).await,
            Frame::RelayData(rd) => self.handle_relay_data(conn, rd).await,
            Frame::Ping(_) => {
                let _ = conn.send(Frame::Pong(PongFrame)).await;
                Ok(())
            }
            other if is_data_frame(&other) => self.handle_mailbox_frame(conn, &other).await,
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
        if self.options.banned.contains(&device) {
            self.report_proof(ProofRefusalReason::Banned);
            return Ok(());
        }
        self.record_proof(conn, device).await?;
        loop {
            let Some(held) = self.lock_state().take_ready(conn.id, &device) else {
                return Ok(());
            };
            match decode_frame(&held.bytes)? {
                // It was verified, and counted against what the connection may gossip, before it was held.
                Frame::Gossip(gossip) => self.register_adverts(conn, gossip.peers).await?,
                frame => self.dispatch(conn, frame).await?,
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
        gossip: GossipFrame,
    ) -> Result<(), CoreError> {
        let now_ms = self.options.clock.now_unix_ms();
        let limits = self.options.advert_limits;
        // An advert costs a signature check whether or not it verifies, so all that are read count.
        let read = self
            .lock_state()
            .take_allowance(conn.id, gossip.peers.len(), limits, now_ms);
        let mut offered = gossip.peers;
        let unread = offered.split_off(read);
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
        drop(unread);
        for advert in offered {
            if self.options.banned.contains(&advert.device) {
                refused.push(AdvertRefusal {
                    device: advert.device,
                    reason: AdvertRefusalReason::Banned,
                });
                continue;
            }
            if !is_admissible_length(&advert) {
                refused.push(AdvertRefusal {
                    device: advert.device,
                    reason: AdvertRefusalReason::TooLong,
                });
                continue;
            }
            if verify_peer_advert(self.options.identity.as_ref(), &advert).await
                != PeerAdvertVerdict::Valid
            {
                continue;
            }
            if let Some(policy) = &self.options.extension_policy {
                if let AdvertExtensionVerdict::Refused { key } =
                    check_advert_extensions(&advert, policy)
                {
                    refused.push(AdvertRefusal {
                        device: advert.device,
                        reason: AdvertRefusalReason::Extension(key),
                    });
                    continue;
                }
            }
            verified.push(advert);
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
        let directory_limits = self.options.directory_limits;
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
                let is_new = previous.is_none() || supplanted.is_some();
                let registration = Registration::new(conn.clone(), advert.clone(), now_ms);
                let takes_place = is_new && held >= max_devices;
                let Some(making_way) =
                    st.making_way_for(&key, &registration, takes_place, directory_limits)
                else {
                    // What the connection said of the device before still stands, and it was heard from.
                    if let Some(kept) = st.devices.get_mut(&key).filter(|_| !is_new) {
                        kept.heard_at_ms = now_ms;
                    }
                    over_limit.get_or_insert((device, 0)).1 += 1;
                    continue;
                };
                held = held + usize::from(is_new) - making_way.len();
                for stale in making_way {
                    changed.extend(st.retire_device(&stale, conn.id));
                }
                changed.extend(supplanted);
                // One that waited while another connection had the device has nothing left to wait for.
                st.drop_held(conn.id, |held| held.is_advert_of(&device));
                st.set_device_registration(key, registration);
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
        // Asked without the lock, so that the hook may ask the hub something.
        let asked = self.lock_state().pairing_asked_for(conn, rc);
        let Some(asked) = asked else {
            return Ok(());
        };
        if self
            .options
            .may_pair
            .as_ref()
            .is_some_and(|may_pair| !may_pair(&asked))
        {
            return Ok(());
        }
        let (target, frame) = {
            let mut st = self.lock_state();
            let Some(pairing) = st.pairing_asked_for(conn, rc) else {
                return Ok(());
            };
            let Pairing {
                initiator,
                to,
                target,
                ..
            } = pairing;
            if to.id != asked.to.id || initiator != asked.initiator {
                return Ok(());
            }
            st.add_pairing(conn, &initiator, &to, &target);
            let frame = if st.uplink.as_ref().is_some_and(|u| u.id == to.id) {
                Frame::RelayConnect(RelayConnectFrame {
                    target_device: target,
                    source_device: Some(initiator),
                })
            } else {
                Frame::RelayInbound(RelayInboundFrame {
                    source_device: initiator,
                    target_device: Some(target),
                })
            };
            (to, frame)
        };
        self.state_changed(conn);
        self.state_changed(&target);
        forward(&target, frame).await;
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
        rd: RelayDataFrame,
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
                    payload: rd.payload,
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
        let of = match frame {
            Frame::DataHave(have) => Some(have.peer),
            Frame::DataRequest(request) => Some(request.peer),
            Frame::DataEntries(entries) => Some(entries.peer),
            Frame::DataReset(reset) => Some(reset.peer),
            _ => None,
        };
        if of.is_some_and(|device| self.options.banned.contains(&device)) {
            if let Some(cb) = &self.options.on_mailbox_refused {
                let device = self.lock_state().connection_device.get(&conn.id).copied();
                cb(MailboxRefusal {
                    device,
                    reason: MailboxRefusalReason::Banned,
                });
            }
            return Ok(());
        }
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

    /// Restores connections and pairings persisted from an earlier hub instance, without the devices that are banned here. A device two of them announced belongs to the one that announced it last, as its states need not have been persisted together. For the same reason two connections of which only one has a pairing with the other are not paired: it ended, and the other was persisted since. A state does not say which of its own devices a pairing is of, so while two connections share one pairing, another of theirs that ended can come back with it. A device for which the [`DirectoryLimits`] leave no room is left out until it is announced again, and keeps its pairings. Before the hub handles its next frame, a device that has proven itself is taken from every connection whose state does not say that it has proven the device.
    ///
    /// The adverts of one entry are let go of or registered before the next entry is asked for, and the hub can be used meanwhile, so `entries` can read each state as it is needed.
    pub fn restore_connections(&self, entries: impl IntoIterator<Item = RelayConnectionRestore>) {
        let now_ms = self.options.clock.now_unix_ms();
        let banned = &self.options.banned;
        let allowed = |devices: &[DeviceId]| -> Vec<DeviceId> {
            let allowed = devices.iter().filter(|device| !banned.contains(*device));
            allowed.copied().collect()
        };
        self.lock_state().restored_unchecked = true;
        let limits = self.options.directory_limits;
        let mut restored = Vec::new();
        let mut without_room: HashMap<String, (i64, HubConnection)> = HashMap::new();
        for mut entry in entries {
            let mut st = self.lock_state();
            st.ensure_connection(&entry.connection);
            // One that was never challenged is on its next frame.
            if entry.state.challenge.is_some() || !entry.state.proven_devices.is_empty() {
                st.proofs.insert(
                    entry.connection.id,
                    ConnectionProofs {
                        challenge: entry.state.challenge,
                        devices: allowed(&entry.state.proven_devices),
                        source: entry.connection.conn.source(),
                        ..ConnectionProofs::default()
                    },
                );
            }
            let mut adverts = std::mem::take(&mut entry.state.adverts);
            adverts.retain(|advert| !banned.contains(&advert.device));
            let device = entry.state.device.filter(|device| !banned.contains(device));
            let next = || adverts.first().map(|advert| advert.device);
            if let Some(device) = device.or_else(next) {
                st.connection_device.insert(entry.connection.id, device);
            }
            for advert in adverts {
                let key = device_id_to_hex(&advert.device);
                let registered = st
                    .devices
                    .get(&key)
                    .map(|reg| (reg.advert.snapshot_seconds, &reg.connection));
                let refused = without_room
                    .get(&key)
                    .map(|(at, connection)| (*at, connection));
                let is_later_elsewhere = [registered, refused].into_iter().flatten().any(
                    |(snapshot_seconds, connection)| {
                        connection.id != entry.connection.id
                            && snapshot_seconds >= advert.snapshot_seconds
                    },
                );
                if is_later_elsewhere {
                    continue;
                }
                // A clone has no spare capacity, which is what is counted.
                let registration =
                    Registration::new(entry.connection.clone(), advert.clone(), now_ms);
                if st.has_room_for(&key, &registration, 0, limits) {
                    without_room.remove(&key);
                    st.set_device_registration(key, registration);
                } else {
                    // Nor is it any longer where it was announced before.
                    st.remove_device_key(&key);
                    let refused = (advert.snapshot_seconds, entry.connection.clone());
                    without_room.insert(key, refused);
                }
            }
            restored.push(entry);
        }
        let mut st = self.lock_state();
        st.restored_without_room = without_room
            .keys()
            .filter_map(|key| device_id_from_hex(key))
            .collect();
        let mut by_device: HashMap<String, HubConnection> = without_room
            .into_iter()
            .map(|(key, (_, connection))| (key, connection))
            .collect();
        for (key, reg) in &st.devices {
            by_device.insert(key.clone(), reg.connection.clone());
        }
        for entry in &restored {
            if let Some(device) = st.connection_device.get(&entry.connection.id) {
                by_device
                    .entry(device_id_to_hex(device))
                    .or_insert_with(|| entry.connection.clone());
            }
        }
        for entry in &restored {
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
        let paired: HashSet<(u64, u64)> = st
            .pairings
            .iter()
            .flat_map(|(id, own)| own.values().map(|peer| (*id, peer.id)))
            .collect();
        for (id, own) in &mut st.pairings {
            own.retain(|_, peer| paired.contains(&(peer.id, *id)));
        }
        for entry in &restored {
            let id = entry.connection.id;
            let recent = entry.state.most_recent_device.as_ref();
            let peer = recent.and_then(|recent| {
                let own = st.pairings.get(&id)?;
                own.get(&device_id_to_hex(recent)).cloned()
            });
            if let Some(peer) = peer {
                st.most_recent_pairing.insert(id, peer);
            }
        }
    }

    /// Clears all in-memory registry and pairing state.
    pub fn stop(&self) {
        let mut st = self.lock_state();
        *st = HubState::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::memory_storage::MemoryStorage;
    use crate::adapters::node_identity::NodeIdentity;
    use crate::adapters::system_clock::SystemClock;
    use crate::domain::hub_mailbox::{HubMailbox, MailboxLimits};
    use crate::domain::peer_advert::sign_peer_advert;
    use crate::domain::proven_devices::ProvenLimits;
    use crate::wire::data::{DataHaveFrame, DataRequestFrame};
    use crate::wire::transport::PingFrame;
    use crate::wire::value::{CanonicalMap, CborValue};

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
        hub.on_frame(from, Frame::Gossip(GossipFrame { peers }))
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

    /// Limits of `max_bytes` in all and `max_source_bytes` for a source, with nothing spared.
    fn bounded(max_bytes: usize, max_source_bytes: usize) -> DirectoryLimits {
        DirectoryLimits {
            max_bytes,
            max_source_bytes,
            spared_connection_bytes: 0,
            max_source_spared_bytes: 0,
            spared_source_bytes: 0,
            max_spared_bytes: 0,
        }
    }

    fn bounded_hub(clock: Arc<dyn Clock>, directory_limits: DirectoryLimits) -> RelayHub {
        let identity = Arc::new(NodeIdentity::generate_ed25519());
        let mut options = RelayHubOptions::new(identity, clock);
        options.directory_limits = directory_limits;
        RelayHub::new(options)
    }

    /// A connection from the address `host` stands for.
    fn from(hub: &RelayHub, host: u8) -> HubConnection {
        let source = SourceTag::of([192, 0, 2, host].into());
        hub.register_connection(Arc::new(Placed(Recorded::default(), Some(source), None)))
    }

    #[tokio::test]
    async fn the_directory_takes_a_bounded_number_of_bytes() {
        let peers = adverts_of(3).await;
        let room = advert_memory(&peers[0]) + advert_memory(&peers[1]);
        let hub = bounded_hub(Arc::new(Stopped::default()), bounded(room, 0));
        // Connections of no known source share only the limit for all.
        let first = hub.register_connection(Arc::new(Recorded::default()));
        let second = hub.register_connection(Arc::new(Recorded::default()));
        gossip(&hub, &first, vec![peers[0].clone()]).await;
        gossip(&hub, &second, peers[1..].to_vec()).await;
        assert_eq!(held(&hub, &second), peers[1..2]);
        hub.on_disconnect(&first);
        gossip(&hub, &second, vec![peers[2].clone()]).await;
        assert_eq!(held(&hub, &second), peers[1..]);
        hub.on_disconnect(&second);
        let st = hub.lock_state();
        assert_eq!((st.directory_bytes, st.source_bytes.len()), (0, 0));
        assert!(st.connection_bytes.is_empty());
    }

    #[tokio::test]
    async fn one_source_takes_a_bounded_part_of_the_directory() {
        let peers = adverts_of(3).await;
        let hub = bounded_hub(
            Arc::new(Stopped::default()),
            bounded(usize::MAX, advert_memory(&peers[0])),
        );
        let (first, neighbour, elsewhere) = (from(&hub, 1), from(&hub, 1), from(&hub, 2));
        for (connection, advert) in [&first, &neighbour, &elsewhere].into_iter().zip(&peers) {
            gossip(&hub, connection, vec![advert.clone()]).await;
        }
        assert_eq!(held(&hub, &first), peers[..1]);
        assert_eq!(hub.export_connection(&neighbour), None);
        assert_eq!(held(&hub, &elsewhere), peers[2..]);
        hub.on_disconnect(&first);
        gossip(&hub, &neighbour, vec![peers[1].clone()]).await;
        assert_eq!(held(&hub, &neighbour), peers[1..2]);
    }

    #[tokio::test]
    async fn a_source_has_a_little_room_when_others_have_filled_the_directory() {
        let peers = adverts_of(4).await;
        let one = peers.iter().map(advert_memory).max().expect("adverts");
        let hub = bounded_hub(
            Arc::new(Stopped::default()),
            DirectoryLimits {
                spared_source_bytes: one,
                max_spared_bytes: one,
                ..bounded(advert_memory(&peers[0]), usize::MAX)
            },
        );
        let (first, second, third) = (from(&hub, 1), from(&hub, 2), from(&hub, 3));
        gossip(&hub, &first, vec![peers[0].clone()]).await;
        gossip(&hub, &second, peers[1..3].to_vec()).await;
        assert_eq!(held(&hub, &second), peers[1..2], "only a little");
        gossip(&hub, &third, vec![peers[3].clone()]).await;
        assert_eq!(hub.export_connection(&third), None, "that is bounded too");
    }

    #[tokio::test]
    async fn a_connection_has_a_little_room_when_others_of_its_source_have_used_theirs() {
        let peers = adverts_of(4).await;
        let one = peers.iter().map(advert_memory).max().expect("adverts");
        let hub = bounded_hub(
            Arc::new(Stopped::default()),
            DirectoryLimits {
                spared_connection_bytes: one,
                max_source_spared_bytes: one,
                ..bounded(usize::MAX, advert_memory(&peers[0]))
            },
        );
        let (first, second, third) = (from(&hub, 1), from(&hub, 1), from(&hub, 1));
        gossip(&hub, &first, vec![peers[0].clone()]).await;
        gossip(&hub, &second, peers[1..3].to_vec()).await;
        assert_eq!(held(&hub, &second), peers[1..2], "only a little");
        gossip(&hub, &third, vec![peers[3].clone()]).await;
        assert_eq!(hub.export_connection(&third), None, "that is bounded too");
    }

    /// An advert of `identity` that takes more than one without an extension.
    async fn long_advert(identity: &NodeIdentity, snapshot_seconds: i64) -> PeerAdvert {
        let note = "x".repeat(100);
        make_advert(identity, snapshot_seconds, Some(("test/note", &note))).await
    }

    #[tokio::test]
    async fn a_device_is_heard_again_when_the_directory_is_full() {
        let identity = NodeIdentity::generate_ed25519();
        let earlier = make_advert(&identity, 10, None).await;
        let clock = Arc::new(Stopped::default());
        let room = advert_memory(&earlier);
        let hub = bounded_hub(clock.clone(), bounded(room, room));
        let gateway = from(&hub, 1);
        gossip(&hub, &gateway, vec![earlier]).await;
        let later = make_advert(&identity, 11, None).await;
        gossip(&hub, &gateway, vec![later.clone()]).await;
        assert_eq!(held(&hub, &gateway), std::slice::from_ref(&later));

        // One that takes more finds no room. The device was heard from all the same.
        clock.0.store(STALE_DEVICE_MS, Ordering::SeqCst);
        gossip(&hub, &gateway, vec![long_advert(&identity, 12).await]).await;
        assert_eq!(held(&hub, &gateway), [later]);
        let st = hub.lock_state();
        let heard: Vec<u64> = st.devices.values().map(|reg| reg.heard_at_ms).collect();
        assert_eq!(heard, [STALE_DEVICE_MS]);
    }

    #[tokio::test]
    async fn a_device_that_moves_counts_where_it_went() {
        let identity = NodeIdentity::generate_ed25519();
        let hub = plain_hub();
        let (first, second) = (from(&hub, 1), from(&hub, 2));
        gossip(&hub, &first, vec![make_advert(&identity, 10, None).await]).await;
        let later = long_advert(&identity, 11).await;
        gossip(&hub, &second, vec![later.clone()]).await;
        let st = hub.lock_state();
        let bytes = advert_memory(&later);
        let source = SourceTag::of([192, 0, 2, 2].into());
        assert_eq!(st.directory_bytes, bytes);
        assert_eq!(st.source_bytes, HashMap::from([(source, bytes)]));
        assert_eq!(st.connection_bytes, HashMap::from([(second.id, bytes)]));
    }

    #[tokio::test]
    async fn what_is_restored_is_bounded_too() {
        let peers = adverts_of(3).await;
        let roomy = plain_hub();
        let [gateway, client] = [1, 2].map(|host| from(&roomy, host));
        gossip(&roomy, &gateway, peers[..2].to_vec()).await;
        gossip(&roomy, &client, peers[2..].to_vec()).await;
        roomy
            .on_frame(&client, pair_with(&peers[1]))
            .await
            .expect("pair");
        let states = [&client, &gateway].map(|of| roomy.export_connection(of).expect("a state"));

        let room = advert_memory(&peers[0]) + advert_memory(&peers[2]);
        let hub = bounded_hub(Arc::new(Stopped::default()), bounded(room, room));
        let [client, gateway] = [2, 1].map(|host| from(&hub, host));
        let connections = [client.clone(), gateway.clone()];
        let mut registered = Vec::new();
        hub.restore_connections(
            connections
                .into_iter()
                .zip(states)
                .map(|(connection, state)| {
                    registered.push(hub.lock_state().devices.len());
                    RelayConnectionRestore { connection, state }
                }),
        );
        assert_eq!(
            registered,
            [0, 1],
            "one is registered before the next is read"
        );
        assert_eq!(held(&hub, &client), peers[2..]);
        assert_eq!(held(&hub, &gateway), peers[..1]);
        // The device without room is still paired.
        let paired = |of| hub.export_connection(of).expect("a state").paired_devices;
        assert_eq!(paired(&client), [peers[1].device]);
        assert_eq!(paired(&gateway), [peers[2].device]);
    }

    #[tokio::test]
    async fn a_device_restored_without_room_is_not_restored_from_an_older_advert() {
        let identity = NodeIdentity::generate_ed25519();
        let older = make_advert(&identity, 10, None).await;
        let newer = long_advert(&identity, 11).await;
        for newer_first in [false, true] {
            let room = advert_memory(&older);
            let hub = bounded_hub(Arc::new(Stopped::default()), bounded(room, room));
            let connections = [1, 2].map(|host| from(&hub, host));
            let mut entries: Vec<_> = connections
                .iter()
                .zip([&older, &newer])
                .map(|(connection, advert)| RelayConnectionRestore {
                    connection: connection.clone(),
                    state: RelayConnectionState {
                        device: Some(advert.device),
                        adverts: vec![advert.clone()],
                        paired_devices: Vec::new(),
                        most_recent_device: None,
                        challenge: None,
                        proven_devices: Vec::new(),
                    },
                })
                .collect();
            if newer_first {
                entries.reverse();
            }
            hub.restore_connections(entries);
            let st = hub.lock_state();
            assert!(st.devices.is_empty(), "newer first: {newer_first}");
            // Whether somebody has proven it is still checked.
            assert_eq!(st.restored_without_room, HashSet::from([older.device]));
        }
    }

    #[tokio::test]
    async fn a_device_that_needs_more_room_is_given_that_of_another() {
        let clock = Arc::new(Stopped::default());
        let grows = NodeIdentity::generate_ed25519();
        let others = adverts_of(2).await;
        let first = make_advert(&grows, 10, None).await;
        let peers = [others[0].clone(), first, others[1].clone()];
        let room = peers.iter().map(advert_memory).sum();
        let hub = bounded_hub(clock.clone(), bounded(room, room));
        let gateway = from(&hub, 1);
        // The one that grows has gone unheard longest.
        for advert in &peers {
            gossip(&hub, &gateway, vec![advert.clone()]).await;
            clock.0.fetch_add(1, Ordering::SeqCst);
        }
        clock.0.fetch_add(STALE_DEVICE_MS, Ordering::SeqCst);
        let grown = long_advert(&grows, 11).await;
        gossip(&hub, &gateway, vec![grown.clone()]).await;
        assert_eq!(held(&hub, &gateway), [others[0].clone(), grown]);
    }

    #[tokio::test]
    async fn devices_stay_when_their_room_together_would_not_do() {
        let clock = Arc::new(Stopped::default());
        let peers = adverts_of(2).await;
        let room = advert_memory(&peers[0]) + advert_memory(&peers[1]);
        let hub = bounded_hub(clock.clone(), bounded(room, room));
        let gateway = from(&hub, 1);
        gossip(&hub, &gateway, peers.clone()).await;
        clock.0.store(STALE_DEVICE_MS, Ordering::SeqCst);
        let long = long_advert(&NodeIdentity::generate_ed25519(), 10).await;
        assert!(advert_memory(&long) > advert_memory(&peers[1]));
        gossip(&hub, &gateway, vec![long]).await;
        assert_eq!(held(&hub, &gateway), peers);
    }

    #[tokio::test]
    async fn a_device_unheard_of_for_long_gives_its_room_to_another() {
        let clock = Arc::new(Stopped::default());
        let peers = adverts_of(3).await;
        let room = advert_memory(&peers[0]) + advert_memory(&peers[1]);
        let hub = bounded_hub(clock.clone(), bounded(room, room));
        let gateway = from(&hub, 1);
        gossip(&hub, &gateway, peers.clone()).await;
        assert_eq!(held(&hub, &gateway), peers[..2]);
        clock.0.fetch_add(STALE_DEVICE_MS, Ordering::SeqCst);
        gossip(&hub, &gateway, vec![peers[2].clone()]).await;
        assert_eq!(held(&hub, &gateway), [peers[0].clone(), peers[2].clone()]);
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
                Frame::RelayConnect(RelayConnectFrame {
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

    fn pair_with(target: &PeerAdvert) -> Frame {
        Frame::RelayConnect(RelayConnectFrame {
            target_device: target.device,
            source_device: None,
        })
    }

    #[tokio::test]
    async fn a_banned_device_is_neither_announced_paired_nor_proven() {
        let [banned, other, client] = [(); 3].map(|()| NodeIdentity::generate_ed25519());
        let refused = Arc::new(Mutex::new(Vec::new()));
        let mut options = RelayHubOptions::new(
            Arc::new(NodeIdentity::generate_ed25519()),
            Arc::new(SystemClock),
        );
        options.banned = HashSet::from([*banned.device_id()]);
        options.mailbox = Some(HubMailbox::new(
            Arc::new(MemoryStorage::new()),
            MailboxLimits::default(),
        ));
        let log = Arc::clone(&refused);
        options.on_mailbox_refused = Some(Arc::new(move |refusal| {
            log.lock().expect("refused").push(refusal.reason);
        }));
        let hub = RelayHub::new(options);
        let hears = Recorded::default();
        let gateway = hub.register_connection(Arc::new(Recorded::default()));
        let client_connection = hub.register_connection(Arc::new(hears.clone()));
        let adverts = [
            make_advert(&banned, 10, None).await,
            make_advert(&other, 10, None).await,
        ];
        gossip(&hub, &gateway, adverts.to_vec()).await;
        assert_eq!(hears.adverts(), adverts[1..]);
        let announced = make_advert(&client, 10, None).await;
        gossip(&hub, &client_connection, vec![announced.clone()]).await;
        for target in &adverts {
            hub.on_frame(&client_connection, pair_with(target))
                .await
                .expect("pair");
        }
        let state = hub.export_connection(&client_connection).expect("state");
        assert_eq!(state.paired_devices, [adverts[1].device]);
        hub.on_frame(&gateway, have(&banned, 1))
            .await
            .expect("have");
        assert_eq!(
            *refused.lock().expect("refused"),
            [MailboxRefusalReason::Banned]
        );
    }

    #[tokio::test]
    async fn a_banned_device_its_transport_authenticated_is_not_recorded_as_proven() {
        for banned in [false, true] {
            let device = *NodeIdentity::generate_ed25519().device_id();
            let (mut hub, proven) = proving_hub(ProvenLimits::default(), MailboxLimits::default());
            if banned {
                hub.options.banned = HashSet::from([device]);
            }
            let placed = Placed(Recorded::default(), None, Some(device));
            let connection = hub.register_connection(Arc::new(placed));
            hub.challenge(&connection).await.expect("challenge");
            let recorded = proven.contains(&device).await.expect("contains");
            assert_eq!(recorded, !banned);
        }
    }

    #[tokio::test]
    async fn a_ban_holds_for_connections_from_before_it() {
        let [banned, other, client] = [(); 3].map(|()| NodeIdentity::generate_ed25519());
        let adverts = [
            make_advert(&banned, 10, None).await,
            make_advert(&other, 10, None).await,
        ];
        let announced = make_advert(&client, 10, None).await;
        let mut options = RelayHubOptions::new(
            Arc::new(NodeIdentity::generate_ed25519()),
            Arc::new(SystemClock),
        );
        options.banned = HashSet::from([*banned.device_id()]);
        let hub = RelayHub::new(options);
        let gateway = hub.register_connection(Arc::new(Recorded::default()));
        let paired = hub.register_connection(Arc::new(Recorded::default()));
        let state = |adverts: &[PeerAdvert], paired_devices: Vec<DeviceId>| RelayConnectionState {
            device: adverts.first().map(|advert| advert.device),
            adverts: adverts.to_vec(),
            most_recent_device: paired_devices.first().copied(),
            paired_devices,
            challenge: Some([7; DEVICE_CHALLENGE_BYTES]),
            proven_devices: adverts.iter().map(|advert| advert.device).collect(),
        };
        hub.restore_connections([
            RelayConnectionRestore {
                connection: gateway.clone(),
                state: state(&adverts, vec![announced.device]),
            },
            RelayConnectionRestore {
                connection: paired.clone(),
                state: state(
                    std::slice::from_ref(&announced),
                    adverts.iter().map(|advert| advert.device).collect(),
                ),
            },
        ]);
        let kept = hub.export_connection(&gateway).expect("state");
        assert_eq!(kept.device, Some(adverts[1].device));
        assert_eq!(kept.adverts, adverts[1..]);
        assert_eq!(kept.proven_devices, [adverts[1].device]);
        let kept = hub.export_connection(&paired).expect("state");
        assert_eq!(kept.paired_devices, [adverts[1].device]);
        assert_eq!(kept.most_recent_device, None);
    }

    #[tokio::test]
    async fn a_restored_device_belongs_to_whoever_announced_it_last() {
        let (moved, client) = (
            NodeIdentity::generate_ed25519(),
            NodeIdentity::generate_ed25519(),
        );
        let (older, newer) = (
            make_advert(&moved, 10, None).await,
            make_advert(&moved, 11, None).await,
        );
        let announced = make_advert(&client, 10, None).await;
        for newer_first in [false, true] {
            let hub = plain_hub();
            let [left, holds, peer] =
                [(); 3].map(|()| hub.register_connection(Arc::new(Recorded::default())));
            let entry = |connection: &HubConnection, advert: &PeerAdvert, paired_devices| {
                RelayConnectionRestore {
                    connection: connection.clone(),
                    state: RelayConnectionState {
                        device: Some(advert.device),
                        adverts: vec![advert.clone()],
                        paired_devices,
                        most_recent_device: None,
                        challenge: None,
                        proven_devices: Vec::new(),
                    },
                }
            };
            let mut entries = vec![
                entry(&left, &older, Vec::new()),
                entry(&holds, &newer, vec![announced.device]),
                entry(&peer, &announced, vec![newer.device]),
            ];
            if newer_first {
                entries.swap(0, 1);
            }
            hub.restore_connections(entries);
            assert!(held(&hub, &left).is_empty());
            assert_eq!(held(&hub, &holds), std::slice::from_ref(&newer));
            let target = hub.lock_state().pairings[&peer.id][&device_id_to_hex(&newer.device)].id;
            assert_eq!(target, holds.id);
        }
    }

    #[tokio::test]
    async fn a_pairing_only_one_end_still_has_is_not_restored() {
        let (left, stayed) = (
            NodeIdentity::generate_ed25519(),
            NodeIdentity::generate_ed25519(),
        );
        let adverts = [
            make_advert(&left, 10, None).await,
            make_advert(&stayed, 10, None).await,
        ];
        for both in [false, true] {
            let hub = plain_hub();
            let connections =
                [(); 2].map(|()| hub.register_connection(Arc::new(Recorded::default())));
            // The first connected again since the other was persisted, which still has them paired.
            let paired = [both.then_some(adverts[1].device), Some(adverts[0].device)];
            let entries: Vec<_> = connections
                .iter()
                .zip(&adverts)
                .zip(paired)
                .map(|((connection, advert), paired)| RelayConnectionRestore {
                    connection: connection.clone(),
                    state: RelayConnectionState {
                        device: Some(advert.device),
                        adverts: vec![advert.clone()],
                        paired_devices: paired.into_iter().collect(),
                        most_recent_device: paired,
                        challenge: None,
                        proven_devices: Vec::new(),
                    },
                })
                .collect();
            hub.restore_connections(entries);
            for connection in &connections {
                let state = hub.export_connection(connection).expect("a state");
                assert_eq!(state.paired_devices.len(), usize::from(both));
                assert_eq!(state.most_recent_device.is_some(), both);
            }
        }
    }

    #[tokio::test]
    async fn a_pairing_is_asked_for_when_it_can_be_made_and_then_both_ends_change() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(Mutex::new(false));
        let identity = Arc::new(NodeIdentity::generate_ed25519());
        let mut options = RelayHubOptions::new(identity, Arc::new(SystemClock));
        let (log, may) = (Arc::clone(&events), Arc::clone(&answer));
        options.may_pair = Some(Arc::new(move |pairing| {
            let ends = (pairing.from.id(), pairing.to.id());
            let devices = (pairing.initiator, pairing.target);
            let mut log = log.lock().expect("events");
            log.push(format!("asked {ends:?} {devices:?}"));
            *may.lock().expect("answer")
        }));
        let log = Arc::clone(&events);
        options.on_connection_state_changed = Some(Arc::new(move |connection| {
            let mut log = log.lock().expect("events");
            log.push(format!("changed {}", connection.id()));
        }));
        let hub = RelayHub::new(options);
        let [from, to] = [(); 2].map(|()| hub.register_connection(Arc::new(Recorded::default())));
        let adverts = adverts_of(3).await;
        let [initiator, target, unknown] = [0, 1, 2].map(|at| adverts[at].device);
        gossip(&hub, &from, adverts[..1].to_vec()).await;
        gossip(&hub, &to, adverts[1..2].to_vec()).await;
        events.lock().expect("events").clear();
        let asked = format!("asked {:?} {:?}", (from.id(), to.id()), (initiator, target));
        let changed = [&from, &to].map(|end| format!("changed {}", end.id()));
        // Neither a device nobody announced nor one of its own can be paired with.
        for (target_device, may_pair, expected) in [
            (unknown, true, vec![]),
            (initiator, true, vec![]),
            (target, false, vec![asked.clone()]),
            (target, true, [vec![asked], changed.to_vec()].concat()),
        ] {
            *answer.lock().expect("answer") = may_pair;
            let connect = Frame::RelayConnect(RelayConnectFrame {
                target_device,
                source_device: None,
            });
            hub.on_frame(&from, connect).await.expect("connect");
            let events = std::mem::take(&mut *events.lock().expect("events"));
            assert_eq!(events, expected);
            let state = hub.export_connection(&from).expect("a state");
            assert_eq!(state.paired_devices.is_empty(), expected.len() < 2);
        }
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

    /// A recorded connection that comes from somewhere, and whose transport may have authenticated its device.
    #[derive(Clone)]
    struct Placed(Recorded, Option<SourceTag>, Option<DeviceId>);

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

        fn peer_device_id(&self) -> Option<DeviceId> {
            self.2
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
            let connection = hub.register_connection(Arc::new(Placed(sent.clone(), source, None)));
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
            hub.on_frame(&self.connection, frame).await.expect("frame");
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
        Frame::DataEntries(crate::wire::data::DataEntriesFrame {
            peer: *of.device_id(),
            from_seq,
            entries: vec![entry.to_vec()],
        })
    }

    fn reset(of: &NodeIdentity) -> Frame {
        Frame::DataReset(crate::wire::data::DataResetFrame {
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
            hub.restore_connections([RelayConnectionRestore {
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
            hub.on_frame(&connection, frame).await.expect("frame");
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
            hub.on_frame(&a, entries(&first, 0, b"kept"))
                .await
                .expect("entries");
            if announces {
                clock.0.store(IDLE_MS - 1, Ordering::SeqCst);
                gossip(&hub, &a, vec![make_advert(&first, 11, None).await]).await;
            }
            clock.0.store(IDLE_MS, Ordering::SeqCst);
            gossip(&hub, &b, vec![make_advert(&second, 10, None).await]).await;
            hub.on_frame(&b, entries(&second, 0, b"new"))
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
                    Frame::DataEntries(crate::wire::data::DataEntriesFrame {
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
