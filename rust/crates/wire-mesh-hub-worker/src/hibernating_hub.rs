//! Core's [`RelayHub`] over sockets that outlive the object serving them.
//!
//! The runtime discards an idle Durable Object while its sockets stay open, and builds a new one when the next message arrives. Neither client sees that happen, so neither would know to pair again. Each connection's relay state is therefore kept on its own socket as it changes, or in storage when it is more than a socket holds, and a new hub is built from the sockets it inherits before it handles anything.
//!
//! Everything is written against [`HubSocket`], the few things the hub does to a socket, so the tests drive the same code with sockets of their own.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use futures_core::Stream;
use wire_mesh_kernel::domain::{
    AdvertRefusalReason, DeviceProofOptions, DeviceProofRejection, HubConnection, HubMailbox,
    Pairing, ProofRefusalReason, RelayConnectionRestore, RelayConnectionState, RelayHub,
    RelayHubOptions, Unrecorded, WriteBudget,
};
use wire_mesh_kernel::ports::{Clock, Connection, CoreError, SourceTag};
use wire_mesh_kernel::wire::data::DataEntriesFrame;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::transport::{RelayDataFrame, DEVICE_CHALLENGE_BYTES};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{
    decode_exact, decode_message, encode_frame, frame_kind, has_more_items_than, to_vec, Frame,
    MessageFault,
};

use crate::advert_policy::public_hub_advert_policy;
use crate::attachment::{
    closed_to_value, state_from_value, state_to_value, stored_from_value, stored_to_value,
    unsaved_to_value,
};
use crate::mailbox_limits::MAILBOX_LIMITS;
use crate::row_budget::{even_after, even_after_rows, may_refresh, may_save, may_store};
use crate::state_store::{rows_of, Restarts, StateId, StateStore, StoredState};
use crate::unsent::{Need, Unsent, MAX_MESSAGE_BYTES};
use crate::verifier::Verifier;

/// RFC 6455 close codes.
const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_TOO_BIG: u16 = 1009;
const CLOSE_SERVICE_RESTART: u16 = 1012;
const CLOSE_TRY_AGAIN_LATER: u16 = 1013;

/// How long a state in storage may lack what its connection has announced since, in milliseconds. Devices announce themselves again and again, and each save is charged to the account. A hub built from storage gives out adverts at most this much older than the last it had, as long as the source has not used up its [`row_budget`](crate::row_budget). A new pairing is saved at once, and so is a change of which devices they are, within that budget.
const REFRESH_SAVE_INTERVAL_MS: u64 = 60_000;

/// How often the hub notes that it has clients, in milliseconds, which bounds what coming and going writes.
const CLIENTS_NOTE_INTERVAL_MS: u64 = 60_000;

/// The number the host knows a socket by, unique for the life of one hub.
pub type SocketId = u32;

/// What the hub does to one server socket.
pub trait HubSocket: Send + Sync + 'static {
    /// Sends one binary message.
    ///
    /// # Errors
    ///
    /// When the socket is no longer open.
    fn send(&self, message: &[u8]) -> Result<(), CoreError>;

    /// How many bytes it was given to send that its client has not taken yet, or `None` when the runtime does not say. A message counts whole until the client has taken all of it, and what waited when the connection broke counts for ever: see [`HubSocket::broken`] and [`HubSocket::released`].
    fn unsent(&self) -> Option<usize>;

    /// Whether sending has failed, after which nothing waits any more. It also says so once both the hub and the client have closed the socket, while messages may still wait.
    fn broken(&self) -> bool;

    /// Whether the runtime has let go of what waited: sending has failed, or it has let go of the socket. That it does only after it has told of the end of the connection, once the last message has been sent or has failed.
    fn released(&self) -> bool;

    /// Closes the socket.
    ///
    /// # Errors
    ///
    /// When the socket cannot be closed, having closed already.
    fn close(&self, code: u16, reason: &str) -> Result<(), CoreError>;

    /// Keeps `state` on the socket for the next hub to find, or nothing.
    ///
    /// # Errors
    ///
    /// When the runtime refuses it, as it does a state over its size limit.
    fn keep(&self, state: Option<&CborValue>) -> Result<(), CoreError>;

    /// What [`HubSocket::keep`] last kept, whichever hub called it.
    fn kept(&self) -> Kept;

    /// Where its client connected from, whichever hub accepted it, or `None` when that was not noted.
    fn source(&self) -> Option<SourceTag>;
}

/// What a socket was found to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// Nothing: it was accepted by a version that kept nothing until its client said which device it is.
    Nothing,
    Value(CborValue),
    /// Something no hub this one knows of kept.
    Unreadable,
}

/// One message as the runtime delivers it.
#[derive(Debug, Clone)]
pub enum Message {
    Binary(Vec<u8>),
    /// A text message, whose content is never read: frames are binary.
    Text,
}

/// Takes one line for the host's log.
pub type Report = Arc<dyn Fn(&str) + Send + Sync>;

/// The sending half of a connection. The receiving half is [`HibernatingHub::message`], which the runtime drives.
struct SocketConnection<S> {
    id: SocketId,
    socket: Arc<S>,
    unsent: Arc<Mutex<Unsent<S>>>,
    /// Set once its client could not be sent something it cannot do without. Nothing more is sent then, and the hub drops it after the frame it is handling.
    stalled: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl<S: HubSocket> Connection for SocketConnection<S> {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        let refused = || CoreError::Transport("too much waits to be sent".to_owned());
        if self.stalled.load(Ordering::Relaxed) {
            return Err(refused());
        }
        let message = encode_frame(&frame);
        // Devices announce themselves again and again, so a client can miss an advert. A directory longer than the limit would otherwise close everyone who asks for it.
        let need = if matches!(frame, Frame::Gossip(_)) {
            Need::Spare
        } else {
            Need::Wanted
        };
        // The runtime copies the message, so a long one would be here three times.
        drop(frame);
        let mut unsent = lock(&self.unsent);
        if !unsent.may_send(self.id, message.len(), need) {
            if need == Need::Wanted {
                self.stalled.store(true, Ordering::Relaxed);
            }
            return Err(refused());
        }
        self.socket.send(&message)?;
        unsent.sent(self.id, message.len());
        Ok(())
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        Err(CoreError::Transport(
            "the runtime delivers this connection's messages".to_owned(),
        ))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.socket.close(CLOSE_NORMAL, "hub closing connection")
    }

    fn source(&self) -> Option<SourceTag> {
        self.socket.source()
    }
}

struct Held<S> {
    socket: Arc<S>,
    connection: HubConnection,
    /// Held while a frame of this socket is handled. Waiters are served in the order they came, so frames are handled in the order they arrived even when one of them waits on storage.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// As in [`SocketConnection`].
    stalled: Arc<AtomicBool>,
}

impl<S> Clone for Held<S> {
    fn clone(&self) -> Self {
        Self {
            socket: Arc::clone(&self.socket),
            connection: self.connection.clone(),
            turn: Arc::clone(&self.turn),
            stalled: Arc::clone(&self.stalled),
        }
    }
}

/// What a hub built now would find kept of a connection, on its socket or in storage.
#[derive(Default)]
struct KeptState {
    /// Where it was last put in storage, which its socket may no longer refer to: a state that fits the socket again leaves its row until the connection ends, since one that kept crossing the limit would be charged for each time.
    row: Option<StateId>,
    /// When that was, or 0.
    stored_at_ms: u64,
    /// `None` when it is not known, so that the next one is saved.
    essence: Option<Essence>,
}

/// What of a connection's state is saved before its clients could miss it. No client knows to renew any of it.
struct Essence {
    paired: HashSet<DeviceId>,
    most_recent: Option<DeviceId>,
    challenge: Option<[u8; DEVICE_CHALLENGE_BYTES]>,
    proven: HashSet<DeviceId>,
    /// The devices it announces. A pairing with one the next hub does not know would be lost to the other side for good.
    devices: HashSet<DeviceId>,
}

impl Essence {
    fn of(state: &RelayConnectionState) -> Self {
        Self {
            paired: state.paired_devices.iter().copied().collect(),
            most_recent: state.most_recent_device,
            challenge: state.challenge,
            proven: state.proven_devices.iter().copied().collect(),
            devices: state.adverts.iter().map(|advert| advert.device).collect(),
        }
    }

    /// Whether a proof or a challenge was added since `kept`.
    fn proves_more_than(&self, kept: &Self) -> bool {
        self.challenge != kept.challenge || !self.proven.is_subset(&kept.proven)
    }

    /// Whether the next hub would miss a pairing just made of the connection's own `device`, had it only `kept`. It restores one only of a device it knows.
    fn lacks_pairing_of(&self, device: &DeviceId, kept: &Self) -> bool {
        self.most_recent != kept.most_recent
            || !self.paired.is_subset(&kept.paired)
            || !kept.devices.contains(device)
    }
}

/// The sockets this hub holds, by their own number and by their connection's.
struct Sockets<S> {
    held: HashMap<SocketId, Held<S>>,
    by_connection: HashMap<u64, Arc<S>>,
    /// What is kept of each connection.
    kept: HashMap<u64, KeptState>,
    /// Above every number in use.
    next_stored: StateId,
    /// The pairing that is being made, until both ends are kept.
    pairing: Option<Pairing>,
}

/// One end of a pairing that is being made.
struct PairedEnd {
    /// The device of this end.
    device: DeviceId,
    /// Where the client connected from that asked for the pairing. It pays for what has to be saved at either end.
    payer: Option<SourceTag>,
}

impl<S: HubSocket> Sockets<S> {
    /// The end that `connection` is of the pairing being made, if it is one. The end asked for is kept last, and then the pairing is made.
    fn paired_end(&mut self, connection: u64) -> Option<PairedEnd> {
        let pairing = self.pairing.as_ref()?;
        let maker = pairing.from.id();
        let payer = self
            .by_connection
            .get(&maker)
            .and_then(|socket| socket.source());
        if maker == connection {
            let device = pairing.initiator;
            Some(PairedEnd { device, payer })
        } else if pairing.to.id() == connection {
            let device = pairing.target;
            self.pairing = None;
            Some(PairedEnd { device, payer })
        } else {
            None
        }
    }
}

/// What a hub needs of the object it runs in.
pub struct Surroundings {
    /// The store of other devices' logs.
    pub mailbox: HubMailbox,
    /// How clients prove which devices they speak for.
    pub device_proof: DeviceProofOptions,
    /// The devices the hub has nothing to do with.
    pub banned: HashSet<DeviceId>,
    /// Where the state of a connection goes that its socket cannot hold.
    pub states: Arc<dyn StateStore>,
    /// The time.
    pub clock: Arc<dyn Clock>,
    /// The log.
    pub report: Report,
}

type Shared<S> = Arc<Mutex<Sockets<S>>>;

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The relay hub as a Durable Object's socket events drive it.
pub struct HibernatingHub<S> {
    hub: Arc<RelayHub>,
    sockets: Shared<S>,
    unsent: Arc<Mutex<Unsent<S>>>,
    states: Arc<dyn StateStore>,
    /// As stored, but for what storing has failed for, or `None` when it could not be read. Nothing is written then, since it would erase the count.
    restarts: Mutex<Option<Restarts>>,
    clock: Arc<dyn Clock>,
    report: Report,
}

impl<S: HubSocket> HibernatingHub<S> {
    /// Builds the hub over `survivors`, every socket the runtime still holds.
    ///
    /// All the survivors are registered before any pairing is restored, because a pairing names its peer by device, and the peer is another survivor. A survivor whose state cannot be read is closed: its client believes itself paired and would wait for ever, where a closed one connects again.
    #[must_use]
    pub fn new(survivors: Vec<(SocketId, S)>, surroundings: Surroundings) -> Self {
        let Surroundings {
            mailbox,
            device_proof,
            banned,
            states,
            clock,
            report,
        } = surroundings;
        let sockets: Shared<S> = Arc::new(Mutex::new(Sockets {
            held: HashMap::new(),
            by_connection: HashMap::new(),
            kept: HashMap::new(),
            next_stored: 0,
            pairing: None,
        }));
        let hub = Arc::new_cyclic(|hub: &Weak<RelayHub>| {
            let mut options = RelayHubOptions::new(Arc::new(Verifier::new()), Arc::clone(&clock));
            options.extension_policy = Some(public_hub_advert_policy());
            options.mailbox = Some(mailbox.with_budget(Arc::new(LogBudget {
                states: Arc::clone(&states),
                report: Arc::clone(&report),
            })));
            options.device_proof = Some(device_proof);
            options.banned = banned;
            let refused = Arc::clone(&report);
            options.on_proof_refused = Some(Arc::new(move |reason| {
                refused(match reason {
                    ProofRefusalReason::NotChallenged => "refused a proof nobody asked for",
                    ProofRefusalReason::OverLimit => {
                        "ignored a proof beyond what a connection may send"
                    }
                    ProofRefusalReason::Rejected(DeviceProofRejection::OtherHub) => {
                        "refused a proof made for another hub"
                    }
                    ProofRefusalReason::Rejected(DeviceProofRejection::BadSignature) => {
                        "refused a proof whose signature does not verify"
                    }
                    ProofRefusalReason::Banned => "refused the proof of a banned device",
                    ProofRefusalReason::NotRemembered(Unrecorded::Full) => {
                        "the record of proven devices is full, so one was not added"
                    }
                    ProofRefusalReason::NotRemembered(Unrecorded::ConnectionLimit) => {
                        "a proven device was not recorded: its connection has proven too many"
                    }
                    ProofRefusalReason::NotRemembered(Unrecorded::SourceLimit) => {
                        "a proven device was not recorded: its source has added too many today"
                    }
                });
            }));
            let refused = Arc::clone(&report);
            options.on_advert_refused = Some(Arc::new(move |refusal| {
                refused(&match refusal.reason {
                    AdvertRefusalReason::Extension(key) => {
                        format!("refused an advert carrying the extension \"{key}\"")
                    }
                    AdvertRefusalReason::TooLong => "refused an advert for its length".to_owned(),
                    AdvertRefusalReason::OverLimit { adverts } => {
                        format!("ignored {adverts} adverts beyond what may be sent or announced")
                    }
                    AdvertRefusalReason::Banned => {
                        "refused an advert of a banned device".to_owned()
                    }
                    AdvertRefusalReason::Unproven => {
                        "refused an advert of a device its connection has not proven".to_owned()
                    }
                });
            }));
            let refused = Arc::clone(&report);
            options.on_mailbox_refused = Some(Arc::new(move |refusal| {
                refused(&format!(
                    "refused a data frame: {}",
                    refusal.reason.as_str()
                ));
            }));
            let (held, stored, now, refused) = (
                Arc::clone(&sockets),
                Arc::clone(&states),
                Arc::clone(&clock),
                Arc::clone(&report),
            );
            options.may_pair = Some(Arc::new(move |pairing| {
                let maker = pairing.from.id();
                let Some(socket) = lock(&held).by_connection.get(&maker).cloned() else {
                    return false;
                };
                let source = socket.source();
                let budget = Budget {
                    states: &*stored,
                    now_ms: now.now_unix_ms(),
                    report: &refused,
                };
                let may = budget.allows(source, may_save);
                if may {
                    lock(&held).pairing = Some(pairing.clone());
                } else {
                    refused("ignored a pairing beyond what a source may have saved");
                }
                may
            }));
            let clock = Arc::clone(&clock);
            let (hub, held, states, refused) = (
                Weak::clone(hub),
                Arc::clone(&sockets),
                Arc::clone(&states),
                Arc::clone(&report),
            );
            options.on_connection_state_changed = Some(Arc::new(move |connection| {
                if let Some(hub) = hub.upgrade() {
                    let budget = Budget {
                        states: &*states,
                        now_ms: clock.now_unix_ms(),
                        report: &refused,
                    };
                    keep_state(&hub, &held, &budget, connection);
                }
            }));
            RelayHub::new(options)
        });
        let this = Self {
            hub,
            sockets,
            unsent: Arc::new(Mutex::new(Unsent::new())),
            states,
            restarts: Mutex::default(),
            clock,
            report,
        };
        this.notice_restart(survivors.is_empty());
        let mut referred = HashSet::new();
        // The runtime still hands over a socket the hub has closed until its client has answered, and it is no client by then.
        let clients = survivors
            .into_iter()
            .map(|(id, socket)| (id, socket.kept(), socket))
            .filter(|(_, kept, _)| *kept != Kept::Value(closed_to_value()));
        // Read one at a time: together the states can take more memory than the hub may have.
        let restored = clients.filter_map(|(id, kept, socket)| {
            let (mut row, mut stored_at_ms) = (None, 0);
            let state = match kept {
                Kept::Nothing => None,
                Kept::Value(value) => match stored_from_value(&value) {
                    Some(id) => {
                        let found = this.stored_state(id);
                        Some(found.map(|(at_ms, state)| {
                            (row, stored_at_ms) = (Some(id), at_ms);
                            state
                        }))
                    }
                    None => Some(state_from_value(&value)),
                },
                Kept::Unreadable => Some(None),
            };
            match state {
                None => {
                    this.accept(id, socket);
                    None
                }
                Some(Some(state)) => {
                    let connection = this.accept(id, socket);
                    referred.extend(row);
                    let kept = KeptState {
                        row,
                        stored_at_ms,
                        essence: Some(Essence::of(&state)),
                    };
                    lock(&this.sockets).kept.insert(connection.id(), kept);
                    Some(RelayConnectionRestore { connection, state })
                }
                Some(None) => {
                    (this.report)("closed a connection whose state could not be read");
                    if let Err(error) = socket.close(CLOSE_SERVICE_RESTART, "hub restarted") {
                        (this.report)(&error.to_string());
                    }
                    None
                }
            }
        });
        this.hub.restore_connections(restored);
        this.sweep(&referred);
        if let Err(error) = this.states.forget_even(this.clock.now_unix_ms()) {
            (this.report)(&error.to_string());
        }
        this.note_clients();
        this
    }

    /// Reads what the object before this one noted, and counts a restart if it had clients and `none_survive`.
    fn notice_restart(&self, none_survive: bool) {
        match self.states.restarts() {
            Ok(stored) => {
                let mut found = stored;
                if stored.has_clients && none_survive {
                    found.count = stored.count.saturating_add(1);
                    found.noticed_at_ms = self.clock.now_unix_ms();
                }
                // Stored with the next change, which `note_clients` makes at once, since there are no clients now.
                *lock(&self.restarts) = Some(found);
            }
            Err(error) => (self.report)(&error.to_string()),
        }
    }

    /// Notes for the next object whether this one has clients, when that has changed.
    ///
    /// No source pays for this, and anyone can come and go as the only client. That there are clients is therefore noted at most once in [`CLIENTS_NOTE_INTERVAL_MS`], and otherwise at a later event, so a restart before then is not counted.
    fn note_clients(&self) {
        let Some(stored) = self.restarts() else {
            return;
        };
        let has_clients = !lock(&self.sockets).held.is_empty();
        let now_ms = self.clock.now_unix_ms();
        let too_soon =
            has_clients && now_ms.abs_diff(stored.changed_at_ms) < CLIENTS_NOTE_INTERVAL_MS;
        if stored.has_clients != has_clients && !too_soon {
            self.store_restarts(Restarts {
                has_clients,
                changed_at_ms: now_ms,
                ..stored
            });
        }
    }

    /// Nothing the hub does for its clients rests on this, so a failure is only reported. That there are clients is then tried again after [`CLIENTS_NOTE_INTERVAL_MS`], and that there are none when the hub is next found without clients.
    fn store_restarts(&self, restarts: Restarts) {
        match self.states.set_restarts(restarts) {
            Ok(()) => *lock(&self.restarts) = Some(restarts),
            Err(error) => {
                if let Some(kept) = lock(&self.restarts).as_mut() {
                    kept.changed_at_ms = restarts.changed_at_ms;
                }
                (self.report)(&error.to_string());
            }
        }
    }

    /// How often an object found that all clients of the one before it were cut off, and when the last one did, or `None` when that could not be read.
    pub fn restarts(&self) -> Option<Restarts> {
        *lock(&self.restarts)
    }

    /// The state stored under `id` and when it was, or `None` when there is none that can be read.
    fn stored_state(&self, id: StateId) -> Option<(u64, RelayConnectionState)> {
        match self.states.get(id) {
            Ok(stored) => {
                let StoredState { saved_at_ms, state } = stored?;
                Some((saved_at_ms, state_from_value(&decode_exact(&state).ok()?)?))
            }
            Err(error) => {
                (self.report)(&error.to_string());
                None
            }
        }
    }

    /// Removes every stored state but those `referred` to, which are of clients that left while no hub ran, and numbers new ones above what is left.
    fn sweep(&self, referred: &HashSet<StateId>) {
        let ids = self.states.ids().unwrap_or_else(|error| {
            (self.report)(&error.to_string());
            Vec::new()
        });
        for id in ids.iter().filter(|id| !referred.contains(id)) {
            self.remove_stored(*id);
        }
        let highest = ids.iter().chain(referred).max();
        lock(&self.sockets).next_stored = highest.map_or(0, |id| id.saturating_add(1));
    }

    fn remove_stored(&self, id: StateId) {
        if let Err(error) = self.states.remove(id) {
            (self.report)(&error.to_string());
        }
    }

    /// Takes on a socket the runtime has just accepted, under a number no other socket of this hub has had, and asks its client which devices it speaks for.
    ///
    /// # Errors
    ///
    /// A failure of the storage of proven devices.
    pub async fn open(&self, id: SocketId, socket: S) -> Result<(), CoreError> {
        let connection = self.accept(id, socket);
        self.note_clients();
        let challenged = self.hub.challenge(&connection).await;
        self.drop_stalled();
        challenged
    }

    fn accept(&self, id: SocketId, socket: S) -> HubConnection {
        let (socket, stalled) = (Arc::new(socket), Arc::<AtomicBool>::default());
        lock(&self.unsent).add(id, Arc::clone(&socket));
        let connection = self.hub.register_connection(Arc::new(SocketConnection {
            id,
            socket: Arc::clone(&socket),
            unsent: Arc::clone(&self.unsent),
            stalled: Arc::clone(&stalled),
        }));
        let mut sockets = lock(&self.sockets);
        sockets
            .by_connection
            .insert(connection.id(), Arc::clone(&socket));
        sockets.held.insert(
            id,
            Held {
                socket,
                connection: connection.clone(),
                turn: Arc::default(),
                stalled,
            },
        );
        connection
    }

    /// Handles one message from a socket, after every earlier one from it.
    ///
    /// A relay-connect of a source that has had more saved than its [`row_budget`](crate::row_budget) is ignored: to its client it is one that got no answer. Bytes that are not canonical CBOR, a text message or one longer than any client sends close the socket. A long one of a kind or make no client sends is dropped before it is decoded. A frame outside the schema is dropped, since a newer peer may send one. A message for a socket this hub has forgotten is ignored, as is one still waiting its turn when the socket is forgotten.
    ///
    /// # Errors
    ///
    /// A storage failure of the mailbox.
    pub async fn message(&self, id: SocketId, message: Message) -> Result<(), CoreError> {
        let Some(held) = lock(&self.sockets).held.get(&id).cloned() else {
            return Ok(());
        };
        let decoded = match message {
            Message::Text => None,
            Message::Binary(bytes) if bytes.len() > MAX_MESSAGE_BYTES => {
                self.close(id, &held.socket, CLOSE_TOO_BIG, "message too long");
                return Ok(());
            }
            Message::Binary(bytes) if !is_worth_decoding(&bytes) => {
                (self.report)("ignored a long message of a kind no client sends that long");
                return Ok(());
            }
            Message::Binary(bytes) => match decode_message(&bytes) {
                Ok(frame) => Some(frame),
                Err(MessageFault::NotInSchema(_)) => return Ok(()),
                Err(MessageFault::Undecodable(_)) => None,
            },
        };
        let Some(frame) = decoded else {
            self.close(id, &held.socket, CLOSE_PROTOCOL_ERROR, "protocol error");
            return Ok(());
        };
        let _turn = held.turn.lock().await;
        if !lock(&self.sockets).held.contains_key(&id) {
            return Ok(());
        }
        self.note_clients();
        let handled = self.hub.on_frame(&held.connection, frame).await;
        self.drop_stalled();
        handled
    }

    /// Closes a socket and drops everything about its client but how much still waits for it.
    fn close(&self, id: SocketId, socket: &S, code: u16, reason: &str) {
        let kept = socket.keep(Some(&closed_to_value()));
        let closed = socket.close(code, reason);
        for error in [kept, closed].into_iter().filter_map(Result::err) {
            (self.report)(&error.to_string());
        }
        lock(&self.unsent).leave(id);
        self.drop_client(id);
    }

    /// How many bytes wait to be sent, to all clients together.
    pub fn unsent(&self) -> usize {
        lock(&self.unsent).total()
    }

    /// Closes the connection of every client that could not be sent something for what waits already. It can connect again.
    fn drop_stalled(&self) {
        let stalled: Vec<(SocketId, Arc<S>)> = lock(&self.sockets)
            .held
            .iter()
            .filter(|(_, held)| held.stalled.load(Ordering::Relaxed))
            .map(|(id, held)| (*id, Arc::clone(&held.socket)))
            .collect();
        for (id, socket) in stalled {
            (self.report)(&format!(
                "closed a connection that could be sent no more: {} bytes wait for all clients",
                self.unsent()
            ));
            self.close(
                id,
                &socket,
                CLOSE_TRY_AGAIN_LATER,
                "too much waits to be sent",
            );
        }
    }

    /// Drops everything about a socket whose client is gone, and answers the client if it left by a close frame, as `was_clean` says.
    ///
    /// The runtime does not answer for a hibernating socket (<https://developers.cloudflare.com/durable-objects/best-practices/websockets/>). Without an answer the connection stays open as long as the object is in memory.
    pub fn closed(&self, id: SocketId, was_clean: bool) {
        lock(&self.unsent).ended(id);
        let held = lock(&self.sockets).held.get(&id).cloned();
        if let Some(held) = held.filter(|_| was_clean) {
            if let Err(error) = held.socket.close(CLOSE_NORMAL, "") {
                (self.report)(&error.to_string());
            }
        }
        self.drop_client(id);
    }

    /// Drops everything about a socket whose connection has failed.
    pub fn forget(&self, id: SocketId) {
        self.closed(id, false);
    }

    fn drop_client(&self, id: SocketId) {
        let (forgotten, stored) = {
            let mut sockets = lock(&self.sockets);
            let forgotten = sockets.held.remove(&id);
            let stored = forgotten.as_ref().and_then(|held| {
                sockets.by_connection.remove(&held.connection.id());
                sockets.kept.remove(&held.connection.id())?.row
            });
            (forgotten, stored)
        };
        if let Some(row) = stored {
            self.remove_stored(row);
        }
        if let Some(held) = forgotten {
            self.hub.on_disconnect(&held.connection);
            self.note_clients();
        }
    }
}

/// What each source has had the hub write, as it is stored: neither a new connection nor a new object lets a source start afresh. A client whose source is not known is neither bounded nor charged.
struct Budget<'a> {
    states: &'a dyn StateStore,
    now_ms: u64,
    report: &'a Report,
}

impl Budget<'_> {
    /// Whether `may` lets `source` have more written. The bound is on what a source costs, so when that cannot be read it stops nobody.
    fn allows(&self, source: Option<SourceTag>, may: impl Fn(u64, u64) -> bool) -> bool {
        let Some(source) = source else {
            return true;
        };
        match self.states.even_at(source) {
            Ok(even_at_ms) => may(even_at_ms, self.now_ms),
            Err(error) => {
                (self.report)(&error.to_string());
                true
            }
        }
    }

    /// Has `source` pay for `rows` of states.
    fn charge(&self, source: Option<SourceTag>, rows: u64) {
        self.pay(source, |even_at_ms| {
            even_after(even_at_ms, self.now_ms, rows)
        });
    }

    /// Notes for `source` what `after` makes of the time it had.
    fn pay(&self, source: Option<SourceTag>, after: impl Fn(u64) -> u64) {
        let Some(source) = source else {
            return;
        };
        let noted = self
            .states
            .even_at(source)
            .and_then(|even_at_ms| self.states.set_even_at(source, after(even_at_ms)));
        if let Err(error) = noted {
            (self.report)(&error.to_string());
        }
    }
}

/// Has the logs a source stores spend from the same budget.
struct LogBudget {
    states: Arc<dyn StateStore>,
    report: Report,
}

impl WriteBudget for LogBudget {
    fn spend(&self, source: Option<SourceTag>, now_ms: u64, records: u64) -> bool {
        let budget = Budget {
            states: &*self.states,
            now_ms,
            report: &self.report,
        };
        let may = budget.allows(source, |even_at_ms, now_ms| {
            may_store(even_at_ms, now_ms, records)
        });
        if may {
            budget.pay(source, |even_at_ms| {
                even_after_rows(even_at_ms, now_ms, records)
            });
        }
        may
    }
}

/// How long a message may be, whatever it is: as long as the longest gossip of which the hub reads every advert, with room for the frame around them.
const LONG_MESSAGE_BYTES: usize = 2 * 1024 * 1024 + 1024;

/// How many items a longer message may hold: more than one for each entry that a write to a log may have.
const MAX_LONG_MESSAGE_ITEMS: usize = 4 * 1024;

/// How long a message of entries may be: as much as a log may hold, with room for the head of each entry and the frame around them.
const MAX_ENTRIES_MESSAGE_BYTES: usize = MAILBOX_LIMITS.max_log_bytes + 16 * MAX_LONG_MESSAGE_ITEMS;

/// Whether a message is short, or of the kinds that carry what applications send and of as few parts as they do. Those take about their own length once decoded, and any other can take several times that.
fn is_worth_decoding(message: &[u8]) -> bool {
    if message.len() <= LONG_MESSAGE_BYTES {
        return true;
    }
    match frame_kind(message).as_deref() {
        Ok(RelayDataFrame::TYPE) => true,
        Ok(DataEntriesFrame::TYPE) => {
            message.len() <= MAX_ENTRIES_MESSAGE_BYTES
                && !has_more_items_than(message, MAX_LONG_MESSAGE_ITEMS)
        }
        Ok(_) => false,
        // Decoding stops there too, and tells what is wrong with it.
        Err(_) => true,
    }
}

/// Keeps what the hub now knows about `connection` on its socket or, when the socket refuses it, in storage with its number on the socket. A connection whose socket has closed has nowhere to keep it and no need to.
fn keep_state<S: HubSocket>(
    hub: &RelayHub,
    sockets: &Mutex<Sockets<S>>,
    budget: &Budget<'_>,
    connection: &HubConnection,
) {
    let Some(socket) = lock(sockets).by_connection.get(&connection.id()).cloned() else {
        return;
    };
    let state = hub.export_connection(connection);
    // The connection works until the object is evicted, after which its client has to connect again, so it is served and the loss is reported.
    if let Err(error) = keep_value(&*socket, sockets, budget, connection.id(), state) {
        (budget.report)(&format!("a connection's state was not kept: {error}"));
    }
}

/// What is done with a state its socket cannot hold.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Due {
    /// It is stored, and this source pays.
    Stored(Option<SourceTag>),
    /// What is kept already will do.
    Later,
    /// It is not stored, though what is kept would mislead the next hub. The connection is served, and closed by that hub.
    Lost,
}

/// What to do with the state whose essence is `now`, of a connection from `source` of which `kept` is kept, and which is an end of a pairing just made if `paired` says so. Whoever asked for the pairing pays for having it saved; everything else is the connection's own doing. That a pairing ended is no reason to save: the other connection does not have it either.
fn due(
    kept: Option<&KeptState>,
    now: &Essence,
    source: Option<SourceTag>,
    paired: Option<&PairedEnd>,
    budget: &Budget<'_>,
) -> Due {
    let own = |may: fn(u64, u64) -> bool, otherwise| {
        if budget.allows(source, may) {
            Due::Stored(source)
        } else {
            otherwise
        }
    };
    let Some((kept, essence)) = kept.and_then(|kept| Some((kept, kept.essence.as_ref()?))) else {
        return own(may_save, Due::Lost);
    };
    if now.proves_more_than(essence) {
        own(may_save, Due::Lost)
    } else if let Some(end) = paired.filter(|end| now.lacks_pairing_of(&end.device, essence)) {
        Due::Stored(end.payer)
    } else if now.devices != essence.devices
        || budget.now_ms.abs_diff(kept.stored_at_ms) >= REFRESH_SAVE_INTERVAL_MS
    {
        own(may_refresh, Due::Later)
    } else {
        Due::Later
    }
}

fn keep_value<S: HubSocket>(
    socket: &S,
    sockets: &Mutex<Sockets<S>>,
    budget: &Budget<'_>,
    connection: u64,
    state: Option<RelayConnectionState>,
) -> Result<(), CoreError> {
    let paired = lock(sockets).paired_end(connection);
    let value = state.as_ref().map(state_to_value);
    let fits = socket.keep(value.as_ref());
    let (Err(_), Some(state), Some(value)) = (&fits, &state, &value) else {
        if fits.is_ok() {
            let mut sockets = lock(sockets);
            sockets.kept.entry(connection).or_default().essence = state.as_ref().map(Essence::of);
        }
        return fits;
    };
    let essence = Essence::of(state);
    let source = socket.source();
    let (id, payer) = {
        let mut sockets = lock(sockets);
        let kept = sockets.kept.get(&connection);
        match due(kept, &essence, source, paired.as_ref(), budget) {
            Due::Stored(payer) => {
                let id = match kept.and_then(|kept| kept.row) {
                    Some(id) => id,
                    None => {
                        let id = sockets.next_stored;
                        sockets.next_stored = id.checked_add(1).ok_or_else(|| {
                            CoreError::Storage("no number is left to store it under".to_owned())
                        })?;
                        id
                    }
                };
                (id, payer)
            }
            Due::Later => {
                // One it loses and announces again may have been another connection's meanwhile, so that is new.
                let kept = sockets.kept.get_mut(&connection);
                if let Some(kept) = kept.and_then(|kept| kept.essence.as_mut()) {
                    kept.devices
                        .retain(|device| essence.devices.contains(device));
                }
                return Ok(());
            }
            Due::Lost => {
                sockets.kept.entry(connection).or_default().essence = None;
                drop(sockets);
                return socket.keep(Some(&unsaved_to_value()));
            }
        }
    };
    let state = to_vec(value);
    // Noted before it is written, so that what a failure leaves behind is still removed with its connection.
    let unsaved = KeptState {
        row: Some(id),
        stored_at_ms: budget.now_ms,
        essence: None,
    };
    lock(sockets).kept.insert(connection, unsaved);
    budget.charge(payer, rows_of(&state));
    let stored = StoredState {
        saved_at_ms: budget.now_ms,
        state,
    };
    let kept = budget.states.put(id, &stored);
    if let Err(error) = kept.and_then(|()| socket.keep(Some(&stored_to_value(id)))) {
        // What the socket kept before is of an earlier state, which the next hub would take for this one.
        socket.keep(Some(&unsaved_to_value()))?;
        return Err(error);
    }
    if let Some(kept) = lock(sockets).kept.get_mut(&connection) {
        kept.essence = Some(essence);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
