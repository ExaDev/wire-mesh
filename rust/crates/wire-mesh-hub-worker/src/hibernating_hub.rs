//! Core's [`RelayHub`] over sockets that outlive the object serving them.
//!
//! The runtime discards an idle Durable Object while its sockets stay open, and builds a new one when the next message arrives. Neither client sees that happen, so neither would know to pair again. Each connection's relay state is therefore kept on its own socket as it changes, or in storage when it is more than a socket holds, and a new hub is built from the sockets it inherits before it handles anything.
//!
//! Everything is written against [`HubSocket`], the few things the hub does to a socket, so the tests drive the same code with sockets of their own.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use futures_core::Stream;
use wire_mesh_kernel::domain::{
    AdvertRefusalReason, DeviceProofOptions, DeviceProofRejection, HubConnection, HubMailbox,
    ProofRefusalReason, RelayConnectionRestore, RelayConnectionState, RelayHub, RelayHubOptions,
    Unrecorded,
};
use wire_mesh_kernel::ports::{Clock, Connection, CoreError, SourceTag};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{
    decode_exact, decode_message, encode_frame, to_vec, Frame, MessageFault,
};

use crate::advert_policy::public_hub_advert_policy;
use crate::attachment::{state_from_value, state_to_value, stored_from_value, stored_to_value};
use crate::pairing_budget::{even_after, may_pair};
use crate::state_store::{StateId, StateStore, StoredState};
use crate::verifier::Verifier;

/// RFC 6455 close codes.
const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_SERVICE_RESTART: u16 = 1012;

/// How long a state in storage may lack what its connection has announced since, in milliseconds. Devices announce themselves again and again, and each save is charged to the account. A hub built from storage gives out adverts at most this much older than the last it had, and learns of a device that is newer than the state when that announces itself again. A pairing is saved at once, with every device the connection has by then.
const REFRESH_SAVE_INTERVAL_MS: u64 = 60_000;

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
#[derive(Debug, Clone, Copy)]
pub enum Message<'a> {
    Binary(&'a [u8]),
    /// A text message, whose content is never read: frames are binary.
    Text,
}

/// Takes one line for the host's log.
pub type Report = Arc<dyn Fn(&str) + Send + Sync>;

/// The sending half of a connection. The receiving half is [`HibernatingHub::message`], which the runtime drives.
struct SocketConnection<S>(Arc<S>);

#[async_trait::async_trait]
impl<S: HubSocket> Connection for SocketConnection<S> {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.0.send(&encode_frame(&frame))
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        Err(CoreError::Transport(
            "the runtime delivers this connection's messages".to_owned(),
        ))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.0.close(CLOSE_NORMAL, "hub closing connection")
    }

    fn source(&self) -> Option<SourceTag> {
        self.0.source()
    }
}

struct Held<S> {
    socket: Arc<S>,
    connection: HubConnection,
    /// Held while a frame of this socket is handled. Waiters are served in the order they came, so frames are handled in the order they arrived even when one of them waits on storage.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl<S> Clone for Held<S> {
    fn clone(&self) -> Self {
        Self {
            socket: Arc::clone(&self.socket),
            connection: self.connection.clone(),
            turn: Arc::clone(&self.turn),
        }
    }
}

/// A connection's state as it was last put in storage.
struct Saved {
    id: StateId,
    at_ms: u64,
    /// It, without what an advert changes. `None` when it is not known, so that the next one is saved.
    lasting: Option<RelayConnectionState>,
}

/// What of `state` its client cannot make good by announcing its devices again: the pairings, the challenge and the proofs.
fn lasting(mut state: RelayConnectionState) -> RelayConnectionState {
    state.device = None;
    state.adverts.clear();
    state
}

/// The sockets this hub holds, by their own number and by their connection's.
struct Sockets<S> {
    held: HashMap<SocketId, Held<S>>,
    by_connection: HashMap<u64, Arc<S>>,
    /// Where the states too large for their sockets are stored, by connection.
    stored: HashMap<u64, Saved>,
    /// Above every number in use.
    next_stored: StateId,
    /// How many states this hub has put in storage.
    saves: u64,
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

fn lock<S>(sockets: &Mutex<Sockets<S>>) -> MutexGuard<'_, Sockets<S>> {
    sockets.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The relay hub as a Durable Object's socket events drive it.
pub struct HibernatingHub<S> {
    hub: Arc<RelayHub>,
    sockets: Shared<S>,
    states: Arc<dyn StateStore>,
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
            stored: HashMap::new(),
            next_stored: 0,
            saves: 0,
        }));
        let hub = Arc::new_cyclic(|hub: &Weak<RelayHub>| {
            let mut options = RelayHubOptions::new(Arc::new(Verifier::new()), Arc::clone(&clock));
            options.extension_policy = Some(public_hub_advert_policy());
            options.mailbox = Some(mailbox);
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
                        format!("ignored {adverts} adverts beyond what a connection may send")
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
            let clock = Arc::clone(&clock);
            let (hub, held, states, refused) = (
                Weak::clone(hub),
                Arc::clone(&sockets),
                Arc::clone(&states),
                Arc::clone(&report),
            );
            options.on_connection_state_changed = Some(Arc::new(move |connection| {
                if let Some(hub) = hub.upgrade() {
                    let now_ms = clock.now_unix_ms();
                    keep_state(&hub, &held, &*states, now_ms, &refused, connection);
                }
            }));
            RelayHub::new(options)
        });
        let this = Self {
            hub,
            sockets,
            states,
            clock,
            report,
        };
        let mut restored = Vec::new();
        let mut referred = HashSet::new();
        for (id, socket) in survivors {
            let mut stored = None;
            let state = match socket.kept() {
                Kept::Nothing => None,
                Kept::Value(value) => match stored_from_value(&value) {
                    Some(id) => {
                        let found = this.stored_state(id);
                        stored = found.as_ref().map(|(at_ms, state)| Saved {
                            id,
                            at_ms: *at_ms,
                            lasting: Some(lasting(state.clone())),
                        });
                        Some(found.map(|(_, state)| state))
                    }
                    None => Some(state_from_value(&value)),
                },
                Kept::Unreadable => Some(None),
            };
            match state {
                None => {
                    this.accept(id, socket);
                }
                Some(Some(state)) => {
                    let connection = this.accept(id, socket);
                    if let Some(stored) = stored {
                        referred.insert(stored.id);
                        lock(&this.sockets).stored.insert(connection.id(), stored);
                    }
                    restored.push(RelayConnectionRestore { connection, state });
                }
                Some(None) => {
                    (this.report)("closed a connection whose state could not be read");
                    if let Err(error) = socket.close(CLOSE_SERVICE_RESTART, "hub restarted") {
                        (this.report)(&error.to_string());
                    }
                }
            }
        }
        this.sweep(&referred);
        if let Err(error) = this.states.forget_even(this.clock.now_unix_ms()) {
            (this.report)(&error.to_string());
        }
        this.hub.restore_connections(&restored);
        this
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
        self.hub.challenge(&connection).await
    }

    fn accept(&self, id: SocketId, socket: S) -> HubConnection {
        let socket = Arc::new(socket);
        let connection = self
            .hub
            .register_connection(Arc::new(SocketConnection(Arc::clone(&socket))));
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
            },
        );
        connection
    }

    /// Handles one message from a socket, after every earlier one from it.
    ///
    /// Bytes that are not canonical CBOR, or a text message, close the socket. A frame outside the schema is dropped, since a newer peer may send one. A message for a socket this hub has forgotten is ignored, as is one still waiting its turn when the socket is forgotten.
    ///
    /// # Errors
    ///
    /// A storage failure of the mailbox.
    pub async fn message(&self, id: SocketId, message: Message<'_>) -> Result<(), CoreError> {
        let Some(held) = lock(&self.sockets).held.get(&id).cloned() else {
            return Ok(());
        };
        let decoded = match message {
            Message::Text => None,
            Message::Binary(bytes) => match decode_message(bytes) {
                Ok(frame) => Some(frame),
                Err(MessageFault::NotInSchema(_)) => return Ok(()),
                Err(MessageFault::Undecodable(_)) => None,
            },
        };
        let Some(frame) = decoded else {
            if let Err(error) = held.socket.close(CLOSE_PROTOCOL_ERROR, "protocol error") {
                (self.report)(&error.to_string());
            }
            self.forget(id);
            return Ok(());
        };
        let _turn = held.turn.lock().await;
        if !lock(&self.sockets).held.contains_key(&id) {
            return Ok(());
        }
        // A relay-connect may wait for a proof, and then pairs when that arrives.
        let payer = match &frame {
            Frame::RelayConnect(_) | Frame::DeviceProof(_) => held.socket.source(),
            _ => None,
        };
        if let Some(source) = payer.filter(|_| matches!(frame, Frame::RelayConnect(_))) {
            // To its client this is a pairing with a device that is not here, which it asks for again.
            if !self.may_pair(source) {
                (self.report)("ignored a pairing beyond what a source may have saved");
                return Ok(());
            }
        }
        // A frame of another socket that is handled while this one waits on storage has its saves counted here too, which costs its sender nothing.
        let before = lock(&self.sockets).saves;
        let handled = self.hub.on_frame(&held.connection, &frame).await;
        let saves = lock(&self.sockets).saves - before;
        if let Some(source) = payer.filter(|_| saves > 0) {
            self.charge(source, saves);
        }
        handled
    }

    /// Whether `source` may have another pairing made. The bound is on what a source costs, so when that cannot be read it turns nobody away.
    fn may_pair(&self, source: SourceTag) -> bool {
        match self.states.even_at(source) {
            Ok(even_at_ms) => may_pair(even_at_ms, self.clock.now_unix_ms()),
            Err(error) => {
                (self.report)(&error.to_string());
                true
            }
        }
    }

    /// Has `source` pay for `saves` states its pairings had saved. It is stored, so that neither a new connection nor a new object lets a source start afresh.
    fn charge(&self, source: SourceTag, saves: u64) {
        let now_ms = self.clock.now_unix_ms();
        let charged = self.states.even_at(source).and_then(|even_at_ms| {
            self.states
                .set_even_at(source, even_after(even_at_ms, now_ms, saves))
        });
        if let Err(error) = charged {
            (self.report)(&error.to_string());
        }
    }

    /// Drops everything about a socket that has closed or failed.
    pub fn forget(&self, id: SocketId) {
        let (forgotten, stored) = {
            let mut sockets = lock(&self.sockets);
            let forgotten = sockets.held.remove(&id);
            let stored = forgotten.as_ref().and_then(|held| {
                sockets.by_connection.remove(&held.connection.id());
                sockets.stored.remove(&held.connection.id())
            });
            (forgotten, stored)
        };
        if let Some(stored) = stored {
            self.remove_stored(stored.id);
        }
        if let Some(held) = forgotten {
            self.hub.on_disconnect(&held.connection);
        }
    }
}

/// Keeps what the hub now knows about `connection` on its socket or, when the socket refuses it, in `states` with its number on the socket. A connection whose socket has closed has nowhere to keep it and no need to.
fn keep_state<S: HubSocket>(
    hub: &RelayHub,
    sockets: &Mutex<Sockets<S>>,
    states: &dyn StateStore,
    now_ms: u64,
    report: &Report,
    connection: &HubConnection,
) {
    let Some(socket) = lock(sockets).by_connection.get(&connection.id()).cloned() else {
        return;
    };
    let state = hub.export_connection(connection);
    // The connection works until the object is evicted, after which its device has to gossip again, so it is served and the loss is reported.
    if let Err(error) = keep_value(&*socket, sockets, states, now_ms, connection.id(), state) {
        report(&format!("a connection's state was not kept: {error}"));
    }
}

fn keep_value<S: HubSocket>(
    socket: &S,
    sockets: &Mutex<Sockets<S>>,
    states: &dyn StateStore,
    now_ms: u64,
    connection: u64,
    state: Option<RelayConnectionState>,
) -> Result<(), CoreError> {
    let value = state.as_ref().map(state_to_value);
    let fits = socket.keep(value.as_ref());
    let (Err(_), Some(state), Some(value)) = (&fits, state, value) else {
        // The socket no longer refers to what was stored, so that can go.
        let stored = lock(sockets).stored.remove(&connection);
        return fits.and(stored.map_or(Ok(()), |stored| states.remove(stored.id)));
    };
    let lasting = lasting(state);
    let id = {
        let mut sockets = lock(sockets);
        match sockets.stored.get(&connection) {
            Some(saved)
                if saved.lasting.as_ref() == Some(&lasting)
                    && now_ms.abs_diff(saved.at_ms) < REFRESH_SAVE_INTERVAL_MS =>
            {
                return Ok(());
            }
            Some(saved) => saved.id,
            None => {
                let id = sockets.next_stored;
                sockets.next_stored = id.checked_add(1).ok_or_else(|| {
                    CoreError::Storage("no number is left to store it under".to_owned())
                })?;
                id
            }
        }
    };
    let unsaved = Saved {
        id,
        at_ms: now_ms,
        lasting: None,
    };
    // Noted before it is written, so that what a failure leaves behind is still removed with its connection.
    {
        let mut sockets = lock(sockets);
        sockets.stored.insert(connection, unsaved);
        sockets.saves += 1;
    }
    states.put(
        id,
        &StoredState {
            saved_at_ms: now_ms,
            state: to_vec(&value),
        },
    )?;
    socket.keep(Some(&stored_to_value(id)))?;
    let saved = Saved {
        id,
        at_ms: now_ms,
        lasting: Some(lasting),
    };
    lock(sockets).stored.insert(connection, saved);
    Ok(())
}

#[cfg(test)]
mod tests;
