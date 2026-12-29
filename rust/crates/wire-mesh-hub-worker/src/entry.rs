//! The Worker: routes a request to the hub's Durable Object, a health answer or the console's static files, and hands the object's socket events to the [`HibernatingHub`].
//!
//! The hub is one named object because a plain Worker's request ends when its response is sent, while an object lives as long as the sockets it accepted. The sockets are accepted for hibernation, so the runtime delivers each message as a call, and may discard the object between calls while the sockets stay open.

use std::cell::Cell;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Serialize;
use wire_mesh_kernel::domain::{DeviceProofOptions, HubMailbox, ProvenDevices};
use wire_mesh_kernel::ports::{Clock, CoreError, KeyValueStorage, SourceTag};
use wire_mesh_kernel::wire::value::CborValue;
use worker::js_sys::{Function, Map, Reflect};
use worker::send::SendWrapper;
use worker::wasm_bindgen::closure::Closure;
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::worker_sys::ext::WebSocketExt;
use worker::worker_sys::DurableObjectState;
use worker::{
    console_error, console_warn, durable_object, event, Context, Date, DurableObject, Env, Error,
    Request, Response, Result, State, WebSocket, WebSocketIncomingMessage, WebSocketPair,
    WorkerVersionMetadata,
};

use crate::banned_devices::{banned_devices, BannedDevices};
use crate::durable_storage::DurableStorage;
use crate::hibernating_hub::{HibernatingHub, HubSocket, Kept, Message, SocketId, Surroundings};
use crate::js_value::{from_js, to_js};
use crate::limiter_key::limiter_key;
use crate::mailbox_limits::{MAILBOX_LIMITS, PROVEN_LIMITS};
use crate::state_store::{Restarts, SqlStateStore};

/// The binding of the hub's Durable Object, and the name of the one object behind it. Its stored logs are found by this name.
const HUB_BINDING: &str = "HUB";
const HUB_NAME: &str = "relay-hub";

/// The variables of `wrangler.toml` that name the hub to its clients and say whether every log needs a proof.
const HUB_NAME_VARIABLE: &str = "HUB_NAME";
const REQUIRE_PROOF_VARIABLE: &str = "REQUIRE_PROOF_FOR_WRITES";

/// The secret that lists the devices the hub refuses, in the form [`banned_devices`] reads. It is a secret since it says whom the operator has trouble with. Without it no device is banned.
const BANNED_DEVICES_SECRET: &str = "BANNED_DEVICES";

/// Where the Worker itself answers for its health, and where the hub's object does. The two differ while a rollout moves the object to a new version.
const HEALTH_PATH: &str = "/health";
const HUB_HEALTH_PATH: &str = "/health/hub";

/// The header in which Cloudflare gives a client's address, in place of any the client sent (<https://developers.cloudflare.com/fundamentals/reference/http-headers/>).
const CLIENT_ADDRESS_HEADER: &str = "CF-Connecting-IP";

/// The binding that counts how often each address asks for the hub's object (<https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/>). `wrangler.toml` says how often it may.
const CONNECT_LIMITER_BINDING: &str = "CONNECT_LIMITER";

#[derive(Serialize)]
struct Health {
    ok: bool,
    node: &'static str,
    roles: [&'static str; 2],
    /// The id of the Worker version that answered.
    version: String,
    /// Whether the hub's object can tell where a client connects from, as its limits for each source need. Only the object says.
    #[serde(rename = "seesSource", skip_serializing_if = "Option::is_none")]
    sees_source: Option<bool>,
    /// Whether the hub's object can tell how much waits to be sent to a client, as its limits on that need ([`unsent`](crate::unsent)). Only the object says.
    #[serde(rename = "seesUnsent", skip_serializing_if = "Option::is_none")]
    sees_unsent: Option<bool>,
    /// How many bytes wait to be sent, to all clients together. Only the object says.
    #[serde(rename = "unsentBytes", skip_serializing_if = "Option::is_none")]
    unsent_bytes: Option<usize>,
    /// How many entries of the list of banned devices the hub's object cannot read, and so bans nothing for. Only the object says.
    #[serde(rename = "unreadableBans", skip_serializing_if = "Option::is_none")]
    unreadable_bans: Option<usize>,
    /// How often the object started anew and found that all clients of the one before it had been cut off. Only the object says, when it can read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    restarts: Option<u64>,
    /// When it last found that, in Unix milliseconds, or 0. As above.
    #[serde(rename = "restartNoticedAt", skip_serializing_if = "Option::is_none")]
    restart_noticed_at: Option<u64>,
}

/// What only the hub's object can say of its health.
#[derive(Clone, Copy)]
struct ObjectHealth {
    sees_source: bool,
    sees_unsent: bool,
    unsent_bytes: usize,
    unreadable_bans: usize,
    restarts: Option<Restarts>,
}

fn address_of(request: &Request) -> Result<Option<IpAddr>> {
    let address = request.headers().get(CLIENT_ADDRESS_HEADER)?;
    Ok(address.and_then(|address| address.parse().ok()))
}

/// Whether the address `request` comes from has asked for the hub's object as often as it may. Each time costs the object a request and storage reads, which are limited for the whole account, so it is asked before the object is.
async fn is_over_limit(request: &Request, env: &Env) -> Result<bool> {
    let Some(address) = address_of(request)? else {
        return Ok(false);
    };
    let limiter = env.rate_limiter(CONNECT_LIMITER_BINDING)?;
    // The limit bounds what one address can cost, not who may connect, so a count that fails turns nobody away.
    match limiter.limit(limiter_key(address)).await {
        Ok(outcome) => Ok(!outcome.success),
        Err(error) => {
            console_warn!("connections are not being counted: {error}");
            Ok(false)
        }
    }
}

fn health(env: &Env, object: Option<ObjectHealth>) -> Result<Response> {
    let restarts = object.and_then(|object| object.restarts);
    Response::from_json(&Health {
        ok: true,
        node: "wire-mesh-cloudflare-hub",
        roles: ["relay", "announcer"],
        version: env
            .get_binding::<WorkerVersionMetadata>("CF_VERSION_METADATA")?
            .id(),
        sees_source: object.map(|object| object.sees_source),
        sees_unsent: object.map(|object| object.sees_unsent),
        unsent_bytes: object.map(|object| object.unsent_bytes),
        unreadable_bans: object.map(|object| object.unreadable_bans),
        restarts: restarts.map(|restarts| restarts.count),
        restart_noticed_at: restarts.map(|restarts| restarts.noticed_at_ms),
    })
}

fn is_upgrade(request: &Request) -> Result<bool> {
    Ok(request.headers().get("Upgrade")?.as_deref() == Some("websocket"))
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
    if is_upgrade(&request)? || request.path() == HUB_HEALTH_PATH {
        if is_over_limit(&request, &env).await? {
            return Response::error("too many connections from this address", 429);
        }
        return env
            .durable_object(HUB_BINDING)?
            .get_by_name(HUB_NAME)?
            .fetch_with_request(request)
            .await;
    }
    if request.path() == HEALTH_PATH {
        return health(&env, None);
    }
    env.assets("ASSETS")?.fetch_request(request).await
}

/// How this hub has its clients prove their devices, or why the variables do not say.
fn device_proof(env: &Env, storage: Arc<dyn KeyValueStorage>) -> Result<DeviceProofOptions> {
    let required = env.var(REQUIRE_PROOF_VARIABLE)?.to_string();
    Ok(DeviceProofOptions {
        hub_names: vec![env.var(HUB_NAME_VARIABLE)?.to_string()],
        proven: ProvenDevices::new(storage, PROVEN_LIMITS),
        required_for_writes: match required.as_str() {
            "yes" => true,
            "no" => false,
            other => {
                return Err(Error::from(format!(
                    "{REQUIRE_PROOF_VARIABLE} is {other:?}, not \"yes\" or \"no\""
                )))
            }
        },
    })
}

/// The devices the operator has banned. A binding that is not a text, as one of the Secrets Store is not, counts as one entry that cannot be read.
fn banned(env: &Env) -> BannedDevices {
    let binding = Reflect::get(env, &JsValue::from(BANNED_DEVICES_SECRET));
    let banned = match binding {
        Ok(binding) if binding.is_undefined() => BannedDevices::default(),
        binding => match binding.ok().and_then(|binding| binding.as_string()) {
            Some(list) => banned_devices(&list),
            None => BannedDevices {
                unreadable: 1,
                ..BannedDevices::default()
            },
        },
    };
    if banned.unreadable > 0 {
        console_error!(
            "{} entries of {BANNED_DEVICES_SECRET} are not device ids and ban nothing",
            banned.unreadable
        );
    }
    banned
}

/// What `socket` was given to send and has not sent yet, in bytes, or `None` for a runtime that does not say. The method `web-sys` has for it returns a number in that case too.
fn unsent(socket: &WebSocket) -> Option<usize> {
    let socket: &worker::web_sys::WebSocket = socket.as_ref();
    let bytes = Reflect::get(socket, &JsValue::from("bufferedAmount")).ok()?;
    // A whole number, and far below what a usize holds.
    bytes.as_f64().map(|bytes| bytes as usize)
}

struct ServerSocket {
    failure: Failure,
    socket: WebSocket,
    runtime: RuntimeState,
    source: Option<SourceTag>,
}

/// Hears of a socket that sending to has failed, which the runtime tells with an `error` event and, when the connection ends only after that, in no other way.
struct Failure {
    socket: SendWrapper<JsValue>,
    listener: SendWrapper<Closure<dyn FnMut()>>,
    heard: Arc<AtomicBool>,
}

impl Failure {
    /// The type of the event, as the runtime names it.
    const EVENT: &'static str = "error";

    fn of(socket: &WebSocket) -> Self {
        let heard = Arc::new(AtomicBool::new(false));
        let hears = Arc::clone(&heard);
        let failure = Self {
            socket: SendWrapper::new(SocketIds::key(socket).clone()),
            listener: SendWrapper::new(Closure::new(move || hears.store(true, Ordering::Relaxed))),
            heard,
        };
        if let Err(error) = failure.call("addEventListener") {
            console_error!("a socket takes no listener: {error:?}");
        }
        failure
    }

    fn call(&self, method: &str) -> std::result::Result<(), JsValue> {
        Reflect::get(&self.socket, &JsValue::from(method))?
            .dyn_into::<Function>()?
            .call2(
                &self.socket,
                &JsValue::from(Self::EVENT),
                (*self.listener).as_ref(),
            )
            .map(|_| ())
    }
}

impl Drop for Failure {
    /// The listener goes with this, and must not be called after.
    fn drop(&mut self) {
        if let Err(error) = self.call("removeEventListener") {
            console_error!("a socket keeps its listener: {error:?}");
        }
    }
}

/// The object's state as the runtime gave it, for what the `worker` crate panics over.
#[derive(Clone)]
struct RuntimeState(SendWrapper<JsValue>);

impl RuntimeState {
    /// Splits off what [`State`] wraps.
    fn of(state: State) -> (Self, State) {
        let runtime = JsValue::from(state._inner());
        let state = State::from(runtime.clone().unchecked_into::<DurableObjectState>());
        (Self(SendWrapper::new(runtime)), state)
    }

    /// Whether `socket` is one the runtime no longer holds. It gives the tags of any other.
    fn has_released(&self, socket: &JsValue) -> bool {
        let tags = Reflect::get(&self.0, &JsValue::from("getTags"));
        let Some(tags) = tags.ok().and_then(|tags| tags.dyn_into::<Function>().ok()) else {
            return false;
        };
        tags.call1(&self.0, socket).is_err()
    }
}

/// The runtime's clock, which stands still while a message is handled and moves between messages.
struct RuntimeClock;

impl Clock for RuntimeClock {
    fn now_unix_ms(&self) -> u64 {
        Date::now().as_millis()
    }
}

fn failed(operation: &str, error: &Error) -> CoreError {
    CoreError::Transport(format!("socket {operation} failed: {error}"))
}

impl HubSocket for ServerSocket {
    fn send(&self, message: &[u8]) -> std::result::Result<(), CoreError> {
        self.socket
            .send_with_bytes(message)
            .map_err(|e| failed("send", &e))
    }

    fn unsent(&self) -> Option<usize> {
        unsent(&self.socket)
    }

    fn broken(&self) -> bool {
        self.runtime_socket().ready_state() == worker::web_sys::WebSocket::CLOSED
    }

    fn released(&self) -> bool {
        self.failure.heard.load(Ordering::Relaxed)
            || self.runtime.has_released(self.runtime_socket().as_ref())
    }

    fn close(&self, code: u16, reason: &str) -> std::result::Result<(), CoreError> {
        self.socket
            .close(Some(code), Some(reason))
            .map_err(|e| failed("close", &e))
    }

    fn keep(&self, state: Option<&CborValue>) -> std::result::Result<(), CoreError> {
        state
            .map_or(Ok(JsValue::NULL), to_js)
            .and_then(|value| self.runtime_socket().serialize_attachment(value))
            .map_err(|e| failed("attachment", &Error::from(e)))
    }

    fn kept(&self) -> Kept {
        match self.runtime_socket().deserialize_attachment() {
            Ok(value) if value.is_null() || value.is_undefined() => Kept::Nothing,
            Ok(value) => from_js(&value).map_or(Kept::Unreadable, Kept::Value),
            Err(_) => Kept::Unreadable,
        }
    }

    fn source(&self) -> Option<SourceTag> {
        self.source
    }
}

impl ServerSocket {
    fn new(socket: WebSocket, runtime: RuntimeState, source: Option<SourceTag>) -> Self {
        Self {
            failure: Failure::of(&socket),
            socket,
            runtime,
            source,
        }
    }

    fn runtime_socket(&self) -> &worker::web_sys::WebSocket {
        self.socket.as_ref()
    }
}

/// Numbers the runtime's socket objects. The runtime hands the same object to every event of one socket for as long as this Durable Object lives, and a JavaScript map finds it by identity.
struct SocketIds {
    ids: Map,
    next: Cell<SocketId>,
}

impl SocketIds {
    fn new() -> Self {
        Self {
            ids: Map::new(),
            next: Cell::new(0),
        }
    }

    fn key(socket: &WebSocket) -> &JsValue {
        AsRef::<worker::web_sys::WebSocket>::as_ref(socket).as_ref()
    }

    fn assign(&self, socket: &WebSocket) -> SocketId {
        let id = self.next.get();
        self.next.set(id + 1);
        self.ids.set(Self::key(socket), &JsValue::from(id));
        id
    }

    fn get(&self, socket: &WebSocket) -> Option<SocketId> {
        let id = self.ids.get(Self::key(socket)).as_f64()?;
        // Every number in the map was a SocketId.
        Some(id as SocketId)
    }

    fn release(&self, socket: &WebSocket) -> Option<SocketId> {
        let id = self.get(socket);
        self.ids.delete(Self::key(socket));
        id
    }
}

/// The hub's Durable Object. Its class name is the one its stored logs belong to.
#[durable_object(websocket)]
pub struct RelayHubDurableObject {
    state: State,
    runtime: RuntimeState,
    env: Env,
    ids: SocketIds,
    hub: HibernatingHub<ServerSocket>,
    /// What this object makes its [`SourceTag`]s with.
    source_key: Vec<u8>,
    unreadable_bans: usize,
}

impl DurableObject for RelayHubDurableObject {
    fn new(state: State, env: Env) -> Self {
        let ids = SocketIds::new();
        let (runtime, state) = RuntimeState::of(state);
        let survivors = state
            .get_websockets()
            .into_iter()
            .map(|socket| {
                // The runtime keeps a socket's tags as long as the socket.
                let source = state
                    .get_tags(&socket)
                    .iter()
                    .find_map(|tag| tag.parse().ok());
                let id = ids.assign(&socket);
                let runtime = runtime.clone();
                (id, ServerSocket::new(socket, runtime, source))
            })
            .collect();
        let storage: Arc<dyn KeyValueStorage> = Arc::new(DurableStorage::new(state.storage()));
        // The runtime reports the panic, and the rollout sees the hub's health fail and puts the previous version back.
        let device_proof = device_proof(&env, Arc::clone(&storage))
            .unwrap_or_else(|error| panic!("the hub's variables: {error}"));
        let banned = banned(&env);
        let states = SqlStateStore::new(state.storage().sql());
        let source_key = states
            .source_key()
            .unwrap_or_else(|error| panic!("the key of the hub's sources: {error}"));
        let hub = HibernatingHub::new(
            survivors,
            Surroundings {
                mailbox: HubMailbox::new(storage, MAILBOX_LIMITS),
                device_proof,
                banned: banned.devices,
                states: Arc::new(states),
                clock: Arc::new(RuntimeClock),
                report: Arc::new(|line: &str| console_warn!("{line}")),
            },
        );
        Self {
            state,
            runtime,
            env,
            ids,
            hub,
            source_key,
            unreadable_bans: banned.unreadable,
        }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        if !is_upgrade(&request)? {
            let object = ObjectHealth {
                sees_source: self.source_of(&request)?.is_some(),
                sees_unsent: unsent(&WebSocketPair::new()?.server).is_some(),
                unsent_bytes: self.hub.unsent(),
                unreadable_bans: self.unreadable_bans,
                restarts: self.hub.restarts(),
            };
            return health(&self.env, Some(object));
        }
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        let source = self.source_of(&request)?;
        match source {
            Some(source) => self
                .state
                .accept_websocket_with_tags(&server, &[&source.to_string()]),
            None => self.state.accept_web_socket(&server),
        }
        self.hub
            .open(
                self.ids.assign(&server),
                ServerSocket::new(server, self.runtime.clone(), source),
            )
            .await
            .map_err(|error| Error::from(error.to_string()))?;
        Response::from_websocket(client)
    }

    async fn websocket_message(
        &self,
        socket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        // A message can still arrive for a socket this object has closed.
        let Some(id) = self.ids.get(&socket) else {
            return Ok(());
        };
        let message = match message {
            WebSocketIncomingMessage::Binary(bytes) => Message::Binary(bytes),
            WebSocketIncomingMessage::String(_) => Message::Text,
        };
        self.hub.message(id, message).await.map_err(|error| {
            console_error!("{error}");
            Error::from(error.to_string())
        })
    }

    async fn websocket_close(
        &self,
        socket: WebSocket,
        _code: usize,
        _reason: String,
        was_clean: bool,
    ) -> Result<()> {
        if let Some(id) = self.ids.release(&socket) {
            self.hub.closed(id, was_clean);
        }
        Ok(())
    }

    async fn websocket_error(&self, socket: WebSocket, _error: Error) -> Result<()> {
        self.forget(&socket);
        Ok(())
    }
}

impl RelayHubDurableObject {
    fn source_of(&self, request: &Request) -> Result<Option<SourceTag>> {
        let address = address_of(request)?;
        Ok(address.map(|address| SourceTag::keyed(address, &self.source_key)))
    }

    fn forget(&self, socket: &WebSocket) {
        if let Some(id) = self.ids.release(socket) {
            self.hub.forget(id);
        }
    }
}
