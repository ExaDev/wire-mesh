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
    GossipFrame, PeerAdvert, PongFrame, RelayConnectFrame, RelayDataFrame, RelayInboundFrame,
};
use wire_mesh_wire::Frame;

use crate::domain::advert_extension_policy::{
    check_advert_extensions, AdvertExtensionPolicy, AdvertExtensionVerdict,
};
use crate::domain::hub_mailbox::{is_data_frame, HubMailbox, MailboxRefusalReason};
use crate::domain::peer_advert::{verify_peer_advert, PeerAdvertVerdict};
use crate::domain::room_path::{device_id_from_hex, device_id_to_hex};
use crate::ports::{Connection, CoreError, Identity};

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
    pub device: DeviceId,
    pub adverts: Vec<PeerAdvert>,
    pub paired_devices: Vec<DeviceId>,
    pub most_recent_device: Option<DeviceId>,
}

/// One surviving connection paired with the state a prior hub instance held for it.
#[derive(Clone, Debug)]
pub struct RelayConnectionRestore {
    pub connection: HubConnection,
    pub state: RelayConnectionState,
}

/// An advert refused by the hub's extension policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertRefusal {
    pub device: DeviceId,
    pub key: String,
}

/// A `core/data` frame refused by the hub's mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxRefusal {
    pub device: Option<DeviceId>,
    pub reason: MailboxRefusalReason,
}

pub type AdvertRefusedHook = Arc<dyn Fn(AdvertRefusal) + Send + Sync>;
pub type MailboxRefusedHook = Arc<dyn Fn(MailboxRefusal) + Send + Sync>;
pub type ConnectionStateHook = Arc<dyn Fn(&HubConnection) + Send + Sync>;

/// Construction options for [`RelayHub`].
#[derive(Clone)]
pub struct RelayHubOptions {
    pub identity: Arc<dyn Identity>,
    pub extension_policy: Option<AdvertExtensionPolicy>,
    pub on_advert_refused: Option<AdvertRefusedHook>,
    pub mailbox: Option<HubMailbox>,
    pub on_mailbox_refused: Option<MailboxRefusedHook>,
    pub on_connection_state_changed: Option<ConnectionStateHook>,
}

impl RelayHubOptions {
    /// Creates default hub options with `identity` for advert signature verification.
    #[must_use]
    pub fn new(identity: Arc<dyn Identity>) -> Self {
        Self {
            identity,
            extension_policy: None,
            on_advert_refused: None,
            mailbox: None,
            on_mailbox_refused: None,
            on_connection_state_changed: None,
        }
    }
}

#[derive(Clone)]
struct Registration {
    connection: HubConnection,
    advert: PeerAdvert,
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
}

impl HubState {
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

/// Transport-independent star relay hub and directory forwarder.
pub struct RelayHub {
    options: RelayHubOptions,
    state: Mutex<HubState>,
}

impl RelayHub {
    /// Creates a new relay hub with `options`.
    #[must_use]
    pub fn new(options: RelayHubOptions) -> Self {
        Self {
            options,
            state: Mutex::new(HubState::default()),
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
        self.serve_stream(&handle, stream).await;
        Ok(())
    }

    /// Drives a connection to an upstream hub as this hub's uplink.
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
        if !local_adverts.is_empty() {
            let _ = handle
                .send(Frame::Gossip(GossipFrame {
                    peers: local_adverts,
                }))
                .await;
        }
        self.serve_stream(&handle, stream).await;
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
        self.on_disconnect(handle);
    }

    /// Processes one inbound `frame` on `conn`.
    ///
    /// # Errors
    ///
    /// Propagates mailbox storage failures. A frame that cannot be forwarded is dropped, since the connection that died is the receiver's and not `conn`.
    pub async fn on_frame(&self, conn: &HubConnection, frame: &Frame) -> Result<(), CoreError> {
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

    async fn handle_gossip(
        &self,
        conn: &HubConnection,
        gossip: &GossipFrame,
    ) -> Result<(), CoreError> {
        let mut verified = Vec::with_capacity(gossip.peers.len());
        let mut refused_hooks = Vec::new();
        for advert in &gossip.peers {
            if verify_peer_advert(self.options.identity.as_ref(), advert).await
                != PeerAdvertVerdict::Valid
            {
                continue;
            }
            if let Some(policy) = &self.options.extension_policy {
                if let AdvertExtensionVerdict::Refused { key } =
                    check_advert_extensions(advert, policy)
                {
                    refused_hooks.push(AdvertRefusal {
                        device: advert.device,
                        key,
                    });
                    continue;
                }
            }
            verified.push(advert.clone());
        }
        if let Some(cb) = &self.options.on_advert_refused {
            for refusal in refused_hooks {
                cb(refusal);
            }
        }
        if verified.is_empty() {
            return Ok(());
        }

        let (accepted, supplanted, forward_targets, catch_up) = {
            let mut st = self.lock_state();
            let mut accepted = Vec::new();
            let mut supplanted_ids = HashSet::new();
            let mut supplanted = Vec::new();

            for advert in verified {
                let key = device_id_to_hex(&advert.device);
                if let Some(prev) = st.devices.get(&key) {
                    if !supersedes(prev, &advert, conn.id) {
                        continue;
                    }
                    if prev.connection.id != conn.id && supplanted_ids.insert(prev.connection.id) {
                        supplanted.push(prev.connection.clone());
                    }
                }
                st.set_device_registration(
                    key,
                    Registration {
                        connection: conn.clone(),
                        advert: advert.clone(),
                    },
                );
                accepted.push(advert);
            }
            if accepted.is_empty() {
                return Ok(());
            }
            let first_dev = st.device_order.iter().find_map(|key| {
                st.devices
                    .get(key)
                    .filter(|reg| reg.connection.id == conn.id)
                    .map(|reg| reg.advert.device)
            });
            if let Some(dev) = first_dev {
                st.connection_device.insert(conn.id, dev);
            }
            let forward_targets: Vec<HubConnection> = st
                .connections
                .iter()
                .filter(|c| c.id != conn.id)
                .cloned()
                .collect();
            let is_uplink = st.uplink.as_ref().is_some_and(|u| u.id == conn.id);
            let catch_up: Vec<PeerAdvert> = if is_uplink {
                Vec::new()
            } else {
                st.device_order
                    .iter()
                    .filter_map(|k| st.devices.get(k))
                    .filter(|reg| reg.connection.id != conn.id)
                    .map(|reg| reg.advert.clone())
                    .collect()
            };
            (accepted, supplanted, forward_targets, catch_up)
        };

        self.state_changed(conn);
        for other in supplanted {
            self.state_changed(&other);
        }

        let forwarded = Frame::Gossip(GossipFrame { peers: accepted });
        for target in forward_targets {
            let _ = target.send(forwarded.clone()).await;
        }
        if !catch_up.is_empty() {
            let _ = conn
                .send(Frame::Gossip(GossipFrame { peers: catch_up }))
                .await;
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
        let sender = self.lock_state().connection_device.get(&conn.id).copied();
        let reply = mailbox
            .handle(sender.as_ref(), frame, |reason| {
                if let Some(cb) = &self.options.on_mailbox_refused {
                    cb(MailboxRefusal {
                        device: sender,
                        reason,
                    });
                }
            })
            .await?;
        if let Some(reply_frame) = reply {
            let _ = conn.send(reply_frame).await;
        }
        Ok(())
    }

    /// Exports the serialisable relay state for `conn`, or `None` when it has
    /// never gossiped an advert.
    #[must_use]
    pub fn export_connection(&self, conn: &HubConnection) -> Option<RelayConnectionState> {
        let st = self.lock_state();
        let device = *st.connection_device.get(&conn.id)?;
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
        })
    }

    /// Restores connections and pairings persisted from an earlier hub instance.
    pub fn restore_connections(&self, entries: &[RelayConnectionRestore]) {
        let mut st = self.lock_state();
        let mut by_device: HashMap<String, HubConnection> = HashMap::new();
        for entry in entries {
            st.ensure_connection(&entry.connection);
            st.connection_device
                .insert(entry.connection.id, entry.state.device);
            by_device.insert(
                device_id_to_hex(&entry.state.device),
                entry.connection.clone(),
            );
            for advert in &entry.state.adverts {
                st.set_device_registration(
                    device_id_to_hex(&advert.device),
                    Registration {
                        connection: entry.connection.clone(),
                        advert: advert.clone(),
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
    use crate::adapters::tcp_transport::TcpTransport;
    use crate::domain::advert_extension_policy::AdvertExtensionPolicy;
    use crate::domain::hub_mailbox::{HubMailbox, MailboxLimits};
    use crate::domain::peer_advert::sign_peer_advert;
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
        let mut opts = RelayHubOptions::new(hub_id);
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
        let hub = Arc::new(RelayHub::new(RelayHubOptions::new(Arc::new(
            NodeIdentity::generate_ed25519(),
        ))));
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
        let mut opts = RelayHubOptions::new(hub_id);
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
            Arc::clone(&hub_id) as Arc<dyn Identity>
        )));
        let gateway = Arc::new(RelayHub::new(RelayHubOptions::new(hub_id)));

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
        let hub1 = RelayHub::new(RelayHubOptions::new(Arc::new(
            NodeIdentity::generate_ed25519(),
        )));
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
        let hub2 = RelayHub::new(RelayHubOptions::new(Arc::new(
            NodeIdentity::generate_ed25519(),
        )));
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
}
