//! This host's end of a circuit. A relay passes bytes between two peers that cannot reach each other, and the two run over them the TLS connection they would otherwise have run over TCP. It serves the streams either opens to the other.

use std::collections::btree_map::{BTreeMap, Entry};
use std::pin::pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use crate::adapters::AuthenticatedStream;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use wire_mesh_kernel::frame::{FramePayload, RelaySubFrame};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::connection::Outbox;
use crate::lane::Lane;
use crate::patience::{STALL_LIMIT, STRANGER_FRAME_LEN};
use crate::{core_error, Seen, TokioMeshTransport, TrafficLane, Way, CLOSE_REFUSED};

/// How much of a circuit waits at this end in each direction, for TLS to read or for the relay to take.
const CIRCUIT_BUFFER: usize = STRANGER_FRAME_LEN;

/// The most bytes sent on a circuit in one frame: one whole TLS record (RFC 8446, section 5.2).
const CIRCUIT_FRAME: usize = 5 + 16 * 1024 + 256;

/// What a host sends empty data on to say that it takes circuits on the connection. A relay passes on nothing for a circuit it does not have.
const NO_CIRCUIT: [u8; 16] = [0; 16];

/// What a relay passed on from the peer at the other end of a circuit. An empty one announces the circuit.
#[derive(Debug)]
pub(crate) struct Relayed {
    from: HostId,
    circuit_id: [u8; 16],
    ciphertext: Vec<u8>,
}

/// A connection to a peer that `relay` carries.
#[derive(Debug, Clone)]
struct Link {
    relay: HostId,
    lane: Arc<Lane>,
}

#[derive(Debug, Default)]
pub(crate) struct Circuits {
    /// Who takes what each relay passes on, for the relays this host attends.
    attended: StdMutex<BTreeMap<HostId, mpsc::Sender<Relayed>>>,
    /// The tokens this host may ask each relay for a circuit with. A relay takes each only once.
    tokens: StdMutex<BTreeMap<HostId, Vec<Vec<u8>>>>,
    /// The peers this host has asked for a circuit to, which it therefore wants to hear from.
    sought: StdMutex<Vec<HostId>>,
    links: watch::Sender<BTreeMap<HostId, Link>>,
}

fn locked<T>(shared: &StdMutex<T>) -> MutexGuard<'_, T> {
    // No code panics while it holds one of these.
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Circuits {
    /// Hands on what `relay` passed on, waiting until it is taken. It goes nowhere when this host does not attend that relay.
    pub(crate) async fn take(
        &self,
        relay: HostId,
        from: HostId,
        circuit_id: [u8; 16],
        ciphertext: Vec<u8>,
    ) {
        let taker = locked(&self.attended).get(&relay).cloned();
        if let Some(taker) = taker {
            let _ = taker
                .send(Relayed {
                    from,
                    circuit_id,
                    ciphertext,
                })
                .await;
        }
    }

    /// The connection to `peer` that a relay carries, if one is open.
    pub(crate) fn lane_to(&self, peer: HostId) -> Option<Arc<Lane>> {
        let links = self.links.borrow();
        let lane = &links.get(&peer)?.lane;
        (!lane.has_ended()).then(|| Arc::clone(lane))
    }

    pub(crate) fn seeks(&self, peer: HostId) -> bool {
        locked(&self.sought).contains(&peer)
    }
}

/// Lists a connection for as long as it is held.
struct Listed<'a> {
    circuits: &'a Circuits,
    peer: HostId,
    lane: &'a Arc<Lane>,
}

impl<'a> Listed<'a> {
    fn new(circuits: &'a Circuits, relay: HostId, peer: HostId, lane: &'a Arc<Lane>) -> Self {
        let link = Link {
            relay,
            lane: Arc::clone(lane),
        };
        circuits.links.send_modify(|links| {
            links.insert(peer, link);
        });
        Self {
            circuits,
            peer,
            lane,
        }
    }
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.circuits.links.send_if_modified(|links| {
            // A later circuit to the same peer may have taken its place.
            let listed = links
                .get(&self.peer)
                .is_some_and(|link| Arc::ptr_eq(&link.lane, self.lane));
            listed && links.remove(&self.peer).is_some()
        });
    }
}

/// One circuit that is being served. Dropping it ends the connection.
struct End {
    circuit_id: [u8; 16],
    inbound: WriteHalf<DuplexStream>,
    serving: JoinHandle<()>,
}

impl Drop for End {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

impl TokioMeshTransport {
    /// Keeps `token`, which must name [`RELAY_AUDIENCE`](wire_mesh_kernel::state::RELAY_AUDIENCE) as its audience, for asking `relay` for one circuit.
    pub fn add_relay_token(&self, relay: HostId, token: &CoseSign1Envelope) -> FabricResult<()> {
        let token = minicbor::to_vec(token)
            .map_err(|e| FabricError::InvalidState(format!("encode relay token: {e}")))?;
        locked(&self.circuits.tokens)
            .entry(relay)
            .or_default()
            .push(token);
        Ok(())
    }

    /// Connects to `relay` and accepts the circuits it announces, so that a peer which cannot reach this host directly can through it. The relay must have been [registered](Self::register_peer_addr), and keeps the connection only if it trusts this host or a circuit uses it. Like a listener, this keeps the transport alive.
    pub async fn attend_relay(&self, relay: HostId) -> FabricResult<()> {
        let lane = self.relay_lane(relay).await?;
        // This connection may be the only thing the relay ever hears from this host, and it could not tell it from one that measures the address.
        lane.write(&FramePayload::Relay(RelaySubFrame::Data {
            circuit_id: NO_CIRCUIT,
            ciphertext: Vec::new(),
        }))
        .await?;
        lane.settle().await
    }

    /// The connection circuits through `relay` are sent on.
    async fn relay_lane(&self, relay: HostId) -> FabricResult<Arc<Lane>> {
        {
            let mut attended = locked(&self.circuits.attended);
            if let Entry::Vacant(vacant) = attended.entry(relay) {
                let (taker, relayed) = mpsc::channel(1);
                vacant.insert(taker);
                tokio::spawn(self.clone().serve_circuits(relay, relayed));
            }
        }
        // Never one that another relay carries: two relays could then each be reached through the other.
        let lane = self.direct_lane(relay, TrafficLane::Lane2Bulk).await?;
        lane.greeting(self.limits.dial).await?;
        Ok(lane)
    }

    /// Asks `relay`, which is in `region`, for a circuit to `peer` and returns once the connection over it is open.
    pub(crate) async fn connect_through(
        &self,
        relay: HostId,
        peer: HostId,
        region: String,
    ) -> FabricResult<()> {
        let token = locked(&self.circuits.tokens)
            .get_mut(&relay)
            .and_then(Vec::pop)
            .ok_or_else(|| FabricError::Denied("no token left for this relay".into()))?;
        let lane = self.relay_lane(relay).await?;
        {
            let mut sought = locked(&self.circuits.sought);
            if !sought.contains(&peer) {
                sought.push(peer);
            }
        }
        lane.write(&FramePayload::Relay(RelaySubFrame::Connect {
            target_peer: peer.0,
            region,
            cap_cose1_cbor: token,
        }))
        .await?;
        let mut links = self.circuits.links.subscribe();
        let link = {
            let through = |links: &BTreeMap<HostId, Link>| {
                links.get(&peer).is_some_and(|link| link.relay == relay)
            };
            let opened = timeout(self.limits.dial, links.wait_for(through)).await;
            opened
                .ok()
                .and_then(Result::ok)
                .and_then(|links| links.get(&peer).cloned())
        }
        .ok_or_else(|| FabricError::Transport("the relay opened no circuit in time".into()))?;
        link.lane.greeting(self.limits.dial).await?;
        Ok(())
    }

    /// Serves the circuits that `relay` announces, giving each what the relay passes on for it.
    async fn serve_circuits(self, relay: HostId, mut relayed: mpsc::Receiver<Relayed>) {
        let mut ends: BTreeMap<HostId, End> = BTreeMap::new();
        while let Some(Relayed {
            from,
            circuit_id,
            ciphertext,
        }) = relayed.recv().await
        {
            ends.retain(|_, end| !end.serving.is_finished());
            let open = ends
                .get_mut(&from)
                .filter(|end| end.circuit_id == circuit_id);
            match open {
                // Two peers that connect at once each hear of the circuit twice, and the second time there is nothing to give it.
                Some(end) => {
                    let taken = timeout(STALL_LIMIT, end.inbound.write_all(&ciphertext)).await;
                    if !matches!(taken, Ok(Ok(()))) {
                        ends.remove(&from);
                    }
                }
                // A new circuit to the same peer means the one before has ended.
                None if ciphertext.is_empty() => {
                    ends.insert(from, self.open_end(relay, from, circuit_id));
                }
                None => {}
            }
        }
    }

    fn open_end(&self, relay: HostId, peer: HostId, circuit_id: [u8; 16]) -> End {
        let (near, far) = tokio::io::duplex(CIRCUIT_BUFFER);
        let (outbound, inbound) = tokio::io::split(far);
        let host = self.clone();
        let serving = tokio::spawn(async move {
            let mut sending = pin!(host.send_on(relay, circuit_id, outbound));
            tokio::select! {
                () = host.serve_circuit(relay, peer, near) => {
                    // What it said last, such as why it refused the peer.
                    let _ = timeout(host.limits.dial, sending).await;
                }
                () = &mut sending => {}
            }
        });
        End {
            circuit_id,
            inbound,
            serving,
        }
    }

    /// Sends what is written to `outbound` on a circuit, until that ends or the relay is gone.
    async fn send_on(
        &self,
        relay: HostId,
        circuit_id: [u8; 16],
        mut outbound: ReadHalf<DuplexStream>,
    ) {
        let Ok(lane) = self.relay_lane(relay).await else {
            return;
        };
        let mut buffer = vec![0; CIRCUIT_FRAME];
        while let Ok(read @ 1..) = outbound.read(&mut buffer).await {
            let data = FramePayload::Relay(RelaySubFrame::Data {
                circuit_id,
                ciphertext: buffer[..read].to_vec(),
            });
            if lane.write(&data).await.is_err() {
                return;
            }
        }
    }

    /// The TLS connection to `peer` over the bytes of a circuit. Both ends know both ids, so the lower one is the client.
    async fn join(&self, peer: HostId, circuit: DuplexStream) -> FabricResult<AuthenticatedStream> {
        if self.local_host_id < peer {
            return self
                .tls
                .connect_over(circuit, DeviceId(peer.0))
                .await
                .map_err(core_error);
        }
        let acceptor = self.tls.authenticated_acceptor().map_err(core_error)?;
        let stream = acceptor.accept(circuit).await.map_err(core_error)?;
        if stream.peer_device_id().0 != peer.0 {
            return Err(FabricError::Denied(
                "the relay joined this host to another peer than it said".into(),
            ));
        }
        Ok(stream)
    }

    /// Serves the connection to `peer` over one circuit until it ends or the peer sends a frame it may not.
    async fn serve_circuit(&self, relay: HostId, peer: HostId, circuit: DuplexStream) {
        let Ok(Ok(stream)) = timeout(self.limits.dial, self.join(peer, circuit)).await else {
            return;
        };
        let (lane, mut connection, reading) = Lane::read_elsewhere(stream, self.limits.silence);
        let lane = Arc::new(lane);
        let outbox = Outbox::Lane(Arc::clone(&lane));
        let listed = Listed::new(&self.circuits, relay, peer, &lane);
        let mut seen = Seen::default();
        let served = tokio::select! {
            served = self.serve_peer(&mut connection, &outbox, peer, &mut seen, Way::Circuit(&reading)) => served,
            // The relay says nothing when the peer goes, so only the peer's silence shows it.
            () = lane.until_silent() => Ok(()),
        };
        drop(listed);
        let reason = match served {
            Ok(()) => "the circuit ended".to_owned(),
            Err(refusal) => {
                let close = FramePayload::Close {
                    code: CLOSE_REFUSED,
                    reason: refusal.to_string(),
                };
                // The peer may have gone already, and the connection ends either way.
                let _ = lane.write(&close).await;
                refusal.to_string()
            }
        };
        reading.end(reason.clone());
        let _ = connection.shutdown().await;
        if seen.known {
            self.events.disconnected(peer, reason);
        }
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use crate::adapters::{TlsIdentity, TlsTransport};

    use super::*;

    fn identity() -> (HostId, TlsIdentity) {
        let identity = TlsIdentity::generate_p256();
        (HostId(identity.device_id().unwrap().0), identity)
    }

    /// Joins a host to a peer, and says whether the host accepted it. `client` is whether the host is the TLS client, and `misnamed` whether the peer is another than the relay said.
    async fn joins(client: bool, misnamed: bool) -> bool {
        let (host, own) = identity();
        // The host's role follows from the id it was told.
        let (named, honest) = loop {
            let (id, identity) = identity();
            if (host < id) == client {
                break (id, identity);
            }
        };
        let identity = if misnamed { identity().1 } else { honest };
        let transport = TokioMeshTransport::new(own, "uk-lon", []).unwrap();
        let (near, far) = tokio::io::duplex(CIRCUIT_BUFFER);
        let peer = TlsTransport::new(identity);
        tokio::spawn(async move {
            let joined = if client {
                let acceptor = peer.authenticated_acceptor().unwrap();
                acceptor.accept(far).await
            } else {
                peer.connect_over(far, DeviceId(host.0)).await
            };
            // It stays until the host has gone, so its leaving is never why the host refuses it.
            if let Ok(mut connection) = joined {
                let _ = connection.read(&mut [0]).await;
            }
        });
        transport.join(named, near).await.is_ok()
    }

    #[tokio::test]
    async fn only_the_peer_the_relay_named_is_accepted() {
        for client in [true, false] {
            assert!(joins(client, false).await, "client: {client}");
            assert!(!joins(client, true).await, "client: {client}");
        }
    }
}
