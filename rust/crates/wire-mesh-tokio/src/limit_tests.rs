//! What a peer can make this host hold, and for how long, is bounded.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::adapters::{AuthenticatedStream, TlsIdentity, TlsTransport};
use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{FabricResult, MeshTransport, QosClass, StreamHandle, TransportEvent};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use wire_mesh_domains::DOMAIN_CORE_DATA;
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::frame::{
    BinaryFrameHeader, FramePayload, GossipSubFrame, Opcode, RelaySubFrame, MAX_FRAME_BODY_LEN,
};
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::state::{
    KernelEvent, MAX_STREAMS_FROM_PEER, MAX_STREAMS_PER_PEER, RELAY_AUDIENCE, STREAM_BUFFER_BYTES,
};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::cluster_rpc::{read_rpc_frame, ClusterRpcNode, ClusterRpcOp, MAX_RPC_FRAME_LEN};
use crate::patience::Limits;
use crate::psk_oob::PSK_OOB_WIRE_MAGIC;
use crate::stream_token::sign_stream_token;
use crate::{
    read_kernel_frame, write_kernel_frame, TokioMeshTransport, MAX_CONNECTIONS_PER_PEER,
    MAX_PSK_MESSAGES_PER_PEER, MAX_PSK_MESSAGE_LEN,
};

const REGION: &str = "uk-lon";
const ISSUER: HostId = HostId([0x77; 32]);
/// More than any limit a test here waits for.
const PATIENCE: Duration = Duration::from_secs(45);
/// Limits a test can wait out, and long enough for a busy machine to do in them what it should.
const SHORT: Limits = Limits {
    dial: Duration::from_secs(3),
    probation: Duration::from_secs(2),
    silence: Duration::from_secs(1),
    call: Duration::from_secs(3),
};

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn transport() -> TokioMeshTransport {
    transport_as(TlsIdentity::generate_p256())
}

fn transport_as(identity: TlsIdentity) -> TokioMeshTransport {
    let mut host = TokioMeshTransport::new(identity, REGION, [REGION.to_owned()]).unwrap();
    host.limits = SHORT;
    host
}

async fn serving() -> (TokioMeshTransport, SocketAddr) {
    let host = transport();
    host.trust_issuer(ISSUER, issuer_key().verifying_key())
        .unwrap();
    let address = host
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    (host, address)
}

async fn open(client: &TokioMeshTransport, server: HostId) -> FabricResult<StreamHandle> {
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    let token = sign_stream_token(
        ISSUER,
        &issuer_key(),
        client.local_host_id(),
        DOMAIN_CORE_DATA,
        expires,
    )?;
    let trace = W3cTraceContext {
        trace_id: [1; 16],
        span_id: [1; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    };
    client
        .open_stream(
            server,
            DOMAIN_CORE_DATA,
            QosClass::P1InteractiveRpc,
            &token,
            trace,
        )
        .await
}

/// Yields `ready` and then nothing, recording the most room it was offered once those were read.
struct Stalled {
    ready: Vec<u8>,
    offered: Arc<Mutex<usize>>,
}

impl AsyncRead for Stalled {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.ready.is_empty() {
            let mut offered = self.offered.lock().unwrap();
            *offered = buf.remaining().max(*offered);
            return Poll::Pending;
        }
        let count = buf.remaining().min(self.ready.len());
        buf.put_slice(&self.ready.drain(..count).collect::<Vec<_>>());
        Poll::Ready(Ok(()))
    }
}

/// The room a reader makes for a body of which only the stated length has come, and whether it gives up on it.
async fn stalled<T>(
    header: Vec<u8>,
    read: impl AsyncFnOnce(&mut Stalled) -> FabricResult<T>,
) -> (usize, bool) {
    let offered = Arc::new(Mutex::new(0));
    let mut source = Stalled {
        ready: header,
        offered: Arc::clone(&offered),
    };
    let ended = tokio::time::timeout(PATIENCE, read(&mut source)).await;
    let room = *offered.lock().unwrap();
    (room, matches!(ended, Ok(Err(_))))
}

#[tokio::test(start_paused = true)]
async fn a_reader_makes_room_for_a_body_as_it_arrives_and_gives_up_when_it_stops() {
    let kernel = BinaryFrameHeader::new(Opcode::Gossip, MAX_FRAME_BODY_LEN as u32).to_bytes();
    let rpc = (MAX_RPC_FRAME_LEN as u32).to_be_bytes();
    let kernel = stalled(kernel.to_vec(), async |s| read_kernel_frame(s).await).await;
    let rpc = stalled(rpc.to_vec(), async |s| read_rpc_frame(s).await).await;
    for (what, (room, ended)) in [("kernel", kernel), ("rpc", rpc)] {
        assert!(room <= 64 * 1024, "{what}: {room} bytes for none received");
        assert!(ended, "{what}: still waiting");
    }
}

/// Accepts connections and never sends a byte.
async fn mute() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            sockets.push(socket);
        }
    });
    (address, held)
}

#[tokio::test]
async fn a_peer_that_does_not_answer_a_dial_delays_nobody_else() {
    let (server, address) = serving().await;
    let (mute_address, _held) = mute().await;
    let client = transport();
    let mute_id = HostId([0x55; 32]);
    client.register_peer_addr(mute_id, mute_address).await;
    client
        .register_peer_addr(server.local_host_id(), address)
        .await;
    let waiting = {
        let client = client.clone();
        tokio::spawn(async move { open(&client, mute_id).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    tokio::time::timeout(SHORT.dial / 2, open(&client, server.local_host_id()))
        .await
        .expect("waited for the other peer")
        .unwrap();
    let ended = tokio::time::timeout(PATIENCE, waiting).await;
    assert!(ended.expect("the dial never ended").unwrap().is_err());
}

/// Completes the TLS handshake on each connection, announces itself if `greets`, and then says nothing.
async fn silent(greets: bool) -> (HostId, SocketAddr, JoinHandle<()>) {
    let identity = TlsIdentity::generate_p256();
    let id = HostId(identity.device_id().unwrap().0);
    let acceptor = TlsTransport::new(identity)
        .authenticated_acceptor()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            let mut connection = acceptor.accept(socket).await.unwrap();
            if greets {
                let hello = FramePayload::hello(id.0, REGION.to_owned(), Vec::new());
                write_kernel_frame(&mut connection, &hello).await.unwrap();
            }
            held.push(connection);
        }
    });
    (id, address, held)
}

#[tokio::test]
async fn a_peer_that_never_announces_itself_is_given_up_on() {
    let (id, address, _held) = silent(false).await;
    let client = transport();
    client.register_peer_addr(id, address).await;
    let opened = tokio::time::timeout(PATIENCE, open(&client, id)).await;
    assert!(opened.expect("the opening never ended").is_err());
    assert!(client.streams().unwrap().is_empty());
}

#[tokio::test]
async fn a_resume_the_peer_never_answers_ends() {
    let (id, address, _held) = silent(true).await;
    let client = transport();
    client.register_peer_addr(id, address).await;
    let stream = open(&client, id).await.unwrap();
    let mac = client.resume_mac_for(stream.stream_id, 0).unwrap();
    let resumed =
        tokio::time::timeout(PATIENCE, client.resume_stream(stream.stream_id, &mac, 0)).await;
    assert!(resumed.expect("the resume never ended").is_err());
}

/// A connection on which the server has announced itself and `identity`'s owner has sent nothing.
async fn connect(
    identity: TlsIdentity,
    server: &TokioMeshTransport,
    address: SocketAddr,
) -> AuthenticatedStream {
    let mut connection = TlsTransport::new(identity)
        .connect_authenticated(address, DeviceId(server.local_host_id().0))
        .await
        .unwrap();
    let greeting = read_kernel_frame(&mut connection).await.unwrap();
    assert!(matches!(greeting, FramePayload::Hello { .. }));
    connection
}

fn hello(identity: &TlsIdentity) -> FramePayload {
    FramePayload::Hello {
        version: 1,
        cipher_suites: Vec::new(),
        capabilities_bits: 0,
        node_id: identity.device_id().unwrap().0,
        region: REGION.to_owned(),
    }
}

/// Whether `connection` is closed for a stated reason before `limit`.
async fn refused(connection: &mut AuthenticatedStream, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        loop {
            match read_kernel_frame(connection).await {
                Ok(FramePayload::Close { .. }) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    })
    .await
    .unwrap_or(false)
}

#[tokio::test]
async fn a_frame_from_a_peer_with_no_stream_is_refused_by_its_header_alone() {
    let (mut server, _) = serving().await;
    // Nothing here is refused for taking too long.
    server.limits.probation = PATIENCE * 2;
    let address = server
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let longest = MAX_FRAME_BODY_LEN as u32;
    for (greets, header) in [
        (false, BinaryFrameHeader::new(Opcode::Gossip, 10)),
        (false, BinaryFrameHeader::new(Opcode::Hello, longest)),
        (true, BinaryFrameHeader::new(Opcode::Gossip, longest)),
    ] {
        let identity = TlsIdentity::generate_p256();
        let hello = hello(&identity);
        let mut connection = connect(identity, &server, address).await;
        if greets {
            write_kernel_frame(&mut connection, &hello).await.unwrap();
        }
        connection.write_all(&header.to_bytes()).await.unwrap();
        connection.flush().await.unwrap();
        assert!(refused(&mut connection, PATIENCE).await, "{header:?}");
    }
}

#[tokio::test]
async fn a_peer_that_opens_nothing_is_not_kept_however_much_it_says() {
    let (server, address) = serving().await;
    for greets in [false, true] {
        let identity = TlsIdentity::generate_p256();
        let hello = hello(&identity);
        let connection = connect(identity, &server, address).await;
        let (mut read, mut write) = tokio::io::split(connection);
        let talking = tokio::spawn(async move {
            if !greets {
                return std::future::pending().await;
            }
            write_kernel_frame(&mut write, &hello).await.unwrap();
            let ping = FramePayload::Ping {
                nonce: 1,
                sent_ms: 0,
            };
            while write_kernel_frame(&mut write, &ping).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let ended = tokio::time::timeout(PATIENCE, async {
            while read_kernel_frame(&mut read).await.is_ok() {}
        });
        ended.await.expect("the connection was kept");
        talking.abort();
    }
    // Nor does it leave anything to read.
    assert_eq!(server.poll_events().await.unwrap(), []);
}

#[tokio::test]
async fn a_peer_with_a_stream_may_be_quiet_for_longer() {
    let (server, address) = serving().await;
    let client = transport();
    let id = server.local_host_id();
    client.register_peer_addr(id, address).await;
    let stream = open(&client, id).await.unwrap();
    tokio::time::sleep(SHORT.probation * 2).await;
    client
        .send_stream_data(stream.stream_id, vec![1], true)
        .await
        .unwrap();
    let mac = client.resume_mac_for(stream.stream_id, 0).unwrap();
    // Answered on the same connection, so the data before it arrived too.
    client
        .resume_stream(stream.stream_id, &mac, 0)
        .await
        .unwrap();
    let events = server.poll_events().await.unwrap();
    assert!(
        matches!(
            events[..],
            [
                TransportEvent::StreamOpened { .. },
                TransportEvent::StreamData { .. }
            ]
        ),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_peer_keeps_only_its_newest_connections() {
    let (server, address) = serving().await;
    let identity = TlsIdentity::generate_p256();
    let peer = HostId(identity.device_id().unwrap().0);
    server.register_peer_addr(peer, address).await;
    let mut connections = Vec::new();
    for _ in 0..=MAX_CONNECTIONS_PER_PEER {
        let mut connection = connect(identity.clone(), &server, address).await;
        write_kernel_frame(&mut connection, &hello(&identity))
            .await
            .unwrap();
        // Answered, so the server has counted this one before the next.
        let ping = FramePayload::Ping {
            nonce: 1,
            sent_ms: 0,
        };
        write_kernel_frame(&mut connection, &ping).await.unwrap();
        read_kernel_frame(&mut connection).await.unwrap();
        connections.push(connection);
    }
    let oldest = tokio::time::timeout(PATIENCE, read_kernel_frame(&mut connections[0])).await;
    assert!(matches!(oldest, Ok(Err(_))), "{oldest:?}");
    let newer = tokio::time::timeout(SHORT.silence, read_kernel_frame(&mut connections[1])).await;
    assert!(newer.is_err(), "{newer:?}");
}

#[tokio::test]
async fn closing_a_stream_frees_its_place_at_both_ends() {
    let (server, address) = serving().await;
    let client = transport();
    let id = server.local_host_id();
    client.register_peer_addr(id, address).await;
    let streams = |host: &TokioMeshTransport| {
        let kept = host.streams().unwrap().len();
        assert_eq!(host.kernel().unwrap().streams.len(), kept);
        kept
    };
    let first = open(&client, id).await.unwrap();
    for _ in 1..MAX_STREAMS_PER_PEER {
        open(&client, id).await.unwrap();
    }
    assert!(open(&client, id).await.is_err());
    client.close_stream(first.stream_id).await.unwrap();
    // The server takes no more openings than its owner has left room to be told of.
    let mut told = 0;
    while told < MAX_STREAMS_PER_PEER {
        told += server.poll_events().await.unwrap().len();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(client.close_stream(first.stream_id).await.is_err());
    let last = open(&client, id).await.unwrap();
    let mac = client.resume_mac_for(last.stream_id, 0).unwrap();
    client.resume_stream(last.stream_id, &mac, 0).await.unwrap();
    assert_eq!(streams(&client), MAX_STREAMS_PER_PEER);
    assert_eq!(streams(&server), MAX_STREAMS_PER_PEER);
}

#[tokio::test]
async fn a_peer_that_lost_track_of_its_streams_can_still_open_one() {
    let (server, address) = serving().await;
    let identity = TlsIdentity::generate_p256();
    let id = server.local_host_id();
    let mut opened = 0;
    let mut last = None;
    // Each round is the same host after a restart.
    for _ in 0..=MAX_STREAMS_FROM_PEER / MAX_STREAMS_PER_PEER {
        let client = transport_as(identity.clone());
        client.register_peer_addr(id, address).await;
        for _ in 0..MAX_STREAMS_PER_PEER {
            last = Some(open(&client, id).await.unwrap().stream_id);
            opened += 1;
        }
        let arrived = tokio::time::timeout(PATIENCE, async {
            while !server.streams().unwrap().contains_key(&last.unwrap()) {
                server.poll_events().await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        arrived.await.expect("the server took no more streams");
    }
    assert!(opened > MAX_STREAMS_FROM_PEER);
    assert_eq!(server.streams().unwrap().len(), MAX_STREAMS_FROM_PEER);
    assert_eq!(
        server.kernel().unwrap().streams.len(),
        MAX_STREAMS_FROM_PEER
    );
}

#[tokio::test]
async fn closing_a_stream_the_peer_does_not_have_leaves_the_lane_open() {
    let (server, address) = serving().await;
    let client = transport();
    let id = server.local_host_id();
    client.register_peer_addr(id, address).await;
    let kept = open(&client, id).await.unwrap().stream_id;
    // Ids the server has no stream for: one the client chose, as when the server refused it, and one the server chose, as when it has restarted since.
    let mut refused = kept;
    refused[15] ^= 1;
    let mut forgotten = refused;
    forgotten[..crate::STREAM_ID_OPENER_LEN].copy_from_slice(&id.0[..crate::STREAM_ID_OPENER_LEN]);
    let lane = || client.get_or_connect_lane(id, crate::TrafficLane::Lane1Interactive);
    let before = lane().await.unwrap();
    for stream_id in [refused, forgotten] {
        let close = FramePayload::StreamClose { stream_id, code: 0 };
        before.write(&close).await.unwrap();
    }
    client.send_stream_data(kept, vec![1], true).await.unwrap();
    before.settle().await.unwrap();
    assert!(std::sync::Arc::ptr_eq(&before, &lane().await.unwrap()));
    let events = server.poll_events().await.unwrap();
    assert!(
        matches!(events.last(), Some(TransportEvent::StreamData { stream_id, .. }) if *stream_id == kept),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_peer_learns_that_its_stream_was_closed_when_it_next_sends() {
    let (server, address) = serving().await;
    let client = transport();
    client
        .register_peer_addr(server.local_host_id(), address)
        .await;
    let stream = open(&client, server.local_host_id()).await.unwrap();
    while server.streams().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The server knows no address for the client, so it cannot say so itself.
    assert!(server.close_stream(stream.stream_id).await.is_err());
    let learns = tokio::time::timeout(PATIENCE, async {
        while client
            .send_stream_data(stream.stream_id, vec![1], true)
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    learns.await.expect("the client kept sending");
    assert!(client.streams().unwrap().is_empty());
}

#[tokio::test]
async fn control_frames_count_only_from_a_trusted_peer() {
    let (server, address) = serving().await;
    for trusted in [false, true] {
        let identity = TlsIdentity::generate_p256();
        let id = identity.device_id().unwrap().0;
        if trusted {
            server.trust_peer(HostId(id)).unwrap();
        }
        let mut connection = connect(identity.clone(), &server, address).await;
        for frame in [
            hello(&identity),
            FramePayload::Relay(RelaySubFrame::Offer {
                relay_id: id,
                region: REGION.to_owned(),
                ttl_ms: 1_000,
            }),
            FramePayload::Gossip(GossipSubFrame::Election {
                term: 1,
                candidate_epoch: 1,
                candidate_id: id,
            }),
            FramePayload::Ping {
                nonce: 1,
                sent_ms: 0,
            },
        ] {
            write_kernel_frame(&mut connection, &frame).await.unwrap();
        }
        // Answered, so the frames before it were taken and the connection was kept.
        let answer = read_kernel_frame(&mut connection).await.unwrap();
        assert!(matches!(answer, FramePayload::Pong { .. }), "{answer:?}");
        let kernel = server.kernel().unwrap();
        assert_eq!(kernel.election.current_leader, trusted.then_some(id));
        assert_eq!(
            kernel.relay_hub.registered_relays.contains_key(&id),
            trusted
        );
    }
}

#[tokio::test]
async fn key_messages_are_kept_from_registered_peers_only_and_not_without_end() {
    let (server, address) = serving().await;
    let (registered, stranger) = (transport(), transport());
    server
        .register_peer_addr(registered.local_host_id(), address)
        .await;
    for host in [&stranger, &registered] {
        let id = server.local_host_id();
        host.register_peer_addr(id, address).await;
        let mut messages = vec![vec![0; MAX_PSK_MESSAGE_LEN + 1]];
        messages.extend((0..=MAX_PSK_MESSAGES_PER_PEER).map(|number| vec![number as u8]));
        for message in messages {
            let framed = [PSK_OOB_WIRE_MAGIC, &message[..]].concat();
            host.send_oob_psk_on_underlay("eth0", id, framed)
                .await
                .unwrap();
        }
    }
    let newest = vec![MAX_PSK_MESSAGES_PER_PEER as u8];
    let mut kept = Vec::new();
    let arrived = tokio::time::timeout(PATIENCE, async {
        while kept.last().map(|(_, message)| message) != Some(&newest) {
            tokio::time::sleep(Duration::from_millis(5)).await;
            kept = server.inbound_psk_oob.lock().unwrap().clone().into();
        }
    });
    arrived.await.expect("the messages did not arrive");
    let expected: Vec<_> = (1..=MAX_PSK_MESSAGES_PER_PEER)
        .map(|number| (registered.local_host_id(), vec![number as u8]))
        .collect();
    assert_eq!(kept, expected);
}

#[tokio::test]
async fn unread_stream_data_is_bounded_and_none_is_lost() {
    const FRAME: usize = 256 * 1024;
    const FRAMES: u64 = 256;
    let (server, address) = serving().await;
    let client = transport();
    client
        .register_peer_addr(server.local_host_id(), address)
        .await;
    let stream = open(&client, server.local_host_id()).await.unwrap();
    let sending = tokio::spawn(async move {
        for _ in 0..FRAMES {
            client
                .send_stream_data(stream.stream_id, vec![7; FRAME], true)
                .await
                .unwrap();
        }
        client
    });
    // Reading starts only once the first of it is waiting, so what is bounded is what had piled up.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut seen = Vec::new();
    let mut most = 0;
    let all = tokio::time::timeout(PATIENCE, async {
        while seen.len() < FRAMES as usize {
            let mut held = 0;
            for event in server.poll_events().await.unwrap() {
                if let TransportEvent::StreamData { seq, payload, .. } = event {
                    held += payload.len();
                    seen.push(seq);
                }
            }
            most = held.max(most);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    all.expect("data was lost");
    sending.await.unwrap();
    assert!(seen.iter().copied().eq(1..=FRAMES), "{seen:?}");
    assert!(most <= STREAM_BUFFER_BYTES, "{most} bytes held");
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[tokio::test]
async fn a_call_to_a_peer_that_does_not_answer_ends_and_delays_no_quorum() {
    let states: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut nodes = Vec::new();
    for (seed, state) in (1u8..).zip(&states) {
        let bind = "127.0.0.1:0".parse().unwrap();
        nodes.push(
            ClusterRpcNode::bind_with(
                state.path(),
                key(seed),
                HostId([seed; 32]),
                (bind, None),
                None,
                SHORT,
            )
            .await
            .unwrap(),
        );
    }
    let [writer, follower] = &nodes[..] else {
        panic!("two nodes")
    };
    let (address, _held) = mute().await;
    // The silent peer comes first in the order peers are kept.
    let silent = HostId([0; 32]);
    writer
        .register_peer(silent, key(9).verifying_key(), address)
        .await;
    writer
        .register_peer(
            HostId([2; 32]),
            follower.verifying_key(),
            follower.tcp_addr(),
        )
        .await;
    follower
        .register_peer(HostId([1; 32]), writer.verifying_key(), writer.tcp_addr())
        .await;
    tokio::time::timeout(
        SHORT.dial,
        writer.append_quorum_entry("key", b"value".to_vec()),
    )
    .await
    .expect("the append waited for the silent peer")
    .unwrap();
    let call = writer.call_peer(silent, ClusterRpcOp::PeerPing, Vec::new());
    let ended = tokio::time::timeout(PATIENCE, call).await;
    assert!(ended.expect("the call never ended").is_err());
}

#[tokio::test]
async fn a_circuit_the_relay_has_dropped_is_given_up() {
    let (relay, address) = serving().await;
    let id = relay.local_host_id();
    let (asking, waiting) = (transport(), transport());
    let peer = waiting.local_host_id();
    for end in [&asking, &waiting] {
        end.register_peer_addr(id, address).await;
    }
    relay.trust_peer(peer).unwrap();
    waiting.attend_relay(id).await.unwrap();
    asking.register_relay_offer(id, REGION.to_owned()).unwrap();
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    let subject = asking.local_host_id();
    let token = sign_stream_token(ISSUER, &issuer_key(), subject, RELAY_AUDIENCE, expires).unwrap();
    asking.add_relay_token(id, &token).unwrap();
    asking.promote_emergency_relay(peer, id).await.unwrap();
    assert!(asking.circuits.lane_to(peer).is_some());

    // What the relay does when the peer's connection ends, which it tells nobody.
    relay
        .kernel()
        .unwrap()
        .handle_event(KernelEvent::PeerDisconnected { peer: peer.0 });
    let noticed = tokio::time::timeout(PATIENCE, async {
        loop {
            let events = asking.poll_events().await.unwrap();
            if events.iter().any(
                |event| matches!(event, TransportEvent::PeerDisconnected { peer_id, .. } if *peer_id == peer),
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    noticed.await.expect("the circuit was kept");
    assert!(asking.circuits.lane_to(peer).is_none());
}
