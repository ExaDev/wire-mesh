//! A peer is the host its connection authenticated, and may open a stream only with a token issued to it and act only on its own streams.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::{CapabilityToken, CoseSign1Envelope};
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{MeshTransport, QosClass, StreamHandle, TransportEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wire_mesh_domains::{DOMAIN_CORE_DATA, DOMAIN_CORE_ROOM};
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::cose::PeerAdvert;
use wire_mesh_kernel::frame::{FramePayload, GossipSubFrame, RelaySubFrame};
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_tokio::adapters::{AuthenticatedStream, TlsIdentity, TlsTransport};
use wire_mesh_tokio::psk_oob::{PskOobDriver, PskOobFrame};
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::{read_kernel_frame, write_kernel_frame, TokioMeshTransport, TrafficLane};

const REGION: &str = "uk-lon";
const ISSUER: HostId = HostId([0x77; 32]);
const PAYLOAD: &[u8] = b"stream-payload-marker";
const REPLAYED: &[u8] = b"replayed-payload-marker";
/// How long a refused peer waits for the answer to a frame.
const ANSWER: Duration = Duration::from_secs(10);

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn in_an_hour() -> u64 {
    SystemClock.now_unix_ms() + 3_600_000
}

fn token(subject: HostId) -> CoseSign1Envelope {
    sign_stream_token(
        ISSUER,
        &issuer_key(),
        subject,
        DOMAIN_CORE_DATA,
        in_an_hour(),
    )
    .unwrap()
}

fn token_id(token: &CoseSign1Envelope) -> [u8; 16] {
    minicbor::decode::<CapabilityToken>(&token.payload)
        .unwrap()
        .token_id
}

fn trace() -> W3cTraceContext {
    W3cTraceContext {
        trace_id: [1; 16],
        span_id: [1; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    }
}

fn transport(identity: TlsIdentity) -> TokioMeshTransport {
    TokioMeshTransport::new(identity, REGION, [REGION.to_owned()]).unwrap()
}

/// A transport that serves and accepts the test issuer's tokens.
async fn serving() -> (TokioMeshTransport, SocketAddr) {
    let host = transport(TlsIdentity::generate_p256());
    host.trust_issuer(ISSUER, issuer_key().verifying_key())
        .unwrap();
    let address = host
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    (host, address)
}

/// Collects `host`'s events until one satisfies `wanted`.
async fn event(
    host: &TokioMeshTransport,
    wanted: impl Fn(&TransportEvent) -> bool,
) -> Vec<TransportEvent> {
    let mut seen = Vec::new();
    for _ in 0..1_000 {
        seen.extend(host.poll_events().await.unwrap());
        if seen.iter().any(&wanted) {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the event did not come: {seen:?}");
}

/// A stream open from `client` to `server`, with one frame the server has queued for it.
async fn open_stream(
    client: &TokioMeshTransport,
    server: &TokioMeshTransport,
    address: SocketAddr,
) -> StreamHandle {
    client
        .register_peer_addr(server.local_host_id(), address)
        .await;
    let stream = client
        .open_stream(
            server.local_host_id(),
            DOMAIN_CORE_DATA,
            QosClass::P1InteractiveRpc,
            &token(client.local_host_id()),
            trace(),
        )
        .await
        .unwrap();
    event(server, |e| matches!(e, TransportEvent::StreamOpened { .. })).await;
    server
        .queue_kernel_outbound(stream.stream_id, 1, REPLAYED.to_vec())
        .unwrap();
    stream
}

/// Resumes `stream` on a new connection and returns whether the queued frame came.
async fn resumes(client: &TokioMeshTransport, server: HostId, stream: &StreamHandle) -> bool {
    client
        .simulate_nat_drop_lane(server, TrafficLane::Lane1Interactive)
        .await;
    let mac = client.resume_mac_for(stream.stream_id, 0).unwrap();
    client
        .resume_stream(stream.stream_id, &mac, 0)
        .await
        .unwrap();
    client
        .poll_events()
        .await
        .unwrap()
        .iter()
        .any(|e| matches!(e, TransportEvent::StreamData { payload, .. } if payload == REPLAYED))
}

/// A peer with a key of its own that writes frames by hand.
struct RawPeer {
    id: HostId,
    connection: AuthenticatedStream,
}

impl RawPeer {
    async fn connect(server: &TokioMeshTransport, address: SocketAddr) -> Self {
        let identity = TlsIdentity::generate_p256();
        let id = HostId(identity.device_id().unwrap().0);
        let mut connection = TlsTransport::new(identity)
            .connect_authenticated(address, DeviceId(server.local_host_id().0))
            .await
            .unwrap();
        let greeting = read_kernel_frame(&mut connection).await.unwrap();
        assert!(matches!(greeting, FramePayload::Hello { .. }));
        Self { id, connection }
    }

    async fn send(&mut self, frame: &FramePayload) {
        write_kernel_frame(&mut self.connection, frame)
            .await
            .unwrap();
    }

    fn hello(node_id: HostId) -> FramePayload {
        FramePayload::Hello {
            version: 1,
            cipher_suites: Vec::new(),
            capabilities_bits: 0,
            node_id: node_id.0,
            region: REGION.to_owned(),
        }
    }

    /// A stream id this peer may use.
    fn own_stream(&self) -> [u8; 16] {
        let mut id = [0x11; 16];
        id[..8].copy_from_slice(&self.id.0[..8]);
        id
    }

    fn open(stream_id: [u8; 16], token: &CoseSign1Envelope) -> FramePayload {
        FramePayload::StreamOpen {
            stream_id,
            qos_class: 1,
            domain_id: DOMAIN_CORE_DATA.to_owned(),
            cap_cose1_cbor: minicbor::to_vec(token).unwrap(),
            traceparent: None,
        }
    }

    /// Requires the server to refuse `frame`: it answers with `CLOSE` and nothing else.
    async fn refused(mut self, what: &str, frame: &FramePayload) {
        self.send(frame).await;
        let answer = tokio::time::timeout(ANSWER, read_kernel_frame(&mut self.connection))
            .await
            .unwrap_or_else(|_| panic!("{what}: no answer"));
        assert!(
            matches!(answer, Ok(FramePayload::Close { .. })),
            "{what}: {answer:?}"
        );
    }
}

fn no_stream(events: &[TransportEvent]) -> bool {
    !events.iter().any(|e| {
        matches!(
            e,
            TransportEvent::StreamOpened { .. } | TransportEvent::StreamData { .. }
        )
    })
}

async fn greeted(server: &TokioMeshTransport, address: SocketAddr) -> RawPeer {
    let mut peer = RawPeer::connect(server, address).await;
    let hello = RawPeer::hello(peer.id);
    peer.send(&hello).await;
    peer
}

#[tokio::test]
async fn a_connection_must_start_by_naming_its_own_host() {
    let (server, address) = serving().await;
    let peer = RawPeer::connect(&server, address).await;
    peer.refused("another host's id", &RawPeer::hello(HostId([9; 32])))
        .await;
    let peer = RawPeer::connect(&server, address).await;
    let open = RawPeer::open(peer.own_stream(), &token(peer.id));
    peer.refused("a frame before HELLO", &open).await;
    assert!(no_stream(&server.poll_events().await.unwrap()));
}

#[tokio::test]
async fn a_stream_opens_only_with_a_token_issued_to_the_peer_that_opens_it() {
    let (server, address) = serving().await;
    let sign = |issuer, key: &SigningKey, subject, domain, expires| {
        sign_stream_token(issuer, key, subject, domain, expires).unwrap()
    };
    let key = issuer_key();
    let other_key = SigningKey::from_bytes(&[0x43; 32]);
    let later = in_an_hour();
    let revoked = |peer| {
        let token = token(peer);
        server.revoke_token(token_id(&token)).unwrap();
        token
    };
    type Mint<'a> = Box<dyn Fn(HostId) -> CoseSign1Envelope + 'a>;
    let refused: Vec<(&str, Mint<'_>)> = vec![
        (
            "an unsigned token",
            Box::new(|peer| CoseSign1Envelope {
                signature: vec![0; 64],
                ..token(peer)
            }),
        ),
        (
            "another key's signature",
            Box::new(|peer| sign(ISSUER, &other_key, peer, DOMAIN_CORE_DATA, later)),
        ),
        (
            "an issuer nobody trusts",
            Box::new(|peer| sign(HostId([8; 32]), &other_key, peer, DOMAIN_CORE_DATA, later)),
        ),
        (
            "another host's token",
            Box::new(|_| sign(ISSUER, &key, HostId([9; 32]), DOMAIN_CORE_DATA, later)),
        ),
        (
            "another domain's token",
            Box::new(|peer| sign(ISSUER, &key, peer, DOMAIN_CORE_ROOM, later)),
        ),
        (
            "an expired token",
            Box::new(|peer| {
                let now = SystemClock.now_unix_ms();
                sign(ISSUER, &key, peer, DOMAIN_CORE_DATA, now)
            }),
        ),
        ("a revoked token", Box::new(revoked)),
    ];
    for (what, mint) in refused {
        let peer = greeted(&server, address).await;
        let open = RawPeer::open(peer.own_stream(), &mint(peer.id));
        peer.refused(what, &open).await;
    }

    let peer = greeted(&server, address).await;
    let open = RawPeer::open([9; 16], &token(peer.id));
    peer.refused("a stream id in another host's range", &open)
        .await;
    assert!(no_stream(&server.poll_events().await.unwrap()));

    let mut peer = greeted(&server, address).await;
    let used = token(peer.id);
    let first = RawPeer::open(peer.own_stream(), &used);
    peer.send(&first).await;
    event(
        &server,
        |e| matches!(e, TransportEvent::StreamOpened { stream, .. } if stream.peer_id == peer.id),
    )
    .await;
    let mut second = peer.own_stream();
    second[15] ^= 1;
    peer.refused("a token already used", &RawPeer::open(second, &used))
        .await;

    let mut peer = greeted(&server, address).await;
    let first = RawPeer::open(peer.own_stream(), &token(peer.id));
    peer.send(&first).await;
    let again = RawPeer::open(peer.own_stream(), &token(peer.id));
    peer.refused("a stream id already open", &again).await;
}

#[tokio::test]
async fn an_issuer_may_sign_with_either_algorithm_but_only_its_own() {
    let (server, address) = serving().await;
    let key = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let issuer = HostId([0x78; 32]);
    server.trust_issuer(issuer, *key.verifying_key()).unwrap();
    let later = in_an_hour();

    let mut peer = greeted(&server, address).await;
    let token = sign_stream_token(issuer, &key, peer.id, DOMAIN_CORE_DATA, later).unwrap();
    peer.send(&RawPeer::open(peer.own_stream(), &token)).await;
    event(
        &server,
        |e| matches!(e, TransportEvent::StreamOpened { stream, .. } if stream.peer_id == peer.id),
    )
    .await;

    let peer = greeted(&server, address).await;
    let token = sign_stream_token(issuer, &issuer_key(), peer.id, DOMAIN_CORE_DATA, later).unwrap();
    let open = RawPeer::open(peer.own_stream(), &token);
    peer.refused("an Ed25519 signature for an ES256 issuer", &open)
        .await;
    let peer = greeted(&server, address).await;
    let token = sign_stream_token(ISSUER, &key, peer.id, DOMAIN_CORE_DATA, later).unwrap();
    let open = RawPeer::open(peer.own_stream(), &token);
    peer.refused("an ES256 signature for an Ed25519 issuer", &open)
        .await;
}

#[tokio::test]
async fn only_a_streams_own_peer_can_act_on_it() {
    let (server, address) = serving().await;
    let client = transport(TlsIdentity::generate_p256());
    let stream = open_stream(&client, &server, address).await;
    let stream_id = stream.stream_id;
    let frames = [
        FramePayload::StreamData {
            stream_id,
            seq: 1,
            digest: None,
            payload: PAYLOAD.to_vec(),
        },
        FramePayload::StreamCredit {
            stream_id,
            ack_seq: 1,
            credit_bytes: 0,
        },
        // The owner's own code, so what refuses it is whose stream it is.
        FramePayload::StreamResume {
            stream_id,
            resume_mac: client.resume_mac_for(stream_id, 0).unwrap(),
            ack_seq: 0,
        },
        FramePayload::StreamClose { stream_id, code: 0 },
    ];
    for frame in frames {
        let peer = greeted(&server, address).await;
        let what = format!("{:?}", frame.opcode());
        peer.refused(&what, &frame).await;
    }
    assert!(no_stream(&server.poll_events().await.unwrap()));

    client
        .send_stream_data(stream_id, PAYLOAD.to_vec(), true)
        .await
        .unwrap();
    event(
        &server,
        |e| matches!(e, TransportEvent::StreamData { payload, .. } if payload == PAYLOAD),
    )
    .await;
    let code = [0; 32];
    client
        .simulate_nat_drop_lane(server.local_host_id(), TrafficLane::Lane1Interactive)
        .await;
    assert!(
        client.resume_stream(stream_id, &code, 0).await.is_err(),
        "its own peer resumed it without the key"
    );
    assert!(resumes(&client, server.local_host_id(), &stream).await);
}

#[tokio::test]
async fn a_peer_speaks_only_for_itself() {
    let (server, address) = serving().await;
    let other = [9; 32];
    let advert = PeerAdvert {
        host_id: other,
        epoch: 1,
        underlays: Vec::new(),
        wg_vip: [0; 16],
        capabilities_digest: [0; 32],
        published_at_ms: 0,
        ttl_ms: 1_000,
    };
    let frames = [
        FramePayload::Relay(RelaySubFrame::Offer {
            relay_id: other,
            region: REGION.to_owned(),
            ttl_ms: 1_000,
        }),
        FramePayload::Gossip(GossipSubFrame::Advert {
            signed_advert_cbor: minicbor::to_vec(&advert).unwrap(),
        }),
        FramePayload::Gossip(GossipSubFrame::Election {
            term: 1,
            candidate_epoch: 1,
            candidate_id: other,
        }),
    ];
    for frame in frames {
        let peer = greeted(&server, address).await;
        peer.refused(&format!("{frame:?}"), &frame).await;
    }
}

#[tokio::test]
async fn a_pre_shared_key_is_taken_only_from_the_host_it_names() {
    // Only the smaller id may propose.
    let mut hosts = [serving().await, serving().await];
    hosts.sort_by_key(|(host, _)| host.local_host_id());
    let [(client, back), (server, address)] = hosts;
    client
        .register_peer_addr(server.local_host_id(), address)
        .await;
    server
        .register_peer_addr(client.local_host_id(), back)
        .await;
    let other = HostId([0; 32]);
    for peer_id in [other, client.local_host_id()] {
        let frame = PskOobDriver::encode_wire(&PskOobFrame::Propose {
            peer_id: peer_id.0,
            boot_nonce: [1; 16],
            psk_epoch: 1,
            psk_material: [2; 32],
        })
        .unwrap();
        client
            .send_oob_psk_on_underlay("eth0", server.local_host_id(), frame)
            .await
            .unwrap();
    }
    let mut driver = PskOobDriver::new(server);
    for _ in 0..1_000 {
        driver.poll_inbound("eth0").await;
        if driver.state(client.local_host_id()).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(driver.state(client.local_host_id()).is_some());
    assert!(driver.state(other).is_none());
}

/// Forwards connections to `target` and records every byte in both directions.
async fn tap(target: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&recorded);
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let far = TcpStream::connect(target).await.unwrap();
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            for (mut from, mut to) in [(near_read, far_write), (far_read, near_write)] {
                let record = Arc::clone(&record);
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    while let Ok(count @ 1..) = from.read(&mut buffer).await {
                        record.lock().unwrap().extend_from_slice(&buffer[..count]);
                        if to.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    (address, recorded)
}

#[tokio::test]
async fn a_tap_on_the_connection_sees_no_stream_payload() {
    let (server, address) = serving().await;
    let (tapped, recorded) = tap(address).await;
    let client = transport(TlsIdentity::generate_p256());
    let stream = open_stream(&client, &server, tapped).await;
    client
        .send_stream_data(stream.stream_id, PAYLOAD.to_vec(), true)
        .await
        .unwrap();
    event(
        &server,
        |e| matches!(e, TransportEvent::StreamData { payload, .. } if payload == PAYLOAD),
    )
    .await;
    assert!(resumes(&client, server.local_host_id(), &stream).await);

    let recorded = recorded.lock().unwrap();
    assert!(recorded.len() > PAYLOAD.len() + REPLAYED.len());
    for clear in [PAYLOAD, REPLAYED, DOMAIN_CORE_DATA.as_bytes()] {
        assert!(
            !recorded.windows(clear.len()).any(|window| window == clear),
            "{} crossed in the clear",
            String::from_utf8_lossy(clear)
        );
    }
}
