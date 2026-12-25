#![forbid(unsafe_code)]
//! Both ends of a connection announce themselves before anything else, and a host presents a token only to a peer that said it can verify it.

use std::net::SocketAddr;
use std::time::Duration;

use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{FabricResult, MeshTransport, QosClass, StreamHandle, TransportEvent};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wire_mesh_domains::DOMAIN_CORE_DATA;
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::cose::{CoseAlg, EnvelopeSigner};
use wire_mesh_kernel::frame::{CipherSuite, FramePayload, Opcode, PROTOCOL_VERSION};
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_tokio::adapters::{PeerAead, TlsIdentity, TlsTransport};
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::{read_kernel_frame, write_kernel_frame, TokioMeshTransport};

const REGION: &str = "uk-lon";
const ISSUER: HostId = HostId([0x77; 32]);
const ANSWER: Duration = Duration::from_secs(10);
/// A capability bit no algorithm has.
const UNASSIGNED: u32 = 1 << 31;

fn ed25519() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
}

fn es256() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap()
}

fn token(key: &impl EnvelopeSigner, subject: HostId) -> CoseSign1Envelope {
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    sign_stream_token(ISSUER, key, subject, DOMAIN_CORE_DATA, expires).unwrap()
}

fn transport() -> TokioMeshTransport {
    TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.to_owned()]).unwrap()
}

fn own_id(identity: &TlsIdentity) -> HostId {
    HostId(identity.device_id().unwrap().0)
}

fn hello(node_id: HostId, version: u8, capabilities_bits: u32) -> FramePayload {
    FramePayload::Hello {
        version,
        cipher_suites: Vec::new(),
        capabilities_bits,
        node_id: node_id.0,
        region: REGION.to_owned(),
    }
}

/// The `HELLO` of a host that runs streams on any encryption there is.
fn own_hello(host: &TokioMeshTransport) -> FramePayload {
    let suites = vec![
        CipherSuite::X25519MlKem768Aes256Gcm,
        CipherSuite::X25519MlKem768ChaCha20Poly1305,
    ];
    FramePayload::hello(host.local_host_id().0, REGION.to_owned(), suites)
}

/// Opens a stream on the control lane, so that it shares a connection with control frames.
async fn open(
    client: &TokioMeshTransport,
    peer: HostId,
    token: &CoseSign1Envelope,
) -> FabricResult<StreamHandle> {
    let trace = W3cTraceContext {
        trace_id: [1; 16],
        span_id: [1; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    };
    let qos = QosClass::P0UrgentControl;
    let opening = client.open_stream(peer, DOMAIN_CORE_DATA, qos, token, trace);
    tokio::time::timeout(ANSWER * 2, opening).await.unwrap()
}

/// A listener that sends each connection the frame `first` makes for its id, and then only reads: its id, its address and the frames it is sent.
async fn listener(
    first: impl Fn(HostId) -> FramePayload + Send + 'static,
) -> (HostId, SocketAddr, mpsc::UnboundedReceiver<FramePayload>) {
    let identity = TlsIdentity::generate_p256();
    let id = own_id(&identity);
    let acceptor = TlsTransport::new(identity)
        .authenticated_acceptor()
        .unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (heard, frames) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((connection, _)) = socket.accept().await {
            let mut connection = acceptor.accept(connection).await.unwrap();
            let greeting = first(id);
            write_kernel_frame(&mut connection, &greeting)
                .await
                .unwrap();
            while let Ok(frame) = read_kernel_frame(&mut connection).await {
                if heard.send(frame).is_err() {
                    return;
                }
            }
        }
    });
    (id, address, frames)
}

async fn next(frames: &mut mpsc::UnboundedReceiver<FramePayload>) -> FramePayload {
    tokio::time::timeout(ANSWER, frames.recv())
        .await
        .expect("no frame came")
        .expect("the listener stopped")
}

#[tokio::test]
async fn a_token_goes_only_to_a_peer_that_announced_its_algorithm() {
    // The next release speaks a version, and has an algorithm, that are unknown here.
    for (version, unknown) in [(PROTOCOL_VERSION, 0), (PROTOCOL_VERSION + 1, UNASSIGNED)] {
        for verified in [CoseAlg::EdDsa, CoseAlg::Es256] {
            let bits = verified.capability_bit() | unknown;
            let (peer, address, mut frames) = listener(move |id| hello(id, version, bits)).await;
            let client = transport();
            client.register_peer_addr(peer, address).await;
            for (algorithm, token) in [
                (CoseAlg::EdDsa, token(&ed25519(), client.local_host_id())),
                (CoseAlg::Es256, token(&es256(), client.local_host_id())),
            ] {
                let opened = open(&client, peer, &token).await;
                assert_eq!(opened.is_ok(), algorithm == verified, "{opened:?}");
            }
            client
                .send_control(peer, Opcode::Ping as u8, Vec::new())
                .await
                .unwrap();
            assert_eq!(next(&mut frames).await, own_hello(&client));
            // The refused token was never sent: the frame after the one opening is the ping.
            assert_eq!(next(&mut frames).await.opcode(), Opcode::StreamOpen);
            assert_eq!(next(&mut frames).await.opcode(), Opcode::Ping);
        }
    }
}

#[tokio::test]
async fn a_peer_that_does_not_announce_itself_first_gets_no_token() {
    type First = Box<dyn Fn(HostId) -> FramePayload + Send>;
    let ping = FramePayload::Ping {
        nonce: 1,
        sent_ms: 0,
    };
    let bits = CoseAlg::EdDsa.capability_bit();
    let firsts: [(&str, First); 3] = [
        ("another frame", Box::new(move |_| ping.clone())),
        (
            "another host's HELLO",
            Box::new(move |_| hello(HostId([9; 32]), PROTOCOL_VERSION, bits)),
        ),
        (
            "a version no release speaks",
            Box::new(move |id| hello(id, 0, bits)),
        ),
    ];
    for (what, first) in firsts {
        let (peer, address, mut frames) = listener(first).await;
        let client = transport();
        client.register_peer_addr(peer, address).await;
        let token = token(&ed25519(), client.local_host_id());
        assert!(open(&client, peer, &token).await.is_err(), "{what}");
        assert_eq!(next(&mut frames).await.opcode(), Opcode::Hello, "{what}");
        let after = tokio::time::timeout(Duration::from_millis(200), frames.recv()).await;
        assert!(after.is_err(), "{what}: {after:?}");
    }
}

#[tokio::test]
async fn a_listener_announces_itself_and_serves_peers_of_other_releases() {
    let server = transport();
    server
        .trust_issuer(ISSUER, ed25519().verifying_key())
        .unwrap();
    let address = server
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    for (what, version, bits) in [
        ("the next release", PROTOCOL_VERSION + 1, UNASSIGNED | 1),
        ("a peer that verifies nothing", PROTOCOL_VERSION, 0),
        ("a peer that sets unassigned bits", PROTOCOL_VERSION, 0x0f),
    ] {
        let identity = TlsIdentity::generate_p256();
        let id = own_id(&identity);
        let mut connection = TlsTransport::new(identity)
            .connect_authenticated(address, DeviceId(server.local_host_id().0))
            .await
            .unwrap();
        // It does so without waiting to be spoken to.
        let first = tokio::time::timeout(ANSWER, read_kernel_frame(&mut connection)).await;
        assert_eq!(
            first.expect("no frame came").unwrap(),
            own_hello(&server),
            "{what}"
        );

        let mut stream_id = [0x11; 16];
        stream_id[..8].copy_from_slice(&id.0[..8]);
        let opening = FramePayload::StreamOpen {
            stream_id,
            qos_class: 0,
            domain_id: DOMAIN_CORE_DATA.to_owned(),
            cap_cose1_cbor: minicbor::to_vec(token(&ed25519(), id)).unwrap(),
            traceparent: None,
        };
        for frame in [hello(id, version, bits), opening] {
            write_kernel_frame(&mut connection, &frame).await.unwrap();
        }
        let opened = |event: &TransportEvent| matches!(event, TransportEvent::StreamOpened { stream, .. } if stream.stream_id == stream_id);
        tokio::time::timeout(ANSWER, async {
            while !server.poll_events().await.unwrap().iter().any(opened) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}: no stream was opened"));
    }
}

/// A `HELLO` that lists only `accepted`.
fn accepting(node_id: HostId, accepted: CipherSuite) -> FramePayload {
    FramePayload::hello(node_id.0, REGION.to_owned(), vec![accepted])
}

const CHACHA: CipherSuite = CipherSuite::X25519MlKem768ChaCha20Poly1305;
const AES: CipherSuite = CipherSuite::X25519MlKem768Aes256Gcm;

#[tokio::test]
async fn a_dialler_closes_a_connection_whose_encryption_the_peer_does_not_list() {
    for (listed, accepted) in [(CHACHA, true), (AES, false)] {
        let (peer, address, mut frames) = listener(move |id| accepting(id, listed)).await;
        // The handshake can then settle on nothing else.
        let client = transport().with_aeads(&[PeerAead::ChaCha20Poly1305]);
        client.register_peer_addr(peer, address).await;
        let token = token(&ed25519(), client.local_host_id());
        let opened = open(&client, peer, &token).await;
        assert_eq!(opened.is_ok(), accepted, "{listed:?}: {opened:?}");
        let own = accepting(client.local_host_id(), CHACHA);
        assert_eq!(next(&mut frames).await, own);
    }
}

#[tokio::test]
async fn a_listener_closes_a_connection_whose_encryption_the_peer_does_not_list() {
    let server = transport().with_aeads(&[PeerAead::ChaCha20Poly1305]);
    let address = server
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    for (listed, accepted) in [(CHACHA, true), (AES, false)] {
        let identity = TlsIdentity::generate_p256();
        let id = own_id(&identity);
        let mut connection = TlsTransport::new(identity)
            .connect_authenticated(address, DeviceId(server.local_host_id().0))
            .await
            .unwrap();
        let own = accepting(server.local_host_id(), CHACHA);
        assert_eq!(read_kernel_frame(&mut connection).await.unwrap(), own);
        let ping = FramePayload::Ping {
            nonce: 1,
            sent_ms: 0,
        };
        let hello = accepting(id, listed);
        write_kernel_frame(&mut connection, &hello).await.unwrap();
        // The server may have closed the connection already.
        let _ = write_kernel_frame(&mut connection, &ping).await;
        let answer = tokio::time::timeout(ANSWER, read_kernel_frame(&mut connection)).await;
        let answer = answer.expect("no answer").unwrap().opcode();
        let expected = if accepted {
            Opcode::Pong
        } else {
            Opcode::Close
        };
        assert_eq!(answer, expected, "{listed:?}");
    }
}
