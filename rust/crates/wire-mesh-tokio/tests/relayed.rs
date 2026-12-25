#![forbid(unsafe_code)]
//! Two peers that reach each other only through a relay run the same connection over a circuit as they would directly: each proves its identity to the other, the relay learns neither what they say nor how to join in, and a peer without the post-quantum key exchange is refused.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{FabricError, MeshTransport, QosClass, StreamHandle, TransportEvent};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use wire_mesh_domains::DOMAIN_CORE_DATA;
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::frame::{FramePayload, RelaySubFrame};
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::state::RELAY_AUDIENCE;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_tokio::adapters::{AuthenticatedStream, TlsIdentity, TlsTransport};
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::{read_kernel_frame, write_kernel_frame, TokioMeshTransport};

const REGION: &str = "uk-lon";
const ISSUER: HostId = HostId([0x77; 32]);
const ANSWER: Duration = Duration::from_secs(10);

fn token(subject: HostId, audience: &str) -> CoseSign1Envelope {
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    sign_stream_token(ISSUER, &key, subject, audience, expires).unwrap()
}

fn host() -> TokioMeshTransport {
    let host =
        TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.to_owned()]).unwrap();
    let key = SigningKey::from_bytes(&[0x42; 32]);
    host.trust_issuer(ISSUER, key.verifying_key()).unwrap();
    host
}

async fn serve(host: &TokioMeshTransport) -> SocketAddr {
    host.bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
}

/// Two hosts that know only the relay `relay` at `address`. The second waits there for a circuit.
async fn apart(relay: HostId, address: SocketAddr) -> (TokioMeshTransport, TokioMeshTransport) {
    let (a, b) = (host(), host());
    for end in [&a, &b] {
        end.register_peer_addr(relay, address).await;
    }
    a.register_relay_offer(relay, REGION.to_owned()).unwrap();
    let relaying = token(a.local_host_id(), RELAY_AUDIENCE);
    a.add_relay_token(relay, &relaying).unwrap();
    b.attend_relay(relay).await.unwrap();
    (a, b)
}

async fn open(from: &TokioMeshTransport, to: HostId) -> StreamHandle {
    let trace = W3cTraceContext {
        trace_id: [1; 16],
        span_id: [1; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    };
    let token = token(from.local_host_id(), DOMAIN_CORE_DATA);
    from.open_stream(
        to,
        DOMAIN_CORE_DATA,
        QosClass::P1InteractiveRpc,
        &token,
        trace,
    )
    .await
    .unwrap()
}

/// The data that reaches `host` next, and the stream it is on.
async fn data(host: &TokioMeshTransport) -> ([u8; 16], Vec<u8>) {
    tokio::time::timeout(ANSWER, async {
        loop {
            for event in host.poll_events().await.unwrap() {
                if let TransportEvent::StreamData {
                    stream_id, payload, ..
                } = event
                {
                    return (stream_id, payload);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no data came")
}

async fn say(from: &TokioMeshTransport, to: &TokioMeshTransport, what: &[u8]) {
    let stream = open(from, to.local_host_id()).await;
    from.send_stream_data(stream.stream_id, what.to_vec(), true)
        .await
        .unwrap();
    assert_eq!(data(to).await, (stream.stream_id, what.to_vec()));
}

#[tokio::test]
async fn peers_apart_open_streams_to_each_other_through_a_relay() {
    let relay = host();
    let address = serve(&relay).await;
    let id = relay.local_host_id();
    let (a, b) = apart(id, address).await;
    relay.trust_peer(b.local_host_id()).unwrap();

    a.promote_emergency_relay(b.local_host_id(), id)
        .await
        .unwrap();
    let promoted = a.poll_events().await.unwrap();
    assert!(
        matches!(
            promoted[..],
            [TransportEvent::RelayPromoted { peer_id, relay_id }]
                if (peer_id, relay_id) == (b.local_host_id(), id)
        ),
        "{promoted:?}"
    );
    say(&a, &b, b"there").await;
    say(&b, &a, b"and back").await;
    // More than the circuit holds at once.
    say(&a, &b, &vec![7; 1024 * 1024]).await;
    assert_eq!(relay.circuits().unwrap(), 1);
}

#[tokio::test]
async fn a_stream_opened_directly_resumes_through_a_relay() {
    let relay = host();
    let address = serve(&relay).await;
    let id = relay.local_host_id();
    let (a, b) = apart(id, address).await;
    relay.trust_peer(b.local_host_id()).unwrap();
    a.register_peer_addr(b.local_host_id(), serve(&b).await)
        .await;
    let stream = open(&a, b.local_host_id()).await.stream_id;
    a.send_stream_data(stream, b"direct".to_vec(), true)
        .await
        .unwrap();
    assert_eq!(data(&b).await, (stream, b"direct".to_vec()));

    a.promote_emergency_relay(b.local_host_id(), id)
        .await
        .unwrap();
    b.queue_kernel_outbound(stream, 1, b"kept".to_vec())
        .unwrap();
    let mac = a.resume_mac_for(stream, 0).unwrap();
    a.resume_stream(stream, &mac, 0).await.unwrap();
    assert_eq!(data(&a).await, (stream, b"kept".to_vec()));
}

#[tokio::test]
async fn a_relay_that_opens_no_circuit_is_not_promoted() {
    let relay = host();
    let address = serve(&relay).await;
    let id = relay.local_host_id();
    let (a, _b) = apart(id, address).await;
    let absent = HostId([9; 32]);
    let refused = a.promote_emergency_relay(absent, id).await;
    assert!(
        matches!(refused, Err(FabricError::Transport(_))),
        "{refused:?}"
    );
    // The one token this host had for the relay is spent.
    let refused = a.promote_emergency_relay(absent, id).await;
    assert!(
        matches!(refused, Err(FabricError::Denied(_))),
        "{refused:?}"
    );
    assert_eq!(a.poll_events().await.unwrap(), []);
}

fn relay_frame(frame: RelaySubFrame) -> FramePayload {
    FramePayload::Relay(frame)
}

/// Joins the two peers that connect to it and keeps a copy of everything they send each other.
async fn listening_relay(listener: TcpListener, identity: TlsIdentity, heard: Arc<Mutex<Vec<u8>>>) {
    const CIRCUIT: [u8; 16] = [5; 16];
    let id = identity.device_id().unwrap().0;
    let acceptor = TlsTransport::new(identity)
        .authenticated_acceptor()
        .unwrap();
    let mut ends = Vec::new();
    while ends.len() < 2 {
        let (socket, _) = listener.accept().await.unwrap();
        let mut end = acceptor.accept(socket).await.unwrap();
        let hello = FramePayload::hello(id, REGION.to_owned(), Vec::new());
        write_kernel_frame(&mut end, &hello).await.unwrap();
        // The first is the one that waits for a circuit, and it asks whether the relay has taken in that it does.
        let mut waits = ends.is_empty();
        while waits {
            if let FramePayload::Ping { nonce, sent_ms } =
                read_kernel_frame(&mut end).await.unwrap()
            {
                let pong = FramePayload::Pong {
                    nonce,
                    echoed_ms: sent_ms,
                };
                write_kernel_frame(&mut end, &pong).await.unwrap();
                waits = false;
            }
        }
        ends.push(end);
    }
    let peers: Vec<[u8; 32]> = ends.iter().map(|end| end.peer_device_id().0).collect();
    let (mut readers, mut writers): (Vec<_>, Vec<_>) =
        ends.into_iter().map(tokio::io::split).unzip();
    let inbound = |from_peer, ciphertext| {
        relay_frame(RelaySubFrame::Inbound {
            from_peer,
            circuit_id: CIRCUIT,
            ciphertext,
        })
    };
    let mut asker = readers.pop().unwrap();
    while !matches!(
        read_kernel_frame(&mut asker).await.unwrap(),
        FramePayload::Relay(RelaySubFrame::Connect { .. })
    ) {}
    for (writer, other) in writers.iter_mut().zip([peers[1], peers[0]]) {
        write_kernel_frame(writer, &inbound(other, Vec::new()))
            .await
            .unwrap();
    }
    let pass_on = |mut from, from_id, mut to| {
        let heard = Arc::clone(&heard);
        async move {
            while let Ok(frame) = read_kernel_frame(&mut from).await {
                if let FramePayload::Relay(RelaySubFrame::Data { ciphertext, .. }) = frame {
                    heard.lock().unwrap().extend_from_slice(&ciphertext);
                    if write_kernel_frame(&mut to, &inbound(from_id, ciphertext))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    };
    let waiter = readers.pop().unwrap();
    let to_asker = writers.pop().unwrap();
    let to_waiter = writers.pop().unwrap();
    tokio::join!(
        pass_on(asker, peers[1], to_waiter),
        pass_on(waiter, peers[0], to_asker)
    );
}

#[tokio::test]
async fn a_relay_reads_nothing_of_what_it_passes_on() {
    let identity = TlsIdentity::generate_p256();
    let relay = HostId(identity.device_id().unwrap().0);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let heard = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(listening_relay(listener, identity, Arc::clone(&heard)));
    let (a, b) = apart(relay, address).await;
    a.promote_emergency_relay(b.local_host_id(), relay)
        .await
        .unwrap();
    let secret = b"nobody else should read this";
    say(&a, &b, secret).await;
    say(&b, &a, secret).await;

    let heard = heard.lock().unwrap();
    // Both handshakes and both messages went through it, so there was something to read.
    assert!(heard.len() > 2 * secret.len());
    let region = REGION.as_bytes();
    for plain in [&secret[..], DOMAIN_CORE_DATA.as_bytes(), region] {
        assert!(!heard.windows(plain.len()).any(|seen| seen == plain));
    }
}

/// Accepts any certificate, so only the key exchange decides whether a handshake succeeds.
#[derive(Debug)]
struct AnyPeer(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyPeer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("only TLS 1.3 is offered".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The far end of a circuit, whose bytes a hand-written peer exchanges with the relay as frames.
fn circuit_stream(connection: AuthenticatedStream, circuit_id: [u8; 16]) -> DuplexStream {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (mut from_relay, mut to_relay) = tokio::io::split(connection);
    let (mut outbound, mut inbound) = tokio::io::split(far);
    tokio::spawn(async move {
        while let Ok(frame) = read_kernel_frame(&mut from_relay).await {
            if let FramePayload::Relay(RelaySubFrame::Inbound { ciphertext, .. }) = frame {
                if inbound.write_all(&ciphertext).await.is_err() {
                    return;
                }
            }
        }
    });
    tokio::spawn(async move {
        let mut buffer = vec![0; 16 * 1024];
        while let Ok(read @ 1..) = outbound.read(&mut buffer).await {
            let frame = relay_frame(RelaySubFrame::Data {
                circuit_id,
                ciphertext: buffer[..read].to_vec(),
            });
            if write_kernel_frame(&mut to_relay, &frame).await.is_err() {
                return;
            }
        }
    });
    near
}

/// Runs the handshake of a peer that offers only `group`, over a circuit to a host that is the TLS client if `as_server`, and says whether the host answered with its `HELLO`.
async fn joins_with(group: &'static dyn SupportedKxGroup, as_server: bool) -> bool {
    let relay = host();
    let address = serve(&relay).await;
    let relay_id = relay.local_host_id();
    let waiting = host();
    let target = waiting.local_host_id();
    waiting.register_peer_addr(relay_id, address).await;
    waiting.attend_relay(relay_id).await.unwrap();
    relay.trust_peer(target).unwrap();

    // The lower id is the TLS client.
    let (identity, id) = loop {
        let identity = TlsIdentity::generate_p256();
        let id = HostId(identity.device_id().unwrap().0);
        if (target < id) == as_server {
            break (identity, id);
        }
    };
    let mut connection = TlsTransport::new(identity.clone())
        .connect_authenticated(address, DeviceId(relay_id.0))
        .await
        .unwrap();
    let hello = FramePayload::hello(id.0, REGION.to_owned(), Vec::new());
    write_kernel_frame(&mut connection, &hello).await.unwrap();
    let connect = relay_frame(RelaySubFrame::Connect {
        target_peer: target.0,
        region: REGION.to_owned(),
        cap_cose1_cbor: minicbor::to_vec(token(id, RELAY_AUDIENCE)).unwrap(),
    });
    write_kernel_frame(&mut connection, &connect).await.unwrap();
    let circuit_id = loop {
        if let FramePayload::Relay(RelaySubFrame::Inbound { circuit_id, .. }) =
            read_kernel_frame(&mut connection).await.unwrap()
        {
            break circuit_id;
        }
    };
    let circuit = circuit_stream(connection, circuit_id);

    let provider = Arc::new(CryptoProvider {
        kx_groups: vec![group],
        ..aws_lc_rs::default_provider()
    });
    let certificate = vec![CertificateDer::from(identity.cert_der.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pkcs8_der.clone()));
    let greeted = async {
        if as_server {
            let config = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certificate, key)
                .unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(circuit)
                .await
                .ok()?;
            read_kernel_frame(&mut stream).await.ok()
        } else {
            let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyPeer(provider)))
                .with_client_auth_cert(certificate, key)
                .unwrap();
            let name = ServerName::try_from("wire-mesh.invalid").unwrap();
            let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, circuit)
                .await
                .ok()?;
            read_kernel_frame(&mut stream).await.ok()
        }
    };
    let greeted = tokio::time::timeout(ANSWER, greeted)
        .await
        .expect("the handshake neither finished nor failed");
    matches!(greeted, Some(FramePayload::Hello { node_id, .. }) if node_id == target.0)
}

#[tokio::test]
async fn a_peer_with_only_classical_key_exchange_is_refused_through_a_relay() {
    for as_server in [false, true] {
        assert!(joins_with(aws_lc_rs::kx_group::X25519MLKEM768, as_server).await);
        for classical in [aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1] {
            assert!(
                !joins_with(classical, as_server).await,
                "{:?}, as the TLS server: {as_server}",
                classical.name()
            );
        }
    }
}
