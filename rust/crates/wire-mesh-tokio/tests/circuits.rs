#![forbid(unsafe_code)]
//! A relay joins two connected peers by a circuit when one of them presents a token for it, and passes data only between those two.

use std::net::SocketAddr;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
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

async fn relay() -> (TokioMeshTransport, SocketAddr) {
    let relay =
        TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.to_owned()]).unwrap();
    let key = SigningKey::from_bytes(&[0x42; 32]);
    relay.trust_issuer(ISSUER, key.verifying_key()).unwrap();
    let address = relay
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    (relay, address)
}

/// A peer that writes frames by hand on one connection to the relay.
struct Peer {
    id: HostId,
    connection: AuthenticatedStream,
}

impl Peer {
    async fn greet(relay: &TokioMeshTransport, address: SocketAddr) -> Self {
        let identity = TlsIdentity::generate_p256();
        let id = HostId(identity.device_id().unwrap().0);
        let connection = TlsTransport::new(identity)
            .connect_authenticated(address, DeviceId(relay.local_host_id().0))
            .await
            .unwrap();
        let mut peer = Self { id, connection };
        assert!(matches!(peer.next().await, FramePayload::Hello { .. }));
        let hello = FramePayload::hello(id.0, REGION.to_owned(), Vec::new());
        peer.send(hello).await;
        peer
    }

    async fn send(&mut self, frame: FramePayload) {
        write_kernel_frame(&mut self.connection, &frame)
            .await
            .unwrap();
    }

    async fn next(&mut self) -> FramePayload {
        tokio::time::timeout(ANSWER, read_kernel_frame(&mut self.connection))
            .await
            .expect("no frame came")
            .unwrap()
    }

    async fn connect(&mut self, target: HostId, token: &CoseSign1Envelope) {
        self.send(FramePayload::Relay(RelaySubFrame::Connect {
            target_peer: target.0,
            region: REGION.to_owned(),
            cap_cose1_cbor: minicbor::to_vec(token).unwrap(),
        }))
        .await;
    }

    async fn data(&mut self, circuit_id: [u8; 16], ciphertext: &[u8]) {
        self.send(FramePayload::Relay(RelaySubFrame::Data {
            circuit_id,
            ciphertext: ciphertext.to_vec(),
        }))
        .await;
    }

    /// The next frame, which must be data on a circuit: who sent it, the circuit and what it carries.
    async fn inbound(&mut self) -> (HostId, [u8; 16], Vec<u8>) {
        match self.next().await {
            FramePayload::Relay(RelaySubFrame::Inbound {
                from_peer,
                circuit_id,
                ciphertext,
            }) => (HostId(from_peer), circuit_id, ciphertext),
            other => panic!("{other:?}"),
        }
    }

    /// Requires the relay to have sent nothing in answer to any frame before this call: it takes frames in order, so its answer to a `PING` follows them.
    async fn told_nothing(&mut self, what: &str) {
        self.send(FramePayload::Ping {
            nonce: 5,
            sent_ms: 0,
        })
        .await;
        let next = self.next().await;
        assert!(
            matches!(next, FramePayload::Pong { nonce: 5, .. }),
            "{what}: {next:?}"
        );
    }
}

#[tokio::test]
async fn a_relay_joins_two_peers_and_passes_data_between_them() {
    let (relay, address) = relay().await;
    let mut a = Peer::greet(&relay, address).await;
    let mut b = Peer::greet(&relay, address).await;
    let mut outsider = Peer::greet(&relay, address).await;

    a.connect(b.id, &token(a.id, RELAY_AUDIENCE)).await;
    let (from, circuit, announced) = a.inbound().await;
    assert_eq!((from, &announced[..]), (b.id, &[][..]));
    assert_eq!(b.inbound().await, (a.id, circuit, Vec::new()));

    // The other peer's connect finds the same circuit.
    b.connect(a.id, &token(b.id, RELAY_AUDIENCE)).await;
    assert_eq!(b.inbound().await, (a.id, circuit, Vec::new()));
    assert_eq!(a.inbound().await, (b.id, circuit, Vec::new()));

    outsider.data(circuit, b"forged").await;
    outsider.told_nothing("data from outside the pair").await;
    a.data([9; 16], b"astray").await;
    a.data(circuit, b"ping").await;
    assert_eq!(b.inbound().await, (a.id, circuit, b"ping".to_vec()));
    b.data(circuit, b"pong").await;
    assert_eq!(a.inbound().await, (b.id, circuit, b"pong".to_vec()));

    // The circuit goes with either connection, so a peer that comes back is given another.
    drop(b.connection);
    tokio::time::timeout(ANSWER, async {
        while relay.circuits().unwrap() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the circuit outlived the connection");
    a.data(circuit, b"late").await;
    a.told_nothing("data on a circuit that ended").await;
}

#[tokio::test]
async fn a_connect_without_a_token_for_relaying_is_told_nothing() {
    let (relay, address) = relay().await;
    let mut a = Peer::greet(&relay, address).await;
    let mut b = Peer::greet(&relay, address).await;
    let mut unsigned = token(a.id, RELAY_AUDIENCE);
    unsigned.signature = vec![0; 64];
    for (what, target, token) in [
        ("a token nobody signed", b.id, unsigned),
        ("another peer's token", b.id, token(b.id, RELAY_AUDIENCE)),
        ("a token for a stream", b.id, token(a.id, DOMAIN_CORE_DATA)),
        (
            "a target that is not connected",
            HostId([9; 32]),
            token(a.id, RELAY_AUDIENCE),
        ),
    ] {
        a.connect(target, &token).await;
        a.told_nothing(what).await;
        b.told_nothing(what).await;
    }
    assert_eq!(relay.circuits().unwrap(), 0);
}
