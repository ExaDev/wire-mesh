//! A dialled lane is replaced once its peer closes it, and a resume takes exactly what the peer replays.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::{CapabilityToken, CoseSign1Envelope};
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{MeshTransport, QosClass, StreamHandle, TransportEvent};
use wire_mesh_domains::DOMAIN_CORE_DATA;
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::ports::Clock;
use wire_mesh_tokio::adapters::TlsIdentity;
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::{TokioMeshTransport, TrafficLane};

const REGION: &str = "uk-lon";
const ISSUER: HostId = HostId([0x77; 32]);
/// How long a test waits for something that needs no more than a round trip.
const ANSWER: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(10);

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn token(subject: HostId) -> CoseSign1Envelope {
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    sign_stream_token(ISSUER, &issuer_key(), subject, DOMAIN_CORE_DATA, expires).unwrap()
}

fn transport() -> TokioMeshTransport {
    TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.to_owned()]).unwrap()
}

/// A client that knows where a server trusting the test issuer is.
async fn pair() -> (TokioMeshTransport, TokioMeshTransport) {
    let (client, server) = (transport(), transport());
    server
        .trust_issuer(ISSUER, issuer_key().verifying_key())
        .unwrap();
    let address: SocketAddr = server
        .bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    client
        .register_peer_addr(server.local_host_id(), address)
        .await;
    (client, server)
}

async fn open(
    client: &TokioMeshTransport,
    server: &TokioMeshTransport,
    token: &CoseSign1Envelope,
) -> StreamHandle {
    client
        .open_stream(
            server.local_host_id(),
            DOMAIN_CORE_DATA,
            QosClass::P1InteractiveRpc,
            token,
            W3cTraceContext {
                trace_id: [1; 16],
                span_id: [1; 8],
                trace_flags: 1,
                tracestate: None,
                baggage: Vec::new(),
            },
        )
        .await
        .unwrap()
}

/// Waits for an event of `host` that satisfies `wanted`.
async fn event(host: &TokioMeshTransport, wanted: impl Fn(&TransportEvent) -> bool) {
    tokio::time::timeout(ANSWER, async {
        while !host.poll_events().await.unwrap().iter().any(&wanted) {
            tokio::time::sleep(POLL).await;
        }
    })
    .await
    .expect("the event did not come");
}

fn opened(stream: &StreamHandle) -> impl Fn(&TransportEvent) -> bool + '_ {
    |e| matches!(e, TransportEvent::StreamOpened { stream: s, .. } if s.stream_id == stream.stream_id)
}

/// Resumes `stream` and returns the sequence numbers and payloads the resume left as events.
async fn resume(
    client: &TokioMeshTransport,
    stream: &StreamHandle,
    ack_seq: u64,
) -> Vec<(u64, Vec<u8>)> {
    let mac = client.resume_mac_for(stream.stream_id, ack_seq).unwrap();
    tokio::time::timeout(
        ANSWER,
        client.resume_stream(stream.stream_id, &mac, ack_seq),
    )
    .await
    .expect("the resume waited for a frame that was not coming")
    .unwrap();
    client
        .poll_events()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            TransportEvent::StreamData { seq, payload, .. } => Some((seq, payload)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_send_after_the_peer_closed_a_lane_dials_a_new_one() {
    let (client, server) = pair().await;
    let first = token(client.local_host_id());
    let stream = open(&client, &server, &first).await;
    event(&server, opened(&stream)).await;

    // A token is good for one stream, so the server refuses this and closes the lane.
    let used: CapabilityToken = minicbor::decode(&first.payload).unwrap();
    server.revoke_token(used.token_id).unwrap();
    open(&client, &server, &first).await;
    event(&server, |e| {
        matches!(e, TransportEvent::PeerDisconnected { .. })
    })
    .await;

    // A frame sent before the close reaches the client is lost with the old connection, so send until one arrives.
    tokio::time::timeout(ANSWER, async {
        loop {
            // A write may still fail on the connection that is closing.
            let _ = client
                .send_stream_data(stream.stream_id, b"after".to_vec(), true)
                .await;
            tokio::time::sleep(POLL).await;
            if server.poll_events().await.unwrap().iter().any(
                |e| matches!(e, TransportEvent::StreamData { payload, .. } if payload == b"after"),
            ) {
                break;
            }
        }
    })
    .await
    .expect("nothing sent after the refusal arrived");
}

#[tokio::test]
async fn a_resume_takes_every_replayed_frame_and_none_when_there_are_none() {
    let (client, server) = pair().await;
    let stream = open(&client, &server, &token(client.local_host_id())).await;
    event(&server, opened(&stream)).await;

    // Nothing is queued, so nothing is replayed.
    assert_eq!(resume(&client, &stream, 0).await, []);

    let frames: Vec<(u64, Vec<u8>)> = (1..=3).map(|seq| (seq, vec![seq as u8; 4])).collect();
    for (seq, payload) in &frames {
        server
            .queue_kernel_outbound(stream.stream_id, *seq, payload.clone())
            .unwrap();
    }
    client
        .simulate_nat_drop_lane(server.local_host_id(), TrafficLane::Lane1Interactive)
        .await;
    assert_eq!(resume(&client, &stream, 0).await, frames);

    // The same lane again: no frame of the last answer is left on it.
    assert_eq!(resume(&client, &stream, 2).await, frames[2..]);
    assert_eq!(resume(&client, &stream, 3).await, []);
}
