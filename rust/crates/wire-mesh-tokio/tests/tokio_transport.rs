//! Integration tests for `wire-mesh-tokio` & `wire-mesh-domains`:
//! - Real TCP listener + 3-lane stream open & opaque `fabric/*` multiplexing
//! - NAT-drop + 1-RTT keyed `0x0A STREAM_RESUME` replay over freshly reconnected TCP socket
//! - Physical-underlay-only `PSK_*` guard refusing `wg-*` interfaces
//! - UDP hole-punch loopback probe + `residency_allow` blind relay promotion

use std::net::SocketAddr;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{FabricError, MeshTransport, QosClass, TransportEvent};
use wire_mesh_core::adapters::{SystemClock, TlsIdentity};
use wire_mesh_core::ports::Clock;
use wire_mesh_domains::{DOMAIN_CORE_DATA, DOMAIN_FABRIC_LEASE_FS};
use wire_mesh_kernel::frame::FramePayload;
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::{TokioMeshTransport, TrafficLane};

const ISSUER: HostId = HostId([0x77; 32]);

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn token(subject: HostId, domain_id: &str) -> CoseSign1Envelope {
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    sign_stream_token(ISSUER, &issuer_key(), subject, domain_id, expires).unwrap()
}

fn transport(region: &str) -> TokioMeshTransport {
    TokioMeshTransport::new(TlsIdentity::generate_p256(), region, [region.into()]).unwrap()
}

#[tokio::test]
async fn real_tcp_3lane_open_opaque_domain_and_nat_drop_stream_resume() {
    let server = transport("eu-west");
    let client = transport("eu-west");
    let (server_id, client_id) = (server.local_host_id(), client.local_host_id());
    server
        .trust_issuer(ISSUER, issuer_key().verifying_key())
        .unwrap();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server_addr = server.bind_and_serve(addr).await.unwrap();
    client.register_peer_addr(server_id, server_addr).await;

    // 1. Open stream on opaque fabric/lease-fs domain over Lane 2 (Bulk/Replication).
    let handle = client
        .open_stream(
            server_id,
            DOMAIN_FABRIC_LEASE_FS,
            QosClass::P3Replication,
            &token(client_id, DOMAIN_FABRIC_LEASE_FS),
            W3cTraceContext {
                trace_id: [1u8; 16],
                span_id: [1u8; 8],
                trace_flags: 1,
                tracestate: None,
                baggage: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(handle.domain_id, DOMAIN_FABRIC_LEASE_FS);

    // Wait briefly for server accept loop to register the stream.
    let mut opened = false;
    for _ in 0..50 {
        let evs = server.poll_events().await.unwrap();
        if evs
            .iter()
            .any(|e| matches!(e, TransportEvent::StreamOpened { .. }))
        {
            opened = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(opened, "server did not record StreamOpened");

    // 2. Client sends data seq=1 over TCP on core/data too and verifies OOB PSK guard.
    let data_handle = client
        .open_stream(
            server_id,
            DOMAIN_CORE_DATA,
            QosClass::P1InteractiveRpc,
            &token(client_id, DOMAIN_CORE_DATA),
            W3cTraceContext {
                trace_id: [1u8; 16],
                span_id: [1u8; 8],
                trace_flags: 1,
                tracestate: None,
                baggage: Vec::new(),
            },
        )
        .await
        .unwrap();
    let seq1 = client
        .send_stream_data(data_handle.stream_id, b"hello-lane1".to_vec(), true)
        .await
        .unwrap();
    assert_eq!(seq1, 1);

    let mut received_data = false;
    for _ in 0..50 {
        let evs = server.poll_events().await.unwrap();
        if evs.iter().any(|e| {
            matches!(
                e,
                TransportEvent::StreamData { stream_id, seq: 1, payload }
                if *stream_id == data_handle.stream_id && payload == b"hello-lane1"
            )
        }) {
            received_data = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(received_data);

    // 3. OOB PSK_* rejects wg-* and succeeds over physical eth0.
    assert!(matches!(
        client
            .send_oob_psk_on_underlay("wg-lan0", server_id, vec![1, 2, 3])
            .await,
        Err(FabricError::InvalidState(_))
    ));
    client
        .send_oob_psk_on_underlay("eth0", server_id, vec![1, 2, 3])
        .await
        .unwrap();

    // 4. Queue unacked frame seq=2 on server, drop client TCP lane socket (NAT timeout),
    //    reconnect in 1 RTT with keyed STREAM_RESUME(ack_seq=0) and verify replay!
    server
        .queue_kernel_outbound(handle.stream_id, 2, b"replayed-after-nat-drop".to_vec())
        .unwrap();
    client
        .simulate_nat_drop_lane(server_id, TrafficLane::Lane2Bulk)
        .await;

    let mac = client.resume_mac_for(handle.stream_id, 0).unwrap();
    client
        .resume_stream(handle.stream_id, &mac, 0)
        .await
        .unwrap();
    let resumed_events = client.poll_events().await.unwrap();
    assert!(resumed_events.iter().any(|e| {
        matches!(
            e,
            TransportEvent::StreamData { stream_id, seq: 2, payload }
            if *stream_id == handle.stream_id && payload == b"replayed-after-nat-drop"
        )
    }));
}

#[tokio::test]
async fn udp_hole_punch_and_residency_relay_promotion() {
    let a = transport("uk-lon");
    let b = transport("uk-lon");

    let _addr_a = a
        .bind_udp_punch_socket("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr_b = b
        .bind_udp_punch_socket("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    a.probe_udp_candidate(addr_b, 99).await.unwrap();
    let (_src, frame) = b.recv_udp_candidate().await.unwrap();
    assert!(matches!(frame, FramePayload::Gossip(_)));

    // Relay outside residency_allow fails closed.
    assert!(matches!(
        a.register_relay_offer(HostId([9u8; 32]), "us-east".into()),
        Err(FabricError::Denied(_))
    ));
    a.register_relay_offer(HostId([8u8; 32]), "uk-lon".into())
        .unwrap();
    a.promote_emergency_relay(HostId([2u8; 32]), HostId([8u8; 32]))
        .await
        .unwrap();
    let evs = a.poll_events().await.unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        TransportEvent::RelayPromoted { relay_id, .. } if *relay_id == HostId([8u8; 32])
    )));
}
