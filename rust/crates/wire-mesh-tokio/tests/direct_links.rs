#![forbid(unsafe_code)]
//! overwire measures the direct addresses of a peer over this transport, and what the two repositories exchange about addresses keeps its wire form.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{MeshTransport, QosClass, TransportEvent};
use minicbor::{Decode, Encode};
use overwire::prober::ProbeOutcome;
use overwire::{
    DirectLinkProber, MultipathRouter, PeerUnderlays, UnderlayAddr, UnderlayTier, VipMovedRecord,
};
use tokio::net::TcpListener;
use wire_mesh_domains::DOMAIN_CORE_DATA;
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::ports::Clock;
use wire_mesh_tokio::adapters::TlsIdentity;
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::{TokioMeshTransport, TrafficLane};

const REGION: &str = "uk-lon";
const ISSUER: HostId = HostId([0x77; 32]);
const ANSWER: Duration = Duration::from_secs(10);
const NOW: BootTime = BootTime::from_millis(1);

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn host() -> TokioMeshTransport {
    let host =
        TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.to_owned()]).unwrap();
    host.trust_issuer(ISSUER, issuer_key().verifying_key())
        .unwrap();
    host
}

async fn serve(host: &TokioMeshTransport) -> SocketAddr {
    host.bind_and_serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
}

/// What probing `peer` from `from` at each of `addrs` finds, and the addresses the router would still have probed.
async fn probe(
    from: &TokioMeshTransport,
    peer: HostId,
    addrs: &[SocketAddr],
) -> (Vec<ProbeOutcome>, Vec<String>) {
    let underlays: Vec<_> = addrs
        .iter()
        .map(|addr| UnderlayAddr {
            tier: UnderlayTier::DirectThunderbolt,
            addr: addr.to_string(),
            iface: "example0".to_owned(),
            ula_v6: "fd00::1".to_owned(),
        })
        .collect();
    let router = Arc::new(Mutex::new(MultipathRouter::default()));
    let prober = DirectLinkProber::new(Arc::clone(&router), Arc::new(from.clone()));
    let peers = [PeerUnderlays {
        peer,
        underlays: underlays.clone(),
    }];
    let outcomes = prober.run_once(&peers, NOW).await.unwrap();
    let router = router.lock().unwrap();
    let ranked = router.rank_candidates(peer, &underlays, "", NOW);
    (outcomes, ranked.into_iter().map(|(_, addr)| addr).collect())
}

#[tokio::test]
async fn a_peer_answers_a_probe_at_its_own_address() {
    let (here, peer) = (host(), host());
    let addr = serve(&peer).await;
    let (outcomes, _) = probe(&here, peer.local_host_id(), &[addr]).await;
    let [outcome] = &outcomes[..] else {
        panic!("{outcomes:?}");
    };
    assert_eq!(outcome.addr, addr.to_string());
    let rtt = outcome.rtt.as_ref().unwrap();
    assert!(*rtt > Duration::ZERO);
}

#[tokio::test]
async fn another_machine_at_the_address_is_not_the_peer() {
    let (here, peer, other) = (host(), host(), host());
    let (wrong, right) = (serve(&other).await, serve(&peer).await);
    let (outcomes, ranked) = probe(&here, peer.local_host_id(), &[wrong, right]).await;
    for outcome in &outcomes {
        assert_eq!(
            outcome.rtt.is_ok(),
            outcome.addr == right.to_string(),
            "{outcome:?}"
        );
    }
    assert_eq!(outcomes.len(), 2);
    assert_eq!(ranked, [right.to_string(), wrong.to_string()]);
}

#[tokio::test]
async fn an_address_that_says_nothing_is_no_link() {
    let here = host();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let (outcomes, _) = probe(&here, host().local_host_id(), &[addr]).await;
    assert!(outcomes[0].rtt.is_err(), "{outcomes:?}");
}

#[tokio::test]
async fn a_probe_leaves_the_streams_of_the_peers_alone() {
    let (here, peer) = (host(), host());
    let addr = serve(&peer).await;
    here.register_peer_addr(peer.local_host_id(), addr).await;
    let expires = SystemClock.now_unix_ms() + 3_600_000;
    let token = sign_stream_token(
        ISSUER,
        &issuer_key(),
        here.local_host_id(),
        DOMAIN_CORE_DATA,
        expires,
    )
    .unwrap();
    let trace = W3cTraceContext {
        trace_id: [1; 16],
        span_id: [1; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    };
    let stream = here
        .open_stream(
            peer.local_host_id(),
            DOMAIN_CORE_DATA,
            QosClass::P1InteractiveRpc,
            &token,
            trace,
        )
        .await
        .unwrap();

    let (outcomes, _) = probe(&here, peer.local_host_id(), &[addr]).await;
    assert!(outcomes[0].rtt.is_ok(), "{outcomes:?}");
    // Time for the peer to see the end of the probe's connection, which nothing tells this test of.
    tokio::time::sleep(Duration::from_millis(500)).await;
    here.send_stream_data(stream.stream_id, b"still here".to_vec(), true)
        .await
        .unwrap();
    tokio::time::timeout(ANSWER, async {
        loop {
            for event in peer.poll_events().await.unwrap() {
                match event {
                    TransportEvent::PeerDisconnected { reason, .. } => {
                        panic!("the end of a probe was taken for the peer's: {reason}")
                    }
                    TransportEvent::StreamData { payload, .. } => {
                        assert_eq!(payload, b"still here");
                        return;
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the stream ended with the probe");
}

#[tokio::test]
async fn a_peer_that_only_waits_for_circuits_is_reported_when_it_leaves() {
    let (relay, peer) = (host(), host());
    let addr = serve(&relay).await;
    relay.trust_peer(peer.local_host_id()).unwrap();
    peer.register_peer_addr(relay.local_host_id(), addr).await;
    peer.attend_relay(relay.local_host_id()).await.unwrap();
    // The greeting arrives before the relay has read the peer's, and without it the peer is not known yet.
    tokio::time::sleep(Duration::from_millis(200)).await;
    peer.simulate_nat_drop_lane(relay.local_host_id(), TrafficLane::Lane2Bulk)
        .await;
    tokio::time::timeout(ANSWER, async {
        loop {
            let events = relay.poll_events().await.unwrap();
            if events.iter().any(|event| matches!(event, TransportEvent::PeerDisconnected { peer_id, .. } if *peer_id == peer.local_host_id())) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the peer left unnoticed");
}

/// Requires `golden` to decode as `value` and `value` to encode as `golden`.
fn same<T>(golden: &[u8], value: &T)
where
    T: Encode<()> + for<'b> Decode<'b, ()> + PartialEq + std::fmt::Debug,
{
    assert_eq!(&minicbor::decode::<T>(golden).unwrap(), value);
    assert_eq!(minicbor::to_vec(value).unwrap(), golden);
}

/// The bytes are written out here as well as in overwire, so a revision of it that changes what hosts send each other fails when the pin moves.
#[test]
fn overwires_records_keep_their_wire_form() {
    same(
        b"\xa4\x00\x01\x01\x63a:1\x02\x65peer0\x03\x67fd00::1",
        &UnderlayAddr {
            tier: UnderlayTier::DirectLan,
            addr: "a:1".to_owned(),
            iface: "peer0".to_owned(),
            ula_v6: "fd00::1".to_owned(),
        },
    );
    let owner = HostId([1; 32]);
    let mut record = b"\xa6\x00\x62vm\x01\x67fd00::1\x02\x6a100.64.0.1\x03\x58\x20".to_vec();
    record.extend([1; 32]);
    record.extend(b"\x04\x61a\x05\x02");
    same(
        &record,
        &VipMovedRecord {
            vm_name: "vm".to_owned(),
            wg_vip: "fd00::1".to_owned(),
            nat46_v4: "100.64.0.1".to_owned(),
            owner_host_id: owner,
            owner_node: "a".to_owned(),
            epoch: 2,
        },
    );
}
