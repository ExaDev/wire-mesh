//! Milestone M7-1 integration tests:
//! - 3-node authenticated cluster RPC handshakes over TCP
//! - Forged / untrusted envelope rejection
//! - Persistent quorum WAL append under 1-node downtime + post-restart WAL sync
//! - Live `fabricd.sock` Unix domain socket control/sync RPC calls
#![forbid(unsafe_code)]
#![cfg(unix)]

use std::net::SocketAddr;

use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_traits::FabricError;
use wire_mesh_tokio::adapters::{TlsIdentity, TlsTransport};
use wire_mesh_tokio::cluster_rpc::{
    call_unix_socket, read_rpc_frame, sign_envelope, write_rpc_frame, ClusterRpcEnvelope,
    ClusterRpcNode, ClusterRpcOp, WalSyncRequest, WalSyncResponse,
};

fn make_identity(seed: u8) -> (SigningKey, HostId) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let host_id = HostId(sk.verifying_key().to_bytes());
    (sk, host_id)
}

/// Waits for `node` to hold the log up to `index`: an append returns once a majority has it.
async fn reaches(node: &ClusterRpcNode, index: u64) {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while node.wal_commit_index().await != index {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the entry did not reach the node");
}

#[tokio::test]
async fn m7_1_multi_daemon_cluster_rpc_handshakes_quorum_wal_and_unix_socket() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let dir3 = tempfile::tempdir().unwrap();

    let (sk1, id1) = make_identity(11);
    let (sk2, id2) = make_identity(22);
    let (sk3, id3) = make_identity(33);

    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let sock1 = dir1.path().join("fabricd.sock");
    let sock2 = dir2.path().join("fabricd.sock");
    let sock3 = dir3.path().join("fabricd.sock");

    let n1 = ClusterRpcNode::bind(
        dir1.path(),
        sk1.clone(),
        id1,
        loopback,
        Some(sock1.clone()),
        None,
    )
    .await
    .unwrap();
    let n2 = ClusterRpcNode::bind(dir2.path(), sk2.clone(), id2, loopback, Some(sock2), None)
        .await
        .unwrap();
    let n3 = ClusterRpcNode::bind(dir3.path(), sk3, id3, loopback, Some(sock3), None)
        .await
        .unwrap();

    // Wire full 3-node peer mesh.
    for (src, dst_id, dst_vk, dst_addr) in [
        (&n1, id2, n2.verifying_key(), n2.tcp_addr()),
        (&n1, id3, n3.verifying_key(), n3.tcp_addr()),
        (&n2, id1, n1.verifying_key(), n1.tcp_addr()),
        (&n2, id3, n3.verifying_key(), n3.tcp_addr()),
        (&n3, id1, n1.verifying_key(), n1.tcp_addr()),
        (&n3, id2, n2.verifying_key(), n2.tcp_addr()),
    ] {
        src.register_peer(dst_id, dst_vk, dst_addr).await;
    }

    // 1. Mutual Ed25519 challenge-response handshakes across peers.
    n1.authenticate_peer(id2).await.unwrap();
    n1.authenticate_peer(id3).await.unwrap();
    assert_eq!(n2.authenticated_peers().await, vec![id1]);
    assert_eq!(n3.authenticated_peers().await, vec![id1]);

    // 2. Forged signature / wrong key must fail closed, even on a connection its sender authenticated.
    let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);
    let forged = sign_envelope(
        &rogue_sk,
        id1,
        9001,
        ClusterRpcOp::PeerPing,
        b"forged".to_vec(),
    );
    let tls_identity =
        |key: &SigningKey| TlsIdentity::from_ed25519_secret(&key.to_bytes()).unwrap();
    let mut connection = TlsTransport::new(tls_identity(&sk1))
        .connect_authenticated(n2.tcp_addr(), tls_identity(&sk2).device_id().unwrap())
        .await
        .unwrap();
    write_rpc_frame(&mut connection, &forged).await.unwrap();
    let forged_resp: ClusterRpcEnvelope = read_rpc_frame(&mut connection).await.unwrap();
    assert_eq!(forged_resp.op, ClusterRpcOp::Error);
    assert!(String::from_utf8_lossy(&forged_resp.payload).contains("signature invalid"));

    // 3. Append quorum WAL entry across all 3 peers.
    let e1 = n1
        .append_quorum_entry("route/peer-1", b"vip-fc00-1".to_vec())
        .await
        .unwrap();
    assert_eq!(e1.index, 1);
    reaches(&n2, 1).await;
    reaches(&n3, 1).await;

    // 4. Stop n2 (leaving 2-of-3 quorum alive), append entry 2 on n1.
    n2.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let e2 = n1
        .append_quorum_entry("route/peer-2", b"vip-fc00-2".to_vec())
        .await
        .unwrap();
    assert_eq!(e2.index, 2);
    reaches(&n3, 2).await;

    // 5. Restart n2 from the same persistent state_dir, verify entry 1 persisted on disk,
    //    then catch up missing entry 2 via QuorumWalSyncReq.
    let sock2_rebound = dir2.path().join("fabricd-rebound.sock");
    let n2_restarted =
        ClusterRpcNode::bind(dir2.path(), sk2, id2, loopback, Some(sock2_rebound), None)
            .await
            .unwrap();
    n2_restarted
        .register_peer(id1, n1.verifying_key(), n1.tcp_addr())
        .await;
    assert_eq!(n2_restarted.wal_commit_index().await, 1);
    let synced = n2_restarted.sync_wal_from_peer(id1).await.unwrap();
    assert_eq!(synced, 1);
    assert_eq!(n2_restarted.wal_commit_index().await, 2);
    let entries = n2_restarted.wal_entries().await;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].key, "route/peer-2");

    // 6. Exercise live Unix domain socket RPC (PeerPing + QuorumWalSyncReq over fabricd.sock).
    let ping = n1.sign(ClusterRpcOp::PeerPing, b"health-check".to_vec());
    let pong = call_unix_socket(&sock1, &ping, &n1.verifying_key())
        .await
        .unwrap();
    assert_eq!(pong.op, ClusterRpcOp::PeerPong);
    assert_eq!(pong.payload, b"health-check");

    let sync_req_bytes = minicbor::to_vec(WalSyncRequest { from_index: 1 }).unwrap();
    let sync_env = n1.sign(ClusterRpcOp::QuorumWalSyncReq, sync_req_bytes);
    let sync_resp = call_unix_socket(&sock1, &sync_env, &n1.verifying_key())
        .await
        .unwrap();
    let decoded: WalSyncResponse = minicbor::decode(&sync_resp.payload).unwrap();
    assert_eq!(decoded.commit_index, 2);
    assert_eq!(decoded.entries.len(), 2);

    // Ensure untrusted peer lookup errors cleanly.
    let unknown = HostId([0xee; 32]);
    assert!(matches!(
        n1.call_peer(unknown, ClusterRpcOp::PeerPing, vec![]).await,
        Err(FabricError::NotFound(_))
    ));

    n1.shutdown();
    n2_restarted.shutdown();
    n3.shutdown();
}
