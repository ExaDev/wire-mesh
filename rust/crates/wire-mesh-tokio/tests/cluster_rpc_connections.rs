//! A cluster RPC node serves a request only on the connection its sender authenticated.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use wire_mesh_tokio::adapters::{TlsIdentity, TlsTransport};
use wire_mesh_tokio::cluster_rpc::{
    read_rpc_frame, write_rpc_frame, ClusterRpcEnvelope, ClusterRpcHandler, ClusterRpcNode,
    ClusterRpcOp,
};

const PAYLOAD: &[u8] = b"cluster-rpc-payload-marker";
/// How long a node may take to finish with a connection whose other end has stopped sending.
const FINISH: Duration = Duration::from_secs(20);

/// Counts the requests a node serves.
#[derive(Default)]
struct Served(AtomicUsize);

impl Served {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ClusterRpcHandler for Served {
    async fn handle_rpc(&self, env: ClusterRpcEnvelope) -> FabricResult<(ClusterRpcOp, Vec<u8>)> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok((env.op, env.payload))
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct TestNode {
    node: ClusterRpcNode,
    served: Arc<Served>,
    _state: tempfile::TempDir,
}

/// A node whose host id is not derived from its key, since a caller may choose any.
async fn node(seed: u8) -> TestNode {
    let state = tempfile::tempdir().unwrap();
    let served = Arc::new(Served::default());
    let node = ClusterRpcNode::bind(
        state.path(),
        key(seed),
        HostId([seed; 32]),
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(served.clone()),
    )
    .await
    .unwrap();
    TestNode {
        node,
        served,
        _state: state,
    }
}

impl TestNode {
    async fn trusts(&self, peer: &TestNode, address: SocketAddr) {
        self.node
            .register_peer(
                peer.node.local_host_id(),
                peer.node.verifying_key(),
                address,
            )
            .await;
    }
}

/// Forwards one connection to `target` and returns the bytes its client sent.
async fn forwarder(target: SocketAddr) -> (SocketAddr, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let sent = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) =
            TcpStream::connect(target).await.unwrap().into_split();
        let back = tokio::spawn(async move {
            // Either end may close first, which is not a failure of the forwarder.
            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
        });
        let mut sent = Vec::new();
        let mut chunk = [0; 4096];
        while let Ok(read @ 1..) = from_client.read(&mut chunk).await {
            sent.extend_from_slice(&chunk[..read]);
            if to_server.write_all(&chunk[..read]).await.is_err() {
                break;
            }
        }
        drop(to_server);
        back.await.unwrap();
        sent
    });
    (address, sent)
}

#[tokio::test]
async fn a_request_is_served_only_on_the_connection_it_was_made_on() {
    let client = node(1).await;
    let server = node(2).await;
    let (address, sent) = forwarder(server.node.tcp_addr()).await;
    client.trusts(&server, address).await;
    server.trusts(&client, client.node.tcp_addr()).await;

    let answer = client
        .node
        .call_peer(
            server.node.local_host_id(),
            ClusterRpcOp::CasPutChunk,
            PAYLOAD.to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(answer.payload, PAYLOAD);
    assert_eq!(server.served.count(), 1);
    let sent = tokio::time::timeout(FINISH, sent).await.unwrap().unwrap();
    assert!(!sent.is_empty());

    let mut other = TcpStream::connect(server.node.tcp_addr()).await.unwrap();
    other.write_all(&sent).await.unwrap();
    // The node may already have closed the connection.
    let _ = other.shutdown().await;
    // It may end the connection cleanly or by a reset; either way it has finished with it.
    let _ = tokio::time::timeout(FINISH, other.read_to_end(&mut Vec::new()))
        .await
        .expect("the node did not finish with the connection");
    assert_eq!(server.served.count(), 1);
    assert!(
        !sent.windows(PAYLOAD.len()).any(|part| part == PAYLOAD),
        "the payload crossed the network in the clear"
    );
}

/// Connects to `server`, the node of seed 2, as the holder of `key` and returns the operation it answers `request` with.
async fn answer_to(
    server: &ClusterRpcNode,
    key: &SigningKey,
    request: &ClusterRpcEnvelope,
) -> ClusterRpcOp {
    let expected = TlsIdentity::from_ed25519_secret(&self::key(2).to_bytes())
        .unwrap()
        .device_id()
        .unwrap();
    let mut connection =
        TlsTransport::new(TlsIdentity::from_ed25519_secret(&key.to_bytes()).unwrap())
            .connect_authenticated(server.tcp_addr(), expected)
            .await
            .unwrap();
    write_rpc_frame(&mut connection, request).await.unwrap();
    read_rpc_frame(&mut connection).await.unwrap().op
}

#[tokio::test]
async fn a_request_is_served_only_for_the_peer_its_connection_authenticated() {
    let sender = node(1).await;
    let server = node(2).await;
    let other = node(3).await;
    server.trusts(&sender, sender.node.tcp_addr()).await;
    server.trusts(&other, other.node.tcp_addr()).await;
    let request = sender
        .node
        .sign(ClusterRpcOp::CasPutChunk, PAYLOAD.to_vec());

    // Another trusted peer, then one the server does not know.
    for key in [key(3), key(4)] {
        assert_eq!(
            answer_to(&server.node, &key, &request).await,
            ClusterRpcOp::Error
        );
    }
    assert_eq!(server.served.count(), 0);

    assert_eq!(
        answer_to(&server.node, &key(1), &request).await,
        ClusterRpcOp::CasPutChunk
    );
    assert_eq!(server.served.count(), 1);
}

#[tokio::test]
async fn a_node_calls_only_the_holder_of_the_key_it_registered() {
    let client = node(1).await;
    let server = node(2).await;
    let other = node(3).await;
    server.trusts(&client, client.node.tcp_addr()).await;
    other.trusts(&client, client.node.tcp_addr()).await;
    client.trusts(&server, other.node.tcp_addr()).await;

    let peer = server.node.local_host_id();
    for refused in [
        client
            .node
            .call_peer(peer, ClusterRpcOp::CasPutChunk, PAYLOAD.to_vec())
            .await
            .map(|_| ()),
        client.node.authenticate_peer(peer).await,
    ] {
        assert!(matches!(refused, Err(FabricError::Transport(_))));
    }
    assert_eq!(other.served.count(), 0);
    assert!(client.node.authenticated_peers().await.is_empty());
}

#[tokio::test]
async fn a_node_reports_that_it_has_stopped_listening() {
    let shut = node(1).await;
    let mut stopped = shut.node.stopped();
    let brief = Duration::from_millis(50);
    assert!(tokio::time::timeout(brief, &mut stopped).await.is_err());
    shut.node.shutdown();
    let reason = tokio::time::timeout(FINISH, stopped).await.expect("told");
    assert!(reason.to_string().contains("shut down"));
}

/// A shutdown that arrives before the accept loop first runs still ends it.
#[tokio::test]
async fn a_node_shut_down_at_once_stops_listening() {
    let shut = node(1).await;
    shut.node.shutdown();
    tokio::time::timeout(FINISH, shut.node.stopped())
        .await
        .expect("told");
}
