#![deny(clippy::all)]

//! Issues #77 and #78: `announce`, `immutable_put` and `mutable_put` commit as
//! Node's hyperdht and dht-rpc do. Their query ends with no commit round of
//! its own, every write goes out at once, and a put that no node stored is an
//! error.
//!
//! The nodes of the testnet are plain DHT nodes answering user requests as
//! each test scripts.

use std::time::{Duration, Instant};

use libudx::UdxRuntime;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{self, HyperDhtConfig, HyperDhtError, HyperDhtHandle, KeyPair};
use peeroxide_dht::rpc::{self, DhtConfig, DhtHandle, UserRequest, UserRequestParams};

/// How a node of the testnet answers a request.
#[derive(Clone, Copy)]
enum Node {
    /// Answers everything.
    Stores,
    /// Answers requests that carry no token (the closest-node query) and
    /// nothing else, as a node that went down after answering the query.
    DownAfterQuery,
    /// Answers requests that carry a token (the writes) with an error code.
    Refuses,
}

fn local(bootstrap: Vec<String>) -> DhtConfig {
    let mut cfg = DhtConfig::default();
    cfg.host = "127.0.0.1".to_string();
    cfg.bootstrap = bootstrap;
    cfg.ephemeral = Some(false);
    cfg.firewalled = false;
    cfg
}

async fn spawn_node(runtime: &UdxRuntime, bootstrap: Vec<String>, behaviour: Node) -> (DhtHandle, u16) {
    let (_task, handle) = rpc::spawn(runtime, local(bootstrap)).await.expect("spawn");
    handle.bootstrapped().await.expect("bootstrapped");
    let port = handle.local_port().await.expect("port");
    let mut requests = handle.subscribe_requests().await.expect("subscribe");
    tokio::spawn(async move {
        let mut held: Vec<UserRequest> = Vec::new();
        while let Some(mut req) = requests.recv().await {
            match (behaviour, req.token.is_some()) {
                (Node::Stores, _) | (_, false) => req.reply(None),
                (Node::Refuses, true) => req.error(1),
                (Node::DownAfterQuery, true) => held.push(req),
            }
        }
    });
    (handle, port)
}

/// A client bootstrapped from a testnet of one node per entry of `nodes`.
/// Returns it with the nodes, which stay up while the result lives.
async fn testnet(runtime: &UdxRuntime, nodes: &[Node]) -> (HyperDhtHandle, Vec<DhtHandle>) {
    let mut handles = Vec::new();
    let mut first_port = None;
    for behaviour in nodes {
        let bootstrap = first_port.map(|p| vec![format!("127.0.0.1:{p}")]).unwrap_or_default();
        let (handle, port) = spawn_node(runtime, bootstrap, *behaviour).await;
        first_port.get_or_insert(port);
        handles.push(handle);
    }
    let mut cfg = HyperDhtConfig::default();
    cfg.dht = DhtConfig::default();
    cfg.dht.host = "127.0.0.1".to_string();
    cfg.dht.bootstrap = vec![format!("127.0.0.1:{}", first_port.expect("a node"))];
    cfg.dht.firewalled = false;
    let (_task, client, _rx) = hyperdht::spawn(runtime, cfg).await.expect("spawn client");
    client.bootstrapped().await.expect("bootstrapped");
    (client, handles)
}

/// How long the client waits for a request to a node that never answers.
async fn silent_request_time(client: &HyperDhtHandle, silent_port: u16) -> Duration {
    let mut first = UserRequestParams::default();
    first.command = 9;
    first.target = Some([1; 32]);
    let token = client
        .dht()
        .request(first.clone(), "127.0.0.1", silent_port)
        .await
        .expect("the node answers a request with no token")
        .token
        .expect("its answer carries a token");
    let mut params = first;
    params.token = Some(token);
    let started = Instant::now();
    let answer = client.dht().request(params, "127.0.0.1", silent_port).await;
    assert!(answer.is_err(), "a node that is down must not answer");
    started.elapsed()
}

/// Two nodes of the closest set answer the query, then go silent. Each put
/// must take the time one such request takes to give up, once: not twice
/// (a commit round of the query, then the write), and not once for each
/// silent node, as writes one after another would.
#[tokio::test]
async fn a_node_that_goes_silent_delays_a_put_by_one_timeout_at_most() {
    let runtime = UdxRuntime::new().expect("runtime");
    let (client, nodes) = testnet(
        &runtime,
        &[Node::Stores, Node::Stores, Node::DownAfterQuery, Node::DownAfterQuery],
    )
    .await;
    let silent_port = nodes[3].local_port().await.expect("port");
    let one_timeout = silent_request_time(&client, silent_port).await;
    let limit = one_timeout.mul_f64(1.5);

    let started = Instant::now();
    let put = client.immutable_put(b"one node went down").await.expect("put");
    let took = started.elapsed();
    assert_eq!(put.stored, 2, "the two live nodes store it");
    assert!(took < limit, "immutable_put took {took:?}, a timeout is {one_timeout:?}");

    let started = Instant::now();
    let put = client
        .mutable_put(&KeyPair::generate(), b"one node went down", 1)
        .await
        .expect("put");
    let took = started.elapsed();
    assert_eq!(put.stored, 2);
    assert_eq!(put.commit_timeouts, 2, "both silent nodes' writes timed out");
    assert!(took < limit, "mutable_put took {took:?}, a timeout is {one_timeout:?}");

    let started = Instant::now();
    let announced = client
        .announce(hash(b"one node went down"), &KeyPair::generate(), &[])
        .await
        .expect("announce");
    let took = started.elapsed();
    assert_eq!(announced.acknowledged, 2, "only the live nodes acknowledge");
    assert!(took < limit, "announce took {took:?}, a timeout is {one_timeout:?}");

    let _ = client.destroy().await;
}

/// No node takes the value: a put that reports success would lose it.
#[tokio::test]
async fn a_put_that_no_node_stored_fails() {
    let runtime = UdxRuntime::new().expect("runtime");
    let (client, _nodes) = testnet(&runtime, &[Node::Refuses, Node::Refuses, Node::Refuses]).await;

    let put = client.immutable_put(b"nobody takes this").await;
    assert!(
        matches!(put, Err(HyperDhtError::NotStored(_))),
        "immutable_put: {put:?}"
    );
    let put = client.mutable_put(&KeyPair::generate(), b"nobody takes this", 1).await;
    assert!(
        matches!(put, Err(HyperDhtError::NotStored(_))),
        "mutable_put: {put:?}"
    );

    let _ = client.destroy().await;
}

/// One node storing the value is a put that worked, and the count says how
/// many did.
#[tokio::test]
async fn a_put_counts_the_nodes_that_stored_it() {
    let runtime = UdxRuntime::new().expect("runtime");
    let (client, _nodes) = testnet(&runtime, &[Node::Stores, Node::Refuses, Node::Stores]).await;

    let put = client.immutable_put(b"two of three").await.expect("put");
    assert_eq!(put.stored, 2);
    assert_eq!(put.closest_nodes.len(), 3);
    let put = client
        .mutable_put(&KeyPair::generate(), b"two of three", 1)
        .await
        .expect("put");
    assert_eq!(put.stored, 2);

    let _ = client.destroy().await;
}
