//! A `run_server` answering requests that reached it through a relay: each
//! answer has to cross the relay back to the client, which a relay does only
//! for a server's reply in `MODE_FROM_SERVER`.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::holepuncher::Holepuncher;
use peeroxide_dht::hyperdht::{
    run_server, spawn, HyperDhtConfig, HyperDhtHandle, KeyPair, ServerConfig, ServerEvent,
};
use peeroxide_dht::hyperdht_messages::{
    HolepunchPayload, NoisePayload, ERROR_NONE, ERROR_TRY_LATER, FIREWALL_CONSISTENT,
    FIREWALL_RANDOM, FIREWALL_UNKNOWN, PEER_HANDSHAKE, PEER_HOLEPUNCH,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::rpc::{DhtConfig, UserRequestParams};
use peeroxide_dht::secure_payload::SecurePayload;
use peeroxide_dht::socket_pool::SocketPool;
use peeroxide_dht::Router;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A DHT node on loopback, with its address and its server events. A relay
/// is `reachable`, as the nodes a server announces to are.
async fn node(
    rt: &UdxRuntime,
    reachable: bool,
) -> Result<(HyperDhtHandle, Ipv4Peer, mpsc::UnboundedReceiver<ServerEvent>), Box<dyn std::error::Error>>
{
    let mut dht = DhtConfig::default();
    dht.bootstrap = vec![];
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = !reachable;
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    let (_task, handle, events) = spawn(rt, config).await?;
    let address = Ipv4Peer { host: "127.0.0.1".to_string(), port: handle.dht().local_port().await? };
    Ok((handle, address, events))
}

fn request(command: u64, target: [u8; 32], value: Vec<u8>) -> UserRequestParams {
    let mut params = UserRequestParams::default();
    params.command = command;
    params.target = Some(target);
    params.value = Some(value);
    params
}

/// A Node.js `hyperdht` node on loopback, the implementation most relays on
/// the network run, stopped when dropped.
struct NodeRelay(std::process::Child);

impl NodeRelay {
    async fn start() -> Result<(Self, Ipv4Peer), Box<dyn std::error::Error>> {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/node/dht-node.js");
        let mut child = Command::new("node")
            .arg(script)
            .arg("0")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("the relay's output")?;
        let relay = NodeRelay(child);
        // The script names its port on its first line once it is ready.
        let ready = tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line).map(|_| line)
        })
        .await??;
        let ready: serde_json::Value = serde_json::from_str(&ready)?;
        let port = ready["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or("the relay names its port")?;
        Ok((relay, Ipv4Peer { host: "127.0.0.1".to_string(), port }))
    }
}

impl Drop for NodeRelay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn within_30_s(test: impl std::future::Future<Output = TestResult>) {
    match tokio::time::timeout(Duration::from_secs(30), test).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{e}"),
        Err(_) => panic!("timed out after 30 s"),
    }
}

/// A client reaches a server through a relay as Node's `hyperdht` client
/// does: its handshake and its holepunch rounds go to the relay, and the
/// server's answers come back through it.
#[tokio::test]
async fn a_relayed_handshake_and_round_reach_the_client() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
        let (relay, relay_address, _relay_events) = node(&rt, true).await?;
        relayed_handshake_and_round(&rt, &relay_address).await?;
        relay.destroy().await?;
        Ok(())
    })
    .await;
}

/// Node's router passes a server's answers on only in `MODE_FROM_SERVER`, as
/// peeroxide's does.
#[tokio::test]
async fn a_node_relay_passes_the_answers_on() {
    within_30_s(async {
        let (_relay, relay_address) = NodeRelay::start().await?;
        relayed_handshake_and_round(&UdxRuntime::new()?, &relay_address).await
    })
    .await;
}

/// A handshake and a probe round with a `run_server`, each sent to the relay
/// at `relay_address`.
async fn relayed_handshake_and_round(rt: &UdxRuntime, relay_address: &Ipv4Peer) -> TestResult {
    let (server, server_address, server_events) = node(rt, false).await?;
    let (client, client_address, _client_events) = node(rt, false).await?;

    let server_key_pair = KeyPair::generate();
    let target = hash(&server_key_pair.public_key);
    server.register_server(&target);
    let server_task = tokio::spawn(run_server(
        server_events,
        ServerConfig::new(server_key_pair.clone(), FIREWALL_UNKNOWN),
        UdxRuntime::new()?,
        server.dht().clone(),
    ));

    // The relay holds no announcement of the server, so the handshake names
    // the node to pass it to, as a client names a server's relay address.
    let client_key_pair = KeyPair::generate();
    let mut noise = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: client_key_pair.public_key, secret_key: client_key_pair.secret_key },
        server_key_pair.public_key,
    );
    let hello = noise.send(&NoisePayload {
        version: 1,
        error: ERROR_NONE,
        firewall: FIREWALL_CONSISTENT,
        holepunch: None,
        addresses4: vec![],
        addresses6: vec![],
        udx: None,
        secret_stream: None,
        relay_through: None,
        relay_addresses: None,
    })?;
    let value = Router::encode_client_handshake(hello, None, Some(server_address.clone()))?;
    let response = client
        .dht()
        .request(request(PEER_HANDSHAKE, target, value), &relay_address.host, relay_address.port)
        .await
        .map_err(|e| format!("handshake through the relay: {e}"))?;
    let reply = response.value.ok_or("the relay passes the server's handshake answer on")?;
    let handshake = client
        .router()
        .lock()
        .map_err(|_| "router lock poisoned")?
        .validate_handshake_reply(&reply, relay_address, &response.from)?;
    let id = noise.recv(&handshake.noise)?.holepunch.ok_or("the reply names a holepunch id")?.id;
    let finished = noise.finalize()?;
    assert_eq!(finished.remote_public_key, server_key_pair.public_key, "the answer is the server's");

    let payload = SecurePayload::new(finished.holepunch_secret);
    let token = [6u8; 32];
    let round = payload.encrypt(&HolepunchPayload {
        error: ERROR_NONE,
        firewall: FIREWALL_CONSISTENT,
        round: 0,
        connected: false,
        punching: false,
        addresses: Some(vec![client_address]),
        remote_address: None,
        token: Some(token),
        remote_token: None,
    })?;
    // The round goes to the server address the relay named in its answer,
    // as a client sends it.
    let value = Router::encode_client_holepunch(id, round, Some(handshake.server_address))?;
    let response = client
        .dht()
        .request(request(PEER_HOLEPUNCH, target, value), &relay_address.host, relay_address.port)
        .await
        .map_err(|e| format!("holepunch round through the relay: {e}"))?;
    let reply = response.value.ok_or("the relay passes the server's holepunch answer on")?;
    let reply = client
        .router()
        .lock()
        .map_err(|_| "router lock poisoned")?
        .validate_holepunch_reply(&reply, relay_address, &response.from, relay_address)?;
    let reply = payload.decrypt(&reply.payload)?;
    assert_eq!(reply.remote_token, Some(token), "the answer is to this round");
    assert_eq!(reply.error, ERROR_NONE);

    server_task.abort();
    let _ = server_task.await;
    client.destroy().await?;
    server.destroy().await?;
    Ok(())
}

#[tokio::test]
async fn a_refused_relayed_round_reaches_the_client_as_try_later() {
    within_30_s(refused_relayed_round()).await;
}

async fn refused_relayed_round() -> TestResult {
    let rt = UdxRuntime::new()?;
    let (relay, relay_address, _relay_events) = node(&rt, true).await?;
    let (server, server_address, server_events) = node(&rt, false).await?;
    let (client, client_address, _client_events) = node(&rt, false).await?;

    let server_key_pair = KeyPair::generate();
    let target = hash(&server_key_pair.public_key);
    server.register_server(&target);
    let server_task = tokio::spawn(run_server(
        server_events,
        ServerConfig::new(server_key_pair.clone(), FIREWALL_UNKNOWN),
        UdxRuntime::new()?,
        server.dht().clone(),
    ));

    // The handshake goes straight to the server; only the round under test
    // goes through the relay.
    let client_key_pair = KeyPair::generate();
    let mut noise = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: client_key_pair.public_key, secret_key: client_key_pair.secret_key },
        server_key_pair.public_key,
    );
    let hello = noise.send(&NoisePayload {
        version: 1,
        error: ERROR_NONE,
        firewall: FIREWALL_RANDOM,
        holepunch: None,
        addresses4: vec![],
        addresses6: vec![],
        udx: None,
        secret_stream: None,
        relay_through: None,
        relay_addresses: None,
    })?;
    let value = Router::encode_client_handshake(hello, None, Some(server_address.clone()))?;
    let response = client
        .dht()
        .request(request(PEER_HANDSHAKE, target, value), &server_address.host, server_address.port)
        .await?;
    let reply = response.value.ok_or("the server answers the handshake")?;
    let handshake = client
        .router()
        .lock()
        .map_err(|_| "router lock poisoned")?
        .validate_handshake_reply(&reply, &server_address, &response.from)?;
    let id = noise.recv(&handshake.noise)?.holepunch.ok_or("the reply names a holepunch id")?.id;
    let secret = noise.finalize()?.holepunch_secret;

    // Another punch holds the server node's one randomized-punch slot.
    let pool = SocketPool::new("127.0.0.1".to_string());
    let (events, _events) = mpsc::unbounded_channel();
    let mut other_punch = Holepuncher::new(&pool, &rt, true, true, FIREWALL_RANDOM, events).await?;
    other_punch.limit_random_punches(server.dht());
    assert!(other_punch.reserve_random_punch(), "an idle node admits a punch");

    let payload = SecurePayload::new(secret);
    let token = [5u8; 32];
    let round = payload.encrypt(&HolepunchPayload {
        error: ERROR_NONE,
        firewall: FIREWALL_RANDOM,
        round: 0,
        connected: false,
        punching: true,
        addresses: Some(vec![client_address]),
        remote_address: None,
        token: Some(token),
        remote_token: None,
    })?;
    let value = Router::encode_client_holepunch(id, round, Some(server_address.clone()))?;
    let response = client
        .dht()
        .request(request(PEER_HOLEPUNCH, target, value), &relay_address.host, relay_address.port)
        .await?;
    let reply = response.value.ok_or("the relay passes the server's answer on")?;
    let reply = client
        .router()
        .lock()
        .map_err(|_| "router lock poisoned")?
        .validate_holepunch_reply(&reply, &relay_address, &response.from, &relay_address)?;
    let reply = payload.decrypt(&reply.payload)?;
    assert_eq!(reply.remote_token, Some(token), "the answer is to this round");
    assert_eq!(reply.error, ERROR_TRY_LATER);
    assert!(!reply.punching, "the server does not punch");

    drop(other_punch);
    server_task.abort();
    let _ = server_task.await;
    client.destroy().await?;
    server.destroy().await?;
    relay.destroy().await?;
    Ok(())
}
