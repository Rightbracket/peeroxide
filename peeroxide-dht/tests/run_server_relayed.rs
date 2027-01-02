//! A `run_server` answering requests that reached it through a relay: each
//! answer has to cross the relay back to the client, which a relay does only
//! for a server's reply in `MODE_FROM_SERVER`. A request the server has no
//! answer for, or that the node's router drops, gets no response at all.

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
    decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, encode_handshake_to_bytes,
    encode_holepunch_msg_to_bytes, HandshakeMessage, HolepunchMessage, HolepunchPayload,
    NoisePayload, ERROR_NONE, ERROR_TRY_LATER, FIREWALL_CONSISTENT, FIREWALL_RANDOM,
    FIREWALL_UNKNOWN, MODE_FROM_RELAY, PEER_HANDSHAKE, PEER_HOLEPUNCH,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::rpc::{DhtConfig, DhtError, ResponseData, UserRequestParams};
use peeroxide_dht::secure_payload::SecurePayload;
use peeroxide_dht::socket_pool::SocketPool;
use peeroxide_dht::Router;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A DHT node, with its address and its server events.
type Node = (HyperDhtHandle, Ipv4Peer, mpsc::UnboundedReceiver<ServerEvent>);

/// A DHT node on loopback. A relay is `reachable`, as the nodes a server
/// announces to are.
async fn node(rt: &UdxRuntime, reachable: bool) -> Result<Node, Box<dyn std::error::Error>> {
    let mut dht = DhtConfig::default();
    dht.bootstrap = vec![];
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = !reachable;
    spawn_node(rt, dht).await
}

async fn spawn_node(rt: &UdxRuntime, dht: DhtConfig) -> Result<Node, Box<dyn std::error::Error>> {
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    let (_task, handle, events) = spawn(rt, config).await?;
    let address = Ipv4Peer { host: "127.0.0.1".to_string(), port: handle.dht().local_port().await? };
    Ok((handle, address, events))
}

/// A firewalled node for a `run_server`, and the reachable nodes it knows:
/// as many as its punchers' NAT sampling needs, three that each see a
/// puncher at the same port. Node's server aborts a probe round whose
/// puncher's NAT stays unknown, as it would with no node to ping.
async fn server_node(rt: &UdxRuntime) -> Result<(Node, Vec<HyperDhtHandle>), Box<dyn std::error::Error>> {
    let joining = |bootstrap: &[String], reachable: bool| {
        let mut dht = DhtConfig::default();
        dht.bootstrap = bootstrap.to_vec();
        dht.host = "127.0.0.1".to_string();
        dht.firewalled = !reachable;
        if reachable {
            // It joins other nodes' routing tables at once, as Node's testnet
            // nodes (`ephemeral: false`) do.
            dht.ephemeral = Some(false);
        }
        dht
    };
    let (first, first_address, _) = spawn_node(rt, joining(&[], true)).await?;
    let bootstrap = [format!("{}:{}", first_address.host, first_address.port)];
    let mut known = vec![first];
    for _ in 0..2 {
        let (joined, _, _) = spawn_node(rt, joining(&bootstrap, true)).await?;
        joined.bootstrapped().await?;
        known.push(joined);
    }
    let server = spawn_node(rt, joining(&bootstrap, false)).await?;
    server.0.bootstrapped().await?;
    Ok((server, known))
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

/// A handshake and a holepunch round, each sent by hand to a relay that
/// passes it on to the server, whose answers have to come back through the
/// relay.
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
    let ((server, server_address, server_events), known) = server_node(rt).await?;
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
    for node in known {
        node.destroy().await?;
    }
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

/// How long a request that should go unanswered waits for a response, sent
/// once. On loopback a node answers within milliseconds.
const UNANSWERED_WAIT_MS: u64 = 2000;

/// The response `from` gets to a request sent once to `to`, or `None` when
/// none comes.
async fn response_to(
    from: &HyperDhtHandle,
    to: &Ipv4Peer,
    mut params: UserRequestParams,
) -> Result<Option<ResponseData>, DhtError> {
    params.timeout_ms = Some(UNANSWERED_WAIT_MS);
    params.retries = Some(0);
    match from.dht().request(params, &to.host, to.port).await {
        Ok(response) => Ok(Some(response)),
        Err(DhtError::RequestFailed(reason)) if reason == "timeout" => Ok(None),
        Err(e) => Err(e),
    }
}

/// A client's first handshake message to the server whose key is
/// `server_public_key`, and the state to read the server's answer with.
fn hello_to(server_public_key: [u8; 32]) -> Result<(NoiseWrap, Vec<u8>), Box<dyn std::error::Error>> {
    let client_key_pair = KeyPair::generate();
    let mut noise = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: client_key_pair.public_key, secret_key: client_key_pair.secret_key },
        server_public_key,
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
    Ok((noise, hello))
}

/// A request `run_server` has no answer for, whether it comes straight from
/// a client or from a relay, gets no response at all, as Node's router sends
/// none: a client retries it as a lost packet, and a relay is sent nothing
/// it did not ask for. Here the server cannot read a handshake made for
/// another server's key, and holds no handshake with a round's id.
#[tokio::test]
async fn a_request_the_server_does_not_answer_gets_no_response() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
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

        // A handshake the server can read is answered, so the client hears
        // it, and its reply gives the id of the handshake the server holds.
        let (mut noise, hello) = hello_to(server_key_pair.public_key)?;
        let value = Router::encode_client_handshake(hello, None, None)?;
        let response = client
            .dht()
            .request(request(PEER_HANDSHAKE, target, value), &server_address.host, server_address.port)
            .await?;
        let reply = response.value.ok_or("a handshake the server can read is answered")?;
        let handshake = client
            .router()
            .lock()
            .map_err(|_| "router lock poisoned")?
            .validate_handshake_reply(&reply, &server_address, &response.from)?;
        let id = noise.recv(&handshake.noise)?.holepunch.ok_or("the reply names a holepunch id")?.id;
        let secret = noise.finalize()?.holepunch_secret;

        let (_, unreadable) = hello_to(KeyPair::generate().public_key)?;
        let direct = Router::encode_client_handshake(unreadable.clone(), None, None)?;
        let relayed = encode_handshake_to_bytes(&HandshakeMessage {
            mode: MODE_FROM_RELAY,
            noise: unreadable,
            peer_address: Some(client_address.clone()),
            relay_address: None,
        })?;
        let round = SecurePayload::new(secret).encrypt(&HolepunchPayload {
            error: ERROR_NONE,
            firewall: FIREWALL_CONSISTENT,
            round: 0,
            connected: false,
            punching: false,
            addresses: Some(vec![client_address.clone()]),
            remote_address: None,
            token: Some([7u8; 32]),
            remote_token: None,
        })?;
        let unheld_round = encode_holepunch_msg_to_bytes(&HolepunchMessage {
            mode: MODE_FROM_RELAY,
            id: id + 1,
            payload: round,
            peer_address: Some(client_address),
        })?;

        let (direct, relayed, unheld_round) = tokio::join!(
            response_to(&client, &server_address, request(PEER_HANDSHAKE, target, direct)),
            response_to(&client, &server_address, request(PEER_HANDSHAKE, target, relayed)),
            response_to(&client, &server_address, request(PEER_HOLEPUNCH, target, unheld_round)),
        );
        let direct = direct?;
        assert!(direct.is_none(), "a direct handshake the server cannot read gets no response: {direct:?}");
        let relayed = relayed?;
        assert!(relayed.is_none(), "a relayed handshake the server cannot read gets no response: {relayed:?}");
        let unheld_round = unheld_round?;
        assert!(
            unheld_round.is_none(),
            "a round for a handshake the server does not hold gets no response: {unheld_round:?}"
        );

        server_task.abort();
        let _ = server_task.await;
        client.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}

/// A request the router drops, as one with no value or whose value does not
/// decode, or a relayed round for a server the node does not run, gets no
/// response, as Node's router sends none. A client's handshake for a target
/// the node has no route to is still answered, with the nodes closer to it,
/// as in Node.
#[tokio::test]
async fn a_request_the_router_drops_gets_no_response() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
        let (dht_node, node_address, _node_events) = node(&rt, true).await?;
        let (client, client_address, _client_events) = node(&rt, false).await?;

        let target = hash(&KeyPair::generate().public_key);
        let (_, hello) = hello_to(KeyPair::generate().public_key)?;
        let handshake = Router::encode_client_handshake(hello, None, None)?;
        let round = Router::encode_client_holepunch(1, vec![9u8; 48], Some(client_address.clone()))?;
        let truncated_handshake = handshake[..handshake.len() / 2].to_vec();
        let truncated_round = round[..round.len() / 2].to_vec();
        assert!(decode_handshake_from_bytes(&truncated_handshake).is_err(), "the handshake does not decode");
        assert!(decode_holepunch_msg_from_bytes(&truncated_round).is_err(), "the round does not decode");
        let relayed_round = encode_holepunch_msg_to_bytes(&HolepunchMessage {
            mode: MODE_FROM_RELAY,
            id: 1,
            payload: vec![9u8; 48],
            peer_address: Some(client_address),
        })?;
        let mut valueless_handshake = request(PEER_HANDSHAKE, target, Vec::new());
        valueless_handshake.value = None;
        let mut valueless_round = request(PEER_HOLEPUNCH, target, Vec::new());
        valueless_round.value = None;

        let (
            unrouted,
            truncated_handshake,
            truncated_round,
            relayed_round,
            valueless_handshake,
            valueless_round,
        ) = tokio::join!(
            response_to(&client, &node_address, request(PEER_HANDSHAKE, target, handshake)),
            response_to(&client, &node_address, request(PEER_HANDSHAKE, target, truncated_handshake)),
            response_to(&client, &node_address, request(PEER_HOLEPUNCH, target, truncated_round)),
            response_to(&client, &node_address, request(PEER_HOLEPUNCH, target, relayed_round)),
            response_to(&client, &node_address, valueless_handshake),
            response_to(&client, &node_address, valueless_round),
        );
        let unrouted = unrouted?.ok_or("a handshake with no route is answered")?;
        assert_eq!(unrouted.error, 0, "a handshake with no route is answered without an error");
        assert!(
            unrouted.value.is_none(),
            "a handshake with no route is answered with no value, only closer nodes"
        );
        let truncated_handshake = truncated_handshake?;
        assert!(
            truncated_handshake.is_none(),
            "a handshake that does not decode gets no response: {truncated_handshake:?}"
        );
        let truncated_round = truncated_round?;
        assert!(truncated_round.is_none(), "a round that does not decode gets no response: {truncated_round:?}");
        let relayed_round = relayed_round?;
        assert!(
            relayed_round.is_none(),
            "a relayed round for a server the node does not run gets no response: {relayed_round:?}"
        );
        let valueless_handshake = valueless_handshake?;
        assert!(
            valueless_handshake.is_none(),
            "a handshake with no value gets no response: {valueless_handshake:?}"
        );
        let valueless_round = valueless_round?;
        assert!(valueless_round.is_none(), "a round with no value gets no response: {valueless_round:?}");

        client.destroy().await?;
        dht_node.destroy().await?;
        Ok(())
    })
    .await;
}

/// A direct handshake, a relayed handshake and a relayed round for the
/// server with `server_public_key`, a round naming handshake id 1.
fn server_requests(
    server_public_key: [u8; 32],
    client_address: &Ipv4Peer,
) -> Result<(UserRequestParams, UserRequestParams, UserRequestParams), Box<dyn std::error::Error>> {
    let target = hash(&server_public_key);
    let (_, hello) = hello_to(server_public_key)?;
    let direct = Router::encode_client_handshake(hello.clone(), None, None)?;
    let relayed = encode_handshake_to_bytes(&HandshakeMessage {
        mode: MODE_FROM_RELAY,
        noise: hello,
        peer_address: Some(client_address.clone()),
        relay_address: None,
    })?;
    let round = encode_holepunch_msg_to_bytes(&HolepunchMessage {
        mode: MODE_FROM_RELAY,
        id: 1,
        payload: vec![9u8; 48],
        peer_address: Some(client_address.clone()),
    })?;
    Ok((
        request(PEER_HANDSHAKE, target, direct),
        request(PEER_HANDSHAKE, target, relayed),
        request(PEER_HOLEPUNCH, target, round),
    ))
}

/// A server that drops a request without answering it, as one does when it
/// stops with requests unread, leaves it with no response, as Node's router
/// does when its server fails.
#[tokio::test]
async fn a_request_the_server_drops_unanswered_gets_no_response() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
        let (server, server_address, mut server_events) = node(&rt, false).await?;
        let (client, client_address, _client_events) = node(&rt, false).await?;

        let server_key_pair = KeyPair::generate();
        server.register_server(&hash(&server_key_pair.public_key));
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_task = tokio::spawn({
            let dropped = dropped.clone();
            async move {
                while let Some(event) = server_events.recv().await {
                    drop(event);
                    dropped.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });

        let (direct, relayed, round) = server_requests(server_key_pair.public_key, &client_address)?;
        let (direct, relayed, round) = tokio::join!(
            response_to(&client, &server_address, direct),
            response_to(&client, &server_address, relayed),
            response_to(&client, &server_address, round),
        );
        assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 3, "the server was given each request");
        let direct = direct?;
        assert!(direct.is_none(), "a direct handshake the server drops gets no response: {direct:?}");
        let relayed = relayed?;
        assert!(relayed.is_none(), "a relayed handshake the server drops gets no response: {relayed:?}");
        let round = round?;
        assert!(round.is_none(), "a relayed round the server drops gets no response: {round:?}");

        server_task.abort();
        let _ = server_task.await;
        client.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}

/// Once nothing reads a node's server events, a request for its server is
/// answered as by a node with no server for the target, as Node's router
/// answers once a server is gone: a direct handshake gets closer nodes, and
/// one with no noise, a relayed handshake or round no response. A direct
/// handshake that names a relay, which Node's router would pass on to it,
/// gets no response from this node either.
#[tokio::test]
async fn a_request_for_a_server_no_longer_read_is_answered_as_with_no_server() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
        let (server, server_address, server_events) = node(&rt, false).await?;
        let (client, client_address, _client_events) = node(&rt, false).await?;

        let server_key_pair = KeyPair::generate();
        server.register_server(&hash(&server_key_pair.public_key));
        drop(server_events);

        let target = hash(&server_key_pair.public_key);
        let (direct, relayed, round) = server_requests(server_key_pair.public_key, &client_address)?;
        let no_noise = request(PEER_HANDSHAKE, target, Router::encode_client_handshake(vec![], None, None)?);
        let (_, hello) = hello_to(server_key_pair.public_key)?;
        let names_relay = request(
            PEER_HANDSHAKE,
            target,
            Router::encode_client_handshake(hello, None, Some(client_address.clone()))?,
        );
        let (direct, relayed, round, no_noise, names_relay) = tokio::join!(
            response_to(&client, &server_address, direct),
            response_to(&client, &server_address, relayed),
            response_to(&client, &server_address, round),
            response_to(&client, &server_address, no_noise),
            response_to(&client, &server_address, names_relay),
        );
        let direct = direct?.ok_or("a direct handshake is answered")?;
        assert_eq!(direct.error, 0, "a direct handshake is answered without an error");
        assert!(direct.value.is_none(), "a direct handshake is answered with no value, only closer nodes");
        let relayed = relayed?;
        assert!(relayed.is_none(), "a relayed handshake gets no response: {relayed:?}");
        let round = round?;
        assert!(round.is_none(), "a relayed round gets no response: {round:?}");
        let no_noise = no_noise?;
        assert!(no_noise.is_none(), "a direct handshake with no noise gets no response: {no_noise:?}");
        let names_relay = names_relay?;
        assert!(names_relay.is_none(), "a direct handshake that names a relay gets no response: {names_relay:?}");

        client.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}
