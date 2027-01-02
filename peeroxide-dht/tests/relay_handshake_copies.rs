//! The blind-relay service answers a copy of a handshake it answered with the
//! reply the first got, as Node's HyperDHT server does, and sets up no
//! connection for the copy. A Node client sends one handshake through two DHT
//! nodes at once, and a client sends it again when no answer comes.

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{spawn, HyperDhtConfig, HyperDhtHandle, KeyPair, ServerEvent};
use peeroxide_dht::hyperdht_messages::{
    NoisePayload, UdxInfo, ERROR_NONE, FIREWALL_UNKNOWN, PEER_HANDSHAKE,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::relay_service::{run_relay_server, RelayServiceConfig};
use peeroxide_dht::rpc::{DhtConfig, DhtError, UserRequestParams};
use peeroxide_dht::Router;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A DHT node on loopback, with its address and its server events.
async fn node(
    rt: &UdxRuntime,
) -> Result<(HyperDhtHandle, Ipv4Peer, mpsc::UnboundedReceiver<ServerEvent>), Box<dyn std::error::Error>>
{
    let mut dht = DhtConfig::default();
    dht.bootstrap = vec![];
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = false;
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    let (_task, handle, events) = spawn(rt, config).await?;
    let address = Ipv4Peer { host: "127.0.0.1".to_string(), port: handle.dht().local_port().await? };
    Ok((handle, address, events))
}

/// A relay service taking at most `max_sessions` connections, on its own node.
struct Relay {
    node: HyperDhtHandle,
    address: Ipv4Peer,
    public_key: [u8; 32],
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    async fn start(rt: &UdxRuntime, max_sessions: usize) -> Result<Self, Box<dyn std::error::Error>> {
        let (node, address, events) = node(rt).await?;
        let key_pair = KeyPair::generate();
        let public_key = key_pair.public_key;
        let mut config = RelayServiceConfig::default();
        config.relay.max_sessions = max_sessions;
        let (_, task) = run_relay_server(rt.handle(), node.clone(), key_pair, events, config);
        Ok(Self { node, address, public_key, task })
    }

    async fn stop(self) -> TestResult {
        self.task.abort();
        let _ = self.task.await;
        self.node.destroy().await?;
        Ok(())
    }
}

/// A client's first handshake message to the relay whose key is
/// `relay_public_key`, offering a UDX stream so that the relay sets up a
/// connection for it, and the state to read the relay's answer with.
fn hello_to(relay_public_key: [u8; 32]) -> Result<(NoiseWrap, Vec<u8>), Box<dyn std::error::Error>> {
    let client_key_pair = KeyPair::generate();
    let mut noise = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: client_key_pair.public_key, secret_key: client_key_pair.secret_key },
        relay_public_key,
    );
    let hello = noise.send(&NoisePayload {
        version: 1,
        error: ERROR_NONE,
        firewall: FIREWALL_UNKNOWN,
        holepunch: None,
        addresses4: vec![],
        addresses6: vec![],
        udx: Some(UdxInfo { version: 1, reusable_socket: false, id: 1, seq: 0 }),
        secret_stream: None,
        relay_through: None,
        relay_addresses: None,
    })?;
    Ok((noise, hello))
}

/// The Noise reply in the answer `client` gets to `value`, a handshake for the
/// relay whose key is `relay_public_key`, sent once to `to`, or `None` when no
/// answer comes in 2 s. On loopback the relay answers within milliseconds.
async fn noise_reply(
    client: &HyperDhtHandle,
    to: &Ipv4Peer,
    relay_public_key: [u8; 32],
    value: Vec<u8>,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let mut params = UserRequestParams::default();
    params.command = PEER_HANDSHAKE;
    params.target = Some(hash(&relay_public_key));
    params.value = Some(value);
    params.timeout_ms = Some(2000);
    params.retries = Some(0);
    let response = match client.dht().request(params, &to.host, to.port).await {
        Ok(response) => response,
        Err(DhtError::RequestFailed(reason)) if reason == "timeout" => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let value = response.value.ok_or("an answer with no value")?;
    // As a client reads it, so the envelope is the one the client accepts.
    let handshake = client
        .router()
        .lock()
        .map_err(|_| "router lock poisoned")?
        .validate_handshake_reply(&value, to, &response.from)?;
    Ok(Some(handshake.noise))
}

async fn within_30_s(test: impl std::future::Future<Output = TestResult>) {
    match tokio::time::timeout(Duration::from_secs(30), test).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{e}"),
        Err(_) => panic!("timed out after 30 s"),
    }
}

/// A client that sends its handshake again gets the reply the first got, and
/// the copy takes none of the relay's `max_sessions` places, even when the
/// relay has none left.
#[tokio::test]
async fn a_copy_of_a_handshake_gets_the_first_reply_and_takes_no_place() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
        let relay = Relay::start(&rt, 2).await?;
        let (client, _, _client_events) = node(&rt).await?;
        let key = relay.public_key;

        let (mut noise, hello) = hello_to(key)?;
        let value = Router::encode_client_handshake(hello, None, None)?;
        let first = noise_reply(&client, &relay.address, key, value.clone())
            .await?
            .ok_or("the relay answers the handshake")?;
        noise.recv(&first)?;

        let copy = noise_reply(&client, &relay.address, key, value.clone())
            .await?
            .ok_or("the relay answers the copy")?;
        assert_eq!(copy, first, "the copy gets the first reply");

        // The copy took no place, so a second handshake takes the last one.
        let (_, second) = hello_to(key)?;
        let second = Router::encode_client_handshake(second, None, None)?;
        assert!(
            noise_reply(&client, &relay.address, key, second).await?.is_some(),
            "the relay answers a second handshake"
        );

        let copy = noise_reply(&client, &relay.address, key, value)
            .await?
            .ok_or("the relay answers a copy with no place left")?;
        assert_eq!(copy, first, "a copy with no place left gets the first reply");

        // Both places are still held, by the first handshake and the second.
        let (_, third) = hello_to(key)?;
        let third = Router::encode_client_handshake(third, None, None)?;
        assert_eq!(
            noise_reply(&client, &relay.address, key, third).await?,
            None,
            "the relay has no place for a third handshake"
        );

        client.destroy().await?;
        relay.stop().await
    })
    .await;
}

/// A handshake sent through two DHT nodes at once, as a Node client sends
/// one, and straight to the relay: each copy's answer comes back the way it
/// went, with the same reply.
#[tokio::test]
async fn copies_through_two_dht_nodes_and_straight_get_one_reply() {
    within_30_s(async {
        let rt = UdxRuntime::new()?;
        let relay = Relay::start(&rt, RelayServiceConfig::default().relay.max_sessions).await?;
        let (first_node, first_address, _first_events) = node(&rt).await?;
        let (second_node, second_address, _second_events) = node(&rt).await?;
        let (client, _, _client_events) = node(&rt).await?;
        let key = relay.public_key;

        // The nodes hold no announcement of the relay, so the handshake names
        // the relay to pass it to, as a client names a server's relay address.
        let (mut noise, hello) = hello_to(key)?;
        let relayed = Router::encode_client_handshake(hello.clone(), None, Some(relay.address.clone()))?;
        let (through_first, through_second) = tokio::join!(
            noise_reply(&client, &first_address, key, relayed.clone()),
            noise_reply(&client, &second_address, key, relayed),
        );
        let through_first = through_first?.ok_or("the first node passes the relay's answer on")?;
        let through_second = through_second?.ok_or("the second node passes the relay's answer on")?;
        assert_eq!(through_second, through_first, "both copies get one reply");
        noise.recv(&through_first)?;

        let straight = Router::encode_client_handshake(hello, None, None)?;
        let straight = noise_reply(&client, &relay.address, key, straight)
            .await?
            .ok_or("the relay answers the copy sent to it")?;
        assert_eq!(straight, through_first, "the copy sent to the relay gets the same reply");

        client.destroy().await?;
        first_node.destroy().await?;
        second_node.destroy().await?;
        relay.stop().await
    })
    .await;
}
