//! A swarm server answers every copy of a PEER_HANDSHAKE with the same reply.
//!
//! Node hyperdht clients send one Noise handshake message through up to two
//! relays in parallel and act on the first reply that arrives (`lib/connect.js`),
//! so a server must answer each copy identically, as Node's
//! `Server._onpeerhandshake` does.
//!
//! - `duplicate_peer_handshake_gets_the_same_reply`: a Rust client sends the
//!   same message straight to the server twice and checks that both replies
//!   are byte-identical and usable.
//! - `duplicate_through_two_relays_keeps_the_staged_holepunch`: the same
//!   message reaches a firewalled server through two of its relays, so the
//!   first copy stages a passive holepunch. The second copy must not replace
//!   that session: a PEER_HOLEPUNCH for the first reply's id must still be
//!   answered.
//! - `handshake_at_max_peers_is_not_cached_or_staged`: a server with no free
//!   connection slot neither caches its replies nor stages a holepunch.
//! - `handshake_from_connected_peer_releases_its_staged_holepunch`: a new
//!   relayed handshake from an already-connected peer is staged (the server
//!   only learns the peer's key from Noise), then released and not cached.
//! - `rust_client_connects_directly_to_firewalled_server`: a Rust client sends
//!   its handshake straight to a firewalled swarm server (no relay). The
//!   server now dials such a client, as Node does; this guards that Rust to
//!   Rust direct connections still work with that dial (data flows both ways).
//! - `swarm_server_aborts_a_probe_when_its_punchers_nat_stays_unknown`: a
//!   server whose staged puncher could not sample its NAT answers a relayed
//!   probe round as Node's server aborts it, and then answers no more.

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide::{spawn as spawn_swarm, JoinOpts, SwarmConfig, SwarmConnection, SwarmHandle};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::holepuncher::Holepuncher;
use peeroxide_dht::hyperdht::{spawn, HyperDhtConfig, KeyPair};
use peeroxide_dht::hyperdht_messages::{
    decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, HolepunchPayload, NoisePayload,
    RelayInfo, UdxInfo, ERROR_ABORTED, ERROR_NONE, ERROR_TRY_LATER, FIREWALL_CONSISTENT, FIREWALL_RANDOM, FIREWALL_UNKNOWN,
    PEER_HANDSHAKE, PEER_HOLEPUNCH,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::rpc::{DhtConfig, UserRequestParams};
use peeroxide_dht::secure_payload::SecurePayload;
use peeroxide_dht::socket_pool::SocketPool;
use peeroxide_dht::Router;

fn local_dht(bootstrap: Vec<String>, firewalled: bool) -> HyperDhtConfig {
    let mut dht = DhtConfig::default();
    dht.bootstrap = bootstrap;
    dht.port = 0;
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = firewalled;
    if !firewalled {
        // A reachable node joins the routing table at once, as the Node
        // testnet nodes (`ephemeral: false`) do.
        dht.ephemeral = Some(false);
    }
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    config
}

#[tokio::test]
async fn duplicate_peer_handshake_gets_the_same_reply() {
    let _ = tracing_subscriber::fmt::try_init();

    let result = tokio::time::timeout(Duration::from_secs(30), run()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("duplicate handshake test failed: {e}"),
        Err(_) => panic!("duplicate handshake test timed out after 30s"),
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let rt = UdxRuntime::new()?;

    let (_bs_join, bs, _bs_rx) = spawn(&rt, local_dht(vec![], true)).await?;
    let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];

    // The server: a swarm announcing a topic.
    let mut config = SwarmConfig::default();
    config.dht = local_dht(bootstrap.clone(), true);
    let (_task, server, _conn_rx) = spawn_swarm(config).await?;
    server
        .join([0x5a; 32], {
            let mut opts = JoinOpts::default();
            opts.client = false;
            opts
        })
        .await?;
    let server_pk = server.key_pair().public_key;
    let server_addr = Ipv4Peer {
        host: "127.0.0.1".to_string(),
        port: server.dht().local_port().await?,
    };

    // The client: one Noise message, sent twice.
    let (_cli_join, client, _cli_rx) = spawn(&rt, local_dht(bootstrap, true)).await?;
    client.bootstrapped().await?;

    let client_kp = KeyPair::generate();
    let mut nw = NoiseWrap::new_initiator(
        NoiseKeypair {
            public_key: client_kp.public_key,
            secret_key: client_kp.secret_key,
        },
        server_pk,
    );
    let noise = nw.send(&client_noise_payload())?;
    let request = Router::encode_client_handshake(noise, None, Some(server_addr.clone()))?;

    let mut replies = Vec::new();
    for _ in 0..2 {
        let mut params = UserRequestParams::default();
        params.command = PEER_HANDSHAKE;
        params.target = Some(hash(&server_pk));
        params.value = Some(request.clone());
        let resp = client
            .dht()
            .request(params, &server_addr.host, server_addr.port)
            .await?;
        assert_eq!(resp.error, 0, "server returned error code {}", resp.error);
        replies.push(resp.value.ok_or("handshake reply without a value")?);
    }

    let first = decode_handshake_from_bytes(&replies[0])?;
    let second = decode_handshake_from_bytes(&replies[1])?;
    assert_eq!(
        first.noise, second.noise,
        "both copies of one handshake must get the same Noise reply"
    );

    // And that reply completes the client's handshake with the server's key.
    let payload = nw.recv(&first.noise)?;
    assert_eq!(payload.error, 0);
    assert_eq!(nw.finalize()?.remote_public_key, server_pk);

    server.destroy().await?;
    client.destroy().await?;
    bs.destroy().await?;
    Ok(())
}

fn client_noise_payload() -> NoisePayload {
    NoisePayload {
        version: 1,
        error: 0,
        firewall: FIREWALL_UNKNOWN,
        holepunch: None,
        addresses4: vec![],
        addresses6: vec![],
        udx: Some(UdxInfo {
            version: 1,
            reusable_socket: false,
            id: 1,
            seq: 0,
        }),
        secret_stream: None,
        relay_through: None,
        relay_addresses: None,
    }
}

async fn wait_for<T>(
    what: &str,
    mut probe: impl AsyncFnMut() -> Option<T>,
) -> Result<T, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(v) = probe().await {
            return Ok(v);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn relays_of(server: &SwarmHandle) -> Option<Vec<RelayInfo>> {
    let relays = server.dht().current_relays();
    (relays.len() >= 2).then_some(relays)
}

/// A firewalled swarm server on a small local testnet, ready to be reached
/// through two of its announce relays.
struct RelayedTestnet {
    _rt: UdxRuntime,
    /// The reachable nodes, the bootstrap node first.
    nodes: Vec<peeroxide_dht::hyperdht::HyperDhtHandle>,
    server: SwarmHandle,
    server_conns: tokio::sync::mpsc::Receiver<SwarmConnection>,
    client: peeroxide_dht::hyperdht::HyperDhtHandle,
    relays: Vec<RelayInfo>,
    server_pk: [u8; 32],
}

impl RelayedTestnet {
    async fn start(max_peers: usize) -> Result<Self, Box<dyn std::error::Error>> {
        let rt = UdxRuntime::new()?;

        // Reachable DHT nodes: they store the server's announce, so they
        // relay handshakes to it, and they give the firewalled server the
        // NAT samples it needs to classify itself.
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = vec![bs];
        for _ in 0..3 {
            let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
        }

        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone(), true);
        config.max_peers = max_peers;
        let (_, server, server_conns) = spawn_swarm(config).await?;
        server
            .join([0x5b; 32], {
                let mut opts = JoinOpts::default();
                opts.client = false;
                opts
            })
            .await?;
        server.flush().await?;
        let server_pk = server.key_pair().public_key;

        wait_for("the server to classify itself as firewalled", async || {
            let state = server.dht().firewalled().await.ok()?;
            (state == FIREWALL_CONSISTENT || state == FIREWALL_RANDOM).then_some(())
        })
        .await?;
        let relays = wait_for("two announce relays", async || relays_of(&server).await).await?;

        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;

        Ok(Self {
            _rt: rt,
            nodes,
            server,
            server_conns,
            client,
            relays,
            server_pk,
        })
    }

    fn noise_initiator(&self) -> NoiseWrap {
        self.noise_initiator_as(&KeyPair::generate())
    }

    fn noise_initiator_as(&self, client_kp: &KeyPair) -> NoiseWrap {
        NoiseWrap::new_initiator(
            NoiseKeypair {
                public_key: client_kp.public_key,
                secret_key: client_kp.secret_key,
            },
            self.server_pk,
        )
    }

    async fn request(
        &self,
        command: u64,
        value: Vec<u8>,
        relay: usize,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        let mut params = UserRequestParams::default();
        params.command = command;
        params.target = Some(hash(&self.server_pk));
        params.value = Some(value);
        let addr: &Ipv4Peer = &self.relays[relay].relay_address;
        let resp = self.client.dht().request(params, &addr.host, addr.port).await?;
        assert_eq!(resp.error, 0, "relay {addr:?} returned error code {}", resp.error);
        Ok(resp.value)
    }

    /// Send one handshake through each of two relays, the second after the
    /// first has been answered (and, if accepted, its holepunch staged).
    async fn handshake_twice(
        &self,
        request: &[u8],
    ) -> Result<[Vec<u8>; 2], Box<dyn std::error::Error>> {
        let mut replies = Vec::new();
        for relay in 0..2 {
            let value = self
                .request(PEER_HANDSHAKE, request.to_vec(), relay)
                .await?
                .ok_or("handshake reply without a value")?;
            replies.push(decode_handshake_from_bytes(&value)?.noise);
        }
        Ok([replies.remove(0), replies.remove(0)])
    }

    /// Send one PEER_HOLEPUNCH probe for session `id` and return the
    /// decrypted reply, or `None` if the server did not answer.
    async fn probe_holepunch(
        &self,
        id: u64,
        secure: &SecurePayload,
    ) -> Result<Option<HolepunchPayload>, Box<dyn std::error::Error>> {
        let probe = HolepunchPayload {
            error: ERROR_NONE,
            firewall: FIREWALL_UNKNOWN,
            round: 0,
            connected: false,
            punching: false,
            addresses: Some(vec![]),
            remote_address: None,
            token: Some([7; 32]),
            remote_token: None,
        };
        let value = Router::encode_client_holepunch(id, secure.encrypt(&probe)?, None)?;
        let reply = match self.request(PEER_HOLEPUNCH, value, 0).await {
            Ok(Some(v)) => v,
            Ok(None) | Err(_) => return Ok(None),
        };
        let reply = decode_holepunch_msg_from_bytes(&reply)?;
        assert_eq!(reply.id, id);
        Ok(Some(secure.decrypt(&reply.payload)?))
    }

    /// Send a PEER_HOLEPUNCH `punching=true` round from a client behind a
    /// random-class NAT, the kind of punch a node may run one of at a time.
    async fn probe_random_punch(
        &self,
        id: u64,
        secure: &SecurePayload,
    ) -> Result<Option<HolepunchPayload>, Box<dyn std::error::Error>> {
        let round = HolepunchPayload {
            error: ERROR_NONE,
            firewall: FIREWALL_RANDOM,
            round: 1,
            connected: false,
            punching: true,
            addresses: Some(vec![Ipv4Peer { host: "127.0.0.1".to_string(), port: 9 }]),
            remote_address: None,
            token: Some([7; 32]),
            remote_token: None,
        };
        let value = Router::encode_client_holepunch(id, secure.encrypt(&round)?, None)?;
        let reply = match self.request(PEER_HOLEPUNCH, value, 0).await {
            Ok(Some(v)) => v,
            Ok(None) | Err(_) => return Ok(None),
        };
        let reply = decode_holepunch_msg_from_bytes(&reply)?;
        Ok(Some(secure.decrypt(&reply.payload)?))
    }

    async fn destroy(self) -> Result<(), Box<dyn std::error::Error>> {
        self.server.destroy().await?;
        self.client.destroy().await?;
        for node in self.nodes {
            node.destroy().await?;
        }
        Ok(())
    }

    /// Stop every reachable node but the server's relay `relay`, and
    /// return how many are left.
    async fn stop_all_but_relay(&mut self, relay: usize) -> Result<usize, Box<dyn std::error::Error>> {
        let kept = self.relays[relay].relay_address.port;
        let mut left = Vec::new();
        for node in std::mem::take(&mut self.nodes) {
            if node.local_port().await? == kept {
                left.push(node);
            } else {
                node.destroy().await?;
            }
        }
        self.nodes = left;
        Ok(self.nodes.len())
    }
}

async fn with_timeout(name: &str, fut: impl std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>) {
    let _ = tracing_subscriber::fmt::try_init();
    match tokio::time::timeout(Duration::from_secs(60), fut).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{name} failed: {e}"),
        Err(_) => panic!("{name} timed out after 60s"),
    }
}

#[tokio::test]
async fn duplicate_through_two_relays_keeps_the_staged_holepunch() {
    with_timeout("relayed duplicate handshake test", run_relayed()).await;
}

async fn run_relayed() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(64).await?;
    let mut nw = net.noise_initiator();
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;

    let replies = net.handshake_twice(&request).await?;
    assert_eq!(
        replies[0], replies[1],
        "both relayed copies of one handshake must get the same Noise reply"
    );

    let payload = nw.recv(&replies[0])?;
    assert_eq!(payload.error, 0);
    let holepunch = payload
        .holepunch
        .ok_or("a firewalled server should offer a holepunch to a firewalled client")?;
    assert!(!holepunch.relays.is_empty());
    let noise = nw.finalize()?;

    // The session staged for the first copy must still exist.
    let secure = SecurePayload::new(noise.holepunch_secret);
    let reply = net
        .probe_holepunch(holepunch.id, &secure)
        .await?
        .ok_or("no holepunch reply: the first handshake's session was replaced")?;
    assert_eq!(reply.error, ERROR_NONE);
    assert_eq!(reply.remote_token, Some([7; 32]));

    net.destroy().await
}

#[tokio::test]
async fn handshake_at_max_peers_is_not_cached_or_staged() {
    with_timeout("max_peers handshake test", run_at_max_peers()).await;
}

/// A server with no free connection slot (`max_peers = 0`) rejects every
/// handshake. It must not cache the replies, and must not stage a passive
/// holepunch for them at all.
async fn run_at_max_peers() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(0).await?;
    let mut nw = net.noise_initiator();
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;

    let replies = net.handshake_twice(&request).await?;
    assert_ne!(
        replies[0], replies[1],
        "a rejected handshake's reply must not be cached: each copy gets a fresh responder"
    );
    let payload = nw.recv(&replies[0])?;
    assert!(
        payload.holepunch.is_none(),
        "a server with no free slot should not stage a holepunch"
    );

    net.destroy().await
}

#[tokio::test]
async fn handshake_from_connected_peer_releases_its_staged_holepunch() {
    with_timeout("already-connected handshake test", run_already_connected()).await;
}

/// A peer that is already connected sends a new relayed handshake. The server
/// can only tell after staging a holepunch (the peer's key comes out of the
/// Noise handshake), so it must release that session and not cache the reply.
async fn run_already_connected() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    let peer = KeyPair::generate();

    // Connect the peer first, straight to the server.
    let server_addr: std::net::SocketAddr =
        format!("127.0.0.1:{}", net.server.dht().local_port().await?).parse()?;
    let _conn = net
        .client
        .connect_to(&peer, net.server_pk, server_addr, &net._rt)
        .await?;
    let _server_conn = tokio::time::timeout(Duration::from_secs(10), net.server_conns.recv())
        .await
        .map_err(|_| "timed out waiting for the first connection")?
        .ok_or("server connection channel closed")?;

    let mut nw = net.noise_initiator_as(&peer);
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;
    let replies = net.handshake_twice(&request).await?;
    assert_ne!(
        replies[0], replies[1],
        "a rejected handshake's reply must not be cached: each copy gets a fresh responder"
    );

    // Each copy staged, then released, its own session; nothing replaced it.
    let payload = nw.recv(&replies[1])?;
    let holepunch = payload
        .holepunch
        .ok_or("the server only learns the peer is connected after staging")?;
    let noise = nw.finalize()?;
    let secure = SecurePayload::new(noise.holepunch_secret);
    assert!(
        net.probe_holepunch(holepunch.id, &secure).await?.is_none(),
        "a rejected handshake must not keep a staged holepunch session"
    );

    net.destroy().await
}

#[tokio::test]
async fn rust_client_connects_directly_to_firewalled_server() {
    with_timeout("direct Rust client test", run_direct_rust_client()).await;
}

async fn run_direct_rust_client() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    let server_addr: std::net::SocketAddr =
        format!("127.0.0.1:{}", net.server.dht().local_port().await?).parse()?;

    let mut client_conn = net
        .client
        .connect_to(&KeyPair::generate(), net.server_pk, server_addr, &net._rt)
        .await?;
    let mut server_conn = tokio::time::timeout(Duration::from_secs(10), net.server_conns.recv())
        .await
        .map_err(|_| "timed out waiting for the server's connection")?
        .ok_or("server connection channel closed")?;
    assert!(!server_conn.is_initiator);

    client_conn.stream.write(b"ping").await?;
    let got = tokio::time::timeout(Duration::from_secs(10), server_conn.peer.stream.read())
        .await
        .map_err(|_| "timed out reading on the server")??
        .ok_or("server stream closed")?;
    assert_eq!(got, b"ping");

    server_conn.peer.stream.write(b"pong").await?;
    let got = tokio::time::timeout(Duration::from_secs(10), client_conn.stream.read())
        .await
        .map_err(|_| "timed out reading on the client")??
        .ok_or("client stream closed")?;
    assert_eq!(got, b"pong");

    net.destroy().await
}

/// A swarm server shares its node's one randomized-punch slot: while another
/// punch holds it, a relayed punching round is answered `ERROR_TRY_LATER`
/// through the relay, and once it is free the round is admitted.
#[tokio::test]
async fn swarm_server_answers_try_later_while_the_nodes_slot_is_taken() {
    with_timeout("swarm try-later test", run_busy_slot()).await;
}

async fn run_busy_slot() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(64).await?;
    let mut nw = net.noise_initiator();
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;
    let reply = net
        .request(PEER_HANDSHAKE, request, 0)
        .await?
        .ok_or("handshake reply without a value")?;
    let payload = nw.recv(&decode_handshake_from_bytes(&reply)?.noise)?;
    let holepunch = payload.holepunch.ok_or("the server should offer a holepunch")?;
    let secure = SecurePayload::new(nw.finalize()?.holepunch_secret);

    // Another punch on the server's node, standing in for one of its other
    // servers or its own dials.
    let pool = SocketPool::new("127.0.0.1".to_string());
    let (event_tx, _event_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut other_punch = Holepuncher::new(&pool, &net._rt, true, true, FIREWALL_RANDOM, event_tx).await?;
    other_punch.limit_random_punches(net.server.dht().dht());
    assert!(other_punch.reserve_random_punch(), "an idle node admits a punch");

    let busy = net
        .probe_random_punch(holepunch.id, &secure)
        .await?
        .ok_or("no reply: a relay dropped the try-later answer")?;
    assert_eq!(busy.error, ERROR_TRY_LATER);
    assert!(!busy.punching);

    // That punch never began, so the node waits nothing once it is dropped.
    drop(other_punch);
    let admitted = net
        .probe_random_punch(holepunch.id, &secure)
        .await?
        .ok_or("no reply after the slot was freed")?;
    assert_eq!(admitted.error, ERROR_NONE);
    assert!(admitted.punching);

    net.destroy().await
}

/// Node's server aborts a probe round whose puncher's NAT is still unknown
/// once sampling is over (`_onpeerholepunch` in `server.js`), whatever the
/// class of the DHT node it runs on: it answers `ERROR_ABORTED` with no
/// firewall, address or token, and drops the holepunch, so the next round
/// gets no answer.
#[tokio::test]
async fn swarm_server_aborts_a_probe_when_its_punchers_nat_stays_unknown() {
    with_timeout("swarm probe abort test", run_unknown_puncher_nat()).await;
}

async fn run_unknown_puncher_nat() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    // The server's node has classified its NAT from all four nodes. With
    // only the relay the client goes through left, a new handshake's puncher
    // gets one sample, fewer than a classification needs.
    assert_eq!(net.stop_all_but_relay(0).await?, 1, "the relay is left");
    let mut nw = net.noise_initiator();
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;
    let reply = net
        .request(PEER_HANDSHAKE, request, 0)
        .await?
        .ok_or("handshake reply without a value")?;
    let payload = nw.recv(&decode_handshake_from_bytes(&reply)?.noise)?;
    let holepunch = payload.holepunch.ok_or("the server should offer a holepunch")?;
    let secure = SecurePayload::new(nw.finalize()?.holepunch_secret);

    let aborted = net
        .probe_holepunch(holepunch.id, &secure)
        .await?
        .ok_or("no reply: the probe was not answered")?;
    assert_eq!(aborted.error, ERROR_ABORTED);
    assert_eq!(aborted.firewall, FIREWALL_UNKNOWN);
    assert!(!aborted.punching, "the server does not punch");
    assert_eq!(aborted.addresses, None, "no address to punch at");
    assert_eq!(aborted.token, None);
    assert_eq!(aborted.remote_token, None);
    assert!(
        net.probe_holepunch(holepunch.id, &secure).await?.is_none(),
        "the holepunch has been dropped"
    );

    net.destroy().await
}
