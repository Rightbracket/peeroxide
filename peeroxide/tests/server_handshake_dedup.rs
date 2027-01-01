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
//! - `a_punch_*` and `a_server_that_does_not_know_its_nat_*`: how long a staged
//!   holepunch is held, by how the client's punching round turns out.
//! - `a_server_behind_a_random_nat_*` and `a_dial_from_behind_a_random_nat_*`:
//!   each side uses the socket its punch landed on.

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide::{spawn as spawn_swarm, JoinOpts, SwarmConfig, SwarmConnection, SwarmHandle};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::holepuncher::Holepuncher;
use peeroxide_dht::hyperdht::{spawn, ConnectOpts, HyperDhtConfig, KeyPair};
use peeroxide_dht::hyperdht_messages::{
    decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, HolepunchPayload, NoisePayload,
    RelayInfo, UdxInfo, ERROR_ABORTED, ERROR_NONE, ERROR_TRY_LATER, FIREWALL_CONSISTENT, FIREWALL_RANDOM,
    FIREWALL_UNKNOWN, PEER_HANDSHAKE, PEER_HOLEPUNCH,
};
use peeroxide_dht::messages::{
    decode_message, encode_request_to_bytes, encode_response_to_bytes, Command, Ipv4Peer, Message, Request,
    Response,
};
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::{NoiseWrap, NoiseWrapResult};
use peeroxide_dht::peer::peer_id;
use peeroxide_dht::rpc::{DhtConfig, UserRequestParams};
use peeroxide_dht::secret_stream::SecretStream;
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
    bs: peeroxide_dht::hyperdht::HyperDhtHandle,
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
        let mut nodes = Vec::new();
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
            bs,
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
        self.bs.destroy().await?;
        Ok(())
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

/// A relayed handshake the server has answered with a holepunch to begin.
struct Staged {
    id: u64,
    secure: SecurePayload,
    noise: NoiseWrapResult,
    server_udx_id: u32,
    at: std::time::Instant,
}

impl RelayedTestnet {
    /// Handshake as a new client.
    async fn stage(&self, client_udx_id: u32) -> Result<Staged, Box<dyn std::error::Error>> {
        let mut nw = self.noise_initiator();
        let mut payload = client_noise_payload();
        payload.udx.as_mut().ok_or("no udx")?.id = u64::from(client_udx_id);
        let request = Router::encode_client_handshake(nw.send(&payload)?, None, None)?;
        let reply = self
            .request(PEER_HANDSHAKE, request, 0)
            .await?
            .ok_or("handshake reply without a value")?;
        let at = std::time::Instant::now();
        let payload = nw.recv(&decode_handshake_from_bytes(&reply)?.noise)?;
        let holepunch = payload.holepunch.ok_or("no holepunch offered")?;
        let noise = nw.finalize()?;
        Ok(Staged {
            id: holepunch.id,
            secure: SecurePayload::new(noise.holepunch_secret),
            noise,
            server_udx_id: payload.udx.ok_or("no udx")?.id as u32,
            at,
        })
    }

    /// Send a round from a client behind a consistent NAT. With `addresses`
    /// it asks the server to punch towards them; without, it only asks.
    /// `None` if the server does not hold this session.
    async fn round(
        &self,
        staged: &Staged,
        addresses: Option<Vec<Ipv4Peer>>,
    ) -> Result<Option<HolepunchPayload>, Box<dyn std::error::Error>> {
        let round = HolepunchPayload {
            error: ERROR_NONE,
            firewall: FIREWALL_CONSISTENT,
            round: 1,
            connected: false,
            punching: addresses.is_some(),
            addresses,
            remote_address: None,
            token: Some([7; 32]),
            remote_token: None,
        };
        let value = Router::encode_client_holepunch(staged.id, staged.secure.encrypt(&round)?, None)?;
        // A session the server dropped gets no reply.
        let reply = self.request(PEER_HOLEPUNCH, value, 0);
        let Ok(Ok(Some(reply))) = tokio::time::timeout(Duration::from_secs(2), reply).await else {
            return Ok(None);
        };
        Ok(Some(staged.secure.decrypt(&decode_holepunch_msg_from_bytes(&reply)?.payload)?))
    }

    async fn punch_round(
        &self,
        staged: &Staged,
        addresses: Vec<Ipv4Peer>,
    ) -> Result<HolepunchPayload, Box<dyn std::error::Error>> {
        Ok(self.round(staged, Some(addresses)).await?.ok_or("no reply to the round")?)
    }

    /// Whether the server has a place for a new client: one without a place is
    /// offered a holepunch too, but the server does not hold on to it.
    async fn has_free_place(&self, client_udx_id: u32) -> Result<bool, Box<dyn std::error::Error>> {
        let staged = self.stage(client_udx_id).await?;
        Ok(self.round(&staged, None).await?.is_some())
    }

    /// Open the client's stream from `socket` to the server's puncher, and
    /// wait for the connection on the server.
    async fn connect_staged(
        &mut self,
        staged: &Staged,
        client_udx_id: u32,
        socket: &libudx::UdxSocket,
        puncher: std::net::SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let stream = self._rt.create_stream(client_udx_id).await?;
        stream.connect(socket, staged.server_udx_id, puncher).await?;
        let session = SecretStream::from_session(
            true,
            stream.into_async_stream(),
            staged.noise.tx,
            staged.noise.rx,
            staged.noise.handshake_hash,
            staged.noise.remote_public_key,
        );
        let _client = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .map_err(|_| "the server did not take the stream")??;
        tokio::time::timeout(Duration::from_secs(5), self.server_conns.recv())
            .await
            .map_err(|_| "no connection on the server")?
            .ok_or("server connection channel closed")?;
        Ok(())
    }

    async fn client_socket(&self) -> Result<(libudx::UdxSocket, Ipv4Peer), Box<dyn std::error::Error>> {
        let socket = self._rt.create_socket().await?;
        socket.bind("127.0.0.1:0".parse()?).await?;
        let port = socket.local_addr().await?.port();
        Ok((socket, Ipv4Peer { host: "127.0.0.1".into(), port }))
    }
}

/// Where the server's puncher is, from its reply to a round.
fn puncher_addr(reply: &HolepunchPayload) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let addr = reply.addresses.as_ref().and_then(|a| a.first()).ok_or("no address")?;
    Ok(format!("127.0.0.1:{}", addr.port).parse()?)
}

#[tokio::test]
async fn a_punch_can_land_more_than_10s_after_the_handshake() {
    with_timeout("late landing test", run_late_landing()).await;
}

/// The 10 s a client has to begin punching no longer count once it has: a
/// stream that arrives after them, while the punch runs, is taken.
async fn run_late_landing() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    let staged = net.stage(7001).await?;
    let (socket, addr) = net.client_socket().await?;
    let reply = net.punch_round(&staged, vec![addr]).await?;
    assert!(reply.punching);

    tokio::time::sleep(Duration::from_millis(10_500).saturating_sub(staged.at.elapsed())).await;
    net.connect_staged(&staged, 7001, &socket, puncher_addr(&reply)?).await?;

    net.destroy().await
}

#[tokio::test]
async fn a_punch_that_runs_out_frees_its_place() {
    with_timeout("punch runs out test", run_punch_runs_out()).await;
}

/// The only place (`max_peers = 1`) is held while the punch runs, about 11 s,
/// and free as soon as it has ended without landing.
async fn run_punch_runs_out() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(1).await?;
    let staged = net.stage(1).await?;
    let nobody = Ipv4Peer { host: "127.0.0.1".into(), port: 9 };
    assert!(net.punch_round(&staged, vec![nobody]).await?.punching);
    let begun = std::time::Instant::now();
    assert!(!net.has_free_place(2).await?, "the place is free while the punch runs");

    // At the punch's own end and not before, so that no landing is lost.
    wait_for("the place to be freed", async || net.has_free_place(3).await.ok()?.then_some(())).await?;
    assert!(begun.elapsed() > Duration::from_secs(9), "freed after {:?}", begun.elapsed());

    net.destroy().await
}

#[tokio::test]
async fn a_punch_that_cannot_start_is_aborted_and_frees_its_place() {
    with_timeout("punch cannot start test", run_cannot_start()).await;
}

/// A round that names no address leaves nothing to punch towards. As Node's
/// server, ours says so and frees the place.
async fn run_cannot_start() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(1).await?;
    let staged = net.stage(1).await?;
    let reply = net.punch_round(&staged, vec![]).await?;
    assert_eq!(reply.error, ERROR_ABORTED);
    assert!(!reply.punching);
    assert!(net.has_free_place(2).await?, "the place is still held");

    net.destroy().await
}

#[tokio::test]
async fn a_server_that_does_not_know_its_nat_still_takes_the_client() {
    with_timeout("unknown NAT test", run_unknown_nat()).await;
}

/// With too few DHT nodes left to classify the NAT of a new puncher, the
/// server cannot tell how to punch, but the client may still reach it.
async fn run_unknown_nat() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    // All but the relay the client uses, which may be the bootstrap node.
    let relay_port = net.relays[0].relay_address.port;
    for node in net.nodes.iter().chain([&net.bs]) {
        if node.local_port().await? != relay_port {
            node.destroy().await?;
        }
    }
    let staged = net.stage(7002).await?;
    let (socket, addr) = net.client_socket().await?;
    let reply = net.punch_round(&staged, vec![addr]).await?;
    assert_eq!(reply.error, ERROR_NONE);

    // The server stays ready, though it has no punch running.
    tokio::time::sleep(Duration::from_secs(3)).await;
    net.connect_staged(&staged, 7002, &socket, puncher_addr(&reply)?).await?;

    net.server.destroy().await?;
    net.client.destroy().await?;
    Ok(())
}

/// DHT nodes that stand in for a random NAT: each answers every request with a
/// port of its own making, so that whoever asks finds that its port changes
/// with the destination. The pings they get come from the sockets that sample
/// a NAT, a puncher's primary one among them.
struct RandomNat {
    nodes: Vec<std::sync::Arc<tokio::net::UdpSocket>>,
    pinged_from: std::sync::Arc<std::sync::Mutex<Vec<u16>>>,
}

impl RandomNat {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let pinged_from = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut nodes = Vec::new();
        for reported in 2000..2012 {
            let node = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
            let id = peer_id("127.0.0.1", node.local_addr()?.port());
            let (socket, pinged_from) = (node.clone(), pinged_from.clone());
            tokio::spawn(async move {
                let mut buf = [0; 2048];
                while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                    let Ok(Message::Request(request)) = decode_message(&buf[..len]) else {
                        continue;
                    };
                    pinged_from.lock().unwrap().push(from.port());
                    let response = Response {
                        tid: request.tid,
                        to: Ipv4Peer { host: "127.0.0.1".into(), port: reported },
                        id: Some(id),
                        token: None,
                        closer_nodes: vec![],
                        error: 0,
                        value: None,
                    };
                    let response = encode_response_to_bytes(&response).expect("encode");
                    let _ = socket.send_to(&response, from).await;
                }
            });
            nodes.push(node);
        }
        Ok(Self { nodes, pinged_from })
    }

    /// Get into the routing table of the DHT node at `port`, by asking it.
    async fn surround(&self, port: u16) -> Result<(), Box<dyn std::error::Error>> {
        for node in &self.nodes {
            let ping = Request {
                tid: 1,
                to: Ipv4Peer { host: "127.0.0.1".into(), port },
                id: Some(peer_id("127.0.0.1", node.local_addr()?.port())),
                token: None,
                internal: true,
                command: Command::Ping as u64,
                target: None,
                value: None,
            };
            node.send_to(&encode_request_to_bytes(&ping)?, ("127.0.0.1", port)).await?;
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_server_behind_a_random_nat_takes_the_client_on_a_birthday_socket() {
    with_timeout("random NAT server test", run_random_nat_server()).await;
}

/// The client reaches one of the server's birthday sockets, not its primary
/// one, and the connection is made there.
async fn run_random_nat_server() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    let nat = RandomNat::start().await?;
    let (socket, addr) = net.client_socket().await?;

    // The server samples a few nodes of its table, and the testnet's own,
    // which report its real port, can be among them: then ask again.
    let server_port = net.server.dht().local_port().await?;
    let staged = wait_for("the server to find its NAT random", async || {
        nat.surround(server_port).await.ok()?;
        let staged = net.stage(7003).await.ok()?;
        let reply = net.round(&staged, None).await.ok()??;
        // The address of a puncher behind a random NAT has no port.
        (puncher_addr(&reply).ok()?.port() == 0).then_some(staged)
    })
    .await?;

    let mut probes = socket.recv_start()?;
    assert!(net.punch_round(&staged, vec![addr]).await?.punching);
    let mut heard = Vec::new();
    while heard.len() < 3 {
        let from = probes.recv().await.ok_or("no probes")?.addr;
        if !heard.contains(&from) {
            heard.push(from);
        }
    }
    net.connect_staged(&staged, 7003, &socket, heard[2]).await?;

    net.destroy().await
}

#[tokio::test]
async fn a_dial_from_behind_a_random_nat_uses_the_socket_its_punch_landed_on() {
    with_timeout("random NAT dial test", run_random_nat_dial()).await;
}

/// The server answers the first birthday socket it hears from, and the
/// dialer's connection has to come from that one, not from the primary socket,
/// which is the one it sampled its NAT with.
async fn run_random_nat_dial() -> Result<(), Box<dyn std::error::Error>> {
    let mut net = RelayedTestnet::start(64).await?;
    let nat = RandomNat::start().await?;
    let mut bootstrap = Vec::new();
    for node in &nat.nodes {
        bootstrap.push(format!("127.0.0.1:{}", node.local_addr()?.port()));
    }
    let (_, dialer, _) = spawn(&net._rt, local_dht(bootstrap, true)).await?;
    dialer.bootstrapped().await?;

    let mut opts = ConnectOpts::default();
    opts.local_connection = false; // both are on this host: punch all the same
    let relay = net.relays[0].relay_address.clone();
    let conn = dialer
        .connect_with_options(&KeyPair::generate(), net.server_pk, &[relay], &net._rt, opts)
        .await?;
    let _server_conn = tokio::time::timeout(Duration::from_secs(5), net.server_conns.recv())
        .await?
        .ok_or("server connection channel closed")?;
    let port = conn.socket.local_addr().await?.port();
    let sampled_with = nat.pinged_from.lock().unwrap().clone();
    assert!(!sampled_with.contains(&port), "the connection is on the puncher's primary socket");

    dialer.destroy().await?;
    net.destroy().await
}
