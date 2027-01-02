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
//! - `swarm_server_answers_try_later_while_the_nodes_slot_is_taken`: a
//!   punching round is told to try later while the node's one randomized
//!   punch slot is taken, and admitted once it is free.
//! - `a_begun_punch_keeps_its_session_past_the_handshake_timeout` and
//!   `a_punch_that_never_begins_ends_at_the_handshake_timeout`: a staged
//!   session ends with its punch once the punch has begun, and at the
//!   handshake's 10 s deadline otherwise, its puncher answering the
//!   client's probe datagrams until then.

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide::{spawn as spawn_swarm, JoinOpts, SwarmConfig, SwarmConnection, SwarmHandle};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::holepuncher::Holepuncher;
use peeroxide_dht::hyperdht::{spawn, HyperDhtConfig, KeyPair};
use peeroxide_dht::hyperdht_messages::{
    decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, HolepunchPayload, NoisePayload,
    RelayInfo, UdxInfo, ERROR_NONE, ERROR_TRY_LATER, FIREWALL_CONSISTENT, FIREWALL_RANDOM, FIREWALL_UNKNOWN,
    PEER_HANDSHAKE, PEER_HOLEPUNCH,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::rpc::{DhtConfig, DhtError, UserRequestParams};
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
        let Some(reply) = self.holepunch_request(value).await? else {
            return Ok(None);
        };
        let reply = decode_holepunch_msg_from_bytes(&reply)?;
        assert_eq!(reply.id, id);
        Ok(Some(secure.decrypt(&reply.payload)?))
    }

    /// Send a PEER_HOLEPUNCH through the first relay and return the
    /// server's reply, or `None` when it answers nothing, as it does for a
    /// session it does not hold: the request then times out, or comes back
    /// without a value. Any other failure is an error.
    async fn holepunch_request(
        &self,
        value: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        match self.request(PEER_HOLEPUNCH, value, 0).await {
            Ok(reply) => Ok(reply),
            Err(e) if matches!(
                e.downcast_ref::<DhtError>(),
                Some(DhtError::RequestFailed(why)) if why == "timeout"
            ) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Send a PEER_HOLEPUNCH `punching=true` round from a client behind a
    /// random-class NAT, the kind of punch a node may run one of at a time.
    async fn probe_random_punch(
        &self,
        id: u64,
        secure: &SecurePayload,
    ) -> Result<Option<HolepunchPayload>, Box<dyn std::error::Error>> {
        self.punch_round(id, secure, FIREWALL_RANDOM, vec![discard_port()]).await
    }

    /// Send a PEER_HOLEPUNCH `punching=true` round from a client behind a
    /// NAT of class `firewall`, punching from `addresses`, and return the
    /// decrypted reply, or `None` if the server did not answer.
    async fn punch_round(
        &self,
        id: u64,
        secure: &SecurePayload,
        firewall: u64,
        addresses: Vec<Ipv4Peer>,
    ) -> Result<Option<HolepunchPayload>, Box<dyn std::error::Error>> {
        let round = HolepunchPayload {
            error: ERROR_NONE,
            firewall,
            round: 1,
            connected: false,
            punching: true,
            addresses: Some(addresses),
            remote_address: None,
            token: Some([7; 32]),
            remote_token: None,
        };
        let value = Router::encode_client_holepunch(id, secure.encrypt(&round)?, None)?;
        let Some(reply) = self.holepunch_request(value).await? else {
            return Ok(None);
        };
        let reply = decode_holepunch_msg_from_bytes(&reply)?;
        Ok(Some(secure.decrypt(&reply.payload)?))
    }

    /// Complete a relayed handshake, which stages a passive holepunch on the
    /// server, and return that session's id and its holepunch payload key.
    async fn stage_holepunch(&self) -> Result<(u64, SecurePayload), Box<dyn std::error::Error>> {
        let mut nw = self.noise_initiator();
        let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;
        let reply = self
            .request(PEER_HANDSHAKE, request, 0)
            .await?
            .ok_or("handshake reply without a value")?;
        let payload = nw.recv(&decode_handshake_from_bytes(&reply)?.noise)?;
        let holepunch = payload.holepunch.ok_or("the server should offer a holepunch")?;
        Ok((holepunch.id, SecurePayload::new(nw.finalize()?.holepunch_secret)))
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

/// A local address that nothing answers, for a client to punch from.
fn discard_port() -> Ipv4Peer {
    Ipv4Peer { host: "127.0.0.1".to_string(), port: 9 }
}

/// Send a client's holepunch probe, one zero byte, to the server's puncher
/// at the port a holepunch reply advertised, and return whether the puncher
/// sent it back, as a passive puncher answers each probe of the client's.
async fn puncher_answers(advertised: &[Ipv4Peer]) -> Result<bool, Box<dyn std::error::Error>> {
    let port = advertised.first().ok_or("the reply advertises no punch address")?.port;
    let puncher: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    // Connected, so every platform reports a closed port as a receive error,
    // as Windows does even for an unconnected socket; both mean no answer.
    client.connect(puncher).await?;
    client.send(&[0]).await?;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(1), client.recv(&mut buf)).await {
        Ok(Ok(len)) => Ok(buf[..len] == [0]),
        Ok(Err(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(false)
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Ok(false),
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

/// The server's deadline for a staged holepunch whose punch has not begun,
/// as Node's server (`HANDSHAKE_INITIAL_TIMEOUT` in `lib/server.js`).
const HANDSHAKE_INITIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// A punch the server has begun keeps its session past the handshake's
/// deadline until the punch ends, as Node's server clears that timer once
/// both sides punch (issue #80). The server's probes to a client behind a
/// consistent NAT run for about 11 s (a 1 s wait, then 10 rounds 1 s apart).
#[tokio::test]
async fn a_begun_punch_keeps_its_session_past_the_handshake_timeout() {
    with_timeout("begun punch session test", run_begun_punch()).await;
}

async fn run_begun_punch() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(64).await?;
    let (id, secure) = net.stage_holepunch().await?;
    let staged = tokio::time::Instant::now();

    // The client's punch socket, which notes when each of the server's
    // probes reaches it. Its host is the one the relay saw, so the server
    // probes it on each of its 10 rounds, the last one more than 10 s after
    // it took the handshake.
    let client_punch = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let client_port = client_punch.local_addr()?.port();
    let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
    let noting = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        while let Ok((len, _)) = client_punch.recv_from(&mut buf).await {
            // A holepunch probe is at most one byte.
            if len <= 1 && probe_tx.send(tokio::time::Instant::now()).is_err() {
                break;
            }
        }
    });

    let client_addresses = vec![Ipv4Peer { host: "127.0.0.1".to_string(), port: client_port }];
    let round = net
        .punch_round(id, &secure, FIREWALL_CONSISTENT, client_addresses)
        .await?
        .ok_or("no reply to the punching round")?;
    assert_eq!(round.error, ERROR_NONE);
    assert!(round.punching, "the server punches back");
    let advertised = round.addresses.unwrap_or_default();

    tokio::time::sleep_until(staged + HANDSHAKE_INITIAL_TIMEOUT + Duration::from_secs(2)).await;
    assert!(
        net.probe_holepunch(id, &secure).await?.is_some(),
        "the session ended at the handshake's deadline while its punch was running"
    );

    // The punch ends about 11 s after it began; the session a few seconds
    // later. The puncher is asked first: asking for a session that is gone
    // waits out the request's time-out, about 4 s.
    tokio::time::sleep_until(staged + Duration::from_secs(20)).await;
    assert!(
        !puncher_answers(&advertised).await?,
        "the server's puncher went on answering probes after its punch ended"
    );
    assert!(
        net.probe_holepunch(id, &secure).await?.is_none(),
        "the session outlived its punch"
    );

    noting.abort();
    let mut last_probe = None;
    while let Ok(at) = probe_rx.try_recv() {
        last_probe = Some(at);
    }
    let last_probe = last_probe.ok_or("no probe of the server's punch reached the client")?;
    assert!(
        last_probe > staged + HANDSHAKE_INITIAL_TIMEOUT,
        "the server's punch stopped probing by the handshake's deadline"
    );

    net.destroy().await
}

/// A punching round that gives the server nothing to punch to begins no
/// punch, so the session still ends at the handshake's deadline, and until
/// then its puncher answers the client's probes, as on a server whose punch
/// has not begun.
#[tokio::test]
async fn a_punch_that_never_begins_ends_at_the_handshake_timeout() {
    with_timeout("unbegun punch session test", run_unbegun_punch()).await;
}

async fn run_unbegun_punch() -> Result<(), Box<dyn std::error::Error>> {
    let net = RelayedTestnet::start(64).await?;
    let (id, secure) = net.stage_holepunch().await?;
    let staged = tokio::time::Instant::now();

    let round = net
        .punch_round(id, &secure, FIREWALL_CONSISTENT, vec![])
        .await?
        .ok_or("no reply to the punching round")?;
    assert_eq!(round.error, ERROR_NONE);
    let advertised = round.addresses.unwrap_or_default();

    tokio::time::sleep_until(staged + HANDSHAKE_INITIAL_TIMEOUT - Duration::from_secs(2)).await;
    assert!(
        net.probe_holepunch(id, &secure).await?.is_some(),
        "the session ended before the handshake's deadline"
    );
    assert!(
        puncher_answers(&advertised).await?,
        "the puncher stopped answering probes before the handshake's deadline"
    );

    // The puncher first, as in the test above, so that it is asked 2 s past
    // the deadline, not after the session request's time-out.
    tokio::time::sleep_until(staged + HANDSHAKE_INITIAL_TIMEOUT + Duration::from_secs(2)).await;
    assert!(
        !puncher_answers(&advertised).await?,
        "the puncher went on answering probes past the handshake's deadline"
    );
    assert!(
        net.probe_holepunch(id, &secure).await?.is_none(),
        "a session whose punch never began outlived the handshake's deadline"
    );

    net.destroy().await
}
