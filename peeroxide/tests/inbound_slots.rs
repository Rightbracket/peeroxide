//! A firewalled swarm server keeps room for a new client however many
//! handshakes came before it.
//!
//! A handshake takes one of the server's `max_peers` slots before its peer
//! has connected. When a handshake finds none free, the server closes the
//! inbound attempt made longest ago whose peer has not connected, a staged
//! puncher before a connection being set up, and never a punch that is
//! running. No one host runs more than 4 punches at once.

use std::time::{Duration, Instant};

use libudx::UdxRuntime;
use peeroxide::{spawn as spawn_swarm, JoinOpts, SwarmConfig, SwarmConnection, SwarmHandle};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{spawn, HyperDhtConfig, KeyPair};
use peeroxide_dht::hyperdht_messages::{
    ERROR_TRY_LATER, FIREWALL_OPEN,
    decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, HolepunchPayload, NoisePayload,
    RelayInfo, UdxInfo, ERROR_NONE, FIREWALL_CONSISTENT, FIREWALL_RANDOM, FIREWALL_UNKNOWN,
    PEER_HANDSHAKE, PEER_HOLEPUNCH,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::relay_service::{run_relay_server, RelayServiceConfig};
use peeroxide_dht::rpc::{DhtConfig, UserRequestParams};
use peeroxide_dht::secure_payload::SecurePayload;
use peeroxide_dht::Router;

type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn local_dht(bootstrap: Vec<String>, firewalled: bool) -> HyperDhtConfig {
    let mut dht = DhtConfig::default();
    dht.bootstrap = bootstrap;
    dht.port = 0;
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = firewalled;
    if !firewalled {
        dht.ephemeral = Some(false);
    }
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    config
}

fn client_noise_payload() -> NoisePayload {
    NoisePayload {
        version: 1,
        error: 0,
        firewall: FIREWALL_UNKNOWN,
        holepunch: None,
        addresses4: vec![],
        addresses6: vec![],
        udx: Some(UdxInfo { version: 1, reusable_socket: false, id: 1, seq: 0 }),
        secret_stream: None,
        relay_through: None,
        relay_addresses: None,
    }
}

async fn wait_for<T>(what: &str, mut probe: impl AsyncFnMut() -> Option<T>) -> R<T> {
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

struct Net {
    rt: UdxRuntime,
    bs: peeroxide_dht::hyperdht::HyperDhtHandle,
    nodes: Vec<peeroxide_dht::hyperdht::HyperDhtHandle>,
    server: SwarmHandle,
    _server_conns: tokio::sync::mpsc::Receiver<SwarmConnection>,
    client: peeroxide_dht::hyperdht::HyperDhtHandle,
    relays: Vec<RelayInfo>,
    server_pk: [u8; 32],
}

/// What one handshake got back.
struct Hs {
    hp_id: Option<u64>,
    secure: SecurePayload,
}

impl Net {
    async fn start(max_peers: usize, extra_nodes: usize) -> R<Self> {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = Vec::new();
        for _ in 0..(3 + extra_nodes) {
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
        wait_for("firewalled", async || {
            let state = server.dht().firewalled().await.ok()?;
            (state == FIREWALL_CONSISTENT || state == FIREWALL_RANDOM).then_some(())
        })
        .await?;
        let relays = wait_for("two relays", async || relays_of(&server).await).await?;
        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;
        Ok(Self { rt, bs, nodes, server, _server_conns: server_conns, client, relays, server_pk })
    }

    async fn request(&self, command: u64, value: Vec<u8>, relay: usize) -> R<Option<Vec<u8>>> {
        request_via(&self.client, self.server_pk, &self.relays[relay].relay_address, command, value).await
    }

    async fn handshake(&self, relay: usize) -> R<Hs> {
        handshake_via(&self.client, self.server_pk, &self.relays[relay].relay_address).await
    }

    async fn round(&self, id: u64, secure: &SecurePayload, relay: usize, punching: bool) -> R<Option<HolepunchPayload>> {
        // A client that asks for a punch names an address to punch to.
        let addresses = if punching { vec![Ipv4Peer { host: "127.0.0.1".into(), port: 9 }] } else { vec![] };
        let firewall = if punching { FIREWALL_CONSISTENT } else { FIREWALL_UNKNOWN };
        self.round_with(id, secure, relay, punching, addresses, firewall).await
    }

    async fn round_with(
        &self,
        id: u64,
        secure: &SecurePayload,
        relay: usize,
        punching: bool,
        addresses: Vec<Ipv4Peer>,
        firewall: u64,
    ) -> R<Option<HolepunchPayload>> {
        let probe = HolepunchPayload {
            error: ERROR_NONE,
            firewall,
            round: 0,
            connected: false,
            punching,
            addresses: Some(addresses),
            remote_address: None,
            token: Some([7; 32]),
            remote_token: None,
        };
        let value = Router::encode_client_holepunch(id, secure.encrypt(&probe)?, None)?;
        let reply = match self.request(PEER_HOLEPUNCH, value, relay).await {
            Ok(Some(v)) => v,
            Ok(None) | Err(_) => return Ok(None),
        };
        let reply = decode_holepunch_msg_from_bytes(&reply)?;
        Ok(Some(secure.decrypt(&reply.payload)?))
    }

    async fn probe(&self, id: u64, secure: &SecurePayload, relay: usize) -> R<Option<HolepunchPayload>> {
        self.round(id, secure, relay, false).await
    }

    async fn destroy(self) -> R<()> {
        self.server.destroy().await?;
        self.client.destroy().await?;
        for node in self.nodes {
            let _ = node.destroy().await;
        }
        self.bs.destroy().await?;
        drop(self.rt);
        Ok(())
    }
}

async fn request_via(
    client: &peeroxide_dht::hyperdht::HyperDhtHandle,
    server_pk: [u8; 32],
    addr: &Ipv4Peer,
    command: u64,
    value: Vec<u8>,
) -> R<Option<Vec<u8>>> {
    let mut params = UserRequestParams::default();
    params.command = command;
    params.target = Some(hash(&server_pk));
    params.value = Some(value);
    let resp = client.dht().request(params, &addr.host, addr.port).await?;
    if resp.error != 0 {
        return Err(format!("relay error {}", resp.error).into());
    }
    Ok(resp.value)
}

async fn handshake_via(
    client: &peeroxide_dht::hyperdht::HyperDhtHandle,
    server_pk: [u8; 32],
    addr: &Ipv4Peer,
) -> R<Hs> {
    let kp = KeyPair::generate();
    let mut nw = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
        server_pk,
    );
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;
    let value = request_via(client, server_pk, addr, PEER_HANDSHAKE, request)
        .await?
        .ok_or("no handshake reply")?;
    let payload = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
    let secure = SecurePayload::new(nw.finalize()?.holepunch_secret);
    Ok(Hs { hp_id: payload.holepunch.map(|h| h.id), secure })
}

async fn with_timeout(name: &str, secs: u64, fut: impl std::future::Future<Output = R<()>>) {
    let _ = dial_log();
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{name} failed: {e}"),
        Err(_) => panic!("{name} timed out"),
    }
}

/// A handshake that claims an open firewall, so that the server dials the
/// address it came from and holds a slot for the stream's setup.
async fn open_claim(net: &Net, relay: usize) -> R<()> {
    let kp = KeyPair::generate();
    let mut nw = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
        net.server_pk,
    );
    let mut payload = client_noise_payload();
    payload.firewall = FIREWALL_OPEN;
    let request = Router::encode_client_handshake(nw.send(&payload)?, None, None)?;
    let value = net.request(PEER_HANDSHAKE, request, relay).await?.ok_or("no reply")?;
    nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
    Ok(())
}

/// What a handshake offered with `payload` under `kp` got back: the
/// holepunch id, the secret its rounds are encrypted with, and the id of the
/// stream the server made for it.
struct Offer {
    hp_id: Option<u64>,
    secure: SecurePayload,
    server_stream_id: u32,
}

async fn offer(net: &Net, kp: &KeyPair, payload: NoisePayload, relay: usize) -> R<Offer> {
    let mut nw = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
        net.server_pk,
    );
    let request = Router::encode_client_handshake(nw.send(&payload)?, None, None)?;
    let value = net.request(PEER_HANDSHAKE, request, relay).await?.ok_or("no reply")?;
    let reply = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
    let secure = SecurePayload::new(nw.finalize()?.holepunch_secret);
    Ok(Offer {
        hp_id: reply.holepunch.map(|h| h.id),
        secure,
        server_stream_id: u32::try_from(reply.udx.ok_or("no udx info")?.id)?,
    })
}

/// A client that claims an open firewall and has a UDX stream of its own
/// listening at the address it claims, as a real one would: the server
/// dials it, and sets up the connection. Returns that stream, which the
/// server destroys if it closes the setup.
async fn listening_open_claim(net: &Net, relay: usize) -> R<libudx::UdxStream> {
    let socket = net.client.server_socket().await?.ok_or("client has no socket")?;
    let server_addr = std::net::SocketAddr::from(([127, 0, 0, 1], net.server.dht().local_port().await?));
    let stream_id = peeroxide_dht::hyperdht::alloc_stream_id();
    let stream = net.rt.create_stream(stream_id).await?;
    let mut payload = client_noise_payload();
    payload.firewall = FIREWALL_OPEN;
    payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: u64::from(stream_id), seq: 0 });
    let offered = offer(net, &KeyPair::generate(), payload, relay).await?;
    stream.connect(&socket, offered.server_stream_id, server_addr).await?;
    Ok(stream)
}

/// A client that handshakes with a fresh key and offers its punch: the
/// server's answer to its round, and the handshake to round again with.
async fn punching_client(net: &Net) -> R<(u64, SecurePayload, Option<HolepunchPayload>)> {
    let h = net.handshake(0).await?;
    let id = h.hp_id.ok_or("no holepunch offered")?;
    let answer = net.round(id, &h.secure, 0, true).await?;
    Ok((id, h.secure, answer))
}

/// Connections the server is setting up count against `max_peers`, and the
/// staged punchers and running punches that came after them too. A client
/// that arrives when every slot is held is admitted, as the attempt made
/// longest ago whose peer has not connected gives way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn staged_handshakes_do_not_keep_a_new_client_out() {
    with_timeout("staged flood", 60, async {
        let max_peers = 8;
        let net = Net::start(max_peers, 0).await?;
        let mut flood = Vec::new();
        for i in 0..max_peers {
            let h = net.handshake(i % 2).await?;
            flood.push((h.hp_id.ok_or("flood: no holepunch offered")?, h.secure));
        }

        let victim = net.handshake(0).await?;
        let vid = victim.hp_id.ok_or("new client: no holepunch offered")?;
        let started = Instant::now();
        let answered = net.probe(vid, &victim.secure, 0).await?;
        assert!(
            answered.is_some() && started.elapsed() < Duration::from_secs(5),
            "the new client's round is answered at once, not when a slot times out"
        );

        let (oldest_id, oldest_secure) = &flood[0];
        assert!(net.probe(*oldest_id, oldest_secure, 0).await?.is_none(), "the oldest is closed");
        let (newest_id, newest_secure) = &flood[max_peers - 1];
        assert!(net.probe(*newest_id, newest_secure, 0).await?.is_some(), "the newest is kept");
        net.destroy().await
    })
    .await;
}

/// Handshakes that claim an open firewall make the server dial them and set
/// up a connection, which holds a slot until it is set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_being_set_up_do_not_keep_a_new_client_out() {
    with_timeout("open claims", 60, async {
        let max_peers = 8;
        let net = Net::start(max_peers, 0).await?;
        for i in 0..max_peers {
            open_claim(&net, i % 2).await?;
        }

        let victim = net.handshake(0).await?;
        let vid = victim.hp_id.ok_or("new client: no holepunch offered")?;
        let started = Instant::now();
        let answered = net.probe(vid, &victim.secure, 0).await?;
        assert!(
            answered.is_some() && started.elapsed() < Duration::from_secs(5),
            "the new client's round is answered at once, not when a setup gives up"
        );
        net.destroy().await
    })
    .await;
}

/// Of the connections being set up, the one accepted longest ago is closed
/// first, and its client is told: its stream is destroyed, not left to wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_oldest_connection_being_set_up_is_closed_and_destroyed_for_its_client() {
    with_timeout("oldest setup", 60, async {
        let net = Net::start(2, 0).await?;
        let oldest = listening_open_claim(&net, 0).await?;
        let newer = listening_open_claim(&net, 1).await?;

        let victim = net.handshake(0).await?;
        assert!(victim.hp_id.is_some(), "the new client is admitted");

        let oldest_handle = oldest.handle();
        wait_for("the oldest client's stream to be closed", async || {
            oldest_handle.is_closed().then_some(())
        })
        .await?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!newer.handle().is_closed(), "the newer setup is kept");
        net.destroy().await
    })
    .await;
}

/// Destroying the swarm stops a connection it is still setting up, as Node's
/// hyperdht destroys the streams of handshakes not yet connected when its
/// server closes: the client's stream is destroyed at once, not when the
/// setup would give up, 20 s after it began.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroying_the_swarm_closes_a_connection_being_set_up_for_its_client() {
    with_timeout("setup on destroy", 60, async {
        let net = Net::start(4, 0).await?;
        let mut client = listening_open_claim(&net, 0).await?;
        // The server's first packet on the stream it dialled: the setup is
        // under way, and its stream connected to the client's.
        tokio::time::timeout(Duration::from_secs(5), client.read())
            .await
            .map_err(|_| "the server sent nothing on the stream it dialled")??
            .ok_or("the stream ended before the server sent anything")?;

        net.server.destroy().await?;
        tokio::time::timeout(Duration::from_secs(5), client.handle().closed())
            .await
            .map_err(|_| "the client's stream is still open 5 s after the swarm was destroyed")?;
        net.destroy().await
    })
    .await;
}

/// Destroying the swarm stops a connection it is setting up through a blind
/// relay too: its connection to the relay is closed at once, and the relay
/// lets go of the pairing it holds for it, not when the pairing would give
/// up, 15 s after it was asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroying_the_swarm_lets_go_of_a_relay_it_is_pairing_through() {
    with_timeout("relay setup on destroy", 60, async {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let (_, relay_node, relay_events) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
        relay_node.bootstrapped().await?;
        let relay_keys = KeyPair::generate();
        let relay_pk = relay_keys.public_key;
        let relay_addr = std::net::SocketAddr::from(([127, 0, 0, 1], relay_node.local_port().await?));
        let (relay, relay_task) =
            run_relay_server(rt.handle(), relay_node.clone(), relay_keys, relay_events, RelayServiceConfig::default());

        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone(), false);
        config.relay_through = Some(relay_pk);
        config.relay_address = Some(relay_addr);
        let (_, server, _server_conns) = spawn_swarm(config).await?;
        let server_pk = server.key_pair().public_key;
        let server_addr = Ipv4Peer { host: "127.0.0.1".into(), port: server.dht().local_port().await? };
        server.join([0x5a; 32], { let mut o = JoinOpts::default(); o.client = false; o }).await?;
        server.flush().await?;

        // A client whose handshake the server answers, and that never pairs
        // at the relay.
        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;
        let kp = KeyPair::generate();
        let mut nw = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
            server_pk,
        );
        let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, Some(server_addr.clone()))?;
        let value = request_via(&client, server_pk, &server_addr, PEER_HANDSHAKE, request)
            .await?
            .ok_or("no reply")?;
        let reply = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
        assert!(reply.relay_through.is_some(), "the server pairs through the relay");
        wait_for("the server's pairing at the relay", async || {
            (relay.stats().pairings_pending == 1).then_some(())
        })
        .await?;

        server.destroy().await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let stats = relay.stats();
                if stats.pairings_pending == 0 && stats.sessions_active == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "the relay still holds the swarm's pairing 5 s after the swarm was destroyed")?;

        relay_task.abort();
        client.destroy().await?;
        relay_node.destroy().await?;
        bs.destroy().await?;
        Ok(())
    })
    .await;
}

/// A staged puncher that is not yet punching gives way before a connection
/// being set up, even one accepted earlier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_staged_puncher_is_closed_before_a_connection_being_set_up() {
    with_timeout("staged before setup", 60, async {
        let net = Net::start(4, 0).await?;
        let setup = listening_open_claim(&net, 0).await?;
        open_claim(&net, 1).await?;
        let mut staged = Vec::new();
        for _ in 0..2 {
            let h = net.handshake(0).await?;
            staged.push((h.hp_id.ok_or("no holepunch offered")?, h.secure));
        }

        let victim = net.handshake(0).await?;
        assert!(victim.hp_id.is_some(), "the new client is admitted");

        assert!(net.probe(staged[0].0, &staged[0].1, 0).await?.is_none(), "the oldest staged puncher is closed");
        assert!(net.probe(staged[1].0, &staged[1].1, 0).await?.is_some(), "the newer one is kept");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!setup.handle().is_closed(), "the older connection being set up is kept");
        net.destroy().await
    })
    .await;
}

/// A punch that is running is never closed to make room, and a handshake
/// that finds every slot held by one is offered no puncher.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_punches_are_not_closed_to_make_room() {
    with_timeout("running punches", 60, async {
        let net = Net::start(4, 0).await?;
        let mut running = Vec::new();
        for _ in 0..3 {
            let (id, secure, answer) = punching_client(&net).await?;
            assert!(answer.is_some_and(|a| a.error == ERROR_NONE && a.punching), "the punch starts");
            running.push((id, secure));
        }
        let staged = net.handshake(1).await?;
        let sid = staged.hp_id.ok_or("no holepunch offered")?;

        let (vid, vsecure, answer) = punching_client(&net).await?;
        assert!(answer.is_some_and(|a| a.error == ERROR_NONE && a.punching), "the new client punches");
        running.push((vid, vsecure));
        assert!(net.probe(sid, &staged.secure, 1).await?.is_none(), "the staged puncher is closed");

        let refused = net.handshake(0).await?;
        assert!(refused.hp_id.is_none(), "no puncher is offered when every slot is punching");
        for (id, secure) in &running {
            assert!(net.probe(*id, secure, 0).await?.is_some(), "a running punch is kept");
        }
        net.destroy().await
    })
    .await;
}

/// One host's running punches are limited to a share of 4, so that it cannot
/// hold every slot with punches that are never closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_host_runs_a_share_of_the_punches() {
    with_timeout("host share", 60, async {
        let net = Net::start(16, 0).await?;
        let mut running = Vec::new();
        for _ in 0..4 {
            let (id, secure, answer) = punching_client(&net).await?;
            assert!(answer.is_some_and(|a| a.error == ERROR_NONE && a.punching), "within the share");
            running.push((id, secure));
        }
        let (_, _, fifth) = punching_client(&net).await?;
        assert!(
            fifth.is_some_and(|a| a.error == ERROR_TRY_LATER && !a.punching),
            "past the share, the round is told to try later"
        );
        for (id, secure) in &running {
            assert!(net.probe(*id, secure, 0).await?.is_some(), "the running punches are kept");
        }
        let other = net.handshake(0).await?;
        let oid = other.hp_id.ok_or("no holepunch offered")?;
        assert!(net.probe(oid, &other.secure, 0).await?.is_some());
        net.destroy().await
    })
    .await;
}

/// A handshake that cannot be staged, because its UDX id does not fit, is
/// refused before it closes anyone else's attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_that_cannot_be_staged_closes_no_attempt() {
    with_timeout("unstageable", 60, async {
        let max_peers = 4;
        let net = Net::start(max_peers, 0).await?;
        let mut flood = Vec::new();
        for i in 0..max_peers {
            let h = net.handshake(i % 2).await?;
            flood.push((h.hp_id.ok_or("no holepunch offered")?, h.secure));
        }
        let mut payload = client_noise_payload();
        payload.udx = Some(UdxInfo { version: 1, reusable_socket: false, id: u64::MAX, seq: 0 });
        let offered = offer(&net, &KeyPair::generate(), payload, 0).await?;
        assert!(offered.hp_id.is_none(), "nothing is staged for it");
        for (id, secure) in &flood {
            assert!(net.probe(*id, secure, 0).await?.is_some(), "the earlier attempts are kept");
        }
        net.destroy().await
    })
    .await;
}

/// A handshake that stages no puncher from a peer already connected is
/// refused, and closes no other attempt on the way: the peer holds a slot
/// already, so closing another's attempt would free nothing it could take.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_already_connected_peer_closes_no_attempt() {
    with_timeout("connected peer", 90, async {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = Vec::new();
        for _ in 0..3 {
            let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
        }
        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone(), false);
        config.max_peers = 2;
        let (_, server, mut server_conns) = spawn_swarm(config).await?;
        let server_pk = server.key_pair().public_key;
        let server_addr = Ipv4Peer { host: "127.0.0.1".into(), port: server.dht().local_port().await? };
        server.join([0x5a; 32], { let mut o = JoinOpts::default(); o.client = false; o }).await?;
        server.flush().await?;

        let mut peer_config = SwarmConfig::default();
        peer_config.dht = local_dht(bootstrap.clone(), false);
        let (_, peer, _peer_conns) = spawn_swarm(peer_config).await?;
        let peer_keys = peer.key_pair().clone();
        let peer_pk = peer_keys.public_key;
        peer.join([0x44; 32], JoinOpts::default()).await?;
        peer.flush().await?;
        server.join_peer(peer_pk).await?;
        let _held = wait_for("the peer's connection", async || {
            match tokio::time::timeout(Duration::from_millis(500), server_conns.recv()).await {
                Ok(Some(conn)) if conn.remote_public_key() == &peer_pk => Some(conn),
                _ => None,
            }
        })
        .await?;

        // An attempt whose client listens at the address it claims holds the
        // other slot.
        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;
        let socket = client.server_socket().await?.ok_or("client has no socket")?;
        let dial_addr = std::net::SocketAddr::from(([127, 0, 0, 1], server_addr.port));
        let stream_id = peeroxide_dht::hyperdht::alloc_stream_id();
        let stream = rt.create_stream(stream_id).await?;
        let mut payload = client_noise_payload();
        payload.firewall = FIREWALL_OPEN;
        payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: u64::from(stream_id), seq: 0 });
        let kp = KeyPair::generate();
        let mut nw = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
            server_pk,
        );
        let request = Router::encode_client_handshake(nw.send(&payload)?, None, Some(server_addr.clone()))?;
        let value = request_via(&client, server_pk, &server_addr, PEER_HANDSHAKE, request)
            .await?
            .ok_or("no reply")?;
        let reply = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
        let server_stream_id = u32::try_from(reply.udx.ok_or("no udx info")?.id)?;
        stream.connect(&socket, server_stream_id, dial_addr).await?;

        // The connected peer handshakes again.
        let mut nw = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: peer_keys.public_key, secret_key: peer_keys.secret_key },
            server_pk,
        );
        let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, Some(server_addr.clone()))?;
        request_via(&client, server_pk, &server_addr, PEER_HANDSHAKE, request)
            .await?
            .ok_or("the connected peer's handshake was not answered")?;

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!stream.handle().is_closed(), "the other attempt is kept");

        peer.destroy().await?;
        server.destroy().await?;
        client.destroy().await?;
        for node in nodes {
            let _ = node.destroy().await;
        }
        bs.destroy().await?;
        Ok(())
    })
    .await;
}

/// A swarm whose last slot is held by its own dial to a peer accepts that
/// peer's handshake: the connection it makes takes the dial's slot. Checked
/// on a path that stages no puncher, where the client's key is known before
/// room is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_the_swarm_is_dialling_is_accepted_on_its_last_slot() {
    with_timeout("dialled peer", 60, async {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = Vec::new();
        for _ in 0..3 {
            let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
        }
        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone(), false);
        config.max_peers = 1;
        let (_, server, _server_conns) = spawn_swarm(config).await?;
        let server_pk = server.key_pair().public_key;
        let server_addr = Ipv4Peer { host: "127.0.0.1".into(), port: server.dht().local_port().await? };
        server.join([0x5a; 32], { let mut o = JoinOpts::default(); o.client = false; o }).await?;
        server.flush().await?;

        // A peer that is in no topic, so the dial to it is still going.
        let kp = KeyPair::generate();
        server.join_peer(kp.public_key).await?;

        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;
        let socket = client.server_socket().await?.ok_or("client has no socket")?;
        let dial_addr = std::net::SocketAddr::from(([127, 0, 0, 1], server_addr.port));
        let stream_id = peeroxide_dht::hyperdht::alloc_stream_id();
        let stream = rt.create_stream(stream_id).await?;
        let mut payload = client_noise_payload();
        payload.firewall = FIREWALL_OPEN;
        payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: u64::from(stream_id), seq: 0 });
        let mut nw = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
            server_pk,
        );
        let request = Router::encode_client_handshake(nw.send(&payload)?, None, Some(server_addr.clone()))?;
        let value = request_via(&client, server_pk, &server_addr, PEER_HANDSHAKE, request)
            .await?
            .ok_or("no reply")?;
        let reply = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
        let server_stream_id = u32::try_from(reply.udx.ok_or("no udx info")?.id)?;
        stream.connect(&socket, server_stream_id, dial_addr).await?;
        // A stream the server made acknowledges the write.
        tokio::time::timeout(Duration::from_secs(5), stream.write(b"hello"))
            .await
            .map_err(|_| "the server set up no stream for the peer it is dialling")??;

        server.destroy().await?;
        client.destroy().await?;
        for node in nodes {
            let _ = node.destroy().await;
        }
        bs.destroy().await?;
        Ok(())
    })
    .await;
}

/// Records the swarm's debug events as `message pk=...` lines, to see which
/// peers it dials.
struct DialLog(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

struct Line(String);

impl tracing::field::Visit for Line {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={:?}", field.name(), value));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DialLog {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "peeroxide::swarm" {
            return;
        }
        let mut line = Line(String::new());
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
}

fn dial_log() -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    static LOG: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<String>>>> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        use tracing_subscriber::Layer;
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // The printed output follows RUST_LOG; the recording takes the
        // swarm's debug events whatever RUST_LOG says.
        let _ = tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_filter(tracing_subscriber::EnvFilter::from_default_env()))
            .with(DialLog(log.clone()).with_filter(
                tracing_subscriber::filter::Targets::new().with_target("peeroxide::swarm", tracing::Level::DEBUG),
            ))
            .try_init();
        log
    })
    .clone()
}

/// On a handshake that stages no puncher, a peer waiting in the dial queue
/// that connects to the swarm itself, while its handshake closes an attempt to
/// make room, is not dialled as well: the swarm ends up with the one
/// connection it accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_peer_that_connects_in_is_not_dialled_as_well() {
    with_timeout("queued peer", 90, async {
        let dial_log = dial_log();
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = Vec::new();
        for _ in 0..3 {
            let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
        }
        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone(), false);
        config.max_peers = 1;
        let (_, server, mut server_conns) = spawn_swarm(config).await?;
        let server_pk = server.key_pair().public_key;
        let server_addr = Ipv4Peer { host: "127.0.0.1".into(), port: server.dht().local_port().await? };
        server.join([0x5a; 32], { let mut o = JoinOpts::default(); o.client = false; o }).await?;
        server.flush().await?;

        let mut peer_config = SwarmConfig::default();
        peer_config.dht = local_dht(bootstrap.clone(), false);
        let (_, peer, _peer_conns) = spawn_swarm(peer_config).await?;
        let peer_pk = peer.key_pair().public_key;
        peer.join([0x44; 32], JoinOpts::default()).await?;
        peer.flush().await?;

        // An attempt whose client listens at the address it claims holds the
        // one slot.
        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;
        let socket = client.server_socket().await?.ok_or("client has no socket")?;
        let dial_addr = std::net::SocketAddr::from(([127, 0, 0, 1], server_addr.port));
        let stream_id = peeroxide_dht::hyperdht::alloc_stream_id();
        let stream = rt.create_stream(stream_id).await?;
        let mut payload = client_noise_payload();
        payload.firewall = FIREWALL_OPEN;
        payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: u64::from(stream_id), seq: 0 });
        let kp = KeyPair::generate();
        let mut nw = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
            server_pk,
        );
        let request = Router::encode_client_handshake(nw.send(&payload)?, None, Some(server_addr.clone()))?;
        let value = request_via(&client, server_pk, &server_addr, PEER_HANDSHAKE, request)
            .await?
            .ok_or("no reply")?;
        let reply = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
        let server_stream_id = u32::try_from(reply.udx.ok_or("no udx info")?.id)?;
        stream.connect(&socket, server_stream_id, dial_addr).await?;

        // The peer waits in the server's dial queue for a slot, and then
        // connects in itself.
        server.join_peer(peer_pk).await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        peer.join_peer(server_pk).await?;

        let mut from_peer = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while let Ok(Some(conn)) = tokio::time::timeout_at(deadline, server_conns.recv()).await {
            if conn.remote_public_key() == &peer_pk {
                from_peer += 1;
            }
        }
        assert_eq!(from_peer, 1, "one connection with the peer");
        // The queued dial to the peer may start once its connection is gone,
        // not while the handshake that made room for it is being answered.
        let peer_hex = hex::encode(&peer_pk[..4]);
        let (dialled, closed) = {
            let log = dial_log.lock().unwrap();
            // The recording saw the handshake make room; an empty one would
            // make the order below hold for nothing.
            assert!(
                log.iter().any(|l| l.contains("closing the oldest connection being set up to make room")),
                "the swarm's events were not recorded: {log:?}"
            );
            let first = |text: &str| log.iter().position(|l| l.contains(text) && l.contains(&peer_hex));
            (first("connecting to peer"), first("connection closed"))
        };
        assert!(
            dialled.is_none() || closed.zip(dialled).is_some_and(|(closed, dialled)| dialled > closed),
            "the swarm dialled a peer that was connecting in: dial at {dialled:?}, connection closed at {closed:?}"
        );

        peer.destroy().await?;
        server.destroy().await?;
        client.destroy().await?;
        for node in nodes {
            let _ = node.destroy().await;
        }
        bs.destroy().await?;
        Ok(())
    })
    .await;
}

/// A handshake refused for want of room starts no connection of any kind,
/// though its client has a punch running already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_refused_for_room_starts_no_connection() {
    with_timeout("refused", 60, async {
        let net = Net::start(1, 0).await?;
        let kp = KeyPair::generate();
        let first = offer(&net, &kp, client_noise_payload(), 0).await?;
        let running = net.round(first.hp_id.ok_or("no holepunch offered")?, &first.secure, 0, true).await?;
        assert!(running.is_some_and(|a| a.punching), "the client's punch is running");

        // The same client again, with a stream of its own to the server.
        let socket = net.client.server_socket().await?.ok_or("client has no socket")?;
        let server_addr = net.server.dht().server_socket().await?.ok_or("server has no socket")?.local_addr().await?;
        let server_addr = std::net::SocketAddr::from(([127, 0, 0, 1], server_addr.port()));
        let stream_id = peeroxide_dht::hyperdht::alloc_stream_id();
        let mut stream = net.rt.create_stream(stream_id).await?;
        let mut payload = client_noise_payload();
        payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: u64::from(stream_id), seq: 0 });
        let second = offer(&net, &kp, payload, 1).await?;
        stream.connect(&socket, second.server_stream_id, server_addr).await?;
        // A stream the server never made acknowledges nothing.
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.write(b"hello")).await;
        let heard = tokio::time::timeout(Duration::from_secs(2), stream.read()).await;
        assert!(
            !matches!(heard, Ok(Ok(Some(_)))),
            "the server set up no stream for a handshake it refused"
        );
        net.destroy().await
    })
    .await;
}

/// A peer joined by its key waits for a slot while the swarm is full, and
/// takes one freed for a new client before that client does, however often
/// clients arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_dial_is_not_starved_by_arriving_clients() {
    with_timeout("dial", 120, async {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = Vec::new();
        for _ in 0..3 {
            let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
        }
        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone(), false);
        config.max_peers = 3;
        let (_, server, mut server_conns) = spawn_swarm(config).await?;
        let server_pk = server.key_pair().public_key;
        let server_addr = Ipv4Peer { host: "127.0.0.1".into(), port: server.dht().local_port().await? };
        server.join([0x5a; 32], { let mut o = JoinOpts::default(); o.client = false; o }).await?;
        server.flush().await?;

        let mut peer_config = SwarmConfig::default();
        peer_config.dht = local_dht(bootstrap.clone(), false);
        let (_, peer, _peer_conns) = spawn_swarm(peer_config).await?;
        let peer_pk = peer.key_pair().public_key;
        let topic = [0x44; 32];
        peer.join(topic, JoinOpts::default()).await?;
        peer.flush().await?;

        let (_, client, _) = spawn(&rt, local_dht(bootstrap, true)).await?;
        client.bootstrapped().await?;
        let arrive = async || -> R<()> {
            let kp = KeyPair::generate();
            let mut nw = NoiseWrap::new_initiator(
                NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
                server_pk,
            );
            let request = Router::encode_client_handshake(
                nw.send(&client_noise_payload())?,
                None,
                Some(server_addr.clone()),
            )?;
            request_via(&client, server_pk, &server_addr, PEER_HANDSHAKE, request).await?;
            Ok(())
        };

        // Every slot held by a client that never goes on to connect.
        for _ in 0..3 {
            arrive().await?;
        }
        server.join_peer(peer_pk).await?;

        // Clients keep arriving, each before any attempt has timed out.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut dialled = false;
        while tokio::time::Instant::now() < deadline && !dialled {
            arrive().await?;
            if let Ok(Some(conn)) = tokio::time::timeout(Duration::from_millis(700), server_conns.recv()).await {
                dialled = conn.remote_public_key() == &peer_pk;
            }
        }
        assert!(dialled, "the waiting dial connected while clients kept arriving");
        peer.destroy().await?;
        server.destroy().await?;
        client.destroy().await?;
        for node in nodes {
            let _ = node.destroy().await;
        }
        bs.destroy().await?;
        Ok(())
    })
    .await;
}

/// A peer found on a topic while the swarm's last slot is held by that
/// peer's own staged holepunch is dialled at once: the slot it would take is
/// its own. It is not left waiting for the holepunch to be given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_found_peer_whose_own_punch_holds_the_last_slot_is_dialled() {
    with_timeout("own slot", 60, async {
        let dial_log = dial_log();
        let net = Net::start(1, 0).await?;
        let kp = KeyPair::generate();
        let topic = [0x5d; 32];
        net.client.announce(topic, &kp, &[]).await?;
        let staged = offer(&net, &kp, client_noise_payload(), 0).await?;
        let id = staged.hp_id.ok_or("no holepunch offered")?;

        net.server.join(topic, {
            let mut opts = JoinOpts::default();
            opts.server = false;
            opts
        })
        .await?;
        net.server.flush().await?;
        let peer_hex = hex::encode(&kp.public_key[..4]);
        wait_for("the dial of the peer found", async || {
            let log = dial_log.lock().unwrap();
            log.iter().any(|l| l.contains("connecting to peer") && l.contains(&peer_hex)).then_some(())
        })
        .await?;
        assert!(
            net.probe(id, &staged.secure, 0).await?.is_some(),
            "the peer was dialled while its staged holepunch still held the slot"
        );
        net.destroy().await
    })
    .await;
}
