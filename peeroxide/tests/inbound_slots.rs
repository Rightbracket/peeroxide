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
        let probe = HolepunchPayload {
            error: ERROR_NONE,
            firewall: FIREWALL_UNKNOWN,
            round: 0,
            connected: false,
            punching,
            addresses: Some(vec![]),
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
    let _ = tracing_subscriber::fmt::try_init();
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

/// A client that handshakes with a fresh key and offers its punch: the
/// server's answer to its round, and the handshake to round again with.
async fn punching_client(net: &Net) -> R<(u64, SecurePayload, Option<HolepunchPayload>)> {
    let h = net.handshake(0).await?;
    let id = h.hp_id.ok_or("no holepunch offered")?;
    let answer = net.round(id, &h.secure, 0, true).await?;
    Ok((id, h.secure, answer))
}

/// When every slot is held by a staged handshake that has not connected, a
/// new client is admitted by closing the oldest, and is answered at once.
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

        // The attempt made longest ago gave way; the later ones did not.
        let (oldest_id, oldest_secure) = &flood[0];
        assert!(net.probe(*oldest_id, oldest_secure, 0).await?.is_none(), "the oldest is closed");
        let (newest_id, newest_secure) = &flood[max_peers - 1];
        assert!(net.probe(*newest_id, newest_secure, 0).await?.is_some(), "the newest is kept");
        net.destroy().await
    })
    .await;
}

/// When every slot is held by a connection being set up, a new client is
/// admitted by closing a setup, and is answered at once.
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

/// A running punch is never closed to make room, and a handshake that finds
/// every slot held by one is offered no puncher.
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

        // Full: the staged one gives way, the running ones do not.
        let (vid, vsecure, answer) = punching_client(&net).await?;
        assert!(answer.is_some_and(|a| a.error == ERROR_NONE && a.punching), "the new client punches");
        running.push((vid, vsecure));
        assert!(net.probe(sid, &staged.secure, 1).await?.is_none(), "the staged puncher is closed");

        // Full of running punches: nothing to close, and nothing staged.
        let refused = net.handshake(0).await?;
        assert!(refused.hp_id.is_none(), "no puncher is offered when every slot is punching");
        for (id, secure) in &running {
            assert!(net.probe(*id, secure, 0).await?.is_some(), "a running punch is kept");
        }
        net.destroy().await
    })
    .await;
}

/// One host's running punches are limited to a share, so that it cannot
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
        // Not punching, a client from the same host is still admitted.
        let other = net.handshake(0).await?;
        let oid = other.hp_id.ok_or("no holepunch offered")?;
        assert!(net.probe(oid, &other.secure, 0).await?.is_some());
        net.destroy().await
    })
    .await;
}
