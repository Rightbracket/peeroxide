//! A firewalled swarm server keeps serving while it stages passive punchers.
//!
//! Each handshake from a client behind a NAT gets a puncher staged for it: a
//! socket bound and its NAT sampled with DHT pings. With the nodes it samples
//! quiet, a staging takes seconds, and a burst of handshakes must neither
//! stop the server's other work nor queue without bound.

use std::time::{Duration, Instant};

use libudx::UdxRuntime;
use peeroxide::{spawn as spawn_swarm, JoinOpts, SwarmConfig, SwarmConnection, SwarmHandle};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{spawn, HyperDhtConfig, KeyPair, ServerEvent};
use peeroxide_dht::hyperdht_messages::{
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

/// The most handshakes the server stages at once, and the most it holds
/// waiting, as the swarm bounds them (`peeroxide/src/swarm.rs`).
const STAGING_PLACES: usize = 16;
const STAGING_QUEUE: usize = 256;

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

struct Net {
    rt: UdxRuntime,
    bootstrap: Vec<String>,
    bs: peeroxide_dht::hyperdht::HyperDhtHandle,
    nodes: Vec<peeroxide_dht::hyperdht::HyperDhtHandle>,
    server: SwarmHandle,
    server_conns: tokio::sync::mpsc::Receiver<SwarmConnection>,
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
    /// A testnet whose server is firewalled and has announced to two relays.
    /// Every other node is then stopped, so that the server's NAT sampling,
    /// which pings the nodes it knows, waits out its timeouts, as it does when
    /// the nodes it samples are quiet.
    async fn start_with_quiet_sampling(max_peers: usize) -> R<Self> {
        let mut net = Self::start(max_peers).await?;
        net.quiet().await?;
        Ok(net)
    }

    /// A testnet whose server is firewalled and has announced to two relays,
    /// with every node still answering.
    async fn start(max_peers: usize) -> R<Self> {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = Vec::new();
        for _ in 0..4 {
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
        let relays = wait_for("two relays", async || {
            let relays = server.dht().current_relays();
            (relays.len() >= 2).then_some(relays)
        })
        .await?;
        let (_, client, _) = spawn(&rt, local_dht(bootstrap.clone(), true)).await?;
        client.bootstrapped().await?;
        let bootstrap_for_net = bootstrap;
        Ok(Self { rt, bootstrap: bootstrap_for_net, bs, nodes, server, server_conns, client, relays, server_pk })
    }

    /// Stop every node but the two relays.
    async fn quiet(&mut self) -> R<()> {
        let relay_ports: Vec<u16> = self.relays.iter().take(2).map(|r| r.relay_address.port).collect();
        let mut live = Vec::new();
        for node in std::mem::take(&mut self.nodes) {
            if relay_ports.contains(&node.local_port().await?) {
                live.push(node);
            } else {
                node.destroy().await?;
            }
        }
        self.nodes = live;
        if !relay_ports.contains(&self.bs.local_port().await?) {
            self.bs.destroy().await?;
        }
        Ok(())
    }

    async fn request(&self, command: u64, value: Vec<u8>, relay: usize) -> R<Option<Vec<u8>>> {
        request_via(&self.client, self.server_pk, &self.relays[relay].relay_address, command, value).await
    }

    async fn handshake(&self, relay: usize) -> R<Hs> {
        handshake_via(&self.client, self.server_pk, &self.relays[relay].relay_address).await
    }

    /// A round of a holepunch the client asks for no punch in.
    async fn probe(&self, id: u64, secure: &SecurePayload, relay: usize) -> R<Option<HolepunchPayload>> {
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
        let reply = match self.request(PEER_HOLEPUNCH, value, relay).await {
            Ok(Some(v)) => v,
            Ok(None) | Err(_) => return Ok(None),
        };
        let reply = decode_holepunch_msg_from_bytes(&reply)?;
        Ok(Some(secure.decrypt(&reply.payload)?))
    }

    async fn destroy(self) -> R<()> {
        self.server.destroy().await?;
        self.client.destroy().await?;
        for node in self.nodes {
            let _ = node.destroy().await;
        }
        let _ = self.bs.destroy().await;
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

/// A fresh client's handshake request, and the Noise state that reads the
/// reply to it.
fn fresh_handshake(server_pk: [u8; 32]) -> R<(Vec<u8>, NoiseWrap)> {
    let kp = KeyPair::generate();
    let mut nw = NoiseWrap::new_initiator(
        NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
        server_pk,
    );
    let request = Router::encode_client_handshake(nw.send(&client_noise_payload())?, None, None)?;
    Ok((request, nw))
}

async fn handshake_via(
    client: &peeroxide_dht::hyperdht::HyperDhtHandle,
    server_pk: [u8; 32],
    addr: &Ipv4Peer,
) -> R<Hs> {
    handshake_as(client, server_pk, addr, KeyPair::generate()).await
}

/// A handshake from the client whose key is `kp`.
async fn handshake_as(
    client: &peeroxide_dht::hyperdht::HyperDhtHandle,
    server_pk: [u8; 32],
    addr: &Ipv4Peer,
    kp: KeyPair,
) -> R<Hs> {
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
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{name} failed: {e}"),
        Err(_) => panic!("{name} timed out"),
    }
}

/// While handshakes wait for their punchers' NAT sampling, the server goes on
/// with a swarm command and with a round of a client staged before them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_serves_while_a_burst_of_handshakes_is_staged() {
    with_timeout("staging burst", 120, async {
        let net = Net::start_with_quiet_sampling(64).await?;
        let victim = net.handshake(0).await?;
        let vid = victim.hp_id.ok_or("no holepunch offered")?;

        let burst: Vec<_> = (0..STAGING_PLACES)
            .map(|i| {
                let client = net.client.clone();
                let server_pk = net.server_pk;
                let addr = net.relays[i % 2].relay_address.clone();
                tokio::spawn(async move { handshake_via(&client, server_pk, &addr).await.map(|_| ()) })
            })
            .collect();
        // Let the burst reach the server and start its stagings.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), net.server.flush())
            .await
            .map_err(|_| "a swarm command waited behind the stagings")??;
        let command_took = started.elapsed();
        assert!(
            command_took < Duration::from_millis(800),
            "a swarm command waited {command_took:?} behind stagings that sample for about 1 s"
        );

        let started = Instant::now();
        let answered = net.probe(vid, &victim.secure, 1).await?;
        assert!(answered.is_some(), "the round of a client staged earlier is answered");
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "the round waited {:?} behind stagings that sample for about 1 s",
            started.elapsed()
        );

        for task in burst {
            task.abort();
        }
        net.destroy().await
    })
    .await;
}

/// The same handshake sent through both relays while its puncher is being
/// staged gets one reply and one session, as Node's server keys on the Noise
/// message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_of_a_handshake_being_staged_gets_the_same_reply() {
    with_timeout("copies", 60, async {
        let log = event_log();
        let net = Net::start_with_quiet_sampling(64).await?;
        let (request, mut nw) = fresh_handshake(net.server_pk)?;
        // The copies arrive while the first is still sampling.
        let (first, second) = tokio::join!(
            net.request(PEER_HANDSHAKE, request.clone(), 0),
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                net.request(PEER_HANDSHAKE, request.clone(), 1).await
            }
        );
        let first = decode_handshake_from_bytes(&first?.ok_or("the first copy got no reply")?)?;
        let second = decode_handshake_from_bytes(&second?.ok_or("the second copy got no reply")?)?;
        assert_eq!(first.noise, second.noise, "both copies get the same Noise reply");
        // The reply cache also answers a copy that comes after the first is
        // answered, so the copy's join of the running staging shows only in
        // the log: without it the copy would stage a puncher of its own.
        // The log is shared by the tests that run at once, so the copy is
        // found by the relay it came through, and a client that hears
        // nothing asks again, so the count is a floor.
        let second_relay = format!("relay=127.0.0.1:{}", net.relays[1].relay_address.port);
        let joined = log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("duplicate of a handshake being staged") && l.contains(&second_relay))
            .count();
        assert!(joined >= 1, "the second copy joined the staging of the first");

        let payload = nw.recv(&first.noise)?;
        let secure = SecurePayload::new(nw.finalize()?.holepunch_secret);
        let id = payload.holepunch.ok_or("no holepunch offered")?.id;
        assert!(net.probe(id, &secure, 0).await?.is_some(), "the session in the reply is the staged one");
        net.destroy().await
    })
    .await;
}

/// Records the swarm's debug events as text lines, to see which handshakes
/// it refused: a refusal is no reply, which a relayed client sees only
/// as a request that times out.
struct EventLog(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

struct Line(String);

impl tracing::field::Visit for Line {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={:?}", field.name(), value));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventLog {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "peeroxide::swarm" {
            return;
        }
        let mut line = Line(String::new());
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
}

fn event_log() -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    static LOG: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<String>>>> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        use tracing_subscriber::Layer;
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let _ = tracing_subscriber::registry()
            .with(EventLog(log.clone()).with_filter(
                tracing_subscriber::filter::Targets::new().with_target("peeroxide::swarm", tracing::Level::DEBUG),
            ))
            .try_init();
        log
    })
    .clone()
}

/// A handshake that cannot be staged for want of room waits for a staging
/// that is running to end, and does not close it: the stagings that came first
/// each finish and are answered, and those that waited are staged in their
/// turn and answered too, before their clients give up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_staging_that_is_running_is_not_closed_by_the_handshakes_after_it() {
    with_timeout("running stagings", 120, async {
        let places = 4;
        let net = Net::start_with_quiet_sampling(places).await?;
        let mut first = Vec::new();
        for i in 0..places {
            let client = net.client.clone();
            let server_pk = net.server_pk;
            let addr = net.relays[i % 2].relay_address.clone();
            first.push(tokio::spawn(async move { handshake_via(&client, server_pk, &addr).await }));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // More handshakes than there is room for, while the first are
        // sampling: they wait about 1 s, inside the time a handshake may
        // wait, and their clients give up after 4 s.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let later: Vec<_> = (0..places)
            .map(|i| {
                let client = net.client.clone();
                let server_pk = net.server_pk;
                let addr = net.relays[i % 2].relay_address.clone();
                tokio::spawn(async move { handshake_via(&client, server_pk, &addr).await })
            })
            .collect();
        let mut answered_first = Vec::new();
        for (i, task) in first.into_iter().enumerate() {
            let staged = task.await?.map_err(|e| format!("handshake {i} was closed for a later one: {e}"))?;
            assert!(staged.hp_id.is_some(), "handshake {i} was answered with its puncher");
            answered_first.push(staged);
        }
        // The handshakes that waited close no puncher while as many
        // stagings run as punchers are staged, so the punchers of the first
        // stagings to end are kept; the handshakes started when the third and
        // fourth stagings end then close the first and second punchers, and
        // the third and fourth answer a round. The rounds go out together,
        // since one for a closed puncher is not answered and its request
        // waits out the DHT's timeout.
        let probe = |i: usize| {
            let net = &net;
            let staged = &answered_first[i];
            async move {
                let id = staged.hp_id.ok_or("no holepunch offered")?;
                R::Ok(net.probe(id, &staged.secure, 0).await?.is_some())
            }
        };
        let (a, b, c, d) = tokio::join!(probe(0), probe(1), probe(2), probe(3));
        let usable = [a?, b?, c?, d?].into_iter().filter(|answered| *answered).count();
        assert!(usable >= places - 2, "only {usable} of {places} punchers staged are still usable");
        for (i, task) in later.into_iter().enumerate() {
            let staged = task.await?.map_err(|e| format!("the handshake that waited ({i}) got no answer: {e}"))?;
            assert!(staged.hp_id.is_some(), "the handshake that waited ({i}) was staged in its turn");
        }
        net.destroy().await
    })
    .await;
}

/// A client admitted on a full server takes the place of a staging that is
/// running, the one begun longest ago: the staging counts against
/// `max_peers`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_admitted_on_a_full_server_closes_the_oldest_staging() {
    with_timeout("closing a staging", 120, async {
        let log = event_log();
        let net = Net::start_with_quiet_sampling(2).await?;
        let mut stagings = Vec::new();
        for i in 0..2 {
            let client = net.client.clone();
            let server_pk = net.server_pk;
            let addr = net.relays[i].relay_address.clone();
            stagings.push(tokio::spawn(async move { handshake_via(&client, server_pk, &addr).await }));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // A client that claims an open firewall and listens where it says:
        // the server dials it, which it does only for a client it admits.
        let socket = net.client.server_socket().await?.ok_or("client has no socket")?;
        let server_socket = net.server.dht().server_socket().await?.ok_or("server has no socket")?;
        let server_addr = std::net::SocketAddr::from(([127, 0, 0, 1], server_socket.local_addr().await?.port()));
        let stream_id = peeroxide_dht::hyperdht::alloc_stream_id();
        let stream = net.rt.create_stream(stream_id).await?;
        let mut payload = client_noise_payload();
        payload.firewall = peeroxide_dht::hyperdht_messages::FIREWALL_OPEN;
        payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: u64::from(stream_id), seq: 0 });
        let kp = KeyPair::generate();
        let mut nw = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
            net.server_pk,
        );
        let request = Router::encode_client_handshake(nw.send(&payload)?, None, None)?;
        let value = net.request(PEER_HANDSHAKE, request, 0).await?.ok_or("no reply")?;
        let reply = nw.recv(&decode_handshake_from_bytes(&value)?.noise)?;
        let server_stream_id = u32::try_from(reply.udx.ok_or("no udx info")?.id)?;
        stream.connect(&socket, server_stream_id, server_addr).await?;
        // A stream the server made acknowledges the write.
        tokio::time::timeout(Duration::from_secs(5), stream.write(b"hello"))
            .await
            .map_err(|_| "the server set up no stream for the client it should have admitted")??;

        // The closed staging's client asks again, so what it is answered
        // does not show the closing; the server's log does, once, for the
        // oldest.
        let closed: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("closing the oldest puncher being staged"))
            .cloned()
            .collect();
        assert_eq!(closed.len(), 1, "one staging closed for the admitted client: {closed:?}");
        assert!(closed[0].contains("attempt=0"), "the oldest was the one closed: {closed:?}");
        for task in stagings {
            task.abort();
        }
        net.destroy().await
    })
    .await;
}

/// A peer joined by its key is dialled once a slot is free. A staging holds
/// one while it runs, and gives it back, when its client turns out to be a
/// peer already connected, without any connection to say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_waits_for_a_running_staging_and_goes_ahead_when_it_ends_with_no_connection() {
    with_timeout("dial after staging", 120, async {
        let log = event_log();
        let mut net = Net::start(2).await?;
        let mut peer_config = SwarmConfig::default();
        peer_config.dht = local_dht(net.bootstrap.clone(), false);
        peer_config.dht.dht.ephemeral = Some(true);
        let (_, peer, _peer_conns) = spawn_swarm(peer_config).await?;
        let peer_keys = peer.key_pair().clone();
        let peer_pk = peer_keys.public_key;
        peer.join([0x5b; 32], {
            let mut opts = JoinOpts::default();
            opts.server = false;
            opts
        })
        .await?;
        peer.flush().await?;
        let _held = wait_for("the peer's connection", async || {
            match tokio::time::timeout(Duration::from_millis(500), net.server_conns.recv()).await {
                Ok(Some(conn)) if conn.remote_public_key() == &peer_pk => Some(conn),
                _ => None,
            }
        })
        .await?;
        net.quiet().await?;

        // The connected peer's handshake stages a puncher, which takes the
        // second slot until it is found to be for a peer already connected.
        let client = net.client.clone();
        let server_pk = net.server_pk;
        let addr = net.relays[0].relay_address.clone();
        let staging = tokio::spawn(async move { handshake_as(&client, server_pk, &addr, peer_keys).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let dialled = KeyPair::generate().public_key;
        let dialled_line = format!("connecting to peer pk={}", dialled[..4].iter().map(|b| format!("{b:02x}")).collect::<String>());
        net.server.join_peer(dialled).await?;
        let started = |log: &std::sync::Mutex<Vec<String>>| log.lock().unwrap().iter().any(|l| l.contains(&dialled_line));

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!started(&log), "the dial started while a staging held the last slot: {:?}", log.lock().unwrap().clone());
        staging.await??;
        // The slot is free when the staging's handshake is answered; the dial
        // follows at once, not at the next event that happens to wake the loop.
        let woken = tokio::time::timeout(Duration::from_millis(1500), async {
            while !started(&log) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(woken.is_ok(), "the dial did not start within 1.5 s of the staging's end");
        peer.destroy().await?;
        net.destroy().await
    })
    .await;
}

/// A handshake as the server's DHT node would hand it to the swarm, and the
/// channel its reply comes back on. It reaches the swarm's event queue
/// directly, so a burst arrives as fast as it is sent.
fn prepared_handshake(
    net: &Net,
    n: usize,
) -> R<(ServerEvent, tokio::sync::oneshot::Receiver<Option<Vec<u8>>>)> {
    let (request, _) = fresh_handshake(net.server_pk)?;
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let port = 20_000 + u16::try_from(n % 40_000)?;
    let event = ServerEvent::PeerHandshake {
        msg: decode_handshake_from_bytes(&request)?,
        from: net.relays[0].relay_address.clone(),
        peer_address: Some(Ipv4Peer { host: "127.0.0.1".into(), port }),
        target: None,
        reply_tx,
    };
    Ok((event, reply_rx))
}

/// Past the places to stage in and the queue for them, a handshake is
/// answered at once with no reply, while those before it still wait.
/// (Node has no such bound; it is the swarm's own.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_past_the_queue_is_answered_at_once_with_no_reply() {
    with_timeout("queue bound", 120, async {
        let net = Net::start_with_quiet_sampling(1024).await?;
        let past = 64;
        let total = STAGING_PLACES + STAGING_QUEUE + past;
        // Generating a handshake takes longer than the swarm takes to read
        // one, so all are made before the first is sent: the first staging
        // ends about 1 s after it is read, and a handshake read after that
        // finds a place free and is queued, not refused.
        let mut prepared = Vec::new();
        for n in 0..total {
            prepared.push(prepared_handshake(&net, n)?);
        }
        let mut replies = Vec::new();
        for (event, reply_rx) in prepared {
            net.server.dht().server_sender().send(event).map_err(|_| "the swarm reads no events")?;
            replies.push(reply_rx);
        }
        let waiting = replies.split_off(total - past);
        for (i, mut reply_rx) in waiting.into_iter().enumerate() {
            let reply = tokio::time::timeout(Duration::from_secs(5), &mut reply_rx)
                .await
                .map_err(|_| format!("handshake {i} past the queue was not answered"))??;
            assert!(reply.is_none(), "handshake {i} past the queue gets no reply");
        }
        // How fast the debug build reads its events is not fixed, so "at
        // once" is read from the order: a handshake refused when its wait
        // ended would be answered after the one queued just before it, which
        // waits the same 2 s. Stagings that end early let the handshakes
        // before it go ahead, so only the last one in the queue is certain
        // to still wait.
        let last = replies.last_mut().ok_or("no handshake within the queue")?;
        assert!(
            matches!(last.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
            "the last handshake within the places and the queue is still waiting"
        );
        net.destroy().await
    })
    .await;
}

/// With the swarm's unread events past 1,024 a new handshake is answered
/// with no reply without being looked at, and past 4,096 an event is dropped
/// unread. The events are all sent before the swarm's first await, so the
/// counts are exact: with 4,106 sent, the first 10 are dropped, the next
/// 3,072 refused and the last 1,024 handled.
#[tokio::test(flavor = "current_thread")]
async fn unread_events_are_refused_from_1024_and_dropped_from_4096() {
    with_timeout("shedding", 120, async {
        let log = event_log();
        let net = Net::start(1024).await?;
        let (dropped, refused, handled) = (10, 3072, 1024);
        let mut prepared = Vec::new();
        for n in 0..dropped + refused + handled {
            prepared.push(prepared_handshake(&net, n)?);
        }
        let refusals = |log: &std::sync::Mutex<Vec<String>>| {
            log.lock().unwrap().iter().filter(|l| l.contains("too many unread requests")).count()
        };
        let before = refusals(&log);
        let mut replies = Vec::new();
        for (event, reply_rx) in prepared {
            net.server.dht().server_sender().send(event).map_err(|_| "the swarm reads no events")?;
            replies.push(reply_rx);
        }
        wait_for("the refusals", async || (refusals(&log) >= before + refused).then_some(())).await?;
        // Those handled cannot add to the count, so it is exact once they are.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(refusals(&log) - before, refused, "the events refused unread");
        let closed = replies
            .iter_mut()
            .take(dropped)
            .filter_map(|reply_rx| reply_rx.try_recv().err())
            .filter(|e| matches!(e, tokio::sync::oneshot::error::TryRecvError::Closed))
            .count();
        assert_eq!(closed, dropped, "the events dropped unread have their reply channels closed");
        let none = replies
            .iter_mut()
            .skip(dropped)
            .take(refused)
            .filter_map(|reply_rx| reply_rx.try_recv().ok())
            .filter(|reply| reply.is_none())
            .count();
        assert_eq!(none, refused, "the events refused get no reply");
        net.destroy().await
    })
    .await;
}

/// With no puncher staged and the room held by setups that stalled, queued
/// handshakes close the setups for room and are staged, and not held for
/// stagings that end with no puncher to close (PEER-195's read of a2bd106).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_setups_do_not_keep_queued_handshakes_from_a_place() {
    with_timeout("stalled setups", 30, async {
        let net = Net::start_with_quiet_sampling(4).await?;
        for n in 0..3 {
            let mut payload = client_noise_payload();
            payload.firewall = peeroxide_dht::hyperdht_messages::FIREWALL_OPEN;
            payload.udx = Some(UdxInfo { version: 1, reusable_socket: true, id: 100 + n, seq: 0 });
            let kp = KeyPair::generate();
            let mut nw = NoiseWrap::new_initiator(
                NoiseKeypair { public_key: kp.public_key, secret_key: kp.secret_key },
                net.server_pk,
            );
            let request = Router::encode_client_handshake(nw.send(&payload)?, None, None)?;
            let _ = net.request(PEER_HANDSHAKE, request, 0).await?;
        }
        let tasks: Vec<_> = (0..4)
            .map(|i| {
                let client = net.client.clone();
                let server_pk = net.server_pk;
                let addr = net.relays[i % 2].relay_address.clone();
                tokio::spawn(async move { handshake_via(&client, server_pk, &addr).await })
            })
            .collect();
        let mut answered = Vec::new();
        for (i, task) in tasks.into_iter().enumerate() {
            answered.push(task.await?.map_err(|e| format!("client {i} got no answer: {e}"))?);
        }
        let mut usable = 0;
        for staged in &answered {
            if net.probe(staged.hp_id.ok_or("no holepunch offered")?, &staged.secure, 0).await?.is_some() {
                usable += 1;
            }
        }
        assert_eq!(usable, 4, "the punchers of the four clients are usable after the stalled setups were closed");
        net.destroy().await
    })
    .await;
}

/// A dial waiting for a slot takes one that a staging ends with no
/// connection before a handshake queued behind that staging does, as the
/// CHANGELOG says (PEER-195's read of a2bd106).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_dial_takes_a_freed_slot_before_a_queued_handshake() {
    with_timeout("dial before queued handshake", 60, async {
        let log = event_log();
        let mut net = Net::start(2).await?;
        let mut peer_config = SwarmConfig::default();
        peer_config.dht = local_dht(net.bootstrap.clone(), false);
        peer_config.dht.dht.ephemeral = Some(true);
        let (_, peer, _peer_conns) = spawn_swarm(peer_config).await?;
        let peer_keys = peer.key_pair().clone();
        let peer_pk = peer_keys.public_key;
        peer.join([0x5b; 32], {
            let mut opts = JoinOpts::default();
            opts.server = false;
            opts
        })
        .await?;
        peer.flush().await?;
        let _held = wait_for("the peer's connection", async || {
            match tokio::time::timeout(Duration::from_millis(500), net.server_conns.recv()).await {
                Ok(Some(conn)) if conn.remote_public_key() == &peer_pk => Some(conn),
                _ => None,
            }
        })
        .await?;
        net.quiet().await?;

        // The connected peer's handshake takes the second slot, and a
        // handshake from a new client queues behind it, then a dial.
        let client = net.client.clone();
        let server_pk = net.server_pk;
        let addr0 = net.relays[0].relay_address.clone();
        let staging = tokio::spawn(async move { handshake_as(&client, server_pk, &addr0, peer_keys).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let client2 = net.client.clone();
        let addr1 = net.relays[1].relay_address.clone();
        let queued = tokio::spawn(async move { handshake_via(&client2, server_pk, &addr1).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let dialled = KeyPair::generate().public_key;
        let dialled_line = format!("connecting to peer pk={}", dialled[..4].iter().map(|b| format!("{b:02x}")).collect::<String>());
        net.server.join_peer(dialled).await?;
        let started = |log: &std::sync::Mutex<Vec<String>>| log.lock().unwrap().iter().any(|l| l.contains(&dialled_line));

        staging.await??;
        let woken = tokio::time::timeout(Duration::from_millis(500), async {
            while !started(&log) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        queued.abort();
        peer.destroy().await?;
        net.destroy().await?;
        assert!(woken.is_ok(), "the dial did not take the slot the staging freed, ahead of the queued handshake");
        Ok(())
    })
    .await;
}
