//! How a dial sends its PEER_HANDSHAKE, against Node's `hyperdht` server on
//! a local testnet that leaves the first handshakes it reads unanswered
//! (`tests/node/hyperdht-unanswering-server.js`), as a server that sheds a
//! handshake under load does.
//!
//! A dial sends the handshake again when it gets no answer, as Node's client
//! does with dht-rpc's default retries, 1 s apart, rather than spending one
//! long wait on it and failing: neither a server that sheds a handshake nor a
//! network that loses the packet sends anything back.
//!
//! And as Node's `findAndConnect`, a dial writes one handshake and sends that
//! same message through two relays at once, three when it is given relays,
//! and ends the other relays' requests once one relay's answer is read.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libudx::UdxRuntime;
use peeroxide_dht::hyperdht::{HyperDhtConfig, HyperDhtHandle, KeyPair, PeerConnection, spawn};
use peeroxide_dht::hyperdht_messages::{
    HandshakeMessage, MODE_REPLY, PEER_HANDSHAKE, decode_handshake_from_bytes,
    encode_handshake_to_bytes,
};
use peeroxide_dht::messages::{Ipv4Peer, Message, Response, decode_message, encode_response_to_bytes};
use peeroxide_dht::rpc::DhtConfig;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The Node server, stopped when dropped, with what it reports.
struct NodeServer {
    child: Child,
    _stdin: ChildStdin,
    lines: mpsc::UnboundedReceiver<Value>,
    bootstrap: u16,
    address: std::net::SocketAddr,
    public_key: [u8; 32],
}

/// A handshake the server read.
struct Handshake {
    noise: String,
    at_ms: u64,
    relayed: bool,
    /// The port of the node that passed it on, or of the dial.
    via: u16,
    answered: bool,
}

impl NodeServer {
    /// The server, leaving the first `unanswered` handshakes it reads
    /// unanswered, or every one for `"all"`.
    async fn start(unanswered: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let script =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/node/hyperdht-unanswering-server.js");
        let mut child = Command::new("node")
            .arg(script)
            .arg(unanswered)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("the server's output")?;
        let stdin = child.stdin.take().ok_or("the server's input")?;
        let (tx, mut lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    let _ = tx.send(value);
                }
            }
        });
        let ready = lines.recv().await.ok_or("the server stopped before it was ready")?;
        let port = |key: &str| {
            ready[key].as_u64().and_then(|port| u16::try_from(port).ok()).ok_or("a port")
        };
        let public_key: [u8; 32] = hex::decode(ready["publicKey"].as_str().ok_or("a key")?)?
            .try_into()
            .map_err(|_| "a 32-byte key")?;
        Ok(Self {
            address: format!("127.0.0.1:{}", port("serverPort")?).parse()?,
            bootstrap: port("bootstrap")?,
            child,
            _stdin: stdin,
            lines,
            public_key,
        })
    }

    fn handshake(line: &Value) -> Result<Option<Handshake>, Box<dyn std::error::Error>> {
        if line["event"] != "handshake" {
            return Ok(None);
        }
        Ok(Some(Handshake {
            noise: line["noise"].as_str().ok_or("a noise digest")?.to_string(),
            at_ms: line["at"].as_u64().ok_or("a time")?,
            relayed: line["relayed"].as_bool().ok_or("whether it was relayed")?,
            via: line["via"].as_u64().and_then(|port| u16::try_from(port).ok()).ok_or("a port")?,
            answered: line["answered"].as_bool().ok_or("whether it was answered")?,
        }))
    }

    /// The first `count` handshakes the server read, in order.
    async fn handshakes(
        &mut self,
        count: usize,
    ) -> Result<Vec<Handshake>, Box<dyn std::error::Error>> {
        let mut read = Vec::new();
        while read.len() < count {
            let line = self.lines.recv().await.ok_or("the server stopped")?;
            read.extend(Self::handshake(&line)?);
        }
        Ok(read)
    }

    /// Every handshake the server read so far, and those it reads within
    /// `wait`, in order.
    async fn handshakes_within(
        &mut self,
        wait: Duration,
    ) -> Result<Vec<Handshake>, Box<dyn std::error::Error>> {
        let until = tokio::time::Instant::now() + wait;
        let mut read = Vec::new();
        while let Ok(line) = tokio::time::timeout_at(until, self.lines.recv()).await {
            read.extend(Self::handshake(&line.ok_or("the server stopped")?)?);
        }
        Ok(read)
    }
}

impl Drop for NodeServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn client(
    rt: &UdxRuntime,
    bootstrap: Vec<String>,
) -> Result<HyperDhtHandle, Box<dyn std::error::Error>> {
    let mut dht = DhtConfig::default();
    dht.bootstrap = bootstrap;
    dht.host = "127.0.0.1".to_string();
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    let (_task, handle, _events) = spawn(rt, config).await?;
    Ok(handle)
}

/// A client on the server's testnet, with its routing table filled.
async fn client_on(
    rt: &UdxRuntime,
    server: &NodeServer,
) -> Result<HyperDhtHandle, Box<dyn std::error::Error>> {
    let client = client(rt, vec![format!("127.0.0.1:{}", server.bootstrap)]).await?;
    client.bootstrapped().await?;
    Ok(client)
}

/// The server left the first `unanswered` handshakes unanswered and
/// answered the next, which was the same message sent again, and all came
/// `relayed` or straight from the dial. The copy came within 3 s of the
/// first: Node's client sends it again after 1 s, and 3 s leaves a loaded
/// machine room while telling a resend apart from a dial that waits out one
/// long try.
async fn resent_and_answered(
    server: &mut NodeServer,
    unanswered: usize,
    relayed: bool,
) -> TestResult {
    let read = server.handshakes(unanswered + 1).await?;
    for handshake in &read {
        assert_eq!(handshake.relayed, relayed, "relayed: {}", handshake.relayed);
        assert_eq!(handshake.noise, read[0].noise, "every copy is the first handshake");
    }
    for handshake in &read[..unanswered] {
        assert!(!handshake.answered, "the server leaves the first handshakes unanswered");
    }
    assert!(read[unanswered].answered, "and answers the next");
    let gap = read[unanswered].at_ms - read[0].at_ms;
    assert!(gap < 3_000, "sent again {gap} ms after the first");
    Ok(())
}

async fn reads_hello(connection: &mut PeerConnection) -> TestResult {
    let data = tokio::time::timeout(Duration::from_secs(10), connection.stream.read())
        .await??
        .ok_or("the connection closed with no data")?;
    assert_eq!(String::from_utf8_lossy(&data), "hello from node");
    Ok(())
}

async fn within_60_s(test: impl std::future::Future<Output = TestResult>) {
    match tokio::time::timeout(Duration::from_secs(60), test).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{e}"),
        Err(_) => panic!("timed out after 60 s"),
    }
}

fn address_of(socket: &UdpSocket) -> Result<Ipv4Peer, Box<dyn std::error::Error>> {
    let addr = socket.local_addr()?;
    Ok(Ipv4Peer { host: addr.ip().to_string(), port: addr.port() })
}

/// A handshake request a relay got: when, and the sha256 of its Noise
/// message, as the server reports it.
struct Relayed {
    at: Instant,
    noise: String,
}

/// A relay given to a dial, at `socket`, that reads the handshake requests
/// it gets and answers each as `answer` makes the reply's value, or not at
/// all for `None`.
fn stand_in_relay(
    socket: UdpSocket,
    answer: impl Fn() -> Option<Vec<u8>> + Send + 'static,
) -> (Arc<Mutex<Vec<Relayed>>>, tokio::task::JoinHandle<()>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&got);
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            let Ok(Message::Request(req)) = decode_message(&buf[..len]) else {
                continue;
            };
            if req.internal || req.command != PEER_HANDSHAKE {
                continue;
            }
            let Some(handshake) =
                req.value.as_deref().and_then(|value| decode_handshake_from_bytes(value).ok())
            else {
                continue;
            };
            let noise = hex::encode(Sha256::digest(&handshake.noise));
            seen.lock().expect("requests lock").push(Relayed { at: Instant::now(), noise });
            let Some(value) = answer() else {
                continue;
            };
            let response = Response {
                tid: req.tid,
                to: Ipv4Peer { host: from.ip().to_string(), port: from.port() },
                id: None,
                token: None,
                closer_nodes: vec![],
                error: 0,
                value: Some(value),
            };
            if let Ok(bytes) = encode_response_to_bytes(&response) {
                let _ = socket.send_to(&bytes, from).await;
            }
        }
    });
    (got, task)
}

/// A dial straight to the server's address.
#[tokio::test]
async fn a_dial_sends_a_handshake_left_unanswered_again_and_connects() {
    within_60_s(async {
        let mut server = NodeServer::start("1").await?;
        let rt = UdxRuntime::new()?;
        let client = client(&rt, vec![]).await?;
        let mut connection =
            client.connect_to(&KeyPair::generate(), server.public_key, server.address, &rt).await?;
        reads_hello(&mut connection).await?;
        resent_and_answered(&mut server, 1, false).await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

/// A dial that finds the server on the testnet and reaches it through the
/// nodes holding its announce, which pass the handshake on each time it is
/// sent. The server leaves both copies the dial sends at once unanswered.
#[tokio::test]
async fn a_relayed_dial_sends_a_handshake_left_unanswered_again_and_connects() {
    within_60_s(async {
        let mut server = NodeServer::start("2").await?;
        let rt = UdxRuntime::new()?;
        let client = client_on(&rt, &server).await?;
        let mut connection = client.connect(&KeyPair::generate(), server.public_key, &rt).await?;
        reads_hello(&mut connection).await?;
        resent_and_answered(&mut server, 2, true).await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

/// The dial sends its one handshake through both nodes holding the
/// server's announce at once: the server reads the same message through
/// each within 500 ms, where a resend comes after 1 s, leaves the first
/// unanswered and answers the other, and then reads no more copies for 3 s,
/// past the first's resends, once the dial has ended its request.
#[tokio::test]
async fn a_dial_sends_one_handshake_through_two_relays_at_once() {
    within_60_s(async {
        let mut server = NodeServer::start("1").await?;
        let rt = UdxRuntime::new()?;
        let client = client_on(&rt, &server).await?;
        let mut connection = client.connect(&KeyPair::generate(), server.public_key, &rt).await?;
        reads_hello(&mut connection).await?;
        let read = server.handshakes_within(Duration::from_secs(3)).await?;
        assert_eq!(read.len(), 2, "the server read {} copies", read.len());
        assert!(read[0].relayed && read[1].relayed, "both came through relays");
        assert_ne!(read[0].via, read[1].via, "through two relays");
        assert_eq!(read[1].noise, read[0].noise, "one handshake");
        let gap = read[1].at_ms - read[0].at_ms;
        assert!(gap < 500, "the second relay passed it on {gap} ms after the first");
        assert!(!read[0].answered && read[1].answered);
        client.destroy().await?;
        Ok(())
    })
    .await;
}

/// Through two nodes that pass the handshake on to a server that answers
/// none, the dial gives up after the four tries each relay gets at once,
/// about 4 s as Node's client does, where one relay after the other takes
/// 8 s; 6 s leaves a loaded machine room. Each relay passed on the same
/// message four times.
#[tokio::test]
async fn a_dial_through_two_silent_relays_gives_up_as_node_does() {
    within_60_s(async {
        let mut server = NodeServer::start("all").await?;
        let rt = UdxRuntime::new()?;
        let client = client_on(&rt, &server).await?;
        let started = Instant::now();
        let dialed = client.connect(&KeyPair::generate(), server.public_key, &rt).await;
        let took = started.elapsed();
        assert!(dialed.is_err(), "no handshake was answered, yet the dial connected");
        assert!(took < Duration::from_secs(6), "the dial gave up after {took:?}");
        let read = server.handshakes_within(Duration::from_millis(500)).await?;
        let noises: BTreeSet<&str> = read.iter().map(|h| h.noise.as_str()).collect();
        assert_eq!(noises.len(), 1, "{} handshakes", noises.len());
        let mut copies: BTreeMap<u16, usize> = BTreeMap::new();
        for handshake in &read {
            *copies.entry(handshake.via).or_default() += 1;
        }
        assert_eq!(copies.values().copied().collect::<Vec<_>>(), vec![4, 4], "copies per relay");
        client.destroy().await?;
        Ok(())
    })
    .await;
}

/// A dial given a relay that never answers, as a stale announced relay
/// would, looks the server up beside it: it connects through the nodes
/// holding the announce in under 3 s, well before the given relay's four
/// tries, 4 s, are spent, as Node's dial does with `relayAddresses`. The
/// given relay got the same message the server read, and none after the
/// dial connected.
#[tokio::test]
async fn a_dial_looks_the_server_up_beside_a_given_relay() {
    within_60_s(async {
        let mut server = NodeServer::start("0").await?;
        let rt = UdxRuntime::new()?;
        let client = client_on(&rt, &server).await?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let given = address_of(&socket)?;
        let (got, relay) = stand_in_relay(socket, || None);
        let started = Instant::now();
        let mut connection = client
            .connect_with_nodes(&KeyPair::generate(), server.public_key, &[given], &rt)
            .await?;
        let connected = Instant::now();
        assert!(
            connected - started < Duration::from_secs(3),
            "connected after {:?}",
            connected - started
        );
        reads_hello(&mut connection).await?;
        let read = server.handshakes(1).await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let got = std::mem::take(&mut *got.lock().expect("requests lock"));
        assert!(!got.is_empty(), "the given relay was sent no handshake");
        for request in &got {
            assert_eq!(request.noise, read[0].noise, "the given relay got another handshake");
            assert!(request.at < connected, "the given relay was sent it after the dial connected");
        }
        relay.abort();
        client.destroy().await?;
        Ok(())
    })
    .await;
}

/// A given relay answers the dial's handshake at once, well before the
/// server's answer through the nodes holding its announce can come, with a
/// reply whose Noise message does not read, as a relay that makes one up
/// would. The dial reads the server's own reply to the same handshake after
/// it, and connects.
#[tokio::test]
async fn a_reply_that_does_not_read_leaves_the_handshake_to_the_server() {
    within_60_s(async {
        let mut server = NodeServer::start("0").await?;
        let rt = UdxRuntime::new()?;
        let client = client_on(&rt, &server).await?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let given = address_of(&socket)?;
        let made_up = encode_handshake_to_bytes(&HandshakeMessage {
            mode: MODE_REPLY,
            noise: vec![0x5a; 96],
            peer_address: None,
            relay_address: None,
        })?;
        let (got, relay) = stand_in_relay(socket, move || Some(made_up.clone()));
        let mut connection = client
            .connect_with_nodes(&KeyPair::generate(), server.public_key, &[given], &rt)
            .await?;
        reads_hello(&mut connection).await?;
        let read = server.handshakes(1).await?;
        let got = std::mem::take(&mut *got.lock().expect("requests lock"));
        assert_eq!(got.len(), 1, "the given relay answered {} handshakes", got.len());
        assert_eq!(got[0].noise, read[0].noise, "one handshake");
        relay.abort();
        client.destroy().await?;
        Ok(())
    })
    .await;
}
