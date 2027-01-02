//! A dial sends its PEER_HANDSHAKE again when the server leaves it
//! unanswered, as Node's client does with dht-rpc's default retries, 1 s
//! apart, rather than spending one long wait on it and failing. A server
//! that sheds a handshake under load sends nothing back, and neither does the
//! network when it loses the packet.
//!
//! The server is Node's `hyperdht`, on a local testnet, leaving the first
//! handshake it reads unanswered (`tests/node/hyperdht-unanswering-server.js`).

use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide_dht::hyperdht::{HyperDhtConfig, HyperDhtHandle, KeyPair, PeerConnection, spawn};
use peeroxide_dht::rpc::DhtConfig;
use serde_json::Value;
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
    answered: bool,
}

impl NodeServer {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let script =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/node/hyperdht-unanswering-server.js");
        let mut child = Command::new("node")
            .arg(script)
            .arg("1")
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

    /// The first `count` handshakes the server read, in order.
    async fn handshakes(
        &mut self,
        count: usize,
    ) -> Result<Vec<Handshake>, Box<dyn std::error::Error>> {
        let mut read = Vec::new();
        while read.len() < count {
            let line = self.lines.recv().await.ok_or("the server stopped")?;
            if line["event"] == "handshake" {
                read.push(Handshake {
                    noise: line["noise"].as_str().ok_or("a noise digest")?.to_string(),
                    at_ms: line["at"].as_u64().ok_or("a time")?,
                    relayed: line["relayed"].as_bool().ok_or("whether it was relayed")?,
                    answered: line["answered"].as_bool().ok_or("whether it was answered")?,
                });
            }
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

/// The server left the first handshake unanswered and answered the second,
/// which was the same message sent again, and both came `relayed` or
/// straight from the dial. The copy came within 3 s of the first: Node's
/// client sends it again after 1 s, and 3 s leaves a loaded machine room
/// while telling a resend apart from a dial that waits out one long try.
async fn resent_and_answered(server: &mut NodeServer, relayed: bool) -> TestResult {
    let read = server.handshakes(2).await?;
    for handshake in &read {
        assert_eq!(handshake.relayed, relayed, "relayed: {}", handshake.relayed);
    }
    assert!(!read[0].answered, "the server leaves the first handshake unanswered");
    assert!(read[1].answered, "and answers the next");
    assert_eq!(read[1].noise, read[0].noise, "the next is the first handshake sent again");
    let gap = read[1].at_ms - read[0].at_ms;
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

/// A dial straight to the server's address.
#[tokio::test]
async fn a_dial_sends_a_handshake_left_unanswered_again_and_connects() {
    within_60_s(async {
        let mut server = NodeServer::start().await?;
        let rt = UdxRuntime::new()?;
        let client = client(&rt, vec![]).await?;
        let mut connection =
            client.connect_to(&KeyPair::generate(), server.public_key, server.address, &rt).await?;
        reads_hello(&mut connection).await?;
        resent_and_answered(&mut server, false).await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

/// A dial that finds the server on the testnet and reaches it through a
/// node holding its announce, which passes the handshake on each time it is
/// sent.
#[tokio::test]
async fn a_relayed_dial_sends_a_handshake_left_unanswered_again_and_connects() {
    within_60_s(async {
        let mut server = NodeServer::start().await?;
        let rt = UdxRuntime::new()?;
        let client = client(&rt, vec![format!("127.0.0.1:{}", server.bootstrap)]).await?;
        client.bootstrapped().await?;
        let mut connection = client.connect(&KeyPair::generate(), server.public_key, &rt).await?;
        reads_hello(&mut connection).await?;
        resent_and_answered(&mut server, true).await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}
