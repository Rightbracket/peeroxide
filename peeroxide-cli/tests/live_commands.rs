//! Live integration tests — requires internet access to the public HyperDHT network.
//!
//! Run with: `cargo test -p peeroxide-cli --test live_commands -- --ignored`

#![deny(clippy::all)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

fn bin_path() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("peeroxide")
}

fn kill_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn unique_topic() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("peeroxide-live-test-{ts}")
}

/// Reads `pipe` to its end in the background, so the child never blocks on a
/// full pipe and a failure can show what the child printed.
fn collect(
    mut pipe: impl tokio::io::AsyncRead + Unpin + Send + 'static,
) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf).await;
        buf
    })
}

#[tokio::test]
#[ignore = "requires internet — lookup on public HyperDHT"]
async fn test_live_lookup() {
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        let topic = unique_topic();

        let output = tokio::task::spawn_blocking(move || {
            Command::new(bin_path())
                .args([
                    "--no-default-config", "--public",
                    "lookup", &topic, "--json",
                ])
                .output()
                .expect("failed to run lookup")
        })
        .await
        .unwrap();

        assert!(
            output.status.success(),
            "live lookup failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    })
    .await;

    assert!(result.is_ok(), "test_live_lookup timed out after 60s");
}

#[tokio::test]
#[ignore = "requires internet — announce+lookup on public HyperDHT"]
async fn test_live_announce_then_lookup() {
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        let topic = unique_topic();

        let mut announce = Command::new(bin_path())
            .args([
                "--no-default-config", "--public",
                "announce", &topic, "--duration", "30",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn announce");

        tokio::time::sleep(Duration::from_secs(10)).await;

        let topic_clone = topic.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(bin_path())
                .args([
                    "--no-default-config", "--public",
                    "lookup", &topic_clone, "--json",
                ])
                .output()
                .expect("failed to run lookup")
        })
        .await
        .unwrap();

        kill_child(&mut announce);

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "live lookup failed: {stderr}"
        );

        assert!(
            stdout.contains("\"peers_found\""),
            "expected peer data in output.\nstdout: {stdout}\nstderr: {stderr}"
        );
    })
    .await;

    assert!(result.is_ok(), "test_live_announce_then_lookup timed out after 60s");
}

/// Limits for the two halves of the dd round trip, each what the command
/// allows itself plus 30 s for its DHT bootstrap, so a slow network passes
/// and only a hang fails. The put gives each of its two puts, the data chunk
/// and then the root, 30 s. The get runs with `--timeout 30`, which gives its
/// root lookup and its data lookup 30 s each, and a data chunk that failed up to
/// 3 need-list rounds of 30 s each before the get gives up; its closing put, the
/// empty need list that tells the sender it is done, shares the bootstrap's 30 s.
const DD_PUT_LIMIT: Duration = Duration::from_secs(90);
const DD_GET_LIMIT: Duration = Duration::from_secs(180);

#[tokio::test]
#[ignore = "requires internet — dd roundtrip on public HyperDHT"]
async fn test_live_dd_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let msg_path = dir.path().join("live-msg.txt");
    std::fs::write(&msg_path, b"live dd test message").unwrap();

    // The put stays up for as long as the get may run, so a get that asks for
    // a chunk again still has a sender to answer it.
    let put_ttl = DD_GET_LIMIT.as_secs().to_string();
    let put_started = Instant::now();
    let mut put = tokio::process::Command::new(bin_path())
        .args(["--no-default-config", "--public", "dd", "put"])
        .arg(&msg_path)
        .args(["--ttl", &put_ttl])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("failed to spawn dd put");
    let put_stderr = collect(put.stderr.take().unwrap());
    let mut put_stdout = tokio::io::BufReader::new(put.stdout.take().unwrap()).lines();

    let pickup_key = tokio::time::timeout(DD_PUT_LIMIT, async {
        while let Ok(Some(line)) = put_stdout.next_line().await {
            let trimmed = line.trim();
            if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(trimmed.to_string());
            }
        }
        None
    })
    .await;
    let put_time = put_started.elapsed();
    let pickup_key = match pickup_key {
        Ok(Some(key)) => key,
        outcome => {
            let _ = put.kill().await;
            let stderr = put_stderr.await.unwrap_or_default();
            let what = match outcome {
                Err(_) => format!(
                    "did not print its pickup key within {}s",
                    DD_PUT_LIMIT.as_secs()
                ),
                Ok(_) => "exited without printing its pickup key".to_string(),
            };
            panic!(
                "dd put {what}\n--- dd put stderr ---\n{}",
                String::from_utf8_lossy(&stderr)
            );
        }
    };

    // The pickup key is printed only after the root put has returned, and the
    // get retries the root for 30 s, so the get starts at once.
    let get_started = Instant::now();
    let mut get = tokio::process::Command::new(bin_path())
        .args([
            "--no-default-config", "--public",
            "dd", "get", &pickup_key,
            "--timeout", "30",
            "--no-ack",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("failed to spawn dd get");
    let get_stdout = collect(get.stdout.take().unwrap());
    let get_stderr = collect(get.stderr.take().unwrap());
    let get_status = tokio::time::timeout(DD_GET_LIMIT, get.wait()).await;
    let get_time = get_started.elapsed();
    if get_status.is_err() {
        let _ = get.kill().await;
    }
    let _ = put.kill().await;

    let pickup_stdout = String::from_utf8_lossy(&get_stdout.await.unwrap_or_default()).into_owned();
    let pickup_stderr = String::from_utf8_lossy(&get_stderr.await.unwrap_or_default()).into_owned();
    eprintln!(
        "dd put printed its pickup key after {:.1}s; dd get ran for {:.1}s",
        put_time.as_secs_f64(),
        get_time.as_secs_f64()
    );

    let Ok(get_status) = get_status else {
        panic!(
            "dd get did not exit within {}s\n--- dd get stderr ---\n{pickup_stderr}",
            DD_GET_LIMIT.as_secs()
        );
    };
    assert!(
        get_status.expect("failed to wait for dd get").success(),
        "live dd get failed: {pickup_stderr}"
    );

    assert_eq!(
        pickup_stdout, "live dd test message",
        "get content mismatch.\nstdout: {pickup_stdout}\nstderr: {pickup_stderr}"
    );
}

#[tokio::test]
#[ignore = "requires internet — cp file transfer on public HyperDHT"]
async fn test_live_cp_send_recv() {
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        let dir = tempfile::tempdir().unwrap();
        let send_path = dir.path().join("testfile.dat");
        let content = b"peeroxide cp live integration test content";
        std::fs::write(&send_path, content).unwrap();

        let recv_path = dir.path().join("received.dat");
        let send_path_str = send_path.to_str().unwrap().to_string();

        let mut send_child = Command::new(bin_path())
            .args([
                "--no-default-config", "--public",
                "cp", "send", &send_path_str,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn cp send");

        let stdout = send_child.stdout.take().unwrap();
        let topic = tokio::task::spawn_blocking(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let line = line.unwrap_or_default();
                let trimmed = line.trim();
                if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(trimmed.to_string());
                }
            }
            None
        })
        .await
        .unwrap();

        let topic = topic.expect("cp send did not output topic");

        tokio::time::sleep(Duration::from_secs(5)).await;

        let recv_path_str = recv_path.to_str().unwrap().to_string();
        let recv_output = tokio::task::spawn_blocking(move || {
            Command::new(bin_path())
                .args([
                    "--no-default-config", "--public",
                    "cp", "recv", &topic, &recv_path_str,
                    "--yes",
                    "--timeout", "30",
                ])
                .output()
                .expect("failed to run cp recv")
        })
        .await
        .unwrap();

        kill_child(&mut send_child);

        let recv_stderr = String::from_utf8_lossy(&recv_output.stderr);
        assert!(
            recv_output.status.success(),
            "live cp recv failed: {recv_stderr}"
        );

        let received = std::fs::read(&recv_path).expect("received file not found");
        assert_eq!(
            received, content,
            "received file content doesn't match.\nstderr: {recv_stderr}"
        );
    })
    .await;

    assert!(result.is_ok(), "test_live_cp_send_recv timed out after 60s");
}

/// Honest non-LAN gate: forces `local_connection=false` so the receiver
/// cannot fall back to the same-host loopback shortcut, so the two peers on
/// this host must connect through a holepunch over the public DHT. On a
/// network where that can work the test requires the toggle to engage, the
/// transfer to succeed and the received bytes to match the sent ones,
/// proving the Phase 3 holepunch flow end-to-end on the public DHT.
///
/// Both peers sit behind this host's NAT. Where that NAT gives each
/// destination a new port, as some VPN exits do, both are behind
/// random-class NATs, a pair no holepunch can join: Node's `hyperdht` gives
/// such a dial up with `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`. There the test
/// instead requires each punch to be given up at once, by the receiver as
/// Node does or by the sender first, and the receiver to end on its own
/// timeout, and passes with a notice that no holepunch was proven. It takes that
/// branch only when the relays reported the sender at more than one port,
/// which the NAT classifier under test does not decide, so a classifier that
/// wrongly finds a port-keeping NAT random still fails the test.
#[tokio::test]
#[ignore = "requires internet — non-LAN holepunch gate, Phase 3"]
async fn test_live_cp_send_recv_no_lan() {
    let result = tokio::time::timeout(Duration::from_secs(90), async {
        let dir = tempfile::tempdir().unwrap();
        let send_path = dir.path().join("testfile.dat");
        let content = b"peeroxide cp live no-LAN gate content";
        std::fs::write(&send_path, content).unwrap();

        let recv_path = dir.path().join("received.dat");
        let send_path_str = send_path.to_str().unwrap().to_string();

        let mut send_child = Command::new(bin_path())
            .args([
                "--no-default-config", "--public",
                "cp", "send", &send_path_str,
            ])
            .env("PEEROXIDE_LOCAL_CONNECTION", "false")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn cp send");

        let stdout = send_child.stdout.take().unwrap();
        let topic = tokio::task::spawn_blocking(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let line = line.unwrap_or_default();
                let trimmed = line.trim();
                if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(trimmed.to_string());
                }
            }
            None
        })
        .await
        .unwrap();

        let topic = topic.expect("cp send did not output topic");

        // Wait longer than the LAN-shortcut variant because the no-LAN
        // path can't fast-resolve via loopback; we need the sender's
        // announce to fully propagate before recv attempts lookup.
        tokio::time::sleep(Duration::from_secs(15)).await;

        let recv_path_str = recv_path.to_str().unwrap().to_string();
        let recv_path_for_assert = recv_path.clone();
        let recv_output = tokio::task::spawn_blocking(move || {
            Command::new(bin_path())
                .args([
                    "--no-default-config", "--public",
                    "cp", "recv", &topic, &recv_path_str,
                    "--yes",
                    "--timeout", "45",
                ])
                .env("PEEROXIDE_LOCAL_CONNECTION", "false")
                .env("RUST_LOG", "peeroxide_dht=debug")
                .env("NO_COLOR", "1")
                .output()
                .expect("failed to run cp recv")
        })
        .await
        .unwrap();

        kill_child(&mut send_child);

        let recv_stderr = String::from_utf8_lossy(&recv_output.stderr);

        // The recv must have rejected the loopback shortcut. Look for
        // either `same_host=false` (LAN-shortcut explicitly disabled) or
        // a non-loopback dial target. NOT seeing these means the toggle
        // didn't take effect.
        let disabled_lan_shortcut = recv_stderr.contains("same_host=false");
        let attempted_non_loopback = recv_stderr.contains("connect_addr=")
            && !recv_stderr.contains("connect_addr=127.0.0.1:");

        assert!(
            disabled_lan_shortcut || attempted_non_loopback,
            "local_connection=false toggle did not engage; expected `same_host=false` \
             or non-loopback `connect_addr` in stderr.\n--- stderr ---\n{recv_stderr}"
        );

        if !recv_output.status.success() {
            let sender_ports = sender_ports_by_host(&recv_stderr);
            assert!(
                sender_ports.values().any(|ports| ports.len() > 1),
                "live cp recv (no-LAN, Phase 3 holepunch) failed.\n--- stderr ---\n{recv_stderr}"
            );
            // A server behind a random-class NAT may give the punch up first,
            // as Node's `server.js` does when its own NAT will not settle.
            assert!(
                recv_stderr.contains("double randomized NATs, giving up the holepunch")
                    || recv_stderr.contains("server aborted the holepunch"),
                "the relays reported the sender at {sender_ports:?}, so both peers are behind \
                 this host's port-randomizing NAT, but the receiver did not give its punch up \
                 as Node does.\n--- stderr ---\n{recv_stderr}"
            );
            assert!(
                !recv_stderr.contains("punch deadline elapsed"),
                "the receiver waited out its punch deadline on a pair that cannot punch.\n\
                 --- stderr ---\n{recv_stderr}"
            );
            assert!(
                recv_stderr.contains("error: sender not found within")
                    && !recv_stderr.contains("panicked"),
                "cp recv failed for another reason than finding no sender it could reach.\n\
                 --- stderr ---\n{recv_stderr}"
            );
            // The test harness holds back a passing test's printed output;
            // this goes to stderr itself so the suite's output shows it.
            let _ = writeln!(
                std::io::stderr(),
                "note: test_live_cp_send_recv_no_lan proved no holepunch: the relays \
                 reported the sender at {sender_ports:?}, so this host's NAT gives each \
                 destination a new port, and the receiver gave its punches up as Node's \
                 hyperdht does"
            );
            return;
        }

        let received = std::fs::read(&recv_path_for_assert)
            .expect("recv output file not found despite recv exiting 0");
        assert_eq!(
            received, content,
            "received file content does not match sent content.\n--- stderr ---\n{recv_stderr}"
        );
    })
    .await;

    assert!(result.is_ok(), "test_live_cp_send_recv_no_lan timed out after 90s");
}

/// The ports the relays reported the sender at, by host, from the
/// receiver's `handshake complete` debug lines.
fn sender_ports_by_host(recv_stderr: &str) -> BTreeMap<String, BTreeSet<u16>> {
    let mut seen: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    for line in recv_stderr
        .lines()
        .filter(|line| line.contains("handshake complete, deciding connection path"))
    {
        let Some(address) = line
            .split_whitespace()
            .find_map(|field| field.strip_prefix("server_address="))
        else {
            continue;
        };
        let Some((host, port)) = address.rsplit_once(':') else {
            continue;
        };
        if let Ok(port) = port.parse() {
            seen.entry(host.to_string()).or_default().insert(port);
        }
    }
    seen
}

/// Force the data path through a blind-relay by advertising `relay_through` from the
/// send (server) side via the `PEEROXIDE_FORCE_RELAY` env var. The placeholder uses a
/// zero pubkey + `8.8.8.8:49737`, which is intentionally unreachable as a blind-relay
/// endpoint — the test asserts that:
///
///   1. The recv (client) honors the advertised `relay_through` (does NOT successfully
///      fall through to direct/holepunch when relay is mandated).
///   2. The recv exits non-zero — failure mode is the relay attempt, not topic lookup
///      or some unrelated path.
///
/// This wires the env var end-to-end. A real public relay pubkey + addr (once we find
/// one via the hunt script) can be substituted to flip this from "fail cleanly" to
/// "succeed via relay."
#[tokio::test]
#[ignore = "requires internet — force-relay wiring against placeholder, expected fail"]
async fn test_live_cp_send_recv_force_relay() {
    let placeholder_pk = "0".repeat(64);
    let placeholder_relay = format!("{placeholder_pk}@8.8.8.8:49737");

    let result = tokio::time::timeout(Duration::from_secs(90), async {
        let dir = tempfile::tempdir().unwrap();
        let send_path = dir.path().join("testfile.dat");
        let content = b"peeroxide cp force-relay placeholder content";
        std::fs::write(&send_path, content).unwrap();

        let recv_path = dir.path().join("received.dat");
        let send_path_str = send_path.to_str().unwrap().to_string();

        let mut send_child = Command::new(bin_path())
            .args([
                "--no-default-config", "--public",
                "cp", "send", &send_path_str,
            ])
            .env("PEEROXIDE_FORCE_RELAY", &placeholder_relay)
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn cp send");

        let stdout = send_child.stdout.take().unwrap();
        let topic = tokio::task::spawn_blocking(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let line = line.unwrap_or_default();
                let trimmed = line.trim();
                if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(trimmed.to_string());
                }
            }
            None
        })
        .await
        .unwrap();

        let topic = topic.expect("cp send did not output topic");

        tokio::time::sleep(Duration::from_secs(15)).await;

        let recv_path_str = recv_path.to_str().unwrap().to_string();
        let recv_output = tokio::task::spawn_blocking(move || {
            Command::new(bin_path())
                .args([
                    "--no-default-config", "--public",
                    "cp", "recv", &topic, &recv_path_str,
                    "--yes",
                    "--timeout", "30",
                ])
                .env("RUST_LOG", "peeroxide_dht=debug,peeroxide=debug")
                .env("NO_COLOR", "1")
                .output()
                .expect("failed to run cp recv")
        })
        .await
        .unwrap();

        kill_child(&mut send_child);

        let recv_stderr = String::from_utf8_lossy(&recv_output.stderr);

        assert!(
            !recv_output.status.success(),
            "recv unexpectedly succeeded against 8.8.8.8 placeholder relay; \
             either the relay path was bypassed (a regression) or 8.8.8.8 ran a \
             blind-relay (extremely unlikely).\n--- stderr ---\n{recv_stderr}"
        );

        let relay_path_engaged = recv_stderr.contains("relay_through")
            || recv_stderr.contains("relay_connection")
            || recv_stderr.contains("BlindRelayClient")
            || recv_stderr.contains("8.8.8.8");

        assert!(
            relay_path_engaged,
            "recv stderr shows no evidence of relay-path engagement against the \
             placeholder; PEEROXIDE_FORCE_RELAY may not be plumbed through to the \
             handshake.\n--- stderr ---\n{recv_stderr}"
        );
    })
    .await;

    assert!(
        result.is_ok(),
        "test_live_cp_send_recv_force_relay timed out after 90s"
    );
}
