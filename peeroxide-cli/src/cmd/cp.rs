use clap::{Args, Subcommand};
use peeroxide::{spawn, JoinOpts, SwarmConfig, SwarmHandle};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::signal;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::config::ResolvedConfig;
use super::{apply_force_relay_env, build_dht_config, parse_topic, to_hex};

/// The most a `cp` connection holds for its reader. The receiver writes what
/// it reads to a disk, which can be slower than the network, and both ends
/// take a connection from a peer they need not trust: without a limit, the
/// remote could have the connection hold whatever it sends.
const READ_BUFFER_LIMIT: Option<u32> = Some(peeroxide_dht::hyperdht::DEFAULT_READ_BUFFER_LIMIT);

const CHUNK_SIZE: usize = 65536;

/// The least time from the start of one lookup for the sender to the start
/// of the next, while `cp recv` waits for it.
const LOOKUP_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Subcommand)]
pub enum CpCommands {
    /// Send a file to a peer
    Send(SendArgs),
    /// Receive a file from a peer
    Recv(RecvArgs),
}

#[derive(Args)]
pub struct SendArgs {
    /// File path or - for stdin
    file: String,

    /// Topic (64-char hex or plaintext); random if omitted
    topic: Option<String>,

    /// Override filename in metadata header
    #[arg(long)]
    name: Option<String>,

    /// Stay alive for multiple transfers (sequential)
    #[arg(long)]
    keep_alive: bool,

    /// Show transfer progress bar
    #[arg(long)]
    progress: bool,
}

#[derive(Args)]
pub struct RecvArgs {
    /// Topic from the sender
    topic: String,

    /// Destination path, directory, or - for stdout
    dest: Option<String>,

    /// Skip confirmation prompt
    #[arg(long)]
    yes: bool,

    /// Allow overwriting existing files
    #[arg(long)]
    force: bool,

    /// Timeout in seconds waiting for sender (default: 60)
    #[arg(long, default_value_t = 60)]
    timeout: u64,

    /// Show transfer progress bar
    #[arg(long)]
    progress: bool,
}

pub async fn run(cmd: CpCommands, cfg: &ResolvedConfig) -> i32 {
    match cmd {
        CpCommands::Send(args) => run_send(args, cfg).await,
        CpCommands::Recv(args) => run_recv(args, cfg).await,
    }
}

async fn run_send(args: SendArgs, cfg: &ResolvedConfig) -> i32 {
    if args.file == "-" && args.keep_alive {
        eprintln!("error: --keep-alive is incompatible with stdin (-)");
        return 1;
    }

    let (file_size, file_name) = if args.file == "-" {
        (None, args.name.clone().unwrap_or_else(|| "stdin".to_string()))
    } else {
        let path = PathBuf::from(&args.file);
        if !path.exists() {
            eprintln!("error: file not found: {}", args.file);
            return 1;
        }
        let metadata = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("error: cannot read file: {e}");
                return 1;
            }
        };
        let name = args.name.clone().unwrap_or_else(|| {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
        });
        (Some(metadata.len()), name)
    };

    let topic = match &args.topic {
        Some(t) => parse_topic(t),
        None => {
            let mut bytes = [0u8; 32];
            use rand::RngCore;
            rand::rng().fill_bytes(&mut bytes);
            bytes
        }
    };

    let topic_hex = to_hex(&topic);
    let topic_display = match &args.topic {
        Some(t) if t.len() == 64 && hex::decode(t).is_ok() => topic_hex.clone(),
        Some(t) => t.clone(),
        None => topic_hex.clone(),
    };

    let dht_config = build_dht_config(cfg);
    let mut swarm_config = SwarmConfig::default();
    swarm_config.dht = dht_config;
    swarm_config.read_buffer_limit = READ_BUFFER_LIMIT;
    // PEEROXIDE_LOCAL_CONNECTION=false disables the same-NAT LAN-shortcut.
    // Used by `test_live_cp_send_recv_no_lan` to force the real network path.
    if std::env::var("PEEROXIDE_LOCAL_CONNECTION").as_deref() == Ok("false") {
        swarm_config.local_connection = false;
    }
    if !apply_force_relay_env(&mut swarm_config) {
        return 1;
    }

    let (task, handle, mut conn_rx) = match spawn(swarm_config).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: failed to start swarm: {e}");
            return 1;
        }
    };

    let mut join_opts = JoinOpts::default();
    join_opts.client = false;
    if let Err(e) = handle.join(topic, join_opts).await {
        eprintln!("error: failed to join topic: {e}");
        return 1;
    }

    if let Err(e) = handle.flush().await {
        eprintln!("error: flush failed: {e}");
        return 1;
    }

    println!("{topic_display}");

    let size_display = file_size
        .map(format_size)
        .unwrap_or_else(|| "unknown size".to_string());
    eprintln!("CP SEND {file_name} ({size_display})");
    eprintln!("  topic: {topic_hex}");
    eprintln!("  waiting for receiver...");

    let mut transfer_count = 0u64;
    let mut interrupted = false;

    loop {
        let conn = tokio::select! {
            c = conn_rx.recv() => {
                match c {
                    Some(c) => c,
                    None => break,
                }
            }
            _ = signal::ctrl_c() => {
                interrupted = true;
                break;
            }
        };

        let remote_pk = to_hex(conn.remote_public_key());
        eprintln!("  connected from @{}", &remote_pk[..8]);

        let start = Instant::now();
        let bytes_sent = stream_send_file(&args.file, file_size, &file_name, conn, args.progress).await;

        match bytes_sent {
            Ok(sent) => {
                let elapsed = start.elapsed();
                let speed = if elapsed.as_secs_f64() > 0.0 {
                    format_size((sent as f64 / elapsed.as_secs_f64()) as u64)
                } else {
                    "∞".to_string()
                };
                eprintln!("  done: {} in {:.1}s ({speed}/s)", format_size(sent), elapsed.as_secs_f64());
                transfer_count += 1;
            }
            Err(ref e) if e == "interrupted" => {
                eprintln!("  interrupted");
                interrupted = true;
                break;
            }
            Err(e) => {
                eprintln!("  error during transfer: {e}");
            }
        }

        if !args.keep_alive {
            break;
        }
    }

    let _ = handle.destroy().await;
    let _ = task.await;

    if interrupted {
        130
    } else if transfer_count > 0 {
        0
    } else {
        1
    }
}

async fn stream_send_file(
    file_path: &str,
    file_size: Option<u64>,
    file_name: &str,
    mut conn: peeroxide::SwarmConnection,
    show_progress: bool,
) -> Result<u64, String> {
    use indicatif::{ProgressBar, ProgressStyle};

    let metadata = serde_json::json!({
        "filename": file_name,
        "size": file_size,
        "version": 1,
    });
    let metadata_bytes = serde_json::to_vec(&metadata).unwrap();

    tokio::select! {
        result = conn.peer.stream.write(&metadata_bytes) => {
            result.map_err(|e| format!("failed to send metadata: {e}"))?;
        }
        _ = signal::ctrl_c() => {
            return Err("interrupted".to_string());
        }
    };

    let pb = if show_progress {
        match file_size {
            Some(size) => {
                let pb = ProgressBar::new(size);
                pb.set_style(ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})")
                    .unwrap()
                    .progress_chars("#>-"));
                Some(pb)
            }
            None => {
                let pb = ProgressBar::new_spinner();
                pb.set_style(ProgressStyle::default_spinner()
                    .template("{spinner:.green} [{elapsed_precise}] {bytes} ({bytes_per_sec})")
                    .unwrap());
                Some(pb)
            }
        }
    } else {
        None
    };

    let mut total_sent: u64 = 0;

    if file_path == "-" {
        use tokio::io::AsyncReadExt;
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = tokio::select! {
                result = stdin.read(&mut buf) => {
                    result.map_err(|e| format!("stdin read error: {e}"))?
                }
                _ = signal::ctrl_c() => {
                    return Err("interrupted".to_string());
                }
            };
            if n == 0 {
                break;
            }
            tokio::select! {
                result = conn.peer.stream.write(&buf[..n]) => {
                    result.map_err(|e| format!("write failed: {e}"))?;
                }
                _ = signal::ctrl_c() => {
                    return Err("interrupted".to_string());
                }
            };
            total_sent += n as u64;
            if let Some(ref pb) = pb {
                pb.set_position(total_sent);
            }
        }
    } else {
        use tokio::io::AsyncReadExt;
        let mut file = tokio::fs::File::open(file_path)
            .await
            .map_err(|e| format!("failed to open file: {e}"))?;
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = tokio::select! {
                result = file.read(&mut buf) => {
                    result.map_err(|e| format!("file read error: {e}"))?
                }
                _ = signal::ctrl_c() => {
                    return Err("interrupted".to_string());
                }
            };
            if n == 0 {
                break;
            }
            tokio::select! {
                result = conn.peer.stream.write(&buf[..n]) => {
                    result.map_err(|e| format!("write failed: {e}"))?;
                }
                _ = signal::ctrl_c() => {
                    return Err("interrupted".to_string());
                }
            };
            total_sent += n as u64;
            if let Some(ref pb) = pb {
                pb.set_position(total_sent);
            }
        }
    }

    if let Some(pb) = pb {
        pb.finish_and_clear();
    }

    tokio::select! {
        result = conn.peer.stream.shutdown() => {
            result.map_err(|e| format!("shutdown failed: {e}"))?;
        }
        _ = signal::ctrl_c() => {
            return Err("interrupted".to_string());
        }
    };
    drop(conn);
    Ok(total_sent)
}

async fn run_recv(args: RecvArgs, cfg: &ResolvedConfig) -> i32 {
    let topic = parse_topic(&args.topic);
    let topic_hex = to_hex(&topic);

    let stdout_mode = args.dest.as_deref() == Some("-");

    let dht_config = build_dht_config(cfg);
    let mut swarm_config = SwarmConfig::default();
    swarm_config.dht = dht_config;
    swarm_config.read_buffer_limit = READ_BUFFER_LIMIT;
    // PEEROXIDE_LOCAL_CONNECTION=false disables the same-NAT LAN-shortcut.
    // Used by `test_live_cp_send_recv_no_lan` to force the real network path.
    if std::env::var("PEEROXIDE_LOCAL_CONNECTION").as_deref() == Ok("false") {
        swarm_config.local_connection = false;
    }
    if !apply_force_relay_env(&mut swarm_config) {
        return 1;
    }

    let (task, handle, mut conn_rx) = match spawn(swarm_config).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: failed to start swarm: {e}");
            return 1;
        }
    };

    let mut join_opts = JoinOpts::default();
    join_opts.server = false;
    if let Err(e) = handle.join(topic, join_opts).await {
        eprintln!("error: failed to join topic: {e}");
        return 1;
    }

    eprintln!("CP RECV topic: {topic_hex}");
    eprintln!("  looking up sender...");

    let mut lookup = SwarmLookup { handle: &handle, topic };
    let waited = tokio::select! {
        waited = wait_for_sender(
            &mut lookup,
            &mut conn_rx,
            Duration::from_secs(args.timeout),
            LOOKUP_INTERVAL,
        ) => Some(waited),
        _ = signal::ctrl_c() => None,
    };
    let waited = match waited {
        Some(SenderWait::Connected(conn)) => Ok(conn),
        Some(SenderWait::TimedOut) => {
            eprintln!("error: sender not found within {}s timeout", args.timeout);
            Err(1)
        }
        Some(SenderWait::Closed) => {
            eprintln!("error: connection channel closed");
            Err(1)
        }
        Some(SenderWait::LookupFailed(e)) => {
            eprintln!("error: retry join failed: {e}");
            Err(1)
        }
        None => Err(130),
    };
    let mut conn = match waited {
        Ok(conn) => conn,
        Err(code) => {
            let _ = handle.destroy().await;
            let _ = task.await;
            return code;
        }
    };

    let remote_pk = to_hex(conn.remote_public_key());
    eprintln!("  connected to @{}", &remote_pk[..8]);

    let metadata_msg = match tokio::time::timeout(
        Duration::from_secs(args.timeout),
        conn.peer.stream.read(),
    )
    .await
    {
        Ok(Ok(Some(data))) => data,
        _ => {
            eprintln!("error: failed to receive metadata from sender");
            let _ = handle.destroy().await;
            let _ = task.await;
            return 1;
        }
    };

    let metadata: serde_json::Value = match serde_json::from_slice(&metadata_msg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid metadata from sender: {e}");
            return 1;
        }
    };

    let version = metadata["version"].as_u64().unwrap_or(0);
    if version != 1 {
        eprintln!("error: unsupported protocol version: {version}");
        return 1;
    }

    let filename = match metadata.get("filename").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            eprintln!("error: sender metadata missing or invalid 'filename' field");
            let _ = handle.destroy().await;
            let _ = task.await;
            return 1;
        }
    };

    if filename.contains('/') || filename.contains('\\') || filename == "." || filename == ".." {
        eprintln!("error: sender filename contains path separators or is invalid: \"{filename}\"");
        let _ = handle.destroy().await;
        let _ = task.await;
        return 1;
    }

    let expected_size = match metadata.get("size") {
        Some(serde_json::Value::Null) | None => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => {
                eprintln!("error: sender metadata 'size' is not a valid non-negative integer");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        },
    };

    let sanitized_name = sanitize_filename(&filename);
    if sanitized_name != filename {
        eprintln!("  warning: filename sanitized: \"{}\" → \"{}\"", filename, sanitized_name);
    }

    let dest_path = if stdout_mode {
        None
    } else {
        Some(resolve_dest_path(&args.dest, &sanitized_name))
    };

    if !stdout_mode {
        let size_display = expected_size
            .map(format_size)
            .unwrap_or_else(|| "unknown size".to_string());

        let dest_display = dest_path.as_ref().unwrap().display();

        if !args.yes {
            eprintln!("  Incoming file: {filename} ({size_display})");
            eprintln!("  Save to: {dest_display}");

            if let Some(ref p) = dest_path {
                if p.exists() && !args.force {
                    eprintln!("  (file exists — will overwrite)");
                }
            }

            eprint!("  Accept? [y/N] ");
            std::io::stderr().flush().ok();

            let accepted = prompt_tty_yes();
            if !accepted {
                eprintln!("  rejected");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        } else if let Some(ref p) = dest_path {
            if p.exists() && !args.force {
                eprintln!("error: destination exists and --force not specified");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        }
    }

    let start = Instant::now();
    let mut total_received: u64 = 0;

    if stdout_mode {
        use indicatif::{ProgressBar, ProgressStyle};
        let pb = if args.progress {
            match expected_size {
                Some(size) => {
                    let pb = ProgressBar::new(size);
                    pb.set_style(ProgressStyle::default_bar()
                        .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})")
                        .unwrap()
                        .progress_chars("#>-"));
                    Some(pb)
                }
                None => {
                    let pb = ProgressBar::new_spinner();
                    pb.set_style(ProgressStyle::default_spinner()
                        .template("{spinner:.green} [{elapsed_precise}] {bytes} ({bytes_per_sec})")
                        .unwrap());
                    Some(pb)
                }
            }
        } else {
            None
        };

        let mut stdout = tokio::io::stdout();
        loop {
            let chunk = tokio::select! {
                result = tokio::time::timeout(
                    Duration::from_secs(args.timeout),
                    conn.peer.stream.read(),
                ) => {
                    match result {
                        Ok(Ok(Some(data))) => data,
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            if let Some(ref pb) = pb { pb.abandon(); }
                            eprintln!("error: read error during transfer: {e}");
                            let _ = handle.destroy().await;
                            let _ = task.await;
                            return 1;
                        }
                        Err(_) => {
                            if let Some(ref pb) = pb { pb.abandon(); }
                            eprintln!("error: transfer stalled (no data for {}s)", args.timeout);
                            let _ = handle.destroy().await;
                            let _ = task.await;
                            return 1;
                        }
                    }
                }
                _ = signal::ctrl_c() => {
                    if let Some(ref pb) = pb { pb.abandon(); }
                    let _ = handle.destroy().await;
                    let _ = task.await;
                    return 130;
                }
            };

            total_received += chunk.len() as u64;
            if let Some(expected) = expected_size {
                if total_received > expected {
                    if let Some(ref pb) = pb { pb.abandon(); }
                    eprintln!("error: received more data than expected size");
                    let _ = handle.destroy().await;
                    let _ = task.await;
                    return 1;
                }
            }
            if let Some(ref pb) = pb {
                pb.set_position(total_received);
            }

            if let Err(e) = stdout.write_all(&chunk).await {
                if let Some(ref pb) = pb { pb.abandon(); }
                eprintln!("error: failed to write to stdout: {e}");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        }
        let _ = stdout.flush().await;
        if let Some(pb) = pb { pb.finish_and_clear(); }

        if let Some(expected) = expected_size {
            if total_received != expected {
                eprintln!("error: size mismatch (expected {expected}, got {total_received})");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        }
    } else {
        let dest = dest_path.unwrap();
        let dir = dest.parent().unwrap_or(std::path::Path::new("."));
        let temp_path = dir.join(format!(".peeroxide-recv-{}-{}", std::process::id(), rand_suffix()));

        let mut temp_file = match tokio::fs::File::create(&temp_path).await {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: failed to create temp file: {e}");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        };

        use indicatif::{ProgressBar, ProgressStyle};
        let pb = if args.progress {
            match expected_size {
                Some(size) => {
                    let pb = ProgressBar::new(size);
                    pb.set_style(ProgressStyle::default_bar()
                        .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})")
                        .unwrap()
                        .progress_chars("#>-"));
                    Some(pb)
                }
                None => {
                    let pb = ProgressBar::new_spinner();
                    pb.set_style(ProgressStyle::default_spinner()
                        .template("{spinner:.green} [{elapsed_precise}] {bytes} ({bytes_per_sec})")
                        .unwrap());
                    Some(pb)
                }
            }
        } else {
            None
        };

        loop {
            let chunk = tokio::select! {
                result = tokio::time::timeout(
                    Duration::from_secs(args.timeout),
                    conn.peer.stream.read(),
                ) => {
                    match result {
                        Ok(Ok(Some(data))) => data,
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            if let Some(ref pb) = pb { pb.abandon(); }
                            let _ = tokio::fs::remove_file(&temp_path).await;
                            eprintln!("error: read error during transfer: {e}");
                            let _ = handle.destroy().await;
                            let _ = task.await;
                            return 1;
                        }
                        Err(_) => {
                            if let Some(ref pb) = pb { pb.abandon(); }
                            let _ = tokio::fs::remove_file(&temp_path).await;
                            eprintln!("error: transfer stalled (no data for {}s)", args.timeout);
                            let _ = handle.destroy().await;
                            let _ = task.await;
                            return 1;
                        }
                    }
                }
                _ = signal::ctrl_c() => {
                    if let Some(ref pb) = pb { pb.abandon(); }
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    let _ = handle.destroy().await;
                    let _ = task.await;
                    return 130;
                }
            };

            total_received += chunk.len() as u64;
            if let Some(expected) = expected_size {
                if total_received > expected {
                    if let Some(ref pb) = pb { pb.abandon(); }
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    eprintln!("error: received more data than expected size");
                    let _ = handle.destroy().await;
                    let _ = task.await;
                    return 1;
                }
            }
            if let Some(ref pb) = pb {
                pb.set_position(total_received);
            }

            if let Err(e) = temp_file.write_all(&chunk).await {
                if let Some(ref pb) = pb { pb.abandon(); }
                let _ = tokio::fs::remove_file(&temp_path).await;
                eprintln!("error: failed to write chunk: {e}");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        }

        if let Err(e) = temp_file.flush().await {
            if let Some(ref pb) = pb { pb.abandon(); }
            let _ = tokio::fs::remove_file(&temp_path).await;
            eprintln!("error: failed to flush file: {e}");
            let _ = handle.destroy().await;
            let _ = task.await;
            return 1;
        }
        drop(temp_file);

        if let Some(expected) = expected_size {
            if total_received != expected {
                if let Some(ref pb) = pb { pb.abandon(); }
                let _ = tokio::fs::remove_file(&temp_path).await;
                eprintln!("error: size mismatch (expected {expected}, got {total_received})");
                let _ = handle.destroy().await;
                let _ = task.await;
                return 1;
            }
        }
        if let Some(pb) = pb { pb.finish_and_clear(); }

        if let Err(e) = tokio::fs::rename(&temp_path, &dest).await {
            let _ = tokio::fs::remove_file(&temp_path).await;
            eprintln!("error: failed to rename temp file: {e}");
            let _ = handle.destroy().await;
            let _ = task.await;
            return 1;
        }

        let elapsed = start.elapsed();
        let size_display = format_size(total_received);
        let speed = if elapsed.as_secs_f64() > 0.0 {
            format_size((total_received as f64 / elapsed.as_secs_f64()) as u64)
        } else {
            "∞".to_string()
        };
        eprintln!("  done: {size_display} in {:.1}s ({speed}/s)", elapsed.as_secs_f64());
        eprintln!("  saved to {}", dest.display());
    }

    let _ = handle.destroy().await;
    let _ = task.await;
    0
}

/// The lookups `cp recv` makes for the sender.
trait SenderLookup {
    /// Start a new lookup of the topic. What the one before found and had
    /// not yet dialled is dropped.
    async fn look_again(&mut self) -> Result<(), String>;

    /// Wait until the current lookup has ended and what it found is being
    /// dialled.
    async fn lookup_ended(&self);
}

/// The receiver's swarm, whose lookups of the topic are its joins.
struct SwarmLookup<'a> {
    handle: &'a SwarmHandle,
    topic: [u8; 32],
}

impl SenderLookup for SwarmLookup<'_> {
    async fn look_again(&mut self) -> Result<(), String> {
        let _ = self.handle.leave(self.topic).await;
        let mut opts = JoinOpts::default();
        opts.server = false;
        self.handle.join(self.topic, opts).await.map_err(|e| e.to_string())
    }

    async fn lookup_ended(&self) {
        // A swarm that has gone closes the connection channel, which ends
        // the wait; its flush error adds nothing to that.
        let _ = self.handle.flush().await;
    }
}

enum SenderWait<C> {
    Connected(C),
    TimedOut,
    Closed,
    LookupFailed(String),
}

/// Wait up to `timeout` for the sender's connection, looking the topic up
/// again while none arrives.
///
/// A lookup is never cut short. The swarm dials what a lookup found only
/// once the lookup ends, which on the public HyperDHT takes about 4 to 8 s,
/// and a new lookup drops what the last one found: looking again at a fixed
/// interval shorter than a lookup would never dial the sender. So the next
/// lookup starts once the current one has ended and `interval` has passed
/// since it began.
async fn wait_for_sender<C>(
    lookup: &mut impl SenderLookup,
    conns: &mut mpsc::Receiver<C>,
    timeout: Duration,
    interval: Duration,
) -> SenderWait<C> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let began = tokio::time::Instant::now();
        let ended = async {
            lookup.lookup_ended().await;
            tokio::time::sleep_until(began + interval).await;
        };
        tokio::select! {
            conn = conns.recv() => {
                return match conn {
                    Some(conn) => SenderWait::Connected(conn),
                    None => SenderWait::Closed,
                };
            }
            _ = tokio::time::sleep_until(deadline) => return SenderWait::TimedOut,
            _ = ended => {}
        }
        if let Err(e) = lookup.look_again().await {
            return SenderWait::LookupFailed(e);
        }
        eprintln!("  retrying lookup...");
    }
}

fn prompt_tty_yes() -> bool {
    use std::io::Read;
    if let Ok(mut tty) = std::fs::File::open("/dev/tty") {
        let mut buf = [0u8; 64];
        if let Ok(n) = tty.read(&mut buf) {
            let answer = String::from_utf8_lossy(&buf[..n]);
            return answer.trim().eq_ignore_ascii_case("y");
        }
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).ok();
    line.trim().eq_ignore_ascii_case("y")
}

fn rand_suffix() -> u32 {
    use rand::RngCore;
    rand::rng().next_u32()
}

fn sanitize_filename(name: &str) -> String {
    let base = name
        .replace(['/', '\\', '\0'], "_")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    let trimmed = base.trim().to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "download".to_string()
    } else {
        trimmed
    }
}

fn resolve_dest_path(dest: &Option<String>, filename: &str) -> PathBuf {
    match dest {
        Some(d) if d != "-" => {
            let p = PathBuf::from(d);
            if p.is_dir() {
                p.join(filename)
            } else {
                p
            }
        }
        _ => PathBuf::from(filename),
    }
}

fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::sync::watch;

    /// Lookups as the receiver's swarm makes them. Each takes `takes`; one
    /// that ends while it is still the current lookup has its find dialled,
    /// and the connection arrives `dial` later. One that a newer lookup
    /// replaced before it ended finds nothing, as the swarm drops what a
    /// left join finds.
    struct TimedLookups {
        takes: Duration,
        dial: Duration,
        /// The number of the current lookup, counting from 1.
        current: Arc<AtomicU64>,
        /// The number of the last lookup that ended as the current one.
        ended: watch::Receiver<u64>,
        ended_tx: Arc<watch::Sender<u64>>,
        conns: mpsc::Sender<u64>,
    }

    impl TimedLookups {
        fn start(takes: Duration, dial: Duration, conns: mpsc::Sender<u64>) -> Self {
            let (ended_tx, ended) = watch::channel(0);
            let mut lookups = Self {
                takes,
                dial,
                current: Arc::new(AtomicU64::new(0)),
                ended,
                ended_tx: Arc::new(ended_tx),
                conns,
            };
            lookups.begin();
            lookups
        }

        fn begin(&mut self) {
            let number = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            let current = self.current.clone();
            let ended_tx = self.ended_tx.clone();
            let conns = self.conns.clone();
            let (takes, dial) = (self.takes, self.dial);
            tokio::spawn(async move {
                tokio::time::sleep(takes).await;
                if current.load(Ordering::SeqCst) != number {
                    return;
                }
                // The swarm starts the dial before it reports the lookup
                // ended, so a lookup started after this one ends cannot
                // drop its find.
                let _ = ended_tx.send(number);
                tokio::time::sleep(dial).await;
                let _ = conns.send(number).await;
            });
        }
    }

    impl SenderLookup for TimedLookups {
        async fn look_again(&mut self) -> Result<(), String> {
            self.begin();
            Ok(())
        }

        async fn lookup_ended(&self) {
            let number = self.current.load(Ordering::SeqCst);
            let mut ended = self.ended.clone();
            let _ = ended.wait_for(|&n| n == number).await;
        }
    }

    /// A receiver whose every lookup takes longer than the interval still
    /// dials what its first lookup found, because no lookup is replaced
    /// before it ends. Without that, `cp recv` reports `sender not found`
    /// for a sender that is announced.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_slower_than_the_interval_is_dialled() {
        // The slowest of 24 lookups timed on the public HyperDHT took 8.2 s,
        // and a dial there took about 5 s.
        let (conns_tx, mut conns) = mpsc::channel(1);
        let mut lookups =
            TimedLookups::start(Duration::from_millis(8200), Duration::from_secs(5), conns_tx);

        let waited =
            wait_for_sender(&mut lookups, &mut conns, Duration::from_secs(30), LOOKUP_INTERVAL)
                .await;

        assert!(
            matches!(waited, SenderWait::Connected(1)),
            "the receiver did not get the connection its first lookup found"
        );
    }
}
