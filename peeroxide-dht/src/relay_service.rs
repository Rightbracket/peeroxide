//! Standalone entry point that runs a blind-relay server on top of a
//! [`crate::hyperdht::HyperDhtHandle`].
//!
//! This module wires the protocol-only engine in [`crate::blind_relay`] to
//! real transport: it accepts incoming `PEER_HANDSHAKE` requests (via
//! [`crate::hyperdht::ServerEvent`]), finalizes each new one into an encrypted
//! connection, opens a `"blind-relay"` Protomux channel on it, and drives a
//! [`crate::blind_relay::BlindRelaySession`] against a shared
//! [`crate::blind_relay::BlindRelayServer`]. When a pairing matches, it
//! creates the two raw UDX data-plane streams and bridges them with
//! [`libudx::UdxStream::relay_to`] (packet-level, blind — peeroxide never
//! decrypts relayed application data).
//!
//! `run_relay_server` also self-announces `hash(public_key)` through
//! [`crate::hyperdht::HyperDhtHandle::announce`] at startup and then on a
//! roughly 10-minute refresh loop, mirroring Node's `Server.listen()`
//! announcer. That announce record is what Node.js `hyperdht` clients discover
//! during `dht.connect()`/`findPeer`; `register_server` alone only makes the
//! local node *answer* handshakes once they arrive.
//!
//! The service additionally runs periodic maintenance around the shared
//! pairing table: it sweeps expired pending pairings, closes sessions idle past
//! `idle_session_timeout`, and tears down bridged data-plane streams when an
//! active token is unpaired or either session closes. See
//! [`crate::blind_relay`] for the protocol-level pairing/session lifecycle.
//!
//! Deliberately independent of `peeroxide::Swarm`: a relay has no topics,
//! no peer discovery, and no retry bookkeeping, so this reimplements only
//! the minimal "accept a handshake, finalize a connection" path rather than
//! reusing `Swarm`'s internals. See `docs`/plan notes for the rationale.
//!
//! Holepunching is intentionally out of scope for v1: a relay is expected
//! to run with a directly reachable address (matches how
//! `blind-relay-service`'s reference deployment works — a plain
//! `dht.createServer()` with no NAT-traversal staging on the relay's own
//! control connections).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use libudx::{RuntimeHandle, UdxRuntime, UdxStream};
use rand::Rng;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::blind_relay::{
    BlindRelayServer, BlindRelayServerConfig, BlindRelaySession, MatchedPairing, SessionOutbound,
};
use crate::hyperdht::{HyperDhtError, HyperDhtHandle, KeyPair, ServerEvent, STREAM_SETUP_TIMEOUT};
use crate::hyperdht_messages::{
    encode_handshake_to_bytes, FIREWALL_UNKNOWN, HandshakeMessage, MODE_FROM_RELAY,
    MODE_FROM_SECOND_RELAY, MODE_FROM_SERVER, MODE_REPLY, NoisePayload, SecretStreamInfo, UdxInfo,
};
use crate::messages::Ipv4Peer;
use crate::noise::Keypair as NoiseKeypair;
use crate::noise_wrap::NoiseWrap;
use crate::protomux::Mux;
use crate::secret_stream::{SecretStream, DEFAULT_KEEP_ALIVE};

/// A stream id from the counter the rest of the crate takes its own from:
/// the relay's streams share the DHT server socket, where two streams may
/// not hold one id.
fn next_relay_stream_id() -> u32 {
    crate::hyperdht::alloc_stream_id()
}

/// How long a copy of a handshake is answered with the reply the first got.
/// A Node client sends one message through every node its lookup finds, two
/// or three at a time, each sent again for about 4 s, until an answer reaches
/// it (`lib/connect.js`), so a copy can come long after the first when earlier
/// answers are lost. Node's server answers copies until `HANDSHAKE_CLEAR_WAIT`
/// (10 s) after the handshake settles (`lib/server.js`). This is as long as
/// the connection set up for the reply has to finish its setup, so that a copy
/// does not set up a second connection while the first is being set up; a
/// copy after it is a new handshake, as that connection has by then finished
/// its setup or given up.
const HANDSHAKE_REPLY_WINDOW: Duration = STREAM_SETUP_TIMEOUT;

/// Configuration for [`run_relay_server`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RelayServiceConfig {
    /// Limits/timeouts for the shared [`BlindRelayServer`] engine.
    pub relay: BlindRelayServerConfig,
    /// How often to sweep expired (timed-out) pending pairings.
    pub sweep_interval: Duration,
    /// Firewall state advertised to connecting peers in the noise reply.
    /// A relay is expected to run reachably, so this defaults to
    /// `FIREWALL_UNKNOWN` (matches Node's default — the relay doesn't
    /// participate in NAT classification for its own control connections).
    pub firewall: u64,
}

impl Default for RelayServiceConfig {
    fn default() -> Self {
        Self {
            relay: BlindRelayServerConfig::default(),
            sweep_interval: Duration::from_secs(30),
            firewall: FIREWALL_UNKNOWN,
        }
    }
}

/// Errors from running the relay service.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RelayServiceError {
    /// The DHT server-event channel closed unexpectedly.
    #[error("DHT server-event channel closed")]
    ChannelClosed,
}

/// Run a blind-relay server against an already-spawned [`HyperDhtHandle`].
///
/// Consumes `server_rx` (the `ServerEvent` receiver returned by
/// `hyperdht::spawn`) until it closes or the returned `shutdown_rx` fires.
/// Returns the shared [`BlindRelayServer`] handle (for stats/inspection —
/// e.g. periodic logging) alongside the driving task.
///
/// As Node's HyperDHT server does, a copy of a handshake the relay answered
/// in the last 20 s, such as one a Node client sends through two DHT nodes at
/// once or sends again when no answer comes, gets the reply the first got,
/// in the envelope for the way it came, and sets up no connection of its own.
/// At most `max_sessions` replies are held for copies, the oldest let go
/// first.
pub fn run_relay_server(
    runtime_handle: Arc<RuntimeHandle>,
    dht: HyperDhtHandle,
    key_pair: KeyPair,
    mut server_rx: mpsc::UnboundedReceiver<ServerEvent>,
    config: RelayServiceConfig,
) -> (BlindRelayServer, tokio::task::JoinHandle<()>) {
    // Register our own identity so the DHT layer's handshake router treats
    // inbound `PEER_HANDSHAKE` requests targeting `hash(public_key)` as
    // "handle locally" instead of replying CLOSER_NODES (mirrors
    // `peeroxide::swarm`'s `do_join(server: true)` — without this, nothing
    // ever reaches this module's handshake handler at all).
    let self_target = crate::crypto::hash(&key_pair.public_key);
    dht.register_server(&self_target);

    // Self-announce our identity (`hash(public_key)`) to the DHT, matching
    // Node's `Server.listen()` which internally starts an `Announcer` for
    // the server's own target. Without this, `register_server` only makes
    // *this* node answer PEER_HANDSHAKE locally once a request arrives —
    // but nothing tells the rest of the network we exist, so a remote
    // client's `dht.connect(pubkey)`/`findPeer` walk (which is a
    // LOOKUP-style query for an announced record on `hash(pubkey)`, not a
    // raw closest-node walk) never surfaces us as a candidate at all and
    // fails with PEER_NOT_FOUND — confirmed empirically against Node's
    // reference `hyperdht` client. Mirrors
    // `peeroxide::peer_discovery::do_refresh`'s "self_announce" pattern.
    let announce_dht = dht.clone();
    let announce_key_pair = key_pair.clone();
    tokio::spawn(async move {
        const REFRESH_INTERVAL: Duration = Duration::from_secs(600);
        const REFRESH_JITTER_MS: u64 = 120_000;

        loop {
            let relays = announce_dht.current_relay_addresses();
            match announce_dht
                .announce(self_target, &announce_key_pair, &relays)
                .await
            {
                Ok(r) => {
                    tracing::debug!(closest = r.closest_nodes.len(), "relay: self-announce complete");
                }
                Err(e) => {
                    tracing::warn!(err = %e, "relay: self-announce failed");
                }
            }

            let jitter_ms = rand::rng().random_range(0..REFRESH_JITTER_MS);
            tokio::time::sleep(REFRESH_INTERVAL + Duration::from_millis(jitter_ms)).await;
        }
    });

    let relay = BlindRelayServer::new(config.relay.clone());
    let relay_for_task = relay.clone();

    let (matched_tx, matched_rx) = mpsc::unbounded_channel::<MatchedPairing>();

    // Background task: wires the raw UDX data-plane streams for every
    // matched pairing and bridges them bidirectionally.
    let bridge_runtime_handle = Arc::clone(&runtime_handle);
    let bridge_dht = dht.clone();
    let bridge_relay = relay.clone();
    tokio::spawn(bridge_matched_pairings(
        bridge_runtime_handle,
        bridge_dht,
        bridge_relay,
        matched_rx,
    ));

    // Background task: periodically sweep pending pairings that timed out
    // and sessions idle past `idle_session_timeout` (peeroxide-only — see
    // BlindRelayServerConfig::idle_session_timeout).
    let sweep_relay = relay.clone();
    let sweep_interval = config.sweep_interval;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sweep_interval);
        ticker.tick().await; // skip immediate first tick
        loop {
            ticker.tick().await;
            sweep_relay.sweep_expired_pairings();
            sweep_relay.sweep_idle_sessions();
        }
    });

    let firewall = config.firewall;
    let setups = Arc::new(AtomicUsize::new(0));
    // At most as many replies are held as the connections the relay takes at
    // once, each of which takes far more room than its reply; past that the
    // oldest is let go first.
    let mut replies = HandshakeReplies::new(HANDSHAKE_REPLY_WINDOW, config.relay.max_sessions);
    let task = tokio::spawn(async move {
        loop {
            let next_end = replies.next_end();
            let event = tokio::select! {
                // A reply is let go when its window ends, not only when the
                // next handshake comes.
                biased;
                () = tokio::time::sleep_until(next_end.unwrap_or_else(Instant::now)),
                    if next_end.is_some() =>
                {
                    replies.retire();
                    continue;
                }
                event = server_rx.recv() => event,
            };
            let Some(event) = event else { break };
            match event {
                ServerEvent::PeerHandshake {
                    msg,
                    from: _,
                    peer_address,
                    target: _,
                    reply_tx,
                } => {
                    handle_handshake(
                        &runtime_handle,
                        &dht,
                        &key_pair,
                        firewall,
                        &relay_for_task,
                        &setups,
                        &mut replies,
                        &matched_tx,
                        msg,
                        peer_address,
                        reply_tx,
                    )
                    .await;
                }
                ServerEvent::PeerHolepunch { reply_tx, .. } => {
                    // Not supported in v1 — see module docs. Left unanswered.
                    let _ = reply_tx.send(None);
                }
            }
        }
    });

    (relay, task)
}

#[allow(clippy::too_many_arguments)]
async fn handle_handshake(
    runtime_handle: &Arc<RuntimeHandle>,
    dht: &HyperDhtHandle,
    key_pair: &KeyPair,
    firewall: u64,
    relay: &BlindRelayServer,
    setups: &Arc<AtomicUsize>,
    replies: &mut HandshakeReplies,
    matched_tx: &mpsc::UnboundedSender<MatchedPairing>,
    msg: HandshakeMessage,
    peer_address: Option<Ipv4Peer>,
    reply_tx: tokio::sync::oneshot::Sender<Option<Vec<u8>>>,
) {
    // Looked up before the capacity check and any Noise work, as Node's
    // server keys a handshake on the client's Noise message: a copy sets up
    // nothing, so it is answered at capacity too, and costs only this hash.
    let hello = crate::crypto::hash(&msg.noise);
    if let Some(noise_reply) = replies.reply_to(&hello) {
        tracing::debug!(mode = msg.mode, "relay: copy of a handshake it answered, sending the same reply");
        let _ = reply_tx.send(handshake_reply(msg.mode, peer_address, noise_reply));
        return;
    }

    // Each connection counts against `max_sessions` from its handshake to
    // the end of its session: a relay at capacity takes on no more setups,
    // each holding a stream and a task for up to its deadline. Only this
    // loop adds to the count, so it is never read low.
    if setups.load(Ordering::Relaxed) >= relay.config().max_sessions {
        tracing::debug!("relay: declining handshake, at max_sessions");
        let _ = reply_tx.send(None);
        return;
    }
    let noise_kp = NoiseKeypair {
        public_key: key_pair.public_key,
        secret_key: key_pair.secret_key,
    };
    let mut nw = NoiseWrap::new_responder(noise_kp);

    tracing::debug!(mode = msg.mode, noise_len = msg.noise.len(), "relay: received handshake request");

    let remote_payload = match nw.recv(&msg.noise) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(err = %e, "relay handshake: noise recv failed");
            let _ = reply_tx.send(None);
            return;
        }
    };

    if remote_payload.error != 0 {
        tracing::debug!(error = remote_payload.error, "relay handshake: remote reported error");
        let _ = reply_tx.send(None);
        return;
    }

    let local_stream_id = next_relay_stream_id();
    let addresses4 = dht.noise_addresses4(dht.local_port().await.unwrap_or(0)).await;

    let reply_payload = NoisePayload {
        version: 1,
        error: 0,
        firewall,
        holepunch: None,
        addresses4,
        addresses6: vec![],
        udx: Some(UdxInfo {
            version: 1,
            reusable_socket: true,
            id: u64::from(local_stream_id),
            seq: 0,
        }),
        secret_stream: Some(SecretStreamInfo { version: 1 }),
        relay_through: None,
        relay_addresses: None,
    };

    let noise_reply = match nw.send(&reply_payload) {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(err = %e, "relay handshake: noise send failed");
            let _ = reply_tx.send(None);
            return;
        }
    };

    let nw_result = match nw.finalize() {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(err = %e, "relay handshake: noise finalize failed");
            let _ = reply_tx.send(None);
            return;
        }
    };

    let reply = handshake_reply(msg.mode, peer_address, noise_reply.clone());
    if reply.is_some() {
        replies.insert(hello, noise_reply);
    }
    let _ = reply_tx.send(reply);

    let Some(remote_udx) = remote_payload.udx else {
        tracing::debug!("relay: connecting peer advertised no UDX info");
        return;
    };

    let runtime_handle = Arc::clone(runtime_handle);
    let dht = dht.clone();
    let relay = relay.clone();
    let matched_tx = matched_tx.clone();
    let remote_pk = nw_result.remote_public_key;

    let setup = SetupSlot::take(setups);
    tokio::spawn(async move {
        let finalized =
            finalize_relay_connection(runtime_handle, &dht, local_stream_id, &remote_udx, &nw_result).await;
        match finalized {
            Ok(mux) => {
                run_relay_session(relay, mux, remote_pk, matched_tx, setup).await;
            }
            Err(e) => {
                drop(setup);
                tracing::debug!(err = %e, "relay: connection finalize failed");
            }
        }
    });
}

/// The relay's Noise reply `noise` to a handshake that came in `mode`, in the
/// envelope for the way it came: a relay passes on only a reply in
/// `MODE_FROM_SERVER`, to the client `peer_address` names.
fn handshake_reply(mode: u64, peer_address: Option<Ipv4Peer>, noise: Vec<u8>) -> Option<Vec<u8>> {
    let (mode, peer_address) = match mode {
        MODE_FROM_RELAY | MODE_FROM_SECOND_RELAY => (MODE_FROM_SERVER, peer_address),
        _ => (MODE_REPLY, None),
    };
    let reply_msg = HandshakeMessage { mode, noise, peer_address, relay_address: None };
    encode_handshake_to_bytes(&reply_msg).ok()
}

/// The Noise replies the relay gave to recent handshakes, by the hash of the
/// client's Noise message, each held for one window. All share the window,
/// so they end in the order they were given.
struct HandshakeReplies {
    window: Duration,
    capacity: usize,
    replies: HashMap<[u8; 32], Vec<u8>>,
    /// When each reply's window ends, with its key, oldest first.
    ends: VecDeque<(Instant, [u8; 32])>,
}

impl HandshakeReplies {
    fn new(window: Duration, capacity: usize) -> Self {
        Self { window, capacity, replies: HashMap::new(), ends: VecDeque::new() }
    }

    /// The reply given to the handshake whose client message hashes to
    /// `hello`, while its window lasts.
    fn reply_to(&mut self, hello: &[u8; 32]) -> Option<Vec<u8>> {
        self.retire();
        self.replies.get(hello).cloned()
    }

    /// Hold `noise_reply`, given to the handshake whose client message hashes
    /// to `hello`, for the window, letting the oldest go when as many as the
    /// capacity are held. A reply already held for `hello` is kept.
    fn insert(&mut self, hello: [u8; 32], noise_reply: Vec<u8>) {
        self.retire();
        if self.capacity == 0 || self.replies.contains_key(&hello) {
            return;
        }
        while self.replies.len() >= self.capacity {
            let Some((_, oldest)) = self.ends.pop_front() else { break };
            self.replies.remove(&oldest);
        }
        self.ends.push_back((Instant::now() + self.window, hello));
        self.replies.insert(hello, noise_reply);
    }

    /// Let go of every reply whose window has ended.
    fn retire(&mut self) {
        let now = Instant::now();
        while self.ends.front().is_some_and(|(ends, _)| *ends <= now) {
            if let Some((_, hello)) = self.ends.pop_front() {
                self.replies.remove(&hello);
            }
        }
    }

    /// When the oldest reply's window ends, if one is held.
    fn next_end(&self) -> Option<Instant> {
        self.ends.front().map(|(ends, _)| *ends)
    }
}

/// A connection to the relay service, counted from its handshake to the end
/// of its session, or its failure.
struct SetupSlot(Arc<AtomicUsize>);

impl SetupSlot {
    fn take(setups: &Arc<AtomicUsize>) -> Self {
        setups.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(setups))
    }
}

impl Drop for SetupSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Finalize the accepted control connection: bind the raw UDX stream the
/// client dialed into, complete the Noise/SecretStream handshake, and wrap
/// the result in a Protomux [`Mux`] ready for a `"blind-relay"` channel.
///
/// Mirrors `peeroxide::swarm::create_server_connection` (kept independent —
/// see module docs).
async fn finalize_relay_connection(
    runtime_handle: Arc<RuntimeHandle>,
    dht: &HyperDhtHandle,
    local_stream_id: u32,
    remote_udx: &UdxInfo,
    noise_result: &crate::noise_wrap::NoiseWrapResult,
) -> Result<Mux, HyperDhtError> {
    let runtime = UdxRuntime::shared(runtime_handle);

    let remote_id = u32::try_from(remote_udx.id)
        .map_err(|_| HyperDhtError::StreamEstablishment("remote UDX id out of u32 range".into()))?;

    let socket = dht
        .server_socket()
        .await?
        .ok_or_else(|| HyperDhtError::StreamEstablishment("DHT server socket not available".into()))?;

    let stream = runtime.create_stream(local_stream_id).await?;
    // Control traffic from a client the relay does not trust.
    crate::hyperdht::StreamLimits::default().apply(&stream);
    stream.set_firewall_hook(&socket, remote_id, |_, _, _| true)?;

    let async_stream = stream.into_async_stream();
    // A client that never sets the stream up (its dial given up on, or our
    // reply lost) must not hold it: it is destroyed if setup does not finish.
    let mut guard = crate::hyperdht::DestroyOnDrop(Some(async_stream.handle()));
    let ss = crate::hyperdht::within(
        crate::hyperdht::STREAM_SETUP_TIMEOUT,
        "relay control stream setup",
        SecretStream::from_session(
            false,
            async_stream,
            noise_result.tx,
            noise_result.rx,
            noise_result.handshake_hash,
            noise_result.remote_public_key,
        ),
    )
    .await?
    .with_keep_alive(Some(DEFAULT_KEEP_ALIVE));
    guard.0 = None;

    let (mux, run) = Mux::new(ss);
    tokio::spawn(run);
    Ok(mux)
}

async fn run_relay_session(
    relay: BlindRelayServer,
    mux: Mux,
    remote_public_key: [u8; 32],
    matched_tx: mpsc::UnboundedSender<MatchedPairing>,
    // Held, so counted, until the session is over.
    _slot: SetupSlot,
) {
    let channel = match mux
        .create_channel(
            crate::blind_relay::PROTOCOL_NAME,
            Some(remote_public_key.to_vec()),
            None,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(err = %e, "relay: failed to open blind-relay channel");
            return;
        }
    };

    let Some(mut session) = BlindRelaySession::new(relay, channel) else {
        tracing::warn!("relay: rejecting session — at max_sessions capacity");
        return;
    };

    if session.wait_opened().await.is_err() {
        return;
    }

    session.run(&matched_tx).await;
}

/// Shared storage for bridged (active) pairings' raw stream pairs, keyed
/// by relay token.
type ActiveStreamMap = Arc<tokio::sync::Mutex<HashMap<[u8; 32], (UdxStream, UdxStream)>>>;

/// Consume matched pairings, creating and bridging the two raw UDX
/// data-plane streams for each (mirrors Node's `createStream()` +
/// `stream.relayTo(remote.stream)`, both directions).
///
/// Bridged streams are kept in `active`, keyed by token, until an explicit
/// teardown signal arrives (from `BlindRelayServer::unpair` on an active
/// pairing, or `release_session` when either side's session closes —
/// both registered via `BlindRelayServer::mark_active`). Dropping a
/// `UdxStream` aborts its packet-forwarding task (confirmed earlier this
/// session), so removing an entry here is enough to stop forwarding and
/// free the resources.
async fn bridge_matched_pairings(
    runtime_handle: Arc<RuntimeHandle>,
    dht: HyperDhtHandle,
    relay: BlindRelayServer,
    mut matched_rx: mpsc::UnboundedReceiver<MatchedPairing>,
) {
    let active: ActiveStreamMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    while let Some(matched) = matched_rx.recv().await {
        let runtime_handle = Arc::clone(&runtime_handle);
        let dht = dht.clone();
        let relay = relay.clone();
        let active = Arc::clone(&active);
        tokio::spawn(async move {
            let token = matched.token;
            let session_ids = [matched.first.session_id, matched.second.session_id];
            match bridge_one_pairing(runtime_handle, &dht, matched).await {
                Ok(pair) => {
                    active.lock().await.insert(token, pair);

                    let (teardown_tx, mut teardown_rx) = mpsc::unbounded_channel::<()>();
                    relay.mark_active(token, session_ids, teardown_tx);

                    // Wait for the teardown signal, then drop the stream
                    // pair (stopping forwarding) and free the map entry.
                    let _ = teardown_rx.recv().await;
                    active.lock().await.remove(&token);
                }
                Err(e) => tracing::debug!(err = %e, "relay: failed to bridge matched pairing"),
            }
        });
    }
}

async fn bridge_one_pairing(
    runtime_handle: Arc<RuntimeHandle>,
    dht: &HyperDhtHandle,
    matched: MatchedPairing,
) -> Result<(UdxStream, UdxStream), HyperDhtError> {
    let runtime = UdxRuntime::shared(runtime_handle);
    let socket = dht
        .server_socket()
        .await?
        .ok_or_else(|| HyperDhtError::StreamEstablishment("DHT server socket not available".into()))?;

    let first_local_id = next_relay_stream_id();
    let second_local_id = next_relay_stream_id();

    let first_remote_id = u32::try_from(matched.first.client_stream_id)
        .map_err(|_| HyperDhtError::StreamEstablishment("client stream id out of range".into()))?;
    let second_remote_id = u32::try_from(matched.second.client_stream_id)
        .map_err(|_| HyperDhtError::StreamEstablishment("client stream id out of range".into()))?;

    let first_stream = runtime.create_stream(first_local_id).await?;
    first_stream.set_firewall_hook(&socket, first_remote_id, |_, _, _| true)?;

    let second_stream = runtime.create_stream(second_local_id).await?;
    second_stream.set_firewall_hook(&socket, second_remote_id, |_, _, _| true)?;

    // Blind, bidirectional packet-level forwarding — peeroxide never reads
    // or decrypts the relayed application data. Safe to wire up before
    // either side's first packet arrives: `UdxStream::process_incoming`
    // runs the firewall-hook gate (single-fire 4-tuple adoption) *before*
    // checking `relay_target`, so the packet that fires a stream's hook
    // still gets forwarded on this same pass rather than being absorbed
    // into normal (unread) stream processing — see the ordering comment
    // in `libudx::native::stream::process_incoming`.
    first_stream.relay_to(&second_stream)?;
    second_stream.relay_to(&first_stream)?;

    let _ = matched.first.outbound_tx.send(SessionOutbound::PairMatched {
        token: matched.token,
        is_initiator: matched.first.is_initiator,
        local_stream_id: u64::from(first_local_id),
    });
    let _ = matched.second.outbound_tx.send(SessionOutbound::PairMatched {
        token: matched.token,
        is_initiator: matched.second.is_initiator,
        local_stream_id: u64::from(second_local_id),
    });

    Ok((first_stream, second_stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A copy is answered with the first reply only while that handshake is
    // held, and the relay holds no more replies than it takes connections,
    // so a flood of handshakes cannot make it hold more.

    #[tokio::test(start_paused = true)]
    async fn a_copy_within_the_window_gets_the_held_reply_and_none_is_held_past_it() {
        let mut replies = HandshakeReplies::new(HANDSHAKE_REPLY_WINDOW, 4);
        let given = Instant::now();
        replies.insert([1; 32], vec![0xa1, 0xa2]);

        tokio::time::advance(HANDSHAKE_REPLY_WINDOW - Duration::from_millis(1)).await;
        assert_eq!(replies.reply_to(&[1; 32]), Some(vec![0xa1, 0xa2]));
        assert_eq!(replies.next_end(), Some(given + HANDSHAKE_REPLY_WINDOW));

        tokio::time::advance(Duration::from_millis(1)).await;
        replies.retire();
        assert!(replies.replies.is_empty());
        assert_eq!(replies.next_end(), None);
        assert_eq!(replies.reply_to(&[1; 32]), None);
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_replies_are_held_than_the_capacity_and_the_oldest_goes_first() {
        let mut replies = HandshakeReplies::new(HANDSHAKE_REPLY_WINDOW, 3);
        for n in 1..=4u8 {
            replies.insert([n; 32], vec![n]);
        }

        assert_eq!(replies.replies.len(), 3);
        assert_eq!(replies.reply_to(&[1; 32]), None);
        assert_eq!(replies.reply_to(&[2; 32]), Some(vec![2]));
        assert_eq!(replies.reply_to(&[3; 32]), Some(vec![3]));
        assert_eq!(replies.reply_to(&[4; 32]), Some(vec![4]));
    }
}
