use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rand::Rng;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use std::sync::Arc;

use libudx::{RuntimeHandle, UdxRuntime, UdxSocket, UdxStream};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::holepuncher::{HolepunchEvent, Holepuncher};
use peeroxide_dht::hyperdht::{
    self, HyperDhtConfig, HyperDhtError, HyperDhtHandle, KeyPair, PeerConnection, ServerEvent,
    StreamLimits,
};
use peeroxide_dht::hyperdht_messages::{
    encode_handshake_to_bytes, encode_holepunch_msg_to_bytes, HandshakeMessage, HolepunchInfo,
    HolepunchMessage, HolepunchPayload, NoisePayload, RelayThroughInfo, SecretStreamInfo, UdxInfo,
    ERROR_NONE, ERROR_TRY_LATER, FIREWALL_CONSISTENT, FIREWALL_OPEN, FIREWALL_RANDOM, FIREWALL_UNKNOWN,
    MODE_FROM_RELAY, MODE_FROM_SECOND_RELAY, MODE_FROM_SERVER, MODE_REPLY,
};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::{NoiseWrap, NoiseWrapResult};
use peeroxide_dht::secret_stream::{SecretStream, DEFAULT_KEEP_ALIVE};
use peeroxide_dht::secure_payload::SecurePayload;
use peeroxide_dht::socket_pool::SocketPool;

use crate::connection_set::{ConnectionSet, ConnectionSlot, Released, SlotRelease};
use crate::error::SwarmError;
use crate::peer_discovery::{run_discovery, DiscoveryEvent, PeerDiscoveryConfig};
use crate::peer_info::{PeerInfo, Priority};

/// A stream id from the counter `peeroxide-dht` takes its own from: the
/// swarm's streams share the DHT's sockets, where two streams may not hold
/// one id.
fn next_stream_id() -> u32 {
    peeroxide_dht::hyperdht::alloc_stream_id()
}

const DEFAULT_MAX_PEERS: usize = 64;

/// The least a connection's stream is given in each direction under a
/// [`SwarmConfig::memory_budget`], in bytes: 64 KiB. A share of the budget
/// below it is raised to it, so a budget too small for `max_peers` is
/// exceeded rather than leaving connections unable to move data.
pub const MIN_STREAM_LIMIT: u32 = 64 * 1024;
const DEFAULT_MAX_PARALLEL: usize = 3;

/// The most punches the swarm runs at once for any one client host. A punch
/// is never closed to make room for another client, so without a limit one
/// host could hold every slot with punches. A round asking to punch past it
/// is answered `ERROR_TRY_LATER` and ends its handshake. A client's own
/// punches to one server rarely overlap, and this leaves room for a few
/// clients behind one NAT.
const MAX_PUNCHES_PER_HOST: usize = 4;

/// How long the reply to a server-side PEER_HANDSHAKE is kept for duplicates
/// of the same request: the passive holepunch window (10 s) plus the 10 s
/// Node hyperdht keeps a settled handshake around (`HANDSHAKE_CLEAR_WAIT` in
/// `lib/server.js`).
const HANDSHAKE_REPLY_TTL: Duration = Duration::from_secs(20);

/// Upper bound on cached handshake replies. Anyone who knows our announced
/// public key can send distinct valid handshakes, so the cache must not grow
/// with them. Past this bound the oldest reply is evicted first: a flood can
/// then only cost a legitimate client its duplicate-dedup, never block new
/// handshakes. Legitimate traffic stays far below it (each entry lives 20 s).
const HANDSHAKE_REPLY_CACHE_CAPACITY: usize = 1024;

/// The most handshakes the swarm stages a passive puncher for at once. Each
/// staging binds a socket and waits for its NAT sampling, which takes as long
/// as the slowest of its pings, 2 s when the nodes sampled are quiet, so the
/// staging runs in a task and this bounds the tasks and sockets a burst of
/// handshakes can open. Stagings also count against `max_peers`.
const MAX_CONCURRENT_STAGINGS: usize = 16;

/// The most handshakes that wait for a place to stage in. A handshake past it
/// is answered at once with no reply, as one the server could not take.
/// Refusing is cheaper than holding a request whose client has given up.
const MAX_QUEUED_STAGINGS: usize = 256;

/// How long a handshake waits for a place to stage in. A DHT client gives a
/// request 4 s, and a staging that starts at the end of the wait samples for
/// up to 2 s more, so a request that waited longer is answered with no reply
/// rather than staged for a client that has given up.
const STAGING_QUEUE_MAX_WAIT: Duration = Duration::from_secs(2);

/// Unread server events at which the swarm stops taking up new handshakes,
/// and rounds for sessions it has not staged, answering them with no reply
/// before it decrypts anything or waits on the DHT node. An event costs a
/// parked reply task from the moment the DHT node queues it, so the backlog
/// must not grow with the requests that arrive.
const SHED_NEW_REQUESTS_AT: usize = 1024;

/// Unread server events at which every further one is dropped unread.
const SHED_ALL_REQUESTS_AT: usize = 4096;

/// What the swarm does with the next server event, by how many are unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shed {
    Nothing,
    /// New handshakes, and rounds for sessions not staged, get no reply.
    NewRequests,
    /// The event is dropped unread.
    Everything,
}

impl Shed {
    fn at(backlog: usize) -> Self {
        if backlog >= SHED_ALL_REQUESTS_AT {
            Self::Everything
        } else if backlog >= SHED_NEW_REQUESTS_AT {
            Self::NewRequests
        } else {
            Self::Nothing
        }
    }
}

/// How long one staging has: its pings time out after 2 s, so this only
/// frees a place held by a socket that will not bind.
const STAGING_TIMEOUT: Duration = Duration::from_secs(10);

/// The most copies of one handshake that wait for the same staging. A client
/// sends a handshake up to 4 times, 1 s apart, through each relay it uses.
const MAX_STAGING_WAITERS: usize = 8;

/// How long a staged puncher waits for its client's first probe before it is
/// given up and its slot freed.
const PASSIVE_HOLEPUNCH_WINDOW: Duration = Duration::from_secs(10);

/// How long a connection the server side accepts has to be set up: its
/// stream connected and its setup exchanged, as long as `peeroxide-dht` gives
/// a connect's stream setup, past the time a stream's transport takes to give
/// up on a lost packet. Until then it holds a `max_peers` slot, which a peer
/// that goes quiet after its handshake would otherwise keep for good.
const SERVER_SETUP_TIMEOUT: Duration = Duration::from_secs(20);

/// The same for a connection through a blind relay: the 15 s the connection
/// to the relay has, the 15 s Node gives the pairing (`relayTimeout`), and
/// the stream's setup.
const SERVER_RELAY_SETUP_TIMEOUT: Duration = Duration::from_secs(50);

/// How long a dial has, all of it, before it counts as failed and is tried
/// again later. Each step of one has its own limit (a handshake about 4 s,
/// sent up to 4 times 1 s apart, the holepunch 30 s, a relay 15 s from its
/// connection to its pairing, the stream's setup 20 s), but a dial goes
/// through as many candidates as it finds, one after another, so this is a
/// policy rather than a bound on a dial that would succeed: it keeps a dial
/// from holding one of the `max_parallel` dials, and a `max_peers` slot, for
/// longer.
const DIAL_TIMEOUT: Duration = Duration::from_secs(90);

// ── Retry backoff tiers (matching Node.js lib/retry-timer.js) ────────────────
// Each tier: [base_ms, jitter1, jitter2, jitter3]
// Delay = base + rand(0..j1) + rand(0..j2) + rand(0..j3)
const BACKOFF_S: [u64; 4] = [1000, 250, 100, 50];
const BACKOFF_M: [u64; 4] = [5000, 1000, 500, 250];
const BACKOFF_L: [u64; 4] = [15000, 5000, 2500, 1000];
const BACKOFF_X: [u64; 4] = [600_000, 60_000, 30_000, 15_000];

fn retry_delay(info: &PeerInfo) -> Duration {
    // Node's `RetryTimer._selectRetryTimer`, by the failed attempts so far.
    let tier = match (info.attempts, info.proven) {
        (0, _) | (1, true) => &BACKOFF_S,
        (1, false) | (2, true) => &BACKOFF_M,
        (2 | 3, _) => &BACKOFF_L,
        _ => &BACKOFF_X,
    };
    let mut rng = rand::rng();
    let jitter = rng.random_range(0..tier[1])
        + rng.random_range(0..tier[2])
        + rng.random_range(0..tier[3]);
    Duration::from_millis(tier[0] + jitter)
}

/// Where a peer in the dial queue is placed, highest first: peers joined by
/// hand first, then by priority, and of the peers joined by hand at one
/// priority the one joined first, whatever its place in the queue.
type DialOrder = (bool, Priority, std::cmp::Reverse<u64>);

/// See [`DialOrder`]. `joined` numbers the peers joined by hand in the order
/// they were joined.
fn dial_order(
    peers: &HashMap<[u8; 32], PeerInfo>,
    joined: &HashMap<[u8; 32], u64>,
    pk: &[u8; 32],
) -> DialOrder {
    let (explicit, priority) = peers
        .get(pk)
        .map_or((false, Priority::VeryLow), |info| (info.explicit, info.priority));
    (explicit, priority, std::cmp::Reverse(joined.get(pk).copied().unwrap_or(0)))
}

/// The place in `queue`, sorted by `order` descending, of the next peer to
/// dial among those `dialable`. Of the peers found on topics, one is taken at
/// random among those that share the highest order, as Node's queue
/// (`shuffled-priority-queue`) takes one at random from its highest priority.
/// Peers joined by hand, which Node dials from a set of their own in the order
/// they were joined, are taken in queue order.
fn next_dial(
    queue: &[[u8; 32]],
    order: impl Fn(&[u8; 32]) -> DialOrder,
    dialable: impl Fn(&[u8; 32]) -> bool,
    rng: &mut impl Rng,
) -> Option<usize> {
    let first = queue.iter().position(&dialable)?;
    let top = order(&queue[first]);
    let (explicit, ..) = top;
    if explicit {
        return Some(first);
    }
    let ties: Vec<usize> = (first..queue.len())
        .take_while(|&i| order(&queue[i]) == top)
        .filter(|&i| dialable(&queue[i]))
        .collect();
    Some(ties[rng.random_range(0..ties.len())])
}

fn short_hex(bytes: &[u8]) -> String {
    bytes.iter().take(4).fold(String::new(), |mut s, b| {
        use fmt::Write;
        write!(s, "{b:02x}").ok();
        s
    })
}

// ── Public types ─────────────────────────────────────────────────────────────

/// Configuration for a [`Hyperswarm`](SwarmHandle) instance.
#[non_exhaustive]
pub struct SwarmConfig {
    /// Ed25519 key pair. Auto-generated if `None`.
    pub key_pair: Option<KeyPair>,
    /// Underlying HyperDHT configuration.
    pub dht: HyperDhtConfig,
    /// Maximum total peer connections (default 64).
    ///
    /// A slot is taken by each connection held, and also by each one
    /// promised: a dial in flight, or a staged passive holepunch. So however
    /// many complete at once, the swarm never holds more than `max_peers`.
    /// When two connections with the same peer arrive, one is destroyed as
    /// a duplicate, as Node's hyperswarm does. A connection keeps its slot
    /// until its stream closes, which can be after the [`SwarmConnection`]
    /// is dropped; see [`SwarmConnection`] for when the slot is freed. Peers
    /// joined with [`SwarmHandle::join_peer`] take slots too, and hold dials
    /// of peers found on topics to a share of them. A peer found on a topic
    /// while no slot is free waits in the dial queue, and is dialled once one
    /// frees, as in Node.
    ///
    /// A connection the swarm accepts takes its slot before its peer has
    /// connected. When a new one finds no slot free, the swarm closes the one
    /// accepted longest ago whose peer has not connected, a staged holepunch
    /// before a connection being set up, so that a new peer is admitted. A
    /// holepunch that is running is not closed, and no one host runs more
    /// than 4 at once. A staged holepunch counts from the moment its puncher
    /// starts to be staged, which the swarm does in tasks, a bounded number at
    /// once, while it goes on with its other work. A puncher being staged is
    /// not closed for another handshake that needs a puncher: that handshake
    /// waits its turn, for a short time, for one to end. Nor does it close a
    /// puncher already staged while at least as many punchers are being
    /// staged as are staged. A puncher being staged is closed, the oldest
    /// first, for a new peer that needs none.
    pub max_peers: usize,
    /// Maximum concurrent outgoing connection attempts (default 3).
    pub max_parallel: usize,
    /// Firewall value sent in handshakes (default 0).
    pub firewall: u64,
    /// Public key of a relay node to force all server connections through.
    /// When set, server handshake replies include `relay_through` info directing
    /// clients to connect via the specified relay using the blind-relay protocol.
    pub relay_through: Option<[u8; 32]>,
    /// Socket address of the relay node. When provided alongside `relay_through`,
    /// the server connects to the relay directly instead of discovering it via DHT.
    pub relay_address: Option<std::net::SocketAddr>,
    /// Enable the same-NAT LAN-shortcut (default `true`). When `false`,
    /// receivers ignore the loopback/private addresses advertised in the
    /// server's `addresses4` and always dial the public IP (= FE-holder's
    /// peer_address tag). Mirrors Node hyperdht `opts.localConnection`.
    ///
    /// Tests that want to exercise the real network path (without leaning
    /// on same-host loopback) should set this to `false`.
    pub local_connection: bool,
    /// The most memory each connection's stream holds for its reader, in
    /// bytes, or `None` for no limit. Default
    /// [`DEFAULT_READ_BUFFER_LIMIT`](peeroxide_dht::hyperdht::DEFAULT_READ_BUFFER_LIMIT),
    /// 8 MiB.
    ///
    /// It applies to the connections the swarm makes and the ones it
    /// accepts. With a limit, a remote cannot make a connection's stream
    /// buffer more than that however slowly its reader reads: across
    /// `max_peers` connections, the default bounds the streams' read buffers
    /// at 512 MiB. Without one, a connection holds whatever the remote sends
    /// until the reader takes it, as Node.js does. See
    /// [`ConnectOpts::read_buffer_limit`](peeroxide_dht::hyperdht::ConnectOpts::read_buffer_limit)
    /// for what the limit costs, and for the memory it does not cover: a
    /// message being received can take up to 16 MiB more.
    pub read_buffer_limit: Option<u32>,
    /// The most memory each connection's stream holds written and not yet
    /// acknowledged, in bytes, or `None` for no limit beyond the remote's
    /// window. Default
    /// [`DEFAULT_WRITE_BUFFER_LIMIT`](peeroxide_dht::hyperdht::DEFAULT_WRITE_BUFFER_LIMIT),
    /// 8 MiB.
    ///
    /// Like `read_buffer_limit`, it bounds memory and, with it, the rate a
    /// connection sends at: about 0.94 × the limit ÷ the round trip. See
    /// [`ConnectOpts::write_buffer_limit`](peeroxide_dht::hyperdht::ConnectOpts::write_buffer_limit).
    pub write_buffer_limit: Option<u32>,
    /// The most memory all connections' stream buffers may hold together,
    /// in bytes, or `None`, the default, for no swarm-wide limit.
    ///
    /// With a budget, each connection's stream is given, in each direction,
    /// the lower of that direction's limit and `budget / (2 × max_peers)`,
    /// but never less than [`MIN_STREAM_LIMIT`]. A direction without a limit
    /// takes the share. The share is fixed by `max_peers`, not by how many
    /// peers are connected at the moment. [`connection_limits`](Self::connection_limits)
    /// tells what each connection is given.
    ///
    /// A peer reached through a blind relay also has a control connection
    /// to the relay, which under a budget is given [`MIN_STREAM_LIMIT`] in
    /// each direction: the budget then holds to within `max_peers` × 128 KiB.
    /// Not covered: a connection receiving a message holds it whole, up to
    /// 16 MiB, on top of its stream's buffers.
    pub memory_budget: Option<u64>,
}

impl Default for SwarmConfig {
    fn default() -> Self {
        Self {
            key_pair: None,
            dht: HyperDhtConfig::default(),
            max_peers: DEFAULT_MAX_PEERS,
            max_parallel: DEFAULT_MAX_PARALLEL,
            firewall: 0,
            relay_through: None,
            relay_address: None,
            local_connection: true,
            read_buffer_limit: Some(peeroxide_dht::hyperdht::DEFAULT_READ_BUFFER_LIMIT),
            write_buffer_limit: Some(peeroxide_dht::hyperdht::DEFAULT_WRITE_BUFFER_LIMIT),
            memory_budget: None,
        }
    }
}

impl SwarmConfig {
    /// Create a config pre-populated with the public HyperDHT bootstrap nodes.
    pub fn with_public_bootstrap() -> Self {
        Self {
            dht: HyperDhtConfig::with_public_bootstrap(),
            ..Self::default()
        }
    }

    /// The default configuration with the given limits, peers and budget.
    fn preset(limits: StreamLimits, max_peers: usize, memory_budget: Option<u64>) -> Self {
        Self {
            read_buffer_limit: limits.read_buffer_limit,
            write_buffer_limit: limits.write_buffer_limit,
            max_peers,
            memory_budget,
            ..Self::default()
        }
    }

    /// A configuration for embedded and IoT devices, where a hard ceiling on
    /// memory matters more than speed.
    ///
    /// Each connection holds at most 256 KiB for its reader and 256 KiB
    /// written and unacknowledged, up to 16 connections, and all of them
    /// together at most 8 MiB ([`memory_budget`](Self::memory_budget)). A
    /// connection then moves at most about 0.94 × 256 KiB ÷ the round trip
    /// in each direction: about 2.5 MB/s over a 100 ms round trip, 1.2 MB/s
    /// over 200 ms.
    ///
    /// Not included: a connection receiving a message holds it whole, up to
    /// 16 MiB, on top of the above.
    ///
    /// Everything else is as in [`SwarmConfig::default`]. Fields can be
    /// changed afterwards; raising `max_peers` keeps the 8 MiB budget and
    /// shrinks each connection's share:
    ///
    /// ```
    /// use peeroxide::SwarmConfig;
    /// use peeroxide_dht::hyperdht::HyperDhtConfig;
    ///
    /// let mut config = SwarmConfig::constrained();
    /// config.dht = HyperDhtConfig::with_public_bootstrap();
    /// ```
    pub fn constrained() -> Self {
        Self::preset(StreamLimits::constrained(), 16, Some(8 << 20))
    }

    /// A configuration for phones and tablets: memory is limited, but long
    /// paths should still be usable.
    ///
    /// Each connection holds at most 1 MiB for its reader and 1 MiB written
    /// and unacknowledged, up to 32 connections, and all of them together at
    /// most 64 MiB ([`memory_budget`](Self::memory_budget)). A connection
    /// moves at most about 0.94 × 1 MiB ÷ the round trip in each direction:
    /// about 9.9 MB/s over a 100 ms round trip, 4.9 MB/s over 200 ms.
    ///
    /// Not included: a connection receiving a message holds it whole, up to
    /// 16 MiB, on top of the above.
    ///
    /// Everything else is as in [`SwarmConfig::default`].
    pub fn mobile() -> Self {
        Self::preset(StreamLimits::mobile(), 32, Some(64 << 20))
    }

    /// The default configuration, [`SwarmConfig::default`], named for
    /// symmetry with the other presets.
    ///
    /// Each connection holds at most 8 MiB for its reader and 8 MiB written
    /// and unacknowledged, up to 64 connections: 1 GiB together, at worst.
    /// A connection moves at most about 79 MB/s over a 100 ms round trip,
    /// 39.5 MB/s over 200 ms.
    pub fn balanced() -> Self {
        Self::default()
    }

    /// A configuration for moving a lot of data over long paths: servers,
    /// seeders, relays.
    ///
    /// Each connection holds at most 32 MiB for its reader and 32 MiB
    /// written and unacknowledged, up to 64 connections: 4 GiB together, at
    /// worst, which [`memory_budget`](Self::memory_budget) caps if set. A
    /// connection moves at most about 311 MB/s over a 100 ms round trip,
    /// 153 MB/s over 200 ms.
    ///
    /// The remote must allow it too: a remote on Node.js or C libudx
    /// advertises 4 MiB, which holds a connection to it to about 36 MB/s
    /// over 100 ms whatever this end allows.
    pub fn throughput() -> Self {
        Self::preset(StreamLimits::throughput(), DEFAULT_MAX_PEERS, None)
    }

    /// The buffer limits each connection's stream is given: the configured
    /// ones, under the [`memory_budget`](Self::memory_budget) if there is
    /// one.
    pub fn connection_limits(&self) -> StreamLimits {
        let Some(share) = self.budget_share() else {
            return StreamLimits::new(self.read_buffer_limit, self.write_buffer_limit);
        };
        let under = |limit: Option<u32>| Some(limit.map_or(share, |limit| limit.min(share)));
        StreamLimits::new(under(self.read_buffer_limit), under(self.write_buffer_limit))
    }

    /// The buffer limits of a connection's control connection to a blind
    /// relay: [`MIN_STREAM_LIMIT`] each way under a budget, or else the
    /// connection's own.
    pub(crate) fn relay_control_limits(&self) -> StreamLimits {
        if self.memory_budget.is_some() {
            StreamLimits::new(Some(MIN_STREAM_LIMIT), Some(MIN_STREAM_LIMIT))
        } else {
            self.connection_limits()
        }
    }

    /// Each direction's share of the budget, if there is one.
    fn budget_share(&self) -> Option<u32> {
        let budget = self.memory_budget?;
        let share = budget / (self.max_peers.max(1) as u64).saturating_mul(2);
        Some(u32::try_from(share).unwrap_or(u32::MAX).max(MIN_STREAM_LIMIT))
    }
}

/// Options for joining a topic.
#[non_exhaustive]
pub struct JoinOpts {
    /// Announce on this topic (server mode).
    pub server: bool,
    /// Look up peers on this topic (client mode).
    pub client: bool,
}

impl Default for JoinOpts {
    fn default() -> Self {
        Self {
            server: true,
            client: true,
        }
    }
}

/// An established swarm connection.
///
/// It takes one of the swarm's [`max_peers`](SwarmConfig::max_peers) slots
/// until its stream closes, as Node's hyperswarm frees one on the stream's
/// `close`: when the stream is ended both ways, destroyed by either end, given
/// up on after its remote stopped answering, or dropped and done delivering
/// what was written to it; and once what it had received has been read, or
/// the stream is dropped, so that what [`memory_budget`](SwarmConfig::memory_budget)
/// counts stays counted. A peer that keeps sending (Node peers send a
/// keepalive every 5 s of silence) leaves something to read. The slot is then
/// free for another connection, the same peer's included. Which part of the
/// connection is kept, or where, does not matter: `peer.stream` moved out
/// holds the slot, and goes on receiving, as long as it lives.
///
/// This swarm's connections send a keepalive too, 5 s after their last write,
/// so that one whose remote vanished ends and frees its slot. It is sent only
/// while the application waits in `peer.stream.read()` or runs a
/// [`Mux`](peeroxide_dht::protomux::Mux) over the stream; after `into_split`,
/// only when it calls `write_keep_alive_when_idle`. A connection held without
/// either is not told apart from a live one, and keeps its slot.
/// `peer.stream.set_keep_alive(..)` changes the interval or turns it off.
///
/// A stream dropped with data its remote has not acknowledged yet goes on
/// delivering it, for up to 30 s past the last acknowledgement, and holds the
/// slot meanwhile. To free the slot at once, destroy the stream, which drops
/// what it was to send or had yet to be read:
/// `conn.peer.stream.get_ref().handle().destroy()`.
#[non_exhaustive]
pub struct SwarmConnection {
    /// The underlying encrypted peer connection.
    pub peer: PeerConnection,
    /// `true` if we initiated this connection.
    pub is_initiator: bool,
    /// Topic(s) associated with this connection.
    pub topics: Vec<[u8; 32]>,
    _runtime: UdxRuntime,
}

impl SwarmConnection {
    /// A connection that holds `slot` until its stream is released, or
    /// `None`, its stream destroyed, if a newer connection with the same peer
    /// replaced it while it was being set up.
    fn new(
        peer: PeerConnection,
        is_initiator: bool,
        topics: Vec<[u8; 32]>,
        runtime: UdxRuntime,
        slot: ConnectionSlot,
    ) -> Option<Self> {
        let stream = peer.stream.get_ref().handle();
        if !slot.attach(stream.clone()) {
            stream.destroy();
            return None;
        }
        tokio::spawn(async move {
            // Closed, and holding no data the application has yet to read,
            // which `memory_budget` counts until it is read or let go of.
            stream.released().await;
            drop(slot);
        });
        Some(Self {
            peer,
            is_initiator,
            topics,
            _runtime: runtime,
        })
    }

    /// Returns the remote peer's static public key.
    pub fn remote_public_key(&self) -> &[u8; 32] {
        &self.peer.remote_public_key
    }
}

impl fmt::Debug for SwarmConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmConnection")
            .field("remote_public_key", &short_hex(&self.peer.remote_public_key))
            .field("is_initiator", &self.is_initiator)
            .field("topics", &self.topics.len())
            .finish()
    }
}

/// Clone-able handle for controlling a running Hyperswarm.
#[derive(Clone)]
pub struct SwarmHandle {
    cmd_tx: mpsc::Sender<SwarmCommand>,
    dht: HyperDhtHandle,
    key_pair: KeyPair,
}

impl SwarmHandle {
    /// Access the underlying [`HyperDhtHandle`] for low-level DHT operations.
    ///
    /// This exposes mutable/immutable storage, manual peer lookup, and other
    /// DHT primitives not covered by the high-level swarm API.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use peeroxide::{spawn, discovery_key, JoinOpts, SwarmConfig, KeyPair};
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = SwarmConfig::with_public_bootstrap();
    /// let (_task, handle, _conn_rx) = spawn(config).await?;
    ///
    /// // Publish a mutable record under the swarm's own keypair
    /// let kp = handle.key_pair();
    /// handle.dht().mutable_put(kp, b"hello", 0).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Caveats
    ///
    /// - **Do not call `destroy()`** on the returned handle. The swarm owns
    ///   the DHT lifecycle; destroying it here will break discovery and
    ///   connection establishment.
    /// - **`connect` methods require a `UdxRuntime`** that is not accessible
    ///   from the public API. Use swarm-level topic joins for connection
    ///   establishment instead.
    pub fn dht(&self) -> &HyperDhtHandle {
        &self.dht
    }

    /// The Ed25519 key pair identifying this swarm node.
    ///
    /// This is the same key pair used for topic announcements and Noise
    /// handshakes. It can also be used with [`HyperDhtHandle::mutable_put`]
    /// to publish data that other peers can discover and verify.
    pub fn key_pair(&self) -> &KeyPair {
        &self.key_pair
    }

    /// Join a topic for peer discovery.
    ///
    /// When `opts.server` is true, the swarm announces so other peers can
    /// connect to us. When `opts.client` is true, the swarm looks up peers
    /// and initiates connections.
    pub async fn join(&self, topic: [u8; 32], opts: JoinOpts) -> Result<(), SwarmError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::Join {
                topic,
                server: opts.server,
                client: opts.client,
                reply_tx,
            })
            .await
            .map_err(|_| SwarmError::Destroyed)?;
        reply_rx.await.map_err(|_| SwarmError::ChannelClosed)?
    }

    /// Leave a topic, stopping discovery and unannouncing.
    pub async fn leave(&self, topic: [u8; 32]) -> Result<(), SwarmError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::Leave { topic, reply_tx })
            .await
            .map_err(|_| SwarmError::Destroyed)?;
        reply_rx.await.map_err(|_| SwarmError::ChannelClosed)?
    }

    /// Connect to the peer with `public_key`, and stay connected, without
    /// looking for it on a topic, as Node's `joinPeer`.
    ///
    /// For a peer whose key is known: it is dialled ahead of the peers found
    /// on topics, so that peers announced on a topic, real or not, do not
    /// hold it up. A dial that fails is tried again, as is a connection that
    /// closes, until [`Self::leave_peer`].
    ///
    /// Unlike in Node, it takes one of the `max_peers` slots, and waits for
    /// one when all are taken. While the swarm has peers joined this way, its
    /// dials of peers found on topics are held to a share of the slots, as
    /// in Node (half for one such peer, a third for two or three, a quarter
    /// for more), and leave a slot for each that is not connected. Peers
    /// that connect to the swarm, and connections it already holds, are not
    /// held to the share.
    pub async fn join_peer(&self, public_key: [u8; 32]) -> Result<(), SwarmError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::JoinPeer { public_key, reply_tx })
            .await
            .map_err(|_| SwarmError::Destroyed)?;
        reply_rx.await.map_err(|_| SwarmError::ChannelClosed)?
    }

    /// Stop keeping a connection to a peer joined with [`Self::join_peer`],
    /// as Node's `leavePeer`. A connection to it is not closed.
    pub async fn leave_peer(&self, public_key: [u8; 32]) -> Result<(), SwarmError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::LeavePeer { public_key, reply_tx })
            .await
            .map_err(|_| SwarmError::Destroyed)?;
        reply_rx.await.map_err(|_| SwarmError::ChannelClosed)?
    }

    /// Wait until all joined topics have completed their initial discovery.
    /// With no topic joined, as a swarm that only uses
    /// [`Self::join_peer`], it returns at once.
    pub async fn flush(&self) -> Result<(), SwarmError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::Flush { reply_tx })
            .await
            .map_err(|_| SwarmError::Destroyed)?;
        reply_rx.await.map_err(|_| SwarmError::ChannelClosed)?
    }

    /// Destroy the swarm, cancelling all discovery and closing connections.
    ///
    /// A connection the swarm accepted and is still setting up is closed,
    /// and its peer's stream destroyed, as Node's hyperdht does when its
    /// server closes. One already set up is still delivered to the
    /// connection receiver.
    ///
    /// Returns once the swarm has shut down and its DHT node is destroyed,
    /// as Node's `destroy()` resolves once its server and DHT node are
    /// closed. A call after the swarm is destroyed returns at once.
    pub async fn destroy(&self) -> Result<(), SwarmError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self.cmd_tx.send(SwarmCommand::Destroy { reply_tx }).await;
        let _ = reply_rx.await;
        Ok(())
    }
}

// ── Internal types ───────────────────────────────────────────────────────────

enum SwarmCommand {
    Join {
        topic: [u8; 32],
        server: bool,
        client: bool,
        reply_tx: oneshot::Sender<Result<(), SwarmError>>,
    },
    Leave {
        topic: [u8; 32],
        reply_tx: oneshot::Sender<Result<(), SwarmError>>,
    },
    JoinPeer {
        public_key: [u8; 32],
        reply_tx: oneshot::Sender<Result<(), SwarmError>>,
    },
    LeavePeer {
        public_key: [u8; 32],
        reply_tx: oneshot::Sender<Result<(), SwarmError>>,
    },
    Flush {
        reply_tx: oneshot::Sender<Result<(), SwarmError>>,
    },
    Destroy {
        reply_tx: oneshot::Sender<Result<(), SwarmError>>,
    },
}

#[allow(dead_code)] // Fields read during leave/unannounce (future)
struct TopicState {
    is_server: bool,
    is_client: bool,
    cancel_tx: Option<oneshot::Sender<()>>,
    refreshed: bool,
    /// Tells this join of the topic from an earlier one.
    join: u64,
}

/// See [`SwarmActor::occupancy`].
struct Occupancy {
    /// Connections held, and promised to peers not connected.
    taken: usize,
    /// The promises (dials, staged holepunches) to each peer not connected.
    promised_to: HashMap<[u8; 32], usize>,
    /// Peers joined with `join_peer`.
    joined: usize,
    /// Of those, the ones with no connection nor promise.
    unconnected_joined: usize,
}

struct ActorConfig {
    max_peers: usize,
    max_parallel: usize,
    firewall: u64,
    relay_through: Option<[u8; 32]>,
    relay_address: Option<std::net::SocketAddr>,
    local_connection: bool,
    limits: StreamLimits,
    relay_control_limits: StreamLimits,
}

struct SwarmActor {
    key_pair: KeyPair,
    dht: HyperDhtHandle,
    config: ActorConfig,
    runtime_handle: Arc<RuntimeHandle>,
    local_port: u16,

    topics: HashMap<[u8; 32], TopicState>,
    discovery_event_tx: mpsc::UnboundedSender<DiscoveryEvent>,

    peers: HashMap<[u8; 32], PeerInfo>,
    connections: ConnectionSet,
    queue: Vec<[u8; 32]>,

    conn_tx: mpsc::Sender<SwarmConnection>,

    server_registered: bool,
    relay_address: Option<Ipv4Peer>,

    /// The peers being dialled, one dial each: the dials in flight, at most
    /// `max_parallel`. The slots promised to dials are counted from it, and
    /// the peers joined by hand from `joined`, rather than by walking every
    /// peer known, so that counting costs the same however many peers were
    /// found.
    dialing: HashSet<[u8; 32]>,
    /// The peers joined with `join_peer`, each numbered from `next_joined`
    /// when it was joined: at one priority they are dialled in that order, as
    /// Node dials its `explicitPeers`, though a pass that can start no dial
    /// does not sort the queue.
    joined: HashMap<[u8; 32], u64>,
    next_joined: u64,
    flush_waiters: Vec<oneshot::Sender<Result<(), SwarmError>>>,
    /// The caller of the `destroy()` that ended the actor, answered once
    /// the swarm has shut down.
    destroy_reply: Option<oneshot::Sender<Result<(), SwarmError>>>,

    // Passive-holepunch state. When the server is firewalled, each accepted
    // handshake stages an InFlightHolepunch entry instead of immediately
    // creating a UDX connection. The entry persists across PEER_HOLEPUNCH
    // rounds (preserving SecurePayload tokens + the Holepuncher's NAT
    // analysis) and is resolved into a real SwarmConnection only when the
    // firewall hook on the puncher's primary socket commits the 4-tuple.
    connects: HashMap<u64, InFlightHolepunch>,
    pending_handshakes: HashMap<[u8; 32], u64>,
    /// The retry each waiting peer waits for: a `RetryDue` of any other is
    /// stale, from a retry since replaced or cancelled.
    retry_tokens: HashMap<[u8; 32], u64>,
    next_retry_token: u64,
    next_join: u64,
    next_holepunch_id: u64,
    /// Whether a slot was let go of without a dial taking it since, which
    /// the actor loop does after an event that may have freed one.
    slots_freed: bool,
    /// Where the results of dials go, once the actor runs.
    connect_result_tx: Option<mpsc::UnboundedSender<ConnectAttemptResult>>,
    /// The peer whose inbound handshake the actor is making room for, which
    /// the dial queue leaves alone meanwhile.
    admitting: Option<[u8; 32]>,
    /// The inbound attempts made so far, numbering each in turn.
    next_attempt: u64,
    /// Connections the server side is setting up that hold a `max_peers`
    /// slot, by the attempt's number, oldest first.
    inbound_setups: BTreeMap<u64, InboundSetup>,
    passive_hp_event_tx: mpsc::UnboundedSender<PassiveHolepunchEvent>,
    /// Handshakes whose passive puncher is being staged in a task, and those
    /// waiting for a place to stage in. The running ones hold a slot each.
    staging: StagingLane<ServerHandshake, RunningStaging>,
    /// Where the staging tasks report to, once the actor runs.
    staging_done_tx: mpsc::UnboundedSender<StagingDone>,

    // Noise replies to recent PEER_HANDSHAKEs, keyed by the client's Noise
    // message. A Node client sends the same message through up to two relays
    // in parallel and keeps the first reply; every copy must get that reply.
    handshake_replies: HandshakeReplyCache,
}

/// Noise replies to recent server-side PEER_HANDSHAKE requests, keyed by the
/// client's Noise message.
///
/// Node hyperdht clients send one handshake through up to two relays at once
/// (`lib/connect.js`, `Semaphore(2)`) and act on whichever reply arrives
/// first, so a server must answer every copy identically, as Node's
/// `Server._onpeerhandshake` does. Answering each copy with a fresh Noise
/// responder gives the client a reply for a session the server then replaces.
///
/// Entries are keyed by a hash of the client's Noise message and expire in
/// insertion order, so pruning is amortised O(1) per handshake. At most
/// `capacity` entries are kept; the oldest is evicted first.
struct HandshakeReplyCache {
    ttl: Duration,
    capacity: usize,
    entries: HashMap<[u8; 32], Vec<u8>>,
    order: VecDeque<(tokio::time::Instant, [u8; 32])>,
}

impl HandshakeReplyCache {
    fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The Noise reply already sent for this client Noise message, if any.
    fn get(&mut self, client_noise: &[u8]) -> Option<Vec<u8>> {
        self.prune();
        self.entries.get(&hash(client_noise)).cloned()
    }

    /// Record the reply to a client Noise message. The first reply wins: a
    /// later insert for the same message is ignored.
    fn insert(&mut self, client_noise: &[u8], reply_noise: Vec<u8>) {
        self.prune();
        let key = hash(client_noise);
        if self.entries.contains_key(&key) || self.capacity == 0 {
            return;
        }
        while self.entries.len() >= self.capacity {
            let Some((_, oldest)) = self.order.pop_front() else { break };
            self.entries.remove(&oldest);
        }
        self.order.push_back((tokio::time::Instant::now(), key));
        self.entries.insert(key, reply_noise);
    }

    /// Drop expired entries. Also run periodically by the actor so replies do
    /// not outlive their TTL while no handshakes arrive.
    fn prune(&mut self) {
        while let Some((at, key)) = self.order.front() {
            if at.elapsed() < self.ttl {
                break;
            }
            self.entries.remove(key);
            self.order.pop_front();
        }
        if self.order.is_empty() && self.entries.capacity() > 0 {
            self.entries = HashMap::new();
            self.order = VecDeque::new();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Wrap a Noise reply in the handshake envelope for the path the request took.
///
/// Per Node `lib/server.js _addHandshake`:
///   - inbound FROM_CLIENT → respond MODE_REPLY (direct reply path).
///   - inbound FROM_RELAY / FROM_SECOND_RELAY → respond MODE_FROM_SERVER
///     with peer_address pointing to the originating client (carried in
///     the inbound msg.peer_address). The dht layer will dispatch this
///     via dht.relay_with_tid back to the FE-holder, which then routes
///     a tid-preserved REPLY to the receiver.
fn encode_server_handshake_reply(
    inbound_mode: u64,
    peer_address: Option<Ipv4Peer>,
    noise_reply: Vec<u8>,
) -> Option<Vec<u8>> {
    let (mode, peer_address) = match inbound_mode {
        MODE_FROM_RELAY | MODE_FROM_SECOND_RELAY => (MODE_FROM_SERVER, peer_address),
        _ => (MODE_REPLY, None),
    };
    encode_handshake_to_bytes(&HandshakeMessage {
        mode,
        noise: noise_reply,
        peer_address,
        relay_address: None,
    })
    .ok()
}

/// State carried between the initial server handshake and the moment the
/// passive Holepuncher's primary socket sees its first probe. Owned
/// directly by `SwarmActor` (single-threaded mutation, no `Arc<Mutex>`).
struct InFlightHolepunch {
    remote_pk: [u8; 32],
    /// The place of the attempt among those the server side accepted.
    attempt: u64,
    /// The client host whose share of the running punches this one counts
    /// against, once it runs.
    punch_host: Option<String>,
    /// Persists across rounds so `token()` derivation is stable per Node
    /// `lib/holepuncher.js`.
    payload: SecurePayload,
    /// `None` once `punch()` has been spawned (the task takes ownership).
    /// Round handling between spawn and punch-land only updates state that
    /// can be reconstructed from the incoming round.
    puncher: Option<Holepuncher>,
    /// Dropped with the entry (the punch landed, or was given up), which
    /// tells the spawned `punch()` task to destroy the puncher. Until then
    /// the puncher keeps answering the client's probes after its own probe
    /// loop is over, as Node's does until it is destroyed.
    puncher_done: Option<oneshot::Sender<()>>,
    /// The spawned `punch()` task, which owns the puncher, its sockets and
    /// its randomized-punch slot until it has destroyed it.
    punch_task: Option<JoinHandle<()>>,
    /// Listening-mode UDX stream whose `set_firewall_hook` will commit the
    /// 4-tuple when the first probe lands.
    udx_stream: UdxStream,
    /// Clone of the puncher's primary `UdxSocket`. Held independently so
    /// the live UDP socket survives even after `puncher` is moved into a
    /// spawned `punch()` task, and so we have something to hand to
    /// `PeerConnection::new` when finalizing.
    udx_socket: UdxSocket,
    /// Kept verbatim from the original handshake; consumed by `SecretStream::from_session`
    /// when the punch lands.
    noise_result: NoiseWrapResult,
    /// Highest round number we have accepted so far. Used purely to detect
    /// reordered PEER_HOLEPUNCH duplicates; replies always echo
    /// `remote_hp.round` to stay in lockstep with the client loop.
    round: u64,
    /// 10s deadline. Cancelled when the firewall hook fires, or when the
    /// entry is closed: replaced by a new handshake from the same
    /// remote_pk, for room, for a host's share of the punches, or as the
    /// swarm shuts down.
    abort_task: Option<JoinHandle<()>>,
    /// Pre-computed addresses advertised in PEER_HOLEPUNCH reply
    /// `addresses`. MUST point at OUR puncher socket, not echo back the
    /// initiator's reflexive address (Phase 3 MVP: loopback only).
    local_punch_addrs: Vec<Ipv4Peer>,
}

impl InFlightHolepunch {
    /// Give the holepunch up, as Node's hyperdht does one it aborts or
    /// clears: its timer stops, its puncher closes, and its stream is
    /// destroyed. A punch that landed had connected the stream to the
    /// client, which the destroy tells; dropping the stream would end it
    /// here only, and leave the client waiting.
    ///
    /// Returns the running punch's task, told to destroy its puncher, for a
    /// caller that must know it has.
    fn close(mut self) -> Option<JoinHandle<()>> {
        if let Some(task) = self.abort_task.take() {
            task.abort();
        }
        if let Some(mut puncher) = self.puncher.take() {
            puncher.destroy();
        }
        self.puncher_done.take();
        self.udx_stream.handle().destroy();
        self.punch_task.take()
    }
}

/// Run a passive holepunch's punch in a task that owns its puncher: send its
/// probes, then go on answering the client's until `done` is dropped, as the
/// punch lands or is given up, and destroy the puncher.
fn spawn_punch(mut puncher: Holepuncher, done: oneshot::Receiver<()>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut done = done;
        let pool = SocketPool::new("0.0.0.0".into());
        if let Ok(rt) = UdxRuntime::new() {
            tokio::select! {
                _ = puncher.punch(&pool, &rt) => {
                    let _ = (&mut done).await;
                }
                // Landed or given up first: the probes stop.
                _ = &mut done => {}
            }
        }
        puncher.destroy();
    })
}

/// Close the holepunches staged or running as the swarm shuts down, as
/// Node's `Server._clearAll` does when its server closes, and wait for their
/// running punches to destroy their punchers.
async fn close_holepunches(connects: HashMap<u64, InFlightHolepunch>) {
    let punches: Vec<_> = connects.into_values().filter_map(InFlightHolepunch::close).collect();
    for punch in punches {
        let _ = punch.await;
    }
}

/// A connection the server side accepted and is setting up, which holds a
/// `max_peers` slot until it is set up.
struct InboundSetup {
    /// Set by whichever of the setup's task and the actor gets there first:
    /// the task, when the connection is set up and goes on to the
    /// application, or the actor, when it closes the setup, to make room or
    /// as the swarm shuts down.
    claimed: Arc<AtomicBool>,
    remote_pk: [u8; 32],
    slot: SlotRelease,
    task: JoinHandle<()>,
}

impl InboundSetup {
    /// Whether the connection was set up, or the setup closed, and the setup
    /// holds no slot of its own any more.
    fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::SeqCst)
    }

    /// Close the setup, unless its connection is set up already and goes on
    /// to the application, which its task then delivers. Returns whether it
    /// was closed: its slot is then the caller's to let go of.
    fn close(&self) -> bool {
        if self.claimed.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.task.abort();
        true
    }
}

/// Close the setups under way as the swarm shuts down, as Node's
/// `Server._clearAll` destroys the streams of handshakes not yet connected
/// when its server closes. Left alone, one would run on until it finished or
/// gave up, holding its socket, and its client, for up to
/// `SERVER_RELAY_SETUP_TIMEOUT`.
///
/// Returns once the tasks of those it closed have ended, so that each has
/// destroyed its streams before the swarm's DHT node is destroyed, as Node's
/// swarm closes its server before it destroys its DHT node. One whose
/// connection is set up already is not waited for: it waits on the
/// application to take its connection.
async fn close_inbound_setups(setups: BTreeMap<u64, InboundSetup>) {
    let closed: Vec<JoinHandle<()>> = setups
        .into_values()
        .filter(InboundSetup::close)
        .map(|setup| setup.task)
        .collect();
    for task in closed {
        let _ = task.await;
    }
}

/// Internal actor-loop events fired by the passive-holepunch path.
/// Decoupled from `SwarmCommand` because the firewall-hook closure must be
/// `FnOnce + Send + 'static` and cannot await the public command channel.
enum PassiveHolepunchEvent {
    /// Firewall hook fired — the puncher's primary socket has bound a
    /// remote 4-tuple at `addr`. Time to finalize the SecretStream.
    Punched { id: u64, addr: SocketAddr },
    /// 10s deadline elapsed without the hook firing.
    Abort { id: u64 },
}

struct ConnectAttemptResult {
    public_key: [u8; 32],
    result: Result<(PeerConnection, UdxRuntime), SwarmError>,
}

// ── Spawn ────────────────────────────────────────────────────────────────────

/// Create and start a Hyperswarm instance.
///
/// The spawned swarm discovers peers by topic and establishes encrypted
/// UDX connections for each [`SwarmConnection`]. By default, server-side
/// handshakes advertise the direct or hole-punched path selected by the
/// DHT/NAT logic. If [`SwarmConfig::relay_through`] is set, the server side
/// instead instructs clients to pair through that blind-relay node and then
/// opens its side of the relayed connection directly to the configured relay
/// address (when [`SwarmConfig::relay_address`] is provided) or via DHT
/// discovery of the relay node.
///
/// Returns a background task handle, a control handle, and a receiver
/// that yields each new [`SwarmConnection`].
pub async fn spawn(
    config: SwarmConfig,
) -> Result<(JoinHandle<()>, SwarmHandle, mpsc::Receiver<SwarmConnection>), SwarmError> {
    let Built {
        actor,
        inbox,
        handle,
        conn_rx,
        dht_join,
        runtime,
    } = build(config).await?;

    // Keep the DHT runtime alive for the swarm's lifetime.
    // We must await dht_join AFTER actor.run() (which calls dht.destroy()),
    // so the DhtNode finishes closing its IO sockets before we drop the runtime.
    let join = tokio::spawn(async move {
        let destroy_reply = actor.run(inbox).await;
        let _ = dht_join.await;
        drop(runtime);
        if let Some(reply_tx) = destroy_reply {
            let _ = reply_tx.send(Ok(()));
        }
    });

    Ok((join, handle, conn_rx))
}

/// A swarm's actor, built and not yet running, and what it runs with.
struct Built {
    actor: SwarmActor,
    inbox: Inbox,
    handle: SwarmHandle,
    conn_rx: mpsc::Receiver<SwarmConnection>,
    dht_join: JoinHandle<Result<(), HyperDhtError>>,
    /// The runtime the DHT's sockets run on, which must outlive the DHT.
    runtime: UdxRuntime,
}

/// What the actor's loop receives, besides the results of its own dials.
struct Inbox {
    cmd_rx: mpsc::Receiver<SwarmCommand>,
    discovery_rx: mpsc::UnboundedReceiver<DiscoveryEvent>,
    server_rx: mpsc::UnboundedReceiver<ServerEvent>,
    passive_hp_event_rx: mpsc::UnboundedReceiver<PassiveHolepunchEvent>,
    slot_release_rx: mpsc::UnboundedReceiver<SlotRelease>,
    staging_done_rx: mpsc::UnboundedReceiver<StagingDone>,
}

async fn build(config: SwarmConfig) -> Result<Built, SwarmError> {
    let limits = config.connection_limits();
    let relay_control_limits = config.relay_control_limits();
    let key_pair = config.key_pair.unwrap_or_else(KeyPair::generate);
    let runtime = UdxRuntime::new()?;

    let (dht_join, dht, server_rx) = hyperdht::spawn(&runtime, config.dht).await?;
    dht.bootstrapped().await?;

    let local_port = dht.dht().local_port().await?;
    // Fetch the actual port of the socket the server-side firewall hook
    // listens on (matches `dht.server_socket()` = primary_socket port). This
    // is what we must advertise in `addresses4` so the receiver dials the
    // same UDP socket where the sender's UDX demux is registered. For
    // firewalled nodes (default) this is the client_socket port, NOT the
    // dht `local_port` (which is the server_socket port).
    let primary_socket_port = match dht.server_socket().await? {
        Some(s) => match s.local_addr().await {
            Ok(addr) => addr.port(),
            Err(_) => local_port,
        },
        None => local_port,
    };
    tracing::info!(
        target: "peeroxide::_events::swarm::started",
        port = local_port,
        primary_port = primary_socket_port,
        "swarm started"
    );

    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let (conn_tx, conn_rx) = mpsc::channel(64);
    let (discovery_event_tx, discovery_event_rx) = mpsc::unbounded_channel();
    let (passive_hp_event_tx, passive_hp_event_rx) = mpsc::unbounded_channel();
    let (staging_done_tx, staging_done_rx) = mpsc::unbounded_channel();
    let (slot_release_tx, slot_release_rx) = mpsc::unbounded_channel();

    let handle_dht = dht.clone();
    let handle_key_pair = key_pair.clone();

    let actor = SwarmActor {
        key_pair,
        dht,
        config: ActorConfig {
            max_peers: config.max_peers,
            max_parallel: config.max_parallel,
            firewall: config.firewall,
            relay_through: config.relay_through,
            relay_address: config.relay_address,
            local_connection: config.local_connection,
            limits,
            relay_control_limits,
        },
        runtime_handle: runtime.handle(),
        local_port: primary_socket_port,
        topics: HashMap::new(),
        discovery_event_tx,
        peers: HashMap::new(),
        connections: ConnectionSet::new(slot_release_tx),
        queue: Vec::new(),
        conn_tx,
        server_registered: false,
        relay_address: config.relay_address.map(|addr| Ipv4Peer {
            host: addr.ip().to_string(),
            port: addr.port(),
        }),
        dialing: HashSet::new(),
        joined: HashMap::new(),
        next_joined: 0,
        flush_waiters: Vec::new(),
        destroy_reply: None,
        connects: HashMap::new(),
        pending_handshakes: HashMap::new(),
        retry_tokens: HashMap::new(),
        next_retry_token: 0,
        next_join: 0,
        next_holepunch_id: 0,
        slots_freed: false,
        connect_result_tx: None,
        admitting: None,
        next_attempt: 0,
        inbound_setups: BTreeMap::new(),
        passive_hp_event_tx,
        staging: StagingLane::new(MAX_CONCURRENT_STAGINGS, MAX_QUEUED_STAGINGS),
        staging_done_tx,
        handshake_replies: HandshakeReplyCache::new(
            HANDSHAKE_REPLY_TTL,
            HANDSHAKE_REPLY_CACHE_CAPACITY,
        ),
    };

    Ok(Built {
        actor,
        inbox: Inbox {
            cmd_rx,
            discovery_rx: discovery_event_rx,
            server_rx,
            passive_hp_event_rx,
            slot_release_rx,
            staging_done_rx,
        },
        handle: SwarmHandle {
            cmd_tx,
            dht: handle_dht,
            key_pair: handle_key_pair,
        },
        conn_rx,
        dht_join,
        runtime,
    })
}

// ── Actor ────────────────────────────────────────────────────────────────────

impl SwarmActor {
    /// Run until the swarm is destroyed or its last handle dropped, then shut
    /// it down. Returns the caller of the `destroy()` that ended it, if one
    /// did, to be answered once the swarm is gone.
    async fn run(mut self, inbox: Inbox) -> Option<oneshot::Sender<Result<(), SwarmError>>> {
        let Inbox {
            mut cmd_rx,
            mut discovery_rx,
            mut server_rx,
            mut passive_hp_event_rx,
            mut slot_release_rx,
            mut staging_done_rx,
        } = inbox;
        let (connect_result_tx, mut connect_result_rx) =
            mpsc::unbounded_channel::<ConnectAttemptResult>();
        self.connect_result_tx = Some(connect_result_tx.clone());

        let mut reply_sweep = tokio::time::interval(HANDSHAKE_REPLY_TTL);
        reply_sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    if self.handle_command(cmd, &connect_result_tx) {
                        break;
                    }
                }
                event = discovery_rx.recv() => {
                    if let Some(event) = event {
                        self.handle_discovery_event(event, &connect_result_tx);
                    }
                }
                event = server_rx.recv() => {
                    if let Some(event) = event {
                        let backlog = server_rx.len();
                        self.handle_server_event(event, backlog).await;
                        // A dial waiting for a slot takes one freed before a
                        // queued handshake does, so it goes first.
                        if std::mem::take(&mut self.slots_freed) {
                            self.attempt_connections(&connect_result_tx);
                        }
                        self.start_stagings().await;
                        // A handshake or round that closed an attempt, or
                        // ended one, may have left a slot no one took.
                        if std::mem::take(&mut self.slots_freed) {
                            self.attempt_connections(&connect_result_tx);
                        }
                    }
                }
                result = connect_result_rx.recv() => {
                    if let Some(result) = result {
                        self.handle_connect_result(result, &connect_result_tx);
                        self.start_stagings().await;
                    }
                }
                // A connection was dropped, or a server-side one failed before
                // it was established: its slot is free again.
                released = slot_release_rx.recv() => {
                    if let Some(released) = released {
                        self.handle_slot_released(released, &connect_result_tx);
                        self.start_stagings().await;
                    }
                }
                event = passive_hp_event_rx.recv() => {
                    if let Some(event) = event {
                        self.handle_passive_holepunch_event(event).await;
                        // A punch given up at its window frees the slot of a
                        // running punch, which a handshake waiting behind a
                        // staging cannot close for itself; it is not staged
                        // before the next event restarts the queue otherwise.
                        // A waiting dial takes the slot before that handshake.
                        self.attempt_connections(&connect_result_tx);
                        self.start_stagings().await;
                    }
                }
                done = staging_done_rx.recv() => {
                    if let Some(done) = done {
                        self.handle_staging_done(done).await;
                        // A staging that ends with no connection promised
                        // gives its slot back without a connection to say so;
                        // a waiting dial takes it before a queued handshake.
                        self.attempt_connections(&connect_result_tx);
                        self.start_stagings().await;
                    }
                }
                _ = reply_sweep.tick() => {
                    self.handshake_replies.prune();
                }
            }
        }

        for (_, state) in self.topics.drain() {
            if let Some(cancel) = state.cancel_tx {
                let _ = cancel.send(());
            }
        }

        for running in self.staging.drain() {
            running.task.abort();
        }

        if self.server_registered {
            let target = hash(&self.key_pair.public_key);
            self.dht.unregister_server(&target);
            self.server_registered = false;
        }

        close_inbound_setups(std::mem::take(&mut self.inbound_setups)).await;
        close_holepunches(std::mem::take(&mut self.connects)).await;

        let _ = self.dht.destroy().await;
        self.destroy_reply.take()
    }

    /// Returns `true` when the actor should shut down.
    fn handle_command(
        &mut self,
        cmd: SwarmCommand,
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) -> bool {
        match cmd {
            SwarmCommand::Join {
                topic,
                server,
                client,
                reply_tx,
            } => {
                let result = self.do_join(topic, server, client);
                let _ = reply_tx.send(result);
                false
            }
            SwarmCommand::Leave { topic, reply_tx } => {
                let result = self.do_leave(topic);
                let _ = reply_tx.send(result);
                false
            }
            SwarmCommand::JoinPeer { public_key, reply_tx } => {
                self.do_join_peer(public_key, connect_result_tx);
                let _ = reply_tx.send(Ok(()));
                false
            }
            SwarmCommand::LeavePeer { public_key, reply_tx } => {
                self.do_leave_peer(public_key, connect_result_tx);
                let _ = reply_tx.send(Ok(()));
                false
            }
            SwarmCommand::Flush { reply_tx } => {
                if self.all_topics_refreshed() {
                    let _ = reply_tx.send(Ok(()));
                } else {
                    self.flush_waiters.push(reply_tx);
                }
                false
            }
            SwarmCommand::Destroy { reply_tx } => {
                if self.server_registered {
                    let target = hash(&self.key_pair.public_key);
                    self.dht.unregister_server(&target);
                    self.server_registered = false;
                }
                self.destroy_reply = Some(reply_tx);
                true
            }
        }
    }

    fn do_join(&mut self, topic: [u8; 32], server: bool, client: bool) -> Result<(), SwarmError> {
        if self.topics.contains_key(&topic) {
            return Ok(());
        }

        if server && !self.server_registered {
            let target = hash(&self.key_pair.public_key);
            self.dht.register_server(&target);
            self.server_registered = true;
            tracing::debug!(pk = %short_hex(&self.key_pair.public_key), "server registered");
        }

        let (cancel_tx, cancel_rx) = oneshot::channel();
        let join = self.next_join;
        self.next_join += 1;
        let relay_addresses = self
            .relay_address
            .as_ref()
            .map_or_else(Vec::new, |a| vec![a.clone()]);

        tokio::spawn(run_discovery(
            PeerDiscoveryConfig {
                topic,
                join,
                is_server: server,
                is_client: client,
            },
            self.dht.clone(),
            self.key_pair.clone(),
            relay_addresses,
            self.discovery_event_tx.clone(),
            cancel_rx,
        ));

        self.topics.insert(
            topic,
            TopicState {
                is_server: server,
                is_client: client,
                cancel_tx: Some(cancel_tx),
                refreshed: false,
                join,
            },
        );
        Ok(())
    }

    fn do_leave(&mut self, topic: [u8; 32]) -> Result<(), SwarmError> {
        if let Some(state) = self.topics.remove(&topic) {
            if let Some(cancel) = state.cancel_tx {
                let _ = cancel.send(());
            }
            let mut unneeded = HashSet::new();
            for (pk, peer) in &mut self.peers {
                let was_on = peer.topics.contains(&topic);
                peer.topics.retain(|t| *t != topic);
                if was_on && peer.topics.is_empty() && !peer.explicit {
                    unneeded.insert(*pk);
                }
            }
            // A peer on no topic still joined, and not joined by hand, is not
            // dialled again, so it leaves the queue and its retry now, not
            // when the queue is next looked at or the retry is due, and is
            // forgotten unless a dial or connection still holds it.
            if !unneeded.is_empty() {
                self.queue.retain(|pk| !unneeded.contains(pk));
                for pk in &unneeded {
                    if let Some(info) = self.peers.get_mut(pk) {
                        info.queued = false;
                        info.set_waiting(false);
                    }
                    self.retry_tokens.remove(pk);
                    self.maybe_forget(pk);
                }
            }

            if state.is_server && self.server_registered {
                let has_remaining_server_topics =
                    self.topics.values().any(|t| t.is_server);
                if !has_remaining_server_topics {
                    let target = hash(&self.key_pair.public_key);
                    self.dht.unregister_server(&target);
                    self.server_registered = false;
                    tracing::debug!(
                        pk = %short_hex(&self.key_pair.public_key),
                        "server unregistered (no remaining server topics)"
                    );
                }
            }
        }
        // A flush waiting on the topic left need not wait for it.
        self.check_flush_waiters();
        Ok(())
    }

    /// As Node's `joinPeer`.
    fn do_join_peer(
        &mut self,
        public_key: [u8; 32],
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) {
        if public_key == self.key_pair.public_key {
            return;
        }
        let connected = self.connections.has(&public_key);
        // Joined again, a peer keeps its place, as in Node's `explicitPeers`.
        let next = &mut self.next_joined;
        self.joined.entry(public_key).or_insert_with(|| {
            *next += 1;
            *next
        });
        let info = self
            .peers
            .entry(public_key)
            .or_insert_with(|| PeerInfo::new(public_key, Vec::new()));
        info.explicit = true;
        // A peer waiting out a retry is dialled when its wait is over.
        if !(connected || info.banned || info.queued || info.connecting || info.is_waiting()) {
            // Node's `_deprioritize`: a peer joined by hand is tried again
            // however often it failed, at the lowest priority.
            info.attempts = info.attempts.min(3);
            info.queued = true;
            info.priority = info.get_priority();
            self.queue.push(public_key);
        }
        // A peer joined by hand is dialled ahead of the peers found, and
        // holds them to their share.
        self.attempt_connections(connect_result_tx);
    }

    /// As Node's `leavePeer`.
    fn do_leave_peer(
        &mut self,
        public_key: [u8; 32],
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) {
        let Some(info) = self.peers.get_mut(&public_key) else {
            return;
        };
        info.explicit = false;
        self.joined.remove(&public_key);
        // Kept for nothing else, it is not dialled again, and a later
        // `join_peer` starts afresh.
        if info.topics.is_empty() && info.queued {
            info.queued = false;
            self.queue.retain(|pk| *pk != public_key);
        }
        // A retry only being joined by hand allowed is cancelled, so that
        // the peer is forgotten, or found again on a topic, at once.
        if info.is_waiting() && (info.topics.is_empty() || info.attempts > 3) {
            info.set_waiting(false);
            self.retry_tokens.remove(&public_key);
        }
        self.maybe_forget(&public_key);
        // The peers found on topics may have more room now.
        self.attempt_connections(connect_result_tx);
    }

    /// Forget a peer the swarm has no more use for: not joined by hand, and
    /// not connected, dialled, queued or waiting to be, as Node's
    /// `_maybeDeletePeer`. The topics it was found on do not keep it, as they
    /// do not in Node: on a topic still joined, the topic's next lookup finds
    /// it again.
    fn maybe_forget(&mut self, public_key: &[u8; 32]) {
        let connected = self.connections.has(public_key);
        if self
            .peers
            .get(public_key)
            .is_some_and(|info| info.is_unheld() && !info.connecting && !connected)
        {
            self.peers.remove(public_key);
        }
    }

    fn handle_discovery_event(
        &mut self,
        event: DiscoveryEvent,
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) {
        match event {
            DiscoveryEvent::PeerFound {
                public_key,
                relay_addresses,
                topic,
                join,
            } => {
                if public_key == self.key_pair.public_key {
                    return;
                }
                // A lookup still running when its topic was left, or left
                // and joined again.
                if !self.is_current_join(&topic, join) {
                    return;
                }
                if self.connections.has(&public_key) {
                    return;
                }

                // Recorded and queued however many slots are taken: the dial
                // waits for room in `attempt_connections`, as Node's
                // `_handlePeer` queues every peer found and its
                // `_attemptClientConnections` waits for `_withinMaxPeers`.
                let info = self
                    .peers
                    .entry(public_key)
                    .or_insert_with(|| PeerInfo::new(public_key, relay_addresses.clone()));

                if !relay_addresses.is_empty() {
                    info.relay_addresses = relay_addresses;
                }
                if !info.topics.contains(&topic) {
                    info.topics.push(topic);
                }

                if !info.queued && !info.connecting && !info.banned && !info.is_waiting() {
                    // Found again: its failed attempts start over, as Node's
                    // `_handlePeer` resets a peer not joined by hand.
                    if !info.explicit {
                        info.attempts = 0;
                    }
                    info.queued = true;
                    info.priority = info.get_priority();
                    self.queue.push(public_key);
                    // Defer the dial attempt until RefreshComplete to avoid a
                    // queue-time relay-snapshot race. A single lookup typically
                    // yields multiple PeerFound events per peer (one per
                    // responding FE-holder) and relay_addresses accumulates
                    // across them. Spawning the dial on the first event would
                    // snapshot a partial list; the spawned task can't pick up
                    // later relay additions. RefreshComplete fires once all
                    // PeerFound events for a refresh have been processed, so
                    // info.relay_addresses is at its widest by then.
                }
            }
            DiscoveryEvent::RetryDue { public_key, token } => {
                if self.retry_tokens.get(&public_key) != Some(&token) {
                    return;
                }
                self.retry_tokens.remove(&public_key);
                // The wait is over: the peer is queued again, to be dialled
                // when there is room, unless it has failed four times, after
                // which only finding it again brings it back, as in Node's
                // `_requeue` (`attempts > 3`).
                let connected = self.connections.has(&public_key);
                let Some(info) = self.peers.get_mut(&public_key) else {
                    return;
                };
                info.set_waiting(false);
                if info.explicit {
                    info.attempts = info.attempts.min(3);
                }
                if info.attempts > 3
                    || connected
                    || info.queued
                    || info.connecting
                    || info.banned
                    || (info.topics.is_empty() && !info.explicit)
                {
                    self.maybe_forget(&public_key);
                    return;
                }
                info.queued = true;
                info.priority = info.get_priority();
                self.queue.push(public_key);
                self.attempt_connections(connect_result_tx);
            }
            DiscoveryEvent::RefreshComplete { topic, join } => {
                if !self.is_current_join(&topic, join) {
                    return;
                }
                if let Some(state) = self.topics.get_mut(&topic) {
                    state.refreshed = true;
                }
                self.attempt_connections(connect_result_tx);
                self.check_flush_waiters();
            }
        }
    }

    /// The connection slots taken, as `peer` would see them: connections
    /// held, and connections promised, a dial in flight or a staged passive
    /// holepunch. A promise to `peer` itself is left out, since a connection
    /// with `peer` that arrives another way takes its slot, and so is one to
    /// a peer already connected, whose slot is counted once.
    fn slots_taken(&self, peer: &[u8; 32]) -> usize {
        self.slots_taken_excluding(Some(peer))
    }

    /// [`Self::slots_taken`] for a peer that may not be known yet.
    fn slots_taken_excluding(&self, peer: Option<&[u8; 32]>) -> usize {
        let promised = |pk: &[u8; 32]| Some(pk) != peer && !self.connections.has(pk);
        let dialing = self.dialing.iter().filter(|pk| promised(pk)).count();
        let staged = self
            .connects
            .values()
            .filter(|entry| promised(&entry.remote_pk))
            .count();
        self.connections.len() + dialing + staged + self.staging.running_len()
    }

    /// Whether a connection with `peer` fits under `max_peers`, counting
    /// the connections promised as well as those held: so however many
    /// complete at once, the swarm never holds more than `max_peers`, and a
    /// `memory_budget` shared out over them holds.
    fn has_room_for(&self, peer: &[u8; 32]) -> bool {
        self.slots_taken(peer) < self.config.max_peers
    }

    /// Make room for a connection with `peer`, when it is known, by closing
    /// inbound attempts whose peers have not connected, the one made longest
    /// ago first, a staged puncher (or one being staged) that is not yet
    /// punching before a connection being set up. A running punch is never
    /// closed. Returns
    /// whether a connection with `peer` then fits under `max_peers`, the
    /// slots of dials in flight counted.
    fn make_room(&mut self, peer: Option<&[u8; 32]>) -> bool {
        self.make_room_with(peer, true)
    }

    /// [`Self::make_room`] without closing a puncher being staged, for a
    /// handshake that is to start a staging of its own.
    fn make_room_keeping_stagings(&mut self, peer: Option<&[u8; 32]>) -> bool {
        self.make_room_with(peer, false)
    }

    fn make_room_with(&mut self, peer: Option<&[u8; 32]>, may_close_staging: bool) -> bool {
        self.reap_inbound_setups();
        while self.slots_taken_excluding(peer) >= self.config.max_peers {
            if !self.close_oldest_unconnected(peer, may_close_staging) {
                return false;
            }
            // A dial waiting for a slot takes the one just freed before the
            // handshake that freed it does: the handshake then closes
            // another, if it can, so that dials are held up no longer than
            // an attempt's timeout would hold them.
            if let Some(tx) = self.connect_result_tx.clone() {
                self.slots_freed = false;
                // `peer` connects to us now: dialling it as well would start a
                // second connection to the same peer.
                self.admitting = peer.copied();
                self.attempt_connections(&tx);
                self.admitting = None;
            }
        }
        true
    }

    /// Forget setups that ended. One that failed let go of its slot in a
    /// message the actor may not have read yet, which is done here, so that
    /// the slot is not counted meanwhile.
    fn reap_inbound_setups(&mut self) {
        let ended: Vec<u64> = self
            .inbound_setups
            .iter()
            .filter(|(_, setup)| setup.is_claimed() || setup.task.is_finished())
            .map(|(attempt, _)| *attempt)
            .collect();
        for attempt in ended {
            let Some(setup) = self.inbound_setups.remove(&attempt) else {
                continue;
            };
            if !setup.is_claimed() {
                self.release_slot(setup.slot);
            }
        }
    }

    /// The punchers staged whose peers have not connected: the ones a new
    /// handshake can close for room.
    fn staged_unconnected_len(&self) -> usize {
        self.connects
            .values()
            .filter(|entry| entry.puncher.is_some() && !self.connections.has(&entry.remote_pk))
            .count()
    }

    /// Close the inbound attempt made longest ago whose peer has not
    /// connected and whose closing makes room for a connection with `peer`,
    /// if any.
    fn close_oldest_unconnected(&mut self, peer: Option<&[u8; 32]>, may_close_staging: bool) -> bool {
        let staged = self
            .connects
            .iter()
            .filter(|(_, entry)| {
                entry.puncher.is_some()
                    && Some(&entry.remote_pk) != peer
                    && !self.connections.has(&entry.remote_pk)
            })
            .min_by_key(|(_, entry)| entry.attempt)
            .map(|(id, _)| *id);
        // A puncher still being staged is the same kind of attempt: its client
        // is not known yet, so it is never the peer room is made for.
        let staging = self.staging.oldest_running().filter(|_| may_close_staging);
        let staged_attempt = staged.and_then(|id| self.connects.get(&id)).map(|entry| entry.attempt);
        if let Some(attempt) = staging.filter(|attempt| staged_attempt.is_none_or(|other| *attempt < other)) {
            tracing::debug!(attempt, "server: closing the oldest puncher being staged to make room");
            self.close_staging(attempt);
            return true;
        }
        if let Some(id) = staged {
            tracing::debug!(id, "server: closing the oldest staged holepunch to make room");
            self.drop_holepunch(id);
            return true;
        }
        // Closing a setup whose peer is also promised a slot another way, or
        // is `peer`, frees nothing: the promise is counted once its
        // connection is gone.
        let oldest = self
            .inbound_setups
            .iter()
            .find(|(_, setup)| {
                let pk = &setup.remote_pk;
                Some(pk) != peer
                    && !self.peers.get(pk).is_some_and(|info| info.connecting)
                    && !self.connects.values().any(|entry| entry.remote_pk == *pk)
            })
            .map(|(attempt, _)| *attempt);
        let Some(attempt) = oldest else {
            return false;
        };
        let Some(setup) = self.inbound_setups.remove(&attempt) else {
            return false;
        };
        // Set up as it is closed: the task frees the slot no more.
        if !setup.close() {
            return true;
        }
        tracing::debug!("server: closing the oldest connection being set up to make room");
        self.release_slot(setup.slot);
        true
    }

    /// Drop the staged or running holepunch `id`: its timer stops, its
    /// puncher closes, and its handshake is answered no more.
    fn drop_holepunch(&mut self, id: u64) {
        let Some(entry) = self.connects.remove(&id) else {
            return;
        };
        self.pending_handshakes.remove(&entry.remote_pk);
        entry.close();
        self.slots_freed = true;
    }

    /// How many punches are running for the client host `host`.
    fn punches_for_host(&self, host: &str) -> usize {
        self.connects
            .values()
            .filter(|entry| entry.puncher.is_none() && entry.punch_host.as_deref() == Some(host))
            .count()
    }

    /// Set up an accepted connection in a task, holding `slot` until it is
    /// set up and delivered, or fails. Until then the swarm may close it to
    /// make room for a newer attempt, or as it shuts down.
    fn start_inbound_setup(
        &mut self,
        remote_pk: [u8; 32],
        slot: ConnectionSlot,
        setup: impl std::future::Future<Output = Result<(PeerConnection, UdxRuntime), SwarmError>>
            + Send
            + 'static,
    ) {
        let attempt = self.next_attempt;
        self.next_attempt += 1;
        let claimed = Arc::new(AtomicBool::new(false));
        let released = slot.release_key();
        let conn_tx = self.conn_tx.clone();
        let task_claimed = Arc::clone(&claimed);
        let task = tokio::spawn(async move {
            match setup.await {
                Ok((conn, runtime)) => {
                    if task_claimed.swap(true, Ordering::SeqCst) {
                        // The actor closed it as it finished: to make room,
                        // letting go of its slot, or as the swarm shut down.
                        conn.stream.get_ref().handle().destroy();
                        return;
                    }
                    if let Some(swarm_conn) = SwarmConnection::new(conn, false, vec![], runtime, slot) {
                        deliver(conn_tx, swarm_conn).await;
                    }
                }
                Err(e) => {
                    tracing::debug!(pk = %short_hex(&remote_pk), err = %e, "server: connection setup failed");
                    drop(slot);
                }
            }
        });
        self.reap_inbound_setups();
        self.inbound_setups
            .insert(attempt, InboundSetup { claimed, remote_pk, slot: released, task });
    }

    /// The slots taken and promised, and the peers joined with `join_peer`,
    /// counted once for a pass over the dial queue.
    fn occupancy(&self) -> Occupancy {
        let mut occupancy = Occupancy {
            // A staging's client is not known yet: it is promised to no peer.
            taken: self.connections.len() + self.staging.running_len(),
            promised_to: HashMap::new(),
            joined: self.joined.len(),
            unconnected_joined: 0,
        };
        let mut promise = |pk: [u8; 32]| {
            if !self.connections.has(&pk) {
                occupancy.taken += 1;
                *occupancy.promised_to.entry(pk).or_insert(0) += 1;
            }
        };
        for pk in &self.dialing {
            promise(*pk);
        }
        for entry in self.connects.values() {
            promise(entry.remote_pk);
        }
        for pk in self.joined.keys() {
            if !occupancy.promised_to.contains_key(pk) && !self.connections.has(pk) {
                occupancy.unconnected_joined += 1;
            }
        }
        occupancy
    }

    /// Whether a dial of `peer` fits. One joined with `join_peer` needs a
    /// slot, as [`Self::has_room_for`]. One found on a topic, while peers
    /// are joined that way, is held to a share of `max_peers`, as Node's
    /// `_withinMaxPeers`, and leaves a slot for each such peer not yet
    /// connected, which Node lets past `max_peers`.
    fn dial_has_room(&self, occupancy: &Occupancy, peer: &[u8; 32], explicit: bool) -> bool {
        let taken = occupancy.taken - occupancy.promised_to.get(peer).copied().unwrap_or(0);
        self.room_at(occupancy, taken, explicit)
    }

    /// [`Self::dial_has_room`] for a peer that sees `taken` slots taken.
    /// Where it holds for some number of slots taken, it holds for any
    /// fewer; and where it holds for a peer found on a topic, it holds for
    /// one joined by hand.
    fn room_at(&self, occupancy: &Occupancy, taken: usize, explicit: bool) -> bool {
        let max = self.config.max_peers;
        if explicit {
            return taken < max;
        }
        let factor = match occupancy.joined {
            0 => 1,
            1 => 2,
            2 | 3 => 3,
            _ => 4,
        };
        factor * taken < max && taken + occupancy.unconnected_joined < max
    }

    /// Whether a peer in the dial queue may have room for a dial, judged
    /// without reading the queue, in time that grows with the peers joined
    /// by hand but not with the peers found: each queued peer joined by hand
    /// as the pass judges it, and the peers found on topics from the fewest
    /// slots any of them sees taken, which leaves out the promises to that
    /// peer. It holds whenever [`Self::dial_has_room`] holds for a peer the
    /// pass may dial.
    fn queue_may_have_room(&self, occupancy: &Occupancy) -> bool {
        let candidate = |pk: &[u8; 32]| {
            Some(pk) != self.admitting.as_ref()
                && self.peers.get(pk).is_some_and(|info| info.queued)
        };
        if self
            .joined
            .keys()
            .any(|pk| candidate(pk) && self.dial_has_room(occupancy, pk, true))
        {
            return true;
        }
        let own = occupancy
            .promised_to
            .iter()
            .filter(|(pk, _)| candidate(pk) && !self.joined.contains_key(*pk))
            .map(|(_, promised)| *promised)
            .max()
            .unwrap_or(0);
        self.room_at(occupancy, occupancy.taken - own, false)
    }

    fn attempt_connections(
        &mut self,
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) {
        while self.dialing.len() < self.config.max_parallel && !self.queue.is_empty() {
            // A full swarm keeps every peer it finds queued, and this runs on
            // almost every event: while no peer in the queue can have room,
            // the queue is not read, as Node's `_attemptClientConnections`
            // stops at once while `_shouldConnect` is false. A queued peer
            // that has connected in meanwhile stays queued until a pass reads
            // it, as Node skips one only when it comes to dial it.
            let occupancy = self.occupancy();
            if !self.queue_may_have_room(&occupancy) {
                break;
            }

            // Peers joined by hand first, as Node dials them ahead of its
            // queue; then by priority, descending.
            let (peers, joined) = (&self.peers, &self.joined);
            self.queue
                .sort_by_key(|pk| std::cmp::Reverse(dial_order(peers, joined, pk)));

            // A peer that has since connected, been banned, or lost the last
            // topic it was found on is not dialled.
            let stale: HashSet<[u8; 32]> = self
                .queue
                .iter()
                .filter(|pk| {
                    self.connections.has(pk)
                        || self.peers.get(*pk).is_none_or(|info| {
                            info.banned || (info.topics.is_empty() && !info.explicit)
                        })
                })
                .copied()
                .collect();
            if !stale.is_empty() {
                self.queue.retain(|pk| !stale.contains(pk));
                for pk in &stale {
                    if let Some(info) = self.peers.get_mut(pk) {
                        info.queued = false;
                    }
                    self.maybe_forget(pk);
                }
                continue;
            }

            // A dial takes its slot when it starts. A peer that has no room
            // (one joined by hand, or one found on a topic past its share)
            // does not hold up one that has, such as a peer with a slot
            // staged for it already.
            let room = |pk: &[u8; 32]| {
                let explicit = self.peers.get(pk).is_some_and(|info| info.explicit);
                self.dial_has_room(&occupancy, pk, explicit)
            };
            let Some(next) = next_dial(
                &self.queue,
                |pk| dial_order(&self.peers, &self.joined, pk),
                |pk| Some(pk) != self.admitting.as_ref() && room(pk),
                &mut rand::rng(),
            ) else {
                break;
            };
            let pk = self.queue.remove(next);
            let relay_addrs = if let Some(info) = self.peers.get_mut(&pk) {
                info.queued = false;
                info.connecting = true;
                info.attempts += 1;
                info.relay_addresses.clone()
            } else {
                vec![]
            };

            self.dialing.insert(pk);
            let dht = self.dht.clone();
            let key_pair = self.key_pair.clone();
            let result_tx = connect_result_tx.clone();
            let rh = self.runtime_handle.clone();
            let mut connect_opts =
                peeroxide_dht::hyperdht::ConnectOpts::default().with_limits(self.config.limits);
            connect_opts.local_connection = self.config.local_connection;
            connect_opts.relay_control_limits = Some(self.config.relay_control_limits);

            tokio::spawn(async move {
                let conn_runtime = UdxRuntime::shared(rh);
                tracing::debug!(pk = %short_hex(&pk), "connecting to peer");
                let dial = dht.connect_with_options(&key_pair, pk, &relay_addrs, &conn_runtime, connect_opts);
                let result = tokio::time::timeout(DIAL_TIMEOUT, dial).await.unwrap_or_else(|_| {
                    Err(HyperDhtError::StreamEstablishment(format!(
                        "dial not done within {}s",
                        DIAL_TIMEOUT.as_secs()
                    )))
                });
                match result {
                    Ok(conn) => {
                        tracing::info!(
                            target: "peeroxide::_events::peer::connected",
                            pk = %short_hex(&pk),
                            "peer connected"
                        );
                        let _ = result_tx.send(ConnectAttemptResult {
                            public_key: pk,
                            result: Ok((conn, conn_runtime)),
                        });
                    }
                    Err(e) => {
                        tracing::info!(
                            target: "peeroxide::_events::peer::connect_failed",
                            pk = %short_hex(&pk),
                            err = %e,
                            "peer connect failed"
                        );
                        let _ = result_tx.send(ConnectAttemptResult {
                            public_key: pk,
                            result: Err(SwarmError::Dht(e)),
                        });
                    }
                }
            });
        }
    }

    fn handle_connect_result(
        &mut self,
        result: ConnectAttemptResult,
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) {
        self.dialing.remove(&result.public_key);

        if let Some(info) = self.peers.get_mut(&result.public_key) {
            info.connecting = false;
        }

        match result.result {
            Ok((conn, runtime)) => {
                let pk = result.public_key;

                // Dedup: the connection opened by the larger key is kept, on
                // both sides. The other is destroyed, as Node's hyperswarm
                // destroys a duplicate, so that its remote lets go of it too.
                if let Some(existing) = self.connections.get(&pk) {
                    let we_are_dominant = self.key_pair.public_key > pk;
                    if existing.is_initiator == we_are_dominant {
                        tracing::debug!(pk = %short_hex(&pk), "dedup: keeping existing");
                        conn.stream.get_ref().handle().destroy();
                        self.attempt_connections(connect_result_tx);
                        return;
                    }
                    tracing::debug!(pk = %short_hex(&pk), "dedup: replacing existing");
                    self.connections.supersede(&pk);
                }

                // The dial took its slot when it started. A connection it
                // replaced counts until it is released, so the swarm may hold
                // one more for a moment.
                debug_assert!(
                    self.has_room_for(&pk) || self.connections.superseded() > 0,
                    "a dial completed past max_peers"
                );
                let slot = self.connections.add(pk, true);

                let topics = if let Some(info) = self.peers.get_mut(&pk) {
                    info.connected();
                    info.topics.clone()
                } else {
                    vec![]
                };

                if let Some(swarm_conn) = SwarmConnection::new(conn, true, topics, runtime, slot) {
                    match self.conn_tx.try_send(swarm_conn) {
                        Ok(()) => {}
                        // It waits for room elsewhere, its slot held: it may
                        // be the one connection kept with a duplicate's peer.
                        Err(mpsc::error::TrySendError::Full(swarm_conn)) => {
                            tokio::spawn(deliver(self.conn_tx.clone(), swarm_conn));
                        }
                        Err(mpsc::error::TrySendError::Closed(swarm_conn)) => {
                            swarm_conn.peer.stream.get_ref().handle().destroy();
                        }
                    }
                }
            }
            Err(e) => {
                tracing::debug!(pk = %short_hex(&result.public_key), err = %e, "connect failed");
                self.schedule_retry(result.public_key);
                self.maybe_forget(&result.public_key);
            }
        }

        self.attempt_connections(connect_result_tx);
    }

    fn handle_slot_released(
        &mut self,
        released: SlotRelease,
        connect_result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
    ) {
        if self.release_slot(released) {
            self.slots_freed = false;
            self.attempt_connections(connect_result_tx);
        }
    }

    /// Let go of a slot. Returns whether one was held, so that a dial may
    /// take it.
    fn release_slot(&mut self, released: SlotRelease) -> bool {
        let pk = released.0;
        match self.connections.release(released) {
            Released::Current => {
                tracing::debug!(pk = %short_hex(&pk), "connection closed, released its slot");
                if let Some(info) = self.peers.get_mut(&pk) {
                    info.disconnected();
                    // A peer joined by hand is connected to again.
                    if info.explicit && !info.banned && !info.queued && !info.connecting {
                        self.schedule_retry(pk);
                    }
                }
                self.maybe_forget(&pk);
            }
            Released::Superseded => {
                tracing::debug!(pk = %short_hex(&pk), "a replaced connection released its slot");
            }
            Released::Stale => return false,
        }
        self.slots_freed = true;
        true
    }

    fn schedule_retry(&mut self, pk: [u8; 32]) {
        let Some(info) = self.peers.get_mut(&pk) else {
            return;
        };
        // After the fourth failed attempt only finding the peer again brings
        // it back, so it is not left waiting, which would keep that out. A
        // peer joined by hand is tried again however often it failed.
        if info.banned || (!info.explicit && (info.topics.is_empty() || info.attempts > 3)) {
            return;
        }

        let delay = retry_delay(info);
        info.set_waiting(true);
        // This retry replaces any the peer was waiting for.
        let token = self.next_retry_token;
        self.next_retry_token += 1;
        self.retry_tokens.insert(pk, token);

        let event_tx = self.discovery_event_tx.clone();

        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = event_tx.send(DiscoveryEvent::RetryDue { public_key: pk, token });
        });
    }

    /// Handle one server event. `backlog` is how many more are waiting unread:
    /// past [`SHED_NEW_REQUESTS_AT`] a handshake, and a round for a session not
    /// staged, is answered with no reply without being looked at, and past
    /// [`SHED_ALL_REQUESTS_AT`] an event is dropped unread, with no response.
    async fn handle_server_event(&mut self, event: ServerEvent, backlog: usize) {
        let shed = Shed::at(backlog);
        if shed == Shed::Everything {
            return;
        }
        match event {
            ServerEvent::PeerHandshake {
                msg,
                from,
                peer_address,
                target: _,
                reply_tx,
            } => {
                self.handle_server_handshake(msg, from, peer_address, reply_tx, shed)
                    .await;
            }
            ServerEvent::PeerHolepunch {
                msg,
                from: _,
                peer_address,
                target: _,
                reply_tx,
            } => {
                if shed == Shed::NewRequests && !self.connects.contains_key(&msg.id) {
                    let _ = reply_tx.send(None);
                    return;
                }
                self.handle_peer_holepunch(msg, peer_address, reply_tx).await;
            }
            _ => {}
        }
    }

    async fn handle_server_handshake(
        &mut self,
        msg: HandshakeMessage,
        from: Ipv4Peer,
        peer_address: Option<Ipv4Peer>,
        reply_tx: oneshot::Sender<Option<Vec<u8>>>,
        shed: Shed,
    ) {
        let initial_client_address = peer_address.clone().unwrap_or_else(|| from.clone());
        let is_forwarded = peer_address.is_some();

        if is_forwarded {
            tracing::debug!(
                relay = %format!("{}:{}", from.host, from.port),
                peer = %format!("{}:{}", initial_client_address.host, initial_client_address.port),
                "server handshake: forwarded — dialing peer_address"
            );
        }

        // A copy of the same request, sent again by its client or through
        // another relay: answer with the same reply.
        if let Some(noise_reply) = self.handshake_replies.get(&msg.noise) {
            tracing::debug!(
                relay = %format!("{}:{}", from.host, from.port),
                "server handshake: duplicate of an answered handshake, resending its reply"
            );
            let reply = encode_server_handshake_reply(msg.mode, peer_address, noise_reply);
            let _ = reply_tx.send(reply);
            return;
        }

        // A copy of the same request, sent again by its client or through
        // another relay, while its puncher is being staged or waits to be: it
        // gets the reply its staging gives.
        if !self.staging.is_empty() {
            let key = hash(&msg.noise);
            if let Some(copy) = self.staging.find_mut(|waiting| waiting.noise_key == key) {
                if copy.waiters.len() < MAX_STAGING_WAITERS {
                    tracing::debug!(
                        relay = %format!("{}:{}", from.host, from.port),
                        "server handshake: duplicate of a handshake being staged, answering with its reply"
                    );
                    copy.waiters.push(Waiter { mode: msg.mode, peer_address, reply_tx });
                } else {
                    let _ = reply_tx.send(None);
                }
                return;
            }
        }

        if shed == Shed::NewRequests {
            tracing::debug!("server handshake: too many unread requests; refusing");
            let _ = reply_tx.send(None);
            return;
        }

        let noise_kp = NoiseKeypair {
            public_key: self.key_pair.public_key,
            secret_key: self.key_pair.secret_key,
        };

        let mut nw = NoiseWrap::new_responder(noise_kp);

        let remote_payload = match nw.recv(&msg.noise) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(err = %e, "server handshake: noise recv failed");
                let _ = reply_tx.send(None);
                return;
            }
        };

        if remote_payload.error != 0 {
            let _ = reply_tx.send(None);
            return;
        }

        let client_address = initial_client_address;

        let local_stream_id = next_stream_id();

        let (relay_token, relay_through_info) = if let Some(relay_pk) = self.config.relay_through {
            let token: [u8; 32] = rand::random();
            let info = RelayThroughInfo {
                version: 1,
                public_key: relay_pk,
                token,
            };
            (Some(token), Some(info))
        } else {
            (None, None)
        };

        // Decide how this handshake will connect (see `select_server_path`).
        let firewall_state = self.dht.firewalled().await.unwrap_or(FIREWALL_UNKNOWN);
        let path = select_server_path(
            relay_through_info.is_some(),
            firewall_state,
            remote_payload.firewall,
            is_forwarded,
        );

        // Stage the passive Holepuncher up front so the reply we send in
        // this handshake can advertise the puncher's bound port and the
        // holepunch session id. Staging binds a socket and waits for NAT
        // sampling, so it runs in a task, a bounded number at once, with the
        // handshake waiting its turn in a bounded queue; the actor goes on
        // with its other events meanwhile. A handshake we will reject anyway
        // (no free slot, no UDX info) is not worth a puncher socket or a
        // sample: room is made when staging starts, without the client's key,
        // which Noise only yields after the reply, by closing an older attempt
        // whose peer has not connected.
        let can_accept = remote_payload
            .udx
            .as_ref()
            .is_some_and(|udx| u32::try_from(udx.id).is_ok());
        let handshake = ServerHandshake {
            noise: msg.noise.clone(),
            noise_key: hash(&msg.noise),
            waiters: vec![Waiter { mode: msg.mode, peer_address, reply_tx }],
            nw,
            remote_payload,
            client_address,
            local_stream_id,
            relay_token,
            relay_through_info,
            path,
            can_accept,
            queued_at: tokio::time::Instant::now(),
        };
        if path != ServerPath::Holepunch || !can_accept {
            self.finish_server_handshake(handshake, false, None, None).await;
            return;
        }
        // Those that waited too long are refused first, so that they do not
        // keep the queue full for the requests that have not.
        self.refuse_expired_stagings();
        if let Err(handshake) = self.staging.push(handshake) {
            tracing::debug!("server handshake: too many waiting to stage; refusing");
            handshake.refuse();
        }
        // Started by the caller's `start_stagings`, which also takes the
        // handshakes waiting before this one.
    }

    /// Refuse the handshakes that have waited longer than
    /// [`STAGING_QUEUE_MAX_WAIT`] to stage.
    fn refuse_expired_stagings(&mut self) {
        for handshake in self
            .staging
            .take_expired(|waiting| waiting.queued_at.elapsed() > STAGING_QUEUE_MAX_WAIT)
        {
            tracing::debug!("server handshake: waited too long to stage; refusing");
            handshake.refuse();
        }
    }

    /// Start staging the handshakes that wait, in the order they came, while
    /// there are places to stage in and room for the puncher. Room is made by
    /// closing other attempts, never a staging that is running: it is about
    /// to give its answer, and closing it for a newer one would leave every
    /// staging closed before it finished. A handshake that finds the room
    /// held by stagings waits for one of them to end. Nor is a puncher just
    /// staged closed for it while there is one and at least as many stagings
    /// are running as there are punchers staged: each of those stagings ends
    /// in a puncher of its own
    /// that the next handshake would close in turn, so the clients answered
    /// would find their punchers gone before they punch.
    async fn start_stagings(&mut self) {
        self.refuse_expired_stagings();
        while let Some(handshake) = self.staging.next_to_start() {
            self.reap_inbound_setups();
            let running = self.staging.running_len();
            let staged = self.staged_unconnected_len();
            // With no puncher staged the room is held by attempts that can be
            // closed, stalled setups among them, so the handshake goes on to
            // make room.
            if self.slots_taken_excluding(None) >= self.config.max_peers
                && staged > 0
                && running >= staged
            {
                self.staging.push_front(handshake);
                return;
            }
            if !self.make_room_keeping_stagings(None) {
                if self.staging.running_len() > 0 {
                    self.staging.push_front(handshake);
                    return;
                }
                self.finish_server_handshake(handshake, false, None, None).await;
                continue;
            }
            let attempt = self.next_attempt;
            self.next_attempt += 1;
            let holepunch_id = self.next_holepunch_id;
            self.next_holepunch_id = self.next_holepunch_id.wrapping_add(1);
            let remote_udx = handshake.remote_payload.udx.as_ref();
            let remote_id = remote_udx.and_then(|udx| u32::try_from(udx.id).ok());
            // Unreachable while only handshakes whose UDX id fits `u32` are
            // queued (`can_accept`); kept so that a change there cannot stage
            // a puncher with no stream to connect.
            let Some(remote_id) = remote_id else {
                self.finish_server_handshake(handshake, false, None, None).await;
                continue;
            };
            let params = StagingParams {
                dht: self.dht.clone(),
                runtime_handle: self.runtime_handle.clone(),
                limits: self.config.limits,
                passive_tx: self.passive_hp_event_tx.clone(),
                remote_firewall: handshake.remote_payload.firewall,
                local_stream_id: handshake.local_stream_id,
                remote_id,
                holepunch_id,
            };
            let done_tx = self.staging_done_tx.clone();
            let task = tokio::spawn(async move {
                let result = within(STAGING_TIMEOUT, Self::stage_passive_holepunch(params)).await;
                let _ = done_tx.send(StagingDone { attempt, result });
            });
            self.staging.start(attempt, RunningStaging { handshake, task });
        }
    }

    /// A staging task is done: answer its handshake, and those that came
    /// again while it ran, with the reply its puncher makes possible. One the
    /// actor closed for room in the meantime is not answered, and its puncher
    /// is closed.
    async fn handle_staging_done(&mut self, done: StagingDone) {
        let Some(running) = self.staging.finish(done.attempt) else {
            if let Ok(setup) = done.result {
                setup.release();
            }
            return;
        };
        let setup = match done.result {
            Ok(setup) => Some(setup),
            Err(e) => {
                tracing::debug!(err = %e, "passive holepunch setup failed; sending direct-path reply");
                None
            }
        };
        self.finish_server_handshake(running.handshake, true, setup, Some(done.attempt)).await;
    }

    /// Close the staging `attempt` to make room: its task ends, and its
    /// handshake is answered with no reply.
    fn close_staging(&mut self, attempt: u64) {
        let Some(running) = self.staging.finish(attempt) else {
            return;
        };
        running.task.abort();
        running.handshake.refuse();
        self.slots_freed = true;
    }

    /// Answer a handshake whose puncher is staged, or that stages none, and
    /// set up the connection a path that stages none makes. `staging_room`
    /// is whether room was made for a puncher, and `attempt` the number the
    /// staging started as, which the committed puncher keeps, so that it is
    /// as old as the attempt it came from when room is made.
    async fn finish_server_handshake(
        &mut self,
        handshake: ServerHandshake,
        staging_room: bool,
        holepunch_setup: Option<HolepunchSetup>,
        attempt: Option<u64>,
    ) {
        let ServerHandshake {
            noise,
            waiters,
            mut nw,
            remote_payload,
            client_address,
            local_stream_id,
            relay_token,
            relay_through_info,
            path,
            can_accept,
            ..
        } = handshake;

        // addresses4 advertised in our noise reply: real LAN interfaces
        // (Node parity, `hyperdht/lib/server.js:277-284`). The port we
        // pair with each address is the puncher socket's bound port when
        // a passive holepunch is staged — that's where the firewall hook
        // is registered, so same-host receivers dialling it land on a
        // real punch. Otherwise advertise the DHT primary socket port.
        let advertise_port = holepunch_setup
            .as_ref()
            .map_or(self.local_port, |s| s.puncher_port);
        let addresses4 = self.dht.noise_addresses4(advertise_port).await;

        // A client sends its PEER_HOLEPUNCH to `relay_address`, and the relay
        // forwards it to `peer_address`: that must be our own address as the
        // relay saw it (Node `Announcer.relays`), not the client's.
        let session_relays = self.dht.current_relays();
        let holepunch_info = match (&holepunch_setup, path) {
            (Some(setup), _) => Some(HolepunchInfo {
                id: setup.id,
                relays: session_relays.clone(),
            }),
            // No staged puncher behind this id: a PEER_HOLEPUNCH for it gets
            // no reply, as Node's `_onpeerholepunch` aborts one without a
            // puncher.
            (None, ServerPath::Dial { advertise_holepunch: true }) => {
                let id = self.next_holepunch_id;
                self.next_holepunch_id = self.next_holepunch_id.wrapping_add(1);
                Some(HolepunchInfo {
                    id,
                    relays: session_relays.clone(),
                })
            }
            _ => None,
        };

        let reply_payload = NoisePayload {
            version: 1,
            error: 0,
            firewall: self.config.firewall,
            holepunch: holepunch_info,
            addresses4,
            addresses6: vec![],
            udx: Some(UdxInfo {
                version: 1,
                reusable_socket: true,
                id: u64::from(local_stream_id),
                seq: 0,
            }),
            secret_stream: Some(SecretStreamInfo { version: 1 }),
            relay_through: relay_through_info,
            relay_addresses: self.config.relay_address.map(|addr| {
                vec![Ipv4Peer {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                }]
            }),
        };

        let noise_reply = match nw.send(&reply_payload) {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(err = %e, "server handshake: noise send failed");
                if let Some(setup) = holepunch_setup {
                    setup.release();
                }
                answer_no_reply(waiters);
                return;
            }
        };

        let nw_result = match nw.finalize() {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(err = %e, "server handshake: noise finalize failed");
                if let Some(setup) = holepunch_setup {
                    setup.release();
                }
                answer_no_reply(waiters);
                return;
            }
        };

        let remote_pk = nw_result.remote_public_key;

        // A setup that failed has let go of its slot in a message not read
        // yet, which must not count against this peer.
        self.reap_inbound_setups();

        // A handshake we would reject (already connected, at max_peers, no
        // UDX info) neither takes up cache space nor keeps a staged
        // holepunch: that session would only be dropped when its punch landed.
        let eligible = can_accept
            && (path != ServerPath::Holepunch || staging_room)
            && !self.connections.has(&remote_pk)
            && (path == ServerPath::Holepunch || self.make_room(Some(&remote_pk)))
            && self.has_room_for(&remote_pk);
        let holepunch_setup = match holepunch_setup {
            Some(setup) if !eligible => {
                tracing::debug!(pk = %short_hex(&remote_pk), "server: rejecting handshake, releasing staged holepunch");
                setup.release();
                None
            }
            setup => setup,
        };
        if eligible {
            self.handshake_replies.insert(&noise, noise_reply.clone());
        }
        // Each copy of the handshake gets the same reply, in the envelope of
        // the path it came by.
        for waiter in waiters {
            let _ = waiter.reply_tx.send(encode_server_handshake_reply(
                waiter.mode,
                waiter.peer_address,
                noise_reply.clone(),
            ));
        }

        // If we staged a passive holepunch above, hand ownership of the
        // staged state into the actor's `connects` map and return. Slot
        // accounting (self.connections.add) is deferred until the firewall
        // hook fires — see `PassiveHolepunchEvent::Punched` handling.
        if let Some(setup) = holepunch_setup {
            self.commit_passive_holepunch(setup, remote_pk, nw_result, attempt);
            return;
        }

        if !eligible {
            tracing::debug!(pk = %short_hex(&remote_pk), "server: not accepting the handshake");
            return;
        }

        let remote_udx = match remote_payload.udx {
            Some(u) => u,
            None => {
                tracing::debug!("server: no UDX info in handshake");
                return;
            }
        };

        // The slot goes with the task: into the connection if one is made,
        // and released when the task drops it if not.
        let slot = self.connections.add(remote_pk, false);

        if let (Some(relay_pk), Some(token)) = (self.config.relay_through, relay_token) {
            let dht = self.dht.clone();
            let key_pair = self.key_pair.clone();
            let relay_addr = self.config.relay_address;
            let rh = self.runtime_handle.clone();
            let limits = self.config.limits;
            let control_limits = self.config.relay_control_limits;
            self.start_inbound_setup(
                remote_pk,
                slot,
                within(
                    SERVER_RELAY_SETUP_TIMEOUT,
                    create_server_relay_connection(
                        rh,
                        dht,
                        key_pair,
                        relay_pk,
                        relay_addr,
                        token,
                        nw_result,
                        limits,
                        control_limits,
                    ),
                ),
            );
        } else {
            let rh = self.runtime_handle.clone();
            let dht = self.dht.clone();
            let client_addr_for_task = client_address.clone();
            let limits = self.config.limits;
            self.start_inbound_setup(remote_pk, slot, async move {
                within(
                    SERVER_SETUP_TIMEOUT,
                    create_server_connection(
                        rh,
                        dht,
                        local_stream_id,
                        &remote_udx,
                        &client_addr_for_task,
                        matches!(path, ServerPath::Dial { .. }),
                        &nw_result,
                        limits,
                    ),
                )
                .await
            });
        }
    }

    /// Whether `join` is the topic's join in force.
    fn is_current_join(&self, topic: &[u8; 32], join: u64) -> bool {
        self.topics.get(topic).is_some_and(|state| state.join == join)
    }

    fn all_topics_refreshed(&self) -> bool {
        self.topics.values().all(|t| t.refreshed)
    }

    fn check_flush_waiters(&mut self) {
        if self.all_topics_refreshed() {
            for waiter in self.flush_waiters.drain(..) {
                let _ = waiter.send(Ok(()));
            }
        }
    }

    /// Stage a passive Holepuncher, create its listening UdxStream and wire
    /// the firewall hook: all the work that must happen *before* the
    /// handshake reply goes out (the reply has to advertise the puncher's
    /// bound port and the session id). Runs in a task of its own, since the
    /// sampling waits for replies from other nodes.
    async fn stage_passive_holepunch(params: StagingParams) -> Result<HolepunchSetup, SwarmError> {
        let StagingParams {
            dht,
            runtime_handle,
            limits,
            passive_tx,
            remote_firewall,
            local_stream_id,
            remote_id,
            holepunch_id,
        } = params;

        let pool = SocketPool::new("0.0.0.0".into());
        let runtime = UdxRuntime::shared(runtime_handle);

        // Per the Holepuncher contract this is_initiator=false, firewalled=true
        // construction is the passive side of the punch. The HolepunchEvent
        // channel is intentionally discarded (`_event_rx` is dropped): the
        // passive puncher never emits `Connected` itself — the libudx
        // firewall hook on its primary socket is the authoritative
        // punch-landed signal for the server side.
        let (event_tx, _event_rx) = mpsc::unbounded_channel::<HolepunchEvent>();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, false, remote_firewall, event_tx)
            .await
            .map_err(|e| {
                SwarmError::Dht(HyperDhtError::HandshakeFailed(format!(
                    "passive holepunch: socket pool acquire failed: {e}"
                )))
            })?;
        puncher.limit_random_punches(dht.dht());

        // Seed the passive puncher's NAT BEFORE punch() can run. auto_sample
        // takes ownership of the puncher socket's dht_reply_rx and must be
        // the only consumer — running it first guarantees that. Without this
        // the passive NAT stays UNKNOWN and the coerce_firewall revert
        // (removing UNKNOWN→CONSISTENT) would break the passive punch path.
        // Mirrors Node lib/holepuncher.js:13-20.
        let _added = puncher.auto_sample(dht.dht()).await;

        let socket_ref = puncher.primary_socket().ok_or_else(|| {
            SwarmError::Dht(HyperDhtError::StreamEstablishment(
                "puncher returned no primary socket".into(),
            ))
        })?;
        let socket = socket_ref.socket.clone();
        let socket_addr = socket.local_addr().await.map_err(|e| {
            SwarmError::Dht(HyperDhtError::StreamEstablishment(format!(
                "puncher socket local_addr failed: {e}"
            )))
        })?;
        let puncher_port = socket_addr.port();

        let udx_stream = runtime.create_stream(local_stream_id).await?;
        apply_limits(&udx_stream, limits);

        // Single-fire hook: the FIRST inbound packet whose 4-tuple matches
        // (local_id == this stream, source is currently unknown) commits
        // the remote address and unblocks the connection. The closure must
        // be FnOnce + Send + 'static, so we send the result to the actor
        // through an mpsc channel rather than awaiting anything inline.
        udx_stream.set_firewall_hook(&socket, remote_id, move |_sock, port, ip| {
            let addr = SocketAddr::new(ip, port);
            let _ = passive_tx.send(PassiveHolepunchEvent::Punched {
                id: holepunch_id,
                addr,
            });
            true
        })?;

        Ok(HolepunchSetup {
            id: holepunch_id,
            puncher_port,
            puncher,
            udx_stream,
            udx_socket: socket,
        })
    }

    /// Move a successfully-staged setup into the `connects` map. Performs
    /// remote_pk dedup: if a previous handshake from this same peer is
    /// still in-flight, it is closed here (its timer stopped, its puncher
    /// closed and its stream destroyed) so the new entry replaces it
    /// cleanly.
    fn commit_passive_holepunch(
        &mut self,
        setup: HolepunchSetup,
        remote_pk: [u8; 32],
        noise_result: NoiseWrapResult,
        staging_attempt: Option<u64>,
    ) {
        if let Some(old_id) = self.pending_handshakes.insert(remote_pk, setup.id) {
            if let Some(old_entry) = self.connects.remove(&old_id) {
                old_entry.close();
                tracing::debug!(
                    pk = %short_hex(&remote_pk),
                    old_id,
                    new_id = setup.id,
                    "passive holepunch: replacing stale in-flight entry"
                );
            }
        }

        let payload = SecurePayload::new(noise_result.holepunch_secret);

        // Holepunch payload `addresses` list (Algorithm B): prefer
        // autoSample-derived reflexive samples on the puncher; fall
        // back to local LAN interfaces when autoSample produced none.
        // Mirrors Node `hyperdht/lib/holepuncher.js:221-227`.
        let local_punch_addrs = setup.puncher.punch_addresses(setup.puncher_port);

        // A puncher staged by a task keeps the number its staging started
        // as, so `close_oldest_unconnected` ages it from its handshake, not
        // from its reply; only one with no staging behind it is numbered now.
        let attempt = staging_attempt.unwrap_or_else(|| {
            let attempt = self.next_attempt;
            self.next_attempt += 1;
            attempt
        });
        // Given up if the client's first probe does not land in time.
        let abort_tx = self.passive_hp_event_tx.clone();
        let holepunch_id = setup.id;
        let abort_task = tokio::spawn(async move {
            tokio::time::sleep(PASSIVE_HOLEPUNCH_WINDOW).await;
            let _ = abort_tx.send(PassiveHolepunchEvent::Abort { id: holepunch_id });
        });
        self.connects.insert(
            setup.id,
            InFlightHolepunch {
                remote_pk,
                attempt,
                punch_host: None,
                payload,
                puncher: Some(setup.puncher),
                puncher_done: None,
                punch_task: None,
                udx_stream: setup.udx_stream,
                udx_socket: setup.udx_socket,
                noise_result,
                round: 0,
                abort_task: Some(abort_task),
                local_punch_addrs,
            },
        );
    }

    async fn handle_peer_holepunch(
        &mut self,
        msg: HolepunchMessage,
        peer_address: Ipv4Peer,
        reply_tx: oneshot::Sender<Option<Vec<u8>>>,
    ) {
        let punches_here = self.punches_for_host(&peer_address.host);
        let Some(entry) = self.connects.get_mut(&msg.id) else {
            tracing::debug!(id = msg.id, "peer holepunch: unknown id");
            let _ = reply_tx.send(None);
            return;
        };

        let remote_hp = match entry.payload.decrypt(&msg.payload) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(id = msg.id, err = %e, "peer holepunch: decrypt failed");
                let _ = reply_tx.send(None);
                return;
            }
        };

        // Update the puncher's view of the remote side. Once `punch()` has
        // been moved into its spawned task, the puncher slot is `None` and
        // further updates are no-ops — by that point the probe loop is
        // already running with the verified address it captured.
        if let Some(puncher) = entry.puncher.as_mut() {
            if let Some(addrs) = &remote_hp.addresses {
                puncher.update_remote(
                    remote_hp.punching,
                    remote_hp.firewall,
                    addrs,
                    Some(peer_address.host.as_str()),
                );
            } else {
                puncher.update_remote(
                    remote_hp.punching,
                    remote_hp.firewall,
                    &[],
                    Some(peer_address.host.as_str()),
                );
            }
            // The passive puncher's NAT sampler is never fed (only the
            // active/initiator side's `run_holepunch_rounds` calls
            // `puncher.nat.add(...)` from PEER_HOLEPUNCH replies), so
            // `puncher.analyze(false).await` would deadlock forever
            // here, blocking the entire SwarmActor event loop. The
            // passive side's success signal is the firewall hook on
            // the puncher's primary UDX stream firing when the punch
            // probe lands — not a NAT classification gate.
        }

        if remote_hp.round > entry.round {
            entry.round = remote_hp.round;
        }

        // Spawn the active probe task only on the first round where the
        // initiator asks us to punch. `puncher.punch()` takes &mut self and
        // runs a long-lived probe loop, so the puncher is moved out and
        // owned by the task — subsequent rounds just keep building replies.
        // A randomized punch shares the node's single slot with its other
        // servers and its own dials; when the slot is taken, nothing is
        // opened and the client is told to try later.
        let mut try_later = false;
        let mut past_share = false;
        if remote_hp.punching && entry.puncher.is_some() {
            if punches_here >= MAX_PUNCHES_PER_HOST {
                // Running punches are never closed, so the host's share is
                // held here: this handshake ends, as Node's does when it
                // declines a punch, and its puncher closes.
                try_later = true;
                past_share = true;
            } else if !entry.puncher.as_mut().is_some_and(Holepuncher::reserve_random_punch) {
                try_later = true;
            } else if let Some(puncher) = entry.puncher.take() {
                entry.punch_host = Some(peer_address.host.clone());
                let (done_tx, done_rx) = oneshot::channel::<()>();
                entry.puncher_done = Some(done_tx);
                entry.punch_task = Some(spawn_punch(puncher, done_rx));
            }
        }

        let server_firewall = self.dht.firewalled().await.unwrap_or(FIREWALL_UNKNOWN);
        let reply_hp = HolepunchPayload {
            error: if try_later { ERROR_TRY_LATER } else { ERROR_NONE },
            firewall: server_firewall,
            round: remote_hp.round,
            connected: false,
            punching: remote_hp.punching && !try_later,
            addresses: Some(entry.local_punch_addrs.clone()),
            remote_address: Some(peer_address.clone()),
            token: Some(entry.payload.token(&peer_address.host)),
            remote_token: remote_hp.token,
        };

        let encrypted = match entry.payload.encrypt(&reply_hp) {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(id = msg.id, err = %e, "peer holepunch: encrypt failed");
                let _ = reply_tx.send(None);
                return;
            }
        };

        // Mirror item-8 handshake reply-mode selection: relayed inbound
        // (FROM_RELAY / FROM_SECOND_RELAY) MUST be answered with mode
        // FROM_SERVER so the FE-holder's router dispatches a tid-preserved
        // ReplyTo back to the original client. A direct FROM_CLIENT inbound
        // (currently unused for holepunch, but kept for symmetry) is
        // answered with MODE_REPLY.
        let reply_mode = match msg.mode {
            MODE_FROM_RELAY | MODE_FROM_SECOND_RELAY => MODE_FROM_SERVER,
            _ => MODE_REPLY,
        };

        if past_share {
            self.drop_holepunch(msg.id);
        }

        let reply_msg = HolepunchMessage {
            mode: reply_mode,
            id: msg.id,
            payload: encrypted,
            peer_address: Some(peer_address),
        };

        let _ = reply_tx.send(encode_holepunch_msg_to_bytes(&reply_msg).ok());
    }

    async fn handle_passive_holepunch_event(&mut self, event: PassiveHolepunchEvent) {
        match event {
            PassiveHolepunchEvent::Punched { id, addr } => {
                let Some(mut entry) = self.connects.remove(&id) else {
                    return;
                };
                if let Some(task) = entry.abort_task.take() {
                    task.abort();
                }
                self.pending_handshakes.remove(&entry.remote_pk);

                if self.connections.has(&entry.remote_pk) {
                    tracing::debug!(
                        pk = %short_hex(&entry.remote_pk),
                        "passive holepunch landed but already connected; dropping"
                    );
                    entry.close();
                    return;
                }
                if !self.has_room_for(&entry.remote_pk) {
                    tracing::debug!("passive holepunch landed but at max connections");
                    entry.close();
                    return;
                }

                tracing::debug!(
                    id,
                    pk = %short_hex(&entry.remote_pk),
                    ?addr,
                    "passive holepunch landed; finalizing SecretStream"
                );

                let slot = self.connections.add(entry.remote_pk, false);

                let runtime = UdxRuntime::shared(self.runtime_handle.clone());
                let remote_pk = entry.remote_pk;

                self.start_inbound_setup(remote_pk, slot, set_up_landed_punch(entry, runtime));
            }
            PassiveHolepunchEvent::Abort { id } => {
                let Some(entry) = self.connects.remove(&id) else {
                    return;
                };
                self.pending_handshakes.remove(&entry.remote_pk);
                tracing::warn!(
                    id,
                    pk = %short_hex(&entry.remote_pk),
                    "passive holepunch timed out"
                );
                entry.close();
            }
        }
    }
}

/// How the server side of one handshake connects to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerPath {
    /// `relay_through` is configured: pair with the client through that blind
    /// relay. NAT traversal is bypassed entirely.
    Relay,
    /// Dial the client: connect our stream to its address, so we send the
    /// first packet and open our own NAT mapping towards it, as Node's
    /// `hs.onsocket(...)` does. With `advertise_holepunch`, the reply still
    /// offers `holepunch { id, relays }`, as a firewalled Node server does
    /// (`holepunch: ourRemoteAddr ? null : {...}`): an open Node client that
    /// sees it waits for our dial instead of dialling our firewalled address.
    Dial { advertise_holepunch: bool },
    /// Stage a passive holepunch that the client completes through our
    /// announce relays.
    Holepunch,
    /// Wait for the client's first packet and adopt its source address.
    Listen,
}

/// Choose the server-side path for a handshake, per Node hyperdht
/// `lib/server.js _addHandshake`.
///
/// - The client is *dialable* when it says it is `FIREWALL_OPEN`, or when its
///   handshake reached us directly rather than through a relay.
/// - We count as firewalled only once the DHT has settled on CONSISTENT or
///   RANDOM. UNKNOWN means NAT analysis hasn't gathered enough samples, and
///   the non-holepunch path is the safer choice there, as in Node.
fn select_server_path(
    relay_through: bool,
    server_firewall: u64,
    client_firewall: u64,
    forwarded: bool,
) -> ServerPath {
    let server_firewalled = matches!(server_firewall, FIREWALL_CONSISTENT | FIREWALL_RANDOM);
    if relay_through {
        ServerPath::Relay
    } else if client_firewall == FIREWALL_OPEN || !forwarded {
        ServerPath::Dial {
            advertise_holepunch: server_firewalled,
        }
    } else if server_firewalled {
        ServerPath::Holepunch
    } else {
        ServerPath::Listen
    }
}

/// Output of [`SwarmActor::stage_passive_holepunch`]. Holds everything
/// the actor needs to (a) build the handshake reply and (b) install the
/// in-flight entry once Noise finalisation has produced a `remote_pk` +
/// holepunch secret.
struct HolepunchSetup {
    id: u64,
    puncher_port: u16,
    puncher: Holepuncher,
    udx_stream: UdxStream,
    udx_socket: UdxSocket,
}

impl HolepunchSetup {
    /// Drop a staged holepunch that will not be committed: close its
    /// puncher, as the timeout path does.
    fn release(self) {
        let mut puncher = self.puncher;
        puncher.destroy();
    }
}

/// What a staging task needs of the actor, which it cannot borrow.
struct StagingParams {
    dht: HyperDhtHandle,
    runtime_handle: Arc<RuntimeHandle>,
    limits: StreamLimits,
    passive_tx: mpsc::UnboundedSender<PassiveHolepunchEvent>,
    remote_firewall: u64,
    local_stream_id: u32,
    remote_id: u32,
    holepunch_id: u64,
}

/// A staging task's result, sent to the actor.
struct StagingDone {
    /// The attempt the staging was started as.
    attempt: u64,
    result: Result<HolepunchSetup, SwarmError>,
}

/// One copy of a handshake request, and where its reply goes.
struct Waiter {
    mode: u64,
    peer_address: Option<Ipv4Peer>,
    reply_tx: oneshot::Sender<Option<Vec<u8>>>,
}

/// Answer requests with no reply, as a server does that cannot take them.
fn answer_no_reply(waiters: Vec<Waiter>) {
    for waiter in waiters {
        let _ = waiter.reply_tx.send(None);
    }
}

/// A client's handshake, taken through the Noise exchange and ready to be
/// answered once its passive puncher is staged.
struct ServerHandshake {
    /// The client's Noise message, which copies of one handshake share.
    noise: Vec<u8>,
    noise_key: [u8; 32],
    /// The request and its copies that came while it waited to be answered,
    /// which all get the same reply.
    waiters: Vec<Waiter>,
    nw: NoiseWrap,
    remote_payload: NoisePayload,
    client_address: Ipv4Peer,
    local_stream_id: u32,
    relay_token: Option<[u8; 32]>,
    relay_through_info: Option<RelayThroughInfo>,
    path: ServerPath,
    can_accept: bool,
    queued_at: tokio::time::Instant,
}

impl ServerHandshake {
    /// Answer every copy with no reply.
    fn refuse(self) {
        answer_no_reply(self.waiters);
    }
}

/// A handshake whose puncher is being staged by `task`, a place of its own.
struct RunningStaging {
    handshake: ServerHandshake,
    task: JoinHandle<()>,
}

impl AsRef<ServerHandshake> for RunningStaging {
    fn as_ref(&self) -> &ServerHandshake {
        &self.handshake
    }
}

impl AsMut<ServerHandshake> for RunningStaging {
    fn as_mut(&mut self) -> &mut ServerHandshake {
        &mut self.handshake
    }
}

/// The places to stage in: a bounded number running, and a bounded queue of
/// what waits for one, first come first served.
struct StagingLane<W, R> {
    max_running: usize,
    max_waiting: usize,
    waiting: VecDeque<W>,
    /// By the attempt's number, oldest first.
    running: BTreeMap<u64, R>,
}

impl<W, R> StagingLane<W, R> {
    fn new(max_running: usize, max_waiting: usize) -> Self {
        Self { max_running, max_waiting, waiting: VecDeque::new(), running: BTreeMap::new() }
    }

    /// Queue `item`, or give it back when the queue is full.
    fn push(&mut self, item: W) -> Result<(), W> {
        if self.waiting.len() >= self.max_waiting {
            return Err(item);
        }
        self.waiting.push_back(item);
        Ok(())
    }

    /// Put back an item taken by [`Self::next_to_start`] that could not start,
    /// to be the next one taken.
    fn push_front(&mut self, item: W) {
        self.waiting.push_front(item);
    }

    /// Take the items from the front of the queue that `expired` picks out,
    /// stopping at the first that is not: those behind arrived later.
    fn take_expired(&mut self, expired: impl Fn(&W) -> bool) -> Vec<W> {
        let mut taken = Vec::new();
        while self.waiting.front().is_some_and(&expired) {
            taken.extend(self.waiting.pop_front());
        }
        taken
    }

    /// The longest waiting item, when there is a place to run it in.
    fn next_to_start(&mut self) -> Option<W> {
        if self.running.len() >= self.max_running {
            return None;
        }
        self.waiting.pop_front()
    }

    fn start(&mut self, attempt: u64, item: R) {
        self.running.insert(attempt, item);
    }

    /// Take a running item out, when it is still there.
    fn finish(&mut self, attempt: u64) -> Option<R> {
        self.running.remove(&attempt)
    }

    fn running_len(&self) -> usize {
        self.running.len()
    }

    fn oldest_running(&self) -> Option<u64> {
        self.running.keys().next().copied()
    }

    fn is_empty(&self) -> bool {
        self.running.is_empty() && self.waiting.is_empty()
    }

    /// The item, running or waiting, that `is` picks out.
    fn find_mut(&mut self, is: impl Fn(&W) -> bool) -> Option<&mut W>
    where
        R: AsRef<W> + AsMut<W>,
    {
        if let Some(attempt) = self
            .running
            .iter()
            .find(|(_, running)| is(running.as_ref()))
            .map(|(attempt, _)| *attempt)
        {
            return self.running.get_mut(&attempt).map(AsMut::as_mut);
        }
        self.waiting.iter_mut().find(|waiting| is(waiting))
    }

    /// Everything, running and waiting, for the running to be stopped.
    fn drain(&mut self) -> Vec<R> {
        self.waiting.clear();
        std::mem::take(&mut self.running).into_values().collect()
    }
}

/// Run the setup of a connection the server side accepted, failing it if it
/// takes longer than `limit`. The setup holds the connection's `max_peers`
/// slot, and a peer can stall it for good by going quiet: never sending its
/// first packet, or acknowledging ours and sending nothing else.
async fn within<T>(
    limit: Duration,
    setup: impl std::future::Future<Output = Result<T, SwarmError>>,
) -> Result<T, SwarmError> {
    tokio::time::timeout(limit, setup).await.unwrap_or_else(|_| {
        Err(SwarmError::Dht(HyperDhtError::StreamEstablishment(format!(
            "not set up within {}s",
            limit.as_secs()
        ))))
    })
}

/// Hand `conn` to the application once the connection channel has room. Its
/// slot is held meanwhile. A connection released while it waits, closed with
/// nothing for the application to read (replaced by a duplicate, say), is
/// not delivered; one the channel can never take is destroyed, so that its
/// remote lets go of it.
async fn deliver(conn_tx: mpsc::Sender<SwarmConnection>, conn: SwarmConnection) {
    let stream = conn.peer.stream.get_ref().handle();
    tokio::select! {
        biased;
        () = stream.released() => {}
        permit = conn_tx.reserve() => match permit {
            Ok(permit) => permit.send(conn),
            Err(_) => {
                tracing::warn!("connection channel closed");
                stream.destroy();
            }
        },
    }
}

/// Destroys the stream it holds when dropped, unless it is let go of first.
struct DestroyOnDrop(Option<libudx::UdxStreamHandle>);

impl Drop for DestroyOnDrop {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            stream.destroy();
        }
    }
}

/// The setup of the connection a landed punch made: a SecretStream over the
/// stream the punch connected.
fn set_up_landed_punch(
    entry: InFlightHolepunch,
    runtime: UdxRuntime,
) -> impl std::future::Future<Output = Result<(PeerConnection, UdxRuntime), SwarmError>> + Send + 'static
{
    let remote_pk = entry.remote_pk;
    let async_stream = entry.udx_stream.into_async_stream();
    // Made before the setup runs: one closed before its first poll is
    // dropped unpolled, its stream with it, and its client must still be
    // told. A tuple drops in field order, so dropped unpolled the guard
    // destroys the stream before the stream is let go of and handed to its
    // task to end, which may then end it without telling the client.
    let held = (DestroyOnDrop(Some(async_stream.handle())), async_stream);
    async move {
        let (mut guard, async_stream) = held;
        let session = async {
            SecretStream::from_session(
                false,
                async_stream,
                entry.noise_result.tx,
                entry.noise_result.rx,
                entry.noise_result.handshake_hash,
                entry.noise_result.remote_public_key,
            )
            .await
            .map(|ss| ss.with_keep_alive(Some(DEFAULT_KEEP_ALIVE)))
            .map_err(|e| SwarmError::Dht(HyperDhtError::SecretStream(e)))
        };
        let ss = within(SERVER_SETUP_TIMEOUT, session).await?;
        guard.0 = None;
        let conn = PeerConnection::new(ss, remote_pk, entry.udx_socket, None);
        Ok((conn, runtime))
    }
}

/// Give `stream` both buffer limits of `limits`.
fn apply_limits(stream: &UdxStream, limits: StreamLimits) {
    stream.set_read_buffer_limit(limits.read_buffer_limit);
    stream.set_write_buffer_limit(limits.write_buffer_limit);
}

/// Open the server side of a direct (non-relayed, non-holepunched) UDX stream.
///
/// With `dial` set, the stream connects to `client_address` straight away, so
/// our SecretStream header is the first packet and opens our NAT mapping
/// towards the client, as Node's `hs.onsocket(...)` does for an open or direct
/// client. Otherwise the stream listens and adopts the source of the first
/// packet that arrives for it.
#[allow(clippy::too_many_arguments)]
async fn create_server_connection(
    runtime_handle: Arc<RuntimeHandle>,
    dht: HyperDhtHandle,
    local_stream_id: u32,
    remote_udx: &UdxInfo,
    client_address: &Ipv4Peer,
    dial: bool,
    noise_result: &peeroxide_dht::noise_wrap::NoiseWrapResult,
    limits: StreamLimits,
) -> Result<(PeerConnection, UdxRuntime), SwarmError> {
    let runtime = UdxRuntime::shared(runtime_handle);

    let remote_id = u32::try_from(remote_udx.id).map_err(|_| {
        SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::StreamEstablishment(
            "remote UDX id out of u32 range".into(),
        ))
    })?;

    let socket = dht
        .server_socket()
        .await
        .map_err(SwarmError::Dht)?
        .ok_or_else(|| {
            SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::StreamEstablishment(
                "DHT server socket not available".into(),
            ))
        })?;

    let stream = runtime.create_stream(local_stream_id).await?;
    // Destroyed if the setup does not come of it, or is closed for room, so
    // that the client lets go of its end and the stream's sockets are freed.
    let mut guard = DestroyOnDrop(Some(stream.handle()));
    apply_limits(&stream, limits);
    if dial {
        let ip = client_address.host.parse().map_err(|e| {
            SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::StreamEstablishment(
                format!("invalid client address {}: {e}", client_address.host),
            ))
        })?;
        stream
            .connect(&socket, remote_id, SocketAddr::new(ip, client_address.port))
            .await?;
    } else {
        stream.set_firewall_hook(&socket, remote_id, |_, _, _| true)?;
    }

    let async_stream = stream.into_async_stream();
    let ss = SecretStream::from_session(
        false,
        async_stream,
        noise_result.tx,
        noise_result.rx,
        noise_result.handshake_hash,
        noise_result.remote_public_key,
    )
    .await
    .map(|ss| ss.with_keep_alive(Some(DEFAULT_KEEP_ALIVE)))
    .map_err(|e| SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::SecretStream(e)))?;

    guard.0 = None;
    let conn = PeerConnection::new(ss, noise_result.remote_public_key, socket, None);
    Ok((conn, runtime))
}

#[allow(clippy::too_many_arguments)]
async fn create_server_relay_connection(
    runtime_handle: Arc<RuntimeHandle>,
    dht: HyperDhtHandle,
    key_pair: KeyPair,
    relay_pk: [u8; 32],
    relay_addr: Option<std::net::SocketAddr>,
    token: [u8; 32],
    noise_result: peeroxide_dht::noise_wrap::NoiseWrapResult,
    limits: StreamLimits,
    control_limits: StreamLimits,
) -> Result<(PeerConnection, UdxRuntime), SwarmError> {
    use peeroxide_dht::blind_relay::BlindRelayClient;
    use peeroxide_dht::protomux::Mux;

    let runtime = UdxRuntime::shared(runtime_handle);

    // 1. HyperDHT connection to the relay node (control channel).
    // Use direct address when available, fall back to DHT routing.
    let connect_fut: std::pin::Pin<Box<dyn std::future::Future<Output = Result<PeerConnection, peeroxide_dht::hyperdht::HyperDhtError>> + Send>> =
        if let Some(addr) = relay_addr {
            tracing::debug!(?addr, "server: connecting to relay at known address");
            Box::pin(dht.connect_to(&key_pair, relay_pk, addr, &runtime))
        } else {
            Box::pin(dht.connect(&key_pair, relay_pk, &runtime))
        };
    let relay_conn = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connect_fut,
    )
    .await
    .map_err(|_| {
        SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::HandshakeFailed(
            "relay connect timeout".into(),
        ))
    })?
    .map_err(SwarmError::Dht)?;
    // `connect_to` and `connect` give the control connection the default
    // limits. It gets the ones the swarm gives control connections.
    let control = relay_conn.stream.get_ref();
    control.set_read_buffer_limit(control_limits.read_buffer_limit);
    control.set_write_buffer_limit(control_limits.write_buffer_limit);
    // Destroyed if the connection does not come of it, so that the relay lets
    // go of what it holds for it.
    let mut control_guard = DestroyOnDrop(Some(control.handle()));

    let relay_addr = relay_conn.remote_addr.ok_or_else(|| {
        SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::StreamEstablishment(
            "relay connection has no remote_addr".into(),
        ))
    })?;

    // 2. Protomux over the control channel.
    let (mux, mux_run) = Mux::new(relay_conn.stream);
    let mux_task = tokio::spawn(mux_run);

    // 3. Open blind-relay client + pair as initiator (server initiates pairing).
    // Channel id = our public key (must match relay server's `id: socket.remotePublicKey`).
    // Opening and pairing have the time Node gives a relay (`relayTimeout`).
    let relay_step_timeout = || {
        SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::StreamEstablishment(
            "relay pairing not done within 15s".into(),
        ))
    };
    let relay_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut relay_client = tokio::time::timeout_at(
        relay_deadline,
        BlindRelayClient::open(&mux, Some(key_pair.public_key.to_vec())),
    )
    .await
    .map_err(|_| relay_step_timeout())?
    .map_err(|e| SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::Relay(e)))?;
    tokio::time::timeout_at(relay_deadline, relay_client.wait_opened())
        .await
        .map_err(|_| relay_step_timeout())?
        .map_err(|e| SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::Relay(e)))?;

    // Mint a fresh data-stream id from the *same* counter `dht.connect_to`
    // used internally for the control connection above (both reuse
    // `relay_conn.socket`). Reusing the `local_stream_id` parameter here
    // (originally allocated from this crate's own, separately-counted
    // `next_stream_id()` and already advertised in the direct-connect
    // handshake reply) risks colliding with whatever id the control
    // connection registered on that same socket, since the two counters
    // are independent and can coincidentally produce the same value —
    // silently clobbering the control channel's demux registration and
    // breaking it out from under the still-running Protomux/blind-relay
    // exchange (observed as an immediate spurious "stream closed").
    let data_stream_id = peeroxide_dht::hyperdht::alloc_stream_id();

    let pair_response = tokio::time::timeout_at(relay_deadline, relay_client.pair(true, &token, u64::from(data_stream_id)))
        .await
        .map_err(|_| relay_step_timeout())?
        .map_err(|e| SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::Relay(e)))?;

    let remote_id = u32::try_from(pair_response.remote_id).map_err(|_| {
        SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::StreamEstablishment(
            "relay remote_id out of u32 range".into(),
        ))
    })?;

    // 4. Connect data UDX stream through the relay, reusing the control
    //    channel's socket so the relay sees traffic from the same source address.
    let data_stream = runtime.create_stream(data_stream_id).await?;
    let mut data_guard = DestroyOnDrop(Some(data_stream.handle()));
    apply_limits(&data_stream, limits);
    data_stream
        .connect(&relay_conn.socket, remote_id, relay_addr)
        .await?;

    // 5. Wrap with SecretStream using the original Noise keys.
    // Server is responder (is_initiator=false) in the Noise handshake.
    let async_stream = data_stream.into_async_stream();
    let ss = within(
        SERVER_SETUP_TIMEOUT,
        async {
            SecretStream::from_session(
                false,
                async_stream,
                noise_result.tx,
                noise_result.rx,
                noise_result.handshake_hash,
                noise_result.remote_public_key,
            )
            .await
            .map(|ss| ss.with_keep_alive(Some(DEFAULT_KEEP_ALIVE)))
            .map_err(|e| SwarmError::Dht(peeroxide_dht::hyperdht::HyperDhtError::SecretStream(e)))
        },
    )
    .await?;

    control_guard.0 = None;
    data_guard.0 = None;
    let conn = PeerConnection::with_remote_addr(
        ss,
        noise_result.remote_public_key,
        relay_addr,
        relay_conn.socket,
        Some(mux_task),
    );
    Ok((conn, runtime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_first_attempt_unproven() {
        let mut info = PeerInfo::new([0u8; 32], vec![]);
        info.attempts = 1;
        let d = retry_delay(&info);
        // Tier M: 5000..6750 ms, as Node's after one failure.
        assert!(d.as_millis() >= 5000);
        assert!(d.as_millis() < 7000);
        // Then tier L, twice, as Node's.
        for attempts in [2, 3] {
            info.attempts = attempts;
            let d = retry_delay(&info);
            assert!((15_000..24_000).contains(&d.as_millis()), "{attempts}: {d:?}");
        }
    }

    #[test]
    fn retry_delay_first_attempt_proven() {
        let mut info = PeerInfo::new([0u8; 32], vec![]);
        info.proven = true;
        for attempts in [0, 1] {
            info.attempts = attempts;
            let d = retry_delay(&info);
            // Tier S: 1000..1400 ms, as Node's.
            assert!(d.as_millis() >= 1000, "{attempts}");
            assert!(d.as_millis() < 1500, "{attempts}");
        }
    }

    #[test]
    fn retry_delay_many_attempts() {
        let mut info = PeerInfo::new([0u8; 32], vec![]);
        info.attempts = 10;
        let d = retry_delay(&info);
        // Tier X: 600_000..705_000 ms (idx capped at 3)
        assert!(d.as_millis() >= 600_000);
        assert!(d.as_millis() < 710_000);
    }

    /// Node's queue (`shuffled-priority-queue`) takes a peer found on a topic
    /// at random from its highest priority, and dials peers joined by hand in
    /// the order they were joined.
    #[test]
    fn the_next_dial_is_a_random_one_of_the_highest_priority() {
        use rand::SeedableRng;
        use std::cmp::Reverse;
        // As `attempt_connections` sorts it: two peers joined by hand, three
        // found at normal priority, one found at low priority.
        let queue: Vec<[u8; 32]> = (0..6u8).map(|i| [i; 32]).collect();
        let order = |pk: &[u8; 32]| match pk[0] {
            i @ (0 | 1) => (true, Priority::Normal, Reverse(u64::from(i) + 1)),
            2..=4 => (false, Priority::Normal, Reverse(0)),
            _ => (false, Priority::Low, Reverse(0)),
        };
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let mut picks = |dialable: &dyn Fn(&[u8; 32]) -> bool| -> HashSet<usize> {
            (0..64)
                .filter_map(|_| next_dial(&queue, order, dialable, &mut rng))
                .collect()
        };

        assert_eq!(picks(&|_| true), HashSet::from([0]), "joined by hand: in queue order");
        assert_eq!(picks(&|pk| pk[0] != 0), HashSet::from([1]));
        assert_eq!(
            picks(&|pk| pk[0] >= 2),
            HashSet::from([2, 3, 4]),
            "found on topics: any of the highest priority, and none lower"
        );
        assert_eq!(picks(&|pk| pk[0] >= 2 && pk[0] != 3), HashSet::from([2, 4]));
        assert_eq!(picks(&|pk| pk[0] == 5), HashSet::from([5]));
        assert_eq!(picks(&|_| false), HashSet::new());
    }

    /// Hand `actor` the result of its dial of `pk`, which fails: no one holds
    /// `pk`, and the swarm's DHT has no other nodes.
    async fn fail_dial(
        actor: &mut SwarmActor,
        results: &mut mpsc::UnboundedReceiver<ConnectAttemptResult>,
        result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
        pk: [u8; 32],
    ) {
        let result = tokio::time::timeout(Duration::from_secs(30), results.recv())
            .await
            .expect("no dial result")
            .expect("dial results closed");
        assert_eq!(result.public_key, pk);
        assert!(result.result.is_err(), "a dial of a key no one holds connected");
        actor.handle_connect_result(result, result_tx);
    }

    fn found(
        actor: &mut SwarmActor,
        result_tx: &mpsc::UnboundedSender<ConnectAttemptResult>,
        public_key: [u8; 32],
        topic: [u8; 32],
    ) {
        let join = actor.topics[&topic].join;
        actor.handle_discovery_event(
            DiscoveryEvent::PeerFound {
                public_key,
                relay_addresses: Vec::new(),
                topic,
                join,
            },
            result_tx,
        );
    }

    /// Node's `PeerInfo.shouldGC` leaves topics out: its swarm forgets a peer
    /// found on a topic after its fourth failed dial, the topic still joined,
    /// and finds it again at the topic's next lookup.
    #[tokio::test]
    async fn a_topic_peer_is_forgotten_after_its_fourth_failed_dial() {
        let mut built = build(SwarmConfig::default()).await.unwrap();
        let actor = &mut built.actor;
        let (result_tx, mut results) = mpsc::unbounded_channel();
        let topic = [0x5a; 32];
        actor.do_join(topic, false, true).unwrap();
        let join = actor.topics[&topic].join;
        let pk = KeyPair::generate().public_key;

        found(actor, &result_tx, pk, topic);
        actor.handle_discovery_event(DiscoveryEvent::RefreshComplete { topic, join }, &result_tx);
        for failed in 1..=3 {
            fail_dial(actor, &mut results, &result_tx, pk).await;
            let info = &actor.peers[&pk];
            assert!(
                info.is_waiting(),
                "not kept for its retry after {failed} failed dials"
            );
            // The retry's wait is not waited out: its event is handed over.
            let token = actor.retry_tokens[&pk];
            actor.handle_discovery_event(
                DiscoveryEvent::RetryDue {
                    public_key: pk,
                    token,
                },
                &result_tx,
            );
        }
        fail_dial(actor, &mut results, &result_tx, pk).await;

        assert!(actor.topics.contains_key(&topic));
        assert!(
            !actor.peers.contains_key(&pk),
            "kept after its fourth failed dial"
        );
        assert!(!actor.queue.contains(&pk));
        assert!(!actor.retry_tokens.contains_key(&pk));
        built.actor.dht.destroy().await.unwrap();
    }

    /// A peer found on no topic still joined, and not joined by hand, is not
    /// dialled again, so leaving a topic lets go of the peers found only on
    /// it: out of the dial queue and their retries, and forgotten.
    #[tokio::test]
    async fn leaving_a_topic_lets_go_of_the_peers_found_only_on_it() {
        let mut built = build(SwarmConfig::default()).await.unwrap();
        let actor = &mut built.actor;
        let (result_tx, mut results) = mpsc::unbounded_channel();
        let (left, kept) = ([0x11; 32], [0x22; 32]);
        actor.do_join(left, false, true).unwrap();
        actor.do_join(kept, false, true).unwrap();
        let [by_hand, waiting, queued, on_both] = [(); 4].map(|_| KeyPair::generate().public_key);

        // Joined by hand, and found on the topic while it waits for a retry.
        actor.do_join_peer(by_hand, &result_tx);
        fail_dial(actor, &mut results, &result_tx, by_hand).await;
        found(actor, &result_tx, by_hand, left);
        // Waiting for a retry after a failed dial.
        found(actor, &result_tx, waiting, left);
        actor.attempt_connections(&result_tx);
        fail_dial(actor, &mut results, &result_tx, waiting).await;
        assert!(actor.peers[&waiting].is_waiting());
        // Queued: no lookup of theirs has completed.
        found(actor, &result_tx, queued, left);
        found(actor, &result_tx, on_both, left);
        found(actor, &result_tx, on_both, kept);
        assert!(actor.queue.contains(&queued) && actor.queue.contains(&on_both));

        actor.do_leave(left).unwrap();

        assert!(
            !actor.peers.contains_key(&waiting),
            "a peer waiting for a retry is kept"
        );
        assert!(!actor.retry_tokens.contains_key(&waiting));
        assert!(!actor.peers.contains_key(&queued), "a queued peer is kept");
        assert!(!actor.queue.contains(&queued));
        assert_eq!(actor.peers[&on_both].topics, vec![kept]);
        assert!(actor.queue.contains(&on_both));
        assert!(actor.peers[&by_hand].explicit);
        assert!(actor.retry_tokens.contains_key(&by_hand));
        built.actor.dht.destroy().await.unwrap();
    }

    /// A swarm actor as `build` makes one, over a DHT node on loopback that
    /// knows no other, with `held` of its `max_peers` slots taken by
    /// connections. The actor handles only what a test hands it.
    struct Actor {
        actor: SwarmActor,
        connect_result_tx: mpsc::UnboundedSender<ConnectAttemptResult>,
        held: Vec<ConnectionSlot>,
        inbox: Inbox,
        _handle: SwarmHandle,
        _conn_rx: mpsc::Receiver<SwarmConnection>,
        _runtime: UdxRuntime,
        _connect_result_rx: mpsc::UnboundedReceiver<ConnectAttemptResult>,
    }

    impl Actor {
        async fn start(max_peers: usize, held: usize) -> Self {
            let mut config = SwarmConfig { max_peers, ..SwarmConfig::default() };
            config.dht.dht.host = "127.0.0.1".to_string();
            let Built { mut actor, inbox, handle, conn_rx, runtime, .. } =
                build(config).await.unwrap();
            // As the actor's loop does before it handles anything.
            let (connect_result_tx, connect_result_rx) = mpsc::unbounded_channel();
            actor.connect_result_tx = Some(connect_result_tx.clone());
            let held = (0..held)
                .map(|_| actor.connections.add(rand::random(), false))
                .collect();
            Self {
                actor,
                connect_result_tx,
                held,
                inbox,
                _handle: handle,
                _conn_rx: conn_rx,
                _runtime: runtime,
                _connect_result_rx: connect_result_rx,
            }
        }

        /// Join `topic` as a client, as `SwarmHandle::join` does.
        fn join(&mut self, topic: [u8; 32]) {
            self.actor.do_join(topic, false, true).unwrap();
        }

        /// A lookup of `topic` that finds `peers`, as the topic's discovery
        /// reports a lookup: each peer found, then the refresh done.
        fn find(&mut self, topic: [u8; 32], peers: &[[u8; 32]]) {
            let join = self.actor.topics[&topic].join;
            let tx = self.connect_result_tx.clone();
            for &public_key in peers {
                let found = DiscoveryEvent::PeerFound { public_key, relay_addresses: vec![], topic, join };
                self.actor.handle_discovery_event(found, &tx);
            }
            self.actor.handle_discovery_event(DiscoveryEvent::RefreshComplete { topic, join }, &tx);
        }

        fn join_peer(&mut self, public_key: [u8; 32]) {
            let tx = self.connect_result_tx.clone();
            self.actor.do_join_peer(public_key, &tx);
        }

        /// One of the connections held closes, and the actor handles the
        /// release of its slot.
        fn close_held(&mut self) {
            drop(self.held.pop().expect("a connection held"));
            let released = self.inbox.slot_release_rx.try_recv().expect("its slot released");
            let tx = self.connect_result_tx.clone();
            self.actor.handle_slot_released(released, &tx);
        }

        fn queued(&self) -> HashSet<[u8; 32]> {
            self.actor.queue.iter().copied().collect()
        }
    }

    fn keys(n: usize) -> Vec<[u8; 32]> {
        (0..n).map(|_| rand::random()).collect()
    }

    /// How long `rounds` events take, each the slot checks a handshake from a
    /// client not known makes and the dial pass after it: the fastest of
    /// three tries, so that a stall of the machine does not count.
    fn time_events(swarm: &mut Actor, rounds: usize) -> Duration {
        let client = rand::random();
        let tx = swarm.connect_result_tx.clone();
        (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                for _ in 0..rounds {
                    assert!(!swarm.actor.make_room(Some(&client)), "nothing to close");
                    assert!(!swarm.actor.has_room_for(&client));
                    swarm.actor.attempt_connections(&tx);
                }
                start.elapsed()
            })
            .min()
            .unwrap()
    }

    /// With every slot taken, the dial pass an event runs and the slot checks
    /// a handshake makes take no longer for the peers found and waiting in
    /// the dial queue, however many there are: Node's
    /// `_attemptClientConnections` stops at once while `_shouldConnect` is
    /// false.
    #[tokio::test]
    async fn a_full_swarm_spends_no_longer_on_an_event_for_the_peers_it_has_found() {
        let mut swarm = Actor::start(64, 64).await;
        let topic = [0x70; 32];
        swarm.join(topic);

        swarm.find(topic, &keys(1));
        let one = time_events(&mut swarm, 200);
        swarm.find(topic, &keys(20_000));
        let many = time_events(&mut swarm, 200);

        assert_eq!(swarm.actor.queue.len(), 20_001, "no peer was dialled");
        // The bound leaves room for a busy machine: reading the queue, or
        // walking every peer known, on each of these events takes over
        // 100 ms more in a debug build.
        assert!(
            many < one * 8 + Duration::from_millis(25),
            "200 events took {one:?} with one peer queued and {many:?} with 20001"
        );
    }

    /// With peers joined by hand, a peer found on a topic is dialled only
    /// within its share of `max_peers`, half of them for one peer joined
    /// (Node's `_withinMaxPeers`): the peers found wait while a peer joined by
    /// hand is still dialled on a free slot.
    #[tokio::test]
    async fn a_peer_joined_by_hand_is_dialled_while_the_peers_found_wait_for_their_share() {
        // Four slots, two taken: room for two dials of peers joined by hand;
        // once one is joined, peers found have room only while fewer than
        // two slots are taken.
        let mut swarm = Actor::start(4, 2).await;
        let first = rand::random();
        swarm.join_peer(first);
        assert_eq!(swarm.actor.dialing, HashSet::from([first]), "a free slot: dialled");

        let topic = [0x73; 32];
        swarm.join(topic);
        let found = keys(3);
        swarm.find(topic, &found);
        assert_eq!(swarm.queued(), found.iter().copied().collect(), "past their share: all wait");

        let second = rand::random();
        swarm.join_peer(second);
        assert_eq!(swarm.actor.dialing, HashSet::from([first, second]), "a free slot: dialled");
        assert_eq!(swarm.queued(), found.iter().copied().collect(), "the peers found still wait");
    }

    /// The dial pass reads the queue while some peer in it has room, each
    /// judged by its own rule. With eight slots, seven held, a peer joined by
    /// hand and a peer found on a topic queued, and a staged holepunch from
    /// one of them holding the last slot: the peer joined by hand has room
    /// only on the slot of its own holepunch, and the peer found has none
    /// either way, past its share of half the slots for one peer joined
    /// (Node's `_withinMaxPeers`).
    #[tokio::test]
    async fn the_dial_pass_reads_the_queue_only_while_a_peer_in_it_has_room() {
        let mut swarm = Actor::start(8, 8).await;
        let joined = rand::random();
        swarm.join_peer(joined);
        let topic = [0x74; 32];
        swarm.join(topic);
        let found = rand::random();
        swarm.find(topic, &[found]);
        assert_eq!(swarm.queued(), HashSet::from([joined, found]), "no slot: both wait");

        // The slots seven connections and a staged holepunch from `peer`
        // count, which a unit test cannot stage.
        let punch_from = |peer: [u8; 32]| Occupancy {
            taken: 8,
            promised_to: HashMap::from([(peer, 1)]),
            joined: 1,
            unconnected_joined: usize::from(peer != joined),
        };
        assert!(
            !swarm.actor.queue_may_have_room(&punch_from(found)),
            "the peer found holds the last slot: neither peer has room"
        );
        assert!(
            swarm.actor.queue_may_have_room(&punch_from(joined)),
            "the peer joined by hand holds the last slot: it has room"
        );
    }

    /// Peers joined by hand at one priority are dialled in the order they
    /// were joined, as Node dials its `explicitPeers`, though the passes
    /// while every slot was taken did not sort the queue: here the one joined
    /// second was found on a topic and queued before the first was joined,
    /// and the first, joined again, keeps its place.
    #[tokio::test]
    async fn peers_joined_by_hand_are_dialled_in_the_order_they_were_joined() {
        let mut swarm = Actor::start(2, 2).await;
        let topic = [0x75; 32];
        swarm.join(topic);
        let (first, second) = (rand::random(), rand::random());
        swarm.find(topic, &[second]);
        swarm.join_peer(first);
        swarm.join_peer(second);
        swarm.join_peer(first);
        assert_eq!(swarm.queued(), HashSet::from([first, second]), "no slot: both wait");

        swarm.close_held();
        assert_eq!(swarm.actor.dialing, HashSet::from([first]), "the one joined first is dialled");
        assert_eq!(swarm.queued(), HashSet::from([second]), "no slot left: the second waits");
    }

    #[test]
    fn short_hex_format() {
        let bytes = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33];
        assert_eq!(short_hex(&bytes), "deadbeef");
    }

    #[test]
    fn default_config() {
        let c = SwarmConfig::default();
        assert!(c.key_pair.is_none());
        assert_eq!(c.max_peers, 64);
        assert_eq!(c.max_parallel, 3);
        assert_eq!(c.firewall, 0);
        assert_eq!(
            c.read_buffer_limit,
            Some(peeroxide_dht::hyperdht::DEFAULT_READ_BUFFER_LIMIT)
        );
    }

    use peeroxide_dht::hyperdht::DEFAULT_WRITE_BUFFER_LIMIT;

    const KIB: u32 = 1024;
    const MIB: u32 = 1024 * KIB;

    fn limits_of(c: &SwarmConfig) -> (Option<u32>, Option<u32>, usize, Option<u64>) {
        (c.read_buffer_limit, c.write_buffer_limit, c.max_peers, c.memory_budget)
    }

    #[test]
    fn each_preset_sets_its_limits_peers_and_budget_and_nothing_else() {
        let presets = [
            (SwarmConfig::constrained(), (Some(256 * KIB), Some(256 * KIB), 16, Some(8 << 20))),
            (SwarmConfig::mobile(), (Some(MIB), Some(MIB), 32, Some(64 << 20))),
            (SwarmConfig::balanced(), (Some(8 * MIB), Some(8 * MIB), 64, None)),
            (SwarmConfig::throughput(), (Some(32 * MIB), Some(32 * MIB), 64, None)),
        ];
        let default = SwarmConfig::default();
        for (config, expected) in presets {
            assert_eq!(limits_of(&config), expected);
            assert_eq!(config.max_parallel, default.max_parallel);
            assert_eq!(config.firewall, default.firewall);
            assert_eq!(config.local_connection, default.local_connection);
            assert!(config.key_pair.is_none() && config.relay_through.is_none());
        }
        assert_eq!(limits_of(&SwarmConfig::balanced()), limits_of(&default));
        assert_eq!(default.write_buffer_limit, Some(DEFAULT_WRITE_BUFFER_LIMIT));
    }

    #[test]
    fn without_a_budget_each_connection_gets_the_configured_limits() {
        let c = SwarmConfig {
            read_buffer_limit: Some(3 * MIB),
            write_buffer_limit: None,
            ..SwarmConfig::default()
        };
        assert_eq!(c.connection_limits(), StreamLimits::new(Some(3 * MIB), None));
    }

    #[test]
    fn a_budget_shares_out_its_bytes_over_both_directions_of_every_peer() {
        // 8 MiB over 4 peers, 2 directions: 1 MiB each, under the limits.
        let mut c = SwarmConfig {
            max_peers: 4,
            memory_budget: Some(8 << 20),
            ..SwarmConfig::default()
        };
        assert_eq!(c.connection_limits(), StreamLimits::new(Some(MIB), Some(MIB)));
        // A limit under the share is kept, and no limit takes the share.
        c.read_buffer_limit = Some(100 * KIB);
        c.write_buffer_limit = None;
        assert_eq!(c.connection_limits(), StreamLimits::new(Some(100 * KIB), Some(MIB)));
        // More peers, smaller shares; never under the floor.
        c.read_buffer_limit = Some(8 * MIB);
        c.max_peers = 32;
        assert_eq!(c.connection_limits(), StreamLimits::new(Some(128 * KIB), Some(128 * KIB)));
        c.max_peers = 1_000;
        let floor = Some(MIN_STREAM_LIMIT);
        assert_eq!(c.connection_limits(), StreamLimits::new(floor, floor));
    }

    #[test]
    fn raising_the_peers_of_a_preset_keeps_its_budget() {
        let mut c = SwarmConfig::constrained();
        c.max_peers = 64;
        assert_eq!(c.connection_limits(), StreamLimits::new(Some(64 * KIB), Some(64 * KIB)));
    }

    #[test]
    fn a_relay_control_stream_gets_the_floor_under_a_budget_and_the_limits_without() {
        let mut c = SwarmConfig::mobile();
        let floor = Some(MIN_STREAM_LIMIT);
        assert_eq!(c.relay_control_limits(), StreamLimits::new(floor, floor));
        c.memory_budget = None;
        assert_eq!(c.relay_control_limits(), c.connection_limits());
    }

    #[test]
    fn default_join_opts() {
        let j = JoinOpts::default();
        assert!(j.server);
        assert!(j.client);
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_reply_cache_returns_the_first_reply_until_it_expires() {
        let mut cache = HandshakeReplyCache::new(Duration::from_secs(20), 16);
        assert!(cache.get(b"noise-a").is_none());

        cache.insert(b"noise-a", b"reply-a".to_vec());
        assert_eq!(cache.get(b"noise-a").as_deref(), Some(&b"reply-a"[..]));
        assert!(cache.get(b"noise-b").is_none(), "other handshakes are not affected");

        cache.insert(b"noise-a", b"reply-other".to_vec());
        assert_eq!(
            cache.get(b"noise-a").as_deref(),
            Some(&b"reply-a"[..]),
            "the first reply wins"
        );

        tokio::time::advance(Duration::from_secs(19)).await;
        assert_eq!(cache.get(b"noise-a").as_deref(), Some(&b"reply-a"[..]));

        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(cache.get(b"noise-a").is_none());
        assert_eq!(cache.len(), 0, "expired entries are dropped");
        assert!(cache.order.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_reply_cache_evicts_the_oldest_entry_at_capacity() {
        let mut cache = HandshakeReplyCache::new(Duration::from_secs(20), 3);
        for i in 0u8..3 {
            cache.insert(&[i], vec![i]);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(cache.len(), 3);

        cache.insert(&[3], vec![3]);
        assert_eq!(cache.len(), 3, "the cache never grows past its capacity");
        assert!(cache.get(&[0]).is_none(), "the oldest entry is evicted first");
        for i in 1u8..=3 {
            assert_eq!(cache.get(&[i]), Some(vec![i]));
        }

        // A flood of distinct handshakes stays bounded.
        for i in 0u32..10_000 {
            cache.insert(&i.to_le_bytes(), vec![0; 8]);
        }
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.order.len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_reply_cache_prune_expires_entries_without_new_handshakes() {
        let mut cache = HandshakeReplyCache::new(Duration::from_secs(20), 16);
        cache.insert(b"noise-a", b"reply-a".to_vec());
        tokio::time::advance(Duration::from_secs(10)).await;
        cache.insert(b"noise-b", b"reply-b".to_vec());

        tokio::time::advance(Duration::from_secs(11)).await;
        cache.prune();
        assert_eq!(cache.len(), 1, "only the expired entry is dropped");

        tokio::time::advance(Duration::from_secs(10)).await;
        cache.prune();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.entries.capacity(), 0, "an empty cache releases its storage");
    }

    /// A connection set up before the swarm shuts down still goes on to the
    /// application: closing the setups at shutdown leaves the task of one
    /// that claimed its connection to deliver it.
    #[tokio::test]
    async fn shutdown_leaves_a_claimed_setup_to_deliver_its_connection() {
        let (room_tx, room_rx) = oneshot::channel::<()>();
        let (delivered_tx, delivered_rx) = oneshot::channel::<()>();
        // Stands for a setup's task in `deliver`, waiting for room in the
        // connection channel.
        let task = tokio::spawn(async move {
            let _ = room_rx.await;
            let _ = delivered_tx.send(());
        });
        // On this one-thread runtime the task runs only when the test yields:
        // once here, so that it waits as a task in `deliver` does.
        tokio::task::yield_now().await;
        let setup = InboundSetup {
            claimed: Arc::new(AtomicBool::new(true)),
            remote_pk: [1; 32],
            slot: ([1; 32], 0),
            task,
        };

        close_inbound_setups(BTreeMap::from([(0, setup)])).await;

        room_tx.send(()).expect("the claimed setup's task is still running");
        delivered_rx.await.expect("the connection is delivered");
    }

    /// Closing the setups at shutdown returns once the tasks of those it
    /// closed have ended, so that each has destroyed its streams and let go
    /// of its socket before the swarm's DHT node is destroyed.
    #[tokio::test]
    async fn shutdown_waits_for_the_setups_it_closes_to_end() {
        let (held_tx, mut held_rx) = oneshot::channel::<()>();
        // Stands for a setup's task waiting on its client, holding what it
        // lets go of as it ends.
        let task = tokio::spawn(async move {
            let _held = held_tx;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        let setup = InboundSetup {
            claimed: Arc::new(AtomicBool::new(false)),
            remote_pk: [2; 32],
            slot: ([2; 32], 0),
            task,
        };

        close_inbound_setups(BTreeMap::from([(0, setup)])).await;

        assert!(
            matches!(held_rx.try_recv(), Err(oneshot::error::TryRecvError::Closed)),
            "the closed setup's task is still running"
        );
    }

    /// A holepunch staged as the swarm stages one, with its real 10 s timer
    /// and a running punch, whose client's punch has landed on its stream
    /// behind the firewall hook the passive path sets.
    struct LandedPunch {
        entry: InFlightHolepunch,
        client_stream: UdxStream,
        timer: tokio::task::AbortHandle,
        /// What the running punch's puncher reports.
        punch_events: mpsc::UnboundedReceiver<HolepunchEvent>,
        rt: UdxRuntime,
    }

    async fn landed_punch() -> LandedPunch {
        let rt = UdxRuntime::new().unwrap();
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let server_socket = rt.create_socket().await.unwrap();
        server_socket.bind(loopback).await.unwrap();
        let client_socket = rt.create_socket().await.unwrap();
        client_socket.bind(loopback).await.unwrap();
        let (server_id, client_id) = (next_stream_id(), next_stream_id());

        let server_stream = rt.create_stream(server_id).await.unwrap();
        let (landed_tx, landed_rx) = oneshot::channel();
        server_stream
            .set_firewall_hook(&server_socket, client_id, move |_, _, _| {
                let _ = landed_tx.send(());
                true
            })
            .unwrap();
        let client_stream = rt.create_stream(client_id).await.unwrap();
        let server_addr = server_socket.local_addr().await.unwrap();
        client_stream.connect(&client_socket, server_id, server_addr).await.unwrap();
        client_stream.write(b"punch").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), landed_rx)
            .await
            .expect("the punch did not land")
            .unwrap();

        let client_keys = KeyPair::generate();
        let server_keys = KeyPair::generate();
        let mut client_noise = NoiseWrap::new_initiator(
            NoiseKeypair { public_key: client_keys.public_key, secret_key: client_keys.secret_key },
            server_keys.public_key,
        );
        let mut server_noise = NoiseWrap::new_responder(NoiseKeypair {
            public_key: server_keys.public_key,
            secret_key: server_keys.secret_key,
        });
        let payload = NoisePayload {
            version: 1,
            error: 0,
            firewall: FIREWALL_CONSISTENT,
            holepunch: None,
            addresses4: vec![],
            addresses6: vec![],
            udx: Some(UdxInfo { version: 1, reusable_socket: false, id: u64::from(client_id), seq: 0 }),
            secret_stream: Some(SecretStreamInfo { version: 1 }),
            relay_through: None,
            relay_addresses: None,
        };
        server_noise.recv(&client_noise.send(&payload).unwrap()).unwrap();
        server_noise.send(&payload).unwrap();
        let noise_result = server_noise.finalize().unwrap();

        let (punch_events_tx, punch_events) = mpsc::unbounded_channel();
        let puncher = Holepuncher::new(
            &SocketPool::new("127.0.0.1".into()),
            &rt,
            true,
            false,
            FIREWALL_CONSISTENT,
            punch_events_tx,
        )
        .await
        .unwrap();
        let timer = tokio::spawn(tokio::time::sleep(Duration::from_secs(10)));
        let timer_watch = timer.abort_handle();
        let (punch_done, punch_done_rx) = oneshot::channel();
        let entry = InFlightHolepunch {
            remote_pk: client_keys.public_key,
            attempt: 0,
            punch_host: Some("127.0.0.1".into()),
            payload: SecurePayload::new(noise_result.holepunch_secret),
            puncher: None,
            puncher_done: Some(punch_done),
            punch_task: Some(spawn_punch(puncher, punch_done_rx)),
            udx_stream: server_stream,
            udx_socket: server_socket,
            noise_result,
            round: 1,
            abort_task: Some(timer),
            local_punch_addrs: vec![],
        };
        LandedPunch { entry, client_stream, timer: timer_watch, punch_events, rt }
    }

    /// A staged holepunch the swarm gives up as it shuts down is closed as
    /// Node's `Server._clearAll` closes one: its timer stops, and its stream
    /// is destroyed, which tells a client whose punch landed on it already.
    #[tokio::test]
    async fn shutdown_destroys_a_landed_punch_for_its_client_and_stops_its_timer() {
        let punch = landed_punch().await;

        close_holepunches(HashMap::from([(0, punch.entry)])).await;

        tokio::time::timeout(Duration::from_secs(5), punch.client_stream.handle().closed())
            .await
            .expect("the client's stream is still open 5 s after the swarm shut down");
        assert!(punch.timer.is_finished(), "the holepunch's timer is still running");
    }

    /// The shutdown ends once a running punch has destroyed its puncher,
    /// which holds its sockets and the node's randomized-punch slot until
    /// then, as Node's `Server._clearAll` destroys the puncher before its
    /// server has closed.
    #[tokio::test]
    async fn shutdown_waits_for_a_running_punch_to_destroy_its_puncher() {
        let mut punch = landed_punch().await;

        close_holepunches(HashMap::from([(0, punch.entry)])).await;

        assert!(
            matches!(punch.punch_events.try_recv(), Ok(HolepunchEvent::Aborted)),
            "the running punch's puncher was not destroyed when the shutdown finished"
        );
    }

    /// The setup of a landed punch's connection that is closed before its
    /// task first runs, as the shutdown or the room-making can close one the
    /// runtime has not polled yet, still destroys the stream for its client.
    #[tokio::test]
    async fn a_landed_punch_setup_closed_before_it_runs_tells_the_client() {
        let punch = landed_punch().await;
        let remote_pk = punch.entry.remote_pk;
        let setup = set_up_landed_punch(punch.entry, UdxRuntime::shared(punch.rt.handle()));
        // Stands for the task `start_inbound_setup` spawns. On this one-thread
        // runtime it runs only once the test yields, so the close aborts it
        // before its first poll.
        let task = tokio::spawn(async move {
            let _ = setup.await;
        });
        let setup = InboundSetup {
            claimed: Arc::new(AtomicBool::new(false)),
            remote_pk,
            slot: (remote_pk, 0),
            task,
        };

        close_inbound_setups(BTreeMap::from([(0, setup)])).await;

        tokio::time::timeout(Duration::from_secs(5), punch.client_stream.handle().closed())
            .await
            .expect("the client's stream is still open 5 s after its setup was closed");
    }

    #[test]
    fn server_path_follows_node_server_add_handshake() {
        use ServerPath::*;
        const OPEN: u64 = FIREWALL_OPEN;
        const UNKNOWN: u64 = FIREWALL_UNKNOWN;
        const CONSISTENT: u64 = FIREWALL_CONSISTENT;
        const RANDOM: u64 = FIREWALL_RANDOM;

        // (relay_through, server, client, forwarded) -> path
        let cases = [
            // relay_through wins over everything.
            ((true, CONSISTENT, OPEN, false), Relay),
            ((true, UNKNOWN, UNKNOWN, true), Relay),
            // Open or direct clients are dialled; a firewalled server still
            // advertises a holepunch to them.
            ((false, CONSISTENT, OPEN, true), Dial { advertise_holepunch: true }),
            ((false, RANDOM, UNKNOWN, false), Dial { advertise_holepunch: true }),
            ((false, UNKNOWN, OPEN, true), Dial { advertise_holepunch: false }),
            ((false, OPEN, UNKNOWN, false), Dial { advertise_holepunch: false }),
            // A relayed, non-open client holepunches only to a firewalled server.
            ((false, CONSISTENT, UNKNOWN, true), Holepunch),
            ((false, RANDOM, CONSISTENT, true), Holepunch),
            ((false, UNKNOWN, UNKNOWN, true), Listen),
            ((false, OPEN, RANDOM, true), Listen),
        ];
        for ((relay, server, client, forwarded), want) in cases {
            assert_eq!(
                select_server_path(relay, server, client, forwarded),
                want,
                "relay_through={relay} server={server} client={client} forwarded={forwarded}"
            );
        }
    }

    #[test]
    fn server_handshake_reply_follows_the_inbound_mode() {
        use peeroxide_dht::hyperdht_messages::{decode_handshake_from_bytes, MODE_FROM_CLIENT};

        let client = Ipv4Peer {
            host: "10.0.0.1".to_string(),
            port: 4000,
        };

        for inbound in [MODE_FROM_RELAY, MODE_FROM_SECOND_RELAY] {
            let bytes = encode_server_handshake_reply(inbound, Some(client.clone()), vec![7; 48])
                .expect("encode");
            let m = decode_handshake_from_bytes(&bytes).expect("decode");
            assert_eq!(m.mode, MODE_FROM_SERVER);
            assert_eq!(m.peer_address.as_ref(), Some(&client));
            assert_eq!(m.noise, vec![7; 48]);
        }

        let bytes = encode_server_handshake_reply(MODE_FROM_CLIENT, Some(client), vec![7; 48])
            .expect("encode");
        let m = decode_handshake_from_bytes(&bytes).expect("decode");
        assert_eq!(m.mode, MODE_REPLY);
        assert!(m.peer_address.is_none());
    }

    /// The staging lane keeps the bounds the swarm relies on: so many
    /// stagings at once, so many waiting, in order, and a handshake that could
    /// not start keeps its place at the front.
    #[test]
    fn staging_lane_runs_a_bounded_number_and_queues_a_bounded_number_in_order() {
        let mut lane: StagingLane<u32, u32> = StagingLane::new(2, 3);
        for n in 0..3 {
            assert!(lane.push(n).is_ok());
        }
        assert_eq!(lane.push(3), Err(3), "the fourth waiting is refused, and handed back");

        let first = lane.next_to_start().expect("a place is free");
        lane.start(10, first);
        let second = lane.next_to_start().expect("a second place is free");
        lane.start(11, second);
        assert_eq!((first, second), (0, 1), "first come, first staged");
        assert_eq!(lane.next_to_start(), None, "no third place");
        assert_eq!(lane.running_len(), 2);

        // A place freed is taken by the longest waiting.
        assert_eq!(lane.finish(10), Some(0));
        assert_eq!(lane.next_to_start(), Some(2));
        assert_eq!(lane.finish(10), None, "an attempt finishes once");

        // Room in the queue again.
        assert!(lane.push(4).is_ok());

        // One that could not start is the next taken, ahead of those behind it.
        let next = lane.next_to_start().expect("a place is free");
        assert_eq!(next, 4);
        lane.push_front(next);
        assert!(lane.push(5).is_ok());
        assert_eq!(lane.next_to_start(), Some(4), "put back, it is taken again first");
    }

    /// Server events are shed in two tiers by the unread backlog: new
    /// requests from 1,024, everything from 4,096. The thresholds are this
    /// swarm's own.
    #[test]
    fn server_events_are_shed_in_two_tiers_by_backlog() {
        assert_eq!(Shed::at(0), Shed::Nothing);
        assert_eq!(Shed::at(1023), Shed::Nothing);
        assert_eq!(Shed::at(1024), Shed::NewRequests);
        assert_eq!(Shed::at(4095), Shed::NewRequests);
        assert_eq!(Shed::at(4096), Shed::Everything);
    }

    /// Expired entries leave from the front only, and free their places in the
    /// queue for later ones.
    #[test]
    fn staging_lane_drops_the_expired_at_its_front_and_makes_room_for_newer() {
        let mut lane: StagingLane<u32, u32> = StagingLane::new(1, 3);
        for age in [9, 8, 1] {
            assert!(lane.push(age).is_ok());
        }
        assert_eq!(lane.push(0), Err(0), "full");
        assert_eq!(lane.take_expired(|age| *age > 5), vec![9, 8], "the old ones at the front");
        assert!(lane.push(0).is_ok(), "the queue has room again");
        assert!(lane.take_expired(|age| *age > 5).is_empty());
    }

    #[test]
    fn staging_lane_tells_its_oldest_running_and_finds_a_copy_of_a_handshake() {
        #[derive(Debug, PartialEq)]
        struct Item(u32);
        struct Run(Item);
        impl AsRef<Item> for Run {
            fn as_ref(&self) -> &Item {
                &self.0
            }
        }
        impl AsMut<Item> for Run {
            fn as_mut(&mut self) -> &mut Item {
                &mut self.0
            }
        }
        let mut lane: StagingLane<Item, Run> = StagingLane::new(2, 4);
        assert!(lane.is_empty());
        lane.start(7, Run(Item(70)));
        lane.start(5, Run(Item(50)));
        assert!(lane.push(Item(90)).is_ok());
        assert_eq!(lane.oldest_running(), Some(5), "the lowest attempt is the oldest");
        assert_eq!(lane.find_mut(|item| item.0 == 70), Some(&mut Item(70)), "a running one");
        assert_eq!(lane.find_mut(|item| item.0 == 90), Some(&mut Item(90)), "a waiting one");
        assert_eq!(lane.find_mut(|item| item.0 == 1), None);
        assert_eq!(lane.drain().len(), 2, "the running ones are handed back to be stopped");
        assert!(lane.is_empty());
    }

    #[tokio::test]
    async fn server_unregistered_on_leave_last_topic() {
        let config = SwarmConfig::default();

        let (_task, handle, _conn_rx) = crate::spawn(config).await.unwrap();
        let target = hash(&handle.key_pair().public_key);
        let topic = [0xAA; 32];

        handle.join(topic, JoinOpts { server: true, client: false }).await.unwrap();

        {
            let router = handle.dht().router().lock().unwrap();
            assert!(
                router.get(&target).is_some(),
                "server must be registered after join"
            );
        }

        handle.leave(topic).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let router = handle.dht().router().lock().unwrap();
            assert!(
                router.get(&target).is_none(),
                "server must be unregistered after leaving last server topic"
            );
        }

        handle.destroy().await.unwrap();
    }

    #[tokio::test]
    async fn server_unregistered_on_destroy() {
        let config = SwarmConfig::default();

        let (_task, handle, _conn_rx) = crate::spawn(config).await.unwrap();
        let target = hash(&handle.key_pair().public_key);
        let topic = [0xBB; 32];

        handle.join(topic, JoinOpts { server: true, client: false }).await.unwrap();

        {
            let router = handle.dht().router().lock().unwrap();
            assert!(
                router.get(&target).is_some(),
                "server must be registered after join"
            );
        }

        handle.destroy().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let router = handle.dht().router().lock().unwrap();
            assert!(
                router.get(&target).is_none(),
                "server must be unregistered after destroy"
            );
        }
    }

    #[tokio::test]
    async fn server_unregistered_on_handle_drop() {
        let config = SwarmConfig::default();

        let (task, handle, _conn_rx) = crate::spawn(config).await.unwrap();
        let dht_handle = handle.dht().clone();
        let target = hash(&handle.key_pair().public_key);
        let topic = [0xCC; 32];

        handle.join(topic, JoinOpts { server: true, client: false }).await.unwrap();

        {
            let router = dht_handle.router().lock().unwrap();
            assert!(
                router.get(&target).is_some(),
                "server must be registered after join"
            );
        }

        drop(handle);
        drop(_conn_rx);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;

        {
            let router = dht_handle.router().lock().unwrap();
            assert!(
                router.get(&target).is_none(),
                "server must be unregistered after implicit shutdown (handle drop)"
            );
        }
    }

    /// `destroy()` returns once the swarm has shut down, as Node's swarm
    /// `destroy()` resolves once its server and DHT node are closed: nothing
    /// of the swarm is left to send a connection, and its receiver has ended.
    #[tokio::test]
    async fn destroy_returns_once_the_swarm_has_shut_down() {
        let mut config = SwarmConfig::default();
        config.dht.dht.bootstrap = vec![];
        config.dht.dht.host = "127.0.0.1".into();
        config.dht.dht.port = 0;
        let (_task, handle, mut conn_rx) = crate::spawn(config).await.unwrap();

        // Destroyed from a task: this one-thread runtime runs its tasks in
        // turn, so the task looks as soon as destroy() returns. The test's
        // own body is polled only once the ready tasks have run, which would
        // let the swarm finish shutting down whenever destroy() returned.
        let destroyed = tokio::spawn(async move {
            handle.destroy().await.unwrap();
            conn_rx.try_recv()
        });

        assert!(
            matches!(destroyed.await.unwrap(), Err(mpsc::error::TryRecvError::Disconnected)),
            "the swarm is still running when destroy() returns"
        );
    }
}
