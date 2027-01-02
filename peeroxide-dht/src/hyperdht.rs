#![deny(clippy::all)]

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use rand::random;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use libudx::{UdxAsyncStream, UdxRuntime, UdxSocket};

use crate::blind_relay::{BlindRelayClient, RelayError};
use crate::crypto::{
    ann_signable, hash, mutable_signable, sign_detached, verify_detached, NS_ANNOUNCE,
    NS_MUTABLE_PUT, NS_UNANNOUNCE,
};
use crate::holepuncher::{Holepuncher, HolepunchEvent};
use crate::hyperdht_messages::{
    decode_hyper_peer_from_bytes,
    decode_lookup_raw_reply_from_bytes, decode_mutable_get_response_from_bytes,
    encode_announce_to_bytes, encode_hyper_peer_to_bytes,
    encode_mutable_put_request_to_bytes, AnnounceMessage, HandshakeMessage, HolepunchInfo,
    HolepunchMessage, HolepunchPayload, HyperPeer, MutablePutRequest, NoisePayload, RelayInfo,
    RelayThroughInfo, SecretStreamInfo, UdxInfo, ANNOUNCE, ERROR_ABORTED, ERROR_NONE,
    ERROR_TRY_LATER, FIND_PEER,
    FIREWALL_OPEN, FIREWALL_RANDOM, FIREWALL_UNKNOWN, IMMUTABLE_GET, IMMUTABLE_PUT, LOOKUP,
    MUTABLE_GET, MUTABLE_PUT, PEER_HANDSHAKE, PEER_HOLEPUNCH, UNANNOUNCE,
};
use crate::messages::Ipv4Peer;
use crate::noise::Keypair as NoiseKeypair;
use crate::noise_wrap::{NoiseWrap, NoiseWrapResult};
use crate::peer::NodeId;
use crate::persistent::{
    HandlerReply, IncomingHyperRequest, Persistent, PersistentConfig, PersistentStats,
};
use crate::protomux::Mux;
use crate::router::{ForwardEntry, HandshakeAction, HolepunchAction, Router};
use crate::query::QueryReply;
use crate::rpc::{DhtConfig, DhtError, DhtHandle, UserQueryParams, UserRequestParams};
use crate::secret_stream::{SecretStream, SecretStreamError, DEFAULT_KEEP_ALIVE};
use crate::secure_payload::SecurePayload;
use crate::socket_pool::SocketPool;

// ── Errors ────────────────────────────────────────────────────────────────────

static NEXT_STREAM_ID: AtomicU32 = AtomicU32::new(1);

/// How long a connection's stream has to exchange its ID header with the
/// remote's, once it is connected: past the time the stream's transport takes
/// to give up on a packet lost (about 13 s), so that one lost packet does not
/// fail it. A remote that acknowledges our packets and sends nothing would
/// otherwise hold the connect forever.
pub(crate) const STREAM_SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long [`run_server`] holds a handshake's state and answers its
/// PEER_HOLEPUNCH rounds: a fixed 10 s from the handshake. The length is
/// Node's `HANDSHAKE_INITIAL_TIMEOUT`, the time its server gives a
/// handshake's puncher to start punching. Node's lifetime is not fixed,
/// though: it cancels that timer once punching starts, keeps the handshake's
/// slot until `HANDSHAKE_CLEAR_WAIT` (10 s) after its puncher or stream
/// closes, and reuses freed slots. Like run_server past this window, Node
/// answers a round nothing once the handshake's puncher is gone; it sends an
/// encrypted abort only when the round carries an error or a live puncher
/// declines to punch. A punch run_server started within the window runs on
/// past it, as Node's does, but its handshake is no longer answered then.
const SERVER_HANDSHAKE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);

/// The most handshakes [`run_server`] holds state for at once. Node's server
/// bounds its list by time alone, but a remote peer can complete handshakes
/// with fresh keys as fast as it likes, so time alone does not bound it.
/// Past this the oldest is dropped first: a flood can cost a client its
/// holepunch, never its handshake. Legitimate traffic stays far below it.
const MAX_SERVER_HANDSHAKES: usize = 1024;

/// The most punchers [`run_server`] keeps open at once, being staged, staged
/// or punching, each with at least one socket. Node opens one for every
/// handshake, but a remote peer can start handshakes as fast as it likes, and
/// sockets run out long before memory does. When this many are open, a new
/// handshake's first PEER_HOLEPUNCH round, as its staging starts, closes the
/// puncher staged longest ago that is not yet punching, and that puncher's
/// handshake is answered no more, so punchers staged earlier never keep a new
/// client waiting. A client slow to ask for its punch can lose its puncher
/// this way. A running punch, or a puncher still being staged, is never
/// closed to make room: the round waits for a staging to end, and while every
/// open puncher is punching it is not answered and opens nothing. No one host
/// runs more than [`MAX_PUNCHES_PER_HOST`] of the punches, and a first round
/// asking to punch past that closes no puncher and is answered however full
/// the cap is.
const MAX_PASSIVE_PUNCHERS: usize = 32;

/// The most punchers [`run_server`] stages at once. Staging a puncher samples
/// its NAT, which waits on other nodes for up to 2 s, so it runs beside the
/// loop that answers requests, and a first round past this waits for a
/// staging to end. Each staging that starts with every place under
/// [`MAX_PASSIVE_PUNCHERS`] taken closes a staged puncher, so this also
/// bounds how fast new handshakes' first rounds can close other clients'
/// staged punchers.
const MAX_STAGINGS: usize = 4;

/// The most rounds [`run_server`] holds for one handshake until its puncher
/// is staged, its first round included. A round past this is answered at
/// once with no reply, and is not decrypted. A client waits for each round's
/// answer before it sends the next, and sends a request at most 3 more times
/// when no answer comes, as Node's `dht-rpc` does, so its own rounds stay
/// within this.
const MAX_ROUNDS_HELD_PER_HANDSHAKE: usize = 4;

/// The most first rounds counting against any one host that [`run_server`]
/// holds until their handshakes' punchers are staged, those being staged
/// included. A first round counts against both hosts its handshake gives:
/// the one that sent the handshake, which had to get its reply for any round
/// to follow, and the client host a relay named for it. A handshake a relay
/// passed on was sent by the relay's host, so the clients whose handshakes
/// came through one relay share its count. The addresses a round itself
/// gives are not counted, since a round needs no reply to be sent from
/// anywhere. A first round past this is answered at once with no
/// reply, and its handshake can send it again once a staging of one of the
/// host's first rounds has ended. So one host holds no more than this many
/// times [`MAX_ROUNDS_HELD_PER_HANDSHAKE`] rounds, and the first round of a
/// handshake that gives other hosts waits behind no more than this many of
/// its first rounds, as many as are staged at once.
const MAX_FIRST_ROUNDS_PER_HOST: usize = MAX_STAGINGS;

/// The most punches [`run_server`] runs at once for any one host. A punch
/// counts against both addresses the round that started it gives: the host
/// that sent the round, and the client host the round names. Counting the
/// sending host fits only while run_server names no relays for its clients
/// to punch through: every client punching through a named relay would have
/// its rounds arrive from that relay's host, and share its count. A round
/// asking to punch past this is answered `ERROR_TRY_LATER`, as one refused
/// the node's randomized-punch slot is, and ends its handshake: a puncher an
/// earlier round staged closes, and a first round stages none and closes no
/// other to make room. A running punch is never closed for it. A client's
/// own punches to one server rarely overlap, and this leaves room for a few
/// clients behind one NAT.
const MAX_PUNCHES_PER_HOST: usize = 4;

/// The most requests [`run_server`] lets wait, in each of two places, while
/// remote peers send as fast as they like. One is the rounds held until
/// their handshakes' punchers are staged, a first round waiting for its
/// staging to start included, within each handshake's
/// [`MAX_ROUNDS_HELD_PER_HANDSHAKE`] and each host's
/// [`MAX_FIRST_ROUNDS_PER_HOST`]: a round past this is answered at once with
/// no reply. The other is the requests on its channel not yet read, which pile
/// up only when they come faster than it can answer them: while this many
/// wait behind the one it reads, a handshake, or a round for a handshake
/// that has no puncher yet, is answered with no reply as it is read, and a
/// round for a handshake that has its puncher is still answered up to
/// [`MAX_UNREAD_REQUESTS`]. Legitimate traffic stays far below it.
const MAX_WAITING_REQUESTS: usize = 1024;

/// The most requests on [`run_server`]'s channel that one it reads can have
/// waiting behind it and still be answered: while this many wait, every
/// request is answered with no reply as it is read, a round for a handshake
/// that has its puncher included. Answering so costs the loop less than the
/// node spends receiving the request, so the requests on the channel, each
/// with a task waiting for its answer, stay near this many however fast they
/// come and however much each would cost to answer.
const MAX_UNREAD_REQUESTS: usize = 4 * MAX_WAITING_REQUESTS;

/// How long a connection through a relay has from the start of its
/// connection to the relay to the relay's pairing, as Node's `relayTimeout`.
const RELAY_PAIR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long the relay's given addresses are tried alone, before the relay is
/// also dialled by its key, the two racing for the rest of
/// [`RELAY_PAIR_TIMEOUT`].
const RELAY_HINTS_SHARE: std::time::Duration = std::time::Duration::from_secs(5);

/// Destroys the stream it holds when dropped, unless it is let go of first.
#[derive(Default)]
pub(crate) struct DestroyOnDrop(pub(crate) Option<libudx::UdxStreamHandle>);

impl Drop for DestroyOnDrop {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            stream.destroy();
        }
    }
}

/// `step`, failed with `StreamEstablishment` if it takes longer than `limit`.
pub(crate) async fn within<T, E: Into<HyperDhtError>>(
    limit: std::time::Duration,
    what: &str,
    step: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, HyperDhtError> {
    match tokio::time::timeout(limit, step).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err(HyperDhtError::StreamEstablishment(format!(
            "{what} not done within {}s",
            limit.as_secs()
        ))),
    }
}

fn next_stream_id() -> u32 {
    NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed)
}

/// Allocate a fresh, process-wide-unique local UDX stream id.
///
/// Exposed so callers outside this crate that reuse a `HyperDhtHandle`'s
/// connections (e.g. `peeroxide::swarm`'s relay-through server path) can
/// mint additional stream ids from the *same* counter this module uses
/// internally for control connections — using a separately-counted id
/// (e.g. a crate-local counter starting at 1 again) risks colliding with
/// an id this crate already registered on a shared, reused socket.
pub fn alloc_stream_id() -> u32 {
    next_stream_id()
}

/// Matches Node.js `isBogon` from the `bogon` package — returns true for
/// loopback, link-local, private RFC-1918, and other reserved ranges.
fn is_addr_private(host: &str) -> bool {
    let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
        return true;
    };
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || ip.octets()[0] == 100 && ip.octets()[1] >= 64 && ip.octets()[1] <= 127 // CGN
}

/// Determines whether a direct connection should be attempted instead of holepunching.
///
/// Returns `true` (direct connect) when ANY of:
/// - The handshake was NOT relayed (client reached server directly)
/// - Server reports FIREWALL_OPEN
/// - Server has no holepunch relays (can't holepunch even if we wanted to)
/// - Both peers share the same host address
///
/// Matches Node.js connect.js decision logic.
pub fn should_direct_connect(
    relayed: bool,
    firewall: u64,
    remote_holepunchable: bool,
    same_host: bool,
) -> bool {
    !relayed || firewall == FIREWALL_OPEN || !remote_holepunchable || same_host
}

#[derive(Debug, Error)]
/// Errors returned by HyperDHT operations.
#[non_exhaustive]
pub enum HyperDhtError {
    /// Error propagated from the underlying DHT client.
    #[error("DHT error: {0}")]
    Dht(#[from] DhtError),
    /// Error while encoding or decoding protocol data.
    #[error("encoding error: {0}")]
    Encoding(#[from] crate::compact_encoding::EncodingError),
    /// Error from Noise handshake or session setup.
    #[error("noise error: {0}")]
    Noise(#[from] crate::noise::NoiseError),
    /// Error from the Noise wrapper layer.
    #[error("noise wrap error: {0}")]
    NoiseWrap(#[from] crate::noise_wrap::NoiseWrapError),
    /// Error from the router state machine.
    #[error("router error: {0}")]
    Router(#[from] crate::router::RouterError),
    /// Error while wrapping or unwrapping secure payloads.
    #[error("secure payload error: {0}")]
    SecurePayload(#[from] crate::secure_payload::SecurePayloadError),
    /// This DHT instance has been destroyed.
    #[error("node destroyed")]
    Destroyed,
    /// A signature did not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// A content hash did not match.
    #[error("invalid hash")]
    InvalidHash,
    /// The internal channel was closed.
    #[error("channel closed")]
    ChannelClosed,
    /// No peer was found for the requested target.
    #[error("peer not found")]
    PeerNotFound,
    /// No relay nodes were available for the operation.
    #[error("no relay nodes available")]
    NoRelayNodes,
    /// The handshake failed with the given message.
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),
    /// Hole punching did not succeed.
    #[error("holepunch failed")]
    HolepunchFailed,
    /// Hole punching was aborted by the remote side.
    #[error("holepunch aborted")]
    HolepunchAborted,
    /// The remote firewall rejected the connection.
    #[error("firewall rejected")]
    FirewallRejected,
    /// Error from the UDX transport layer.
    #[error("UDX error: {0}")]
    Udx(#[from] libudx::UdxError),
    /// Error from the secret stream layer.
    #[error("secret stream error: {0}")]
    SecretStream(#[from] SecretStreamError),
    /// Failed to establish a UDX stream.
    #[error("stream establishment failed: {0}")]
    StreamEstablishment(String),
    /// Error from the relay subsystem.
    #[error("relay error: {0}")]
    Relay(#[from] RelayError),
    /// A put reached no node that stored the value: the closest-node query
    /// found no node to write to, or every write failed or was refused.
    #[error("no node stored the value: {0}")]
    NotStored(String),
}

// ── Server events (forwarded to listen() subscribers) ────────────────────────

#[derive(Debug)]
/// Events forwarded to server-side listeners.
#[non_exhaustive]
pub enum ServerEvent {
    /// A peer handshake request that may need local server handling.
    PeerHandshake {
        /// The decoded handshake message.
        msg: HandshakeMessage,
        /// Address of the peer that sent the request to us.
        ///
        /// For a direct (non-forwarded) handshake, this is the remote peer.
        /// For a relayed handshake, this is the forwarding DHT node (the
        /// previous hop), NOT the originating peer; use `peer_address` for
        /// the originating peer's address in that case.
        from: Ipv4Peer,
        /// Address of the originating peer for a forwarded handshake, or
        /// `None` for a direct handshake.
        ///
        /// Populated from the relay-layer's `peer_address` payload field.
        /// Mirrors Node Hyperswarm's "peerAddress" semantics in
        /// `lib/router.js`. Servers should prefer this over `from` when
        /// choosing a remote address to dial.
        peer_address: Option<Ipv4Peer>,
        /// Optional DHT target associated with the request.
        target: Option<NodeId>,
        /// Reply channel for the generated response. `None`, or dropping
        /// the sender, leaves the request unanswered: nothing is sent back,
        /// as Node's router does when its server has no reply.
        reply_tx: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// A peer holepunch request that may need local server handling.
    PeerHolepunch {
        /// The decoded holepunch message.
        msg: HolepunchMessage,
        /// Address of the peer that sent the request.
        from: Ipv4Peer,
        /// Address of the peer we should punch toward.
        peer_address: Ipv4Peer,
        /// Optional DHT target associated with the request.
        target: Option<NodeId>,
        /// Reply channel for the generated response. `None`, or dropping
        /// the sender, leaves the request unanswered, as for a handshake.
        reply_tx: oneshot::Sender<Option<Vec<u8>>>,
    },
}

// ── KeyPair ───────────────────────────────────────────────────────────────────

#[derive(Clone)]
/// An Ed25519 key pair (libsodium layout: seed‖public_key).
pub struct KeyPair {
    /// The 32-byte public key.
    pub public_key: [u8; 32],
    /// The 64-byte secret key in libsodium layout.
    pub secret_key: [u8; 64],
}

impl KeyPair {
    /// Generate a new random key pair.
    pub fn generate() -> Self {
        let seed: [u8; 32] = random();
        Self::from_seed(seed)
    }

    /// Derive a deterministic key pair from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let pk: [u8; 32] = signing_key.verifying_key().to_bytes();
        let mut sk = [0u8; 64];
        sk[..32].copy_from_slice(&seed);
        sk[32..].copy_from_slice(&pk);
        Self {
            public_key: pk,
            secret_key: sk,
        }
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key", &to_hex(self.public_key))
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    fn to_noise_keypair(&self) -> NoiseKeypair {
        NoiseKeypair {
            public_key: self.public_key,
            secret_key: self.secret_key,
        }
    }
}

// ── Result types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
/// Result from a LOOKUP query.
#[non_exhaustive]
pub struct LookupResult {
    /// Node that returned the lookup result.
    pub from: Ipv4Peer,
    /// Optional intermediate hop used to reach the node.
    pub to: Option<Ipv4Peer>,
    /// Peers advertised by the node.
    pub peers: Vec<HyperPeer>,
}

#[derive(Debug, Clone)]
/// Result from a LOOKUP query, with how many nodes answered it, as
/// [`HyperDhtHandle::lookup_with_replies`] returns.
#[non_exhaustive]
pub struct LookupReplies {
    /// The answers that held peers, as [`HyperDhtHandle::lookup`] returns.
    pub results: Vec<LookupResult>,
    /// How many of the closest nodes answered, with a node id that matches
    /// their address, including those that knew no peer; at most k (20).
    /// Zero if the query reached no node that can hold an announcement (a
    /// node without a valid id, such as an ephemeral one, can't), which
    /// `results` alone does not tell from a target no one announces.
    pub replies: usize,
}

#[derive(Debug, Clone)]
/// Result from an ANNOUNCE operation.
#[non_exhaustive]
pub struct AnnounceResult {
    /// Closest nodes contacted during the announce.
    pub closest_nodes: Vec<Ipv4Peer>,
    /// How many of `closest_nodes` confirmed they took the announce. Zero
    /// means no node confirmed it, though `closest_nodes` may not be empty.
    pub acknowledged: usize,
}

#[derive(Debug, Clone)]
/// Result from an immutable put operation.
#[non_exhaustive]
pub struct ImmutablePutResult {
    /// Content hash used as the target key.
    pub hash: [u8; 32],
    /// Closest nodes contacted during the write.
    pub closest_nodes: Vec<Ipv4Peer>,
    /// Number of nodes that acknowledged storing the value. At least 1: a
    /// put that no node stored returns an error.
    pub stored: u32,
}

#[derive(Debug, Clone)]
/// Result from a mutable put operation.
#[non_exhaustive]
pub struct MutablePutResult {
    /// Public key used as the mutable record key.
    pub public_key: [u8; 32],
    /// Closest nodes contacted during the write.
    pub closest_nodes: Vec<Ipv4Peer>,
    /// Record sequence number that was written.
    pub seq: u64,
    /// Signature over the stored value.
    pub signature: [u8; 64],
    /// Number of commit-phase requests that timed out.
    pub commit_timeouts: u32,
    /// Number of nodes that acknowledged storing the value. At least 1: a
    /// put that no node stored returns an error.
    pub stored: u32,
}

#[derive(Debug, Clone)]
/// Result from a mutable get operation.
#[non_exhaustive]
pub struct MutableGetResult {
    /// Retrieved value bytes.
    pub value: Vec<u8>,
    /// Sequence number attached to the value.
    pub seq: u64,
    /// Signature verifying the value.
    pub signature: [u8; 64],
    /// Node that returned the value.
    pub from: Ipv4Peer,
}

#[derive(Clone)]
/// Metadata needed to establish a peer connection.
#[non_exhaustive]
pub struct ConnectResult {
    /// Remote peer's public key.
    pub remote_public_key: [u8; 32],
    /// Address used to reach the server during handshake.
    pub server_address: Ipv4Peer,
    /// Address of the client-side peer endpoint.
    pub client_address: Ipv4Peer,
    /// Whether the connection was relayed through a third party.
    pub is_relayed: bool,
    /// Final Noise state and negotiated keys.
    pub noise: NoiseWrapResult,
    /// Local UDX stream id to use for the connection.
    pub local_stream_id: u32,
    /// Remote UDX metadata advertised by the peer.
    pub remote_udx: Option<UdxInfo>,
    /// Clone of the puncher's primary UDX socket when holepunching lands.
    ///
    /// When set by `run_holepunch_rounds`' `Connected` arm in a follow-up
    /// commit, this is the socket whose punched 4-tuple is established.
    /// Consumers should prefer it over the DHT server socket when present.
    pub udx_socket: Option<UdxSocket>,
}

impl fmt::Debug for ConnectResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectResult")
            .field("remote_public_key", &self.remote_public_key)
            .field("server_address", &self.server_address)
            .field("client_address", &self.client_address)
            .field("is_relayed", &self.is_relayed)
            .field("noise", &self.noise)
            .field("local_stream_id", &self.local_stream_id)
            .field("remote_udx", &self.remote_udx)
            .field("udx_socket", &self.udx_socket.as_ref().map(|_| "Some(UdxSocket)"))
            .finish()
    }
}

/// Established encrypted connection to a peer.
///
/// Wraps a [`SecretStream`] over a UDX transport, keeping the underlying
/// socket alive for the connection's lifetime.
#[non_exhaustive]
pub struct PeerConnection {
    /// Encrypted bidirectional stream to the peer.
    pub stream: SecretStream<UdxAsyncStream>,
    /// Remote peer's public key.
    pub remote_public_key: [u8; 32],
    /// Remote peer's network address (used by server-side relay to connect data streams).
    pub remote_addr: Option<std::net::SocketAddr>,
    /// The UDX socket underlying this connection. Public so relay flows
    /// in downstream crates can reuse the control channel's socket for
    /// data streams (matching Node.js behaviour).
    pub socket: UdxSocket,
    _relay_task: Option<JoinHandle<()>>,
}

impl PeerConnection {
    /// Create a new peer connection from its components.
    pub fn new(
        stream: SecretStream<UdxAsyncStream>,
        remote_public_key: [u8; 32],
        socket: UdxSocket,
        relay_task: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            stream,
            remote_public_key,
            remote_addr: None,
            socket,
            _relay_task: relay_task,
        }
    }

    /// Create a new peer connection with a known remote address.
    pub fn with_remote_addr(
        stream: SecretStream<UdxAsyncStream>,
        remote_public_key: [u8; 32],
        remote_addr: std::net::SocketAddr,
        socket: UdxSocket,
        relay_task: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            stream,
            remote_public_key,
            remote_addr: Some(remote_addr),
            socket,
            _relay_task: relay_task,
        }
    }
}

impl fmt::Debug for PeerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConnection")
            .field("remote_public_key", &&self.remote_public_key[..8])
            .field("remote_addr", &self.remote_addr)
            .field("relayed", &self._relay_task.is_some())
            .finish_non_exhaustive()
    }
}

/// Configuration used by the server-side handshake and holepunch handler.
#[non_exhaustive]
pub struct ServerConfig {
    /// Server identity key pair.
    pub key_pair: KeyPair,
    /// Firewall mode advertised to connecting peers.
    pub firewall: u64,
}

impl ServerConfig {
    /// Create a new server configuration.
    pub fn new(key_pair: KeyPair, firewall: u64) -> Self {
        Self { key_pair, firewall }
    }
}

// ── Bootstrap defaults ────────────────────────────────────────────────────────

/// The three public HyperDHT bootstrap nodes (from `hyperdht/lib/constants.js`).
///
/// Format: `suggestedIP@hostname:port`.  `parse_bootstrap_str`
/// extracts the IP before `@`, so these work without DNS resolution.
pub const DEFAULT_BOOTSTRAP: [&str; 3] = [
    "88.99.3.86@node1.hyperdht.org:49737",
    "142.93.90.113@node2.hyperdht.org:49737",
    "138.68.147.8@node3.hyperdht.org:49737",
];

// ── Config ────────────────────────────────────────────────────────────────────

/// The read buffer limit that the streams of the connections this crate
/// and `peeroxide` make are given by default, in bytes: 8 MiB.
///
/// It is the memory a stream holds for its reader. The window it leaves,
/// about 8.4 MB, is twice the 4 MiB a stream without a limit advertises,
/// so a reader that keeps up is not slowed down by it: over a round trip of
/// 100 ms, a stream carried about 79 MB a second with it, and 40 without a
/// limit. See [`ConnectOpts::read_buffer_limit`].
pub const DEFAULT_READ_BUFFER_LIMIT: u32 = 8 * 1024 * 1024;

/// The write buffer limit that the streams of the connections this crate
/// and `peeroxide` make are given by default, in bytes: 8 MiB.
///
/// It is the most a stream holds written and not yet acknowledged, which
/// without a limit is as much as the remote's window allows. See
/// [`ConnectOpts::write_buffer_limit`].
pub const DEFAULT_WRITE_BUFFER_LIMIT: u32 = 8 * 1024 * 1024;

/// What a connection's stream may hold, in each direction, and with it how
/// fast the connection can go.
///
/// A stream has no more on its way at one time than its write buffer limit
/// and its remote's read buffer limit allow, so a connection moves at most
/// about 0.94 × the lower of the two ÷ the round trip in each direction:
///
/// | Preset | Each limit | 100 ms round trip | 200 ms round trip |
/// |---|---|---|---|
/// | [`constrained`](Self::constrained) | 256 KiB | 2.5 MB/s | 1.2 MB/s |
/// | [`mobile`](Self::mobile) | 1 MiB | 9.9 MB/s | 4.9 MB/s |
/// | [`balanced`](Self::balanced) (default) | 8 MiB | 79 MB/s | 39.5 MB/s |
/// | [`throughput`](Self::throughput) | 32 MiB | 311 MB/s | 153 MB/s |
///
/// These rates were measured with the receiving end's read buffer limit at
/// that size, without jitter or loss. A
/// limit is a bound, not memory set aside: a stream whose reader keeps up,
/// and whose remote acknowledges what it sends, holds far less.
///
/// The limits cover the stream's buffers only. Above the stream, a
/// connection's [`SecretStream`] holds each message whole as it arrives, up
/// to 16 MiB.
///
/// Apply them with [`ConnectOpts::with_limits`], or to an established
/// stream with [`UdxStream::set_read_buffer_limit`](libudx::UdxStream::set_read_buffer_limit)
/// and [`UdxStream::set_write_buffer_limit`](libudx::UdxStream::set_write_buffer_limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamLimits {
    /// The most the stream holds for its reader, in bytes, or `None` for
    /// no limit. See [`ConnectOpts::read_buffer_limit`].
    pub read_buffer_limit: Option<u32>,
    /// The most the stream holds written and not yet acknowledged, in
    /// bytes, or `None` for no limit beyond the remote's window. See
    /// [`ConnectOpts::write_buffer_limit`].
    pub write_buffer_limit: Option<u32>,
}

impl StreamLimits {
    /// Limits of the given sizes, in bytes, `None` for no limit.
    pub const fn new(read_buffer_limit: Option<u32>, write_buffer_limit: Option<u32>) -> Self {
        Self { read_buffer_limit, write_buffer_limit }
    }

    /// 256 KiB each way, for embedded devices and wherever a hard ceiling
    /// on memory matters more than speed.
    pub const fn constrained() -> Self {
        Self::new(Some(256 * 1024), Some(256 * 1024))
    }

    /// 1 MiB each way, for phones and tablets.
    pub const fn mobile() -> Self {
        Self::new(Some(1024 * 1024), Some(1024 * 1024))
    }

    /// 8 MiB each way, [`DEFAULT_READ_BUFFER_LIMIT`] and
    /// [`DEFAULT_WRITE_BUFFER_LIMIT`]: the default.
    pub const fn balanced() -> Self {
        Self::new(Some(DEFAULT_READ_BUFFER_LIMIT), Some(DEFAULT_WRITE_BUFFER_LIMIT))
    }

    /// 32 MiB each way, for servers, seeders and relays that move a lot of
    /// data over long paths.
    pub const fn throughput() -> Self {
        Self::new(Some(32 * 1024 * 1024), Some(32 * 1024 * 1024))
    }

    /// No limits: a stream holds whatever its remote sends until its reader
    /// takes it, and as much written as its remote's window allows, as
    /// Node.js does.
    pub const fn unlimited() -> Self {
        Self::new(None, None)
    }

    /// Give `stream` these limits.
    pub(crate) fn apply(&self, stream: &libudx::UdxStream) {
        stream.set_read_buffer_limit(self.read_buffer_limit);
        stream.set_write_buffer_limit(self.write_buffer_limit);
    }
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self::balanced()
    }
}

/// Per-connect options for [`HyperDhtHandle::connect_with_options`].
///
/// Default: same-NAT LAN-shortcut enabled (matches Node hyperdht's
/// `opts.localConnection` default of `true`), and a read buffer limit of
/// [`DEFAULT_READ_BUFFER_LIMIT`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConnectOpts {
    /// Allow the same-NAT LAN-shortcut. When `false`, the receiver
    /// ignores any loopback/private addresses the server advertised in
    /// its `addresses4` and dials only the public address. Set this to
    /// `false` to force the real-network code path under test.
    pub local_connection: bool,
    /// The most memory the connection's stream holds for its reader, in
    /// bytes, or `None` for no limit. Default [`DEFAULT_READ_BUFFER_LIMIT`].
    ///
    /// With a limit, the stream tells the remote how much room it has left,
    /// and turns away what the remote sends beyond it, so a remote cannot
    /// make the stream's read buffer hold more than the limit however slowly
    /// its reader reads. Without one, it holds whatever the remote sends
    /// until the reader takes it, as Node.js does. See
    /// [`UdxStream::set_read_buffer_limit`](libudx::UdxStream::set_read_buffer_limit).
    ///
    /// The limit covers the stream's read buffer only, not all the memory a
    /// remote can make a connection use. Above the stream, the connection's
    /// [`SecretStream`] holds the message being received, whose length the
    /// remote chooses, up to 16 MiB. Its buffer starts at 64 KiB and doubles
    /// as bytes arrive, so the memory follows what has arrived, not the
    /// length the remote declared. Below it,
    /// packets that carry no data wait unbounded for the stream's own task.
    ///
    /// The window it leaves, the limit less what the stream holds and one
    /// packet, is also the most the remote has in flight at one time, so a
    /// connection moves at most about 0.94 × the limit ÷ the round trip:
    /// over 100 ms, 8 MiB allows about 79 MB a second. See [`StreamLimits`]
    /// for presets. And a
    /// remote on Node.js gives up on a stream whose reader stops reading for
    /// about thirteen seconds while it is full. A remote on this crate goes
    /// on asking for room.
    ///
    /// The limit can be changed on an established connection through
    /// `connection.stream.get_ref().set_read_buffer_limit(..)`.
    pub read_buffer_limit: Option<u32>,
    /// The most memory the connection's stream holds written and not yet
    /// acknowledged, in bytes, or `None` for no limit beyond the remote's
    /// window. Default [`DEFAULT_WRITE_BUFFER_LIMIT`].
    ///
    /// Without a limit, the remote decides how much the stream's writes
    /// hold: as much as the window it advertises. With one, the stream has
    /// no more than the limit on its way, and a writer waits while it is
    /// taken. It is also the most the stream sends in a round trip: over
    /// 100 ms, 8 MiB allows about 79 MB a second. See
    /// [`UdxStream::set_write_buffer_limit`](libudx::UdxStream::set_write_buffer_limit).
    ///
    /// The limit can be changed on an established connection through
    /// `connection.stream.get_ref().set_write_buffer_limit(..)`.
    pub write_buffer_limit: Option<u32>,
    /// The buffer limits of the control connection to a blind relay, when
    /// the connection goes through one, or `None`, the default, for the
    /// same limits as the connection's own stream. The control connection
    /// carries only the relay's handshake and pairing messages, so small
    /// limits cost nothing: `peeroxide`'s swarm gives it the floor of its
    /// memory budget.
    pub relay_control_limits: Option<StreamLimits>,
}

impl ConnectOpts {
    /// These options with both buffer limits taken from `limits`.
    pub fn with_limits(mut self, limits: StreamLimits) -> Self {
        self.read_buffer_limit = limits.read_buffer_limit;
        self.write_buffer_limit = limits.write_buffer_limit;
        self
    }

    /// The buffer limits these options give a stream.
    pub fn limits(&self) -> StreamLimits {
        StreamLimits::new(self.read_buffer_limit, self.write_buffer_limit)
    }
}

impl Default for ConnectOpts {
    fn default() -> Self {
        Self {
            local_connection: true,
            read_buffer_limit: Some(DEFAULT_READ_BUFFER_LIMIT),
            write_buffer_limit: Some(DEFAULT_WRITE_BUFFER_LIMIT),
            relay_control_limits: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
/// Configuration for a HyperDHT instance.
#[non_exhaustive]
pub struct HyperDhtConfig {
    /// DHT transport and bootstrap settings.
    pub dht: DhtConfig,
    /// Persistent storage settings for stored records.
    pub persistent: PersistentConfig,
}

impl HyperDhtConfig {
    /// Create a config pre-populated with the public HyperDHT bootstrap nodes.
    ///
    /// This is the typical starting point for connecting to the live network.
    /// `DhtConfig::default()` intentionally keeps `bootstrap` empty so that
    /// unit tests can run without network access.
    pub fn with_public_bootstrap() -> Self {
        Self {
            dht: DhtConfig {
                bootstrap: DEFAULT_BOOTSTRAP.iter().map(|s| (*s).to_string()).collect(),
                ..DhtConfig::default()
            },
            persistent: PersistentConfig::default(),
        }
    }
}

// ── AdminRequest ──────────────────────────────────────────────────────────────

enum AdminRequest {
    PersistentStats { reply: oneshot::Sender<PersistentStats> },
}

// ── HyperDhtHandle ────────────────────────────────────────────────────────────

#[derive(Clone)]
/// Main public HyperDHT API handle.
pub struct HyperDhtHandle {
    dht: DhtHandle,
    router: Arc<Mutex<Router>>,
    server_tx: mpsc::UnboundedSender<ServerEvent>,
    admin_tx: mpsc::UnboundedSender<AdminRequest>,
    current_relays: Arc<Mutex<Vec<RelayInfo>>>,
}

impl HyperDhtHandle {
    // ── WIRE STATS ────────────────────────────────────────────────────────────

    /// Snapshot of cumulative wire bytes (sent, received) since this DHT
    /// node started. Counts every UDP datagram exchanged at the IO layer
    /// — queries, requests, replies, retries, relays, and any user-issued
    /// puts/gets — regardless of which higher-level operation produced them.
    ///
    /// Useful for distinguishing "useful payload throughput" (what consumers
    /// see) from "raw network throughput" (what the OS sees). The ratio
    /// between them is the DHT's protocol amplification factor.
    pub fn wire_stats(&self) -> (u64, u64) {
        self.dht.wire_stats()
    }

    /// Borrow the shared wire-counter handle for long-lived sampling. The
    /// returned counters are `Arc<AtomicU64>` internally; cloning is cheap.
    pub fn wire_counters(&self) -> crate::io::WireCounters {
        self.dht.wire_counters()
    }

    // ── LOOKUP ────────────────────────────────────────────────────────────────

    /// Query the DHT for peers advertising the target.
    pub async fn lookup(&self, target: [u8; 32]) -> Result<Vec<LookupResult>, HyperDhtError> {
        Ok(self.lookup_with_replies(target).await?.results)
    }

    /// Query the DHT for peers advertising the target, as [`Self::lookup`],
    /// and tell how many nodes answered.
    pub async fn lookup_with_replies(
        &self,
        target: [u8; 32],
    ) -> Result<LookupReplies, HyperDhtError> {
        let query = self
            .dht
            .query(UserQueryParams {
                target,
                command: LOOKUP,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?;

        let replies = query.len();
        let mut results = Vec::new();
        for reply in query {
            if let Some(value) = &reply.value {
                if let Ok(raw) = decode_lookup_raw_reply_from_bytes(value) {
                    if !raw.peers.is_empty() {
                        results.push(LookupResult {
                            from: reply.from.clone(),
                            to: None,
                            peers: raw.peers,
                        });
                    }
                }
            }
        }
        Ok(LookupReplies {
            results,
            replies,
        })
    }

    // ── Commit phase ─────────────────────────────────────────────────────────

    /// Sends every write at once and returns each outcome in the order given.
    ///
    /// Node's dht-rpc `_flush` starts the commit for every closest reply
    /// before waiting on any, and ends when all have settled.
    async fn write_all(
        &self,
        writes: Vec<(Ipv4Peer, UserRequestParams)>,
    ) -> Vec<Result<crate::rpc::ResponseData, DhtError>> {
        let mut set = tokio::task::JoinSet::new();
        let count = writes.len();
        for (index, (to, params)) in writes.into_iter().enumerate() {
            let dht = self.dht.clone();
            set.spawn(async move { (index, dht.request(params, &to.host, to.port).await) });
        }
        let mut outcomes: Vec<Option<Result<crate::rpc::ResponseData, DhtError>>> =
            (0..count).map(|_| None).collect();
        while let Some(joined) = set.join_next().await {
            if let Ok((index, outcome)) = joined {
                outcomes[index] = Some(outcome);
            }
        }
        outcomes
            .into_iter()
            .map(|o| o.unwrap_or(Err(DhtError::ChannelClosed)))
            .collect()
    }

    /// One `command` write of `value` for each closest reply that carries a
    /// token.
    fn put_writes(
        replies: &[QueryReply],
        command: u64,
        target: [u8; 32],
        value: Vec<u8>,
    ) -> Vec<(Ipv4Peer, UserRequestParams)> {
        replies
            .iter()
            .filter_map(|reply| {
                let token = reply.token?;
                Some((
                    reply.from.clone(),
                    UserRequestParams {
                        token: Some(token),
                        command,
                        target: Some(target),
                        value: Some(value.clone()),
                        timeout_ms: None,
                        retries: None,
                    },
                ))
            })
            .collect()
    }

    /// Sends a put's writes at once and counts the nodes that stored it
    /// (replied without error) and the writes that failed in transit.
    ///
    /// Fails when no closest node replied to the query, as Node's
    /// `_endAfterCommit` does, and when no write was stored. Node fails only
    /// when every write fails in transit and counts a node's error reply as
    /// a success; a value every node refused is not stored (#78).
    async fn write_all_stored(
        &self,
        replies: &[QueryReply],
        writes: Vec<(Ipv4Peer, UserRequestParams)>,
    ) -> Result<(u32, u32), HyperDhtError> {
        if replies.is_empty() {
            return Err(HyperDhtError::NotStored(
                "too few nodes responded".to_string(),
            ));
        }
        let outcomes = self.write_all(writes).await;
        let mut stored = 0;
        let mut failed = 0;
        let mut last_error = "no closest node gave a token".to_string();
        for outcome in outcomes {
            match outcome {
                Ok(r) if r.error == 0 => stored += 1,
                Ok(r) => last_error = format!("a node refused it with error {}", r.error),
                Err(e) => {
                    failed += 1;
                    last_error = e.to_string();
                }
            }
        }
        if stored == 0 {
            return Err(HyperDhtError::NotStored(last_error));
        }
        Ok((stored, failed))
    }

    // ── ANNOUNCE ─────────────────────────────────────────────────────────────

    /// Announce this peer under the given target.
    pub async fn announce(
        &self,
        target: [u8; 32],
        key_pair: &KeyPair,
        relay_addresses: &[Ipv4Peer],
    ) -> Result<AnnounceResult, HyperDhtError> {
        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: LOOKUP,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?;

        let mut closest_nodes = Vec::new();
        let mut acknowledged = 0;
        let mut accepted_relays: Vec<RelayInfo> = Vec::new();

        // Every write is sent at once, as Node's `_flush` does, so a node
        // that does not answer holds up only its own write.
        let mut writes: Vec<(&QueryReply, UserRequestParams)> = Vec::new();
        for reply in &replies {
            closest_nodes.push(reply.from.clone());

            let token = match &reply.token {
                Some(t) => *t,
                None => continue,
            };
            let node_id = match &reply.from_id {
                Some(id) => *id,
                None => continue,
            };

            // Stored record uses caller-provided relays verbatim, matching
            // Node `_requestAnnounce`: `ann.peer.relayAddresses = relayAddresses || []`.
            // Closest-ack accumulation lives only in handle-state
            // (`current_relay_addresses` below) for *subsequent* announces
            // to consume — it is NEVER written into a stored peer record.
            // Do not "fix" this by re-adding per-record accumulation; the
            // TOPIC-close nodes don't hold FE for `hash(pk)`, so advertising
            // them as PEER_HANDSHAKE relays yields "empty reply".
            let record_relays: Vec<Ipv4Peer> = relay_addresses.iter().take(3).cloned().collect();

            let peer = HyperPeer {
                public_key: key_pair.public_key,
                relay_addresses: record_relays,
            };

            let peer_encoded = encode_hyper_peer_to_bytes(&peer)?;
            let signable =
                ann_signable(&target, &token, &node_id, &peer_encoded, &[], &NS_ANNOUNCE);
            let signature = sign_detached(&signable, &key_pair.secret_key);

            let ann = AnnounceMessage {
                peer: Some(peer),
                refresh: None,
                signature: Some(signature),
                bump: 0,
            };
            let ann_bytes = encode_announce_to_bytes(&ann)?;

            writes.push((
                reply,
                UserRequestParams {
                    token: Some(token),
                    command: ANNOUNCE,
                    target: Some(target),
                    value: Some(ann_bytes),
                    timeout_ms: None,
                    retries: None,
                },
            ));
        }

        let acks = self
            .write_all(writes.iter().map(|(r, p)| (r.from.clone(), p.clone())).collect())
            .await;

        // Acks are taken in the order of the query's replies. Node's
        // `Announcer` takes them in the order they arrive, which varies from
        // run to run; the reply order is what this code did before.
        for ((reply, _), ack) in writes.iter().zip(acks) {
            // A node that did not take the announce is no relay for it, as
            // Node's `Announcer._commit` returns on `res.error !== 0`.
            if !matches!(ack, Ok(ref r) if r.error == 0) {
                continue;
            }
            acknowledged += 1;

            // Accumulate this acker into handle-state relay list (Node
            // `Announcer._commit`: `if (relayAddresses.length < 3)
            // relayAddresses.push({ host: msg.from.host, port: msg.from.port })`
            // and `relays.push({ relayAddress: msg.from, peerAddress: msg.to })`).
            // We push only once per accepted reply and cap at 3. Dedup is
            // implicit — each `reply.from` is a distinct DHT node.
            if accepted_relays.len() < 3 {
                accepted_relays.push(RelayInfo {
                    relay_address: reply.from.clone(),
                    peer_address: reply.to.clone(),
                });
            }
        }

        // Only update handle-state `current_relay_addresses` when announcing
        // on `hash(public_key)` (self-announce). Topic-announces also produce
        // a `closest_nodes` set, but those are topic-close nodes (NOT FE-holders
        // for PEER_HANDSHAKE forwarding). Mixing them into `current_relay_addresses`
        // — when parallel announces race on the shared Mutex — would corrupt
        // the relay list the topic-announce reads on a subsequent refresh.
        // See peer_discovery::do_refresh for the parallel-join order.
        if target == hash(&key_pair.public_key) {
            if let Ok(mut guard) = self.current_relays.lock() {
                *guard = accepted_relays;
            }
        }

        Ok(AnnounceResult {
            closest_nodes,
            acknowledged,
        })
    }

    // ── FIND_PEER ─────────────────────────────────────────────────────────────

    /// Return the first peer record found for the target.
    pub async fn find_peer(
        &self,
        target: [u8; 32],
    ) -> Result<Option<HyperPeer>, HyperDhtError> {
        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: FIND_PEER,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?;

        for reply in replies {
            if let Some(value) = reply.value {
                if let Ok(peer) = decode_hyper_peer_from_bytes(&value) {
                    return Ok(Some(peer));
                }
            }
        }
        Ok(None)
    }

    /// Run a FIND_PEER query and return all raw replies.
    ///
    /// Unlike [`find_peer`](Self::find_peer), this returns every reply from
    /// the iterative query so callers can try connecting through each
    /// responding node's address.
    pub async fn query_find_peer(
        &self,
        target: [u8; 32],
    ) -> Result<Vec<QueryReply>, HyperDhtError> {
        Ok(self
            .dht
            .query(UserQueryParams {
                target,
                command: FIND_PEER,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?)
    }

    // ── UNANNOUNCE ────────────────────────────────────────────────────────────

    /// Remove a previously announced peer record.
    pub async fn unannounce(
        &self,
        target: [u8; 32],
        key_pair: &KeyPair,
    ) -> Result<(), HyperDhtError> {
        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: LOOKUP,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?;

        for reply in &replies {
            let token = match &reply.token {
                Some(t) => *t,
                None => continue,
            };
            let node_id = match &reply.from_id {
                Some(id) => *id,
                None => continue,
            };

            let peer = HyperPeer {
                public_key: key_pair.public_key,
                relay_addresses: vec![],
            };
            let peer_encoded = encode_hyper_peer_to_bytes(&peer)?;
            let signable = ann_signable(
                &target,
                &token,
                &node_id,
                &peer_encoded,
                &[],
                &NS_UNANNOUNCE,
            );
            let signature = sign_detached(&signable, &key_pair.secret_key);

            let ann = AnnounceMessage {
                peer: Some(peer),
                refresh: None,
                signature: Some(signature),
                bump: 0,
            };
            let ann_bytes = encode_announce_to_bytes(&ann)?;

            let _ = self
                .dht
                .request(
                    UserRequestParams {
                        token: Some(token),
                        command: UNANNOUNCE,
                        target: Some(target),
                        value: Some(ann_bytes),
                        timeout_ms: None,
                        retries: None,
                    },
                    &reply.from.host,
                    reply.from.port,
                )
                .await;
        }

        Ok(())
    }

    // ── IMMUTABLE_PUT ────────────────────────────────────────────────────────

    /// Store immutable content under its content hash.
    pub async fn immutable_put(
        &self,
        value: &[u8],
    ) -> Result<ImmutablePutResult, HyperDhtError> {
        let target = hash(value);

        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: IMMUTABLE_GET,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?;

        let closest_nodes: Vec<Ipv4Peer> = replies.iter().map(|r| r.from.clone()).collect();
        let writes = Self::put_writes(&replies, IMMUTABLE_PUT, target, value.to_vec());
        let stored = self.write_all_stored(&replies, writes).await?;

        Ok(ImmutablePutResult {
            hash: target,
            closest_nodes,
            stored: stored.0,
        })
    }

    // ── IMMUTABLE_GET ────────────────────────────────────────────────────────

    /// Fetch immutable content by content hash.
    pub async fn immutable_get(
        &self,
        target: [u8; 32],
    ) -> Result<Option<Vec<u8>>, HyperDhtError> {
        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: IMMUTABLE_GET,
                value: None,
                commit: false,
                concurrency: None,
            })
            .await?;

        for reply in replies {
            if let Some(value) = reply.value {
                if hash(&value) == target {
                    return Ok(Some(value));
                }
            }
        }
        Ok(None)
    }

    // ── MUTABLE_PUT ───────────────────────────────────────────────────────────

    /// Store a signed mutable record for the given key pair.
    pub async fn mutable_put(
        &self,
        key_pair: &KeyPair,
        value: &[u8],
        seq: u64,
    ) -> Result<MutablePutResult, HyperDhtError> {
        let target = hash(&key_pair.public_key);
        let signable = mutable_signable(&NS_MUTABLE_PUT, seq, value);
        let signature = sign_detached(&signable, &key_pair.secret_key);

        let put = MutablePutRequest {
            public_key: key_pair.public_key,
            seq,
            value: value.to_vec(),
            signature,
        };
        let put_bytes = encode_mutable_put_request_to_bytes(&put)?;

        let seq_bytes = encode_compact_uint(seq);

        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: MUTABLE_GET,
                value: Some(seq_bytes),
                commit: false,
                concurrency: None,
            })
            .await?;

        let closest_nodes: Vec<Ipv4Peer> = replies.iter().map(|r| r.from.clone()).collect();
        let writes = Self::put_writes(&replies, MUTABLE_PUT, target, put_bytes);
        let (stored, commit_timeouts) = self.write_all_stored(&replies, writes).await?;

        Ok(MutablePutResult {
            public_key: key_pair.public_key,
            closest_nodes,
            seq,
            signature,
            commit_timeouts,
            stored,
        })
    }

    // ── MUTABLE_GET ───────────────────────────────────────────────────────────

    /// Fetch and verify a mutable record for the given public key.
    pub async fn mutable_get(
        &self,
        public_key: &[u8; 32],
        seq: u64,
    ) -> Result<Option<MutableGetResult>, HyperDhtError> {
        let target = hash(public_key);
        let seq_bytes = encode_compact_uint(seq);

        let replies = self
            .dht
            .query(UserQueryParams {
                target,
                command: MUTABLE_GET,
                value: Some(seq_bytes),
                commit: false,
                concurrency: None,
            })
            .await?;

        for reply in replies {
            if let Some(value) = &reply.value {
                if let Ok(resp) = decode_mutable_get_response_from_bytes(value) {
                    if resp.seq >= seq {
                        let signable =
                            mutable_signable(&NS_MUTABLE_PUT, resp.seq, &resp.value);
                        if verify_detached(&resp.signature, &signable, public_key) {
                            return Ok(Some(MutableGetResult {
                                value: resp.value,
                                seq: resp.seq,
                                signature: resp.signature,
                                from: reply.from,
                            }));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Wait until the DHT is bootstrapped.
    pub async fn bootstrapped(&self) -> Result<(), HyperDhtError> {
        self.dht.bootstrapped().await.map_err(HyperDhtError::Dht)
    }

    /// Destroy the underlying DHT instance.
    pub async fn destroy(&self) -> Result<(), HyperDhtError> {
        self.dht.destroy().await.map_err(HyperDhtError::Dht)
    }

    /// Returns the number of nodes in the routing table.
    pub async fn table_size(&self) -> Result<usize, HyperDhtError> {
        self.dht.table_size().await.map_err(HyperDhtError::Dht)
    }

    /// Returns the local port the DHT server socket is bound to.
    pub async fn local_port(&self) -> Result<u16, HyperDhtError> {
        self.dht.local_port().await.map_err(HyperDhtError::Dht)
    }

    /// Returns the DHT server socket for multiplexing UDX streams.
    pub async fn server_socket(&self) -> Result<Option<UdxSocket>, HyperDhtError> {
        self.dht.server_socket().await.map_err(HyperDhtError::Dht)
    }

    /// Returns the actual listen socket (bound to the advertised server port).
    pub async fn listen_socket(&self) -> Result<Option<UdxSocket>, HyperDhtError> {
        self.dht.listen_socket().await.map_err(HyperDhtError::Dht)
    }

    /// Returns the externally-observed IPv4 address of this node, as inferred
    /// from the `to` field of inbound DHT responses (NAT consensus).
    ///
    /// Returns `None` until the NAT analysis has settled. Mirrors Node
    /// Hyperswarm's `dht.remoteAddress()`.
    pub async fn remote_address(&self) -> Result<Option<crate::messages::Ipv4Peer>, HyperDhtError> {
        self.dht.remote_address().await.map_err(HyperDhtError::Dht)
    }

    /// Build the IPv4 `addresses4` list to advertise in a noise handshake
    /// payload. Mirrors Node `hyperdht/lib/connect.js:420-437` and
    /// `hyperdht/lib/server.js:277-284`: the reflexive address from
    /// [`Self::remote_address`] (if any) is prepended, then the local
    /// IPv4 interface addresses from
    /// [`Holepuncher::local_addresses`](crate::holepuncher::Holepuncher::local_addresses)
    /// are appended. Order matters: the receiver iterates this list
    /// sequentially and LAN-special-cases on its side.
    pub async fn noise_addresses4(&self, port: u16) -> Vec<crate::messages::Ipv4Peer> {
        let mut out = Vec::new();
        if let Ok(Some(remote)) = self.remote_address().await {
            out.push(remote);
        }
        out.extend(crate::holepuncher::Holepuncher::local_addresses(port));
        out
    }

    /// Returns the current firewall classification (one of the
    /// `FIREWALL_OPEN` / `FIREWALL_UNKNOWN` / `FIREWALL_CONSISTENT` /
    /// `FIREWALL_RANDOM` constants from [`crate::hyperdht_messages`]).
    ///
    /// Mirrors Node Hyperswarm's `dht.firewalled`.
    pub async fn firewalled(&self) -> Result<u64, HyperDhtError> {
        self.dht.firewalled().await.map_err(HyperDhtError::Dht)
    }

    /// Returns the set of DHT-relay endpoints this node is currently
    /// announcing through (capped at 3, refreshed on each `announce()`).
    ///
    /// These are the addresses of DHT nodes that successfully accepted this
    /// node's last announce — meaning they hold a `ForwardEntry` and will
    /// relay `PEER_HANDSHAKE` on this node's behalf. Empty until the first
    /// `announce()` completes.
    ///
    /// Mirrors Node Hyperswarm's `Server.relayAddresses` / `Announcer.relayAddresses`.
    pub fn current_relay_addresses(&self) -> Vec<crate::messages::Ipv4Peer> {
        self.current_relays()
            .into_iter()
            .map(|relay| relay.relay_address)
            .collect()
    }

    /// The same relays as [`Self::current_relay_addresses`], each paired with
    /// our own address as that relay saw it when it accepted the announce.
    ///
    /// This is what a server advertises in the `holepunch.relays` of its
    /// handshake reply: a client sends its PEER_HOLEPUNCH to `relay_address`,
    /// and the relay forwards it to `peer_address`, so `peer_address` must be
    /// how that relay reaches *us*. Empty until the first `announce()` on
    /// `hash(public_key)` completes.
    ///
    /// Mirrors Node Hyperswarm's `Announcer.relays`
    /// (`{ relayAddress: msg.from, peerAddress: msg.to }`).
    pub fn current_relays(&self) -> Vec<RelayInfo> {
        self.current_relays
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Access the shared router state.
    pub fn router(&self) -> &Arc<Mutex<Router>> {
        &self.router
    }

    /// Access the underlying DHT handle.
    pub fn dht(&self) -> &DhtHandle {
        &self.dht
    }

    /// Returns persistent storage statistics collected from the request handler.
    pub async fn persistent_stats(&self) -> Result<PersistentStats, HyperDhtError> {
        let (tx, rx) = oneshot::channel();
        self.admin_tx
            .send(AdminRequest::PersistentStats { reply: tx })
            .map_err(|_| HyperDhtError::Destroyed)?;
        rx.await.map_err(|_| HyperDhtError::Destroyed)
    }

    /// Mark a target as having a local server available.
    pub fn register_server(&self, target: &[u8; 32]) {
        if let Ok(mut router) = self.router.lock() {
            router.set(
                target,
                ForwardEntry {
                    relay: None,
                    has_server: true,
                    inserted: std::time::Instant::now(),
                },
            );
        }
    }

    /// Remove the local-server marker for a target.
    pub fn unregister_server(&self, target: &[u8; 32]) {
        if let Ok(mut router) = self.router.lock() {
            router.delete(target);
        }
    }

    /// Access the server event sender.
    pub fn server_sender(&self) -> &mpsc::UnboundedSender<ServerEvent> {
        &self.server_tx
    }

    // ── CONNECT (client-side holepunch orchestration) ─────────────────────

    /// Connect to a remote peer using the DHT and relay fallback.
    pub async fn connect(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        runtime: &UdxRuntime,
    ) -> Result<PeerConnection, HyperDhtError> {
        self.connect_with_nodes(key_pair, remote_public_key, &[], runtime)
            .await
    }

    /// Connect to a remote peer, optionally using known relay addresses first.
    ///
    /// Connection strategy (matches Node.js `findAndConnect` in
    /// `hyperdht/lib/connect.js`): the dial writes one handshake and sends
    /// that same message through each relay it tries, up to two at once.
    /// 1. The provided `relay_addresses` (optimistic pre-connect) are tried
    ///    one at a time, beside the relays found below, up to three relays at
    ///    once in all.
    /// 2. FIND_PEER on hash(remote_pk), run from the start: each responder
    ///    that returned a stored peer record is an FE-holder, a known-good
    ///    PEER_HANDSHAKE forwarder. Each `reply.from` is tried, then each
    ///    `peer.relay_addresses` entry from the stored records.
    /// 3. Fallback to a FIND_NODE walk on hash(remote_pk), once nothing else
    ///    is left to try, for nodes the DHT routing table knows about but
    ///    that didn't store an FE.
    ///
    /// The first reply that reads ends the other relays' requests. If the
    /// connection then fails, the relays left, those still waiting for an
    /// answer then among them, are tried with a new handshake.
    pub async fn connect_with_nodes(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        relay_addresses: &[Ipv4Peer],
        runtime: &UdxRuntime,
    ) -> Result<PeerConnection, HyperDhtError> {
        self.connect_with_options(
            key_pair,
            remote_public_key,
            relay_addresses,
            runtime,
            ConnectOpts::default(),
        )
        .await
    }

    /// Connect through the given addresses only, one at a time, without
    /// looking the peer up.
    async fn connect_through_hints(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        hints: &[Ipv4Peer],
        runtime: &UdxRuntime,
        opts: &ConnectOpts,
    ) -> Result<PeerConnection, HyperDhtError> {
        let mut relays = DialRelays::new(hints);
        let mut lookup = DialLookup::none();
        self.dial(
            key_pair,
            remote_public_key,
            &mut relays,
            &mut lookup,
            runtime,
            opts,
        )
        .await
    }

    /// Like [`Self::connect_with_nodes`] but accepts a [`ConnectOpts`] options bag.
    ///
    /// Use this when you need to disable the same-NAT LAN-shortcut
    /// (e.g. to force the real-network code path under test).
    pub async fn connect_with_options(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        relay_addresses: &[Ipv4Peer],
        runtime: &UdxRuntime,
        opts: ConnectOpts,
    ) -> Result<PeerConnection, HyperDhtError> {
        let mut relays = DialRelays::new(relay_addresses);
        let mut lookup =
            DialLookup::find_peer(self, hash(&remote_public_key), !relay_addresses.is_empty());
        self.dial(
            key_pair,
            remote_public_key,
            &mut relays,
            &mut lookup,
            runtime,
            &opts,
        )
        .await
    }

    /// Connect directly to a peer at a known address, bypassing DHT routing.
    ///
    /// Sends a PEER_HANDSHAKE directly to `target_addr` for `remote_public_key`.
    /// Useful when the target's address is already known (e.g. from prior
    /// configuration or out-of-band exchange), avoiding the FIND_NODE phase
    /// that requires the target to be well-propagated in the DHT.
    pub async fn connect_to(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        target_addr: std::net::SocketAddr,
        runtime: &UdxRuntime,
    ) -> Result<PeerConnection, HyperDhtError> {
        let relay = Ipv4Peer {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
        };
        self.connect_through_hints(
            key_pair,
            remote_public_key,
            &[relay],
            runtime,
            &ConnectOpts::default(),
        )
        .await
    }

    /// Dial `remote_public_key` through `relays` and those `lookup` finds,
    /// one handshake at a time.
    async fn dial(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        relays: &mut DialRelays,
        lookup: &mut DialLookup,
        runtime: &UdxRuntime,
        opts: &ConnectOpts,
    ) -> Result<PeerConnection, HyperDhtError> {
        let target = hash(&remote_public_key);
        let mut last_err = HyperDhtError::NoRelayNodes;
        while !(relays.is_empty() && lookup.is_done()) {
            let handshake = Arc::new(
                self.new_dial_handshake(key_pair, &remote_public_key)
                    .await?,
            );
            let Some(reply) = self
                .send_dial_handshake(&handshake, target, relays, lookup, &mut last_err)
                .await?
            else {
                break;
            };
            // Node's `connect.js` ends the connect here when the connection
            // fails. This dial goes on to the relays left instead, with a new
            // handshake, since the server has answered this one.
            match self
                .finish_dial(
                    key_pair,
                    &target,
                    reply,
                    handshake.local_stream_id,
                    runtime,
                    opts,
                )
                .await
            {
                Ok(connection) => return Ok(connection),
                Err(e) => {
                    tracing::debug!(err = %e, "dial: the connection after the handshake failed");
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    /// The handshake a dial sends through each relay, until one answers it.
    async fn new_dial_handshake(
        &self,
        key_pair: &KeyPair,
        remote_public_key: &[u8; 32],
    ) -> Result<DialHandshake, HyperDhtError> {
        let mut noise = NoiseWrap::new_initiator(key_pair.to_noise_keypair(), *remote_public_key);

        let local_stream_id = next_stream_id();

        // Advertise our reflexive address (if known) + local IPv4
        // interface addresses. Mirrors Node `lib/connect.js:420-437`. The
        // receiver sequentially probes this list and applies its own
        // LAN-special-case filtering — see `hyperdht/lib/server.js:426`.
        let client_addresses4 = match self.dht.local_port().await {
            Ok(p) => self.noise_addresses4(p).await,
            Err(_) => vec![],
        };

        let local_payload = NoisePayload {
            version: 1,
            error: 0,
            firewall: FIREWALL_UNKNOWN,
            holepunch: None,
            addresses4: client_addresses4,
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

        let noise_bytes = noise.send(&local_payload)?;
        let value = Router::encode_client_handshake(noise_bytes, None, None)?;
        Ok(DialHandshake {
            noise,
            value,
            local_stream_id,
        })
    }

    /// Send `handshake` through the dial's relays, up to `relays.at_once` of
    /// them at once, while `lookup` finds more, until a reply reads. `None`
    /// once no relay is left to try. The requests of the relays still
    /// waiting when a reply reads are ended, and those relays put back.
    async fn send_dial_handshake(
        &self,
        handshake: &Arc<DialHandshake>,
        target: [u8; 32],
        relays: &mut DialRelays,
        lookup: &mut DialLookup,
        last_err: &mut HyperDhtError,
    ) -> Result<Option<DialHandshakeReply>, HyperDhtError> {
        // Dropping the set aborts the attempts still in it, which ends their
        // requests, as Node's connect destroys its session's once a relay's
        // answer is read.
        let mut attempts = tokio::task::JoinSet::new();
        // The relays sent the handshake and not yet heard from, in the order
        // they were sent it.
        let mut waiting: Vec<(tokio::task::Id, DialLane, Ipv4Peer)> = Vec::new();
        loop {
            let given_busy = waiting.iter().any(|(_, lane, _)| *lane == DialLane::Given);
            if !given_busy {
                if let Some(relay) = relays.given.pop_front() {
                    waiting.push(self.spawn_dial_attempt(
                        &mut attempts,
                        handshake,
                        target,
                        DialLane::Given,
                        relay,
                    ));
                }
            }
            let given_busy = waiting.iter().any(|(_, lane, _)| *lane == DialLane::Given);
            let room = relays.at_once - usize::from(given_busy);
            while waiting
                .iter()
                .filter(|(_, lane, _)| *lane == DialLane::Found)
                .count()
                < room
            {
                let Some(relay) = relays.found.pop_front() else {
                    break;
                };
                waiting.push(self.spawn_dial_attempt(
                    &mut attempts,
                    handshake,
                    target,
                    DialLane::Found,
                    relay,
                ));
            }

            if waiting.is_empty() && lookup.find_peer.is_none() && lookup.find_node.is_none() {
                if !lookup.find_node_due {
                    return Ok(None);
                }
                lookup.start_find_node(self, target);
            }

            tokio::select! {
                Some(joined) = attempts.join_next_with_id() => {
                    let (id, outcome) = match joined {
                        Ok((id, outcome)) => (id, outcome),
                        Err(e) => (
                            e.id(),
                            Err(HyperDhtError::HandshakeFailed(format!("handshake attempt ended: {e}"))),
                        ),
                    };
                    let Some(at) = waiting.iter().position(|(sent, _, _)| *sent == id) else {
                        continue;
                    };
                    let (_, lane, relay) = waiting.remove(at);
                    match outcome {
                        Ok(reply) => {
                            for (_, lane, relay) in waiting.into_iter().rev() {
                                relays.put_back(lane, relay);
                            }
                            return Ok(Some(reply));
                        }
                        Err(e) => {
                            tracing::debug!(
                                relay = %format!("{}:{}", relay.host, relay.port),
                                ?lane,
                                err = %e,
                                "dial: no handshake reply read through the relay"
                            );
                            *last_err = e;
                        }
                    }
                }
                replies = when_some(lookup.find_peer.as_mut()) => {
                    lookup.find_peer = None;
                    tracing::debug!(reply_count = replies.len(), "dial: FIND_PEER completed");
                    lookup.found_any |= !replies.is_empty();
                    for reply in replies.iter().filter(|reply| reply.value.is_some()) {
                        relays.add_found(&reply.from);
                    }
                    for value in replies.iter().filter_map(|reply| reply.value.as_ref()) {
                        if let Ok(peer) = decode_hyper_peer_from_bytes(value) {
                            for relay in &peer.relay_addresses {
                                relays.add_found(relay);
                            }
                        }
                    }
                }
                result = when_some(lookup.find_node.as_mut()) => {
                    lookup.find_node = None;
                    let node_replies = result.map_err(HyperDhtError::Dht)?;
                    tracing::debug!(reply_count = node_replies.len(), "dial: FIND_NODE completed");
                    if !lookup.found_any && node_replies.is_empty() {
                        return Err(HyperDhtError::PeerNotFound);
                    }
                    for reply in &node_replies {
                        relays.add_found(&reply.from);
                        for node in &reply.closer_nodes {
                            relays.add_found(node);
                        }
                    }
                }
            }
        }
    }

    /// Send `handshake` through `relay` in a task of `attempts`, and return
    /// what the dial waits on for it.
    fn spawn_dial_attempt(
        &self,
        attempts: &mut tokio::task::JoinSet<Result<DialHandshakeReply, HyperDhtError>>,
        handshake: &Arc<DialHandshake>,
        target: [u8; 32],
        lane: DialLane,
        relay: Ipv4Peer,
    ) -> (tokio::task::Id, DialLane, Ipv4Peer) {
        tracing::debug!(
            relay = %format!("{}:{}", relay.host, relay.port),
            ?lane,
            "dial: sending the handshake through a relay"
        );
        let dht = self.clone();
        let handshake = Arc::clone(handshake);
        let to = relay.clone();
        let id = attempts
            .spawn(async move { dht.send_handshake_through(&handshake, target, to).await })
            .id();
        (id, lane, relay)
    }

    /// Send `handshake` through `relay`, and read the reply.
    async fn send_handshake_through(
        &self,
        handshake: &DialHandshake,
        target: [u8; 32],
        relay: Ipv4Peer,
    ) -> Result<DialHandshakeReply, HyperDhtError> {
        // dht-rpc's defaults, 1 s a try and 3 resends of the same message, as
        // Node's `router.peerHandshake` sends it. A server that sheds a
        // handshake under load sends nothing back, so one long try would cost
        // the dial its whole wait; a resend is answered once the burst passes,
        // and servers answer a resend with the reply they gave the first.
        let resp = self
            .dht
            .request_ending_on_drop(
                UserRequestParams {
                    token: None,
                    command: PEER_HANDSHAKE,
                    target: Some(target),
                    value: Some(handshake.value.clone()),
                    timeout_ms: None,
                    retries: None,
                },
                &relay.host,
                relay.port,
            )
            .await?;

        if resp.error != 0 {
            return Err(HyperDhtError::HandshakeFailed(format!(
                "error code {}",
                resp.error
            )));
        }

        let reply_value = resp
            .value
            .ok_or_else(|| HyperDhtError::HandshakeFailed("empty reply".into()))?;

        let hs_result = {
            let router = self
                .router
                .lock()
                .map_err(|_| HyperDhtError::ChannelClosed)?;
            router.validate_handshake_reply(&reply_value, &relay, &resp.from)?
        };

        let (remote_payload, noise) = handshake.noise.recv_on_copy(&hs_result.noise)?;
        Ok(DialHandshakeReply {
            relay,
            hs_result,
            remote_payload,
            noise,
        })
    }

    /// Connect to the server whose reply to the dial's handshake came
    /// through `reply.relay`.
    async fn finish_dial(
        &self,
        key_pair: &KeyPair,
        target: &[u8; 32],
        reply: DialHandshakeReply,
        local_stream_id: u32,
        runtime: &UdxRuntime,
        opts: &ConnectOpts,
    ) -> Result<PeerConnection, HyperDhtError> {
        let DialHandshakeReply { relay, hs_result, remote_payload, noise } = reply;
        let relay = &relay;
        let nw_result = noise.finalize()?;

        if remote_payload.error != 0 {
            return Err(HyperDhtError::FirewallRejected);
        }

        // Check if the remote peer wants us to relay through a third node.
        if let Some(ref relay_through) = remote_payload.relay_through {
            let relay_addrs = remote_payload.relay_addresses.clone().unwrap_or_default();
            tracing::debug!(
                relay_pk = ?&relay_through.public_key[..8],
                relay_addr_hints = relay_addrs.len(),
                "remote requested relay_through"
            );
            return Box::pin(
                self.relay_connection(
                    key_pair,
                    relay_through,
                    &relay_addrs,
                    &nw_result,
                    false,
                    true,
                    runtime,
                    opts.limits(),
                    opts.relay_control_limits.unwrap_or_else(|| opts.limits()),
                ),
            )
            .await;
        }

        // Skip holepunching when the remote peer is directly reachable.
        // Node.js (connect.js) checks:
        //   payload.firewall === FIREWALL.OPEN  -- server says it's open
        //   (relayed && !remoteHolepunchable)   -- relayed but server has no HP relays
        //   same NAT (own remote addr matches server's reflexive)  -- LAN shortcut
        // In any of those cases, connect directly using the server address from the handshake.
        let remote_holepunchable = remote_payload
            .holepunch
            .as_ref()
            .is_some_and(|hp| !hp.relays.is_empty());

        // NAT-derived same-host check. `hs_result.client_address.host` is the
        // FE-holder's source IP (not our own public address), so comparing it
        // to `server_address.host` is always false on relayed handshakes and
        // cannot be the same-host signal. Use our own NAT-sampled public
        // address instead. Disabled when the caller opts out via
        // `local_connection=false`.
        let same_host = if !opts.local_connection {
            false
        } else {
            match self.dht.remote_address().await {
                Ok(Some(my_remote)) => my_remote.host == hs_result.server_address.host,
                _ => false,
            }
        };

        tracing::debug!(
            relayed = hs_result.relayed,
            firewall = remote_payload.firewall,
            remote_holepunchable,
            same_host,
            server_address = %format!("{}:{}", hs_result.server_address.host, hs_result.server_address.port),
            "handshake complete, deciding connection path"
        );

        if should_direct_connect(
            hs_result.relayed,
            remote_payload.firewall,
            remote_holepunchable,
            same_host,
        ) {
            // Pick the dial target. When same-host is true (both peers
            // share a NAT), prefer a private/loopback address from the
            // remote's advertised list, since the public IP often can't be
            // reached from inside the same NAT (no NAT hairpin). Otherwise
            // prefer a non-private public address, falling back to the
            // FE-holder's-tagged server address. Mirrors Node
            // `lib/connect.js::holepunch` LAN-shortcut.
            let connect_addr = if same_host {
                remote_payload
                    .addresses4
                    .iter()
                    .find(|a| is_addr_private(&a.host))
                    .cloned()
                    .or_else(|| {
                        remote_payload
                            .addresses4
                            .iter()
                            .find(|a| !is_addr_private(&a.host))
                            .cloned()
                    })
                    .unwrap_or_else(|| hs_result.server_address.clone())
            } else {
                remote_payload
                    .addresses4
                    .iter()
                    .find(|a| !is_addr_private(&a.host))
                    .cloned()
                    .unwrap_or_else(|| hs_result.server_address.clone())
            };
            tracing::debug!(
                same_host,
                connect_addr = %format!("{}:{}", connect_addr.host, connect_addr.port),
                server_address = %format!("{}:{}", hs_result.server_address.host, hs_result.server_address.port),
                advertised = ?remote_payload.addresses4.iter().map(|a| format!("{}:{}", a.host, a.port)).collect::<Vec<_>>(),
                "direct-connect dial target chosen"
            );

            let direct = ConnectResult {
                remote_public_key: nw_result.remote_public_key,
                server_address: connect_addr,
                client_address: hs_result.client_address,
                is_relayed: false,
            noise: nw_result,
            local_stream_id,
            remote_udx: remote_payload.udx.clone(),
            udx_socket: None,
        };
            let shared = self.server_socket().await?;
            return establish_stream_limited(&direct, runtime, shared, opts.limits()).await;
        }

        // Phase 2: Holepunch rounds via PEER_HOLEPUNCH relay
        let server_address = hs_result.server_address.clone();
        let hp_result = self
            .run_holepunch_rounds(
                &nw_result,
                &remote_payload,
                relay,
                target,
                &server_address,
                runtime,
                local_stream_id,
            )
            .await?;
        let shared = match hp_result.udx_socket.clone() {
            Some(s) => Some(s),
            None => self.server_socket().await?,
        };
        establish_stream_limited(&hp_result, runtime, shared, opts.limits()).await
    }

    /// The puncher for one of this node's own dials, drawing on the node's
    /// randomized-punch slot like its servers' punchers.
    async fn open_dial_puncher(
        &self,
        pool: &SocketPool,
        runtime: &UdxRuntime,
        remote_firewall: u64,
        event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    ) -> Result<Holepuncher, HyperDhtError> {
        let mut puncher = Holepuncher::new(pool, runtime, true, true, remote_firewall, event_tx)
            .await
            .map_err(|_| HyperDhtError::HolepunchFailed)?;
        puncher.limit_random_punches(&self.dht);
        Ok(puncher)
    }

    /// The final round's reply and the server's address as the relay gives
    /// it, when the reply lets the punch go ahead. A reply that is missing,
    /// does not decode or decrypt, carries an error, says the server is not
    /// punching or gives no address to punch at ends the dial, as in Node's
    /// `connect.js`: punching on what the earlier rounds said would probe,
    /// and hold the node's randomized-punch slot, for a punch the server
    /// never agreed to.
    fn read_final_round_reply(
        &self,
        sp: &SecurePayload,
        relay: &Ipv4Peer,
        response: &crate::rpc::ResponseData,
    ) -> Result<(HolepunchPayload, Ipv4Peer), HyperDhtError> {
        if response.error != 0 {
            return Err(HyperDhtError::HolepunchFailed);
        }
        let reply_value = response.value.as_deref().ok_or(HyperDhtError::HolepunchFailed)?;
        let hp_result = {
            let router = self.router.lock().map_err(|_| HyperDhtError::ChannelClosed)?;
            router.validate_holepunch_reply(reply_value, relay, &response.from, relay)?
        };
        let reply_hp = sp.decrypt(&hp_result.payload)?;
        check_final_round_reply(&reply_hp)?;
        Ok((reply_hp, hp_result.peer_address))
    }

    /// End a dial whose probe rounds or final reply show both sides behind
    /// random-class NATs. Neither side can tell where the other's NAT will
    /// map its next packet, so no punch can land; Node's `connect.js` gives
    /// up on such a pair too (`HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`), before any
    /// punch.
    #[allow(clippy::too_many_arguments)]
    async fn give_up_double_random(
        &self,
        puncher: &mut Holepuncher,
        sp: &SecurePayload,
        hp_id: u64,
        relay: &Ipv4Peer,
        target: &[u8; 32],
        round: u64,
    ) -> HyperDhtError {
        tracing::debug!(
            round,
            local_firewall = puncher.nat.firewall,
            remote_firewall = puncher.remote_firewall,
            "double randomized NATs, giving up the holepunch"
        );
        self.give_up_holepunch(puncher, sp, hp_id, relay, target, round).await
    }

    /// End a dial's holepunch before it punches: destroy its puncher, which
    /// frees any randomized-punch slot it reserved with no interval, and tell
    /// the server the holepunch is aborted.
    #[allow(clippy::too_many_arguments)]
    async fn give_up_holepunch(
        &self,
        puncher: &mut Holepuncher,
        sp: &SecurePayload,
        hp_id: u64,
        relay: &Ipv4Peer,
        target: &[u8; 32],
        round: u64,
    ) -> HyperDhtError {
        puncher.destroy();
        self.send_holepunch_abort(sp, hp_id, relay, target, round).await;
        HyperDhtError::HolepunchFailed
    }

    /// Tell the server that this dial has given up its holepunch, so that a
    /// server which honours the round, as Node's `server.js` does, closes its
    /// puncher at once instead of at the end of its window. The payload is
    /// the one Node's `connect.js` builds in `abort`; in hyperdht 6.30.0 that
    /// call is missing its first argument and throws before sending, so a
    /// Node client never actually sends it. The dial has already ended, so
    /// whether the round arrives changes nothing here.
    async fn send_holepunch_abort(
        &self,
        sp: &SecurePayload,
        hp_id: u64,
        relay: &Ipv4Peer,
        target: &[u8; 32],
        round: u64,
    ) {
        /// Nothing reads the answer, so this only bounds how long the ended
        /// dial waits for it, over one try.
        const ABORT_ROUND_TIMEOUT_MS: u64 = 500;

        let abort = HolepunchPayload {
            error: ERROR_ABORTED,
            firewall: FIREWALL_UNKNOWN,
            round,
            connected: false,
            punching: false,
            addresses: None,
            remote_address: None,
            token: None,
            remote_token: None,
        };
        let Ok(payload) = sp.encrypt(&abort) else {
            return;
        };
        let Ok(value) = Router::encode_client_holepunch(hp_id, payload, None) else {
            return;
        };
        let _ = self
            .dht
            .request(
                UserRequestParams {
                    token: None,
                    command: PEER_HOLEPUNCH,
                    target: Some(*target),
                    value: Some(value),
                    timeout_ms: Some(ABORT_ROUND_TIMEOUT_MS),
                    retries: Some(0),
                },
                &relay.host,
                relay.port,
            )
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_holepunch_rounds(
        &self,
        nw_result: &NoiseWrapResult,
        remote_payload: &NoisePayload,
        relay: &Ipv4Peer,
        target: &[u8; 32],
        _server_address: &Ipv4Peer,
        runtime: &UdxRuntime,
        local_stream_id: u32,
    ) -> Result<ConnectResult, HyperDhtError> {
        // Node-shaped multi-round client holepunch loop.
        //
        // The previous (legacy) implementation sent exactly two PEER_HOLEPUNCH
        // messages — a probe (`punching=false`) and an immediate punch
        // (`punching=true`) — then waited for the local Holepuncher to emit a
        // Connected event. That does not match Node's `lib/connect.js`
        // semantics and fails against passive Node servers (and against our
        // own swarm-side passive holepunch server).
        //
        // The flow below mirrors Node:
        //   1. Up to `HOLEPUNCH_MAX_PROBE_ROUNDS` probe rounds, each with
        //      `punching=false`. After every reply we feed the new info into
        //      the Holepuncher via `update_remote(...)`; the rounds end early
        //      once a reply is verified, the local NAT is settled and the
        //      server's firewall is known.
        //   2. A reply is only treated as "verified" when its `remote_token`
        //      echoes the token we sent on the same round — only the
        //      legitimate server could echo our random token through the
        //      encrypted FE-holder relay.
        //   3. Once we have at least one verified remote address, and both
        //      firewalls are known (step 7), we send a single final
        //      `punching=true` round, then race the local `puncher.punch()`
        //      against incoming `HolepunchEvent::Connected`/`Aborted` events,
        //      bounded by `HOLEPUNCH_TOTAL_DEADLINE`. The punch goes ahead
        //      only on a final reply that arrives, decodes, decrypts, carries
        //      `ERROR_NONE`, says the server is punching and gives an address
        //      to punch at; any other ends the dial and destroys the puncher
        //      (Node's `HOLEPUNCH_INVALID`, `REMOTE_ABORTED`,
        //      `REMOTE_NOT_HOLEPUNCHING`, `REMOTE_NOT_HOLEPUNCHABLE`).
        //   4. `reply.error` is decoded each round: `ERROR_NONE` continues,
        //      `ERROR_TRY_LATER` is retried in the next probe round,
        //      `ERROR_ABORTED` returns `HolepunchAborted`, anything else
        //      returns `HolepunchFailed`.
        //   5. A randomized punch needs the node's one slot, taken before the
        //      final round: when it is busy, or the server answers the final
        //      round with an error such as `ERROR_TRY_LATER`, the dial ends
        //      with `HolepunchFailed` and opens nothing.
        //   6. As soon as a probe reply, or the final reply, leaves both sides
        //      behind random-class NATs, the dial sends the server an
        //      `ERROR_ABORTED` round and ends with `HolepunchFailed`, as Node's
        //      `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`.
        //   7. When the probe rounds end with the server's firewall, or the
        //      dial's own NAT, still unknown, the dial sends the server an
        //      `ERROR_ABORTED` round and ends with `HolepunchFailed`, as Node's
        //      `HOLEPUNCH_PROBE_TIMEOUT`, before it takes the slot or sends
        //      its final round.

        /// Maximum wall-clock time spent in the full holepunch flow (probes +
        /// final punch + waiting for Connected).
        const HOLEPUNCH_TOTAL_DEADLINE: std::time::Duration =
            std::time::Duration::from_secs(30);
        /// Maximum number of `punching=false` probe rounds before we either
        /// transition to the final punch round or give up.
        const HOLEPUNCH_MAX_PROBE_ROUNDS: u32 = 3;

        let sp = SecurePayload::new(nw_result.holepunch_secret);
        let pool = SocketPool::new("0.0.0.0".into());
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();

        let hp_id = remote_payload
            .holepunch
            .as_ref()
            .map_or(0, |hp| hp.id);

        let mut puncher = self
            .open_dial_puncher(&pool, runtime, remote_payload.firewall, event_tx)
            .await?;

        // Seed the puncher's NAT classifier with reflexive samples from the
        // puncher socket's own UDP binding BEFORE punch() runs. Without this
        // the puncher.nat stays UNKNOWN (Phase 3's only sample source was
        // PEER_HOLEPUNCH replies, all from the same FE-holder, which Nat::add
        // dedupes after the first hit) and coerce_firewall would have to lie.
        // See Node lib/holepuncher.js:13-20 + lib/nat.js:25-79.
        let added = puncher
            .auto_sample(&self.dht)
            .await;
        tracing::debug!(
            added,
            firewall = puncher.nat.firewall,
            "initiator auto_sample"
        );

        // Holepunch payload `addresses` list: prefer the puncher's
        // autoSample-derived reflexive samples (`puncher.nat.addresses`)
        // and fall back to local LAN interface enumeration when those are
        // empty. Mirrors Node `hyperdht/lib/holepuncher.js:221-227` (the
        // receiver iterates `remoteAddresses` to drive `_consistentProbe`).
        let local_punch_addrs: Vec<Ipv4Peer> = match puncher.primary_socket() {
            Some(sr) => match sr.socket.local_addr().await {
                Ok(addr) => puncher.punch_addresses(addr.port()),
                Err(_) => Vec::new(),
            },
            None => Vec::new(),
        };

        let deadline = tokio::time::Instant::now() + HOLEPUNCH_TOTAL_DEADLINE;

        // State carried between probe rounds.
        let mut cached_reply_token: Option<[u8; 32]> = None;
        let mut verified_remote_addr: Option<Ipv4Peer> = None;
        let mut last_round: u64 = 0;

        for round in 0u64..=u64::from(HOLEPUNCH_MAX_PROBE_ROUNDS) {
            last_round = round;

            // Fresh outbound token per round; the reply must echo this back
            // in `remote_token` for us to consider the host verified.
            let our_outbound_token: [u8; 32] = rand::random();

            let probe_payload = HolepunchPayload {
                error: ERROR_NONE,
                firewall: puncher.nat.firewall,
                round,
                connected: false,
                punching: false,
                addresses: Some(local_punch_addrs.clone()),
                remote_address: None,
                token: Some(our_outbound_token),
                remote_token: cached_reply_token,
            };

            let encrypted_probe = sp.encrypt(&probe_payload)?;
            let hp_value = Router::encode_client_holepunch(hp_id, encrypted_probe, None)?;

            tracing::debug!(round, hp_id, "probe sent");

            let hp_resp = self
                .dht
                .request(
                    UserRequestParams {
                        token: None,
                        command: PEER_HOLEPUNCH,
                        target: Some(*target),
                        value: Some(hp_value),
                        timeout_ms: None,
                        retries: None,
                    },
                    &relay.host,
                    relay.port,
                )
                .await?;

            if hp_resp.error != 0 {
                puncher.destroy();
                return Err(HyperDhtError::HolepunchFailed);
            }

            let Some(reply_value) = &hp_resp.value else {
                puncher.destroy();
                return Err(HyperDhtError::HolepunchFailed);
            };

            let hp_result = {
                let router = self
                    .router
                    .lock()
                    .map_err(|_| HyperDhtError::ChannelClosed)?;
                router.validate_holepunch_reply(reply_value, relay, &hp_resp.from, relay)?
            };

            let reply_hp = sp.decrypt(&hp_result.payload)?;

            match reply_hp.error {
                ERROR_NONE => {}
                ERROR_TRY_LATER => {
                    tracing::debug!(round, "reply ERROR_TRY_LATER, continuing");
                    cached_reply_token = reply_hp.token;
                    continue;
                }
                ERROR_ABORTED => {
                    tracing::debug!(round, "server aborted the holepunch");
                    puncher.destroy();
                    return Err(HyperDhtError::HolepunchAborted);
                }
                other => {
                    tracing::warn!(round, error = other, "holepunch reply server error");
                    puncher.destroy();
                    return Err(HyperDhtError::HolepunchFailed);
                }
            }

            // As Node's `probeRound` (`nat.add(reply.to, reply.from)`), the
            // sample is this node's own address as the relay saw it. The
            // rounds leave the DHT socket, where Node sends them from the
            // puncher's, so the relay sees that socket's NAT mapping.
            if let Some(seen_at) = &hp_resp.to {
                puncher.nat.add(seen_at, &hp_resp.from);
            }

            // Token-echo verification: only consider the host verified if
            // the reply echoes back our outbound token in `remote_token`.
            let token_matches = reply_hp.remote_token == Some(our_outbound_token);
            let verified_host = if token_matches {
                Some(hp_result.peer_address.host.as_str())
            } else {
                None
            };

            tracing::debug!(
                round,
                punching = reply_hp.punching,
                firewall = reply_hp.firewall,
                addresses = reply_hp.addresses.as_ref().map_or(0, |a| a.len()),
                verified = token_matches,
                seen_at = ?hp_resp.to.as_ref().map(|a| format!("{}:{}", a.host, a.port)),
                "probe reply"
            );

            // As Node's `updateHolepunch`, a reply with no addresses still
            // gives the server's firewall, and leaves none to punch at.
            puncher.update_remote(
                reply_hp.punching,
                reply_hp.firewall,
                reply_hp.addresses.as_deref().unwrap_or_default(),
                verified_host,
            );

            if token_matches {
                verified_remote_addr = Some(hp_result.peer_address.clone());
            }
            cached_reply_token = reply_hp.token;

            // Match Node `connect.js:630-634`: 1s grace on UNKNOWN firewall.
            if reply_hp.firewall == FIREWALL_UNKNOWN { tokio::time::sleep(std::time::Duration::from_secs(1)).await; }

            // Node's `probeRound` checks this after each probe reply, with no
            // verified address needed: the pair cannot punch whatever else
            // the rounds say, and going on would take the node's
            // randomized-punch slot and wait out the deadline for nothing.
            if double_randomized(&puncher) {
                let round = round.saturating_add(1);
                return Err(self
                    .give_up_double_random(&mut puncher, &sp, hp_id, relay, target, round)
                    .await);
            }

            // With a verified address, a settled local NAT and a known server
            // firewall, more probe rounds cannot change the punch.
            if verified_remote_addr.is_some()
                && puncher.nat.is_settled()
                && reply_hp.firewall != FIREWALL_UNKNOWN
            {
                tracing::info!(
                    target: "peeroxide::_events::holepunch::nat_settled",
                    round,
                    "NAT settled + verified remote, transitioning to final punch round"
                );
                break;
            }
        }

        // Node's `probeRound` ends the dial here with
        // `HOLEPUNCH_PROBE_TIMEOUT` when either firewall is still unknown
        // once its `analyze` wait is over: `punch()` has no strategy for a
        // NAT whose mapping is not known, so the final round would only ask
        // the server to punch while this dial waits out its deadline. The
        // classification is read directly, not through
        // `Holepuncher::analyze`: `auto_sample` has run to its end before the
        // rounds, where Node's sampling runs beside them, and `analyze`'s
        // wait never ends when sampling stops short of `NAT_MIN_SAMPLES`
        // without a consistent result. Node's `analyze(true)` would first
        // reopen the socket and sample again; `Holepuncher::analyze` does
        // not, so this dial gives up where Node's might still recover.
        if firewall_unknown(&puncher) {
            tracing::debug!(
                round = last_round,
                local_firewall = puncher.nat.firewall,
                remote_firewall = puncher.remote_firewall,
                "firewall still unknown after probing, giving up the holepunch"
            );
            let round = last_round.saturating_add(1);
            return Err(self
                .give_up_holepunch(&mut puncher, &sp, hp_id, relay, target, round)
                .await);
        }

        let Some(verified_addr) = verified_remote_addr else {
            tracing::warn!(
                target: "peeroxide::_events::holepunch::failed_no_verified_addr",
                "no verified remote address after probe rounds"
            );
            puncher.destroy();
            return Err(HyperDhtError::HolepunchFailed);
        };

        // A randomized punch shares the node's one slot with its servers; a
        // dial that cannot have it gives up rather than open birthday
        // sockets or spray probes beside another punch.
        reserve_dial_punch(&mut puncher)?;

        // ── Final punch round (single round with punching=true) ─────────────
        let final_round = last_round.saturating_add(1);
        let final_outbound_token: [u8; 32] = rand::random();
        let punch_payload = HolepunchPayload {
            error: ERROR_NONE,
            firewall: puncher.nat.firewall,
            round: final_round,
            connected: false,
            punching: true,
            addresses: Some(local_punch_addrs.clone()),
            remote_address: Some(verified_addr.clone()),
            token: Some(final_outbound_token),
            remote_token: cached_reply_token,
        };

        let encrypted_punch = sp.encrypt(&punch_payload)?;
        let hp_punch_value = Router::encode_client_holepunch(hp_id, encrypted_punch, None)?;

        tracing::info!(
            target: "peeroxide::_events::holepunch::final_punch_sent",
            round = final_round,
            verified_addr = %format!("{}:{}", verified_addr.host, verified_addr.port),
            "final punch sent, waiting for Connected event"
        );

        let final_reply = match self
            .dht
            .request(
                UserRequestParams {
                    token: None,
                    command: PEER_HOLEPUNCH,
                    target: Some(*target),
                    value: Some(hp_punch_value),
                    timeout_ms: None,
                    retries: None,
                },
                &relay.host,
                relay.port,
            )
            .await
        {
            Ok(response) => self.read_final_round_reply(&sp, relay, &response),
            Err(e) => Err(e.into()),
        };
        let (reply_hp, reply_peer) = match final_reply {
            Ok(reply) => reply,
            Err(e) => {
                tracing::debug!(err = %e, "final holepunch reply unusable, giving up the holepunch");
                puncher.destroy();
                return Err(e);
            }
        };
        let verified_host = (reply_hp.remote_token == Some(final_outbound_token))
            .then_some(reply_peer.host.as_str());
        // The final reply replaces what the probe rounds said, as in Node's
        // `connect.js`: the punch's strategy, and whether it takes the node's
        // randomized-punch slot, follow the firewall the server gives now.
        puncher.update_remote(
            reply_hp.punching,
            reply_hp.firewall,
            reply_hp.addresses.as_deref().unwrap_or_default(),
            verified_host,
        );
        // A server whose final reply says random where its probe replies did
        // not leaves a pair no punch can join; the slot reserved above frees
        // with the puncher, with no interval, since no punch ran.
        if double_randomized(&puncher) {
            let round = final_round.saturating_add(1);
            return Err(self
                .give_up_double_random(&mut puncher, &sp, hp_id, relay, target, round)
                .await);
        }

        // Spawn the local punch loop and race it against Connected / Aborted
        // events and the global deadline. The pinned `punch_fut` mutably
        // borrows `puncher` for the duration of the inner scope; on timeout
        // we exit the scope so the borrow is released before we call
        // `puncher.destroy()`.

        // Clone the puncher's primary UDX socket BEFORE punch_fut takes &mut
        // puncher, so it is available inside the Connected arm below.
        //
        // Per D8 (Node connect.js): the initiator's rawStream attaches to the
        // SAME socket the puncher used — that is where the NAT mapping was
        // opened by the probe exchange. Using the DHT server socket would send
        // the UDX SYN through an unrelated NAT path and never reach the peer.
        //
        // The Arc-clone keeps the socket alive after the Holepuncher is
        // dropped on the early-return; SocketPool::acquire's route_messages
        // task continues running as long as one clone exists.
        let puncher_udx: Option<UdxSocket> = puncher
            .primary_socket()
            .map(|sr| sr.socket.clone());
        debug_assert!(
            puncher_udx.is_some(),
            "primary socket missing before punch loop — logic error"
        );

        let timed_out = {
            let punch_fut = puncher.punch(&pool, runtime);
            tokio::pin!(punch_fut);
            let mut punch_done = false;
            let deadline_sleep = tokio::time::sleep_until(deadline);
            tokio::pin!(deadline_sleep);

            loop {
                tokio::select! {
                    ev = event_rx.recv() => {
                        match ev {
                            Some(HolepunchEvent::Connected { addr }) => {
                                tracing::info!(
                                    target: "peeroxide::_events::holepunch::connected",
                                    from = %addr,
                                    "punch successful"
                                );
                                let connected_addr = Ipv4Peer {
                                    host: addr.ip().to_string(),
                                    port: addr.port(),
                                };
                                return Ok(ConnectResult {
                                    remote_public_key: nw_result.remote_public_key,
                                    server_address: connected_addr.clone(),
                                    client_address: connected_addr,
                                    is_relayed: true,
                                    noise: nw_result.clone(),
                                    local_stream_id,
                                    remote_udx: remote_payload.udx.clone(),
                                    udx_socket: puncher_udx,
                                });
                            }
                            Some(HolepunchEvent::Aborted) | None => {
                                tracing::info!(
                                    target: "peeroxide::_events::holepunch::aborted",
                                    "punch aborted"
                                );
                                return Err(HyperDhtError::HolepunchAborted);
                            }
                        }
                    }
                    _ = punch_fut.as_mut(), if !punch_done => {
                        punch_done = true;
                        tracing::debug!("local punch loop completed, awaiting Connected event");
                    }
                    _ = deadline_sleep.as_mut() => {
                        break true;
                    }
                }
            }
        };

        if timed_out {
            tracing::debug!("punch deadline elapsed");
            puncher.destroy();
            return Err(HyperDhtError::HolepunchFailed);
        }

        unreachable!("holepunch select loop exited without return or timeout");
    }

    /// Establish an encrypted connection to a peer via a relay node.
    ///
    /// The relay node forwards raw UDX packets between the two peers using
    /// the blind-relay protocol. The returned [`PeerConnection`] is encrypted
    /// end-to-end with the original peer's keys (the relay cannot read the data).
    ///
    /// `relay_addr_hints` are optional addresses where the relay may be reachable
    /// directly (e.g. from the server's NoisePayload `relay_addresses`). They are
    /// tried first before falling back to full DHT routing.
    #[allow(clippy::too_many_arguments)]
    async fn relay_connection(
        &self,
        key_pair: &KeyPair,
        relay_through: &RelayThroughInfo,
        relay_addr_hints: &[Ipv4Peer],
        noise_result: &NoiseWrapResult,
        relay_is_initiator: bool,
        noise_is_initiator: bool,
        runtime: &UdxRuntime,
        limits: StreamLimits,
        control_limits: StreamLimits,
    ) -> Result<PeerConnection, HyperDhtError> {
        // 1. HyperDHT connection to the relay node.
        // Try known addresses first (pre-connect), then fall back to DHT routing.
        // Node.js does `dht.connect(publicKey)` — we enhance with address hints.
        // The control connection gets the limits asked for it: by default,
        // the same as the data stream's.
        let control_opts = ConnectOpts::default().with_limits(control_limits);
        // Steps 1 to 3 have the relay's time between them, as Node's
        // `relayTimeout` runs from the connection to the relay to the pairing,
        // a relay that it reaches through another relay included. The control
        // connection is destroyed if the connection does not come of it, so
        // that the relay lets go of what it holds for it.
        let mut control = DestroyOnDrop::default();
        let (relay_socket, relay_addr, mux, relay_client, mux_task, data_stream_id, pair_response) =
            within(RELAY_PAIR_TIMEOUT, "relay connection and pairing", async {
                // The relay's addresses, if given, are tried first, alone. If
                // they have not connected in a while, or fail, the relay is
                // also looked up and dialled by its key, as Node dials it, so
                // that addresses gone stale cannot take all the time; the
                // first to connect is used.
                let by_key = || {
                    self.connect_with_options(key_pair, relay_through.public_key, &[], runtime, control_opts.clone())
                };
                let relay_conn = if relay_addr_hints.is_empty() {
                    by_key().await?
                } else {
                    let hinted = self.connect_through_hints(
                        key_pair,
                        relay_through.public_key,
                        relay_addr_hints,
                        runtime,
                        &control_opts,
                    );
                    let key_delay = tokio::time::sleep(RELAY_HINTS_SHARE);
                    tokio::pin!(hinted, key_delay);
                    let early = tokio::select! {
                        result = &mut hinted => Some(result),
                        () = &mut key_delay => None,
                    };
                    match early {
                        Some(Ok(conn)) => conn,
                        Some(Err(_)) => by_key().await?,
                        None => {
                            let keyed = by_key();
                            tokio::pin!(keyed);
                            let (mut hinted_live, mut keyed_live) = (true, true);
                            loop {
                                tokio::select! {
                                    result = &mut hinted, if hinted_live => match result {
                                        Ok(conn) => break conn,
                                        Err(e) if !keyed_live => return Err(e),
                                        Err(_) => hinted_live = false,
                                    },
                                    result = &mut keyed, if keyed_live => match result {
                                        Ok(conn) => break conn,
                                        Err(e) if !hinted_live => return Err(e),
                                        Err(_) => keyed_live = false,
                                    },
                                }
                            }
                        }
                    }
                };
                control.0 = Some(relay_conn.stream.get_ref().handle());

                let relay_addr = relay_conn.remote_addr.ok_or_else(|| {
                    HyperDhtError::StreamEstablishment("relay connection has no remote_addr".into())
                })?;

                // 2. Protomux over the control channel.
                let (mux, mux_run) = Mux::new(relay_conn.stream);
                let mux_task = tokio::spawn(mux_run);

                // 3. Open blind-relay client with our public key as channel id.
                // The relay server uses `id = socket.remotePublicKey` (our key).
                let mut relay_client =
                    BlindRelayClient::open(&mux, Some(key_pair.public_key.to_vec())).await?;
                relay_client.wait_opened().await?;

                let data_stream_id = next_stream_id();
                let pair_response = relay_client
                    .pair(relay_is_initiator, &relay_through.token, u64::from(data_stream_id))
                    .await?;
                Ok::<_, HyperDhtError>((
                    relay_conn.socket,
                    relay_addr,
                    mux,
                    relay_client,
                    mux_task,
                    data_stream_id,
                    pair_response,
                ))
            })
            .await?;

        let remote_id = u32::try_from(pair_response.remote_id).map_err(|_| {
            HyperDhtError::StreamEstablishment("relay remote_id out of u32 range".into())
        })?;

        // 4. Connect data UDX stream through the relay, reusing the control
        //    channel's socket so the relay sees traffic from the same source address.
        let data_stream = runtime.create_stream(data_stream_id).await?;
        limits.apply(&data_stream);
        data_stream
            .connect(&relay_socket, remote_id, relay_addr)
            .await?;

        // 5. Wrap with SecretStream::from_session using the original peer's
        //    Noise keys (end-to-end encryption through the relay).
        let async_stream = data_stream.into_async_stream();
        let ss = within(
            STREAM_SETUP_TIMEOUT,
            "stream setup",
            SecretStream::from_session(
                noise_is_initiator,
                async_stream,
                noise_result.tx,
                noise_result.rx,
                noise_result.handshake_hash,
                noise_result.remote_public_key,
            ),
        )
        .await?
        .with_keep_alive(Some(DEFAULT_KEEP_ALIVE));

        control.0 = None;
        drop((mux, relay_client));
        Ok(PeerConnection {
            stream: ss,
            remote_public_key: noise_result.remote_public_key,
            remote_addr: Some(relay_addr),
            socket: relay_socket,
            _relay_task: Some(mux_task),
        })
    }
}

/// Create a UDX stream, connect it to the remote peer, and wrap with
/// [`SecretStream::from_session`] using the Noise handshake keys.
///
/// Call after [`HyperDhtHandle::connect`] to upgrade a [`ConnectResult`]
/// into an encrypted bidirectional stream.
///
/// The stream is given the default [`StreamLimits`]: a read buffer limit of
/// [`DEFAULT_READ_BUFFER_LIMIT`] and a write buffer limit of
/// [`DEFAULT_WRITE_BUFFER_LIMIT`] (see [`ConnectOpts::read_buffer_limit`]
/// and [`ConnectOpts::write_buffer_limit`]), which
/// `connection.stream.get_ref().set_read_buffer_limit(..)` and
/// `set_write_buffer_limit(..)` change.
///
/// A fresh UDX socket bound to an ephemeral port is created for the stream.
/// To reuse an existing socket (Node.js-style single-socket multiplexing),
/// use [`establish_stream_with_socket`] instead.
///
/// It fails if the remote has not sent its half of the stream's setup within
/// 20 s of the stream connecting.
pub async fn establish_stream(
    result: &ConnectResult,
    runtime: &UdxRuntime,
) -> Result<PeerConnection, HyperDhtError> {
    establish_stream_with_socket(result, runtime, None).await
}

/// Call after [`HyperDhtHandle::connect`] to upgrade a [`ConnectResult`]
/// into an encrypted bidirectional stream, optionally reusing an existing socket.
///
/// When `shared_socket` is `Some`, the stream reuses that socket (matching
/// the Node.js single-socket multiplexing model). When `None`, a fresh socket
/// bound to an ephemeral port is created.
///
/// The stream is given the default [`StreamLimits`], as with
/// [`establish_stream`].
pub async fn establish_stream_with_socket(
    result: &ConnectResult,
    runtime: &UdxRuntime,
    shared_socket: Option<UdxSocket>,
) -> Result<PeerConnection, HyperDhtError> {
    establish_stream_limited(result, runtime, shared_socket, StreamLimits::default()).await
}

/// [`establish_stream_with_socket`], with the stream given `limits`.
async fn establish_stream_limited(
    result: &ConnectResult,
    runtime: &UdxRuntime,
    shared_socket: Option<UdxSocket>,
    limits: StreamLimits,
) -> Result<PeerConnection, HyperDhtError> {
    let remote_udx = result
        .remote_udx
        .as_ref()
        .ok_or_else(|| HyperDhtError::StreamEstablishment("no remote UDX info".into()))?;

    let remote_id = u32::try_from(remote_udx.id)
        .map_err(|_| HyperDhtError::StreamEstablishment("remote UDX id out of u32 range".into()))?;

    let addr: SocketAddr = SocketAddr::new(
        result
            .server_address
            .host
            .parse()
            .map_err(|e| HyperDhtError::StreamEstablishment(format!("invalid address: {e}")))?,
        result.server_address.port,
    );

    tracing::debug!(local_id = result.local_stream_id, remote_id, %addr, "establishing UDX stream");
    let socket = if let Some(s) = shared_socket {
        s
    } else {
        let s = runtime.create_socket().await?;
        s.bind("0.0.0.0:0".parse().expect("valid addr")).await?;
        s
    };
    let stream = runtime.create_stream(result.local_stream_id).await?;
    limits.apply(&stream);
    stream.connect(&socket, remote_id, addr).await?;

    let async_stream = stream.into_async_stream();
    // A setup that fails, times out or is given up on (a dial that lost a
    // race) destroys the stream, so that the remote lets go of it at once.
    let mut guard = DestroyOnDrop(Some(async_stream.handle()));
    let ss = within(
        STREAM_SETUP_TIMEOUT,
        "stream setup",
        SecretStream::from_session(
            result.noise.is_initiator,
            async_stream,
            result.noise.tx,
            result.noise.rx,
            result.noise.handshake_hash,
            result.noise.remote_public_key,
        ),
    )
    .await?
    .with_keep_alive(Some(DEFAULT_KEEP_ALIVE));
    guard.0 = None;
    tracing::debug!("SecretStream established");

    Ok(PeerConnection {
        remote_public_key: result.remote_public_key,
        stream: ss,
        remote_addr: Some(addr),
        socket,
        _relay_task: None,
    })
}

/// How many relays a dial sends its handshake through at once: Node's
/// `findAndConnect` runs `connectThroughNode` under a `Semaphore(2)`.
const DIAL_RELAYS_AT_ONCE: usize = 2;

/// How many a dial given pre-connect relays sends it through at once: Node's
/// `Semaphore(3)`, one place of which its pre-connect relays hold while they
/// are tried, one after another.
const DIAL_RELAYS_AT_ONCE_WITH_GIVEN: usize = 3;

/// The one handshake a dial sends through every relay it tries, until one
/// answers it, as Node's `connectThroughNode` writes `c.request` once for the
/// connect. A server keys a handshake on its Noise message, so copies of it
/// through several relays are one handshake there.
struct DialHandshake {
    /// The initiator, once it wrote the message. Each reply is read on a
    /// copy of it, so that a reply that does not read, such as one a relay
    /// made up, leaves it able to read the server's.
    noise: NoiseWrap,
    /// The PEER_HANDSHAKE value carrying the message.
    value: Vec<u8>,
    local_stream_id: u32,
}

/// A reply to a dial's handshake, read.
struct DialHandshakeReply {
    /// The relay the reply came through.
    relay: Ipv4Peer,
    hs_result: crate::router::HandshakeResult,
    remote_payload: NoisePayload,
    /// The copy of the handshake that read the reply.
    noise: NoiseWrap,
}

/// Where a relay came from, which decides how it takes its turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DialLane {
    /// Given to the dial: tried one at a time, as Node's
    /// `connectThroughNodes` tries its pre-connect relays.
    Given,
    /// Found by looking the peer up: tried as many at once as there is room.
    Found,
}

/// The relays a dial has yet to send a handshake through.
struct DialRelays {
    given: VecDeque<Ipv4Peer>,
    found: VecDeque<Ipv4Peer>,
    /// Every relay queued so far, so that none is queued twice.
    queued: HashSet<(String, u16)>,
    /// How many relays are sent the handshake at once.
    at_once: usize,
}

impl DialRelays {
    fn new(given: &[Ipv4Peer]) -> Self {
        let mut relays = DialRelays {
            given: VecDeque::new(),
            found: VecDeque::new(),
            queued: HashSet::new(),
            at_once: if given.is_empty() {
                DIAL_RELAYS_AT_ONCE
            } else {
                DIAL_RELAYS_AT_ONCE_WITH_GIVEN
            },
        };
        for relay in given {
            if relays.queued.insert((relay.host.clone(), relay.port)) {
                relays.given.push_back(relay.clone());
            }
        }
        relays
    }

    fn add_found(&mut self, relay: &Ipv4Peer) {
        if self.queued.insert((relay.host.clone(), relay.port)) {
            self.found.push_back(relay.clone());
        }
    }

    /// Put a relay the dial stopped waiting on back at the front of its lane.
    fn put_back(&mut self, lane: DialLane, relay: Ipv4Peer) {
        match lane {
            DialLane::Given => self.given.push_front(relay),
            DialLane::Found => self.found.push_front(relay),
        }
    }

    fn is_empty(&self) -> bool {
        self.given.is_empty() && self.found.is_empty()
    }
}

type DialLookupFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// The lookups that find a dial its relays.
struct DialLookup {
    /// FIND_PEER on the target, run from the start of the dial, beside the
    /// relays given to it, as in Node.
    find_peer: Option<DialLookupFuture<Vec<QueryReply>>>,
    /// The FIND_NODE walk on the target, once started.
    find_node: Option<DialLookupFuture<Result<Vec<QueryReply>, DhtError>>>,
    /// Whether the FIND_NODE walk is still to start: it starts once nothing
    /// else is left to try. Node's dial has no such fallback.
    find_node_due: bool,
    /// Whether the dial was given relays or a node answered its FIND_PEER:
    /// with neither, a FIND_NODE that finds no node either means the peer is
    /// not found.
    found_any: bool,
}

impl DialLookup {
    /// No lookup: the dial tries only the relays it was given.
    fn none() -> Self {
        DialLookup {
            find_peer: None,
            find_node: None,
            find_node_due: false,
            found_any: true,
        }
    }

    fn find_peer(dht: &HyperDhtHandle, target: [u8; 32], given: bool) -> Self {
        let dht = dht.clone();
        let find_peer = Box::pin(async move {
            dht.query_find_peer(target).await.unwrap_or_else(|e| {
                tracing::debug!(err = %e, "dial: FIND_PEER query failed");
                Vec::new()
            })
        });
        DialLookup {
            find_peer: Some(find_peer),
            find_node: None,
            find_node_due: true,
            found_any: given,
        }
    }

    fn start_find_node(&mut self, dht: &HyperDhtHandle, target: [u8; 32]) {
        let dht = dht.dht.clone();
        self.find_node_due = false;
        self.find_node = Some(Box::pin(async move {
            let table_size = dht.table_size().await.unwrap_or(0);
            tracing::debug!(table_size, "dial: routing table size before FIND_NODE");
            dht.find_node(target).await
        }));
    }

    fn is_done(&self) -> bool {
        self.find_peer.is_none() && self.find_node.is_none() && !self.find_node_due
    }
}

/// What `future` gives, or never anything when there is no future.
async fn when_some<F: std::future::Future + Unpin>(future: Option<&mut F>) -> F::Output {
    match future {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

/// The server declined to punch (`ERROR_TRY_LATER` when its node's
/// randomized-punch slot is taken), said it is not punching, or gave no
/// address to punch at, where Node's `punch()` has nothing to probe and its
/// dial ends (`REMOTE_NOT_HOLEPUNCHABLE`); punching alone would only open
/// sockets for nothing.
fn check_final_round_reply(reply: &HolepunchPayload) -> Result<(), HyperDhtError> {
    let has_addresses = reply.addresses.as_ref().is_some_and(|addrs| !addrs.is_empty());
    if reply.error == ERROR_NONE && reply.punching && has_addresses {
        Ok(())
    } else {
        Err(HyperDhtError::HolepunchFailed)
    }
}

/// Whether both the dial's own NAT and the server's are random-class, a pair
/// no holepunch can join.
fn double_randomized(puncher: &Holepuncher) -> bool {
    puncher.remote_firewall >= FIREWALL_RANDOM && puncher.nat.firewall >= FIREWALL_RANDOM
}

/// Whether the server's firewall, or the dial's own NAT, is still
/// unclassified, as Node's `probeRound` checks before it lets a dial punch.
fn firewall_unknown(puncher: &Holepuncher) -> bool {
    puncher.remote_firewall == FIREWALL_UNKNOWN || puncher.nat.firewall == FIREWALL_UNKNOWN
}

/// A dial that needs a randomized punch takes the node's one slot, shared
/// with its servers, before the final round; when it is busy the dial gives
/// up rather than open birthday sockets or spray probes beside another punch.
fn reserve_dial_punch(puncher: &mut Holepuncher) -> Result<(), HyperDhtError> {
    if puncher.reserve_random_punch() {
        return Ok(());
    }
    tracing::debug!("randomized punch slot busy, giving up the holepunch");
    puncher.destroy();
    Err(HyperDhtError::HolepunchFailed)
}

// ── Server-side event handler ─────────────────────────────────────────────────

/// Per-server state for pending handshake and holepunch exchanges.
///
/// As Node's server (`_holepunches` in `lib/server.js`), a handshake's reply
/// gives it an id, and its PEER_HOLEPUNCH rounds carry that id, so a round
/// is matched to its handshake without trying every secret held.
pub struct ServerSession {
    /// Each handshake held, with the time its window ends, oldest first.
    /// All share one window, so they also end in this order.
    handshakes: std::collections::VecDeque<(tokio::time::Instant, ServerPeerState)>,
    /// The id of the first handshake in `handshakes`; ids follow on by one.
    first_id: u64,
    window: std::time::Duration,
    capacity: usize,
    /// Punches still running for handshakes no longer held. They end with
    /// the session, so none outlives the server.
    running: Vec<PunchTask>,
    /// How many punchers are open, each counted by its [`OpenPuncher`].
    open_punchers: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// How many punchers the session has staged, numbering each in turn.
    stagings: u64,
    /// How many first rounds the session has held to stage a puncher for,
    /// numbering each in turn.
    queued: u64,
}

impl ServerSession {
    fn new(window: std::time::Duration, capacity: usize) -> Self {
        Self {
            handshakes: std::collections::VecDeque::new(),
            first_id: 0,
            window,
            capacity,
            running: Vec::new(),
            open_punchers: Default::default(),
            stagings: 0,
            queued: 0,
        }
    }

    /// The id the next handshake given to [`insert`](Self::insert) is held
    /// under. Dropping handshakes does not change it.
    fn next_id(&self) -> u64 {
        self.first_id + self.handshakes.len() as u64
    }

    /// Hold a handshake's state under [`next_id`](Self::next_id) for the
    /// window, dropping the oldest handshake when as many as the capacity are
    /// held.
    fn insert(&mut self, state: ServerPeerState) {
        self.retire();
        if self.handshakes.len() >= self.capacity {
            if let Some((_, oldest)) = self.handshakes.pop_front() {
                self.release(oldest);
            }
            self.first_id += 1;
        }
        let ends = tokio::time::Instant::now() + self.window;
        self.handshakes.push_back((ends, state));
    }

    /// Where in `handshakes` the handshake `id` names is held, with the time
    /// its window ends, while its window lasts.
    fn find(&self, id: u64) -> Option<(tokio::time::Instant, usize)> {
        let index = usize::try_from(id.checked_sub(self.first_id)?).ok()?;
        let (ends, _) = self.handshakes.get(index)?;
        (tokio::time::Instant::now() < *ends).then_some((*ends, index))
    }

    /// The Noise reply given to the held handshake whose client message
    /// hashes to `hello`, while its window lasts. At most one is held for a
    /// message: a copy is answered from it, and one past its window comes
    /// after it is dropped, since every handshake is held for one window and
    /// [`insert`](Self::insert) drops those ended first.
    fn reply_to(&self, hello: &[u8; 32]) -> Option<&[u8]> {
        let now = tokio::time::Instant::now();
        self.handshakes
            .iter()
            .find(|(ends, state)| now < *ends && state.hello == *hello)
            .map(|(_, state)| state.noise_reply.as_slice())
    }

    /// Drop every handshake whose window has ended.
    fn retire(&mut self) {
        let now = tokio::time::Instant::now();
        while self.handshakes.front().is_some_and(|(ends, _)| *ends <= now) {
            if let Some((_, state)) = self.handshakes.pop_front() {
                self.release(state);
            }
            self.first_id += 1;
        }
    }

    /// Let a handshake's state go. Its staged puncher, or the staging of
    /// one, closes with it, and the rounds held for it are answered with no
    /// reply; a punch it started runs on, as Node's server stops a
    /// handshake's timer once punching starts, until it ends or the session
    /// does.
    fn release(&mut self, state: ServerPeerState) {
        self.running.retain(|task| !task.is_finished());
        if let Some(task) = state.passive.and_then(|passive| passive.task) {
            if !task.is_finished() {
                self.running.push(task);
            }
        }
    }

    /// How many punchers are open: being staged, staged for a held
    /// handshake, or punching, whether or not their handshake is still held.
    /// An aborted punch counts until the runtime has dropped it.
    fn punchers_open(&self) -> usize {
        self.open_punchers.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many running punches count against `host`, whether or not their
    /// handshake is still held.
    fn punches_for(&self, host: &str) -> usize {
        self.handshakes
            .iter()
            .filter_map(|(_, state)| state.passive.as_ref()?.task.as_ref())
            .chain(&self.running)
            .filter(|task| task.runs_for(host))
            .count()
    }

    /// When the oldest handshake's window ends, if one is held.
    fn next_end(&self) -> Option<tokio::time::Instant> {
        self.handshakes.front().map(|(ends, _)| *ends)
    }

    /// Close the puncher staged longest ago that is not yet punching, if any
    /// is, giving up its socket and its place under the cap. Its handshake
    /// is answered no more. Every staged puncher belongs to a held
    /// handshake, since one closes when its handshake is let go.
    fn close_oldest_staged(&mut self) -> bool {
        let oldest = self
            .handshakes
            .iter_mut()
            .filter_map(|(_, state)| state.passive.as_mut())
            .filter(|passive| passive.puncher.is_some())
            .min_by_key(|passive| passive.staged);
        oldest.and_then(|passive| passive.puncher.take()).is_some()
    }

    /// How many rounds are held until their handshakes' punchers are staged.
    fn rounds_held(&self) -> usize {
        self.handshakes
            .iter()
            .filter_map(|(_, state)| state.staging.as_ref())
            .map(|staging| staging.rounds.len())
            .sum()
    }

    /// How many first rounds counting against `host` are held until their
    /// handshakes' punchers are staged.
    fn first_rounds_for(&self, host: &str) -> usize {
        self.handshakes
            .iter()
            .filter(|(_, state)| state.staging.is_some())
            .filter(|(_, state)| state.hosts.iter().any(|counted| counted == host))
            .count()
    }

    /// Where the handshake whose first round has waited longest for its
    /// staging to start is held, if one waits.
    fn next_to_stage(&self) -> Option<usize> {
        self.handshakes
            .iter()
            .enumerate()
            .filter_map(|(index, (_, state))| {
                let staging = state.staging.as_ref().filter(|staging| staging.task.is_none())?;
                Some((index, staging.queued))
            })
            .min_by_key(|&(_, queued)| queued)
            .map(|(index, _)| index)
    }

    /// Answer every held round with no reply, and end every staging.
    fn drop_stagings(&mut self) {
        for (_, state) in &mut self.handshakes {
            state.staging = None;
        }
    }
}

#[allow(dead_code)]
struct ServerPeerState {
    /// The hash of the client's Noise message.
    hello: [u8; 32],
    /// The Noise reply the handshake was given, which every copy of the
    /// client's message is given while the handshake is held.
    noise_reply: Vec<u8>,
    holepunch_secret: [u8; 32],
    remote_public_key: [u8; 32],
    client_address: Ipv4Peer,
    local_stream_id: u32,
    remote_udx: Option<UdxInfo>,
    /// The hosts the handshake's first round counts against while it is
    /// held, as [`MAX_FIRST_ROUNDS_PER_HOST`] describes: the one that sent
    /// the handshake, and the client host a relay named for it. A handshake
    /// no relay passed on, or one whose relay named no client, gives its
    /// sender for both.
    hosts: [String; 2],
    /// The handshake's one puncher, opened by its first PEER_HOLEPUNCH round.
    passive: Option<PassivePunch>,
    /// The first round and those after it, held from the first round until
    /// the puncher is staged. Only one of this and `passive` is ever set.
    staging: Option<Staging>,
}

/// A handshake's rounds held until its puncher is staged, the first round,
/// which stages it, first.
struct Staging {
    rounds: Vec<HeldRound>,
    /// The first round's place in the order first rounds are held in, which
    /// is the order their stagings start in.
    queued: u64,
    /// The staging, once it has started.
    task: Option<tokio::task::AbortHandle>,
}

impl Drop for Staging {
    /// Aborting the staging drops its half-staged puncher, with its socket
    /// and its place under the cap. The held rounds' answers go with no
    /// reply as they drop.
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// A decrypted PEER_HOLEPUNCH round for a held handshake.
struct HeldRound {
    payload: HolepunchPayload,
    /// The node the round came from.
    from: Ipv4Peer,
    /// The client the round names.
    peer_address: Ipv4Peer,
    mode: u64,
    answer: Answer,
}

/// Where a request's answer goes.
struct Answer(Option<oneshot::Sender<Option<Vec<u8>>>>);

impl Answer {
    fn send(mut self, reply: Option<Vec<u8>>) {
        if let Some(reply_tx) = self.0.take() {
            let _ = reply_tx.send(reply);
        }
    }
}

impl Drop for Answer {
    /// A request dropped unanswered is answered `None`, as one past a bound
    /// is, whatever the request's handler makes of a dropped channel.
    fn drop(&mut self) {
        if let Some(reply_tx) = self.0.take() {
            let _ = reply_tx.send(None);
        }
    }
}

/// A handshake's puncher. Every PEER_HOLEPUNCH round of the handshake uses
/// this one, as Node's server keeps one per handshake, so repeating rounds
/// opens no more sockets.
struct PassivePunch {
    /// The staged puncher; `None` once a punching round has taken it, once
    /// it was closed to make room under the cap, or when the handshake's
    /// first round was refused before one was staged.
    puncher: Option<StagedPuncher>,
    /// The puncher's place in the order the session staged its punchers,
    /// read only while it is staged.
    staged: u64,
    /// The addresses every reply for the handshake advertises.
    local_addrs: Vec<Ipv4Peer>,
    /// The task running the taken puncher.
    task: Option<PunchTask>,
}

impl PassivePunch {
    /// Whether the puncher is still open: staged, or its task still running.
    fn is_open(&self) -> bool {
        self.puncher.is_some() || self.task.as_ref().is_some_and(|task| !task.is_finished())
    }
}

/// A puncher with its place in [`ServerSession::punchers_open`]. The place
/// moves with the puncher, so it is held for exactly as long as whatever
/// owns the puncher: a staging in progress, a held handshake, or a punch
/// task, whose future the runtime drops some time after an abort.
struct StagedPuncher {
    puncher: Holepuncher,
    _open: OpenPuncher,
}

/// One place in a session's count of open punchers, given up when dropped.
struct OpenPuncher(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl OpenPuncher {
    fn new(count: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for OpenPuncher {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The task running a handshake's taken puncher. Dropping it aborts the
/// task, which drops the puncher and with it its sockets and any hold on the
/// node's randomized-punch slot.
struct PunchTask {
    task: JoinHandle<()>,
    /// The hosts the punch counts against, as [`MAX_PUNCHES_PER_HOST`]
    /// describes: the one that sent its round, and the client host the round
    /// named.
    hosts: [String; 2],
}

impl PunchTask {
    fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Whether the punch is still running and counts against `host`.
    fn runs_for(&self, host: &str) -> bool {
        !self.is_finished() && self.hosts.iter().any(|counted| counted == host)
    }
}

impl Drop for PunchTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Run the server-side request loop for peer handshakes and holepunches.
///
/// A request that came through a relay is answered in `MODE_FROM_SERVER`,
/// the mode in which the relay passes the answer on to the client, and a
/// direct one in `MODE_REPLY`.
///
/// A handshake's state is held for 10 s from the handshake, and at most 1024
/// handshakes are held at once, the oldest dropped first. A copy of a held
/// handshake's client Noise message, as a client sends when it resends a
/// handshake that went unanswered or sends one through two relays, gets the
/// reply the first got, in the mode for the way it came, and holds nothing
/// more; once the handshake is dropped, a copy is a new handshake. A
/// PEER_HOLEPUNCH round names its handshake by the id the handshake's reply
/// gave it; a round for a handshake no longer held gets no reply, nor does
/// one whose puncher is still being staged when its handshake's window ends.
///
/// A handshake's first round opens its one puncher, which every later round
/// uses, and at most 32 punchers are open at once. Punchers are staged beside
/// the loop that answers requests, at most 4 at once, so handshakes, and the
/// rounds of handshakes that have their puncher, are answered while punchers
/// are being staged. A first round past the 4 waits for a staging to end,
/// and a round that comes for a handshake whose puncher is being staged waits
/// with it; each is answered once the puncher is staged. At most 4 rounds
/// wait for any one handshake, its first round included, and at most 4 first
/// rounds for any one host, each counting against both the host that sent
/// its handshake and the client host a relay named for that handshake. At
/// most 1024 rounds wait in all, and a round past any of these is answered at
/// once with no reply; a first round refused so can be sent again. When all 32
/// punchers are open, a first round, as its staging starts, closes the
/// puncher staged longest ago that is not yet punching, whose handshake is
/// answered no more, and gets no reply only while every open puncher is
/// punching. A handshake, or a round for a handshake that has no puncher yet,
/// read while 1024 or more requests wait behind it, is answered with no reply,
/// and so is every request read while 4096 or more wait behind it. A round
/// asking the server
/// to punch that would be a randomized punch while another holds the node's
/// slot, or within 20 s of the last one, is answered `ERROR_TRY_LATER` and
/// ends its handshake, as Node `hyperdht` 6.37 answers it when it offers no
/// relay. At most 4 punches run at once for any one host, each counting
/// against both the host that sent the round that started it and the client
/// host that round names; a round asking to punch past that is answered
/// `ERROR_TRY_LATER` and ends its handshake in the same way, even while every
/// open puncher is punching, and as a handshake's first round it opens no
/// puncher and closes none. Once a punch
/// has ended, or could not start, its handshake is no longer answered. A
/// punch runs on past its handshake's window and ends when the server stops.
pub async fn run_server(
    event_rx: mpsc::UnboundedReceiver<ServerEvent>,
    config: ServerConfig,
    runtime: UdxRuntime,
    dht: DhtHandle,
) {
    let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
    serve(event_rx, config, runtime, dht, &mut session).await;
}

async fn serve(
    mut event_rx: mpsc::UnboundedReceiver<ServerEvent>,
    config: ServerConfig,
    runtime: UdxRuntime,
    dht: DhtHandle,
    session: &mut ServerSession,
) {
    let mut stagings = tokio::task::JoinSet::new();
    loop {
        let next_end = session.next_end();
        tokio::select! {
            // A handshake's state is dropped when its window ends, not only
            // when the next event comes, so its secret does not outlive the
            // window. A staging that has ended comes before requests, which
            // can come without pause and would otherwise hold it up for good.
            // Stagings end only as fast as they start, at most MAX_STAGINGS
            // at once, each after sampling its NAT.
            biased;
            () = tokio::time::sleep_until(next_end.unwrap_or_else(tokio::time::Instant::now)),
                if next_end.is_some() =>
            {
                session.retire();
            }
            // Stagings start only here and as a first round is held: a first
            // round waits only while a staging runs, so only one's end, or a
            // new first round, gives start_stagings work, which scans every
            // handshake held.
            Some(ended) = stagings.join_next() => {
                // A staging is aborted only as its handshake is let go, and
                // the rounds held for one that panicked get no reply when its
                // window ends.
                if let Ok((id, staged)) = ended {
                    finish_staging(&config, session, id, staged);
                }
                start_stagings(session, &mut stagings, &runtime, &dht);
            }
            event = event_rx.recv() => {
                let Some(event) = event else { break };
                let behind = event_rx.len();
                if receive(&config, session, event, behind) {
                    start_stagings(session, &mut stagings, &runtime, &dht);
                }
            }
        }
    }
    // No staging outlives the server, nor keeps its place under the cap once
    // the session is handed back.
    session.drop_stagings();
    stagings.shutdown().await;
}

/// A staging's handshake id, and the puncher staged with the addresses it
/// gives, or `None` if staging failed or outlasted the handshake's window.
type Staged = (u64, Option<(StagedPuncher, Vec<Ipv4Peer>)>);

/// Answer a request read with `behind` others waiting behind it now, or hold
/// it until its handshake's puncher is staged. Whether it is a first round
/// held for a staging to start.
fn receive(
    config: &ServerConfig,
    session: &mut ServerSession,
    event: ServerEvent,
    behind: usize,
) -> bool {
    let overloaded = behind >= MAX_WAITING_REQUESTS;
    match event {
        ServerEvent::PeerHandshake {
            msg,
            from,
            peer_address: _,
            target,
            reply_tx,
        } => {
            let reply = if overloaded {
                None
            } else {
                handle_server_handshake(config, session, msg, &from, target.as_ref())
            };
            let _ = reply_tx.send(reply);
            false
        }
        ServerEvent::PeerHolepunch {
            msg,
            from,
            peer_address,
            target: _,
            reply_tx,
        } => {
            if behind >= MAX_UNREAD_REQUESTS {
                let _ = reply_tx.send(None);
                return false;
            }
            let answer = Answer(Some(reply_tx));
            receive_round(config, session, msg, from, peer_address, answer, overloaded)
        }
    }
}

/// Answer a PEER_HOLEPUNCH round for a held handshake now, or hold it until
/// the handshake's puncher is staged. The round came from `from` and names
/// `peer_address` as its client. Dropped unanswered, it gets no reply.
/// Whether it is a first round held for a staging to start.
fn receive_round(
    config: &ServerConfig,
    session: &mut ServerSession,
    msg: HolepunchMessage,
    from: Ipv4Peer,
    peer_address: Ipv4Peer,
    answer: Answer,
    overloaded: bool,
) -> bool {
    session.retire();
    let Some((_, index)) = session.find(msg.id) else { return false };
    let Some((_, state)) = session.handshakes.get(index) else { return false };
    let has_puncher = state.passive.is_some();
    // A round for a handshake whose puncher has closed, or one past the
    // rounds its handshake may have held, gets no reply however it decrypts,
    // so it costs no decrypt.
    let closed = state.passive.as_ref().is_some_and(|passive| !passive.is_open());
    let held_for_it = state.staging.as_ref().map_or(0, |staging| staging.rounds.len());
    if closed || held_for_it >= MAX_ROUNDS_HELD_PER_HANDSHAKE || overloaded && !has_puncher {
        return false;
    }
    let Ok(payload) = SecurePayload::new(state.holepunch_secret).decrypt(&msg.payload) else {
        return false;
    };
    let round = HeldRound { payload, from, peer_address, mode: msg.mode, answer };
    if has_puncher {
        let reply = answer_round(config, session, index, &round);
        round.answer.send(reply);
        return false;
    }

    let held = session.rounds_held();
    let past_share = round.payload.punching
        && [&round.from.host, &round.peer_address.host]
            .iter()
            .any(|host| session.punches_for(host) >= MAX_PUNCHES_PER_HOST);
    let hosts_full = held_for_it == 0
        && session.handshakes.get(index).is_some_and(|(_, state)| {
            let full = |host: &String| session.first_rounds_for(host) >= MAX_FIRST_ROUNDS_PER_HOST;
            state.hosts.iter().any(full)
        });
    let Some((_, state)) = session.handshakes.get_mut(index) else { return false };
    if let Some(staging) = state.staging.as_mut() {
        if held < MAX_WAITING_REQUESTS {
            staging.rounds.push(round);
        }
        false
    } else if past_share {
        // Refused before it stages, the round opens no socket and closes no
        // other handshake's puncher to make room, and is answered even while
        // every place is punching. With no puncher, the handshake gets no
        // more answers, as after a refusal in `answer_round`.
        state.passive =
            Some(PassivePunch { puncher: None, staged: 0, local_addrs: Vec::new(), task: None });
        let sp = SecurePayload::new(state.holepunch_secret);
        let reply = encode_passive_reply(
            config.firewall,
            &sp,
            &round.peer_address,
            &round.payload,
            Vec::new(),
            ERROR_TRY_LATER,
            false,
            server_reply_mode(round.mode),
            msg.id,
        );
        round.answer.send(reply.ok());
        false
    } else if held < MAX_WAITING_REQUESTS && !hosts_full {
        state.staging = Some(Staging { rounds: vec![round], queued: session.queued, task: None });
        session.queued += 1;
        true
    } else {
        false
    }
}

/// Start the stagings of the first rounds that have waited longest, while
/// fewer than [`MAX_STAGINGS`] run and there is room under the cap.
fn start_stagings(
    session: &mut ServerSession,
    stagings: &mut tokio::task::JoinSet<Staged>,
    runtime: &UdxRuntime,
    dht: &DhtHandle,
) {
    while stagings.len() < MAX_STAGINGS {
        let Some(index) = session.next_to_stage() else { return };
        // Authenticated by its decrypt, the round may close another
        // handshake's puncher. Room is made before staging, so no more than
        // the cap are ever open, this staging included.
        if session.punchers_open() >= MAX_PASSIVE_PUNCHERS && !session.close_oldest_staged() {
            if !stagings.is_empty() {
                // A staging that ends leaves a puncher to close, or its place.
                return;
            }
            // Every open puncher is punching: the round opens nothing and
            // gets no reply.
            if let Some((_, state)) = session.handshakes.get_mut(index) {
                state.staging = None;
            }
            continue;
        }
        let open = OpenPuncher::new(&session.open_punchers);
        let id = session.first_id + index as u64;
        let Some((ends, state)) = session.handshakes.get_mut(index) else { return };
        let Some(staging) = state.staging.as_mut() else { return };
        let Some(first) = staging.rounds.first() else { return };
        let staging_task = stage(
            open,
            UdxRuntime::shared(runtime.handle()),
            dht.clone(),
            first.peer_address.clone(),
            first.payload.clone(),
            *ends,
            id,
        );
        staging.task = Some(stagings.spawn(staging_task));
    }
}

/// Stage a puncher for handshake `id`'s first round, whose payload is
/// `payload` and whose client is `peer_address`, holding `open`, its place
/// under the cap, for as long as it is staged.
async fn stage(
    open: OpenPuncher,
    runtime: UdxRuntime,
    dht: DhtHandle,
    peer_address: Ipv4Peer,
    payload: HolepunchPayload,
    ends: tokio::time::Instant,
    id: u64,
) -> Staged {
    let pool = SocketPool::new("0.0.0.0".into());
    // Only a dialling client reads a puncher's events.
    let (event_tx, _event_rx) = mpsc::unbounded_channel();
    // The handshake's deadline holds while its puncher is staged: NAT
    // sampling can wait on nodes that never answer. Past the deadline, the
    // staged or half-staged puncher drops here, with its socket and place.
    let staging =
        stage_passive_puncher(&pool, &runtime, &peer_address, &payload, event_tx, Some(&dht));
    let staged = staged_before(ends, staging).await.and_then(Result::ok);
    let staged = staged.map(|(puncher, addrs)| (StagedPuncher { puncher, _open: open }, addrs));
    (id, staged)
}

/// Give handshake `id` the puncher its staging ended with, and answer the
/// rounds held for it, in the order they came. With no puncher, or with the
/// handshake's window ended, they get no reply.
fn finish_staging(
    config: &ServerConfig,
    session: &mut ServerSession,
    id: u64,
    staged: Option<(StagedPuncher, Vec<Ipv4Peer>)>,
) {
    let Some((_, index)) = session.find(id) else { return };
    let Some((_, state)) = session.handshakes.get_mut(index) else { return };
    let Some(mut staging) = state.staging.take() else { return };
    staging.task = None;
    let Some((puncher, local_addrs)) = staged else { return };
    state.passive = Some(PassivePunch {
        puncher: Some(puncher),
        staged: session.stagings,
        local_addrs,
        task: None,
    });
    session.stagings += 1;
    for round in std::mem::take(&mut staging.rounds) {
        let reply = answer_round(config, session, index, &round);
        round.answer.send(reply);
    }
}

/// Answer `round`, a PEER_HOLEPUNCH round for the handshake held at `index`
/// that has its puncher, or nothing.
fn answer_round(
    config: &ServerConfig,
    session: &mut ServerSession,
    index: usize,
    round: &HeldRound,
) -> Option<Vec<u8>> {
    let id = session.first_id + index as u64;
    let remote_hp = &round.payload;
    let peer_address = &round.peer_address;
    let hosts = [round.from.host.clone(), peer_address.host.clone()];
    let past_share = remote_hp.punching
        && hosts.iter().any(|host| session.punches_for(host) >= MAX_PUNCHES_PER_HOST);

    let state = &mut session.handshakes.get_mut(index)?.1;
    let sp = SecurePayload::new(state.holepunch_secret);
    let passive = state.passive.as_mut()?;
    if let (Some(staged), Some(addrs)) = (passive.puncher.as_mut(), &remote_hp.addresses) {
        staged.puncher.update_remote(true, remote_hp.firewall, addrs, Some(peer_address.host.as_str()));
    }
    // A punch that ran has destroyed its puncher: the addresses a reply would
    // give are of closed sockets.
    if !passive.is_open() {
        return None;
    }

    let mut try_later = false;
    if remote_hp.punching {
        if let Some(mut staged) = passive.puncher.take() {
            if !past_share && staged.puncher.reserve_random_punch() {
                let task = tokio::spawn(run_passive_punch(staged));
                passive.task = Some(PunchTask { task, hosts });
            } else {
                // Node's server aborts a handshake whose punch it declines
                // unless it offered a blind relay to fall back on, which
                // run_server never does: the puncher closes, and the
                // handshake gets no more answers.
                staged.puncher.destroy();
                try_later = true;
            }
        }
    }

    let (error, punching) =
        if try_later { (ERROR_TRY_LATER, false) } else { (ERROR_NONE, remote_hp.punching) };
    encode_passive_reply(
        config.firewall,
        &sp,
        peer_address,
        remote_hp,
        passive.local_addrs.clone(),
        error,
        punching,
        server_reply_mode(round.mode),
        id,
    )
    .ok()
}

/// `staging`'s result if it ends before `ends`; otherwise `None`, and the
/// result, if there was one, is dropped. The clock is read again once
/// staging ends, because `timeout_at` polls its future before its deadline:
/// a staging whose last poll runs past the deadline still wins there.
async fn staged_before<T>(
    ends: tokio::time::Instant,
    staging: impl std::future::Future<Output = T>,
) -> Option<T> {
    let staged = tokio::time::timeout_at(ends, staging).await.ok()?;
    (tokio::time::Instant::now() < ends).then_some(staged)
}

/// Run a handshake's taken puncher. A punch whose probe loops ran destroys
/// the puncher when they end (a passive puncher is never marked connected,
/// so its `auto_destroy` always destroys it); one that could not start is
/// destroyed here, as Node's server aborts the handshake then. Either way
/// the task ends with the puncher, and the handshake is answered no more.
async fn run_passive_punch(staged: StagedPuncher) {
    let StagedPuncher { mut puncher, _open } = staged;
    let pool = SocketPool::new("0.0.0.0".into());
    if let Ok(rt) = UdxRuntime::new() {
        puncher.punch(&pool, &rt).await;
    }
    puncher.destroy();
}

fn is_relayed(mode: u64) -> bool {
    matches!(
        mode,
        crate::hyperdht_messages::MODE_FROM_RELAY
            | crate::hyperdht_messages::MODE_FROM_SECOND_RELAY
    )
}

/// A relay passes on only a server's reply in `MODE_FROM_SERVER`, and drops
/// one in `MODE_REPLY`, as Node's router does.
fn server_reply_mode(mode: u64) -> u64 {
    if is_relayed(mode) {
        crate::hyperdht_messages::MODE_FROM_SERVER
    } else {
        crate::hyperdht_messages::MODE_REPLY
    }
}

fn handle_server_handshake(
    config: &ServerConfig,
    session: &mut ServerSession,
    msg: HandshakeMessage,
    from: &Ipv4Peer,
    _target: Option<&NodeId>,
) -> Option<Vec<u8>> {
    // Looked up before any Noise work, so a copy costs none, as Node's server
    // keys a handshake on the client's Noise message.
    let hello = hash(&msg.noise);
    if let Some(noise_reply) = session.reply_to(&hello) {
        return handshake_reply(&msg, from, noise_reply.to_vec());
    }

    let mut nw = NoiseWrap::new_responder(config.key_pair.to_noise_keypair());

    let remote_payload = match nw.recv(&msg.noise) {
        Ok(p) => p,
        Err(_) => return None,
    };

    if remote_payload.error != 0 {
        return None;
    }

    let local_stream_id = next_stream_id();

    let reply_payload = NoisePayload {
        version: 1,
        error: 0,
        firewall: config.firewall,
        // The id names this handshake's state in its PEER_HOLEPUNCH rounds,
        // as Node's server gives it. No relays: run_server announces none,
        // and clients holepunch only through a relay the server names, so
        // they connect as they did when this was empty.
        holepunch: Some(HolepunchInfo {
            id: session.next_id(),
            relays: vec![],
        }),
        addresses4: vec![],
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
        Err(_) => return None,
    };

    let nw_result = match nw.finalize() {
        Ok(r) => r,
        Err(_) => return None,
    };

    let reply = handshake_reply(&msg, from, noise_reply.clone())?;
    let client_host = match &msg.peer_address {
        Some(client) if is_relayed(msg.mode) => client.host.clone(),
        _ => from.host.clone(),
    };

    session.insert(ServerPeerState {
        hello,
        noise_reply,
        holepunch_secret: nw_result.holepunch_secret,
        remote_public_key: nw_result.remote_public_key,
        client_address: from.clone(),
        local_stream_id,
        remote_udx: remote_payload.udx.clone(),
        hosts: [from.host.clone(), client_host],
        passive: None,
        staging: None,
    });

    Some(reply)
}

/// The server's Noise reply `noise_reply` to `msg`, which came from `from`,
/// in the envelope for the path it came by.
fn handshake_reply(
    msg: &HandshakeMessage,
    from: &Ipv4Peer,
    noise_reply: Vec<u8>,
) -> Option<Vec<u8>> {
    // The relay sends a relayed handshake's reply on to the client it names
    // here, as Node's router answers one.
    let peer_address =
        if is_relayed(msg.mode) { msg.peer_address.clone() } else { Some(from.clone()) };
    let reply_msg = HandshakeMessage {
        mode: server_reply_mode(msg.mode),
        noise: noise_reply,
        peer_address,
        relay_address: None,
    };
    crate::hyperdht_messages::encode_handshake_to_bytes(&reply_msg).ok()
}

/// Result returned by [`build_passive_holepunch_reply`].
#[non_exhaustive]
pub struct PassiveHolepunchReply {
    /// Fully-encoded [`HolepunchMessage`] bytes ready to send on the wire.
    pub reply_bytes: Vec<u8>,
    /// Decrypted incoming holepunch payload from the remote peer.
    pub remote_hp: HolepunchPayload,
    /// The [`SecurePayload`] instance used for this exchange; reuse it across rounds for token continuity.
    pub payload: SecurePayload,
    /// Constructed [`Holepuncher`]; caller decides whether to spawn `punch()` or retain it.
    pub puncher: Holepuncher,
}

/// Build a passive (server-side) holepunch reply from raw encrypted bytes.
///
/// Pass `dht = Some(&dht_handle)` to run the puncher's autoSample
/// before returning (required for the `coerce_firewall` revert to be
/// safe on the passive path); it also binds the returned puncher to the
/// node's randomized-punch limit, so its `punch()` can decline a randomized
/// punch another one holds the slot for. Tests may pass `None` to skip
/// sampling and the limit.
///
/// The reply is in `MODE_REPLY`, the mode for a request that came straight
/// from the client. A router hands a server a round only when it came
/// through a relay, and a relay drops a server's reply in `MODE_REPLY`, so a
/// caller answering such a round sends it in `MODE_FROM_SERVER`, as
/// [`run_server`] does.
#[allow(clippy::too_many_arguments)]
pub async fn build_passive_holepunch_reply(
    config_firewall: u64,
    pool: &SocketPool,
    runtime: &UdxRuntime,
    peer_address: &Ipv4Peer,
    holepunch_secret: [u8; 32],
    incoming_payload: &[u8],
    msg_id: u64,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    dht: Option<&crate::rpc::DhtHandle>,
) -> Result<PassiveHolepunchReply, HyperDhtError> {
    let sp = SecurePayload::new(holepunch_secret);
    let remote_hp = sp.decrypt(incoming_payload)?;

    let (puncher, local_punch_addrs) =
        stage_passive_puncher(pool, runtime, peer_address, &remote_hp, event_tx, dht).await?;

    let reply_bytes = encode_passive_reply(
        config_firewall,
        &sp,
        peer_address,
        &remote_hp,
        local_punch_addrs,
        ERROR_NONE,
        remote_hp.punching,
        crate::hyperdht_messages::MODE_REPLY,
        msg_id,
    )?;

    Ok(PassiveHolepunchReply {
        reply_bytes,
        remote_hp,
        payload: sp,
        puncher,
    })
}

/// Open a passive puncher for a client's holepunch payload, with the
/// addresses to advertise for it.
async fn stage_passive_puncher(
    pool: &SocketPool,
    runtime: &UdxRuntime,
    peer_address: &Ipv4Peer,
    remote_hp: &HolepunchPayload,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    dht: Option<&crate::rpc::DhtHandle>,
) -> Result<(Holepuncher, Vec<Ipv4Peer>), HyperDhtError> {
    let mut puncher = Holepuncher::new(pool, runtime, true, false, remote_hp.firewall, event_tx)
        .await
        .map_err(|_| HyperDhtError::HolepunchFailed)?;

    if let Some(addrs) = &remote_hp.addresses {
        puncher.update_remote(true, remote_hp.firewall, addrs, Some(peer_address.host.as_str()));
    }

    // Seed the passive puncher's NAT classifier BEFORE the caller spawns
    // punch(). Symmetric to the initiator path — without this the passive
    // NAT stays UNKNOWN and the coerce_firewall divergence has to lie.
    // Critical: this is what makes the T8 coerce_firewall revert safe on
    // the passive path.
    if let Some(dht_handle) = dht {
        // Every punch this node's servers start draws on its one slot.
        puncher.limit_random_punches(dht_handle);
        let added = puncher
            .auto_sample(dht_handle)
            .await;
        tracing::debug!(
            added,
            firewall = puncher.nat.firewall,
            "passive auto_sample"
        );
    }

    // Advertise the passive puncher's reachable addresses so the initiator
    // probes back at us. Prefer autoSample-derived reflexive samples
    // (`puncher.nat.addresses`); fall back to local LAN interfaces when
    // empty. Echoing `peer_address` here would tell the initiator to
    // punch its own reflexive address. Mirrors the algorithm used on the
    // initiator side (Node `hyperdht/lib/holepuncher.js:221-227`).
    let local_punch_addrs: Vec<Ipv4Peer> = match puncher.primary_socket() {
        Some(sr) => match sr.socket.local_addr().await {
            Ok(addr) => puncher.punch_addresses(addr.port()),
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    };

    Ok((puncher, local_punch_addrs))
}

/// Encode a passive puncher's reply to a client's holepunch payload.
#[allow(clippy::too_many_arguments)]
fn encode_passive_reply(
    config_firewall: u64,
    sp: &SecurePayload,
    peer_address: &Ipv4Peer,
    remote_hp: &HolepunchPayload,
    local_punch_addrs: Vec<Ipv4Peer>,
    error: u64,
    punching: bool,
    mode: u64,
    msg_id: u64,
) -> Result<Vec<u8>, HyperDhtError> {
    let reply_hp = HolepunchPayload {
        error,
        firewall: config_firewall,
        round: remote_hp.round,
        connected: false,
        punching,
        addresses: Some(local_punch_addrs),
        remote_address: Some(peer_address.clone()),
        token: Some(sp.token(&peer_address.host)),
        remote_token: remote_hp.token,
    };

    let encrypted_reply = sp.encrypt(&reply_hp)?;

    let reply_msg = HolepunchMessage {
        mode,
        id: msg_id,
        payload: encrypted_reply,
        peer_address: Some(peer_address.clone()),
    };

    Ok(crate::hyperdht_messages::encode_holepunch_msg_to_bytes(&reply_msg)?)
}

// ── Spawn ─────────────────────────────────────────────────────────────────────

/// Create a HyperDHT instance and start its background tasks.
pub async fn spawn(
    runtime: &UdxRuntime,
    config: HyperDhtConfig,
) -> Result<
    (
        JoinHandle<Result<(), HyperDhtError>>,
        HyperDhtHandle,
        mpsc::UnboundedReceiver<ServerEvent>,
    ),
    HyperDhtError,
> {
    let (dht_join, dht_handle) = crate::rpc::spawn(runtime, config.dht).await?;
    let persistent_config = config.persistent;

    let request_rx = dht_handle
        .subscribe_requests()
        .await
        .ok_or(HyperDhtError::ChannelClosed)?;

    let router = Arc::new(Mutex::new(Router::new()));
    let (server_tx, server_rx) = mpsc::unbounded_channel();
    let (admin_tx, admin_rx) = mpsc::unbounded_channel::<AdminRequest>();

    let request_task = tokio::spawn(run_request_handler(
        request_rx,
        persistent_config,
        dht_handle.clone(),
        Arc::clone(&router),
        server_tx.clone(),
        admin_rx,
    ));

    let join = tokio::spawn(async move {
        tokio::select! {
            res = dht_join => {
                match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(HyperDhtError::Dht(e)),
                    Err(_) => Err(HyperDhtError::ChannelClosed),
                }
            }
            res = request_task => {
                match res {
                    Ok(()) => Ok(()),
                    Err(_) => Err(HyperDhtError::ChannelClosed),
                }
            }
        }
    });

    let handle = HyperDhtHandle {
        dht: dht_handle,
        router,
        server_tx,
        admin_tx,
        current_relays: Arc::new(Mutex::new(Vec::new())),
    };
    Ok((join, handle, server_rx))
}

async fn run_request_handler(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<crate::rpc::UserRequest>,
    config: PersistentConfig,
    dht: DhtHandle,
    router: Arc<Mutex<Router>>,
    server_tx: mpsc::UnboundedSender<ServerEvent>,
    mut admin_rx: mpsc::UnboundedReceiver<AdminRequest>,
) {
    let mut storage = Persistent::new(config);

    loop {
        let mut req = tokio::select! {
            biased;
            Some(admin_req) = admin_rx.recv() => {
                match admin_req {
                    AdminRequest::PersistentStats { reply } => {
                        let _ = reply.send(storage.stats());
                    }
                }
                continue;
            }
            req = rx.recv() => match req {
                Some(r) => r,
                None => break,
            },
        };
        match req.command {
            PEER_HANDSHAKE => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: PEER_HANDSHAKE");
                handle_peer_handshake(req, &dht, &router, &server_tx);
                continue;
            }
            PEER_HOLEPUNCH => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: PEER_HOLEPUNCH");
                handle_peer_holepunch(req, &dht, &router, &server_tx);
                continue;
            }
            _ => {}
        }

        let node_id = req.id;

        let incoming = IncomingHyperRequest {
            command: req.command,
            target: req.target,
            token: req.token,
            value: req.value.clone(),
            from: req.from.clone(),
            id: node_id,
        };

        let reply = match req.command {
            FIND_PEER => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: FIND_PEER");
                storage.on_find_peer(&incoming)
            }
            LOOKUP => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: LOOKUP");
                storage.on_lookup(&incoming)
            }
            ANNOUNCE => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: ANNOUNCE");
                let own_id = dht.table_id().await.ok().flatten();
                if let Some(nid) = own_id {
                    let (result, self_target) = storage.on_announce_checked(&incoming, &nid);
                    // Only the holder of the target's key may take its
                    // handshakes: any other announce is a plain record. For a
                    // refresh, this is the cached target, not the request's.
                    if let Some(target) = self_target {
                        if let Ok(mut r) = router.lock() {
                            let already_server = r.get(&target).is_some_and(|e| e.has_server);
                            if !already_server {
                                r.set(
                                    &target,
                                    ForwardEntry {
                                        relay: Some(incoming.from.clone()),
                                        has_server: false,
                                        inserted: std::time::Instant::now(),
                                    },
                                );
                            }
                        }
                    }
                    result
                } else {
                    HandlerReply::Silent
                }
            }
            UNANNOUNCE => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: UNANNOUNCE");
                let own_id = dht.table_id().await.ok().flatten();
                if let Some(nid) = own_id {
                    let (result, announce_self) = storage.on_unannounce_checked(&incoming, &nid);
                    if announce_self {
                        if let Some(target) = incoming.target {
                            if let Ok(mut r) = router.lock() {
                                let has_server = r.get(&target).is_some_and(|e| e.has_server);
                                if !has_server {
                                    r.delete(&target);
                                }
                            }
                        }
                    }
                    result
                } else {
                    HandlerReply::Silent
                }
            }
            MUTABLE_PUT => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: MUTABLE_PUT");
                storage.on_mutable_put(&incoming)
            }
            MUTABLE_GET => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: MUTABLE_GET");
                storage.on_mutable_get(&incoming)
            }
            IMMUTABLE_PUT => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: IMMUTABLE_PUT");
                storage.on_immutable_put(&incoming)
            }
            IMMUTABLE_GET => {
                tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "request: IMMUTABLE_GET");
                storage.on_immutable_get(&incoming)
            }
            _ => {
                tracing::debug!(cmd = req.command, from = %format!("{}:{}", req.from.host, req.from.port), "request: unknown command");
                drop(req);
                continue;
            }
        };

        match reply {
            HandlerReply::Value(v) | HandlerReply::ValueNoToken(v) => {
                req.reply(v);
            }
            HandlerReply::Error(code) => {
                req.error(code);
            }
            HandlerReply::Silent => {
                drop(req);
            }
        }
    }
}

fn handle_peer_handshake(
    mut req: crate::rpc::UserRequest,
    dht: &DhtHandle,
    router: &Arc<Mutex<Router>>,
    server_tx: &mpsc::UnboundedSender<ServerEvent>,
) {
    // With no value there is nothing to route, and Node's router sends
    // nothing, as for a value that does not decode.
    let Some(value) = &req.value else {
        req.release();
        return;
    };

    let action = {
        let router = match router.lock() {
            Ok(r) => r,
            Err(_) => {
                req.error(1);
                return;
            }
        };
        match router.route_handshake(req.target.as_ref(), &req.from, value) {
            Ok(a) => a,
            Err(_) => {
                req.error(1);
                return;
            }
        }
    };

    match action {
        HandshakeAction::Reply(value) => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "handshake REPLY");
            req.reply(Some(value));
        }
        HandshakeAction::ForwardRequest { value, to } => {
            // FE-holder relay: forward the inbound REQUEST as a new REQUEST
            // to `to`, preserving the original requester's tid end-to-end.
            // Fire-and-forget — the eventual REPLY will reach the original
            // client directly via the tid-preserved chain (server replies
            // with `dht.relay_with_tid` back to this FE-holder, which then
            // dispatches HandshakeAction::ReplyTo to send the REPLY packet
            // straight to the client at peer_address). Mirrors Node
            // `dht-rpc::Request.relay(value, to)`.
            tracing::debug!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "handshake FORWARD_REQUEST — tid-preserved relay"
            );
            if let Err(e) = dht.relay_with_tid(
                PEER_HANDSHAKE,
                req.target,
                Some(value),
                &to,
                req.tid,
            ) {
                tracing::debug!(err = %e, "ForwardRequest: relay_with_tid send failed");
            }
            // No reply to the inbound REQUEST — the original client awaits
            // its REPLY via the preserved-tid chain, not via this hop.
            req.release();
        }
        HandshakeAction::ReplyTo { value, to } => {
            // FE-holder finalises the relay chain: send a REPLY packet
            // (Response, not Request) with the inbound tid (= original
            // client's tid) directly to the client at `to`. The REPLY
            // matches the client's outstanding inflight entry. Mirrors
            // Node `dht-rpc::Request.reply(value, { to })` as invoked from
            // `lib/server.js _addHandshake case FROM_SERVER`.
            tracing::debug!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "handshake REPLY_TO — finalise tid-preserved chain"
            );
            if let Err(e) = dht.send_reply_to(req.tid, req.target, &to, Some(value)) {
                tracing::debug!(err = %e, "ReplyTo: send_reply_to failed");
            }
            // The inbound REQUEST came from the server via its relay_with_tid;
            // the server is not awaiting a reply, so we do not call
            // req.reply / req.error here.
            req.release();
        }
        HandshakeAction::Relay { value, to } => {
            // Legacy variant — the router no longer emits this for handshakes.
            // Retained for forward-compatibility (non_exhaustive enum) so any
            // external producer continues to function. Treat as fire-and-forget
            // tid-preserved relay (equivalent to ForwardRequest).
            tracing::warn!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "handshake legacy Relay action — treating as ForwardRequest"
            );
            if let Err(e) = dht.relay_with_tid(
                PEER_HANDSHAKE,
                req.target,
                Some(value),
                &to,
                req.tid,
            ) {
                tracing::debug!(err = %e, "legacy Relay: relay_with_tid send failed");
            }
            req.release();
        }
        HandshakeAction::HandleLocally(msg) => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), inbound_mode = msg.mode, "handshake HANDLE_LOCALLY");
            let (reply_tx, reply_rx) = oneshot::channel();
            let from = req.from.clone();
            let target = req.target;
            let peer_address = msg.peer_address.clone();
            // FROM_CLIENT direct handshakes are answered via the inbound
            // request's REPLY channel (`req.reply`). FROM_RELAY /
            // FROM_SECOND_RELAY handshakes arrive as REQUESTs whose tid was
            // preserved by the FE-holder via `req.relay`-style forwarding;
            // we mirror Node `lib/server.js _addHandshake case FROM_RELAY`
            // by calling `dht.relay_with_tid(...)` to push a tid-preserved
            // FROM_SERVER REQUEST back to the FE-holder. The FE-holder then
            // finalises the chain by emitting the REPLY directly to the
            // original client (see HandshakeAction::ReplyTo above).
            let inbound_mode = msg.mode;
            let inbound_tid = req.tid;
            let closer_nodes_if_unread = inbound_mode == crate::hyperdht_messages::MODE_FROM_CLIENT
                && !msg.noise.is_empty()
                && msg.relay_address.is_none();

            let sent = server_tx
                .send(ServerEvent::PeerHandshake {
                    msg,
                    from,
                    peer_address,
                    target,
                    reply_tx,
                })
                .is_ok();

            if sent {
                let dht = dht.clone();
                tokio::spawn(async move {
                    match reply_rx.await {
                        Ok(Some(value)) => match inbound_mode {
                            crate::hyperdht_messages::MODE_FROM_CLIENT => req.reply(Some(value)),
                            crate::hyperdht_messages::MODE_FROM_RELAY
                            | crate::hyperdht_messages::MODE_FROM_SECOND_RELAY => {
                                if let Err(e) = dht.relay_with_tid(
                                    PEER_HANDSHAKE,
                                    target,
                                    Some(value),
                                    &req.from,
                                    inbound_tid,
                                ) {
                                    tracing::debug!(err = %e, "relay_with_tid send failed");
                                }
                                // The FE-holder used `req.relay`-style
                                // forwarding to reach us; it is not awaiting
                                // a REPLY for this REQUEST. Release the
                                // inbound req so the deferred-reply pipeline
                                // does not emit an auto-error REPLY racing
                                // against the genuine REPLY arriving via the
                                // chain's tail.
                                req.release();
                            }
                            _ => req.reply(Some(value)),
                        },
                        // The server has no answer, as for a handshake it
                        // could not read or one shed under load, or it
                        // dropped the request, as when it stops with
                        // requests unread. Node's router then sends
                        // nothing: a direct client takes it as a lost
                        // packet, and a relay is sent no response it did
                        // not ask for.
                        Ok(None) | Err(_) => req.release(),
                    }
                });
            } else if closer_nodes_if_unread {
                // No server reads the request, so it is answered as by a
                // Node router with no server for the target: a client's
                // handshake that names no relay gets closer nodes.
                req.reply(None);
            } else {
                // Such a router sends nothing for a relayed handshake or one
                // with no noise. It would pass one that names a relay on to
                // it; this node, whose route still names its own server,
                // sends nothing for that either.
                req.release();
            }
        }
        HandshakeAction::CloserNodes => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "handshake CLOSER_NODES");
            req.reply(None);
        }
        HandshakeAction::Drop => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "handshake DROP");
            // Dropped unanswered, the request would be answered
            // ERR_UNKNOWN_COMMAND; Node's router sends nothing.
            req.release();
        }
    }
}

fn handle_peer_holepunch(
    mut req: crate::rpc::UserRequest,
    dht: &DhtHandle,
    router: &Arc<Mutex<Router>>,
    server_tx: &mpsc::UnboundedSender<ServerEvent>,
) {
    // With no value there is nothing to route, and Node's router sends
    // nothing, as for a value that does not decode.
    let Some(value) = &req.value else {
        req.release();
        return;
    };

    let action = {
        let router = match router.lock() {
            Ok(r) => r,
            Err(_) => {
                req.error(1);
                return;
            }
        };
        match router.route_holepunch(req.target.as_ref(), &req.from, value) {
            Ok(a) => a,
            Err(_) => {
                req.error(1);
                return;
            }
        }
    };

    match action {
        HolepunchAction::ForwardRequest { value, to } => {
            // FE-holder relay: forward the inbound REQUEST as a new REQUEST
            // to `to`, preserving the original requester's tid end-to-end.
            // Fire-and-forget — the eventual REPLY reaches the original
            // client directly via the tid-preserved chain (server replies
            // with `dht.relay_with_tid` back to this FE-holder, which then
            // dispatches HolepunchAction::ReplyTo to send the REPLY packet
            // straight to the client at peer_address). Mirrors Node
            // `dht-rpc::Request.relay(value, to)` and item-8 for handshake.
            tracing::debug!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "holepunch FORWARD_REQUEST — tid-preserved relay"
            );
            if let Err(e) = dht.relay_with_tid(
                PEER_HOLEPUNCH,
                req.target,
                Some(value),
                &to,
                req.tid,
            ) {
                tracing::debug!(err = %e, "ForwardRequest: relay_with_tid send failed");
            }
            // No reply to the inbound REQUEST — the original client awaits
            // its REPLY via the preserved-tid chain, not via this hop.
            req.release();
        }
        HolepunchAction::ReplyTo { value, to } => {
            // FE-holder finalises the relay chain: send a REPLY packet
            // (Response, not Request) with the inbound tid (= original
            // client's tid) directly to the client at `to`. The REPLY
            // matches the client's outstanding inflight entry. Mirrors
            // Node `dht-rpc::Request.reply(value, { to })` as invoked from
            // `lib/server.js _addHolepunch case FROM_SERVER`.
            tracing::debug!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "holepunch REPLY_TO — finalise tid-preserved chain"
            );
            if let Err(e) = dht.send_reply_to(req.tid, req.target, &to, Some(value)) {
                tracing::debug!(err = %e, "ReplyTo: send_reply_to failed");
            }
            // The inbound REQUEST came from the server via its relay_with_tid;
            // the server is not awaiting a reply, so we do not call
            // req.reply / req.error here.
            req.release();
        }
        HolepunchAction::Relay { value, to } => {
            // Legacy variant — the router no longer emits this for holepunch.
            // Retained for forward-compatibility (non_exhaustive enum) so any
            // external producer continues to function. Treat as fire-and-forget
            // tid-preserved relay (equivalent to ForwardRequest).
            tracing::warn!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "holepunch legacy Relay action — treating as ForwardRequest"
            );
            if let Err(e) = dht.relay_with_tid(
                PEER_HOLEPUNCH,
                req.target,
                Some(value),
                &to,
                req.tid,
            ) {
                tracing::debug!(err = %e, "legacy Relay: relay_with_tid send failed");
            }
            req.release();
        }
        HolepunchAction::Reply { value, to } => {
            // Legacy variant — the router no longer emits this for holepunch.
            // Retained for forward-compatibility (non_exhaustive enum). Treat
            // as REPLY-to-arbitrary-address (equivalent to ReplyTo).
            tracing::warn!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                to = %format!("{}:{}", to.host, to.port),
                "holepunch legacy Reply action — treating as ReplyTo"
            );
            if let Err(e) = dht.send_reply_to(req.tid, req.target, &to, Some(value)) {
                tracing::debug!(err = %e, "legacy Reply: send_reply_to failed");
            }
            req.release();
        }
        HolepunchAction::HandleLocally { msg, peer_address } => {
            tracing::debug!(
                from = %format!("{}:{}", req.from.host, req.from.port),
                peer = %format!("{:?}", peer_address),
                inbound_mode = msg.mode,
                "holepunch HANDLE_LOCALLY"
            );
            let (reply_tx, reply_rx) = oneshot::channel();
            let from = req.from.clone();
            let target = req.target;
            // FROM_CLIENT direct holepunch (if ever wired) is answered via
            // the inbound request's REPLY channel (`req.reply`). FROM_RELAY /
            // FROM_SECOND_RELAY holepunches arrive as REQUESTs whose tid was
            // preserved by the FE-holder via `req.relay`-style forwarding;
            // we mirror Node `lib/server.js _addHolepunch case FROM_RELAY`
            // by calling `dht.relay_with_tid(...)` to push a tid-preserved
            // FROM_SERVER REQUEST back to the FE-holder. The FE-holder then
            // finalises the chain by emitting the REPLY directly to the
            // original client (see HolepunchAction::ReplyTo above).
            let inbound_mode = msg.mode;
            let inbound_tid = req.tid;

            let sent = server_tx
                .send(ServerEvent::PeerHolepunch {
                    msg,
                    from,
                    peer_address,
                    target,
                    reply_tx,
                })
                .is_ok();

            if sent {
                let dht = dht.clone();
                tokio::spawn(async move {
                    match reply_rx.await {
                        Ok(Some(value)) => match inbound_mode {
                            crate::hyperdht_messages::MODE_FROM_CLIENT => req.reply(Some(value)),
                            crate::hyperdht_messages::MODE_FROM_RELAY
                            | crate::hyperdht_messages::MODE_FROM_SECOND_RELAY => {
                                if let Err(e) = dht.relay_with_tid(
                                    PEER_HOLEPUNCH,
                                    target,
                                    Some(value),
                                    &req.from,
                                    inbound_tid,
                                ) {
                                    tracing::debug!(err = %e, "relay_with_tid send failed");
                                }
                                // The FE-holder used `req.relay`-style
                                // forwarding to reach us; it is not awaiting
                                // a REPLY for this REQUEST. Release the
                                // inbound req so the deferred-reply pipeline
                                // does not emit an auto-error REPLY racing
                                // against the genuine REPLY arriving via the
                                // chain's tail.
                                req.release();
                            }
                            _ => req.reply(Some(value)),
                        },
                        // As for a handshake: with no answer from the
                        // server, Node's router sends nothing.
                        Ok(None) | Err(_) => req.release(),
                    }
                });
            } else {
                // Only a relayed round is handled locally, and a node with
                // no server sends nothing for one.
                req.release();
            }
        }
        HolepunchAction::Drop => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "holepunch DROP");
            // As for a handshake, Node's router sends nothing.
            req.release();
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn encode_compact_uint(v: u64) -> Vec<u8> {
    let mut state = crate::compact_encoding::State::new();
    crate::compact_encoding::preencode_uint(&mut state, v);
    state.alloc();
    crate::compact_encoding::encode_uint(&mut state, v);
    state.buffer
}

fn to_hex(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        use std::fmt::Write;
        write!(s, "{b:02x}").ok();
        s
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hyperdht_messages::{FIREWALL_CONSISTENT, FIREWALL_RANDOM};

    #[test]
    fn hyperdht_config_defaults() {
        let cfg = HyperDhtConfig::default();
        assert_eq!(cfg.dht.port, 0);
        assert_eq!(cfg.dht.host, "0.0.0.0");
        assert_eq!(cfg.dht.concurrency, 10);
        assert!(cfg.dht.bootstrap.is_empty());
        assert_eq!(
            cfg.persistent.max_records,
            PersistentConfig::default().max_records
        );
        assert_eq!(
            cfg.persistent.max_per_key,
            PersistentConfig::default().max_per_key
        );
    }

    #[test]
    fn keypair_generate_produces_unique_keys() {
        let kp1 = KeyPair::generate();
        let kp2 = KeyPair::generate();
        assert_ne!(kp1.public_key, kp2.public_key);
    }

    #[test]
    fn keypair_from_seed_deterministic() {
        let seed = [0x42u8; 32];
        let kp1 = KeyPair::from_seed(seed);
        let kp2 = KeyPair::from_seed(seed);
        assert_eq!(kp1.public_key, kp2.public_key);
        assert_eq!(kp1.secret_key, kp2.secret_key);
    }

    #[test]
    fn keypair_public_key_matches_secret() {
        let kp = KeyPair::from_seed([0x11u8; 32]);
        assert_eq!(&kp.secret_key[32..], &kp.public_key);
    }

    #[test]
    fn keypair_sign_verify_roundtrip() {
        let kp = KeyPair::generate();
        let msg = b"test message";
        let sig = sign_detached(msg, &kp.secret_key);
        assert!(verify_detached(&sig, msg, &kp.public_key));
    }

    #[test]
    fn encode_compact_uint_round_trips() {
        use crate::compact_encoding::{decode_uint, State};
        for val in [0u64, 1, 127, 128, 255, 65535, u64::MAX / 2] {
            let bytes = encode_compact_uint(val);
            let mut s = State::from_buffer(&bytes);
            let decoded = decode_uint(&mut s).unwrap();
            assert_eq!(decoded, val, "compact uint round-trip failed for {val}");
        }
    }

    #[test]
    fn hyperdht_error_display() {
        let e = HyperDhtError::Destroyed;
        assert!(e.to_string().contains("destroyed"));
        let e2 = HyperDhtError::InvalidSignature;
        assert!(e2.to_string().contains("signature"));
    }

    #[test]
    fn keypair_debug_hides_secret() {
        let kp = KeyPair::from_seed([0x42u8; 32]);
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("KeyPair"));
        assert!(!dbg.contains("secret_key"));
    }

    #[tokio::test]
    async fn spawn_and_destroy() {
        let runtime = libudx::UdxRuntime::new().expect("runtime");
        let config = HyperDhtConfig {
            dht: DhtConfig {
                bootstrap: vec![],
                port: 0,
                ..DhtConfig::default()
            },
            persistent: PersistentConfig::default(),
        };
        let (join, handle, _server_rx) = spawn(&runtime, config).await.expect("spawn");
        handle.destroy().await.expect("destroy");
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            join,
        )
        .await;
    }

    #[tokio::test]
    async fn wire_stats_starts_at_zero_and_is_addressable() {
        let runtime = libudx::UdxRuntime::new().expect("runtime");
        let config = HyperDhtConfig {
            dht: DhtConfig {
                bootstrap: vec![],
                port: 0,
                ..DhtConfig::default()
            },
            persistent: PersistentConfig::default(),
        };
        let (join, handle, _rx) = spawn(&runtime, config).await.expect("spawn");
        let (sent, received) = handle.wire_stats();
        assert_eq!(sent, 0, "no traffic yet");
        assert_eq!(received, 0);
        // Counters are shared via Arc — incrementing through `wire_counters()`
        // must be visible via `wire_stats()`.
        let counters = handle.wire_counters();
        counters
            .bytes_sent
            .fetch_add(123, std::sync::atomic::Ordering::Relaxed);
        counters
            .bytes_received
            .fetch_add(456, std::sync::atomic::Ordering::Relaxed);
        let (sent, received) = handle.wire_stats();
        assert_eq!(sent, 123);
        assert_eq!(received, 456);
        handle.destroy().await.expect("destroy");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), join).await;
    }

    #[test]
    fn next_stream_id_is_unique() {
        let a = next_stream_id();
        let b = next_stream_id();
        let c = next_stream_id();
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    #[tokio::test]
    async fn establish_stream_missing_udx_info() {
        let runtime = libudx::UdxRuntime::new().expect("runtime");
        let nw_result = NoiseWrapResult {
            remote_public_key: [0xAA; 32],
            tx: [1; 32],
            rx: [2; 32],
            handshake_hash: [3; 64],
            holepunch_secret: [4; 32],
            is_initiator: true,
        };
        let result = ConnectResult {
            remote_public_key: [0xAA; 32],
            server_address: Ipv4Peer { host: "127.0.0.1".into(), port: 9999 },
            client_address: Ipv4Peer { host: "127.0.0.1".into(), port: 8888 },
            is_relayed: false,
            noise: nw_result,
            local_stream_id: 1,
            remote_udx: None,
            udx_socket: None,
        };
        let err = establish_stream(&result, &runtime).await.unwrap_err();
        assert!(matches!(err, HyperDhtError::StreamEstablishment(_)));
    }

    #[tokio::test]
    async fn establish_stream_bad_address() {
        let runtime = libudx::UdxRuntime::new().expect("runtime");
        let nw_result = NoiseWrapResult {
            remote_public_key: [0xBB; 32],
            tx: [1; 32],
            rx: [2; 32],
            handshake_hash: [3; 64],
            holepunch_secret: [4; 32],
            is_initiator: true,
        };
        let result = ConnectResult {
            remote_public_key: [0xBB; 32],
            server_address: Ipv4Peer { host: "not-an-ip".into(), port: 9999 },
            client_address: Ipv4Peer { host: "127.0.0.1".into(), port: 8888 },
            is_relayed: false,
            noise: nw_result,
            local_stream_id: next_stream_id(),
            remote_udx: Some(UdxInfo { version: 1, reusable_socket: true, id: 42, seq: 0 }),
            udx_socket: None,
        };
        let err = establish_stream(&result, &runtime).await.unwrap_err();
        assert!(matches!(err, HyperDhtError::StreamEstablishment(_)));
    }

    #[tokio::test]
    async fn establish_stream_remote_id_overflow() {
        let runtime = libudx::UdxRuntime::new().expect("runtime");
        let nw_result = NoiseWrapResult {
            remote_public_key: [0xCC; 32],
            tx: [1; 32],
            rx: [2; 32],
            handshake_hash: [3; 64],
            holepunch_secret: [4; 32],
            is_initiator: true,
        };
        let result = ConnectResult {
            remote_public_key: [0xCC; 32],
            server_address: Ipv4Peer { host: "127.0.0.1".into(), port: 9999 },
            client_address: Ipv4Peer { host: "127.0.0.1".into(), port: 8888 },
            is_relayed: false,
            noise: nw_result,
            local_stream_id: next_stream_id(),
            remote_udx: Some(UdxInfo {
                version: 1,
                reusable_socket: true,
                id: u64::from(u32::MAX) + 1,
                seq: 0,
            }),
            udx_socket: None,
        };
        let err = establish_stream(&result, &runtime).await.unwrap_err();
        assert!(matches!(err, HyperDhtError::StreamEstablishment(_)));
    }

    #[test]
    fn connect_opts_default_to_the_default_buffer_limits() {
        let opts = ConnectOpts::default();
        assert!(opts.local_connection);
        assert_eq!(opts.read_buffer_limit, Some(DEFAULT_READ_BUFFER_LIMIT));
        assert_eq!(opts.write_buffer_limit, Some(DEFAULT_WRITE_BUFFER_LIMIT));
    }

    #[test]
    fn connect_opts_take_both_limits_of_a_preset() {
        let opts = ConnectOpts::default().with_limits(StreamLimits::mobile());
        assert_eq!(opts.read_buffer_limit, Some(1024 * 1024));
        assert_eq!(opts.write_buffer_limit, Some(1024 * 1024));
        assert!(opts.local_connection);
        let opts = opts.with_limits(StreamLimits::unlimited());
        assert_eq!((opts.read_buffer_limit, opts.write_buffer_limit), (None, None));
    }

    #[tokio::test]
    async fn an_established_stream_has_the_buffer_limits_it_was_given() {
        let runtime = libudx::UdxRuntime::new().expect("runtime");
        let bound = || async {
            let socket = runtime.create_socket().await.expect("socket");
            socket.bind("127.0.0.1:0".parse().unwrap()).await.expect("bind");
            let port = socket.local_addr().await.expect("addr").port();
            (socket, port)
        };
        let (socket_a, port_a) = bound().await;
        let (socket_b, port_b) = bound().await;
        let (id_a, id_b) = (next_stream_id(), next_stream_id());

        // Two ends of one session: what one sends with, the other receives with.
        let side = |is_initiator: bool, tx: u8, rx: u8, local_id: u32, remote_id: u32, port: u16| {
            let remote_public_key = [u8::from(is_initiator); 32];
            ConnectResult {
                remote_public_key,
                server_address: Ipv4Peer { host: "127.0.0.1".into(), port },
                client_address: Ipv4Peer { host: "127.0.0.1".into(), port: 0 },
                is_relayed: false,
                noise: NoiseWrapResult {
                    remote_public_key,
                    tx: [tx; 32],
                    rx: [rx; 32],
                    handshake_hash: [3; 64],
                    holepunch_secret: [4; 32],
                    is_initiator,
                },
                local_stream_id: local_id,
                remote_udx: Some(UdxInfo {
                    version: 1,
                    reusable_socket: true,
                    id: u64::from(remote_id),
                    seq: 0,
                }),
                udx_socket: None,
            }
        };
        let a = side(true, 1, 2, id_a, id_b, port_b);
        let b = side(false, 2, 1, id_b, id_a, port_a);

        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                establish_stream_with_socket(&a, &runtime, Some(socket_a)),
                establish_stream_limited(&b, &runtime, Some(socket_b), StreamLimits::unlimited()),
            )
        })
        .await
        .expect("both ends are established");
        let (a, b) = (a.expect("a"), b.expect("b"));

        assert_eq!(a.stream.get_ref().read_buffer_limit(), Some(DEFAULT_READ_BUFFER_LIMIT));
        assert_eq!(a.stream.get_ref().write_buffer_limit(), Some(DEFAULT_WRITE_BUFFER_LIMIT));
        assert_eq!(b.stream.get_ref().read_buffer_limit(), None);
        assert_eq!(b.stream.get_ref().write_buffer_limit(), None);
    }

    #[test]
    fn default_bootstrap_has_three_nodes() {
        assert_eq!(DEFAULT_BOOTSTRAP.len(), 3);
        for entry in &DEFAULT_BOOTSTRAP {
            assert!(entry.contains('@'), "missing @ in {entry}");
            assert!(entry.ends_with(":49737"), "wrong port in {entry}");
        }
    }

    #[test]
    fn with_public_bootstrap_populates_nodes() {
        let cfg = HyperDhtConfig::with_public_bootstrap();
        assert_eq!(cfg.dht.bootstrap.len(), 3);
        assert_eq!(cfg.dht.bootstrap[0], DEFAULT_BOOTSTRAP[0]);
        assert_eq!(cfg.dht.bootstrap[1], DEFAULT_BOOTSTRAP[1]);
        assert_eq!(cfg.dht.bootstrap[2], DEFAULT_BOOTSTRAP[2]);
        assert_eq!(cfg.dht.port, 0);
        assert!(cfg.dht.firewalled);
    }

    #[test]
    fn direct_connect_when_not_relayed() {
        assert!(should_direct_connect(false, FIREWALL_RANDOM, true, false));
    }

    #[test]
    fn direct_connect_when_firewall_open() {
        assert!(should_direct_connect(true, FIREWALL_OPEN, true, false));
    }

    #[test]
    fn direct_connect_when_not_holepunchable() {
        assert!(should_direct_connect(true, FIREWALL_RANDOM, false, false));
    }

    #[test]
    fn direct_connect_when_same_host() {
        assert!(should_direct_connect(true, FIREWALL_RANDOM, true, true));
    }

    #[test]
    fn holepunch_when_relayed_firewalled_holepunchable_different_host() {
        assert!(!should_direct_connect(true, FIREWALL_RANDOM, true, false));
        assert!(!should_direct_connect(true, FIREWALL_CONSISTENT, true, false));
        assert!(!should_direct_connect(true, FIREWALL_UNKNOWN, true, false));
    }

    #[test]
    fn direct_connect_all_conditions_false_except_one() {
        assert!(should_direct_connect(false, FIREWALL_RANDOM, true, false));
        assert!(should_direct_connect(true, FIREWALL_OPEN, true, false));
        assert!(should_direct_connect(true, FIREWALL_RANDOM, false, false));
        assert!(should_direct_connect(true, FIREWALL_RANDOM, true, true));
    }

    // ── Scenario-matrix topology tests ───────────────────────────────────
    //
    // These map to the user-defined topology matrix:
    //   T1: both open
    //   T2: sender firewalled, receiver open
    //   T3: sender open, receiver firewalled
    //   T4: both firewalled, same network
    //   T5: both firewalled, different networks
    //   T6: one behind CGNAT
    //
    // For each topology we test the connection decision from the
    // *connector's* perspective (the one calling should_direct_connect).

    #[test]
    fn topology_both_open() {
        // T1: Neither side relayed, both FIREWALL_OPEN → direct connect
        assert!(should_direct_connect(false, FIREWALL_OPEN, true, false));
    }

    #[test]
    fn topology_sender_firewalled_receiver_open() {
        // T2: Sender is firewalled, discovered receiver via relay (relayed=true).
        // Receiver is FIREWALL_OPEN → direct connect (firewall==OPEN branch).
        assert!(should_direct_connect(true, FIREWALL_OPEN, true, false));
    }

    #[test]
    fn topology_sender_open_receiver_firewalled() {
        // T3: Sender is open. Found receiver via relay (relayed=true).
        // Receiver is firewalled (CONSISTENT), holepunchable → holepunch.
        assert!(!should_direct_connect(true, FIREWALL_CONSISTENT, true, false));
        // If receiver is NOT holepunchable → direct connect (fallback).
        assert!(should_direct_connect(true, FIREWALL_CONSISTENT, false, false));
    }

    #[test]
    fn topology_both_firewalled_same_network() {
        // T4: Both firewalled, same network (same_host=true).
        // same_host → direct connect regardless of firewall state.
        assert!(should_direct_connect(true, FIREWALL_RANDOM, true, true));
        assert!(should_direct_connect(true, FIREWALL_CONSISTENT, true, true));
    }

    #[test]
    fn topology_both_firewalled_different_networks() {
        // T5: Both firewalled, different networks.
        // When holepunchable → holepunch attempt.
        assert!(!should_direct_connect(true, FIREWALL_RANDOM, true, false));
        assert!(!should_direct_connect(true, FIREWALL_CONSISTENT, true, false));
        // When NOT holepunchable → direct connect fallback (no HP relay).
        assert!(should_direct_connect(true, FIREWALL_RANDOM, false, false));
        assert!(should_direct_connect(true, FIREWALL_CONSISTENT, false, false));
    }

    #[test]
    fn topology_one_behind_cgnat() {
        // T6: CGNAT peer is FIREWALL_RANDOM and holepunchable.
        // Non-CGNAT peer connects via relay → holepunch.
        assert!(!should_direct_connect(true, FIREWALL_RANDOM, true, false));
        // CGNAT peer with no holepunch support → direct connect fallback.
        assert!(should_direct_connect(true, FIREWALL_RANDOM, false, false));
    }

    #[tokio::test]
    async fn current_relay_addresses_starts_empty() {
        use libudx::UdxRuntime;

        let runtime = UdxRuntime::new().expect("runtime");
        let cfg = HyperDhtConfig {
            dht: crate::rpc::DhtConfig {
                bootstrap: vec![],
                ephemeral: Some(true),
                ..crate::rpc::DhtConfig::default()
            },
            ..HyperDhtConfig::default()
        };
        let (_task, handle, _rx) = spawn(&runtime, cfg).await.expect("spawn");

        assert!(
            handle.current_relay_addresses().is_empty(),
            "current_relay_addresses should be empty before any announce()"
        );
        assert!(
            handle.current_relays().is_empty(),
            "current_relays should be empty before any announce()"
        );

        let _ = handle.destroy().await;
    }

    #[tokio::test]
    async fn current_relay_addresses_is_shared_across_clones() {
        use libudx::UdxRuntime;

        let runtime = UdxRuntime::new().expect("runtime");
        let cfg = HyperDhtConfig {
            dht: crate::rpc::DhtConfig {
                bootstrap: vec![],
                ephemeral: Some(true),
                ..crate::rpc::DhtConfig::default()
            },
            ..HyperDhtConfig::default()
        };
        let (_task, handle, _rx) = spawn(&runtime, cfg).await.expect("spawn");

        let clone = handle.clone();

        {
            let mut guard = handle.current_relays.lock().expect("lock current_relays");
            *guard = vec![RelayInfo {
                relay_address: Ipv4Peer {
                    host: "1.2.3.4".to_string(),
                    port: 49737,
                },
                peer_address: Ipv4Peer {
                    host: "5.6.7.8".to_string(),
                    port: 61000,
                },
            }];
        }

        let via_clone = clone.current_relay_addresses();
        assert_eq!(via_clone.len(), 1);
        assert_eq!(via_clone[0].host, "1.2.3.4");
        assert_eq!(via_clone[0].port, 49737);

        let relays = clone.current_relays();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].relay_address, via_clone[0]);
        assert_eq!(relays[0].peer_address.host, "5.6.7.8");
        assert_eq!(relays[0].peer_address.port, 61000);

        let _ = handle.destroy().await;
    }

    /// Each relay is paired with our own address as that relay saw it (Node
    /// `Announcer.relays`), not with anyone else's: that is where it forwards
    /// a client's PEER_HOLEPUNCH.
    #[tokio::test]
    async fn current_relays_pair_each_relay_with_our_observed_address() {
        use libudx::UdxRuntime;

        // A reachable, persistent bootstrap node that accepts announces, and a
        // firewalled ephemeral node that announces through it.
        let local = |bootstrap: Vec<String>, firewalled: bool| HyperDhtConfig {
            dht: crate::rpc::DhtConfig {
                bootstrap,
                port: 0,
                host: "127.0.0.1".to_string(),
                firewalled,
                ephemeral: Some(firewalled),
                ..crate::rpc::DhtConfig::default()
            },
            ..HyperDhtConfig::default()
        };

        let runtime = UdxRuntime::new().expect("runtime");
        let (_bs_task, bs, _bs_rx) = spawn(&runtime, local(vec![], false))
            .await
            .expect("spawn bootstrap");
        let bs_port = bs.local_port().await.expect("bootstrap port");

        let bootstrap = vec![format!("127.0.0.1:{bs_port}")];
        let (_task, handle, _rx) = spawn(&runtime, local(bootstrap, true))
            .await
            .expect("spawn announcer");
        handle.bootstrapped().await.expect("bootstrapped");

        let key_pair = KeyPair::generate();
        handle
            .announce(hash(&key_pair.public_key), &key_pair, &[])
            .await
            .expect("announce");

        let relays = handle.current_relays();
        assert!(!relays.is_empty(), "the bootstrap node should accept the announce");

        let ours = handle
            .server_socket()
            .await
            .expect("server socket")
            .expect("bound socket")
            .local_addr()
            .await
            .expect("local addr");
        for relay in &relays {
            assert_eq!(relay.relay_address.port, bs_port);
            assert_eq!(relay.peer_address.host, "127.0.0.1");
            assert_eq!(
                relay.peer_address.port,
                ours.port(),
                "peer_address must be our own address as the relay saw it"
            );
        }
        assert_eq!(
            handle.current_relay_addresses(),
            relays.iter().map(|r| r.relay_address.clone()).collect::<Vec<_>>()
        );

        let _ = handle.destroy().await;
        let _ = bs.destroy().await;
    }
}

#[cfg(test)]
mod passive_holepunch_helper_tests {
    use super::*;
    use crate::hyperdht_messages::{
        decode_holepunch_msg_from_bytes, FIREWALL_CONSISTENT, FIREWALL_OPEN,
    };
    use crate::messages::Ipv4Peer;
    use crate::secure_payload::SecurePayload;
    use libudx::UdxRuntime;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn passive_holepunch_helper_roundtrip() {
        let holepunch_secret: [u8; 32] = [7u8; 32];

        let incoming_hp = HolepunchPayload {
            error: 0,
            firewall: FIREWALL_CONSISTENT,
            round: 0,
            connected: false,
            punching: true,
            addresses: Some(vec![Ipv4Peer {
                host: "10.0.0.1".to_string(),
                port: 5000,
            }]),
            remote_address: None,
            token: Some([0x42u8; 32]),
            remote_token: None,
        };

        let sp_sender = SecurePayload::new(holepunch_secret);
        let incoming_payload = sp_sender.encrypt(&incoming_hp).expect("encrypt incoming");

        let pool = SocketPool::new("0.0.0.0".to_string());
        let runtime = UdxRuntime::new().expect("UdxRuntime");
        let peer_addr = Ipv4Peer {
            host: "1.2.3.4".to_string(),
            port: 9876,
        };

        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let result = build_passive_holepunch_reply(
            FIREWALL_OPEN,
            &pool,
            &runtime,
            &peer_addr,
            holepunch_secret,
            &incoming_payload,
            0,
            event_tx,
            None,
        )
        .await
        .expect("build_passive_holepunch_reply should succeed");

        assert!(result.remote_hp.punching, "remote_hp.punching should be true");
        assert_eq!(
            result.remote_hp.token,
            Some([0x42u8; 32]),
            "remote_hp.token should be present"
        );

        let decoded_msg =
            decode_holepunch_msg_from_bytes(&result.reply_bytes).expect("decode reply_bytes");

        let decoded_hp = result
            .payload
            .decrypt(&decoded_msg.payload)
            .expect("decrypt reply payload");

        assert!(!decoded_hp.connected, "decoded_hp.connected should be false");
        assert!(decoded_hp.punching, "decoded_hp.punching should be true");
        assert_eq!(
            decoded_hp.remote_token,
            Some([0x42u8; 32]),
            "remote_token should be echoed in reply"
        );

        assert!(
            result.puncher.primary_socket().is_some(),
            "puncher should have a primary socket"
        );
    }
}

/// The client side of the node's randomized-punch limit: the dial's
/// reservation, its final-round check, and the passive reply's binding.
#[cfg(test)]
mod dial_random_punch_tests {
    use super::*;
    use crate::hyperdht_messages::FIREWALL_RANDOM;

    fn final_reply(error: u64, punching: bool) -> HolepunchPayload {
        HolepunchPayload {
            error,
            firewall: FIREWALL_RANDOM,
            round: 3,
            connected: false,
            punching,
            addresses: Some(vec![Ipv4Peer { host: "203.0.113.7".into(), port: 49737 }]),
            remote_address: None,
            token: None,
            remote_token: None,
        }
    }

    /// A dial to a peer behind a random-class NAT shares the node's slot:
    /// while another punch holds it, the dial gives up and opens nothing,
    /// and with the slot free it goes on.
    #[tokio::test]
    async fn dial_gives_up_while_the_nodes_slot_is_taken() {
        let rt = UdxRuntime::new().expect("runtime");
        let cfg = HyperDhtConfig {
            dht: crate::rpc::DhtConfig {
                bootstrap: vec![],
                ephemeral: Some(true),
                ..crate::rpc::DhtConfig::default()
            },
            ..HyperDhtConfig::default()
        };
        let (_task, handle, _rx) = spawn(&rt, cfg).await.expect("spawn");
        let pool = SocketPool::new("127.0.0.1".into());
        let other_punch = handle
            .dht()
            .random_punch_gate()
            .try_acquire()
            .expect("an idle node admits a punch");

        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut dial = handle
            .open_dial_puncher(&pool, &rt, FIREWALL_RANDOM, event_tx)
            .await
            .expect("dial puncher");
        assert!(matches!(reserve_dial_punch(&mut dial), Err(HyperDhtError::HolepunchFailed)));

        drop(other_punch);
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut dial = handle
            .open_dial_puncher(&pool, &rt, FIREWALL_RANDOM, event_tx)
            .await
            .expect("dial puncher");
        assert!(reserve_dial_punch(&mut dial).is_ok());

        let _ = handle.destroy().await;
    }

    /// The dial ends on a final-round reply that declines the punch.
    #[test]
    fn final_round_ends_on_try_later_and_goes_on_otherwise() {
        assert!(check_final_round_reply(&final_reply(ERROR_NONE, true)).is_ok());
        // As the swarm server answers a round it refuses.
        assert!(matches!(
            check_final_round_reply(&final_reply(ERROR_TRY_LATER, false)),
            Err(HyperDhtError::HolepunchFailed)
        ));
        // An error ends the dial even from a server that says it is punching.
        assert!(matches!(
            check_final_round_reply(&final_reply(ERROR_TRY_LATER, true)),
            Err(HyperDhtError::HolepunchFailed)
        ));
    }

    /// A passive puncher built for a node draws on that node's one slot:
    /// while another punch holds it, the puncher cannot reserve it.
    #[tokio::test]
    async fn passive_reply_puncher_is_bound_to_the_nodes_slot() {
        let rt = UdxRuntime::new().expect("runtime");
        let cfg = HyperDhtConfig {
            dht: crate::rpc::DhtConfig {
                bootstrap: vec![],
                ephemeral: Some(true),
                ..crate::rpc::DhtConfig::default()
            },
            ..HyperDhtConfig::default()
        };
        let (_task, handle, _rx) = spawn(&rt, cfg).await.expect("spawn");
        let pool = SocketPool::new("127.0.0.1".into());
        let secret = [3u8; 32];
        let client = Ipv4Peer { host: "127.0.0.1".into(), port: 40000 };
        let incoming = SecurePayload::new(secret)
            .encrypt(&HolepunchPayload {
                error: 0,
                firewall: FIREWALL_RANDOM,
                round: 0,
                connected: false,
                punching: true,
                addresses: Some(vec![client.clone()]),
                remote_address: None,
                token: Some([9u8; 32]),
                remote_token: None,
            })
            .expect("encrypt");
        let other_punch = handle
            .dht()
            .random_punch_gate()
            .try_acquire()
            .expect("an idle node admits a punch");

        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut reply = build_passive_holepunch_reply(
            FIREWALL_RANDOM,
            &pool,
            &rt,
            &client,
            secret,
            &incoming,
            7,
            event_tx,
            Some(handle.dht()),
        )
        .await
        .expect("passive reply");
        assert!(!reply.puncher.reserve_random_punch(), "the node's slot is taken");

        drop(other_punch);
        assert!(reply.puncher.reserve_random_punch(), "free again once the other punch ends");

        let _ = handle.destroy().await;
    }
}

/// A dial's final holepunch round. The server here answers the dial's
/// handshake and probe rounds as a holepunchable server does, then answers
/// the final, punching round as each test needs. The dial may punch only on a
/// final reply that decodes, decrypts, carries no error, says the server is
/// punching and gives an address to punch at, as in Node's `connect.js`, and
/// never sends that round when both it and the server are behind NATs that
/// give each destination a new port, or when its probe rounds leave either
/// firewall unknown. What the probe rounds tell the dial about its own NAT
/// decides what that round says.
#[cfg(test)]
mod dial_final_reply_tests {
    use super::*;
    use crate::hyperdht_messages::{
        decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, encode_handshake_to_bytes,
        encode_holepunch_msg_to_bytes, FIREWALL_CONSISTENT, FIREWALL_RANDOM, MODE_REPLY,
    };
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    /// Well inside the dial's 30 s punch deadline and the 10 s a consistent
    /// probe runs for, and well past what a dial on loopback takes to reach
    /// its final round.
    const QUICK: Duration = Duration::from_secs(5);

    /// Well past the waits a dial's probing can hold, 1 s after each of its
    /// four probe replies when they say the server's firewall is unknown and
    /// 2 s for NAT sampling pings that nobody answers, and well inside the
    /// 30 s punch deadline that a dial which went on to punch would wait out.
    const PAST_PROBING: Duration = Duration::from_secs(10);

    /// A documentation address (RFC 5737), which is not routed.
    fn unroutable() -> Ipv4Peer {
        Ipv4Peer { host: "192.0.2.1".into(), port: 9 }
    }

    fn address_of(socket: &UdpSocket) -> Ipv4Peer {
        let addr = socket.local_addr().expect("local address");
        Ipv4Peer { host: addr.ip().to_string(), port: addr.port() }
    }

    /// Whether a datagram, such as a holepunch probe, reaches `socket` within
    /// `wait`.
    async fn probed(socket: &UdpSocket, wait: Duration) -> bool {
        let mut buf = [0u8; 256];
        matches!(timeout(wait, socket.recv_from(&mut buf)).await, Ok(Ok(_)))
    }

    /// The source ports of the datagrams that reach `socket` within `wait`,
    /// gathered until `enough` of them differ.
    async fn probe_sources(
        socket: &UdpSocket,
        wait: Duration,
        enough: usize,
    ) -> std::collections::BTreeSet<u16> {
        let mut sources = std::collections::BTreeSet::new();
        let mut buf = [0u8; 256];
        let _ = timeout(wait, async {
            while sources.len() < enough {
                if let Ok((_, from)) = socket.recv_from(&mut buf).await {
                    sources.insert(from.port());
                }
            }
        })
        .await;
        sources
    }

    fn loopback_node() -> crate::rpc::DhtConfig {
        crate::rpc::DhtConfig {
            bootstrap: vec![],
            host: "127.0.0.1".into(),
            ephemeral: Some(true),
            firewalled: false,
            ..crate::rpc::DhtConfig::default()
        }
    }

    /// How the server answers the final, punching round.
    #[derive(Clone, Copy)]
    enum FinalReply {
        /// A reply that carries no value.
        Withheld,
        /// A reply whose payload does not decrypt.
        Garbled,
        /// A reply that says the server is not punching.
        NotPunching,
        Punching { firewall: u64 },
        /// A punching reply from behind a consistent NAT, with no address
        /// list.
        AddressesOmitted,
        /// A punching reply from behind a consistent NAT, with an empty
        /// address list.
        AddressesEmpty,
    }

    struct Server {
        addr: SocketAddr,
        public_key: [u8; 32],
        node: ServerNode,
        /// Each holepunch round the dial sent, as the server decrypted it.
        rounds: Arc<Mutex<Vec<HolepunchPayload>>>,
    }

    /// What answers the dial for a [`Server`].
    enum ServerNode {
        Dht(DhtHandle),
        /// A socket task that answers as a DHT node, with replies of its own
        /// making.
        StandIn(JoinHandle<()>),
    }

    impl Server {
        fn rounds(&self) -> Vec<HolepunchPayload> {
            self.rounds.lock().expect("rounds lock").clone()
        }

        async fn destroy(&self) {
            match &self.node {
                ServerNode::Dht(dht) => {
                    let _ = dht.destroy().await;
                }
                ServerNode::StandIn(task) => task.abort(),
            }
        }
    }

    /// How the server answers the dial's probe rounds: behind which firewall,
    /// and whether its replies list its address.
    #[derive(Clone, Copy)]
    struct Probes {
        firewall: u64,
        addressed: bool,
    }

    /// A server that answers the dial's handshake as a relayed server with a
    /// holepunch relay, and its probe rounds with replies that echo the dial's
    /// token and give `punch_at` as its address, behind `probe_firewall`. The
    /// final round it answers as `last` says.
    async fn server(
        rt: &UdxRuntime,
        probe_firewall: u64,
        punch_at: Ipv4Peer,
        last: FinalReply,
    ) -> Server {
        let probes = Probes { firewall: probe_firewall, addressed: true };
        server_answering(rt, probes, punch_at, last).await
    }

    /// A [`server`] whose probe replies are as `probes` says.
    async fn server_answering(
        rt: &UdxRuntime,
        probes: Probes,
        punch_at: Ipv4Peer,
        last: FinalReply,
    ) -> Server {
        let (_task, dht) = crate::rpc::spawn(rt, loopback_node()).await.expect("spawn server");
        let mut requests = dht.subscribe_requests().await.expect("subscribe");
        let port = dht.local_port().await.expect("server port");
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let key_pair = KeyPair::generate();
        let public_key = key_pair.public_key;
        let rounds = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&rounds);
        tokio::spawn(async move {
            let mut secret = None;
            while let Some(mut req) = requests.recv().await {
                let value = req.value.take().unwrap_or_default();
                let reply = match req.command {
                    PEER_HANDSHAKE => {
                        let (reply, holepunch_secret) = answer_handshake(&key_pair, &value, addr);
                        secret = Some(holepunch_secret);
                        Some(reply)
                    }
                    PEER_HOLEPUNCH => secret.and_then(|s| {
                        seen.lock().expect("rounds lock").push(read_round(s, &value));
                        answer_round(s, &value, probes, &punch_at, last)
                    }),
                    _ => None,
                };
                req.reply(reply);
            }
        });
        Server { addr, public_key, node: ServerNode::Dht(dht), rounds }
    }

    /// A [`server_answering`] whose replies say the dial was seen at
    /// `seen_at`, as a relay on the far side of the dial's NAT reports it.
    /// It answers only the dial's handshake and holepunch rounds, and gives
    /// no node id, so the dial never samples its NAT from this node.
    async fn server_seeing_dial_at(
        seen_at: Ipv4Peer,
        probes: Probes,
        punch_at: Ipv4Peer,
        last: FinalReply,
    ) -> Server {
        use crate::messages::{decode_message, encode_response_to_bytes, Message, Response};

        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("server socket");
        let addr = socket.local_addr().expect("server address");
        let key_pair = KeyPair::generate();
        let public_key = key_pair.public_key;
        let rounds = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&rounds);
        let task = tokio::spawn(async move {
            let mut secret = None;
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let Ok(Message::Request(req)) = decode_message(&buf[..len]) else {
                    continue;
                };
                let value = req.value.unwrap_or_default();
                let reply = match (req.internal, req.command) {
                    (false, PEER_HANDSHAKE) => {
                        let (reply, holepunch_secret) = answer_handshake(&key_pair, &value, addr);
                        secret = Some(holepunch_secret);
                        Some(reply)
                    }
                    (false, PEER_HOLEPUNCH) => secret.and_then(|s| {
                        seen.lock().expect("rounds lock").push(read_round(s, &value));
                        answer_round(s, &value, probes, &punch_at, last)
                    }),
                    _ => continue,
                };
                let response = Response {
                    tid: req.tid,
                    to: seen_at.clone(),
                    id: None,
                    token: None,
                    closer_nodes: vec![],
                    error: 0,
                    value: reply,
                };
                let bytes = encode_response_to_bytes(&response).expect("encode response");
                let _ = socket.send_to(&bytes, from).await;
            }
        });
        Server { addr, public_key, node: ServerNode::StandIn(task), rounds }
    }

    /// The reply to the dial's handshake, and the holepunch secret it shares
    /// with the dial. Its peer address marks the handshake relayed, and being
    /// on another host keeps the dial from taking the server for one on its
    /// own host and connecting directly.
    fn answer_handshake(key_pair: &KeyPair, value: &[u8], relay: SocketAddr) -> (Vec<u8>, [u8; 32]) {
        let hello = decode_handshake_from_bytes(value).expect("a handshake");
        let mut nw = NoiseWrap::new_responder(key_pair.to_noise_keypair());
        nw.recv(&hello.noise).expect("the dial's noise");
        let noise = nw
            .send(&NoisePayload {
                version: 1,
                error: ERROR_NONE,
                firewall: FIREWALL_CONSISTENT,
                holepunch: Some(HolepunchInfo {
                    id: 1,
                    relays: vec![RelayInfo {
                        relay_address: Ipv4Peer { host: relay.ip().to_string(), port: relay.port() },
                        peer_address: unroutable(),
                    }],
                }),
                addresses4: vec![],
                addresses6: vec![],
                udx: Some(UdxInfo { version: 1, reusable_socket: true, id: 1, seq: 0 }),
                secret_stream: Some(SecretStreamInfo { version: 1 }),
                relay_through: None,
                relay_addresses: None,
            })
            .expect("server noise");
        let secret = nw.finalize().expect("finalize").holepunch_secret;
        let reply = HandshakeMessage {
            mode: MODE_REPLY,
            noise,
            peer_address: Some(unroutable()),
            relay_address: None,
        };
        (encode_handshake_to_bytes(&reply).expect("encode handshake reply"), secret)
    }

    /// One of the dial's holepunch rounds, decrypted.
    fn read_round(secret: [u8; 32], value: &[u8]) -> HolepunchPayload {
        let msg = decode_holepunch_msg_from_bytes(value).expect("a holepunch round");
        SecurePayload::new(secret).decrypt(&msg.payload).expect("the dial's round decrypts")
    }

    /// The reply to one of the dial's holepunch rounds, or none for a
    /// withheld one.
    fn answer_round(
        secret: [u8; 32],
        value: &[u8],
        probes: Probes,
        punch_at: &Ipv4Peer,
        last: FinalReply,
    ) -> Option<Vec<u8>> {
        let msg = decode_holepunch_msg_from_bytes(value).expect("a holepunch round");
        let sp = SecurePayload::new(secret);
        let round = sp.decrypt(&msg.payload).expect("the dial's round decrypts");
        let answer = |punching: bool, firewall: u64, addresses: Option<Vec<Ipv4Peer>>| {
            sp.encrypt(&HolepunchPayload {
                error: ERROR_NONE,
                firewall,
                round: round.round,
                connected: false,
                punching,
                addresses,
                remote_address: None,
                token: Some([7u8; 32]),
                remote_token: round.token,
            })
            .expect("encrypt")
        };
        let at = || Some(vec![punch_at.clone()]);
        let probe_at = if probes.addressed { at() } else { None };
        let payload = match (round.punching, last) {
            (false, _) => answer(false, probes.firewall, probe_at),
            (true, FinalReply::Withheld) => return None,
            (true, FinalReply::Garbled) => vec![0x5a; 64],
            (true, FinalReply::NotPunching) => answer(false, probes.firewall, probe_at),
            (true, FinalReply::Punching { firewall }) => answer(true, firewall, at()),
            (true, FinalReply::AddressesOmitted) => answer(true, FIREWALL_CONSISTENT, None),
            (true, FinalReply::AddressesEmpty) => answer(true, FIREWALL_CONSISTENT, Some(vec![])),
        };
        let reply = HolepunchMessage {
            mode: MODE_REPLY,
            id: msg.id,
            payload,
            peer_address: Some(punch_at.clone()),
        };
        Some(encode_holepunch_msg_to_bytes(&reply).expect("encode holepunch reply"))
    }

    /// DHT nodes on loopback, and a firewalled node that knows them: its dial
    /// puncher samples its own address from them and finds its NAT
    /// consistent, as behind a typical home router, or, from
    /// [`Net::behind_random_nat`]'s nodes, random-class, or, from
    /// [`Net::with_silent_nodes`]' nodes, nothing at all.
    struct Net {
        rt: UdxRuntime,
        samplers: Vec<DhtHandle>,
        nat_nodes: Vec<JoinHandle<()>>,
        dialer: HyperDhtHandle,
        _dialer_events: mpsc::UnboundedReceiver<ServerEvent>,
    }

    /// The ports one socket on a network behind a port-randomizing VPN exit
    /// was seen at: by the three public bootstrap nodes (`peeroxide ping`),
    /// and by one of two relays in a live `cp recv`.
    const SEEN_AT_PORTS: [u16; crate::nat::NAT_MIN_SAMPLES as usize] =
        [56994, 62589, 17911, 19597];

    /// The port a NAT that keeps one public port for a socket, whatever the
    /// destination, shows the dialer's packets at.
    const CONSISTENT_NAT_PORT: u16 = 37214;

    /// Where a node on the far side of the dialer's NAT sees a packet the
    /// NAT sent from `port`: its public host is a documentation address
    /// (RFC 5737).
    fn behind_nat_at(port: u16) -> Ipv4Peer {
        Ipv4Peer { host: "203.0.113.7".into(), port }
    }

    /// A DHT node that answers every request as a node sees one sent through
    /// the dialer's NAT, at `seen_at_port`.
    async fn node_seeing_dialer_at(seen_at_port: u16) -> (u16, JoinHandle<()>) {
        use crate::messages::{decode_message, encode_response_to_bytes, Message, Response};

        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("node socket");
        let port = socket.local_addr().expect("node address").port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let Ok(Message::Request(req)) = decode_message(&buf[..len]) else {
                    continue;
                };
                let reply = Response {
                    tid: req.tid,
                    to: behind_nat_at(seen_at_port),
                    id: None,
                    token: None,
                    closer_nodes: vec![],
                    error: 0,
                    value: None,
                };
                let bytes = encode_response_to_bytes(&reply).expect("encode response");
                let _ = socket.send_to(&bytes, from).await;
            }
        });
        (port, task)
    }

    impl Net {
        async fn new() -> Self {
            let rt = UdxRuntime::new().expect("runtime");
            let mut samplers = Vec::new();
            let mut ports = Vec::new();
            for _ in 0..crate::nat::NAT_MIN_SAMPLES {
                let (_task, node) = crate::rpc::spawn(&rt, loopback_node()).await.expect("spawn node");
                ports.push(node.local_port().await.expect("node port"));
                samplers.push(node);
            }
            Self::knowing(rt, samplers, Vec::new(), &ports).await
        }

        /// A dialer whose nodes each see it at another port, as behind a VPN
        /// exit that maps every destination to a new port.
        async fn behind_random_nat() -> Self {
            let rt = UdxRuntime::new().expect("runtime");
            let mut nat_nodes = Vec::new();
            let mut ports = Vec::new();
            for seen_at in SEEN_AT_PORTS {
                let (port, task) = node_seeing_dialer_at(seen_at).await;
                ports.push(port);
                nat_nodes.push(task);
            }
            Self::knowing(rt, Vec::new(), nat_nodes, &ports).await
        }

        /// A dialer behind a NAT that keeps one public port for its socket,
        /// known to two nodes: one sample short of the three its NAT is
        /// classified from.
        async fn behind_consistent_nat_with_two_nodes() -> Self {
            let rt = UdxRuntime::new().expect("runtime");
            let mut nat_nodes = Vec::new();
            let mut ports = Vec::new();
            for _ in 0..2 {
                let (port, task) = node_seeing_dialer_at(CONSISTENT_NAT_PORT).await;
                ports.push(port);
                nat_nodes.push(task);
            }
            Self::knowing(rt, Vec::new(), nat_nodes, &ports).await
        }

        /// A dialer whose nodes never answer, as nodes gone from the network
        /// while still in its routing table: its dial puncher gets no sample
        /// of its own address from them, and the one relay's probe replies
        /// give it one, too few to classify its NAT.
        async fn with_silent_nodes() -> Self {
            let rt = UdxRuntime::new().expect("runtime");
            let mut silent = Vec::new();
            let mut ports = Vec::new();
            for _ in 0..crate::nat::NAT_MIN_SAMPLES {
                let socket = UdpSocket::bind("127.0.0.1:0").await.expect("node socket");
                ports.push(socket.local_addr().expect("node address").port());
                // Bound but never read, so pings to it go unanswered rather
                // than fail at once.
                silent.push(tokio::spawn(async move {
                    let _socket = socket;
                    std::future::pending::<()>().await;
                }));
            }
            Self::knowing(rt, Vec::new(), silent, &ports).await
        }

        /// A firewalled dialer whose routing table holds the loopback nodes
        /// at `ports`, the nodes its dial puncher samples from.
        async fn knowing(
            rt: UdxRuntime,
            samplers: Vec<DhtHandle>,
            nat_nodes: Vec<JoinHandle<()>>,
            ports: &[u16],
        ) -> Self {
            let cfg = HyperDhtConfig {
                dht: crate::rpc::DhtConfig { firewalled: true, ..loopback_node() },
                ..HyperDhtConfig::default()
            };
            let (_task, dialer, events) = spawn(&rt, cfg).await.expect("spawn dialer");
            for &port in ports {
                dialer.dht().insert_node_for_test(crate::routing_table::Node {
                    id: rand::random(),
                    host: "127.0.0.1".into(),
                    port,
                    token: None,
                    added_tick: 0,
                    seen_tick: 0,
                    pinged_tick: 0,
                    down_hints: 0,
                });
            }
            Self { rt, samplers, nat_nodes, dialer, _dialer_events: events }
        }

        async fn dial(&self, server: &Server) -> Result<PeerConnection, HyperDhtError> {
            self.dialer
                .connect_to(&KeyPair::generate(), server.public_key, server.addr, &self.rt)
                .await
        }

        /// Whether the dialing node's randomized-punch slot is free now, with
        /// no interval running.
        fn slot_is_free(&self) -> bool {
            self.dialer.dht().random_punch_gate().try_acquire().is_some()
        }

        async fn destroy(self, server: Server) {
            let _ = self.dialer.destroy().await;
            server.destroy().await;
            for node in &self.samplers {
                let _ = node.destroy().await;
            }
            for node in &self.nat_nodes {
                node.abort();
            }
        }
    }

    /// A final reply that carries no value ends the dial at once, and the
    /// slot the dial reserved for a randomized punch is free, with no
    /// interval, where the dial used to punch on what the probe rounds said.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_final_reply_is_withheld() {
        let net = Net::new().await;
        let server = server(&net.rt, FIREWALL_RANDOM, unroutable(), FinalReply::Withheld).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        assert!(net.slot_is_free(), "the dial's slot is free, with no interval");
        net.destroy(server).await;
    }

    /// A final reply that does not decrypt ends the dial at once, with no
    /// probe sent to the address the probe rounds gave.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_final_reply_does_not_decrypt() {
        let net = Net::new().await;
        let probes = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
        let server =
            server(&net.rt, FIREWALL_CONSISTENT, address_of(&probes), FinalReply::Garbled).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::SecurePayload(_))));
        assert!(!probed(&probes, Duration::from_secs(1)).await, "no probe sent");
        net.destroy(server).await;
    }

    /// A final reply that says the server is not punching ends the dial at
    /// once, with no probe sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_final_reply_is_not_punching() {
        let net = Net::new().await;
        let probes = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
        let server =
            server(&net.rt, FIREWALL_CONSISTENT, address_of(&probes), FinalReply::NotPunching)
                .await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        assert!(!probed(&probes, Duration::from_secs(1)).await, "no probe sent");
        net.destroy(server).await;
    }

    /// A punching final reply with no address list ends the dial at once, and
    /// the slot the dial reserved while the server looked randomized is free,
    /// with no interval. Kept, the probe rounds' random firewall and address
    /// would have the dial spray probes until its deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_final_reply_omits_its_addresses() {
        let net = Net::new().await;
        let server =
            server(&net.rt, FIREWALL_RANDOM, unroutable(), FinalReply::AddressesOmitted).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        assert!(net.slot_is_free(), "the dial's slot is free, with no interval");
        net.destroy(server).await;
    }

    /// A punching final reply with an empty address list ends the dial at
    /// once, with its slot free, rather than leaving a punch with nothing to
    /// probe to wait out the deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_final_reply_gives_no_address() {
        let net = Net::new().await;
        let server =
            server(&net.rt, FIREWALL_RANDOM, unroutable(), FinalReply::AddressesEmpty).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        assert!(net.slot_is_free(), "the dial's slot is free, with no interval");
        net.destroy(server).await;
    }

    /// A final reply that says the server is punching lets the dial punch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_punches_on_a_valid_final_reply() {
        let net = Net::new().await;
        let probes = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
        let last = FinalReply::Punching { firewall: FIREWALL_CONSISTENT };
        let server = server(&net.rt, FIREWALL_CONSISTENT, address_of(&probes), last).await;

        {
            let dial = net.dial(&server);
            tokio::pin!(dial);
            tokio::select! {
                dialed = &mut dial => panic!("the dial ended without punching: {:?}", dialed.err()),
                probed = probed(&probes, QUICK) => assert!(probed, "the dial's probe reaches the server"),
            }
        }
        net.destroy(server).await;
    }

    /// A final reply that moves the server from a random-class NAT to a
    /// consistent one makes the punch a consistent one, so the slot the dial
    /// reserved while the server looked randomized is free, with no interval,
    /// while it probes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_final_reply_switching_to_consistent_frees_the_nodes_slot() {
        let net = Net::new().await;
        let probes = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
        let last = FinalReply::Punching { firewall: FIREWALL_CONSISTENT };
        let server = server(&net.rt, FIREWALL_RANDOM, address_of(&probes), last).await;

        {
            let dial = net.dial(&server);
            tokio::pin!(dial);
            tokio::select! {
                dialed = &mut dial => panic!("the dial ended without punching: {:?}", dialed.err()),
                probed = probed(&probes, QUICK) => {
                    assert!(probed, "the dial's probe reaches the server");
                    assert!(net.slot_is_free(), "the slot is free, with no interval, while it probes");
                }
            }
        }
        net.destroy(server).await;
    }

    /// A dial from behind a port-randomizing NAT to a server behind one ends
    /// on the server's first probe reply, as Node's `probeRound` does with
    /// `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`: neither side can tell where the
    /// other's NAT will map its next packet, so no punch can land. It sends
    /// no more probe rounds, never asks the server to punch, tells it the
    /// holepunch is aborted and leaves the node's randomized-punch slot free,
    /// where it used to punch and wait out its 30 s deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_between_two_random_nats_ends_before_punching() {
        let net = Net::behind_random_nat().await;
        let last = FinalReply::Punching { firewall: FIREWALL_RANDOM };
        let server = server(&net.rt, FIREWALL_RANDOM, unroutable(), last).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        let sent: Vec<_> = server.rounds().iter().map(|r| (r.punching, r.error)).collect();
        assert_eq!(
            sent,
            [(false, ERROR_NONE), (false, ERROR_ABORTED)],
            "the dial's rounds (punching, error) are not one probe, then the abort"
        );
        assert!(net.slot_is_free(), "the dial's slot is free, with no interval");
        net.destroy(server).await;
    }

    /// A random-class server whose probe replies list no address still gives
    /// its firewall, as Node's `updateHolepunch` reads it, so a dial from
    /// behind a random-class NAT ends on the first reply and never asks it to
    /// punch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_between_two_random_nats_ends_when_probe_replies_list_no_address() {
        let net = Net::behind_random_nat().await;
        let probes = Probes { firewall: FIREWALL_RANDOM, addressed: false };
        let last = FinalReply::Punching { firewall: FIREWALL_RANDOM };
        let server = server_answering(&net.rt, probes, unroutable(), last).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        let rounds = server.rounds();
        assert!(!rounds.iter().any(|r| r.punching), "the dial asked the server to punch");
        assert_eq!(rounds.last().map(|r| r.error), Some(ERROR_ABORTED));
        net.destroy(server).await;
    }

    /// A server whose probe replies said consistent and whose final reply says
    /// random leaves a dial from behind a random-class NAT with a pair no
    /// punch can join: the dial ends at once, tells the server the holepunch
    /// is aborted and frees the slot it reserved, with no interval, where it
    /// used to wait out its 30 s deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_final_reply_makes_both_nats_random() {
        let net = Net::behind_random_nat().await;
        let probes = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
        let last = FinalReply::Punching { firewall: FIREWALL_RANDOM };
        let server = server(&net.rt, FIREWALL_CONSISTENT, address_of(&probes), last).await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without waiting");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        assert_eq!(server.rounds().last().map(|r| r.error), Some(ERROR_ABORTED));
        assert!(net.slot_is_free(), "the dial's slot is free, with no interval");
        net.destroy(server).await;
    }

    /// A server whose every probe reply says its firewall is unknown leaves
    /// the dial no punch to choose: as Node's `probeRound` does with
    /// `HOLEPUNCH_PROBE_TIMEOUT`, it ends after its probe rounds, never asks
    /// the server to punch and tells it the holepunch is aborted, where it
    /// used to send its final round and wait out its 30 s punch deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_the_servers_firewall_stays_unknown() {
        let net = Net::new().await;
        let last = FinalReply::Punching { firewall: FIREWALL_CONSISTENT };
        let server = server(&net.rt, FIREWALL_UNKNOWN, unroutable(), last).await;

        let dialed =
            timeout(PAST_PROBING, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        let rounds = server.rounds();
        assert!(!rounds.iter().any(|r| r.punching), "the dial asked the server to punch");
        assert_eq!(rounds.last().map(|r| r.error), Some(ERROR_ABORTED));
        net.destroy(server).await;
    }

    /// A dial whose nodes never answer its NAT sampling cannot classify its
    /// own NAT after its probe rounds, so it ends there, as Node's
    /// `probeRound` does with `HOLEPUNCH_PROBE_TIMEOUT`, rather than ask a
    /// server behind a consistent NAT to punch and wait out its deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_ends_when_its_own_nat_stays_unknown() {
        let net = Net::with_silent_nodes().await;
        let last = FinalReply::Punching { firewall: FIREWALL_CONSISTENT };
        let server = server(&net.rt, FIREWALL_CONSISTENT, unroutable(), last).await;

        let dialed =
            timeout(PAST_PROBING, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        let rounds = server.rounds();
        assert!(!rounds.iter().any(|r| r.punching), "the dial asked the server to punch");
        assert_eq!(rounds.last().map(|r| r.error), Some(ERROR_ABORTED));
        net.destroy(server).await;
    }

    /// A dial from behind a port-randomizing NAT to a server behind a
    /// consistent one still punches, from birthday sockets, as Node's
    /// `holepuncher.js` does: only a pair random on both sides is given up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_from_a_random_nat_to_a_consistent_one_punches() {
        let net = Net::behind_random_nat().await;
        let probes = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
        let last = FinalReply::Punching { firewall: FIREWALL_CONSISTENT };
        let server = server(&net.rt, FIREWALL_CONSISTENT, address_of(&probes), last).await;

        {
            let dial = net.dial(&server);
            tokio::pin!(dial);
            tokio::select! {
                dialed = &mut dial => panic!("the dial ended without punching: {:?}", dialed.err()),
                sources = probe_sources(&probes, QUICK, 2) => assert!(
                    sources.len() >= 2,
                    "the dial's probes did not come from birthday sockets: {sources:?}"
                ),
            }
        }
        net.destroy(server).await;
    }

    /// A probe reply's `to`, the dialer's own address as the relay saw it, is
    /// one of the dial's NAT samples, as in Node's `probeRound`
    /// (`nat.add(reply.to, reply.from)`); the server's address is not. Two
    /// nodes and the relay see the dialer at one public
    /// port, so the relay's reading is the third sample, which finds the
    /// dial's NAT consistent: the dial stops probing after one round and
    /// tells the server so when it asks it to punch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_probe_replys_reading_of_the_dialer_is_a_nat_sample() {
        let net = Net::behind_consistent_nat_with_two_nodes().await;
        let probes = Probes { firewall: FIREWALL_CONSISTENT, addressed: true };
        let server = server_seeing_dial_at(
            behind_nat_at(CONSISTENT_NAT_PORT),
            probes,
            unroutable(),
            FinalReply::Withheld,
        )
        .await;

        let dialed = timeout(QUICK, net.dial(&server)).await.expect("the dial ends without punching");
        assert!(matches!(dialed, Err(HyperDhtError::HolepunchFailed)));
        let sent: Vec<_> = server.rounds().iter().map(|r| (r.punching, r.firewall)).collect();
        assert_eq!(
            sent,
            [(false, FIREWALL_UNKNOWN), (true, FIREWALL_CONSISTENT)],
            "the dial's rounds (punching, its firewall) are not one probe before its NAT is \
             classified, then the punching round saying it is consistent"
        );
        net.destroy(server).await;
    }
}

/// `run_server`'s handshake state. A remote peer can complete handshakes with
/// fresh keys as fast as it likes, so the state for them must end with each
/// handshake's window and stay under a cap, and a round must be matched to
/// its handshake by the id the handshake's reply gave it, as Node's server
/// does, rather than by trying every secret held.
#[cfg(test)]
mod server_session_tests {
    use super::*;
    use crate::hyperdht_messages::{
        decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, FIREWALL_CONSISTENT,
        FIREWALL_RANDOM, MODE_FROM_CLIENT, MODE_FROM_RELAY, MODE_FROM_SECOND_RELAY,
        MODE_FROM_SERVER, MODE_REPLY,
    };
    use std::time::Duration;

    fn client_address() -> Ipv4Peer {
        Ipv4Peer { host: "127.0.0.1".into(), port: 40000 }
    }

    fn relay_address() -> Ipv4Peer {
        Ipv4Peer { host: "127.0.0.1".into(), port: 49737 }
    }

    /// Put a DHT node listening on loopback `port` in `dht`'s routing table,
    /// where a puncher's NAT sampling looks for nodes to ping.
    fn add_node(dht: &DhtHandle, port: u16) {
        dht.insert_node_for_test(crate::routing_table::Node {
            id: rand::random(),
            host: "127.0.0.1".into(),
            port,
            token: None,
            added_tick: 0,
            seen_tick: 0,
            pinged_tick: 0,
            down_hints: 0,
        });
    }

    /// A fresh client's first Noise message to the server `server_pk`, as a
    /// relay hands it on, with the client's side of the handshake.
    fn client_hello(server_pk: [u8; 32]) -> (NoiseWrap, HandshakeMessage) {
        let mut nw = NoiseWrap::new_initiator(KeyPair::generate().to_noise_keypair(), server_pk);
        let noise = nw
            .send(&NoisePayload {
                version: 1,
                error: ERROR_NONE,
                firewall: FIREWALL_CONSISTENT,
                holepunch: None,
                addresses4: vec![client_address()],
                addresses6: vec![],
                udx: Some(UdxInfo { version: 1, reusable_socket: false, id: 1, seq: 0 }),
                secret_stream: Some(SecretStreamInfo { version: 1 }),
                relay_through: None,
                relay_addresses: None,
            })
            .expect("client noise");
        let msg = HandshakeMessage {
            mode: MODE_FROM_RELAY,
            noise,
            peer_address: Some(client_address()),
            relay_address: None,
        };
        (nw, msg)
    }

    /// The holepunch id the server's reply names, and the holepunch secret
    /// the client derives from that reply.
    fn client_finish(mut nw: NoiseWrap, reply: &[u8]) -> (u64, [u8; 32]) {
        let reply = decode_handshake_from_bytes(reply).expect("decode handshake reply");
        let payload = nw.recv(&reply.noise).expect("server noise");
        let id = payload.holepunch.expect("the reply names a holepunch id").id;
        (id, nw.finalize().expect("finalize").holepunch_secret)
    }

    fn handshake(config: &ServerConfig, session: &mut ServerSession) -> (u64, [u8; 32]) {
        handshake_from(config, session, &Source::relayed())
    }

    /// A handshake as `handshake` makes, sent by the node `source` gives and
    /// naming its client, as a relay passes one on.
    fn handshake_from(
        config: &ServerConfig,
        session: &mut ServerSession,
        source: &Source,
    ) -> (u64, [u8; 32]) {
        let (nw, msg) = client_hello(config.key_pair.public_key);
        let msg = HandshakeMessage { peer_address: Some(source.client.clone()), ..msg };
        let reply = handle_server_handshake(config, session, msg, &source.from, None)
            .expect("the server answers the handshake");
        client_finish(nw, &reply)
    }

    /// A PEER_HOLEPUNCH round as `round` describes, naming handshake `id` and
    /// encrypted with `secret`, as the node `source` gives sends it naming
    /// its client, and the channel its answer comes on. The round lists the
    /// test client's loopback address whatever client host it names, as a
    /// client behind a NAT lists its own: nothing the server sends leaves
    /// loopback.
    fn round_event(
        id: u64,
        secret: [u8; 32],
        round: Round,
        source: &Source,
    ) -> (ServerEvent, oneshot::Receiver<Option<Vec<u8>>>) {
        let payload = SecurePayload::new(secret)
            .encrypt(&HolepunchPayload {
                error: ERROR_NONE,
                firewall: round.firewall,
                round: 0,
                connected: false,
                punching: round.punching,
                addresses: Some(vec![client_address()]),
                remote_address: None,
                token: Some(ROUND_TOKEN),
                remote_token: None,
            })
            .expect("encrypt round");
        let (reply_tx, reply_rx) = oneshot::channel();
        let event = ServerEvent::PeerHolepunch {
            msg: HolepunchMessage {
                mode: round.mode,
                id,
                payload,
                peer_address: Some(source.client.clone()),
            },
            from: source.from.clone(),
            peer_address: source.client.clone(),
            target: None,
            reply_tx,
        };
        (event, reply_rx)
    }

    /// Hand `session` a probe round for handshake `id` as `round_event`
    /// builds it, read with nothing waiting behind it, and the channel its
    /// answer comes on. No staging starts: a first round held stays waiting
    /// for one.
    fn hold_round(
        config: &ServerConfig,
        session: &mut ServerSession,
        id: u64,
        secret: [u8; 32],
        source: &Source,
    ) -> oneshot::Receiver<Option<Vec<u8>>> {
        let (event, answer) = round_event(id, secret, PROBE, source);
        receive(config, session, event, 0);
        answer
    }

    /// The holepunch secret the session holds for handshake `id`, while its
    /// window lasts.
    fn held_secret(session: &ServerSession, id: u64) -> Option<[u8; 32]> {
        let (_, index) = session.find(id)?;
        Some(session.handshakes[index].1.holepunch_secret)
    }

    /// The window is Node's: its server gives a handshake's puncher 10 s
    /// (`HANDSHAKE_INITIAL_TIMEOUT`) to start punching, and a Node client
    /// starts within it.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_is_held_under_its_id_for_ten_seconds() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let (first, first_secret) = handshake(&config, &mut session);
        let (second, second_secret) = handshake(&config, &mut session);
        assert_eq!(held_secret(&session, first), Some(first_secret));
        assert_eq!(held_secret(&session, second), Some(second_secret));

        tokio::time::advance(Duration::from_millis(9_999)).await;
        assert!(session.find(first).is_some(), "held until 10 s have passed");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(session.find(first).is_none(), "not held once 10 s have passed");
        session.retire();
        assert!(session.handshakes.is_empty(), "and its state is dropped");
    }

    /// A client sends a handshake left unanswered again, as Node's client
    /// and a dial do, and a Node client sends one through two relays. Every
    /// copy of the client's message gets the reply the first got, in the mode
    /// for the way it came, and holds no handshake of its own, as Node's
    /// server keys a handshake on the client's Noise message. Once the
    /// handshake's window has ended, a copy is a new handshake.
    #[tokio::test(start_paused = true)]
    async fn a_copy_of_a_held_handshake_gets_its_reply_and_holds_nothing_more() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let (nw, relayed) = client_hello(config.key_pair.public_key);
        let first =
            handle_server_handshake(&config, &mut session, relayed.clone(), &relay_address(), None)
                .expect("the server answers the handshake");
        let first_noise = decode_handshake_from_bytes(&first).expect("decode the reply").noise;

        let resent =
            handle_server_handshake(&config, &mut session, relayed.clone(), &relay_address(), None);
        assert_eq!(
            resent.as_ref(),
            Some(&first),
            "a copy through the same relay gets the same reply"
        );
        let other_relay = Ipv4Peer { host: "127.0.0.1".into(), port: 49738 };
        let through_other =
            handle_server_handshake(&config, &mut session, relayed.clone(), &other_relay, None);
        assert_eq!(through_other.as_ref(), Some(&first), "and a copy through another relay");

        let direct =
            HandshakeMessage { mode: MODE_FROM_CLIENT, peer_address: None, ..relayed.clone() };
        let direct_reply =
            handle_server_handshake(&config, &mut session, direct, &client_address(), None)
                .expect("a copy sent straight to the server is answered");
        let direct_reply = decode_handshake_from_bytes(&direct_reply).expect("decode the reply");
        assert_eq!(direct_reply.mode, MODE_REPLY, "in the mode for a request sent straight to it");
        assert_eq!(direct_reply.noise, first_noise, "with the same Noise reply");

        assert_eq!(session.handshakes.len(), 1, "the copies hold no handshake of their own");
        let (id, secret) = client_finish(nw, &first);
        assert_eq!(held_secret(&session, id), Some(secret), "the first handshake is held");
        let (next, _) = handshake(&config, &mut session);
        assert_eq!(next, id + 1, "and the copies took no id");

        tokio::time::advance(SERVER_HANDSHAKE_WINDOW).await;
        let late = handle_server_handshake(&config, &mut session, relayed, &relay_address(), None)
            .expect("a copy past the window is answered");
        let late_noise = decode_handshake_from_bytes(&late).expect("decode the reply").noise;
        assert_ne!(late_noise, first_noise, "as a new handshake");
        assert_eq!(
            session.handshakes.len(),
            1,
            "held in place of the handshakes whose window ended"
        );
    }

    /// Past its capacity the session drops the oldest handshake, so however
    /// many handshakes come it holds no more, and new ones are still answered.
    #[tokio::test]
    async fn past_its_capacity_the_session_drops_the_oldest_handshake() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, 3);
        let held: Vec<u64> = (0..3).map(|_| handshake(&config, &mut session).0).collect();
        let (newest, _) = handshake(&config, &mut session);
        assert!(session.find(held[0]).is_none(), "the oldest is dropped");
        for id in [held[1], held[2], newest] {
            assert!(session.find(id).is_some(), "the others are held");
        }

        for _ in 0..50 {
            handshake(&config, &mut session);
        }
        assert_eq!(session.handshakes.len(), 3, "never more than its capacity");
    }

    /// `serve` running on its own task, as `run_server` runs it, with a
    /// session of the given window and capacity.
    struct Server {
        key: [u8; 32],
        events: mpsc::UnboundedSender<ServerEvent>,
        task: JoinHandle<ServerSession>,
        dht: DhtHandle,
        _dht_task: JoinHandle<Result<(), DhtError>>,
        /// Nodes the server's DHT node pings to classify a puncher's NAT.
        samplers: Vec<DhtHandle>,
        _runtime: UdxRuntime,
    }

    /// What a client's PEER_HOLEPUNCH round says about it.
    #[derive(Clone, Copy)]
    struct Round {
        /// How the round reached the server.
        mode: u64,
        /// The client's NAT class.
        firewall: u64,
        /// Whether it asks the server to punch.
        punching: bool,
    }

    /// A round that only probes, from a client behind a consistent NAT,
    /// as a relay hands it on.
    const PROBE: Round =
        Round { mode: MODE_FROM_RELAY, firewall: FIREWALL_CONSISTENT, punching: false };

    /// A round asking a server to punch to a client behind a random NAT: a
    /// randomized punch.
    const RANDOM_PUNCH: Round =
        Round { mode: MODE_FROM_RELAY, firewall: FIREWALL_RANDOM, punching: true };

    /// The token a test client's round carries, which the server's reply
    /// gives back as its remote token.
    const ROUND_TOKEN: [u8; 32] = [9u8; 32];

    /// The two addresses a round gives the server: the node that sent it,
    /// and the client it names.
    struct Source {
        from: Ipv4Peer,
        client: Ipv4Peer,
    }

    impl Source {
        /// The test client's round as a relay on loopback passes it on.
        fn relayed() -> Self {
            Self { from: relay_address(), client: client_address() }
        }

        /// A round sent from a node at host `from`, naming a client at host
        /// `client`; a client sending its own round names its own host.
        fn new(from: &str, client: &str) -> Self {
            Self {
                from: Ipv4Peer { host: from.into(), port: 49737 },
                client: Ipv4Peer { host: client.into(), port: 40000 },
            }
        }
    }

    impl Server {
        async fn start(window: Duration, capacity: usize) -> Self {
            Self::start_with(window, capacity, false, 0).await
        }

        /// A server whose DHT node can ping as many loopback nodes as a NAT
        /// classification needs, so its punchers read their NAT as
        /// consistent, as a server's on an open network would.
        async fn start_sampled(window: Duration, capacity: usize) -> Self {
            Self::start_with(window, capacity, true, 0).await
        }

        /// A server with `held` of its places under the cap taken, as other
        /// punchers would take them, for as long as it runs.
        async fn start_with(
            window: Duration,
            capacity: usize,
            sampled: bool,
            held: usize,
        ) -> Self {
            let runtime = UdxRuntime::new().expect("runtime");
            let local = || DhtConfig {
                bootstrap: vec![],
                host: "127.0.0.1".into(),
                ephemeral: Some(true),
                ..DhtConfig::default()
            };
            let (dht_task, dht) = crate::rpc::spawn(&runtime, local()).await.expect("spawn dht");
            let mut samplers = Vec::new();
            if sampled {
                for _ in 0..crate::nat::NAT_MIN_SAMPLES {
                    let (_task, sampler) = crate::rpc::spawn(
                        &runtime,
                        DhtConfig { firewalled: false, ..local() },
                    )
                    .await
                    .expect("spawn sampler");
                    let port = sampler.local_port().await.expect("sampler port");
                    add_node(&dht, port);
                    samplers.push(sampler);
                }
            }
            let key_pair = KeyPair::generate();
            let key = key_pair.public_key;
            let config = ServerConfig::new(key_pair, FIREWALL_CONSISTENT);
            let (events, event_rx) = mpsc::unbounded_channel();
            let server_runtime = UdxRuntime::new().expect("server runtime");
            let server_dht = dht.clone();
            let task = tokio::spawn(async move {
                let mut session = ServerSession::new(window, capacity);
                let _held: Vec<OpenPuncher> =
                    (0..held).map(|_| OpenPuncher::new(&session.open_punchers)).collect();
                serve(event_rx, config, server_runtime, server_dht, &mut session).await;
                session
            });
            Self { key, events, task, dht, _dht_task: dht_task, samplers, _runtime: runtime }
        }

        /// Send the server a client's first handshake message, `msg`, as a
        /// relay hands it on, and the channel its answer comes on.
        fn send_hello(&self, msg: HandshakeMessage) -> oneshot::Receiver<Option<Vec<u8>>> {
            self.send_hello_from(msg, &Source::relayed())
        }

        /// Send `msg` as `send_hello` does, from the node `source` gives and
        /// naming its client.
        fn send_hello_from(
            &self,
            msg: HandshakeMessage,
            source: &Source,
        ) -> oneshot::Receiver<Option<Vec<u8>>> {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.events
                .send(ServerEvent::PeerHandshake {
                    msg: HandshakeMessage { peer_address: Some(source.client.clone()), ..msg },
                    from: source.from.clone(),
                    peer_address: Some(source.client.clone()),
                    target: None,
                    reply_tx,
                })
                .expect("server running");
            reply_rx
        }

        async fn handshake(&self) -> (u64, [u8; 32]) {
            self.handshake_from(&Source::relayed()).await
        }

        /// A handshake as `handshake` makes, sent by the node `source` gives
        /// and naming its client.
        async fn handshake_from(&self, source: &Source) -> (u64, [u8; 32]) {
            let (nw, msg) = client_hello(self.key);
            let reply = self
                .send_hello_from(msg, source)
                .await
                .expect("server answers")
                .expect("the server replies to the handshake");
            client_finish(nw, &reply)
        }

        /// A probe round naming handshake `id`, encrypted with `secret`, and
        /// the server's reply decrypted with `secret`, if it replied.
        async fn round(&self, id: u64, secret: [u8; 32]) -> Option<HolepunchPayload> {
            self.send_round(id, secret, PROBE).await.map(|(_, reply)| reply)
        }

        /// A round as `round` describes, naming handshake `id` and encrypted
        /// with `secret`, and the mode and decrypted payload of the server's
        /// reply, if it replied.
        async fn send_round(
            &self,
            id: u64,
            secret: [u8; 32],
            round: Round,
        ) -> Option<(u64, HolepunchPayload)> {
            self.send_round_from(id, secret, round, &Source::relayed()).await
        }

        /// A round as `send_round` sends, giving the addresses of `source`.
        async fn send_round_from(
            &self,
            id: u64,
            secret: [u8; 32],
            round: Round,
            source: &Source,
        ) -> Option<(u64, HolepunchPayload)> {
            let reply = self
                .send_round_request_from(id, secret, round, source)
                .await
                .expect("server answers")?;
            let reply = decode_holepunch_msg_from_bytes(&reply).expect("decode round reply");
            let mode = reply.mode;
            let reply = SecurePayload::new(secret)
                .decrypt(&reply.payload)
                .expect("the reply is encrypted for this handshake");
            assert_eq!(reply.remote_token, Some(ROUND_TOKEN), "the reply answers this round");
            Some((mode, reply))
        }

        /// Send the server a round as `send_round` does, and the channel its
        /// answer comes on.
        fn send_round_request(
            &self,
            id: u64,
            secret: [u8; 32],
            round: Round,
        ) -> oneshot::Receiver<Option<Vec<u8>>> {
            self.send_round_request_from(id, secret, round, &Source::relayed())
        }

        /// Send a round as `send_round_from` does, built as `round_event`
        /// builds it, and the channel its answer comes on.
        fn send_round_request_from(
            &self,
            id: u64,
            secret: [u8; 32],
            round: Round,
            source: &Source,
        ) -> oneshot::Receiver<Option<Vec<u8>>> {
            let (event, reply_rx) = round_event(id, secret, round, source);
            self.events.send(event).expect("server running");
            reply_rx
        }

        /// Close the server's events and return its session once it ends.
        async fn stop(self) -> ServerSession {
            drop(self.events);
            let session = self.task.await.expect("server task");
            let _ = self.dht.destroy().await;
            for sampler in &self.samplers {
                let _ = sampler.destroy().await;
            }
            session
        }
    }

    #[tokio::test]
    async fn a_round_for_an_expired_handshake_gets_no_reply() {
        let window = Duration::from_secs(1);
        let server = Server::start(window, MAX_SERVER_HANDSHAKES).await;
        let (id, secret) = server.handshake().await;
        assert!(server.round(id, secret).await.is_some(), "answered within its window");

        tokio::time::sleep(window).await;
        assert!(server.round(id, secret).await.is_none(), "no reply once its window has ended");
        server.stop().await;
    }

    #[tokio::test]
    async fn a_round_for_an_evicted_handshake_gets_no_reply() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, 2).await;
        let (oldest, oldest_secret) = server.handshake().await;
        let (middle, middle_secret) = server.handshake().await;
        let (newest, newest_secret) = server.handshake().await;
        assert!(server.round(oldest, oldest_secret).await.is_none(), "the oldest was dropped");
        assert!(server.round(middle, middle_secret).await.is_some());
        assert!(server.round(newest, newest_secret).await.is_some());
        server.stop().await;
    }

    /// Only the secret of the handshake a round's id names is tried, so a
    /// round costs one decrypt however many handshakes are held.
    #[tokio::test]
    async fn a_round_is_tried_only_against_the_handshake_its_id_names() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        let (first, _) = server.handshake().await;
        let (second, second_secret) = server.handshake().await;
        assert!(
            server.round(first, second_secret).await.is_none(),
            "a round encrypted for another handshake gets no reply"
        );
        assert!(server.round(second, second_secret).await.is_some());
        server.stop().await;
    }

    /// A handshake's state, its secret included, is dropped when its window
    /// ends even when nothing else comes to the server.
    #[tokio::test]
    async fn a_handshake_is_dropped_when_its_window_ends_with_no_other_event() {
        let window = Duration::from_millis(200);
        let server = Server::start(window, MAX_SERVER_HANDSHAKES).await;
        server.handshake().await;
        tokio::time::sleep(window).await;
        let session = server.stop().await;
        assert!(session.handshakes.is_empty());
    }

    /// The port of the puncher a reply advertises.
    fn puncher_port(reply: &HolepunchPayload) -> u16 {
        reply.addresses.as_ref().and_then(|a| a.first()).expect("the reply advertises the puncher").port
    }

    /// Whether a UDP socket holds `port`: the server's punchers bind the
    /// wildcard address, so another bind to it fails while one is open.
    fn port_in_use(port: u16) -> bool {
        std::net::UdpSocket::bind(("0.0.0.0", port)).is_err()
    }

    /// Whether `port` is let go of within `limit`. A dropped puncher's
    /// receive tasks end, and its socket closes, on the runtime's next turn.
    async fn port_freed_within(port: u16, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        while port_in_use(port) {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    /// Node `hyperdht` 6.37 runs one randomized punch at a time per node, and
    /// its server answers a punching round it refuses for that
    /// `ERROR_TRY_LATER`, which a relay passes on only in `MODE_FROM_SERVER`,
    /// and, with no blind relay to fall back on, aborts the handshake.
    /// Holding the slot stands for the other punch.
    #[tokio::test]
    async fn a_refused_randomized_round_is_answered_try_later() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        let other_punch = server
            .dht
            .random_punch_gate()
            .try_acquire()
            .expect("an idle node admits a punch");

        let (id, secret) = server.handshake().await;
        let (mode, relayed) =
            server.send_round(id, secret, RANDOM_PUNCH).await.expect("a relayed round is answered");
        assert_eq!(relayed.error, ERROR_TRY_LATER);
        assert!(!relayed.punching, "the server does not punch");
        assert_eq!(mode, MODE_FROM_SERVER, "in the mode a relay passes on");
        assert!(server.round(id, secret).await.is_none(), "the refused handshake has ended");

        let (id, secret) = server.handshake().await;
        let direct = Round { mode: MODE_FROM_CLIENT, ..RANDOM_PUNCH };
        let (mode, direct) =
            server.send_round(id, secret, direct).await.expect("a direct round is answered");
        assert_eq!(direct.error, ERROR_TRY_LATER);
        assert_eq!(mode, MODE_REPLY);

        // No router hands a server a holepunch round from a second relay
        // today (only handshakes take that hop), but one would go back the
        // way it came, through a relay.
        let (id, secret) = server.handshake().await;
        let second = Round { mode: MODE_FROM_SECOND_RELAY, ..RANDOM_PUNCH };
        let (mode, second) =
            server.send_round(id, secret, second).await.expect("a second-relay round is answered");
        assert_eq!(second.error, ERROR_TRY_LATER);
        assert_eq!(mode, MODE_FROM_SERVER);

        // That punch never began, so its end leaves no wait.
        drop(other_punch);
        let (id, secret) = server.handshake().await;
        let (_, admitted) =
            server.send_round(id, secret, RANDOM_PUNCH).await.expect("the round is answered");
        assert_eq!(admitted.error, ERROR_NONE);
        assert!(admitted.punching, "the server punches once the slot is free");
        server.stop().await;
    }

    /// Node's server also refuses a randomized punch until 20 s after the
    /// end of the last one that ran, and admits one from then on.
    #[tokio::test]
    async fn a_randomized_round_is_refused_until_the_interval_has_passed() {
        let interval = crate::random_punch::RANDOM_PUNCH_INTERVAL;
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        let gate = server.dht.random_punch_gate();
        let ended = |ago| {
            std::time::Instant::now().checked_sub(ago).expect("the clock reaches back an interval")
        };

        // Half a second inside the interval leaves time for the round to come.
        gate.set_last_ended(ended(interval - Duration::from_millis(500)));
        let (id, secret) = server.handshake().await;
        let (_, reply) = server.send_round(id, secret, RANDOM_PUNCH).await.expect("answered");
        assert_eq!(reply.error, ERROR_TRY_LATER);
        assert!(!reply.punching, "the server does not punch");

        gate.set_last_ended(ended(interval));
        let (id, secret) = server.handshake().await;
        let (_, reply) = server.send_round(id, secret, RANDOM_PUNCH).await.expect("answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the server punches once the interval has passed");
        server.stop().await;
    }

    /// A handshake's deadline holds while its puncher is staged: a round
    /// whose NAT sampling would outlast it gets no reply, starts no punch,
    /// and leaves no puncher open.
    #[tokio::test]
    async fn staging_cut_off_at_the_deadline_gets_no_reply_and_closes() {
        let window = Duration::from_millis(500);
        let server = Server::start(window, MAX_SERVER_HANDSHAKES).await;
        // A node that never answers: a puncher's ping to it, sent once, is
        // given up after the DHT's 1 s request timeout, past the window.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        add_node(&server.dht, silent.local_addr().expect("silent address").port());

        let (id, secret) = server.handshake().await;
        let punch = Round { punching: true, ..PROBE };
        assert!(server.send_round(id, secret, punch).await.is_none(), "no reply after the deadline");

        // The puncher pinged the silent node from its own socket. The server's
        // DHT node pings a node it is given too, from its own sockets.
        let mut dht_ports = Vec::new();
        for socket in [server.dht.server_socket().await, server.dht.listen_socket().await] {
            let socket = socket.expect("dht running").expect("dht socket");
            dht_ports.push(socket.local_addr().await.expect("dht socket address").port());
        }
        let mut ping = [0u8; 2048];
        let puncher = loop {
            let (_, from) =
                tokio::time::timeout(Duration::from_secs(1), silent.recv_from(&mut ping))
                    .await
                    .expect("the puncher pinged the silent node")
                    .expect("recv");
            if !dht_ports.contains(&from.port()) {
                break from.port();
            }
        };
        assert!(
            port_freed_within(puncher, Duration::from_secs(2)).await,
            "the half-staged puncher closes"
        );
        let session = server.stop().await;
        assert_eq!(session.punchers_open(), 0, "and gives up its place under the cap");
    }

    /// Whether the answer `answer` waits for has not come yet.
    fn unanswered(answer: &mut oneshot::Receiver<Option<Vec<u8>>>) -> bool {
        matches!(answer.try_recv(), Err(oneshot::error::TryRecvError::Empty))
    }

    /// Rounds that come for a handshake while its puncher is being staged
    /// wait with its first round, up to the handshake's share, and are
    /// answered once it is staged; each past the share is answered at once
    /// with no reply. So a handshake's rounds, as many as the bound on all
    /// held rounds, leave another client's first round held and answered.
    /// The server answers handshakes meanwhile.
    #[tokio::test]
    async fn past_its_handshakes_share_a_round_waiting_for_its_puncher_is_refused() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        // A node that never answers holds the puncher's staging until the
        // ping to it times out.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        add_node(&server.dht, silent.local_addr().expect("silent address").port());
        let (id, secret) = server.handshake().await;
        let client = Source::new("192.0.2.1", "203.0.113.20");
        let (other, other_secret) = server.handshake_from(&client).await;

        let mut first = server.send_round_request(id, secret, PROBE);
        // Answered after the server has read the first round, so the rounds
        // sent after this wait with it, not on the channel.
        server.handshake().await;
        assert!(unanswered(&mut first), "a handshake is answered while the puncher is being staged");
        // The first round counts under the share and under the bound. These
        // and the other client's first round are as many as the bound, so each
        // is read with fewer than it behind and none is shed as overload.
        let mut waiting: Vec<_> =
            (1..MAX_WAITING_REQUESTS).map(|_| server.send_round_request(id, secret, PROBE)).collect();
        let other_first = server.send_round_request_from(other, other_secret, PROBE, &client);
        let refused = waiting.split_off(MAX_ROUNDS_HELD_PER_HANDSHAKE - 1);
        for answer in refused {
            assert_eq!(answer.await.expect("server answers"), None, "past the share, no reply");
        }
        assert!(unanswered(&mut first), "given while the puncher is still being staged");
        for answer in std::iter::once(first).chain(waiting) {
            let reply = answer.await.expect("server answers");
            assert!(reply.is_some(), "each waiting round is answered once the puncher is staged");
        }
        let reply = other_first.await.expect("server answers");
        assert!(reply.is_some(), "another client's first round is held and answered");
        server.stop().await;
    }

    /// A first round counts against both hosts its handshake gives: first
    /// rounds of handshakes one host sent are held to its share whatever
    /// client each names, and first rounds of handshakes naming one client
    /// are held to that client's share whichever node sent each. One past
    /// the share gets no reply.
    #[tokio::test(start_paused = true)]
    async fn a_first_round_counts_against_both_hosts_its_handshake_gives() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let sent_by_one: Vec<_> = (0..=MAX_FIRST_ROUNDS_PER_HOST)
            .map(|i| Source::new("198.51.100.7", &format!("192.0.2.{}", 10 + i)))
            .collect();
        let naming_one: Vec<_> = (0..=MAX_FIRST_ROUNDS_PER_HOST)
            .map(|i| Source::new(&format!("192.0.2.{}", 100 + i), "203.0.113.20"))
            .collect();
        for (sources, handshakes) in [(sent_by_one, "sent by one host"), (naming_one, "naming one client")]
        {
            let mut answers: Vec<_> = sources
                .iter()
                .map(|source| {
                    let (id, secret) = handshake_from(&config, &mut session, source);
                    hold_round(&config, &mut session, id, secret, &Source::relayed())
                })
                .collect();
            let mut past = answers.split_off(MAX_FIRST_ROUNDS_PER_HOST);
            assert!(
                answers.iter_mut().all(unanswered),
                "first rounds of handshakes {handshakes} are held within the share"
            );
            let refused = past[0].try_recv();
            assert_eq!(refused, Ok(None), "one past the share of handshakes {handshakes} gets no reply");
        }
    }

    /// The addresses a round itself gives are not counted against any share:
    /// first rounds of handshakes from different hosts are all held, though
    /// each comes from one relay and names one client, as every round
    /// through that relay would.
    #[tokio::test(start_paused = true)]
    async fn a_first_round_is_not_counted_by_the_addresses_it_gives() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let relay = Source::new("192.0.2.1", "203.0.113.20");
        let mut answers: Vec<_> = (0..2 * MAX_FIRST_ROUNDS_PER_HOST)
            .map(|i| {
                let client = format!("198.51.100.{}", 10 + i);
                let source = Source::new(&client, &client);
                let (id, secret) = handshake_from(&config, &mut session, &source);
                hold_round(&config, &mut session, id, secret, &relay)
            })
            .collect();
        assert!(answers.iter_mut().all(unanswered), "every first round is held");
    }

    /// A first round refused past its host's share leaves its handshake
    /// held: sent again once a staging of one of the host's first rounds has
    /// ended, it is held.
    #[tokio::test(start_paused = true)]
    async fn a_first_round_refused_past_its_hosts_share_is_held_when_sent_again() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let host = Source::new("198.51.100.7", "198.51.100.7");
        let held: Vec<_> = (0..MAX_FIRST_ROUNDS_PER_HOST)
            .map(|_| {
                let (id, secret) = handshake_from(&config, &mut session, &host);
                (id, hold_round(&config, &mut session, id, secret, &host))
            })
            .collect();
        let (id, secret) = handshake_from(&config, &mut session, &host);
        let mut refused = hold_round(&config, &mut session, id, secret, &host);
        assert_eq!(refused.try_recv(), Ok(None), "past the host's share, no reply");

        let (ended, _) = &held[0];
        finish_staging(&config, &mut session, *ended, None);
        let mut again = hold_round(&config, &mut session, id, secret, &host);
        assert!(unanswered(&mut again), "sent again once a staging has ended, the first round is held");
    }

    /// A first round held until its handshake's window ends no longer counts
    /// against its host: a first round refused past the host's share is held
    /// when sent again once the windows of the host's held first rounds have
    /// ended.
    #[tokio::test(start_paused = true)]
    async fn a_hosts_share_is_free_again_once_its_first_rounds_windows_end() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let host = Source::new("198.51.100.7", "198.51.100.7");
        let _held: Vec<_> = (0..MAX_FIRST_ROUNDS_PER_HOST)
            .map(|_| {
                let (id, secret) = handshake_from(&config, &mut session, &host);
                hold_round(&config, &mut session, id, secret, &host)
            })
            .collect();
        let half = SERVER_HANDSHAKE_WINDOW / 2;
        tokio::time::advance(half).await;
        let (id, secret) = handshake_from(&config, &mut session, &host);
        let mut refused = hold_round(&config, &mut session, id, secret, &host);
        assert_eq!(refused.try_recv(), Ok(None), "past the host's share, no reply");

        tokio::time::advance(SERVER_HANDSHAKE_WINDOW - half).await;
        let mut again = hold_round(&config, &mut session, id, secret, &host);
        assert!(unanswered(&mut again), "once the held first rounds' windows end, it is held");
    }

    /// A handshake that names no client, as one a client sends the server
    /// itself does, or one a relay passes on naming none, counts its first
    /// round against the host that sent it alone. Such first rounds from more
    /// hosts than a share are all held, and one past one host's share gets no
    /// reply.
    #[tokio::test(start_paused = true)]
    async fn a_first_round_of_a_handshake_naming_no_client_counts_against_its_sender() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let mut naming_none = |host: &str, mode: u64| {
            let (nw, msg) = client_hello(config.key_pair.public_key);
            let msg = HandshakeMessage { mode, peer_address: None, ..msg };
            let from = Ipv4Peer { host: host.into(), port: 49737 };
            let reply = handle_server_handshake(&config, &mut session, msg, &from, None)
                .expect("the server answers the handshake");
            let (id, secret) = client_finish(nw, &reply);
            hold_round(&config, &mut session, id, secret, &Source::new(host, host))
        };
        for mode in [MODE_FROM_CLIENT, MODE_FROM_RELAY] {
            let mut answers: Vec<_> = (0..2 * MAX_FIRST_ROUNDS_PER_HOST)
                .map(|i| naming_none(&format!("198.51.100.{}", 10 + i + 20 * mode as usize), mode))
                .collect();
            assert!(answers.iter_mut().all(unanswered), "first rounds from different hosts are all held");
        }
        let mut of_one: Vec<_> =
            (0..=MAX_FIRST_ROUNDS_PER_HOST).map(|_| naming_none("192.0.2.1", MODE_FROM_CLIENT)).collect();
        let mut past = of_one.split_off(MAX_FIRST_ROUNDS_PER_HOST);
        assert!(of_one.iter_mut().all(unanswered), "one host's first rounds are held within its share");
        assert_eq!(past[0].try_recv(), Ok(None), "one past the host's share gets no reply");
    }

    /// A handshake sent straight to the server comes from its client, so a
    /// client address its message names is not counted: first rounds of such
    /// handshakes from more hosts than a share, each naming one other host,
    /// are all held.
    #[tokio::test(start_paused = true)]
    async fn a_first_round_of_a_direct_handshake_is_not_counted_by_the_client_it_names() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        let named = Ipv4Peer { host: "203.0.113.20".into(), port: 49737 };
        let mut answers: Vec<_> = (0..2 * MAX_FIRST_ROUNDS_PER_HOST)
            .map(|i| {
                let (nw, msg) = client_hello(config.key_pair.public_key);
                let msg = HandshakeMessage {
                    mode: MODE_FROM_CLIENT,
                    peer_address: Some(named.clone()),
                    ..msg
                };
                let host = format!("198.51.100.{}", 10 + i);
                let from = Ipv4Peer { host: host.clone(), port: 49737 };
                let reply = handle_server_handshake(&config, &mut session, msg, &from, None)
                    .expect("the server answers the handshake");
                let (id, secret) = client_finish(nw, &reply);
                hold_round(&config, &mut session, id, secret, &Source::new(&host, &host))
            })
            .collect();
        assert!(answers.iter_mut().all(unanswered), "every first round is held");
    }

    /// However the rounds are spread over handshakes and hosts, at most the
    /// bound's worth wait for their punchers, and one past it gets no reply.
    // The clock stays paused: a slow, busy machine can take longer than a
    // handshake's window over these hundreds of Noise handshakes, and the
    // first ones' rounds would then be dropped with their handshakes.
    #[tokio::test(start_paused = true)]
    async fn past_the_bound_a_round_of_any_handshake_is_refused() {
        let config = ServerConfig::new(KeyPair::generate(), FIREWALL_CONSISTENT);
        let mut session = ServerSession::new(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES);
        // Each host's handshakes take its share of first rounds, and each
        // handshake its share of rounds, so these hosts hold the bound.
        let hosts =
            MAX_WAITING_REQUESTS / (MAX_FIRST_ROUNDS_PER_HOST * MAX_ROUNDS_HELD_PER_HANDSHAKE);
        let mut answers = Vec::new();
        for i in 0..hosts {
            let address = format!("10.0.{}.{}", i / 250, 1 + i % 250);
            let host = Source::new(&address, &address);
            for _ in 0..MAX_FIRST_ROUNDS_PER_HOST {
                let (id, secret) = handshake_from(&config, &mut session, &host);
                for _ in 0..MAX_ROUNDS_HELD_PER_HANDSHAKE {
                    answers.push(hold_round(&config, &mut session, id, secret, &host));
                }
            }
        }
        assert_eq!(answers.len(), MAX_WAITING_REQUESTS);
        assert!(answers.iter_mut().all(unanswered), "rounds up to the bound are held");
        let another = Source::new("192.0.2.1", "203.0.113.20");
        let (id, secret) = handshake_from(&config, &mut session, &another);
        let mut past = hold_round(&config, &mut session, id, secret, &another);
        assert_eq!(past.try_recv(), Ok(None), "one past the bound gets no reply");
    }

    /// While stagings wait on a node that never answers, one host's first
    /// rounds for many handshakes hold up no other client for longer than
    /// its share's stagings: a client at another host has its first round
    /// answered within its window, and then punches.
    #[tokio::test]
    async fn a_client_is_answered_though_one_host_sent_many_first_rounds_before_it() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        // Each staging waits for the ping to this node to time out, about
        // 1 s, so without the host's share the client's first round would
        // wait behind as many stagings as run in two of its windows.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        add_node(&server.dht, silent.local_addr().expect("silent address").port());
        let host = Source::new("198.51.100.7", "198.51.100.7");
        let client = Source::new("192.0.2.1", "203.0.113.20");
        let many = 2 * SERVER_HANDSHAKE_WINDOW.as_secs() as usize * MAX_STAGINGS;
        let mut handshakes = Vec::new();
        for _ in 0..many {
            handshakes.push(server.handshake_from(&host).await);
        }
        let (id, secret) = server.handshake_from(&client).await;

        let _first_rounds: Vec<_> = handshakes
            .iter()
            .map(|&(id, secret)| server.send_round_request_from(id, secret, PROBE, &host))
            .collect();
        server
            .send_round_from(id, secret, PROBE, &client)
            .await
            .expect("the client's first round is answered");
        let (_, reply) = server
            .send_round_from(id, secret, PUNCH, &client)
            .await
            .expect("the client's punching round is answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the server punches for the client");
        server.stop().await;
    }

    /// A burst of other handshakes' first rounds that comes just before a
    /// staged client's punching round starts no more than [`MAX_STAGINGS`]
    /// stagings before the client's round is answered. So with the cap full
    /// it closes only punchers staged before the client's, and the client
    /// punches. Handshakes are answered while the burst's punchers are
    /// staged.
    #[tokio::test]
    async fn a_client_punches_though_a_burst_of_first_rounds_came_before_its_round() {
        // The held places stand for other punches, and leave places for the
        // client's puncher and for those staged before it that the burst's
        // first stagings close.
        let held = MAX_PASSIVE_PUNCHERS - MAX_STAGINGS - 1;
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_with(window, MAX_SERVER_HANDSHAKES, false, held).await;
        for _ in 0..MAX_STAGINGS {
            let (id, secret) = server.handshake().await;
            server.round(id, secret).await.expect("answered");
        }
        let (client, client_secret) = server.handshake().await;
        server.round(client, client_secret).await.expect("the client is answered");
        // Two hosts, each sending its share's worth of first rounds, send
        // twice as many as are staged at once.
        let hosts =
            [Source::new("198.51.100.7", "198.51.100.7"), Source::new("198.51.100.8", "198.51.100.8")];
        let mut burst = Vec::new();
        for host in &hosts {
            for _ in 0..MAX_FIRST_ROUNDS_PER_HOST {
                burst.push((server.handshake_from(host).await, host));
            }
        }
        // From here a staging waits on a node that never answers, so none of
        // the burst's ends while the client is answered.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        add_node(&server.dht, silent.local_addr().expect("silent address").port());

        let mut staging: Vec<_> = burst
            .iter()
            .map(|&((id, secret), host)| server.send_round_request_from(id, secret, PROBE, host))
            .collect();
        let (_, reply) = server
            .send_round(client, client_secret, PUNCH)
            .await
            .expect("the client's round is answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the server takes the client's puncher to punch");
        server.handshake().await;
        assert!(
            staging.iter_mut().all(unanswered),
            "a handshake is answered while the burst's punchers are staged"
        );
        server.stop().await;
    }

    /// When requests come faster than the server answers them, one that the
    /// bound's worth of others wait behind as it is read gets no reply, a
    /// handshake and a handshake's first round alike, oldest first; a round
    /// for a handshake that has its puncher is still answered.
    #[tokio::test]
    async fn past_the_bound_behind_it_a_request_is_refused_unless_its_puncher_is_staged() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        // Built before any is sent, so the server reads none until all are
        // sent: this test runs on one thread. Built before the handshakes
        // too: this many Noise messages take about a second in a debug build
        // on a Mac, and on a busy CI runner longer than a handshake's window.
        let past = 8;
        let hellos: Vec<_> =
            (0..MAX_WAITING_REQUESTS + past).map(|_| client_hello(server.key).1).collect();
        let (client, client_secret) = server.handshake().await;
        server.round(client, client_secret).await.expect("the client is answered");
        let (fresh, fresh_secret) = server.handshake().await;

        let punch = server.send_round_request(client, client_secret, PUNCH);
        let first_round = server.send_round_request(fresh, fresh_secret, PROBE);
        let answers: Vec<_> = hellos.into_iter().map(|msg| server.send_hello(msg)).collect();

        let reply = punch.await.expect("server answers").expect("the staged client's round is answered");
        let reply = decode_holepunch_msg_from_bytes(&reply).expect("decode round reply");
        let reply = SecurePayload::new(client_secret).decrypt(&reply.payload).expect("decrypt");
        assert!(reply.punching, "the server punches for the client");
        assert_eq!(first_round.await.expect("server answers"), None, "a first round is refused");
        for (sent, answer) in answers.into_iter().enumerate() {
            let reply = answer.await.expect("server answers");
            if sent < past {
                assert_eq!(reply, None, "a handshake read with the bound's worth behind it is refused");
            } else {
                assert!(reply.is_some(), "a handshake read with less behind it is answered");
            }
        }
        server.stop().await;
    }

    /// A round read while [`MAX_UNREAD_REQUESTS`] others wait behind it gets
    /// no reply, even one for a handshake that has its puncher, so however
    /// much rounds cost to answer, the requests waiting to be read stay
    /// bounded.
    #[tokio::test]
    async fn past_the_ceiling_behind_it_even_a_staged_clients_round_is_refused() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        let (client, client_secret) = server.handshake().await;
        server.round(client, client_secret).await.expect("the client is answered");
        // All sent before the server reads any: this test runs on one thread.
        let past = 8;
        let answers: Vec<_> = (0..MAX_UNREAD_REQUESTS + past)
            .map(|_| server.send_round_request(client, client_secret, PROBE))
            .collect();
        for (sent, answer) in answers.into_iter().enumerate() {
            let reply = answer.await.expect("server answers");
            if sent < past {
                assert_eq!(reply, None, "a round read with the ceiling's worth behind it is refused");
            } else {
                assert!(reply.is_some(), "a round read with less behind it is answered");
            }
        }
        server.stop().await;
    }

    /// A puncher staged while requests wait to be read is given to its
    /// handshake, and the handshake's first round answered, before those
    /// requests are all read, so requests that keep coming hold up no
    /// client's puncher.
    #[tokio::test]
    async fn a_staged_puncher_is_given_while_requests_wait_to_be_read() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        // Built before any is sent, so the server reads none until all are
        // sent: this test runs on one thread. Built before the handshake too,
        // since on a busy CI runner they take longer than its window. Fewer
        // than the bound wait behind the first round, so none is refused.
        let hellos: Vec<_> =
            (0..MAX_WAITING_REQUESTS - 1).map(|_| client_hello(server.key).1).collect();
        let (id, secret) = server.handshake().await;

        let first = server.send_round_request(id, secret, PROBE);
        let mut answers: Vec<_> = hellos.into_iter().map(|msg| server.send_hello(msg)).collect();
        assert!(first.await.expect("server answers").is_some(), "the first round is answered");
        let last = answers.last_mut().expect("handshakes sent");
        assert!(unanswered(last), "before the requests that came after it are all read");
        for answer in answers {
            assert!(answer.await.expect("server answers").is_some(), "each handshake is answered");
        }
        server.stop().await;
    }

    /// Staging whose last poll runs on past the handshake's deadline, as when
    /// other work holds up the server's thread, ends inside the poll that
    /// `timeout_at` gives it before checking its deadline. The window's end
    /// is read again then: the puncher is not kept, and it closes.
    #[tokio::test]
    async fn staging_that_ends_just_past_the_deadline_is_dropped() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("0.0.0.0".into());
        let round = HolepunchPayload {
            error: ERROR_NONE,
            firewall: FIREWALL_CONSISTENT,
            round: 0,
            connected: false,
            punching: true,
            addresses: Some(vec![client_address()]),
            remote_address: None,
            token: Some([9u8; 32]),
            remote_token: None,
        };
        let ends = tokio::time::Instant::now() + Duration::from_millis(500);
        let mut port = None;
        let staging = async {
            let (event_tx, _event_rx) = mpsc::unbounded_channel();
            let staged =
                stage_passive_puncher(&pool, &runtime, &client_address(), &round, event_tx, None)
                    .await
                    .expect("staged");
            port = Some(staged.1.first().expect("the puncher's address").port);
            std::thread::sleep(
                ends.saturating_duration_since(tokio::time::Instant::now())
                    + Duration::from_millis(50),
            );
            staged
        };
        assert!(staged_before(ends, staging).await.is_none(), "the late puncher is not kept");
        let port = port.expect("staging ran");
        assert!(port_freed_within(port, Duration::from_secs(2)).await, "the late puncher closes");
    }

    /// A punch that runs on past its handshake's window keeps its place under
    /// the cap until it ends, and is not closed to make room: with every
    /// other place taken and none staged, a new handshake's round gets no
    /// reply and opens nothing.
    #[tokio::test]
    async fn a_punch_past_its_window_keeps_its_place_under_the_cap() {
        // The held places stand for other punches. The rounds after the
        // punch's 5 s window come before the 11 s punch ends
        // (`a_handshake_whose_punch_ended_is_not_answered`).
        let window = Duration::from_secs(5);
        let held = MAX_PASSIVE_PUNCHERS - 1;
        let server = Server::start_with(window, MAX_SERVER_HANDSHAKES, true, held).await;
        let (punched, punched_secret) = server.handshake().await;
        server.round(punched, punched_secret).await.expect("answered");
        let punch = Round { punching: true, ..PROBE };
        let (_, reply) = server.send_round(punched, punched_secret, punch).await.expect("answered");
        assert!(reply.punching, "the server punches");
        let port = puncher_port(&reply);

        tokio::time::sleep(window).await;
        assert!(
            server.round(punched, punched_secret).await.is_none(),
            "the punch's handshake has ended"
        );
        let (id, secret) = server.handshake().await;
        assert!(server.round(id, secret).await.is_none(), "the punch still holds its place");
        assert!(port_in_use(port), "and it still runs");
        // The held places are given up as the server stops; the punch's is not.
        let session = server.stop().await;
        assert_eq!(session.punchers_open(), 1, "only the punch is open: the round opened nothing");
    }

    /// Node's server keeps one puncher per handshake, so a client repeating
    /// rounds cannot make it open a socket for each.
    #[tokio::test]
    async fn a_handshakes_rounds_share_one_puncher() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        let (id, secret) = server.handshake().await;
        let mut ports = std::collections::HashSet::new();
        for _ in 0..8 {
            let reply = server.round(id, secret).await.expect("answered");
            ports.extend(reply.addresses.unwrap_or_default().iter().map(|a| a.port));
        }
        assert_eq!(ports.len(), 1, "one puncher socket, not one per round: {ports:?}");
        server.stop().await;
    }

    /// A punch whose probe loops ran destroys its puncher when they end, as
    /// Node's does, and its handshake is no longer answered then, rather
    /// than given the addresses of closed sockets for another 10 s.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handshake_whose_punch_ended_is_not_answered() {
        // A passive puncher's consistent punch waits 1 s, then sends ten
        // probes 1 s apart (`Holepuncher::consistent_probe`): 11 s.
        let punch_runs = Duration::from_secs(11);
        let server = Server::start_sampled(Duration::from_secs(60), MAX_SERVER_HANDSHAKES).await;
        let (id, secret) = server.handshake().await;
        let staged = server.round(id, secret).await.expect("answered");
        assert!(
            staged.addresses.unwrap_or_default().iter().any(|a| a.host == "127.0.0.1"),
            "the puncher has sampled its loopback address, so its NAT reads as consistent"
        );

        let punch = Round { punching: true, ..PROBE };
        let (_, reply) = server.send_round(id, secret, punch).await.expect("answered");
        assert!(reply.punching, "the server punches");
        let started = tokio::time::Instant::now();

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(server.round(id, secret).await.is_some(), "answered while the punch runs");

        tokio::time::sleep_until(started + punch_runs + Duration::from_secs(3)).await;
        assert!(server.round(id, secret).await.is_none(), "no answer once the punch has ended");
        server.stop().await;
    }

    /// A punch that cannot start ends its puncher at once, as Node's server
    /// aborts the handshake then, and its handshake is no longer answered.
    #[tokio::test]
    async fn a_handshake_whose_punch_could_not_start_is_not_answered() {
        let server = Server::start(SERVER_HANDSHAKE_WINDOW, MAX_SERVER_HANDSHAKES).await;
        let (id, secret) = server.handshake().await;
        // With no NAT samples the puncher cannot tell where to punch from.
        let (_, reply) = server.send_round(id, secret, RANDOM_PUNCH).await.expect("answered");
        assert!(reply.punching, "the server took the puncher to punch");
        assert!(
            port_freed_within(puncher_port(&reply), Duration::from_secs(2)).await,
            "the puncher closes"
        );
        assert!(server.round(id, secret).await.is_none(), "the handshake has ended");
        server.stop().await;
    }

    /// Every open puncher holds a socket, and a remote peer can start
    /// handshakes as fast as it likes: however many handshakes stage a
    /// puncher, no more than the cap are open, each new one past it taking
    /// the place of one it closes.
    #[tokio::test]
    async fn open_punchers_are_capped() {
        // 33 handshakes and their rounds have outlasted a 10 s window on a
        // Windows runner. Under a window no run outlasts, no handshake ends,
        // so no puncher closes but to make room.
        let window = Duration::from_secs(60 * 60);
        let server = Server::start(window, MAX_SERVER_HANDSHAKES).await;
        for _ in 0..MAX_PASSIVE_PUNCHERS + 8 {
            let (id, secret) = server.handshake().await;
            assert!(server.round(id, secret).await.is_some(), "answered, at the cap or below it");
        }
        let session = server.stop().await;
        assert_eq!(session.punchers_open(), MAX_PASSIVE_PUNCHERS);
    }

    /// Whether the puncher that held `port` has closed, once another has
    /// been staged after it: the new one, `staged_after`, can only have been
    /// given the same port once the old one let go of it.
    async fn closed_before(port: u16, staged_after: &HolepunchPayload) -> bool {
        puncher_port(staged_after) == port || port_freed_within(port, Duration::from_secs(2)).await
    }

    /// With the cap full, a new handshake's round closes the puncher staged
    /// longest ago, whatever the age of its handshake, and that one alone:
    /// its handshake is answered no more, and every other staged puncher
    /// stays open.
    #[tokio::test]
    async fn past_the_cap_the_puncher_staged_first_is_closed() {
        let window = Duration::from_secs(60 * 60);
        let server = Server::start(window, MAX_SERVER_HANDSHAKES).await;
        let mut handshakes = Vec::new();
        for _ in 0..MAX_PASSIVE_PUNCHERS {
            handshakes.push(server.handshake().await);
        }
        // Staged newest handshake first, so staging order and handshake
        // order disagree.
        let mut staged = Vec::new();
        for &(id, secret) in handshakes.iter().rev() {
            let port = puncher_port(&server.round(id, secret).await.expect("answered"));
            staged.push((id, secret, port));
        }

        for (i, &(closed, closed_secret, closed_port)) in staged[..2].iter().enumerate() {
            let (id, secret) = server.handshake().await;
            let reply = server.round(id, secret).await.expect("answered past the cap");
            assert!(closed_before(closed_port, &reply).await, "the puncher staged first closes");
            assert!(server.round(closed, closed_secret).await.is_none(), "its handshake has ended");
            let (next, next_secret, next_port) = staged[i + 1];
            assert!(server.round(next, next_secret).await.is_some(), "the one staged next is kept");
            assert!(port_in_use(next_port), "with its socket");
        }
        for &(id, secret, port) in &staged[2..] {
            assert!(port_in_use(port), "the others stay open");
            assert!(server.round(id, secret).await.is_some(), "and are answered");
        }
        let session = server.stop().await;
        assert_eq!(session.punchers_open(), MAX_PASSIVE_PUNCHERS, "one closed for each staged");
    }

    /// A running punch is not closed to make room, though its puncher was
    /// staged before every other: the puncher staged longest ago that is not
    /// punching is closed instead.
    #[tokio::test]
    async fn a_punch_is_not_closed_to_make_room() {
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_sampled(window, MAX_SERVER_HANDSHAKES).await;
        let (punched, punched_secret) = server.handshake().await;
        server.round(punched, punched_secret).await.expect("answered");
        let mut staged = Vec::new();
        for _ in 1..MAX_PASSIVE_PUNCHERS {
            let (id, secret) = server.handshake().await;
            let reply = server.round(id, secret).await.expect("answered");
            staged.push((id, secret, puncher_port(&reply)));
        }
        // The punch starts only now, with the cap full, so it runs through
        // the next round whatever the staging took (11 s,
        // `a_handshake_whose_punch_ended_is_not_answered`).
        let punch = Round { punching: true, ..PROBE };
        let (_, reply) = server.send_round(punched, punched_secret, punch).await.expect("answered");
        assert!(reply.punching, "the server punches");
        let punch_port = puncher_port(&reply);

        let (id, secret) = server.handshake().await;
        let reply = server.round(id, secret).await.expect("answered past the cap");
        let (oldest, oldest_secret, oldest_port) = staged[0];
        assert!(closed_before(oldest_port, &reply).await, "the oldest staged puncher closes");
        assert!(server.round(oldest, oldest_secret).await.is_none(), "its handshake has ended");
        assert!(server.round(punched, punched_secret).await.is_some(), "the punch's is answered");
        assert!(runs_on(punch_port).await, "and the punch runs on");
        server.stop().await;
    }

    /// Whether the punch holding `port` is still running half a second on:
    /// one that was closed, or could not start, lets go of its socket within
    /// a runtime turn or two.
    async fn runs_on(port: u16) -> bool {
        !port_freed_within(port, Duration::from_millis(500)).await
    }

    /// While a peer keeps the cap full of staged punchers, handshake after
    /// handshake, another client's round is still answered, and the client
    /// can start its punch as long as fewer than the cap's worth of punchers
    /// are staged after its own.
    #[tokio::test]
    async fn a_client_is_answered_and_punches_while_another_keeps_the_cap_full() {
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_sampled(window, MAX_SERVER_HANDSHAKES).await;
        let flood = || async {
            let (id, secret) = server.handshake().await;
            server.round(id, secret).await.expect("the flood is answered too");
        };
        for _ in 0..MAX_PASSIVE_PUNCHERS {
            flood().await;
        }

        let (client, client_secret) = server.handshake().await;
        server.round(client, client_secret).await.expect("the client is answered");
        // Each closes the oldest of the flood's punchers staged before the
        // client's; one more would close the client's.
        for _ in 1..MAX_PASSIVE_PUNCHERS {
            flood().await;
        }
        let punch = Round { punching: true, ..PROBE };
        let (_, reply) = server.send_round(client, client_secret, punch).await.expect("answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the server punches");
        assert!(runs_on(puncher_port(&reply)).await, "the client's punch runs");
        server.stop().await;
    }

    /// A round asking to punch, as a client behind a consistent NAT sends it.
    const PUNCH: Round = Round { punching: true, ..PROBE };

    /// A peer whose handshakes each ask to punch runs no more than one host's
    /// share of punches at once: each round past it is answered try-later,
    /// in the mode a relay passes on, and opens no puncher, while the
    /// punches the peer already runs keep running. So with every other place
    /// under the cap taken, another client is still answered, and punches.
    #[tokio::test]
    async fn a_client_punches_while_another_peer_floods_the_server_with_punches() {
        // The held places stand for other hosts' punches, and leave exactly
        // the places the peer's rounds ask for.
        let flood_rounds = 2 * MAX_PUNCHES_PER_HOST;
        let held = MAX_PASSIVE_PUNCHERS - flood_rounds;
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_with(window, MAX_SERVER_HANDSHAKES, true, held).await;
        // The peer sends its own rounds, naming itself; the client's come
        // through a relay.
        let peer = Source::new("198.51.100.7", "198.51.100.7");
        let client = Source::new("192.0.2.1", "203.0.113.20");

        let mut flood = Vec::new();
        for _ in 0..flood_rounds {
            let (id, secret) = server.handshake().await;
            let answer = server.send_round_from(id, secret, PUNCH, &peer).await;
            flood.push((id, secret, answer.expect("the flood is answered")));
        }

        let (id, secret) = server.handshake().await;
        server.send_round_from(id, secret, PROBE, &client).await.expect("the client is answered");
        let (_, reply) = server.send_round_from(id, secret, PUNCH, &client).await.expect("answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the server punches for the client");
        assert!(runs_on(puncher_port(&reply)).await, "and the client's punch runs");

        let (within, past) = flood.split_at(MAX_PUNCHES_PER_HOST);
        for (_, _, (_, reply)) in within {
            assert_eq!(reply.error, ERROR_NONE);
            assert!(reply.punching, "the server punches for the peer within its share");
            assert!(port_in_use(puncher_port(reply)), "and the peer's punches run on");
        }
        for (id, secret, (mode, reply)) in past {
            assert_eq!(reply.error, ERROR_TRY_LATER, "past its share the peer is told to try later");
            assert!(!reply.punching, "the server does not punch");
            assert_eq!(*mode, MODE_FROM_SERVER, "in the mode a relay passes on");
            let probe = server.send_round_from(*id, *secret, PROBE, &peer).await;
            assert!(probe.is_none(), "the refused handshake has ended");
        }
        // The held places are given up as the server stops; the punches' are
        // not.
        let session = server.stop().await;
        assert_eq!(
            session.punchers_open(),
            MAX_PUNCHES_PER_HOST + 1,
            "only the punches are open: the refused rounds opened no puncher"
        );
    }

    /// A punch counts against both addresses its round gives: rounds one host
    /// sends are held to its share whatever client each names, and rounds
    /// naming one client are held to that client's share whichever node sent
    /// each.
    #[tokio::test]
    async fn a_hosts_share_counts_the_rounds_it_sent_and_those_naming_it() {
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_sampled(window, MAX_SERVER_HANDSHAKES).await;
        let sent_by_one: Vec<_> = (0..=MAX_PUNCHES_PER_HOST)
            .map(|i| Source::new("198.51.100.7", &format!("192.0.2.{}", 10 + i)))
            .collect();
        let naming_one: Vec<_> = (0..=MAX_PUNCHES_PER_HOST)
            .map(|i| Source::new(&format!("192.0.2.{}", 100 + i), "203.0.113.20"))
            .collect();
        for (sources, rounds) in [(sent_by_one, "sent by one host"), (naming_one, "naming one client")]
        {
            let (within, past) = sources.split_at(MAX_PUNCHES_PER_HOST);
            for source in within {
                let (id, secret) = server.handshake().await;
                let (_, reply) =
                    server.send_round_from(id, secret, PUNCH, source).await.expect("answered");
                assert!(reply.punching, "rounds {rounds} punch within the share");
            }
            let (id, secret) = server.handshake().await;
            let (_, reply) = server.send_round_from(id, secret, PUNCH, &past[0]).await.expect("answered");
            assert_eq!(reply.error, ERROR_TRY_LATER, "rounds {rounds} are held to the share");
        }
        server.stop().await;
    }

    /// A punch that has ended no longer counts against its host, though its
    /// handshake is still held: once the host's punches have ended, it
    /// punches again.
    #[tokio::test]
    async fn a_hosts_share_returns_when_its_punches_end() {
        // A consistent punch runs 11 s (`a_handshake_whose_punch_ended_is_not_answered`).
        let punch_runs = Duration::from_secs(11);
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_sampled(window, MAX_SERVER_HANDSHAKES).await;
        let host = Source::new("198.51.100.7", "198.51.100.7");
        let mut ports = Vec::new();
        for _ in 0..MAX_PUNCHES_PER_HOST {
            let (id, secret) = server.handshake().await;
            let (_, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
            assert!(reply.punching, "the server punches");
            ports.push(puncher_port(&reply));
        }
        let (id, secret) = server.handshake().await;
        let (_, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
        assert_eq!(reply.error, ERROR_TRY_LATER, "past the share while the punches run");

        for port in ports {
            assert!(
                port_freed_within(port, punch_runs + Duration::from_secs(3)).await,
                "the punch ends"
            );
        }
        let (id, secret) = server.handshake().await;
        let (_, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the host punches again once its punches have ended");
        server.stop().await;
    }

    /// A handshake's first round asking to punch past its host's share is
    /// refused before it stages a puncher, so with every place under the cap
    /// taken it closes no other client's staged puncher, and that client
    /// still punches.
    #[tokio::test]
    async fn a_round_past_a_hosts_share_leaves_a_staged_client_its_puncher() {
        // The host's punches and the client's staged puncher take the places
        // the held ones leave.
        let held = MAX_PASSIVE_PUNCHERS - MAX_PUNCHES_PER_HOST - 1;
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_with(window, MAX_SERVER_HANDSHAKES, true, held).await;
        let host = Source::new("198.51.100.7", "198.51.100.7");
        let client = Source::new("192.0.2.1", "203.0.113.20");
        for _ in 0..MAX_PUNCHES_PER_HOST {
            let (id, secret) = server.handshake().await;
            let (_, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
            assert!(reply.punching, "the server punches within the host's share");
        }
        let (client_id, client_secret) = server.handshake().await;
        server
            .send_round_from(client_id, client_secret, PROBE, &client)
            .await
            .expect("the client's first round is answered");

        let (id, secret) = server.handshake().await;
        let (mode, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
        assert_eq!(reply.error, ERROR_TRY_LATER, "past its share the host is told to try later");
        assert!(!reply.punching, "the server does not punch");
        assert_eq!(mode, MODE_FROM_SERVER, "in the mode a relay passes on");
        let probe = server.send_round_from(id, secret, PROBE, &host).await;
        assert!(probe.is_none(), "the refused handshake has ended");

        let (_, reply) = server
            .send_round_from(client_id, client_secret, PUNCH, &client)
            .await
            .expect("the staged client is still answered");
        assert_eq!(reply.error, ERROR_NONE);
        assert!(reply.punching, "the server punches for the client");
        assert!(runs_on(puncher_port(&reply)).await, "and the client's punch runs");
        server.stop().await;
    }

    /// A host past its share is told to try later at whichever round of a
    /// handshake first asks to punch: a later round closes the puncher an
    /// earlier one staged, and a first round is answered even while every
    /// open puncher is punching.
    #[tokio::test]
    async fn a_host_past_its_share_is_told_to_try_later_at_either_round() {
        // The host's punches, its puncher staged past the share and then the
        // client's punch take the places the held ones leave.
        let held = MAX_PASSIVE_PUNCHERS - MAX_PUNCHES_PER_HOST - 1;
        let window = Duration::from_secs(60 * 60);
        let server = Server::start_with(window, MAX_SERVER_HANDSHAKES, true, held).await;
        let host = Source::new("198.51.100.7", "198.51.100.7");
        let client = Source::new("192.0.2.1", "203.0.113.20");
        for _ in 0..MAX_PUNCHES_PER_HOST {
            let (id, secret) = server.handshake().await;
            let (_, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
            assert!(reply.punching, "the server punches within the host's share");
        }

        let (id, secret) = server.handshake().await;
        server.send_round_from(id, secret, PROBE, &host).await.expect("a probe past the share is answered");
        let (mode, reply) = server.send_round_from(id, secret, PUNCH, &host).await.expect("answered");
        assert_eq!(reply.error, ERROR_TRY_LATER, "a later round past the share is told to try later");
        assert!(!reply.punching, "the server does not punch");
        assert_eq!(mode, MODE_FROM_SERVER, "in the mode a relay passes on");
        let probe = server.send_round_from(id, secret, PROBE, &host).await;
        assert!(probe.is_none(), "the refused handshake has ended");

        let (id, secret) = server.handshake().await;
        let (_, reply) = server.send_round_from(id, secret, PUNCH, &client).await.expect("answered");
        assert!(reply.punching, "the client's punch takes the last place");
        let (id, secret) = server.handshake().await;
        let (_, reply) = server
            .send_round_from(id, secret, PUNCH, &host)
            .await
            .expect("a first round past the share is answered with every place punching");
        assert_eq!(reply.error, ERROR_TRY_LATER);
        let session = server.stop().await;
        assert_eq!(
            session.punchers_open(),
            MAX_PUNCHES_PER_HOST + 1,
            "only the punches are open: the refused rounds left no puncher"
        );
    }

    /// A staged puncher closes, letting go of its socket and its place under
    /// the cap, when its handshake's window ends.
    #[tokio::test]
    async fn a_staged_puncher_closes_when_its_window_ends() {
        let window = Duration::from_millis(500);
        let server = Server::start(window, MAX_SERVER_HANDSHAKES).await;
        let (id, secret) = server.handshake().await;
        let port = puncher_port(&server.round(id, secret).await.expect("answered"));
        assert!(port_in_use(port), "the staged puncher holds its socket");
        assert!(
            port_freed_within(port, window + Duration::from_secs(2)).await,
            "its socket closes with the window"
        );
        let session = server.stop().await;
        assert_eq!(session.punchers_open(), 0, "and it gives up its place under the cap");
    }

    /// A punch runs on past its handshake's window, as Node's server stops a
    /// handshake's timer once punching starts, and ends when the server
    /// stops.
    #[tokio::test]
    async fn a_punch_outlives_its_handshake_and_ends_with_the_server() {
        let window = Duration::from_secs(4);
        let server = Server::start_sampled(window, MAX_SERVER_HANDSHAKES).await;
        let (id, secret) = server.handshake().await;
        server.round(id, secret).await.expect("answered");
        // A consistent punch runs 11 s (`a_handshake_whose_punch_ended_is_not_answered`).
        let punch = Round { punching: true, ..PROBE };
        let (_, reply) = server.send_round(id, secret, punch).await.expect("answered");
        assert!(reply.punching, "the server punches");
        let port = puncher_port(&reply);

        tokio::time::sleep(window).await;
        assert!(server.round(id, secret).await.is_none(), "the handshake's window has ended");
        assert!(port_in_use(port), "its punch is still running");

        drop(server.stop().await);
        assert!(
            port_freed_within(port, Duration::from_secs(2)).await,
            "the punch ends with the server"
        );
    }
}
