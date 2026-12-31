#![deny(clippy::all)]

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
    encode_mutable_put_request_to_bytes, AnnounceMessage, HandshakeMessage, HolepunchMessage,
    HolepunchPayload, HyperPeer, MutablePutRequest, NoisePayload, RelayInfo, RelayThroughInfo,
    SecretStreamInfo, UdxInfo, ANNOUNCE, ERROR_ABORTED, ERROR_NONE, ERROR_TRY_LATER, FIND_PEER,
    FIREWALL_OPEN, FIREWALL_UNKNOWN, IMMUTABLE_GET, IMMUTABLE_PUT, LOOKUP, MUTABLE_GET,
    MUTABLE_PUT, PEER_HANDSHAKE, PEER_HOLEPUNCH, UNANNOUNCE,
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
use crate::secret_stream::{SecretStream, SecretStreamError};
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

/// How long the server side keeps a passive puncher answering a client's
/// probes, as Node's `HANDSHAKE_INITIAL_TIMEOUT`.
const PASSIVE_PUNCHER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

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
        /// Reply channel for the generated response.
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
        /// Reply channel for the generated response.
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
    /// [`SecretStream`] allocates each message whole as soon as its 3-byte
    /// length arrives, which the remote chooses, up to 16 MiB. Below it,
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
                commit: true,
                concurrency: None,
            })
            .await?;

        let mut closest_nodes = Vec::new();
        let mut acknowledged = 0;
        let mut accepted_relays: Vec<RelayInfo> = Vec::new();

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

            let ack = self
                .dht
                .request(
                    UserRequestParams {
                        token: Some(token),
                        command: ANNOUNCE,
                        target: Some(target),
                        value: Some(ann_bytes),
                        timeout_ms: None,
                        retries: None,
                    },
                    &reply.from.host,
                    reply.from.port,
                )
                .await;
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
                commit: true,
                concurrency: None,
            })
            .await?;

        let mut closest_nodes = Vec::new();

        for reply in &replies {
            closest_nodes.push(reply.from.clone());

            let token = match &reply.token {
                Some(t) => *t,
                None => continue,
            };

            let _ = self
                .dht
                .request(
                    UserRequestParams {
                        token: Some(token),
                        command: IMMUTABLE_PUT,
                        target: Some(target),
                        value: Some(value.to_vec()),
                        timeout_ms: None,
                        retries: None,
                    },
                    &reply.from.host,
                    reply.from.port,
                )
                .await;
        }

        Ok(ImmutablePutResult {
            hash: target,
            closest_nodes,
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
                commit: true,
                concurrency: None,
            })
            .await?;

        let mut closest_nodes = Vec::new();
        let mut commit_timeouts: u32 = 0;

        for reply in &replies {
            closest_nodes.push(reply.from.clone());

            let token = match &reply.token {
                Some(t) => *t,
                None => continue,
            };

            if let Err(DhtError::RequestFailed(_)) = self
                .dht
                .request(
                    UserRequestParams {
                        token: Some(token),
                        command: MUTABLE_PUT,
                        target: Some(target),
                        value: Some(put_bytes.clone()),
                        timeout_ms: None,
                        retries: None,
                    },
                    &reply.from.host,
                    reply.from.port,
                )
                .await
            {
                commit_timeouts += 1;
            }
        }

        Ok(MutablePutResult {
            public_key: key_pair.public_key,
            closest_nodes,
            seq,
            signature,
            commit_timeouts,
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
    /// `hyperdht/lib/connect.js`):
    /// 1. Try provided `relay_addresses` first (optimistic pre-connect).
    /// 2. Run FIND_PEER on hash(remote_pk); each responder is an FE-holder
    ///    (it returned a stored peer record), making it a known-good
    ///    PEER_HANDSHAKE forwarder. Try each `reply.from`, and additionally
    ///    each `peer.relay_addresses` entry from the stored records.
    /// 3. Fallback to FIND_NODE walk on hash(remote_pk) for nodes the DHT
    ///    routing table knows about but didn't store an FE.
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

    /// Connect through the given addresses only, without looking the peer up.
    async fn connect_through_hints(
        &self,
        key_pair: &KeyPair,
        remote_public_key: [u8; 32],
        hints: &[Ipv4Peer],
        runtime: &UdxRuntime,
        opts: &ConnectOpts,
    ) -> Result<PeerConnection, HyperDhtError> {
        let mut last_err = HyperDhtError::NoRelayNodes;
        for hint in hints {
            match self.connect_through_node(key_pair, &remote_public_key, hint, runtime, opts).await {
                Ok(conn) => return Ok(conn),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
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
        let mut last_err = HyperDhtError::NoRelayNodes;
        let mut tried: Vec<(String, u16)> = Vec::new();

        // Phase 1: Optimistic pre-connect through provided relay addresses.
        for relay in relay_addresses {
            tried.push((relay.host.clone(), relay.port));
            match self.connect_through_node(key_pair, &remote_public_key, relay, runtime, &opts)
                .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    tracing::debug!(relay = %format!("{}:{}", relay.host, relay.port), err = %e, "pre-connect relay attempt failed");
                    last_err = e;
                }
            }
        }

        let target = hash(&remote_public_key);

        // Phase 2: FIND_PEER on hash(pk). Responders are FE-holders (they
        // returned a stored peer record under this target). Their `reply.from`
        // address is a verified PEER_HANDSHAKE forwarder. This mirrors Node's
        // `findAndConnect` which does `dht.findPeer(c.target)` and tries each
        // `data.from`.
        let peer_replies = self
            .query_find_peer(target)
            .await
            .unwrap_or_else(|e| {
                tracing::debug!(err = %e, "connect_with_nodes: FIND_PEER query failed");
                Vec::new()
            });
        tracing::debug!(
            reply_count = peer_replies.len(),
            "connect_with_nodes: FIND_PEER completed"
        );

        for reply in &peer_replies {
            if reply.value.is_none() {
                continue;
            }
            if tried
                .iter()
                .any(|(h, p)| h == &reply.from.host && *p == reply.from.port)
            {
                continue;
            }
            tried.push((reply.from.host.clone(), reply.from.port));
            tracing::debug!(
                relay = %format!("{}:{}", reply.from.host, reply.from.port),
                "connect_with_nodes: trying FE-holder"
            );
            match self.connect_through_node(key_pair, &remote_public_key, &reply.from, runtime, &opts)
                .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    tracing::debug!(
                        relay = %format!("{}:{}", reply.from.host, reply.from.port),
                        err = %e,
                        "FE-holder relay attempt failed"
                    );
                    last_err = e;
                }
            }
        }

        for reply in &peer_replies {
            if let Some(value) = &reply.value {
                if let Ok(peer) = decode_hyper_peer_from_bytes(value) {
                    for relay in &peer.relay_addresses {
                        if tried
                            .iter()
                            .any(|(h, p)| h == &relay.host && *p == relay.port)
                        {
                            continue;
                        }
                        tried.push((relay.host.clone(), relay.port));
                        match self.connect_through_node(key_pair, &remote_public_key, relay, runtime, &opts)
                            .await
                        {
                            Ok(result) => return Ok(result),
                            Err(e) => {
                                tracing::debug!(
                                    relay = %format!("{}:{}", relay.host, relay.port),
                                    err = %e,
                                    "peer-record relay attempt failed"
                                );
                                last_err = e;
                            }
                        }
                    }
                }
            }
        }

        // Phase 3: Fallback to FIND_NODE walk for closer nodes the DHT routing
        // table reaches but that didn't return an FE record (e.g. mid-refresh).
        let table_size = self.dht.table_size().await.unwrap_or(0);
        tracing::debug!(
            table_size,
            "connect_with_nodes: routing table size before FIND_NODE"
        );
        let node_replies = self.dht.find_node(target).await.map_err(HyperDhtError::Dht)?;
        tracing::debug!(
            reply_count = node_replies.len(),
            "connect_with_nodes: FIND_NODE completed"
        );

        if relay_addresses.is_empty() && peer_replies.is_empty() && node_replies.is_empty() {
            return Err(HyperDhtError::PeerNotFound);
        }

        let mut candidates: Vec<Ipv4Peer> = Vec::new();
        for reply in &node_replies {
            candidates.push(reply.from.clone());
            for cn in &reply.closer_nodes {
                if !candidates
                    .iter()
                    .any(|c| c.host == cn.host && c.port == cn.port)
                {
                    candidates.push(cn.clone());
                }
            }
        }
        tracing::debug!(
            candidate_count = candidates.len(),
            "connect_with_nodes: total FIND_NODE candidates (replies + closer_nodes)"
        );

        for (i, candidate) in candidates.iter().enumerate() {
            let skip = tried
                .iter()
                .any(|(h, p)| h == &candidate.host && *p == candidate.port);
            tracing::debug!(
                i,
                candidate = %format!("{}:{}", candidate.host, candidate.port),
                skip,
                "connect_with_nodes: candidate check"
            );
            if skip {
                continue;
            }
            tried.push((candidate.host.clone(), candidate.port));
            tracing::debug!(
                candidate = %format!("{}:{}", candidate.host, candidate.port),
                "connect_with_nodes: trying node candidate"
            );
            match self.connect_through_node(key_pair, &remote_public_key, candidate, runtime, &opts)
                .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    tracing::debug!(
                        relay = %format!("{}:{}", candidate.host, candidate.port),
                        err = %e,
                        "find_node candidate attempt failed"
                    );
                    last_err = e;
                }
            }
        }

        Err(last_err)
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
        self.connect_through_node(key_pair, &remote_public_key, &relay, runtime, &ConnectOpts::default())
            .await
    }

    async fn connect_through_node(
        &self,
        key_pair: &KeyPair,
        remote_public_key: &[u8; 32],
        relay: &Ipv4Peer,
        runtime: &UdxRuntime,
        opts: &ConnectOpts,
    ) -> Result<PeerConnection, HyperDhtError> {
        let target = hash(remote_public_key);

        // Phase 1: Noise IK handshake via PEER_HANDSHAKE relay
        let mut nw = NoiseWrap::new_initiator(key_pair.to_noise_keypair(), *remote_public_key);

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

        let noise_bytes = nw.send(&local_payload)?;
        let handshake_value =
            Router::encode_client_handshake(noise_bytes, None, None)?;

        let resp = self
            .dht
            .request(
                UserRequestParams {
                    token: None,
                    command: PEER_HANDSHAKE,
                    target: Some(target),
                    value: Some(handshake_value),
                    timeout_ms: Some(10000),
                    retries: Some(0),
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
            let router = self.router.lock().map_err(|_| HyperDhtError::ChannelClosed)?;
            router.validate_handshake_reply(&reply_value, relay, &resp.from)?
        };

        let remote_payload = nw.recv(&hs_result.noise)?;
        let nw_result = nw.finalize()?;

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
                &target,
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
        //      the Holepuncher via `update_remote(...)` and ask `analyze(false)`
        //      whether the local NAT state is stable enough to punch.
        //   2. A reply is only treated as "verified" when its `remote_token`
        //      echoes the token we sent on the same round — only the
        //      legitimate server could echo our random token through the
        //      encrypted FE-holder relay.
        //   3. Once we have at least one verified remote address AND
        //      `analyze(false)` is true we send a single final
        //      `punching=true` round, then race the local `puncher.punch()`
        //      against incoming `HolepunchEvent::Connected`/`Aborted` events,
        //      bounded by `HOLEPUNCH_TOTAL_DEADLINE`.
        //   4. `reply.error` is decoded each round: `ERROR_NONE` continues,
        //      `ERROR_TRY_LATER` is retried in the next probe round,
        //      `ERROR_ABORTED` returns `HolepunchAborted`, anything else
        //      returns `HolepunchFailed`.
        //   5. A randomized punch needs the node's one slot, taken before the
        //      final round: when it is busy, or the server answers the final
        //      round with an error such as `ERROR_TRY_LATER`, the dial ends
        //      with `HolepunchFailed` and opens nothing.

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
        let mut stable = false;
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
                    puncher.destroy();
                    return Err(HyperDhtError::HolepunchAborted);
                }
                other => {
                    tracing::warn!(round, error = other, "holepunch reply server error");
                    puncher.destroy();
                    return Err(HyperDhtError::HolepunchFailed);
                }
            }

            // Mirror Node `connect.js:612-616`: feed NAT sampler.
            puncher.nat.add(&hp_result.peer_address, &hp_resp.from);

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
                "probe reply"
            );

            if let Some(addrs) = &reply_hp.addresses {
                puncher.update_remote(
                    reply_hp.punching,
                    reply_hp.firewall,
                    addrs,
                    verified_host,
                );
            }

            if token_matches {
                verified_remote_addr = Some(hp_result.peer_address.clone());
            }
            cached_reply_token = reply_hp.token;

            // Match Node `connect.js:630-634`: 1s grace on UNKNOWN firewall.
            if reply_hp.firewall == FIREWALL_UNKNOWN { tokio::time::sleep(std::time::Duration::from_secs(1)).await; }

            // Synchronous early-exit: if BOTH local NAT is settled (sampled
            // enough to classify) AND remote firewall is settled AND we have
            // a verified remote address, we can short-circuit the remaining
            // probe rounds. We deliberately avoid `puncher.analyze(false).await`
            // here because that awaits `nat.analyzing()` which can't resolve
            // until `NAT_MIN_SAMPLES` samples have accumulated — calling it
            // mid-loop would deadlock the loop's own sample-accumulation work.
            // The post-loop `analyze(true)` provides the authoritative wait.
            if verified_remote_addr.is_some()
                && puncher.nat.is_settled()
                && reply_hp.firewall != FIREWALL_UNKNOWN
            {
                stable = true;
                tracing::info!(
                    target: "peeroxide::_events::holepunch::nat_settled",
                    round,
                    "NAT settled + verified remote, transitioning to final punch round"
                );
                break;
            }
        }

        // Phase 3 MVP divergence from Node: skip the post-loop
        // `puncher.analyze(true).await` gate. Node's gate relies on
        // `Holepuncher.autoSample()` having fed 4+ unique DHT-node pings
        // into the puncher's NAT sampler in parallel; we don't have
        // autoSample yet, so the in-loop `puncher.nat.add(...)` from
        // PEER_HOLEPUNCH replies is our only sample source. Each round
        // here comes from the SAME FE-holder relay (same `from`), which
        // `Nat::add`'s dedupe-by-from rejects after the first sample —
        // leaving the puncher's NAT permanently UNKNOWN and the analyze
        // gate hanging forever. Instead we rely on `verified_remote_addr`
        // (set when a reply echoes back our outbound token) as the
        // signal that we've identified a punchable target. The actual
        // punch-success signal is `HolepunchEvent::Connected` emitted by
        // the recv adapter, not the local NAT classification. Adding
        // autoSample is tracked as future work for full Node parity.
        let _ = stable; // suppress unused-write warning; loop still tracks it for future use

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

        let punch_resp = self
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
            .await?;

        if let Some(reply_value) = &punch_resp.value {
            let hp_result = {
                let router = self
                    .router
                    .lock()
                    .map_err(|_| HyperDhtError::ChannelClosed)?;
                router.validate_holepunch_reply(reply_value, relay, &punch_resp.from, relay)?
            };

            if let Ok(reply_hp) = sp.decrypt(&hp_result.payload) {
                if let Err(e) = check_final_round_reply(&reply_hp) {
                    puncher.destroy();
                    return Err(e);
                }
                let verified_host = if reply_hp.remote_token == Some(final_outbound_token) {
                    Some(hp_result.peer_address.host.as_str())
                } else {
                    None
                };
                if let Some(addrs) = &reply_hp.addresses {
                    puncher.update_remote(
                        reply_hp.punching,
                        reply_hp.firewall,
                        addrs,
                        verified_host,
                    );
                }
            }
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
        .await?;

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
    .await?;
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

/// The server declined to punch (`ERROR_TRY_LATER` when its node's
/// randomized-punch slot is taken); punching alone would only open sockets
/// for nothing.
fn check_final_round_reply(reply: &HolepunchPayload) -> Result<(), HyperDhtError> {
    if reply.error == ERROR_NONE {
        Ok(())
    } else {
        Err(HyperDhtError::HolepunchFailed)
    }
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
pub struct ServerSession {
    /// Cached holepunch secrets indexed by remote public key.
    holepunch_secrets: std::collections::HashMap<[u8; 32], ServerPeerState>,
}

#[allow(dead_code)]
struct ServerPeerState {
    holepunch_secret: [u8; 32],
    remote_public_key: [u8; 32],
    client_address: Ipv4Peer,
    local_stream_id: u32,
    remote_udx: Option<UdxInfo>,
    /// The handshake's one holepunch puncher, opened by its first
    /// holepunch message. Every later message reuses it, so a client
    /// cannot make the server open sockets by repeating messages.
    passive: Option<PassivePunch>,
}

struct PassivePunch {
    /// `None` once the punch has started or the puncher has expired.
    puncher: Option<Holepuncher>,
    local_addrs: Vec<Ipv4Peer>,
    /// A puncher still waiting for the client's punching round is
    /// destroyed after this.
    stage_deadline: tokio::time::Instant,
    /// The staged puncher timed out unused and its socket was given back:
    /// the handshake is no longer answered.
    expired: bool,
    /// The task that runs the puncher once a punching round took it. Dropping
    /// the handshake's state (the server stopping, the handshake replaced)
    /// aborts it, which drops the puncher and with it its sockets and the
    /// node's randomized-punch slot.
    task: Option<tokio::task::JoinHandle<()>>,
}

impl PassivePunch {
    /// Holds sockets: a staged puncher, or one whose task is still running.
    fn holds_sockets(&self) -> bool {
        self.puncher.is_some() || self.task.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for PassivePunch {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Most handshakes of one server that may hold a puncher's sockets at once;
/// a further handshake's holepunch message goes unanswered until one frees.
const MAX_PASSIVE_PUNCHERS: usize = 32;

/// How often `run_server` looks for staged punchers past their deadline.
const PASSIVE_PUNCHER_SWEEP: std::time::Duration = std::time::Duration::from_secs(5);

/// Timings of `run_server`'s staged punchers; a field so a test can shorten them.
#[derive(Clone, Copy)]
struct PassiveTiming {
    /// How long a staged puncher waits for its punching round, and how long
    /// a punched one keeps answering the client's probes afterwards.
    stage_ttl: std::time::Duration,
    sweep: std::time::Duration,
}

/// Run the server-side request loop for peer handshakes and holepunches.
pub async fn run_server(
    event_rx: mpsc::UnboundedReceiver<ServerEvent>,
    config: ServerConfig,
    runtime: UdxRuntime,
    dht: DhtHandle,
) {
    let timing = PassiveTiming {
        stage_ttl: PASSIVE_PUNCHER_WAIT,
        sweep: PASSIVE_PUNCHER_SWEEP,
    };
    run_server_with(event_rx, config, runtime, dht, timing).await;
}

async fn run_server_with(
    mut event_rx: mpsc::UnboundedReceiver<ServerEvent>,
    config: ServerConfig,
    runtime: UdxRuntime,
    dht: DhtHandle,
    timing: PassiveTiming,
) {
    let mut session = ServerSession {
        holepunch_secrets: std::collections::HashMap::new(),
    };
    let pool = SocketPool::new("0.0.0.0".into());
    let mut sweep = tokio::time::interval(timing.sweep);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let event = tokio::select! {
            event = event_rx.recv() => match event {
                Some(event) => event,
                None => break,
            },
            _ = sweep.tick() => {
                let now = tokio::time::Instant::now();
                for passive in session.holepunch_secrets.values_mut().filter_map(|s| s.passive.as_mut()) {
                    if now >= passive.stage_deadline {
                        if let Some(mut puncher) = passive.puncher.take() {
                            puncher.destroy();
                            passive.expired = true;
                        }
                    }
                }
                continue;
            }
        };
        match event {
            ServerEvent::PeerHandshake {
                msg,
                from,
                peer_address: _,
                target,
                reply_tx,
            } => {
                let reply = handle_server_handshake(
                    &config,
                    &mut session,
                    msg,
                    &from,
                    target.as_ref(),
                );
                let _ = reply_tx.send(reply);
            }
            ServerEvent::PeerHolepunch {
                msg,
                from: _,
                peer_address,
                target: _,
                reply_tx,
            } => {
                let staged_now = session
                    .holepunch_secrets
                    .values()
                    .filter(|s| s.passive.as_ref().is_some_and(PassivePunch::holds_sockets))
                    .count();
                let state = session.holepunch_secrets.values_mut().find(|state| {
                    SecurePayload::new(state.holepunch_secret)
                        .decrypt(&msg.payload)
                        .is_ok()
                });
                let reply = match state {
                    Some(state) => {
                        handle_server_holepunch(
                            &config,
                            &pool,
                            &runtime,
                            &dht,
                            timing.stage_ttl,
                            staged_now,
                            state,
                            &msg,
                            &peer_address,
                        )
                        .await
                    }
                    None => None,
                };
                let _ = reply_tx.send(reply);
            }
        }
    }
}

/// Answer one holepunch message for a handshake.
///
/// The handshake's first message opens its only puncher (one socket, plus
/// the birthday sockets if it punches); later messages reuse it. A punching
/// round that would be a randomized punch while the node's single slot is
/// taken, or too soon after the last one, is answered `ERROR_TRY_LATER` and
/// opens nothing, as Node `hyperdht` `server.js`.
#[allow(clippy::too_many_arguments)]
async fn handle_server_holepunch(
    config: &ServerConfig,
    pool: &SocketPool,
    runtime: &UdxRuntime,
    dht: &DhtHandle,
    stage_ttl: std::time::Duration,
    staged_now: usize,
    state: &mut ServerPeerState,
    msg: &HolepunchMessage,
    peer_address: &Ipv4Peer,
) -> Option<Vec<u8>> {
    let sp = SecurePayload::new(state.holepunch_secret);
    let remote_hp = sp.decrypt(&msg.payload).ok()?;

    if state.passive.is_none() {
        if staged_now >= MAX_PASSIVE_PUNCHERS {
            return None;
        }
        // No receiver: the puncher's events are only used by clients.
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let (puncher, local_addrs) =
            stage_passive_puncher(pool, runtime, peer_address, &remote_hp, event_tx, Some(dht))
                .await
                .ok()?;
        state.passive = Some(PassivePunch {
            puncher: Some(puncher),
            local_addrs,
            stage_deadline: tokio::time::Instant::now() + stage_ttl,
            expired: false,
            task: None,
        });
    }
    let passive = state.passive.as_mut()?;
    // The sweep runs only every few seconds; a message past the deadline
    // must not start the punch it would have.
    if tokio::time::Instant::now() >= passive.stage_deadline {
        if let Some(mut puncher) = passive.puncher.take() {
            puncher.destroy();
            passive.expired = true;
        }
    }
    if passive.expired {
        return None;
    }
    // The punch ran its course and the puncher is gone: its addresses are
    // stale, so the handshake is no longer answered.
    if passive.puncher.is_none() && passive.task.as_ref().is_none_or(|t| t.is_finished()) {
        return None;
    }

    if let (Some(puncher), Some(addrs)) = (passive.puncher.as_mut(), &remote_hp.addresses) {
        puncher.update_remote(true, remote_hp.firewall, addrs, Some(peer_address.host.as_str()));
    }

    let mut try_later = false;
    if remote_hp.punching {
        if let Some(puncher) = passive.puncher.as_mut() {
            if puncher.reserve_random_punch() {
                // The puncher answers the client's probes on the addresses the
                // reply gives it, punching first, then for as long as Node
                // keeps a puncher waiting, and is then destroyed.
                if let Some(mut puncher) = passive.puncher.take() {
                    passive.task = Some(tokio::spawn(async move {
                        let pool = SocketPool::new("0.0.0.0".into());
                        if let Ok(rt) = UdxRuntime::new() {
                            puncher.punch(&pool, &rt).await;
                        }
                        tokio::time::sleep(stage_ttl).await;
                        puncher.destroy();
                    }));
                }
            } else {
                try_later = true;
            }
        }
    }

    let (error, punching, mode) = if try_later {
        let mode = match msg.mode {
            crate::hyperdht_messages::MODE_FROM_RELAY
            | crate::hyperdht_messages::MODE_FROM_SECOND_RELAY => {
                crate::hyperdht_messages::MODE_FROM_SERVER
            }
            _ => crate::hyperdht_messages::MODE_REPLY,
        };
        (ERROR_TRY_LATER, false, mode)
    } else {
        (ERROR_NONE, remote_hp.punching, crate::hyperdht_messages::MODE_REPLY)
    };

    encode_passive_reply(
        config.firewall,
        &sp,
        peer_address,
        &remote_hp,
        passive.local_addrs.clone(),
        error,
        punching,
        mode,
        msg.id,
    )
    .ok()
}

fn handle_server_handshake(
    config: &ServerConfig,
    session: &mut ServerSession,
    msg: HandshakeMessage,
    from: &Ipv4Peer,
    _target: Option<&NodeId>,
) -> Option<Vec<u8>> {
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
        holepunch: None,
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

    session.holepunch_secrets.insert(
        nw_result.remote_public_key,
        ServerPeerState {
            holepunch_secret: nw_result.holepunch_secret,
            remote_public_key: nw_result.remote_public_key,
            client_address: from.clone(),
            local_stream_id,
            remote_udx: remote_payload.udx.clone(),
            passive: None,
        },
    );

    let reply_msg = HandshakeMessage {
        mode: crate::hyperdht_messages::MODE_REPLY,
        noise: noise_reply,
        peer_address: Some(from.clone()),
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
        let added = puncher.auto_sample(dht_handle).await;
        tracing::debug!(added, firewall = puncher.nat.firewall, "passive auto_sample");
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

    let reply_msg = HolepunchMessage {
        mode,
        id: msg_id,
        payload: sp.encrypt(&reply_hp)?,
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
    let Some(value) = &req.value else {
        req.error(1);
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
                        Ok(None) => req.reply(None),
                        Err(_) => req.error(1),
                    }
                });
            } else {
                req.reply(None);
            }
        }
        HandshakeAction::CloserNodes => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "handshake CLOSER_NODES");
            req.reply(None);
        }
        HandshakeAction::Drop => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "handshake DROP");
            drop(req);
        }
    }
}

fn handle_peer_holepunch(
    mut req: crate::rpc::UserRequest,
    dht: &DhtHandle,
    router: &Arc<Mutex<Router>>,
    server_tx: &mpsc::UnboundedSender<ServerEvent>,
) {
    let Some(value) = &req.value else {
        req.error(1);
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
                        Ok(None) => req.reply(None),
                        Err(_) => req.error(1),
                    }
                });
            } else {
                req.reply(None);
            }
        }
        HolepunchAction::Drop => {
            tracing::debug!(from = %format!("{}:{}", req.from.host, req.from.port), "holepunch DROP");
            drop(req);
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

/// The real `run_server` reply to holepunch messages
/// that would start a randomized punch.
#[cfg(test)]
mod run_server_random_punch_tests {
    use super::*;
    use crate::hyperdht_messages::{
        decode_handshake_from_bytes, decode_holepunch_msg_from_bytes, FIREWALL_RANDOM,
        MODE_FROM_CLIENT, MODE_FROM_RELAY, MODE_FROM_SERVER, MODE_REPLY,
    };

    struct Server {
        handle: HyperDhtHandle,
        events: mpsc::UnboundedSender<ServerEvent>,
        key: [u8; 32],
        _rt: UdxRuntime,
    }

    async fn start_server() -> Server {
        let timing = PassiveTiming {
            stage_ttl: PASSIVE_PUNCHER_WAIT,
            sweep: PASSIVE_PUNCHER_SWEEP,
        };
        start_server_with(timing).await
    }

    async fn start_server_with(timing: PassiveTiming) -> Server {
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
        let key_pair = KeyPair::generate();
        let key = key_pair.public_key;
        let (events, event_rx) = mpsc::unbounded_channel();
        tokio::spawn(run_server_with(
            event_rx,
            ServerConfig::new(key_pair, FIREWALL_RANDOM),
            UdxRuntime::new().expect("server runtime"),
            handle.dht().clone(),
            timing,
        ));
        Server { handle, events, key, _rt: rt }
    }

    fn client_addr() -> Ipv4Peer {
        Ipv4Peer { host: "127.0.0.1".into(), port: 40000 }
    }

    /// A client's real Noise handshake with the server; returns the
    /// holepunch secret both sides derived.
    async fn handshake(server: &Server) -> [u8; 32] {
        let client = KeyPair::generate();
        let mut nw = NoiseWrap::new_initiator(client.to_noise_keypair(), server.key);
        let noise = nw
            .send(&NoisePayload {
                version: 1,
                error: 0,
                firewall: FIREWALL_RANDOM,
                holepunch: None,
                addresses4: vec![],
                addresses6: vec![],
                udx: Some(UdxInfo { version: 1, reusable_socket: true, id: 1, seq: 0 }),
                secret_stream: Some(SecretStreamInfo { version: 1 }),
                relay_through: None,
                relay_addresses: None,
            })
            .expect("noise send");
        let (reply_tx, reply_rx) = oneshot::channel();
        server
            .events
            .send(ServerEvent::PeerHandshake {
                msg: HandshakeMessage {
                    mode: MODE_FROM_CLIENT,
                    noise,
                    peer_address: None,
                    relay_address: None,
                },
                from: client_addr(),
                peer_address: None,
                target: None,
                reply_tx,
            })
            .expect("send handshake");
        let reply = reply_rx.await.expect("reply").expect("handshake reply");
        let reply = decode_handshake_from_bytes(&reply).expect("decode");
        nw.recv(&reply.noise).expect("noise recv");
        nw.finalize().expect("finalize").holepunch_secret
    }

    struct Reply {
        mode: u64,
        payload: HolepunchPayload,
    }

    async fn holepunch(server: &Server, secret: [u8; 32], mode: u64, punching: bool) -> Reply {
        try_holepunch(server, secret, mode, punching).await.expect("holepunch reply")
    }

    async fn try_holepunch(
        server: &Server,
        secret: [u8; 32],
        mode: u64,
        punching: bool,
    ) -> Option<Reply> {
        let sp = SecurePayload::new(secret);
        let payload = sp
            .encrypt(&HolepunchPayload {
                error: 0,
                firewall: FIREWALL_RANDOM,
                round: 0,
                connected: false,
                punching,
                addresses: Some(vec![client_addr()]),
                remote_address: None,
                token: Some([9u8; 32]),
                remote_token: None,
            })
            .expect("encrypt");
        let (reply_tx, reply_rx) = oneshot::channel();
        server
            .events
            .send(ServerEvent::PeerHolepunch {
                msg: HolepunchMessage { mode, id: 7, payload, peer_address: None },
                from: client_addr(),
                peer_address: client_addr(),
                target: None,
                reply_tx,
            })
            .expect("send holepunch");
        let bytes = reply_rx.await.expect("reply")?;
        let msg = decode_holepunch_msg_from_bytes(&bytes).expect("decode");
        Some(Reply { mode: msg.mode, payload: sp.decrypt(&msg.payload).expect("decrypt") })
    }

    /// Node 6.37 allows one randomized punch per DHT node: while another
    /// punch holds the slot, the server answers ERROR_TRY_LATER, in
    /// MODE_FROM_SERVER for a relayed request so the relay passes it on.
    #[tokio::test]
    async fn busy_node_answers_try_later_in_a_mode_relays_pass() {
        let server = start_server().await;
        let secret = handshake(&server).await;
        let other_punch = server
            .handle
            .dht()
            .random_punch_gate()
            .try_acquire()
            .expect("idle node admits a punch");

        let relayed = holepunch(&server, secret, MODE_FROM_RELAY, true).await;
        assert_eq!(relayed.mode, MODE_FROM_SERVER);
        assert_eq!(relayed.payload.error, ERROR_TRY_LATER);
        assert!(!relayed.payload.punching);

        let direct = holepunch(&server, secret, MODE_FROM_CLIENT, true).await;
        assert_eq!(direct.mode, MODE_REPLY);
        assert_eq!(direct.payload.error, ERROR_TRY_LATER);

        // That punch never began, so its end starts no wait: the next round
        // is admitted.
        drop(other_punch);
        let after = holepunch(&server, secret, MODE_FROM_RELAY, true).await;
        assert_eq!(after.payload.error, ERROR_NONE);
        assert!(after.payload.punching);

        let _ = server.handle.destroy().await;
    }

    /// A staged puncher that no punching round claims is destroyed, and its
    /// handshake is no longer answered.
    #[tokio::test]
    async fn an_unused_staged_puncher_expires_and_its_handshake_goes_unanswered() {
        let server = start_server_with(PassiveTiming {
            stage_ttl: std::time::Duration::from_millis(100),
            sweep: std::time::Duration::from_millis(20),
        })
        .await;
        let secret = handshake(&server).await;

        let first = holepunch(&server, secret, MODE_FROM_RELAY, false).await;
        assert_eq!(first.payload.error, ERROR_NONE);

        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let (reply_tx, reply_rx) = oneshot::channel();
        let sp = SecurePayload::new(secret);
        let payload = sp
            .encrypt(&HolepunchPayload {
                error: 0,
                firewall: FIREWALL_RANDOM,
                round: 1,
                connected: false,
                punching: true,
                addresses: Some(vec![client_addr()]),
                remote_address: None,
                token: Some([9u8; 32]),
                remote_token: None,
            })
            .expect("encrypt");
        server
            .events
            .send(ServerEvent::PeerHolepunch {
                msg: HolepunchMessage { mode: MODE_FROM_RELAY, id: 7, payload, peer_address: None },
                from: client_addr(),
                peer_address: client_addr(),
                target: None,
                reply_tx,
            })
            .expect("send holepunch");
        assert!(reply_rx.await.expect("reply").is_none(), "expired handshake is not answered");

        let _ = server.handle.destroy().await;
    }

    /// The sweep runs every few seconds, so a message that arrives past the
    /// deadline between sweeps must find the staged puncher already expired.
    #[tokio::test]
    async fn a_message_past_the_deadline_is_not_answered_before_the_sweep_runs() {
        let server = start_server_with(PassiveTiming {
            stage_ttl: std::time::Duration::from_millis(100),
            sweep: std::time::Duration::from_secs(3600),
        })
        .await;
        let secret = handshake(&server).await;
        assert!(try_holepunch(&server, secret, MODE_FROM_RELAY, false).await.is_some());

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(try_holepunch(&server, secret, MODE_FROM_RELAY, true).await.is_none());

        let _ = server.handle.destroy().await;
    }

    /// Handshakes holding a puncher's sockets are bounded: past the cap, a
    /// handshake's holepunch message goes unanswered and opens nothing.
    #[tokio::test]
    async fn staged_punchers_are_capped() {
        let server = start_server().await;
        let mut secrets = Vec::new();
        for _ in 0..=MAX_PASSIVE_PUNCHERS {
            secrets.push(handshake(&server).await);
        }
        for secret in &secrets[..MAX_PASSIVE_PUNCHERS] {
            assert!(try_holepunch(&server, *secret, MODE_FROM_RELAY, false).await.is_some());
        }
        assert!(
            try_holepunch(&server, secrets[MAX_PASSIVE_PUNCHERS], MODE_FROM_RELAY, false)
                .await
                .is_none()
        );

        let _ = server.handle.destroy().await;
    }

    /// Dropping a handshake's state (the server stopping, the handshake
    /// replaced) ends the task that runs its taken puncher.
    #[tokio::test]
    async fn dropping_a_handshake_aborts_its_punch_task() {
        let (alive_tx, alive_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _alive = alive_tx;
            std::future::pending::<()>().await;
        });
        let passive = PassivePunch {
            puncher: None,
            local_addrs: vec![],
            stage_deadline: tokio::time::Instant::now(),
            expired: false,
            task: Some(task),
        };
        assert!(passive.holds_sockets());
        drop(passive);
        let ended = tokio::time::timeout(std::time::Duration::from_secs(2), alive_rx).await;
        assert!(matches!(ended, Ok(Err(_))), "the task was aborted and dropped its sender");
    }

    /// Once the punch a round started has ended and its puncher is gone, the
    /// handshake's addresses are stale and it is no longer answered.
    #[tokio::test]
    async fn a_handshake_whose_punch_ended_is_not_answered() {
        let server = start_server_with(PassiveTiming {
            stage_ttl: std::time::Duration::from_millis(100),
            sweep: std::time::Duration::from_secs(3600),
        })
        .await;
        let secret = handshake(&server).await;

        let punching = try_holepunch(&server, secret, MODE_FROM_RELAY, true)
            .await
            .expect("the admitted round is answered");
        assert_eq!(punching.payload.error, ERROR_NONE);
        let again = try_holepunch(&server, secret, MODE_FROM_RELAY, false).await;
        assert!(again.is_some(), "answered while the punch task runs");

        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(try_holepunch(&server, secret, MODE_FROM_RELAY, false).await.is_none());

        let _ = server.handle.destroy().await;
    }

    /// Repeating holepunch messages on one handshake must not open a socket
    /// each: every reply advertises the one puncher's port.
    #[tokio::test]
    async fn repeated_holepunch_messages_share_one_puncher() {
        let server = start_server().await;
        let secret = handshake(&server).await;

        let mut ports = std::collections::HashSet::new();
        for _ in 0..8 {
            let reply = holepunch(&server, secret, MODE_FROM_RELAY, false).await;
            assert_eq!(reply.payload.error, ERROR_NONE);
            ports.extend(reply.payload.addresses.unwrap_or_default().iter().map(|a| a.port));
        }
        assert_eq!(ports.len(), 1, "one puncher socket, not one per message: {ports:?}");

        let _ = server.handle.destroy().await;
    }
}

#[cfg(test)]
mod dial_random_punch_tests {
    use super::*;
    use crate::hyperdht_messages::FIREWALL_RANDOM;

    fn reply_with_error(error: u64) -> HolepunchPayload {
        HolepunchPayload {
            error,
            firewall: FIREWALL_RANDOM,
            round: 3,
            connected: false,
            punching: false,
            addresses: None,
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
        assert!(check_final_round_reply(&reply_with_error(ERROR_NONE)).is_ok());
        assert!(matches!(
            check_final_round_reply(&reply_with_error(ERROR_TRY_LATER)),
            Err(HyperDhtError::HolepunchFailed)
        ));
    }
}
