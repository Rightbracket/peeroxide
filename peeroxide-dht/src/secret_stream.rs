//! Encrypted transport: Noise XX handshake + secretstream over `AsyncRead + AsyncWrite`.
//!
//! Wire protocol (matching `@hyperswarm/secret-stream`):
//!
//! ```text
//! FRAMING: Every message is prefixed with a 3-byte little-endian uint24 length.
//!
//! NOISE XX HANDSHAKE:
//!   [3B len=32 ][32B Noise M1]                    initiator → responder
//!   [3B len=96 ][96B Noise M2]                    responder → initiator
//!   [3B len=64 ][64B Noise M3]                    initiator → responder
//!
//! ID HEADER EXCHANGE (both sides, immediately after handshake):
//!   [3B len=56 ][32B stream_id][24B secretstream_header]
//!
//! APPLICATION MESSAGES:
//!   [3B len=L+17][1B enc_tag][LB ciphertext][16B MAC]
//! ```

use std::sync::LazyLock;
use std::time::Duration;

use blake2::digest::{KeyInit, Mac};
use blake2::Blake2bMac;
use blake2::digest::consts::U32;
use thiserror::Error;
use tokio::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tracing::debug;

use crate::crypto;
use crate::noise::{self, Keypair, NoiseError};
use crate::secretstream::{self, ABYTES, HEADERBYTES, KEYBYTES};

type Blake2bMac256 = Blake2bMac<U32>;

// ── Constants ────────────────────────────────────────────────────────────────

/// Size of the ID header body: 32-byte stream ID + 24-byte secretstream header.
const IDHEADERBYTES: usize = HEADERBYTES + 32;

/// Maximum message body that fits in a 3-byte LE length prefix.
const MAX_MESSAGE_LEN: usize = 0xFF_FF_FF; // 16,777,215

/// Largest frame accepted before the peer is authenticated: the Noise
/// handshake messages and the ID header, none of which is more than a few
/// hundred bytes.
const MAX_HANDSHAKE_FRAME_LEN: usize = 4096;

/// How much of a frame's body is allocated before any of it has arrived. A
/// longer body grows its buffer as it arrives, so the memory a peer holds is
/// in proportion to what it has sent, not to the length it declared.
const INITIAL_FRAME_ALLOC: usize = 64 * 1024;

/// How long a DHT or swarm connection may go without a write before it sends a
/// keep-alive: the 5 s that Node's HyperDHT sets as `connectionKeepAlive`.
///
/// A [`SecretStream`] made by [`SecretStream::new`] or
/// [`SecretStream::from_session`] sends none until
/// [`set_keep_alive`](SecretStream::set_keep_alive) asks for it, as Node's
/// secret stream does; the connections that peeroxide's DHT and swarm hand
/// out have this interval set.
pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(5);

/// Namespace constants for `hyperswarm/secret-stream`.
/// Index 0 = initiator, 1 = responder, 2 = send (unordered, unused for now).
static NS_SECRET_STREAM: LazyLock<[[u8; 32]; 3]> = LazyLock::new(|| {
    let ns = crypto::namespace("hyperswarm/secret-stream", &[0, 1, 2]);
    [ns[0], ns[1], ns[2]]
});

fn ns_initiator() -> &'static [u8; 32] {
    &NS_SECRET_STREAM[0]
}
fn ns_responder() -> &'static [u8; 32] {
    &NS_SECRET_STREAM[1]
}

// ── Errors ───────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
/// Errors returned by `SecretStream` and its framing helpers.
#[non_exhaustive]
pub enum SecretStreamError {
    /// An underlying I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Noise handshake negotiation failed.
    #[error("noise handshake failed: {0}")]
    Noise(#[from] NoiseError),

    /// Secretstream decryption failed.
    #[error("secretstream decryption failed: {0}")]
    Decrypt(#[from] secretstream::SecretstreamError),

    /// The handshake ended before completion.
    #[error("handshake did not complete")]
    HandshakeIncomplete,

    /// EOF was encountered while the handshake was still in progress.
    #[error("unexpected EOF during handshake")]
    UnexpectedEof,

    /// The ID header length was invalid.
    #[error("invalid ID header: expected {expected} bytes, got {got}")]
    InvalidIdHeader {
        /// The expected header length in bytes.
        expected: usize,
        /// The actual header length received.
        got: usize,
    },

    /// The remote stream ID did not match the expected identity.
    #[error("stream ID mismatch: remote peer sent wrong identity")]
    StreamIdMismatch,

    /// The framed message exceeded the maximum allowed length.
    #[error("message too large: {len} bytes exceeds maximum {MAX_MESSAGE_LEN}")]
    MessageTooLarge {
        /// The length of the oversized message in bytes.
        len: usize,
    },

    /// A frame received before the peer was authenticated declared a length
    /// above the handshake limit.
    #[error("handshake frame too large: {len} bytes exceeds maximum {MAX_HANDSHAKE_FRAME_LEN}")]
    HandshakeFrameTooLarge {
        /// The length the frame declared, in bytes.
        len: usize,
    },
}

// ── SecretStream ─────────────────────────────────────────────────────────────

/// An encrypted bidirectional stream.
///
/// Wraps any `AsyncRead + AsyncWrite` transport with a Noise XX handshake
/// followed by libsodium-compatible secretstream encryption.
pub struct SecretStream<T> {
    raw: T,
    encrypt: secretstream::Push,
    decrypt: secretstream::Pull,
    remote_public_key: [u8; 32],
    handshake_hash: [u8; 64],
    is_initiator: bool,
    ka: KeepAlive,
    /// What of the next frame has been read, kept so that a read cancelled
    /// by the keep-alive timer loses nothing.
    frame: FrameReader,
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> SecretStream<T> {
    /// Perform the Noise XX handshake + ID header exchange, returning a ready
    /// encrypted stream.
    ///
    /// - `is_initiator`: true for the connecting side, false for the accepting side.
    /// - `raw`: the underlying transport (e.g. `TcpStream`, UDX stream adapter).
    /// - `keypair`: the local Ed25519 static keypair.
    pub async fn new(
        is_initiator: bool,
        mut raw: T,
        keypair: Keypair,
    ) -> Result<Self, SecretStreamError> {
        // ── Phase 1: Noise XX handshake ──────────────────────────────────
        let mut handshake = noise::Handshake::new(is_initiator, keypair);

        if is_initiator {
            // → M1
            let m1 = handshake.send().map_err(SecretStreamError::Noise)?;
            write_frame(&mut raw, &m1).await?;

            // ← M2
            let m2 = read_handshake_frame(&mut raw)
                .await?
                .ok_or(SecretStreamError::UnexpectedEof)?;
            handshake.recv(&m2).map_err(SecretStreamError::Noise)?;

            // → M3
            let m3 = handshake.send().map_err(SecretStreamError::Noise)?;
            write_frame(&mut raw, &m3).await?;
        } else {
            // ← M1
            let m1 = read_handshake_frame(&mut raw)
                .await?
                .ok_or(SecretStreamError::UnexpectedEof)?;
            handshake.recv(&m1).map_err(SecretStreamError::Noise)?;

            // → M2
            let m2 = handshake.send().map_err(SecretStreamError::Noise)?;
            write_frame(&mut raw, &m2).await?;

            // ← M3
            let m3 = read_handshake_frame(&mut raw)
                .await?
                .ok_or(SecretStreamError::UnexpectedEof)?;
            handshake.recv(&m3).map_err(SecretStreamError::Noise)?;
        }

        let hr = handshake
            .result()
            .ok_or(SecretStreamError::HandshakeIncomplete)?
            .clone();

        debug!(
            is_initiator,
            "noise handshake complete"
        );

        // ── Phase 2: ID header exchange ──────────────────────────────────
        // Create encryptor → produces the 24-byte secretstream header.
        let tx_key: [u8; KEYBYTES] = hr.tx;
        let (encrypt, ss_header) = secretstream::Push::new(&tx_key);

        // Build local ID message: [32B stream_id][24B secretstream_header]
        let local_id = stream_id(&hr.handshake_hash, is_initiator);
        let mut id_msg = Vec::with_capacity(IDHEADERBYTES);
        id_msg.extend_from_slice(&local_id);
        id_msg.extend_from_slice(&ss_header);
        write_frame(&mut raw, &id_msg).await?;

        // Read remote ID message.
        let remote_msg = read_handshake_frame(&mut raw)
            .await?
            .ok_or(SecretStreamError::UnexpectedEof)?;
        if remote_msg.len() != IDHEADERBYTES {
            return Err(SecretStreamError::InvalidIdHeader {
                expected: IDHEADERBYTES,
                got: remote_msg.len(),
            });
        }

        // Validate remote stream ID.
        let remote_id = &remote_msg[..32];
        let expected_id = stream_id(&hr.handshake_hash, !is_initiator);
        if remote_id != expected_id {
            return Err(SecretStreamError::StreamIdMismatch);
        }

        // Initialize decryptor with remote's secretstream header.
        let remote_header: [u8; HEADERBYTES] = remote_msg[32..56]
            .try_into()
            // SAFETY: remote_msg.len() == IDHEADERBYTES (56) verified above; [32..56] is 24 bytes == HEADERBYTES.
            .expect("slice length verified above");
        let rx_key: [u8; KEYBYTES] = hr.rx;
        let decrypt = secretstream::Pull::new(&rx_key, &remote_header);

        debug!(is_initiator, "secret stream established");

        Ok(Self {
            raw,
            encrypt,
            decrypt,
            remote_public_key: hr.remote_public_key,
            handshake_hash: hr.handshake_hash,
            is_initiator,
            ka: KeepAlive::default(),
            frame: FrameReader::default(),
        })
    }

    /// Create a SecretStream from pre-negotiated session keys (e.g. from Noise IK).
    ///
    /// Skips the Noise XX handshake but still performs the ID header exchange
    /// (stream identity + secretstream header). Used for relay connections and
    /// direct connections where Noise IK already established the session.
    pub async fn from_session(
        is_initiator: bool,
        mut raw: T,
        tx: [u8; 32],
        rx: [u8; 32],
        handshake_hash: [u8; 64],
        remote_public_key: [u8; 32],
    ) -> Result<Self, SecretStreamError> {
        let (encrypt, ss_header) = secretstream::Push::new(&tx);

        let local_id = stream_id(&handshake_hash, is_initiator);
        let mut id_msg = Vec::with_capacity(IDHEADERBYTES);
        id_msg.extend_from_slice(&local_id);
        id_msg.extend_from_slice(&ss_header);
        write_frame(&mut raw, &id_msg).await?;

        let remote_msg = read_handshake_frame(&mut raw)
            .await?
            .ok_or(SecretStreamError::UnexpectedEof)?;
        if remote_msg.len() != IDHEADERBYTES {
            return Err(SecretStreamError::InvalidIdHeader {
                expected: IDHEADERBYTES,
                got: remote_msg.len(),
            });
        }

        let remote_id = &remote_msg[..32];
        let expected_id = stream_id(&handshake_hash, !is_initiator);
        if remote_id != expected_id {
            return Err(SecretStreamError::StreamIdMismatch);
        }

        let remote_header: [u8; HEADERBYTES] = remote_msg[32..56]
            .try_into()
            // SAFETY: remote_msg.len() == IDHEADERBYTES (56) verified above; [32..56] is 24 bytes == HEADERBYTES.
            .expect("slice length verified above");
        let decrypt = secretstream::Pull::new(&rx, &remote_header);

        debug!(is_initiator, "secret stream established (from session)");

        Ok(Self {
            raw,
            encrypt,
            decrypt,
            remote_public_key,
            handshake_hash,
            is_initiator,
            ka: KeepAlive::default(),
            frame: FrameReader::default(),
        })
    }

    /// Encrypt and send `data` as a single framed message.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), SecretStreamError> {
        // A keep-alive that an earlier, dropped call left part sent goes first.
        self.ka.finish(&mut self.raw).await?;
        self.ka.last_write = Instant::now();
        let encrypted = self.encrypt.next(data);
        // encrypted = [enc_tag(1)][ciphertext][mac(16)] = data.len() + ABYTES bytes
        debug_assert_eq!(encrypted.len(), data.len() + ABYTES);
        write_frame(&mut self.raw, &encrypted).await
    }

    /// Set how long the stream may go without a write before it sends a
    /// keep-alive, or `None` to send none.
    ///
    /// A keep-alive is an empty encrypted message, as Node's
    /// `@hyperswarm/secret-stream` sends. The remote's reads drop it, but the
    /// transport must deliver and acknowledge it, so a remote that has
    /// vanished ends the stream through the transport's retransmission limit
    /// instead of leaving it idle for good. [`DEFAULT_KEEP_ALIVE`] is Node's
    /// choice for connections.
    ///
    /// A Node peer whose own keep-alive is off hands the message to its
    /// application as empty data; HyperDHT turns it on for every connection.
    ///
    /// A zero interval turns it off, as Node's `setKeepAlive(0)` does, and
    /// so does [`shutdown`](Self::shutdown), as Node clears it when a stream
    /// ends.
    ///
    /// The stream sends it while a [`read`](Self::read) is waiting, the only
    /// time it runs: a stream that is neither read nor written sends none.
    /// A `read` dropped part way through sending one (by a timeout, say) is
    /// safe: the rest goes out before the stream's next write.
    /// After [`into_split`](Self::into_split) the write half sends it, by
    /// [`SecretStreamWriteHalf::write_keep_alive_when_idle`], which a
    /// [`Mux`](crate::protomux::Mux) calls.
    pub fn set_keep_alive(&mut self, interval: Option<Duration>) {
        self.ka.set(interval);
    }

    /// [`set_keep_alive`](Self::set_keep_alive) as a builder.
    #[must_use]
    pub fn with_keep_alive(mut self, interval: Option<Duration>) -> Self {
        self.ka.set(interval);
        self
    }

    /// The keep-alive interval set, `None` if the stream sends none.
    pub fn keep_alive(&self) -> Option<Duration> {
        self.ka.interval
    }

    /// Gracefully close the write half, sending a FIN to the remote peer.
    pub async fn shutdown(&mut self) -> Result<(), SecretStreamError> {
        use tokio::io::AsyncWriteExt;
        self.ka.interval = None;
        self.ka.finish(&mut self.raw).await?;
        self.raw.shutdown().await.map_err(SecretStreamError::Io)
    }

    /// Read and decrypt the next framed message.
    ///
    /// Returns `Ok(None)` on clean EOF, `Ok(Some(plaintext))` for data messages.
    /// Empty messages (keepalives) are silently consumed and the next message
    /// is read.
    pub async fn read(&mut self) -> Result<Option<Vec<u8>>, SecretStreamError> {
        loop {
            let msg = loop {
                let due = self.ka.due();
                let next = self.frame.read(&mut self.raw, MAX_MESSAGE_LEN);
                let Some(due) = due else {
                    break next.await?;
                };
                tokio::select! {
                    biased;
                    frame = next => break frame?,
                    () = tokio::time::sleep_until(due) => {}
                }
                // The frame read so far is kept by `self.frame`.
                self.ka.send(&mut self.raw, &mut self.encrypt).await?;
            };
            let msg = match msg {
                Some(m) => m,
                None => return Ok(None),
            };

            if msg.len() < ABYTES {
                return Err(SecretStreamError::Decrypt(
                    secretstream::SecretstreamError::CiphertextTooShort,
                ));
            }

            let (plaintext, _tag) = self.decrypt.next(&msg)?;

            // Drop empty keepalive messages (match Node.js behavior).
            if plaintext.is_empty() {
                continue;
            }

            return Ok(Some(plaintext));
        }
    }

    /// Remote peer's static Ed25519 public key.
    pub fn remote_public_key(&self) -> &[u8; 32] {
        &self.remote_public_key
    }

    /// BLAKE2b-512 hash of the Noise handshake transcript.
    pub fn handshake_hash(&self) -> &[u8; 64] {
        &self.handshake_hash
    }

    /// Whether this side initiated the connection.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// The underlying transport: where to reach what it offers besides
    /// reading and writing, such as the limit on a UDX stream's read buffer.
    pub fn get_ref(&self) -> &T {
        &self.raw
    }

    /// Consume the wrapper, returning the underlying transport.
    pub fn into_inner(self) -> T {
        self.raw
    }

    /// Split the stream into owned read and write halves.
    ///
    /// The underlying transport is split with [`tokio::io::split`]; the
    /// decryptor (`Pull`) moves into the [`SecretStreamReadHalf`] and the
    /// encryptor (`Push`) moves into the [`SecretStreamWriteHalf`]. Because the
    /// two halves own disjoint cipher state, they can be driven from separate
    /// tasks concurrently without either half cancelling the other's in-flight
    /// framed read/write. Wire framing and cipher behavior are identical to the
    /// unsplit [`SecretStream::read`]/[`SecretStream::write`].
    pub fn into_split(
        self,
    ) -> (
        SecretStreamReadHalf<ReadHalf<T>>,
        SecretStreamWriteHalf<WriteHalf<T>>,
    ) {
        let (read_raw, write_raw) = tokio::io::split(self.raw);
        (
            SecretStreamReadHalf {
                raw: read_raw,
                decrypt: self.decrypt,
            },
            SecretStreamWriteHalf {
                raw: write_raw,
                encrypt: self.encrypt,
                ka: self.ka,
            },
        )
    }
}

/// Owned read half of a [`SecretStream`], produced by [`SecretStream::into_split`].
///
/// Holds the decryptor and the read side of the underlying transport. Its
/// [`read`](SecretStreamReadHalf::read) mirrors [`SecretStream::read`] exactly
/// (same length-prefixed framing, same empty-keepalive handling, same AEAD
/// decryption).
pub struct SecretStreamReadHalf<R> {
    raw: R,
    decrypt: secretstream::Pull,
}

impl<R: AsyncRead + Unpin + Send> SecretStreamReadHalf<R> {
    /// Read and decrypt the next framed message.
    ///
    /// Returns `Ok(None)` on clean EOF, `Ok(Some(plaintext))` for data
    /// messages. Empty messages (keepalives) are silently consumed and the next
    /// message is read. Identical framing/cipher semantics to
    /// [`SecretStream::read`].
    pub async fn read(&mut self) -> Result<Option<Vec<u8>>, SecretStreamError> {
        loop {
            let msg = match read_frame(&mut self.raw).await? {
                Some(m) => m,
                None => return Ok(None),
            };

            if msg.len() < ABYTES {
                return Err(SecretStreamError::Decrypt(
                    secretstream::SecretstreamError::CiphertextTooShort,
                ));
            }

            let (plaintext, _tag) = self.decrypt.next(&msg)?;

            // Drop empty keepalive messages (match Node.js behavior).
            if plaintext.is_empty() {
                continue;
            }

            return Ok(Some(plaintext));
        }
    }
}

/// Owned write half of a [`SecretStream`], produced by [`SecretStream::into_split`].
///
/// Holds the encryptor and the write side of the underlying transport. Its
/// [`write`](SecretStreamWriteHalf::write) mirrors [`SecretStream::write`]
/// exactly.
pub struct SecretStreamWriteHalf<W> {
    raw: W,
    encrypt: secretstream::Push,
    ka: KeepAlive,
}

impl<W: AsyncWrite + Unpin + Send> SecretStreamWriteHalf<W> {
    /// Encrypt and send `data` as a single framed message.
    ///
    /// Identical framing/cipher semantics to [`SecretStream::write`].
    pub async fn write(&mut self, data: &[u8]) -> Result<(), SecretStreamError> {
        self.ka.finish(&mut self.raw).await?;
        self.ka.last_write = Instant::now();
        let encrypted = self.encrypt.next(data);
        // encrypted = [enc_tag(1)][ciphertext][mac(16)] = data.len() + ABYTES bytes
        debug_assert_eq!(encrypted.len(), data.len() + ABYTES);
        write_frame(&mut self.raw, &encrypted).await
    }

    /// Set how long the half may go without a write before
    /// [`write_keep_alive_when_idle`](Self::write_keep_alive_when_idle) sends
    /// a keep-alive, or `None` for never. See
    /// [`SecretStream::set_keep_alive`].
    pub fn set_keep_alive(&mut self, interval: Option<Duration>) {
        self.ka.set(interval);
    }

    /// The keep-alive interval set, `None` if the half sends none.
    pub fn keep_alive(&self) -> Option<Duration> {
        self.ka.interval
    }

    /// Waits until the keep-alive interval has passed since the last write,
    /// then sends a keep-alive and returns. Never returns while no interval is
    /// set.
    ///
    /// Cancel-safe: call it in a loop beside the writes, as a
    /// [`Mux`](crate::protomux::Mux) does. Dropped part way through sending,
    /// the rest of the keep-alive goes out before the next write or the next
    /// call.
    pub async fn write_keep_alive_when_idle(&mut self) -> Result<(), SecretStreamError> {
        let Some(due) = self.ka.due() else {
            return std::future::pending().await;
        };
        tokio::time::sleep_until(due).await;
        self.ka.send(&mut self.raw, &mut self.encrypt).await
    }

    /// Gracefully close the write half, sending a FIN to the remote peer.
    ///
    /// Identical to [`SecretStream::shutdown`].
    pub async fn shutdown(&mut self) -> Result<(), SecretStreamError> {
        self.ka.interval = None;
        self.ka.finish(&mut self.raw).await?;
        self.raw.shutdown().await.map_err(SecretStreamError::Io)
    }
}

// ── FramedStream adapter ─────────────────────────────────────────────────────

fn into_io_error(e: SecretStreamError) -> std::io::Error {
    match e {
        SecretStreamError::Io(io_err) => io_err,
        other => std::io::Error::other(other.to_string()),
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> crate::protomux::FramedStream
    for SecretStream<T>
{
    async fn read_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.read().await.map_err(into_io_error)
    }

    async fn write_frame(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.write(data).await.map_err(into_io_error)
    }

    /// Split with [`SecretStream::into_split`], so that a [`Mux`] reads while
    /// it writes.
    ///
    /// [`Mux`]: crate::protomux::Mux
    fn into_framed_halves(self) -> Result<crate::protomux::FramedHalves, Self> {
        let (read, write) = self.into_split();
        Ok(crate::protomux::FramedHalves::new(read, write))
    }
}

impl<R: AsyncRead + Unpin + Send + 'static> crate::protomux::FramedRead for SecretStreamReadHalf<R> {
    async fn read_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.read().await.map_err(into_io_error)
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> crate::protomux::FramedWrite for SecretStreamWriteHalf<W> {
    async fn write_frame(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.write(data).await.map_err(into_io_error)
    }

    async fn write_keep_alive_when_idle(&mut self) -> std::io::Result<()> {
        SecretStreamWriteHalf::write_keep_alive_when_idle(self).await.map_err(into_io_error)
    }
}

// ── Framing helpers ──────────────────────────────────────────────────────────

/// Write a length-prefixed frame: `[3B LE uint24 length][body]`.
///
/// The length and the body go to the transport in one write. A transport that
/// sends what it is given at once would otherwise put the three bytes of the
/// length in a packet of their own.
async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> Result<(), SecretStreamError> {
    let len = data.len();
    if len > MAX_MESSAGE_LEN {
        return Err(SecretStreamError::MessageTooLarge { len });
    }
    let mut frame = Vec::with_capacity(3 + len);
    frame.extend_from_slice(&[len as u8, (len >> 8) as u8, (len >> 16) as u8]);
    frame.extend_from_slice(data);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Read a length-prefixed frame.
///
/// Returns `Ok(None)` on clean EOF (zero bytes read for the length header).
/// Returns `Err(UnexpectedEof)` if EOF occurs mid-message.
async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<Vec<u8>>, SecretStreamError> {
    read_frame_up_to(r, MAX_MESSAGE_LEN).await
}

/// Read a frame sent before the peer is authenticated, failing on one that
/// declares more than [`MAX_HANDSHAKE_FRAME_LEN`] bytes.
async fn read_handshake_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<Vec<u8>>, SecretStreamError> {
    read_frame_up_to(r, MAX_HANDSHAKE_FRAME_LEN).await
}

async fn read_frame_up_to<R: AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, SecretStreamError> {
    FrameReader::default().read(r, max_len).await
}

/// What a keep-alive needs: when it is due, and the part of one that a
/// dropped send left unwritten. Its message is encrypted when it is first
/// tried, so the cipher has moved on whether or not it got out; it must
/// therefore be written whole, and before any later message.
struct KeepAlive {
    /// `None` sends none; never zero.
    interval: Option<Duration>,
    /// The last write, or the stream's making before any: what the wait
    /// counts from, so that frames the remote sends do not put it off.
    last_write: Instant,
    /// The frame and how much of it the transport has taken.
    pending: Option<(Vec<u8>, usize)>,
}

impl Default for KeepAlive {
    fn default() -> Self {
        Self { interval: None, last_write: Instant::now(), pending: None }
    }
}

impl KeepAlive {
    fn set(&mut self, interval: Option<Duration>) {
        self.interval = interval.filter(|every| !every.is_zero());
    }

    /// When the next keep-alive is due: at once if one is part sent.
    fn due(&self) -> Option<Instant> {
        let every = self.interval?;
        if self.pending.is_some() {
            return Some(Instant::now());
        }
        Some(self.last_write + every)
    }

    /// Writes what is left of a part-sent keep-alive. Cancel-safe: each
    /// step of progress is kept.
    async fn finish<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> Result<(), SecretStreamError> {
        while let Some((bytes, sent)) = &mut self.pending {
            let n = w.write(&bytes[*sent..]).await?;
            if n == 0 {
                return Err(SecretStreamError::Io(std::io::ErrorKind::WriteZero.into()));
            }
            *sent += n;
            if *sent == bytes.len() {
                self.pending = None;
                w.flush().await?;
            }
        }
        Ok(())
    }

    /// Sends a keep-alive, or the rest of one. Cancel-safe.
    async fn send<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        encrypt: &mut secretstream::Push,
    ) -> Result<(), SecretStreamError> {
        if self.pending.is_none() {
            let encrypted = encrypt.next(&[]);
            let mut frame = Vec::with_capacity(3 + encrypted.len());
            let len = encrypted.len();
            frame.extend_from_slice(&[len as u8, (len >> 8) as u8, (len >> 16) as u8]);
            frame.extend_from_slice(&encrypted);
            self.pending = Some((frame, 0));
            self.last_write = Instant::now();
        }
        self.finish(w).await
    }
}

/// A frame read a piece at a time, whose progress survives a dropped read.
#[derive(Default)]
struct FrameReader {
    header: [u8; 3],
    header_filled: usize,
    /// The frame's length once its header is in.
    len: usize,
    body: Vec<u8>,
    filled: usize,
}

impl FrameReader {
    /// As [`read_frame`], except that dropping the future between two reads
    /// of the transport loses nothing: the next call goes on.
    ///
    /// Fails on a frame that declares more than `max_len` bytes, before
    /// allocating for it; the body's buffer grows as it arrives.
    async fn read<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        max_len: usize,
    ) -> Result<Option<Vec<u8>>, SecretStreamError> {
        while self.header_filled < 3 {
            match r.read(&mut self.header[self.header_filled..]).await {
                Ok(0) => return Ok(None),
                Ok(n) => self.header_filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(SecretStreamError::Io(e)),
            }
            if self.header_filled == 3 {
                self.len = self.header[0] as usize
                    | (self.header[1] as usize) << 8
                    | (self.header[2] as usize) << 16;
                if self.len > max_len {
                    return Err(SecretStreamError::HandshakeFrameTooLarge { len: self.len });
                }
                self.body = vec![0u8; self.len.min(INITIAL_FRAME_ALLOC)];
                self.filled = 0;
            }
        }
        loop {
            if self.filled == self.body.len() {
                if self.filled == self.len {
                    self.header_filled = 0;
                    self.filled = 0;
                    return Ok(Some(std::mem::take(&mut self.body)));
                }
                // Double the buffer as each part of the body arrives.
                let grown = self.filled.saturating_mul(2).min(self.len);
                self.body.resize(grown, 0);
            }
            match r.read(&mut self.body[self.filled..]).await {
                Ok(0) => return Err(SecretStreamError::UnexpectedEof),
                Ok(n) => self.filled += n,
                Err(_) => return Err(SecretStreamError::UnexpectedEof),
            }
        }
    }
}

// ── Stream ID derivation ─────────────────────────────────────────────────────

/// Compute the 32-byte stream identity for one side of the connection.
///
/// Equivalent to Node.js:
/// ```js
/// sodium.crypto_generichash(out, isInitiator ? NS_INITIATOR : NS_RESPONDER, handshakeHash)
/// ```
///
/// This is a keyed BLAKE2b-256: data = namespace constant, key = handshake hash.
fn stream_id(handshake_hash: &[u8; 64], is_initiator: bool) -> [u8; 32] {
    let ns = if is_initiator {
        ns_initiator()
    } else {
        ns_responder()
    };
    let mut mac: Blake2bMac256 =
        // SAFETY: BLAKE2b accepts keys from 1..=64 bytes; handshake_hash is always 64 bytes.
        KeyInit::new_from_slice(handshake_hash).expect("64-byte key is valid for BLAKE2b");
    mac.update(ns);
    let output = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&output);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_constants_are_distinct() {
        let ns = &*NS_SECRET_STREAM;
        assert_ne!(ns[0], ns[1]);
        assert_ne!(ns[1], ns[2]);
        assert_ne!(ns[0], ns[2]);
    }

    #[test]
    fn stream_id_differs_by_role() {
        let hash = [0xABu8; 64];
        let id_i = stream_id(&hash, true);
        let id_r = stream_id(&hash, false);
        assert_ne!(id_i, id_r);
    }

    #[test]
    fn frame_roundtrip() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let data = b"hello framing";
            let mut buf = Vec::new();
            write_frame(&mut buf, data).await.unwrap();

            assert_eq!(buf.len(), 3 + data.len());
            assert_eq!(buf[0], data.len() as u8);
            assert_eq!(buf[1], 0);
            assert_eq!(buf[2], 0);

            let mut cursor = std::io::Cursor::new(buf);
            let result = read_frame(&mut cursor).await.unwrap();
            assert_eq!(result.as_deref(), Some(data.as_slice()));
        });
    }

    /// A transport that counts the writes it is given.
    #[derive(Default)]
    struct CountingWriter {
        writes: usize,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_frame_is_one_write() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut transport = CountingWriter::default();
            write_frame(&mut transport, b"hello framing").await.unwrap();

            assert_eq!(transport.writes, 1);
            assert_eq!(transport.bytes.len(), 3 + 13);
        });
    }

    #[test]
    fn frame_eof_returns_none() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
            let result = read_frame(&mut cursor).await.unwrap();
            assert!(result.is_none());
        });
    }

    #[tokio::test]
    async fn a_frame_longer_than_the_first_allocation_is_read_whole() {
        for len in [INITIAL_FRAME_ALLOC, INITIAL_FRAME_ALLOC + 1, 5 * INITIAL_FRAME_ALLOC + 7] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut buf = Vec::new();
            write_frame(&mut buf, &data).await.unwrap();
            let mut cursor = std::io::Cursor::new(buf);
            assert_eq!(read_frame(&mut cursor).await.unwrap(), Some(data), "{len}");
        }

        // Cut short past the first allocation.
        let mut buf = Vec::new();
        write_frame(&mut buf, &vec![7u8; 3 * INITIAL_FRAME_ALLOC]).await.unwrap();
        buf.truncate(3 + 2 * INITIAL_FRAME_ALLOC);
        let mut cursor = std::io::Cursor::new(buf);
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(SecretStreamError::UnexpectedEof)
        ));
    }

    #[tokio::test]
    async fn a_handshake_frame_over_the_limit_fails_the_handshake() {
        let (mut client, server) = tokio::io::duplex(8192);
        let server = tokio::spawn(SecretStream::new(false, server, noise::generate_keypair()));

        // The largest length a frame can declare, and no body.
        client.write_all(&[0xff, 0xff, 0xff]).await.unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the handshake waited for the body")
            .unwrap()
            .err()
            .expect("the handshake accepted the frame");
        assert!(
            matches!(err, SecretStreamError::HandshakeFrameTooLarge { len: MAX_MESSAGE_LEN }),
            "{err:?}"
        );

        let mut cursor = std::io::Cursor::new([0x01, 0x10, 0x00]);
        assert!(matches!(
            read_handshake_frame(&mut cursor).await,
            Err(SecretStreamError::HandshakeFrameTooLarge { len: 0x1001 })
        ));
    }

    #[tokio::test]
    async fn handshake_and_exchange() {
        // Full in-process test using duplex streams (tokio::io::duplex).
        let (client_stream, server_stream) = tokio::io::duplex(8192);

        let kp_a = noise::generate_keypair();
        let kp_b = noise::generate_keypair();

        let (client_result, server_result) = tokio::join!(
            SecretStream::new(true, client_stream, kp_a),
            SecretStream::new(false, server_stream, kp_b),
        );

        let mut client = client_result.expect("client handshake failed");
        let mut server = server_result.expect("server handshake failed");

        // Send from client → server
        client.write(b"hello from client").await.unwrap();
        let msg = server.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"hello from client");

        // Send from server → client
        server.write(b"hello from server").await.unwrap();
        let msg = client.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"hello from server");

        // Multiple messages
        for i in 0..10 {
            let payload = format!("message {i}");
            client.write(payload.as_bytes()).await.unwrap();
            let msg = server.read().await.unwrap().expect("expected message");
            assert_eq!(msg, payload.as_bytes());
        }
    }

    #[tokio::test]
    async fn empty_message_roundtrip() {
        let (client_stream, server_stream) = tokio::io::duplex(8192);

        let (mut client, mut server) = tokio::try_join!(
            SecretStream::new(true, client_stream, noise::generate_keypair()),
            SecretStream::new(false, server_stream, noise::generate_keypair()),
        )
        .unwrap();

        // Empty messages are consumed as keepalives by read().
        // Send a real message after an empty one.
        client.write(b"").await.unwrap();
        client.write(b"after empty").await.unwrap();
        let msg = server.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"after empty");
    }

    #[tokio::test]
    async fn remote_public_key_matches() {
        let (client_stream, server_stream) = tokio::io::duplex(8192);

        let kp_a = noise::generate_keypair();
        let kp_b = noise::generate_keypair();
        let pk_a = kp_a.public_key;
        let pk_b = kp_b.public_key;

        let (client, server) = tokio::try_join!(
            SecretStream::new(true, client_stream, kp_a),
            SecretStream::new(false, server_stream, kp_b),
        )
        .unwrap();

        assert_eq!(*client.remote_public_key(), pk_b);
        assert_eq!(*server.remote_public_key(), pk_a);
        assert_eq!(client.handshake_hash(), server.handshake_hash());
    }

    #[tokio::test]
    async fn get_ref_is_the_transport() {
        /// A transport that can be told from any other.
        struct Named(tokio::io::DuplexStream, &'static str);

        impl AsyncRead for Named {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for Named {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.0).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let (client_stream, server_stream) = tokio::io::duplex(8192);
        let (client, server) = tokio::try_join!(
            SecretStream::new(true, Named(client_stream, "client"), noise::generate_keypair()),
            SecretStream::new(false, Named(server_stream, "server"), noise::generate_keypair()),
        )
        .unwrap();

        assert_eq!(client.get_ref().1, "client");
        assert_eq!(server.get_ref().1, "server");
    }

    #[tokio::test]
    async fn from_session_roundtrip() {
        let (client_stream, server_stream) = tokio::io::duplex(8192);

        let tx_key = [0x11u8; 32];
        let rx_key = [0x22u8; 32];
        let hash = [0xABu8; 64];
        let remote_pk = [0xCCu8; 32];

        let (client_result, server_result) = tokio::join!(
            SecretStream::from_session(true, client_stream, tx_key, rx_key, hash, remote_pk),
            SecretStream::from_session(false, server_stream, rx_key, tx_key, hash, remote_pk),
        );

        let mut client = client_result.expect("client from_session failed");
        let mut server = server_result.expect("server from_session failed");

        client.write(b"pre-keyed hello").await.unwrap();
        let msg = server.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"pre-keyed hello");

        server.write(b"pre-keyed reply").await.unwrap();
        let msg = client.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"pre-keyed reply");

        assert!(client.is_initiator());
        assert!(!server.is_initiator());
    }

    #[tokio::test]
    async fn into_split_roundtrip() {
        // Split both peers into read/write halves and exchange in both
        // directions concurrently. Proves the split preserves wire framing and
        // AEAD cipher behavior identically to the unsplit read()/write().
        let (client_stream, server_stream) = tokio::io::duplex(8192);

        let (client, server) = tokio::try_join!(
            SecretStream::new(true, client_stream, noise::generate_keypair()),
            SecretStream::new(false, server_stream, noise::generate_keypair()),
        )
        .unwrap();

        let (mut client_rd, mut client_wr) = client.into_split();
        let (mut server_rd, mut server_wr) = server.into_split();

        // client → server
        client_wr.write(b"hello from client").await.unwrap();
        let msg = server_rd.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"hello from client");

        // server → client
        server_wr.write(b"hello from server").await.unwrap();
        let msg = client_rd.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"hello from server");

        // Concurrent bidirectional bulk: writer and reader in separate tasks,
        // read_exact is never cancelled — the exact property the split provides.
        let writer = tokio::spawn(async move {
            for i in 0..100 {
                let payload = format!("bulk {i}");
                client_wr.write(payload.as_bytes()).await.unwrap();
            }
            client_wr.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut count = 0;
            while let Some(msg) = server_rd.read().await.unwrap() {
                assert_eq!(msg, format!("bulk {count}").as_bytes());
                count += 1;
            }
            count
        });
        writer.await.unwrap();
        assert_eq!(reader.await.unwrap(), 100);
    }

    #[tokio::test]
    async fn into_split_empty_keepalive() {
        // Empty messages are consumed as keepalives by the split read half,
        // matching SecretStream::read.
        let (client_stream, server_stream) = tokio::io::duplex(8192);

        let (client, server) = tokio::try_join!(
            SecretStream::new(true, client_stream, noise::generate_keypair()),
            SecretStream::new(false, server_stream, noise::generate_keypair()),
        )
        .unwrap();

        let (_client_rd, mut client_wr) = client.into_split();
        let (mut server_rd, _server_wr) = server.into_split();

        client_wr.write(b"").await.unwrap();
        client_wr.write(b"after empty").await.unwrap();
        let msg = server_rd.read().await.unwrap().expect("expected message");
        assert_eq!(msg, b"after empty");
    }

    // ── Keep-alive (issue #62, item 2) ───────────────────────────────────

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A transport that counts the bytes written to it.
    struct Tap<T> {
        inner: T,
        written: Arc<AtomicUsize>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for Tap<T> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Tap<T> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
            if let std::task::Poll::Ready(Ok(n)) = &polled {
                self.written.fetch_add(*n, Ordering::SeqCst);
            }
            polled
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// The bytes of an empty message on the wire: a 3-byte length and the
    /// 17 bytes a secretstream message adds to its plaintext.
    const KEEP_ALIVE_WIRE_LEN: usize = 3 + ABYTES;

    /// A stream that counts what it writes, and the remote it talks to.
    async fn tapped_pair() -> (
        SecretStream<Tap<tokio::io::DuplexStream>>,
        Arc<AtomicUsize>,
        SecretStream<tokio::io::DuplexStream>,
    ) {
        let (a_io, b_io) = tokio::io::duplex(1 << 20);
        let written = Arc::new(AtomicUsize::new(0));
        let tap = Tap { inner: a_io, written: Arc::clone(&written) };
        let (a, b) = tokio::try_join!(
            SecretStream::from_session(true, tap, [1; 32], [2; 32], [3; 64], [4; 32]),
            SecretStream::from_session(false, b_io, [2; 32], [1; 32], [3; 64], [5; 32]),
        )
        .unwrap();
        (a, written, b)
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_waiting_past_the_interval_sends_one_keep_alive_the_remote_drops() {
        let (mut a, written, mut b) = tapped_pair().await;
        a.set_keep_alive(Some(DEFAULT_KEEP_ALIVE));
        let setup = written.load(Ordering::SeqCst);

        let waited = tokio::time::timeout(Duration::from_millis(4_900), a.read()).await;
        assert!(waited.is_err());
        assert_eq!(written.load(Ordering::SeqCst), setup, "sent before the interval");

        let waited = tokio::time::timeout(Duration::from_millis(200), a.read()).await;
        assert!(waited.is_err());
        assert_eq!(written.load(Ordering::SeqCst), setup + KEEP_ALIVE_WIRE_LEN);

        // The remote reads past it to the next message, in order.
        a.write(b"after").await.unwrap();
        assert_eq!(b.read().await.unwrap().as_deref(), Some(&b"after"[..]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_puts_the_keep_alive_off_by_an_interval() {
        let (mut a, written, _b) = tapped_pair().await;
        a.set_keep_alive(Some(DEFAULT_KEEP_ALIVE));

        let _ = tokio::time::timeout(Duration::from_secs(3), a.read()).await;
        a.write(b"x").await.unwrap();
        let after_write = written.load(Ordering::SeqCst);

        // 7 s in, 4 s after the write.
        let _ = tokio::time::timeout(Duration::from_secs(4), a.read()).await;
        assert_eq!(written.load(Ordering::SeqCst), after_write);

        // 9 s in, 6 s after the write.
        let _ = tokio::time::timeout(Duration::from_secs(2), a.read()).await;
        assert_eq!(written.load(Ordering::SeqCst), after_write + KEEP_ALIVE_WIRE_LEN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_with_keep_alive_off_sends_none() {
        let (mut a, written, _b) = tapped_pair().await;
        let setup = written.load(Ordering::SeqCst);
        assert_eq!(a.keep_alive(), None);

        let _ = tokio::time::timeout(Duration::from_secs(600), a.read()).await;
        assert_eq!(written.load(Ordering::SeqCst), setup);
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_half_sends_its_keep_alive_after_the_interval_when_asked() {
        let (a, written, mut b) = tapped_pair().await;
        let setup = written.load(Ordering::SeqCst);
        let (_read, mut write) = a.with_keep_alive(Some(DEFAULT_KEEP_ALIVE)).into_split();

        let early = tokio::time::timeout(Duration::from_secs(4), write.write_keep_alive_when_idle()).await;
        assert!(early.is_err());
        assert_eq!(written.load(Ordering::SeqCst), setup);

        write.write_keep_alive_when_idle().await.unwrap();
        assert_eq!(written.load(Ordering::SeqCst), setup + KEEP_ALIVE_WIRE_LEN);

        write.write(b"after").await.unwrap();
        assert_eq!(b.read().await.unwrap().as_deref(), Some(&b"after"[..]));

        write.set_keep_alive(None);
        let never = tokio::time::timeout(Duration::from_secs(600), write.write_keep_alive_when_idle()).await;
        assert!(never.is_err());
    }

    #[tokio::test]
    async fn a_read_dropped_part_way_through_a_frame_loses_none_of_it() {
        let len = 3 * INITIAL_FRAME_ALLOC + 5;
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        write_frame(&mut wire, &data).await.unwrap();

        let (mut tx, mut rx) = tokio::io::duplex(1 << 20);
        let mut frame = FrameReader::default();
        // Cut in the header, in the first allocation and past it.
        let mut sent = 0;
        for cut in [2, 3 + 100, 3 + INITIAL_FRAME_ALLOC + 10] {
            tx.write_all(&wire[sent..cut]).await.unwrap();
            sent = cut;
            let waited =
                tokio::time::timeout(Duration::from_millis(50), frame.read(&mut rx, MAX_MESSAGE_LEN)).await;
            assert!(waited.is_err());
        }
        tx.write_all(&wire[sent..]).await.unwrap();
        let whole = tokio::time::timeout(Duration::from_secs(5), frame.read(&mut rx, MAX_MESSAGE_LEN))
            .await
            .expect("the rest of the frame never completed it");
        assert_eq!(whole.unwrap(), Some(data));
    }

    /// A stream over a pipe of `capacity` bytes that its remote does not read
    /// until it is told to: the send buffer of a remote whose window is closed.
    async fn pair_over_small_pipe(
        capacity: usize,
    ) -> (SecretStream<tokio::io::DuplexStream>, SecretStream<tokio::io::DuplexStream>) {
        let (a_io, b_io) = tokio::io::duplex(capacity);
        tokio::try_join!(
            SecretStream::from_session(true, a_io, [1; 32], [2; 32], [3; 64], [4; 32]),
            SecretStream::from_session(false, b_io, [2; 32], [1; 32], [3; 64], [5; 32]),
        )
        .unwrap()
    }

    /// 35 bytes of plaintext fill 55 of the pipe's 64 bytes (the 59-byte ID
    /// header fits it, so the handshake completes), so the 20-byte keep-alive
    /// behind it gets 9 bytes in and waits for room.
    const FILLER: &[u8] = b"0123456789012345678901234567890123x";

    #[tokio::test(start_paused = true)]
    async fn a_write_half_dropped_part_way_through_a_keep_alive_finishes_it_before_the_next_write() {
        let (a, mut b) = pair_over_small_pipe(64).await;
        let (_read, mut write) = a.with_keep_alive(Some(DEFAULT_KEEP_ALIVE)).into_split();
        write.write(FILLER).await.unwrap();

        // The Mux writer drops this when a frame is queued.
        let blocked = tokio::time::timeout(Duration::from_secs(10), write.write_keep_alive_when_idle()).await;
        assert!(blocked.is_err(), "the keep-alive found room in a full pipe");

        let (sent, got) = tokio::join!(write.write(b"after"), async {
            let first = b.read().await.unwrap();
            let second = b.read().await.unwrap();
            (first, second)
        });
        sent.unwrap();
        assert_eq!(got.0.as_deref(), Some(FILLER));
        assert_eq!(got.1.as_deref(), Some(&b"after"[..]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_dropped_part_way_through_a_keep_alive_leaves_the_stream_in_step() {
        let (mut a, mut b) = pair_over_small_pipe(64).await;
        a.set_keep_alive(Some(DEFAULT_KEEP_ALIVE));
        a.write(FILLER).await.unwrap();

        let blocked = tokio::time::timeout(Duration::from_secs(10), a.read()).await;
        assert!(blocked.is_err());

        let (sent, got) = tokio::join!(a.write(b"after"), async {
            let first = b.read().await.unwrap();
            let second = b.read().await.unwrap();
            (first, second)
        });
        sent.unwrap();
        assert_eq!(got.0.as_deref(), Some(FILLER));
        assert_eq!(got.1.as_deref(), Some(&b"after"[..]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_stream_reads_a_late_reply_without_a_keep_alive() {
        let (mut a, written, mut b) = tapped_pair().await;
        a.set_keep_alive(Some(DEFAULT_KEEP_ALIVE));
        a.write(b"request").await.unwrap();
        a.shutdown().await.unwrap();
        let after_shutdown = written.load(Ordering::SeqCst);
        assert_eq!(a.keep_alive(), None);

        assert_eq!(b.read().await.unwrap().as_deref(), Some(&b"request"[..]));
        let reply = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(8)).await;
            b.write(b"reply").await.unwrap();
            b
        });
        assert_eq!(a.read().await.unwrap().as_deref(), Some(&b"reply"[..]));
        assert_eq!(written.load(Ordering::SeqCst), after_shutdown);
        reply.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_interval_turns_the_keep_alive_off() {
        let (mut a, _written, _b) = tapped_pair().await;
        a.set_keep_alive(Some(Duration::ZERO));
        assert_eq!(a.keep_alive(), None);
        assert_eq!(a.with_keep_alive(Some(Duration::ZERO)).keep_alive(), None);

        // A zero interval that was taken for a due keep-alive would send at once, in a loop.
        let (a2, written, _b2) = tapped_pair().await;
        let setup = written.load(Ordering::SeqCst);
        let (_r, mut w) = a2.with_keep_alive(Some(Duration::from_secs(1))).into_split();
        w.set_keep_alive(Some(Duration::ZERO));
        assert_eq!(w.keep_alive(), None);
        let idle = tokio::time::timeout(Duration::from_secs(60), w.write_keep_alive_when_idle()).await;
        assert!(idle.is_err());
        assert_eq!(written.load(Ordering::SeqCst), setup);
    }
}
