//! A secret stream sends a keep-alive after 5 s without a write, as Node's
//! `@hyperswarm/secret-stream` does for a HyperDHT connection (issue #62,
//! item 2). It is acknowledged data, so a remote that has vanished ends the
//! idle stream through the transport's retransmission limit, and one that
//! answers keeps it open.

use std::net::SocketAddr;
use std::time::Duration;

use libudx::{UdxRuntime, UdxStreamHandle};
use peeroxide_dht::protomux::Mux;
use peeroxide_dht::secret_stream::{SecretStream, DEFAULT_KEEP_ALIVE};

/// The keep-alive interval, then the transport giving up on the unanswered
/// message: 6 retransmission timeouts of 1 to 2 s, 13 s in all. The bound
/// leaves room for a loaded runner.
const VANISHED_CLOSE_BOUND: Duration = Duration::from_secs(60);

struct Pair {
    a: SecretStream<libudx::UdxAsyncStream>,
    a_handle: UdxStreamHandle,
    b: SecretStream<libudx::UdxAsyncStream>,
    b_handle: UdxStreamHandle,
    _sockets: (libudx::UdxSocket, libudx::UdxSocket),
}

async fn connected_pair(runtime: &UdxRuntime) -> Pair {
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let socket_a = runtime.create_socket().await.unwrap();
    socket_a.bind(loopback).await.unwrap();
    let socket_b = runtime.create_socket().await.unwrap();
    socket_b.bind(loopback).await.unwrap();
    let stream_a = runtime.create_stream(1).await.unwrap();
    let stream_b = runtime.create_stream(2).await.unwrap();
    stream_a.connect(&socket_a, 2, socket_b.local_addr().await.unwrap()).await.unwrap();
    stream_b.connect(&socket_b, 1, socket_a.local_addr().await.unwrap()).await.unwrap();
    let (a, b) = (stream_a.into_async_stream(), stream_b.into_async_stream());
    let (a_handle, b_handle) = (a.handle(), b.handle());
    let (a, b) = tokio::join!(
        SecretStream::from_session(true, a, [1; 32], [2; 32], [3; 64], [4; 32]),
        SecretStream::from_session(false, b, [2; 32], [1; 32], [3; 64], [5; 32]),
    );
    Pair {
        a: a.unwrap().with_keep_alive(Some(DEFAULT_KEEP_ALIVE)),
        a_handle,
        b: b.unwrap().with_keep_alive(Some(DEFAULT_KEEP_ALIVE)),
        b_handle,
        _sockets: (socket_a, socket_b),
    }
}

/// Makes the remote stop answering, as a peer that lost its network does: its
/// stream and socket are dropped, which sends the other end nothing.
fn silence(
    stream: SecretStream<libudx::UdxAsyncStream>,
    handle: UdxStreamHandle,
    socket: libudx::UdxSocket,
) {
    drop((stream, handle, socket));
}

#[tokio::test]
async fn an_idle_stream_whose_remote_vanished_closes_within_a_bounded_time() {
    let runtime = UdxRuntime::new().unwrap();
    let Pair { mut a, a_handle, b, b_handle, _sockets } = connected_pair(&runtime).await;

    // Nothing answers for b any more, and neither side writes.
    silence(b, b_handle, _sockets.1);

    let read = tokio::time::timeout(VANISHED_CLOSE_BOUND, async move {
        // A reader waiting for data: what a connection does while idle.
        let _ = a.read().await;
    });
    read.await.expect("the idle read is still waiting: the keep-alive went unanswered for good");
    tokio::time::timeout(VANISHED_CLOSE_BOUND, a_handle.closed())
        .await
        .expect("the stream stays open");
}

#[tokio::test]
async fn an_idle_mux_whose_remote_vanished_closes_its_stream_within_a_bounded_time() {
    let runtime = UdxRuntime::new().unwrap();
    let Pair { a, a_handle, b, b_handle, _sockets } = connected_pair(&runtime).await;
    let (_mux, run) = Mux::new(a);
    tokio::spawn(run);

    silence(b, b_handle, _sockets.1);

    tokio::time::timeout(VANISHED_CLOSE_BOUND, a_handle.closed())
        .await
        .expect("the stream stays open");
}

#[tokio::test]
async fn an_idle_stream_whose_remote_answers_stays_open() {
    let runtime = UdxRuntime::new().unwrap();
    let Pair { mut a, a_handle, mut b, b_handle, _sockets } = connected_pair(&runtime).await;

    let (a_got, b_got) = tokio::join!(
        async {
            // Longer than two keep-alive intervals, with both sides reading.
            let idle = tokio::time::timeout(DEFAULT_KEEP_ALIVE * 2 + Duration::from_secs(2), a.read()).await;
            assert!(idle.is_err(), "a received data or an end during idle");
            b_handle.is_closed() || a_handle.is_closed()
        },
        async {
            let idle = tokio::time::timeout(DEFAULT_KEEP_ALIVE * 2 + Duration::from_secs(2), b.read()).await;
            assert!(idle.is_err(), "b received data or an end during idle");
            false
        },
    );
    assert!(!a_got && !b_got, "a stream closed while its remote answered");

    a.write(b"still here").await.unwrap();
    assert_eq!(b.read().await.unwrap().as_deref(), Some(&b"still here"[..]));
    b.write(b"me too").await.unwrap();
    assert_eq!(a.read().await.unwrap().as_deref(), Some(&b"me too"[..]));
}

/// Node clears the keep-alive when a stream ends, so a reply to a half-closed
/// stream is read however late it comes: a keep-alive written to the ended
/// UDX stream would fail the read instead.
#[tokio::test]
async fn a_half_closed_stream_reads_a_reply_that_comes_after_the_interval() {
    let runtime = UdxRuntime::new().unwrap();
    let Pair { mut a, a_handle, mut b, b_handle, _sockets } = connected_pair(&runtime).await;

    a.write(b"request").await.unwrap();
    a.shutdown().await.unwrap();
    assert_eq!(b.read().await.unwrap().as_deref(), Some(&b"request"[..]));

    let reply = tokio::spawn(async move {
        tokio::time::sleep(DEFAULT_KEEP_ALIVE + Duration::from_secs(3)).await;
        b.write(b"reply").await.unwrap();
        b
    });
    assert_eq!(a.read().await.unwrap().as_deref(), Some(&b"reply"[..]));
    assert!(!a_handle.is_closed() && !b_handle.is_closed());
    drop(reply.await.unwrap());
}

/// A real UDX stream behind a gate on how many bytes it takes: what a remote
/// with no room in its receive window does to a writer, at a byte count the
/// test chooses.
struct Gated {
    inner: libudx::UdxAsyncStream,
    room: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl tokio::io::AsyncRead for Gated {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Gated {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::sync::atomic::Ordering;
        let room = self.room.load(Ordering::SeqCst);
        if room == 0 {
            return std::task::Poll::Pending;
        }
        let take = room.min(buf.len());
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..take]);
        if let std::task::Poll::Ready(Ok(n)) = &polled {
            self.room.fetch_sub(*n, Ordering::SeqCst);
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

/// A keep-alive that is dropped part written, because the remote has no room
/// for the rest, must not leave the cipher out of step once room comes back.
async fn part_written_keep_alive_is_finished(split: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let runtime = UdxRuntime::new().unwrap();
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let socket_a = runtime.create_socket().await.unwrap();
    socket_a.bind(loopback).await.unwrap();
    let socket_b = runtime.create_socket().await.unwrap();
    socket_b.bind(loopback).await.unwrap();
    let stream_a = runtime.create_stream(11).await.unwrap();
    let stream_b = runtime.create_stream(12).await.unwrap();
    stream_a.connect(&socket_a, 12, socket_b.local_addr().await.unwrap()).await.unwrap();
    stream_b.connect(&socket_b, 11, socket_a.local_addr().await.unwrap()).await.unwrap();
    let room = Arc::new(AtomicUsize::new(usize::MAX));
    let gated = Gated { inner: stream_a.into_async_stream(), room: Arc::clone(&room) };
    let (a, b) = tokio::join!(
        SecretStream::from_session(true, gated, [1; 32], [2; 32], [3; 64], [4; 32]),
        SecretStream::from_session(false, stream_b.into_async_stream(), [2; 32], [1; 32], [3; 64], [5; 32]),
    );
    let b = b.unwrap();
    let interval = Some(Duration::from_secs(1));
    let (mut a, mut b) = (a.unwrap().with_keep_alive(interval), b.with_keep_alive(None));

    // Room for 9 of the keep-alive's 20 bytes.
    room.store(9, Ordering::SeqCst);
    if split {
        let (_read, mut write) = a.into_split();
        let blocked = tokio::time::timeout(Duration::from_secs(3), write.write_keep_alive_when_idle()).await;
        assert!(blocked.is_err(), "the keep-alive did not wait for room");
        room.store(usize::MAX, Ordering::SeqCst);
        write.write(b"after").await.unwrap();
    } else {
        let blocked = tokio::time::timeout(Duration::from_secs(3), a.read()).await;
        assert!(blocked.is_err(), "the keep-alive did not wait for room");
        room.store(usize::MAX, Ordering::SeqCst);
        a.write(b"after").await.unwrap();
    }
    let got = tokio::time::timeout(Duration::from_secs(10), b.read())
        .await
        .expect("the message after a part-sent keep-alive never arrived")
        .expect("it failed to decrypt");
    assert_eq!(got.as_deref(), Some(&b"after"[..]));
    drop((socket_a, socket_b));
}

#[tokio::test]
async fn a_read_dropped_while_a_keep_alive_waits_for_room_leaves_a_real_stream_in_step() {
    part_written_keep_alive_is_finished(false).await;
}

#[tokio::test]
async fn a_write_half_dropped_while_a_keep_alive_waits_for_room_leaves_a_real_stream_in_step() {
    part_written_keep_alive_is_finished(true).await;
}
