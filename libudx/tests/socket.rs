#![deny(clippy::all)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{
    create_bound_socket, create_connected_pair, create_runtime, with_timeout, DEFAULT_TIMEOUT,
};

/// How long a refusal is given to come back before the next packet is sent.
const REFUSAL_DELAY: Duration = Duration::from_millis(200);

/// The address of a local port that nothing listens on.
fn closed_port() -> SocketAddr {
    let unused = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind failed");
    unused.local_addr().expect("local_addr failed")
}

#[tokio::test]
async fn socket_bind_and_local_addr() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (socket, addr) = create_bound_socket(&runtime).await;

        assert!(addr.port() > 0, "expected non-zero port, got {}", addr.port());
        assert_eq!(addr.ip(), "127.0.0.1".parse::<std::net::IpAddr>().unwrap());

        socket.close().await.expect("close failed");
    })
    .await;
}

#[tokio::test]
async fn socket_send_recv_datagram() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (socket_a, addr_a) = create_bound_socket(&runtime).await;
        let (socket_b, addr_b) = create_bound_socket(&runtime).await;

        let mut rx = socket_b.recv_start().expect("recv_start failed");

        let test_data = b"hello datagram";
        socket_a
            .send_to(test_data, addr_b)
            .expect("send_to failed");

        let datagram = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("recv timed out")
            .expect("channel closed");

        assert_eq!(datagram.data, test_data);
        assert_eq!(datagram.addr.port(), addr_a.port());

        socket_a.close().await.expect("close a failed");
        socket_b.close().await.expect("close b failed");
    })
    .await;
}

#[tokio::test]
async fn socket_close() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let socket = runtime
            .create_socket()
            .await
            .expect("create socket failed");
        socket
            .bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .expect("bind failed");

        socket.close().await.expect("close failed");
    })
    .await;
}

/// A socket keeps receiving after one of its datagrams is refused.
///
/// Windows reports the ICMP "port unreachable" that such a datagram draws as
/// an error on the socket's next receive (`WSAECONNRESET`). Other systems
/// report nothing. Either way the socket still works, so its receive loop
/// has to carry on.
#[tokio::test]
async fn socket_receives_after_a_refused_datagram() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (socket_a, _addr_a) = create_bound_socket(&runtime).await;
        let (socket_b, addr_b) = create_bound_socket(&runtime).await;

        let mut rx = socket_b.recv_start().expect("recv_start failed");

        socket_b
            .send_to(b"refused", closed_port())
            .expect("send_to failed");
        tokio::time::sleep(REFUSAL_DELAY).await;

        let test_data = b"still listening";
        socket_a.send_to(test_data, addr_b).expect("send_to failed");

        let datagram = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("socket stopped receiving after a refused datagram")
            .expect("channel closed");

        assert_eq!(datagram.data, test_data);

        socket_a.close().await.expect("close a failed");
        socket_b.close().await.expect("close b failed");
    })
    .await;
}

/// Datagrams sent at once from a just-bound socket all arrive, as a
/// holepuncher's NAT-sampling pings from a new socket must: a send that
/// waits for the socket to become writable must not be left waiting once
/// another send has gone out.
#[tokio::test]
async fn datagrams_sent_at_once_from_a_new_socket_all_arrive() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (socket_a, _addr_a) = create_bound_socket(&runtime).await;
        let (socket_b, addr_b) = create_bound_socket(&runtime).await;
        let mut rx = socket_b.recv_start().expect("recv_start failed");

        // The four pings of a puncher's NAT sample.
        let sent: Vec<u8> = (0..4).collect();
        for &n in &sent {
            socket_a.send_to(&[n], addr_b).expect("send_to failed");
        }

        let mut received = Vec::new();
        for _ in &sent {
            let datagram = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("only {received:?} of {sent:?} arrived"))
                .expect("channel closed");
            received.push(datagram.data[0]);
        }
        received.sort_unstable();
        assert_eq!(received, sent);

        socket_a.close().await.expect("close a failed");
        socket_b.close().await.expect("close b failed");
    })
    .await;
}

/// A datagram sent with its own TTL leaves the socket's TTL as it was, so
/// that only a holepunch probe goes out with the probe's low TTL (issue
/// #80). It is the first send of a just-bound socket, as a birthday
/// socket's probe is, and it arrives.
#[tokio::test]
async fn send_to_with_ttl_keeps_the_sockets_ttl() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (socket_a, addr_a) = create_bound_socket(&runtime).await;
        let (socket_b, addr_b) = create_bound_socket(&runtime).await;
        let mut rx = socket_b.recv_start().expect("recv_start failed");

        // The low TTL of a holepunch probe; a loopback datagram still
        // arrives with it.
        let probe_ttl = 5;
        let socket_ttl = socket_a.ttl().expect("ttl failed");
        assert_ne!(socket_ttl, probe_ttl, "the system default is not the probe's TTL");

        socket_a
            .send_to_with_ttl(&[0], addr_b, probe_ttl)
            .expect("send_to_with_ttl failed");
        assert_eq!(socket_a.ttl().expect("ttl failed"), socket_ttl);

        let datagram = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("recv timed out")
            .expect("channel closed");
        assert_eq!(datagram.data, [0]);
        assert_eq!(datagram.addr, addr_a);

        socket_a.close().await.expect("close a failed");
        socket_b.close().await.expect("close b failed");
    })
    .await;
}

/// What a socket sends while one of its datagrams has a TTL of its own goes
/// out with the socket's TTL (issue #80): sent meanwhile from other threads,
/// as a stream's packets are, it would otherwise leave with a holepunch
/// probe's low TTL and expire on the way.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_else_goes_out_with_a_datagrams_own_ttl() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (socket, _) = create_bound_socket(&runtime).await;
        let receiver = received_ttl::Receiver::bind();
        let to = receiver.local_addr();
        let probe_ttl = 5;
        let socket_ttl = socket.ttl().expect("ttl failed");
        assert_ne!(socket_ttl, probe_ttl, "the system default is not the probe's TTL");

        // The reader, the probe thread and the three other senders all start
        // together, so that the probes go out while the others are sending
        // rather than before any of them has been scheduled.
        let ready = Arc::new(tokio::sync::Barrier::new(5));
        let runtime_handle = tokio::runtime::Handle::current();

        // Read as the datagrams come, so that few are dropped for want of
        // room, until none has come for a while.
        let reading = std::thread::spawn({
            let (ready, runtime_handle) = (Arc::clone(&ready), runtime_handle.clone());
            move || {
                runtime_handle.block_on(ready.wait());
                std::iter::from_fn(|| receiver.recv()).collect::<Vec<_>>()
            }
        });

        let probing = Arc::new(AtomicBool::new(true));
        let probes = std::thread::spawn({
            let (socket, probing, ready) = (socket.clone(), Arc::clone(&probing), Arc::clone(&ready));
            move || {
                runtime_handle.block_on(ready.wait());
                for _ in 0..2000 {
                    // A full send buffer refuses a probe; the rest still test.
                    let _ = socket.send_to_with_ttl(b"probe", to, probe_ttl);
                }
                probing.store(false, Ordering::SeqCst);
            }
        });
        let mut others = Vec::new();
        for _ in 0..3 {
            let (socket, probing, ready) = (socket.clone(), Arc::clone(&probing), Arc::clone(&ready));
            others.push(tokio::spawn(async move {
                ready.wait().await;
                while probing.load(Ordering::SeqCst) {
                    socket.send_to(b"other", to).expect("send_to failed");
                    tokio::task::yield_now().await;
                }
            }));
        }
        // Joined off the runtime's threads, which the other senders need.
        tokio::task::spawn_blocking(move || probes.join().expect("probe thread"))
            .await
            .expect("join probes");
        for other in others {
            other.await.expect("sending task");
        }
        let received = tokio::task::spawn_blocking(move || reading.join().expect("reader"))
            .await
            .expect("join reader");

        let ttls_of = |data: &[u8]| -> Vec<u32> {
            received.iter().filter(|(d, _)| d == data).map(|&(_, ttl)| ttl).collect()
        };
        let others = ttls_of(b"other");
        let probes = ttls_of(b"probe");
        assert!(!others.is_empty() && !probes.is_empty(), "both kinds arrived");
        let low = others.iter().filter(|&&ttl| ttl != socket_ttl).count();
        assert_eq!(low, 0, "{low} of {} other datagrams left with another TTL", others.len());
        assert!(probes.iter().all(|&ttl| ttl == probe_ttl), "each probe had its own TTL");
    })
    .await;
}

/// A loopback receiver that reads the IPv4 TTL each datagram arrived with,
/// which `std` and tokio do not give.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod received_ttl {
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    /// Linux hands the TTL over as an `int` under `IP_TTL`, macOS as a byte
    /// under `IP_RECVTTL`.
    #[cfg(target_os = "linux")]
    const TTL_MESSAGE: libc::c_int = libc::IP_TTL;
    #[cfg(target_os = "macos")]
    const TTL_MESSAGE: libc::c_int = libc::IP_RECVTTL;

    pub struct Receiver(UdpSocket);

    impl Receiver {
        pub fn bind() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind failed");
            let on: libc::c_int = 1;
            // SAFETY: `on` is an `int`, the size given, for the socket's
            // own descriptor.
            let set = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_RECVTTL,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(set, 0, "IP_RECVTTL: {}", std::io::Error::last_os_error());
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("set_read_timeout failed");
            Self(socket)
        }

        pub fn local_addr(&self) -> SocketAddr {
            self.0.local_addr().expect("local_addr failed")
        }

        /// The next datagram and its TTL, or `None` once none has come for
        /// the read timeout.
        pub fn recv(&self) -> Option<(Vec<u8>, u32)> {
            let mut data = [0u8; 64];
            // `u64`s, for the alignment a control message needs.
            let mut control = [0u64; 8];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: data.len(),
            };
            // SAFETY: an all-zero `msghdr` is a valid empty one.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;

            // SAFETY: `msg` points at `iov` and `control`, which outlive the
            // call, with their sizes.
            let len = unsafe { libc::recvmsg(self.0.as_raw_fd(), &mut msg, 0) };
            if len < 0 {
                let error = std::io::Error::last_os_error();
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock, "recvmsg: {error}");
                return None;
            }

            // SAFETY: `msg` was filled in by `recvmsg`, and each header the
            // macros return lies within `control`.
            unsafe {
                let mut header = libc::CMSG_FIRSTHDR(&msg);
                while !header.is_null() {
                    if (*header).cmsg_level == libc::IPPROTO_IP && (*header).cmsg_type == TTL_MESSAGE {
                        let value = libc::CMSG_DATA(header);
                        #[cfg(target_os = "linux")]
                        let ttl = value.cast::<libc::c_int>().read_unaligned() as u32;
                        #[cfg(target_os = "macos")]
                        let ttl = u32::from(value.read());
                        return Some((data[..len as usize].to_vec(), ttl));
                    }
                    header = libc::CMSG_NXTHDR(&msg, header);
                }
            }
            panic!("a datagram came without its TTL");
        }
    }
}

/// A stream keeps receiving after a datagram from its socket is refused.
///
/// A DHT node sends its RPC datagrams and carries its streams on one socket,
/// so one peer that has gone must not stall every stream on that socket.
#[tokio::test]
async fn stream_receives_after_a_refused_datagram() {
    let _ = tracing_subscriber::fmt::try_init();

    with_timeout(DEFAULT_TIMEOUT, async {
        let runtime = create_runtime();
        let (stream_a, mut stream_b, _socket_a, socket_b) = create_connected_pair(&runtime).await;

        socket_b
            .send_to(b"refused", closed_port())
            .expect("send_to failed");
        tokio::time::sleep(REFUSAL_DELAY).await;

        let test_data = b"still connected";
        let write = tokio::spawn(async move {
            stream_a.write(test_data).await.expect("write failed");
            stream_a
        });

        let received = tokio::time::timeout(Duration::from_secs(5), stream_b.read())
            .await
            .expect("stream stopped receiving after a refused datagram")
            .expect("read failed")
            .expect("unexpected EOF");

        assert_eq!(received, test_data);

        let _stream_a = write.await.expect("join write");
    })
    .await;
}
