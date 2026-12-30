//! NAT hole-punching coordination for peer-to-peer connections.
//!
//! The `Holepuncher` drives the active-side hole-punching state machine
//! used by [`crate::hyperdht::HyperDhtHandle::connect`] to traverse symmetric
//! NATs and reach peers that cannot be dialed directly. It owns the local
//! [`crate::socket_pool::SocketPool`] used for birthday-attack probes, the
//! NAT classification analyzer, and the punch-message dispatch loop that
//! cooperates with the remote peer over a relayed control channel.
//!
//! Most consumers reach this module indirectly through `connect()` and the
//! resulting [`crate::hyperdht::PeerConnection`]; direct use is only needed
//! when building custom DHT clients that orchestrate the punch sequence
//! themselves. See `hyperdht/lib/holepuncher.js` in the Node.js reference
//! implementation for the protocol shape.

#![allow(missing_docs)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use libudx::UdxSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio::task::JoinHandle;
use tokio::time::{sleep, Duration};

use crate::hyperdht_messages::{FIREWALL_CONSISTENT, FIREWALL_RANDOM, FIREWALL_UNKNOWN};
use crate::messages::Ipv4Peer;
use crate::nat::Nat;
use crate::socket_pool::{
    coerce_firewall, random_port, HolepunchEvent as ProbeEvent, SocketPool, SocketRef,
};

const BIRTHDAY_SOCKETS: usize = 256;


/// How a punch gets through, as far as the caller needs to know. See
/// [`Holepuncher::punch_kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PunchKind {
    /// Neither NAT is random: one socket, a probe a second, about 10 s.
    Consistent,
    /// One NAT is random, so a port has to be found by chance: 256 sockets
    /// where that NAT is ours, 50 probes a second, about 35 s. To be done in
    /// turn, see [`RandomPunchTurns`].
    Random,
}

/// The least time from the end of one random punch to the start of the next,
/// as Node's `randomPunchInterval`.
const RANDOM_PUNCH_INTERVAL: Duration = Duration::from_secs(20);

/// Lets one [random](PunchKind::Random) punch go on at a time, and the next
/// start 20 s after it, as Node's `_randomPunches` and `_lastRandomPunch`.
/// Clones share the turns.
#[derive(Debug, Clone, Default)]
pub struct RandomPunchTurns(Arc<Mutex<TurnState>>);

#[derive(Debug, Default)]
struct TurnState {
    taken: bool,
    /// When the last turn ended. `None` before the first.
    last_end: Option<Instant>,
}

/// One random punch's turn, which ends when this is dropped.
#[derive(Debug)]
pub struct RandomPunchTurn(Arc<Mutex<TurnState>>);

impl RandomPunchTurns {
    /// Take the turn. `None` while another has it or it is too soon after.
    pub fn try_take(&self) -> Option<RandomPunchTurn> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let too_soon = state.last_end.is_some_and(|end| end.elapsed() < RANDOM_PUNCH_INTERVAL);
        if state.taken || too_soon {
            return None;
        }
        state.taken = true;
        Some(RandomPunchTurn(Arc::clone(&self.0)))
    }
}

impl Drop for RandomPunchTurn {
    fn drop(&mut self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.taken = false;
        state.last_end = Some(Instant::now());
    }
}

/// How to punch, given both NATs and the addresses the peer gave.
enum PunchStrategy {
    /// Neither NAT is random: probe the peer's addresses.
    Consistent,
    /// The peer's NAT is random: probe random ports of this host of its.
    RandomPorts(Ipv4Peer),
    /// Ours is: probe this address of the peer's from many sockets.
    BirthdaySockets(Ipv4Peer),
}

/// Called with each birthday socket before anything is sent on it. See
/// [`Holepuncher::set_birthday_socket_hook`].
type BirthdaySocketHook =
    Box<dyn FnMut(UdxSocket) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

#[non_exhaustive]
pub enum HolepunchEvent {
    Connected {
        addr: SocketAddr,
    },
    Aborted,
}

pub struct RemoteAddress {
    pub host: String,
    pub port: u16,
    pub verified: bool,
}

pub struct Holepuncher {
    pub(crate) nat: Nat,
    pub is_initiator: bool,
    pub punching: bool,
    pub connected: bool,
    pub destroyed: bool,

    pub remote_firewall: u64,
    pub remote_addresses: Vec<RemoteAddress>,
    pub remote_holepunching: bool,

    sockets: Vec<SocketRef>,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,

    /// The socket the punch landed on, once it has. Shared with the
    /// recv-adapter tasks: the initiator's sets it on the first inbound probe,
    /// so that later ones are no-ops. Also consulted by `destroy()` so an
    /// Aborted event isn't emitted on top of a Connected one.
    landed: Arc<OnceLock<UdxSocket>>,

    birthday_socket_hook: Option<BirthdaySocketHook>,

    /// Handles to every spawned recv-adapter task: one per socket in
    /// `self.sockets` (the primary socket plus every birthday-attack
    /// socket opened by `open_birthday_sockets`). `destroy()` aborts all
    /// of them so cleanup is bounded and no task outlives the Holepuncher.
    recv_tasks: RecvTasks,
}

impl Holepuncher {
    pub async fn new(
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
        firewalled: bool,
        is_initiator: bool,
        remote_firewall: u64,
        event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    ) -> Result<Self, crate::socket_pool::SocketPoolError> {
        let mut socket = pool.acquire(runtime).await?;

        let landed = Arc::new(OnceLock::new());
        let recv_task = spawn_recv_adapter_for_socket(
            &mut socket,
            is_initiator,
            event_tx.clone(),
            Arc::clone(&landed),
        );

        Ok(Self {
            nat: Nat::new(firewalled),
            is_initiator,
            punching: false,
            connected: false,
            destroyed: false,
            remote_firewall,
            remote_addresses: Vec::new(),
            remote_holepunching: false,
            sockets: vec![socket],
            event_tx,
            landed,
            birthday_socket_hook: None,
            recv_tasks: RecvTasks(recv_task.into_iter().collect()),
        })
    }

    pub fn update_remote(&mut self, punching: bool, firewall: u64, addresses: &[Ipv4Peer], verified_host: Option<&str>) {
        let mut remote_addrs = Vec::new();
        for addr in addresses {
            let is_verified = verified_host == Some(addr.host.as_str())
                || self.is_verified(&addr.host);
            remote_addrs.push(RemoteAddress {
                host: addr.host.clone(),
                port: addr.port,
                verified: is_verified,
            });
        }
        self.remote_firewall = firewall;
        self.remote_addresses = remote_addrs;
        self.remote_holepunching = punching;
    }

    fn is_verified(&self, host: &str) -> bool {
        self.remote_addresses.iter().any(|a| a.verified && a.host == host)
    }

    pub fn primary_socket(&self) -> Option<&SocketRef> {
        self.sockets.first()
    }

    /// The socket the punch landed on, set once [`HolepunchEvent::Connected`]
    /// has come. The connection has to be made on it: behind a random NAT it
    /// can be any of the birthday sockets, and no other has a NAT mapping that
    /// the peer reaches.
    pub(crate) fn landed_socket(&self) -> Arc<OnceLock<UdxSocket>> {
        Arc::clone(&self.landed)
    }

    /// Have `hook` called with each birthday socket that [`punch`](Self::punch)
    /// opens, before anything is sent on it. Not called for the
    /// [primary socket](Self::primary_socket).
    ///
    /// The peer may answer on any of them, so the passive side of a punch uses
    /// this to have a stream listen on each.
    pub fn set_birthday_socket_hook<F, Fut>(&mut self, mut hook: F)
    where
        F: FnMut(UdxSocket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.birthday_socket_hook = Some(Box::new(move |socket| Box::pin(hook(socket))));
    }

    /// What [`punch`](Self::punch), called now, would do. `None` where it can't
    /// punch and would return `false` at once: an unknown NAT, two random ones,
    /// a random one with no verified address of the peer's, or a punch that has
    /// landed or ended.
    pub fn punch_kind(&self) -> Option<PunchKind> {
        match self.strategy()? {
            PunchStrategy::Consistent => Some(PunchKind::Consistent),
            PunchStrategy::RandomPorts(_) | PunchStrategy::BirthdaySockets(_) => {
                Some(PunchKind::Random)
            }
        }
    }

    /// Enumerate IPv4 addresses of local network interfaces, paired with
    /// the supplied port, for advertising to remote peers. Mirrors Node
    /// `hyperdht/lib/holepuncher.js Holepuncher.localAddresses` — keeps
    /// only `family === 4 && !internal` (i.e. skips loopback). Falls back
    /// to `[127.0.0.1:port]` when no usable interface is found.
    pub fn local_addresses(port: u16) -> Vec<Ipv4Peer> {
        let mut out = Vec::new();
        if let Ok(ifs) = if_addrs::get_if_addrs() {
            for iface in ifs {
                if iface.is_loopback() {
                    continue;
                }
                if let std::net::IpAddr::V4(v4) = iface.ip() {
                    out.push(Ipv4Peer {
                        host: v4.to_string(),
                        port,
                    });
                }
            }
        }
        if out.is_empty() {
            out.push(Ipv4Peer {
                host: "127.0.0.1".to_string(),
                port,
            });
        }
        out
    }

    /// Return the address list to advertise as the holepunch payload's
    /// `addresses` field. Combines:
    ///
    /// 1. Reflexive samples accumulated by [`Self::auto_sample`] in
    ///    `self.nat.addresses` (the Node `addresses` source per
    ///    `hyperdht/lib/holepuncher.js:221-227`). These let off-host
    ///    peers punch through their respective NATs.
    /// 2. Local IPv4 interface addresses from [`Self::local_addresses`],
    ///    paired with `fallback_port`. These let same-host and same-LAN
    ///    peers reach us directly without requiring NAT hairpin.
    ///
    /// The reflexive samples come first because off-host punching is the
    /// hot path; the LAN entries serve as a hairpin-free fallback that
    /// Node achieves via its receiver-side `clientAddress.host ===
    /// serverAddress.host` shortcut (which we do not yet implement).
    ///
    /// If autoSample produced nothing, only the LAN entries are returned
    /// (which itself falls back to `[127.0.0.1:port]` if no usable
    /// interface is found).
    pub fn punch_addresses(&self, fallback_port: u16) -> Vec<Ipv4Peer> {
        Self::select_punch_addresses(self.nat.addresses.as_ref(), fallback_port)
    }

    pub(crate) fn select_punch_addresses(
        nat_addresses: Option<&Vec<Ipv4Peer>>,
        fallback_port: u16,
    ) -> Vec<Ipv4Peer> {
        let mut out = Vec::new();
        if let Some(addrs) = nat_addresses {
            out.extend(addrs.iter().cloned());
        }
        out.extend(Self::local_addresses(fallback_port));
        out
    }

    /// Seed `self.nat` with reflexive samples from the puncher socket's
    /// own NAT mapping by sending DHT pings via `dht.ping_via_socket(...)`.
    /// Mirrors Node `lib/holepuncher.js:13-20` + `lib/nat.js:25-79`. Must
    /// run BEFORE [`Self::punch`] or the NAT classification stays
    /// `UNKNOWN` and no punch strategy fires (the
    /// `coerce_firewall(UNKNOWN→CONSISTENT)` MVP lie that this method
    /// replaces; see commit history).
    ///
    /// Returns the number of new samples added. No-op (returns 0) if the
    /// puncher has no primary socket or its `dht_reply_rx` has already
    /// been consumed.
    pub async fn auto_sample(&mut self, dht: &crate::rpc::DhtHandle) -> usize {
        let (socket_clone, rx) = {
            let Some(socket_ref) = self.sockets.first_mut() else {
                return 0;
            };
            let Some(rx) = socket_ref.dht_reply_rx.take() else {
                return 0;
            };
            (socket_ref.socket.clone(), rx)
        };
        self.nat
            .auto_sample(dht, socket_clone, rx, crate::nat::NAT_MIN_SAMPLES as usize)
            .await
    }

    fn unstable(&self) -> bool {
        let fw = self.nat.firewall;
        (self.remote_firewall >= FIREWALL_RANDOM && fw >= FIREWALL_RANDOM)
            || fw == FIREWALL_UNKNOWN
    }

    pub async fn analyze(&mut self, allow_reopen: bool) -> bool {
        self.nat.analyzing().await;
        if !self.unstable() {
            return true;
        }
        if !allow_reopen {
            return false;
        }
        // Phase 3 MVP divergence from Node `_reopen()`: we do not destroy
        // the NAT and rebuild the socket pool. We give the sampler a
        // brief grace window and re-check `unstable()`. The outer probe
        // loop in `run_holepunch_rounds` provides retry coverage; full
        // reopen is a future extension if real-world peers need it.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        !self.unstable()
    }

    pub async fn punch(
        &mut self,
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
    ) -> bool {
        let Some(strategy) = self.strategy() else {
            return false;
        };

        self.punching = true;

        match strategy {
            PunchStrategy::Consistent => self.consistent_probe().await,
            PunchStrategy::RandomPorts(addr) => self.random_probes(&addr).await,
            PunchStrategy::BirthdaySockets(addr) => {
                self.open_birthday_sockets(pool, runtime, &addr).await;
                if self.punching {
                    self.keep_alive_random_nat(&addr).await;
                }
            }
        }
        true
    }

    /// `None` where [`punch_kind`](Self::punch_kind) is.
    fn strategy(&self) -> Option<PunchStrategy> {
        if self.done() || self.remote_addresses.is_empty() {
            return None;
        }

        let local = coerce_firewall(self.nat.firewall);
        let remote = coerce_firewall(self.remote_firewall);

        if local == FIREWALL_CONSISTENT && remote == FIREWALL_CONSISTENT {
            Some(PunchStrategy::Consistent)
        } else if local == FIREWALL_CONSISTENT && remote >= FIREWALL_RANDOM {
            self.first_verified_address().map(PunchStrategy::RandomPorts)
        } else if local >= FIREWALL_RANDOM && remote == FIREWALL_CONSISTENT {
            self.first_verified_address().map(PunchStrategy::BirthdaySockets)
        } else {
            None
        }
    }

    fn first_verified_address(&self) -> Option<Ipv4Peer> {
        self.remote_addresses.iter().find(|a| a.verified).map(|a| Ipv4Peer {
            host: a.host.clone(),
            port: a.port,
        })
    }

    async fn consistent_probe(&mut self) {
        if !self.is_initiator {
            sleep(Duration::from_secs(1)).await;
        }

        for tries in 0..10 {
            if !self.punching {
                break;
            }

            for addr in &self.remote_addresses {
                if !addr.verified && (tries & 3) != 0 {
                    continue;
                }
                let target: SocketAddr = match format!("{}:{}", addr.host, addr.port).parse() {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                if let Some(socket) = self.sockets.first() {
                    let _ = socket.send_holepunch(target, false);
                }
            }

            if self.punching {
                sleep(Duration::from_secs(1)).await;
            }
        }

        self.auto_destroy();
    }

    async fn random_probes(&mut self, remote_addr: &Ipv4Peer) {
        for _ in 0..1750 {
            if !self.punching {
                break;
            }

            let port = random_port();
            let target: SocketAddr = match format!("{}:{port}", remote_addr.host).parse() {
                Ok(a) => a,
                Err(_) => continue,
            };
            if let Some(socket) = self.sockets.first() {
                let _ = socket.send_holepunch(target, false);
            }

            if self.punching {
                sleep(Duration::from_millis(20)).await;
            }
        }

        self.auto_destroy();
    }

    async fn open_birthday_sockets(
        &mut self,
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
        remote_addr: &Ipv4Peer,
    ) {
        let target: SocketAddr = match format!("{}:{}", remote_addr.host, remote_addr.port).parse() {
            Ok(a) => a,
            Err(_) => return,
        };

        while self.punching && self.sockets.len() < BIRTHDAY_SOCKETS {
            match pool.acquire(runtime).await {
                Ok(mut socket) => {
                    if let Some(hook) = self.birthday_socket_hook.as_mut() {
                        hook(socket.socket.clone()).await;
                    }
                    // Cover this birthday socket's probe stream with its own
                    // recv-adapter task so a probe landing on it (rather than
                    // the primary socket) still fires `Connected`.
                    if let Some(handle) = spawn_recv_adapter_for_socket(
                        &mut socket,
                        self.is_initiator,
                        self.event_tx.clone(),
                        Arc::clone(&self.landed),
                    ) {
                        self.recv_tasks.push(handle);
                    }
                    let _ = socket.send_low_ttl_holepunch(target).await;
                    self.sockets.push(socket);
                }
                Err(_) => break,
            }
        }
    }

    async fn keep_alive_random_nat(&mut self, remote_addr: &Ipv4Peer) {
        let target: SocketAddr = match format!("{}:{}", remote_addr.host, remote_addr.port).parse() {
            Ok(a) => a,
            Err(_) => return,
        };

        sleep(Duration::from_millis(100)).await;

        let mut i = 0;
        let mut low_ttl_rounds: u32 = 1;

        for _ in 0..1750 {
            if !self.punching {
                break;
            }

            if i == self.sockets.len() {
                i = 0;
                low_ttl_rounds = low_ttl_rounds.saturating_sub(1);
            }

            if let Some(socket) = self.sockets.get(i) {
                let _ = if low_ttl_rounds > 0 {
                    socket.send_low_ttl_holepunch(target).await
                } else {
                    socket.send_holepunch(target, false)
                };
            }
            i += 1;

            if self.punching {
                sleep(Duration::from_millis(20)).await;
            }
        }

        self.auto_destroy();
    }

    /// **Note:** This method is retained for API compatibility but is not
    /// called by the production recv path. The internal recv-adapter task
    /// (spawned in `Holepuncher::new`) implements equivalent semantics with
    /// interior mutability via `landed`.
    pub fn on_holepunch_message(&mut self, addr: SocketAddr, socket_idx: usize) {
        if !self.is_initiator {
            if let Some(socket) = self.sockets.get(socket_idx) {
                let _ = socket.send_holepunch(addr, false);
            }
            return;
        }

        if self.connected {
            return;
        }

        self.connected = true;
        self.punching = false;

        let _ = self.event_tx.send(HolepunchEvent::Connected { addr });
    }

    fn done(&self) -> bool {
        self.destroyed || self.connected
    }

    fn auto_destroy(&mut self) {
        if !self.connected {
            self.destroy();
        }
    }

    pub fn destroy(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        self.punching = false;
        self.sockets.clear();
        self.nat.destroy();

        self.recv_tasks.abort_all();
        self.birthday_socket_hook = None;

        if !self.connected && self.landed.get().is_none() {
            let _ = self.event_tx.send(HolepunchEvent::Aborted);
        }
    }
}

/// A puncher's receive tasks, which end with it, even where it is dropped
/// without `destroy` (a connect given up on mid-punch): each holds a socket
/// that would keep it, and the socket, waiting for a probe that never comes.
#[derive(Default)]
struct RecvTasks(Vec<JoinHandle<()>>);

impl RecvTasks {
    fn push(&mut self, task: JoinHandle<()>) {
        self.0.push(task);
    }

    fn abort_all(&mut self) {
        for task in self.0.drain(..) {
            task.abort();
        }
    }
}

impl Drop for RecvTasks {
    fn drop(&mut self) {
        self.abort_all();
    }
}

/// Take ownership of `socket_ref`'s holepunch-probe receiver and spawn a
/// [`run_recv_adapter`] task for it, sharing the same `landed` and
/// `event_tx` as every other socket belonging to the same [`Holepuncher`].
/// Every socket that can receive a `PEER_HOLEPUNCH` probe — the primary
/// socket acquired in `Holepuncher::new`, and each birthday-attack socket
/// opened by `open_birthday_sockets` — must be covered this way, or a probe
/// landing on an uncovered socket will silently never fire `Connected`.
///
/// Returns `None` (spawning nothing) if `socket_ref`'s `holepunch_rx` has
/// already been taken; this should not happen for a freshly acquired
/// `SocketRef` but is handled defensively rather than panicking.
fn spawn_recv_adapter_for_socket(
    socket_ref: &mut SocketRef,
    is_initiator: bool,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    landed: Arc<OnceLock<UdxSocket>>,
) -> Option<JoinHandle<()>> {
    let hp_rx = socket_ref.take_holepunch_rx()?;
    let socket_clone = socket_ref.socket.clone();
    Some(tokio::spawn(run_recv_adapter(
        hp_rx,
        socket_clone,
        is_initiator,
        event_tx,
        landed,
    )))
}

async fn run_recv_adapter(
    mut hp_rx: mpsc::UnboundedReceiver<ProbeEvent>,
    socket: UdxSocket,
    is_initiator: bool,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    landed: Arc<OnceLock<UdxSocket>>,
) {
    while let Some(probe) = hp_rx.recv().await {
        if is_initiator {
            if landed.set(socket.clone()).is_ok() {
                tracing::info!(
                    target: "peeroxide::_events::holepunch::probe_received",
                    addr = %probe.addr,
                    "holepuncher(initiator): probe received, firing Connected"
                );
                let _ = event_tx.send(HolepunchEvent::Connected { addr: probe.addr });
                return;
            }
        } else {
            tracing::info!(
                target: "peeroxide::_events::holepunch::passive_reflected",
                addr = %probe.addr,
                "holepuncher(passive): probe received, reflecting"
            );
            let _ = socket.send_to(&[0u8], probe.addr);
        }
    }
}

pub fn match_address(local_addresses: &[Ipv4Peer], remote_local_addresses: &[Ipv4Peer]) -> Option<Ipv4Peer> {
    if remote_local_addresses.is_empty() {
        return None;
    }

    let mut best_segment = 1u8;
    let mut best_addr: Option<&Ipv4Peer> = None;

    for local in local_addresses {
        let a: Vec<&str> = local.host.split('.').collect();
        if a.len() != 4 {
            continue;
        }

        for remote in remote_local_addresses {
            let b: Vec<&str> = remote.host.split('.').collect();
            if b.len() != 4 {
                continue;
            }

            if a[0] == b[0] {
                if best_segment == 1 {
                    best_segment = 2;
                    best_addr = Some(remote);
                }

                if a[1] == b[1] {
                    if best_segment == 2 {
                        best_segment = 3;
                        best_addr = Some(remote);
                    }

                    if a[2] == b[2] {
                        return Some(remote.clone());
                    }
                }
            }
        }
    }

    best_addr.cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(host: &str, port: u16) -> Ipv4Peer {
        Ipv4Peer {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn match_address_exact_subnet() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("192.168.1.50", 6000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "192.168.1.50");
    }

    #[test]
    fn match_address_partial_subnet() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("192.168.2.50", 6000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "192.168.2.50");
    }

    #[test]
    fn match_address_different_network() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("10.0.0.1", 6000)];
        assert!(match_address(&local, &remote).is_none());
    }

    #[test]
    fn match_address_empty_remote() {
        let local = vec![peer("192.168.1.100", 5000)];
        assert!(match_address(&local, &[]).is_none());
    }

    #[test]
    fn match_address_picks_closest() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![
            peer("192.168.2.50", 6000),
            peer("192.168.1.99", 7000),
        ];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "192.168.1.99");
    }

    #[test]
    fn match_address_first_octet_only() {
        let local = vec![peer("10.0.0.1", 5000)];
        let remote = vec![peer("10.1.2.3", 6000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "10.1.2.3");
    }
}

#[cfg(test)]
mod recv_adapter_tests {
    use super::*;
    use crate::hyperdht_messages::{FIREWALL_OPEN, FIREWALL_UNKNOWN};
    use libudx::UdxRuntime;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn recv_adapter_initiator_emits_connected_on_first_probe() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());

        let (event_tx, mut event_rx) = mpsc::unbounded_channel();

        let puncher = Holepuncher::new(
            &pool,
            &runtime,
            true,
            true,
            FIREWALL_CONSISTENT,
            event_tx,
        )
        .await
        .expect("puncher");

        let primary = puncher.primary_socket().expect("primary socket");
        let target_addr = primary.socket.local_addr().await.expect("local_addr");

        let probe_socket = pool
            .acquire(&runtime)
            .await
            .expect("acquire")
            .socket
            .clone();
        let probe_local = probe_socket.local_addr().await.expect("probe local_addr");
        probe_socket
            .send_to(&[0u8], target_addr)
            .expect("send probe");

        let evt = timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("Connected within 2s")
            .expect("event_rx open");
        match evt {
            HolepunchEvent::Connected { addr } => {
                assert_eq!(addr, probe_local, "Connected.addr matches probe source");
            }
            _ => panic!("expected Connected, got something else"),
        }

        probe_socket
            .send_to(&[0u8], target_addr)
            .expect("send second probe");
        let evt2 = timeout(Duration::from_millis(500), event_rx.recv()).await;
        assert!(
            evt2.is_err(),
            "second probe should not emit a second event"
        );
    }

    /// Regression test for the birthday-socket recv-adapter coverage gap:
    /// previously only the primary socket's probe stream was watched, so a
    /// probe landing on a birthday-attack socket (opened by
    /// `open_birthday_sockets` for RANDOM-class NAT punching) never fired
    /// `Connected`. Registers a second socket exactly as
    /// `open_birthday_sockets` does and confirms a probe delivered to *that*
    /// socket (not the primary) still resolves the initiator's Connected
    /// event.
    #[tokio::test]
    async fn recv_adapter_covers_birthday_sockets() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();

        let mut puncher = Holepuncher::new(
            &pool,
            &runtime,
            true,
            true,
            FIREWALL_RANDOM,
            event_tx,
        )
        .await
        .expect("puncher");

        // Register a second ("birthday") socket exactly as
        // `open_birthday_sockets` would, without running the full punch loop.
        let mut extra = pool.acquire(&runtime).await.expect("acquire extra socket");
        let extra_addr = extra.socket.local_addr().await.expect("extra local_addr");
        if let Some(handle) = spawn_recv_adapter_for_socket(
            &mut extra,
            puncher.is_initiator,
            puncher.event_tx.clone(),
            Arc::clone(&puncher.landed),
        ) {
            puncher.recv_tasks.push(handle);
        }
        puncher.sockets.push(extra);
        assert_eq!(puncher.sockets.len(), 2, "primary + one birthday socket");

        // Send a probe to the SECOND (birthday) socket, not the primary one.
        let probe_socket = pool
            .acquire(&runtime)
            .await
            .expect("acquire probe socket")
            .socket
            .clone();
        let probe_local = probe_socket.local_addr().await.expect("probe local_addr");
        probe_socket
            .send_to(&[0u8], extra_addr)
            .expect("send probe to birthday socket");

        let evt = timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("Connected within 2s")
            .expect("event_rx open");
        match evt {
            HolepunchEvent::Connected { addr } => {
                assert_eq!(
                    addr, probe_local,
                    "Connected fires from a probe landing on the birthday socket"
                );
            }
            _ => panic!("expected Connected, got something else"),
        }
    }

    /// An initiator's puncher that takes its own NAT to be `local` and that of
    /// the peer, at `peer`, to be `remote`.
    async fn puncher_towards(
        pool: &SocketPool,
        runtime: &UdxRuntime,
        (local, remote): (u64, u64),
        peer: SocketAddr,
        event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    ) -> Holepuncher {
        let mut puncher = Holepuncher::new(pool, runtime, true, true, remote, event_tx)
            .await
            .expect("puncher");
        puncher.nat.firewall = local;
        let host = peer.ip().to_string();
        let peer = Ipv4Peer { host: host.clone(), port: peer.port() };
        puncher.update_remote(true, remote, &[peer], Some(&host));
        puncher
    }

    /// Behind a random NAT the peer's probe comes to whichever socket has the
    /// port it guessed. The connection is then made on that socket, so it has
    /// to be the one given, and its packets have to reach the peer.
    #[tokio::test]
    async fn random_punch_lands_on_the_birthday_socket_the_peer_reached() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());

        let mut peer = pool.acquire(&runtime).await.expect("acquire peer socket");
        let peer_addr = peer.socket.local_addr().await.expect("peer local_addr");
        let mut peer_rx = peer.take_holepunch_rx().expect("rx");

        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let nats = (FIREWALL_RANDOM, FIREWALL_CONSISTENT);
        let mut puncher = puncher_towards(&pool, &runtime, nats, peer_addr, event_tx).await;
        let primary = puncher.primary_socket().expect("primary socket").socket.clone();
        let primary_addr = primary.local_addr().await.expect("primary local_addr");
        let landed = puncher.landed_socket();
        let hooked = Arc::new(Mutex::new(vec![primary_addr]));
        let hook_seen = Arc::clone(&hooked);
        puncher.set_birthday_socket_hook(move |socket| {
            let hook_seen = Arc::clone(&hook_seen);
            async move {
                let addr = socket.local_addr().await.expect("local_addr");
                assert!(!hook_seen.lock().unwrap().contains(&addr), "once, and not the primary");
                hook_seen.lock().unwrap().push(addr);
            }
        });

        let answered = async {
            // Answer the third birthday socket and no other.
            let mut heard = Vec::new();
            while heard.len() < 3 {
                let probe = peer_rx.recv().await.expect("probe");
                assert!(
                    hooked.lock().unwrap().contains(&probe.addr),
                    "the hook comes before the socket's first probe"
                );
                if !heard.contains(&probe.addr) {
                    heard.push(probe.addr);
                }
            }
            peer.send_holepunch(heard[2], false).expect("answer");
            let event = event_rx.recv().await.expect("event_rx open");
            assert!(matches!(event, HolepunchEvent::Connected { addr } if addr == peer_addr));
            heard[2]
        };
        let answered = timeout(Duration::from_secs(10), async {
            tokio::select! {
                addr = answered => addr,
                _ = puncher.punch(&pool, &runtime) => panic!("gave up"),
            }
        })
        .await
        .expect("lands within 10s");

        let landed = landed.get().expect("set once Connected has come");
        assert_ne!(answered, primary_addr);
        assert_eq!(landed.local_addr().await.expect("local_addr"), answered);
        assert_eq!(
            landed.ttl().expect("ttl"),
            primary.ttl().expect("ttl"),
            "a low-TTL probe leaves the socket's TTL as it was"
        );
    }

    #[tokio::test]
    async fn punch_kind_tells_what_punch_would_do() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());
        let peer = SocketAddr::from(([127, 0, 0, 1], 9));

        for (nats, kind) in [
            ((FIREWALL_CONSISTENT, FIREWALL_CONSISTENT), Some(PunchKind::Consistent)),
            ((FIREWALL_OPEN, FIREWALL_CONSISTENT), Some(PunchKind::Consistent)),
            ((FIREWALL_CONSISTENT, FIREWALL_RANDOM), Some(PunchKind::Random)),
            ((FIREWALL_RANDOM, FIREWALL_CONSISTENT), Some(PunchKind::Random)),
            ((FIREWALL_RANDOM, FIREWALL_RANDOM), None),
            ((FIREWALL_UNKNOWN, FIREWALL_RANDOM), None),
            ((FIREWALL_RANDOM, FIREWALL_UNKNOWN), None),
        ] {
            let (event_tx, _event_rx) = mpsc::unbounded_channel();
            let mut puncher = puncher_towards(&pool, &runtime, nats, peer, event_tx).await;
            assert_eq!(puncher.punch_kind(), kind, "{nats:?}");
            if kind.is_none() {
                assert!(!puncher.punch(&pool, &runtime).await, "{nats:?}");
            }
            for addr in &mut puncher.remote_addresses {
                addr.verified = false;
            }
            let unverified = kind.filter(|kind| *kind != PunchKind::Random);
            assert_eq!(puncher.punch_kind(), unverified, "{nats:?} with no verified address");
            puncher.destroy();
            assert_eq!(puncher.punch_kind(), None, "{nats:?} after it ended");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn random_punches_take_turns() {
        let turns = RandomPunchTurns::default();
        let turn = turns.try_take().expect("the first");
        tokio::time::advance(RANDOM_PUNCH_INTERVAL * 3).await;
        assert!(turns.clone().try_take().is_none(), "while the first goes on");

        drop(turn);
        tokio::time::advance(RANDOM_PUNCH_INTERVAL - Duration::from_millis(1)).await;
        assert!(turns.try_take().is_none(), "too soon after it");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(turns.try_take().is_some());
    }

    #[tokio::test]
    async fn recv_adapter_passive_reflects_probe() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());

        let (event_tx, _event_rx) = mpsc::unbounded_channel();

        let puncher = Holepuncher::new(
            &pool,
            &runtime,
            true,
            false,
            FIREWALL_CONSISTENT,
            event_tx,
        )
        .await
        .expect("puncher");

        let primary = puncher.primary_socket().expect("primary socket");
        let puncher_addr = primary.socket.local_addr().await.expect("local_addr");

        let mut probe_socket_ref = pool.acquire(&runtime).await.expect("acquire");
        let probe_socket = probe_socket_ref.socket.clone();
        let mut probe_hp_rx = probe_socket_ref.take_holepunch_rx().expect("rx");

        probe_socket
            .send_to(&[0u8], puncher_addr)
            .expect("send probe");

        let reflection = timeout(Duration::from_secs(2), probe_hp_rx.recv())
            .await
            .expect("reflection within 2s")
            .expect("rx open");

        assert_eq!(
            reflection.addr, puncher_addr,
            "reflection comes from puncher's address"
        );
    }

    #[test]
    fn local_addresses_assigns_input_port_to_every_entry() {
        let addrs = Holepuncher::local_addresses(49737);
        assert!(!addrs.is_empty(), "must return at least loopback fallback");
        for a in &addrs {
            assert_eq!(a.port, 49737, "every entry uses the supplied port");
        }
    }

    #[test]
    fn local_addresses_excludes_loopback_when_other_ifaces_exist() {
        // On any host with a real network interface (CI runners, dev boxes),
        // the result must NOT contain only loopback. If only loopback is
        // returned, the host literally has no non-internal IPv4 interface
        // and the fallback path was taken — that's allowed but documented.
        let addrs = Holepuncher::local_addresses(1234);
        let has_real = addrs.iter().any(|a| a.host != "127.0.0.1");
        let only_loopback = !has_real;
        // We can't *force* a real interface to exist in CI, but we can at
        // least assert the function emits non-loopback when one is present.
        // If only_loopback, document that path was taken (test still passes).
        if only_loopback {
            assert_eq!(addrs.len(), 1, "loopback fallback must be exactly one entry");
            assert_eq!(addrs[0].host, "127.0.0.1");
        } else {
            assert!(
                addrs.iter().all(|a| a.host != "127.0.0.1"),
                "when real interfaces exist, loopback must be excluded entirely"
            );
        }
    }

    #[test]
    fn local_addresses_returns_only_ipv4_strings() {
        let addrs = Holepuncher::local_addresses(0);
        for a in &addrs {
            let parsed: std::net::Ipv4Addr = a.host.parse().expect("must parse as IPv4");
            assert_eq!(parsed.to_string(), a.host, "canonical form expected");
        }
    }

    #[test]
    fn local_addresses_fallback_is_loopback_zero_port_ok() {
        // The fallback path uses port=0 if requested; verify shape.
        let addrs = Holepuncher::local_addresses(0);
        assert!(!addrs.is_empty());
        for a in &addrs {
            assert_eq!(a.port, 0);
        }
    }

    #[test]
    fn select_punch_addresses_prepends_autosample_then_appends_local() {
        let nat_addrs = vec![
            Ipv4Peer { host: "47.197.162.13".into(), port: 49737 },
            Ipv4Peer { host: "47.197.162.13".into(), port: 49738 },
        ];
        let result = Holepuncher::select_punch_addresses(Some(&nat_addrs), 1234);
        let local = Holepuncher::local_addresses(1234);
        // First N entries are reflexive (in order), trailing entries are local.
        assert_eq!(result[..2], nat_addrs[..], "reflexive entries come first");
        assert_eq!(result[2..], local[..], "local entries appended after");
    }

    #[test]
    fn select_punch_addresses_falls_back_to_local_when_autosample_empty() {
        let empty: Vec<Ipv4Peer> = Vec::new();
        let result = Holepuncher::select_punch_addresses(Some(&empty), 1234);
        let expected = Holepuncher::local_addresses(1234);
        assert_eq!(result, expected, "empty nat.addresses → local only");
    }

    #[test]
    fn select_punch_addresses_falls_back_to_local_when_autosample_none() {
        let result = Holepuncher::select_punch_addresses(None, 5678);
        let expected = Holepuncher::local_addresses(5678);
        assert_eq!(result, expected, "None nat.addresses → local only");
    }
}
