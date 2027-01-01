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
use std::sync::{Arc, OnceLock};

use libudx::UdxSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, Duration};

use crate::hyperdht_messages::{FIREWALL_CONSISTENT, FIREWALL_RANDOM, FIREWALL_UNKNOWN};
use crate::messages::Ipv4Peer;
use crate::nat::Nat;
use crate::random_punch::{PermitSlot, RandomPunchGate};
use crate::socket_pool::{
    coerce_firewall, random_port, HolepunchEvent as ProbeEvent, SocketPool, SocketRef,
};

const BIRTHDAY_SOCKETS: usize = 256;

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

/// How an initiator's punch ended, decided once for all of its sockets and
/// whoever waits on it: by the first probe from the peer, or by giving up
/// before one came.
#[derive(Clone)]
pub(crate) enum PunchEnd {
    /// The peer's probe from `addr` reached `socket`. The connection must
    /// run on this socket: the peer's NAT only lets in what comes from the
    /// mapping its probe reached.
    Landed { socket: UdxSocket, addr: SocketAddr },
    /// Given up first; a probe that comes later is ignored.
    GaveUp,
}

/// Where a puncher's [`PunchEnd`] is decided.
pub(crate) type PunchEndSlot = Arc<OnceLock<PunchEnd>>;

/// Set by [`Holepuncher::on_birthday_socket`].
type BirthdaySocketHook =
    Box<dyn FnMut(UdxSocket) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Frees a puncher's slot when the `punch` future holding it is dropped
/// before it finished.
struct ReleaseOnCancel {
    slot: PermitSlot,
    armed: bool,
}

impl Drop for ReleaseOnCancel {
    fn drop(&mut self) {
        if self.armed {
            self.slot.release();
        }
    }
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

    /// How the punch ended: set by the initiator's recv-adapter task whose
    /// socket the first probe reached, before it fires `Connected`, or by
    /// `destroy()`, before it fires `Aborted`, or by a caller that stops
    /// waiting, whichever comes first, so only one of them is acted on.
    end: PunchEndSlot,

    birthday_hook: Option<BirthdaySocketHook>,

    /// Handles to every spawned recv-adapter task: one per socket in
    /// `self.sockets` (the primary socket plus every birthday-attack
    /// socket opened by `open_birthday_sockets`). `destroy()` aborts all
    /// of them so cleanup is bounded and no task outlives the Holepuncher.
    recv_tasks: RecvTasks,

    /// The node's randomized-punch budget this puncher draws on, once
    /// [`Self::limit_random_punches`] has bound it.
    random_gate: Option<RandomPunchGate>,
    /// Held from the moment a randomized punch is admitted until the probe
    /// loops end, the punch turns out consistent, the puncher is destroyed or
    /// dropped, or the `punch` future holding it is dropped.
    random_permit: PermitSlot,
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

        let end = PunchEndSlot::default();
        let recv_task = spawn_recv_adapter_for_socket(
            &mut socket,
            is_initiator,
            event_tx.clone(),
            Arc::clone(&end),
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
            end,
            birthday_hook: None,
            recv_tasks: RecvTasks(recv_task.into_iter().collect()),
            random_gate: None,
            random_permit: PermitSlot::default(),
        })
    }

    /// Bind this puncher to `dht`'s randomized-punch budget (one such punch
    /// at a time per DHT node, at least 20 s apart, as Node `hyperdht`).
    /// Once bound, [`Self::punch`] declines a randomized punch the budget
    /// does not admit. Unbound punchers are unlimited, as before.
    pub fn limit_random_punches(&mut self, dht: &crate::rpc::DhtHandle) {
        self.random_gate = Some(dht.random_punch_gate().clone());
        // A reservation on the node it was bound to before would count
        // against this one.
        self.random_permit.release();
    }

    /// Whether punching this pair means a randomized punch (either side
    /// behind a random-class NAT), the kind that opens birthday sockets or
    /// sprays probes.
    fn is_random_punch(&self) -> bool {
        self.remote_firewall >= FIREWALL_RANDOM || self.nat.firewall >= FIREWALL_RANDOM
    }

    /// Reserve the node's randomized-punch slot for this puncher. Returns
    /// `true` when the punch may go ahead (not randomized, not bound to a
    /// budget, already holding the slot, or the slot was free) and `false`
    /// when the caller must answer "try later" instead of punching.
    pub fn reserve_random_punch(&mut self) -> bool {
        if !self.is_random_punch() || self.random_permit.is_held() {
            return true;
        }
        let Some(gate) = &self.random_gate else {
            return true;
        };
        match gate.try_acquire() {
            Some(permit) => {
                self.random_permit.hold(permit);
                true
            }
            None => false,
        }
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

    /// The socket the peer's probe reached, once an initiator's punch has
    /// landed: the primary socket, or one of the birthday sockets that a
    /// punch from behind a random-class NAT opens.
    pub(crate) fn landed_socket(&self) -> Option<&UdxSocket> {
        match self.end.get()? {
            PunchEnd::Landed { socket, .. } => Some(socket),
            PunchEnd::GaveUp => None,
        }
    }

    /// Where the punch's end is decided, for a caller that waits on it.
    pub(crate) fn end_slot(&self) -> PunchEndSlot {
        Arc::clone(&self.end)
    }

    /// Run `hook` on each birthday socket that a punch from behind a
    /// random-class NAT opens, and wait for it, before the socket sends
    /// its first probe.
    ///
    /// The peer connects on whichever socket its probe reached, so a
    /// server listens for the peer's stream on each of them this way, as a
    /// Node `hyperdht` server's stream takes its first packet on any of its
    /// sockets. The primary socket ([`Self::primary_socket`]) is there
    /// before the punch and gets no call. Setting a hook replaces the one
    /// set before.
    ///
    /// The hook runs on an initiator's birthday sockets too. The punch
    /// waits for it on each socket, with no time limit, so a slow hook
    /// slows the punch.
    pub fn on_birthday_socket<F, Fut>(&mut self, mut hook: F)
    where
        F: FnMut(UdxSocket) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.birthday_hook = Some(Box::new(move |socket| Box::pin(hook(socket))));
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
        // A future dropped part-way (a timeout, a select arm that lost) leaves
        // the puncher with the owner, who may keep it; the slot must not stay
        // held for as long as that lasts.
        let mut guard = ReleaseOnCancel { slot: self.random_permit.clone(), armed: true };
        let started = self.punch_inner(pool, runtime).await;
        guard.armed = false;
        if !started {
            // Nothing is probing, so a slot reserved up front frees now.
            self.random_permit.release();
        }
        started
    }

    async fn punch_inner(
        &mut self,
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
    ) -> bool {
        if self.done() || self.remote_addresses.is_empty() {
            return false;
        }

        self.punching = true;

        let local = coerce_firewall(self.nat.firewall);
        let remote = coerce_firewall(self.remote_firewall);

        let verified = self.first_verified_address();

        if local == FIREWALL_CONSISTENT && remote == FIREWALL_CONSISTENT {
            // Not a randomized punch. A slot reserved while the pair looked
            // randomized (a dial's, before the remote's final reply said
            // consistent) frees now, with no interval, since no randomized
            // punch ran; Node counts a punch only once it is randomized.
            self.random_permit.release();
            self.consistent_probe().await;
            return true;
        }

        let Some(verified_addr) = verified else {
            return false;
        };
        // An address the loops cannot send to must not take the node's slot,
        // nor start its interval, for a punch that sends nothing.
        if format!("{}:{}", verified_addr.host, verified_addr.port)
            .parse::<SocketAddr>()
            .is_err()
        {
            return false;
        }

        if local == FIREWALL_CONSISTENT && remote >= FIREWALL_RANDOM {
            if !self.start_random_punch() {
                return false;
            }
            self.random_probes(&verified_addr).await;
            return true;
        }

        if local >= FIREWALL_RANDOM && remote == FIREWALL_CONSISTENT {
            if !self.start_random_punch() {
                return false;
            }
            self.open_birthday_sockets(pool, runtime, &verified_addr).await;
            if self.punching {
                self.keep_alive_random_nat(&verified_addr).await;
            }
            return true;
        }

        false
    }

    /// Take the node's slot if not yet held, and mark the punch as begun so
    /// the 20 s interval runs from its end. `false` when the slot is busy.
    fn start_random_punch(&mut self) -> bool {
        if !self.reserve_random_punch() {
            self.punching = false;
            return false;
        }
        self.random_permit.mark_started();
        true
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
                    // Before the probe: the peer can answer it at once.
                    if let Some(hook) = self.birthday_hook.as_mut() {
                        hook(socket.socket.clone()).await;
                    }
                    // Cover this birthday socket's probe stream with its own
                    // recv-adapter task so a probe landing on it (rather than
                    // the primary socket) still fires `Connected`.
                    if let Some(handle) = spawn_recv_adapter_for_socket(
                        &mut socket,
                        self.is_initiator,
                        self.event_tx.clone(),
                        Arc::clone(&self.end),
                    ) {
                        self.recv_tasks.push(handle);
                    }
                    let _ = socket.send_holepunch(target, true);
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
                let _ = socket.send_holepunch(target, low_ttl_rounds > 0);
            }
            i += 1;

            if self.punching {
                sleep(Duration::from_millis(20)).await;
            }
        }

        self.auto_destroy();
    }

    /// **Note:** This method is retained for API compatibility but is not
    /// called by the production recv path. The internal recv-adapter tasks
    /// (one per socket) implement equivalent semantics through the shared
    /// landed-socket slot, which this method does not set.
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
        // The probe loops are over, so the node's slot frees even when a
        // connected puncher stays up to answer the peer.
        self.random_permit.release();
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
        self.random_permit.release();

        self.recv_tasks.abort_all();

        if !self.connected && self.end.set(PunchEnd::GaveUp).is_ok() {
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
/// [`run_recv_adapter`] task for it, sharing the same `end` slot and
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
    end: PunchEndSlot,
) -> Option<JoinHandle<()>> {
    let hp_rx = socket_ref.take_holepunch_rx()?;
    let socket_clone = socket_ref.socket.clone();
    Some(tokio::spawn(run_recv_adapter(
        hp_rx,
        socket_clone,
        is_initiator,
        event_tx,
        end,
    )))
}

async fn run_recv_adapter(
    mut hp_rx: mpsc::UnboundedReceiver<ProbeEvent>,
    socket: UdxSocket,
    is_initiator: bool,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    end: PunchEndSlot,
) {
    while let Some(probe) = hp_rx.recv().await {
        if is_initiator {
            // Set before `Connected` goes out, so whoever receives it finds
            // the socket.
            let landed = PunchEnd::Landed { socket: socket.clone(), addr: probe.addr };
            if end.set(landed).is_ok() {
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
            Arc::clone(&puncher.end),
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

    /// A probe a receive task has recorded wins over the puncher giving up
    /// before that task sends `Connected`: no `Aborted` goes out ahead of it
    /// (issue #80).
    #[tokio::test]
    async fn giving_up_after_a_probe_landed_sends_no_abort() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let mut puncher =
            Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, event_tx)
                .await
                .expect("puncher");
        let socket = puncher.primary_socket().expect("primary socket").socket.clone();
        let peer: SocketAddr = "203.0.113.7:49737".parse().unwrap();
        let _ = puncher.end.set(PunchEnd::Landed { socket, addr: peer });

        puncher.destroy();

        assert!(
            matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the puncher sent an event after the probe landed"
        );
        assert!(puncher.landed_socket().is_some(), "the landed socket is kept");
    }

    /// A puncher behind a random-class NAT whose peer is behind a
    /// consistent one, set up as `run_holepunch_rounds` leaves it, with a
    /// plain socket as the peer.
    async fn random_nat_puncher(
        pool: &SocketPool,
        runtime: &UdxRuntime,
        is_initiator: bool,
    ) -> (Holepuncher, mpsc::UnboundedReceiver<HolepunchEvent>, SocketRef) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut puncher =
            Holepuncher::new(pool, runtime, true, is_initiator, FIREWALL_CONSISTENT, event_tx)
                .await
                .expect("puncher");
        puncher.nat.firewall = FIREWALL_RANDOM;
        let peer = pool.acquire(runtime).await.expect("acquire peer");
        let peer_addr = peer.socket.local_addr().await.expect("peer local_addr");
        let remote = Ipv4Peer {
            host: "127.0.0.1".into(),
            port: peer_addr.port(),
        };
        puncher.update_remote(true, FIREWALL_CONSISTENT, &[remote], Some("127.0.0.1"));
        (puncher, event_rx, peer)
    }

    /// Behind a random-class NAT the peer's probe can reach any of the
    /// birthday sockets, and the connection has to run on the one it
    /// reached, whose NAT mapping the punched path goes through (issue #80).
    #[tokio::test]
    async fn a_random_nat_punch_lands_on_the_birthday_socket_the_probe_reached() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());
        let (mut puncher, mut event_rx, mut peer) = random_nat_puncher(&pool, &runtime, true).await;
        let primary_addr = puncher
            .primary_socket()
            .expect("primary socket")
            .socket
            .local_addr()
            .await
            .expect("primary local_addr");
        let peer_addr = peer.socket.local_addr().await.expect("peer local_addr");
        let mut probes = peer.take_holepunch_rx().expect("probe receiver");

        // The peer answers the second birthday socket's probe, as a
        // consistent NAT lets in the one whose port the peer's probe hits.
        let answerer = peer.socket.clone();
        let answer = tokio::spawn(async move {
            probes.recv().await.expect("first probe");
            let second = probes.recv().await.expect("second probe");
            answerer.send_to(&[0], second.addr).expect("answer");
            (second.addr, probes, peer)
        });

        let event = tokio::select! {
            _ = puncher.punch(&pool, &runtime) => panic!("the punch ended before the answer landed"),
            event = timeout(Duration::from_secs(10), event_rx.recv()) => {
                event.expect("Connected within 10s").expect("event_rx open")
            }
        };
        let (answered, _probes, _peer) = answer.await.expect("join answer");
        let HolepunchEvent::Connected { addr } = event else {
            panic!("expected Connected, got Aborted");
        };
        assert_eq!(addr, peer_addr, "Connected names the peer");

        let landed = puncher
            .landed_socket()
            .expect("the landed socket is known once Connected is out")
            .local_addr()
            .await
            .expect("landed local_addr");
        assert_eq!(landed, answered, "the landed socket is the one the peer answered");
        assert_ne!(landed, primary_addr, "the primary socket sent no probe");
        puncher.destroy();
    }

    /// A server behind a random-class NAT listens for the peer's stream on
    /// each birthday socket before that socket's probe goes out, since the
    /// peer can answer the probe, and connect, at once (issue #80).
    #[tokio::test]
    async fn the_birthday_hook_runs_before_each_sockets_first_probe() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());
        let (mut puncher, _event_rx, mut peer) = random_nat_puncher(&pool, &runtime, false).await;
        let primary_addr = puncher
            .primary_socket()
            .expect("primary socket")
            .socket
            .local_addr()
            .await
            .expect("primary local_addr");
        let mut probes = peer.take_holepunch_rx().expect("probe receiver");

        let hooked: Arc<std::sync::Mutex<Vec<SocketAddr>>> = Arc::default();
        let record = Arc::clone(&hooked);
        puncher.on_birthday_socket(move |socket| {
            let record = Arc::clone(&record);
            async move {
                // Slower than a loopback datagram, so a probe sent before
                // the hook is done arrives before the hook records it.
                tokio::time::sleep(Duration::from_millis(20)).await;
                let addr = socket.local_addr().await.expect("birthday local_addr");
                record.lock().unwrap().push(addr);
            }
        });

        let five_probes = async {
            for _ in 0..5 {
                let probe = probes.recv().await.expect("probe");
                assert!(
                    hooked.lock().unwrap().contains(&probe.addr),
                    "the probe from {} came before its socket's hook was done",
                    probe.addr
                );
            }
        };
        tokio::select! {
            _ = puncher.punch(&pool, &runtime) => panic!("the punch ended before five probes"),
            seen = timeout(Duration::from_secs(10), five_probes) => seen.expect("five probes within 10s"),
        }
        assert!(
            !hooked.lock().unwrap().contains(&primary_addr),
            "the primary socket is not a birthday socket"
        );
        puncher.destroy();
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

#[cfg(test)]
mod random_punch_limit_tests {
    use super::*;
    use crate::rpc::{spawn, DhtConfig};
    use libudx::UdxRuntime;

    /// A puncher behind a random-class NAT opened up to 256 birthday sockets
    /// per punch with no limit across punches.
    #[tokio::test]
    async fn punch_opens_no_birthday_sockets_while_the_nodes_slot_is_taken() {
        let runtime = UdxRuntime::new().expect("runtime");
        let (_task, dht) = spawn(
            &runtime,
            DhtConfig {
                bootstrap: vec![],
                ephemeral: Some(true),
                ..DhtConfig::default()
            },
        )
        .await
        .expect("spawn dht");
        let _other_punch = dht
            .random_punch_gate()
            .try_acquire()
            .expect("an idle node admits a punch");

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, event_tx)
            .await
            .expect("puncher");
        puncher.limit_random_punches(&dht);
        puncher.nat.firewall = FIREWALL_RANDOM;
        puncher.update_remote(
            true,
            FIREWALL_CONSISTENT,
            &[Ipv4Peer { host: "127.0.0.1".into(), port: 9 }],
            Some("127.0.0.1"),
        );

        assert!(!puncher.reserve_random_punch());
        assert!(!puncher.punch(&pool, &runtime).await);
        assert_eq!(puncher.sockets.len(), 1, "only the primary socket");
        let _ = dht.destroy().await;
    }

    #[tokio::test]
    async fn a_punch_that_does_not_start_frees_the_slot() {
        let runtime = UdxRuntime::new().expect("runtime");
        let gate = RandomPunchGate::with_interval(Duration::from_secs(20));

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, false, FIREWALL_RANDOM, event_tx)
            .await
            .expect("puncher");
        puncher.random_gate = Some(gate.clone());
        assert!(puncher.reserve_random_punch());
        assert!(gate.try_acquire().is_none(), "slot held");

        // No remote addresses: there is nothing to punch toward.
        assert!(!puncher.punch(&pool, &runtime).await);
        assert!(gate.try_acquire().is_some(), "slot freed, with no wait");
    }

    #[tokio::test]
    async fn a_cancelled_started_punch_still_starts_the_interval() {
        let runtime = UdxRuntime::new().expect("runtime");
        let gate = RandomPunchGate::with_interval(Duration::from_secs(20));

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, event_tx)
            .await
            .expect("puncher");
        puncher.random_gate = Some(gate.clone());
        puncher.nat.firewall = FIREWALL_CONSISTENT;
        puncher.update_remote(
            true,
            FIREWALL_RANDOM,
            &[Ipv4Peer { host: "192.0.2.1".into(), port: 9 }],
            Some("192.0.2.1"),
        );

        // The probe loop sprays random ports of a documentation-range
        // address and opens no sockets; cut it off while the punch is under way.
        let _ = tokio::time::timeout(Duration::from_millis(300), puncher.punch(&pool, &runtime)).await;
        assert!(
            gate.try_acquire().is_none(),
            "the 20 s interval runs from the end of a punch that started, cancelled or not"
        );
    }

    /// A cancelled `punch` whose owner keeps the puncher frees the node's
    /// slot at once; the owner holding the puncher is not a punch running.
    #[tokio::test]
    async fn a_cancelled_punch_frees_the_slot_though_its_owner_is_kept() {
        let runtime = UdxRuntime::new().expect("runtime");
        let gate = RandomPunchGate::with_interval(Duration::ZERO);

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, event_tx)
            .await
            .expect("puncher");
        puncher.random_gate = Some(gate.clone());
        puncher.nat.firewall = FIREWALL_CONSISTENT;
        puncher.update_remote(
            true,
            FIREWALL_RANDOM,
            &[Ipv4Peer { host: "192.0.2.1".into(), port: 9 }],
            Some("192.0.2.1"),
        );

        {
            let punch = puncher.punch(&pool, &runtime);
            tokio::pin!(punch);
            tokio::select! {
                _ = &mut punch => panic!("the probe loop runs for tens of seconds"),
                _ = sleep(Duration::from_millis(100)) => {
                    assert!(gate.try_acquire().is_none(), "slot held while punching");
                }
            }
        }
        assert!(gate.try_acquire().is_some(), "slot freed by the cancellation");
        drop(puncher);
    }

    /// A dial takes the node's slot while the remote looks randomized; when
    /// the remote's final reply says consistent, the punch is a consistent
    /// one, which must not hold the slot through its probe.
    #[tokio::test]
    async fn a_consistent_punch_frees_a_slot_reserved_for_a_randomized_one() {
        let runtime = UdxRuntime::new().expect("runtime");
        let gate = RandomPunchGate::with_interval(Duration::from_secs(20));

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_RANDOM, event_tx)
            .await
            .expect("puncher");
        puncher.random_gate = Some(gate.clone());
        puncher.nat.firewall = FIREWALL_CONSISTENT;
        assert!(puncher.reserve_random_punch());
        assert!(gate.try_acquire().is_none(), "slot reserved");

        puncher.update_remote(
            true,
            FIREWALL_CONSISTENT,
            &[Ipv4Peer { host: "192.0.2.1".into(), port: 9 }],
            Some("192.0.2.1"),
        );
        let punch = puncher.punch(&pool, &runtime);
        tokio::pin!(punch);
        tokio::select! {
            _ = &mut punch => panic!("the consistent probe runs for about 10 s"),
            _ = sleep(Duration::from_millis(100)) => {
                assert!(
                    gate.try_acquire().is_some(),
                    "the slot is free, with no interval, while the consistent probe runs"
                );
            }
        }
    }

    /// An address the probe loops cannot send to neither takes the slot nor
    /// starts the interval.
    #[tokio::test]
    async fn an_unsendable_address_takes_no_slot_and_starts_no_interval() {
        let runtime = UdxRuntime::new().expect("runtime");
        let gate = RandomPunchGate::with_interval(Duration::from_secs(20));

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, event_tx)
            .await
            .expect("puncher");
        puncher.random_gate = Some(gate.clone());
        puncher.nat.firewall = FIREWALL_CONSISTENT;
        puncher.update_remote(
            true,
            FIREWALL_RANDOM,
            &[Ipv4Peer { host: "not an address".into(), port: 9 }],
            Some("not an address"),
        );

        assert!(!puncher.punch(&pool, &runtime).await);
        assert!(gate.try_acquire().is_some(), "no slot taken, no wait started");
    }

    /// Binding a puncher to a node drops a reservation made on another.
    #[tokio::test]
    async fn rebinding_drops_a_reservation_on_the_old_node() {
        let runtime = UdxRuntime::new().expect("runtime");
        let old_gate = RandomPunchGate::with_interval(Duration::ZERO);

        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, false, FIREWALL_RANDOM, event_tx)
            .await
            .expect("puncher");
        puncher.random_gate = Some(old_gate.clone());
        assert!(puncher.reserve_random_punch());
        assert!(old_gate.try_acquire().is_none(), "reserved on the old node");

        let (_task, handle) = spawn(
            &runtime,
            DhtConfig { bootstrap: vec![], ephemeral: Some(true), ..DhtConfig::default() },
        )
        .await
        .expect("spawn");
        puncher.limit_random_punches(&handle);
        assert!(old_gate.try_acquire().is_some(), "old node's slot freed");
        assert!(puncher.reserve_random_punch(), "the new node's slot is taken afresh");
    }
}
