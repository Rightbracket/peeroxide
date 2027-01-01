//! Per-DHT-node limit on randomized holepunches.
//!
//! A punch against a random-class NAT is expensive: the side behind the NAT
//! opens up to 256 birthday sockets, the other side sprays 1750 probes. Node's
//! `hyperdht` allows one such punch at a time per DHT node, and no sooner than
//! 20 s after the previous one ended (`_randomPunchLimit`,
//! `_randomPunchInterval`). One [`RandomPunchGate`] is shared by every clone of
//! a node's `DhtHandle`, so its servers and its own dials draw on one budget.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Minimum time between the end of one randomized punch and the start of the
/// next, as in Node `hyperdht` 6.37.
pub(crate) const RANDOM_PUNCH_INTERVAL: Duration = Duration::from_secs(20);

#[derive(Default)]
struct State {
    active: bool,
    last_ended: Option<Instant>,
}

#[derive(Clone)]
pub(crate) struct RandomPunchGate {
    state: Arc<Mutex<State>>,
    interval: Duration,
}

impl RandomPunchGate {
    pub(crate) fn new() -> Self {
        Self::with_interval(RANDOM_PUNCH_INTERVAL)
    }

    pub(crate) fn with_interval(interval: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            interval,
        }
    }

    /// Reserve the node's single randomized-punch slot, or `None` when a punch
    /// is running or one ended less than the interval ago.
    pub(crate) fn try_acquire(&self) -> Option<RandomPunchPermit> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active {
            return None;
        }
        if state.last_ended.is_some_and(|t| t.elapsed() < self.interval) {
            return None;
        }
        state.active = true;
        Some(RandomPunchPermit {
            state: Arc::clone(&self.state),
            started: false,
        })
    }

    /// Record that the last punch that ran ended at `at`.
    #[cfg(test)]
    pub(crate) fn set_last_ended(&self, at: Instant) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).last_ended = Some(at);
    }
}

/// Holds the slot until dropped. The interval runs from the end of a punch
/// that started, so dropping a permit whose punch never began (a refused
/// round, a punch that could not start) frees the slot with no wait.
pub(crate) struct RandomPunchPermit {
    state: Arc<Mutex<State>>,
    started: bool,
}

impl RandomPunchPermit {
    /// Record that the punch has begun sending probes or opening sockets.
    pub(crate) fn mark_started(&mut self) {
        self.started = true;
    }
}

impl Drop for RandomPunchPermit {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active = false;
        if self.started {
            state.last_ended = Some(Instant::now());
        }
    }
}

/// A puncher's permit, shared with the guard that frees it when a `punch`
/// future is dropped part-way: the future's own state cannot reach the
/// puncher it borrows, and a cancelled punch must not keep the node's slot.
#[derive(Clone, Default)]
pub(crate) struct PermitSlot(Arc<Mutex<Option<RandomPunchPermit>>>);

impl PermitSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<RandomPunchPermit>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn is_held(&self) -> bool {
        self.lock().is_some()
    }

    pub(crate) fn hold(&self, permit: RandomPunchPermit) {
        *self.lock() = Some(permit);
    }

    pub(crate) fn mark_started(&self) {
        if let Some(permit) = self.lock().as_mut() {
            permit.mark_started();
        }
    }

    pub(crate) fn release(&self) {
        *self.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_punch_is_refused_while_one_runs() {
        let gate = RandomPunchGate::with_interval(Duration::ZERO);
        let first = gate.try_acquire().expect("idle node admits a punch");
        assert!(gate.try_acquire().is_none());
        drop(first);
        assert!(gate.try_acquire().is_some());
    }

    #[test]
    fn next_punch_waits_the_interval_after_the_last_ends() {
        let gate = RandomPunchGate::with_interval(Duration::from_millis(150));
        let mut permit = gate.try_acquire().expect("idle node admits a punch");
        permit.mark_started();
        drop(permit);
        assert!(gate.try_acquire().is_none(), "inside the interval");
        std::thread::sleep(Duration::from_millis(200));
        assert!(gate.try_acquire().is_some(), "after the interval");
    }

    #[test]
    fn a_punch_that_never_started_leaves_no_wait() {
        let gate = RandomPunchGate::with_interval(Duration::from_secs(20));
        drop(gate.try_acquire().expect("idle node admits a punch"));
        assert!(gate.try_acquire().is_some());
    }

    #[test]
    fn clones_share_one_budget() {
        let gate = RandomPunchGate::with_interval(Duration::ZERO);
        let other = gate.clone();
        let _held = gate.try_acquire().expect("idle node admits a punch");
        assert!(other.try_acquire().is_none());
    }

    #[test]
    fn default_interval_is_twenty_seconds() {
        assert_eq!(RANDOM_PUNCH_INTERVAL, Duration::from_secs(20));
    }
}
