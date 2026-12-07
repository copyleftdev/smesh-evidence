//! The holder's side of a leased grant (RFC-0003, SMEV-035).
//!
//! A holder may dispatch only while its lease is alive by its own clock. It extends the
//! lease from the moment it *sent* a renewal request, and only once the coordinator has
//! acknowledged that request. The coordinator extends from the moment the request
//! *arrived*, which is later, so on one host (one monotonic clock) the holder's lease
//! always ends first. A holder whose renewals stop getting through therefore stops
//! dispatching before the coordinator gives its task to anyone else.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::adapter::{Fetcher, Response};
use crate::error::Result;

/// Most renewal requests one holder keeps unacknowledged: an input bound ([C]).
const MAX_PENDING: usize = 4096;

#[derive(Debug, Default)]
struct State {
    /// When each unacknowledged renewal was sent.
    sent: BTreeMap<u64, Instant>,
    expiry: Option<Instant>,
    stopped: bool,
}

/// Shared between the worker's dispatch path, its heartbeat and its reader.
#[derive(Debug)]
pub struct Holder {
    state: Mutex<State>,
    changed: Condvar,
    ttl: Duration,
}

impl Holder {
    pub fn new(ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            ttl,
        })
    }

    /// Note that renewal `seq` is about to be sent. Call before writing it.
    pub fn sending(&self, seq: u64) {
        if let Ok(mut state) = self.state.lock()
            && state.sent.len() < MAX_PENDING
        {
            let _ = state.sent.insert(seq, Instant::now());
        }
    }

    /// The coordinator acknowledged `seq`, granting `grant_ms`: the lease now runs to its
    /// send time plus the grant (never more than the TTL), if that is later than it
    /// already ran. Earlier pending requests are dropped.
    pub fn acknowledged(&self, seq: u64, grant_ms: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(sent) = state.sent.get(&seq).copied() {
            let grant = self.ttl.min(Duration::from_millis(grant_ms));
            let until = sent.checked_add(grant).unwrap_or(sent);
            state.expiry = Some(state.expiry.map_or(until, |e| e.max(until)));
            state.sent.retain(|n, _| *n > seq);
            self.changed.notify_all();
        }
    }

    /// No lease yet, or past it. A poisoned lock counts as expired: fail closed.
    pub fn expired(&self) -> bool {
        self.state
            .lock()
            .map_or(true, |s| s.expiry.is_none_or(|e| Instant::now() >= e))
    }

    /// What is left of the lease: zero before the first acknowledgement and after expiry.
    pub fn remaining(&self) -> Duration {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.expiry)
            .map_or(Duration::ZERO, |e| {
                e.saturating_duration_since(Instant::now())
            })
    }

    /// Wait at most `limit` for the first acknowledgement. False if none came.
    pub fn await_first(&self, limit: Duration) -> bool {
        let Ok(state) = self.state.lock() else {
            return false;
        };
        self.changed
            .wait_timeout_while(state, limit, |s| s.expiry.is_none())
            .is_ok_and(|(s, _)| s.expiry.is_some())
    }

    pub fn stop(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.stopped = true;
        }
    }

    pub fn stopped(&self) -> bool {
        self.state.lock().map_or(true, |s| s.stopped)
    }
}

/// A fetcher that reports its holder's lease to the kernel, which then refuses to
/// dispatch once the lease has run out.
#[derive(Debug)]
pub struct Leased<F> {
    inner: F,
    holder: Arc<Holder>,
}

impl<F> Leased<F> {
    pub fn new(inner: F, holder: Arc<Holder>) -> Self {
        Self { inner, holder }
    }
}

impl<F: Fetcher> Fetcher for Leased<F> {
    fn fetch(&mut self, url: &str, attempt: u32, pin: Option<IpAddr>) -> Result<Response> {
        self.inner.fetch(url, attempt, pin)
    }

    fn resolve(&mut self, host: &str, port: u16) -> Result<Option<Vec<IpAddr>>> {
        self.inner.resolve(host, port)
    }

    fn recorded_denial(&self, url: &str, attempt: u32) -> Option<bool> {
        self.inner.recorded_denial(url, attempt)
    }

    #[cfg(not(feature = "mutant-lease-unenforced"))]
    fn lease_expired(&self) -> bool {
        self.holder.expired()
    }

    /// Planted defect: the holder keeps dispatching after its lease ran out (SMEV-035).
    #[cfg(feature = "mutant-lease-unenforced")]
    fn lease_expired(&self) -> bool {
        let _ = &self.holder;
        false
    }

    fn wait(&mut self, seconds: u32) {
        self.inner.wait(seconds);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(3600);

    #[test]
    fn no_lease_before_the_first_acknowledgement() {
        let holder = Holder::new(TTL);
        holder.sending(0);
        assert!(holder.expired());
        assert!(!holder.await_first(Duration::from_millis(1)));
    }

    #[test]
    fn an_acknowledgement_extends_from_the_send_time() {
        let holder = Holder::new(Duration::from_millis(1));
        holder.sending(0);
        std::thread::sleep(Duration::from_millis(5));
        holder.acknowledged(0, u64::MAX);
        // Sent over a TTL ago: acknowledging it now gives no lease at all.
        assert!(holder.expired());
    }

    #[test]
    fn only_a_sent_request_can_be_acknowledged() {
        let holder = Holder::new(TTL);
        holder.acknowledged(7, u64::MAX);
        assert!(holder.expired());
        holder.sending(1);
        holder.acknowledged(1, u64::MAX);
        assert!(!holder.expired());
        assert!(holder.await_first(Duration::from_millis(1)));
    }

    #[test]
    fn a_stale_acknowledgement_never_shortens_the_lease() {
        let holder = Holder::new(TTL);
        holder.sending(1);
        holder.sending(2);
        holder.acknowledged(2, u64::MAX);
        holder.acknowledged(1, u64::MAX);
        assert!(!holder.expired());
    }

    #[test]
    fn a_grant_shorter_than_the_ttl_caps_the_lease() {
        let holder = Holder::new(TTL);
        holder.sending(0);
        holder.acknowledged(0, 0);
        assert!(holder.expired());
        assert_eq!(holder.remaining(), Duration::ZERO);
    }
}
