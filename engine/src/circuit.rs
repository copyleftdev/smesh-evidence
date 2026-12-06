//! Per-origin circuits for live fetches (RFC-0002 step 5), on `circuitbreaker-rs`.
//!
//! Each origin gets one breaker. A denial (401, 403), a rate limit (429), a server error
//! (5xx) or an adapter fault counts as a failure. After `consecutive_failures` of them the
//! circuit opens and the kernel sends that origin nothing; after `cooldown_ms` of wall
//! time it admits `probes` requests, and `consecutive_successes` successes close it.
//!
//! The breaker reads the wall clock, so its decisions cannot be recomputed. The kernel
//! journals every denial as `circuit_denied`, and a replay takes its decisions from the
//! journal instead of from a breaker.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use circuitbreaker_rs::{BreakerError, CircuitBreaker, DefaultPolicy, State};

use crate::policy::Circuit;

/// Most origins with a breaker: an input bound, not tuned ([C]).
pub const MAX_ORIGINS: usize = 4096;

/// The failure a breaker counts. It carries nothing: the journal holds the details.
#[derive(Debug, Clone, Copy)]
pub struct HopFailure;

impl fmt::Display for HopFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hop failed")
    }
}

impl std::error::Error for HopFailure {}

type Breaker = CircuitBreaker<DefaultPolicy, HopFailure>;

/// Whether a response counts against its origin's circuit.
/// Status 0 stands for a connection fault (timeout, refused, reset, TLS, malformed).
pub fn is_failure(status: u16) -> bool {
    matches!(status, 0 | 401 | 403 | 429) || (500..600).contains(&status)
}

/// One breaker per origin, created on first use.
pub struct Circuits {
    config: Circuit,
    breakers: BTreeMap<String, Breaker>,
}

impl fmt::Debug for Circuits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let states: BTreeMap<&str, String> = self
            .breakers
            .iter()
            .map(|(origin, b)| (origin.as_str(), format!("{:?}", b.current_state())))
            .collect();
        f.debug_struct("Circuits")
            .field("config", &self.config)
            .field("states", &states)
            .finish()
    }
}

impl Circuits {
    pub fn new(config: Circuit) -> Self {
        Self {
            config,
            breakers: BTreeMap::new(),
        }
    }

    /// Take the origin's breaker out, so the guarded operation may borrow its owner.
    /// Give it back with [`Circuits::put`].
    pub fn take(&mut self, origin: &str) -> Breaker {
        self.breakers
            .remove(origin)
            .unwrap_or_else(|| build(&self.config))
    }

    pub fn put(&mut self, origin: &str, breaker: Breaker) {
        if self.breakers.len() < MAX_ORIGINS || self.breakers.contains_key(origin) {
            let _ = self.breakers.insert(origin.to_owned(), breaker);
        }
    }

    /// Whether the origin's circuit is open now (for diagnostics and tests).
    pub fn is_open(&self, origin: &str) -> bool {
        self.breakers
            .get(origin)
            .is_some_and(|b| b.current_state() == State::Open)
    }
}

fn build(config: &Circuit) -> Breaker {
    // The rate-based trip is disabled (it would never meet `u64::MAX` calls); only
    // consecutive failures open a circuit, as the policy states.
    Breaker::builder()
        .failure_threshold(1.0)
        .min_throughput(u64::MAX)
        .consecutive_failures(config.consecutive_failures)
        .consecutive_successes(config.consecutive_successes)
        .cooldown(Duration::from_millis(config.cooldown_ms))
        .probe_interval(config.probes)
        .build()
}

/// Run `op` if the breaker admits it. `op` returns its value and whether it failed.
/// `None`: the circuit was open and `op` did not run.
pub fn guarded<T>(breaker: &Breaker, op: impl FnOnce() -> (T, bool)) -> Option<T> {
    let mut out = None;
    let result = breaker.call(|| {
        let (value, failed) = op();
        out = Some(value);
        if failed { Err(HopFailure) } else { Ok(()) }
    });
    match result {
        Err(BreakerError::Open) => None,
        _ => out,
    }
}

/// Count an outcome that happened without asking the breaker (a resumed run's journal).
pub fn record(breaker: &Breaker, failed: bool) {
    let _ = breaker.call(|| if failed { Err(HopFailure) } else { Ok(()) });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(cooldown_ms: u64) -> Circuit {
        Circuit {
            consecutive_failures: 2,
            cooldown_ms,
            probes: 1,
            consecutive_successes: 1,
        }
    }

    #[test]
    fn opens_after_consecutive_failures_and_denies() {
        let mut circuits = Circuits::new(config(60_000));
        let breaker = circuits.take("o");
        assert_eq!(guarded(&breaker, || (1, false)), Some(1));
        assert_eq!(guarded(&breaker, || (2, true)), Some(2));
        assert_eq!(
            guarded(&breaker, || (3, false)),
            Some(3),
            "a success resets the run"
        );
        assert_eq!(guarded(&breaker, || (4, true)), Some(4));
        assert_eq!(guarded(&breaker, || (5, true)), Some(5));
        let mut ran = false;
        assert_eq!(
            guarded(&breaker, || {
                ran = true;
                (6, false)
            }),
            None
        );
        assert!(!ran, "an open circuit runs nothing");
        circuits.put("o", breaker);
        assert!(circuits.is_open("o"));
        assert!(!circuits.is_open("other"));
    }

    #[test]
    fn half_opens_after_cooldown_and_a_probe_success_closes() {
        let breaker = Circuits::new(config(30)).take("o");
        let _ = guarded(&breaker, || ((), true));
        let _ = guarded(&breaker, || ((), true));
        assert_eq!(guarded(&breaker, || ((), false)), None);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            guarded(&breaker, || (7, false)),
            Some(7),
            "probe after cooldown"
        );
        assert_eq!(breaker.current_state(), State::Closed);
    }

    #[test]
    fn statuses_that_count() {
        for status in [0, 401, 403, 429, 500, 503, 599] {
            assert!(is_failure(status), "{status}");
        }
        for status in [200, 301, 304, 404, 410] {
            assert!(!is_failure(status), "{status}");
        }
    }
}
