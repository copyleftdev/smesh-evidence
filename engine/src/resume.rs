//! Resume after a coordinator crash (RFC-0003, SMEV-032).
//!
//! The journal is written ahead and the kernel is deterministic, so a resumed run
//! re-executes from the start. Its adapter and provider answer from the lines the crashed
//! run left until those are used up, and only then reach the network or the model. The
//! journal checks that re-execution reproduces each of those lines byte for byte.
//!
//! The one thing a crashed run's journal cannot say is whether an operation it dispatched
//! but never settled reached its source. Such a request is `fetch_interrupted`: its ticket
//! stays reserved, nothing is refunded, it is never sent again under that ticket, and the
//! URL may be retried as a new attempt under a new ticket. A route consultation journaled
//! as requested but never chosen likewise ends `interrupted`, and its model attempt stays
//! reserved.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use serde_json::Value;

use crate::adapter::{Fetcher, ReplayFetcher, Response};
use crate::error::{Error, Result, fail};
use crate::journal::{MAX_EVENTS, replay_fetcher};
use crate::router::{Consultation, Outcome, RouteProvider};

/// A crashed run's journal lines, read back.
fn records(prefix: &[String]) -> Result<Vec<Value>> {
    prefix
        .iter()
        .take(usize::try_from(MAX_EVENTS).unwrap_or(usize::MAX))
        .map(|line| serde_json::from_str(line).or_else(|e| fail("journal_invalid", e.to_string())))
        .collect()
}

fn kind(record: &Value) -> &str {
    record
        .get("event")
        .and_then(|e| e.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn key(detail: &Value) -> Result<(String, u32)> {
    let url = detail
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let attempt = detail
        .get("attempt")
        .and_then(Value::as_u64)
        .and_then(|a| u32::try_from(a).ok())
        .ok_or_else(|| Error::new("journal_invalid", "attempt"))?;
    Ok((url.to_owned(), attempt))
}

/// The prefix's answers first, then the live adapter.
#[derive(Debug)]
pub struct ResumeFetcher<F> {
    prefix: ReplayFetcher,
    /// Every request the crashed run dispatched.
    dispatched: BTreeSet<(String, u32)>,
    live: F,
    /// Dispatched requests re-execution has reached so far.
    reached: usize,
}

impl<F: Fetcher> ResumeFetcher<F> {
    pub fn new(prefix: &[String], artifacts: &BTreeMap<String, Vec<u8>>, live: F) -> Result<Self> {
        let mut dispatched = BTreeSet::new();
        for record in records(prefix)? {
            if kind(&record) == "operation_dispatched" {
                let _ = dispatched.insert(key(record.get("detail").unwrap_or(&Value::Null))?);
            }
        }
        Ok(Self {
            prefix: replay_fetcher(&prefix.join("\n"), artifacts)?,
            dispatched,
            live,
            reached: 0,
        })
    }

    fn in_prefix(&self) -> bool {
        self.reached < self.dispatched.len()
    }
}

impl<F: Fetcher> Fetcher for ResumeFetcher<F> {
    fn fetch(&mut self, url: &str, attempt: u32, pin: Option<IpAddr>) -> Result<Response> {
        let request = (url.to_owned(), attempt);
        if !self.dispatched.contains(&request) {
            return self.live.fetch(url, attempt, pin);
        }
        self.reached = self.reached.saturating_add(1);
        let known = self.prefix.recorded.contains_key(&request)
            || self.prefix.uncertain.contains_key(&request);
        if known {
            return self.prefix.fetch(url, attempt, pin);
        }
        interrupted(&mut self.live, url, attempt, pin)
    }

    fn resolve(&mut self, host: &str, port: u16) -> Result<Option<Vec<IpAddr>>> {
        let recorded = self
            .prefix
            .resolved
            .get_mut(&format!("{host}:{port}"))
            .and_then(VecDeque::pop_front);
        match recorded {
            Some(addresses) => Ok(Some(addresses)),
            None => self.live.resolve(host, port),
        }
    }

    fn recorded_denial(&self, url: &str, attempt: u32) -> Option<bool> {
        let request = (url.to_owned(), attempt);
        if self.prefix.denied.contains(&request) {
            return Some(true);
        }
        if self.dispatched.contains(&request) {
            return Some(false);
        }
        self.live.recorded_denial(url, attempt)
    }

    /// A wait the crashed run already sat through is not repeated.
    fn wait(&mut self, seconds: u32) {
        if !self.in_prefix() {
            self.live.wait(seconds);
        }
    }
}

/// Dispatched, never settled: delivery unknown. The ticket stays reserved and the request
/// is not sent again under it.
#[cfg(not(feature = "mutant-interrupted-resent"))]
fn interrupted<F: Fetcher>(
    _live: &mut F,
    url: &str,
    attempt: u32,
    _pin: Option<IpAddr>,
) -> Result<Response> {
    fail("fetch_interrupted", format!("{url} attempt {attempt}"))
}

/// Planted defect: the interrupted request is sent again under the ticket the crashed
/// run reserved for it, so one ticket pays for two requests (RFC-0003 SMEV-032).
#[cfg(feature = "mutant-interrupted-resent")]
fn interrupted<F: Fetcher>(
    live: &mut F,
    url: &str,
    attempt: u32,
    pin: Option<IpAddr>,
) -> Result<Response> {
    live.fetch(url, attempt, pin)
}

/// The prefix's consultations first, then the live provider.
#[derive(Debug)]
pub struct ResumeProvider {
    chosen: BTreeMap<String, Consultation>,
    requested: BTreeSet<String>,
    live: Option<Box<dyn RouteProvider>>,
}

impl ResumeProvider {
    /// `None` when neither the crashed run nor this one consults a provider. A crashed
    /// run that consulted one cannot resume without one.
    pub fn wrap(
        prefix: &[String],
        live: Option<Box<dyn RouteProvider>>,
    ) -> Result<Option<Box<dyn RouteProvider>>> {
        let mut requested = BTreeSet::new();
        for record in records(prefix)? {
            if kind(&record) == "route_requested" {
                let slate = record
                    .get("detail")
                    .and_then(|d| d.get("slate_id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::new("journal_invalid", "slate_id"))?;
                let _ = requested.insert(slate.to_owned());
            }
        }
        if !requested.is_empty() && live.is_none() {
            return fail(
                "usage",
                "this run consulted a router: resume needs --router",
            );
        }
        let chosen = chosen_of(prefix)?;
        if live.is_none() {
            return Ok(None);
        }
        Ok(Some(Box::new(Self {
            chosen,
            requested,
            live,
        })))
    }
}

/// Journaled consultations by slate, as replay reads them.
fn chosen_of(prefix: &[String]) -> Result<BTreeMap<String, Consultation>> {
    let mut chosen = BTreeMap::new();
    for record in records(prefix)? {
        if kind(&record) != "route_chosen" {
            continue;
        }
        let detail = record.get("detail").unwrap_or(&Value::Null);
        let slate = detail
            .get("slate_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let outcome = match detail.get("error").and_then(Value::as_str) {
            Some(kind) => Outcome::Error(crate::router::error_kind(kind)),
            None => Outcome::Answer(detail.get("output").cloned().unwrap_or(Value::Null)),
        };
        let latency_ms = detail
            .get("latency_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::new("journal_invalid", "latency_ms"))?;
        let _ = chosen.insert(
            slate.to_owned(),
            Consultation {
                outcome,
                latency_ms,
            },
        );
    }
    Ok(chosen)
}

impl RouteProvider for ResumeProvider {
    fn consult(&mut self, slate_id: &str, request: &str) -> Consultation {
        if let Some(recorded) = self.chosen.get(slate_id) {
            return recorded.clone();
        }
        if self.requested.contains(slate_id) {
            return Consultation {
                outcome: Outcome::Error("interrupted"),
                latency_ms: 0,
            };
        }
        match self.live.as_mut() {
            Some(live) => live.consult(slate_id, request),
            None => Consultation {
                outcome: Outcome::Error("provider_unavailable"),
                latency_ms: 0,
            },
        }
    }
}
