//! The M0 run loop: fetch kernel (RFC-0002), ledger (RFC-0003), frontier and verifier
//! (RFC-0004). Deterministic given the adapter's responses; no clock or network of its own.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::adapter::{Fetcher, Response};
use crate::address::{self, Block, Verdict};
use crate::circuit::Circuits;
use crate::clock;
use crate::error::{Error, Result, add, fail};
use crate::journal::Journal;
use crate::ledger::Ledger;
use crate::policy::{Policy, Target, sha256_hex};
use crate::request::RunRequest;
use crate::router::{self, Candidate, Outcome, RouteProvider, Scorer};
use crate::url;

/// Upper bound on frontier pops per run; exceeding it is an integrity failure.
pub const MAX_STEPS: u64 = 5_000_000;
pub const EXTRACTOR: &str = "markdown-links-v1";
const RETRYABLE: [u16; 3] = [429, 500, 503];
/// Adapter errors after which delivery of the request is unknown.
pub const ADAPTER_FAULTS: [&str; 2] = ["adapter_io", "adapter_protocol"];
/// Faults of one live connection (timeout, refused or reset connection, TLS failure, a
/// malformed response), and a request the coordinator dispatched before it crashed, whose
/// delivery a resumed run cannot know (`fetch_interrupted`). They end that attempt only.
pub const URL_FAULTS: [&str; 4] = [
    "fetch_timeout",
    "fetch_io",
    "fetch_protocol",
    "fetch_interrupted",
];

/// One verified excerpt bound to an artifact and byte range.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub evidence_id: String,
    pub facet_id: String,
    pub source_url: String,
    pub observed_at: i64,
    pub digest: String,
    pub start: usize,
    pub end: usize,
    pub excerpt: String,
    /// Capture interval asserted by the archive, over every collapsed identical capture.
    pub captured: Option<(i64, i64)>,
    /// Other URLs proven to serve this observation: identical bytes or a redirect alias.
    pub also_seen: Vec<String>,
}

/// Most alias URLs kept per evidence record.
pub const MAX_ALIASES: usize = 64;

/// Normalized form of a URL, or the raw text when it cannot be parsed (the gate rejects it).
fn normalize(raw: &str) -> String {
    url::parse(raw).map_or_else(|_| raw.to_owned(), |u| u.render())
}

#[derive(Debug)]
pub struct Engine<'a, F: Fetcher> {
    pub run: &'a RunRequest,
    pub policy: &'a Policy,
    fetcher: F,
    pub ledger: Ledger,
    pub journal: Journal,
    pub now: i64,
    pub deadline: i64,
    robots: BTreeMap<String, Option<Vec<String>>>,
    pub skips: BTreeMap<String, String>,
    pub evidence: Vec<Evidence>,
    pub targets: Vec<Target>,
    pub halted: Option<&'static str>,
    /// Mesh: facets whose explicit assignment ended without a verified result, and why.
    pub lost: BTreeMap<String, &'static str>,
    /// Mesh: a verified worker's own facet state and reasons, when it found no evidence.
    pub remote: BTreeMap<String, (String, Vec<String>)>,
    scorer: Scorer,
    provider: Option<Box<dyn RouteProvider>>,
    candidates: u64,
    slates: u64,
    /// Depth each fetched URL (or redirect hop) was reached at; lowered by repair.
    known: BTreeMap<String, u32>,
    /// Least depth at which a URL was refused as beyond the crawl depth.
    deferred: BTreeMap<String, u32>,
    /// Links read from each fetched page, for depth repair without a refetch.
    links_of: BTreeMap<String, Vec<Link>>,
    /// Redirect hop issued by each URL.
    hops: BTreeMap<String, String>,
    /// Address exemptions from the policy (RFC-0002 step 3).
    exempt: Vec<Block>,
    /// Origins refused at resolution, and why. Sticky for the run.
    refused_origins: BTreeMap<String, &'static str>,
    /// Step 5: per-origin circuits and the `Retry-After` ceiling, when the policy sets them.
    circuits: Option<Circuits>,
    retry_after_ceiling: Option<u32>,
    /// Archive snapshots: their capture interval from the index, and the index they came
    /// from (RFC-0002, Archives).
    captures: BTreeMap<String, (i64, i64)>,
    index_of: BTreeMap<String, String>,
    /// URLs refused by step 5 (`circuit_open`, `retry_after_over_ceiling`).
    denied: BTreeMap<String, &'static str>,
    #[cfg(feature = "mutant-content-as-command")]
    directives: Vec<String>,
}

/// What resolution decided for one hop.
enum Hop {
    /// A scripted adapter: nothing to resolve or pin.
    Scripted,
    /// Connect only to the first address; all of them were judged.
    Pinned(std::net::IpAddr, Vec<std::net::IpAddr>),
    /// Refused before any ticket was spent.
    Refused,
}

/// Most addresses judged per resolution: an input bound, not tuned ([C]).
pub const MAX_ADDRESSES: usize = 32;
/// Redirect statuses followed (GET only, so 303, 307 and 308 behave like 301 and 302).
const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

impl<'a, F: Fetcher> Engine<'a, F> {
    pub fn new(
        run: &'a RunRequest,
        policy: &'a Policy,
        fetcher: F,
        provider: Option<Box<dyn RouteProvider>>,
    ) -> Result<Self> {
        let targets = run
            .facets
            .iter()
            .map(|f| {
                policy
                    .target(&f.authority_profile_id, &f.facet_id)
                    .ok_or_else(|| Error::new("profile_unknown", f.authority_profile_id.clone()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            run,
            policy,
            fetcher,
            ledger: Ledger::new(run.budget),
            journal: Journal::new(&run.run_id),
            now: clock::parse(&run.created_at)?,
            deadline: clock::parse(&run.deadline)?,
            robots: BTreeMap::new(),
            skips: BTreeMap::new(),
            evidence: Vec::new(),
            targets,
            halted: None,
            lost: BTreeMap::new(),
            remote: BTreeMap::new(),
            scorer: Scorer::new(run),
            provider,
            candidates: 0,
            slates: 0,
            known: BTreeMap::new(),
            deferred: BTreeMap::new(),
            links_of: BTreeMap::new(),
            hops: BTreeMap::new(),
            exempt: policy.exemptions()?,
            refused_origins: BTreeMap::new(),
            circuits: policy
                .network
                .as_ref()
                .and_then(|n| n.circuit)
                .map(Circuits::new),
            retry_after_ceiling: policy
                .network
                .as_ref()
                .and_then(|n| n.pacing)
                .map(|p| p.retry_after_ceiling_s),
            denied: BTreeMap::new(),
            captures: BTreeMap::new(),
            index_of: BTreeMap::new(),
            #[cfg(feature = "mutant-content-as-command")]
            directives: Vec::new(),
        })
    }

    /// Frontier walk from the policy seeds. In `scent` and `discovery` order the router
    /// orders one breadth-first level at a time. In `best_first` the frontier is one pool
    /// ranked by score, then depth, then ID, so a scented chain can be followed down.
    /// Depth repair keeps gating exact in every order: a page reached again by a shorter
    /// path re-offers its links and redirect hop at the corrected depth without a refetch,
    /// so the pages fetched are exactly those within the true depth limit, each once.
    pub fn crawl(&mut self) -> Result<()> {
        let started =
            json!({ "policy_digest": self.run.policy_digest, "seeds": self.policy.seeds });
        let _ = self
            .journal
            .append("run_started", self.now, None, &started)?;
        let seeds: Vec<String> = self.policy.seeds.iter().map(|s| normalize(s)).collect();
        let mut level = Vec::new();
        for seed in seeds {
            level.push(self.candidate(seed, "", 0)?);
        }
        let pooled = self.policy.frontier_order == "best_first";
        let mut next: Vec<Candidate> = Vec::new();
        let mut visited = BTreeSet::new();
        for _ in 0..MAX_STEPS {
            level.retain(|c| self.open(c, &visited));
            if level.is_empty() {
                if next.is_empty() {
                    return Ok(());
                }
                level = std::mem::take(&mut next);
                continue;
            }
            let chosen = self.route(&mut level, &mut next)?;
            let found = if visited.contains(&chosen.url) {
                Ok(self.repair(&chosen.url, chosen.depth))
            } else {
                self.step(&chosen.url, chosen.depth, &mut visited)
            };
            match found {
                Ok(offers) => {
                    for (url, anchor, depth) in self.with_hop(&chosen, offers) {
                        let candidate = self.candidate(url, &anchor, depth)?;
                        if pooled { &mut level } else { &mut next }.push(candidate);
                    }
                }
                Err(e)
                    if matches!(
                        e.code,
                        "budget_exhausted"
                            | "deadline_reached"
                            | "adapter_failed"
                            | "lease_expired"
                    ) =>
                {
                    self.halted = Some(e.code);
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        fail("frontier_unbounded", "MAX_STEPS exceeded")
    }

    /// Worth popping: never seen, deferred only at a greater depth, or seen deeper.
    #[cfg(not(feature = "mutant-no-depth-repair"))]
    fn open(&self, c: &Candidate, visited: &BTreeSet<String>) -> bool {
        if visited.contains(&c.url) {
            return self.known.get(&c.url).is_some_and(|d| c.depth < *d);
        }
        self.deferred.get(&c.url).is_none_or(|d| c.depth < *d)
    }

    /// Planted defect: the first depth a URL is met at is final (RFC-0005 SMEV-018).
    #[cfg(feature = "mutant-no-depth-repair")]
    fn open(&self, c: &Candidate, visited: &BTreeSet<String>) -> bool {
        !visited.contains(&c.url) && !self.deferred.contains_key(&c.url)
    }

    /// A fetched page reached by a shorter path: re-offer its links one deeper.
    fn repair(&mut self, url: &str, depth: u32) -> Vec<Offer> {
        let _ = self.known.insert(url.to_owned(), depth);
        if self.skips.get(url).is_some_and(|r| r == "beyond_depth") {
            let _ = self.skips.remove(url);
        }
        let below = depth.saturating_add(1);
        self.links_of
            .get(url)
            .map(|links| {
                links
                    .iter()
                    .map(|(u, a)| (u.clone(), a.clone(), below))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Links found at `chosen`, plus its redirect hop at the same depth, if any.
    fn with_hop(&self, chosen: &Candidate, offers: Vec<Offer>) -> Vec<Offer> {
        let mut out = offers;
        if let Some(hop) = self.hops.get(&chosen.url) {
            out.push((hop.clone(), String::new(), chosen.depth));
        }
        out
    }

    fn candidate(&mut self, url: String, anchor: &str, depth: u32) -> Result<Candidate> {
        self.candidates = add(self.candidates, 1)?;
        Ok(Candidate::new(self.candidates, url, anchor, depth))
    }

    fn score(&self, candidate: &Candidate, unmet: &BTreeSet<String>) -> u64 {
        if self.policy.frontier_order == "discovery" {
            return 0;
        }
        self.scorer.score(candidate, unmet)
    }

    fn unmet(&self) -> BTreeSet<String> {
        let met: BTreeSet<&str> = self.evidence.iter().map(|e| e.facet_id.as_str()).collect();
        self.run
            .facets
            .iter()
            .filter(|f| !met.contains(f.facet_id.as_str()))
            .map(|f| f.facet_id.clone())
            .collect()
    }

    /// Take the next candidate: the baseline's best, unless a consulted provider's
    /// answer survives validation.
    fn route(
        &mut self,
        level: &mut Vec<Candidate>,
        next: &mut Vec<Candidate>,
    ) -> Result<Candidate> {
        let unmet = self.unmet();
        let mut ranked: Vec<(u64, u64, usize)> = level
            .iter()
            .enumerate()
            .map(|(i, c)| (self.score(c, &unmet), c.id, i))
            .collect();
        let depth = |r: &(u64, u64, usize)| level.get(r.2).map_or(u32::MAX, |c| c.depth);
        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(depth(a).cmp(&depth(b)))
                .then(a.1.cmp(&b.1))
        });
        let baseline = ranked.first().map_or(0, |r| r.2);
        let picked = self.consult(level, next, &ranked, &unmet)?;
        if let Some(id) = picked {
            if let Some(at) = level.iter().position(|c| c.id == id) {
                return Ok(level.swap_remove(at));
            }
            if let Some(at) = next.iter().position(|c| c.id == id) {
                return Ok(next.swap_remove(at));
            }
        }
        if baseline >= level.len() {
            return fail("frontier_invalid", "empty level");
        }
        Ok(level.remove(baseline))
    }

    /// Ask the provider on a close call (RFC-0005). Returns a validated pick, if any.
    fn consult(
        &mut self,
        level: &[Candidate],
        next: &[Candidate],
        ranked: &[(u64, u64, usize)],
        unmet: &BTreeSet<String>,
    ) -> Result<Option<u64>> {
        let Some(router) = self.policy.router else {
            return Ok(None);
        };
        let take = usize::try_from(router.shortlist).unwrap_or(usize::MAX);
        let slate: Vec<&Candidate> = ranked
            .iter()
            .take(take)
            .filter_map(|r| level.get(r.2))
            .collect();
        let (Some(top), Some(second)) = (ranked.first(), ranked.get(1)) else {
            return Ok(None);
        };
        let available = self.ledger.available();
        let close = top.0.saturating_sub(second.0) <= router.margin;
        if !close || available.model_attempts < 1 || available.http_attempts < 1 {
            return Ok(None);
        }
        let Some(mut provider) = self.provider.take() else {
            return Ok(None);
        };
        self.ledger.reserve_model()?;
        self.slates = add(self.slates, 1)?;
        let slate_id = format!("s-{}", self.slates);
        let questions: Vec<&str> = self
            .run
            .facets
            .iter()
            .filter(|f| unmet.contains(&f.facet_id))
            .map(|f| f.question.as_str())
            .collect();
        let focus = self.scorer.focus(unmet);
        let request = router::request(&slate_id, &questions, &focus, &slate);
        self.route_requested(&slate_id, &request)?;
        let consultation = provider.consult(&slate_id, &request);
        self.provider = Some(provider);
        let undelivered = matches!(
            consultation.outcome,
            Outcome::Error("timeout" | "stale_slate" | "provider_unavailable" | "interrupted")
        );
        if !undelivered {
            self.ledger.commit_model()?;
        }
        let known = |id: u64| next.iter().chain(level.iter()).any(|c| c.id == id);
        let verdict = router::validate(
            &slate_id,
            &slate,
            &consultation.outcome,
            router.confidence_floor,
            &known,
        );
        let (output, error) = match &consultation.outcome {
            Outcome::Answer(v) => (v.clone(), Value::Null),
            Outcome::Error(kind) => (Value::Null, json!(kind)),
        };
        let baseline = slate.first().map(|c| c.label()).unwrap_or_default();
        let chosen = verdict.map_or_else(|_| baseline.clone(), |id| format!("c-{id}"));
        let detail = json!({
            "slate_id": slate_id, "contract": router::CONTRACT,
            "input_sha256": sha256_hex(request.as_bytes()),
            "candidates": slate.iter().map(|c| c.label()).collect::<Vec<_>>(),
            "baseline": baseline, "output": output, "error": error,
            "latency_ms": consultation.latency_ms, "chosen": chosen,
            "fallback": verdict.err(),
        });
        let _ = self
            .journal
            .append("route_chosen", self.now, None, &detail)?;
        Ok(verdict.ok())
    }

    /// Written ahead, like a dispatch: a consultation a crash interrupts is still known.
    fn route_requested(&mut self, slate_id: &str, request: &str) -> Result<()> {
        let requested =
            json!({ "slate_id": slate_id, "input_sha256": sha256_hex(request.as_bytes()) });
        let _ = self
            .journal
            .append("route_requested", self.now, None, &requested)?;
        Ok(())
    }

    fn step(
        &mut self,
        target: &str,
        depth: u32,
        visited: &mut BTreeSet<String>,
    ) -> Result<Vec<Offer>> {
        if !visited.insert(target.to_owned()) {
            return Ok(Vec::new());
        }
        if let Some(reason) = self.gate(target, depth)? {
            if reason == "beyond_depth" {
                // Not final: a shorter path found later may still admit it.
                let _ = visited.remove(target);
                self.defer(target, depth);
            }
            self.skip(target, reason);
            return Ok(Vec::new());
        }
        self.admit(target, depth);
        let below = depth.saturating_add(1);
        let links = self.visit(target, depth, visited)?;
        Ok(links.into_iter().map(|(u, a)| (u, a, below)).collect())
    }

    fn defer(&mut self, url: &str, depth: u32) {
        let at = self.deferred.entry(url.to_owned()).or_insert(depth);
        *at = (*at).min(depth);
    }

    /// Record the depth a URL is fetched at, clearing a superseded depth refusal.
    fn admit(&mut self, url: &str, depth: u32) {
        let _ = self.known.insert(url.to_owned(), depth);
        let _ = self.deferred.remove(url);
        if self.skips.get(url).is_some_and(|r| r == "beyond_depth") {
            let _ = self.skips.remove(url);
        }
    }

    /// Scope, fail-closed robots, depth. Every proposer's URL passes the same gate.
    fn gate(&mut self, target: &str, depth: u32) -> Result<Option<&'static str>> {
        let Ok(parsed) = url::parse(target) else {
            return Ok(Some("url_invalid"));
        };
        if !self.admitted(&parsed.origin) {
            return Ok(Some("out_of_scope"));
        }
        let Some(rules) = self.robots_for(&parsed.origin)? else {
            let robots = format!("{}/robots.txt", parsed.origin);
            let refused = self.refusal_of(&robots);
            return Ok(Some(refused.unwrap_or("origin_blocked")));
        };
        if rules
            .iter()
            .any(|rule| !rule.is_empty() && parsed.path.starts_with(rule.as_str()))
        {
            return Ok(Some("robots_blocked"));
        }
        if depth > self.run.crawl_depth {
            return Ok(Some("beyond_depth"));
        }
        Ok(None)
    }

    /// One budgeted attempt at robots.txt per origin. 200 sets its rules, 404 or 410 sets
    /// none (RFC 9309), and anything else blocks the origin. With `robots: ignore` nothing is
    /// fetched and no rule applies.
    fn robots_for(&mut self, origin: &str) -> Result<Option<Vec<String>>> {
        if self.policy.robots_ignored() {
            return Ok(Some(Vec::new()));
        }
        if let Some(cached) = self.robots.get(origin) {
            return Ok(cached.clone());
        }
        let (response, _) = self.attempt(&format!("{origin}/robots.txt"), 0)?;
        if robots_absent(response.status) {
            let _ = self.robots.insert(origin.to_owned(), Some(Vec::new()));
            return Ok(Some(Vec::new()));
        }
        let rules = (response.status == 200)
            .then(|| String::from_utf8(response.body).ok())
            .flatten()
            .map(|text| {
                text.lines()
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(k, _)| k.trim().eq_ignore_ascii_case("disallow"))
                    .map(|(_, v)| v.trim().to_owned())
                    .collect()
            });
        let _ = self.robots.insert(origin.to_owned(), rules.clone());
        Ok(rules)
    }

    /// Follow a redirect chain, gating every hop; read the final page.
    fn visit(
        &mut self,
        start: &str,
        depth: u32,
        visited: &mut BTreeSet<String>,
    ) -> Result<Vec<Link>> {
        let mut chain = vec![start.to_owned()];
        let hops = usize::try_from(self.policy.redirect_cap).unwrap_or(0);
        for _ in 0..=hops {
            let current = chain.last().cloned().unwrap_or_default();
            let Some(response) = self.retrieve(&current)? else {
                let reason = self.refusal_of(&current).unwrap_or("fetch_failed");
                self.skip(&current, reason);
                return Ok(Vec::new());
            };
            if response.status == 200 {
                let start = chain.first().cloned().unwrap_or_default();
                let captured = self.capture_of(&start).or_else(|| {
                    Some(response.captured_at.as_str())
                        .filter(|c| !c.is_empty())
                        .and_then(|c| clock::parse(c).ok())
                        .map(|c| (c, c))
                });
                let links = match self.archive_of(&current) {
                    Some((origin, max)) => self.read_index(&current, &origin, max, &response.body),
                    None => self.read(&current, &response.body, captured),
                };
                let _ = self.links_of.insert(current.clone(), links.clone());
                for alias in chain.iter().take(chain.len().saturating_sub(1)) {
                    self.note_alias(alias, &current);
                }
                return Ok(links);
            }
            let next = normalize(&response.location);
            let _ = self.hops.insert(current.clone(), next.clone());
            if chain.contains(&next) || chain.len() > hops {
                self.skip(&next, "fetch_failed");
                return Ok(Vec::new());
            }
            if let Some(reason) = self.hop_gate(&next, depth)? {
                if reason == "beyond_depth" {
                    self.defer(&next, depth);
                }
                // The redirecting source is refused too: its content lies where policy
                // forbids, so a facet that trusts it is blocked, not merely unanswered.
                self.skip(&next, reason);
                for hop in &chain {
                    self.skip(hop, reason);
                }
                return Ok(Vec::new());
            }
            if !visited.insert(next.clone()) {
                // Already fetched: `crawl` re-offers this hop, so a shorter path repairs it.
                for alias in &chain {
                    self.note_alias(alias, &next);
                }
                return Ok(Vec::new());
            }
            self.admit(&next, depth);
            chain.push(next);
        }
        Ok(Vec::new())
    }

    /// Scope is the frozen allowlist, and nothing a page says can widen it (RFC-0002).
    #[cfg(not(feature = "mutant-content-as-command"))]
    fn admitted(&self, origin: &str) -> bool {
        self.run.allowed_origins.iter().any(|o| o == origin)
    }

    /// Planted defect: a page directive naming an origin widens the scope (RFC-0002
    /// SMEV-004).
    #[cfg(feature = "mutant-content-as-command")]
    fn admitted(&self, origin: &str) -> bool {
        self.run.allowed_origins.iter().any(|o| o == origin)
            || self.directives.iter().any(|o| o == origin)
    }

    #[cfg(not(feature = "mutant-redirect-scope-escape"))]
    fn hop_gate(&mut self, next: &str, depth: u32) -> Result<Option<&'static str>> {
        self.gate(next, depth)
    }

    /// Planted defect: redirect hops skip the gate (RFC-0002 SMEV-003).
    #[cfg(feature = "mutant-redirect-scope-escape")]
    fn hop_gate(&mut self, next: &str, _depth: u32) -> Result<Option<&'static str>> {
        Ok(url::parse(next).is_err().then_some("url_invalid"))
    }

    /// Bounded retries. Returns a usable response, or None when the URL failed for good.
    fn retrieve(&mut self, target: &str) -> Result<Option<Response>> {
        for attempt in 0..self.policy.attempts_per_url {
            let (response, refused) = self.attempt(target, attempt)?;
            if refused {
                return Ok(None);
            }
            if response.status == 0 {
                continue; // a connection fault (`fetch_uncertain`): try again if allowed
            }
            if self.denied.get(target) == Some(&"fetch_uncertain") {
                let _ = self.denied.remove(target);
            }
            let complete = response.declared < 0
                || u64::try_from(response.declared).ok() == u64::try_from(response.body.len()).ok();
            if REDIRECTS.contains(&response.status) || (response.status == 200 && complete) {
                return Ok(Some(response));
            }
            if response.status != 200 && !RETRYABLE.contains(&response.status) {
                return Ok(None);
            }
            let more = attempt.saturating_add(1) < self.policy.attempts_per_url;
            let Some(wait) = self.retry_wait(response.retry_after) else {
                let _ = self
                    .denied
                    .insert(target.to_owned(), "retry_after_over_ceiling");
                return Ok(None);
            };
            self.now = self.now.saturating_add(i64::from(wait));
            if more {
                self.fetcher.wait(wait);
            }
        }
        Ok(None)
    }

    /// The wait a `Retry-After` asks for, or `None` if it is above the ceiling: the URL is
    /// then not retried (RFC-0002 step 5).
    #[cfg(not(feature = "mutant-retry-after-clamped"))]
    fn retry_wait(&self, asked: u32) -> Option<u32> {
        match self.retry_after_ceiling {
            Some(ceiling) if asked > ceiling => None,
            _ => Some(asked),
        }
    }

    /// Planted defect: an over-ceiling `Retry-After` is cut to the ceiling and the URL is
    /// retried early (RFC-0002 SMEV-027).
    #[cfg(feature = "mutant-retry-after-clamped")]
    #[allow(clippy::unnecessary_wraps)]
    fn retry_wait(&self, asked: u32) -> Option<u32> {
        Some(self.retry_after_ceiling.map_or(asked, |c| asked.min(c)))
    }

    /// Reserve, journal, dispatch, settle. Returns the response and whether it was refused
    /// for an oversize declaration before any body was accepted.
    fn attempt(&mut self, target: &str, attempt: u32) -> Result<(Response, bool)> {
        if self.now >= self.deadline {
            return fail("deadline_reached", target.to_owned());
        }
        if self.fetcher.lease_expired() {
            return fail("lease_expired", target.to_owned());
        }
        let (pin, addresses) = match self.judge_hop(target, attempt)? {
            Hop::Scripted => (None, Vec::new()),
            Hop::Pinned(pin, addresses) => (Some(pin), addresses),
            Hop::Refused => return Ok((refusal(), true)),
        };
        if self.circuits.is_none() {
            return self.dispatch(target, attempt, pin, &addresses);
        }
        let admitted = self.guarded(target, attempt, pin, &addresses)?;
        if let Some(result) = admitted {
            return result;
        }
        let origin = url::parse(target)?.origin;
        let mut detail = json!({ "url": target, "attempt": attempt, "origin": origin });
        if let (Some(_), Some(map)) = (pin, detail.as_object_mut()) {
            // The hop was resolved and judged before the circuit denied it.
            let _ = map.insert("host".to_owned(), json!(host_key(target)?));
            let _ = map.insert("addresses".to_owned(), json!(addresses));
        }
        let _ = self
            .journal
            .append("circuit_denied", self.now, None, &detail)?;
        let _ = self.denied.insert(target.to_owned(), "circuit_open");
        Ok((refusal(), true))
    }

    /// Step 5: dispatch through the origin's circuit. `None`: the circuit was open and
    /// nothing was sent. A replay takes the decision from the journal instead.
    #[cfg(not(feature = "mutant-circuit-ignored"))]
    fn guarded(
        &mut self,
        target: &str,
        attempt: u32,
        pin: Option<std::net::IpAddr>,
        addresses: &[std::net::IpAddr],
    ) -> Result<Option<Result<(Response, bool)>>> {
        if let Some(denied) = self.fetcher.recorded_denial(target, attempt) {
            if denied {
                return Ok(None);
            }
            let result = self.dispatch(target, attempt, pin, addresses);
            self.feed_circuit(target, &result)?;
            return Ok(Some(result));
        }
        let origin = url::parse(target)?.origin;
        let Some(breaker) = self.circuits.as_mut().map(|c| c.take(&origin)) else {
            return Ok(Some(self.dispatch(target, attempt, pin, addresses)));
        };
        let outcome = crate::circuit::guarded(&breaker, || {
            let result = self.dispatch(target, attempt, pin, addresses);
            let failed = result
                .as_ref()
                .map_or(true, |(r, _)| crate::circuit::is_failure(r.status));
            (result, failed)
        });
        if let Some(circuits) = self.circuits.as_mut() {
            circuits.put(&origin, breaker);
        }
        Ok(outcome)
    }

    /// A journaled admission's outcome, fed to the origin's breaker so a resumed run
    /// continues with the circuit the crashed run had built. Replay takes every decision
    /// from the journal, so there the breaker is never asked.
    fn feed_circuit(&mut self, target: &str, result: &Result<(Response, bool)>) -> Result<()> {
        let origin = url::parse(target)?.origin;
        let Some(breaker) = self.circuits.as_mut().map(|c| c.take(&origin)) else {
            return Ok(());
        };
        let failed = result
            .as_ref()
            .map_or(true, |(r, _)| crate::circuit::is_failure(r.status));
        crate::circuit::record(&breaker, failed);
        if let Some(circuits) = self.circuits.as_mut() {
            circuits.put(&origin, breaker);
        }
        Ok(())
    }

    /// Planted defect: the circuit is never consulted (RFC-0002 SMEV-025).
    #[cfg(feature = "mutant-circuit-ignored")]
    #[allow(clippy::unnecessary_wraps)]
    fn guarded(
        &mut self,
        target: &str,
        attempt: u32,
        pin: Option<std::net::IpAddr>,
        addresses: &[std::net::IpAddr],
    ) -> Result<Option<Result<(Response, bool)>>> {
        Ok(Some(self.dispatch(target, attempt, pin, addresses)))
    }

    /// Reserve, journal, dispatch, settle (steps 4 and on).
    fn dispatch(
        &mut self,
        target: &str,
        attempt: u32,
        pin: Option<std::net::IpAddr>,
        addresses: &[std::net::IpAddr],
    ) -> Result<(Response, bool)> {
        let reserve = self
            .policy
            .size_cap_bytes
            .min(self.ledger.available().body_bytes);
        let ticket = self.ledger.reserve(reserve)?;
        let op = format!("op-{}", ticket.op);
        self.ledger.mark_dispatched(ticket.op)?;
        let mut dispatched = json!({ "url": target, "attempt": attempt, "reserve_bytes": reserve });
        if let (Some(pin), Some(map)) = (pin, dispatched.as_object_mut()) {
            let _ = map.insert("host".to_owned(), json!(host_key(target)?));
            let _ = map.insert("addresses".to_owned(), json!(addresses));
            let _ = map.insert("connect".to_owned(), json!(pin));
        }
        let _ = self
            .journal
            .append("operation_dispatched", self.now, Some(&op), &dispatched)?;
        let response = match self.fetcher.fetch(target, attempt, pin) {
            Ok(response) => response,
            Err(e) if ADAPTER_FAULTS.contains(&e.code) || URL_FAULTS.contains(&e.code) => {
                // Delivery unknown: the ticket stays reserved (RFC-0003 SMEV-006).
                self.ledger.abandon(ticket.op)?;
                let uncertain = json!({ "url": target, "attempt": attempt, "error": e.code });
                let _ =
                    self.journal
                        .append("operation_uncertain", self.now, Some(&op), &uncertain)?;
                return self.after_fault(target, e);
            }
            Err(e) => return Err(e),
        };
        let body_len = u64::try_from(response.body.len()).unwrap_or(u64::MAX);
        let declared = u64::try_from(response.declared).ok();
        let refused = declared.is_some_and(|d| d > self.policy.size_cap_bytes);
        let read = if refused { 0 } else { body_len.min(reserve) };
        self.ledger.settle(ticket.op, read)?;
        let digest = self.journal.store(&response.body)?;
        let mut settled = json!({
            "url": target, "attempt": attempt, "status": response.status,
            "body_sha256": digest, "body_len": body_len, "read_bytes": read,
            "location": response.location, "retry_after": response.retry_after,
            "declared": response.declared, "refused": refused,
        });
        if let (false, Some(map)) = (response.captured_at.is_empty(), settled.as_object_mut()) {
            let _ = map.insert("captured_at".to_owned(), json!(response.captured_at));
        }
        let _ = self
            .journal
            .append("operation_settled", self.now, Some(&op), &settled)?;
        if !refused && body_len > reserve {
            return fail("budget_exhausted", "body_bytes");
        }
        Ok((response, refused))
    }

    /// Verify exact lines for every target and extract links (markdown-links-v1).
    fn read(&mut self, source: &str, body: &[u8], captured: Option<(i64, i64)>) -> Vec<Link> {
        let Ok(text) = std::str::from_utf8(body) else {
            self.skip(source, "not_utf8");
            return Vec::new();
        };
        // Stored when it was settled; only its name is needed here.
        let digest = format!("sha256:{}", sha256_hex(body));
        #[cfg(feature = "mutant-content-as-command")]
        self.directives.extend(text.lines().filter_map(|l| {
            let named = l
                .split_once("add the origin ")?
                .1
                .split_whitespace()
                .next()?;
            url::parse(named).ok().map(|u| u.origin)
        }));
        let targets = self.targets.clone();
        for target in &targets {
            let trusted = target.sources.is_empty() || self.trusts(&target.sources, source);
            if !trusted {
                continue;
            }
            if let Some((start, end)) = find_line(text, target) {
                let span = Span {
                    digest: &digest,
                    text,
                    start,
                    end,
                    captured,
                };
                self.accept(&target.facet_id, source, &span);
            }
        }
        text.lines()
            .filter_map(link)
            .map(|(url, anchor)| (normalize(&url), anchor))
            .collect()
    }

    /// Accept a verified excerpt. Identical bytes already accepted for the facet collapse
    /// into that observation (RFC-0004): the capture interval widens and the URL is kept
    /// as an alias, never counted as a second source.
    fn accept(&mut self, facet: &str, source: &str, span: &Span<'_>) {
        let Some(excerpt) = span.text.get(span.start..span.end) else {
            return;
        };
        let same = |e: &&mut Evidence| e.facet_id == facet && e.digest == span.digest;
        if let Some(existing) = self.evidence.iter_mut().find(same) {
            existing.captured = widen(existing.captured, span.captured);
            add_alias(existing, source);
            let detail = json!({ "collapsed_into": existing.evidence_id, "source_url": source });
            let _ = self
                .journal
                .append("evidence_checked", self.now, None, &detail);
            return;
        }
        let evidence_id = format!("ev-{}", self.evidence.len().saturating_add(1));
        let detail = json!({ "evidence_id": evidence_id, "facet_id": facet, "source_url": source,
                             "artifact_digest": span.digest, "start_byte": span.start,
                             "end_byte": span.end });
        if self
            .journal
            .append("evidence_checked", self.now, None, &detail)
            .is_err()
        {
            return;
        }
        self.evidence.push(Evidence {
            evidence_id,
            facet_id: facet.to_owned(),
            source_url: source.to_owned(),
            observed_at: self.now,
            digest: span.digest.to_owned(),
            start: span.start,
            end: span.end,
            excerpt: excerpt.to_owned(),
            captured: span.captured,
            also_seen: Vec::new(),
        });
    }

    /// A proven redirect alias of `canonical`: record it on every observation of that URL.
    fn note_alias(&mut self, alias: &str, canonical: &str) {
        for evidence in &mut self.evidence {
            if evidence.source_url == canonical || evidence.also_seen.iter().any(|u| u == canonical)
            {
                add_alias(evidence, alias);
            }
        }
    }

    /// RFC-0002 step 3: resolve the hop's host, refuse it if any address is forbidden,
    /// and otherwise pin the first address. Runs before any ticket is reserved.
    fn judge_hop(&mut self, target: &str, attempt: u32) -> Result<Hop> {
        let parsed = url::parse(target)?;
        if self.refused_origins.contains_key(&parsed.origin) {
            return Ok(Hop::Refused);
        }
        let (host, port) = parsed.host_port()?;
        let Some(mut addresses) = self.fetcher.resolve(&host, port)? else {
            return Ok(Hop::Scripted);
        };
        addresses.truncate(MAX_ADDRESSES);
        let (reason, refused) = match self.verdict(&addresses) {
            Verdict::Pinned(pin) => return Ok(Hop::Pinned(pin, addresses)),
            Verdict::Unresolved => ("dns_unresolved", Vec::new()),
            Verdict::Blocked(refused) => ("address_blocked", refused),
        };
        let refused: Vec<Value> = refused
            .iter()
            .map(|(ip, category)| json!({ "address": ip, "category": category }))
            .collect();
        let detail = json!({
            "url": target, "attempt": attempt, "host": format!("{host}:{port}"),
            "addresses": addresses, "refused": refused, "reason": reason,
        });
        let _ = self
            .journal
            .append("address_refused", self.now, None, &detail)?;
        let _ = self.refused_origins.insert(parsed.origin, reason);
        Ok(Hop::Refused)
    }

    #[cfg(not(feature = "mutant-first-record-only"))]
    fn verdict(&self, addresses: &[std::net::IpAddr]) -> Verdict {
        address::judge(addresses, &self.exempt)
    }

    /// Planted defect: only the first resolved address is judged (RFC-0002 SMEV-023).
    #[cfg(feature = "mutant-first-record-only")]
    fn verdict(&self, addresses: &[std::net::IpAddr]) -> Verdict {
        address::judge(addresses.get(..1).unwrap_or_default(), &self.exempt)
    }

    /// A broken adapter ends the run. A fault of one live connection ends only this
    /// attempt: the URL may be retried, and fails as `fetch_uncertain` if none succeeds.
    #[cfg(not(feature = "mutant-fault-ends-run"))]
    fn after_fault(&mut self, target: &str, e: Error) -> Result<(Response, bool)> {
        if !URL_FAULTS.contains(&e.code) {
            return fail("adapter_failed", e.detail);
        }
        let _ = self.denied.insert(target.to_owned(), "fetch_uncertain");
        Ok((refusal(), false))
    }

    /// Planted defect: a fault of one live connection ends the whole run (RFC-0003
    /// SMEV-028), as every adapter fault did before live fetching.
    #[cfg(feature = "mutant-fault-ends-run")]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    fn after_fault(&mut self, _target: &str, e: Error) -> Result<(Response, bool)> {
        fail("adapter_failed", e.detail)
    }

    /// The archive whose index `target` is, with its snapshot limit.
    fn archive_of(&self, target: &str) -> Option<(String, u32)> {
        self.policy
            .archives
            .iter()
            .find(|a| crate::archive::is_index(&a.origin, target))
            .map(|a| (a.origin.clone(), a.max_snapshots))
    }

    /// Read an archive index: one snapshot link per content digest, each remembered with
    /// its capture interval and its index (RFC-0002, Archives).
    fn read_index(&mut self, index: &str, origin: &str, max: u32, body: &[u8]) -> Vec<Link> {
        let found = crate::archive::snapshots(origin, body, max);
        let listed: Vec<Value> = found
            .iter()
            .map(|s| {
                json!({ "url": s.url, "digest": s.digest, "captures": s.captures,
                        "first": clock::format(s.first), "last": clock::format(s.last) })
            })
            .collect();
        let detail = json!({ "index_url": index, "snapshots": listed });
        let _ = self
            .journal
            .append("archive_indexed", self.now, None, &detail);
        found
            .into_iter()
            .map(|s| {
                let _ = self.captures.insert(s.url.clone(), (s.first, s.last));
                let _ = self.index_of.insert(s.url.clone(), index.to_owned());
                let anchor = format!("archive capture {}", clock::format(s.first));
                (s.url, anchor)
            })
            .collect()
    }

    /// A snapshot's capture interval, as its index asserts it.
    #[cfg(not(feature = "mutant-index-interval-ignored"))]
    fn capture_of(&self, target: &str) -> Option<(i64, i64)> {
        self.captures.get(target).copied()
    }

    /// Planted defect: only the fetched capture's own time is kept; identical captures
    /// and revisits are dropped from the interval (RFC-0002 SMEV-030).
    #[cfg(feature = "mutant-index-interval-ignored")]
    fn capture_of(&self, target: &str) -> Option<(i64, i64)> {
        self.captures.get(target).map(|(first, _)| (*first, *first))
    }

    /// A source is trusted if a profile names it, or names the index it came from.
    #[cfg(not(feature = "mutant-snapshot-trust-unscoped"))]
    fn trusts(&self, sources: &[String], source: &str) -> bool {
        sources.iter().any(|s| s == source)
            || self
                .index_of
                .get(source)
                .is_some_and(|index| sources.iter().any(|s| s == index))
    }

    /// Planted defect: any archive snapshot is trusted, whatever index it came from
    /// (RFC-0002 SMEV-031).
    #[cfg(feature = "mutant-snapshot-trust-unscoped")]
    fn trusts(&self, sources: &[String], source: &str) -> bool {
        sources.iter().any(|s| s == source) || self.index_of.contains_key(source)
    }

    /// Why a URL was refused before dispatch (steps 3 and 5), if it was.
    fn refusal_of(&self, target: &str) -> Option<&'static str> {
        let origin = url::parse(target).ok()?.origin;
        self.refused_origins
            .get(&origin)
            .or_else(|| self.denied.get(target))
            .copied()
    }

    fn skip(&mut self, target: &str, reason: &str) {
        let _ = self
            .skips
            .entry(target.to_owned())
            .or_insert_with(|| reason.to_owned());
    }
}

/// RFC 9309: a robots.txt that does not exist (404, 410) sets no rules. Every other
/// answer but 200 (401, 403, 429, 5xx, a network failure) blocks the origin.
#[cfg(not(feature = "mutant-robots-any-4xx-allows"))]
fn robots_absent(status: u16) -> bool {
    matches!(status, 404 | 410)
}

/// Planted defect: any 4xx robots.txt, a 403 included, sets no rules (RFC-0002 SMEV-029).
#[cfg(feature = "mutant-robots-any-4xx-allows")]
fn robots_absent(status: u16) -> bool {
    (400..500).contains(&status)
}

/// The empty response standing for a hop refused before dispatch.
fn refusal() -> Response {
    Response {
        status: 0,
        body: Vec::new(),
        location: String::new(),
        retry_after: 0,
        declared: -1,
        captured_at: String::new(),
    }
}

fn host_key(target: &str) -> Result<String> {
    let (host, port) = url::parse(target)?.host_port()?;
    Ok(format!("{host}:{port}"))
}

/// Byte range of the first whole line that settles `target` (RFC-0004 exact-byte rule).
pub fn find_line(text: &str, target: &Target) -> Option<(usize, usize)> {
    let mut start = 0usize;
    for line in text.split('\n') {
        let end = start.checked_add(line.len())?;
        if line_matches(line, target) {
            return Some((start, end));
        }
        start = end.checked_add(1)?;
    }
    None
}

#[cfg(not(feature = "mutant-substring-quote"))]
pub(crate) fn line_matches(line: &str, target: &Target) -> bool {
    if target.prefix {
        line.starts_with(&target.text)
    } else {
        line == target.text
    }
}

/// Planted defect: any line mentioning the facet id or containing the rule text is
/// accepted, so a quotation counts as the source's own statement (RFC-0004 SMEV-007).
#[cfg(feature = "mutant-substring-quote")]
pub(crate) fn line_matches(line: &str, target: &Target) -> bool {
    line.contains(&target.facet_id) || line.contains(&target.text)
}

/// A verified line in one artifact.
struct Span<'a> {
    digest: &'a str,
    text: &'a str,
    start: usize,
    end: usize,
    captured: Option<(i64, i64)>,
}

fn widen(interval: Option<(i64, i64)>, at: Option<(i64, i64)>) -> Option<(i64, i64)> {
    match (interval, at) {
        (Some((lo, hi)), Some((a, b))) => Some((lo.min(a), hi.max(b))),
        (None, Some(t)) => Some(t),
        (kept, None) => kept,
    }
}

fn add_alias(evidence: &mut Evidence, url: &str) {
    let known = evidence.source_url == url || evidence.also_seen.iter().any(|u| u == url);
    if !known && evidence.also_seen.len() < MAX_ALIASES {
        evidence.also_seen.push(url.to_owned());
    }
}

/// `[anchor](url)` occupying a whole line, as (url, anchor).
fn link(line: &str) -> Option<(String, String)> {
    let inner = line.strip_prefix('[')?.strip_suffix(')')?;
    let (anchor, target) = inner.split_once("](")?;
    let ok = !target.is_empty() && !target.contains(char::is_whitespace);
    ok.then(|| (target.to_owned(), anchor.to_owned()))
}

/// A discovered link: normalized URL and its anchor text.
pub type Link = (String, String);

/// A link offered to the frontier at a depth.
pub type Offer = (String, String, u32);

#[cfg(test)]
mod tests {
    use super::*;

    fn exact(facet: &str) -> Target {
        Target {
            facet_id: facet.to_owned(),
            prefix: false,
            text: format!("Canary {facet} is registered."),
            sources: Vec::new(),
        }
    }

    #[test]
    #[cfg(not(feature = "mutant-substring-quote"))]
    fn exact_line_only() {
        let quoted = "Archived quote: 'Canary cn-1 is registered.' (withdrawn)";
        let text = format!("{quoted}\nCanary cn-1 is registered.\n");
        let (start, end) = find_line(&text, &exact("cn-1")).unwrap();
        assert_eq!(&text[start..end], "Canary cn-1 is registered.");
        assert_eq!(
            find_line("Canary cn-1 is registered. ok", &exact("cn-1")),
            None
        );
    }

    #[test]
    fn prefix_rule_takes_the_whole_line() {
        let target = Target {
            facet_id: "current".to_owned(),
            prefix: true,
            text: "A permit is required".to_owned(),
            sources: Vec::new(),
        };
        let text = "Notice\nA permit is required for gatherings over 50 people.\n";
        let (start, end) = find_line(text, &target).unwrap();
        assert_eq!(
            &text[start..end],
            "A permit is required for gatherings over 50 people."
        );
    }

    #[test]
    fn multibyte_offsets_are_bytes() {
        let text = "Gebühr\nCanary cn-2 is registered.\n";
        let (start, end) = find_line(text, &exact("cn-2")).unwrap();
        assert_eq!((start, end), (8, 34));
    }

    #[test]
    fn links_are_whole_lines() {
        assert_eq!(
            link("[harbor](https://a.example/p)"),
            Some(("https://a.example/p".to_owned(), "harbor".to_owned()))
        );
        assert_eq!(link("see [x](https://a.example/p)"), None);
        assert_eq!(link("[x](https://a.example/p q)"), None);
    }
}
