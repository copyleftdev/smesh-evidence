//! The M0 run loop: fetch kernel (RFC-0002), ledger (RFC-0003), frontier and verifier
//! (RFC-0004). Deterministic given the adapter's responses; no clock or network of its own.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::json;

use crate::adapter::{Fetcher, Response};
use crate::clock;
use crate::error::{Error, Result, fail};
use crate::journal::Journal;
use crate::ledger::Ledger;
use crate::policy::{Policy, Target};
use crate::request::RunRequest;
use crate::url;

/// Upper bound on frontier pops per run; exceeding it is an integrity failure.
pub const MAX_STEPS: u64 = 5_000_000;
pub const EXTRACTOR: &str = "markdown-links-v1";
const RETRYABLE: [u16; 3] = [429, 500, 503];
/// Adapter errors after which delivery of the request is unknown.
pub const ADAPTER_FAULTS: [&str; 2] = ["adapter_io", "adapter_protocol"];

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
    deadline: i64,
    robots: BTreeMap<String, Option<Vec<String>>>,
    pub skips: BTreeMap<String, String>,
    pub evidence: Vec<Evidence>,
    pub targets: Vec<Target>,
    pub halted: Option<&'static str>,
    #[cfg(feature = "mutant-content-as-command")]
    directives: Vec<String>,
}

impl<'a, F: Fetcher> Engine<'a, F> {
    pub fn new(run: &'a RunRequest, policy: &'a Policy, fetcher: F) -> Result<Self> {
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
            #[cfg(feature = "mutant-content-as-command")]
            directives: Vec::new(),
        })
    }

    /// Breadth-first over the policy seeds until the frontier empties or a limit halts it.
    pub fn crawl(&mut self) -> Result<()> {
        let started =
            json!({ "policy_digest": self.run.policy_digest, "seeds": self.policy.seeds });
        let _ = self
            .journal
            .append("run_started", self.now, None, &started)?;
        let mut queue: VecDeque<(String, u32)> = self
            .policy
            .seeds
            .iter()
            .map(|s| (normalize(s), 0))
            .collect();
        let mut visited = BTreeSet::new();
        for _ in 0..MAX_STEPS {
            let Some((target, depth)) = queue.pop_front() else {
                return Ok(());
            };
            match self.step(&target, depth, &mut visited) {
                Ok(links) => queue.extend(links.into_iter().map(|l| (l, depth.saturating_add(1)))),
                Err(e)
                    if matches!(
                        e.code,
                        "budget_exhausted" | "deadline_reached" | "adapter_failed"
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

    fn step(
        &mut self,
        target: &str,
        depth: u32,
        visited: &mut BTreeSet<String>,
    ) -> Result<Vec<String>> {
        if !visited.insert(target.to_owned()) {
            return Ok(Vec::new());
        }
        if let Some(reason) = self.gate(target, depth)? {
            self.skip(target, reason);
            return Ok(Vec::new());
        }
        self.visit(target, depth, visited)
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
            return Ok(Some("origin_blocked"));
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

    /// One budgeted attempt at robots.txt per origin; anything but 200 blocks the origin.
    fn robots_for(&mut self, origin: &str) -> Result<Option<Vec<String>>> {
        if let Some(cached) = self.robots.get(origin) {
            return Ok(cached.clone());
        }
        let (response, _) = self.attempt(&format!("{origin}/robots.txt"), 0)?;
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
    ) -> Result<Vec<String>> {
        let mut chain = vec![start.to_owned()];
        let hops = usize::try_from(self.policy.redirect_cap).unwrap_or(0);
        for _ in 0..=hops {
            let current = chain.last().cloned().unwrap_or_default();
            let Some(response) = self.retrieve(&current)? else {
                self.skip(&current, "fetch_failed");
                return Ok(Vec::new());
            };
            if response.status == 200 {
                let captured = Some(response.captured_at.as_str())
                    .filter(|c| !c.is_empty())
                    .and_then(|c| clock::parse(c).ok());
                let links = self.read(&current, &response.body, captured);
                for alias in chain.iter().take(chain.len().saturating_sub(1)) {
                    self.note_alias(alias, &current);
                }
                return Ok(links);
            }
            let next = normalize(&response.location);
            if chain.contains(&next) || chain.len() > hops {
                self.skip(&next, "fetch_failed");
                return Ok(Vec::new());
            }
            if let Some(reason) = self.hop_gate(&next, depth)? {
                // The redirecting source is refused too: its content lies where policy
                // forbids, so a facet that trusts it is blocked, not merely unanswered.
                self.skip(&next, reason);
                for hop in &chain {
                    self.skip(hop, reason);
                }
                return Ok(Vec::new());
            }
            if !visited.insert(next.clone()) {
                for alias in &chain {
                    self.note_alias(alias, &next);
                }
                return Ok(Vec::new());
            }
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
            let complete = response.declared < 0
                || u64::try_from(response.declared).ok() == u64::try_from(response.body.len()).ok();
            if matches!(response.status, 301 | 302) || (response.status == 200 && complete) {
                return Ok(Some(response));
            }
            if response.status != 200 && !RETRYABLE.contains(&response.status) {
                return Ok(None);
            }
            self.now = self.now.saturating_add(i64::from(response.retry_after));
        }
        Ok(None)
    }

    /// Reserve, journal, dispatch, settle. Returns the response and whether it was refused
    /// for an oversize declaration before any body was accepted.
    fn attempt(&mut self, target: &str, attempt: u32) -> Result<(Response, bool)> {
        if self.now >= self.deadline {
            return fail("deadline_reached", target.to_owned());
        }
        let reserve = self
            .policy
            .size_cap_bytes
            .min(self.ledger.available().body_bytes);
        let ticket = self.ledger.reserve(reserve)?;
        let op = format!("op-{}", ticket.op);
        self.ledger.mark_dispatched(ticket.op)?;
        let dispatched = json!({ "url": target, "attempt": attempt, "reserve_bytes": reserve });
        let _ = self
            .journal
            .append("operation_dispatched", self.now, Some(&op), &dispatched)?;
        let response = match self.fetcher.fetch(target, attempt) {
            Ok(response) => response,
            Err(e) if ADAPTER_FAULTS.contains(&e.code) => {
                // Delivery unknown: the ticket stays reserved (RFC-0003 SMEV-006).
                self.ledger.abandon(ticket.op)?;
                let uncertain = json!({ "url": target, "attempt": attempt, "error": e.code });
                let _ =
                    self.journal
                        .append("operation_uncertain", self.now, Some(&op), &uncertain)?;
                return fail("adapter_failed", e.detail);
            }
            Err(e) => return Err(e),
        };
        let body_len = u64::try_from(response.body.len()).unwrap_or(u64::MAX);
        let declared = u64::try_from(response.declared).ok();
        let refused = declared.is_some_and(|d| d > self.policy.size_cap_bytes);
        let read = if refused { 0 } else { body_len.min(reserve) };
        self.ledger.settle(ticket.op, read)?;
        let digest = self.journal.store(&response.body);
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
    fn read(&mut self, source: &str, body: &[u8], captured: Option<i64>) -> Vec<String> {
        let Ok(text) = std::str::from_utf8(body) else {
            self.skip(source, "not_utf8");
            return Vec::new();
        };
        let digest = self.journal.store(body);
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
            let trusted = target.sources.is_empty() || target.sources.iter().any(|s| s == source);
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
            .filter_map(link_target)
            .map(|l| normalize(&l))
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
            captured: span.captured.map(|c| (c, c)),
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

    fn skip(&mut self, target: &str, reason: &str) {
        let _ = self
            .skips
            .entry(target.to_owned())
            .or_insert_with(|| reason.to_owned());
    }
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
fn line_matches(line: &str, target: &Target) -> bool {
    if target.prefix {
        line.starts_with(&target.text)
    } else {
        line == target.text
    }
}

/// Planted defect: any line mentioning the facet id or containing the rule text is
/// accepted, so a quotation counts as the source's own statement (RFC-0004 SMEV-007).
#[cfg(feature = "mutant-substring-quote")]
fn line_matches(line: &str, target: &Target) -> bool {
    line.contains(&target.facet_id) || line.contains(&target.text)
}

/// A verified line in one artifact.
struct Span<'a> {
    digest: &'a str,
    text: &'a str,
    start: usize,
    end: usize,
    captured: Option<i64>,
}

fn widen(interval: Option<(i64, i64)>, at: Option<i64>) -> Option<(i64, i64)> {
    match (interval, at) {
        (Some((lo, hi)), Some(t)) => Some((lo.min(t), hi.max(t))),
        (None, Some(t)) => Some((t, t)),
        (kept, None) => kept,
    }
}

fn add_alias(evidence: &mut Evidence, url: &str) {
    let known = evidence.source_url == url || evidence.also_seen.iter().any(|u| u == url);
    if !known && evidence.also_seen.len() < MAX_ALIASES {
        evidence.also_seen.push(url.to_owned());
    }
}

/// `[anchor](url)` occupying a whole line.
fn link_target(line: &str) -> Option<String> {
    let inner = line.strip_prefix('[')?.strip_suffix(')')?;
    let (_, target) = inner.split_once("](")?;
    (!target.is_empty() && !target.contains(char::is_whitespace)).then(|| target.to_owned())
}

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
            link_target("[harbor](https://a.example/p)").as_deref(),
            Some("https://a.example/p")
        );
        assert_eq!(link_target("see [x](https://a.example/p)"), None);
        assert_eq!(link_target("[x](https://a.example/p q)"), None);
    }
}
