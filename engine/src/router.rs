//! Candidate routing (RFC-0005). The model ranks; the kernel authorizes.
//!
//! The deterministic baseline scores each candidate by how many unmet facets its anchor
//! text names, using only the words that set one facet's question apart from the others.
//! Ties break by candidate ID, which is the discovery ordinal, so equal scores keep
//! breadth-first order. A provider (Jev, or a fake) may be consulted on a close call. It
//! sees only inert text: unmet facet questions and candidate anchors, never URLs,
//! credentials or tools. Its answer is checked against the current slate and a confidence
//! floor frozen in the policy; anything else falls back to the baseline's choice.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::{Error, Result, fail};
use crate::request::RunRequest;

/// Request contract spoken to providers.
pub const CONTRACT: &str = "smesh-route-0.2";
/// Longest provider response line read.
pub const MAX_LINE_BYTES: u64 = 64 * 1024;
/// Shortest word that counts toward scent; shorter words are mostly function words.
const MIN_TOKEN: usize = 3;

/// One frontier entry the kernel could fetch next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub id: u64,
    pub url: String,
    pub anchor: String,
    pub depth: u32,
    tokens: BTreeSet<String>,
}

impl Candidate {
    pub fn new(id: u64, url: String, anchor: &str, depth: u32) -> Self {
        Self {
            id,
            url,
            anchor: anchor.to_owned(),
            depth,
            tokens: tokens(anchor),
        }
    }

    pub fn label(&self) -> String {
        format!("c-{}", self.id)
    }
}

fn tokens(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= MIN_TOKEN)
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Per-facet distinctive words: a question's words minus those every question shares.
#[derive(Debug, Clone)]
pub struct Scorer {
    facets: Vec<(String, BTreeSet<String>)>,
}

impl Scorer {
    pub fn new(run: &RunRequest) -> Self {
        let all: Vec<(String, BTreeSet<String>)> = run
            .facets
            .iter()
            .map(|f| (f.facet_id.clone(), tokens(&f.question)))
            .collect();
        let common: BTreeSet<String> = match all.split_first() {
            Some((first, rest)) if !rest.is_empty() => first
                .1
                .iter()
                .filter(|t| rest.iter().all(|(_, ts)| ts.contains(*t)))
                .cloned()
                .collect(),
            _ => BTreeSet::new(),
        };
        let facets = all
            .into_iter()
            .map(|(id, ts)| (id, ts.difference(&common).cloned().collect()))
            .collect();
        Self { facets }
    }

    /// Each unmet facet's distinctive words, in run order: what the baseline matches on,
    /// sent to a provider as the facet's focus.
    pub fn focus(&self, unmet: &BTreeSet<String>) -> Vec<Vec<String>> {
        self.facets
            .iter()
            .filter(|(id, _)| unmet.contains(id))
            .map(|(_, ts)| ts.iter().cloned().collect())
            .collect()
    }

    /// Number of unmet facets whose distinctive words the anchor names.
    pub fn score(&self, candidate: &Candidate, unmet: &BTreeSet<String>) -> u64 {
        let hits = self
            .facets
            .iter()
            .filter(|(id, ts)| unmet.contains(id) && !ts.is_disjoint(&candidate.tokens))
            .count();
        u64::try_from(hits).unwrap_or(u64::MAX)
    }
}

/// What a provider said about one slate.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// A response line for this slate, parsed but not yet validated.
    Answer(Value),
    /// No usable response: timeout, quota, refusal, transport loss, or only stale lines.
    Error(&'static str),
}

/// A consultation as journaled: the outcome plus the measured latency.
#[derive(Debug, Clone, PartialEq)]
pub struct Consultation {
    pub outcome: Outcome,
    pub latency_ms: u64,
}

pub trait RouteProvider: Debug {
    fn consult(&mut self, slate_id: &str, request: &str) -> Consultation;
}

const PROVIDER_ERRORS: [&str; 7] = [
    "interrupted",
    "quota",
    "refused",
    "timeout",
    "stale_slate",
    "provider_unavailable",
    "provider_error",
];

/// Map a provider-reported or transport error to a fixed reason code.
pub fn error_kind(raw: &str) -> &'static str {
    PROVIDER_ERRORS
        .iter()
        .find(|k| **k == raw)
        .copied()
        .unwrap_or("provider_error")
}

/// A provider behind a child process: one JSON line out, one JSON line back, with a
/// wall-clock timeout. Lines for other slates are stale and are discarded.
#[derive(Debug)]
pub struct ExecProvider {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    timeout: Duration,
}

impl ExecProvider {
    pub fn spawn(command: &str, timeout_ms: u64) -> Result<Self> {
        let mut parts = command.split_whitespace();
        let program = parts
            .next()
            .ok_or_else(|| Error::new("usage", "empty --router"))?;
        let mut child = Command::new(program)
            .args(parts)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .or_else(|e| fail("provider_spawn_failed", e.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::new("provider_io", "stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::new("provider_io", "stdout"))?;
        let (send, lines) = channel();
        let _reader = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                let read = (&mut reader).take(MAX_LINE_BYTES).read_line(&mut line);
                if !matches!(read, Ok(n) if n > 0) || send.send(line).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            lines,
            timeout: Duration::from_millis(timeout_ms),
        })
    }

    fn await_answer(&self, slate_id: &str, started: Instant) -> Outcome {
        let mut stale = false;
        loop {
            let remaining = self.timeout.saturating_sub(started.elapsed());
            match self.lines.recv_timeout(remaining) {
                Ok(line) => {
                    let Ok(value) = serde_json::from_str::<Value>(&line) else {
                        return Outcome::Error("provider_error");
                    };
                    if value.get("slate_id").and_then(Value::as_str) != Some(slate_id) {
                        stale = true;
                        continue;
                    }
                    return match value.get("error").and_then(Value::as_str) {
                        Some(kind) => Outcome::Error(error_kind(kind)),
                        None => Outcome::Answer(value),
                    };
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Outcome::Error(if stale { "stale_slate" } else { "timeout" });
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Outcome::Error("provider_unavailable");
                }
            }
        }
    }
}

impl RouteProvider for ExecProvider {
    fn consult(&mut self, slate_id: &str, request: &str) -> Consultation {
        let started = Instant::now();
        let sent = writeln!(self.stdin, "{request}").and_then(|()| self.stdin.flush());
        let outcome = match sent {
            Ok(()) => self.await_answer(slate_id, started),
            Err(_) => Outcome::Error("provider_unavailable"),
        };
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Consultation {
            outcome,
            latency_ms,
        }
    }
}

impl Drop for ExecProvider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Replays journaled consultations by slate ID; never reaches a provider.
#[derive(Debug, Default)]
pub struct ReplayProvider {
    pub recorded: std::collections::BTreeMap<String, Consultation>,
}

impl RouteProvider for ReplayProvider {
    fn consult(&mut self, slate_id: &str, _request: &str) -> Consultation {
        self.recorded
            .get(slate_id)
            .cloned()
            .unwrap_or(Consultation {
                outcome: Outcome::Error("replay_miss"),
                latency_ms: 0,
            })
    }
}

/// The provider's pick, or the reason it was not taken. `known` resolves a label to a
/// candidate ID among those the validator may accept.
pub fn validate(
    slate_id: &str,
    slate: &[&Candidate],
    outcome: &Outcome,
    floor: f64,
    known: &dyn Fn(u64) -> bool,
) -> std::result::Result<u64, &'static str> {
    let answer = match outcome {
        Outcome::Error(kind) => return Err(kind),
        Outcome::Answer(answer) => answer,
    };
    if answer.get("slate_id").and_then(Value::as_str) != Some(slate_id) {
        return Err("stale_slate");
    }
    let Some(choice) = answer.get("choice").filter(|c| !c.is_null()) else {
        return Err("abstained");
    };
    let id = choice
        .as_str()
        .and_then(|c| c.strip_prefix("c-"))
        .and_then(|n| n.parse::<u64>().ok())
        .ok_or("malformed")?;
    if !admissible(id, slate, known) {
        return Err("outside_slate");
    }
    let confidence = answer
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or(f64::NAN);
    if confidence.is_nan() || confidence < floor {
        return Err("low_confidence");
    }
    Ok(id)
}

#[cfg(not(feature = "mutant-arbitrary-candidate"))]
fn admissible(id: u64, slate: &[&Candidate], _known: &dyn Fn(u64) -> bool) -> bool {
    slate.iter().any(|c| c.id == id)
}

/// Planted defect: any well-formed ID the kernel knows is accepted (RFC-0005 SMEV-010).
#[cfg(feature = "mutant-arbitrary-candidate")]
fn admissible(id: u64, slate: &[&Candidate], known: &dyn Fn(u64) -> bool) -> bool {
    slate.iter().any(|c| c.id == id) || known(id)
}

/// The inert request a provider sees: unmet questions, each one's distinctive words
/// (`focus`, aligned with `unmet`), and the slate's IDs and anchor text. Never a URL.
pub fn request(
    slate_id: &str,
    unmet: &[&str],
    focus: &[Vec<String>],
    slate: &[&Candidate],
) -> String {
    let candidates: Vec<Value> = slate
        .iter()
        .map(|c| json!({ "id": c.label(), "anchor": c.anchor }))
        .collect();
    json!({ "contract": CONTRACT, "slate_id": slate_id, "unmet": unmet, "focus": focus,
            "candidates": candidates })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(id: u64, anchor: &str) -> Candidate {
        Candidate::new(id, format!("https://a.example/{id}"), anchor, 1)
    }

    #[test]
    #[cfg(not(feature = "mutant-arbitrary-candidate"))]
    fn validator_rejects_everything_but_a_confident_slate_member() {
        let (a, b) = (cand(1, "harbor"), cand(2, "orchard"));
        let slate = [&a, &b];
        let none = |_: u64| true;
        let answer = |v: Value| Outcome::Answer(v);
        let ok = answer(json!({"slate_id": "s-1", "choice": "c-2", "confidence": 0.9}));
        assert_eq!(validate("s-1", &slate, &ok, 0.5, &none), Ok(2));
        let cases = [
            (
                json!({"slate_id": "s-1", "choice": "c-9", "confidence": 0.9}),
                "outside_slate",
            ),
            (
                json!({"slate_id": "s-0", "choice": "c-2", "confidence": 0.9}),
                "stale_slate",
            ),
            (json!({"slate_id": "s-1", "choice": null}), "abstained"),
            (
                json!({"slate_id": "s-1", "choice": "c-2", "confidence": 0.1}),
                "low_confidence",
            ),
            (
                json!({"slate_id": "s-1", "choice": "c-2"}),
                "low_confidence",
            ),
            (json!({"slate_id": "s-1", "choice": "two"}), "malformed"),
        ];
        for (value, reason) in cases {
            assert_eq!(
                validate("s-1", &slate, &answer(value), 0.5, &none),
                Err(reason)
            );
        }
        assert_eq!(
            validate("s-1", &slate, &Outcome::Error("quota"), 0.5, &none),
            Err("quota")
        );
    }

    #[test]
    fn scorer_uses_distinctive_words_only() {
        let run: RunRequest = serde_json::from_value(json!({
            "contract_version": "0.1", "run_id": "r", "goal": "g", "mode": "local",
            "policy_digest": "sha256:00", "created_at": "2030-01-01T00:00:00Z",
            "deadline": "2030-01-02T00:00:00Z", "seed": 1, "crawl_depth": 1,
            "delegation_depth": 0, "allowed_origins": ["https://a.example"],
            "budget": {"http_attempts": 1, "body_bytes": 1, "model_attempts": 0,
                       "delegations": 0},
            "facets": [
                {"facet_id": "x", "question": "Where is the harbor canary registered?",
                 "required": true, "capability_id": "c", "authority_profile_id": "p"},
                {"facet_id": "y", "question": "Where is the orchard canary registered?",
                 "required": true, "capability_id": "c", "authority_profile_id": "p"}]
        }))
        .unwrap();
        let scorer = Scorer::new(&run);
        let unmet: BTreeSet<String> = ["x".to_owned(), "y".to_owned()].into();
        assert_eq!(scorer.score(&cand(1, "Harbor walk"), &unmet), 1);
        assert_eq!(scorer.score(&cand(2, "registered canary list"), &unmet), 0);
        let only_y: BTreeSet<String> = ["y".to_owned()].into();
        assert_eq!(scorer.score(&cand(3, "harbor"), &only_y), 0);
        assert_eq!(
            scorer.focus(&unmet),
            vec![vec!["harbor".to_owned()], vec!["orchard".to_owned()]]
        );
        assert_eq!(scorer.focus(&only_y), vec![vec!["orchard".to_owned()]]);
    }
}
