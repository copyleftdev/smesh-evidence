//! Sealed run report (schemas/v1/run-report.json) and evidence records.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::adapter::Fetcher;
use crate::clock;
use crate::engine::{EXTRACTOR, Engine, Evidence};
use crate::error::{Result, sub};
use crate::request::Budget;

/// Everything a run writes, as bytes, so replay can compare byte for byte.
#[derive(Debug)]
pub struct Sealed {
    pub report: String,
    pub journal: String,
    pub evidence: Vec<(String, String)>,
    pub skips: String,
}

fn budget_json(b: Budget) -> Value {
    json!({ "http_attempts": b.http_attempts, "body_bytes": b.body_bytes,
            "model_attempts": b.model_attempts, "delegations": b.delegations })
}

const BLOCKING: [&str; 9] = [
    "out_of_scope",
    "origin_blocked",
    "robots_blocked",
    "fetch_failed",
    "address_blocked",
    "dns_unresolved",
    "circuit_open",
    "retry_after_over_ceiling",
    "fetch_uncertain",
];

/// Why a facet with no evidence is blocked: every trusted source was refused. Empty when
/// the facet is merely unresolved (not found in checked sources).
#[cfg(not(feature = "mutant-blocked-as-absent"))]
fn blocked_reasons<F: Fetcher>(engine: &Engine<'_, F>, facet_id: &str) -> Vec<String> {
    let Some(target) = engine.targets.iter().find(|t| t.facet_id == facet_id) else {
        return Vec::new();
    };
    let reasons: Option<Vec<String>> = target
        .sources
        .iter()
        .map(|s| {
            engine
                .skips
                .get(s)
                .filter(|r| BLOCKING.contains(&r.as_str()))
                .cloned()
        })
        .collect();
    let mut reasons = reasons.unwrap_or_default();
    reasons.sort();
    reasons.dedup();
    reasons
}

/// Planted defect: a refused source is reported as plain absence (RFC-0001 SMEV-002).
#[cfg(feature = "mutant-blocked-as-absent")]
fn blocked_reasons<F: Fetcher>(_engine: &Engine<'_, F>, _facet_id: &str) -> Vec<String> {
    Vec::new()
}

/// Facet states plus counts: (accepted, required still open, required open and blocked).
fn facet_states<F: Fetcher>(engine: &Engine<'_, F>) -> (Vec<Value>, [usize; 3]) {
    let mut counts = [0usize; 3];
    let facets = engine
        .run
        .facets
        .iter()
        .map(|facet| {
            let found: Vec<&Evidence> = engine
                .evidence
                .iter()
                .filter(|e| e.facet_id == facet.facet_id)
                .collect();
            if !found.is_empty() {
                counts[0] = counts[0].saturating_add(1);
                let ids: Vec<&str> = found.iter().map(|e| e.evidence_id.as_str()).collect();
                return json!({ "facet_id": facet.facet_id, "state": "accepted",
                               "evidence_ids": ids, "reason_codes": [],
                               "supporting_sources": supporting_sources(&found) });
            }
            if let Some(state) = mesh_state(engine, &facet.facet_id, facet.required, &mut counts) {
                return state;
            }
            let blocked = blocked_reasons(engine, &facet.facet_id);
            counts[1] = counts[1].saturating_add(usize::from(facet.required));
            if !blocked.is_empty() {
                counts[2] = counts[2].saturating_add(usize::from(facet.required));
                return json!({ "facet_id": facet.facet_id, "state": "blocked",
                               "evidence_ids": [], "reason_codes": blocked,
                               "supporting_sources": 0 });
            }
            let mut reasons = vec!["not_found_in_checked_sources"];
            reasons.extend(engine.halted);
            json!({ "facet_id": facet.facet_id, "state": "unresolved", "evidence_ids": [],
                    "reason_codes": reasons, "supporting_sources": 0 })
        })
        .collect();
    (facets, counts)
}

/// Whether a facet whose assignment was lost still counts as open. It does: losing the
/// assignment is not an answer (RFC-0006 SMEV-012).
#[cfg(not(feature = "mutant-unreached-branch-complete"))]
const LOST_COUNTS_OPEN: bool = true;

/// Planted defect: a facet with no pending assignment counts as complete (SMEV-012).
#[cfg(feature = "mutant-unreached-branch-complete")]
const LOST_COUNTS_OPEN: bool = false;

/// A mesh facet with no admitted evidence: lost with its assignment, or the verified
/// worker's own blocked or unresolved verdict. `None` outside a mesh.
fn mesh_state<F: Fetcher>(
    engine: &Engine<'_, F>,
    facet_id: &str,
    required: bool,
    counts: &mut [usize; 3],
) -> Option<Value> {
    let open = usize::from(required);
    if let Some(reason) = engine.lost.get(facet_id) {
        if LOST_COUNTS_OPEN {
            counts[1] = counts[1].saturating_add(open);
        }
        return Some(
            json!({ "facet_id": facet_id, "state": "unresolved", "evidence_ids": [],
                            "reason_codes": ["assignment_lost", reason],
                            "supporting_sources": 0 }),
        );
    }
    let (state, reasons) = engine.remote.get(facet_id)?;
    counts[1] = counts[1].saturating_add(open);
    if state == "blocked" {
        counts[2] = counts[2].saturating_add(open);
    }
    let mut reasons = reasons.clone();
    if reasons.is_empty() {
        reasons.push("not_found_in_checked_sources".to_owned());
    }
    Some(
        json!({ "facet_id": facet_id, "state": state, "evidence_ids": [],
                 "reason_codes": reasons, "supporting_sources": 0 }),
    )
}

/// PRD outcomes: failed (an infrastructure fault halted the run), satisfied, partial,
/// blocked (nothing accepted, every open required facet refused), otherwise inconclusive.
fn outcome([accepted, open, blocked]: [usize; 3], halted: Option<&str>) -> &'static str {
    if halted == Some("adapter_failed") {
        return "failed";
    }
    match (accepted, open) {
        (_, 0) => "satisfied",
        (0, _) if blocked == open => "blocked",
        (0, _) => "inconclusive",
        _ => "partial",
    }
}

/// The seal time comes from the logical clock, so replay reproduces it exactly.
#[cfg(not(feature = "mutant-clock-reread"))]
fn sealed_at(now: i64) -> String {
    clock::format(now)
}

/// Planted defect: the seal reads the wall clock (RFC-0001 SMEV-001).
#[cfg(feature = "mutant-clock-reread")]
fn sealed_at(_now: i64) -> String {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = i64::try_from(wall.as_secs()).unwrap_or_default();
    let base = clock::format(secs);
    format!("{}.{:09}Z", base.trim_end_matches('Z'), wall.subsec_nanos())
}

pub fn seal<F: Fetcher>(engine: &mut Engine<'_, F>) -> Result<Sealed> {
    let (facets, counts) = facet_states(engine);
    let outcome = outcome(counts, engine.halted);
    let digest = engine.journal.seal(engine.now, outcome)?;
    let ledger = &engine.ledger;
    ledger.check()?;
    let cap = ledger.cap();
    let committed = ledger.committed();
    let reserved = ledger.reserved();
    let available = Budget {
        http_attempts: sub(
            cap.http_attempts,
            committed
                .http_attempts
                .saturating_add(reserved.http_attempts),
        )?,
        body_bytes: sub(
            cap.body_bytes,
            committed.body_bytes.saturating_add(reserved.body_bytes),
        )?,
        model_attempts: 0,
        delegations: sub(
            cap.delegations,
            committed.delegations.saturating_add(reserved.delegations),
        )?,
    };
    let report = json!({
        "contract_version": "0.1",
        "run_id": engine.run.run_id,
        "outcome": outcome,
        "sealed_at": sealed_at(engine.now),
        "policy_digest": engine.run.policy_digest,
        "journal_digest": digest,
        "cap": budget_json(cap),
        "committed": budget_json(committed),
        "reserved": budget_json(reserved),
        "available": budget_json(available),
        "facets": facets,
        "replayable": true,
    });
    let report = with_robots_mode(report, engine.policy);
    Ok(Sealed {
        report: report.to_string(),
        journal: engine.journal.lines().join("\n"),
        evidence: evidence_records(engine),
        skips: json!(engine.skips).to_string(),
    })
}

/// A run that ignored robots says so in its report (docs/decisions/robots-attempts.md).
#[cfg(not(feature = "mutant-robots-ignore-unreported"))]
fn with_robots_mode(mut report: Value, policy: &crate::policy::Policy) -> Value {
    if let (true, Some(map)) = (policy.robots_ignored(), report.as_object_mut()) {
        let _ = map.insert("robots".to_owned(), json!("ignored"));
    }
    report
}

/// Planted defect: the report hides that robots were ignored (RFC-0002 SMEV-034).
#[cfg(feature = "mutant-robots-ignore-unreported")]
fn with_robots_mode(report: Value, _policy: &crate::policy::Policy) -> Value {
    report
}

/// Source family: identical artifact bytes are one source however they were reached.
fn source_id(e: &Evidence) -> String {
    format!("src-{}", e.digest.get(7..23).unwrap_or_default())
}

/// Capture interval and aliases, only when known. An effective date is never derived.
fn with_chronology(mut record: Value, e: &Evidence) -> Value {
    if let Some(map) = record.as_object_mut() {
        if let Some((first, last)) = e.captured {
            let _ = map.insert("captured_at".to_owned(), json!(clock::format(first)));
            let _ = map.insert("captured_until".to_owned(), json!(clock::format(last)));
        }
        if !e.also_seen.is_empty() {
            let _ = map.insert("also_seen_at".to_owned(), json!(e.also_seen));
        }
        if let Some(stated) = stated_effective_at(e) {
            let _ = map.insert("stated_effective_at".to_owned(), json!(stated));
        }
    }
    record
}

/// M0 extracts no stated effective date, so there is none to report.
#[cfg(not(feature = "mutant-invented-effective-date"))]
fn stated_effective_at(_e: &Evidence) -> Option<String> {
    None
}

/// Planted defect: the first observation of live text is reported as its effective date
/// (RFC-0004 SMEV-008).
#[cfg(feature = "mutant-invented-effective-date")]
fn stated_effective_at(e: &Evidence) -> Option<String> {
    e.captured.is_none().then(|| clock::format(e.observed_at))
}

/// Supporting sources for one facet: distinct source families.
#[cfg(not(feature = "mutant-alias-double-count"))]
fn supporting_sources(evidence: &[&Evidence]) -> usize {
    evidence
        .iter()
        .map(|e| source_id(e))
        .collect::<BTreeSet<_>>()
        .len()
}

/// Planted defect: sources counted by URL string (RFC-0004 SMEV-009).
#[cfg(feature = "mutant-alias-double-count")]
fn supporting_sources(evidence: &[&Evidence]) -> usize {
    evidence
        .iter()
        .flat_map(|e| std::iter::once(&e.source_url).chain(e.also_seen.iter()))
        .collect::<BTreeSet<_>>()
        .len()
}

fn evidence_records<F: Fetcher>(engine: &Engine<'_, F>) -> Vec<(String, String)> {
    engine
        .evidence
        .iter()
        .map(|e| {
            let record = json!({
                "contract_version": "0.1",
                "run_id": engine.run.run_id,
                "evidence_id": e.evidence_id,
                "facet_id": e.facet_id,
                "source_id": source_id(e),
                "source_url": e.source_url,
                "observed_at": clock::format(e.observed_at),
                "artifact_digest": e.digest,
                "text_digest": e.digest,
                "extractor_revision": EXTRACTOR,
                "start_byte": e.start,
                "end_byte": e.end,
                "excerpt": e.excerpt,
                "relation": "supports",
            });
            (
                e.evidence_id.clone(),
                with_chronology(record, e).to_string(),
            )
        })
        .collect()
}
