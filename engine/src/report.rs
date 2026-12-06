//! Sealed run report (schemas/v1/run-report.json) and evidence records.

use serde_json::{Value, json};

use crate::adapter::Fetcher;
use crate::clock;
use crate::engine::{EXTRACTOR, Engine};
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

fn facet_states<F: Fetcher>(engine: &Engine<'_, F>) -> (Vec<Value>, usize, usize) {
    let (mut accepted, mut required_open) = (0usize, 0usize);
    let facets = engine
        .run
        .facets
        .iter()
        .map(|facet| {
            let ids: Vec<&str> = engine
                .evidence
                .iter()
                .filter(|e| e.facet_id == facet.facet_id)
                .map(|e| e.evidence_id.as_str())
                .collect();
            if ids.is_empty() {
                required_open = required_open.saturating_add(usize::from(facet.required));
                let mut reasons = vec!["not_found_in_checked_sources"];
                reasons.extend(engine.halted);
                json!({ "facet_id": facet.facet_id, "state": "unresolved", "evidence_ids": [],
                        "reason_codes": reasons })
            } else {
                accepted = accepted.saturating_add(1);
                json!({ "facet_id": facet.facet_id, "state": "accepted", "evidence_ids": ids,
                        "reason_codes": [] })
            }
        })
        .collect();
    (facets, accepted, required_open)
}

fn outcome<F: Fetcher>(
    engine: &Engine<'_, F>,
    accepted: usize,
    required_open: usize,
) -> &'static str {
    let blocked_only = engine.journal.artifacts().is_empty()
        || engine.skips.values().all(|r| {
            matches!(
                r.as_str(),
                "out_of_scope" | "origin_blocked" | "robots_blocked" | "fetch_failed"
            )
        });
    match (accepted, required_open) {
        (_, 0) => "satisfied",
        (0, _) if blocked_only && !engine.skips.is_empty() => "blocked",
        (0, _) => "inconclusive",
        _ => "partial",
    }
}

pub fn seal<F: Fetcher>(engine: &mut Engine<'_, F>) -> Result<Sealed> {
    let (facets, accepted, required_open) = facet_states(engine);
    let outcome = outcome(engine, accepted, required_open);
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
        delegations: 0,
    };
    let report = json!({
        "contract_version": "0.1",
        "run_id": engine.run.run_id,
        "outcome": outcome,
        "sealed_at": clock::format(engine.now),
        "policy_digest": engine.run.policy_digest,
        "journal_digest": digest,
        "cap": budget_json(cap),
        "committed": budget_json(committed),
        "reserved": budget_json(reserved),
        "available": budget_json(available),
        "facets": facets,
        "replayable": true,
    });
    Ok(Sealed {
        report: report.to_string(),
        journal: engine.journal.lines().join("\n"),
        evidence: evidence_records(engine),
        skips: json!(engine.skips).to_string(),
    })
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
                "source_id": format!("src-{}", e.digest.get(7..23).unwrap_or_default()),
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
            (e.evidence_id.clone(), record.to_string())
        })
        .collect()
}
