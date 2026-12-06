//! Append-only journal and content-addressed artifact store (RFC-0001).
//!
//! Each line is `{"event": <journal-event>, "detail": <canonical detail>}`, where the
//! event's `record_digest` is the SHA-256 of the detail's serialized bytes. `serde_json`
//! maps are sorted, so serialization is deterministic for a given detail.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::adapter::{ReplayFetcher, Response};
use crate::clock;
use crate::engine::{ADAPTER_FAULTS, URL_FAULTS};
use crate::error::{Error, Result, add, fail};
use crate::policy::sha256_hex;
use crate::router::{Consultation, Outcome, ReplayProvider, RouteProvider, error_kind};

pub const MAX_EVENTS: u64 = 2_000_000;

#[derive(Debug)]
pub struct Journal {
    run_id: String,
    seq: u64,
    lines: Vec<String>,
    artifacts: BTreeMap<String, Vec<u8>>,
    sealed: bool,
}

impl Journal {
    pub fn new(run_id: &str) -> Self {
        Self {
            run_id: run_id.to_owned(),
            seq: 0,
            lines: Vec::new(),
            artifacts: BTreeMap::new(),
            sealed: false,
        }
    }

    pub fn append(
        &mut self,
        kind: &str,
        at: i64,
        operation: Option<&str>,
        detail: &Value,
    ) -> Result<u64> {
        if self.sealed {
            return fail("journal_sealed", kind.to_owned());
        }
        if self.seq >= MAX_EVENTS {
            return fail("journal_full", kind.to_owned());
        }
        self.seq = add(self.seq, 1)?;
        let detail_bytes = detail.to_string();
        let mut event = json!({
            "contract_version": "0.1",
            "run_id": self.run_id,
            "seq": self.seq,
            "at": clock::format(at),
            "event_id": format!("e{}", self.seq),
            "kind": kind,
            "record_digest": format!("sha256:{}", sha256_hex(detail_bytes.as_bytes())),
        });
        if let (Some(op), Some(map)) = (operation, event.as_object_mut()) {
            let _ = map.insert("operation_id".to_owned(), Value::from(op));
        }
        self.lines
            .push(json!({ "event": event, "detail": detail }).to_string());
        Ok(self.seq)
    }

    /// Store a body by digest and return `sha256:<hex>`.
    pub fn store(&mut self, body: &[u8]) -> String {
        let hex = sha256_hex(body);
        let _ = self
            .artifacts
            .entry(hex.clone())
            .or_insert_with(|| body.to_vec());
        format!("sha256:{hex}")
    }

    /// Digest over the ordered pre-seal events, then seal. The seal cites the digest.
    pub fn seal(&mut self, at: i64, outcome: &str) -> Result<String> {
        let digest = format!("sha256:{}", sha256_hex(self.lines.join("\n").as_bytes()));
        let _ = self.append(
            "run_sealed",
            at,
            None,
            &json!({ "journal_digest": digest, "outcome": outcome }),
        )?;
        self.sealed = true;
        Ok(digest)
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn artifacts(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.artifacts
    }
}

/// A live hop's recorded resolution: `host:port` and every address it judged.
fn resolution(detail: &Value) -> Result<Option<(String, Vec<std::net::IpAddr>)>> {
    let Some(host) = detail.get("host").and_then(Value::as_str) else {
        return Ok(None);
    };
    let addresses = detail
        .get("addresses")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::new("journal_invalid", "addresses"))?
        .iter()
        .map(|a| {
            a.as_str()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .ok_or_else(|| Error::new("journal_invalid", "address"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some((host.to_owned(), addresses)))
}

/// The response one `operation_settled` record describes, keyed by (url, attempt).
fn settled(
    detail: &Value,
    artifacts: &BTreeMap<String, Vec<u8>>,
) -> Result<((String, u32), Response)> {
    let digest = detail
        .get("body_sha256")
        .unwrap_or(&Value::Null)
        .as_str()
        .unwrap_or_default();
    let hex = digest.strip_prefix("sha256:").unwrap_or_default();
    let body = artifacts
        .get(hex)
        .ok_or_else(|| Error::new("artifact_missing", digest))?;
    if sha256_hex(body) != hex {
        return fail("artifact_digest_mismatch", digest.to_owned());
    }
    let response = Response {
        status: field_u16(detail, "status")?,
        body: body.clone(),
        location: detail
            .get("location")
            .unwrap_or(&Value::Null)
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        retry_after: u32::try_from(field_u64(detail, "retry_after")?)
            .or_else(|e| fail("journal_invalid", e.to_string()))?,
        declared: detail
            .get("declared")
            .unwrap_or(&Value::Null)
            .as_i64()
            .ok_or_else(|| Error::new("journal_invalid", "declared"))?,
        captured_at: detail
            .get("captured_at")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    };
    let url = detail
        .get("url")
        .unwrap_or(&Value::Null)
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let attempt = u32::try_from(field_u64(detail, "attempt")?)
        .or_else(|e| fail("journal_invalid", e.to_string()))?;
    Ok(((url, attempt), response))
}

/// Rebuild the responses a run observed from its journal and artifacts.
pub fn replay_fetcher(
    journal: &str,
    artifacts: &BTreeMap<String, Vec<u8>>,
) -> Result<ReplayFetcher> {
    let mut replay = ReplayFetcher::default();
    for line in journal
        .lines()
        .take(usize::try_from(MAX_EVENTS).unwrap_or(usize::MAX))
    {
        let record: Value =
            serde_json::from_str(line).or_else(|e| fail("journal_invalid", e.to_string()))?;
        let kind = record
            .get("event")
            .and_then(|e| e.get("kind"))
            .and_then(Value::as_str);
        let detail = record.get("detail").unwrap_or(&Value::Null);
        if matches!(
            kind,
            Some("operation_dispatched" | "address_refused" | "circuit_denied")
        ) && let Some((host, addresses)) = resolution(detail)?
        {
            replay
                .resolved
                .entry(host)
                .or_default()
                .push_back(addresses);
        }
        if kind == Some("circuit_denied") {
            let url = detail
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let attempt = u32::try_from(field_u64(detail, "attempt")?)
                .or_else(|e| fail("journal_invalid", e.to_string()))?;
            let _ = replay.denied.insert((url.to_owned(), attempt));
            continue;
        }
        if kind == Some("operation_uncertain") {
            let (key, code) = uncertain(detail)?;
            let _ = replay.uncertain.insert(key, code);
            continue;
        }
        if kind != Some("operation_settled") {
            continue;
        }
        let (key, response) = settled(detail, artifacts)?;
        let _ = replay.recorded.insert(key, response);
    }
    Ok(replay)
}

/// An `operation_uncertain` record: the request key and the adapter fault it ended in.
fn uncertain(detail: &Value) -> Result<((String, u32), &'static str)> {
    let code = detail
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let code = ADAPTER_FAULTS
        .iter()
        .chain(URL_FAULTS.iter())
        .find(|c| **c == code)
        .ok_or_else(|| Error::new("journal_invalid", "operation_uncertain error"))?;
    let url = detail
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let attempt = u32::try_from(field_u64(detail, "attempt")?)
        .or_else(|e| fail("journal_invalid", e.to_string()))?;
    Ok(((url.to_owned(), attempt), code))
}

/// Journaled provider consultations, keyed by slate. `None` when the run consulted none,
/// so replay never invents a provider the original run did not use.
pub fn replay_provider(journal: &str) -> Result<Option<Box<dyn RouteProvider>>> {
    let mut replay = ReplayProvider::default();
    for line in journal
        .lines()
        .take(usize::try_from(MAX_EVENTS).unwrap_or(usize::MAX))
    {
        let record: Value =
            serde_json::from_str(line).or_else(|e| fail("journal_invalid", e.to_string()))?;
        let kind = record
            .get("event")
            .and_then(|e| e.get("kind"))
            .and_then(Value::as_str);
        if kind != Some("route_chosen") {
            continue;
        }
        let detail = record.get("detail").unwrap_or(&Value::Null);
        let slate = detail
            .get("slate_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let outcome = match detail.get("error").and_then(Value::as_str) {
            Some(kind) => Outcome::Error(error_kind(kind)),
            None => Outcome::Answer(detail.get("output").cloned().unwrap_or(Value::Null)),
        };
        let latency_ms = field_u64(detail, "latency_ms")?;
        let _ = replay.recorded.insert(
            slate.to_owned(),
            Consultation {
                outcome,
                latency_ms,
            },
        );
    }
    if replay.recorded.is_empty() {
        return Ok(None);
    }
    Ok(Some(Box::new(replay)))
}

fn field_u64(detail: &Value, name: &'static str) -> Result<u64> {
    detail[name]
        .as_u64()
        .ok_or_else(|| Error::new("journal_invalid", name))
}

fn field_u16(detail: &Value, name: &'static str) -> Result<u16> {
    u16::try_from(field_u64(detail, name)?).or_else(|e| fail("journal_invalid", e.to_string()))
}
