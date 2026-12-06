//! Append-only journal and content-addressed artifact store (RFC-0001).
//!
//! Each line is `{"event": <journal-event>, "detail": <canonical detail>}`, where the
//! event's `record_digest` is the SHA-256 of the detail's serialized bytes. `serde_json`
//! maps are sorted, so serialization is deterministic for a given detail.
//!
//! A durable journal (RFC-0003, resume) is written ahead: each line reaches stable storage
//! before `append` returns, so before the effect that follows it, and an artifact is
//! stored (temporary file, sync, rename) before the event that cites it. A resumed journal
//! starts from the lines a crashed run left: re-execution must reproduce each of them
//! byte for byte, and only the lines after them are written.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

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
    sink: Option<Sink>,
    /// Lines a crashed run left, which re-execution must reproduce.
    prefix: Vec<String>,
}

/// Where a durable journal writes: the journal file and the state directory.
#[derive(Debug)]
struct Sink {
    file: File,
    dir: PathBuf,
    /// Planted defect only: the line written one append late.
    pending: Option<String>,
}

fn io_fail<T>(e: &std::io::Error) -> Result<T> {
    fail("state_write_failed", e.to_string())
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .or_else(|e| io_fail(&e))
}

impl Journal {
    pub fn new(run_id: &str) -> Self {
        Self {
            run_id: run_id.to_owned(),
            seq: 0,
            lines: Vec::new(),
            artifacts: BTreeMap::new(),
            sealed: false,
            sink: None,
            prefix: Vec::new(),
        }
    }

    /// Write ahead to `dir/journal.jsonl` from here on. `prefix` holds the complete lines
    /// a crashed run left there; they are verified as re-execution reaches them.
    pub fn durable(&mut self, dir: &Path, prefix: Vec<String>) -> Result<()> {
        let file = OpenOptions::new()
            .append(true)
            .open(dir.join("journal.jsonl"))
            .or_else(|e| io_fail(&e))?;
        self.sink = Some(Sink {
            file,
            dir: dir.to_owned(),
            pending: None,
        });
        self.prefix = prefix;
        Ok(())
    }

    /// After a resumed run seals: every line the crashed run left was reproduced.
    pub fn check_resumed(&self) -> Result<()> {
        if self.lines.len() < self.prefix.len() {
            return fail(
                "resume_diverged",
                "the run ended inside the journal it resumed",
            );
        }
        Ok(())
    }

    /// A new line: verified against the prefix, or written ahead.
    fn emit(&mut self, line: String) -> Result<()> {
        let index = self.lines.len();
        if let Some(before) = self.prefix.get(index) {
            if *before != line {
                return fail(
                    "resume_diverged",
                    format!("journal line {}", index.saturating_add(1)),
                );
            }
        } else if let Some(sink) = self.sink.as_mut() {
            crash_hook(sink, self.seq, &line)?;
            write_ahead(sink, &line)?;
        }
        self.lines.push(line);
        Ok(())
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
        self.emit(json!({ "event": event, "detail": detail }).to_string())?;
        Ok(self.seq)
    }

    /// Store a body by digest and return `sha256:<hex>`. A durable journal puts it on
    /// stable storage first: the event citing it is written after.
    pub fn store(&mut self, body: &[u8]) -> Result<String> {
        let hex = sha256_hex(body);
        if let Some(sink) = self.sink.as_ref() {
            store_file(&sink.dir, &hex, body)?;
        }
        let _ = self
            .artifacts
            .entry(hex.clone())
            .or_insert_with(|| body.to_vec());
        Ok(format!("sha256:{hex}"))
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
        if let Some(sink) = self.sink.as_mut()
            && let Some(line) = sink.pending.take()
        {
            put_line(&mut sink.file, &line)?;
        }
        Ok(digest)
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn artifacts(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.artifacts
    }
}

fn put_line(file: &mut File, line: &str) -> Result<()> {
    file.write_all(format!("{line}\n").as_bytes())
        .and_then(|()| file.sync_data())
        .or_else(|e| io_fail(&e))
}

/// The line reaches stable storage before `append` returns.
#[cfg(not(feature = "mutant-journal-write-behind"))]
fn write_ahead(sink: &mut Sink, line: &str) -> Result<()> {
    put_line(&mut sink.file, line)
}

/// Planted defect: each line is written only when the next one is appended, so an
/// effect can happen before the line recording it is durable (RFC-0003 SMEV-033).
#[cfg(feature = "mutant-journal-write-behind")]
fn write_ahead(sink: &mut Sink, line: &str) -> Result<()> {
    if let Some(before) = sink.pending.replace(line.to_owned()) {
        put_line(&mut sink.file, &before)?;
    }
    Ok(())
}

/// Content-addressed: a body already stored is not written again. The temporary file
/// lives outside `artifacts/`, so a crash never leaves a partial artifact there.
fn store_file(dir: &Path, hex: &str, body: &[u8]) -> Result<()> {
    let target = dir.join("artifacts").join(hex);
    if target.exists() {
        return Ok(());
    }
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).or_else(|e| io_fail(&e))?;
    let temporary = staging.join(hex);
    let mut file = File::create(&temporary).or_else(|e| io_fail(&e))?;
    file.write_all(body)
        .and_then(|()| file.sync_all())
        .or_else(|e| io_fail(&e))?;
    std::fs::rename(&temporary, &target).or_else(|e| io_fail(&e))?;
    sync_dir(&dir.join("artifacts"))
}

/// Witness builds only: `SMESH_EVIDENCE_CRASH_AT=N` kills the process just before line N
/// is written, after every effect that precedes it; `N:torn` first writes half the line.
#[cfg(feature = "witness-crash")]
fn crash_hook(sink: &mut Sink, seq: u64, line: &str) -> Result<()> {
    let Ok(spec) = std::env::var("SMESH_EVIDENCE_CRASH_AT") else {
        return Ok(());
    };
    let (at, torn) = spec.split_once(':').unwrap_or((spec.as_str(), ""));
    if at.parse::<u64>().ok() != Some(seq) {
        return Ok(());
    }
    if torn == "torn" {
        let half = line.get(..line.len() / 2).unwrap_or_default();
        let _ = sink.file.write_all(half.as_bytes());
        let _ = sink.file.sync_data();
    }
    std::process::abort()
}

#[cfg(not(feature = "witness-crash"))]
#[allow(clippy::unnecessary_wraps)]
fn crash_hook(_sink: &mut Sink, _seq: u64, _line: &str) -> Result<()> {
    Ok(())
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
