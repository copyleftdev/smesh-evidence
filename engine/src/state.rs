//! State directory. `run` creates it and writes the journal ahead as the run goes
//! (RFC-0003, resume); the report and evidence records are written when the run seals.
//! Nothing is ever rewritten: a resumed run writes only what is missing, and a derived
//! file already present must be identical. Replay reads it back.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::adapter::{Fetcher, NoFetch};
use crate::coordinator::{crawl_mesh, replay_mesh};
use crate::engine::Engine;
use crate::error::{Result, fail};
use crate::journal::{replay_fetcher, replay_provider};
use crate::mesh::Mesh;
use crate::policy::{Policy, sha256_hex};
use crate::report::{Sealed, seal};
use crate::request::RunRequest;
use crate::router::RouteProvider;

pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

pub fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let size = fs::metadata(path)
        .or_else(|e| fail("input_unreadable", e.to_string()))?
        .len();
    if size > MAX_INPUT_BYTES {
        return fail("input_oversize", path.display().to_string());
    }
    fs::read(path).or_else(|e| fail("input_unreadable", e.to_string()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).or_else(|e| fail("state_write_failed", e.to_string()))
}

/// A run's durable journal: its state directory and the lines a crashed run left there.
#[derive(Debug)]
pub struct Durable<'a> {
    pub dir: &'a Path,
    pub prefix: Vec<String>,
}

/// Run to completion and seal. Shared by `run`, `resume` and `replay` (not durable).
pub fn execute<F: Fetcher>(
    run: &RunRequest,
    policy: &Policy,
    fetcher: F,
    provider: Option<Box<dyn RouteProvider>>,
    durable: Option<Durable<'_>>,
) -> Result<(Sealed, BTreeMap<String, Vec<u8>>)> {
    let mut engine = Engine::new(run, policy, fetcher, provider)?;
    if let Some(d) = durable {
        engine.journal.durable(d.dir, d.prefix)?;
    }
    engine.crawl()?;
    let sealed = seal(&mut engine)?;
    engine.journal.check_resumed()?;
    Ok((sealed, engine.journal.artifacts().clone()))
}

/// Run a mesh to completion and seal. The coordinator fetches nothing itself.
pub fn execute_mesh<M: Mesh>(
    run: &RunRequest,
    policy: &Policy,
    mesh: &mut M,
    durable: Option<Durable<'_>>,
) -> Result<(Sealed, BTreeMap<String, Vec<u8>>)> {
    let mut engine = Engine::new(run, policy, NoFetch, None)?;
    if let Some(d) = durable {
        engine.journal.durable(d.dir, d.prefix)?;
    }
    crawl_mesh(&mut engine, mesh)?;
    let sealed = seal(&mut engine)?;
    engine.journal.check_resumed()?;
    Ok((sealed, engine.journal.artifacts().clone()))
}

fn synced(path: &Path, bytes: &[u8]) -> Result<()> {
    write(path, bytes)?;
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .or_else(|e| fail("state_write_failed", e.to_string()))
}

/// Create a run's state directory before the run starts. Refuses a non-empty directory:
/// state is never overwritten.
pub fn prepare(dir: &Path, run_bytes: &[u8], policy_bytes: &[u8]) -> Result<()> {
    if dir.exists() && fs::read_dir(dir).map_or(true, |mut d| d.next().is_some()) {
        return fail("state_dir_not_empty", dir.display().to_string());
    }
    for sub in ["artifacts", "evidence"] {
        fs::create_dir_all(dir.join(sub)).or_else(|e| fail("state_write_failed", e.to_string()))?;
    }
    synced(&dir.join("run.json"), run_bytes)?;
    synced(&dir.join("policy.json"), policy_bytes)?;
    synced(&dir.join("journal.jsonl"), b"")?;
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .or_else(|e| fail("state_write_failed", e.to_string()))
}

/// What a crashed run left: its request, policy and complete journal lines. A last line
/// cut short by the crash is not part of the journal; it is removed so appends continue
/// on a line boundary.
pub fn reopen(dir: &Path) -> Result<(Vec<u8>, Vec<u8>, Vec<String>)> {
    let run_bytes = read_bounded(&dir.join("run.json"))?;
    let policy_bytes = read_bounded(&dir.join("policy.json"))?;
    let path = dir.join("journal.jsonl");
    let text = String::from_utf8(read_bounded(&path)?).unwrap_or_default();
    let complete = text.rfind('\n').map_or(0, |at| at.saturating_add(1));
    if complete < text.len() {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .or_else(|e| fail("state_write_failed", e.to_string()))?;
        file.set_len(u64::try_from(complete).unwrap_or(0))
            .and_then(|()| file.sync_all())
            .or_else(|e| fail("state_write_failed", e.to_string()))?;
    }
    let prefix: Vec<String> = text
        .get(..complete)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    Ok((run_bytes, policy_bytes, prefix))
}

/// Write what a sealed run derives: skips, evidence records, then the report. A file
/// already present (a run resumed after it sealed) must be identical.
pub fn finish(dir: &Path, sealed: &Sealed) -> Result<()> {
    let once = |path: &Path, bytes: &[u8]| -> Result<()> {
        if path.exists() {
            return if read_bounded(path)? == bytes {
                Ok(())
            } else {
                fail("state_conflict", path.display().to_string())
            };
        }
        synced(path, bytes)
    };
    once(&dir.join("skips.json"), sealed.skips.as_bytes())?;
    for (id, record) in &sealed.evidence {
        once(
            &dir.join("evidence").join(format!("{id}.json")),
            record.as_bytes(),
        )?;
    }
    once(&dir.join("report.json"), sealed.report.as_bytes())
}

/// Re-run offline from the journal and require byte-identical report and journal.
pub fn replay(dir: &Path) -> Result<String> {
    let run_bytes = read_bounded(&dir.join("run.json"))?;
    let policy_bytes = read_bounded(&dir.join("policy.json"))?;
    let run = RunRequest::from_json(&run_bytes)?;
    let policy = Policy::load(&policy_bytes, &run)?;
    let journal = String::from_utf8(read_bounded(&dir.join("journal.jsonl"))?)
        .or_else(|e| fail("journal_invalid", e.to_string()))?;
    let artifacts = load_artifacts(&dir.join("artifacts"))?;
    let journal = journal.strip_suffix('\n').unwrap_or(&journal).to_owned();
    let (sealed, _) = if policy.mesh.is_some() {
        execute_mesh(&run, &policy, &mut replay_mesh(&journal, artifacts)?, None)?
    } else {
        let fetcher = replay_fetcher(&journal, &artifacts)?;
        let provider = replay_provider(&journal)?;
        execute(&run, &policy, fetcher, provider, None)?
    };
    let stored = read_bounded(&dir.join("report.json"))?;
    if sealed.journal != journal {
        return fail("replay_mismatch", "journal differs");
    }
    if sealed.report.as_bytes() != stored.as_slice() {
        return fail("replay_mismatch", "report differs");
    }
    Ok(sealed.report)
}

pub fn load_artifacts(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    let entries = fs::read_dir(dir).or_else(|e| fail("artifact_missing", e.to_string()))?;
    for entry in entries.take(1_000_000) {
        let entry = entry.or_else(|e| fail("artifact_missing", e.to_string()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let body = read_bounded(&entry.path())?;
        if sha256_hex(&body) != name {
            return fail("artifact_digest_mismatch", name);
        }
        let _ = out.insert(name, body);
    }
    Ok(out)
}
