//! State directory: written once per run, never rewritten. Replay reads it back.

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

/// Run to completion and seal. Shared by `run` and `replay`.
pub fn execute<F: Fetcher>(
    run: &RunRequest,
    policy: &Policy,
    fetcher: F,
    provider: Option<Box<dyn RouteProvider>>,
) -> Result<(Sealed, BTreeMap<String, Vec<u8>>)> {
    let mut engine = Engine::new(run, policy, fetcher, provider)?;
    engine.crawl()?;
    let sealed = seal(&mut engine)?;
    Ok((sealed, engine.journal.artifacts().clone()))
}

/// Run a mesh to completion and seal. The coordinator fetches nothing itself.
pub fn execute_mesh<M: Mesh>(
    run: &RunRequest,
    policy: &Policy,
    mesh: &mut M,
) -> Result<(Sealed, BTreeMap<String, Vec<u8>>)> {
    let mut engine = Engine::new(run, policy, NoFetch, None)?;
    crawl_mesh(&mut engine, mesh)?;
    let sealed = seal(&mut engine)?;
    Ok((sealed, engine.journal.artifacts().clone()))
}

/// Persist a sealed run. Refuses a non-empty directory: state is never overwritten.
pub fn persist(
    dir: &Path,
    run_bytes: &[u8],
    policy_bytes: &[u8],
    sealed: &Sealed,
    artifacts: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    if dir.exists() && fs::read_dir(dir).map_or(true, |mut d| d.next().is_some()) {
        return fail("state_dir_not_empty", dir.display().to_string());
    }
    for sub in ["artifacts", "evidence"] {
        fs::create_dir_all(dir.join(sub)).or_else(|e| fail("state_write_failed", e.to_string()))?;
    }
    write(&dir.join("run.json"), run_bytes)?;
    write(&dir.join("policy.json"), policy_bytes)?;
    write(&dir.join("journal.jsonl"), sealed.journal.as_bytes())?;
    write(&dir.join("report.json"), sealed.report.as_bytes())?;
    write(&dir.join("skips.json"), sealed.skips.as_bytes())?;
    for (id, record) in &sealed.evidence {
        write(
            &dir.join("evidence").join(format!("{id}.json")),
            record.as_bytes(),
        )?;
    }
    for (hex, body) in artifacts {
        write(&dir.join("artifacts").join(hex), body)?;
    }
    Ok(())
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
    let (sealed, _) = if policy.mesh.is_some() {
        execute_mesh(&run, &policy, &mut replay_mesh(&journal, artifacts)?)?
    } else {
        let fetcher = replay_fetcher(&journal, &artifacts)?;
        let provider = replay_provider(&journal)?;
        execute(&run, &policy, fetcher, provider)?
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

fn load_artifacts(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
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
