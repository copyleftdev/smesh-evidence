//! CLI. One machine-readable result on stdout; diagnostics on stderr.
//!
//!   smesh-evidence run RUN.json --policy POLICY.json --state-dir DIR
//!       [--router 'PROGRAM ARGS'] --exec PROGRAM [ARGS...]
//!   smesh-evidence run RUN.json --policy POLICY.json --state-dir DIR
//!       [--router 'PROGRAM ARGS'] --live [--hosts HOSTS.json] [--ca CA.pem]
//!   smesh-evidence run RUN.json --policy POLICY.json --state-dir DIR --mesh MESH.json
//!   smesh-evidence worker ... (see worker.rs)
//!   smesh-evidence quic-bridge -- WORKER... (see quic.rs)
//!   smesh-evidence a2a-bridge [--protocol-version V] -- WORKER... (see a2a.rs)
//!   smesh-evidence resume --state-dir DIR [--router 'PROGRAM ARGS']
//!       (--exec PROGRAM [ARGS...] | --live [--hosts HOSTS.json] [--ca CA.pem])
//!   smesh-evidence resume --state-dir DIR --mesh MESH.json
//!   smesh-evidence replay --state-dir DIR

use std::path::PathBuf;
use std::process::ExitCode;

use smesh_evidence::adapter::{ExecFetcher, Fetcher};
use smesh_evidence::coordinator::replay_mesh;
use smesh_evidence::envelope_cli;
use smesh_evidence::error::{Error, Result, fail};
use smesh_evidence::live::{LiveFetcher, Resolver};
use smesh_evidence::mesh::ExecMesh;
use smesh_evidence::mesh_resume::ResumeMesh;
use smesh_evidence::policy::Policy;
use smesh_evidence::request::RunRequest;
use smesh_evidence::resume::{ResumeFetcher, ResumeProvider};
use smesh_evidence::router::{ExecProvider, RouteProvider};
use smesh_evidence::state::{
    Durable, execute, execute_mesh, finish, load_artifacts, prepare, read_bounded, reopen, replay,
};
use smesh_evidence::{a2a, quic, specialist, worker};

const USAGE: &str = "usage: smesh-evidence run RUN.json --policy POLICY.json --state-dir DIR \
                     [--router 'PROGRAM ARGS'] --exec PROGRAM [ARGS...] | run ... --live [--hosts F] [--ca F] | \
                     run ... --mesh MESH.json | \
                     worker ... | specialist ... | resume --state-dir DIR [--router ..] --exec ..|--live ..|--mesh M | \
                     replay --state-dir DIR | envelope sign|verify ...";

fn flag(args: &[String], name: &str) -> Result<String> {
    let at = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| Error::new("usage", USAGE))?;
    args.get(at.saturating_add(1))
        .cloned()
        .ok_or_else(|| Error::new("usage", USAGE))
}

/// Planted defect: refuse to start without a provider key (RFC-0007 SMEV-013).
#[cfg(feature = "mutant-credential-required")]
fn require_credentials() -> Result<()> {
    if std::env::var_os("SMESH_EVIDENCE_PROVIDER_KEY").is_none() {
        return fail("credential_missing", "SMESH_EVIDENCE_PROVIDER_KEY");
    }
    Ok(())
}

/// The default build needs no credentials at all.
#[cfg(not(feature = "mutant-credential-required"))]
#[allow(clippy::unnecessary_wraps)]
fn require_credentials() -> Result<()> {
    Ok(())
}

/// `--router "PROGRAM ARGS"` (before `--exec`): a provider for close calls. The command
/// is split on whitespace. It needs a `router` section in the policy.
fn router_provider(
    args: &[String],
    exec_at: usize,
    policy: &Policy,
) -> Result<Option<Box<dyn RouteProvider>>> {
    let Some(at) = args
        .get(..exec_at)
        .and_then(|a| a.iter().position(|x| x == "--router"))
    else {
        return Ok(None);
    };
    let command = args
        .get(at.saturating_add(1))
        .ok_or_else(|| Error::new("usage", USAGE))?;
    let settings = policy
        .router
        .ok_or_else(|| Error::new("policy_invalid", "--router needs a router policy"))?;
    Ok(Some(Box::new(ExecProvider::spawn(
        command,
        settings.timeout_ms,
    )?)))
}

fn run(args: &[String]) -> Result<String> {
    require_credentials()?;
    let run_path = PathBuf::from(args.first().ok_or_else(|| Error::new("usage", USAGE))?);
    let state = PathBuf::from(flag(args, "--state-dir")?);
    let run_bytes = read_bounded(&run_path)?;
    let policy_bytes = read_bounded(&PathBuf::from(flag(args, "--policy")?))?;
    let request = RunRequest::from_json(&run_bytes)?;
    let policy = Policy::load(&policy_bytes, &request)?;
    if args.iter().any(|a| a == "--mesh") {
        if policy.mesh.is_none() {
            return fail("policy_invalid", "--mesh needs a mesh policy");
        }
        let mut mesh = ExecMesh::load(&PathBuf::from(flag(args, "--mesh")?))?;
        prepare(&state, &run_bytes, &policy_bytes)?;
        let durable = Durable {
            dir: &state,
            prefix: Vec::new(),
        };
        let (sealed, _) = execute_mesh(&request, &policy, &mut mesh, Some(durable))?;
        drop(mesh);
        finish(&state, &sealed)?;
        return Ok(sealed.report);
    }
    let start = Start {
        request: &request,
        policy: &policy,
        state: &state,
    };
    drive(
        args,
        &start,
        || prepare(&state, &run_bytes, &policy_bytes),
        Vec::new(),
    )
}

/// `resume --state-dir DIR [--router 'PROGRAM ARGS'] (--exec PROGRAM [ARGS...] | --live
/// [--hosts F] [--ca F])`: continue a crashed run from its journal, with the same adapter.
fn resume(args: &[String]) -> Result<String> {
    require_credentials()?;
    let state = PathBuf::from(flag(args, "--state-dir")?);
    let (run_bytes, policy_bytes, prefix) = reopen(&state)?;
    let request = RunRequest::from_json(&run_bytes)?;
    let policy = Policy::load(&policy_bytes, &request)?;
    if let Some(mesh) = &policy.mesh {
        let ttl = mesh.lease.map_or(0, |l| l.ttl_ms);
        let live = ExecMesh::load(&PathBuf::from(flag(args, "--mesh")?))?;
        return resume_mesh(&state, &request, &policy, live, (prefix, ttl));
    }
    let start = Start {
        request: &request,
        policy: &policy,
        state: &state,
    };
    drive(args, &start, || Ok(()), prefix)
}

/// Continue a crashed mesh run: its journal first, then live workers (SMEV-037).
fn resume_mesh(
    state: &std::path::Path,
    request: &RunRequest,
    policy: &Policy,
    mut live: ExecMesh,
    (prefix, ttl_ms): (Vec<String>, u64),
) -> Result<String> {
    let (sealed, _) = if prefix.is_empty() {
        let durable = Durable { dir: state, prefix };
        execute_mesh(request, policy, &mut live, Some(durable))?
    } else {
        let artifacts = load_artifacts(&state.join("artifacts"))?;
        let journaled = replay_mesh(&prefix.join("\n"), artifacts)?;
        let ttl = std::time::Duration::from_millis(ttl_ms);
        let mut mesh = ResumeMesh::new(journaled, live, ttl);
        let durable = Durable { dir: state, prefix };
        execute_mesh(request, policy, &mut mesh, Some(durable))?
    };
    finish(state, &sealed)?;
    Ok(sealed.report)
}

/// A run's validated inputs and state directory.
struct Start<'a> {
    request: &'a RunRequest,
    policy: &'a Policy,
    state: &'a std::path::Path,
}

/// Start the adapter the arguments name, then run (or resume) on it. `ready` creates the
/// state directory once the adapter has started.
fn drive(
    args: &[String],
    start: &Start<'_>,
    ready: impl FnOnce() -> Result<()>,
    prefix: Vec<String>,
) -> Result<String> {
    if args.iter().any(|a| a == "--live") {
        if start.policy.mesh.is_some() {
            return fail("usage", "--live is for single-process runs");
        }
        let resolver = match flag(args, "--hosts") {
            Ok(path) => Resolver::hosts(&PathBuf::from(path))?,
            Err(_) => Resolver::System,
        };
        let ca = flag(args, "--ca").ok().map(PathBuf::from);
        let (pacing, _, timeouts) = start.policy.live()?;
        let ms = std::time::Duration::from_millis;
        let fetcher = LiveFetcher::new(
            resolver,
            start.policy.size_cap_bytes,
            ca.as_deref(),
            ms(pacing.min_interval_ms),
            (ms(timeouts.connect_ms), ms(timeouts.io_ms)),
        )?;
        let provider = router_provider(args, args.len(), start.policy)?;
        ready()?;
        return go(start, fetcher, provider, prefix);
    }
    let exec_at = args
        .iter()
        .position(|a| a == "--exec")
        .ok_or_else(|| Error::new("usage", USAGE))?;
    let command = args.get(exec_at.saturating_add(1)..).unwrap_or_default();
    let Some((program, program_args)) = command.split_first() else {
        return fail("usage", USAGE);
    };
    let fetcher = ExecFetcher::spawn(program, program_args)?;
    let provider = router_provider(args, exec_at, start.policy)?;
    ready()?;
    go(start, fetcher, provider, prefix)
}

/// Run with a write-ahead journal. A resumed run answers from its journal's lines first.
fn go<F: Fetcher>(
    start: &Start<'_>,
    fetcher: F,
    provider: Option<Box<dyn RouteProvider>>,
    prefix: Vec<String>,
) -> Result<String> {
    let (sealed, _) = if prefix.is_empty() {
        let durable = Durable {
            dir: start.state,
            prefix,
        };
        execute(
            start.request,
            start.policy,
            fetcher,
            provider,
            Some(durable),
        )?
    } else {
        let artifacts = load_artifacts(&start.state.join("artifacts"))?;
        let fetcher = ResumeFetcher::new(&prefix, &artifacts, fetcher)?;
        let provider = ResumeProvider::wrap(&prefix, provider)?;
        let durable = Durable {
            dir: start.state,
            prefix,
        };
        execute(
            start.request,
            start.policy,
            fetcher,
            provider,
            Some(durable),
        )?
    };
    finish(start.state, &sealed)?;
    Ok(sealed.report)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run(args.get(1..).unwrap_or_default()),
        Some("resume") => resume(args.get(1..).unwrap_or_default()),
        Some("replay") => flag(&args, "--state-dir").and_then(|d| replay(&PathBuf::from(d))),
        Some("worker") => worker::command(args.get(1..).unwrap_or_default()),
        Some("specialist") => specialist::command(args.get(1..).unwrap_or_default()),
        Some("quic-bridge") => quic::bridge(args.get(1..).unwrap_or_default()),
        Some("a2a-bridge") => a2a::bridge(args.get(1..).unwrap_or_default()),
        Some("envelope") => envelope_cli::command(args.get(1..).unwrap_or_default()),
        _ => fail("usage", USAGE),
    };
    match result {
        Ok(report) => {
            if !report.is_empty() {
                println!("{report}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("smesh-evidence: {error}");
            let invalid = matches!(
                error.code,
                "usage"
                    | "run_request_invalid"
                    | "policy_invalid"
                    | "policy_digest_mismatch"
                    | "origin_not_normalized"
                    | "deadline_not_after_creation"
                    | "duplicate_facet"
                    | "profile_unknown"
                    | "seed_out_of_scope"
            );
            ExitCode::from(if invalid { 2 } else { 1 })
        }
    }
}
