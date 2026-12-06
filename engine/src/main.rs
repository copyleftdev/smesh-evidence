//! CLI. One machine-readable result on stdout; diagnostics on stderr.
//!
//!   smesh-evidence run RUN.json --policy POLICY.json --state-dir DIR
//!       [--router 'PROGRAM ARGS'] --exec PROGRAM [ARGS...]
//!   smesh-evidence replay --state-dir DIR

use std::path::PathBuf;
use std::process::ExitCode;

use smesh_evidence::adapter::ExecFetcher;
use smesh_evidence::envelope_cli;
use smesh_evidence::error::{Error, Result, fail};
use smesh_evidence::policy::Policy;
use smesh_evidence::request::RunRequest;
use smesh_evidence::router::{ExecProvider, RouteProvider};
use smesh_evidence::state::{execute, persist, read_bounded, replay};

const USAGE: &str = "usage: smesh-evidence run RUN.json --policy POLICY.json --state-dir DIR \
                     [--router 'PROGRAM ARGS'] --exec PROGRAM [ARGS...] | replay --state-dir DIR | \
                     envelope sign|verify ...";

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
    let policy_path = PathBuf::from(flag(args, "--policy")?);
    let state = PathBuf::from(flag(args, "--state-dir")?);
    let exec_at = args
        .iter()
        .position(|a| a == "--exec")
        .ok_or_else(|| Error::new("usage", USAGE))?;
    let command = args.get(exec_at.saturating_add(1)..).unwrap_or_default();
    let Some((program, program_args)) = command.split_first() else {
        return fail("usage", USAGE);
    };
    let run_bytes = read_bounded(&run_path)?;
    let policy_bytes = read_bounded(&policy_path)?;
    let request = RunRequest::from_json(&run_bytes)?;
    let policy = Policy::load(&policy_bytes, &request)?;
    let fetcher = ExecFetcher::spawn(program, program_args)?;
    let provider = router_provider(args, exec_at, &policy)?;
    let (sealed, artifacts) = execute(&request, &policy, fetcher, provider)?;
    persist(&state, &run_bytes, &policy_bytes, &sealed, &artifacts)?;
    Ok(sealed.report)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run(args.get(1..).unwrap_or_default()),
        Some("replay") => flag(&args, "--state-dir").and_then(|d| replay(&PathBuf::from(d))),
        Some("envelope") => envelope_cli::command(args.get(1..).unwrap_or_default()),
        _ => fail("usage", USAGE),
    };
    match result {
        Ok(report) => {
            println!("{report}");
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
