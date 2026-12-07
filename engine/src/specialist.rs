//! Specialist mesh (RFC-0006, SMEV-036): one holder toward its parent, a coordinator of
//! its own separately admitted mesh inside the grant.
//!
//!   smesh-evidence specialist RUN.json --policy POLICY.json --role ROLE --seed-file FILE
//!       --registry KEYS.json --artifact-store DIR --inner-policy POLICY.json
//!       --mesh MESH.json --state-dir DIR
//!
//! Toward the parent it is a worker: it verifies the offer, accepts, holds the grant as a
//! lease and answers with one signed result. Inside, it runs its own mesh: its own policy,
//! coordinator key, pinned registry and workers. That mesh's budget is the grant, less
//! the one delegation the assignment itself is, so every sub-grant fits inside it. When
//! the parent leases the grant, no renewal the specialist grants its own workers outlives
//! what is left of its lease, so when the parent's lease expires the whole specialist mesh
//! has already stopped dispatching. The sub-run is durable in its own state directory
//! and replays on its own; its artifacts are written to the parent's store, where the
//! parent re-reads and re-checks every one.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::coordinator::{Offer, Outcome};
use crate::error::{Error, Result, fail};
use crate::lease::Holder;
use crate::mesh::ExecMesh;
use crate::policy::{Policy, sha256_hex};
use crate::request::RunRequest;
use crate::state::{self, Durable, read_bounded};
use crate::worker::{self, Job, Worker};

const USAGE: &str = "usage: smesh-evidence specialist RUN.json --policy POLICY.json --role ROLE \
                     --seed-file FILE --registry KEYS.json --artifact-store DIR --inner-policy \
                     POLICY.json --mesh MESH.json --state-dir DIR";

/// The specialist's own mesh, outside the parent's policy digest.
#[derive(Debug)]
pub(crate) struct MeshJob {
    inner_policy: PathBuf,
    mesh_config: PathBuf,
    state_dir: PathBuf,
}

fn flag(args: &[String], name: &str) -> Result<PathBuf> {
    let at = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| Error::new("usage", USAGE))?;
    args.get(at.saturating_add(1))
        .map(PathBuf::from)
        .ok_or_else(|| Error::new("usage", USAGE))
}

pub fn command(args: &[String]) -> Result<String> {
    let job = MeshJob {
        inner_policy: flag(args, "--inner-policy")?,
        mesh_config: flag(args, "--mesh")?,
        state_dir: flag(args, "--state-dir")?,
    };
    worker::serve(args, &Job::Mesh(job))
}

/// The specialist's own run request: the parent's, narrowed to the assigned facets, one
/// delegation hop shallower, budgeted at the grant less the assignment's own delegation,
/// and bound to the specialist's own policy.
fn sub_run(parent: &[u8], offer: &Offer, epoch: u64, policy_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut run: Value =
        serde_json::from_slice(parent).map_err(|e| Error::new("run_invalid", e.to_string()))?;
    let parent_id = run
        .get("run_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let run_id = format!("{parent_id}.{}.e{epoch}", offer.task_id);
    let depth = run
        .get("delegation_depth")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let delegations = offer.delegations.saturating_sub(1);
    if depth < 2 || delegations < 1 {
        return fail(
            "delegation_exhausted",
            "a specialist mesh needs another delegation hop and a delegation to grant",
        );
    }
    let facets: Vec<Value> = run
        .get("facets")
        .and_then(Value::as_array)
        .map(|fs| {
            fs.iter()
                .filter(|f| {
                    f.get("facet_id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| offer.facets.iter().any(|o| o == id))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let fields = [
        ("run_id", json!(run_id)),
        (
            "policy_digest",
            json!(format!("sha256:{}", sha256_hex(policy_bytes))),
        ),
        ("delegation_depth", json!(depth.saturating_sub(1))),
        ("facets", json!(facets)),
        (
            "budget",
            json!({ "http_attempts": offer.http_attempts, "body_bytes": offer.body_bytes,
                    "model_attempts": 0, "delegations": delegations }),
        ),
    ];
    let map = run
        .as_object_mut()
        .ok_or_else(|| Error::new("run_invalid", "run is not an object"))?;
    for (key, value) in fields {
        let _ = map.insert(key.to_owned(), value);
    }
    serde_json::to_vec_pretty(&run).map_err(|e| Error::new("run_invalid", e.to_string()))
}

/// Run the specialist's own mesh inside the grant and report it as one outcome.
pub(crate) fn work(
    worker: &Worker,
    offer: &Offer,
    epoch: u64,
    job: &MeshJob,
    holder: Option<Arc<Holder>>,
) -> Result<Outcome> {
    let policy_bytes = read_bounded(&job.inner_policy)?;
    let run_bytes = sub_run(&worker.run_bytes, offer, epoch, &policy_bytes)?;
    let run = RunRequest::from_json(&run_bytes)?;
    let policy = Policy::load(&policy_bytes, &run)?;
    // One state directory per process: a reassigned specialist starts its own.
    let dir = job
        .state_dir
        .join(format!("{}-p{}", run.run_id, std::process::id()));
    state::prepare(&dir, &run_bytes, &policy_bytes)?;
    let mut mesh = ExecMesh::load(&job.mesh_config)?;
    mesh.substitute("@RUN@", &path_text(&dir.join("run.json"))?);
    mesh.substitute("@POLICY@", &path_text(&dir.join("policy.json"))?);
    if let Some(holder) = holder {
        mesh.within(holder);
    }
    let durable = Durable {
        dir: &dir,
        prefix: Vec::new(),
    };
    let (sealed, artifacts) = state::execute_mesh(&run, &policy, &mut mesh, Some(durable))?;
    drop(mesh);
    state::finish(&dir, &sealed)?;
    worker.keep(&artifacts)?;
    worker::outcome(&offer.task_id, &sealed.report, &sealed.evidence)
}

fn path_text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::new("state_write_failed", "state path is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(delegations: u64) -> Offer {
        Offer {
            task_id: "t-archive".to_owned(),
            role_id: "archive".to_owned(),
            facets: vec!["earlier".to_owned()],
            http_attempts: 2,
            body_bytes: 100,
            delegations,
        }
    }

    fn parent(depth: u64) -> Vec<u8> {
        json!({ "run_id": "root", "delegation_depth": depth,
                "facets": [{ "facet_id": "current" }, { "facet_id": "earlier" }],
                "budget": {} })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn the_sub_run_fits_inside_the_grant() {
        let bytes = sub_run(&parent(2), &offer(3), 2, b"{}").unwrap_or_default();
        let run: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(run.pointer("/run_id"), Some(&json!("root.t-archive.e2")));
        assert_eq!(run.pointer("/delegation_depth"), Some(&json!(1)));
        assert_eq!(run.pointer("/budget/http_attempts"), Some(&json!(2)));
        assert_eq!(run.pointer("/budget/delegations"), Some(&json!(2)));
        assert_eq!(
            run.pointer("/facets")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );
    }

    #[test]
    fn no_hop_or_delegation_left_is_refused() {
        assert!(sub_run(&parent(1), &offer(3), 1, b"{}").is_err());
        assert!(sub_run(&parent(2), &offer(1), 1, b"{}").is_err());
    }
}
