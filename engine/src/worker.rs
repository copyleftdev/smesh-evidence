//! Mesh worker (RFC-0006): one role's bounded sub-run for an explicit assignment.
//!
//!   smesh-evidence worker RUN.json --policy POLICY.json --role ROLE --seed-file FILE
//!       --registry KEYS.json --artifact-store DIR --exec PROGRAM [ARGS...]
//!
//! Reads signed messages on stdin and writes signed messages on stdout, one per line.
//! It admits only messages from the coordinator that verify. The shared signal is
//! verified and noted, never acted on: the worker works only on an offer. The sub-run is
//! capped at the offer's grant, crawls from the role's own seeds for the assigned facets
//! only, writes every artifact to the content-addressed store and answers with one
//! signed result carrying its spend and evidence records.

use std::fs;
use std::io::{BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde_json::Value;

use crate::adapter::ExecFetcher;
use crate::coordinator::{self, FIRST_EPOCH, Offer, Outcome, RemoteFacet};
use crate::envelope::{self, Registry, ReplayStore};
use crate::error::{Error, Result, fail};
use crate::lease::{Holder, Leased};
use crate::mesh::{MAX_LINE_BYTES, Wire, signing_key};
use crate::policy::{LeasePolicy, Policy, Role};
use crate::request::{Budget, RunRequest};
use crate::state::{execute, read_bounded};

/// Most messages read while waiting for an offer.
const MAX_WAIT_MESSAGES: u32 = 16;
const USAGE: &str = "usage: smesh-evidence worker RUN.json --policy POLICY.json --role ROLE \
                     --seed-file FILE --registry KEYS.json --artifact-store DIR --exec PROGRAM \
                     [ARGS...]";

fn flag(args: &[String], name: &str) -> Result<String> {
    let at = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| Error::new("usage", USAGE))?;
    args.get(at.saturating_add(1))
        .cloned()
        .ok_or_else(|| Error::new("usage", USAGE))
}

pub(crate) struct Worker {
    pub(crate) run: RunRequest,
    /// The parent's run request exactly as received, for a specialist's own sub-run.
    pub(crate) run_bytes: Vec<u8>,
    policy: Policy,
    role: Role,
    coordinator_id: String,
    key: SigningKey,
    registry: Registry,
    store: PathBuf,
}

/// What a holder does with its grant.
pub(crate) enum Job {
    /// Crawl from the role's seeds through this exec adapter command.
    Fetch(Vec<String>),
    /// Run a separately admitted specialist mesh inside the grant (SMEV-036).
    Mesh(crate::specialist::MeshJob),
}

pub fn command(args: &[String]) -> Result<String> {
    let exec_at = args
        .iter()
        .position(|a| a == "--exec")
        .ok_or_else(|| Error::new("usage", USAGE))?;
    let fetcher_command = args.get(exec_at.saturating_add(1)..).unwrap_or_default();
    serve(
        args.get(..exec_at).unwrap_or_default(),
        &Job::Fetch(fetcher_command.to_vec()),
    )
}

/// Hold one assignment from offer to signed result: the part a worker and a specialist
/// share.
pub(crate) fn serve(args: &[String], job: &Job) -> Result<String> {
    let run_bytes = read_bounded(Path::new(
        args.first().ok_or_else(|| Error::new("usage", USAGE))?,
    ))?;
    let run = RunRequest::from_json(&run_bytes)?;
    let policy = Policy::load(&read_bounded(Path::new(&flag(args, "--policy")?))?, &run)?;
    let mesh = policy
        .mesh
        .clone()
        .ok_or_else(|| Error::new("policy_invalid", "worker needs a mesh policy"))?;
    let role_id = flag(args, "--role")?;
    let role = mesh
        .roles
        .iter()
        .find(|r| r.role_id == role_id)
        .cloned()
        .ok_or_else(|| Error::new("usage", format!("no role {role_id}")))?;
    let seed = String::from_utf8(read_bounded(Path::new(&flag(args, "--seed-file")?))?)
        .map_err(|_| Error::new("key_invalid", "seed file is not UTF-8"))?;
    let worker = Arc::new(Worker {
        key: signing_key(&seed)?,
        registry: Registry::from_json(&read_bounded(Path::new(&flag(args, "--registry")?))?)?,
        store: PathBuf::from(flag(args, "--artifact-store")?),
        coordinator_id: mesh.coordinator_id,
        run,
        run_bytes,
        policy,
        role,
    });
    let (offer, epoch) = worker.await_offer()?;
    let accept = serde_json::json!({ "task_id": offer.task_id }).to_string();
    let lease = worker.policy.mesh.as_ref().and_then(|m| m.lease);
    let outcome = match lease {
        None => {
            worker.send("accept", &offer.task_id, epoch, &accept, None)?;
            worker.work(&offer, epoch, job, None)?
        }
        Some(lease) => {
            let holder = Holder::new(Duration::from_millis(lease.ttl_ms));
            holder.sending(0);
            worker.send("accept", &offer.task_id, epoch, &accept, None)?;
            leased(&worker, &offer, epoch, lease, &holder, job)?
        }
    };
    let payload =
        serde_json::to_string(&outcome).map_err(|e| Error::new("result_invalid", e.to_string()))?;
    worker.send("result", &offer.task_id, epoch, &payload, None)?;
    Ok(String::new())
}

/// Hold the grant as a lease: read acknowledgements, renew every `renew_ms`, and work
/// only once the first renewal (the accept) has been acknowledged. Dispatch stops when
/// the lease runs out by the holder's own clock.
fn leased(
    worker: &Arc<Worker>,
    offer: &Offer,
    epoch: u64,
    lease: LeasePolicy,
    holder: &Arc<Holder>,
    job: &Job,
) -> Result<Outcome> {
    let reader = (
        Arc::clone(worker),
        Arc::clone(holder),
        offer.task_id.clone(),
    );
    let _reader = thread::spawn(move || reader.0.read_acks(&reader.2, epoch, &reader.1));
    if !holder.await_first(Duration::from_millis(lease.ttl_ms)) {
        return fail("lease_unconfirmed", "the accept was never acknowledged");
    }
    let beat = (
        Arc::clone(worker),
        Arc::clone(holder),
        offer.task_id.clone(),
    );
    let every = Duration::from_millis(lease.renew_ms);
    let _heartbeat = thread::spawn(move || beat.0.heartbeat(&beat.2, epoch, every, &beat.1));
    let outcome = worker.work(offer, epoch, job, Some(Arc::clone(holder)));
    holder.stop();
    outcome
}

impl Worker {
    /// Read until a verified offer for this role arrives; return it with its fencing
    /// epoch. Unverified lines are dropped. The worker takes the epoch the coordinator
    /// signed: fencing protects the coordinator from stale workers, not the reverse.
    fn await_offer(&self) -> Result<(Offer, u64)> {
        let now = now(&self.run)?;
        let mut replay = ReplayStore::default();
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        for _ in 0..MAX_WAIT_MESSAGES {
            let mut line = String::new();
            let read = (&mut input).take(MAX_LINE_BYTES).read_line(&mut line);
            if !matches!(read, Ok(n) if n > 0) {
                return fail("coordinator_gone", "stdin closed before an offer");
            }
            let epoch = serde_json::from_str::<Wire>(line.trim_end())
                .map_or(FIRST_EPOCH, |w| w.envelope.fence_epoch);
            let expect = coordinator::expect(&self.run, &self.role.role_id, now, epoch);
            let Ok((env, payload)) =
                coordinator::admit(line.trim_end(), &self.registry, &expect, &mut replay)
            else {
                eprintln!(
                    "worker {}: dropped an unverified message",
                    self.role.role_id
                );
                continue;
            };
            if env.issuer_id != self.coordinator_id || env.kind != "offer" {
                continue;
            }
            let offer: Offer = serde_json::from_str(&payload)
                .map_err(|e| Error::new("offer_invalid", e.to_string()))?;
            self.check_offer(&offer, &env.task_id)?;
            return Ok((offer, env.fence_epoch));
        }
        fail("offer_missing", "message limit reached before an offer")
    }

    /// An offer must name this role, this task and only facets this role can take.
    fn check_offer(&self, offer: &Offer, task_id: &str) -> Result<()> {
        let capable = |id: &String| {
            self.run
                .facets
                .iter()
                .any(|f| &f.facet_id == id && f.capability_id == self.role.capability_id)
        };
        let fits = offer.role_id == self.role.role_id
            && offer.task_id == task_id
            && !offer.facets.is_empty()
            && offer.facets.iter().all(capable);
        if !fits {
            return fail(
                "offer_invalid",
                "offer names another role, task or capability",
            );
        }
        Ok(())
    }

    /// Read the coordinator's lease acknowledgements for this task until stdin closes.
    fn read_acks(&self, task_id: &str, epoch: u64, holder: &Holder) {
        let Ok(now) = now(&self.run) else {
            return;
        };
        let expect = coordinator::expect(&self.run, &self.role.role_id, now, epoch);
        let mut replay = ReplayStore::default();
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        for _ in 0..coordinator::MAX_RENEWALS.saturating_mul(2) {
            let mut line = String::new();
            let read = (&mut input).take(MAX_LINE_BYTES).read_line(&mut line);
            if !matches!(read, Ok(n) if n > 0) {
                return;
            }
            let admitted =
                coordinator::admit(line.trim_end(), &self.registry, &expect, &mut replay);
            let Ok((env, payload)) = admitted else {
                continue;
            };
            if env.issuer_id != self.coordinator_id || env.kind != "progress" {
                continue;
            }
            if let Some((seq, grant_ms)) = acknowledged(&payload, task_id) {
                holder.acknowledged(seq, grant_ms);
            }
        }
    }

    /// Ask for renewal every `every` until the work is done.
    fn heartbeat(&self, task_id: &str, epoch: u64, every: Duration, holder: &Holder) {
        for seq in 1..=u64::from(coordinator::MAX_RENEWALS) {
            thread::sleep(every);
            if holder.stopped() {
                return;
            }
            let payload =
                serde_json::json!({ "lease": "renew", "seq": seq, "task_id": task_id }).to_string();
            holder.sending(seq);
            if self
                .send("progress", task_id, epoch, &payload, Some(seq))
                .is_err()
            {
                return;
            }
        }
    }

    fn send(
        &self,
        kind: &str,
        task_id: &str,
        epoch: u64,
        payload: &str,
        seq: Option<u64>,
    ) -> Result<()> {
        // Unique per process as well as per epoch: a replacement generation never reuses
        // its predecessor's message IDs, so only the fence can stop a stale message.
        let pid = std::process::id();
        let id = match seq {
            Some(n) => format!("{kind}-{task_id}-{epoch}-{n}-p{pid}"),
            None => format!("{kind}-{task_id}-{epoch}-p{pid}"),
        };
        let ids = [
            id.as_str(),
            task_id,
            self.role.role_id.as_str(),
            self.coordinator_id.as_str(),
        ];
        let mut env = coordinator::unsigned(&self.run, kind, ids, epoch, payload);
        env.key_id.clone_from(&self.role.key_id);
        envelope::sign(&mut env, &self.key)?;
        let line = serde_json::to_string(&Wire {
            envelope: env,
            payload: payload.to_owned(),
        })
        .map_err(|e| Error::new("envelope_invalid", e.to_string()))?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}")
            .and_then(|()| out.flush())
            .or_else(|e| fail("worker_io", e.to_string()))
    }

    /// The bounded sub-run: assigned facets only, the grant as its cap, its own seeds.
    fn work(
        &self,
        offer: &Offer,
        epoch: u64,
        job: &Job,
        holder: Option<Arc<Holder>>,
    ) -> Result<Outcome> {
        match job {
            Job::Fetch(command) => self.fetch(offer, command, holder),
            Job::Mesh(mesh) => crate::specialist::work(self, offer, epoch, mesh, holder),
        }
    }

    /// Write every artifact of a sub-run to the parent's content-addressed store.
    pub(crate) fn keep(
        &self,
        artifacts: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        fs::create_dir_all(&self.store).or_else(|e| fail("store_write_failed", e.to_string()))?;
        for (hex, body) in artifacts {
            let path = self.store.join(hex);
            if !path.exists() {
                fs::write(&path, body).or_else(|e| fail("store_write_failed", e.to_string()))?;
            }
        }
        Ok(())
    }

    fn fetch(
        &self,
        offer: &Offer,
        fetcher_command: &[String],
        holder: Option<Arc<Holder>>,
    ) -> Result<Outcome> {
        let mut run = self.run.clone();
        run.facets.retain(|f| offer.facets.contains(&f.facet_id));
        run.delegation_depth = 0;
        run.budget = Budget {
            http_attempts: offer.http_attempts,
            body_bytes: offer.body_bytes,
            model_attempts: 0,
            delegations: 0,
        };
        let mut policy = self.policy.clone();
        policy.seeds.clone_from(&self.role.seeds);
        policy.mesh = None;
        policy.router = None;
        let Some((program, program_args)) = fetcher_command.split_first() else {
            return fail("usage", USAGE);
        };
        let fetcher = ExecFetcher::spawn(program, program_args)?;
        let (sealed, artifacts) = match holder {
            Some(holder) => execute(&run, &policy, Leased::new(fetcher, holder), None, None)?,
            None => execute(&run, &policy, fetcher, None, None)?,
        };
        self.keep(&artifacts)?;
        outcome(&offer.task_id, &sealed.report, &sealed.evidence)
    }
}

/// The sequence number and grant a coordinator acknowledgement for `task_id` carries.
fn acknowledged(payload: &str, task_id: &str) -> Option<(u64, u64)> {
    let body: Value = serde_json::from_str(payload).ok()?;
    let fits = body.get("lease").and_then(Value::as_str) == Some("renewed")
        && body.get("task_id").and_then(Value::as_str) == Some(task_id);
    let seq = body.get("seq").and_then(Value::as_u64);
    let grant = body.get("grant_ms").and_then(Value::as_u64);
    fits.then_some(seq.zip(grant)).flatten()
}

fn now(run: &RunRequest) -> Result<i64> {
    crate::clock::parse(&run.created_at)
}

fn count(report: &Value, part: &str, dim: &str) -> u64 {
    report
        .pointer(&format!("/{part}/{dim}"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

/// Spend is committed plus still-reserved capacity: an uncertain attempt counts as spent.
pub(crate) fn outcome(
    task_id: &str,
    report: &str,
    evidence: &[(String, String)],
) -> Result<Outcome> {
    let report: Value =
        serde_json::from_str(report).map_err(|e| Error::new("report_invalid", e.to_string()))?;
    let spent =
        |dim| count(&report, "committed", dim).saturating_add(count(&report, "reserved", dim));
    let facets = report
        .get("facets")
        .and_then(Value::as_array)
        .map(|fs| {
            fs.iter()
                .filter_map(|f| serde_json::from_value::<RemoteFacet>(remote(f)).ok())
                .collect()
        })
        .unwrap_or_default();
    let evidence = evidence
        .iter()
        .map(|(_, record)| serde_json::from_str(record))
        .collect::<std::result::Result<Vec<Value>, _>>()
        .map_err(|e| Error::new("report_invalid", e.to_string()))?;
    Ok(Outcome {
        task_id: task_id.to_owned(),
        spent_attempts: spent("http_attempts"),
        spent_bytes: spent("body_bytes"),
        spent_delegations: spent("delegations"),
        evidence,
        facets,
    })
}

fn remote(facet: &Value) -> Value {
    serde_json::json!({
        "facet_id": facet.get("facet_id").cloned().unwrap_or(Value::Null),
        "state": facet.get("state").cloned().unwrap_or(Value::Null),
        "reason_codes": facet.get("reason_codes").cloned().unwrap_or(Value::Null),
    })
}
