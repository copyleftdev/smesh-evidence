//! Mesh coordinator (RFC-0006, SMEV-011 and SMEV-012).
//!
//! Every required facet is assigned explicitly to the one role whose capability matches;
//! the shared signal only goes to roles configured to sense it and never decides whether
//! a facet is assigned. Each assignment's grant is reserved in the root ledger before
//! dispatch, so the sum of grants never exceeds the cap; a grant whose result never
//! verifies stays reserved. Messages are admitted only through `envelope::verify`, and
//! a result's evidence only after its excerpt is re-read from the artifact store and
//! re-checked against the facet's rule. Page bodies never cross the message link.
//!
//! Every inbound message (or a closed or silent link) is journaled with its exact text,
//! so `replay_mesh` rebuilds the same run offline without processes or keys.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::adapter::NoFetch;
use crate::clock;
use crate::engine::{Engine, Evidence, MAX_ALIASES, line_matches};
use crate::envelope::{self, Envelope, Expect, Registry, ReplayStore};
use crate::error::{Error, Result, fail};
use crate::ledger::Grant;
use crate::mesh::{Inbound, Mesh, ReplayMesh, Wait, Wire};
use crate::policy::{MeshPolicy, Role, Target};
use crate::request::RunRequest;
use crate::url;

/// Most unusable inbound messages read for one assignment before it is given up ([C]).
pub const MAX_MESSAGES_PER_TASK: u32 = 16;
/// Most lease renewals of one assignment: an input bound, not tuned ([C]).
pub const MAX_RENEWALS: u32 = 4096;
/// Most evidence records taken from one result.
pub const MAX_RESULT_EVIDENCE: usize = 256;
/// Most reason codes kept per remote facet (the journal schema's bound).
const MAX_REASONS: usize = 16;
/// The fencing epoch of a first assignment. Reassignment would raise it.
pub const FIRST_EPOCH: u64 = 1;
/// Task ID of the shared signal.
pub const SIGNAL_TASK: &str = "signal";

/// What the coordinator asks of one role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub task_id: String,
    pub role_id: String,
    pub facets: Vec<String>,
    pub http_attempts: u64,
    pub body_bytes: u64,
    /// Delegations in the grant, the assignment itself included. A specialist mesh may
    /// spend all but one on its own sub-grants (SMEV-036).
    #[serde(default = "one")]
    pub delegations: u64,
}

fn one() -> u64 {
    1
}

/// A worker's own verdict on one assigned facet.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteFacet {
    pub facet_id: String,
    pub state: String,
    pub reason_codes: Vec<String>,
}

/// What a worker returns: its spend and evidence records (run-report evidence format).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub task_id: String,
    pub spent_attempts: u64,
    pub spent_bytes: u64,
    /// Delegations the holder spent on its own sub-grants (a specialist mesh). The
    /// assignment itself is not counted here.
    #[serde(default)]
    pub spent_delegations: u64,
    pub evidence: Vec<Value>,
    pub facets: Vec<RemoteFacet>,
}

/// The scope a message is bound to: the run's origins and crawl depth.
pub fn scope_digest(run: &RunRequest) -> String {
    let scope = json!({ "allowed_origins": run.allowed_origins, "crawl_depth": run.crawl_depth });
    envelope::digest(scope.to_string().as_bytes())
}

/// An unsigned envelope for `payload`, valid from creation to the run deadline.
pub fn unsigned(
    run: &RunRequest,
    kind: &str,
    ids: [&str; 4],
    fence: u64,
    payload: &str,
) -> Envelope {
    let [message_id, task_id, issuer_id, audience_id] = ids;
    Envelope {
        contract_version: envelope::CONTRACT.to_owned(),
        run_id: run.run_id.clone(),
        message_id: message_id.to_owned(),
        kind: kind.to_owned(),
        task_id: task_id.to_owned(),
        issuer_id: issuer_id.to_owned(),
        audience_id: audience_id.to_owned(),
        key_id: String::new(),
        fence_epoch: fence,
        scope_digest: scope_digest(run),
        policy_digest: run.policy_digest.clone(),
        issued_at: run.created_at.clone(),
        expires_at: run.deadline.clone(),
        payload_digest: envelope::digest(payload.as_bytes()),
        signature: String::new(),
    }
}

/// What a receiver bound to `audience` requires, at logical time `now`.
pub fn expect(run: &RunRequest, audience: &str, now: i64, fence: u64) -> Expect {
    Expect {
        audience_id: audience.to_owned(),
        run_id: run.run_id.clone(),
        policy_digest: run.policy_digest.clone(),
        scope_digest: scope_digest(run),
        now,
        fence_epoch: fence,
    }
}

/// Parse one wire line and admit it, or name why not.
pub fn admit(
    line: &str,
    registry: &Registry,
    expect: &Expect,
    replay: &mut ReplayStore,
) -> std::result::Result<(Envelope, String), &'static str> {
    let wire: Wire = serde_json::from_str(line).map_err(|_| "malformed")?;
    let raw = serde_json::to_vec(&wire.envelope).map_err(|_| "malformed")?;
    let envelope = envelope::verify(&raw, wire.payload.as_bytes(), registry, expect, replay)?;
    Ok((envelope, wire.payload))
}

/// One explicit assignment.
#[derive(Debug, Clone)]
struct Task {
    role: Role,
    id: String,
    facets: Vec<String>,
    grant: Grant,
    /// Fencing epoch of this assignment: 1, raised by each reassignment.
    epoch: u64,
}

/// Run the mesh to its end. The coordinator fetches nothing itself.
pub fn crawl_mesh<M: Mesh>(engine: &mut Engine<'_, NoFetch>, mesh: &mut M) -> Result<()> {
    let policy = engine
        .policy
        .mesh
        .clone()
        .ok_or_else(|| Error::new("policy_invalid", "mesh run without a mesh policy"))?;
    let keys: Vec<Value> = mesh
        .registry()
        .entries()
        .into_iter()
        .map(|(k, i, p)| json!({ "key_id": k, "issuer_id": i, "public_key": p }))
        .collect();
    let started = json!({ "policy_digest": engine.run.policy_digest, "mesh_keys": keys,
                          "coordinator_id": policy.coordinator_id });
    let _ = engine
        .journal
        .append("run_started", engine.now, None, &started)?;
    let tasks = assign(engine, &policy)?;
    for task in &tasks {
        mesh.spawn(&task.role.role_id)?;
    }
    signal(engine, &policy, &tasks, mesh)?;
    for task in &tasks {
        offer(engine, &policy, task, mesh)?;
    }
    let mut open: Vec<Open> = tasks
        .into_iter()
        .map(|t| Open::new(t, &policy, 0))
        .collect();
    let mut replay = ReplayStore::default();
    let bound = event_bound(&policy, open.len());
    for _ in 0..bound {
        if open.is_empty() {
            return Ok(());
        }
        let (role, event) = {
            let waits: Vec<Wait<'_>> = open.iter().map(Open::wait).collect();
            mesh.recv_any(&waits)?
        };
        let at = open
            .iter()
            .position(|o| o.task.role.role_id == role)
            .ok_or_else(|| Error::new("mesh_state", format!("no open task for {role}")))?;
        let current = open
            .get_mut(at)
            .ok_or_else(|| Error::new("mesh_state", "open task vanished"))?;
        if step(engine, &policy, current, event, mesh, &mut replay)? == Step::Waiting {
            continue;
        }
        let done = open.remove(at);
        if let Some(next) = retry(engine, &policy, &done, mesh)? {
            open.push(next);
        }
    }
    fail("mesh_unbounded", "event bound reached with tasks open")
}

/// Every event the loop may need: per assignment generation, its unusable messages, its
/// renewals and a handful of lifecycle events.
fn event_bound(policy: &MeshPolicy, tasks: usize) -> u64 {
    let generations = u64::from(policy.reassign_limit)
        .saturating_add(1)
        .saturating_mul(u64::try_from(tasks).unwrap_or(u64::MAX));
    let per = u64::from(MAX_MESSAGES_PER_TASK)
        .saturating_add(u64::from(MAX_RENEWALS))
        .saturating_add(4);
    generations.saturating_mul(per)
}

/// Whether an assignment still needs events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Waiting,
    Closed,
}

/// One assignment being collected.
#[derive(Debug)]
struct Open {
    task: Task,
    accepted: bool,
    unusable: u32,
    renewals: u32,
    last_seq: Option<u64>,
    /// Reassignments made before this one.
    round: u32,
    /// Wall-clock end of the current wait: the reply timeout, or once a lease is held,
    /// the lease's expiry (RFC-0003, SMEV-035).
    until: Instant,
    expiry: Inbound,
}

impl Open {
    fn new(task: Task, policy: &MeshPolicy, round: u32) -> Self {
        Self {
            task,
            accepted: false,
            unusable: 0,
            renewals: 0,
            last_seq: None,
            round,
            until: reply_deadline(policy),
            expiry: Inbound::TimedOut,
        }
    }

    fn wait(&self) -> Wait<'_> {
        Wait {
            role_id: &self.task.role.role_id,
            until: self.until,
            expiry: self.expiry.clone(),
        }
    }

    /// A lease is held from the first acknowledged renewal on.
    fn leased(&self) -> bool {
        self.expiry == Inbound::LeaseExpired
    }
}

fn reply_deadline(policy: &MeshPolicy) -> Instant {
    let now = Instant::now();
    now.checked_add(Duration::from_millis(policy.reply_timeout_ms))
        .unwrap_or(now)
}

/// After an assignment closed: while its facets are lost and the limit allows, reassign
/// it to a fresh worker generation under the next fencing epoch. A lost grant is never
/// refunded, so each reassignment needs a new grant of its own.
fn retry<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    policy: &MeshPolicy,
    done: &Open,
    mesh: &mut M,
) -> Result<Option<Open>> {
    let lost = done.task.facets.iter().any(|f| engine.lost.contains_key(f));
    if !lost || done.round >= policy.reassign_limit {
        return Ok(None);
    }
    let round = done.round.saturating_add(1);
    Ok(reassign(engine, policy, &done.task, mesh)?.map(|t| Open::new(t, policy, round)))
}

/// The epoch a reassignment carries. Every later message must carry it; a message from
/// an earlier generation is then `stale_fence` (RFC-0006).
#[cfg(not(feature = "mutant-fence-not-bumped"))]
fn next_epoch(epoch: u64) -> u64 {
    epoch.saturating_add(1)
}

/// Planted defect: reassignment keeps the old epoch, so a superseded worker is not fenced.
#[cfg(feature = "mutant-fence-not-bumped")]
fn next_epoch(epoch: u64) -> u64 {
    epoch
}

/// Reserve a new grant and offer the task again to a fresh worker generation. `None`
/// when no grant can be reserved: the facets then stay lost.
fn reassign<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    policy: &MeshPolicy,
    task: &Task,
    mesh: &mut M,
) -> Result<Option<Task>> {
    let Ok(grant) = engine.ledger.reserve_grant(
        task.grant.attempts,
        task.grant.bytes,
        task.grant.delegations,
    ) else {
        return Ok(None);
    };
    let next = Task {
        grant,
        epoch: next_epoch(task.epoch),
        ..task.clone()
    };
    let detail = json!({ "grant_id": grant.id, "role_id": next.role.role_id,
                         "task_id": next.id, "facets": next.facets,
                         "http_attempts": grant.attempts, "body_bytes": grant.bytes,
                         "delegations": grant.delegations, "fence_epoch": next.epoch });
    let _ = engine
        .journal
        .append("budget_reserved", engine.now, None, &detail)?;
    for facet in &next.facets {
        let _ = engine.lost.remove(facet);
    }
    mesh.spawn(&next.role.role_id)?;
    offer(engine, policy, &next, mesh)?;
    Ok(Some(next))
}

/// One task per role with matching facets, each with an even share of what is available.
/// A facet no role can take, or one whose grant cannot be reserved, is lost up front.
fn assign(engine: &mut Engine<'_, NoFetch>, policy: &MeshPolicy) -> Result<Vec<Task>> {
    let mut plan: Vec<(Role, Vec<String>)> = Vec::new();
    for facet in &engine.run.facets {
        match policy
            .roles
            .iter()
            .find(|r| r.capability_id == facet.capability_id)
        {
            Some(role) => match plan.iter_mut().find(|(r, _)| r.role_id == role.role_id) {
                Some((_, facets)) => facets.push(facet.facet_id.clone()),
                None => plan.push((role.clone(), vec![facet.facet_id.clone()])),
            },
            None => {
                let _ = engine
                    .lost
                    .insert(facet.facet_id.clone(), "no_capable_role");
            }
        }
    }
    // Room for every first assignment and every allowed reassignment.
    let rounds = u64::from(policy.reassign_limit).saturating_add(1);
    let share = u64::try_from(plan.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(rounds);
    let available = engine.ledger.available();
    let attempts = available.http_attempts.checked_div(share).unwrap_or(0);
    let bytes = available.body_bytes.checked_div(share).unwrap_or(0);
    let delegations = available.delegations.checked_div(share).unwrap_or(0);
    let mut tasks = Vec::new();
    for (role, facets) in plan {
        let Ok(grant) = engine.ledger.reserve_grant(attempts, bytes, delegations) else {
            for facet in facets {
                let _ = engine.lost.insert(facet, "budget_exhausted");
            }
            continue;
        };
        let task_id = format!("t-{}", role.role_id);
        let detail = json!({ "grant_id": grant.id, "role_id": role.role_id, "task_id": task_id,
                             "facets": facets, "http_attempts": attempts, "body_bytes": bytes,
                             "delegations": delegations, "fence_epoch": FIRST_EPOCH });
        let _ = engine
            .journal
            .append("budget_reserved", engine.now, None, &detail)?;
        tasks.push(Task {
            role,
            id: task_id,
            facets,
            grant,
            epoch: FIRST_EPOCH,
        });
    }
    Ok(tasks)
}

/// The shared signal, sent only to assigned roles that sense it.
fn signal<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    policy: &MeshPolicy,
    tasks: &[Task],
    mesh: &mut M,
) -> Result<()> {
    for task in tasks.iter().filter(|t| t.role.senses_signal) {
        let role = &task.role.role_id;
        let payload = json!({ "goal": engine.run.goal }).to_string();
        let id = format!("signal-{role}");
        let ids = [
            id.as_str(),
            SIGNAL_TASK,
            policy.coordinator_id.as_str(),
            role.as_str(),
        ];
        let unsigned = unsigned(engine.run, "progress", ids, FIRST_EPOCH, &payload);
        let line = mesh.send(role, unsigned, &payload)?;
        let detail = json!({ "role_id": role, "line": line });
        let _ = engine
            .journal
            .append("signal_sent", engine.now, None, &detail)?;
    }
    Ok(())
}

fn offer<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    policy: &MeshPolicy,
    task: &Task,
    mesh: &mut M,
) -> Result<()> {
    let body = Offer {
        task_id: task.id.clone(),
        role_id: task.role.role_id.clone(),
        facets: task.facets.clone(),
        http_attempts: task.grant.attempts,
        body_bytes: task.grant.bytes,
        delegations: task.grant.delegations,
    };
    let payload =
        serde_json::to_string(&body).map_err(|e| Error::new("offer_invalid", e.to_string()))?;
    let id = format!("offer-{}-{}", task.id, task.epoch);
    let role = task.role.role_id.as_str();
    let ids = [
        id.as_str(),
        task.id.as_str(),
        policy.coordinator_id.as_str(),
        role,
    ];
    let unsigned = unsigned(engine.run, "offer", ids, task.epoch, &payload);
    let line = mesh.send(role, unsigned, &payload)?;
    let detail = json!({ "role_id": role, "line": line });
    let _ = engine
        .journal
        .append("task_offered", engine.now, None, &detail)?;
    Ok(())
}

/// Judge one event for an open assignment.
fn step<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    policy: &MeshPolicy,
    open: &mut Open,
    event: Inbound,
    mesh: &mut M,
    replay: &mut ReplayStore,
) -> Result<Step> {
    let task = open.task.clone();
    let line = match event {
        Inbound::Line(line) => line,
        Inbound::Closed => return closed(engine, &task, "worker_lost", Some("closed")),
        Inbound::TimedOut => return closed(engine, &task, "worker_timeout", Some("timed_out")),
        Inbound::LeaseExpired => return lease_expired(engine, &task),
        Inbound::Interrupted => {
            return closed(
                engine,
                &task,
                "coordinator_interrupted",
                Some("interrupted"),
            );
        }
        Inbound::Ended(reason) => {
            ended(engine, &task, reason)?;
            return Ok(Step::Closed);
        }
    };
    if !open.leased() {
        open.until = reply_deadline(policy);
    }
    let role = task.role.role_id.as_str();
    let expect = expect(engine.run, &policy.coordinator_id, engine.now, task.epoch);
    let verdict = admit(&line, mesh.registry(), &expect, replay)
        .and_then(|(env, payload)| bound_to(&env, &task).map(|()| (env, payload)));
    let (kind, payload) = match verdict {
        Ok((env, payload)) => (env.kind, payload),
        Err(reason) => return unusable(engine, open, &line, reason),
    };
    let detail = json!({ "role_id": role, "line": line });
    match (kind.as_str(), open.accepted) {
        ("accept", false) => {
            open.accepted = true;
            let _ = engine
                .journal
                .append("task_accepted", engine.now, None, &detail)?;
            renew(engine, policy, open, 0, mesh)
        }
        ("progress", true) if policy.lease.is_some() => {
            match renewal_seq(&payload, &task.id).filter(|n| open.last_seq < Some(*n)) {
                Some(seq) => {
                    let _ = engine
                        .journal
                        .append("lease_renewed", engine.now, None, &detail)?;
                    renew(engine, policy, open, seq, mesh)
                }
                None => unusable(engine, open, &line, "renewal_invalid"),
            }
        }
        ("result", true) => {
            let _ = engine
                .journal
                .append("task_closed", engine.now, None, &detail)?;
            settle(engine, &task, &payload, mesh)?;
            Ok(Step::Closed)
        }
        _ => unusable(engine, open, &line, "unexpected_kind"),
    }
}

/// Journal an unusable message; too many lose the assignment.
fn unusable(
    engine: &mut Engine<'_, NoFetch>,
    open: &mut Open,
    line: &str,
    reason: &str,
) -> Result<Step> {
    let detail = json!({ "role_id": open.task.role.role_id, "line": line, "reason": reason });
    let _ = engine
        .journal
        .append("envelope_rejected", engine.now, None, &detail)?;
    open.unusable = open.unusable.saturating_add(1);
    if open.unusable >= MAX_MESSAGES_PER_TASK {
        return closed(engine, &open.task, "message_limit", None);
    }
    Ok(Step::Waiting)
}

fn closed(
    engine: &mut Engine<'_, NoFetch>,
    task: &Task,
    reason: &'static str,
    link: Option<&str>,
) -> Result<Step> {
    lose(engine, task, reason, link)?;
    Ok(Step::Closed)
}

/// The coordinator's own clock passed the lease's expiry with no renewal: the grant stays
/// reserved and the task may be reassigned. The holder stopped dispatching no later than
/// this, because its lease runs from when it sent the renewal, not when it arrived.
fn lease_expired(engine: &mut Engine<'_, NoFetch>, task: &Task) -> Result<Step> {
    closed(engine, task, "lease_expired", Some("lease_expired"))
}

/// The sequence number of a holder's renewal request for `task_id`.
fn renewal_seq(payload: &str, task_id: &str) -> Option<u64> {
    let body: Value = serde_json::from_str(payload).ok()?;
    let fits = body.get("lease").and_then(Value::as_str) == Some("renew")
        && body.get("task_id").and_then(Value::as_str) == Some(task_id);
    fits.then(|| body.get("seq").and_then(Value::as_u64))
        .flatten()
}

/// Extend the lease from now, the moment the request arrived, and acknowledge `seq` with
/// the time granted: the TTL, or less when this coordinator itself holds a lease that ends
/// sooner (a specialist mesh, SMEV-036). The holder extends from when it sent `seq`, which
/// is earlier, so its lease never outlives this one, nor this one's own.
fn renew<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    policy: &MeshPolicy,
    open: &mut Open,
    seq: u64,
    mesh: &mut M,
) -> Result<Step> {
    let Some(lease) = policy.lease else {
        return Ok(Step::Waiting);
    };
    open.renewals = open.renewals.saturating_add(1);
    if open.renewals > MAX_RENEWALS {
        return closed(engine, &open.task, "renewal_limit", None);
    }
    let now = Instant::now();
    let granted = mesh.lease_grant(&open.task.role.role_id, lease.ttl_ms)?;
    open.until = now
        .checked_add(Duration::from_millis(granted))
        .unwrap_or(now);
    open.expiry = Inbound::LeaseExpired;
    open.last_seq = Some(seq);
    let task = &open.task;
    let payload =
        json!({ "lease": "renewed", "seq": seq, "task_id": task.id, "grant_ms": granted })
            .to_string();
    let id = format!("renewed-{}-{}-{seq}", task.id, task.epoch);
    let role = task.role.role_id.as_str();
    let ids = [
        id.as_str(),
        task.id.as_str(),
        policy.coordinator_id.as_str(),
        role,
    ];
    let unsigned = unsigned(engine.run, "progress", ids, task.epoch, &payload);
    let line = mesh.send(role, unsigned, &payload)?;
    let detail = json!({ "role_id": role, "line": line });
    let _ = engine
        .journal
        .append("lease_acknowledged", engine.now, None, &detail)?;
    Ok(Step::Waiting)
}

/// The link ended for a named reason with no verified result. A remote task state is
/// never a result: the assignment is lost like any other (RFC-0006, SMEV-022).
#[cfg(not(feature = "mutant-a2a-status-trusted"))]
fn ended(engine: &mut Engine<'_, NoFetch>, task: &Task, reason: &'static str) -> Result<()> {
    lose(engine, task, reason, Some("ended"))
}

/// Planted defect: a remote COMPLETED closes the assignment as done, refunding its grant
/// and ending any reassignment, with no signed result behind it (SMEV-022).
#[cfg(feature = "mutant-a2a-status-trusted")]
fn ended(engine: &mut Engine<'_, NoFetch>, task: &Task, reason: &'static str) -> Result<()> {
    if reason != "a2a_completed_unverified" {
        return lose(engine, task, reason, Some("ended"));
    }
    engine.ledger.settle_grant(task.grant.id, 0, 0, 0)?;
    let detail = json!({ "role_id": task.role.role_id, "task_id": task.id, "reason": reason,
                         "grant": "settled", "link": "ended" });
    let _ = engine
        .journal
        .append("task_closed", engine.now, None, &detail)?;
    Ok(())
}

/// A verified message must also come from the assigned role, under its pinned key, about
/// this task.
fn bound_to(envelope: &Envelope, task: &Task) -> std::result::Result<(), &'static str> {
    if envelope.issuer_id != task.role.role_id || envelope.key_id != task.role.key_id {
        return Err("wrong_issuer");
    }
    if envelope.task_id != task.id {
        return Err("wrong_task");
    }
    Ok(())
}

/// The assignment ended without a verified result: its grant stays reserved and its
/// facets stay open with the reason.
fn lose(
    engine: &mut Engine<'_, NoFetch>,
    task: &Task,
    reason: &'static str,
    link: Option<&str>,
) -> Result<()> {
    engine.ledger.lose_grant(task.grant.id)?;
    for facet in &task.facets {
        let _ = engine.lost.insert(facet.clone(), reason);
    }
    let mut detail = json!({ "role_id": task.role.role_id, "task_id": task.id,
                             "reason": reason, "grant": "lost" });
    if let (Some(link), Some(map)) = (link, detail.as_object_mut()) {
        let _ = map.insert("link".to_owned(), Value::from(link));
    }
    let _ = engine
        .journal
        .append("task_closed", engine.now, None, &detail)?;
    Ok(())
}

/// Commit the result's spend, then admit each evidence record that re-verifies.
fn settle<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    task: &Task,
    payload: &str,
    mesh: &mut M,
) -> Result<()> {
    let outcome = match serde_json::from_str::<Outcome>(payload) {
        Ok(o) if o.task_id == task.id && o.evidence.len() <= MAX_RESULT_EVIDENCE => o,
        _ => return lose(engine, task, "result_invalid", None),
    };
    let spent = (
        outcome.spent_attempts,
        outcome.spent_bytes,
        outcome.spent_delegations,
    );
    if engine
        .ledger
        .settle_grant(task.grant.id, spent.0, spent.1, spent.2)
        .is_err()
    {
        return lose(engine, task, "grant_overspent", None);
    }
    for record in &outcome.evidence {
        keep_artifact(engine, record, mesh)?;
        let checked = recheck(engine, task, record, mesh);
        let facet = record.get("facet_id").cloned().unwrap_or(Value::Null);
        let detail = match checked {
            Ok(evidence) => {
                let detail = json!({ "task_id": task.id, "facet_id": facet,
                                     "evidence_id": evidence.evidence_id, "verdict": "accepted" });
                engine.evidence.push(evidence);
                detail
            }
            Err(reason) => json!({ "task_id": task.id, "facet_id": facet,
                                   "verdict": "rejected", "reason": reason }),
        };
        let _ = engine
            .journal
            .append("evidence_checked", engine.now, None, &detail)?;
    }
    remote_states(engine, task, &outcome.facets);
    Ok(())
}

/// Store every artifact a record cites whose bytes match its digest, whatever the verdict,
/// so replay re-checks a rejected record against the same bytes.
fn keep_artifact<M: Mesh>(
    engine: &mut Engine<'_, NoFetch>,
    record: &Value,
    mesh: &mut M,
) -> Result<()> {
    let Some(digest) = record.get("artifact_digest").and_then(Value::as_str) else {
        return Ok(());
    };
    if let Some(body) = mesh
        .artifact(digest)
        .filter(|b| envelope::digest(b) == digest)
    {
        let _ = engine.journal.store(&body)?;
    }
    Ok(())
}

/// For assigned facets with no admitted evidence: the worker's own blocked or unresolved
/// verdict, or `evidence_rejected` when it claimed evidence that did not re-verify.
fn remote_states(engine: &mut Engine<'_, NoFetch>, task: &Task, facets: &[RemoteFacet]) {
    for facet_id in &task.facets {
        if engine.evidence.iter().any(|e| &e.facet_id == facet_id) {
            continue;
        }
        let claim = facets.iter().find(|f| &f.facet_id == facet_id);
        let (state, reasons) = match claim {
            Some(f) if matches!(f.state.as_str(), "blocked" | "unresolved") => {
                let reasons: Vec<String> = f
                    .reason_codes
                    .iter()
                    .filter(|r| envelope::is_id(r))
                    .take(MAX_REASONS)
                    .cloned()
                    .collect();
                (f.state.clone(), reasons)
            }
            _ => (
                "unresolved".to_owned(),
                vec!["evidence_rejected".to_owned()],
            ),
        };
        let _ = engine.remote.insert(facet_id.clone(), (state, reasons));
    }
}

fn text<'v>(record: &'v Value, key: &str) -> std::result::Result<&'v str, &'static str> {
    record
        .get(key)
        .and_then(Value::as_str)
        .ok_or("record_invalid")
}

fn offset(record: &Value, key: &str) -> std::result::Result<usize, &'static str> {
    let n = record
        .get(key)
        .and_then(Value::as_u64)
        .ok_or("record_invalid")?;
    usize::try_from(n).map_err(|_| "record_invalid")
}

/// Re-read the artifact and re-check the claimed line before any evidence is admitted.
fn recheck<M: Mesh>(
    engine: &Engine<'_, NoFetch>,
    task: &Task,
    record: &Value,
    mesh: &mut M,
) -> std::result::Result<Evidence, &'static str> {
    let facet_id = text(record, "facet_id")?;
    if !task.facets.iter().any(|f| f == facet_id) {
        return Err("facet_not_assigned");
    }
    let target = engine
        .targets
        .iter()
        .find(|t| t.facet_id == facet_id)
        .ok_or("facet_not_assigned")?;
    let source = text(record, "source_url")?;
    trusted(engine, target, source)?;
    let digest = text(record, "artifact_digest")?;
    let body = mesh.artifact(digest).ok_or("artifact_missing")?;
    if envelope::digest(&body) != digest {
        return Err("artifact_digest_mismatch");
    }
    let (start, end) = (offset(record, "start_byte")?, offset(record, "end_byte")?);
    let excerpt = text(record, "excerpt")?;
    let line = std::str::from_utf8(&body)
        .ok()
        .and_then(|t| t.get(start..end))
        .ok_or("span_invalid")?;
    let before = start.checked_sub(1).map_or(Some(&b'\n'), |i| body.get(i));
    let after = if end == body.len() {
        Some(&b'\n')
    } else {
        body.get(end)
    };
    if line != excerpt || before != Some(&b'\n') || after != Some(&b'\n') {
        return Err("excerpt_mismatch");
    }
    if !line_matches(line, target) {
        return Err("rule_unmet");
    }
    let evidence = Evidence {
        evidence_id: format!("ev-{}", engine.evidence.len().saturating_add(1)),
        facet_id: facet_id.to_owned(),
        source_url: source.to_owned(),
        observed_at: clock::parse(text(record, "observed_at")?).map_err(|_| "record_invalid")?,
        digest: digest.to_owned(),
        start,
        end,
        excerpt: excerpt.to_owned(),
        captured: captured(record)?,
        also_seen: aliases(record),
    };
    Ok(evidence)
}

/// The source must be in scope and, if the profile names sources, one of them.
fn trusted(
    engine: &Engine<'_, NoFetch>,
    target: &Target,
    source: &str,
) -> std::result::Result<(), &'static str> {
    let parsed = url::parse(source).map_err(|_| "out_of_scope")?;
    if !engine.run.allowed_origins.contains(&parsed.origin) {
        return Err("out_of_scope");
    }
    if !target.sources.is_empty() && !target.sources.iter().any(|s| s == source) {
        return Err("source_not_trusted");
    }
    Ok(())
}

/// The archive's capture interval as the worker reported it under its signature.
fn captured(record: &Value) -> std::result::Result<Option<(i64, i64)>, &'static str> {
    match (record.get("captured_at"), record.get("captured_until")) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            let first = clock::parse(text(record, "captured_at")?).map_err(|_| "record_invalid")?;
            let last =
                clock::parse(text(record, "captured_until")?).map_err(|_| "record_invalid")?;
            Ok(Some((first, last)))
        }
        _ => Err("record_invalid"),
    }
}

fn aliases(record: &Value) -> Vec<String> {
    record
        .get("also_seen_at")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(MAX_ALIASES)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Rebuild a sealed mesh run's messages and pinned keys from its journal.
pub fn replay_mesh(journal: &str, artifacts: BTreeMap<String, Vec<u8>>) -> Result<ReplayMesh> {
    let mut mesh: Option<ReplayMesh> = None;
    let mut pending = artifacts;
    for line in journal
        .lines()
        .take(usize::try_from(crate::journal::MAX_EVENTS).unwrap_or(0))
    {
        let record: Value =
            serde_json::from_str(line).or_else(|e| fail("journal_invalid", e.to_string()))?;
        let kind = record
            .pointer("/event/kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let detail = record.get("detail").unwrap_or(&Value::Null);
        if kind == "run_started" {
            let keys = json!({ "keys": detail.get("mesh_keys").cloned().unwrap_or(Value::Null) });
            let registry = Registry::from_json(keys.to_string().as_bytes())?;
            mesh = Some(ReplayMesh::new(registry, std::mem::take(&mut pending)));
            continue;
        }
        let Some(mesh) = mesh.as_mut() else {
            return fail("journal_invalid", "mesh message before run_started");
        };
        let role = detail
            .get("role_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let outbound = matches!(kind, "signal_sent" | "task_offered" | "lease_acknowledged");
        let message = match (
            detail.get("line").and_then(Value::as_str),
            detail.get("link"),
        ) {
            (Some(text), _) => Inbound::Line(text.to_owned()),
            (None, Some(link)) if link == "closed" => Inbound::Closed,
            (None, Some(link)) if link == "timed_out" => Inbound::TimedOut,
            (None, Some(link)) if link == "lease_expired" => Inbound::LeaseExpired,
            (None, Some(link)) if link == "interrupted" => Inbound::Interrupted,
            (None, Some(link)) if link == "ended" => {
                let reason = detail
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match crate::a2a::END_REASONS.iter().find(|r| **r == reason) {
                    Some(known) => Inbound::Ended(known),
                    None => return fail("journal_invalid", "unknown link end reason"),
                }
            }
            _ => continue,
        };
        mesh.queue(role, outbound, message)?;
    }
    mesh.ok_or_else(|| Error::new("journal_invalid", "no run_started"))
}
