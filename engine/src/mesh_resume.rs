//! Resume a crashed mesh coordinator (RFC-0003, SMEV-037).
//!
//! The coordinator re-executes from the start, as a single-process run does (SMEV-032).
//! Every message the crashed run sent or received is answered from its journal until
//! those run out; only then does the coordinator reach live workers. The workers the
//! crashed run started are not reachable any more: a worker that was still holding an
//! assignment is `Interrupted`. Its grant stays reserved and the task may be reassigned
//! under the next fencing epoch, to a worker this run starts.
//!
//! Such an orphaned worker may still be fetching. If grants are leased, its lease can no
//! longer be renewed, and it ended no later than one TTL after the crash. The resumed
//! coordinator therefore declares an orphaned assignment interrupted only one TTL after
//! it started, so the orphan has stopped dispatching before any replacement starts.
//! Without leases nothing bounds an orphan, and only its reserved grant protects the
//! budget.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::envelope::{Envelope, Registry};
use crate::error::Result;
use crate::mesh::{Inbound, Mesh, ReplayMesh, Wait};

/// A coordinator's mesh after a crash: the journal first, then `live`.
#[derive(Debug)]
pub struct ResumeMesh<M> {
    prefix: ReplayMesh,
    live: M,
    /// Roles whose current worker this process started.
    started: BTreeSet<String>,
    /// When an orphaned assignment is declared interrupted.
    interrupt_at: Instant,
}

impl<M: Mesh> ResumeMesh<M> {
    /// `ttl`: the lease TTL when grants are leased, else zero.
    pub fn new(prefix: ReplayMesh, live: M, ttl: Duration) -> Self {
        Self {
            prefix,
            live,
            started: BTreeSet::new(),
            interrupt_at: interrupt_at(Instant::now(), ttl),
        }
    }
}

#[cfg(not(feature = "mutant-resume-reassigns-at-once"))]
fn interrupt_at(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl).unwrap_or(now)
}

/// Planted defect: an orphaned assignment is reassigned at once, while the orphan may
/// still hold its lease (SMEV-037).
#[cfg(feature = "mutant-resume-reassigns-at-once")]
fn interrupt_at(now: Instant, _ttl: Duration) -> Instant {
    now
}

impl<M: Mesh> Mesh for ResumeMesh<M> {
    fn registry(&self) -> &Registry {
        self.live.registry()
    }

    /// Nothing starts yet: the new generation is either one the crashed run started
    /// (its offer is in the journal) or one this run starts when it sends the offer.
    fn spawn(&mut self, role_id: &str) -> Result<()> {
        let _ = self.started.remove(role_id);
        Ok(())
    }

    fn send(&mut self, role_id: &str, envelope: Envelope, payload: &str) -> Result<String> {
        if self.prefix.pending_to(role_id) {
            return self.prefix.send(role_id, envelope, payload);
        }
        if envelope.kind == "offer" && !self.started.contains(role_id) {
            self.live.spawn(role_id)?;
            let _ = self.started.insert(role_id.to_owned());
        }
        self.live.send(role_id, envelope, payload)
    }

    /// Journaled events first. Then a role whose worker this run did not start can only
    /// be interrupted, once `interrupt_at` has passed.
    fn recv_any(&mut self, waits: &[Wait<'_>]) -> Result<(String, Inbound)> {
        if self.prefix.pending_inbound() {
            return self.prefix.recv_any(waits);
        }
        let waits: Vec<Wait<'_>> = waits
            .iter()
            .map(|w| {
                if self.started.contains(w.role_id) {
                    w.clone()
                } else {
                    Wait {
                        role_id: w.role_id,
                        until: self.interrupt_at,
                        expiry: Inbound::Interrupted,
                    }
                }
            })
            .collect();
        self.live.recv_any(&waits)
    }

    fn lease_grant(&mut self, role_id: &str, ttl_ms: u64) -> Result<u64> {
        if self.prefix.pending_to(role_id) {
            return self.prefix.lease_grant(role_id, ttl_ms);
        }
        self.live.lease_grant(role_id, ttl_ms)
    }

    fn artifact(&mut self, digest: &str) -> Option<Vec<u8>> {
        self.prefix
            .artifact(digest)
            .or_else(|| self.live.artifact(digest))
    }
}
