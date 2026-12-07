//! Root budget ledger (RFC-0003). Per dimension: cap = available + committed + reserved.

use std::collections::BTreeMap;

use crate::error::{Result, add, fail, sub};
use crate::request::Budget;

/// Capacity held for one operation until it settles or is abandoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    pub op: u64,
    pub attempts: u64,
    pub bytes: u64,
}

/// A reservation between its admission and its ticket. In the default build admission
/// already took the capacity; the two halves exist so the S5 explorer can interleave them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    bytes: u64,
    taken: bool,
}

/// Where one ticket stands (RFC-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Reserved; the request has not been handed to the network.
    Open,
    /// Reserved; the request may have reached the network.
    Dispatched,
    /// Committed with the bytes actually read.
    Settled(u64),
    /// Abandoned before dispatch: capacity returned.
    Released,
    /// Abandoned after dispatch with no receipt: kept reserved, never refunded.
    Uncertain,
}

/// Bound on tickets per run (one per HTTP attempt); keeps the status table bounded.
pub const MAX_TICKETS: u64 = 1_000_000;
/// Bound on delegated grants per run: the run-request schema's delegation maximum.
pub const MAX_GRANTS: u64 = 1_000;

/// Capacity delegated to one mesh assignment: HTTP attempts, body bytes and delegations,
/// at least one, the assignment itself (RFC-0006). A specialist mesh spends the rest on
/// its own sub-grants (SMEV-036). The holder's own ledger is capped at the grant; the root
/// commits what the holder reports spending, never more than the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub id: u64,
    pub attempts: u64,
    pub bytes: u64,
    pub delegations: u64,
}

/// Where one grant stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantStatus {
    /// Reserved at the root; the assignment is outstanding.
    Reserved,
    /// The worker's verified result committed its spend; the rest returned.
    Settled,
    /// The assignment ended without a verified result: kept reserved, never refunded.
    Lost,
}

#[derive(Debug, Clone)]
pub struct Ledger {
    cap: Budget,
    available: Budget,
    committed: Budget,
    reserved: Budget,
    tickets: BTreeMap<u64, (Ticket, Status)>,
    grants: BTreeMap<u64, (Grant, GrantStatus)>,
}

const ZERO: Budget = Budget {
    http_attempts: 0,
    body_bytes: 0,
    model_attempts: 0,
    delegations: 0,
};

impl Ledger {
    pub fn new(cap: Budget) -> Self {
        Self {
            cap,
            available: cap,
            committed: ZERO,
            reserved: ZERO,
            tickets: BTreeMap::new(),
            grants: BTreeMap::new(),
        }
    }

    /// Reserve a grant of `attempts`, `bytes` and `delegations` (at least one: the
    /// assignment itself), all or nothing.
    pub fn reserve_grant(&mut self, attempts: u64, bytes: u64, delegations: u64) -> Result<Grant> {
        let a = self.available;
        if delegations < 1 {
            return fail("grant_invalid", "a grant carries at least one delegation");
        }
        if a.http_attempts < attempts || a.body_bytes < bytes || a.delegations < delegations {
            return fail("budget_exhausted", "grant exceeds available capacity");
        }
        let count = u64::try_from(self.grants.len()).unwrap_or(u64::MAX);
        if count >= MAX_GRANTS {
            return fail("budget_exhausted", "grant table full");
        }
        let grant = Grant {
            id: add(count, 1)?,
            attempts,
            bytes,
            delegations,
        };
        self.available.http_attempts = sub(a.http_attempts, attempts)?;
        self.available.body_bytes = sub(a.body_bytes, bytes)?;
        self.available.delegations = sub(a.delegations, delegations)?;
        self.reserved.http_attempts = add(self.reserved.http_attempts, attempts)?;
        self.reserved.body_bytes = add(self.reserved.body_bytes, bytes)?;
        self.reserved.delegations = add(self.reserved.delegations, delegations)?;
        let _ = self.grants.insert(grant.id, (grant, GrantStatus::Reserved));
        self.check()?;
        Ok(grant)
    }

    /// Commit a verified result's spend (at most the grant) and return the unused rest.
    /// `sub_grants` is the delegations the holder spent on its own grants; the assignment
    /// itself is one more.
    pub fn settle_grant(
        &mut self,
        id: u64,
        used_attempts: u64,
        read_bytes: u64,
        sub_grants: u64,
    ) -> Result<()> {
        let grant = self.outstanding_grant(id)?;
        let delegations = add(sub_grants, 1)?;
        if used_attempts > grant.attempts
            || read_bytes > grant.bytes
            || delegations > grant.delegations
        {
            return fail("grant_overspent", format!("grant {id}"));
        }
        self.reserved.http_attempts = sub(self.reserved.http_attempts, grant.attempts)?;
        self.reserved.body_bytes = sub(self.reserved.body_bytes, grant.bytes)?;
        self.reserved.delegations = sub(self.reserved.delegations, grant.delegations)?;
        self.committed.http_attempts = add(self.committed.http_attempts, used_attempts)?;
        self.committed.body_bytes = add(self.committed.body_bytes, read_bytes)?;
        self.committed.delegations = add(self.committed.delegations, delegations)?;
        let spare_attempts = sub(grant.attempts, used_attempts)?;
        let spare_bytes = sub(grant.bytes, read_bytes)?;
        let spare_delegations = sub(grant.delegations, delegations)?;
        self.available.http_attempts = add(self.available.http_attempts, spare_attempts)?;
        self.available.body_bytes = add(self.available.body_bytes, spare_bytes)?;
        self.available.delegations = add(self.available.delegations, spare_delegations)?;
        let _ = self.grants.insert(id, (grant, GrantStatus::Settled));
        self.check()
    }

    /// The assignment ended without a verified result. Its capacity stays reserved: the
    /// worker may have spent any part of it (RFC-0003 SMEV-006, applied to delegation).
    pub fn lose_grant(&mut self, id: u64) -> Result<()> {
        let grant = self.outstanding_grant(id)?;
        let _ = self.grants.insert(id, (grant, GrantStatus::Lost));
        self.check()
    }

    pub fn grant_status(&self, id: u64) -> Option<GrantStatus> {
        self.grants.get(&id).map(|(_, s)| *s)
    }

    fn outstanding_grant(&self, id: u64) -> Result<Grant> {
        match self.grants.get(&id) {
            Some((grant, GrantStatus::Reserved)) => Ok(*grant),
            Some(_) => fail("grant_closed", id.to_string()),
            None => fail("grant_unknown", id.to_string()),
        }
    }

    pub fn available(&self) -> Budget {
        self.available
    }

    pub fn status(&self, op: u64) -> Option<Status> {
        self.tickets.get(&op).map(|(_, s)| *s)
    }

    /// Reserve one attempt and up to `bytes`. Every dimension must fit, or nothing changes.
    pub fn reserve(&mut self, bytes: u64) -> Result<Ticket> {
        let pending = self.reserve_begin(bytes)?;
        self.reserve_finish(pending)
    }

    fn fits(&self, bytes: u64) -> Result<()> {
        if self.available.http_attempts < 1 {
            return fail("budget_exhausted", "http_attempts");
        }
        if self.available.body_bytes < bytes {
            return fail("budget_exhausted", "body_bytes");
        }
        Ok(())
    }

    #[cfg_attr(feature = "mutant-double-spend", allow(dead_code))]
    fn take(&mut self, bytes: u64) -> Result<()> {
        self.available.http_attempts = sub(self.available.http_attempts, 1)?;
        self.available.body_bytes = sub(self.available.body_bytes, bytes)?;
        self.reserved.http_attempts = add(self.reserved.http_attempts, 1)?;
        self.reserved.body_bytes = add(self.reserved.body_bytes, bytes)?;
        Ok(())
    }

    /// Admission: check every dimension and take the capacity in one step.
    #[cfg(not(feature = "mutant-double-spend"))]
    pub fn reserve_begin(&mut self, bytes: u64) -> Result<Pending> {
        self.fits(bytes)?;
        self.take(bytes)?;
        self.check()?;
        Ok(Pending { bytes, taken: true })
    }

    /// Planted defect: admission only checks; the capacity is taken later, unchecked
    /// (RFC-0003 SMEV-005).
    #[cfg(feature = "mutant-double-spend")]
    pub fn reserve_begin(&mut self, bytes: u64) -> Result<Pending> {
        self.fits(bytes)?;
        Ok(Pending {
            bytes,
            taken: false,
        })
    }

    /// Issue the ticket for an admitted reservation.
    pub fn reserve_finish(&mut self, pending: Pending) -> Result<Ticket> {
        if !pending.taken {
            self.available.http_attempts = self.available.http_attempts.saturating_sub(1);
            self.available.body_bytes = self.available.body_bytes.saturating_sub(pending.bytes);
            self.reserved.http_attempts = add(self.reserved.http_attempts, 1)?;
            self.reserved.body_bytes = add(self.reserved.body_bytes, pending.bytes)?;
        }
        let op = add(u64::try_from(self.tickets.len()).unwrap_or(u64::MAX), 1)?;
        if op > MAX_TICKETS {
            return fail("ledger_full", "MAX_TICKETS");
        }
        let ticket = Ticket {
            op,
            attempts: 1,
            bytes: pending.bytes,
        };
        let _ = self.tickets.insert(op, (ticket, Status::Open));
        Ok(ticket)
    }

    /// Record, before the request is sent, that it may reach the network.
    pub fn mark_dispatched(&mut self, op: u64) -> Result<()> {
        match self.tickets.get_mut(&op) {
            Some((_, status @ Status::Open)) => {
                *status = Status::Dispatched;
                Ok(())
            }
            _ => fail("ticket_not_open", op.to_string()),
        }
    }

    /// Commit the attempt and the bytes actually read; release only proven-unused bytes.
    /// A duplicate receipt for a settled ticket with the same `read` changes nothing.
    pub fn settle(&mut self, op: u64, read: u64) -> Result<()> {
        let Some((ticket, status)) = self.tickets.get(&op).copied() else {
            return fail("ticket_unknown", op.to_string());
        };
        match status {
            Status::Settled(prior) if prior == read => return Ok(()),
            Status::Settled(_) => return fail("settlement_conflict", op.to_string()),
            Status::Released => return fail("ticket_released", op.to_string()),
            Status::Open | Status::Dispatched | Status::Uncertain => {}
        }
        if read > ticket.bytes {
            return fail("ledger_overread", format!("{read} > {}", ticket.bytes));
        }
        self.reserved.http_attempts = sub(self.reserved.http_attempts, ticket.attempts)?;
        self.reserved.body_bytes = sub(self.reserved.body_bytes, ticket.bytes)?;
        self.committed.http_attempts = add(self.committed.http_attempts, ticket.attempts)?;
        self.committed.body_bytes = add(self.committed.body_bytes, read)?;
        self.available.body_bytes = add(self.available.body_bytes, sub(ticket.bytes, read)?)?;
        let _ = self.tickets.insert(op, (ticket, Status::Settled(read)));
        self.check()
    }

    /// The holder is gone. Capacity returns only with proof the request never left: a
    /// ticket never marked dispatched. Otherwise it stays reserved (RFC-0003 SMEV-006).
    pub fn abandon(&mut self, op: u64) -> Result<()> {
        let Some((ticket, status)) = self.tickets.get(&op).copied() else {
            return fail("ticket_unknown", op.to_string());
        };
        let next = match status {
            Status::Open => {
                self.release(ticket)?;
                Status::Released
            }
            Status::Dispatched => self.abandon_dispatched(ticket)?,
            other => other,
        };
        let _ = self.tickets.insert(op, (ticket, next));
        self.check()
    }

    fn release(&mut self, ticket: Ticket) -> Result<()> {
        self.reserved.http_attempts = sub(self.reserved.http_attempts, ticket.attempts)?;
        self.reserved.body_bytes = sub(self.reserved.body_bytes, ticket.bytes)?;
        self.available.http_attempts = add(self.available.http_attempts, ticket.attempts)?;
        self.available.body_bytes = add(self.available.body_bytes, ticket.bytes)?;
        Ok(())
    }

    #[cfg(not(feature = "mutant-timeout-refund"))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    fn abandon_dispatched(&mut self, _ticket: Ticket) -> Result<Status> {
        Ok(Status::Uncertain)
    }

    /// Planted defect: silence after dispatch is taken as non-delivery (RFC-0003 SMEV-006).
    #[cfg(feature = "mutant-timeout-refund")]
    fn abandon_dispatched(&mut self, ticket: Ticket) -> Result<Status> {
        self.release(ticket)?;
        Ok(Status::Released)
    }

    /// Reserve one paid model attempt before a provider is consulted.
    pub fn reserve_model(&mut self) -> Result<()> {
        if self.available.model_attempts < 1 {
            return fail("budget_exhausted", "model_attempts");
        }
        self.available.model_attempts = sub(self.available.model_attempts, 1)?;
        self.reserved.model_attempts = add(self.reserved.model_attempts, 1)?;
        self.check()
    }

    /// The provider answered (even with an error): the attempt is spent.
    pub fn commit_model(&mut self) -> Result<()> {
        self.reserved.model_attempts = sub(self.reserved.model_attempts, 1)?;
        self.committed.model_attempts = add(self.committed.model_attempts, 1)?;
        self.check()
    }

    /// Conservation in every dimension, checked after every mutation.
    pub fn check(&self) -> Result<()> {
        let dims = [
            (
                self.cap.http_attempts,
                self.committed.http_attempts,
                self.reserved.http_attempts,
                self.available.http_attempts,
            ),
            (
                self.cap.body_bytes,
                self.committed.body_bytes,
                self.reserved.body_bytes,
                self.available.body_bytes,
            ),
            (
                self.cap.model_attempts,
                self.committed.model_attempts,
                self.reserved.model_attempts,
                self.available.model_attempts,
            ),
            (
                self.cap.delegations,
                self.committed.delegations,
                self.reserved.delegations,
                self.available.delegations,
            ),
        ];
        for (cap, committed, reserved, available) in dims {
            if add(add(committed, reserved)?, available)? != cap {
                return fail(
                    "budget_not_conserved",
                    format!("{committed}+{reserved}+{available}"),
                );
            }
        }
        Ok(())
    }

    pub fn cap(&self) -> Budget {
        self.cap
    }

    pub fn committed(&self) -> Budget {
        self.committed
    }

    pub fn reserved(&self) -> Budget {
        self.reserved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(attempts: u64, bytes: u64) -> Budget {
        Budget {
            http_attempts: attempts,
            body_bytes: bytes,
            model_attempts: 0,
            delegations: 0,
        }
    }

    #[test]
    fn grants_conserve_and_lost_grants_stay_reserved() {
        let mut ledger = Ledger::new(Budget {
            delegations: 2,
            ..cap(4, 100)
        });
        let none = Grant {
            id: 0,
            attempts: 0,
            bytes: 0,
            delegations: 0,
        };
        let live = ledger.reserve_grant(2, 50, 1).unwrap_or(none);
        let archive = ledger.reserve_grant(2, 50, 1).unwrap_or(none);
        assert!(ledger.reserve_grant(0, 0, 1).is_err(), "no delegation left");
        assert!(
            ledger.settle_grant(live.id, 3, 10, 0).is_err(),
            "overspend refused"
        );
        assert!(
            ledger.settle_grant(live.id, 2, 10, 1).is_err(),
            "sub-grants beyond the grant refused"
        );
        assert!(ledger.settle_grant(live.id, 2, 10, 0).is_ok());
        assert!(
            ledger.settle_grant(live.id, 2, 10, 0).is_err(),
            "closed grant"
        );
        assert!(ledger.lose_grant(archive.id).is_ok());
        assert_eq!(
            ledger.committed(),
            Budget {
                delegations: 1,
                ..cap(2, 10)
            }
        );
        assert_eq!(
            ledger.reserved(),
            Budget {
                delegations: 1,
                ..cap(2, 50)
            }
        );
        assert_eq!(
            ledger.available(),
            Budget {
                delegations: 0,
                ..cap(0, 40)
            }
        );
        assert!(ledger.check().is_ok());
    }

    #[test]
    fn last_ticket_goes_once() {
        let mut ledger = Ledger::new(cap(1, 10));
        let ticket = ledger.reserve(10).unwrap();
        assert_eq!(ledger.reserve(0).unwrap_err().code, "budget_exhausted");
        ledger.settle(ticket.op, 4).unwrap();
        assert_eq!(ledger.committed().body_bytes, 4);
        assert_eq!(ledger.available().body_bytes, 6);
        assert_eq!(ledger.reserve(0).unwrap_err().code, "budget_exhausted");
    }

    #[test]
    fn unequal_vectors_fail_atomically() {
        let mut ledger = Ledger::new(cap(5, 3));
        assert_eq!(ledger.reserve(4).unwrap_err().code, "budget_exhausted");
        assert_eq!(ledger.reserved(), ZERO);
        ledger.check().unwrap();
    }

    #[test]
    fn overread_is_refused() {
        let mut ledger = Ledger::new(cap(1, 10));
        let ticket = ledger.reserve(2).unwrap();
        assert_eq!(
            ledger.settle(ticket.op, 3).unwrap_err().code,
            "ledger_overread"
        );
    }

    #[test]
    fn duplicate_receipt_changes_nothing() {
        let mut ledger = Ledger::new(cap(1, 10));
        let ticket = ledger.reserve(10).unwrap();
        ledger.mark_dispatched(ticket.op).unwrap();
        ledger.settle(ticket.op, 4).unwrap();
        let before = (ledger.committed(), ledger.available());
        ledger.settle(ticket.op, 4).unwrap();
        assert_eq!((ledger.committed(), ledger.available()), before);
        assert_eq!(
            ledger.settle(ticket.op, 5).unwrap_err().code,
            "settlement_conflict"
        );
    }

    #[test]
    fn abandon_refunds_only_undispatched() {
        let mut ledger = Ledger::new(cap(2, 10));
        let quiet = ledger.reserve(5).unwrap();
        let sent = ledger.reserve(5).unwrap();
        ledger.mark_dispatched(sent.op).unwrap();
        ledger.abandon(quiet.op).unwrap();
        assert_eq!(ledger.status(quiet.op), Some(Status::Released));
        assert_eq!(ledger.available().http_attempts, 1);
        ledger.abandon(sent.op).unwrap();
        #[cfg(not(feature = "mutant-timeout-refund"))]
        {
            assert_eq!(ledger.status(sent.op), Some(Status::Uncertain));
            assert_eq!(ledger.reserved().http_attempts, 1);
        }
    }
}
