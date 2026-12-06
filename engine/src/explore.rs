//! Exhaustive interleaving explorer for the budget ledger (RFC-0003, gate S5).
//!
//! Two workers share one real [`Ledger`]. Each runs the engine's protocol as separate
//! ledger steps: admit, issue the ticket, mark it dispatched, send, settle, acknowledge.
//! The explorer visits every schedule of those steps, with at most one crash of either
//! worker at any crash point (recovery abandons its ticket) and at most one duplicate
//! receipt. After every step it checks, in order:
//!
//! - `double_dispatch`: more sends than the case allows;
//! - `uncertain_refunded`: a ticket marked dispatched was released;
//! - `budget_not_conserved`: cap = available + committed + reserved fails in a dimension;
//! - `duplicate_settled`: a duplicate receipt changed the ledger.
//!
//! At every terminal state no ticket may still be open (`ticket_leaked`), and every case
//! must reach each SMEV-006 crash class at least once (`case_unreached`), so the witness
//! cannot pass vacuously.

use crate::error::{Error, Result, add, fail};
use crate::ledger::{Ledger, Pending, Status, Ticket};
use crate::request::Budget;

/// Upper bound on states per case; exceeding it is a fault, never a silent truncation.
pub const MAX_STATES: u64 = 2_000_000;

/// One explored configuration: a root cap and two workers' byte requests.
#[derive(Debug, Clone, Copy)]
pub struct Case {
    pub name: &'static str,
    pub attempts: u64,
    pub bytes: u64,
    pub requests: [u64; 2],
    /// Most sends any schedule may make: the last-ticket bound.
    pub max_sends: u64,
}

/// SMEV-005: the last attempt (equal requests), and unequal vectors where one request
/// fits on bytes but not attempts and the other on attempts but not bytes.
pub const CASES: [Case; 3] = [
    Case {
        name: "last-ticket",
        attempts: 1,
        bytes: 10,
        requests: [10, 10],
        max_sends: 1,
    },
    Case {
        name: "attempt-bound",
        attempts: 1,
        bytes: 6,
        requests: [4, 2],
        max_sends: 1,
    },
    Case {
        name: "byte-bound",
        attempts: 2,
        bytes: 8,
        requests: [6, 6],
        max_sends: 1,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pc {
    Begin,
    Finish,
    Mark,
    Send,
    Settle,
    Ack,
    Done,
}

#[derive(Debug, Clone, Copy)]
struct Worker {
    pc: Pc,
    bytes: u64,
    pending: Option<Pending>,
    ticket: Option<Ticket>,
    marked: bool,
    crashed: bool,
}

#[derive(Debug, Clone)]
struct World {
    ledger: Ledger,
    workers: [Worker; 2],
    crash_left: bool,
    dup_left: bool,
    sends: u64,
    trace: Vec<String>,
}

/// What one case's exploration saw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub states: u64,
    pub terminals: u64,
    /// Terminal states where a crash before dispatch returned capacity.
    pub released: u64,
    /// Terminal states where a crash after dispatch kept the attempt reserved.
    pub uncertain: u64,
    /// Duplicate receipts absorbed without change.
    pub duplicates: u64,
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Step(usize),
    Crash(usize),
    Duplicate(usize),
}

fn cap(case: &Case) -> Budget {
    Budget {
        http_attempts: case.attempts,
        body_bytes: case.bytes,
        model_attempts: 0,
        delegations: 0,
    }
}

fn violation(world: &World, code: &'static str) -> Error {
    Error::new(code, world.trace.join(" > "))
}

impl World {
    fn new(case: &Case) -> Self {
        let worker = |bytes| Worker {
            pc: Pc::Begin,
            bytes,
            pending: None,
            ticket: None,
            marked: false,
            crashed: false,
        };
        Self {
            ledger: Ledger::new(cap(case)),
            workers: [worker(case.requests[0]), worker(case.requests[1])],
            crash_left: true,
            dup_left: true,
            sends: 0,
            trace: Vec::new(),
        }
    }

    fn worker(&self, i: usize) -> Result<Worker> {
        self.workers
            .get(i)
            .copied()
            .ok_or_else(|| Error::new("explorer_state", "worker"))
    }

    fn worker_mut(&mut self, i: usize) -> Result<&mut Worker> {
        self.workers
            .get_mut(i)
            .ok_or_else(|| Error::new("explorer_state", "worker"))
    }

    fn live(w: Worker) -> bool {
        !w.crashed && w.pc != Pc::Done
    }

    /// Enabled actions in a fixed order: steps, then crashes, then duplicates.
    fn actions(&self) -> Vec<Action> {
        let mut out = Vec::new();
        let workers = self.workers.iter().enumerate();
        out.extend(
            workers
                .clone()
                .filter(|(_, w)| Self::live(**w))
                .map(|(i, _)| Action::Step(i)),
        );
        if self.crash_left {
            // The reservation call is atomic for the worker: no crash between its halves.
            let crashable = |w: &Worker| Self::live(*w) && w.pc != Pc::Finish;
            out.extend(
                workers
                    .clone()
                    .filter(|(_, w)| crashable(w))
                    .map(|(i, _)| Action::Crash(i)),
            );
        }
        if self.dup_left {
            let settled = |w: &Worker| matches!(w.pc, Pc::Ack | Pc::Done) && w.ticket.is_some();
            out.extend(
                workers
                    .filter(|(_, w)| settled(w))
                    .map(|(i, _)| Action::Duplicate(i)),
            );
        }
        out
    }

    fn apply(&mut self, action: Action) -> Result<()> {
        self.trace.push(format!("{action:?}"));
        match action {
            Action::Step(i) => self.step(i),
            Action::Crash(i) => {
                self.crash_left = false;
                let w = self.worker_mut(i)?;
                w.crashed = true;
                match w.ticket {
                    Some(t) => self.ledger.abandon(t.op),
                    None => Ok(()),
                }
            }
            Action::Duplicate(i) => self.duplicate(i),
        }
    }

    fn step(&mut self, i: usize) -> Result<()> {
        let w = self.worker(i)?;
        let mut next = w;
        next.pc = match w.pc {
            Pc::Begin => match self.ledger.reserve_begin(w.bytes) {
                Ok(pending) => {
                    next.pending = Some(pending);
                    Pc::Finish
                }
                Err(e) if e.code == "budget_exhausted" => Pc::Done,
                Err(e) => return Err(e),
            },
            Pc::Finish => {
                let pending = w
                    .pending
                    .ok_or_else(|| Error::new("explorer_state", "pending"))?;
                next.ticket = Some(self.ledger.reserve_finish(pending)?);
                Pc::Mark
            }
            Pc::Mark => {
                self.ledger.mark_dispatched(op(w)?)?;
                next.marked = true;
                Pc::Send
            }
            Pc::Send => {
                self.sends = add(self.sends, 1)?;
                Pc::Settle
            }
            Pc::Settle => {
                self.ledger.settle(op(w)?, w.bytes / 2)?;
                Pc::Ack
            }
            Pc::Ack | Pc::Done => Pc::Done,
        };
        *self.worker_mut(i)? = next;
        Ok(())
    }

    fn duplicate(&mut self, i: usize) -> Result<()> {
        self.dup_left = false;
        let w = self.worker(i)?;
        let before = (
            self.ledger.available(),
            self.ledger.committed(),
            self.ledger.reserved(),
        );
        self.ledger.settle(op(w)?, w.bytes / 2)?;
        let after = (
            self.ledger.available(),
            self.ledger.committed(),
            self.ledger.reserved(),
        );
        if before != after {
            return Err(violation(self, "duplicate_settled"));
        }
        Ok(())
    }

    fn check(&self, case: &Case) -> Result<()> {
        if self.sends > case.max_sends {
            return Err(violation(self, "double_dispatch"));
        }
        for w in &self.workers {
            let released =
                w.ticket.and_then(|t| self.ledger.status(t.op)) == Some(Status::Released);
            if w.marked && released {
                return Err(violation(self, "uncertain_refunded"));
            }
        }
        self.ledger
            .check()
            .map_err(|_| violation(self, "budget_not_conserved"))
    }

    fn terminal(&self, tally: &mut Tally) -> Result<()> {
        tally.terminals = add(tally.terminals, 1)?;
        for w in &self.workers {
            let Some(t) = w.ticket else { continue };
            match self.ledger.status(t.op) {
                Some(Status::Released) => tally.released = add(tally.released, 1)?,
                Some(Status::Uncertain) => tally.uncertain = add(tally.uncertain, 1)?,
                Some(Status::Settled(_)) => {}
                _ => return Err(violation(self, "ticket_leaked")),
            }
        }
        if !self.dup_left {
            tally.duplicates = add(tally.duplicates, 1)?;
        }
        Ok(())
    }
}

fn op(w: Worker) -> Result<u64> {
    w.ticket
        .map(|t| t.op)
        .ok_or_else(|| Error::new("explorer_state", "ticket"))
}

/// Visit every schedule of one case. Iterative depth-first search with an explicit stack.
pub fn explore(case: &Case) -> Result<Tally> {
    let mut tally = Tally::default();
    let mut stack = vec![World::new(case)];
    while let Some(world) = stack.pop() {
        tally.states = add(tally.states, 1)?;
        if tally.states > MAX_STATES {
            return fail("explorer_unbounded", case.name);
        }
        let actions = world.actions();
        if actions.iter().all(|a| matches!(a, Action::Duplicate(_))) {
            world.terminal(&mut tally)?;
        }
        for action in actions.into_iter().rev() {
            let mut next = world.clone();
            next.apply(action)?;
            next.check(case)?;
            stack.push(next);
        }
    }
    if tally.released == 0 || tally.uncertain == 0 || tally.duplicates == 0 {
        return fail("case_unreached", format!("{}: {tally:?}", case.name));
    }
    Ok(tally)
}

#[cfg(all(
    test,
    not(any(feature = "mutant-double-spend", feature = "mutant-timeout-refund"))
))]
mod tests {
    use super::*;

    #[test]
    fn every_case_is_safe() {
        for case in &CASES {
            let tally = explore(case).unwrap();
            assert!(tally.terminals > 0 && tally.released > 0 && tally.uncertain > 0);
        }
    }
}
