//! Root budget ledger (RFC-0003). Per dimension: cap = available + committed + reserved.

use crate::error::{Result, add, fail, sub};
use crate::request::Budget;

/// Capacity held for one dispatched operation until it settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    pub attempts: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct Ledger {
    cap: Budget,
    available: Budget,
    committed: Budget,
    reserved: Budget,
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
        }
    }

    pub fn available(&self) -> Budget {
        self.available
    }

    /// Reserve one attempt and up to `bytes`. Every dimension must fit, or nothing changes.
    pub fn reserve(&mut self, bytes: u64) -> Result<Ticket> {
        if self.available.http_attempts < 1 {
            return fail("budget_exhausted", "http_attempts");
        }
        if self.available.body_bytes < bytes {
            return fail("budget_exhausted", "body_bytes");
        }
        self.available.http_attempts = sub(self.available.http_attempts, 1)?;
        self.available.body_bytes = sub(self.available.body_bytes, bytes)?;
        self.reserved.http_attempts = add(self.reserved.http_attempts, 1)?;
        self.reserved.body_bytes = add(self.reserved.body_bytes, bytes)?;
        self.check()?;
        Ok(Ticket { attempts: 1, bytes })
    }

    /// Commit the attempt and the bytes actually read; release only proven-unused bytes.
    pub fn settle(&mut self, ticket: Ticket, read: u64) -> Result<()> {
        if read > ticket.bytes {
            return fail("ledger_overread", format!("{read} > {}", ticket.bytes));
        }
        self.reserved.http_attempts = sub(self.reserved.http_attempts, ticket.attempts)?;
        self.reserved.body_bytes = sub(self.reserved.body_bytes, ticket.bytes)?;
        self.committed.http_attempts = add(self.committed.http_attempts, ticket.attempts)?;
        self.committed.body_bytes = add(self.committed.body_bytes, read)?;
        self.available.body_bytes = add(self.available.body_bytes, sub(ticket.bytes, read)?)?;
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
    fn last_ticket_goes_once() {
        let mut ledger = Ledger::new(cap(1, 10));
        let ticket = ledger.reserve(10).unwrap();
        assert_eq!(ledger.reserve(0).unwrap_err().code, "budget_exhausted");
        ledger.settle(ticket, 4).unwrap();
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
            ledger.settle(ticket, 3).unwrap_err().code,
            "ledger_overread"
        );
    }
}
