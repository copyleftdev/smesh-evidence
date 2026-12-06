//! S5 witness for RFC-0003 (SMEV-005, SMEV-006): explore every schedule of two workers
//! over the real ledger. Prints one JSON summary line; on a violation prints
//! `budget-explore: CODE: TRACE` to stderr and exits 1.

use std::process::ExitCode;

use serde_json::json;
use smesh_evidence::explore::{CASES, explore};

fn main() -> ExitCode {
    let mut cases = Vec::new();
    for case in &CASES {
        match explore(case) {
            Ok(t) => cases.push(json!({
                "case": case.name, "states": t.states, "terminals": t.terminals,
                "released": t.released, "uncertain": t.uncertain, "duplicates": t.duplicates,
            })),
            Err(e) => {
                eprintln!("budget-explore: {}: {}: {}", e.code, case.name, e.detail);
                return ExitCode::FAILURE;
            }
        }
    }
    println!("{}", json!({ "cases": cases }));
    ExitCode::SUCCESS
}
