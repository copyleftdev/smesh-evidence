//! SMESH Evidence M0 engine: a deterministic, budgeted, journaled evidence run.
//!
//! The model ranks; the kernel authorizes. This slice has no model at all: a breadth-first
//! frontier, a policy-bound fetch kernel, a four-dimension ledger, an exact-byte verifier,
//! an append-only journal and offline replay.

pub mod a2a;
pub mod adapter;
pub mod address;
pub mod archive;
pub mod circuit;
pub mod clock;
pub mod coordinator;
pub mod engine;
pub mod envelope;
pub mod envelope_cli;
pub mod error;
pub mod explore;
pub mod journal;
pub mod lease;
pub mod ledger;
pub mod live;
pub mod mesh;
pub mod mesh_resume;
pub mod policy;
pub mod quic;
pub mod report;
pub mod request;
pub mod resume;
pub mod router;
pub mod specialist;
pub mod state;
pub mod url;
pub mod worker;
