//! Run request (schemas/v1/run-request.json) plus the semantic checks a schema cannot make.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::clock;
use crate::error::{Result, fail};
use crate::url;

pub const MAX_FACETS: usize = 32;
pub const MAX_ORIGINS: usize = 32;

/// Deepest delegation a run may ask for: the root's mesh, then one specialist mesh inside
/// it (RFC-0006, SMEV-036). A candidate limit ([C]), not tuned.
pub const MAX_DELEGATION_DEPTH: u32 = 2;

#[derive(Debug, Clone, Copy, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub http_attempts: u64,
    pub body_bytes: u64,
    pub model_attempts: u64,
    pub delegations: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facet {
    pub facet_id: String,
    pub question: String,
    pub required: bool,
    pub capability_id: String,
    pub authority_profile_id: String,
    pub observation_from: Option<String>,
    pub observation_to: Option<String>,
}

/// Schema bound on paid model attempts (schemas/v1/run-request.json).
/// Schema bound on delegated tasks per run.
pub const MAX_DELEGATIONS: u64 = 1_000;
pub const MAX_MODEL_ATTEMPTS: u64 = 10_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub contract_version: String,
    pub run_id: String,
    pub goal: String,
    pub mode: String,
    pub policy_digest: String,
    pub created_at: String,
    pub deadline: String,
    pub seed: u64,
    pub crawl_depth: u32,
    pub delegation_depth: u32,
    pub allowed_origins: Vec<String>,
    pub budget: Budget,
    pub facets: Vec<Facet>,
}

impl RunRequest {
    /// Parse and validate. Anything ambiguous is rejected, never widened.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let run: Self = serde_json::from_slice(bytes)
            .or_else(|e| fail("run_request_invalid", e.to_string()))?;
        run.validate()?;
        Ok(run)
    }

    fn validate(&self) -> Result<()> {
        if self.contract_version != "0.1" || self.mode != "local" {
            return fail(
                "run_request_invalid",
                "M0 accepts contract 0.1 in local mode only",
            );
        }
        if clock::parse(&self.deadline)? <= clock::parse(&self.created_at)? {
            return fail("deadline_not_after_creation", &self.deadline);
        }
        if self.facets.is_empty() || self.facets.len() > MAX_FACETS {
            return fail("run_request_invalid", "facet count out of range");
        }
        let ids: BTreeSet<&str> = self.facets.iter().map(|f| f.facet_id.as_str()).collect();
        if ids.len() != self.facets.len() {
            return fail("duplicate_facet", "facet ids must be unique");
        }
        if self.allowed_origins.is_empty() || self.allowed_origins.len() > MAX_ORIGINS {
            return fail("run_request_invalid", "origin count out of range");
        }
        for origin in &self.allowed_origins {
            let parsed = url::parse(origin)?;
            if parsed.path != "/" || origin.ends_with('/') || parsed.origin != *origin {
                return fail("origin_not_normalized", origin);
            }
        }
        if self.delegation_depth > MAX_DELEGATION_DEPTH {
            return fail(
                "run_request_invalid",
                "delegation depth beyond the specialist mesh's two hops",
            );
        }
        if self.budget.delegations > MAX_DELEGATIONS {
            return fail("run_request_invalid", "delegations above the schema bound");
        }
        if self.budget.model_attempts > MAX_MODEL_ATTEMPTS {
            return fail(
                "run_request_invalid",
                "model_attempts above the schema bound",
            );
        }
        Ok(())
    }
}
