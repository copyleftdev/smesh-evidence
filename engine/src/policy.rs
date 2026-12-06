//! Run policy document. Its SHA-256 must equal the run request's `policy_digest`.

use std::collections::BTreeMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{Result, fail};
use crate::request::RunRequest;
use crate::url;

pub const MAX_ATTEMPTS_PER_URL: u32 = 16;
pub const MAX_REDIRECT_CAP: u32 = 16;
pub const MAX_SEEDS: usize = 256;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// `exact_line`: a whole line must equal `template` with `{facet_id}` substituted.
    /// `line_prefix`: the first whole line that starts with `template` answers the facet.
    pub rule: String,
    pub template: String,
    /// Source URLs this profile accepts evidence from. Empty means any in-scope source.
    #[serde(default)]
    pub sources: Vec<String>,
}

/// What settles one facet: the rule, its text and the sources it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub facet_id: String,
    pub prefix: bool,
    pub text: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub contract_version: String,
    pub policy_id: String,
    pub attempts_per_url: u32,
    pub redirect_cap: u32,
    pub size_cap_bytes: u64,
    pub robots: String,
    pub extractor: String,
    pub seeds: Vec<String>,
    pub profiles: BTreeMap<String, Profile>,
    /// Provider consultation settings, frozen in the policy digest. Absent: baseline only.
    #[serde(default)]
    pub router: Option<RouterPolicy>,
    /// Frontier order: `best_first` (default; one pool ranked by score, then depth, with
    /// depth repair), `scent` (baseline within a breadth-first level) or `discovery`
    /// (breadth-first, the M0 order). The latter two are ablation arms.
    #[serde(default = "default_order")]
    pub frontier_order: String,
}

fn default_order() -> String {
    // Default since the frontier holdout (docs/results/frontier-holdout.md).
    "best_first".to_owned()
}

/// RFC-0005 knobs. Every value is a candidate setting ([C] in docs/decisions/numbers.md).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterPolicy {
    /// Most candidates shown to a provider.
    pub shortlist: u32,
    /// Consult only when the top two baseline scores differ by at most this much.
    pub margin: u64,
    /// Answers below this confidence fall back. Raw confidence is not assumed calibrated.
    pub confidence_floor: f64,
    /// Wall-clock wait for one answer.
    pub timeout_ms: u64,
}

/// Bounds on router knobs.
pub const MAX_SHORTLIST: u32 = 64;
pub const MAX_ROUTER_TIMEOUT_MS: u64 = 60_000;

pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::adapter::to_hex(&Sha256::digest(bytes))
}

impl Policy {
    /// Load policy bytes and bind them to the run: digest, profiles, seeds and bounds.
    pub fn load(bytes: &[u8], run: &RunRequest) -> Result<Self> {
        let digest = format!("sha256:{}", sha256_hex(bytes));
        if digest != run.policy_digest {
            return fail("policy_digest_mismatch", digest);
        }
        let policy: Self =
            serde_json::from_slice(bytes).or_else(|e| fail("policy_invalid", e.to_string()))?;
        policy.validate(run)?;
        Ok(policy)
    }

    fn validate(&self, run: &RunRequest) -> Result<()> {
        let bounded = self.contract_version == "0.1"
            && (1..=MAX_ATTEMPTS_PER_URL).contains(&self.attempts_per_url)
            && self.redirect_cap <= MAX_REDIRECT_CAP
            && self.size_cap_bytes > 0
            && self.robots == "fail_closed"
            && self.extractor == "markdown-links-v1";
        if !bounded {
            return fail("policy_invalid", "unsupported or unbounded policy");
        }
        if !matches!(
            self.frontier_order.as_str(),
            "scent" | "discovery" | "best_first"
        ) {
            return fail(
                "policy_invalid",
                "frontier_order must be scent, discovery or best_first",
            );
        }
        if let Some(r) = self.router {
            let sane = (2..=MAX_SHORTLIST).contains(&r.shortlist)
                && (0.0..=1.0).contains(&r.confidence_floor)
                && (1..=MAX_ROUTER_TIMEOUT_MS).contains(&r.timeout_ms);
            if !sane {
                return fail("policy_invalid", "router settings out of range");
            }
        }
        if self.seeds.is_empty() || self.seeds.len() > MAX_SEEDS {
            return fail("policy_invalid", "seed count out of range");
        }
        for seed in &self.seeds {
            let parsed = url::parse(seed)?;
            if !run.allowed_origins.contains(&parsed.origin) {
                return fail("seed_out_of_scope", seed);
            }
        }
        for facet in &run.facets {
            let Some(profile) = self.profiles.get(&facet.authority_profile_id) else {
                return fail("profile_unknown", &facet.authority_profile_id);
            };
            let known = matches!(profile.rule.as_str(), "exact_line" | "line_prefix");
            if !known || profile.template.is_empty() || profile.template.contains('\n') {
                return fail(
                    "policy_invalid",
                    "M0 supports exact_line and line_prefix rules",
                );
            }
            for source in &profile.sources {
                if !run.allowed_origins.contains(&url::parse(source)?.origin) {
                    return fail("source_out_of_scope", source);
                }
            }
        }
        Ok(())
    }

    /// The rule that settles `facet_id` under its profile.
    pub fn target(&self, profile_id: &str, facet_id: &str) -> Option<Target> {
        let profile = self.profiles.get(profile_id)?;
        Some(Target {
            facet_id: facet_id.to_owned(),
            prefix: profile.rule == "line_prefix",
            text: profile.template.replace("{facet_id}", facet_id),
            sources: profile.sources.clone(),
        })
    }
}
