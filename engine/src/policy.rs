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
}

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
