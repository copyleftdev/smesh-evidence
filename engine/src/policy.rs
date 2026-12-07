//! Run policy document. Its SHA-256 must equal the run request's `policy_digest`.

use std::collections::{BTreeMap, BTreeSet};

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
    /// `fail_closed` (RFC-0002 step 2) or `ignore` (the operator opted out of robots).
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
    /// One mesh with explicitly assigned roles (RFC-0006). Absent: a single-process run.
    #[serde(default)]
    pub mesh: Option<MeshPolicy>,
    /// Live archive indexes (RFC-0002, Archives). Absent: none.
    #[serde(default)]
    pub archives: Vec<ArchivePolicy>,
    /// Live-fetch address policy (RFC-0002 step 3). Absent: no exemptions.
    #[serde(default)]
    pub network: Option<NetworkPolicy>,
}

/// An archive whose index pages the kernel reads as snapshot lists.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivePolicy {
    /// The archive's origin; it must be in the run's allowlist.
    pub origin: String,
    /// Index format: `wayback_timemap_json`.
    pub index: String,
    /// Most snapshots one index yields (the latest first captures).
    pub max_snapshots: u32,
}

/// Most archives in one policy: an input bound, not tuned ([C]).
pub const MAX_ARCHIVES: usize = 4;

/// Exact CIDR blocks exempted from the special-purpose refusal, in the policy digest.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    pub allow_addresses: Vec<String>,
    /// Step 5 pacing. Required for a live run; operator configuration, never defaulted.
    #[serde(default)]
    pub pacing: Option<Pacing>,
    /// Step 5 per-origin circuit. Required for a live run; operator configuration.
    #[serde(default)]
    pub circuit: Option<Circuit>,
    /// Connection waits. Required for a live run; operator configuration.
    #[serde(default)]
    pub timeouts: Option<Timeouts>,
}

/// How long a live connection may take to open, and to make progress once open.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    pub connect_ms: u64,
    pub io_ms: u64,
}

/// Bound on either timeout: an input bound, not tuned ([C]).
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// Per-origin spacing and the most a `Retry-After` may ask the run to wait.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pacing {
    /// Least wall-clock gap between two requests to one origin.
    pub min_interval_ms: u64,
    /// A `Retry-After` above this is not waited for: the URL is not retried.
    pub retry_after_ceiling_s: u32,
}

/// When an origin's circuit opens and how it recovers (`circuitbreaker-rs` semantics).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Circuit {
    /// Consecutive failures (denial, rate limit, 5xx, adapter fault) that open it.
    pub consecutive_failures: u64,
    /// Wall-clock time open before probes are admitted.
    pub cooldown_ms: u64,
    /// Probes admitted while half-open.
    pub probes: u32,
    /// Consecutive probe successes that close it again.
    pub consecutive_successes: u64,
}

/// Bounds on step 5 settings: input bounds, not tuned ([C]).
pub const MAX_INTERVAL_MS: u64 = 60_000;
pub const MAX_RETRY_AFTER_CEILING_S: u32 = 3_600;
pub const MAX_COOLDOWN_MS: u64 = 3_600_000;
pub const MAX_CIRCUIT_COUNT: u64 = 1_000;

/// One SMESH of roles, each a separate worker with a pinned signing key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPolicy {
    /// The coordinator's identity: issuer of offers, audience of results.
    pub coordinator_id: String,
    pub roles: Vec<Role>,
    /// Wall-clock wait for any one worker message ([C], like the router timeout).
    pub reply_timeout_ms: u64,
    /// Times one lost assignment may be reassigned under a new fencing epoch ([C]).
    pub reassign_limit: u32,
    /// Present: every grant is a wall-clock lease renewed by heartbeats (RFC-0003,
    /// SMEV-035). Absent: grants last until settled or lost, as in M2.
    #[serde(default)]
    pub lease: Option<LeasePolicy>,
}

/// Lease timing, operator settings with no default ([C]).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasePolicy {
    /// How long a renewal keeps a lease alive.
    pub ttl_ms: u64,
    /// How often a holder asks for renewal; less than `ttl_ms`.
    pub renew_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub role_id: String,
    /// Facets whose `capability_id` equals this are assigned to this role.
    pub capability_id: String,
    pub key_id: String,
    /// Where this role's sub-run starts; each must be in scope.
    pub seeds: Vec<String>,
    /// Whether the role receives the shared signal. Assignment never depends on it.
    pub senses_signal: bool,
}

/// Most roles in one mesh: the PRD's starting limit of two active specialists ([C]).
pub const MAX_ROLES: usize = 2;
/// Most reassignments of one task: an input bound, not tuned ([C]).
pub const MAX_REASSIGN: u32 = 4;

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

fn validate_mesh(mesh: &MeshPolicy, run: &RunRequest) -> Result<()> {
    let ids: BTreeSet<&str> = mesh.roles.iter().map(|r| r.role_id.as_str()).collect();
    let caps: BTreeSet<&str> = mesh
        .roles
        .iter()
        .map(|r| r.capability_id.as_str())
        .collect();
    let sane = (1..=MAX_ROLES).contains(&mesh.roles.len())
        && ids.len() == mesh.roles.len()
        && caps.len() == mesh.roles.len()
        && !ids.contains(mesh.coordinator_id.as_str())
        && (1..=MAX_ROUTER_TIMEOUT_MS).contains(&mesh.reply_timeout_ms)
        && mesh.reassign_limit <= MAX_REASSIGN
        && mesh.lease.is_none_or(|l| {
            (1..l.ttl_ms).contains(&l.renew_ms) && l.ttl_ms <= MAX_ROUTER_TIMEOUT_MS
        })
        && run.delegation_depth >= 1;
    if !sane {
        return fail(
            "policy_invalid",
            "mesh roles, timeout or delegation depth out of range",
        );
    }
    for role in &mesh.roles {
        if role.seeds.is_empty() || role.seeds.len() > MAX_SEEDS {
            return fail("policy_invalid", "role seed count out of range");
        }
        for seed in &role.seeds {
            if !run.allowed_origins.contains(&url::parse(seed)?.origin) {
                return fail("seed_out_of_scope", seed);
            }
        }
    }
    Ok(())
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
        let _ = policy.exemptions()?;
        policy.validate_step5()?;
        policy.validate_archives(run)?;
        Ok(policy)
    }

    fn validate_archives(&self, run: &RunRequest) -> Result<()> {
        let ok = self.archives.len() <= MAX_ARCHIVES
            && self.archives.iter().all(|a| {
                a.index == "wayback_timemap_json"
                    && (1..=crate::archive::MAX_SNAPSHOTS).contains(&a.max_snapshots)
                    && run.allowed_origins.contains(&a.origin)
            });
        if !ok {
            return fail(
                "policy_invalid",
                "archives: unknown index, bound or origin out of scope",
            );
        }
        Ok(())
    }

    fn validate_step5(&self) -> Result<()> {
        let network = self.network.as_ref();
        let pacing_ok = network.and_then(|n| n.pacing).is_none_or(|p| {
            p.min_interval_ms <= MAX_INTERVAL_MS
                && p.retry_after_ceiling_s <= MAX_RETRY_AFTER_CEILING_S
        });
        let circuit_ok = network.and_then(|n| n.circuit).is_none_or(|c| {
            (1..=MAX_CIRCUIT_COUNT).contains(&c.consecutive_failures)
                && (1..=MAX_CIRCUIT_COUNT).contains(&c.consecutive_successes)
                && c.cooldown_ms <= MAX_COOLDOWN_MS
                && (1..=u32::try_from(MAX_CIRCUIT_COUNT).unwrap_or(u32::MAX)).contains(&c.probes)
        });
        let timeouts_ok = network.and_then(|n| n.timeouts).is_none_or(|t| {
            (1..=MAX_TIMEOUT_MS).contains(&t.connect_ms) && (1..=MAX_TIMEOUT_MS).contains(&t.io_ms)
        });
        if !(pacing_ok && circuit_ok && timeouts_ok) {
            return fail("policy_invalid", "network pacing or circuit out of bounds");
        }
        Ok(())
    }

    /// Settings a live run must state: pacing, circuit and timeouts.
    pub fn live(&self) -> Result<(Pacing, Circuit, Timeouts)> {
        let network = self.network.as_ref();
        match (
            network.and_then(|n| n.pacing),
            network.and_then(|n| n.circuit),
            network.and_then(|n| n.timeouts),
        ) {
            (Some(pacing), Some(circuit), Some(timeouts)) => Ok((pacing, circuit, timeouts)),
            _ => fail(
                "policy_invalid",
                "a live run needs network.pacing, network.circuit and network.timeouts",
            ),
        }
    }

    /// The operator chose `robots: ignore`: no robots.txt is fetched and no rule is applied
    /// (docs/decisions/robots-attempts.md). The report says so.
    pub fn robots_ignored(&self) -> bool {
        self.robots == "ignore"
    }

    /// The exempted blocks, parsed. At most `address::MAX_EXEMPTIONS`.
    pub fn exemptions(&self) -> Result<Vec<crate::address::Block>> {
        let listed = self
            .network
            .as_ref()
            .map_or(&[][..], |n| n.allow_addresses.as_slice());
        if listed.len() > crate::address::MAX_EXEMPTIONS {
            return fail("policy_invalid", "too many allow_addresses");
        }
        listed
            .iter()
            .map(|b| crate::address::Block::parse(b))
            .collect()
    }

    fn validate(&self, run: &RunRequest) -> Result<()> {
        let bounded = self.contract_version == "0.1"
            && (1..=MAX_ATTEMPTS_PER_URL).contains(&self.attempts_per_url)
            && self.redirect_cap <= MAX_REDIRECT_CAP
            && self.size_cap_bytes > 0
            && matches!(self.robots.as_str(), "fail_closed" | "ignore")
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
        if let Some(mesh) = &self.mesh {
            validate_mesh(mesh, run)?;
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
