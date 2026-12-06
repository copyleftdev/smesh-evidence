//! Signed envelopes for mesh dispatch and results (RFC-0006, SMEV-011).
//!
//! Signing bytes are UTF-8 `smesh-evidence.envelope.v0.1`, one NUL byte, then the RFC 8785
//! canonical form of the envelope without `signature`. Every envelope value is either an
//! ASCII string the schema's patterns restrict or a bounded integer; `check_shape` enforces
//! that before anything else. For that subset RFC 8785 is exactly compact JSON with keys in
//! byte order, which is what `serde_json` writes for its (sorted) map type.
//!
//! A verifier admits an envelope only if it parses, names a pinned key of its issuer,
//! carries a valid strict Ed25519 signature, is addressed to this audience, binds this
//! run, policy and scope, is inside its validity window at the logical time, carries the
//! current fencing epoch, matches its payload's digest and repeats no earlier message ID.
//! Each failure has one named reason; the message ID is recorded only on acceptance.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::clock;
use crate::error::{Result, fail};

pub const DOMAIN: &[u8] = b"smesh-evidence.envelope.v0.1";
pub const CONTRACT: &str = "0.1";
pub const KINDS: [&str; 6] = ["offer", "accept", "progress", "result", "cancel", "reject"];
pub const MAX_FENCE_EPOCH: u64 = 1_000_000;
/// Most pinned keys a registry may hold.
pub const MAX_REGISTRY_KEYS: usize = 1024;
/// Most message IDs a replay store holds before it refuses new ones.
pub const MAX_REPLAY_ENTRIES: usize = 1 << 20;
const MAX_ID_BYTES: usize = 96;
const SIGNATURE_CHARS: usize = 86;

/// The signed envelope ([schemas/v1/signed-envelope.json]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub contract_version: String,
    pub run_id: String,
    pub message_id: String,
    pub kind: String,
    pub task_id: String,
    pub issuer_id: String,
    pub audience_id: String,
    pub key_id: String,
    pub fence_epoch: u64,
    pub scope_digest: String,
    pub policy_digest: String,
    pub issued_at: String,
    pub expires_at: String,
    pub payload_digest: String,
    pub signature: String,
}

/// Why an envelope was refused. No evidence is accepted from a refused envelope.
pub type Reject = &'static str;

/// `sha256:` and the lowercase hex digest of `bytes`.
pub fn digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut out = String::from("sha256:");
    for byte in hash {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The bytes a signature covers.
pub fn signing_bytes(envelope: &Envelope) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(envelope)
        .map_err(|e| crate::error::Error::new("envelope_invalid", e.to_string()))?;
    if let Value::Object(map) = &mut value {
        let _ = map.remove("signature");
    }
    let canonical = serde_json::to_vec(&value)
        .map_err(|e| crate::error::Error::new("envelope_invalid", e.to_string()))?;
    let mut out = Vec::with_capacity(
        DOMAIN
            .len()
            .saturating_add(canonical.len())
            .saturating_add(1),
    );
    out.extend_from_slice(DOMAIN);
    out.push(0);
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Sign `envelope` in place with `key`.
pub fn sign(envelope: &mut Envelope, key: &SigningKey) -> Result<()> {
    envelope.signature = String::new();
    let bytes = signing_bytes(envelope)?;
    envelope.signature = URL_SAFE_NO_PAD.encode(key.sign(&bytes).to_bytes());
    Ok(())
}

pub fn is_id(text: &str) -> bool {
    let mut chars = text.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    first_ok
        && text.len() <= MAX_ID_BYTES
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    })
}

fn is_time(text: &str) -> bool {
    text.ends_with('Z') && text.is_ascii() && clock::parse(text).is_ok()
}

/// Schema shape, which also guarantees the canonical-form subset described above.
pub fn check_shape(e: &Envelope) -> bool {
    let ids = [
        &e.run_id,
        &e.message_id,
        &e.task_id,
        &e.issuer_id,
        &e.audience_id,
        &e.key_id,
    ];
    e.contract_version == CONTRACT
        && ids.iter().all(|id| is_id(id))
        && KINDS.contains(&e.kind.as_str())
        && (1..=MAX_FENCE_EPOCH).contains(&e.fence_epoch)
        && [&e.scope_digest, &e.policy_digest, &e.payload_digest]
            .iter()
            .all(|d| is_digest(d))
        && is_time(&e.issued_at)
        && is_time(&e.expires_at)
        && e.signature.len() == SIGNATURE_CHARS
        && e.signature
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Operator-pinned keys: key ID to (issuer ID, public key).
#[derive(Debug, Default)]
pub struct Registry {
    keys: BTreeMap<String, (String, VerifyingKey)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    keys: Vec<RegistryEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryEntry {
    key_id: String,
    issuer_id: String,
    public_key: String,
}

impl Registry {
    /// Parse `{"keys": [{"key_id", "issuer_id", "public_key"}]}`, public keys as unpadded
    /// base64url. Duplicate key IDs and malformed keys are refused.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let file: RegistryFile = serde_json::from_slice(bytes)
            .map_err(|e| crate::error::Error::new("registry_invalid", e.to_string()))?;
        if file.keys.len() > MAX_REGISTRY_KEYS {
            return fail("registry_invalid", "too many keys");
        }
        let mut registry = Self::default();
        for entry in file.keys {
            if !is_id(&entry.key_id) || !is_id(&entry.issuer_id) {
                return fail("registry_invalid", "bad key or issuer ID");
            }
            let key = decode_public(&entry.public_key)?;
            if registry
                .keys
                .insert(entry.key_id, (entry.issuer_id, key))
                .is_some()
            {
                return fail("registry_invalid", "duplicate key ID");
            }
        }
        Ok(registry)
    }

    /// Pinned keys as (key ID, issuer ID, unpadded base64url public key), for the journal.
    pub fn entries(&self) -> Vec<(String, String, String)> {
        self.keys
            .iter()
            .map(|(k, (i, v))| (k.clone(), i.clone(), URL_SAFE_NO_PAD.encode(v.to_bytes())))
            .collect()
    }

    /// The issuer a key is pinned to.
    pub fn issuer(&self, key_id: &str) -> Option<&str> {
        self.keys.get(key_id).map(|(i, _)| i.as_str())
    }

    pub fn pin(&mut self, key_id: &str, issuer_id: &str, key: VerifyingKey) {
        let _ = self
            .keys
            .insert(key_id.to_owned(), (issuer_id.to_owned(), key));
    }
}

fn decode_public(text: &str) -> Result<VerifyingKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| crate::error::Error::new("registry_invalid", "public key encoding"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| crate::error::Error::new("registry_invalid", "public key length"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| crate::error::Error::new("registry_invalid", "public key point"))
}

/// Message IDs already admitted, per issuer.
#[derive(Debug, Default)]
pub struct ReplayStore {
    seen: BTreeSet<(String, String)>,
}

impl ReplayStore {
    pub fn contains(&self, issuer: &str, message: &str) -> bool {
        self.seen.contains(&(issuer.to_owned(), message.to_owned()))
    }

    /// Record an admitted message; refuses when full rather than forgetting old IDs.
    pub fn record(&mut self, issuer: &str, message: &str) -> Result<()> {
        if self.seen.len() >= MAX_REPLAY_ENTRIES {
            return fail("replay_store_full", "replay store at capacity");
        }
        let _ = self.seen.insert((issuer.to_owned(), message.to_owned()));
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// What the receiving side requires of every envelope it admits.
#[derive(Debug, Clone)]
pub struct Expect {
    pub audience_id: String,
    pub run_id: String,
    pub policy_digest: String,
    pub scope_digest: String,
    /// Logical time, seconds since the Unix epoch.
    pub now: i64,
    /// The current fencing epoch for the sender's task.
    pub fence_epoch: u64,
}

fn signature_holds(envelope: &Envelope, key: &VerifyingKey) -> bool {
    let Ok(raw) = URL_SAFE_NO_PAD.decode(&envelope.signature) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(raw) else {
        return false;
    };
    let Ok(message) = signing_bytes(envelope) else {
        return false;
    };
    key.verify_strict(&message, &Signature::from_bytes(&bytes))
        .is_ok()
}

#[cfg(not(feature = "mutant-missing-audience-check"))]
fn audience_ok(envelope: &Envelope, expect: &Expect) -> bool {
    envelope.audience_id == expect.audience_id
}

/// Planted defect: the audience is never compared (RFC-0006 SMEV-011).
#[cfg(feature = "mutant-missing-audience-check")]
fn audience_ok(_envelope: &Envelope, _expect: &Expect) -> bool {
    true
}

fn binding(envelope: &Envelope, expect: &Expect) -> std::result::Result<(), Reject> {
    if !audience_ok(envelope, expect) {
        return Err("wrong_audience");
    }
    if envelope.run_id != expect.run_id {
        return Err("wrong_run");
    }
    if envelope.policy_digest != expect.policy_digest {
        return Err("policy_mismatch");
    }
    if envelope.scope_digest != expect.scope_digest {
        return Err("scope_mismatch");
    }
    let (Ok(issued), Ok(expires)) = (
        clock::parse(&envelope.issued_at),
        clock::parse(&envelope.expires_at),
    ) else {
        return Err("malformed");
    };
    if expires <= issued {
        return Err("malformed");
    }
    if expect.now < issued {
        return Err("not_yet_valid");
    }
    if expect.now >= expires {
        return Err("expired");
    }
    if envelope.fence_epoch < expect.fence_epoch {
        return Err("stale_fence");
    }
    if envelope.fence_epoch > expect.fence_epoch {
        return Err("fence_ahead");
    }
    Ok(())
}

/// Admit `raw` with its `payload`, or say why not. Records the message ID on acceptance.
pub fn verify(
    raw: &[u8],
    payload: &[u8],
    registry: &Registry,
    expect: &Expect,
    replay: &mut ReplayStore,
) -> std::result::Result<Envelope, Reject> {
    let envelope: Envelope = serde_json::from_slice(raw).map_err(|_| "malformed")?;
    if !check_shape(&envelope) {
        return Err("malformed");
    }
    let Some((issuer, key)) = registry.keys.get(&envelope.key_id) else {
        return Err("unknown_key");
    };
    if *issuer != envelope.issuer_id {
        return Err("issuer_mismatch");
    }
    if !signature_holds(&envelope, key) {
        return Err("bad_signature");
    }
    binding(&envelope, expect)?;
    if digest(payload) != envelope.payload_digest {
        return Err("payload_digest_mismatch");
    }
    if replay.contains(&envelope.issuer_id, &envelope.message_id) {
        return Err("replayed_message");
    }
    replay
        .record(&envelope.issuer_id, &envelope.message_id)
        .map_err(|_| "replay_store_full")?;
    Ok(envelope)
}

// The mutant build omits these: they assert exactly what the mutant breaks.
#[cfg(all(test, not(feature = "mutant-missing-audience-check")))]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn base(payload: &[u8]) -> Envelope {
        Envelope {
            contract_version: CONTRACT.to_owned(),
            run_id: "run-1".to_owned(),
            message_id: "m-1".to_owned(),
            kind: "result".to_owned(),
            task_id: "t-earlier".to_owned(),
            issuer_id: "archive-1".to_owned(),
            audience_id: "coordinator".to_owned(),
            key_id: "archive-1.k1".to_owned(),
            fence_epoch: 3,
            scope_digest: digest(b"scope"),
            policy_digest: digest(b"policy"),
            issued_at: "2030-01-01T00:00:00Z".to_owned(),
            expires_at: "2030-01-01T00:05:00Z".to_owned(),
            payload_digest: digest(payload),
            signature: String::new(),
        }
    }

    fn expect() -> Expect {
        Expect {
            audience_id: "coordinator".to_owned(),
            run_id: "run-1".to_owned(),
            policy_digest: digest(b"policy"),
            scope_digest: digest(b"scope"),
            now: clock::parse("2030-01-01T00:01:00Z").unwrap_or_default(),
            fence_epoch: 3,
        }
    }

    fn signed(edit: impl Fn(&mut Envelope), payload: &[u8]) -> Vec<u8> {
        // Fields left as in `base` unless `edit` changes them.
        let mut envelope = base(payload);
        edit(&mut envelope);
        assert!(sign(&mut envelope, &key(7)).is_ok());
        serde_json::to_vec(&envelope).unwrap_or_default()
    }

    type Edit = fn(&mut Envelope);

    /// Each copy gets its own message ID unless it is meant to replay the first.
    const TAMPERED: [(Edit, bool, Reject); 7] = [
        (|e| e.audience_id = "live-1".into(), true, "wrong_audience"),
        (|e| e.key_id = "nobody.k1".into(), true, "unknown_key"),
        (|e| e.fence_epoch = 2, true, "stale_fence"),
        (
            |e| e.issued_at = "2030-01-01T00:02:00Z".into(),
            true,
            "not_yet_valid",
        ),
        (|e| e.issuer_id = "live-1".into(), true, "issuer_mismatch"),
        (|e| e.run_id = "run-2".into(), true, "wrong_run"),
        (|_| {}, false, "replayed_message"),
    ];

    #[test]
    fn every_tampering_has_its_reason() {
        let mut registry = Registry::default();
        registry.pin("archive-1.k1", "archive-1", key(7).verifying_key());
        let payload = b"{\"facet\":\"earlier\"}";
        let mut replay = ReplayStore::default();
        let check = |raw: &[u8], body: &[u8], replay: &mut ReplayStore| {
            verify(raw, body, &registry, &expect(), replay).map(|_| ())
        };
        assert_eq!(
            check(&signed(|_| {}, payload), payload, &mut replay),
            Ok(())
        );
        let changed = signed(|e| e.message_id = "m-2".into(), payload);
        assert_eq!(
            check(&changed, b"x", &mut replay),
            Err("payload_digest_mismatch")
        );
        for (n, (edit, fresh, want)) in TAMPERED.iter().enumerate() {
            let raw = signed(
                |e| {
                    edit(e);
                    if *fresh {
                        e.message_id = format!("m-t{n}");
                    }
                },
                payload,
            );
            assert_eq!(check(&raw, payload, &mut replay), Err(*want));
        }
        let mut forged: Envelope =
            serde_json::from_slice(&signed(|e| e.message_id = "m-9".into(), payload))
                .unwrap_or_else(|_| base(payload));
        forged.task_id = "t-current".to_owned();
        let raw = serde_json::to_vec(&forged).unwrap_or_default();
        assert_eq!(check(&raw, payload, &mut replay), Err("bad_signature"));
        assert_eq!(replay.len(), 1);
    }

    #[test]
    fn signing_bytes_are_domain_nul_then_sorted_compact_json() {
        let envelope = base(b"p");
        let bytes = signing_bytes(&envelope).unwrap_or_default();
        let (domain, rest) = bytes.split_at(DOMAIN.len());
        assert_eq!(domain, DOMAIN);
        assert_eq!(rest.first(), Some(&0));
        let text =
            String::from_utf8(rest.get(1..).unwrap_or_default().to_vec()).unwrap_or_default();
        assert!(text.starts_with("{\"audience_id\":\"coordinator\",\"contract_version\":\"0.1\""));
        assert!(!text.contains("signature"));
    }
}
