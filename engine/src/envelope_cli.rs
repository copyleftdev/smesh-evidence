//! `smesh-evidence envelope sign|verify`: the SMEV-011 witness surface (RFC-0006).
//!
//!   envelope sign --seed-hex HEX ENVELOPE.json
//!   envelope verify --registry KEYS.json --audience ID --run-id ID --policy-digest D
//!       --scope-digest D --now RFC3339 --fence N --replay-store FILE ENVELOPE.json PAYLOAD
//!
//! `sign` exists for fixtures and tests: it takes a raw 32-byte seed. `verify` prints one
//! JSON verdict, and appends the admitted message ID to the replay store file.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use ed25519_dalek::SigningKey;
use serde_json::json;

use crate::clock;
use crate::envelope::{self, Envelope, Expect, Registry, ReplayStore};
use crate::error::{Error, Result, fail};
use crate::state::read_bounded;

const USAGE: &str = "usage: smesh-evidence envelope sign --seed-hex HEX ENVELOPE.json | \
                     envelope verify --registry KEYS --audience ID --run-id ID \
                     --policy-digest D --scope-digest D --now T --fence N --replay-store FILE \
                     ENVELOPE.json PAYLOAD";

/// Split `--name value` pairs from trailing positional arguments.
fn parse(args: &[String]) -> (Vec<(&str, &str)>, Vec<&str>) {
    let (mut flags, mut rest) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match (a.strip_prefix("--"), a.as_str()) {
            (Some(_), name) => {
                if let Some(v) = it.next() {
                    flags.push((name, v.as_str()));
                }
            }
            (None, value) => rest.push(value),
        }
    }
    (flags, rest)
}

fn get<'a>(flags: &[(&str, &'a str)], name: &str) -> Result<&'a str> {
    flags
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
        .ok_or_else(|| Error::new("usage", USAGE))
}

fn seed(hex: &str) -> Result<SigningKey> {
    let mut bytes = [0u8; 32];
    if hex.len() != 64 {
        return fail("usage", "seed must be 64 hex characters");
    }
    for (slot, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let text = std::str::from_utf8(pair).or_else(|_| fail("usage", "seed hex"))?;
        *slot = u8::from_str_radix(text, 16).or_else(|_| fail("usage", "seed hex"))?;
    }
    Ok(SigningKey::from_bytes(&bytes))
}

fn sign(args: &[String]) -> Result<String> {
    let (flags, rest) = parse(args);
    let key = seed(get(&flags, "--seed-hex")?)?;
    let path = rest.first().ok_or_else(|| Error::new("usage", USAGE))?;
    let mut env: Envelope = serde_json::from_slice(&read_bounded(Path::new(path))?)
        .map_err(|e| Error::new("envelope_invalid", e.to_string()))?;
    envelope::sign(&mut env, &key)?;
    serde_json::to_string(&env).map_err(|e| Error::new("envelope_invalid", e.to_string()))
}

fn load_replay(path: &Path) -> Result<ReplayStore> {
    let mut store = ReplayStore::default();
    if !path.exists() {
        return Ok(store);
    }
    let text = String::from_utf8(read_bounded(path)?)
        .map_err(|_| Error::new("replay_store_invalid", "not UTF-8"))?;
    for line in text.lines() {
        let (issuer, message) = line
            .split_once(' ')
            .ok_or_else(|| Error::new("replay_store_invalid", "line"))?;
        store.record(issuer, message)?;
    }
    Ok(store)
}

fn append_replay(path: &Path, issuer: &str, message: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .or_else(|e| fail("state_write_failed", e.to_string()))?;
    writeln!(file, "{issuer} {message}").or_else(|e| fail("state_write_failed", e.to_string()))
}

fn verify(args: &[String]) -> Result<String> {
    let (flags, rest) = parse(args);
    let registry = Registry::from_json(&read_bounded(Path::new(get(&flags, "--registry")?))?)?;
    let expect = Expect {
        audience_id: get(&flags, "--audience")?.to_owned(),
        run_id: get(&flags, "--run-id")?.to_owned(),
        policy_digest: get(&flags, "--policy-digest")?.to_owned(),
        scope_digest: get(&flags, "--scope-digest")?.to_owned(),
        now: clock::parse(get(&flags, "--now")?)?,
        fence_epoch: get(&flags, "--fence")?
            .parse()
            .or_else(|_| fail("usage", "fence must be an integer"))?,
    };
    let store_path = Path::new(get(&flags, "--replay-store")?);
    let mut replay = load_replay(store_path)?;
    let (Some(env_path), Some(payload_path)) = (rest.first(), rest.get(1)) else {
        return fail("usage", USAGE);
    };
    let raw = read_bounded(Path::new(env_path))?;
    let payload = read_bounded(Path::new(payload_path))?;
    let verdict = match envelope::verify(&raw, &payload, &registry, &expect, &mut replay) {
        Ok(env) => {
            append_replay(store_path, &env.issuer_id, &env.message_id)?;
            json!({ "verdict": "accepted", "message_id": env.message_id })
        }
        Err(reason) => json!({ "verdict": "rejected", "reason": reason }),
    };
    Ok(verdict.to_string())
}

/// Dispatch `envelope sign|verify`.
pub fn command(args: &[String]) -> Result<String> {
    match args.first().map(String::as_str) {
        Some("sign") => sign(args.get(1..).unwrap_or_default()),
        Some("verify") => verify(args.get(1..).unwrap_or_default()),
        _ => fail("usage", USAGE),
    }
}
