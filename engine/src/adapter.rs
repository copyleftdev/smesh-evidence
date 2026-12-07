//! Fetch adapters. The kernel is the only caller; adapters never decide policy.
//!
//! `ExecFetcher` speaks one JSON line per fetch to a child process over stdin/stdout:
//! request `{"url":..,"attempt":n}`, response
//! `{"status":n,"body_hex":..,"location":..,"retry_after":n,"declared":n}`.
//! `ReplayFetcher` serves recorded responses and refuses anything it has not seen.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result, fail};

/// Longest response line accepted from an exec adapter (hex doubles body size).
pub const MAX_LINE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub status: u16,
    #[serde(with = "hex_bytes", rename = "body_hex")]
    pub body: Vec<u8>,
    pub location: String,
    pub retry_after: u32,
    /// Declared body length; -1 when the transport declared none.
    pub declared: i64,
    /// Archive capture time the source asserts (HTTP `Memento-Datetime`, RFC 7089), as
    /// RFC 3339 UTC. Empty when the source asserts none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub captured_at: String,
}

pub trait Fetcher {
    /// Fetch `url`. A live adapter connects only to `pin`, the address the kernel judged
    /// for this hop (RFC-0002 step 3); scripted adapters receive `None` and ignore it.
    fn fetch(&mut self, url: &str, attempt: u32, pin: Option<IpAddr>) -> Result<Response>;

    /// Resolve a host for the kernel to judge. `None`: this adapter reaches no network
    /// (scripted fixtures), so there is nothing to judge or pin.
    fn resolve(&mut self, _host: &str, _port: u16) -> Result<Option<Vec<IpAddr>>> {
        Ok(None)
    }

    /// A replay's recorded circuit decision for this attempt: `Some(true)` if it was
    /// denied. `None`: decide now, with a breaker (RFC-0002 step 5).
    fn recorded_denial(&self, _url: &str, _attempt: u32) -> Option<bool> {
        None
    }

    /// Whether this adapter's lease has run out (RFC-0003, SMEV-035): the kernel then
    /// dispatches nothing more. Only a mesh worker holds a lease.
    fn lease_expired(&self) -> bool {
        false
    }

    /// Wait out a `Retry-After` before the next attempt. Only a live adapter really
    /// waits; scripted and replayed runs advance the logical clock alone.
    fn wait(&mut self, _seconds: u32) {}
}

/// The coordinator of a mesh run fetches nothing itself: every fetch is delegated.
#[derive(Debug, Default)]
pub struct NoFetch;

impl Fetcher for NoFetch {
    fn fetch(&mut self, url: &str, _attempt: u32, _pin: Option<IpAddr>) -> Result<Response> {
        crate::error::fail("coordinator_fetch", url.to_owned())
    }
}

#[derive(Debug)]
pub struct ExecFetcher {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl ExecFetcher {
    pub fn spawn(program: &str, args: &[String]) -> Result<Self> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .or_else(|e| fail("adapter_spawn_failed", e.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::new("adapter_io", "stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::new("adapter_io", "stdout"))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }
}

impl Fetcher for ExecFetcher {
    fn fetch(&mut self, url: &str, attempt: u32, _pin: Option<IpAddr>) -> Result<Response> {
        let request = serde_json::json!({ "url": url, "attempt": attempt });
        writeln!(self.stdin, "{request}").or_else(|e| fail("adapter_io", e.to_string()))?;
        self.stdin
            .flush()
            .or_else(|e| fail("adapter_io", e.to_string()))?;
        let mut line = String::new();
        let read = (&mut self.stdout)
            .take(MAX_LINE_BYTES)
            .read_line(&mut line)
            .or_else(|e| fail("adapter_io", e.to_string()))?;
        if read == 0 || !line.ends_with('\n') {
            return fail("adapter_io", "closed or oversize response line");
        }
        serde_json::from_str(&line).or_else(|e| fail("adapter_protocol", e.to_string()))
    }
}

impl Drop for ExecFetcher {
    fn drop(&mut self) {
        // Closing stdin ends the adapter; reap it so no zombie outlives the run.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Serves exactly the recorded responses keyed by (url, attempt).
#[derive(Debug, Default)]
pub struct ReplayFetcher {
    pub recorded: BTreeMap<(String, u32), Response>,
    /// Requests whose delivery was unknown, with the adapter error they ended in.
    pub uncertain: BTreeMap<(String, u32), &'static str>,
    /// A live run's resolutions, per `host:port`, in the order the kernel made them.
    pub resolved: BTreeMap<String, VecDeque<Vec<IpAddr>>>,
    /// Attempts a live run's circuit denied.
    pub denied: std::collections::BTreeSet<(String, u32)>,
}

impl Fetcher for ReplayFetcher {
    fn resolve(&mut self, host: &str, port: u16) -> Result<Option<Vec<IpAddr>>> {
        if self.resolved.is_empty() {
            return Ok(None);
        }
        let key = format!("{host}:{port}");
        self.resolved
            .get_mut(&key)
            .and_then(VecDeque::pop_front)
            .map(Some)
            .ok_or_else(|| Error::new("replay_miss", key))
    }

    fn recorded_denial(&self, url: &str, attempt: u32) -> Option<bool> {
        Some(self.denied.contains(&(url.to_owned(), attempt)))
    }

    fn fetch(&mut self, url: &str, attempt: u32, _pin: Option<IpAddr>) -> Result<Response> {
        if let Some(code) = self.uncertain.get(&(url.to_owned(), attempt)) {
            return fail(code, "replayed adapter fault");
        }
        self.recorded
            .get(&(url.to_owned(), attempt))
            .cloned()
            .ok_or_else(|| Error::new("replay_miss", format!("{url} attempt {attempt}")))
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::to_hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        super::from_hex(&text).map_err(|e| D::Error::custom(e.detail))
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(
                DIGITS
                    .get(usize::from(nibble))
                    .map_or('0', |d| char::from(*d)),
            );
        }
    }
    out
}

pub fn from_hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return fail("hex_invalid", "odd length");
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or_else(|| Error::new("hex_invalid", "non-hex digit"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let bytes = b"Canary \xc3\xbc\n".to_vec();
        assert_eq!(from_hex(&to_hex(&bytes)).unwrap(), bytes);
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn replay_refuses_unrecorded_requests() {
        let mut replay = ReplayFetcher::default();
        assert_eq!(
            replay
                .fetch("https://x.example/", 0, None)
                .unwrap_err()
                .code,
            "replay_miss"
        );
    }
}
