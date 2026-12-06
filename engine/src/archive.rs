//! Live archive indexes (RFC-0002, Archives): the Wayback Machine's timemap.
//!
//! `{origin}/web/timemap/json/{url}` returns the CDX index of one URL as a JSON array of
//! rows, the first naming the columns. The kernel reads it as an index page: each distinct
//! content digest becomes one snapshot candidate, `{origin}/web/{timestamp}id_/{original}`
//! (the archived bytes without the archive's banner), and carries the capture interval of
//! every row with that digest: identical captures and `warc/revisit` records that point at
//! them. Capture time therefore comes from the archive's index, separate from the time
//! the kernel retrieved the snapshot.
//!
//! Rows whose status is not 200 (and not a revisit of a 200 capture), rows whose original
//! URL the kernel cannot address, and malformed rows are dropped. Of the remaining
//! snapshots, the `max_snapshots` with the latest first capture are kept.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::clock;
use crate::url;

/// The index path, followed by the target URL.
pub const INDEX_PATH: &str = "/web/timemap/json/";
/// Most index rows read: an input bound, not tuned ([C]).
pub const MAX_ROWS: usize = 10_000;
/// Most snapshots one index may yield ([C]).
pub const MAX_SNAPSHOTS: u32 = 64;

/// One snapshot candidate: every index row with one content digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub url: String,
    pub digest: String,
    /// First and last capture time over the rows (seconds since the epoch).
    pub first: i64,
    pub last: i64,
    pub captures: u32,
}

/// Whether `target` is an index URL of the archive at `origin`.
pub fn is_index(origin: &str, target: &str) -> bool {
    url::parse(target).is_ok_and(|u| u.origin == origin && u.path.starts_with(INDEX_PATH))
}

/// `YYYYMMDDhhmmss` as seconds since the epoch.
fn timestamp(ts: &str) -> Option<i64> {
    if ts.len() != 14 || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |a: usize, b: usize| ts.get(a..b).unwrap_or_default();
    let text = format!(
        "{}-{}-{}T{}:{}:{}Z",
        part(0, 4),
        part(4, 6),
        part(6, 8),
        part(8, 10),
        part(10, 12),
        part(12, 14)
    );
    clock::parse(&text).ok()
}

/// A digest's rows so far: the earliest 200 capture (timestamp text, seconds, original),
/// first and last capture time, and the row count.
type Group = (Option<(String, i64, String)>, i64, i64, u32);

/// One usable row: (timestamp text, seconds, original, digest, is a 200 capture).
type Row = (String, i64, String, String, bool);

fn rows(body: &[u8]) -> Vec<Row> {
    let Ok(Value::Array(table)) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let Some(Value::Array(header)) = table.first() else {
        return Vec::new();
    };
    let column = |name: &str| header.iter().position(|h| h.as_str() == Some(name));
    let (Some(ts), Some(orig), Some(mime), Some(status), Some(dig)) = (
        column("timestamp"),
        column("original"),
        column("mimetype"),
        column("statuscode"),
        column("digest"),
    ) else {
        return Vec::new();
    };
    table
        .iter()
        .skip(1)
        .take(MAX_ROWS)
        .filter_map(|row| {
            let cell = |i: usize| row.get(i).and_then(Value::as_str);
            let stamp = cell(ts)?;
            let ok = cell(status)? == "200";
            let revisit = cell(mime)? == "warc/revisit";
            let digest = cell(dig)?;
            (ok || revisit).then_some(())?;
            Some((
                stamp.to_owned(),
                timestamp(stamp)?,
                cell(orig)?.to_owned(),
                digest.to_owned(),
                ok,
            ))
        })
        .filter(|(_, _, _, digest, _)| !digest.is_empty())
        .collect()
}

/// Snapshot candidates from one index body, newest first capture last.
pub fn snapshots(origin: &str, body: &[u8], max_snapshots: u32) -> Vec<Snapshot> {
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for (stamp, at, original, digest, ok) in rows(body) {
        let group = groups.entry(digest).or_insert((None, at, at, 0));
        group.1 = group.1.min(at);
        group.2 = group.2.max(at);
        group.3 = group.3.saturating_add(1);
        let earlier = group.0.as_ref().is_none_or(|(_, t, _)| at < *t);
        if ok && earlier {
            group.0 = Some((stamp, at, original));
        }
    }
    let mut found: Vec<Snapshot> = groups
        .into_iter()
        .filter_map(|(digest, (rep, first, last, captures))| {
            let (stamp, _, original) = rep?;
            let candidate = format!("{origin}/web/{stamp}id_/{original}");
            let parsed = url::parse(&candidate).ok()?;
            let _ = url::parse(&original).ok()?;
            Some(Snapshot {
                url: parsed.render(),
                digest,
                first,
                last,
                captures,
            })
        })
        .collect();
    found.sort_by(|a, b| (a.first, &a.url).cmp(&(b.first, &b.url)));
    let keep = usize::try_from(max_snapshots.min(MAX_SNAPSHOTS)).unwrap_or(0);
    let drop = found.len().saturating_sub(keep);
    let _ = found.drain(..drop);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = r#"[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],
["k","20260115120000","http://city.test/p","text/html","200","AAA","10"],
["k","20260215120000","http://city.test/p","warc/revisit","-","AAA","5"],
["k","20260315120000","https://city.test/p","text/html","200","AAA","10"],
["k","20260415120000","http://city.test/p","text/html","200","BBB","10"],
["k","20260420120000","http://city.test/p","text/html","301","CCC","10"],
["k","20260425120000","http://city.test/p?x=1","text/html","200","DDD","10"],
["k","2026","http://city.test/p","text/html","200","EEE","10"],
["k","20260501120000","http://city.test/p","warc/revisit","-","ZZZ","5"]]"#;

    fn at(text: &str) -> i64 {
        clock::parse(text).unwrap_or(0)
    }

    #[test]
    fn one_snapshot_per_digest_with_its_capture_interval() {
        let found = snapshots("http://archive.test", INDEX.as_bytes(), 8);
        let urls: Vec<&str> = found.iter().map(|s| s.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "http://archive.test/web/20260115120000id_/http://city.test/p",
                "http://archive.test/web/20260415120000id_/http://city.test/p",
            ]
        );
        let first = found.first().map(|s| (s.first, s.last, s.captures));
        assert_eq!(
            first,
            Some((at("2026-01-15T12:00:00Z"), at("2026-03-15T12:00:00Z"), 3))
        );
        assert_eq!(
            snapshots("http://archive.test", INDEX.as_bytes(), 1).len(),
            1
        );
        assert_eq!(snapshots("http://archive.test", b"not json", 8), Vec::new());
    }

    #[test]
    fn index_urls_are_recognized_by_origin_and_path() {
        let o = "https://web.archive.org";
        assert!(is_index(
            o,
            "https://web.archive.org/web/timemap/json/https://x.example/a"
        ));
        assert!(!is_index(
            o,
            "https://web.archive.org/web/2026id_/https://x.example/a"
        ));
        assert!(!is_index(
            o,
            "https://evil.example/web/timemap/json/https://x.example/a"
        ));
    }
}
