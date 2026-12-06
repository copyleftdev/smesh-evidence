//! Live HTTP(S) fetch adapter (RFC-0002).
//!
//! The kernel resolves every hop through [`LiveFetcher::resolve`], judges the addresses
//! (`address.rs`) and hands back one pinned address. `fetch` connects to that address
//! only and never resolves the name itself, so a DNS answer that changes between the
//! check and the connection (rebinding) cannot redirect the request. TLS still verifies
//! the certificate against the URL's host name.
//!
//! One GET per connection (`Connection: close`, `Accept-Encoding: identity`). Bodies are
//! bounded by the policy's size cap: a declared length over the cap is reported and not
//! read; an undeclared body (chunked or close-delimited) that exceeds the cap is an adapter
//! fault, so its ticket stays reserved.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

use crate::adapter::{Fetcher, Response};
use crate::engine::MAX_ADDRESSES;
use crate::error::{Error, Result, fail};
use crate::url;

/// Longest status line plus headers accepted ([C]).
pub const MAX_HEAD: u64 = 32 * 1024;
/// Most chunks in one chunked body, and most interim (1xx) heads skipped ([C]).
const MAX_CHUNKS: usize = 1 << 16;
const MAX_INTERIM: usize = 4;
/// Most names in a hosts file ([C]).
const MAX_HOSTS: usize = 256;
const USER_AGENT: &str = "smesh-evidence/0.1";

/// Where names come from: the system resolver, or a fixed hosts file for local witnesses.
#[derive(Debug)]
pub enum Resolver {
    System,
    /// Each name maps to a sequence of answers; each lookup takes the next, and the last
    /// answer repeats. Unknown names resolve to nothing.
    Hosts(BTreeMap<String, VecDeque<Vec<IpAddr>>>),
}

impl Resolver {
    /// Load `{"name": [["ip", ...], ...]}`.
    pub fn hosts(path: &Path) -> Result<Self> {
        let bytes = crate::state::read_bounded(path)?;
        let raw: BTreeMap<String, Vec<Vec<IpAddr>>> = serde_json::from_slice(&bytes)
            .or_else(|e| fail("usage", format!("hosts file: {e}")))?;
        if raw.len() > MAX_HOSTS {
            return fail("usage", "hosts file: too many names");
        }
        Ok(Self::Hosts(
            raw.into_iter()
                .map(|(name, answers)| (name.to_ascii_lowercase(), answers.into()))
                .collect(),
        ))
    }

    fn lookup(&mut self, host: &str, port: u16) -> Vec<IpAddr> {
        if let Ok(literal) = host.parse::<IpAddr>() {
            return vec![literal];
        }
        let mut found = match self {
            Self::System => (host, port)
                .to_socket_addrs()
                .map(|addrs| addrs.map(|a| a.ip()).collect())
                .unwrap_or_default(),
            Self::Hosts(map) => map.get_mut(host).map_or_else(Vec::new, |answers| {
                if answers.len() > 1 {
                    answers.pop_front().unwrap_or_default()
                } else {
                    answers.front().cloned().unwrap_or_default()
                }
            }),
        };
        let mut seen = Vec::new();
        found.retain(|ip| {
            let fresh = !seen.contains(ip);
            seen.push(*ip);
            fresh
        });
        found.truncate(MAX_ADDRESSES);
        found
    }
}

#[derive(Debug)]
pub struct LiveFetcher {
    resolver: Resolver,
    size_cap: u64,
    tls: Arc<rustls::ClientConfig>,
    /// TCP connect wait, and wait for any one read or write (policy `network.timeouts`).
    connect_timeout: Duration,
    io_timeout: Duration,
    /// Step 5 pacing: least gap between two requests to one origin.
    #[cfg_attr(feature = "mutant-wait-skipped", allow(dead_code))]
    min_interval: Duration,
    /// When each origin was last sent a request.
    #[cfg_attr(feature = "mutant-wait-skipped", allow(dead_code))]
    last_sent: BTreeMap<String, Instant>,
}

impl LiveFetcher {
    /// `ca`: an extra PEM trust anchor (local witnesses); the web PKI roots always apply.
    pub fn new(
        resolver: Resolver,
        size_cap: u64,
        ca: Option<&Path>,
        min_interval: Duration,
        timeouts: (Duration, Duration),
    ) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca) = ca {
            let bytes = crate::state::read_bounded(ca)?;
            for cert in CertificateDer::pem_slice_iter(&bytes).take(16) {
                let cert = cert.or_else(|e| fail("usage", format!("ca file: {e}")))?;
                roots
                    .add(cert)
                    .or_else(|e| fail("usage", format!("ca file: {e}")))?;
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .or_else(|e| fail("tls_config", e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            resolver,
            size_cap,
            tls: Arc::new(tls),
            connect_timeout: timeouts.0,
            io_timeout: timeouts.1,
            min_interval,
            last_sent: BTreeMap::new(),
        })
    }

    /// Sleep until `origin` may be sent another request, then mark it sent now.
    #[cfg(not(feature = "mutant-wait-skipped"))]
    fn pace(&mut self, origin: &str) {
        if let Some(last) = self.last_sent.get(origin) {
            let due = self.min_interval.saturating_sub(last.elapsed());
            if !due.is_zero() {
                std::thread::sleep(due);
            }
        }
        if self.last_sent.len() < MAX_HOSTS || self.last_sent.contains_key(origin) {
            let _ = self.last_sent.insert(origin.to_owned(), Instant::now());
        }
    }

    /// Planted defect: no pacing and no `Retry-After` wait (RFC-0002 SMEV-026).
    #[cfg(feature = "mutant-wait-skipped")]
    #[allow(clippy::unused_self)]
    fn pace(&mut self, _origin: &str) {}

    #[cfg(not(feature = "mutant-address-not-pinned"))]
    #[allow(clippy::unused_self)]
    fn connect_to(&mut self, _host: &str, _port: u16, pin: Option<IpAddr>) -> Result<IpAddr> {
        pin.ok_or_else(|| Error::new("adapter_protocol", "live fetch without a pinned address"))
    }

    /// Planted defect: the adapter resolves the name again instead of using the pin
    /// (RFC-0002 SMEV-024).
    #[cfg(feature = "mutant-address-not-pinned")]
    fn connect_to(&mut self, host: &str, port: u16, _pin: Option<IpAddr>) -> Result<IpAddr> {
        self.resolver
            .lookup(host, port)
            .first()
            .copied()
            .ok_or_else(|| Error::new("fetch_io", "unresolved"))
    }
}

impl Fetcher for LiveFetcher {
    fn resolve(&mut self, host: &str, port: u16) -> Result<Option<Vec<IpAddr>>> {
        Ok(Some(self.resolver.lookup(host, port)))
    }

    #[cfg(not(feature = "mutant-wait-skipped"))]
    fn wait(&mut self, seconds: u32) {
        std::thread::sleep(Duration::from_secs(u64::from(seconds)));
    }

    fn fetch(&mut self, target: &str, _attempt: u32, pin: Option<IpAddr>) -> Result<Response> {
        let parsed = url::parse(target)?;
        let (host, port) = parsed.host_port()?;
        let ip = self.connect_to(&host, port, pin)?;
        self.pace(&parsed.origin);
        let tcp = TcpStream::connect_timeout(&SocketAddr::new(ip, port), self.connect_timeout)
            .map_err(io_fault)?;
        tcp.set_read_timeout(Some(self.io_timeout))
            .and_then(|()| tcp.set_write_timeout(Some(self.io_timeout)))
            .map_err(io_fault)?;
        let authority = parsed.origin.split_once("://").map_or("", |(_, a)| a);
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path
        );
        if !parsed.is_tls() {
            return exchange(tcp, &request, &parsed, self.size_cap);
        }
        let name =
            ServerName::try_from(host.clone()).or_else(|e| fail("fetch_io", e.to_string()))?;
        let connection = rustls::ClientConnection::new(Arc::clone(&self.tls), name)
            .or_else(|e| fail("fetch_io", e.to_string()))?;
        exchange(
            rustls::StreamOwned::new(connection, tcp),
            &request,
            &parsed,
            self.size_cap,
        )
    }
}

/// A network or TLS failure on one connection. It ends that URL's attempt, never the run:
/// the request may or may not have arrived, so the kernel keeps its ticket reserved.
#[allow(clippy::needless_pass_by_value)] // shaped for `map_err`
fn io_fault(e: std::io::Error) -> Error {
    let code = match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "fetch_timeout",
        _ => "fetch_io",
    };
    Error::new(code, e.to_string())
}

/// The parts of a response head the kernel uses.
#[derive(Debug, Default)]
struct Head {
    status: u16,
    length: Option<u64>,
    chunked: bool,
    location: String,
    retry_after: u32,
    /// `Content-Encoding`, lowercased; empty when absent.
    encoding: String,
}

fn exchange<S: Read + Write>(
    mut stream: S,
    request: &str,
    target: &url::Url,
    cap: u64,
) -> Result<Response> {
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(io_fault)?;
    let mut reader = BufReader::new(stream);
    let mut head = read_head(&mut reader)?;
    for _ in 0..MAX_INTERIM {
        if !(100..200).contains(&head.status) {
            break;
        }
        head = read_head(&mut reader)?;
    }
    let body = if matches!(head.status, 204 | 304) {
        Vec::new()
    } else if head.chunked {
        read_chunked(&mut reader, cap)?
    } else if let Some(length) = head.length {
        if length > cap {
            Vec::new()
        } else {
            read_up_to(&mut reader, length)?
        }
    } else {
        let body = read_up_to(&mut reader, cap.saturating_add(1))?;
        if u64::try_from(body.len()).unwrap_or(u64::MAX) > cap {
            return fail("fetch_protocol", "undeclared body over the size cap");
        }
        body
    };
    let encoded = !matches!(head.encoding.as_str(), "" | "identity");
    let declared = match (head.chunked || encoded, head.length) {
        (false, Some(length)) => i64::try_from(length).unwrap_or(i64::MAX),
        _ => -1,
    };
    let body = if encoded && !body.is_empty() {
        decode(&head.encoding, &body, cap)?
    } else {
        body
    };
    Ok(Response {
        status: head.status,
        body,
        location: absolute(target, &head.location),
        retry_after: head.retry_after,
        declared,
        captured_at: String::new(),
    })
}

/// Decode a `gzip` or `deflate` body, never past the size cap: RFC-0002 reserves and
/// bounds the decoded size, so an archive's replayed compression (Wayback serves the
/// original encoding even when asked for `identity`) is read, and a body that inflates
/// past the cap is a fault of this URL. Any other encoding cannot be read.
fn decode(encoding: &str, body: &[u8], cap: u64) -> Result<Vec<u8>> {
    let limit = cap.saturating_add(1);
    let mut out = Vec::new();
    let read = match encoding {
        "gzip" | "x-gzip" => flate2::read::GzDecoder::new(body)
            .take(limit)
            .read_to_end(&mut out),
        "deflate" => flate2::read::ZlibDecoder::new(body)
            .take(limit)
            .read_to_end(&mut out),
        other => return fail("fetch_protocol", format!("content-encoding {other}")),
    };
    let read = read.or_else(|e| fail("fetch_protocol", format!("{encoding}: {e}")))?;
    if u64::try_from(read).unwrap_or(u64::MAX) > cap {
        return fail("fetch_protocol", "decoded body over the size cap");
    }
    Ok(out)
}

fn read_line<R: BufRead>(reader: &mut R, budget: &mut u64) -> Result<String> {
    let mut line = Vec::new();
    let read = reader
        .take(*budget)
        .read_until(b'\n', &mut line)
        .map_err(io_fault)?;
    *budget = budget.saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
    if !line.ends_with(b"\n") {
        return fail("fetch_protocol", "truncated or oversize head");
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
}

fn read_head<R: BufRead>(reader: &mut R) -> Result<Head> {
    let mut budget = MAX_HEAD;
    let status_line = read_line(reader, &mut budget)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().and_then(|s| s.parse::<u16>().ok());
    let (true, Some(status)) = (version.starts_with("HTTP/1."), status) else {
        return fail("fetch_protocol", "bad status line");
    };
    let mut head = Head {
        status,
        ..Head::default()
    };
    loop {
        let line = read_line(reader, &mut budget)?;
        if line.is_empty() {
            return Ok(head);
        }
        let Some((name, value)) = line.split_once(':') else {
            return fail("fetch_protocol", "bad header line");
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let length = value.parse::<u64>().ok();
                if length.is_none() || head.length.is_some_and(|l| Some(l) != length) {
                    return fail("fetch_protocol", "bad content-length");
                }
                head.length = length;
            }
            "transfer-encoding" => head.chunked = value.to_ascii_lowercase().contains("chunked"),
            "location" => value.clone_into(&mut head.location),
            "content-encoding" => head.encoding = value.to_ascii_lowercase(),
            "retry-after" => head.retry_after = value.parse().unwrap_or(0),
            _ => {}
        }
    }
}

fn read_up_to<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let _ = reader
        .take(limit)
        .read_to_end(&mut body)
        .map_err(io_fault)?;
    Ok(body)
}

fn read_chunked<R: BufRead>(reader: &mut R, cap: u64) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    for _ in 0..MAX_CHUNKS {
        let mut budget = MAX_HEAD;
        let size_line = read_line(reader, &mut budget)?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = u64::from_str_radix(size_hex, 16)
            .or_else(|_| fail("fetch_protocol", "bad chunk size"))?;
        if size == 0 {
            while !read_line(reader, &mut budget)?.is_empty() {}
            return Ok(body);
        }
        let total = u64::try_from(body.len())
            .ok()
            .and_then(|len| len.checked_add(size));
        if total.is_none_or(|t| t > cap) {
            return fail("fetch_protocol", "undeclared body over the size cap");
        }
        let chunk = read_up_to(reader, size)?;
        if u64::try_from(chunk.len()).ok() != Some(size) {
            return fail("fetch_io", "chunk cut short");
        }
        body.extend_from_slice(&chunk);
        if !read_line(reader, &mut budget)?.is_empty() {
            return fail("fetch_protocol", "chunk not terminated");
        }
    }
    fail("fetch_protocol", "too many chunks")
}

/// A `Location` value made absolute against the URL it came from.
fn absolute(base: &url::Url, location: &str) -> String {
    if location.is_empty() || location.contains("://") {
        return location.to_owned();
    }
    if let Some(rest) = location.strip_prefix("//") {
        let scheme = if base.is_tls() { "https" } else { "http" };
        return format!("{scheme}://{rest}");
    }
    if location.starts_with('/') {
        return format!("{}{location}", base.origin);
    }
    let dir = base.path.rsplit_once('/').map_or("", |(d, _)| d);
    format!("{}{dir}/{location}", base.origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetch_from(raw: &str, cap: u64) -> Result<Response> {
        let target = url::parse("http://h.example/a/b")?;
        let stream = std::io::Cursor::new(raw.as_bytes().to_vec());
        let mut duplex = Duplex(stream, Vec::new());
        exchange(&mut duplex, "GET / HTTP/1.1\r\n\r\n", &target, cap)
    }

    #[derive(Debug)]
    struct Duplex(std::io::Cursor<Vec<u8>>, Vec<u8>);

    impl Read for &mut Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for &mut Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.1.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn reads_declared_chunked_and_redirect_heads() {
        let plain = fetch_from("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef", 10);
        assert_eq!(
            plain.as_ref().map(|r| r.body.clone()).ok(),
            Some(b"abc".to_vec())
        );
        assert_eq!(plain.map(|r| r.declared).ok(), Some(3));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                       2\r\nab\r\n1;x=y\r\nc\r\n0\r\n\r\n";
        let chunked = fetch_from(chunked, 10);
        assert_eq!(
            chunked.as_ref().map(|r| r.body.clone()).ok(),
            Some(b"abc".to_vec())
        );
        assert_eq!(chunked.map(|r| r.declared).ok(), Some(-1));
        let moved = fetch_from(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 308 X\r\nLocation: c\r\nContent-Length: 0\r\n\r\n",
            10,
        );
        assert_eq!(moved.as_ref().map(|r| r.status).ok(), Some(308));
        assert_eq!(
            moved.map(|r| r.location).ok().as_deref(),
            Some("http://h.example/a/c")
        );
    }

    #[test]
    fn oversize_bodies_are_not_read() {
        let declared = fetch_from("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nabc", 10);
        assert_eq!(
            declared.map(|r| (r.body.len(), r.declared)).ok(),
            Some((0, 99))
        );
        let undeclared = fetch_from("HTTP/1.1 200 OK\r\n\r\n0123456789A", 10);
        assert_eq!(undeclared.map_err(|e| e.code).err(), Some("fetch_protocol"));
        let chunked = fetch_from(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n",
            10,
        );
        assert_eq!(chunked.map_err(|e| e.code).err(), Some("fetch_protocol"));
        let conflict = fetch_from(
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            10,
        );
        assert_eq!(conflict.map_err(|e| e.code).err(), Some("fetch_protocol"));
    }

    #[test]
    fn gzip_bodies_are_decoded_within_the_cap() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let _ = gz.write_all(&[b'a'; 64]);
        let packed = gz.finish().unwrap_or_default();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            packed.len()
        );
        let raw: Vec<u8> = [head.as_bytes(), &packed].concat();
        let target = url::parse("http://h.example/a").ok();
        let fetch = |cap| {
            let mut duplex = Duplex(std::io::Cursor::new(raw.clone()), Vec::new());
            target
                .as_ref()
                .map(|t| exchange(&mut duplex, "GET / HTTP/1.1\r\n\r\n", t, cap))
        };
        let ok = fetch(64).and_then(Result::ok);
        assert_eq!(ok.map(|r| (r.body.len(), r.declared)), Some((64, -1)));
        let bomb = fetch(63).and_then(Result::err).map(|e| e.code);
        assert_eq!(bomb, Some("fetch_protocol"));
    }

    #[test]
    fn hosts_answers_advance_then_repeat() {
        let mut map = BTreeMap::new();
        let first: IpAddr = [127, 0, 0, 1].into();
        let second: IpAddr = [127, 0, 0, 2].into();
        let _ = map.insert(
            "r.test".to_owned(),
            VecDeque::from([vec![first], vec![second]]),
        );
        let mut resolver = Resolver::Hosts(map);
        assert_eq!(resolver.lookup("r.test", 80), vec![first]);
        assert_eq!(resolver.lookup("r.test", 80), vec![second]);
        assert_eq!(resolver.lookup("r.test", 80), vec![second]);
        assert_eq!(resolver.lookup("x.test", 80), Vec::<IpAddr>::new());
        assert_eq!(
            resolver.lookup("10.0.0.1", 80),
            vec![IpAddr::from([10, 0, 0, 1])]
        );
    }
}
