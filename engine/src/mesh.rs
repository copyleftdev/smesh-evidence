//! Transport for one SMESH (RFC-0006): signed envelopes over line-delimited links.
//!
//! Each line is `{"envelope": <signed envelope>, "payload": "<exact payload text>"}`. The
//! payload travels as a string so its digest is over exactly the bytes received. Page
//! bodies never travel here: workers write artifacts to a content-addressed store and the
//! coordinator re-reads and re-verifies them.
//!
//! `ExecMesh` runs each role as a child process speaking this protocol on stdin/stdout,
//! and signs as the coordinator. `ReplayMesh` answers from a sealed journal: it re-serves
//! the journaled signed lines and inbound messages, so offline replay needs no key.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::mpsc::UnboundedSender;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::envelope::{self, Envelope, Registry};
use crate::error::{Error, Result, fail};
use crate::lease::Holder;
use crate::state::read_bounded;

/// Longest message line read from a worker.
pub const MAX_LINE_BYTES: u64 = 1 << 20;
/// Most messages a replay journal may hold per role and direction.
const MAX_QUEUED: usize = 4096;
/// Most inbound events a replay journal may hold in all.
const MAX_INBOUND: usize = 65_536;

/// One message on a link.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wire {
    pub envelope: Envelope,
    pub payload: String,
}

/// What a receive produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    Line(String),
    /// The worker's link closed: it exited or was killed.
    Closed,
    /// No message within the reply timeout.
    TimedOut,
    /// The holder's lease ran out with no renewal (RFC-0003, SMEV-035).
    LeaseExpired,
    /// The assignment's worker belonged to a coordinator that crashed; a resumed
    /// coordinator never hears from it again (RFC-0003, SMEV-037).
    Interrupted,
    /// The link ended for a named reason (an A2A task state). Never a result.
    Ended(&'static str),
}

/// One role the coordinator is waiting on, and until when.
#[derive(Debug, Clone)]
pub struct Wait<'a> {
    pub role_id: &'a str,
    pub until: Instant,
    /// What passing `until` means: `TimedOut` or `LeaseExpired`.
    pub expiry: Inbound,
}

/// The coordinator's view of a mesh, live or replayed.
pub trait Mesh {
    fn registry(&self) -> &Registry;
    /// Start `role_id`'s worker (live) or nothing (replay).
    fn spawn(&mut self, role_id: &str) -> Result<()>;
    /// Sign `envelope` as the coordinator, send it with `payload`, and return the wire line.
    fn send(&mut self, role_id: &str, envelope: Envelope, payload: &str) -> Result<String>;
    /// The next event from any role in `waits`: a line, a closed or ended current link,
    /// or the expiry of the earliest wait. Messages from other roles are dropped unread.
    /// A replay returns the journaled events in order and never looks at a clock.
    fn recv_any(&mut self, waits: &[Wait<'_>]) -> Result<(String, Inbound)>;
    /// How long a renewal for `role_id` may extend its lease: `ttl_ms`, capped by what is
    /// left of this coordinator's own lease when it holds one (SMEV-036). A replay takes
    /// the value from the journaled acknowledgement.
    fn lease_grant(&mut self, role_id: &str, ttl_ms: u64) -> Result<u64>;
    /// An artifact's bytes from the content-addressed store, by `sha256:` digest.
    fn artifact(&mut self, digest: &str) -> Option<Vec<u8>>;
}

/// Operator configuration for a live mesh (never part of the policy digest).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    pub coordinator_key_id: String,
    /// File holding the coordinator's 32-byte Ed25519 seed as 64 hex characters.
    pub coordinator_seed_file: PathBuf,
    /// Pinned public keys (envelope registry format).
    pub registry: PathBuf,
    pub artifact_store: PathBuf,
    /// Command line per role ID.
    pub workers: BTreeMap<String, Vec<String>>,
    /// Present: links run over QUIC (RFC-0006) and the coordinator's per-run certificate
    /// is written here. Each worker command then dials back, normally through
    /// `smesh-evidence quic-bridge -- WORKER...`. Absent: stdin/stdout pipes.
    #[serde(default)]
    pub quic_dir: Option<PathBuf>,
    /// True: each worker command is an A2A peer, normally `smesh-evidence a2a-bridge --
    /// WORKER...`, that prints `a2a-listening ADDR` and serves A2A v1.0 JSON-RPC there.
    #[serde(default)]
    pub a2a: bool,
}

/// Longest wait for an A2A bridge to announce its address ([C]).
const A2A_ANNOUNCE: Duration = Duration::from_secs(10);

/// Parse 64 hex characters into an Ed25519 signing key.
pub fn signing_key(hex: &str) -> Result<SigningKey> {
    let text = hex.trim();
    if text.len() != 64 || !text.is_ascii() {
        return fail("key_invalid", "seed must be 64 hex characters");
    }
    let mut bytes = [0u8; 32];
    for (slot, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        let digits = std::str::from_utf8(pair).or_else(|_| fail("key_invalid", "seed hex"))?;
        *slot = u8::from_str_radix(digits, 16).or_else(|_| fail("key_invalid", "seed hex"))?;
    }
    Ok(SigningKey::from_bytes(&bytes))
}

use crate::quic::{Event, QuicServer, Tagged};

/// Where the coordinator writes one generation's lines.
enum Outbound {
    Pipe(ChildStdin),
    Quic(UnboundedSender<String>),
    A2a(Sender<String>),
}

impl Outbound {
    /// Best effort: a dead worker shows up on the next receive as a closed link.
    fn write(&mut self, line: &str) {
        match self {
            Self::Pipe(stdin) => {
                let _ = writeln!(stdin, "{line}").and_then(|()| stdin.flush());
            }
            Self::Quic(sender) => {
                let _ = sender.send(line.to_owned());
            }
            Self::A2a(sender) => {
                let _ = sender.send(line.to_owned());
            }
        }
    }
}

/// Most worker generations per role: the first assignment plus every reassignment.
pub const MAX_GENERATIONS: usize = 64;

/// An event from one generation of one role.
type RoleEvent = (String, usize, Event);

/// Every worker generation of one role feeds one channel, so a superseded worker's late
/// message still reaches the coordinator and is judged (and fenced) like any other. A
/// forwarder moves the role's events onto the mesh's shared channel.
struct RoleLinks {
    children: Vec<(Child, Outbound)>,
    send: Sender<Tagged>,
}

impl RoleLinks {
    fn new(role_id: &str, shared: Sender<RoleEvent>) -> Self {
        let (send, lines) = channel::<Tagged>();
        let role = role_id.to_owned();
        let _forwarder = thread::spawn(move || {
            while let Ok((generation, event)) = lines.recv() {
                if shared.send((role.clone(), generation, event)).is_err() {
                    return;
                }
            }
        });
        Self {
            children: Vec::new(),
            send,
        }
    }

    /// Start one more generation over QUIC and make it current: bind its endpoint, then
    /// start the command with where to dial, which certificate to pin and its token.
    fn spawn_quic(&mut self, command: &[String], server: &QuicServer, token: String) -> Result<()> {
        if self.children.len() >= MAX_GENERATIONS {
            return fail("worker_spawn_failed", "generation limit reached");
        }
        let (program, args) = command
            .split_first()
            .ok_or_else(|| Error::new("mesh_config_invalid", "empty worker command"))?;
        let generation = self.children.len();
        let (addr, outbound) = server.generation(token.clone(), generation, self.send.clone())?;
        let child = Command::new(program)
            .args(args)
            .env("SMESH_QUIC_CONNECT", addr.to_string())
            .env("SMESH_QUIC_CERT", server.cert_path())
            .env("SMESH_QUIC_TOKEN", token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .or_else(|e| fail("worker_spawn_failed", e.to_string()))?;
        self.children.push((child, Outbound::Quic(outbound)));
        Ok(())
    }

    /// Start one more generation as an A2A peer and make it current: read the address it
    /// announces, then run the coordinator's A2A link to it on its own thread.
    fn spawn_a2a(&mut self, command: &[String]) -> Result<()> {
        if self.children.len() >= MAX_GENERATIONS {
            return fail("worker_spawn_failed", "generation limit reached");
        }
        let (program, args) = command
            .split_first()
            .ok_or_else(|| Error::new("mesh_config_invalid", "empty worker command"))?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .or_else(|e| fail("worker_spawn_failed", e.to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::new("worker_io", "stdout"))?;
        let (announce_send, announce) = channel();
        let _announcer = thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout)
                .take(MAX_LINE_BYTES)
                .read_line(&mut line);
            let _ = announce_send.send(line);
        });
        let line = announce.recv_timeout(A2A_ANNOUNCE).unwrap_or_default();
        let Some(addr) = line
            .trim()
            .strip_prefix("a2a-listening ")
            .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
        else {
            let _ = child.kill();
            return fail(
                "worker_spawn_failed",
                "A2A peer did not announce an address",
            );
        };
        let generation = self.children.len();
        let (out_send, out_recv) = channel();
        let inbound = self.send.clone();
        let _link = thread::spawn(move || crate::a2a::link(addr, generation, &inbound, &out_recv));
        self.children.push((child, Outbound::A2a(out_send)));
        Ok(())
    }

    /// Start one more generation over pipes and make it current.
    fn spawn(&mut self, command: &[String]) -> Result<()> {
        if self.children.len() >= MAX_GENERATIONS {
            return fail("worker_spawn_failed", "generation limit reached");
        }
        let (program, args) = command
            .split_first()
            .ok_or_else(|| Error::new("mesh_config_invalid", "empty worker command"))?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .or_else(|e| fail("worker_spawn_failed", e.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::new("worker_io", "stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::new("worker_io", "stdout"))?;
        let generation = self.children.len();
        let send = self.send.clone();
        let _reader = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                let read = (&mut reader).take(MAX_LINE_BYTES).read_line(&mut line);
                if !matches!(read, Ok(n) if n > 0) {
                    let _ = send.send((generation, Event::Closed));
                    return;
                }
                if send.send((generation, Event::Line(line))).is_err() {
                    return;
                }
            }
        });
        self.children.push((child, Outbound::Pipe(stdin)));
        Ok(())
    }
}

/// A live mesh of worker processes.
pub struct ExecMesh {
    config: MeshConfig,
    key: SigningKey,
    registry: Registry,
    links: BTreeMap<String, RoleLinks>,
    quic: Option<QuicServer>,
    shared: Sender<RoleEvent>,
    events: Receiver<RoleEvent>,
    /// The lease this coordinator itself holds, when it runs a specialist mesh.
    outer: Option<Arc<Holder>>,
}

impl std::fmt::Debug for ExecMesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecMesh")
            .field("roles", &self.links.keys())
            .finish_non_exhaustive()
    }
}

impl ExecMesh {
    pub fn load(path: &Path) -> Result<Self> {
        let config: MeshConfig = serde_json::from_slice(&read_bounded(path)?)
            .map_err(|e| Error::new("mesh_config_invalid", e.to_string()))?;
        let seed = String::from_utf8(read_bounded(&config.coordinator_seed_file)?)
            .map_err(|_| Error::new("key_invalid", "seed file is not UTF-8"))?;
        let key = signing_key(&seed)?;
        let registry = Registry::from_json(&read_bounded(&config.registry)?)?;
        if config.a2a && config.quic_dir.is_some() {
            return fail(
                "mesh_config_invalid",
                "choose one transport: quic_dir or a2a",
            );
        }
        let quic = config
            .quic_dir
            .as_deref()
            .map(QuicServer::new)
            .transpose()?;
        let (shared, events) = channel();
        Ok(Self {
            config,
            key,
            registry,
            links: BTreeMap::new(),
            quic,
            shared,
            events,
            outer: None,
        })
    }
}

impl ExecMesh {
    /// Run this mesh inside a lease held from a parent coordinator: no renewal granted
    /// here outlives it.
    pub fn within(&mut self, outer: Arc<Holder>) {
        self.outer = Some(outer);
    }

    /// Rewrite every worker command, replacing `from` with `to` in each argument.
    pub fn substitute(&mut self, from: &str, to: &str) {
        for command in self.config.workers.values_mut() {
            for arg in command.iter_mut() {
                *arg = arg.replace(from, to);
            }
        }
    }
}

impl Mesh for ExecMesh {
    fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Start a new worker generation for `role_id`. Earlier generations keep running
    /// until the mesh is dropped, so their late messages are still read and fenced.
    fn spawn(&mut self, role_id: &str) -> Result<()> {
        let command = self
            .config
            .workers
            .get(role_id)
            .ok_or_else(|| Error::new("mesh_config_invalid", format!("no worker {role_id}")))?;
        let links = self
            .links
            .entry(role_id.to_owned())
            .or_insert_with(|| RoleLinks::new(role_id, self.shared.clone()));
        if self.config.a2a {
            return links.spawn_a2a(command);
        }
        match &self.quic {
            Some(server) => {
                let token = crate::quic::token(&self.key, role_id, links.children.len());
                links.spawn_quic(command, server, token)
            }
            None => links.spawn(command),
        }
    }

    /// Sign and send to the role's current generation.
    fn send(&mut self, role_id: &str, mut envelope: Envelope, payload: &str) -> Result<String> {
        envelope.key_id.clone_from(&self.config.coordinator_key_id);
        envelope::sign(&mut envelope, &self.key)?;
        let wire = Wire {
            envelope,
            payload: payload.to_owned(),
        };
        let line = serde_json::to_string(&wire)
            .map_err(|e| Error::new("envelope_invalid", e.to_string()))?;
        if let Some((_, outbound)) = self
            .links
            .get_mut(role_id)
            .and_then(|l| l.children.last_mut())
        {
            outbound.write(&line);
        }
        Ok(line)
    }

    fn recv_any(&mut self, waits: &[Wait<'_>]) -> Result<(String, Inbound)> {
        let first = waits
            .iter()
            .min_by_key(|w| w.until)
            .ok_or_else(|| Error::new("mesh_idle", "nothing to wait for"))?;
        loop {
            let left = first.until.saturating_duration_since(Instant::now());
            let (role, generation, event) = match self.events.recv_timeout(left) {
                Ok(tagged) => tagged,
                Err(RecvTimeoutError::Timeout) => {
                    return Ok((first.role_id.to_owned(), first.expiry.clone()));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Ok((first.role_id.to_owned(), Inbound::Closed));
                }
            };
            if !waits.iter().any(|w| w.role_id == role) {
                continue;
            }
            let current = self
                .links
                .get(&role)
                .map_or(0, |l| l.children.len().saturating_sub(1));
            match event {
                Event::Line(text) => return Ok((role, Inbound::Line(text.trim_end().to_owned()))),
                Event::Closed if generation == current => return Ok((role, Inbound::Closed)),
                Event::Ended(reason) if generation == current => {
                    return Ok((role, Inbound::Ended(reason)));
                }
                Event::Closed | Event::Ended(_) => {}
            }
        }
    }

    #[cfg(not(feature = "mutant-lease-cap-ignored"))]
    fn lease_grant(&mut self, _role_id: &str, ttl_ms: u64) -> Result<u64> {
        let left = self.outer.as_ref().map_or(ttl_ms, |o| {
            u64::try_from(o.remaining().as_millis()).unwrap_or(u64::MAX)
        });
        Ok(ttl_ms.min(left))
    }

    /// Planted defect: a specialist grants its workers the full TTL whatever is left of
    /// its own lease (SMEV-036).
    #[cfg(feature = "mutant-lease-cap-ignored")]
    fn lease_grant(&mut self, _role_id: &str, ttl_ms: u64) -> Result<u64> {
        let _ = &self.outer;
        Ok(ttl_ms)
    }

    fn artifact(&mut self, digest: &str) -> Option<Vec<u8>> {
        let hex = digest.strip_prefix("sha256:")?;
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        read_bounded(&self.config.artifact_store.join(hex)).ok()
    }
}

impl Drop for ExecMesh {
    fn drop(&mut self) {
        for (child, _) in self.links.values_mut().flat_map(|l| l.children.iter_mut()) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A mesh rebuilt from a sealed journal: no processes, no keys, no store.
#[derive(Debug, Default)]
pub struct ReplayMesh {
    registry: Registry,
    sent: BTreeMap<String, VecDeque<String>>,
    received: VecDeque<(String, Inbound)>,
    artifacts: BTreeMap<String, Vec<u8>>,
}

impl ReplayMesh {
    pub fn new(registry: Registry, artifacts: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            registry,
            artifacts,
            ..Self::default()
        }
    }

    /// Queue one journaled message for `role_id`.
    pub fn queue(&mut self, role_id: &str, outbound: bool, message: Inbound) -> Result<()> {
        if outbound {
            let Inbound::Line(line) = message else {
                return fail("journal_invalid", "outbound message without a line");
            };
            let queue = self.sent.entry(role_id.to_owned()).or_default();
            if queue.len() >= MAX_QUEUED {
                return fail("journal_invalid", "too many outbound messages");
            }
            queue.push_back(line);
        } else {
            if self.received.len() >= MAX_INBOUND {
                return fail("journal_invalid", "too many inbound messages");
            }
            self.received.push_back((role_id.to_owned(), message));
        }
        Ok(())
    }
}

impl ReplayMesh {
    /// Whether a journaled message to `role_id` is still waiting to be re-served.
    pub fn pending_to(&self, role_id: &str) -> bool {
        self.sent.get(role_id).is_some_and(|q| !q.is_empty())
    }

    /// Whether any journaled inbound event is still waiting to be re-served.
    pub fn pending_inbound(&self) -> bool {
        !self.received.is_empty()
    }
}

fn unsigned(mut value: Value) -> Value {
    if let Value::Object(map) = &mut value {
        let _ = map.remove("signature");
        let _ = map.remove("key_id");
    }
    value
}

impl Mesh for ReplayMesh {
    fn registry(&self) -> &Registry {
        &self.registry
    }

    fn spawn(&mut self, _role_id: &str) -> Result<()> {
        Ok(())
    }

    /// Re-serve the journaled signed line, after checking it is the message the replayed
    /// coordinator would have signed.
    fn send(&mut self, role_id: &str, envelope: Envelope, payload: &str) -> Result<String> {
        let line = self
            .sent
            .get_mut(role_id)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| Error::new("replay_mismatch", format!("no message for {role_id}")))?;
        let wire: Wire = serde_json::from_str(&line)
            .map_err(|e| Error::new("journal_invalid", e.to_string()))?;
        let want = serde_json::to_value(&envelope).map(unsigned);
        let got = serde_json::to_value(&wire.envelope).map(unsigned);
        match (want, got) {
            (Ok(w), Ok(g)) if w == g && wire.payload == payload => Ok(line),
            _ => fail("replay_mismatch", format!("message to {role_id} differs")),
        }
    }

    /// The next journaled event. It must belong to a role being waited on, or the
    /// replayed coordinator has diverged from the recorded one.
    fn recv_any(&mut self, waits: &[Wait<'_>]) -> Result<(String, Inbound)> {
        match self.received.pop_front() {
            Some((role, event)) if waits.iter().any(|w| w.role_id == role) => Ok((role, event)),
            Some((role, _)) => fail("replay_mismatch", format!("event for {role} not awaited")),
            None => fail("replay_mismatch", "journal ends before the run"),
        }
    }

    /// The grant the journaled acknowledgement carried: the next message to the role.
    fn lease_grant(&mut self, role_id: &str, _ttl_ms: u64) -> Result<u64> {
        let line = self
            .sent
            .get(role_id)
            .and_then(VecDeque::front)
            .ok_or_else(|| Error::new("replay_mismatch", format!("no message for {role_id}")))?;
        serde_json::from_str::<Wire>(line)
            .ok()
            .and_then(|w| serde_json::from_str::<Value>(&w.payload).ok())
            .and_then(|p| p.get("grant_ms").and_then(Value::as_u64))
            .ok_or_else(|| Error::new("replay_mismatch", "acknowledgement without a grant"))
    }

    fn artifact(&mut self, digest: &str) -> Option<Vec<u8>> {
        self.artifacts.get(digest.strip_prefix("sha256:")?).cloned()
    }
}
