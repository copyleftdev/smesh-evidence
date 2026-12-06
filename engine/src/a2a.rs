//! A2A adapter for one SMESH (RFC-0006): the task lifecycle over A2A v1.0 JSON-RPC, between
//! local peers on the loopback address.
//!
//! Wire shapes follow the A2A v1.0 protocol as the Linux Foundation's `a2a-lf` 0.4.3 types
//! serialize it: methods `SendMessage` and `GetTask`, the `A2A-Version` header, task states
//! `TASK_STATE_*`, message and artifact parts `{"data": ...}`, and an Agent Card whose
//! `supportedInterfaces` name a `protocolBinding` and `protocolVersion`.
//!
//! The worker host runs `smesh-evidence a2a-bridge -- WORKER...`. The bridge serves the
//! Agent Card, takes each signed line from a `SendMessage` data part into the worker's
//! stdin, and publishes each signed line the worker writes as a task artifact. When the
//! worker's stdout closes, the task is COMPLETED if the worker exited cleanly, else FAILED.
//!
//! The coordinator negotiates the version from the Agent Card, sends with `SendMessage`
//! and polls `GetTask`. Artifact lines go to the coordinator exactly like piped lines and
//! are verified like any other. A remote task state never proves anything: a terminal or
//! blocked state only ends the link, with a reason naming the state. A task marked
//! COMPLETED without a verified result loses its assignment (`a2a_completed_unverified`).
//!
//! HTTP is the minimal HTTP/1.1 subset both ends use: one request per connection,
//! `Content-Length` bodies, loopback only.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::error::{Error, Result, fail};
use crate::mesh::MAX_LINE_BYTES;
use crate::quic::{Event, Tagged};

/// The A2A protocol version this adapter speaks.
pub const VERSION: &str = "1.0";
/// The only protocol binding this adapter speaks.
pub const BINDING: &str = "JSONRPC";
pub const CARD_PATH: &str = "/.well-known/agent-card.json";
/// The data-part key carrying one exact signed wire line.
pub const WIRE_KEY: &str = "smesh_wire";
/// Interval between `GetTask` polls ([C]).
const POLL: Duration = Duration::from_millis(20);
/// Most polls per link: about 20 minutes at the poll interval ([C]; a bound, not tuned).
const MAX_POLLS: u32 = 60_000;
/// Largest HTTP head and body accepted.
const MAX_HEAD: u64 = 16 * 1024;
const MAX_BODY: u64 = 16 * 1024 * 1024;
/// Most requests one bridge serves.
const MAX_REQUESTS: u32 = 1 << 20;
/// Most artifacts one task holds.
const MAX_ARTIFACTS: usize = 4096;
/// The single task a bridge runs.
const TASK_ID: &str = "task-1";

/// Every reason an A2A link can end with, so replay can name them statically.
pub const END_REASONS: [&str; 8] = [
    "a2a_completed_unverified",
    "a2a_failed",
    "a2a_canceled",
    "a2a_rejected",
    "a2a_input_required",
    "a2a_auth_required",
    "a2a_version_unsupported",
    "a2a_protocol_error",
];

fn io_error(e: &impl std::fmt::Display) -> Error {
    Error::new("a2a_io", e.to_string())
}

/// What a remote task state means locally: `None` while the remote is still working.
/// Every terminal or blocked state only ends the link; none of them is a result.
pub fn state_end(state: &str) -> Option<&'static str> {
    match state {
        "TASK_STATE_SUBMITTED" | "TASK_STATE_WORKING" => None,
        "TASK_STATE_COMPLETED" => Some("a2a_completed_unverified"),
        "TASK_STATE_FAILED" => Some("a2a_failed"),
        "TASK_STATE_CANCELED" => Some("a2a_canceled"),
        "TASK_STATE_REJECTED" => Some("a2a_rejected"),
        "TASK_STATE_INPUT_REQUIRED" => Some("a2a_input_required"),
        "TASK_STATE_AUTH_REQUIRED" => Some("a2a_auth_required"),
        _ => Some("a2a_protocol_error"),
    }
}

/// Read one HTTP message: (head, body), bounded.
fn read_message(stream: &TcpStream) -> Result<(String, Vec<u8>)> {
    let mut reader = BufReader::new(stream.take(MAX_HEAD.saturating_add(MAX_BODY)));
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| io_error(&e))?;
        if n == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
        if u64::try_from(head.len()).unwrap_or(u64::MAX) > MAX_HEAD {
            return fail("a2a_io", "HTTP head too large");
        }
    }
    let length = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if length > MAX_BODY {
        return fail("a2a_io", "HTTP body too large");
    }
    let mut body = Vec::new();
    let _ = (&mut reader)
        .take(length)
        .read_to_end(&mut body)
        .map_err(|e| io_error(&e))?;
    Ok((head, body))
}

/// One request to `addr`; the response status and body as JSON.
fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let mut stream = TcpStream::connect(addr).map_err(|e| io_error(&e))?;
    let text = body.map(Value::to_string).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nA2A-Version: {VERSION}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(text.as_bytes()))
        .map_err(|e| io_error(&e))?;
    let (head, body) = read_message(&stream)?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::new("a2a_io", "bad status line"))?;
    let value = serde_json::from_slice(&body).map_err(|e| io_error(&e))?;
    Ok((status, value))
}

fn rpc(addr: SocketAddr, id: u64, method: &str, params: &Value) -> Result<Value> {
    let call = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    let (_, reply) = request(addr, "POST", "/", Some(&call))?;
    reply
        .get("result")
        .cloned()
        .ok_or_else(|| Error::new("a2a_rpc_error", reply.to_string()))
}

/// The Agent Card must offer the JSON-RPC binding at version 1.0, served at `addr`.
fn negotiate(addr: SocketAddr) -> bool {
    let Ok((200, card)) = request(addr, "GET", CARD_PATH, None) else {
        return false;
    };
    let url = format!("http://{addr}");
    card.get("supportedInterfaces")
        .and_then(Value::as_array)
        .is_some_and(|interfaces| {
            interfaces.iter().any(|i| {
                i.get("protocolBinding").and_then(Value::as_str) == Some(BINDING)
                    && i.get("protocolVersion").and_then(Value::as_str) == Some(VERSION)
                    && i.get("url").and_then(Value::as_str) == Some(url.as_str())
            })
        })
}

fn wire_part(line: &str) -> Value {
    json!({ "data": { WIRE_KEY: line }, "mediaType": "application/json" })
}

/// The coordinator's end of one generation's link: negotiate, send, poll, relay.
pub fn link(
    addr: SocketAddr,
    generation: usize,
    inbound: &Sender<Tagged>,
    outbound: &Receiver<String>,
) {
    let end = |reason: &'static str| {
        let _ = inbound.send((generation, Event::Ended(reason)));
    };
    if !negotiate(addr) {
        return end("a2a_version_unsupported");
    }
    let mut seen = 0usize;
    let mut calls = 0u64;
    let mut task: Option<String> = None;
    for _ in 0..MAX_POLLS {
        loop {
            let line = match outbound.try_recv() {
                Ok(line) => line,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            };
            calls = calls.saturating_add(1);
            let mut message = json!({ "messageId": format!("m-{generation}-{calls}"),
                                      "role": "ROLE_USER", "parts": [wire_part(&line)] });
            if let (Some(id), Some(map)) = (&task, message.as_object_mut()) {
                let _ = map.insert("taskId".to_owned(), Value::from(id.as_str()));
            }
            match rpc(addr, calls, "SendMessage", &json!({ "message": message })) {
                Ok(reply) => {
                    task = reply
                        .pointer("/task/id")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                Err(_) => return end("a2a_protocol_error"),
            }
        }
        if let Some(id) = &task {
            calls = calls.saturating_add(1);
            let Ok(remote) = rpc(addr, calls, "GetTask", &json!({ "id": id })) else {
                return end("a2a_protocol_error");
            };
            for line in artifact_lines(&remote).into_iter().skip(seen) {
                seen = seen.saturating_add(1);
                if inbound.send((generation, Event::Line(line))).is_err() {
                    return;
                }
            }
            let state = remote
                .pointer("/status/state")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(reason) = state_end(state) {
                return end(reason);
            }
        }
        thread::sleep(POLL);
    }
    end("a2a_protocol_error");
}

/// Signed wire lines carried by a task's artifacts, in order.
fn artifact_lines(task: &Value) -> Vec<String> {
    task.get("artifacts")
        .and_then(Value::as_array)
        .map(|artifacts| {
            artifacts
                .iter()
                .take(MAX_ARTIFACTS)
                .filter_map(|a| a.pointer(&format!("/parts/0/data/{WIRE_KEY}")))
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The bridge's single task, shared by its HTTP server and the worker reader.
#[derive(Debug)]
struct TaskState {
    state: &'static str,
    artifacts: Vec<String>,
}

fn task_json(task: &TaskState) -> Value {
    let artifacts: Vec<Value> = task
        .artifacts
        .iter()
        .enumerate()
        .map(|(n, line)| json!({ "artifactId": format!("a-{n}"), "parts": [wire_part(line)] }))
        .collect();
    json!({ "id": TASK_ID, "contextId": "ctx-1", "status": { "state": task.state },
            "artifacts": artifacts })
}

fn card(addr: SocketAddr, version: &str) -> Value {
    json!({
        "name": "smesh-evidence worker", "description": "One SMESH role's bounded sub-run",
        "version": env!("CARGO_PKG_VERSION"),
        "supportedInterfaces": [{ "url": format!("http://{addr}"), "protocolBinding": BINDING,
                                  "protocolVersion": version }],
        "capabilities": {}, "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"], "skills": []
    })
}

/// `smesh-evidence a2a-bridge [--protocol-version V] -- WORKER...`. Prints
/// `a2a-listening ADDR` on stdout, then serves until killed. `--protocol-version` changes
/// only what the Agent Card advertises, for interoperability tests.
pub fn bridge(args: &[String]) -> Result<String> {
    let dash = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| Error::new("usage", BRIDGE_USAGE))?;
    let version = match args.get(..dash) {
        Some([flag, v]) if flag == "--protocol-version" => v.clone(),
        Some([]) => VERSION.to_owned(),
        _ => return fail("usage", BRIDGE_USAGE),
    };
    let command = args.get(dash.saturating_add(1)..).unwrap_or_default();
    let listener =
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(|e| io_error(&e))?;
    let addr = listener.local_addr().map_err(|e| io_error(&e))?;
    let (child, stdin) = spawn_worker(command)?;
    let task = Arc::new(Mutex::new(TaskState {
        state: "TASK_STATE_SUBMITTED",
        artifacts: Vec::new(),
    }));
    watch_worker(child, Arc::clone(&task));
    let mut out = std::io::stdout().lock();
    writeln!(out, "a2a-listening {addr}")
        .and_then(|()| out.flush())
        .map_err(|e| io_error(&e))?;
    drop(out);
    let mut stdin = Some(stdin);
    for stream in listener
        .incoming()
        .take(usize::try_from(MAX_REQUESTS).unwrap_or(0))
    {
        let Ok(stream) = stream else { continue };
        let _ = serve(&stream, addr, &version, &task, &mut stdin);
    }
    Ok(String::new())
}

const BRIDGE_USAGE: &str = "usage: smesh-evidence a2a-bridge [--protocol-version V] -- WORKER...";

fn spawn_worker(command: &[String]) -> Result<(Child, ChildStdin)> {
    let (program, rest) = command
        .split_first()
        .ok_or_else(|| Error::new("usage", BRIDGE_USAGE))?;
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .or_else(|e| fail("worker_spawn_failed", e.to_string()))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::new("worker_io", "stdin"))?;
    Ok((child, stdin))
}

/// Publish each worker line as an artifact; settle the task state when stdout closes.
fn watch_worker(mut child: Child, task: Arc<Mutex<TaskState>>) {
    let stdout = child.stdout.take();
    let _watcher = thread::spawn(move || {
        if let Some(stdout) = stdout {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                let read = (&mut reader).take(MAX_LINE_BYTES).read_line(&mut line);
                if !matches!(read, Ok(n) if n > 0) {
                    break;
                }
                if let Ok(mut t) = task.lock()
                    && t.artifacts.len() < MAX_ARTIFACTS
                {
                    t.artifacts.push(line.trim_end().to_owned());
                }
            }
        }
        let clean = child.wait().is_ok_and(|s| s.success());
        if let Ok(mut t) = task.lock() {
            t.state = if clean {
                "TASK_STATE_COMPLETED"
            } else {
                "TASK_STATE_FAILED"
            };
        }
    });
}

fn respond(mut stream: &TcpStream, status: u16, body: &Value) -> Result<()> {
    let text = body.to_string();
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        if status == 200 { "OK" } else { "Error" },
        text.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(text.as_bytes()))
        .map_err(|e| io_error(&e))
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// One request: the Agent Card, or a JSON-RPC call.
fn serve(
    stream: &TcpStream,
    addr: SocketAddr,
    version: &str,
    task: &Mutex<TaskState>,
    stdin: &mut Option<ChildStdin>,
) -> Result<()> {
    let (head, body) = read_message(stream)?;
    if head.starts_with(&format!("GET {CARD_PATH} ")) {
        return respond(stream, 200, &card(addr, version));
    }
    let call: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let id = call.get("id").cloned().unwrap_or(Value::Null);
    let asked = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("a2a-version"))
        .map(|(_, v)| v.trim().to_owned());
    if asked.as_deref() != Some(version) {
        return respond(
            stream,
            200,
            &rpc_error(&id, -32009, "version not supported"),
        );
    }
    let reply = match call.get("method").and_then(Value::as_str) {
        Some("SendMessage") => send_message(&call, task, stdin),
        Some("GetTask") => task.lock().map(|t| task_json(&t)).ok(),
        _ => None,
    };
    let body = match reply {
        Some(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        None => rpc_error(&id, -32601, "method not found or task unavailable"),
    };
    respond(stream, 200, &body)
}

/// Write each wire line from the message's data parts into the worker; return the task.
fn send_message(
    call: &Value,
    task: &Mutex<TaskState>,
    stdin: &mut Option<ChildStdin>,
) -> Option<Value> {
    let parts = call
        .pointer("/params/message/parts")
        .and_then(Value::as_array)?;
    for line in parts
        .iter()
        .filter_map(|p| p.pointer(&format!("/data/{WIRE_KEY}")))
        .filter_map(Value::as_str)
    {
        if let Some(pipe) = stdin.as_mut()
            && writeln!(pipe, "{line}")
                .and_then(|()| pipe.flush())
                .is_err()
        {
            *stdin = None;
        }
    }
    let mut t = task.lock().ok()?;
    if t.state == "TASK_STATE_SUBMITTED" {
        t.state = "TASK_STATE_WORKING";
    }
    Some(json!({ "task": task_json(&t) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_remote_state_is_a_result() {
        let table = [
            ("TASK_STATE_SUBMITTED", None),
            ("TASK_STATE_WORKING", None),
            ("TASK_STATE_COMPLETED", Some("a2a_completed_unverified")),
            ("TASK_STATE_FAILED", Some("a2a_failed")),
            ("TASK_STATE_CANCELED", Some("a2a_canceled")),
            ("TASK_STATE_REJECTED", Some("a2a_rejected")),
            ("TASK_STATE_INPUT_REQUIRED", Some("a2a_input_required")),
            ("TASK_STATE_AUTH_REQUIRED", Some("a2a_auth_required")),
            ("TASK_STATE_UNSPECIFIED", Some("a2a_protocol_error")),
            ("completed", Some("a2a_protocol_error")),
            ("", Some("a2a_protocol_error")),
        ];
        for (state, want) in table {
            assert_eq!(state_end(state), want, "{state}");
            if let Some(reason) = want {
                assert!(END_REASONS.contains(&reason), "{reason} must replay");
            }
        }
    }

    #[test]
    fn artifacts_carry_exact_wire_lines() {
        let line = r#"{"envelope":{},"payload":"{\"a\":1}"}"#;
        let task = task_json(&TaskState {
            state: "TASK_STATE_WORKING",
            artifacts: vec![line.to_owned()],
        });
        assert_eq!(artifact_lines(&task), vec![line.to_owned()]);
    }
}
