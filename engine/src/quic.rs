//! QUIC transport for one SMESH (RFC-0006): the same signed JSON lines, over one
//! bidirectional QUIC stream per worker generation instead of a pipe.
//!
//! The coordinator creates a self-signed certificate per run and writes its DER to the
//! mesh's `quic_dir`. For each worker generation it binds a fresh endpoint on the
//! loopback address and starts the configured command with `SMESH_QUIC_CONNECT`,
//! `SMESH_QUIC_CERT` and `SMESH_QUIC_TOKEN` set. The command is normally
//! `smesh-evidence quic-bridge -- WORKER...`, which dials back, pins the exact
//! certificate, sends the token as its first line and then pipes lines between the
//! stream and the worker's stdin and stdout.
//!
//! The transport authenticates the channel, never a task: every message is still a signed
//! envelope that the receiver verifies. The token, the coordinator's signature over the
//! role and generation, only lets the coordinator drop a connection that is not the
//! generation it started.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::error::{Error, Result, fail};
use crate::mesh::MAX_LINE_BYTES;
use crate::state::read_bounded;

/// Server name in the coordinator's certificate.
pub const SERVER_NAME: &str = "smesh-coordinator";
/// ALPN protocol ID: the line protocol's contract version.
pub const ALPN: &[u8] = b"smesh-evidence/0.1";
/// Keep-alive while a worker computes without sending ([C]; below quinn's idle timeout).
const KEEP_ALIVE: Duration = Duration::from_secs(5);
/// Longest wait for the bridge's queued lines to be acknowledged after it finishes.
const DRAIN: Duration = Duration::from_secs(5);
const CERT_FILE: &str = "coordinator-cert.der";

/// What one worker generation's link produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Line(String),
    /// The link closed: the worker exited, was killed, or its stream ended.
    Closed,
    /// The link ended for a named reason (A2A: a remote task state, never a result).
    Ended(&'static str),
}

/// One event from worker generation `n`.
pub type Tagged = (usize, Event);

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls_error(e: &impl std::fmt::Display) -> Error {
    Error::new("quic_tls_invalid", e.to_string())
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new("quic_runtime_failed", e.to_string()))
}

/// The coordinator's side: a per-run certificate and one endpoint per worker generation.
#[derive(Debug)]
pub struct QuicServer {
    config: ServerConfig,
    cert_path: PathBuf,
}

impl QuicServer {
    /// Create the run's certificate and write its DER to `dir`.
    pub fn new(dir: &Path) -> Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .map_err(|e| tls_error(&e))?;
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        std::fs::create_dir_all(dir).or_else(|e| fail("quic_dir_unwritable", e.to_string()))?;
        let cert_path = dir.join(CERT_FILE);
        std::fs::write(&cert_path, cert.as_ref())
            .or_else(|e| fail("quic_dir_unwritable", e.to_string()))?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| tls_error(&e))?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|e| tls_error(&e))?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let crypto = QuicServerConfig::try_from(tls).map_err(|e| tls_error(&e))?;
        Ok(Self {
            config: ServerConfig::with_crypto(Arc::new(crypto)),
            cert_path,
        })
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    /// Bind one endpoint for one worker generation and serve it on its own thread. Lines
    /// arrive tagged on `inbound`; lines for the worker go on the returned sender, queued
    /// until the worker connects. A failed or finished stream reports `Event::Closed`.
    pub fn generation(
        &self,
        token: String,
        generation: usize,
        inbound: Sender<Tagged>,
    ) -> Result<(SocketAddr, UnboundedSender<String>)> {
        let (out_send, out_recv) = unbounded_channel();
        let (addr_send, addr_recv) = std::sync::mpsc::channel();
        let config = self.config.clone();
        let _server = std::thread::spawn(move || {
            let Ok(rt) = runtime() else {
                let _ = addr_send.send(None);
                return;
            };
            rt.block_on(async move {
                let bound = Endpoint::server(config, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
                let Ok(endpoint) = bound else {
                    let _ = addr_send.send(None);
                    return;
                };
                let _ = addr_send.send(endpoint.local_addr().ok());
                serve(&endpoint, &token, generation, &inbound, out_recv).await;
                let _ = inbound.send((generation, Event::Closed));
                endpoint.close(0u32.into(), b"done");
            });
        });
        match addr_recv.recv() {
            Ok(Some(addr)) => Ok((addr, out_send)),
            _ => fail("quic_bind_failed", "no loopback endpoint"),
        }
    }
}

/// Accept the first connection that presents `token`, then relay lines both ways.
async fn serve(
    endpoint: &Endpoint,
    token: &str,
    generation: usize,
    inbound: &Sender<Tagged>,
    mut outbound: UnboundedReceiver<String>,
) {
    let Some(incoming) = endpoint.accept().await else {
        return;
    };
    let Ok(connection) = incoming.await else {
        return;
    };
    let Ok((mut send, recv)) = connection.accept_bi().await else {
        return;
    };
    let mut reader = BufReader::new(recv);
    if read_line(&mut reader).await.as_deref() != Some(token) {
        connection.close(1u32.into(), b"token");
        return;
    }
    let _writer = tokio::spawn(async move {
        while let Some(line) = outbound.recv().await {
            let framed = format!("{line}\n");
            if send.write_all(framed.as_bytes()).await.is_err() {
                return;
            }
        }
        let _ = send.finish();
    });
    while let Some(line) = read_line(&mut reader).await {
        if inbound.send((generation, Event::Line(line))).is_err() {
            return;
        }
    }
}

/// One line without its terminator, at most `MAX_LINE_BYTES`; `None` at end of stream.
async fn read_line(reader: &mut BufReader<RecvStream>) -> Option<String> {
    let mut line = String::new();
    let read = (&mut *reader)
        .take(MAX_LINE_BYTES)
        .read_line(&mut line)
        .await;
    match read {
        Ok(n) if n > 0 => Some(line.trim_end().to_owned()),
        _ => None,
    }
}

/// The per-generation token: the coordinator's signature over role and generation, hex.
pub fn token(key: &SigningKey, role_id: &str, generation: usize) -> String {
    let message = format!("smesh-evidence.quic-token.v0.1\0{role_id}\0{generation}");
    key.sign(message.as_bytes())
        .to_bytes()
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// The presented chain is exactly the pinned certificate.
#[cfg(not(feature = "mutant-quic-pin-ignored"))]
fn pin_holds(pinned: &[u8], end_entity: &CertificateDer<'_>, rest: &[CertificateDer<'_>]) -> bool {
    rest.is_empty() && end_entity.as_ref() == pinned
}

/// Planted defect: any certificate is accepted (RFC-0006 SMEV-021).
#[cfg(feature = "mutant-quic-pin-ignored")]
fn pin_holds(
    _pinned: &[u8],
    _end_entity: &CertificateDer<'_>,
    _rest: &[CertificateDer<'_>],
) -> bool {
    true
}

/// Accepts exactly one certificate: the coordinator's, byte for byte.
#[derive(Debug)]
struct Pinned {
    cert: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if pin_holds(&self.cert, end_entity, intermediates) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn client_config(cert: Vec<u8>) -> Result<ClientConfig> {
    let provider = provider();
    let pinned = Pinned {
        cert,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls_error(&e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = QuicClientConfig::try_from(tls).map_err(|e| tls_error(&e))?;
    let mut transport = TransportConfig::default();
    let _ = transport.keep_alive_interval(Some(KEEP_ALIVE));
    let mut config = ClientConfig::new(Arc::new(crypto));
    let _ = config.transport_config(Arc::new(transport));
    Ok(config)
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).or_else(|_| fail("usage", format!("{name} is not set")))
}

/// `smesh-evidence quic-bridge -- WORKER...`: the worker host's end of the link.
pub fn bridge(args: &[String]) -> Result<String> {
    let command = match args.split_first() {
        Some((dash, rest)) if dash == "--" && !rest.is_empty() => rest.to_vec(),
        _ => {
            return fail(
                "usage",
                "usage: smesh-evidence quic-bridge -- WORKER COMMAND...",
            );
        }
    };
    let addr: SocketAddr = env("SMESH_QUIC_CONNECT")?
        .parse()
        .or_else(|_| fail("usage", "SMESH_QUIC_CONNECT is not an address"))?;
    let cert = read_bounded(Path::new(&env("SMESH_QUIC_CERT")?))?;
    let token = env("SMESH_QUIC_TOKEN")?;
    let config = client_config(cert)?;
    runtime()?.block_on(run_bridge(addr, config, token, command))?;
    Ok(String::new())
}

async fn run_bridge(
    addr: SocketAddr,
    config: ClientConfig,
    token: String,
    command: Vec<String>,
) -> Result<()> {
    let quic = |e: &dyn std::fmt::Display| Error::new("quic_connect_failed", e.to_string());
    let mut endpoint =
        Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(|e| quic(&e))?;
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(addr, SERVER_NAME)
        .map_err(|e| quic(&e))?
        .await
        .map_err(|e| quic(&e))?;
    let (mut send, recv) = connection.open_bi().await.map_err(|e| quic(&e))?;
    send.write_all(format!("{token}\n").as_bytes())
        .await
        .map_err(|e| quic(&e))?;
    let (program, rest) = command
        .split_first()
        .ok_or_else(|| Error::new("usage", "empty worker command"))?;
    let mut child = tokio::process::Command::new(program)
        .args(rest)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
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
    let _down = tokio::spawn(downstream(BufReader::new(recv), stdin));
    upstream(stdout, &mut send).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(DRAIN, send.stopped()).await;
    let _ = child.wait().await;
    connection.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(DRAIN, endpoint.wait_idle()).await;
    Ok(())
}

/// Coordinator to worker: stream lines into the worker's stdin until either side ends.
async fn downstream(mut reader: BufReader<RecvStream>, mut stdin: tokio::process::ChildStdin) {
    while let Some(line) = read_line(&mut reader).await {
        let framed = format!("{line}\n");
        if stdin.write_all(framed.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
            return;
        }
    }
}

/// Worker to coordinator: stdout lines onto the stream until the worker's stdout closes.
async fn upstream(stdout: tokio::process::ChildStdout, send: &mut SendStream) {
    let mut reader = BufReader::new(stdout);
    loop {
        let mut line = String::new();
        let read = (&mut reader)
            .take(MAX_LINE_BYTES)
            .read_line(&mut line)
            .await;
        if !matches!(read, Ok(n) if n > 0) || send.write_all(line.as_bytes()).await.is_err() {
            return;
        }
    }
}
