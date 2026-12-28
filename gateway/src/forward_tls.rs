// Copyright © 2026 Znewco, Inc. (d/b/a Zcash Open Development Lab)
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of ZODL OHTTP.
//
// ZODL OHTTP is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License,
// version 3 only, as published by the Free Software Foundation.
//
// ZODL OHTTP is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// Affero General Public License for more details.
//
// Commercial licensing: see COMMERCIAL-LICENSE.md.

//! TLS on the WRITE forwarding link (`write_forward.rs`): the forwarding client of a read origin
//! with an `https://` `REPLAY_WRITE_FORWARD_URL`, and the TLS listener of the receiving gateway
//! (`WRITE_FORWARD_TLS`), both rustls with its aws-lc-rs provider and that provider's default key
//! exchange groups, which offer the hybrid X25519MLKEM768 first. Both ends speak TLS 1.3 only,
//! agree on HTTP/2 by ALPN (`h2`), keep no session tickets and never send early data (a
//! replayable request is exactly what the link must not carry).
//!
//! **What "no connection" means with TLS.** The forwarding protocol decides a WRITE locally when
//! no connection could be opened, and fails it closed when a connection broke after the request
//! was sent (`write_forward.rs`). With TLS 1.3 the client's handshake is complete before the
//! server has checked the client certificate: the server's refusal (an alert) can arrive after
//! the client has written its request. So the connector does not hand a connection to the HTTP
//! client until the receiving gateway has spoken first: the HTTP/2 server preface (its SETTINGS
//! frame), which a receiving gateway sends unprompted once it has accepted the connection
//! (`server::serve_http2`). A TCP failure, a failed handshake (the server's certificate, the
//! client's certificate refused), ALPN other than `h2`, or no whole server preface within the
//! connect timeout (one budget for name resolution, TCP, the handshake and the preface) is an
//! error of the connector: the HTTP client reports it as a connect error,
//! and the read origin decides the WRITE itself, as it does when no TCP connection opens. The
//! bytes read are given back to the HTTP client before anything else ([`Prefixed`]).
//!
//! **The listener's modes** (`WRITE_FORWARD_TLS`):
//!
//! - `off` (the default): cleartext HTTP/2 only, as before.
//! - `optional`: TLS with a client certificate requested and verified when presented against
//!   `WRITE_FORWARD_TLS_CLIENT_CA_FILE` (one that does not verify fails the handshake, which the
//!   read origin sees as no connection); a TLS connection without one is served, and so is
//!   cleartext HTTP/2 on the same port (a connection is TLS when its first byte is a TLS
//!   handshake record). Every connection is counted with what was seen
//!   (`ohttp_write_forward_connections_total`), so the forwarders can be moved to TLS one at a
//!   time and the result observed before enforcing.
//! - `required`: TLS with a client certificate that verifies; a handshake without one fails. A
//!   cleartext connection is served, but every request on it gets a lasting decline (the read origin decides its WRITE itself and pauses
//!   forwarding), never a closed connection after its request was sent
//!   ([`ForwardTransport`]).
//!
//! Nothing runs without a valid forwarding secret (`X-Write-Forward-Secret`), in every mode: a
//! client certificate adds to it and does not replace it.
//!
//! The decoded private keys are wiped where this crate holds them; rustls and its provider keep
//! their own copy of each key for the life of the TLS configuration, which this crate cannot
//! wipe.
//!
//! Key material is read the way the gateway reads every secret: the private keys are `[secrets]`
//! entries (`REPLAY_WRITE_FORWARD_TLS_KEY`, `WRITE_FORWARD_TLS_KEY`: the DER key, base64, one line,
//! from a secret file), never the environment. Certificates and trust anchors are not secret:
//! settings naming PEM files (which may live next to the secrets). The files are read once, at
//! startup; `--check-config` checks the settings and decodes the keys but reads no file.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _, Result};
use hyper::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::NamedGroup;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tracing::{info, warn};

/// The one application protocol of the link.
pub const ALPN_H2: &[u8] = b"h2";

/// The largest certificate or trust anchor file read.
pub const MAX_PEM_FILE_BYTES: u64 = 256 * 1024;

/// The first byte of a TLS record carrying a handshake message (a ClientHello): how the
/// `optional` listener tells a TLS connection from cleartext HTTP/2 (whose preface starts
/// with `P`).
pub const TLS_HANDSHAKE_RECORD: u8 = 0x16;

/// The provider both ends use: rustls's aws-lc-rs provider with its default cipher suites and
/// key exchange groups (X25519MLKEM768 first, then the classical groups).
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    install_default_provider();
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The process default provider, which every rustls user that names no provider of its own
/// takes (the Redis store connections): rustls's aws-lc-rs provider with the classical key
/// exchange groups X25519, P-256 and P-384, in this order, and its default TLS 1.3 cipher
/// suites only (no TLS 1.2, whatever features rustls is built with).
pub fn process_default_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let provider = default_provider();
    rustls::crypto::CryptoProvider {
        cipher_suites: provider
            .cipher_suites
            .iter()
            .filter(|s| s.tls13().is_some())
            .copied()
            .collect(),
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..provider
    }
}

/// Install [`process_default_provider`] as the process default, once (and never over another
/// one already installed). Called by `main` at startup, before anything uses TLS, and wherever
/// this module builds a TLS configuration. `true` when this call or an earlier one installed it;
/// `false` when another provider was the process default first (for example one rustls
/// installed by itself for a configuration built before): `main` refuses to start then.
pub fn install_default_provider() -> bool {
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *INSTALLED.get_or_init(|| process_default_provider().install_default().is_ok())
}

/// The `group` label of a negotiated key exchange group: a fixed set of names.
pub fn group_label(group: Option<NamedGroup>) -> &'static str {
    match group {
        None => "-",
        Some(NamedGroup::X25519MLKEM768) => "x25519mlkem768",
        Some(NamedGroup::secp256r1MLKEM768) => "secp256r1mlkem768",
        Some(NamedGroup::MLKEM768) => "mlkem768",
        Some(NamedGroup::MLKEM1024) => "mlkem1024",
        Some(NamedGroup::X25519) => "x25519",
        Some(NamedGroup::secp256r1) => "secp256r1",
        Some(NamedGroup::secp384r1) => "secp384r1",
        Some(_) => "other",
    }
}

fn negotiated_group(conn: &rustls::CommonState) -> &'static str {
    group_label(conn.negotiated_key_exchange_group().map(|g| g.name()))
}

/// A private key from a secret setting: the DER encoding (PKCS#8, or SEC1 / PKCS#1), base64
/// (standard or URL-safe alphabet, padding optional) on one line, as a secret file holds it
/// (`openssl pkcs8 -topk8 -nocrypt -outform DER -in key.pem | base64 -w0`). Wiped when dropped;
/// never printed (its `Debug` names the setting only).
#[derive(Clone)]
pub struct KeySecret {
    setting: &'static str,
    value: zeroize::Zeroizing<String>,
}

impl fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeySecret({}, <redacted>)", self.setting)
    }
}

impl KeySecret {
    pub fn new(setting: &'static str, value: &str) -> Self {
        Self {
            setting,
            value: zeroize::Zeroizing::new(value.trim().to_string()),
        }
    }

    /// The key. Errors name the setting, never the value.
    pub fn decode(&self) -> Result<PrivateKeyDer<'static>> {
        use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
        use base64::engine::DecodePaddingMode;
        use base64::Engine;
        let config =
            GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
        let input = self.value.as_bytes();
        // Decoded into a buffer that is wiped when dropped, whatever happens next.
        let mut der = zeroize::Zeroizing::new(vec![0u8; input.len() / 4 * 3 + 3]);
        let len = [&base64::alphabet::STANDARD, &base64::alphabet::URL_SAFE]
            .into_iter()
            .find_map(|alphabet| {
                GeneralPurpose::new(alphabet, config)
                    .decode_slice(input, &mut der[..])
                    .ok()
            })
            .ok_or_else(|| {
                anyhow!(
                    "{}: not base64 (the DER private key, base64 on one line)",
                    self.setting
                )
            })?;
        // Checked on the wiped buffer first; only a key that parses leaves it (moved, not
        // copied), to be handed to rustls.
        if PrivateKeyDer::try_from(&der[..len]).is_err() {
            bail!(
                "{}: not a DER private key (PKCS#8, SEC1 or PKCS#1)",
                self.setting
            );
        }
        der[len..].fill(0);
        der.truncate(len);
        PrivateKeyDer::try_from(std::mem::take(&mut *der))
            .map_err(|_| anyhow!("{}: not a DER private key", self.setting))
    }

    /// Whether the key decodes; the decoded copy is wiped.
    pub fn check(&self) -> Result<()> {
        use zeroize::Zeroize;
        self.decode().map(|mut key| key.zeroize())
    }
}

/// The bytes of a certificate or trust anchor file named by `setting`: a regular file of at most
/// [`MAX_PEM_FILE_BYTES`] (opened non-blocking, so a FIFO cannot hold the startup).
fn read_pem_file(setting: &str, path: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let f = options
        .open(path)
        .map_err(|e| anyhow!("{setting}: {path}: {}", e.kind()))?;
    let meta = f
        .metadata()
        .map_err(|e| anyhow!("{setting}: {path}: {}", e.kind()))?;
    if !meta.is_file() {
        bail!("{setting}: {path} is not a regular file");
    }
    let mut bytes = Vec::new();
    f.take(MAX_PEM_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow!("{setting}: {path}: {}", e.kind()))?;
    if bytes.len() as u64 > MAX_PEM_FILE_BYTES {
        bail!("{setting}: {path} is larger than {MAX_PEM_FILE_BYTES} bytes");
    }
    Ok(bytes)
}

/// The certificates of the PEM file `path` (at least one).
pub fn load_certs(setting: &str, path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pem = read_pem_file(setting, path)?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("{setting}: {path}: not a PEM certificate file ({e})"))?;
    if certs.is_empty() {
        bail!("{setting}: {path} holds no certificate");
    }
    Ok(certs)
}

/// The trust anchors of the PEM file `path` (at least one; every certificate must be usable).
pub fn load_roots(setting: &str, path: &str) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in load_certs(setting, path)? {
        roots.add(cert).map_err(|e| {
            anyhow!("{setting}: {path}: a certificate is not a usable trust anchor ({e})")
        })?;
    }
    Ok(roots)
}

// ---------------------------------------------------------------------------------------------
// The forwarding client.

/// `REPLAY_WRITE_FORWARD_TLS_*` of a read origin with an `https://` forward URL.
#[derive(Clone, Debug)]
pub struct ClientTlsSettings {
    /// `REPLAY_WRITE_FORWARD_TLS_CA_FILE`: the trust anchors of the receiving gateway's
    /// certificate (PEM).
    pub ca_file: String,
    /// `REPLAY_WRITE_FORWARD_TLS_SERVER_NAME`: the name its certificate is checked for (default:
    /// the URL's host).
    pub server_name: Option<String>,
    /// `REPLAY_WRITE_FORWARD_TLS_CERT_FILE`: this origin's certificate chain (PEM), with
    /// `key`.
    pub cert_file: Option<String>,
    /// `REPLAY_WRITE_FORWARD_TLS_KEY`: its private key.
    pub key: Option<KeySecret>,
}

impl ClientTlsSettings {
    /// The checks that need no file: the certificate and key go together, the key decodes, the
    /// server name is one (`url_host` when no override is set).
    pub fn check(&self, url_host: &str) -> Result<()> {
        self.name(url_host)?;
        match (&self.cert_file, &self.key) {
            (Some(_), Some(key)) => key.check(),
            (None, None) => Ok(()),
            (Some(_), None) => bail!(
                "REPLAY_WRITE_FORWARD_TLS_CERT_FILE is set but REPLAY_WRITE_FORWARD_TLS_KEY is not"
            ),
            (None, Some(_)) => bail!(
                "REPLAY_WRITE_FORWARD_TLS_KEY is set but REPLAY_WRITE_FORWARD_TLS_CERT_FILE is not"
            ),
        }
    }

    /// The server name is one (`url_host` when no override is set).
    pub fn check_name(&self, url_host: &str) -> Result<()> {
        self.name(url_host).map(drop)
    }

    fn name(&self, url_host: &str) -> Result<ServerName<'static>> {
        let (setting, raw) = match &self.server_name {
            Some(n) => ("REPLAY_WRITE_FORWARD_TLS_SERVER_NAME", n.as_str()),
            None => ("REPLAY_WRITE_FORWARD_URL", url_host),
        };
        let raw = raw.trim_start_matches('[').trim_end_matches(']');
        ServerName::try_from(raw.to_string())
            .map_err(|_| anyhow!("{setting}: not a DNS name or IP address to check the receiving gateway's certificate for"))
    }

    /// The client configuration (reads the files).
    pub fn load(&self, url_host: &str) -> Result<ForwardTlsClient> {
        self.check(url_host)?;
        let roots = load_roots("REPLAY_WRITE_FORWARD_TLS_CA_FILE", &self.ca_file)?;
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("the TLS 1.3 client configuration")?
            .with_root_certificates(roots);
        let mut config = match (&self.cert_file, &self.key) {
            (Some(cert_file), Some(key)) => builder
                .with_client_auth_cert(
                    load_certs("REPLAY_WRITE_FORWARD_TLS_CERT_FILE", cert_file)?,
                    key.decode()?,
                )
                .map_err(|e| {
                    anyhow!(
                        "REPLAY_WRITE_FORWARD_TLS_CERT_FILE / REPLAY_WRITE_FORWARD_TLS_KEY: {e}"
                    )
                })?,
            _ => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        // Every connection is a full handshake (the link keeps one connection open anyway), and
        // never early data.
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        Ok(ForwardTlsClient {
            config: Arc::new(config),
            server_name: self.name(url_host)?,
            client_auth: self.cert_file.is_some(),
        })
    }
}

/// A loaded client configuration.
pub struct ForwardTlsClient {
    config: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
    client_auth: bool,
}

impl fmt::Debug for ForwardTlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardTlsClient")
            .field("server_name", &self.server_name)
            .field("client_auth", &self.client_auth)
            .finish()
    }
}

/// Why opening a connection failed (`ohttp_write_forward_client_connections_total{result}`).
#[derive(Debug)]
enum DialError {
    /// The TLS handshake failed at this end (the receiving gateway's certificate, no common
    /// parameters, a broken handshake) or ALPN did not agree on `h2`.
    Handshake(io::Error),
    /// The handshake completed here but the receiving gateway did not accept the connection
    /// (an alert or a close instead of its HTTP/2 preface: typically this origin's certificate).
    Refused(io::Error),
}

/// The connector of the forwarding client: TCP (`HttpConnector`, its connect timeout and
/// `TCP_NODELAY` as before), then for an `https://` URL the TLS handshake and the receiving
/// gateway's HTTP/2 preface (module docs), the whole TLS connection within the connect timeout.
/// Any failure is an error here, which the HTTP client reports as a connect error.
#[derive(Clone)]
pub struct ForwardConnector {
    http: HttpConnector,
    tls: Option<Arc<ForwardTlsClient>>,
    connect_timeout: Duration,
    network: Arc<str>,
}

impl ForwardConnector {
    pub fn new(
        connect_timeout: Duration,
        tls: Option<Arc<ForwardTlsClient>>,
        network: &str,
    ) -> Self {
        let mut http = HttpConnector::new();
        http.set_connect_timeout(Some(connect_timeout));
        http.set_nodelay(true);
        // The scheme is checked when the URL is parsed; `https` is ours to handle.
        http.enforce_http(false);
        Self {
            http,
            tls,
            connect_timeout,
            network: Arc::from(network),
        }
    }

    fn transport(&self) -> &'static str {
        if self.tls.is_some() {
            "tls"
        } else {
            "plain"
        }
    }
}

impl tower::Service<Uri> for ForwardConnector {
    type Response = TokioIo<ForwardStream>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        tower::Service::<Uri>::poll_ready(&mut self.http, cx).map_err(Into::into)
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        // The scheme and the TLS configuration go together (`ForwardConfig` builds both from the
        // URL): anything else is refused, never sent another way.
        if (dst.scheme_str() == Some("https")) != self.tls.is_some() {
            return Box::pin(std::future::ready(Err(io::Error::other(
                "the forward URL's scheme does not match the forwarding client's TLS configuration",
            )
            .into())));
        }
        let connecting = tower::Service::<Uri>::call(&mut self.http, dst);
        let tls = self.tls.clone();
        // With TLS one budget for the whole connection: name resolution, TCP, the handshake and
        // the receiving gateway's preface.
        let deadline = tokio::time::Instant::now() + self.connect_timeout;
        let network = self.network.clone();
        let transport = self.transport();
        Box::pin(async move {
            let record = |result: &str, group: &str| {
                crate::health::record_write_forward_client_connection(
                    &network, transport, result, group,
                );
            };
            let Some(tls) = tls else {
                // Cleartext: as before (the connector's own timeout per connect attempt).
                return match connecting.await {
                    Ok(io) => {
                        record("ok", "-");
                        Ok(TokioIo::new(ForwardStream::Plain(io.into_inner())))
                    }
                    Err(e) => {
                        record("tcp_failed", "-");
                        Err(e.into())
                    }
                };
            };
            // TLS: the name resolution and the TCP connect within the one budget too.
            let tcp = match tokio::time::timeout_at(deadline, connecting).await {
                Ok(Ok(io)) => io.into_inner(),
                Ok(Err(e)) => {
                    record("tcp_failed", "-");
                    return Err(e.into());
                }
                Err(_) => {
                    record("tcp_failed", "-");
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no TCP connection to the receiving gateway within the connect timeout",
                    )
                    .into());
                }
            };
            match tokio::time::timeout_at(deadline, establish(&tls, tcp)).await {
                Ok(Ok((stream, group))) => {
                    record("ok", group);
                    Ok(TokioIo::new(ForwardStream::Tls(Box::new(stream))))
                }
                Ok(Err(DialError::Handshake(e))) => {
                    record("handshake_failed", "-");
                    if crate::health::warn_due(&network, "write_forward_tls_handshake") {
                        warn!(network = %network, error = %e, "TLS handshake with the receiving gateway failed: WRITEs are decided here");
                    }
                    Err(e.into())
                }
                Ok(Err(DialError::Refused(e))) => {
                    record("refused", "-");
                    if crate::health::warn_due(&network, "write_forward_tls_client_refused") {
                        warn!(network = %network, error = %e, "The receiving gateway did not accept the TLS connection (typically this origin's client certificate): WRITEs are decided here");
                    }
                    Err(e.into())
                }
                Err(_) => {
                    record("timeout", "-");
                    if crate::health::warn_due(&network, "write_forward_tls_timeout") {
                        warn!(network = %network, "No TLS connection to the receiving gateway within the connect timeout: WRITEs are decided here");
                    }
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TLS connection to the receiving gateway timed out",
                    )
                    .into())
                }
            }
        })
    }
}

/// The TLS handshake, then the receiving gateway's first bytes (module docs).
async fn establish(
    tls: &ForwardTlsClient,
    tcp: TcpStream,
) -> std::result::Result<
    (
        Prefixed<tokio_rustls::client::TlsStream<TcpStream>>,
        &'static str,
    ),
    DialError,
> {
    let connector = tokio_rustls::TlsConnector::from(tls.config.clone());
    let mut stream = connector
        .connect(tls.server_name.clone(), tcp)
        .await
        .map_err(DialError::Handshake)?;
    let (_, conn) = stream.get_ref();
    if conn.alpn_protocol() != Some(ALPN_H2) {
        return Err(DialError::Handshake(io::Error::other(
            "the receiving gateway did not agree on HTTP/2 (ALPN h2)",
        )));
    }
    let group = negotiated_group(conn);
    let first = read_server_preface(&mut stream).await?;
    Ok((Prefixed::new(first, stream), group))
}

/// The HTTP/2 frame header: 24-bit length, type, flags, 31-bit stream id.
const FRAME_HEADER_LEN: usize = 9;
/// The SETTINGS frame type, and its ACK flag (RFC 9113 section 6.5).
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_ACK: u8 = 0x1;
/// The largest SETTINGS frame accepted as a server preface: the default `SETTINGS_MAX_FRAME_SIZE`
/// (a server's first frame cannot be larger before the client has said otherwise).
const MAX_PREFACE_PAYLOAD: usize = 16_384;

/// Read the receiving gateway's HTTP/2 server preface, a whole SETTINGS frame (not an ACK, on
/// stream 0, a payload of 6-byte entries), and return every byte read (the frame and whatever
/// followed it in the same reads), to be given back to the HTTP client first. A close, an error
/// (a TLS alert: the client certificate refused) or anything that is not that frame is
/// `Refused`. The caller bounds the time.
async fn read_server_preface<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> std::result::Result<Vec<u8>, DialError> {
    let refused = |what: &str| DialError::Refused(io::Error::other(what.to_string()));
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut need = FRAME_HEADER_LEN;
    loop {
        while buf.len() < need {
            let n = stream.read(&mut chunk).await.map_err(DialError::Refused)?;
            if n == 0 {
                return Err(DialError::Refused(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the receiving gateway closed the connection before its HTTP/2 preface",
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        if need > FRAME_HEADER_LEN {
            return Ok(buf);
        }
        let length = usize::from(buf[0]) << 16 | usize::from(buf[1]) << 8 | usize::from(buf[2]);
        let (kind, flags) = (buf[3], buf[4]);
        let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
        if kind != FRAME_SETTINGS
            || flags & FLAG_ACK != 0
            || stream_id != 0
            || length % 6 != 0
            || length > MAX_PREFACE_PAYLOAD
        {
            return Err(refused(
                "the receiving gateway's first bytes are not an HTTP/2 server preface",
            ));
        }
        need = FRAME_HEADER_LEN + length;
        if buf.len() >= need {
            return Ok(buf);
        }
    }
}

/// A connection of the forwarding client.
pub enum ForwardStream {
    Plain(TcpStream),
    Tls(Box<Prefixed<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl Connection for ForwardStream {
    fn connected(&self) -> Connected {
        match self {
            ForwardStream::Plain(s) => s.connected(),
            ForwardStream::Tls(s) => s.inner.get_ref().0.connected().negotiated_h2(),
        }
    }
}

impl AsyncRead for ForwardStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ForwardStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ForwardStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ForwardStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ForwardStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ForwardStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ForwardStream::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            ForwardStream::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            ForwardStream::Plain(s) => s.is_write_vectored(),
            ForwardStream::Tls(s) => s.inner.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ForwardStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ForwardStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ForwardStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ForwardStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A stream whose first bytes were already read: `prefix` is returned before anything else.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------------------------
// The receiving gateway's listener.

/// `WRITE_FORWARD_TLS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerMode {
    Off,
    Optional,
    Required,
}

impl ListenerMode {
    /// Unset or empty: `off`.
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.map(str::trim).unwrap_or("") {
            "" | "off" => Ok(Self::Off),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            other => bail!(
                "WRITE_FORWARD_TLS must be off, optional or required, got '{}'",
                other.chars().take(32).collect::<String>()
            ),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }
}

/// `WRITE_FORWARD_TLS_*` of a receiving gateway whose `WRITE_FORWARD_TLS` is not `off`.
#[derive(Clone, Debug)]
pub struct ServerTlsSettings {
    pub mode: ListenerMode,
    /// `WRITE_FORWARD_TLS_CERT_FILE`: the listener's certificate chain (PEM).
    pub cert_file: String,
    /// `WRITE_FORWARD_TLS_KEY`: its private key (`None` while the secrets are not read).
    pub key: Option<KeySecret>,
    /// `WRITE_FORWARD_TLS_CLIENT_CA_FILE`: the trust anchors of the read origins' client
    /// certificates (PEM).
    pub client_ca_file: String,
}

impl ServerTlsSettings {
    /// The checks that need no file: the key is there and decodes.
    pub fn check(&self) -> Result<()> {
        match &self.key {
            Some(key) => key.check(),
            None => bail!(
                "WRITE_FORWARD_TLS is {} but WRITE_FORWARD_TLS_KEY is not set",
                self.mode.label()
            ),
        }
    }

    /// The listener's configuration (reads the files).
    pub fn load(&self, network: &str) -> Result<ForwardTlsServer> {
        self.check()?;
        let chain = load_certs("WRITE_FORWARD_TLS_CERT_FILE", &self.cert_file)?;
        let roots = load_roots("WRITE_FORWARD_TLS_CLIENT_CA_FILE", &self.client_ca_file)?;
        let provider = provider();
        // The chain is verified in the handshake in both modes; `optional` also accepts a
        // handshake without a certificate.
        let builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        let builder = match self.mode {
            ListenerMode::Required => builder,
            ListenerMode::Optional => builder.allow_unauthenticated(),
            ListenerMode::Off => bail!("WRITE_FORWARD_TLS is off: no TLS listener to load"),
        };
        let verifier = builder
            .build()
            .map_err(|e| anyhow!("WRITE_FORWARD_TLS_CLIENT_CA_FILE: {e}"))?;
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("the TLS 1.3 server configuration")?
            .with_client_cert_verifier(verifier)
            // The key is decoded last, straight into the configuration.
            .with_single_cert(chain, self.key.as_ref().expect("checked").decode()?)
            .map_err(|e| anyhow!("WRITE_FORWARD_TLS_CERT_FILE / WRITE_FORWARD_TLS_KEY: {e}"))?;
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        // No resumption: every connection's client certificate is checked by a full handshake.
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(ForwardTlsServer {
            mode: self.mode,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            network: network.to_string(),
        })
    }
}

/// What a connection's client certificate was (`client_cert` label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientCert {
    /// Presented and verified against the client trust anchors.
    Verified,
    /// None presented.
    Missing,
    /// Presented, does not verify (unknown issuer, expired, wrong usage).
    Invalid,
    /// A cleartext HTTP/2 connection.
    Plaintext,
    /// The TLS handshake failed for another reason, or did not complete in time.
    Failed,
    /// Not a byte before the connection closed or the deadline (a port probe).
    None,
}

impl ClientCert {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::Plaintext => "plaintext",
            Self::Failed => "failed",
            Self::None => "none",
        }
    }
}

/// What the listener does with a connection (`result` label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Served.
    Accepted,
    /// Closed without being served: no bytes, a failed or timed-out handshake (a certificate
    /// refused included), no ALPN `h2`, or no valid HTTP/2 client preface in time.
    Refused,
    /// Served with a lasting decline on every request (cleartext in `required` mode).
    Declined,
}

impl Admission {
    pub fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::Declined => "declined",
        }
    }
}

/// A loaded listener configuration.
pub struct ForwardTlsServer {
    mode: ListenerMode,
    acceptor: tokio_rustls::TlsAcceptor,
    network: String,
}

/// How a request reached a listener with `WRITE_FORWARD_TLS` set, on each of its requests: the
/// receiving handler of a `required` listener runs only requests marked `Tls` with a verified
/// client certificate and answers anything else with `403` and a lasting decline, whatever its
/// forwarding secret. A request without the mark is never taken for TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardTransport {
    /// A TLS connection whose handshake the listener accepted; `client_verified`: with a client
    /// certificate that verified.
    Tls { client_verified: bool },
    /// Cleartext HTTP/2.
    Cleartext,
}

impl ForwardTransport {
    /// Whether a listener runs a request that came over `transport`: with `require_tls`
    /// (`required` mode) only one marked `Tls` with a verified client certificate; otherwise
    /// any. The forwarding secret is checked separately, in every mode.
    pub fn admits(require_tls: bool, transport: Option<ForwardTransport>) -> bool {
        !require_tls
            || transport
                == Some(ForwardTransport::Tls {
                    client_verified: true,
                })
    }
}

impl fmt::Debug for ForwardTlsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardTlsServer")
            .field("mode", &self.mode)
            .finish()
    }
}

impl ForwardTlsServer {
    pub fn mode(&self) -> ListenerMode {
        self.mode
    }

    /// Count one connection (`ohttp_write_forward_connections_total`).
    pub fn record(&self, cert: ClientCert, group: &str, admission: Admission) {
        crate::health::record_write_forward_connection(
            &self.network,
            self.mode.label(),
            cert.label(),
            group,
            admission.label(),
        );
    }

    /// The TLS handshake of an accepted connection whose first byte is a TLS handshake record,
    /// and the verdict on its client certificate; `None` when it is refused (counted and
    /// logged here). The caller bounds the time.
    pub async fn accept(
        &self,
        tcp: TcpStream,
        peer: std::net::SocketAddr,
    ) -> Option<(
        tokio_rustls::server::TlsStream<TcpStream>,
        ClientCert,
        &'static str,
    )> {
        let stream = match self.acceptor.accept(tcp).await {
            Ok(s) => s,
            Err(e) => {
                let cert = match e
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                {
                    Some(rustls::Error::NoCertificatesPresented) => ClientCert::Missing,
                    Some(rustls::Error::InvalidCertificate(_)) => ClientCert::Invalid,
                    _ => ClientCert::Failed,
                };
                self.record(cert, "-", Admission::Refused);
                if crate::health::warn_due(&self.network, "write_forward_tls_listener_refused") {
                    warn!(network = %self.network, peer = %peer, client_cert = cert.label(), error = %e, "Forwarded-WRITE TLS connection refused");
                }
                return None;
            }
        };
        let (_, conn) = stream.get_ref();
        let group = negotiated_group(conn);
        // The handshake verified any certificate presented (it fails otherwise, above).
        let cert = match conn.peer_certificates() {
            None | Some([]) => ClientCert::Missing,
            Some(_) => ClientCert::Verified,
        };
        // `required`: the handshake already refused anything but a verified certificate; kept
        // as a second line of defence.
        if self.mode == ListenerMode::Required && cert != ClientCert::Verified {
            self.record(cert, group, Admission::Refused);
            if crate::health::warn_due(&self.network, "write_forward_tls_unverified") {
                warn!(network = %self.network, peer = %peer, client_cert = cert.label(), "Forwarded-WRITE TLS connection without a verified client certificate refused");
            }
            return None;
        }
        if stream.get_ref().1.alpn_protocol() != Some(ALPN_H2) {
            self.record(cert, group, Admission::Refused);
            if crate::health::warn_due(&self.network, "write_forward_tls_alpn") {
                warn!(network = %self.network, peer = %peer, "Forwarded-WRITE TLS connection without ALPN h2 refused");
            }
            return None;
        }
        // Counted (and logged) by the caller once the client preface is there
        // (`admitted`): a handshake alone is not a forwarder.
        Some((stream, cert, group))
    }

    /// Count (and log) a TLS connection after its handshake: `accepted` once its HTTP/2 client
    /// preface arrived, `refused` when it did not in time.
    pub fn admitted(
        &self,
        peer: std::net::SocketAddr,
        cert: ClientCert,
        group: &'static str,
        preface: bool,
    ) {
        if !preface {
            self.record(cert, group, Admission::Refused);
            return;
        }
        self.record(cert, group, Admission::Accepted);
        // Each kind rate-limited under its own key (the counter has every connection).
        if cert == ClientCert::Verified {
            if crate::health::warn_due(&self.network, "write_forward_tls_verified_accepted") {
                info!(network = %self.network, peer = %peer, mode = self.mode.label(), group, "Forwarded-WRITE TLS connection accepted (client certificate verified)");
            }
        } else if crate::health::warn_due(&self.network, "write_forward_tls_unverified_accepted") {
            info!(network = %self.network, peer = %peer, mode = self.mode.label(), client_cert = cert.label(), group, "Forwarded-WRITE TLS connection accepted without a client certificate");
        }
    }
}

/// The HTTP/2 client connection preface's fixed part (RFC 9113 section 3.4), which a client's
/// SETTINGS frame follows.
pub const CLIENT_PREFACE_MAGIC: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A stream that tells whether its first bytes are the HTTP/2 client preface: the fixed part and
/// the whole SETTINGS frame after it (`server::serve_http2`, a listener with TLS set), or
/// something else.
pub struct PrefaceWatch<S> {
    inner: S,
    /// The bytes read so far, until a verdict.
    seen: Vec<u8>,
    done: bool,
    signal: Arc<PrefaceSignal>,
}

/// What a [`PrefaceWatch`] has seen of the client preface, and its notification.
pub struct PrefaceSignal {
    /// `PREFACE_PENDING`, `PREFACE_COMPLETE` or `PREFACE_WRONG`.
    state: std::sync::atomic::AtomicU8,
    notify: tokio::sync::Notify,
}

const PREFACE_PENDING: u8 = 0;
const PREFACE_COMPLETE: u8 = 1;
const PREFACE_WRONG: u8 = 2;

impl PrefaceSignal {
    /// Whether the whole client preface has been read.
    pub fn complete(&self) -> bool {
        self.state.load(Ordering::Acquire) == PREFACE_COMPLETE
    }

    /// Wait for the verdict on the client's first bytes: `true` for the whole client preface,
    /// `false` for anything else (forever while neither has been read).
    pub async fn wait(&self) -> bool {
        loop {
            match self.state.load(Ordering::Acquire) {
                PREFACE_PENDING => self.notify.notified().await,
                state => return state == PREFACE_COMPLETE,
            }
        }
    }

    fn settle(&self, complete: bool) {
        let state = if complete {
            PREFACE_COMPLETE
        } else {
            PREFACE_WRONG
        };
        self.state.store(state, Ordering::Release);
        self.notify.notify_one();
    }
}

/// The verdict on the bytes a client sent first: the preface is there, incomplete so far, or
/// something else.
fn client_preface(seen: &[u8]) -> Option<bool> {
    let magic = CLIENT_PREFACE_MAGIC.len();
    let n = seen.len().min(magic);
    if seen[..n] != CLIENT_PREFACE_MAGIC[..n] {
        return Some(false);
    }
    if seen.len() < magic + FRAME_HEADER_LEN {
        return None;
    }
    let h = &seen[magic..magic + FRAME_HEADER_LEN];
    let length = usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]);
    let stream_id = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
    if h[3] != FRAME_SETTINGS
        || h[4] & FLAG_ACK != 0
        || stream_id != 0
        || length % 6 != 0
        || length > MAX_PREFACE_PAYLOAD
    {
        return Some(false);
    }
    if seen.len() < magic + FRAME_HEADER_LEN + length {
        return None;
    }
    Some(true)
}

impl<S> PrefaceWatch<S> {
    pub fn new(inner: S) -> (Self, Arc<PrefaceSignal>) {
        let signal = Arc::new(PrefaceSignal {
            state: std::sync::atomic::AtomicU8::new(PREFACE_PENDING),
            notify: tokio::sync::Notify::new(),
        });
        (
            Self {
                inner,
                seen: Vec::new(),
                done: false,
                signal: signal.clone(),
            },
            signal,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefaceWatch<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        // Watched until a verdict; then nothing more is kept.
        if !this.done && matches!(r, Poll::Ready(Ok(()))) {
            let read = &buf.filled()[before..];
            let limit = CLIENT_PREFACE_MAGIC.len() + FRAME_HEADER_LEN + MAX_PREFACE_PAYLOAD;
            let take = read.len().min(limit.saturating_sub(this.seen.len()));
            this.seen.extend_from_slice(&read[..take]);
            if let Some(verdict) = client_preface(&this.seen) {
                this.done = true;
                this.seen = Vec::new();
                this.signal.settle(verdict);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefaceWatch<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "forward_tls_tests.rs"]
pub(crate) mod tests;
