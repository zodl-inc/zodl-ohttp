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

//! Post-quantum key exchange towards upstreams.
//!
//! The upstream clients (`hyper-tls` over OpenSSL with its default groups) offer the hybrid
//! group X25519MLKEM768 first; the server picks the group, so a classical one is agreed with a
//! server that has no hybrid group (or prefers a classical one). That stays as it is. This
//! module adds:
//!
//! - [`probe_addrs`]: one handshake configured exactly as the default backend client's
//!   (native-tls over OpenSSL: the same method, TLS 1.2 or later, OpenSSL's default groups, the
//!   same roots, no ALPN; [`request_like_builder`]), so its ClientHello is the one a request
//!   connection sends and nothing tells a probe from a request. The certificate is verified for
//!   the host name as for every backend connection. The group it agrees on is the verdict:
//!   [`ProbeOutcome::Pq`] for a hybrid group, [`ProbeOutcome::Classic`] for a classical group or
//!   TLS 1.2. A TLS 1.2 result cannot be forced on a server that speaks TLS 1.3: the
//!   ClientHello offers TLS 1.3, and OpenSSL refuses a TLS 1.2 ServerHello that carries the
//!   downgrade sentinel of RFC 8446 section 4.1.3 (and the Finished messages cover the
//!   ClientHello), so a completed, verified TLS 1.2 handshake comes from a server without
//!   TLS 1.3. Everything else (no connection, a timeout, a reset, an alert, a certificate that
//!   does not verify) is [`ProbeOutcome::Unknown`]: nothing unauthenticated decides anything.
//!   Nothing is sent after the handshake.
//! - [`PqHttpsConnector`]: an HTTPS connector that offers only the hybrid groups, for
//!   integrations with `require_pq` (`BACKENDS_REQUIRE_PQ`). A server without one is not
//!   connected to.
//!
//! Every context here starts from [`request_like_builder`]: the roots native-tls loads, found
//! with the same crate and version (`openssl-probe`, its `probe`), with OpenSSL's chain and host
//! name verification on.
//!
//! The hybrid groups need OpenSSL 3.5 or later. With an older one [`hybrid_groups_supported`]
//! is false: the probe answers [`ProbeOutcome::Unsupported`] (and says so once in the log) and a
//! `require_pq` integration is a startup error.

use hyper::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use openssl::error::ErrorStack;
use openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslRef, SslVersion};
use openssl::x509::X509VerifyResult;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_openssl::SslStream;
use tracing::warn;

/// The groups a [`PqHttpsConnector`] offers, in order: hybrids of ML-KEM with a classical group
/// only.
pub const HYBRID_GROUPS: &str = "X25519MLKEM768:SecP384r1MLKEM1024";

/// The TLS group code points that carry ML-KEM: SecP256r1MLKEM768, X25519MLKEM768,
/// SecP384r1MLKEM1024 and the pure ML-KEM groups (IANA TLS Supported Groups).
const PQ_GROUP_IDS: &[i64] = &[0x11eb, 0x11ec, 0x11ed, 0x0200, 0x0201, 0x0202];

/// Addresses of one name a probe tries at most (in the resolver's order, as a request
/// connection does); the first that completes a handshake decides.
const MAX_PROBE_ADDRESSES: usize = 16;
/// The shortest wait per address for its connect and handshake (a blackholed address or a
/// stalled server costs at most this, or its share of what is left, before the next one).
const MIN_CONNECT_WAIT: Duration = Duration::from_millis(300);

/// The NIDs of the classical TLS 1.3 groups (X25519, X448, P-256, P-384, P-521, the FFDHE
/// groups): only these read as classical; a group the library reports otherwise is unknown.
const CLASSICAL_GROUP_NIDS: &[i64] = &[1034, 1035, 415, 715, 716, 1126, 1127, 1128, 1129, 1130];

/// What one probe of a server found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// A request-like handshake with the certificate verified agreed on a hybrid group.
    Pq,
    /// A request-like handshake with the certificate verified agreed on a classical group or
    /// on TLS 1.2.
    Classic,
    /// Nothing authenticated was learned.
    Unknown,
    /// This build's TLS library has no hybrid group: nothing can be learned.
    Unsupported,
    /// The probe did not get to resolve the host in time (every resolver slot it may use was
    /// taken): it did not run, and nothing is charged for it.
    NotRun,
}

impl ProbeOutcome {
    /// The `result` metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeOutcome::Pq => "pq",
            ProbeOutcome::Classic => "classic",
            ProbeOutcome::Unknown => "unknown",
            ProbeOutcome::Unsupported => "unsupported",
            ProbeOutcome::NotRun => "not_run",
        }
    }
}

/// The roots, found as native-tls finds them: its own call (`openssl_probe::probe`) of the
/// same version of the crate (one `openssl-probe` for both in the lock file; a test checks it).
static ROOTS: LazyLock<openssl_probe::ProbeResult> = LazyLock::new(openssl_probe::probe);

/// Where the roots come from: the file and the directories `openssl-probe` found.
#[allow(dead_code, reason = "library API, unused by the binary")]
pub fn root_locations() -> (Option<std::path::PathBuf>, Vec<std::path::PathBuf>) {
    (ROOTS.cert_file.clone(), ROOTS.cert_dir.clone())
}

/// A client context built as native-tls 0.2 builds the default backend client's (`hyper-tls`'s
/// `native_tls::TlsConnector::new()`): `SslConnector::builder(SslMethod::tls())`, the roots of
/// [`ROOTS`] loaded one by one (an error on one does not prevent the others), TLS 1.2 or later,
/// no ALPN; certificate and host name verification on (`into_ssl` sets the expected host or
/// address).
pub fn request_like_builder() -> Result<SslConnectorBuilder, ErrorStack> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    if let Some(file) = &ROOTS.cert_file {
        let _ = builder.load_verify_locations(Some(file), None);
    }
    for dir in &ROOTS.cert_dir {
        let _ = builder.load_verify_locations(None, Some(dir));
    }
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(None)?;
    Ok(builder)
}

/// [`request_like_builder`] offering TLS 1.3 with the hybrid groups only.
fn hybrid_builder() -> Result<SslConnectorBuilder, ErrorStack> {
    let mut builder = request_like_builder()?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    // Refused by a library that does not know one of the groups.
    builder.set_groups_list(HYBRID_GROUPS)?;
    Ok(builder)
}

/// Whether the linked TLS library implements [`HYBRID_GROUPS`].
pub fn hybrid_groups_supported() -> bool {
    ProbeTls::system().is_some()
}

/// The client context of a probe.
pub struct ProbeTls {
    request_like: SslConnector,
}

impl ProbeTls {
    /// The probe's context with the system roots, built once; `None` when the TLS library has
    /// no hybrid group (logged once): then a probe could never agree on one.
    pub fn system() -> Option<&'static ProbeTls> {
        static TLS: OnceLock<Option<ProbeTls>> = OnceLock::new();
        TLS.get_or_init(|| match Self::build(&[]) {
            Ok(tls) => Some(tls),
            Err(_) => {
                warn!(
                    groups = HYBRID_GROUPS,
                    "The TLS library of this build has no hybrid key exchange group: upstreams are not probed for post-quantum support"
                );
                None
            }
        })
        .as_ref()
    }

    /// A context that also trusts `roots` (tests: local servers' self-signed certificates).
    #[cfg(test)]
    pub fn with_roots(roots: &[openssl::x509::X509]) -> Result<Self, ErrorStack> {
        Self::build(roots)
    }

    fn build(roots: &[openssl::x509::X509]) -> Result<Self, ErrorStack> {
        // Only to know that the library has the groups.
        hybrid_builder()?;
        let mut request_like = request_like_builder()?;
        for root in roots {
            request_like.cert_store_mut().add_cert(root.clone())?;
        }
        Ok(Self {
            request_like: request_like.build(),
        })
    }
}

/// Whether a completed handshake agreed on a group that carries ML-KEM: `Some(true)` for one
/// of [`PQ_GROUP_IDS`], `Some(false)` for TLS 1.2 and for a classical TLS 1.3 group of
/// [`CLASSICAL_GROUP_NIDS`], `None` for anything else (the library does not say, or a group
/// this code does not know: never taken for classical).
pub fn agreed_pq_group(ssl: &SslRef) -> Option<bool> {
    match ssl.version2() {
        Some(SslVersion::TLS1_3) => {}
        Some(_) => return Some(false),
        None => return None,
    }
    // SSL_get_negotiated_group (a macro over SSL_ctrl, present in every OpenSSL 3): the group's
    // NID, or TLSEXT_nid_unknown | its code point for a group without one (the hybrids).
    const SSL_CTRL_GET_NEGOTIATED_GROUP: std::ffi::c_int = 134;
    const TLSEXT_NID_UNKNOWN: i64 = 0x0100_0000;
    // SAFETY: `ssl` is a valid SSL for the duration of the call; this control only reads it and
    // ignores its other arguments (0, null).
    let value = unsafe {
        openssl_sys::SSL_ctrl(
            foreign_types::ForeignTypeRef::as_ptr(ssl),
            SSL_CTRL_GET_NEGOTIATED_GROUP,
            0,
            std::ptr::null_mut(),
        )
    } as i64;
    if value <= 0 {
        return None;
    }
    if value & TLSEXT_NID_UNKNOWN != 0 && PQ_GROUP_IDS.contains(&(value & 0xffff)) {
        Some(true)
    } else if CLASSICAL_GROUP_NIDS.contains(&value) {
        Some(false)
    } else {
        None
    }
}

/// Probe the server `server_name` (the SNI and the name its certificate must carry; an address
/// literal sends no SNI and must be in the certificate) at `addrs`, all of it within `timeout`:
/// one request-like attempt (TCP connect and handshake) per address, in the order given (the
/// resolver's, as a request connection tries them), each within its share of the time left (at
/// least [`MIN_CONNECT_WAIT`]), until one completes a handshake: that one decides. An address
/// that does not connect, whose handshake fails or does not end within its share is passed
/// over, so neither a blackholed address nor a stalled TLS server hides the others.
pub async fn probe_addrs(
    tls: &ProbeTls,
    server_name: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> ProbeOutcome {
    let deadline = Instant::now() + timeout;
    let addrs = &addrs[..addrs.len().min(MAX_PROBE_ADDRESSES)];
    for (i, &addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let share = (left / (addrs.len() - i) as u32)
            .max(MIN_CONNECT_WAIT)
            .min(left);
        match tokio::time::timeout(share, attempt(tls, server_name, addr)).await {
            Ok(Some(outcome)) => return outcome,
            // No connection, a failed handshake, or out of its share: the next address.
            Ok(None) | Err(_) => continue,
        }
    }
    ProbeOutcome::Unknown
}

/// One attempt at `addr`: `Some` with the verdict of a completed handshake, `None` otherwise.
async fn attempt(tls: &ProbeTls, server_name: &str, addr: SocketAddr) -> Option<ProbeOutcome> {
    let tcp = TcpStream::connect(addr).await.ok()?;
    let ssl = tls
        .request_like
        .configure()
        .and_then(|c| c.into_ssl(server_name))
        .ok()?;
    let mut stream = SslStream::new(ssl, tcp).ok()?;
    // Completed: the certificate verified (a failed verification fails the handshake).
    Pin::new(&mut stream).connect().await.ok()?;
    Some(match agreed_pq_group(stream.ssl()) {
        Some(true) => ProbeOutcome::Pq,
        Some(false) => ProbeOutcome::Classic,
        None => ProbeOutcome::Unknown,
    })
}

/// An HTTPS connector that offers only [`HYBRID_GROUPS`] (TLS 1.3), with the roots and the
/// certificate and host name verification of the default backend client ([`request_like_builder`]).
/// `https` URIs only. Pooling, timeouts and the HTTP version (HTTP/1.1, no ALPN) are those of
/// the client it is built into.
///
/// The resolver is the one of the client it replaces: the system's for a static integration
/// ([`new`](Self::new)), [`crate::dynamic_hosts::PublicResolver`] (public addresses only,
/// `DYNAMIC_HOSTS_DENY_CIDRS`) for a dynamic host ([`for_dynamic_hosts`](Self::for_dynamic_hosts)).
#[derive(Clone)]
pub struct PqHttpsConnector<R = hyper_util::client::legacy::connect::dns::GaiResolver> {
    http: HttpConnector<R>,
    tls: Arc<SslConnector>,
}

impl PqHttpsConnector {
    /// `Err` when the TLS library has no hybrid group.
    pub fn new() -> Result<Self, ErrorStack> {
        Ok(Self::with(hybrid_builder()?))
    }
}

impl PqHttpsConnector<crate::dynamic_hosts::PublicResolver> {
    /// The connector for dynamic hosts: the address rule of their default client
    /// ([`crate::dynamic_hosts::PublicResolver`]). No dynamic host requires a post-quantum
    /// connection today (`require_pq` is a setting of static integrations); a future one gets
    /// this, never [`PqHttpsConnector::new`].
    #[allow(dead_code)]
    pub fn for_dynamic_hosts() -> Result<Self, ErrorStack> {
        let mut http = HttpConnector::new_with_resolver(crate::dynamic_hosts::PublicResolver);
        http.enforce_http(false);
        Ok(Self {
            http,
            tls: Arc::new(hybrid_builder()?.build()),
        })
    }

    /// Like [`for_dynamic_hosts`](Self::for_dynamic_hosts), trusting `roots` too (tests).
    #[cfg(test)]
    pub fn for_dynamic_hosts_with_roots(roots: &[openssl::x509::X509]) -> Result<Self, ErrorStack> {
        let mut builder = hybrid_builder()?;
        for root in roots {
            builder.cert_store_mut().add_cert(root.clone())?;
        }
        let mut http = HttpConnector::new_with_resolver(crate::dynamic_hosts::PublicResolver);
        http.enforce_http(false);
        Ok(Self {
            http,
            tls: Arc::new(builder.build()),
        })
    }
}

impl PqHttpsConnector {
    /// Like [`new`](Self::new), trusting `roots` besides the system roots (tests: local
    /// servers' self-signed certificates).
    #[cfg(test)]
    pub fn with_roots(roots: &[openssl::x509::X509]) -> Result<Self, ErrorStack> {
        let mut builder = hybrid_builder()?;
        for root in roots {
            builder.cert_store_mut().add_cert(root.clone())?;
        }
        Ok(Self::with(builder))
    }

    fn with(builder: SslConnectorBuilder) -> Self {
        // As hyper-tls's own (`HttpsConnector::new`).
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        Self {
            http,
            tls: Arc::new(builder.build()),
        }
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<R> tower::Service<Uri> for PqHttpsConnector<R>
where
    HttpConnector<R>: tower::Service<Uri, Response = TokioIo<TcpStream>> + Send,
    <HttpConnector<R> as tower::Service<Uri>>::Error: Into<BoxError>,
    <HttpConnector<R> as tower::Service<Uri>>::Future: Send + 'static,
{
    type Response = PqConnection;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<PqConnection, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        tower::Service::<Uri>::poll_ready(&mut self.http, cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls = self.tls.clone();
        let https = uri.scheme_str() == Some("https");
        let host = uri
            .host()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let connecting = https.then(|| tower::Service::<Uri>::call(&mut self.http, uri));
        Box::pin(async move {
            let Some(connecting) = connecting else {
                return Err("a post-quantum connection needs an https upstream".into());
            };
            let tcp = connecting
                .await
                .map_err(|e| -> BoxError { e.into() })?
                .into_inner();
            let ssl = tls.configure()?.into_ssl(&host)?;
            let mut stream = SslStream::new(ssl, tcp)?;
            if let Err(e) = Pin::new(&mut stream).connect().await {
                let verify = stream.ssl().verify_result();
                return Err(if verify != X509VerifyResult::OK {
                    format!("the upstream's certificate does not verify: {verify}").into()
                } else {
                    format!("no post-quantum TLS handshake with the upstream: {e}").into()
                });
            }
            // Only hybrid groups were offered; checked all the same.
            if agreed_pq_group(stream.ssl()) != Some(true) {
                return Err("the upstream's handshake agreed on no post-quantum group".into());
            }
            Ok(PqConnection {
                io: TokioIo::new(stream),
            })
        })
    }
}

/// A connection made by [`PqHttpsConnector`].
pub struct PqConnection {
    io: TokioIo<SslStream<TcpStream>>,
}

impl Connection for PqConnection {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl hyper::rt::Read for PqConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for PqConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "pq_tls_tests.rs"]
pub(crate) mod tests;
