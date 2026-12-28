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

//! Tests of the post-quantum probe and connector against local TLS servers: hybrid, hybrid
//! with the second group only (a HelloRetryRequest for the connector), classical groups only,
//! one that prefers a classical group, TLS 1.2 only, one that never answers, one that answers
//! something else than TLS, one whose first answer is an injected refusal, a forced downgrade
//! to TLS 1.2 by an on-path party, and certificates that are untrusted or for another name.
//!
//! The servers need a TLS library with the hybrid groups. Where the build's has none the tests
//! that need them check the `Unsupported` path instead, unless `OHTTP_TEST_REQUIRE_HYBRID_TLS`
//! is set (CI sets it in the job that builds against such a library): then they fail.

use super::*;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509NameBuilder, X509};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant as StdInstant;

/// The kinds of local test server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Server {
    /// TLS 1.3 with X25519MLKEM768 and X25519.
    Hybrid,
    /// TLS 1.3 with SecP384r1MLKEM1024 only (not among OpenSSL's default groups).
    SecondHybridOnly,
    /// TLS 1.3 with X25519 and X25519MLKEM768, preferring X25519 (its own order decides).
    PrefersClassic,
    /// TLS 1.2 and 1.3, X25519MLKEM768 and X25519 (a TLS 1.3 server that also speaks 1.2).
    HybridAnd12,
    /// TLS 1.3 with X25519 and P-256 only.
    ClassicOnly,
    /// TLS 1.2 at most.
    Tls12Only,
    /// Accepts TCP and never answers.
    Silent,
    /// Answers with something that is not TLS.
    NotTls,
    /// The first connection gets a fatal handshake_failure alert written by someone else than
    /// the server (as an on-path attacker would inject it); later ones the hybrid server.
    RefusedOnceThenHybrid,
}

/// A certificate identity of a test server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Identity {
    /// For `127.0.0.1` and `localhost`, trusted by [`test_roots`].
    Trusted,
    /// For `other.example` only, trusted.
    OtherName,
    /// For `127.0.0.1` and `localhost`, trusted by nobody.
    Untrusted,
}

/// Whether the hybrid-group tests run here. `false` only where the TLS library lacks the
/// groups and `OHTTP_TEST_REQUIRE_HYBRID_TLS` is unset; set, a missing group fails the test.
pub(crate) fn hybrid_tests_run() -> bool {
    if hybrid_groups_supported() {
        return true;
    }
    assert!(
        std::env::var_os("OHTTP_TEST_REQUIRE_HYBRID_TLS").is_none(),
        "OHTTP_TEST_REQUIRE_HYBRID_TLS is set but the TLS library has no hybrid group"
    );
    eprintln!("the TLS library has no hybrid group: hybrid server test skipped");
    false
}

/// A self-signed certificate named `cn` (distinct per identity: a trust store finds an issuer
/// by its name) for `ip` and `dns`.
fn self_signed(cn: &str, ip: Option<&str>, dns: &str) -> (PKey<Private>, X509) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let mut san = SubjectAlternativeName::new();
    if let Some(ip) = ip {
        san.ip(ip);
    }
    let san = san
        .dns(dns)
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(san).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (key, cert.build())
}

pub(crate) fn identity(which: Identity) -> &'static (PKey<Private>, X509) {
    static TRUSTED: OnceLock<(PKey<Private>, X509)> = OnceLock::new();
    static OTHER: OnceLock<(PKey<Private>, X509)> = OnceLock::new();
    static UNTRUSTED: OnceLock<(PKey<Private>, X509)> = OnceLock::new();
    match which {
        Identity::Trusted => {
            TRUSTED.get_or_init(|| self_signed("trusted", Some("127.0.0.1"), "localhost"))
        }
        Identity::OtherName => {
            OTHER.get_or_init(|| self_signed("other name", None, "other.example"))
        }
        Identity::Untrusted => {
            UNTRUSTED.get_or_init(|| self_signed("untrusted", Some("127.0.0.1"), "localhost"))
        }
    }
}

/// The roots the tests' clients trust besides the system's.
pub(crate) fn test_roots() -> Vec<X509> {
    vec![
        identity(Identity::Trusted).1.clone(),
        identity(Identity::OtherName).1.clone(),
    ]
}

/// The probe contexts of the tests.
pub(crate) fn test_probe_tls() -> &'static ProbeTls {
    static TLS: OnceLock<ProbeTls> = OnceLock::new();
    TLS.get_or_init(|| ProbeTls::with_roots(&test_roots()).expect("hybrid groups"))
}

/// Start a local server of `kind` with the certificate `id` on 127.0.0.1. A TLS server answers
/// every request on a completed handshake with `200 ok` and closes.
pub(crate) fn spawn_server_as(kind: Server, id: Identity) -> SocketAddr {
    let (key, cert) = identity(id).clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = (!matches!(kind, Server::Silent | Server::NotTls)).then(|| {
        let mut builder = match kind {
            Server::HybridAnd12 => {
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap()
            }
            Server::Tls12Only => {
                let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
                b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                b
            }
            _ => SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap(),
        };
        match kind {
            Server::PrefersClassic => {
                builder.set_groups_list("X25519:X25519MLKEM768").unwrap();
                builder.set_options(openssl::ssl::SslOptions::CIPHER_SERVER_PREFERENCE);
            }
            Server::Hybrid | Server::RefusedOnceThenHybrid | Server::HybridAnd12 => {
                builder.set_groups_list("X25519MLKEM768:X25519").unwrap()
            }
            Server::SecondHybridOnly => builder.set_groups_list("SecP384r1MLKEM1024").unwrap(),
            Server::ClassicOnly => builder.set_groups_list("X25519:P-256").unwrap(),
            _ => {}
        }
        builder.set_private_key(&key).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.build()
    });
    let connections = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let acceptor = acceptor.clone();
            let n = connections.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut hello = [0u8; 512];
                match kind {
                    Server::Silent => {
                        std::thread::sleep(Duration::from_secs(30));
                        return;
                    }
                    Server::NotTls => {
                        let _ = stream.read(&mut hello);
                        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                        return;
                    }
                    Server::RefusedOnceThenHybrid if n == 0 => {
                        let _ = stream.read(&mut hello);
                        // Alert record: fatal (2), handshake_failure (40).
                        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                        return;
                    }
                    _ => {}
                }
                let Some(acceptor) = acceptor else { return };
                let Ok(mut tls) = acceptor.accept(stream) else {
                    return;
                };
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                    match tls.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => return,
                    }
                }
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
                let _ = tls.shutdown();
            });
        }
    });
    addr
}

/// [`spawn_server_as`] with the trusted certificate.
pub(crate) fn spawn_server(kind: Server) -> SocketAddr {
    spawn_server_as(kind, Identity::Trusted)
}

const TIMEOUT: Duration = Duration::from_secs(5);

async fn probe(kind: Server, id: Identity) -> ProbeOutcome {
    let addr = spawn_server_as(kind, id);
    probe_addrs(test_probe_tls(), "localhost", &[addr], TIMEOUT).await
}

/// A TCP proxy to `upstream` that rewrites the first ClientHello's supported_versions so it
/// offers TLS 1.2 only (every 0x0304 becomes 0x0303, lengths unchanged), as an on-path party
/// forcing a downgrade would, and passes everything else through.
fn spawn_downgrading_proxy(upstream: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(mut client) = client else { continue };
            std::thread::spawn(move || {
                let mut header = [0u8; 5];
                if client.read_exact(&mut header).is_err() {
                    return;
                }
                let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let mut record = vec![0u8; len];
                if client.read_exact(&mut record).is_err() {
                    return;
                }
                downgrade_client_hello(&mut record);
                let Ok(mut server) = std::net::TcpStream::connect(upstream) else {
                    return;
                };
                if server.write_all(&header).is_err() || server.write_all(&record).is_err() {
                    return;
                }
                let (mut c2, mut s2) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut s2, &mut c2);
                });
                let _ = std::io::copy(&mut client, &mut server);
            });
        }
    });
    addr
}

/// In a ClientHello handshake message, every TLS 1.3 entry of supported_versions -> TLS 1.2.
fn downgrade_client_hello(msg: &mut [u8]) {
    // handshake type (1) + length (3), version (2), random (32)
    let mut at = 4 + 2 + 32;
    at += 1 + msg[at] as usize; // session id
    at += 2 + u16::from_be_bytes([msg[at], msg[at + 1]]) as usize; // cipher suites
    at += 1 + msg[at] as usize; // compression methods
    let end = at + 2 + u16::from_be_bytes([msg[at], msg[at + 1]]) as usize;
    at += 2;
    let mut rewritten = false;
    while at + 4 <= end {
        let kind = u16::from_be_bytes([msg[at], msg[at + 1]]);
        let len = u16::from_be_bytes([msg[at + 2], msg[at + 3]]) as usize;
        if kind == 0x002b {
            let list = at + 4;
            let n = msg[list] as usize;
            for v in (list + 1..list + 1 + n).step_by(2) {
                if msg[v] == 0x03 && msg[v + 1] == 0x04 {
                    msg[v + 1] = 0x03;
                    rewritten = true;
                }
            }
        }
        at += 4 + len;
    }
    assert!(rewritten, "the ClientHello offers TLS 1.3");
}

#[tokio::test]
async fn without_the_hybrid_groups_nothing_is_learned() {
    if hybrid_groups_supported() {
        return;
    }
    assert!(ProbeTls::system().is_none());
    assert!(PqHttpsConnector::new().is_err());
}

#[tokio::test]
async fn the_verdict_is_the_group_a_verified_request_like_handshake_agrees_on() {
    if !hybrid_tests_run() {
        return;
    }
    assert_eq!(
        probe(Server::Hybrid, Identity::Trusted).await,
        ProbeOutcome::Pq
    );
    assert_eq!(
        probe(Server::HybridAnd12, Identity::Trusted).await,
        ProbeOutcome::Pq
    );
    // An address literal as the name (no SNI; the certificate names the address).
    let addr = spawn_server(Server::Hybrid);
    assert_eq!(
        probe_addrs(test_probe_tls(), "127.0.0.1", &[addr], TIMEOUT).await,
        ProbeOutcome::Pq
    );
    // What a request connection would agree on: classical groups only, a classical
    // preference, TLS 1.2 only.
    for kind in [
        Server::ClassicOnly,
        Server::PrefersClassic,
        Server::Tls12Only,
    ] {
        assert_eq!(
            probe(kind, Identity::Trusted).await,
            ProbeOutcome::Classic,
            "{kind:?}"
        );
    }
    // A group the request connections do not offer: no common group, nothing learned.
    assert_eq!(
        probe(Server::SecondHybridOnly, Identity::Trusted).await,
        ProbeOutcome::Unknown
    );
}

#[tokio::test]
async fn nothing_unauthenticated_decides() {
    if !hybrid_tests_run() {
        return;
    }
    // A certificate that does not verify: untrusted, or trusted for another name.
    for (kind, id) in [
        (Server::Hybrid, Identity::Untrusted),
        (Server::Hybrid, Identity::OtherName),
        (Server::ClassicOnly, Identity::Untrusted),
        (Server::ClassicOnly, Identity::OtherName),
        (Server::Tls12Only, Identity::Untrusted),
    ] {
        assert_eq!(
            probe(kind, id).await,
            ProbeOutcome::Unknown,
            "{kind:?} {id:?}"
        );
    }
    // An injected refusal, an answer that is not TLS: unknown, never classic.
    assert_eq!(
        probe(Server::RefusedOnceThenHybrid, Identity::Trusted).await,
        ProbeOutcome::Unknown
    );
    assert_eq!(
        probe(Server::NotTls, Identity::Trusted).await,
        ProbeOutcome::Unknown
    );
}

#[tokio::test]
async fn a_forced_downgrade_to_tls_1_2_is_refused_not_learned() {
    if !hybrid_tests_run() {
        return;
    }
    // The server speaks TLS 1.2 and 1.3. An on-path party rewrites the ClientHello to TLS 1.2
    // only: the server answers TLS 1.2 with the downgrade sentinel (it could do 1.3), and the
    // client, which offered 1.3, refuses it (the changed ClientHello would also fail the
    // Finished check). Unknown, not classic.
    let server = spawn_server(Server::HybridAnd12);
    let proxy = spawn_downgrading_proxy(server);
    assert_eq!(
        probe_addrs(test_probe_tls(), "localhost", &[proxy], TIMEOUT).await,
        ProbeOutcome::Unknown
    );
    // Without the proxy the same server is PQ; a server that speaks only TLS 1.2 (no
    // sentinel) is classic.
    assert_eq!(
        probe_addrs(test_probe_tls(), "localhost", &[server], TIMEOUT).await,
        ProbeOutcome::Pq
    );
    assert_eq!(
        probe(Server::Tls12Only, Identity::Trusted).await,
        ProbeOutcome::Classic
    );
}

#[tokio::test]
async fn a_server_that_does_not_answer_teaches_nothing_within_the_timeout() {
    if !hybrid_tests_run() {
        return;
    }
    let addr = spawn_server(Server::Silent);
    let started = StdInstant::now();
    assert_eq!(
        probe_addrs(
            test_probe_tls(),
            "localhost",
            &[addr],
            Duration::from_millis(300)
        )
        .await,
        ProbeOutcome::Unknown
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn no_connection_teaches_nothing() {
    if !hybrid_tests_run() {
        return;
    }
    // A port nobody listens on (bound, then released).
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let tls = test_probe_tls();
    assert_eq!(
        probe_addrs(tls, "localhost", &[closed], TIMEOUT).await,
        ProbeOutcome::Unknown
    );
    assert_eq!(
        probe_addrs(tls, "localhost", &[], TIMEOUT).await,
        ProbeOutcome::Unknown
    );
    // The first address that completes a handshake decides: one that refuses TCP, one that
    // never answers TCP (a blackhole: unrouted documentation space) or one whose handshake
    // fails is passed over.
    let addr = spawn_server(Server::Hybrid);
    let not_tls = spawn_server(Server::NotTls);
    let silent = spawn_server(Server::Silent);
    let blackhole: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let started = StdInstant::now();
    assert_eq!(
        probe_addrs(
            tls,
            "localhost",
            &[closed, blackhole, not_tls, addr],
            TIMEOUT
        )
        .await,
        ProbeOutcome::Pq
    );
    assert!(started.elapsed() < TIMEOUT);
    // A silent server (TCP accepted, no answer) costs its share of the time; the next address
    // is still tried.
    let started = StdInstant::now();
    assert_eq!(
        probe_addrs(tls, "localhost", &[silent, addr], Duration::from_secs(2)).await,
        ProbeOutcome::Pq
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    // Only silent ones: unknown, within the time.
    assert_eq!(
        probe_addrs(
            tls,
            "localhost",
            &[silent, silent],
            Duration::from_millis(700)
        )
        .await,
        ProbeOutcome::Unknown
    );
}

#[test]
fn the_roots_come_from_the_same_openssl_probe_as_native_tls() {
    // One version of the crate serves native-tls and this module: the lock file names the
    // same `openssl-probe` among native-tls's and the gateway's dependencies.
    let lock = include_str!("../Cargo.lock");
    let deps_of = |name: &str| -> Vec<String> {
        let start = lock
            .find(&format!("[[package]]\nname = \"{name}\"\n"))
            .unwrap_or_else(|| panic!("{name} in the lock"));
        let block = &lock[start..];
        let block = &block[..block[1..]
            .find("[[package]]")
            .map_or(block.len(), |e| e + 1)];
        block
            .lines()
            .filter(|l| l.trim_start().starts_with("\"openssl-probe"))
            .map(|l| l.trim().trim_matches(|c| c == '"' || c == ',').to_string())
            .collect()
    };
    let native = deps_of("native-tls");
    let ours = deps_of("zodl-ohttp-gateway");
    assert_eq!(native.len(), 1, "{native:?}");
    assert_eq!(native, ours);
    // And the same call: what this module loads is what `openssl_probe::probe` finds.
    let found = openssl_probe::probe();
    assert_eq!(root_locations(), (found.cert_file, found.cert_dir));
}

async fn get(connector: PqHttpsConnector, url: &str) -> Result<String, String> {
    let client: Client<PqHttpsConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector);
    let request = hyper::Request::get(url)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = tokio::time::timeout(TIMEOUT, client.request(request))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("{e:?}"))?;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn the_require_pq_connector_reaches_only_verified_hybrid_servers() {
    if !hybrid_tests_run() {
        return;
    }
    let connector = PqHttpsConnector::with_roots(&test_roots()).unwrap();
    for kind in [Server::Hybrid, Server::SecondHybridOnly] {
        let addr = spawn_server(kind);
        assert_eq!(
            get(connector.clone(), &format!("https://{addr}/")).await,
            Ok("ok".to_string()),
            "{kind:?}"
        );
        // By name, the certificate's DNS name.
        assert_eq!(
            get(
                connector.clone(),
                &format!("https://localhost:{}/", addr.port())
            )
            .await,
            Ok("ok".to_string()),
            "{kind:?}"
        );
    }
    for kind in [Server::ClassicOnly, Server::Tls12Only, Server::NotTls] {
        let addr = spawn_server(kind);
        assert!(
            get(connector.clone(), &format!("https://{addr}/"))
                .await
                .is_err(),
            "{kind:?}"
        );
    }
    // The certificate is verified as for any backend: untrusted, or trusted for another name.
    for id in [Identity::Untrusted, Identity::OtherName] {
        let addr = spawn_server_as(Server::Hybrid, id);
        let e = get(connector.clone(), &format!("https://{addr}/"))
            .await
            .unwrap_err();
        assert!(e.contains("certificate"), "{id:?}: {e}");
    }
    // https only.
    let addr = spawn_server(Server::Hybrid);
    assert!(get(connector, &format!("http://{addr}/")).await.is_err());
    // The connector for dynamic hosts keeps their address rule: a name without a public
    // address is never dialled, whatever listens there.
    let dynamic = PqHttpsConnector::for_dynamic_hosts_with_roots(&test_roots()).unwrap();
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(dynamic);
    let request = hyper::Request::get(format!("https://localhost:{}/", addr.port()))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let e = client.request(request).await.unwrap_err();
    assert!(format!("{e:?}").contains("no public address"), "{e:?}");
}
