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

//! The TLS link between a forwarding client and a forwarded-WRITE listener, end to end on
//! loopback: throwaway authorities and certificates (rcgen), the real listener
//! (`server::serve_http2`) and the real forwarding client (`write_forward::Forwarder`).

use super::*;
use crate::write_forward::{
    self, ForwardConfig, Forwarded, Forwarder, RawClientTls, RequestKind, CLIENT_KEY_SETTING,
    RECEIVER_KEY_SETTING,
};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

/// One certificate (written to a file) and its key (base64 DER, as the secret setting holds it).
pub(crate) struct Leaf {
    pub(crate) cert_file: String,
    pub(crate) key_b64: String,
}

/// Two authorities (the right one and another), the listener's certificate, client
/// certificates from each authority, and an expired one from the right authority.
pub(crate) struct Pki {
    _dir: TempDir,
    pub(crate) ca_file: String,
    pub(crate) other_ca_file: String,
    pub(crate) server: Leaf,
    pub(crate) client: Leaf,
    pub(crate) client_other_ca: Leaf,
    pub(crate) client_expired: Leaf,
}

pub(crate) struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn b64(der: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn authority(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn leaf(
    dir: &std::path::Path,
    name: &str,
    issuer: &CertifiedIssuer<'static, KeyPair>,
    server: bool,
    expired: bool,
) -> Leaf {
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    if server {
        params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    }
    params.extended_key_usages = vec![if server {
        ExtendedKeyUsagePurpose::ServerAuth
    } else {
        ExtendedKeyUsagePurpose::ClientAuth
    }];
    if expired {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    let cert_file = dir.join(format!("{name}-{expired}.pem"));
    std::fs::write(&cert_file, cert.pem()).unwrap();
    Leaf {
        cert_file: cert_file.to_string_lossy().into_owned(),
        key_b64: b64(&key.serialize_der()),
    }
}

pub(crate) fn pki() -> Pki {
    let dir = std::env::temp_dir().join(format!("forward-tls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = authority("test forwarding authority");
    let other = authority("another authority");
    let ca_file = dir.join("ca.pem");
    std::fs::write(&ca_file, ca.pem()).unwrap();
    let other_ca_file = dir.join("other-ca.pem");
    std::fs::write(&other_ca_file, other.pem()).unwrap();
    Pki {
        ca_file: ca_file.to_string_lossy().into_owned(),
        other_ca_file: other_ca_file.to_string_lossy().into_owned(),
        server: leaf(&dir, "hub.test", &ca, true, false),
        client: leaf(&dir, "origin.test", &ca, false, false),
        client_other_ca: leaf(&dir, "origin-other.test", &other, false, false),
        client_expired: leaf(&dir, "origin.test", &ca, false, true),
        _dir: TempDir(dir),
    }
}

/// A forwarded-WRITE listener in `mode` (its real accept loop) whose one route answers like a
/// receiving gateway that ran the WRITE (a sealed answer); returns its address and the number
/// of requests it served.
async fn listener(network: &str, mode: ListenerMode, pki: &Pki) -> (SocketAddr, Arc<AtomicUsize>) {
    listener_with(
        network,
        mode,
        pki,
        crate::server::HTTP2_PREFACE_DEADLINE,
        false,
    )
    .await
}

/// `listener` with this preface deadline; `hang`: its route takes the request and never
/// answers.
async fn listener_with(
    network: &str,
    mode: ListenerMode,
    pki: &Pki,
    deadline: Duration,
    hang: bool,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let tls = match mode {
        ListenerMode::Off => None,
        _ => Some(Arc::new(
            ServerTlsSettings {
                mode,
                cert_file: pki.server.cert_file.clone(),
                key: Some(KeySecret::new(RECEIVER_KEY_SETTING, &pki.server.key_b64)),
                client_ca_file: pki.ca_file.clone(),
            }
            .load(network)
            .unwrap(),
        )),
    };
    let served = Arc::new(AtomicUsize::new(0));
    let counter = served.clone();
    let app = Router::new().route(
        write_forward::FORWARD_PATH,
        // The receiving handler's transport gate (`ForwardTransport::admits`, as in
        // `write_forward_handler`, whose secret check and answers the integration test
        // `a_required_tls_listener_runs_only_requests_marked_tls` covers): a `required`
        // listener declines, lasting, every request not marked TLS with a verified client
        // certificate.
        post(
            move |transport: Option<axum::Extension<ForwardTransport>>, body: Bytes| {
                if !ForwardTransport::admits(mode == ListenerMode::Required, transport.map(|t| t.0))
                {
                    let mut response =
                        (axum::http::StatusCode::FORBIDDEN, "TLS required").into_response();
                    response.headers_mut().insert(
                        write_forward::DECLINE_HEADER,
                        axum::http::HeaderValue::from_static(write_forward::DECLINE_LASTING),
                    );
                    return futures_util::future::Either::Left(std::future::ready(response));
                }
                counter.fetch_add(1, Ordering::SeqCst);
                futures_util::future::Either::Right(async move {
                    assert_eq!(&body[..], b"encapsulated", "the whole body arrived");
                    if hang {
                        std::future::pending::<()>().await;
                    }
                    (
                        [(
                            axum::http::header::CONTENT_TYPE,
                            crate::ohttp_chunked::CONTENT_TYPE_CHUNKED_RES,
                        )],
                        "sealed",
                    )
                        .into_response()
                })
            },
        ),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(crate::server::serve_http2_with_deadline(
        socket,
        app.into_make_service(),
        tls,
        deadline,
    ));
    (addr, served)
}

/// What a TLS server that is not a receiving gateway does after a completed handshake.
#[derive(Clone, Copy, Debug)]
enum AfterHandshake {
    Silent,
    Close,
    Garbage,
    PartialSettings,
    SettingsAck,
}

/// A TLS server with the listener's certificate (no client certificate asked, ALPN `h2`) that
/// completes the handshake and then does `after`.
async fn tls_server(pki: &Pki, after: AfterHandshake) -> SocketAddr {
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            load_certs("test", &pki.server.cert_file).unwrap(),
            KeySecret::new(RECEIVER_KEY_SETTING, &pki.server.key_b64)
                .decode()
                .unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![ALPN_H2.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = socket.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            use tokio::io::AsyncWriteExt;
            match after {
                AfterHandshake::Silent => {}
                AfterHandshake::Close => {
                    let _ = tls.shutdown().await;
                    continue;
                }
                AfterHandshake::Garbage => {
                    let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                }
                // A SETTINGS frame header announcing 12 bytes, and 6 of them.
                AfterHandshake::PartialSettings => {
                    let _ = tls
                        .write_all(&[0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100])
                        .await;
                }
                AfterHandshake::SettingsAck => {
                    let _ = tls.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
                }
            }
            let _ = tls.flush().await;
            held.push(tls);
        }
    });
    addr
}

/// A forwarding client for `url` with these TLS settings (no pause after a decline).
fn forwarder(network: &str, url: &str, tls: RawClientTls<'_>) -> Forwarder {
    forwarder_with(network, url, tls, "2000", "1")
}

/// `forwarder` with this connect timeout and backoff (ms).
fn forwarder_with(
    network: &str,
    url: &str,
    tls: RawClientTls<'_>,
    connect_timeout_ms: &str,
    backoff_ms: &str,
) -> Forwarder {
    let config = ForwardConfig::parse_with_tls(
        Some(url),
        Some("forward-secret"),
        Some(connect_timeout_ms),
        Some("5"),
        Some(backoff_ms),
        tls,
    )
    .unwrap()
    .unwrap();
    Forwarder::new(config, network.to_string()).unwrap()
}

fn client_tls<'a>(ca_file: &'a str, cert: Option<&'a Leaf>) -> RawClientTls<'a> {
    RawClientTls {
        ca_file: Some(ca_file),
        server_name: Some("hub.test"),
        cert_file: cert.map(|c| c.cert_file.as_str()),
        key: cert.map(|c| c.key_b64.as_str()),
    }
}

/// The labels of a light client server WRITE, as the gateway passes them.
const KIND: RequestKind<'static> = RequestKind {
    backend: "lwd",
    rpc: "SendTransaction",
};

async fn forward(f: &Forwarder) -> Forwarded {
    f.forward(Bytes::from_static(b"encapsulated"), &[], KIND, false)
        .await
}

fn https(addr: SocketAddr) -> String {
    format!("https://{addr}")
}

/// A verified client certificate: the WRITE is answered over TLS 1.3, with the hybrid key
/// exchange group, and both ends count it.
#[tokio::test]
async fn a_verified_client_is_answered_over_tls_with_the_hybrid_group() {
    crate::health::init_metrics();
    let net = "tls-ok";
    let pki = pki();
    let (addr, served) = listener(net, ListenerMode::Required, &pki).await;
    let f = forwarder(
        net,
        &https(addr),
        client_tls(&pki.ca_file, Some(&pki.client)),
    );
    for _ in 0..3 {
        assert!(matches!(forward(&f).await, Forwarded::Answer(_)));
    }
    assert_eq!(served.load(Ordering::SeqCst), 3);
    // One pooled connection for the three WRITEs.
    assert_eq!(
        crate::health::write_forward_client_connections(net, "tls", "ok"),
        1
    );
    assert_eq!(
        crate::health::write_forward_connections(net, "verified", "accepted"),
        1
    );
    let series = |name: &str| {
        crate::health::REGISTRY
            .gather()
            .into_iter()
            .filter(|f| f.name() == name)
            .flat_map(|f| f.get_metric().to_vec())
            .filter(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "network" && l.value() == net)
            })
            .map(|m| {
                m.get_label()
                    .iter()
                    .find(|l| l.name() == "group")
                    .map(|l| l.value().to_string())
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        series("ohttp_write_forward_connections_total"),
        ["x25519mlkem768"]
    );
    assert_eq!(
        series("ohttp_write_forward_client_connections_total"),
        ["x25519mlkem768"]
    );
}

/// The listener's certificate does not verify at the client (another authority, or another
/// name): no connection, so the read origin decides the WRITE; nothing reached the listener.
#[tokio::test]
async fn a_listener_certificate_that_does_not_verify_is_no_connection() {
    crate::health::init_metrics();
    let net = "tls-wrong-ca";
    let pki = pki();
    let (addr, served) = listener(net, ListenerMode::Required, &pki).await;
    let f = forwarder(
        net,
        &https(addr),
        client_tls(&pki.other_ca_file, Some(&pki.client)),
    );
    assert!(matches!(forward(&f).await, Forwarded::Declined("connect")));
    let mut other_name = client_tls(&pki.ca_file, Some(&pki.client));
    other_name.server_name = Some("other.test");
    let f = forwarder(net, &https(addr), other_name);
    assert!(matches!(forward(&f).await, Forwarded::Declined("connect")));
    assert_eq!(served.load(Ordering::SeqCst), 0);
    assert_eq!(
        crate::health::write_forward_client_connections(net, "tls", "handshake_failed"),
        2
    );
    // Without an override the URL's host is the name: the listener's IP address SAN.
    let mut by_address = client_tls(&pki.ca_file, Some(&pki.client));
    by_address.server_name = None;
    let f = forwarder(net, &https(addr), by_address);
    assert!(matches!(forward(&f).await, Forwarded::Answer(_)));
}

/// `required`: a client without a certificate, with one of another authority, or with an
/// expired one is refused in the handshake. The client sees that before it sends its request
/// (it waits for the listener's HTTP/2 preface), so the WRITE is "no connection" and decided at
/// the read origin, never failed closed.
#[tokio::test]
async fn required_refuses_a_missing_or_invalid_client_certificate_before_any_request() {
    crate::health::init_metrics();
    let net = "tls-required";
    let pki = pki();
    let (addr, served) = listener(net, ListenerMode::Required, &pki).await;
    for (cert, label) in [
        (None, "missing"),
        (Some(&pki.client_other_ca), "invalid"),
        (Some(&pki.client_expired), "invalid"),
    ] {
        let f = forwarder(net, &https(addr), client_tls(&pki.ca_file, cert));
        let outcome = forward(&f).await;
        assert!(
            matches!(outcome, Forwarded::Declined("connect")),
            "{label}: {outcome:?}"
        );
    }
    assert_eq!(served.load(Ordering::SeqCst), 0);
    assert_eq!(
        crate::health::write_forward_connections(net, "missing", "refused"),
        1
    );
    assert_eq!(
        crate::health::write_forward_connections(net, "invalid", "refused"),
        2
    );
    assert_eq!(
        crate::health::write_forward_client_connections(net, "tls", "refused"),
        3
    );
}

/// `required`: a forwarder still on cleartext HTTP/2 gets a lasting decline (it decides its
/// WRITE itself and pauses), not a connection closed after its request.
#[tokio::test]
async fn required_declines_cleartext_with_a_lasting_answer() {
    crate::health::init_metrics();
    let net = "tls-required-plain";
    let pki = pki();
    let (addr, served) = listener(net, ListenerMode::Required, &pki).await;
    let f = forwarder_with(
        net,
        &format!("http://{addr}"),
        RawClientTls::default(),
        "2000",
        "60000",
    );
    assert!(matches!(forward(&f).await, Forwarded::Declined("declined")));
    assert!(
        matches!(forward(&f).await, Forwarded::Declined("skipped")),
        "a lasting decline pauses forwarding"
    );
    assert_eq!(served.load(Ordering::SeqCst), 0);
    assert_eq!(
        crate::health::write_forward_connections(net, "plaintext", "declined"),
        1
    );
}

/// `optional`: cleartext, TLS without a certificate and TLS with a verified one are served; a
/// presented certificate that does not verify fails the handshake, which the read origin sees as
/// no connection. Each connection is counted with what it presented.
#[tokio::test]
async fn optional_verifies_a_presented_certificate_and_serves_the_others() {
    crate::health::init_metrics();
    let net = "tls-optional";
    let pki = pki();
    let (addr, served) = listener(net, ListenerMode::Optional, &pki).await;
    let cases: [(String, RawClientTls<'_>, &str, bool); 5] = [
        (
            format!("http://{addr}"),
            RawClientTls::default(),
            "plaintext",
            true,
        ),
        (https(addr), client_tls(&pki.ca_file, None), "missing", true),
        (
            https(addr),
            client_tls(&pki.ca_file, Some(&pki.client_other_ca)),
            "invalid",
            false,
        ),
        (
            https(addr),
            client_tls(&pki.ca_file, Some(&pki.client_expired)),
            "invalid",
            false,
        ),
        (
            https(addr),
            client_tls(&pki.ca_file, Some(&pki.client)),
            "verified",
            true,
        ),
    ];
    for (url, tls, label, served_here) in cases {
        let f = forwarder(net, &url, tls);
        let outcome = forward(&f).await;
        if served_here {
            assert!(
                matches!(outcome, Forwarded::Answer(_)),
                "{label}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, Forwarded::Declined("connect")),
                "{label}: {outcome:?}"
            );
        }
    }
    assert_eq!(served.load(Ordering::SeqCst), 3);
    for (label, result, n) in [
        ("plaintext", "accepted", 1),
        ("missing", "accepted", 1),
        ("verified", "accepted", 1),
        ("invalid", "refused", 2),
    ] {
        assert_eq!(
            crate::health::write_forward_connections(net, label, result),
            n,
            "{label}"
        );
    }
}

/// `off` (no TLS on the listener): cleartext as before; an `https://` forwarder cannot
/// connect (the listener does not speak TLS), which is "no connection", not a failure after
/// sending.
#[tokio::test]
async fn an_https_forwarder_to_a_cleartext_listener_is_no_connection() {
    crate::health::init_metrics();
    let net = "tls-to-plain";
    let pki = pki();
    let (addr, served) = listener(net, ListenerMode::Off, &pki).await;
    let f = forwarder(net, &format!("http://{addr}"), RawClientTls::default());
    assert!(matches!(forward(&f).await, Forwarded::Answer(_)));
    let f = forwarder(
        net,
        &https(addr),
        client_tls(&pki.ca_file, Some(&pki.client)),
    );
    assert!(matches!(forward(&f).await, Forwarded::Declined("connect")));
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

/// Connect failures are classified as before with either scheme: nothing listening, and a
/// server that accepts TCP but never speaks (TLS: no handshake or no HTTP/2 preface within the
/// connect timeout) are "no connection".
#[tokio::test]
async fn connect_failures_stay_no_connection_with_tls() {
    crate::health::init_metrics();
    let net = "tls-connect";
    let pki = pki();
    // Bound and never listening, for the whole test: connections are refused, and no other
    // test can be given the port.
    let unlistened = tokio::net::TcpSocket::new_v4().unwrap();
    unlistened.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed = unlistened.local_addr().unwrap();
    let f = forwarder(net, &format!("http://{closed}"), RawClientTls::default());
    assert!(matches!(forward(&f).await, Forwarded::Declined("connect")));
    let f = forwarder(
        net,
        &https(closed),
        client_tls(&pki.ca_file, Some(&pki.client)),
    );
    assert!(matches!(forward(&f).await, Forwarded::Declined("connect")));
    assert_eq!(
        crate::health::write_forward_client_connections(net, "tls", "tcp_failed"),
        1
    );

    // Accepts and stays silent.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            held.push(s);
        }
    });
    let f = forwarder_with(
        net,
        &https(silent_addr),
        client_tls(&pki.ca_file, Some(&pki.client)),
        "300",
        "1",
    );
    let started = Instant::now();
    assert!(matches!(forward(&f).await, Forwarded::Declined("connect")));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        crate::health::write_forward_client_connections(net, "tls", "timeout"),
        1
    );
}

/// A TLS connection that completes the handshake but never sends the HTTP/2 client preface is
/// closed at the preface deadline, as a silent cleartext one is; the listener's own preface (a
/// SETTINGS frame) is the first thing it sends.
#[tokio::test]
async fn a_tls_connection_without_a_client_preface_is_closed_at_the_deadline() {
    crate::health::init_metrics();
    let net = "tls-silent-client";
    let pki = pki();
    let deadline = Duration::from_millis(600);
    let (addr, _) = listener_with(net, ListenerMode::Required, &pki, deadline, false).await;
    let settings = ClientTlsSettings {
        ca_file: pki.ca_file.clone(),
        server_name: Some("hub.test".to_string()),
        cert_file: Some(pki.client.cert_file.clone()),
        key: Some(KeySecret::new(CLIENT_KEY_SETTING, &pki.client.key_b64)),
    };
    let client = settings.load("127.0.0.1").unwrap();
    let started = Instant::now();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(client.config.clone())
        .connect(client.server_name.clone(), tcp)
        .await
        .unwrap();
    let mut first = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(20), stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => first.extend_from_slice(&buf[..n]),
            Err(_) => panic!("still open after 20 s"),
        }
    }
    assert!(first.len() >= 9, "the listener spoke first: {first:?}");
    assert_eq!(
        (first[3], first[4] & 1),
        (4, 0),
        "a SETTINGS frame, not an ACK"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= deadline - Duration::from_millis(100) && elapsed < Duration::from_secs(10),
        "{elapsed:?}"
    );
}

/// A TLS server that completes the handshake but does not send an HTTP/2 server preface
/// (silence, a close, other bytes, part of a SETTINGS frame, a SETTINGS ACK) is no connection:
/// the WRITE is decided at the read origin, within the connect timeout.
#[tokio::test]
async fn a_tls_server_without_an_http2_preface_is_no_connection() {
    crate::health::init_metrics();
    let pki = pki();
    for (after, result) in [
        (AfterHandshake::Silent, "timeout"),
        (AfterHandshake::Close, "refused"),
        (AfterHandshake::Garbage, "refused"),
        (AfterHandshake::PartialSettings, "timeout"),
        (AfterHandshake::SettingsAck, "refused"),
    ] {
        let net = format!("tls-no-preface-{after:?}");
        let addr = tls_server(&pki, after).await;
        let f = forwarder_with(
            &net,
            &https(addr),
            client_tls(&pki.ca_file, Some(&pki.client)),
            "400",
            "1",
        );
        let started = Instant::now();
        let outcome = forward(&f).await;
        assert!(
            matches!(outcome, Forwarded::Declined("connect")),
            "{after:?}: {outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3), "{after:?}");
        assert_eq!(
            crate::health::write_forward_client_connections(&net, "tls", result),
            1,
            "{after:?}"
        );
    }
}

/// The forward timeout shorter than the connection's establishment: a WRITE still waiting for
/// its connection when the time is up was never sent and is decided at the read origin; one the
/// receiving gateway took and never answered still fails closed.
#[tokio::test]
async fn a_timeout_before_the_request_is_sent_is_no_connection_and_after_it_fails_closed() {
    crate::health::init_metrics();
    let net = "tls-timeout-phase";
    let pki = pki();
    // TCP accepted, the handshake completed, no preface: the connector waits 3 s, the WRITE 1 s.
    let silent = tls_server(&pki, AfterHandshake::Silent).await;
    let config = ForwardConfig::parse_with_tls(
        Some(&https(silent)),
        Some("forward-secret"),
        Some("3000"),
        Some("1"),
        Some("1"),
        client_tls(&pki.ca_file, Some(&pki.client)),
    )
    .unwrap()
    .unwrap();
    let f = Forwarder::new(config, net.to_string()).unwrap();
    let started = Instant::now();
    let outcome = forward(&f).await;
    assert!(
        matches!(outcome, Forwarded::Declined("unsent")),
        "{outcome:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    // The request reached a receiving gateway that never answers: failed closed.
    let (hanging, served) = listener_with(
        net,
        ListenerMode::Required,
        &pki,
        crate::server::HTTP2_PREFACE_DEADLINE,
        true,
    )
    .await;
    let config = ForwardConfig::parse_with_tls(
        Some(&https(hanging)),
        Some("forward-secret"),
        Some("3000"),
        Some("1"),
        Some("1"),
        client_tls(&pki.ca_file, Some(&pki.client)),
    )
    .unwrap()
    .unwrap();
    let f = Forwarder::new(config, net.to_string()).unwrap();
    let outcome = forward(&f).await;
    assert!(
        matches!(outcome, Forwarded::Failed("timeout")),
        "{outcome:?}"
    );
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

/// A second WRITE queued behind another for the one stream the receiving end allows: the HTTP
/// client asks for its body once it is dispatched on the connection (before its stream opens),
/// so it counts as possibly sent. Usually the first WRITE's timeout frees the stream before the
/// second's and the second is delivered and then fails closed; it is never both decided at the
/// read origin and delivered (`unsent` is counted exactly when it was decided there).
/// `a_write_given_up_before_its_connection_is_ready_never_arrives` is the deterministic
/// `unsent` case.
#[tokio::test]
async fn a_write_timed_out_waiting_for_a_stream_is_never_decided_locally_and_delivered() {
    crate::health::init_metrics();
    let net = "forward-pending-open";
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let (counter, gate) = (received.clone(), release.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = socket.accept().await {
            let (counter, gate) = (counter.clone(), gate.clone());
            tokio::spawn(async move {
                let mut builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .http2_only();
                builder.http2().max_concurrent_streams(1);
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let (counter, gate) = (counter.clone(), gate.clone());
                        async move {
                            use http_body_util::BodyExt;
                            // Counted only once the whole body arrived.
                            if request.into_body().collect().await.is_ok() {
                                counter.fetch_add(1, Ordering::SeqCst);
                                gate.notified().await;
                            }
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(Bytes::new()),
                            ))
                        }
                    },
                );
                let _ = builder.serve_connection(TokioIo::new(tcp), service).await;
            });
        }
    });
    let config = ForwardConfig::parse(
        Some(&format!("http://{addr}")),
        Some("forward-secret"),
        Some("2000"),
        Some("1"),
        Some("1"),
    )
    .unwrap()
    .unwrap();
    let f = Arc::new(Forwarder::new(config, net.to_string()).unwrap());
    let first = tokio::spawn({
        let f = f.clone();
        async move { forward(&f).await }
    });
    // The first WRITE holds the one stream.
    let started = Instant::now();
    while received.load(Ordering::SeqCst) == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "first WRITE not received"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let second = forward(&f).await;
    // Given up before its body was asked for (`unsent`, decided at the read origin), or, if the
    // HTTP client had already taken the body into its buffers, failed closed (the receiving end
    // may then still get it, as after any WRITE that was possibly sent).
    assert!(
        matches!(
            second,
            Forwarded::Declined("unsent") | Forwarded::Failed("timeout")
        ),
        "{second:?}"
    );
    let first = first.await.unwrap();
    assert!(matches!(first, Forwarded::Failed("timeout")), "{first:?}");
    // The stream is free again: a WRITE decided at the read origin never arrives.
    release.notify_waiters();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let arrived = received.load(Ordering::SeqCst);
    // Counted as decided at the read origin exactly when it was.
    let unsent = matches!(second, Forwarded::Declined("unsent"));
    assert_eq!(
        crate::health::write_forwards(net, "unsent"),
        u64::from(unsent)
    );
    if unsent {
        assert_eq!(arrived, 1, "an unsent WRITE reached the receiving end");
    }
}

/// A WRITE given up while its connection is still being set up (the receiving end has
/// completed the TLS handshake but holds back its HTTP/2 preface) is `unsent`: decided at the
/// read origin, and it never arrives, even once the receiving end serves; the next WRITE, after
/// the backoff, is delivered there.
#[tokio::test]
async fn a_write_given_up_before_its_connection_is_ready_never_arrives() {
    crate::health::init_metrics();
    let net = "forward-late-connection";
    let pki = pki();
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            load_certs("test", &pki.server.cert_file).unwrap(),
            KeySecret::new(RECEIVER_KEY_SETTING, &pki.server.key_b64)
                .decode()
                .unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![ALPN_H2.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    // The bodies of the requests that arrived, on any connection; `serve` lets every
    // connection, held or new, start HTTP/2.
    let bodies = Arc::new(std::sync::Mutex::new(Vec::<Bytes>::new()));
    let (serve, serving) = tokio::sync::watch::channel(false);
    let arrived = bodies.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = socket.accept().await {
            let Ok(tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let (arrived, mut serving) = (arrived.clone(), serving.clone());
            tokio::spawn(async move {
                if serving.wait_for(|go| *go).await.is_err() {
                    return;
                }
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let arrived = arrived.clone();
                        async move {
                            use http_body_util::BodyExt;
                            if let Ok(body) = request.into_body().collect().await {
                                arrived.lock().unwrap().push(body.to_bytes());
                            }
                            let mut answer =
                                hyper::Response::new(http_body_util::Full::new(Bytes::new()));
                            answer.headers_mut().insert(
                                hyper::header::CONTENT_TYPE,
                                hyper::header::HeaderValue::from_static(
                                    crate::ohttp_chunked::CONTENT_TYPE_CHUNKED_RES,
                                ),
                            );
                            Ok::<_, std::convert::Infallible>(answer)
                        }
                    },
                );
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .http2_only()
                .serve_connection(TokioIo::new(tls), service)
                .await;
            });
        }
    });
    // Connect timeout 3 s, forward timeout 1 s, backoff 1 ms.
    let config = ForwardConfig::parse_with_tls(
        Some(&https(addr)),
        Some("forward-secret"),
        Some("3000"),
        Some("1"),
        Some("1"),
        client_tls(&pki.ca_file, None),
    )
    .unwrap()
    .unwrap();
    let f = Forwarder::new(config, net.to_string()).unwrap();
    let outcome = f
        .forward(Bytes::from_static(b"first"), &[], KIND, false)
        .await;
    assert!(
        matches!(outcome, Forwarded::Declined("unsent")),
        "{outcome:?}"
    );
    assert_eq!(crate::health::write_forwards(net, "unsent"), 1);
    // The receiving end serves now, the held connection included.
    serve.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        bodies.lock().unwrap().is_empty(),
        "the unsent WRITE arrived"
    );
    let outcome = f
        .forward(Bytes::from_static(b"second"), &[], KIND, false)
        .await;
    assert!(matches!(outcome, Forwarded::Answer(_)), "{outcome:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        *bodies.lock().unwrap(),
        vec![Bytes::from_static(b"second")],
        "only the WRITE that was sent arrived"
    );
}

/// The connection breaks while a WRITE waits for a stream on it: the WRITE that was sent fails
/// closed; the one still waiting is decided at the read origin unless the HTTP client had
/// already taken its body (it may, for a pending stream), and then fails closed too, or the
/// HTTP client sent it again on a new connection (the receiving end still accepts them). A
/// WRITE decided at the read origin never arrives.
#[tokio::test]
async fn a_write_waiting_for_a_stream_when_the_connection_breaks_is_not_decided_twice() {
    crate::health::init_metrics();
    let net = "forward-pending-broken";
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = socket.accept().await {
            let counter = counter.clone();
            let task = tokio::spawn(async move {
                let mut builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .http2_only();
                builder.http2().max_concurrent_streams(1);
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let counter = counter.clone();
                        async move {
                            use http_body_util::BodyExt;
                            // The first WRITE is held until its connection breaks; any
                            // later one gets a sealed answer.
                            if request.into_body().collect().await.is_ok()
                                && counter.fetch_add(1, Ordering::SeqCst) == 0
                            {
                                std::future::pending::<()>().await;
                            }
                            let mut answer =
                                hyper::Response::new(http_body_util::Full::new(Bytes::new()));
                            answer.headers_mut().insert(
                                hyper::header::CONTENT_TYPE,
                                hyper::header::HeaderValue::from_static(
                                    crate::ohttp_chunked::CONTENT_TYPE_CHUNKED_RES,
                                ),
                            );
                            Ok::<_, std::convert::Infallible>(answer)
                        }
                    },
                );
                let _ = builder.serve_connection(TokioIo::new(tcp), service).await;
            });
            let _ = conn_tx.send(task);
        }
    });
    let config = ForwardConfig::parse(
        Some(&format!("http://{addr}")),
        Some("forward-secret"),
        Some("2000"),
        Some("10"),
        Some("1"),
    )
    .unwrap()
    .unwrap();
    let f = Arc::new(Forwarder::new(config, net.to_string()).unwrap());
    let first = tokio::spawn({
        let f = f.clone();
        async move { forward(&f).await }
    });
    let started = Instant::now();
    while received.load(Ordering::SeqCst) == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "first WRITE not received"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let second = tokio::spawn({
        let f = f.clone();
        async move { forward(&f).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The open connection breaks; the receiving end still accepts new ones.
    while let Ok(task) = conn_rx.try_recv() {
        task.abort();
    }
    let (first, second) = (first.await.unwrap(), second.await.unwrap());
    assert!(matches!(first, Forwarded::Failed("transport")), "{first:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let arrived = received.load(Ordering::SeqCst);
    match second {
        // Given up while waiting (`unsent`), or no connection for it (`connect`): decided at
        // the read origin, and it never arrived.
        Forwarded::Declined(reason) => {
            assert!(matches!(reason, "unsent" | "connect"), "{reason}");
            assert_eq!(arrived, 1, "decided at the read origin and delivered");
        }
        // Its body had been taken into the HTTP client's buffers and was lost with the
        // connection: failed closed.
        Forwarded::Failed(_) if arrived == 1 => {}
        // Sent again on a new connection and answered there: run once, by the receiving end.
        Forwarded::Answer(_) => assert_eq!(arrived, 2),
        other => panic!("{other:?} with {arrived} arrived"),
    }
    assert!(started.elapsed() < Duration::from_secs(8));
}

/// Every connection to the listener is a full handshake: a client that would resume a session
/// finds nothing to resume (no tickets, no session cache), so each connection's certificate is
/// checked anew and no early data can be sent.
#[tokio::test]
async fn the_listener_never_resumes_a_session() {
    crate::health::init_metrics();
    let net = "tls-no-resumption";
    let pki = pki();
    let (addr, _) = listener(net, ListenerMode::Required, &pki).await;
    let mut roots = rustls::RootCertStore::empty();
    for cert in load_certs("test", &pki.ca_file).unwrap() {
        roots.add(cert).unwrap();
    }
    // A client with rustls's default resumption (and early data, should a ticket allow it).
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            load_certs("test", &pki.client.cert_file).unwrap(),
            KeySecret::new(CLIENT_KEY_SETTING, &pki.client.key_b64)
                .decode()
                .unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![ALPN_H2.to_vec()];
    config.enable_early_data = true;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    for round in 0..2 {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = connector
            .connect(ServerName::try_from("hub.test").unwrap(), tcp)
            .await
            .unwrap();
        // The listener's preface: the handshake was accepted.
        let mut buf = [0u8; 64];
        assert!(stream.read(&mut buf).await.unwrap() > 0);
        assert_eq!(
            stream.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "round {round}"
        );
        // The client preface (and an empty SETTINGS frame): counted as accepted.
        use tokio::io::AsyncWriteExt;
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let started = Instant::now();
        while crate::health::write_forward_connections(net, "verified", "accepted") < round + 1 {
            assert!(started.elapsed() < Duration::from_secs(5), "round {round}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert_eq!(
        crate::health::write_forward_connections(net, "verified", "accepted"),
        2
    );
}

/// A TLS connection is counted `accepted` only once its whole HTTP/2 client preface arrived:
/// 24 other bytes, or the fixed part of the preface without the SETTINGS frame, are `refused`.
#[tokio::test]
async fn a_tls_connection_counts_as_accepted_only_with_the_whole_client_preface() {
    crate::health::init_metrics();
    let net = "tls-preface-count";
    let pki = pki();
    let deadline = Duration::from_millis(600);
    let (addr, _) = listener_with(net, ListenerMode::Required, &pki, deadline, false).await;
    let settings = ClientTlsSettings {
        ca_file: pki.ca_file.clone(),
        server_name: Some("hub.test".to_string()),
        cert_file: Some(pki.client.cert_file.clone()),
        key: Some(KeySecret::new(CLIENT_KEY_SETTING, &pki.client.key_b64)),
    };
    let client = settings.load("127.0.0.1").unwrap();
    for (i, first) in [&b"XXXXXXXXXXXXXXXXXXXXXXXX"[..], &CLIENT_PREFACE_MAGIC[..]]
        .into_iter()
        .enumerate()
    {
        let connected = Instant::now();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(client.config.clone())
            .connect(client.server_name.clone(), tcp)
            .await
            .unwrap();
        use tokio::io::AsyncWriteExt;
        stream.write_all(first).await.unwrap();
        stream.flush().await.unwrap();
        let started = Instant::now();
        while crate::health::write_forward_connections(net, "verified", "refused") < i as u64 + 1 {
            assert!(started.elapsed() < Duration::from_secs(5), "case {i}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Other bytes are refused at once; the fixed part alone only at the deadline (not before
        // the rest of the preface could still have arrived).
        if i == 1 {
            assert!(connected.elapsed() >= deadline - Duration::from_millis(100));
        }
        assert_eq!(
            crate::health::write_forward_connections(net, "verified", "refused"),
            i as u64 + 1,
            "case {i}"
        );
        drop(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        crate::health::write_forward_connections(net, "verified", "refused"),
        2
    );
    assert_eq!(
        crate::health::write_forward_connections(net, "verified", "accepted"),
        0
    );
}

#[test]
fn the_client_preface_is_its_fixed_part_and_a_settings_frame() {
    let mut whole = CLIENT_PREFACE_MAGIC.to_vec();
    whole.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]);
    assert_eq!(client_preface(&whole), Some(true));
    for n in [0, 10, 24, 30, whole.len() - 1] {
        assert_eq!(client_preface(&whole[..n]), None, "{n} bytes: not yet");
    }
    assert_eq!(client_preface(b"GET / HTTP/1.1\r\n"), Some(false));
    let mut ack = CLIENT_PREFACE_MAGIC.to_vec();
    ack.extend_from_slice(&[0, 0, 0, 4, 1, 0, 0, 0, 0]);
    assert_eq!(client_preface(&ack), Some(false), "a SETTINGS ACK");
    let mut other = CLIENT_PREFACE_MAGIC.to_vec();
    other.extend_from_slice(&[0, 0, 4, 8, 0, 0, 0, 0, 0]);
    assert_eq!(client_preface(&other), Some(false), "not SETTINGS");
}

#[test]
fn keys_decode_from_base64_der_and_are_never_printed() {
    let key = KeyPair::generate().unwrap();
    let der = key.serialize_der();
    use base64::Engine;
    for encoded in [
        base64::engine::general_purpose::STANDARD.encode(&der),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(&der),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der),
    ] {
        let secret = KeySecret::new(CLIENT_KEY_SETTING, &encoded);
        assert_eq!(secret.decode().unwrap().secret_der(), der.as_slice());
        let printed = format!("{secret:?}");
        assert_eq!(
            printed,
            format!("KeySecret({CLIENT_KEY_SETTING}, <redacted>)")
        );
        // Nor in the raw settings it came from.
        let raw = RawClientTls {
            key: Some(&encoded),
            ..RawClientTls::default()
        };
        assert!(!format!("{raw:?}").contains(&encoded[..16]));
        let raw = write_forward::RawServerTls {
            key: Some(&encoded),
            ..write_forward::RawServerTls::default()
        };
        assert!(!format!("{raw:?}").contains(&encoded[..16]));
    }
    for bad in ["not base64 at all!", "aGVsbG8"] {
        let e = KeySecret::new(CLIENT_KEY_SETTING, bad)
            .decode()
            .unwrap_err()
            .to_string();
        assert!(e.contains(CLIENT_KEY_SETTING) && !e.contains(bad), "{e}");
    }
}

/// Both ends offer the hybrid group first: the provider's own order, not configured here.
#[test]
fn the_provider_offers_x25519mlkem768_first() {
    assert_eq!(
        provider().kx_groups.first().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}

/// The process default (store connections): aws-lc-rs with the classical groups only and the
/// TLS 1.3 cipher suites of aws-lc-rs's default provider; and it is what
/// `install_default_provider` installs (or finds installed).
#[test]
fn the_process_default_is_aws_lc_rs_with_classical_groups() {
    let groups = |p: &rustls::crypto::CryptoProvider| -> Vec<NamedGroup> {
        p.kx_groups.iter().map(|g| g.name()).collect()
    };
    let suites = |p: &rustls::crypto::CryptoProvider| -> Vec<rustls::CipherSuite> {
        p.cipher_suites.iter().map(|s| s.suite()).collect()
    };
    let p = process_default_provider();
    assert_eq!(
        groups(&p),
        [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
    assert_eq!(
        suites(&p),
        [
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    );
    assert!(install_default_provider());
}

/// The connector refuses a URL whose scheme its TLS configuration does not match (no cleartext
/// for an https:// URL, no TLS for an http:// one): a connect error, decided locally.
#[tokio::test]
async fn the_connector_refuses_a_scheme_its_tls_does_not_match() {
    use tower::Service;
    // A cleartext connector given an https:// URL: refused before any connection.
    let mut plain = ForwardConnector::new(Duration::from_secs(1), None, "tls-scheme");
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let error = plain
        .call(format!("https://{addr}").parse().unwrap())
        .await
        .err()
        .expect("refused");
    assert!(error.to_string().contains("scheme"), "{error}");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), socket.accept())
            .await
            .is_err(),
        "nothing connected"
    );
    // A TLS connector given an http:// URL: refused before any connection (a listener is
    // bound; nothing connects to it).
    let pki = pki();
    let settings = ClientTlsSettings {
        ca_file: pki.ca_file.clone(),
        server_name: Some("hub.test".to_string()),
        cert_file: None,
        key: None,
    };
    let tls = Arc::new(settings.load("127.0.0.1").unwrap());
    let mut secure = ForwardConnector::new(Duration::from_secs(1), Some(tls), "tls-scheme");
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let error = secure
        .call(format!("http://{addr}").parse().unwrap())
        .await
        .err()
        .expect("refused");
    assert!(error.to_string().contains("scheme"), "{error}");
    // Nothing connected to the listener.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), socket.accept())
            .await
            .is_err()
    );
}

#[test]
fn listener_modes_parse() {
    assert_eq!(ListenerMode::parse(None).unwrap(), ListenerMode::Off);
    assert_eq!(ListenerMode::parse(Some(" ")).unwrap(), ListenerMode::Off);
    assert_eq!(ListenerMode::parse(Some("off")).unwrap(), ListenerMode::Off);
    assert_eq!(
        ListenerMode::parse(Some("optional")).unwrap(),
        ListenerMode::Optional
    );
    assert_eq!(
        ListenerMode::parse(Some(" required ")).unwrap(),
        ListenerMode::Required
    );
    assert!(ListenerMode::parse(Some("on")).is_err());
    assert!(ListenerMode::parse(Some("Required")).is_err());
}

/// The files are read at startup, with errors that name the setting (and never a key).
#[test]
fn missing_or_wrong_files_fail_the_load_by_setting() {
    let pki = pki();
    let good = ClientTlsSettings {
        ca_file: pki.ca_file.clone(),
        server_name: None,
        cert_file: Some(pki.client.cert_file.clone()),
        key: Some(KeySecret::new(CLIENT_KEY_SETTING, &pki.client.key_b64)),
    };
    good.load("hub.test").unwrap();
    let mut missing_ca = good.clone();
    missing_ca.ca_file = "/nonexistent/forward-ca.pem".to_string();
    let e = missing_ca.load("hub.test").unwrap_err().to_string();
    assert!(e.contains("REPLAY_WRITE_FORWARD_TLS_CA_FILE"), "{e}");
    let mut not_pem = good.clone();
    not_pem.ca_file = pki.client.cert_file.replace(".pem", "-absent.pem");
    std::fs::write(&not_pem.ca_file, "no certificate here").unwrap();
    let e = format!("{:#}", not_pem.load("hub.test").unwrap_err());
    assert!(e.contains("REPLAY_WRITE_FORWARD_TLS_CA_FILE"), "{e}");
    // A key that is not the certificate's.
    let mut mismatched = good.clone();
    mismatched.key = Some(KeySecret::new(CLIENT_KEY_SETTING, &pki.server.key_b64));
    let e = format!("{:#}", mismatched.load("hub.test").unwrap_err());
    assert!(e.contains("REPLAY_WRITE_FORWARD_TLS_CERT_FILE"), "{e}");
    assert!(!e.contains(&pki.server.key_b64[..16]), "{e}");
    let mismatched_listener = ServerTlsSettings {
        mode: ListenerMode::Required,
        cert_file: pki.server.cert_file.clone(),
        key: Some(KeySecret::new(RECEIVER_KEY_SETTING, &pki.client.key_b64)),
        client_ca_file: pki.ca_file.clone(),
    };
    let e = format!("{:#}", mismatched_listener.load("net").unwrap_err());
    assert!(e.contains("WRITE_FORWARD_TLS_CERT_FILE"), "{e}");
    assert!(!e.contains("REPLAY_"), "the listener's own setting: {e}");
    assert!(!e.contains(&pki.client.key_b64[..16]), "{e}");
    let mut no_key = good.clone();
    no_key.key = None;
    let e = no_key.check("hub.test").unwrap_err().to_string();
    assert!(e.contains(CLIENT_KEY_SETTING), "{e}");
    let mut no_cert = good.clone();
    no_cert.cert_file = None;
    let e = no_cert.check("hub.test").unwrap_err().to_string();
    assert!(e.contains("REPLAY_WRITE_FORWARD_TLS_CERT_FILE"), "{e}");
    let mut bad_name = good;
    bad_name.server_name = Some("not a name".to_string());
    let e = bad_name.check("hub.test").unwrap_err().to_string();
    assert!(e.contains("REPLAY_WRITE_FORWARD_TLS_SERVER_NAME"), "{e}");

    let server = ServerTlsSettings {
        mode: ListenerMode::Required,
        cert_file: pki.server.cert_file.clone(),
        key: None,
        client_ca_file: pki.ca_file.clone(),
    };
    let e = server.check().unwrap_err().to_string();
    assert!(e.contains(RECEIVER_KEY_SETTING), "{e}");
    assert!(!e.contains("REPLAY_"), "the listener's own setting: {e}");
}
