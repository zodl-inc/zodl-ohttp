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

//! The default backend client (hyper-tls over native-tls) and the post-quantum contexts
//! (`pq_tls`) trust the same roots: both find them with `openssl-probe`, here pointed at a file
//! of its own (`SSL_CERT_FILE`) before either looks. A server whose certificate is in that file
//! is trusted by both, one whose certificate is not by neither. Its own process: the variables
//! are set before anything reads them.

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
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509NameBuilder, X509};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;
use zodl_ohttp_gateway::pq_tls::{self, ProbeOutcome};

fn self_signed(cn: &str) -> (PKey<Private>, X509) {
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
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(san).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (key, cert.build())
}

/// A TLS 1.2/1.3 server (the hybrid group first where the library has it) answering `200 ok`.
fn spawn_server(key: PKey<Private>, cert: X509) -> SocketAddr {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    if pq_tls::hybrid_groups_supported() {
        builder.set_groups_list("X25519MLKEM768:X25519").unwrap();
    }
    builder.set_private_key(&key).unwrap();
    builder.set_certificate(&cert).unwrap();
    let acceptor = builder.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let acceptor = acceptor.clone();
            std::thread::spawn(move || {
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

async fn get<C>(connector: C, url: &str) -> bool
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    let client: Client<C, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(connector);
    let request = hyper::Request::get(url)
        .body(Full::new(Bytes::new()))
        .unwrap();
    match tokio::time::timeout(Duration::from_secs(5), client.request(request)).await {
        Ok(Ok(response)) => {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            body.as_ref() == b"ok"
        }
        _ => false,
    }
}

#[tokio::test]
async fn the_backend_client_and_the_pq_contexts_trust_the_same_roots() {
    let (trusted_key, trusted) = self_signed("in the root file");
    let (other_key, other) = self_signed("not in the root file");
    let dir = std::env::temp_dir().join(format!("pq-roots-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("roots.pem");
    std::fs::write(&file, trusted.to_pem().unwrap()).unwrap();
    // Before anything reads them (this file's only test, its own process).
    std::env::set_var("SSL_CERT_FILE", &file);
    std::env::set_var("SSL_CERT_DIR", dir.join("none"));

    // Both found the same place.
    assert_eq!(pq_tls::root_locations().0.as_deref(), Some(file.as_path()));

    let good = spawn_server(trusted_key, trusted);
    let bad = spawn_server(other_key, other);
    let backend = hyper_tls::HttpsConnector::new();
    assert!(get(backend.clone(), &format!("https://{good}/")).await);
    assert!(!get(backend, &format!("https://{bad}/")).await);

    if !pq_tls::hybrid_groups_supported() {
        assert!(
            std::env::var_os("OHTTP_TEST_REQUIRE_HYBRID_TLS").is_none(),
            "OHTTP_TEST_REQUIRE_HYBRID_TLS is set but the TLS library has no hybrid group"
        );
        return;
    }
    let pq = pq_tls::PqHttpsConnector::new().unwrap();
    assert!(get(pq.clone(), &format!("https://{good}/")).await);
    assert!(!get(pq, &format!("https://{bad}/")).await);
    let probe = pq_tls::ProbeTls::system().unwrap();
    let timeout = Duration::from_secs(5);
    assert_eq!(
        pq_tls::probe_addrs(probe, "127.0.0.1", &[good], timeout).await,
        ProbeOutcome::Pq
    );
    assert_eq!(
        pq_tls::probe_addrs(probe, "127.0.0.1", &[bad], timeout).await,
        ProbeOutcome::Unknown
    );
    let _ = std::fs::remove_dir_all(&dir);
}
