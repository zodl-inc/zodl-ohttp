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

//! A `Client` leaves the rustls process default provider alone: none is installed before, and
//! none after the client was built and has tried to connect. A test binary of its own: the
//! process default is global.

use std::time::Duration;

use zodl_ohttp_client::{Client, Error, KeyConfigSource, Network, Request, VerifyingKey};

#[tokio::test]
async fn a_client_installs_no_process_default() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    // A listener that accepts and closes: the send fails, after a connection attempt.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            drop(tcp);
        }
    });
    let signer = VerifyingKey::from_bytes(
        &ed25519_dalek::SigningKey::from_bytes(&[5; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    let client = Client::new(
        format!("https://localhost:{port}/relay"),
        KeyConfigSource::Signed {
            url: format!("https://localhost:{port}/ohttp-configs/signed"),
            network: Network::Testnet,
            signer,
        },
    )
    .unwrap();
    let request = Request::new("GET", "backend.example", "/v1/info");
    let result = client.send(&request, Duration::from_secs(5)).await;
    assert!(
        !matches!(result, Ok(_) | Err(Error::Setup { .. })),
        "{result:?}"
    );
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
}
