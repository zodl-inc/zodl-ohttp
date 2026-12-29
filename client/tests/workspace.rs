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

//! Checks that need the rest of the repository: the gateway's request parser
//! (`zodl-ohttp-gateway`'s library) and the documented test vector. Like `gateway.rs`,
//! `gateway_core.rs` and `chunked.rs`, this file is left out of the published crate
//! (`exclude` in `Cargo.toml`), whose dev-dependencies do not include the gateway.

use zodl_ohttp_client::{
    encode_bhttp_request, encode_request, BhttpRequest, ClientProfile, Request,
};
use zodl_ohttp_gateway::ohttp::parse_inner_request;

const SEND_TRANSACTION: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction";

#[test]
fn the_crates_test_vector_is_the_documented_one() {
    assert_eq!(
        include_str!("../testdata/signed-configs-test-vector.json"),
        include_str!("../../docs/signed-configs-test-vector.json")
    );
}

#[test]
fn the_crates_relay_weights_vector_is_the_documented_one() {
    assert_eq!(
        include_str!("../testdata/relay-weights-test-vector.json"),
        include_str!("../../docs/relay-weights-test-vector.json")
    );
}

#[test]
fn the_crates_relay_weights_v2_vector_is_the_documented_one() {
    assert_eq!(
        include_str!("../testdata/relay-weights-v2-test-vector.json"),
        include_str!("../../docs/relay-weights-v2-test-vector.json")
    );
}

#[test]
fn the_crates_relay_url_vectors_are_the_documented_ones() {
    assert_eq!(
        include_str!("../testdata/relay-url-vectors.json"),
        include_str!("../../docs/relay-url-vectors.json")
    );
}

#[test]
fn a_request_encodes_as_the_gateway_reads_it() {
    let request = Request::new("POST", "backend.example", "/v1/slots/ab/entries?since=3")
        .header("content-type", "application/json")
        .body(br#"{"a":1}"#.to_vec());
    let encoded = encode_request(&request).unwrap();
    let inner = parse_inner_request(&encoded).unwrap();
    assert_eq!(inner.method, "POST");
    assert_eq!(inner.authority, "backend.example");
    assert_eq!(inner.path, "/v1/slots/ab/entries?since=3");
    assert_eq!(inner.body, br#"{"a":1}"#);
    assert!(inner
        .headers
        .iter()
        .any(|(k, v)| k == "content-type" && v == "application/json"));
}

/// The padding after the message (`src/message.rs` checks it is zeros) is skipped: the gateway
/// reads exactly the request's method, authority, path, headers (and the freshness stamp) and
/// body, and refuses a non-zero byte there.
#[test]
fn the_gateway_reads_a_padded_request_as_the_request() {
    for (path, body) in [
        (
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
            vec![0; 5],
        ),
        (SEND_TRANSACTION, vec![7; 20_000]),
    ] {
        let request = Request::new("POST", "gw.example", path)
            .header("content-type", "application/grpc")
            .body(body.clone());
        let padded = encode_request(&request).unwrap();
        let inner = parse_inner_request(&padded).unwrap();
        assert_eq!(
            (
                inner.method.as_str(),
                inner.authority.as_str(),
                inner.path.as_str()
            ),
            ("POST", "gw.example", path)
        );
        assert_eq!(inner.body, body);
        let (stamps, others): (Vec<_>, Vec<_>) = inner
            .headers
            .iter()
            .partition(|(k, _)| k == "ohttp-freshness");
        assert_eq!(stamps.len(), 1);
        assert!(stamps[0].1.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(
            others
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
            [("content-type", "application/grpc")]
        );
        // Non-zero bytes after the message are refused.
        let mut junk = padded.clone();
        *junk.last_mut().unwrap() = 1;
        assert!(parse_inner_request(&junk).is_err());
    }
}

/// The requests the wallets send, encoded under every client profile, parse at the gateway as
/// they were written: lightwalletd gRPC calls with the metadata a gRPC client adds, a
/// `SendTransaction`, and extension calls with field names in any case, an empty value, a port
/// and a query. The gateway's parser checks field names, values and control data (RFC 9292),
/// so this pins that the clients' requests pass those checks.
#[test]
fn every_profiles_requests_parse_at_the_gateway() {
    let grpc = |path: &str, body: Vec<u8>| {
        BhttpRequest::new("POST", "gw.example", path)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", "tonic/0.14.2")
            .header("grpc-timeout", "30S")
            .header("grpc-accept-encoding", "identity, deflate, gzip")
            .body(body)
    };
    let requests = [
        grpc(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
            vec![0; 5],
        ),
        grpc(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange",
            vec![0, 0, 0, 0, 4, 10, 2, 8, 1],
        ),
        grpc(SEND_TRANSACTION, vec![7; 20_000]),
        BhttpRequest::new(
            "GET",
            "api.example:8443",
            "/v1/rates?pair=ZEC-USD&n=%E2%82%AC",
        )
        .header("Accept", "application/json")
        .header("X-Request-Id", "")
        .header("x-ohttp-synthetic", "1"),
        BhttpRequest::new("POST", "api.example", "/v1/quotes")
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Authorization", "Bearer abc.def-ghi")
            .body(br#"{"amount":"1.5"}"#.to_vec()),
    ];
    for id in 1..=5 {
        let profile = ClientProfile::by_id(id).unwrap();
        for request in &requests {
            let encoded = encode_bhttp_request(request, &profile.encode).unwrap();
            let inner = parse_inner_request(&encoded)
                .unwrap_or_else(|e| panic!("profile {id}, {request:?}: {e}"));
            assert_eq!(inner.method.as_bytes(), request.method, "profile {id}");
            assert_eq!(
                inner.authority.as_bytes(),
                request.authority,
                "profile {id}"
            );
            assert_eq!(inner.path.as_bytes(), request.path, "profile {id}");
            assert_eq!(inner.body, request.body, "profile {id}");
            let sent: Vec<(Vec<u8>, Vec<u8>)> = request
                .headers
                .iter()
                .filter(|(name, _)| !name.eq_ignore_ascii_case(b"x-ohttp-synthetic"))
                .map(|(name, value)| {
                    let name = if profile.encode.lowercase_header_names {
                        name.to_ascii_lowercase()
                    } else {
                        name.clone()
                    };
                    (name, value.clone())
                })
                .collect();
            let received: Vec<(Vec<u8>, Vec<u8>)> = inner
                .headers
                .iter()
                .filter(|(name, _)| name != "ohttp-freshness")
                .map(|(name, value)| (name.clone().into_bytes(), value.clone().into_bytes()))
                .collect();
            assert_eq!(received, sent, "profile {id}");
        }
    }
}

/// What the client still encodes but the gateway's parser refuses (RFC 9292 field and control
/// data checks): a path with raw non-ASCII bytes and a header value with white space at an end.
/// The gateway answers such a request `400`; the client does not rewrite it.
#[test]
fn the_gateway_refuses_what_rfc_9292_does_not_allow() {
    let raw_path = BhttpRequest::new("GET", "api.example", "/v1/caf\u{e9}");
    let edge_space = BhttpRequest::new("GET", "api.example", "/v1/a").header("x-note", "a ");
    for id in 1..=5 {
        let profile = ClientProfile::by_id(id).unwrap();
        for request in [&raw_path, &edge_space] {
            let encoded = encode_bhttp_request(request, &profile.encode).unwrap();
            assert!(
                parse_inner_request(&encoded).is_err(),
                "profile {id}, {request:?}"
            );
        }
    }
}
