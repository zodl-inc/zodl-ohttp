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

//! Chunked OHTTP (draft-ietf-ohai-chunked-ohttp-08) round trips against the gateway's own
//! code: the client seals a chunked request the gateway opens, and the gateway's streaming
//! encoder (`chunked_stream::encode_response_stream`, the one the handler uses) produces what
//! `ChunkedResponseDecoder` opens, chunk by chunk, before the upstream has ended.

use std::collections::HashMap;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use zodl_ohttp_client::{
    collect_response, encapsulate_chunked_request, encapsulate_chunked_request_with_rng,
    ChunkedResponseDecoder, ChunkedResponseOpener, Error, KeyConfig, ResponseEvent,
};

use zodl_ohttp_gateway::{
    chunked_stream::{encode_response_stream, encode_response_stream_padded, UpFrame},
    config::Config,
    hpke::{KeyState, ResponseContext},
    ohttp_chunked::{open_chunked_request, OpenedRequest},
};

/// The gateway's configuration with only its HPKE keys set.
fn gateway_config(key_id: u8, private_key_hex: &str) -> Config {
    Config {
        port: 0,
        lwd_addr: String::new(),
        mode: "ohttp".to_string(),
        relay_secrets: vec![],
        hpke_private_key: None,
        hpke_key_id: key_id,
        hpke_keys: vec![(key_id, private_key_hex.to_string())],
        lwd_timeout_secs: 80,
        long_poll_max_initial_silence_secs: 25,
        long_poll_idle_secs: 3,
        sse_keepalive_secs: 20,
        redis_url: String::new(),
        redis_security_url: String::new(),
        backends: HashMap::new(),
        backend_headers: HashMap::new(),
        backends_policy: HashMap::new(),
        backends_policy_default_allow: false,
        max_inflight_lwd: 128,
        max_inflight_lwd_heavy: 32,
        lwd_heavy_block_range: 100,
        redis_op_timeout_ms: 250,
        max_cache_get_concurrency: 64,
        max_large_response_concurrency: 2,
        large_response_threshold: 8 * 1024 * 1024,
        max_upstream_response_bytes: 64 * 1024 * 1024,
        max_inflight_upstream: 256,
        max_inflight_per_backend: 64,
        max_block_range: 1000,
        allow_unauthenticated_relay: false,
        proxy_allow_suffixes: vec![],
        network: "testnet".to_string(),
        log_outer_header_names: false,
        gateway_hosts: vec![],
        configs_signing_seed: None,
        relay_weights_file: None,
        chunk_size: 16384,
        chunk_flush_ms: 50,
        flexa_publishable_key: None,
        flexa_alias: None,
        near_alias: None,
        coinbase: Default::default(),
        dynamic_hosts: Default::default(),
        host_list: Default::default(),
        third_party_query_rules: Default::default(),
        relay_secret_on_key_config: zodl_ohttp_gateway::config::RelaySecretOnKeyConfig::Off,
        lwd_permit_wait_ms: 2000,
        lwd_permit_max_waiters: 0,
    }
}

fn private_key(key_id: u8) -> String {
    format!("{:064x}", u64::from(key_id) + 0xa0)
}

fn key_state(key_id: u8) -> KeyState {
    KeyState::new(&gateway_config(key_id, &private_key(key_id))).unwrap()
}

/// A client request sealed to the gateway and opened there: the gateway's response context
/// and the client's opener for it.
async fn exchange(gateway: &KeyState) -> (ResponseContext, ChunkedResponseOpener) {
    let key_config = KeyConfig::select(&gateway.public_config()).unwrap();
    let request_plaintext = b"GET /test HTTP/1.1\r\nHost: backend.example\r\n\r\n";
    let (sealed_request, opener) =
        encapsulate_chunked_request(&key_config, request_plaintext).unwrap();
    let OpenedRequest {
        plaintext: decrypted_request,
        response_ctx,
        ..
    } = open_chunked_request(&sealed_request[..], gateway).unwrap();
    assert_eq!(decrypted_request, request_plaintext);
    (response_ctx, opener)
}

fn grpc_trailers() -> Vec<(String, String)> {
    vec![
        ("grpc-status".to_string(), "0".to_string()),
        ("grpc-message".to_string(), String::new()),
    ]
}

/// An upstream that yields `frames` `gap` apart, then the gRPC trailers.
fn slow_upstream(
    frames: Vec<Vec<u8>>,
    gap: Duration,
) -> impl Stream<Item = anyhow::Result<UpFrame>> + Send + 'static {
    futures_util::stream::unfold(
        (frames.into_iter(), false),
        move |(mut it, done)| async move {
            if done {
                return None;
            }
            match it.next() {
                Some(f) => {
                    tokio::time::sleep(gap).await;
                    Some((Ok(UpFrame::Data(Bytes::from(f))), (it, false)))
                }
                None => Some((Ok(UpFrame::Trailers(grpc_trailers())), (it, true))),
            }
        },
    )
}

fn headers() -> Vec<(String, String)> {
    vec![("content-type".to_string(), "application/grpc".to_string())]
}

/// Sealed chunk lengths on the wire: everything after the response nonce, each item one chunk.
fn sealed_lengths(wire: &[Bytes]) -> Vec<usize> {
    wire[1..].iter().map(|b| b.len()).collect()
}

#[tokio::test(start_paused = true)]
async fn first_data_is_decoded_before_the_upstream_ends() {
    let gateway = key_state(1);
    let (ctx, opener) = exchange(&gateway).await;
    let chunk_size = 1024;
    // Three 3000-byte frames, 10 ms apart (inside the 50 ms stall flush, so every chunk is a
    // fast-path chunk): the first frame alone fills two full chunks.
    let frames: Vec<Vec<u8>> = (1..=3u8).map(|i| vec![i; 3000]).collect();
    let body: Vec<u8> = frames.iter().flatten().copied().collect();
    let mut wire = Box::pin(encode_response_stream(
        ctx,
        200,
        headers(),
        slow_upstream(frames, Duration::from_millis(10)),
        chunk_size,
        Duration::from_millis(50),
        "test".to_string(),
    ));

    let started = tokio::time::Instant::now();
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    let mut events = Vec::new();
    let mut first_data_at = None;
    let mut sealed = Vec::new();
    while let Some(item) = wire.next().await {
        let bytes = item.unwrap();
        sealed.push(bytes.clone());
        for event in decoder.push(&bytes).unwrap() {
            if first_data_at.is_none() && matches!(event, ResponseEvent::Data(_)) {
                first_data_at = Some(started.elapsed());
            }
            events.push(event);
        }
    }
    let end = decoder.finish().unwrap();
    assert!(end.contains(&ResponseEvent::End));
    events.extend(end);

    // The first Data event came with the first frame (10 ms), not with the end (30 ms).
    let first_data_at = first_data_at.expect("data decoded");
    assert!(
        first_data_at >= Duration::from_millis(10),
        "{first_data_at:?}"
    );
    assert!(
        first_data_at < Duration::from_millis(20),
        "{first_data_at:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(30));

    // Every wire chunk carries chunk_size bytes of plaintext: the non-final ones are all the
    // same length, and the final one differs only by its 1-byte (zero) length prefix.
    let lens = sealed_lengths(&sealed);
    assert!(lens.len() >= 9, "{lens:?}");
    let (last, non_final) = lens.split_last().unwrap();
    assert!(
        non_final.iter().all(|l| *l == 2 + chunk_size + 16),
        "{lens:?}"
    );
    assert_eq!(*last, 1 + chunk_size + 16, "{lens:?}");

    let response = collect_response(events.clone()).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("application/grpc"));
    assert_eq!(response.header("grpc-status"), Some("0"));
    assert_eq!(response.body, body);
    assert!(events
        .iter()
        .any(|e| matches!(e, ResponseEvent::Trailers(t) if *t == grpc_trailers())));
}

#[tokio::test]
async fn the_decoder_gives_the_same_message_for_every_byte_split() {
    let gateway = key_state(2);
    let (ctx, opener) = exchange(&gateway).await;
    let body = vec![0x5au8; 5000];
    let wire: Vec<Bytes> = encode_response_stream(
        ctx,
        200,
        headers(),
        slow_upstream(vec![body.clone()], Duration::ZERO),
        512,
        Duration::from_millis(50),
        "test".to_string(),
    )
    .map(|r| r.unwrap())
    .collect()
    .await;
    let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();

    for step in [1usize, 7, 100, flat.len()] {
        let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
        let mut events = Vec::new();
        for piece in flat.chunks(step) {
            events.extend(decoder.push(piece).unwrap());
        }
        events.extend(decoder.finish().unwrap());
        let response = collect_response(events).unwrap();
        assert_eq!(response.status, 200, "step {step}");
        assert_eq!(response.body, body, "step {step}");
        assert_eq!(response.header("grpc-status"), Some("0"), "step {step}");
    }
    // The whole-response opener agrees.
    let response = opener.open_response(&flat).unwrap();
    assert_eq!(response.body, body);
}

/// RESPONSE_PADDING=off or sensitive: a final chunk that ends with the trailers, no zero bytes
/// after them, decodes like a padded one, streamed or whole.
#[tokio::test]
async fn an_unpadded_response_decodes() {
    let gateway = key_state(4);
    let (ctx, opener) = exchange(&gateway).await;
    let body = vec![0x42u8; 1500];
    let wire: Vec<Bytes> = encode_response_stream_padded(
        ctx,
        200,
        headers(),
        slow_upstream(vec![body.clone()], Duration::ZERO),
        1024,
        Duration::from_millis(50),
        "test".to_string(),
        false,
    )
    .map(|r| r.unwrap())
    .collect()
    .await;
    let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();

    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    let mut events = decoder.push(&flat).unwrap();
    events.extend(decoder.finish().unwrap());
    let response = collect_response(events).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, body);
    assert_eq!(response.header("grpc-status"), Some("0"));

    let response = opener.open_response(&flat).unwrap();
    assert_eq!(response.body, body);
}

#[tokio::test]
async fn truncation_tampering_and_padding() {
    let gateway = key_state(3);
    let (ctx, opener) = exchange(&gateway).await;
    let wire: Vec<Bytes> = encode_response_stream(
        ctx,
        403,
        vec![("content-type".to_string(), "text/plain".to_string())],
        slow_upstream(vec![b"policy denied".to_vec()], Duration::ZERO),
        2048,
        Duration::from_millis(50),
        "test".to_string(),
    )
    .map(|r| r.unwrap())
    .collect()
    .await;
    let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();

    // The final chunk is padded to 2048 bytes of plaintext, and the decoder accepts that.
    assert_eq!(flat.len(), 16 + 1 + 2048 + 16);
    let response = opener.open_response(&flat).unwrap();
    assert_eq!(response.status, 403);
    assert_eq!(response.body, b"policy denied");

    // Cut before the final chunk ends: finish() refuses (no final chunk opened).
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    decoder.push(&flat[..flat.len() / 2]).unwrap();
    assert!(matches!(decoder.finish(), Err(Error::Open)));

    // Cut before the final chunk began (inside the nonce, or before the final-chunk marker):
    // the exchange broke off, which is not a malformed answer.
    for cut in [0, 8, 16] {
        let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
        decoder.push(&flat[..cut]).unwrap();
        assert!(
            matches!(decoder.finish(), Err(Error::Truncated)),
            "cut at {cut}"
        );
    }

    // A flipped bit anywhere fails authentication.
    let mut tampered = flat.clone();
    tampered[flat.len() / 2] ^= 1;
    assert!(opener.open_response(&tampered).is_err());

    // Bytes after the final chunk's tag are not padding: they break the AEAD tag check.
    let mut extended = flat.clone();
    extended.extend_from_slice(&[0, 0, 0, 0]);
    assert!(opener.open_response(&extended).is_err());
}

#[tokio::test]
async fn non_zero_padding_inside_the_final_chunk_is_rejected() {
    // Build the plaintext by hand: a complete message followed by a non-zero byte, sealed as
    // the one final chunk, must be refused as invalid padding (RFC 9292 §3.8).
    let gateway = key_state(4);
    let (ctx, opener) = exchange(&gateway).await;
    let mut plaintext = vec![3u8, 0x40, 200, 0, 0, 0]; // framing, 200, no headers/body/trailers
    plaintext.push(0); // zero padding is fine
    let good = seal_single_final_chunk(&ctx, &plaintext);
    opener.open_response(&good).unwrap();
    plaintext.push(1);
    let bad = seal_single_final_chunk(&ctx, &plaintext);
    assert!(matches!(
        opener.open_response(&bad),
        Err(zodl_ohttp_client::Error::BhttpFormat(_))
    ));
}

/// `nonce || varint(0) || Seal(final chunk)` with the gateway's own sealer.
fn seal_single_final_chunk(ctx: &ResponseContext, plaintext: &[u8]) -> Vec<u8> {
    use zodl_ohttp_gateway::chunked_stream::ChunkSealer;
    let nonce = [0x42u8; 16];
    let mut sealer = ChunkSealer::new(ctx, &nonce).unwrap();
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealer.seal(plaintext, true).unwrap());
    out
}

/// A non-final chunk that does not authenticate fails like a final one (`Error::Open`, which
/// the wallets map to INTERNAL), on the streaming and the whole-response paths alike; a cut
/// before the final chunk stays `Error::Truncated`.
#[tokio::test]
async fn a_non_final_chunk_that_does_not_open_is_an_open_error() {
    use zodl_ohttp_gateway::chunked_stream::ChunkSealer;
    let gateway = key_state(5);
    let (ctx, opener) = exchange(&gateway).await;
    let nonce = [0x24u8; 16];
    let mut sealer = ChunkSealer::new(&ctx, &nonce).unwrap();
    let mut message = vec![3u8, 0x40, 200, 0, 5];
    message.extend_from_slice(b"hello");
    let first = sealer.seal(&message, false).unwrap();
    let last = sealer.seal(&[0, 0, 0], true).unwrap();
    let mut wire = nonce.to_vec();
    wire.extend_from_slice(&first);
    wire.extend_from_slice(&last);
    assert_eq!(opener.open_response(&wire).unwrap().body, b"hello");

    // A flipped bit in the non-final chunk's ciphertext.
    let mut tampered = wire.clone();
    tampered[nonce.len() + 4] ^= 1;
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(matches!(decoder.push(&tampered), Err(Error::Open)));
    assert!(matches!(opener.open(&tampered), Err(Error::Open)));
    assert!(matches!(opener.open_response(&tampered), Err(Error::Open)));

    // A non-final chunk too short to hold its tag.
    let mut short = nonce.to_vec();
    short.extend_from_slice(&[4, 1, 2, 3, 4]);
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(matches!(decoder.push(&short), Err(Error::Open)));
    assert!(matches!(opener.open(&short), Err(Error::Open)));

    // Cut inside the non-final chunk: nothing failed to open, the exchange broke off.
    let cut = &wire[..nonce.len() + first.len() - 1];
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(decoder.push(cut).unwrap().is_empty());
    assert!(matches!(decoder.finish(), Err(Error::Truncated)));
    assert!(matches!(opener.open(cut), Err(Error::Truncated)));
}

/// A non-final chunk that authenticates but carries no plaintext breaks the draft's rule that
/// non-final chunks are not empty: refused with `Error::BhttpFormat` on the streaming and the
/// whole-response paths alike. (The gateway's sealer refuses to make one, so it is sealed here
/// by hand.)
#[tokio::test]
async fn an_empty_non_final_chunk_is_refused() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    use zodl_ohttp_gateway::chunked_stream::chunk_nonce;
    let gateway = key_state(9);
    let (ctx, opener) = exchange(&gateway).await;
    let nonce = [0x5au8; 16];
    let (aead_key, base_nonce) = ctx.derive_chunked_keys(&nonce).unwrap();
    let cipher = Aes128Gcm::new_from_slice(&aead_key).unwrap();
    let seal = |counter: u64, msg: &[u8], aad: &[u8]| {
        cipher
            .encrypt(
                Nonce::from_slice(&chunk_nonce(&base_nonce, counter)),
                Payload { msg, aad },
            )
            .unwrap()
    };
    let empty = seal(0, b"", b"");
    assert_eq!(empty.len(), 16);
    let mut message = vec![3u8, 0x40, 200, 0, 2];
    message.extend_from_slice(b"ok");
    message.extend_from_slice(&[0, 0]);
    let last = seal(1, &message, b"final");
    let mut wire = nonce.to_vec();
    wire.push(empty.len() as u8);
    wire.extend_from_slice(&empty);
    wire.push(0);
    wire.extend_from_slice(&last);

    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(matches!(decoder.push(&wire), Err(Error::BhttpFormat(_))));
    assert!(matches!(opener.open(&wire), Err(Error::BhttpFormat(_))));
    assert!(matches!(
        opener.open_response(&wire),
        Err(Error::BhttpFormat(_))
    ));

    // The same body without the empty chunk (the final chunk at counter 0) opens.
    let mut good = nonce.to_vec();
    good.push(0);
    good.extend_from_slice(&seal(0, &message, b"final"));
    assert_eq!(opener.open_response(&good).unwrap().body, b"ok");
}

/// An empty request is sealed as the final chunk alone (a non-final chunk must not be empty),
/// which the gateway opens.
#[tokio::test]
async fn an_empty_request_is_the_final_chunk_alone() {
    let gateway = key_state(6);
    let key_config = KeyConfig::select(&gateway.public_config()).unwrap();
    let (sealed, _) = encapsulate_chunked_request(&key_config, &[]).unwrap();
    // hdr (7) || enc (32) || varint(0) || Seal("", aad "final") (16)
    assert_eq!(sealed.len(), 7 + 32 + 1 + 16);
    assert_eq!(sealed[39], 0);
    let OpenedRequest {
        plaintext: opened, ..
    } = open_chunked_request(&sealed[..], &gateway).unwrap();
    assert!(opened.is_empty());
}

/// The largest chunks a conforming gateway can emit (`CHUNK_SIZE` at the client's 64 KiB cap,
/// non-final chunks and a padded final chunk of `MAX_SEALED_RESPONSE_CHUNK_BYTES` each) decode,
/// streamed and whole; one byte more per chunk is refused.
#[tokio::test]
async fn a_chunk_at_the_cap_decodes_and_one_byte_more_is_refused() {
    use zodl_ohttp_client::chunked::{
        MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES, MAX_SEALED_RESPONSE_CHUNK_BYTES,
    };
    assert_eq!(MAX_SEALED_RESPONSE_CHUNK_BYTES, 65536 + 16);

    let gateway = key_state(7);
    let body = vec![0x5au8; 3 * MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES];
    let encode = |ctx, chunk_size| {
        encode_response_stream(
            ctx,
            200,
            headers(),
            slow_upstream(vec![body.clone()], Duration::ZERO),
            chunk_size,
            Duration::from_millis(50),
            "test".to_string(),
        )
        .map(|r| r.unwrap())
        .collect::<Vec<Bytes>>()
    };

    let (ctx, opener) = exchange(&gateway).await;
    let wire = encode(ctx, MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES).await;
    let lengths = sealed_lengths(&wire);
    // Non-final: 4-byte varint prefix + sealed chunk; final: 1-byte prefix + sealed chunk.
    assert!(lengths.len() >= 2, "{lengths:?}");
    assert!(lengths[..lengths.len() - 1]
        .iter()
        .all(|l| *l == 4 + MAX_SEALED_RESPONSE_CHUNK_BYTES));
    assert_eq!(
        *lengths.last().unwrap(),
        1 + MAX_SEALED_RESPONSE_CHUNK_BYTES
    );
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    let mut events = Vec::new();
    for piece in &wire {
        events.extend(decoder.push(piece).unwrap());
    }
    events.extend(decoder.finish().unwrap());
    assert_eq!(collect_response(events).unwrap().body, body);
    let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
    assert_eq!(opener.open_response(&flat).unwrap().body, body);
    assert!(opener.open(&flat).is_ok());

    let (ctx, opener) = exchange(&gateway).await;
    let wire = encode(ctx, MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES + 1).await;
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(matches!(decoder.push(&wire[0]), Ok(events) if events.is_empty()));
    assert!(matches!(decoder.push(&wire[1]), Err(Error::BhttpFormat(_))));
    let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
    assert!(matches!(opener.open(&flat), Err(Error::BhttpFormat(_))));
    assert!(matches!(
        opener.open_response(&flat),
        Err(Error::BhttpFormat(_))
    ));
}

/// A declared chunk length above the cap is refused as soon as the length prefix is read,
/// before any of the chunk arrives (it was buffered up to the whole-response limit before the
/// tag check could fail), and so is a final chunk that grows past the cap.
#[tokio::test]
async fn a_declared_chunk_length_above_the_cap_is_refused_before_buffering() {
    use zodl_ohttp_client::chunked::MAX_SEALED_RESPONSE_CHUNK_BYTES;
    let gateway = key_state(8);
    let (_, opener) = exchange(&gateway).await;
    let nonce = [0x33u8; 16];

    // varint prefixes: cap + 1 (4 bytes), 256 MiB (4 bytes), and the 8-byte varint maximum.
    let mut declared: Vec<Vec<u8>> = Vec::new();
    for len in [
        MAX_SEALED_RESPONSE_CHUNK_BYTES as u64 + 1,
        256 * 1024 * 1024,
    ] {
        declared.push(((len as u32) | 0x8000_0000).to_be_bytes().to_vec());
    }
    declared.push(u64::MAX.to_be_bytes().to_vec());
    for prefix in &declared {
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(prefix);
        // Streaming: the prefix alone fails, nothing of the chunk is waited for.
        let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
        assert!(
            matches!(decoder.push(&wire), Err(Error::BhttpFormat(_))),
            "{prefix:?}"
        );
        // Byte by byte, the failure comes with the prefix's last byte.
        let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
        for b in &wire[..wire.len() - 1] {
            assert!(decoder.push(&[*b]).unwrap().is_empty());
        }
        assert!(matches!(
            decoder.push(&wire[wire.len() - 1..]),
            Err(Error::BhttpFormat(_))
        ));
        // Whole: a length above the cap is malformed, not a cut-short answer.
        assert!(matches!(opener.open(&wire), Err(Error::BhttpFormat(_))));
    }

    // A chunk at the cap is still waited for (it fails to open only once complete).
    let mut wire = nonce.to_vec();
    wire.extend_from_slice(&((MAX_SEALED_RESPONSE_CHUNK_BYTES as u32) | 0x8000_0000).to_be_bytes());
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(decoder.push(&wire).unwrap().is_empty());
    assert!(decoder
        .push(&vec![0u8; MAX_SEALED_RESPONSE_CHUNK_BYTES - 1])
        .unwrap()
        .is_empty());
    assert!(matches!(decoder.push(&[0]), Err(Error::Open)));

    // The final chunk runs to the end of the body: refused once it passes the cap, in one
    // push or across several.
    let mut wire = nonce.to_vec();
    wire.push(0);
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(decoder.push(&wire).unwrap().is_empty());
    assert!(decoder
        .push(&vec![0u8; MAX_SEALED_RESPONSE_CHUNK_BYTES])
        .unwrap()
        .is_empty());
    assert!(matches!(decoder.push(&[0]), Err(Error::BhttpFormat(_))));

    wire.extend_from_slice(&vec![0u8; MAX_SEALED_RESPONSE_CHUNK_BYTES + 1]);
    let mut decoder = ChunkedResponseDecoder::from_opener(&opener);
    assert!(matches!(decoder.push(&wire), Err(Error::BhttpFormat(_))));
    assert!(matches!(opener.open(&wire), Err(Error::BhttpFormat(_))));
}

// ---- The classic suite's wire format, pinned ------------------------------------------------
//
// Fixed inputs, fixed outputs: the key document of a fixed key, a request sealed from a fixed
// ephemeral seed, and the response sealed under a fixed response nonce. A change of the HPKE
// dependency, of its key schedule or of our framing that alters a single byte fails here. The
// sealed bytes are also what clients and gateways of earlier releases send, so the test checks
// both directions: this gateway opens an earlier client's request, and this client opens an
// earlier gateway's response. `gateway/src/hpke.rs` pins the same vector on the gateway's own
// dependency set.

/// Not a clamped X25519 scalar (low bits and top bit set): the key document must not depend on
/// how the HPKE library stores or serializes a private key.
const PINNED_PRIVATE_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const PINNED_KEY_ID: u8 = 7;
/// `GET /ohttp-configs` for that key, and its fingerprint.
const PINNED_KEY_DOCUMENT: &str =
    "0029070020c306fb0ef2bf8b7f93bad98155fa37daec74db0c4cbeda6c6f1dba9d36558252000400010001";
const PINNED_FINGERPRINT: &str = "ea77bce22cfc5124";
/// The 32 bytes the sender's ephemeral key pair is derived from (`ikmE`).
const PINNED_IKM: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const PINNED_REQUEST: &[u8] = b"a pinned request";
/// `hdr || enc || varint(len) || Seal(request) || varint(0) || Seal("", aad "final")`.
const PINNED_SEALED_REQUEST: &str =
    "07002000010001b1f1b840de7a3241b02748cf9b05b74dc8c5e8451298738817bd76aa8ebe8c2b20c4e09c205c53154d4e21b96a91859f91d8a96e30bab336a3e68910b3583692600052cfb69b49f2be5328eacb8caa4f64f7";
const PINNED_RESPONSE_NONCE: [u8; 16] = [0x5a; 16];
const PINNED_RESPONSE: &[u8] = b"a pinned response";
/// `response_nonce || varint(len) || Seal(response) || varint(0) || Seal("", aad "final")`.
const PINNED_SEALED_RESPONSE: &str =
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a21a76c501c1b84716c86ef1dced64da2804a8b128b665edc79b5b8ae11bbb2b834be00e15aae0b81c012c9c18906b0c24770ff";

/// Yields [`PINNED_IKM`] once, as the one 32-byte read HPKE makes for the ephemeral key, and
/// panics on any other read: the number of random bytes the sender draws is pinned as well.
struct PinnedIkm(Option<[u8; 32]>);

impl rand_core::RngCore for PinnedIkm {
    fn next_u32(&mut self) -> u32 {
        unimplemented!("the sender reads its ephemeral seed as bytes")
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!("the sender reads its ephemeral seed as bytes")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let ikm = self
            .0
            .take()
            .expect("the sender reads its ephemeral seed once");
        assert_eq!(dest.len(), ikm.len(), "the ephemeral seed is 32 bytes");
        dest.copy_from_slice(&ikm);
    }
}

impl rand_core::CryptoRng for PinnedIkm {}

#[tokio::test]
async fn the_classic_suite_is_pinned_byte_for_byte() {
    let gateway = KeyState::new(&gateway_config(PINNED_KEY_ID, PINNED_PRIVATE_KEY)).unwrap();
    assert_eq!(hex::encode(gateway.public_config()), PINNED_KEY_DOCUMENT);
    assert_eq!(gateway.fingerprint(), PINNED_FINGERPRINT);

    let key_config = KeyConfig::select(&gateway.public_config()).unwrap();
    let mut ikm = PinnedIkm(Some(PINNED_IKM));
    let (sealed, opener) =
        encapsulate_chunked_request_with_rng(&key_config, PINNED_REQUEST, &mut ikm).unwrap();
    assert!(ikm.0.is_none(), "the sender used the ephemeral seed");
    assert_eq!(hex::encode(&sealed), PINNED_SEALED_REQUEST);

    // The gateway opens the pinned request, the bytes an earlier client sends.
    let pinned_request = hex::decode(PINNED_SEALED_REQUEST).unwrap();
    let OpenedRequest {
        plaintext: opened,
        response_ctx,
        ..
    } = open_chunked_request(&pinned_request[..], &gateway).unwrap();
    assert_eq!(opened, PINNED_REQUEST);

    let mut sealer =
        zodl_ohttp_gateway::chunked_stream::ChunkSealer::new(&response_ctx, &PINNED_RESPONSE_NONCE)
            .unwrap();
    let mut response = PINNED_RESPONSE_NONCE.to_vec();
    response.extend_from_slice(&sealer.seal(PINNED_RESPONSE, false).unwrap());
    response.extend_from_slice(&sealer.seal(&[], true).unwrap());
    assert_eq!(hex::encode(&response), PINNED_SEALED_RESPONSE);

    // The client opens the pinned response, the bytes an earlier gateway sends.
    let pinned_response = hex::decode(PINNED_SEALED_RESPONSE).unwrap();
    assert_eq!(opener.open(&pinned_response).unwrap(), PINNED_RESPONSE);
}

/// The 32 bytes `start, start + 1, ..., start + 31`: the ephemeral seed of a pinned request.
const fn pinned_seed(start: u8) -> [u8; 32] {
    let mut seed = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = start.wrapping_add(i as u8);
        i += 1;
    }
    seed
}

/// The gateway of the pinned vectors.
fn pinned_gateway() -> KeyState {
    KeyState::new(&gateway_config(PINNED_KEY_ID, PINNED_PRIVATE_KEY)).unwrap()
}

/// A request in four chunks, three non-final ones and a non-empty final one (sequence numbers 0
/// to 3), sealed to the pinned key from `pinned_seed(0x20)`. The client seals every request as
/// one chunk; a sender that splits its request this way must still be understood, with each
/// chunk's nonce the base nonce XOR its sequence number.
const PINNED_MULTI_CHUNK_REQUEST: &str = "07002000010001693658254630f73ad8da78fb331bf976cd42f90e0e9c9e83f40c51072a6f741721705b035b2b98e15c532554b5b7982e767e16d53d19ee23c0c0c0125b22f5a5e7282276f14e72bf85f6af4f30db3aa94c042a0c38b562fc4d6c073f89f0dd95c90ddfa6c321b064142dc7374d8780162d0ea395278e2c5c1057fa5e07faae1441ad6369bc2b8a00482927e82fedc1d432792f4ffb43b196d0f695f662d8aaa0189e010412c72a0b721f7a";
const PINNED_MULTI_CHUNK_REQUEST_CHUNKS: [&[u8]; 4] = [
    b"the first chunk, ",
    b"the second chunk, ",
    b"the third chunk, ",
    b"and the final chunk",
];
const PINNED_MULTI_CHUNK_RESPONSE_NONCE: [u8; 16] = [0x3c; 16];
const PINNED_MULTI_CHUNK_RESPONSE_CHUNKS: [&[u8]; 4] = [
    b"the first response chunk, ",
    b"the second response chunk, ",
    b"the third response chunk, ",
    b"and the final response chunk",
];
/// The response to it in four chunks, three non-final ones and a non-empty final one.
const PINNED_MULTI_CHUNK_RESPONSE: &str = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c2a1c4b0c88a4c7ae8062d368bdcb498833cb91641ace3d9b52044ec9c3305204b386f11da668bc3445b1712ba05a754629f618514a85dc6255d7ae5c03927f88bf17cee9f60fa1a962b981e8baea6efd63d3f9e3c395532ac18ef61e0db6aebfb455aa7ca630ecd6cde33a8c6f89486bce034ef77c704fdc19380d754ec8e1f23f1b00fc17075b1148ac89999730c2cc2df259967292f0afbf08ff69ca7eba873e515bc4b124d8b78f42a7d91ca90d";

#[tokio::test]
async fn a_multi_chunk_exchange_is_pinned_byte_for_byte() {
    let gateway = pinned_gateway();
    let pinned_request = hex::decode(PINNED_MULTI_CHUNK_REQUEST).unwrap();
    let OpenedRequest {
        plaintext: opened,
        response_ctx,
        ..
    } = open_chunked_request(&pinned_request[..], &gateway).unwrap();
    assert_eq!(opened, PINNED_MULTI_CHUNK_REQUEST_CHUNKS.concat());

    let mut sealer = zodl_ohttp_gateway::chunked_stream::ChunkSealer::new(
        &response_ctx,
        &PINNED_MULTI_CHUNK_RESPONSE_NONCE,
    )
    .unwrap();
    let mut response = PINNED_MULTI_CHUNK_RESPONSE_NONCE.to_vec();
    let (last, rest) = PINNED_MULTI_CHUNK_RESPONSE_CHUNKS.split_last().unwrap();
    for chunk in rest {
        response.extend_from_slice(&sealer.seal(chunk, false).unwrap());
    }
    response.extend_from_slice(&sealer.seal(last, true).unwrap());
    assert_eq!(hex::encode(&response), PINNED_MULTI_CHUNK_RESPONSE);

    // The client opens it, whole and as it streams. Its opener comes from its own sealing of a
    // request under the same seed, which must reproduce the pinned request's `enc`.
    let key_config = KeyConfig::select(&gateway.public_config()).unwrap();
    let mut seed = PinnedIkm(Some(pinned_seed(0x20)));
    let (sealed, opener) =
        encapsulate_chunked_request_with_rng(&key_config, b"x", &mut seed).unwrap();
    assert_eq!(sealed[..39], pinned_request[..39], "hdr || enc");
    let pinned_response = hex::decode(PINNED_MULTI_CHUNK_RESPONSE).unwrap();
    assert_eq!(
        opener.open(&pinned_response).unwrap(),
        PINNED_MULTI_CHUNK_RESPONSE_CHUNKS.concat()
    );
}

/// An empty request is the final chunk alone, sealed from `pinned_seed(0x40)`.
const PINNED_EMPTY_REQUEST: &str = "07002000010001b259f6ee92dcba0111850b13b3f6dccc827726f9b08235ab62922b6b3f3f2a1900a954c273e0ced3ece2be2a727c3a20c5";
const PINNED_EMPTY_RESPONSE_NONCE: [u8; 16] = [0x6d; 16];
/// An empty response, the final chunk alone.
const PINNED_EMPTY_RESPONSE: &str =
    "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d00c9ee052d297dcafc39a23204263b714f";

#[tokio::test]
async fn an_empty_exchange_is_pinned_byte_for_byte() {
    let gateway = pinned_gateway();
    let key_config = KeyConfig::select(&gateway.public_config()).unwrap();
    let mut seed = PinnedIkm(Some(pinned_seed(0x40)));
    let (sealed, opener) =
        encapsulate_chunked_request_with_rng(&key_config, b"", &mut seed).unwrap();
    assert!(seed.0.is_none(), "the sender used the ephemeral seed");
    assert_eq!(hex::encode(&sealed), PINNED_EMPTY_REQUEST);

    let pinned_request = hex::decode(PINNED_EMPTY_REQUEST).unwrap();
    let OpenedRequest {
        plaintext: opened,
        response_ctx,
        ..
    } = open_chunked_request(&pinned_request[..], &gateway).unwrap();
    assert!(opened.is_empty());

    let mut sealer = zodl_ohttp_gateway::chunked_stream::ChunkSealer::new(
        &response_ctx,
        &PINNED_EMPTY_RESPONSE_NONCE,
    )
    .unwrap();
    let mut response = PINNED_EMPTY_RESPONSE_NONCE.to_vec();
    response.extend_from_slice(&sealer.seal(&[], true).unwrap());
    assert_eq!(hex::encode(&response), PINNED_EMPTY_RESPONSE);

    let pinned_response = hex::decode(PINNED_EMPTY_RESPONSE).unwrap();
    assert!(opener.open(&pinned_response).unwrap().is_empty());
}

/// A Binary HTTP request padded to its size class (4096 bytes: the request is not a
/// `SendTransaction`), and SHA-256 of it.
const PINNED_PADDED_MESSAGE_LEN: usize = 4096;
const PINNED_PADDED_MESSAGE_SHA256: &str =
    "fa089b540491d55642d9e4043bd6e9df91e6c14c126f2f859577df0fe6d85f64";
/// The padded message sealed from `pinned_seed(0x60)`: its length and SHA-256 (the 4170 bytes
/// are compared whole through the digest).
const PINNED_PADDED_REQUEST_LEN: usize = 4170;
const PINNED_PADDED_REQUEST_SHA256: &str =
    "8b245f7cfd5d2c1576a87e68fefc0d596694c9eed3a04ba2c64a66197b512dae";
const PINNED_PADDED_RESPONSE_NONCE: [u8; 16] = [0x99; 16];
const PINNED_PADDED_RESPONSE: &[u8] = b"a response to a padded request";
const PINNED_PADDED_SEALED_RESPONSE: &str = "99999999999999999999999999999999008496f9408c48f68ced0aaa6828048d7708321af28555ae3ae57000ab79b1ff5ffbe5ac7e2831d1a203bfca120d1a";

#[tokio::test]
async fn a_padded_request_is_pinned_byte_for_byte() {
    use sha2::Digest;

    let request = zodl_ohttp_client::BhttpRequest::new(
        "POST",
        "backend.example",
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo",
    );
    let message = zodl_ohttp_client::encode_bhttp_request(
        &request,
        &zodl_ohttp_client::EncodeOptions::LOWERCASE,
    )
    .unwrap();
    assert_eq!(message.len(), PINNED_PADDED_MESSAGE_LEN);
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&message)),
        PINNED_PADDED_MESSAGE_SHA256
    );

    let gateway = pinned_gateway();
    let key_config = KeyConfig::select(&gateway.public_config()).unwrap();
    let mut seed = PinnedIkm(Some(pinned_seed(0x60)));
    let (sealed, opener) =
        encapsulate_chunked_request_with_rng(&key_config, &message, &mut seed).unwrap();
    assert!(seed.0.is_none(), "the sender used the ephemeral seed");
    assert_eq!(sealed.len(), PINNED_PADDED_REQUEST_LEN);
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&sealed)),
        PINNED_PADDED_REQUEST_SHA256
    );

    let OpenedRequest {
        plaintext: opened,
        response_ctx,
        ..
    } = open_chunked_request(&sealed[..], &gateway).unwrap();
    assert_eq!(opened, message);

    let mut sealer = zodl_ohttp_gateway::chunked_stream::ChunkSealer::new(
        &response_ctx,
        &PINNED_PADDED_RESPONSE_NONCE,
    )
    .unwrap();
    let mut response = PINNED_PADDED_RESPONSE_NONCE.to_vec();
    response.extend_from_slice(&sealer.seal(PINNED_PADDED_RESPONSE, true).unwrap());
    assert_eq!(hex::encode(&response), PINNED_PADDED_SEALED_RESPONSE);
    let pinned_response = hex::decode(PINNED_PADDED_SEALED_RESPONSE).unwrap();
    assert_eq!(
        opener.open(&pinned_response).unwrap(),
        PINNED_PADDED_RESPONSE
    );
}

/// Malformed key documents are refused with the same errors: a document cut short, a public key
/// of 31 or 33 bytes, a KEM other than X25519 (skipped, so nothing is left, or refused), and a
/// public key HPKE refuses (the all-zero point, checked at selection or when sealing).
#[test]
fn malformed_key_documents_are_refused_with_pinned_errors() {
    use zodl_ohttp_client::{KeySelection, UnsupportedKem};

    let document = hex::decode(PINNED_KEY_DOCUMENT).unwrap();
    let refused = |document: &[u8], selection: &KeySelection| match KeyConfig::select_with(
        document, selection,
    ) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("accepted {}", hex::encode(document)),
    };
    let library = KeySelection::LIBRARY;

    assert_eq!(
        refused(&document[..document.len() - 1], &library),
        "key configuration: truncated"
    );

    let mut short_key = document.clone();
    short_key.remove(10);
    short_key[1] = 0x28;
    assert_eq!(
        refused(&short_key, &library),
        "key configuration: malformed"
    );

    let mut long_key = document.clone();
    long_key.insert(10, 0xa1);
    long_key[1] = 0x2a;
    assert_eq!(refused(&long_key, &library), "key configuration: malformed");

    let mut other_kem = document.clone();
    other_kem[3..5].copy_from_slice(&0x0010u16.to_be_bytes());
    assert_eq!(
        refused(&other_kem, &library),
        "key configuration: no configuration offers X25519, HKDF-SHA256 and AES-128-GCM"
    );
    let reject = KeySelection {
        unsupported_kem: UnsupportedKem::Reject,
        ..KeySelection::LIBRARY
    };
    assert_eq!(
        refused(&other_kem, &reject),
        "key configuration: unsupported KEM 0x0010"
    );

    let mut zero_key = document.clone();
    zero_key[5..37].fill(0);
    assert_eq!(
        refused(&zero_key, &library),
        "key configuration: the gateway's key is not a usable X25519 key"
    );
    // Without the check at selection, sealing to it fails, after the one 32-byte read.
    let key_config = KeyConfig::select_with(&zero_key, &KeySelection::IOS).unwrap();
    let mut seed = PinnedIkm(Some(pinned_seed(0x80)));
    let Err(e) = encapsulate_chunked_request_with_rng(&key_config, b"x", &mut seed) else {
        panic!("sealed to the all-zero key");
    };
    assert_eq!(e.to_string(), "sealing failed: Encapsulation failed");
    assert!(seed.0.is_none());
}
