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

//! The hybrid suite (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM) against a second, independent
//! implementation: `hpke-rs` with the libcrux backend (a dev-dependency of these tests only,
//! never linked into the gateway or a client).
//!
//! - The pinned vectors (`client/tests/vectors/`): `hpke-rs` derives the same key pair from
//!   `ikmR` and decapsulates the published `enc` to the published exports.
//! - Requests sealed by `hpke-rs` open at the gateway (the whole chunked framing), and the
//!   gateway's response opens under the secret `hpke-rs` exported.
//! - Encapsulations by the `hpke` crate (the gateway's and the client's library) open under
//!   `hpke-rs`, with the same exported secrets.
//! - Mutated encapsulated keys: both implementations agree, an invalid P-384 point refused by
//!   both, a changed ML-KEM ciphertext opened by both to the same implicit-rejection secret.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_libcrux::HpkeLibcrux;
use zodl_ohttp_gateway::chunked_stream::ChunkSealer;
use zodl_ohttp_gateway::hpke::KeyState;
use zodl_ohttp_gateway::ohttp_chunked::open_chunked_request;

const SEED: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const RESPONSE_LABEL: &[u8] = b"message/bhttp chunked response";

fn other() -> Hpke<HpkeLibcrux> {
    Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::MlKem1024P384,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::Aes256Gcm,
    )
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn gateway() -> KeyState {
    KeyState::from_keys(
        &[
            (7, "a1".repeat(32)),
            (9, format!("mlkem1024-p384.hpkepq04:{SEED}")),
        ],
        &[] as &[(u8, String)],
    )
    .unwrap()
}

fn hybrid_public_key(state: &KeyState) -> Vec<u8> {
    let all = state.public_config_all();
    all[all.len() - 6 - 1665..all.len() - 6].to_vec()
}

fn request_info(hdr: &[u8]) -> Vec<u8> {
    let mut info = b"message/bhttp chunked request".to_vec();
    info.push(0);
    info.extend_from_slice(hdr);
    info
}

const HDR: [u8; 7] = [9, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02];

#[test]
fn the_second_implementation_reproduces_the_pinned_vectors() {
    let file: serde_json::Value = serde_json::from_str(include_str!(
        "../../client/tests/vectors/hpke-pq-mlkem1024-p384.json"
    ))
    .unwrap();
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let field = |k: &str| h(v[k].as_str().unwrap());
        let pair = other().derive_key_pair(&field("ikmR")).unwrap();
        assert_eq!(pair.public_key().as_slice(), field("pkRm"), "{name}");
        let ctx = other()
            .setup_receiver(
                &field("enc"),
                pair.private_key(),
                &field("info"),
                None,
                None,
                None,
            )
            .unwrap();
        for e in v["exports"].as_array().unwrap() {
            let len = e["L"].as_u64().unwrap() as usize;
            let out = ctx
                .export(&h(e["exporter_context"].as_str().unwrap()), len)
                .unwrap();
            assert_eq!(
                hex::encode(out),
                e["exported_value"].as_str().unwrap(),
                "{name}"
            );
        }
        let mut ctx = other()
            .setup_receiver(
                &field("enc"),
                pair.private_key(),
                &field("info"),
                None,
                None,
                None,
            )
            .unwrap();
        for e in v["encryptions"].as_array().unwrap() {
            let pt = ctx
                .open(
                    &h(e["aad"].as_str().unwrap()),
                    &h(e["ct"].as_str().unwrap()),
                )
                .unwrap();
            assert_eq!(hex::encode(pt), e["pt"].as_str().unwrap(), "{name}");
        }
    }
}

/// `hdr || enc || varint(len) || chunk || varint(0) || final chunk` sealed by `hpke-rs`.
fn seal_with_the_second_implementation(
    public_key: &[u8],
    request: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut sender = other();
    let (enc, mut ctx) = sender
        .setup_sender(
            &HpkePublicKey::new(public_key.to_vec()),
            &request_info(&HDR),
            None,
            None,
            None,
        )
        .unwrap();
    let mut out = HDR.to_vec();
    out.extend_from_slice(&enc);
    // An empty request is the final chunk alone (a non-final chunk is never empty).
    if !request.is_empty() {
        let chunk = ctx.seal(b"", request).unwrap();
        assert!(chunk.len() < 64);
        out.push(chunk.len() as u8);
        out.extend_from_slice(&chunk);
    }
    let fin = ctx.seal(b"final", b"").unwrap();
    out.push(0);
    out.extend_from_slice(&fin);
    let secret = ctx.export(RESPONSE_LABEL, 32).unwrap();
    (out, enc, secret)
}

/// The response keys of draft-ietf-ohai-chunked-ohttp-08 §6.2 under HKDF-SHA384, from the
/// secret the second implementation exported.
fn response_keys(enc: &[u8], secret: &[u8], nonce: &[u8]) -> ([u8; 32], [u8; 12]) {
    let salt = [enc, nonce].concat();
    let hkdf = hkdf::Hkdf::<sha2::Sha384>::new(Some(&salt), secret);
    let (mut key, mut base) = ([0u8; 32], [0u8; 12]);
    hkdf.expand(b"key", &mut key).unwrap();
    hkdf.expand(b"nonce", &mut base).unwrap();
    (key, base)
}

#[test]
fn requests_of_the_second_implementation_open_at_the_gateway() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let state = gateway();
    let public_key = hybrid_public_key(&state);
    for request in [&b"a request"[..], b"", &[0x55; 40]] {
        let (sealed, enc, secret) = seal_with_the_second_implementation(&public_key, request);
        let opened = open_chunked_request(&sealed, &state).unwrap();
        let (plaintext, ctx) = (opened.plaintext, opened.response_ctx);
        assert_eq!(plaintext, request);
        // The gateway's response, opened with keys derived from the other side's secret.
        let nonce = [0x33u8; 32];
        let mut sealer = ChunkSealer::new(&ctx, &nonce).unwrap();
        let wire = sealer.seal(b"a response", true).unwrap();
        assert_eq!(wire[0], 0, "the final chunk");
        let (key, base) = response_keys(&enc, &secret, &nonce);
        let opened = aes_gcm::Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(&base),
                Payload {
                    msg: &wire[1..],
                    aad: b"final",
                },
            )
            .unwrap();
        assert_eq!(opened, b"a response");
    }
}

#[test]
fn encapsulations_of_the_hpke_crate_open_under_the_second_implementation() {
    let state = gateway();
    let public_key = hybrid_public_key(&state);
    let pk = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&public_key).unwrap();
    let info = request_info(&HDR);
    let seed = HpkePrivateKey::new(h(SEED));
    for i in 0..8u8 {
        let (enc, mut ctx) =
            hpke::setup_sender::<AesGcm256, HkdfSha384, MlKem1024P384>(&OpModeS::Base, &pk, &info)
                .unwrap();
        let ct = ctx.seal(&[i; 20], b"").unwrap();
        let mut ours = vec![0u8; 32];
        ctx.export(RESPONSE_LABEL, &mut ours).unwrap();
        let mut theirs = other()
            .setup_receiver(&enc.to_bytes(), &seed, &info, None, None, None)
            .unwrap();
        assert_eq!(theirs.open(b"", &ct).unwrap(), vec![i; 20]);
        assert_eq!(theirs.export(RESPONSE_LABEL, 32).unwrap(), ours);
    }
}

/// Both implementations decide every mutated encapsulated key alike: a byte of the ML-KEM
/// ciphertext changed gives both the same (implicit-rejection) secret, one unrelated to the
/// sender's; the P-384 point off the curve, compressed or the identity is refused by both.
#[test]
fn mutated_encapsulated_keys_are_decided_alike() {
    let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&h(SEED)).unwrap();
    let pk = MlKem1024P384::sk_to_pk(&sk);
    let seed = HpkePrivateKey::new(h(SEED));
    let info = request_info(&HDR);
    let (enc, ctx) =
        hpke::setup_sender::<AesGcm256, HkdfSha384, MlKem1024P384>(&OpModeS::Base, &pk, &info)
            .unwrap();
    let mut sent = vec![0u8; 32];
    ctx.export(RESPONSE_LABEL, &mut sent).unwrap();
    let enc = enc.to_bytes().to_vec();
    let ours = |enc: &[u8]| -> Option<Vec<u8>> {
        let enc = <MlKem1024P384 as Kem>::EncappedKey::from_bytes(enc).ok()?;
        let ctx = hpke::setup_receiver::<AesGcm256, HkdfSha384, MlKem1024P384>(
            &OpModeR::Base,
            &sk,
            &enc,
            &info,
        )
        .ok()?;
        let mut out = vec![0u8; 32];
        ctx.export(RESPONSE_LABEL, &mut out).unwrap();
        Some(out)
    };
    let theirs = |enc: &[u8]| -> Option<Vec<u8>> {
        let ctx = other()
            .setup_receiver(enc, &seed, &info, None, None, None)
            .ok()?;
        ctx.export(RESPONSE_LABEL, 32).ok()
    };
    assert_eq!(ours(&enc), Some(sent.clone()));
    assert_eq!(theirs(&enc), Some(sent.clone()));
    // The ML-KEM ciphertext: implicit rejection, the same unrelated secret on both sides.
    for i in [0usize, 1, 700, 1567] {
        let mut changed = enc.clone();
        changed[i] ^= 0x10;
        let (a, b) = (ours(&changed), theirs(&changed));
        assert!(a.is_some(), "byte {i}");
        assert_eq!(a, b, "byte {i}");
        assert_ne!(a.as_ref(), Some(&sent), "byte {i}");
    }
    // The P-384 point.
    let point = 1568;
    type Mutation<'a> = Box<dyn Fn(&mut Vec<u8>) + 'a>;
    let mutations: [(&str, Mutation<'_>); 4] = [
        (
            "off the curve",
            Box::new(|e: &mut Vec<u8>| e[point + 96] ^= 1),
        ),
        ("compressed", Box::new(|e: &mut Vec<u8>| e[point] = 0x02)),
        ("identity", Box::new(|e: &mut Vec<u8>| e[point..].fill(0))),
        (
            "(0, 0)",
            Box::new(|e: &mut Vec<u8>| {
                e[point..].fill(0);
                e[point] = 0x04;
            }),
        ),
    ];
    for (what, mutate) in &mutations {
        let mut changed = enc.clone();
        mutate(&mut changed);
        assert_eq!(ours(&changed), None, "{what}: the hpke crate");
        assert_eq!(theirs(&changed), None, "{what}: hpke-rs");
    }
    // Wrong lengths: refused by both.
    for len in [1664usize, 1666, 32, 0] {
        let mut changed = enc.clone();
        changed.resize(len, 0);
        assert_eq!(ours(&changed), None, "{len} bytes");
        assert_eq!(theirs(&changed), None, "{len} bytes");
    }
}
