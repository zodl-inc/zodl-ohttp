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

//! What the Ed25519 checks the crate calls accept at the edges of the scheme, pinned against the twelve
//! vectors of ed25519-speccheck (`tests/vectors/ed25519-speccheck.json`, which names their
//! source, checksum and licence): small-order and mixed-order public keys and `R`, `S` out of
//! range, non-canonical encodings of `R` and of the public key, and the cofactored against the
//! cofactorless equation. The expected outcomes were recorded on ed25519-dalek 2.2.0, so that a
//! change of the Ed25519 library cannot widen or narrow what verifies unnoticed.
//!
//! The vectors sign their own messages, so they cannot pass through an envelope; each is checked
//! with the calls the crate's verifiers make: the public key read by `VerifyingKey::from_bytes`
//! (the configured signer, the relay weights key, the version 2 envelope's keys), the signature
//! by `Signature::from_slice`, then `verify_strict` (`SignatureCheck::Strict`: the library's own
//! policy for the version 1 envelope and the relay weights block it carries, the version 2
//! envelope and the version 2 relay weights object) and `verify` (`SignatureCheck::Standard`:
//! the Android, iOS and Slipstream presets, for the version 1 envelope and its relay weights
//! block). This test calls the library itself; the presets' choice of check is pinned by
//! `tests/signed_policy.rs`, and the crate's refusal of such keys by
//! `the_crate_takes_only_the_prime_order_keys` below and `tests/key_checks.rs`.

use ed25519_dalek::{Signature, Verifier as _};
use zodl_ohttp_client::VerifyingKey;

const VECTORS: &str = include_str!("vectors/ed25519-speccheck.json");

#[derive(serde::Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(serde::Deserialize)]
struct Vector {
    case: usize,
    comment: String,
    message: String,
    pub_key: String,
    signature: String,
    key_decodes: bool,
    standard: bool,
    strict: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    key_decodes: bool,
    standard: bool,
    strict: bool,
}

fn check(v: &Vector) -> Outcome {
    let message = hex::decode(&v.message).unwrap();
    let key: [u8; 32] = hex::decode(&v.pub_key).unwrap().try_into().unwrap();
    let sig = hex::decode(&v.signature).unwrap();
    // Every vector's signature is 64 bytes: `from_slice` checks only the length.
    let sig = Signature::from_slice(&sig).unwrap();
    match VerifyingKey::from_bytes(&key) {
        Err(_) => Outcome {
            key_decodes: false,
            standard: false,
            strict: false,
        },
        Ok(key) => Outcome {
            key_decodes: true,
            standard: key.verify(&message, &sig).is_ok(),
            strict: key.verify_strict(&message, &sig).is_ok(),
        },
    }
}

#[test]
fn speccheck_vectors_as_recorded() {
    let file: File = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(file.vectors.len(), 12);
    let mut differ = Vec::new();
    for (i, v) in file.vectors.iter().enumerate() {
        assert_eq!(v.case, i);
        let got = check(v);
        eprintln!("case {i:2}: {got:?} ({})", v.comment);
        let want = Outcome {
            key_decodes: v.key_decodes,
            standard: v.standard,
            strict: v.strict,
        };
        if got != want {
            differ.push(format!(
                "case {i} ({}): want {want:?}, got {got:?}",
                v.comment
            ));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// The strict check never accepts what the standard one refuses.
#[test]
fn strict_accepts_a_subset_of_standard() {
    let file: File = serde_json::from_str(VECTORS).unwrap();
    for v in &file.vectors {
        let got = check(v);
        assert!(!got.strict || got.standard, "case {}", v.case);
    }
}

/// The crate refuses every public key of the vectors as a signing key except those of cases 6
/// and 7, the only ones of prime order and canonically encoded. Among the refused keys are those
/// of every case that `verify` accepts and `verify_strict` refuses (0, 1, 2 and 11), so that
/// `SignatureCheck::Standard` never sees such a key.
#[test]
fn the_crate_takes_only_the_prime_order_keys() {
    let file: File = serde_json::from_str(VECTORS).unwrap();
    for v in &file.vectors {
        let taken = zodl_ohttp_client::OhttpConfig::new(zodl_ohttp_client::OhttpConfigParams {
            gateway_host: "ohttp-gateway.example",
            relay_url: "https://relay.example/relay",
            keys_dns_name: "keys.ohttp-gateway.example",
            signing_pubkey: &v.pub_key,
        })
        .is_ok();
        assert_eq!(taken, matches!(v.case, 6 | 7), "case {}", v.case);
    }
}
