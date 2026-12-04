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

//! The version 2 envelope's verification (Ed25519 then SLH-DSA-SHA2-256s), once per envelope
//! fetch on a client.

use criterion::{criterion_group, criterion_main, Criterion};
use zodl_ohttp_client::{bench_open_envelope_v2, EnvelopeV2Keys, Network};
use zodl_ohttp_gateway::signing_v2::{EnvelopeV2Signer, Settings};

fn envelope() -> (Vec<u8>, EnvelopeV2Keys) {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]).verifying_key();
    let slh = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[0x41; 32],
        &[0x42; 32],
        &[0x43; 32],
    );
    let keys = format!(
        "ed25519:1:{}\nslh-dsa-sha2-256s:1:{}{}{}",
        "31".repeat(32),
        "41".repeat(32),
        "42".repeat(32),
        "43".repeat(32)
    );
    let public = [
        format!("ed25519:1:{}", hex::encode(ed.to_bytes())),
        format!(
            "slh-dsa-sha2-256s:1:{}",
            hex::encode(slh.as_ref().to_bytes().as_slice())
        ),
    ];
    let settings = Settings::new(&keys, &[&public[0], &public[1]], 1, 0, "none", None).unwrap();
    let signer = EnvelopeV2Signer::new("mainnet", &settings, vec![0u8; 43 + 1676], true).unwrap();
    let body = signer.sign_at(1_700_000_000).unwrap();
    (
        body,
        EnvelopeV2Keys::new(&[(&public[0], &public[1])]).unwrap(),
    )
}

fn verify(c: &mut Criterion) {
    let (body, keys) = envelope();
    c.bench_function("envelope_v2 verify (Ed25519 + SLH-DSA-SHA2-256s)", |b| {
        b.iter(|| {
            assert!(bench_open_envelope_v2(
                &body,
                &keys,
                Network::Mainnet,
                1_700_000_000
            ))
        })
    });
}

criterion_group!(benches, verify);
criterion_main!(benches);
