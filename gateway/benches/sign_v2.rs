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

//! The version 2 envelope's signing (Ed25519 and SLH-DSA-SHA2-256s over the transcript of a
//! classic and a hybrid key configuration), once per issuance slot on every origin.

use criterion::{criterion_group, criterion_main, Criterion};
use zodl_ohttp_gateway::signing_v2::{EnvelopeV2Signer, Settings};

fn signer() -> EnvelopeV2Signer {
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
    let settings = Settings::new(&keys, &[&public[0], &public[1]], 1, 0, "pq1", None).unwrap();
    // A classic entry (43 bytes) and a hybrid entry (1676 bytes): the advertised list.
    let configs = vec![0u8; 43 + 1676];
    EnvelopeV2Signer::new("mainnet", &settings, configs, true).unwrap()
}

fn sign(c: &mut Criterion) {
    let signer = signer();
    let mut group = c.benchmark_group("envelope_v2");
    group.sample_size(10);
    group.measurement_time(std::time::Duration::from_secs(60));
    group.bench_function("sign (Ed25519 + SLH-DSA-SHA2-256s)", |b| {
        b.iter(|| signer.sign_at(1_700_000_000).unwrap())
    });
    group.finish();
}

criterion_group!(benches, sign);
criterion_main!(benches);
