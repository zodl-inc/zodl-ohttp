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

//! The client's cost per request, classic against hybrid: sealing a request of the smallest
//! size class ([`encapsulate_chunked_request_for`]: the KEM encapsulation, the key schedule and
//! two AEAD seals), and the choice of the configuration out of a key document with the key
//! validated (once per key document). `cargo bench --bench encap`.

use criterion::{criterion_group, criterion_main, Criterion};
use hpke::kem::{MlKem1024P384, X25519HkdfSha256};
use hpke::{Kem, Serializable};
use zodl_ohttp_client::{encapsulate_chunked_request_for, PqFloor, SuiteKeyConfig};

fn entry(key_id: u8, kem: u16, public_key: &[u8], kdf: u16, aead: u16) -> Vec<u8> {
    let mut config = vec![key_id];
    config.extend_from_slice(&kem.to_be_bytes());
    config.extend_from_slice(public_key);
    config.extend_from_slice(&4u16.to_be_bytes());
    config.extend_from_slice(&kdf.to_be_bytes());
    config.extend_from_slice(&aead.to_be_bytes());
    let mut out = (config.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&config);
    out
}

fn encapsulation(c: &mut Criterion) {
    let (_, classic_pk) = X25519HkdfSha256::derive_keypair(&[1; 32]);
    let (_, hybrid_pk) = MlKem1024P384::derive_keypair(&[2; 32]);
    let classic_doc = entry(7, 0x0020, &classic_pk.to_bytes(), 1, 1);
    let both = [
        classic_doc.clone(),
        entry(9, 0x0051, &hybrid_pk.to_bytes(), 2, 2),
    ]
    .concat();
    let classic = SuiteKeyConfig::select(&classic_doc, PqFloor::None).unwrap();
    let hybrid = SuiteKeyConfig::select(&both, PqFloor::Pq1).unwrap();
    let mut group = c.benchmark_group("encapsulate");
    group.bench_function("x25519", |b| {
        b.iter(|| encapsulate_chunked_request_for(&classic, &[0x41; 4096]).unwrap())
    });
    group.bench_function("mlkem1024p384", |b| {
        b.iter(|| encapsulate_chunked_request_for(&hybrid, &[0x41; 2463]).unwrap())
    });
    group.finish();
    let mut group = c.benchmark_group("select_validated");
    group.bench_function("x25519", |b| {
        b.iter(|| SuiteKeyConfig::select(&classic_doc, PqFloor::None).unwrap())
    });
    group.bench_function("mlkem1024p384", |b| {
        b.iter(|| SuiteKeyConfig::select(&both, PqFloor::Pq1).unwrap())
    });
    group.finish();
}

criterion_group!(benches, encapsulation);
criterion_main!(benches);
