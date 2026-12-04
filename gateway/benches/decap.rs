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

//! The decapsulation stage of one Encapsulated Request, classic against hybrid: the key
//! schedule (KEM decapsulation, `setup_receiver`) and the opening of the request's chunk and
//! final chunk, for a request of the smallest size class (sealed length 4170 bytes in both
//! suites: `hdr` 7, `enc` 32, a 2-byte length prefix and the 4096 + 16-byte chunk, the 17-byte
//! final chunk classic; `enc` 1665 and a 2463-byte message hybrid). `decapsulate_blocking`
//! measures the gateway's own path, the same work handed to a blocking thread and awaited from
//! the runtime. `cargo bench --bench decap`.

use criterion::{criterion_group, criterion_main, Criterion};
use hpke::aead::{AesGcm128, AesGcm256};
use hpke::kdf::{HkdfSha256, HkdfSha384};
use hpke::kem::{MlKem1024P384, X25519HkdfSha256};
use hpke::{Deserializable, Kem, OpModeS, Serializable};
use zodl_ohttp_gateway::hpke::KeyState;
use zodl_ohttp_gateway::ohttp_chunked::open_chunked_request;

/// `hdr || enc || varint(len) || Seal(message) || varint(0) || Seal("", "final")`.
fn seal<A: hpke::aead::Aead, Kdf: hpke::kdf::Kdf, K: Kem>(
    hdr: [u8; 7],
    public_key: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let pk = K::PublicKey::from_bytes(public_key).unwrap();
    let mut info = b"message/bhttp chunked request".to_vec();
    info.push(0);
    info.extend_from_slice(&hdr);
    let (enc, mut ctx) = hpke::setup_sender::<A, Kdf, K>(&OpModeS::Base, &pk, &info).unwrap();
    let sealed = ctx.seal(message, b"").unwrap();
    let fin = ctx.seal(&[], b"final").unwrap();
    let mut out = hdr.to_vec();
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&((sealed.len() as u16) | 0x4000).to_be_bytes());
    out.extend_from_slice(&sealed);
    out.push(0);
    out.extend_from_slice(&fin);
    out
}

fn decapsulation(c: &mut Criterion) {
    let state = KeyState::from_keys(
        &[
            (7, "a1".repeat(32)),
            (9, format!("mlkem1024-p384.hpkepq04:{}", "b2".repeat(32))),
        ],
        &[],
    )
    .unwrap();
    let all = state.public_config_all();
    let classic = seal::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
        [7, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01],
        &all[5..37],
        &[0x41; 4096],
    );
    let hybrid = seal::<AesGcm256, HkdfSha384, MlKem1024P384>(
        [9, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02],
        &all[43 + 5..43 + 5 + 1665],
        &[0x41; 2463],
    );
    assert_eq!(classic.len(), hybrid.len(), "the same size class");
    assert_eq!(classic.len(), 7 + 32 + 2 + 4096 + 16 + 1 + 16);
    assert_eq!(classic.len(), 4170);
    let mut group = c.benchmark_group("decapsulate");
    for (name, request) in [("x25519", &classic), ("mlkem1024p384", &hybrid)] {
        group.bench_function(name, |b| {
            b.iter(|| {
                open_chunked_request(request, &state)
                    .unwrap()
                    .plaintext
                    .len()
            })
        });
    }
    group.finish();

    // The gateway's path: the work on a blocking thread, awaited from a multi-threaded runtime.
    let state = std::sync::Arc::new(state);
    let threaded = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    let mut blocking = c.benchmark_group("decapsulate_blocking");
    for (name, request) in [("x25519", &classic), ("mlkem1024p384", &hybrid)] {
        let request = bytes::Bytes::from(request.clone());
        blocking.bench_function(name, |b| {
            b.iter(|| {
                let (state, request) = (state.clone(), request.clone());
                threaded
                    .block_on(async move {
                        tokio::task::spawn_blocking(move || {
                            open_chunked_request(&request, &state).map(|o| o.plaintext.len())
                        })
                        .await
                    })
                    .unwrap()
                    .unwrap()
            })
        });
    }
    blocking.finish();

    // The KEM decapsulation alone (no AEAD), the part that differs most.
    let (sk_c, pk_c) = X25519HkdfSha256::derive_keypair(&[1; 32]);
    let (sk_h, pk_h) = MlKem1024P384::derive_keypair(&[2; 32]);
    let mut kem = c.benchmark_group("kem_decap");
    let (_, enc_c) = <X25519HkdfSha256 as Kem>::encap(&pk_c, None).unwrap();
    let (_, enc_h) = <MlKem1024P384 as Kem>::encap(&pk_h, None).unwrap();
    kem.bench_function("x25519", |b| {
        b.iter(|| <X25519HkdfSha256 as Kem>::decap(&sk_c, None, &enc_c).unwrap())
    });
    kem.bench_function("mlkem1024p384", |b| {
        b.iter(|| <MlKem1024P384 as Kem>::decap(&sk_h, None, &enc_h).unwrap())
    });
    kem.finish();
}

criterion_group!(benches, decapsulation);
criterion_main!(benches);
