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

//! The hybrid suite's request path: the gateway's decapsulation of any bytes under a key ring
//! with the classic and the hybrid key (malformed headers, encapsulated keys of any length, an
//! invalid P-384 point, a modified ML-KEM ciphertext, chunk framing after a valid header), a
//! round trip of a sealed hybrid request, and the client's opening of any bytes as the
//! response to a hybrid request (a 32-byte nonce).

#![no_main]

use libfuzzer_sys::fuzz_target;
use ohttp_fuzz::{decapsulate_hybrid, inner_request, seal_hybrid_request};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            if let Ok((plaintext, ctx)) = decapsulate_hybrid(rest) {
                inner_request(&plaintext);
                let _ = ctx.suite();
            }
        }
        1 => {
            // A valid header and encapsulated key, then the fuzzer's bytes as the chunks (or,
            // with two bytes of it, any one byte of the encapsulated key changed: every offset
            // of the 1665 is reachable, the SEC1 tag of the P-384 point at 1568 included).
            let (sealed, _) = seal_hybrid_request(b"x");
            let mut request = sealed[..7 + 1665].to_vec();
            if let [hi, lo, tail @ ..] = rest {
                let i = 7 + usize::from(u16::from_be_bytes([*hi, *lo])) % 1665;
                request[i] ^= tail.first().copied().unwrap_or(1);
                request.extend_from_slice(tail);
            }
            let _ = decapsulate_hybrid(&request);
        }
        2 => {
            let (sealed, _) = seal_hybrid_request(rest);
            let (plaintext, ctx) = decapsulate_hybrid(&sealed).expect("a valid sealing opens");
            assert_eq!(plaintext, rest);
            assert_eq!(ctx.suite().label(), "mlkem1024p384");
            inner_request(&plaintext);
        }
        _ => {
            let (_, opener) = seal_hybrid_request(b"x");
            let _ = opener.open(rest);
            let mut decoder = opener.decoder();
            if decoder.push(rest).is_ok() {
                let _ = decoder.finish();
            }
        }
    }
});
