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

//! The version 2 envelope and its DNS parts: never a panic, and what opens stays within the
//! limits. The first byte picks the parser: 0 the envelope (the rest; the seed corpus holds a
//! valid one, so mutations reach both signature checks), 1 a DNS manifest and its parts (lines).

#![no_main]

use libfuzzer_sys::fuzz_target;
use zodl_ohttp_client::{
    bench_open_envelope_v2, EnvelopeV2Manifest, Network, MAX_ENVELOPE_V2_BYTES,
};

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    match which {
        0 => {
            let keys = ohttp_fuzz::envelope_v2_keys();
            if bench_open_envelope_v2(rest, keys, Network::Testnet, ohttp_fuzz::ENVELOPE_V2_NOW) {
                assert!(rest.len() <= MAX_ENVELOPE_V2_BYTES);
            }
        }
        _ => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            let mut lines = text.split('\n');
            let Some(manifest) = lines.next() else {
                return;
            };
            if let Ok(m) = EnvelopeV2Manifest::parse(manifest, "testnet.ohttp-keys.example") {
                assert!(m.parts() >= 1 && m.parts() <= 24);
                assert_eq!(m.part_names().len(), m.parts());
                let parts: Vec<&str> = lines.collect();
                if let Ok(envelope) = m.assemble(&parts) {
                    assert!(envelope.len() <= MAX_ENVELOPE_V2_BYTES);
                }
            }
        }
    }
});
