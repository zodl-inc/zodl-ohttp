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

//! The stored form of a cached response (`InnerResponse::decode`), as read back from any cache
//! tier: never a panic; whatever decodes is the response whose encoding starts the input, and
//! decodes back to itself.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zodl_ohttp_gateway::ohttp::InnerResponse;

fuzz_target!(|data: &[u8]| {
    let Ok(response) = InnerResponse::decode(data) else {
        return;
    };
    let encoded = response.encode();
    assert_eq!(&data[..encoded.len()], &encoded[..]);
    let again = InnerResponse::decode(&encoded).expect("an encoding decodes");
    assert_eq!(again.status, response.status);
    assert_eq!(again.headers, response.headers);
    assert_eq!(again.body, response.body);
    assert_eq!(again.encode(), encoded);
});
