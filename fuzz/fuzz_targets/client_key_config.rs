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

//! `application/ohttp-keys` documents under every client's selection rules.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zodl_ohttp_client::{KeyConfig, KeySelection, PqFloor, SuiteKeyConfig};

fuzz_target!(|data: &[u8]| {
    let library = KeyConfig::select_with(data, &KeySelection::LIBRARY);
    for selection in [
        KeySelection::ANDROID,
        KeySelection::IOS,
        KeySelection::SLIPSTREAM,
    ] {
        let lenient = KeyConfig::select_with(data, &selection);
        if let Ok(config) = &library {
            assert_eq!(lenient.as_ref().ok(), Some(config), "{selection:?}");
        }
        if let Ok(config) = lenient {
            assert_eq!(KeyConfig::from_bytes(&config.to_bytes()), Some(config));
        }
    }
    let _ = KeyConfig::from_bytes(data);

    // The suite-aware selection (hybrid entries of 1665-byte keys included): never a panic, a
    // choice that survives its byte form, never below the floor, and never the classic entry
    // when the same document yields a hybrid one under no floor.
    for selection in [KeySelection::LIBRARY, KeySelection::ANDROID] {
        let any = SuiteKeyConfig::select_with(data, &selection, PqFloor::None);
        let pq = SuiteKeyConfig::select_with(data, &selection, PqFloor::Pq1);
        if let Ok(config) = &any {
            assert_eq!(
                SuiteKeyConfig::from_bytes(&config.to_bytes()).as_ref(),
                Some(config)
            );
        }
        if let Ok(config) = &pq {
            assert!(PqFloor::Pq1.admits(config.suite()));
            assert_eq!(any.as_ref().ok(), Some(config), "{selection:?}");
        }
    }
    let _ = SuiteKeyConfig::from_bytes(data);
});
