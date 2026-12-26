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

// Re-export for tests and binary
pub mod admission;
pub mod block_cache;
pub mod cache;
pub mod coinbase;
pub mod config;
pub mod config_source;
pub mod dynamic_hosts;
pub mod enforcement;
pub mod flexa;
pub mod forward_tls;
pub mod freshness;
pub mod health;
pub mod host_list;
pub mod hpke;
pub mod lwd;
pub mod lwd_endpoints;
pub mod ohttp;
pub mod padding;
pub mod pq_tls;
pub mod proxy;
pub mod query_rules;
pub mod query_value_sources;
pub mod relay_weights;
pub mod relay_weights_v2;
pub mod request_id;
pub mod signing;
pub mod signing_v2;

// Re-export AppState for use in other modules
pub use crate::main_module::AppState;

// AppState for the library target, defined in main_appstate.rs (avoids a dependency on main.rs)
#[path = "main_appstate.rs"]
mod main_module;

// Audit fix regression tests
#[cfg(test)]
#[path = "audit_fixes_tests.rs"]
mod audit_fixes_tests;
pub mod backfill;
pub mod chain;
pub mod chunked_stream;
pub mod final_repair;
pub mod final_tx_hints;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod local;
pub mod mempool;
pub mod ohttp_chunked;
pub mod origin;
pub mod prefetch;
pub mod replication;
pub mod rpc_cache;
pub mod server;
pub mod settings;
pub mod singleflight;
pub mod store;
pub mod store_conn;
pub mod subtree_cache;
pub mod third_party_cache;
pub mod upstream_meta;
pub mod utxo_split;
pub mod write_fallback;
pub mod write_forward;
