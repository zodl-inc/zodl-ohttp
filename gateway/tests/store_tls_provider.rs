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

//! Without a process default TLS provider (installed by `main` before any store client; this
//! test binary installs none), a `rediss://` store client is refused with a clear error, which
//! the cache store does not take for a missing store; `redis://` stores need no provider.

use zodl_ohttp_gateway::store_conn::{client, is_no_tls_provider, validate_store_urls};

/// One test (one test binary, nothing else installs a provider): the checks without the
/// provider, then with it.
#[tokio::test]
async fn a_rediss_client_needs_the_process_default_provider() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let e = client("rediss://:pw@store.example:6380").unwrap_err();
    assert_eq!(e.kind(), redis::ErrorKind::InvalidClientConfig);
    assert!(is_no_tls_provider(&e), "{e}");
    assert!(client("redis://store.example:6379").is_ok());
    // An invalid URL is another error (`ResponseCache::connect` alone tolerates it for the cache
    // store; the start refuses it: `validate_store_urls`).
    let bad = client("redis://store.example:notaport").unwrap_err();
    assert!(!is_no_tls_provider(&bad), "{bad}");
    // The start's check of every store URL (`run`): a `rediss://` replay peer or standby among
    // them fails the start (they are fail-open stores, which would otherwise be taken for
    // unreachable); `redis://` ones only, or none, do not.
    let e = validate_store_urls([
        ("REDIS_URL", "redis://cache:6379"),
        ("REDIS_PINNED_URL", ""),
        ("REPLAY_PEER_URLS entry 1", "rediss://:pw@peer:6380"),
    ])
    .unwrap_err()
    .to_string();
    assert!(e.starts_with("REPLAY_PEER_URLS entry 1: "), "{e}");
    assert!(!e.contains("pw") && !e.contains("peer:6380"), "{e}");
    assert!(validate_store_urls([
        ("REDIS_URL", "redis://cache:6379"),
        ("REPLAY_PEER_URLS entry 1", "redis://peer:6379"),
    ])
    .is_ok());
    assert!(validate_store_urls(Vec::<(&str, &str)>::new()).is_ok());
    // Every store URL setting of the settings table, rediss:// alone: the start's check
    // fails naming it (a list by its entry), never with the URL or its password.
    let mut names: Vec<&str> = zodl_ohttp_gateway::settings::store_url_settings()
        .map(|s| s.env)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "PERMANENT_REDIS_URL",
            "REDIS_PINNED_URL",
            "REDIS_PINNED_WRITE_URL",
            "REDIS_SECURITY_URL",
            "REDIS_URL",
            "REPLAY_PEER_URLS",
            "REPLAY_STANDBY_URLS",
        ],
        "exactly the store URL settings"
    );
    for setting in zodl_ohttp_gateway::settings::store_url_settings() {
        let name = setting.env;
        let value = if setting.kind == zodl_ohttp_gateway::settings::Kind::List {
            "redis://plain:6379,rediss://:s3cret@tls.example:6380"
        } else {
            "rediss://:s3cret@tls.example:6380"
        };
        let read = |key: &str| {
            if key == name {
                Ok(value.to_string())
            } else {
                Err(std::env::VarError::NotPresent)
            }
        };
        let urls = zodl_ohttp_gateway::store_conn::configured_store_urls(read).unwrap();
        let e = validate_store_urls(urls.iter().map(|(n, u)| (n, u.as_str())))
            .unwrap_err()
            .to_string();
        assert!(e.starts_with(name), "{name}: {e}");
        assert!(!e.contains("s3cret") && !e.contains("tls.example"), "{e}");
    }
    // An unset setting is skipped, an empty one kept (and needs nothing), any other error
    // reading one fails the start, naming it.
    let read = |key: &str| match key {
        "REDIS_URL" => Ok(String::new()),
        "REDIS_PINNED_URL" => Err(std::env::VarError::NotUnicode(
            "rediss://:s3cret@tls.example".into(),
        )),
        _ => Err(std::env::VarError::NotPresent),
    };
    let e = zodl_ohttp_gateway::store_conn::configured_store_urls(read)
        .unwrap_err()
        .to_string();
    assert_eq!(e, "REDIS_PINNED_URL: not valid Unicode");
    let read = |key: &str| match key {
        "REDIS_URL" => Ok(String::new()),
        _ => Err(std::env::VarError::NotPresent),
    };
    let urls = zodl_ohttp_gateway::store_conn::configured_store_urls(read).unwrap();
    assert_eq!(urls, vec![("REDIS_URL".to_string(), String::new())]);
    assert!(validate_store_urls(urls.iter().map(|(n, u)| (n, u.as_str()))).is_ok());
    // Replay peers built without the provider (an embedder that skipped the start's check):
    // logged and counted, never a silent outage.
    let network = "testnet-peers-no-tls-provider";
    let counted = || -> f64 {
        zodl_ohttp_gateway::health::init_metrics();
        zodl_ohttp_gateway::health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == "ohttp_store_no_tls_provider_total")
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "network" && l.value() == network)
            })
            .map(|m| m.get_counter().get_value())
            .sum()
    };
    let _peers = zodl_ohttp_gateway::cache::ReplayPeers::connect(
        &["rediss://:pw@127.0.0.1:1".to_string()],
        network.to_string(),
        100,
        false,
    )
    .await;
    assert_eq!(counted(), 1.0);
    // `redis://` stores only: nothing needs the provider. An unreachable cache store is the
    // usual fail-open start (no cache, retried in the background).
    let plain = zodl_ohttp_gateway::cache::ResponseCache::connect(
        "redis://127.0.0.1:1",
        None,
        "testnet-plain-no-tls-provider".to_string(),
        "lwd.example".to_string(),
        100,
        100,
        &std::collections::HashMap::new(),
    )
    .await;
    assert!(plain.is_ok(), "{:#}", plain.err().unwrap());
    // A `rediss://` cache store fails the cache's start instead of running without a cache.
    let cache = zodl_ohttp_gateway::cache::ResponseCache::connect(
        "rediss://:pw@127.0.0.1:1",
        None,
        "testnet-no-tls-provider".to_string(),
        "lwd.example".to_string(),
        100,
        100,
        &std::collections::HashMap::new(),
    )
    .await;
    let Err(e) = cache else {
        panic!("refused");
    };
    assert!(format!("{e:#}").contains("TLS provider"), "{e:#}");
    // Once installed (as `main` does), the same URL is accepted.
    zodl_ohttp_gateway::forward_tls::install_default_provider();
    assert!(validate_store_urls([("REPLAY_PEER_URLS entry 1", "rediss://:pw@peer:6380")]).is_ok());
    assert!(client("rediss://:pw@store.example:6380").is_ok());
}
