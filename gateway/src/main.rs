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

// OHTTP Gateway — RFC 9458 Oblivious HTTP for Zcash Lightwalletd
//
// Two modes via GATEWAY_MODE env:
//
//   proxy  - Accepts plain gRPC from app, forwards to LWD. LWD only sees
//            gateway IP, not app IP. No HPKE encryption (basic IP hiding).
//
//   ohttp  - Accepts OHTTP-encapsulated requests from a relay.
//            The relay sees the client IP (not content), the gateway sees content
//            (not the IP); linking them needs relay and gateway to collude.

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use futures_util::Stream;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};
use uuid::Uuid;

mod admission;
mod backfill;
mod block_cache;
mod cache;
mod chain;
mod chunked_stream;
mod coinbase;
mod config;
mod config_source;
mod dynamic_hosts;
mod enforcement;
mod final_repair;
mod final_tx_hints;
mod forward_tls;
mod freshness;
mod health;
mod host_list;
mod hpke;
mod local;
mod lwd;
mod lwd_endpoints;
mod mempool;
mod ohttp;
mod ohttp_chunked;
mod origin;
mod padding;
mod pq_tls;
mod prefetch;
mod proxy;
mod query_rules;
mod query_value_sources;
mod relay_weights;
mod relay_weights_v2;
mod replication;
mod request_id;
mod rpc_cache;
mod send_outcome;
mod server;
mod settings;
mod singleflight;
mod store;
mod store_conn;
mod subtree_cache;
mod third_party_cache;
mod upstream_meta;
mod utxo_split;
mod write_fallback;
mod write_forward;

mod signing;
mod signing_v2;
use config::Config;

fn main() -> anyhow::Result<()> {
    // The command line: no flag serves; `backfill`; the configuration file actions, which
    // print and exit (diagnostics on stderr).
    // `zodl-ohttp-gateway keygen ...`: generate a hybrid HPKE key (`--kem`) or a key of the
    // version 2 envelope's key pair (`--sig`) into a file and exit.
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if let Some(code) = signing_v2::keygen_command(&args) {
        std::process::exit(code);
    }
    if let Some(code) = hpke::keygen_command(&args) {
        std::process::exit(code);
    }
    let command = match config_source::Command::parse(std::env::args_os()) {
        Ok(command) => command,
        Err(usage) => {
            eprintln!("{usage}");
            std::process::exit(2);
        }
    };
    // Secrets come from secret files only: a secret variable in the environment refuses the
    // start, checked here on the one thread of the process, before the runtime exists.
    config_source::refuse_secret_environment(&command.cli.action)?;
    // The rustls process default (`forward_tls::process_default_provider`, aws-lc-rs), taken by
    // the Redis store connections; the WRITE forwarding link names its own provider.
    if !forward_tls::install_default_provider() {
        anyhow::bail!("another rustls process default provider is installed than the gateway's");
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(command))
}

async fn run(command: config_source::Command) -> anyhow::Result<()> {
    let cli = command.cli.clone();
    if !matches!(
        cli.action,
        config_source::Action::Serve | config_source::Action::Backfill
    ) {
        // Diagnostics of the command-line tools; only the export (a migration tool that reads
        // the environment anyway) takes RUST_LOG from it.
        let filter = match cli.action {
            config_source::Action::ExportConfig => {
                tracing_subscriber::EnvFilter::try_from_default_env().ok()
            }
            _ => None,
        };
        tracing_subscriber::fmt()
            .with_env_filter(filter.unwrap_or_else(|| tracing_subscriber::EnvFilter::new("warn")))
            .with_writer(std::io::stderr)
            .init();
        std::process::exit(config_source::run_command(&command));
    }

    // RUST_LOG: the files' `rust_log` (default `info`); `backfill` reads the environment's.
    let filter = match cli.action {
        config_source::Action::Backfill => tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        _ => config_source::log_filter(&command)
            .and_then(|d| tracing_subscriber::EnvFilter::try_new(d).ok())
            .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("info")),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();

    health::init_metrics();

    // `zodl-ohttp-gateway backfill`: fill the permanent block tier and exit (as before: from
    // the environment, whatever follows on the command line).
    if cli.action == config_source::Action::Backfill {
        config_source::install_environment()?;
        return backfill::main().await;
    }

    // The configuration: the files of the command line, and nothing else.
    let mut policy_source = config_source::install_command(&command)?;

    let mut config = Config::from_env()?;
    config_source::report(&policy_source);
    // Multi-origin settings (ORIGIN_ID, REPLAY_PEER_URLS, ...): all inert when unset.
    let origin = origin::OriginSettings::from_env()?;
    let freshness_settings = freshness::Settings::from_env(cache::REPLAY_TTL_SECS)?;
    freshness::init(freshness_settings);
    let padding_mode = padding::Mode::from_env()?;
    padding::init(padding_mode);
    info!(mode = %padding_mode, "Response padding");
    let lwd_deadlines = lwd::LwdDeadlines::from_env()?;
    lwd::init_deadlines(lwd_deadlines);
    let lwd_transport = lwd_endpoints::Settings::from_env(&config.lwd_addr)?;
    debug!(
        endpoints = lwd_transport.endpoints.as_deref().unwrap_or("-"),
        "lightwalletd instances name (LWD_ENDPOINTS)"
    );
    info!(
        endpoints = lwd_transport.endpoints.is_some(),
        connect_timeout_ms = lwd_transport.connect_timeout.as_millis() as u64,
        hedge_delay = ?lwd_transport.hedge_delay,
        hedge_max_inflight = lwd_transport.hedge_max_inflight,
        tip_aware = lwd_transport.tip_aware,
        tip_poll_ms = lwd_transport.tip_poll.map_or(0, |d| d.as_millis() as u64),
        tip_read_slack_blocks = lwd_transport.tip_read_slack,
        "lightwalletd instances (LWD_ENDPOINTS, LWD_CONNECT_TIMEOUT_MS, LWD_HEDGE_DELAY_MS, LWD_HEDGE_MAX_INFLIGHT, LWD_TIP_AWARE, LWD_TIP_POLL_MS, LWD_TIP_READ_SLACK_BLOCKS)"
    );
    lwd_endpoints::init(lwd_transport);
    lwd_endpoints::spawn_tip_poller(&config.network);
    let lwd_error_policy = health::LwdErrorPolicy::from_env()?;
    info!(
        ratio = lwd_error_policy.ratio,
        window_secs = lwd_error_policy.window.as_secs(),
        min_errors = lwd_error_policy.min_errors,
        "/healthz lightwalletd error window (HEALTHZ_LWD_ERROR_RATIO, HEALTHZ_LWD_ERROR_WINDOW_SECS, HEALTHZ_LWD_MIN_ERRORS)"
    );
    health::init_lwd_error_policy(lwd_error_policy);
    info!(
        unary_secs = lwd_deadlines.unary.as_secs(),
        stream_idle_secs = lwd_deadlines.stream_idle.as_secs(),
        "lightwalletd call deadlines (LWD_UNARY_TIMEOUT_SECS, LWD_STREAM_IDLE_SECS; LWD_TIMEOUT_SECS bounds both)"
    );
    info!(
        mode = %freshness_settings.mode,
        window_secs = freshness_settings.window_secs,
        "Request freshness (REPLAY_FRESHNESS)"
    );

    // The mandatory startup checks (relay secrets, keys and stores in OHTTP mode), shared with
    // --check-config; the keys themselves are decoded where they are loaded below.
    settings::startup_checks(&config, &[], false)?;
    info!(
        mode = ?config.relay_secret_on_key_config,
        "Relay secret on key configuration GETs (RELAY_SECRET_ON_KEY_CONFIG)"
    );
    if config.mode == "ohttp" && config.relay_secrets.is_empty() {
        warn!(
            "ALLOW_UNAUTHENTICATED_RELAY: /gateway accepts any sender. Only for local testing, or behind an \
             edge that admits authorised relays alone (source-address allowlist or mutual TLS, ZIP \
             \"Relay authorisation\")"
        );
    }

    let sanitized_redis = if !config.redis_url.is_empty() {
        config
            .redis_url
            .split('@')
            .next_back()
            .map(|s| format!("redis://***@{}", s))
            .unwrap_or_else(|| "redis://***".to_string())
    } else {
        String::new()
    };

    // Fingerprints (never the values) of the relay secrets, so that operators can check that
    // every origin behind a load balancer accepts the same relays.
    let relay_secret_fingerprints: Vec<String> = config
        .relay_secrets
        .iter()
        .map(|s| origin::secret_fingerprint("relay-secret", s.secret.as_bytes()))
        .collect();
    info!(
        mode = %config.mode,
        network = %config.network,
        origin = origin.label(),
        port = config.port,
        lwd_timeout_secs = config.lwd_timeout_secs,
        relay_auth_enabled = !config.relay_secrets.is_empty(),
        relay_secrets_count = config.relay_secrets.len(),
        relay_secret_fingerprints = %relay_secret_fingerprints.join(","),
        replay_peers = origin.replay_peer_urls.len(),
        replay_standby_stores = origin.replay_standby_urls.len(),
        replay_peer_timeout_ms = origin.replay_peer_timeout_ms,
        replay_peer_fail_closed = origin.replay_peer_fail_closed,
        replay_peer_mode = %origin.replay_peer_mode,
        replay_peer_fail_closed_writes = origin.replay_peer_fail_closed_writes,
        replay_async_max_lag_ms = origin.replay_async_max_lag_ms,
        replay_async_recovery_secs = origin.replay_async_recovery_secs,
        replay_unavailable_fallback = origin.replay_unavailable_fallback,
        redis = %sanitized_redis,
        "Starting OHTTP Gateway"
    );
    for authority in config.backends_policy.keys() {
        if !config.backends.contains_key(authority) && !config.gateway_hosts.contains(authority) {
            warn!(
                authority = %authority,
                "BACKENDS_POLICY entry for an authority in neither BACKENDS nor GATEWAY_HOSTS: never applied"
            );
        }
    }
    health::record_origin_info(&config.network, &origin.origin_id);
    health::record_replay_peers_configured(&config.network, origin.replay_peer_urls.len());
    health::record_replay_standby_stores_configured(
        &config.network,
        origin.replay_standby_urls.len(),
    );
    if origin.replay_peer_urls.is_empty() {
        health::record_replay_mode_effective(&config.network, "sync");
    } else {
        // The effective-mode gauge is owned by the replicator in the asynchronous modes.
        if origin.replay_peer_mode == origin::ReplayPeerMode::Sync {
            health::record_replay_mode_effective(&config.network, "sync");
        }
        info!(
            network = %config.network,
            mode = %origin.replay_peer_mode,
            read_routes = origin.replay_read_routes.len(),
            routes = %origin.replay_read_routes,
            "Replay READ routes (REPLAY_READ_ROUTES): these inner routes replicate their nonce asynchronously in async-reads mode; everything else is a WRITE (synchronous)"
        );
        info!(
            network = %config.network,
            one_sided_routes = origin.replay_one_sided_write_routes.len(),
            routes = %origin.replay_one_sided_write_routes,
            "WRITE routes that may run on one replay store's verdict (REPLAY_ONE_SIDED_WRITE_ROUTES); every other WRITE fails closed unless both stores take its nonce"
        );
    }

    // An OHTTP gateway answers only for its own host names (ZIP "Gateway behaviour" rule 5).
    // Without GATEWAY_HOSTS every unknown authority would reach lightwalletd, so refuse to start.
    config::require_gateway_hosts(&config.mode, &config.gateway_hosts)?;

    // BACKENDS_REQUIRE_PQ: the hybrid-only client is built now, so a build that cannot make it
    // stops here instead of failing the first request.
    if !config.backends_require_pq.is_empty() {
        if proxy::pq_backend_client().is_none() {
            anyhow::bail!(
                "BACKENDS_REQUIRE_PQ is set but the post-quantum TLS client cannot be built"
            );
        }
        let mut aliases: Vec<&String> = config.backends_require_pq.iter().collect();
        aliases.sort();
        info!(
            aliases = ?aliases,
            network = %config.network,
            "Upstreams that require a post-quantum TLS key exchange (BACKENDS_REQUIRE_PQ)"
        );
    }

    // Dynamic third-party hosts (DYNAMIC_HOST_SOURCES): one refresh per source before serving
    // (its network waits end with the fetch timeout; checking and applying a document comes on
    // top), so a starting process knows the hosts its peers serve. A
    // source that does not answer leaves its hosts out until it does; it never stops the start.
    if config.dynamic_hosts.enabled() {
        info!(
            sources = %config.dynamic_hosts.source_names().join(","),
            network = %config.network,
            "Dynamic host sources configured (DYNAMIC_HOST_SOURCES)"
        );
        config.dynamic_hosts.refresh_all().await;
        // Their post-quantum support, bounded (dynamic_hosts::PQ_PROBE_TIMEOUT): what is not
        // learned by then is probed by the task.
        config.dynamic_hosts.probe_pq_at_startup().await;
        config.dynamic_hosts.spawn_refresh_tasks();
        config.dynamic_hosts.spawn_pq_probe_task();
    }
    match config.host_list.mode {
        host_list::PublishMode::Off => {}
        mode => info!(
            mode = ?mode,
            max_age_secs = config.host_list.max_age_secs,
            path = host_list::HOST_LIST_PATH,
            network = %config.network,
            "Third-party host list published to wallets (THIRD_PARTY_HOSTS_PUBLISH)"
        ),
    }

    match config.flexa_alias.as_deref() {
        Some(alias) if !config.backends.contains_key(alias) => warn!(
            "FLEXA_ALIAS {} has no BACKENDS entry: the Flexa handling never applies",
            alias
        ),
        Some(alias) if config.flexa_publishable_key.is_none() => warn!(
            "FLEXA_PUBLISHABLE_KEY not set: {} requests carrying the placeholder key go upstream without Authorization",
            alias
        ),
        _ => {}
    }
    if config.flexa_publishable_key.is_some() && config.flexa_alias.is_none() {
        warn!("FLEXA_PUBLISHABLE_KEY set without FLEXA_ALIAS: the key is never used");
    }

    for entry in config.coinbase.iter() {
        let provider = &entry.provider;
        info!(
            integration = provider.label(),
            alias = provider.alias(),
            enabled = provider.enabled(),
            key = provider.has_signer(),
            "Coinbase integration configured (configuration file)"
        );
        if let Some(problem) = entry.key_problem() {
            tracing::error!(
                integration = provider.label(),
                secret = %entry.secret,
                "{problem}; its upstream routes answer 503 unavailable"
            );
        }
    }

    // Log backends policy status
    if !config.backends_policy.is_empty() {
        info!(
            backends_with_policy = config.backends_policy.len(),
            "Per-alias operation policies configured"
        );
        if !config.third_party_query_rules.is_empty() {
            info!(
                query_rules = config.third_party_query_rules.len(),
                "Per-route query allowlists configured (THIRD_PARTY_QUERY_RULES)"
            );
        }
    } else if !config.backends.is_empty() && !config.backends_policy_default_allow {
        warn!(
            "BACKENDS configured without BACKENDS_POLICY; all requests to aliases will be denied. \
             Set BACKENDS_POLICY or BACKENDS_POLICY_DEFAULT=allow."
        );
    }

    // The version 2 envelope's settings, read and checked against every other key (the version 1
    // seed, the HPKE keys) while the configuration still holds them; its key pair is wiped from
    // the settings in force once read (the signer holds it).
    let v2_settings = if config.mode == "ohttp" {
        let settings = signing_v2::Settings::from_env()?;
        if let Some(settings) = &settings {
            settings.check_separation(&signing_v2::other_secrets(&config)?)?;
        }
        settings
    } else {
        None
    };
    config_source::wipe_settings(&[signing_v2::KEYS_SETTING], Some(&mut policy_source));

    let hpke_state = if config.mode == "ohttp" {
        // HPKE_KEYS (or HPKE_PRIVATE_KEY) is required: settings::startup_checks.
        let ks = hpke::KeyState::new(&config)?;
        // The keys live on in the key state only: wiped from the configuration and from the
        // settings in force.
        config.scrub_hpke_keys();
        config_source::wipe_hpke_key_settings(Some(&mut policy_source));
        info!(
            network = %config.network,
            origin = origin.label(),
            key_config_fingerprint = %ks.fingerprint(),
            key_config_all_fingerprint = %ks.fingerprint_all(),
            key_ids = ?ks.key_ids(),
            accept_only_key_ids = ?ks.accept_only_key_ids(),
            "HPKE key configuration loaded (fingerprint = sha256(/ohttp-configs)[..8]; must match on every origin)"
        );
        Some(ks)
    } else {
        None
    };

    // OHTTP mode requires both Redis URLs (settings::startup_checks).

    // Every store client is made after this: a `rediss://` store needs the process default TLS
    // provider (none is needed for `redis://` stores only). `main` installs it; installed here
    // as well (a no-op once installed), so that this start path does not depend on `main`'s
    // order. Every store URL setting of the settings table is read (a value that is not valid
    // Unicode fails the start, naming the setting), and each is then checked as every store
    // client checks it (`validate_store_urls`): a non-RESP2 or unparsable URL fails the start,
    // naming the setting; the TLS provider part cannot fail after the install above (it stays
    // as an explicit assertion of the precondition every store client relies on).
    forward_tls::install_default_provider();
    let stores = store_conn::configured_store_urls(crate::config_source::var)?;
    store_conn::validate_store_urls(stores.iter().map(|(name, url)| (name, url.as_str())))?;
    let cache_state = if config.redis_url.is_empty() {
        info!("Response cache disabled (REDIS_URL not set)");
        None
    } else {
        info!("Connecting to Redis cache at {}", sanitized_redis);
        let network = config.network.clone();
        // CACHE_KEY_BACKEND overrides the backend name in cache keys. Set it on a backfill-only
        // instance that fetches from its own lwd but must write the pinned keys the serving
        // gateways read (e.g. "lwd.example:9067").
        let backend_host = crate::config_source::var("CACHE_KEY_BACKEND")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| config.lwd_addr.clone());

        // Pass security URL for separate noeviction connection to prevent replay nonces from being evicted
        let security_url = if !config.redis_security_url.is_empty() {
            info!("Security Redis connection configured (noeviction)");
            Some(config.redis_security_url.as_str())
        } else {
            warn!("REDIS_SECURITY_URL not set");
            None
        };

        // Without the security Redis no OHTTP request can be served (replay protection fails
        // closed), and the cache is never retried once startup gave up on it: wait for it.
        let connected = loop {
            match cache::ResponseCache::connect(
                &config.redis_url,
                security_url,
                network.clone(),
                backend_host.clone(),
                config.redis_op_timeout_ms,
                config.max_block_range,
                &config.backends_policy,
            )
            .await
            {
                Err(e) if config.mode == "ohttp" && security_url.is_some() => {
                    warn!(
                        "Security Redis unreachable at startup, retrying in 5 s (every OHTTP request would be refused without it): {}",
                        e
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                other => break other,
            }
        };
        match connected {
            Ok(c) => {
                debug!(network = %network, backend = %backend_host, "cache key backend");
                info!(network = %network, "Redis cache connected, starting tip poller");

                // Pinned tier (optional): REDIS_PINNED_URL + PINNED_TREESTATE_RANGE.
                let pinned_url = crate::config_source::var("REDIS_PINNED_URL").unwrap_or_default();
                let pinned_range =
                    crate::config_source::var("PINNED_TREESTATE_RANGE").unwrap_or_default();
                // REDIS_PINNED_WRITE_URL (optional): where pinned entries are written when
                // REDIS_PINNED_URL is a read replica (its primary).
                let pinned_write_url = crate::config_source::var("REDIS_PINNED_WRITE_URL")
                    .ok()
                    .filter(|u| !u.trim().is_empty());
                let c = c.with_pinned_repair_read(
                    settings::final_repair_pinned_read_chunk()?,
                    settings::final_repair_pinned_read_timeout()?,
                );
                let c = if pinned_url.is_empty() || pinned_range.is_empty() {
                    c
                } else {
                    match cache::parse_pinned_range(&pinned_range) {
                        None => anyhow::bail!("Malformed PINNED_TREESTATE_RANGE: {pinned_range}"),
                        Some(range) => match c
                            .clone()
                            .with_pinned(&pinned_url, pinned_write_url.as_deref(), range)
                            .await
                        {
                            Ok(p) => {
                                info!(network = %network, start = range.0, end = range.1, "Pinned GetTreeState tier enabled");
                                p
                            }
                            Err(e) => {
                                warn!("Failed to connect to pinned Redis, continuing without pinned tier: {}", e);
                                c
                            }
                        },
                    }
                };

                // Replay peers (REPLAY_PEER_URLS): the other origins' security Redis.
                let c = if origin.replay_peer_urls.is_empty() {
                    c
                } else {
                    let peers = cache::ReplayPeers::connect(
                        &origin.replay_peer_urls,
                        network.clone(),
                        origin.replay_peer_timeout_ms,
                        origin.replay_peer_fail_closed,
                    )
                    .await
                    .with_mode(
                        origin.replay_peer_mode,
                        origin.replay_peer_fail_closed_writes,
                    )
                    .with_wait_conns(
                        cache::WriteWaitConfig::peer_from_env()?,
                        cache::wait_conns_from_env()?,
                    );
                    info!(
                        network = %network,
                        peers = peers.len(),
                        mode = %origin.replay_peer_mode,
                        timeout_ms = origin.replay_peer_timeout_ms,
                        fail_closed = origin.replay_peer_fail_closed,
                        fail_closed_writes = origin.replay_peer_fail_closed_writes,
                        wait_replicas = peers.wait().map_or(0, |w| w.replicas),
                        wait_ms = peers.wait().map_or(0, |w| w.timeout_ms),
                        "Replay nonces are written to every peer origin; a nonce any peer holds is a replay"
                    );
                    c.with_replay_peers(peers).with_async_replication(
                        replication::ReplicationConfig::new(
                            &network,
                            origin.replay_peer_mode,
                            origin.replay_async_max_lag_ms,
                            origin.replay_async_recovery_secs,
                            origin.replay_peer_timeout_ms,
                            cache::REPLAY_TTL_SECS,
                            origin.replay_async_failures_before_strict,
                        ),
                    )
                };

                // Standby stores (REPLAY_STANDBY_URLS): every admitted WRITE nonce is replicated
                // there asynchronously; never on the request path.
                let c = if origin.replay_standby_urls.is_empty() {
                    c
                } else {
                    // REPLAY_PEER_WAIT_REPLICAS also applies to the standby stores: the hub
                    // fallback (write_fallback.rs) confirms a WRITE there synchronously.
                    let standby = cache::ReplayPeers::connect_standby(
                        &origin.replay_standby_urls,
                        network.clone(),
                        origin.replay_peer_timeout_ms,
                        origin.replay_peer_urls.len(),
                    )
                    .await
                    .with_wait_conns(
                        cache::WriteWaitConfig::peer_from_env()?,
                        cache::wait_conns_from_env()?,
                    );
                    info!(
                        network = %network,
                        stores = standby.len(),
                        first_peer_label = standby.first_label(),
                        "WRITE replay nonces are also replicated to the standby stores (asynchronously; synchronously in the hub path of the WRITE fallback)"
                    );
                    c.with_standby_replication(
                        standby,
                        replication::ReplicationConfig::new(
                            &network,
                            origin::ReplayPeerMode::Failover,
                            origin.replay_async_max_lag_ms,
                            origin.replay_async_recovery_secs,
                            origin.replay_peer_timeout_ms,
                            cache::REPLAY_TTL_SECS,
                            origin.replay_async_failures_before_strict,
                        ),
                    )
                };

                // REPLAY_WRITE_WAIT_REPLICAS: WRITE nonces must reach the security Redis
                // replicas before the request runs (cache::WriteWaitConfig). A connection
                // failure here fails startup, like the security connection itself.
                let c = match cache::WriteWaitConfig::from_env()? {
                    None => c,
                    Some(ww) => {
                        let conns = cache::wait_conns_from_env()?;
                        let c = c
                            .with_write_wait_conns(&config.redis_security_url, ww, conns)
                            .await?;
                        info!(
                            network = %network,
                            replicas = ww.replicas,
                            timeout_ms = ww.timeout_ms,
                            wait_conns = conns,
                            "WRITE replay nonces wait for replica acknowledgement (fail-closed)"
                        );
                        c
                    }
                };

                // REPLAY_LOCAL_WAITAOF_MS: only where a WRITE can run on the local check alone
                // (async-reads with REPLAY_PEER_FAIL_CLOSED_WRITES=0).
                let c = if !origin.replay_peer_urls.is_empty()
                    && origin.replay_peer_mode == origin::ReplayPeerMode::AsyncReads
                    && !origin.replay_peer_fail_closed_writes
                {
                    let c = c
                        .with_local_waitaof(
                            &config.redis_security_url,
                            cache::LocalAofConfig::from_env()?,
                        )
                        .await?;
                    info!(
                        network = %network,
                        waitaof_ms = c.local_waitaof_ms().unwrap_or(0),
                        "WRITE replay nonces held only locally wait for the AOF fsync (0 = off)"
                    );
                    c
                } else {
                    c
                };

                // REPLAY_UNAVAILABLE_FALLBACK: decide at the fallback store when the deciding
                // store gives no verdict (write_fallback.rs, "Unavailable store").
                let c = c
                    .with_unavailable_fallback(origin.replay_unavailable_fallback)
                    .with_fallback_health(cache::FallbackHealth::from_env()?);
                let target = c.unavailable_fallback_target();
                health::record_replay_unavailable_fallback(&network, target);
                let checks = c.checks_writes_at_fallback_store();
                health::record_replay_fallback_check(&network, checks);
                if c.replay_peers().is_some() && !checks {
                    warn!(
                        network = %network,
                        "WRITEs admitted here reach the fallback store only asynchronously: REPLAY_UNAVAILABLE_FALLBACK on another origin of these stores could admit one of them again"
                    );
                }
                // failover mode without the peer fallback: no second store is consulted on the
                // request path, so the both-stores rule has nothing to apply to here.
                if c.replay_peer_mode() == origin::ReplayPeerMode::Failover && !checks {
                    warn!(
                        network = %network,
                        "failover mode without the peer fallback (REPLAY_WRITE_WAIT_REPLICAS and REPLAY_PEER_WAIT_REPLICAS >= 1 needed): every WRITE is decided by the local store alone and its nonce only replicated to the peers afterwards; REPLAY_ONE_SIDED_WRITE_ROUTES does not apply, and a request sent to this origin and to a peer at once can run at both (active/passive only)"
                    );
                }
                let local_fallback = c.decides_at_peers_without_local();
                health::record_replay_local_fallback(&network, local_fallback);
                match (origin.replay_unavailable_fallback, target) {
                    (true, Some(target)) => info!(
                        network = %network,
                        target,
                        "A store that gives no replay verdict is replaced by the fallback store (REPLAY_UNAVAILABLE_FALLBACK)"
                    ),
                    // An origin that tolerates an unreachable hub has no deciding store to replace,
                    // but its own store still is (below).
                    (true, None) if !local_fallback => warn!(
                        network = %network,
                        "REPLAY_UNAVAILABLE_FALLBACK has no effect here: no fallback store that acknowledges on its replicas"
                    ),
                    _ => {}
                }
                if local_fallback {
                    info!(
                        network = %network,
                        mode = c.replay_peer_mode().as_str(),
                        "A security store that gives no replay verdict is replaced by the peer stores (REPLAY_UNAVAILABLE_FALLBACK); WRITE nonces are written back once it answers"
                    );
                }

                Some(c)
            }
            Err(e) => {
                warn!(
                    "Failed to connect to Redis cache, continuing without cache: {}",
                    e
                );
                None
            }
        }
    };

    // Signing state for /ohttp-configs/signed
    // Error on signing state initialization failure in OHTTP mode, instead of just warning
    let signing_state = if let Some(ref seed) = config.configs_signing_seed {
        match signing::SigningState::new(seed, config.network.clone()) {
            Ok(s) => {
                let s = match config.relay_weights_file.as_deref() {
                    Some(path) => {
                        info!(
                            "Relay weights block served from the block file (relay_weights_file)"
                        );
                        s.with_relay_weights_file(path).await
                    }
                    None => s,
                };
                info!(
                    "Ed25519 signing enabled for /ohttp-configs/signed, key_id={} (envelopes issued per {} s slot, valid {} s)",
                    s.key_id(),
                    signing::ISSUANCE_SLOT_SECS,
                    signing::MAX_ISSUED_VALIDITY_SECS
                );
                Some(s)
            }
            Err(e) => {
                if config.mode == "ohttp" {
                    anyhow::bail!("Failed to initialize signing key in OHTTP mode: {}", e);
                } else {
                    warn!("Failed to initialize signing key: {}", e);
                    None
                }
            }
        }
    } else {
        if config.mode == "ohttp" {
            warn!("/ohttp-configs/signed will return 503 (CONFIGS_SIGNING_SEED_HEX not set)");
        }
        None
    };
    // The version 2 envelope (`/ohttp-configs/signed/v2`): only with its key pair configured.
    // Its first envelope is signed (and verified) before the gateway serves; a supervised task
    // then keeps the current and the next slot issued.
    let signing_v2 = match (&hpke_state, v2_settings) {
        (Some(ks), Some(settings)) => {
            let mut signer = signing_v2::EnvelopeV2Signer::new(
                &config.network,
                &settings,
                ks.public_config_all(),
                signing_v2::advertises_hybrid(ks),
            )?;
            // Read before the first slot is signed, so that it carries the object already.
            if let Some(path) = settings.relay_weights_file() {
                info!(
                    "Version 2 relay weights object carried in the version 2 envelope from the object file (configs_v2_relay_weights_file)"
                );
                let file = relay_weights::RelayWeightsFile::<relay_weights_v2::ObjectV2>::of_kind(
                    path,
                    config.network.clone(),
                );
                signer = signer.with_relay_weights(file.start().await);
            }
            let signer = Arc::new(signer);
            drop(settings);
            signer.issue_current().await?;
            tokio::spawn(signer.clone().run());
            health::set_envelope_v2_info(
                &config.network,
                signer.generation(),
                signer.keyset_generation(),
                &signer.configs_fingerprint(),
            );
            info!(
                network = %config.network,
                signing_generation = signer.generation(),
                keyset_generation = signer.keyset_generation(),
                configs_sha256 = %signer.configs_fingerprint(),
                public_keys = ?signer.public_keys(),
                "Version 2 key-configuration envelope enabled at {} (Ed25519 + SLH-DSA-SHA2-256s, each slot verified before it is served, the next one signed {} s ahead of each {} s slot)",
                signing_v2::ENVELOPE_V2_PATH,
                signing_v2::PRESIGN_LEAD_SECS,
                signing::ISSUANCE_SLOT_SECS
            );
            Some(signer)
        }
        _ => None,
    };
    if let Some(ks) = &hpke_state {
        health::record_key_config_info(
            &config.network,
            &ks.fingerprint(),
            signing_state.as_ref().map(|s| s.key_id()).as_deref(),
        );
        for (key_id, suite, advertised, fingerprint) in ks.key_fingerprints() {
            health::record_hpke_key_info(
                &config.network,
                key_id,
                suite.label(),
                advertised,
                &fingerprint,
            );
        }
    }
    let lwd_semaphore = Arc::new(Semaphore::new(config.max_inflight_lwd));

    // Third-party answer cache and per-backend upstream cap (both off when unset).
    let third_party = third_party_cache::ThirdParty::from_env(
        config.flexa_alias.as_deref(),
        config.near_alias.as_deref(),
    )?;
    let (third_party_routes, third_party_capped) = third_party.summary();
    if third_party_routes + third_party_capped > 0 {
        info!(
            routes = third_party_routes,
            capped_backends = third_party_capped,
            "Third-party cache routes / upstream caps configured"
        );
    }

    // Every upstream the caches use: the gateway's own lightwalletd under the lwd concurrency limit.
    // FINAL_REPAIR_CONFIRM_PERMITS (default 4): the repair's own permits for its calls to one
    // instance, and its confirmation chunk.
    let final_repair_confirm_permits = settings::final_repair_confirm_permits()?;
    // lwd_utxo_split_*: many-address GetAddressUtxos(Stream) reads split into chunks run at once.
    let utxo_split = settings::lwd_utxo_split()?;
    let sources = Arc::new(
        lwd::LwdSources::new(config.clone(), lwd_semaphore.clone())
            .with_reserved_permits(final_repair_confirm_permits)
            .with_utxo_split(utxo_split),
    );

    // Singleflight for every RPC except SendTransaction, and the mempool fan-out (one upstream stream per process).
    let flights = Arc::new(singleflight::RpcFlights::new(
        sources.clone(),
        config.network.clone(),
    ));
    let mempool_fanout = Arc::new(
        mempool::MempoolFanout::new(sources.clone(), config.network.clone()).with_limits(
            Duration::from_secs(config.long_poll_max_initial_silence_secs),
            Duration::from_secs(config.long_poll_idle_secs),
            Duration::from_secs(config.lwd_timeout_secs),
        ),
    );

    // Per-process in-memory LRU in front of Redis (LOCAL_CACHE_BYTES, default 256 MiB, 0 = off;
    // values over LOCAL_CACHE_MAX_ENTRY_BYTES, default 64 KiB, are not admitted).
    let local_cache_bytes: u64 = crate::config_source::var("LOCAL_CACHE_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(local::DEFAULT_LOCAL_CACHE_BYTES);
    let local_cache_max_entry: usize = crate::config_source::var("LOCAL_CACHE_MAX_ENTRY_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(local::DEFAULT_LOCAL_CACHE_MAX_ENTRY_BYTES);
    let local_cache = match (&cache_state, local_cache_bytes) {
        (Some(_), n) if n > 0 => {
            info!(
                bytes = n,
                max_entry_bytes = local_cache_max_entry,
                "Local in-memory cache enabled"
            );
            Some(Arc::new(local::LocalCache::with_max_entry(
                n,
                local_cache_max_entry,
                config.network.clone(),
            )))
        }
        _ => None,
    };

    // Permanent block tier (PERMANENT_REDIS_URL, disk-backed Redis protocol): final blocks from
    // PERMANENT_MIN_HEIGHT (default Sapling activation) up to tip - 100, no TTL. Fail-open:
    // unreachable at startup = disabled until the next restart (logged).
    // PERMANENT_OP_TIMEOUT_MS (default 2000) is separate from REDIS_OP_TIMEOUT_MS: one MGET of
    // a batch of large blocks can be several MB read from disk, which the 250 ms cache budget
    // would turn into fail-open misses that go to lightwalletd instead.
    let permanent_min_height: u64 = crate::config_source::var("PERMANENT_MIN_HEIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| store::sapling_activation(&config.network));
    let permanent_op_timeout_ms: u64 = crate::config_source::var("PERMANENT_OP_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let permanent_store: Option<Arc<cache::PermanentRedis>> = match (
        &cache_state,
        crate::config_source::var("PERMANENT_REDIS_URL").unwrap_or_default(),
    ) {
        (Some(_), url) if !url.is_empty() => {
            match cache::PermanentRedis::connect(
                &url,
                permanent_op_timeout_ms,
                config.network.clone(),
            )
            .await
            {
                Ok(p) => {
                    info!(network = %config.network, min_height = permanent_min_height, op_timeout_ms = permanent_op_timeout_ms, "Permanent block tier enabled");
                    health::record_permanent_connected(&config.network, true);
                    cache::spawn_permanent_housekeeping(p.clone());
                    Some(Arc::new(p))
                }
                Err(e) => {
                    warn!(error = %e, "Permanent block tier unreachable, continuing without it");
                    health::record_permanent_connected(&config.network, false);
                    None
                }
            }
        }
        _ => None,
    };
    // Final GetTransaction answers live in the permanent tier too (rpc_cache), bound to its
    // block at their height; PERMANENT_TX_TRANSPARENT (default on): one the unfiltered block
    // leaves out is confirmed with the transparent listing of that block (rpc_cache::TxListings).
    let permanent_tx_transparent = settings::permanent_tx_transparent()?;
    let cache_state = match (cache_state, &permanent_store) {
        (Some(c), Some(p)) => {
            let c = c.with_permanent_tx(p.clone(), permanent_min_height);
            Some(if permanent_tx_transparent {
                c.with_tx_listings(flights.clone())
            } else {
                c
            })
        }
        (c, _) => c,
    };

    // FINAL_REPAIR (default on): the follower's leader repairs stored final entries of another
    // chain; request paths never delete or overwrite a final entry (final_repair.rs), except a
    // permanent GetTransaction entry whose bound block the tier no longer holds (rpc_cache).
    let final_repair = settings::final_repair()?;
    // FINAL_REPAIR_MIN_BACKENDS (default 2) and FINAL_REPAIR_AUDIT_HOURS (default 6, 0 off).
    let final_repair_min_backends = settings::final_repair_min_backends()?;
    let final_repair_audit_every = settings::final_repair_audit_every()?;
    // Per-block cache for GetBlockRange and the chain follower that validates it, both on the
    // same Redis; the follower tells the mempool fan-out about new blocks.
    let pools = Arc::new(block_cache::PoolKeys::default());
    let block_cache_state = cache_state.as_ref().map(|c| {
        let mut bc = block_cache::BlockRangeCache::new(
            Arc::new(c.clone()),
            sources.clone(),
            local_cache.clone(),
            pools.clone(),
            config.network.clone(),
        );
        if let Some(p) = &permanent_store {
            bc = bc.with_permanent(p.clone(), permanent_min_height);
        }
        Arc::new(bc.with_final_repair(final_repair))
    });
    // Per-entry cache for GetSubtreeRoots: final roots in the permanent tier, the rest
    // validated against the follower's index.
    let subtree_cache_state = cache_state.as_ref().map(|c| {
        let mut sc = subtree_cache::SubtreeRootsCache::new(
            Arc::new(c.clone()),
            sources.clone(),
            config.network.clone(),
        );
        if let Some(p) = &permanent_store {
            sc = sc.with_permanent(p.clone());
        }
        Arc::new(sc)
    });
    // CHAIN_TIP_STALE_SECS: a stored tip unmoved for longer makes the followers compare it with
    // their own lightwalletd (chain.rs, "Stale leader").
    let chain_tip_stale_after = settings::chain_tip_stale_after()?;
    // PREFETCH_TIP / PREFETCH_BLOCK_TXS / PREFETCH_BLOCK_TXS_MAX (prefetch.rs).
    let prefetch_config = prefetch::PrefetchConfig::from_env()?;
    let follower = cache_state.as_ref().map(|c| {
        let mut f = chain::ChainFollower::new(
            Arc::new(c.clone()),
            sources.clone(),
            local_cache.clone(),
            pools.clone(),
            config.network.clone(),
        );
        if let Some(p) = &permanent_store {
            f = f.with_permanent(p.clone(), permanent_min_height);
        }
        if c.pinned_range().is_some() {
            f = f.with_pinned(Arc::new(c.clone()));
        }
        f = f.with_block_source(sources.clone());
        f = f.with_stale_after(chain_tip_stale_after).with_repair(
            crate::final_repair::FinalRepair::new(final_repair)
                .with_min_backends(final_repair_min_backends)
                .with_audit_every(final_repair_audit_every)
                .with_confirm_chunk(final_repair_confirm_permits),
        );
        let f = Arc::new(f);
        f.add_listener(mempool_fanout.clone());
        if !prefetch_config.is_off() {
            f.add_listener(Arc::new(prefetch::TipPrefetch::new(
                Arc::new(c.clone()),
                flights.clone(),
                config.network.clone(),
                prefetch_config.clone(),
            )));
            info!(network = %config.network, prefetch = ?prefetch_config, "Tip prefetch enabled");
        }
        tokio::spawn(f.clone().run());
        cache::spawn_redis_housekeeping(c.clone());
        info!(network = %config.network, "Chain follower started");
        f
    });

    // Global in-flight limit on OHTTP requests, held until each response body ends.
    let max_inflight_requests = settings::max_inflight_requests()?;
    info!(
        max_inflight_requests,
        "Global in-flight OHTTP request limit"
    );

    // REPLAY_STARTUP_STORES_WAIT_SECS: /healthz stays 503 until the replay peers and standby
    // stores are connected (connected in the background), or the bound has passed.
    if let Some(c) = &cache_state {
        let bound = cache::startup_stores_wait_from_env()?;
        if !c.replay_stores_connected() {
            info!(network = %config.network, bound_secs = bound.as_secs(), "Waiting for the replay peers and standby stores before reporting ready");
        }
        cache::spawn_replay_stores_gate(c.clone(), bound);
    }

    // WRITE forwarding (write_forward.rs): a read origin sends its WRITEs to the gateway at the
    // hub store (REPLAY_WRITE_FORWARD_URL); that gateway accepts them on a listener of its own
    // (WRITE_FORWARD_BIND_ADDR). Never both on one gateway: a gateway forwarding to itself would
    // find every forwarded nonce already in its own store and refuse each WRITE as a replay.
    let write_forward_config = write_forward::ForwardConfig::from_env()?;
    let write_forward_receiver = write_forward::ReceiverConfig::from_env()?;
    if write_forward_config.is_some() && write_forward_receiver.is_some() {
        anyhow::bail!(
            "REPLAY_WRITE_FORWARD_URL and WRITE_FORWARD_BIND_ADDR are both set: a gateway either forwards its WRITEs or receives forwarded ones"
        );
    }
    if write_forward_config.is_some() && cache_state.is_none() {
        anyhow::bail!("REPLAY_WRITE_FORWARD_URL needs the replay check (REDIS_SECURITY_URL)");
    }
    // An origin with its own replica wait and no standby stores is a store other origins fall
    // back to (a standby):
    // the receiving gateway's check at that store would find the nonce this origin took first,
    // and refuse every forwarded WRITE as a replay.
    if write_forward_config.is_some()
        && cache_state
            .as_ref()
            .is_some_and(|c| c.write_wait().is_some() && c.standby_replicator().is_none())
    {
        anyhow::bail!(
            "REPLAY_WRITE_FORWARD_URL is for a read origin whose store no other origin falls back to: not with REPLAY_WRITE_WAIT_REPLICAS > 0 and no REPLAY_STANDBY_URLS"
        );
    }
    if let Some(c) = &write_forward_config {
        info!(
            network = %config.network,
            connect_timeout_ms = c.connect_timeout.as_millis() as u64,
            timeout_secs = c.timeout.as_secs(),
            backoff_ms = c.backoff.as_millis() as u64,
            tls = c.tls.is_some(),
            client_certificate = c.tls.as_ref().is_some_and(|t| t.cert_file.is_some()),
            "WRITE forwarding to the gateway at the hub store (REPLAY_WRITE_FORWARD_URL)"
        );
        // Any other mode writes the nonce to the peers' stores before the request is
        // classified (sync) or decides at the local store (failover): the receiving gateway
        // would find the nonce taken, or the hub check would be skipped.
        if origin.replay_peer_mode != origin::ReplayPeerMode::AsyncReads
            || origin.replay_peer_urls.is_empty()
        {
            anyhow::bail!(
                "REPLAY_WRITE_FORWARD_URL is for a read origin: REPLAY_PEER_MODE=async-reads with REPLAY_PEER_URLS"
            );
        }
    }
    // With TLS (forward_tls.rs) the certificate files are read here, once; the keys then live
    // in the TLS configurations only and are wiped from the settings in force.
    let write_forward = write_forward_config
        .map(|c| write_forward::Forwarder::new(c, config.network.clone()).map(Arc::new))
        .transpose()?;
    // REPLAY_WRITE_FORWARD_TX_HINTS (default on): the final transactions this gateway's
    // read-only permanent tier cannot take are named to the gateway at the hub on the same link,
    // over TLS only (final_tx_hints.rs).
    if let (Some(forwarder), Some(cache)) = (&write_forward, &cache_state) {
        if !settings::replay_write_forward_tx_hints()? {
            info!(network = %config.network, "Final transaction hints to the gateway at the hub off (REPLAY_WRITE_FORWARD_TX_HINTS=0)");
        } else if !forwarder.is_tls() {
            info!(network = %config.network, "Final transaction hints to the gateway at the hub off: the forwarding link is not TLS");
        } else {
            info!(network = %config.network, "Final transaction hints to the gateway at the hub on");
            cache.set_final_tx_hints(final_tx_hints::HintSender::spawn(
                forwarder.clone(),
                config.network.clone(),
                forwarder.config().backoff,
            ));
        }
    }
    let mut write_forward_receiver = write_forward_receiver;
    let write_forward_listener_tls = write_forward_receiver
        .as_mut()
        .and_then(|r| r.tls.as_mut())
        .map(|t| {
            let loaded = t.load(&config.network).map(Arc::new);
            t.key = None;
            loaded
        })
        .transpose()?;
    config_source::wipe_settings(
        &[
            write_forward::CLIENT_KEY_SETTING,
            write_forward::RECEIVER_KEY_SETTING,
        ],
        Some(&mut policy_source),
    );

    let app_state = Arc::new(AppState {
        write_forward,
        config: config.clone(),
        origin: origin.clone(),
        hpke: hpke_state,
        cache: cache_state,
        block_cache: block_cache_state,
        subtree_cache: subtree_cache_state,
        follower,
        mempool: mempool_fanout,
        flights,
        sources,
        signing: signing_state,
        signing_v2,
        global_semaphore: Arc::new(Semaphore::new(config.max_inflight_upstream)),
        per_backend_semaphores: Arc::new(RwLock::new(HashMap::new())),
        lwd_semaphore,
        cache_get_semaphore: Arc::new(Semaphore::new(config.max_cache_get_concurrency)),
        large_response_semaphore: Arc::new(Semaphore::new(config.max_large_response_concurrency)),
        third_party,
        request_semaphore: Arc::new(Semaphore::new(max_inflight_requests)),
    });

    // THIRD_PARTY_QUERY_VALUE_SOURCES: each list is fetched in the background (first after a
    // random 0..5 s);
    // until a fetch is accepted, `{from:name}` admits the source's fallback, or nothing.
    let value_sources = app_state.config.third_party_query_rules.sources().clone();
    if !value_sources.is_empty() {
        info!(
            sources = value_sources.len(),
            "Query value sources configured (THIRD_PARTY_QUERY_VALUE_SOURCES)"
        );
        value_sources.spawn_refresh_tasks(app_state.clone());
    }

    // Pinned tier backfill: PINNED_BACKFILL_WORKERS per process (0/unset = write-through only).
    let backfill_workers: usize = crate::config_source::var("PINNED_BACKFILL_WORKERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if let Some(c) = app_state.cache.clone() {
        if backfill_workers > 0 && c.pinned_range().is_some() {
            let st = app_state.clone();
            let authority = config.gateway_hosts.first().cloned().unwrap_or_default();
            cache::spawn_pinned_backfill(c, backfill_workers, move |height| {
                let st = st.clone();
                let req = ohttp::InnerRequest {
                    method: "POST".to_string(),
                    path: cache::tree_state_path().to_string(),
                    authority: authority.clone(),
                    headers: vec![
                        ("content-type".to_string(), "application/grpc".to_string()),
                        ("te".to_string(), "trailers".to_string()),
                    ],
                    body: cache::grpc_tree_state_request(height),
                };
                async move {
                    let resp = proxy::forward_to_backend(&st, &req).await?;
                    Ok(resp.encode())
                }
            });
        }
    }

    // Health and metrics handlers
    /// /health/live — process liveness (always returns 200 OK if the server is running)
    /// M4: Does NOT check LWD reachability; that's a gauge (ohttp_lwd_reachable).
    /// This endpoint checks process health only.
    async fn health_live_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let lwd_reachable = health::is_lwd_healthy(&state.config.network);
        let status = format!(
            "ok mode={} backend_reachable={}",
            state.config.mode, lwd_reachable
        );
        (StatusCode::OK, status)
    }

    /// /health/ready — dependency readiness check (M4: updated documentation)
    ///
    /// This endpoint checks process health and core dependency status:
    /// - Returns 503 if LWD has been unreachable for > 60s (core dependency for uncached requests)
    /// - Redis is not checked here (in OHTTP mode the replay check fails closed per request)
    ///
    /// Note: The LWD check uses the `ohttp_lwd_reachable` gauge (updated on each upstream attempt),
    /// not a live probe. This means:
    /// - Readiness reflects recent request history, not live backend status
    /// - First requests after startup may fail even if ready=200
    /// - Cached requests succeed regardless of LWD reachability
    ///
    /// Recorded upstream observations are on the `/metrics` endpoint (internal port 9090).
    async fn health_ready_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        // 503 only once lightwalletd has been unreachable for more than 60 s.
        let lwd_healthy = health::is_lwd_ready(&state.config.network);

        if lwd_healthy {
            let status = format!(
                "ready mode={} network={}",
                state.config.mode, state.config.network
            );
            (StatusCode::OK, status).into_response()
        } else {
            let status = format!(
                "not ready: LWD unreachable network={}",
                state.config.network
            );
            (StatusCode::SERVICE_UNAVAILABLE, status).into_response()
        }
    }

    /// GET /healthz — the public, unauthenticated probe for a load balancer in front of several
    /// origins (load balancer health monitor). 200 "ok" while this origin can answer OHTTP requests:
    /// replay protection works (the security Redis answered the last PING and its connection
    /// reaches a primary: its last ROLE said master and no reconnect after a failover signal has
    /// been pending for more than 2 s; or it did not and the peer stores decide in its place:
    /// `ohttp_replay_serving_via_fallback`), lightwalletd is
    /// reachable and recent lightwalletd calls did not fail too often (`health::LwdErrorPolicy`),
    /// and the startup wait for the replay peers and standby stores (and their WAIT channels) is
    /// over (`REPLAY_STARTUP_STORES_WAIT_SECS`);
    /// else 503 "unavailable". Reads gauges, no I/O, no mode/network/origin in the body.
    async fn healthz_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let ok = health::healthz_ok(
            health::is_security_redis_connected(&state.config.network),
            health::is_replay_serving_via_fallback(&state.config.network),
            health::is_lwd_healthy(&state.config.network),
            health::lwd_errors_ok(&state.config.network),
        ) && health::is_replay_stores_ready(&state.config.network);
        let status = if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (
            status,
            [
                ("Content-Type", "text/plain"),
                ("Cache-Control", "no-store"),
            ],
            if ok { "ok" } else { "unavailable" },
        )
            .into_response()
    }

    /// Process-level startup readiness (NO LWD dependency).
    /// Returns 200 once the gateway process is configured and listening and the startup gate
    /// of the replay stores is open (503 `starting` while it waits for the replay peers and
    /// standby stores and their WAIT channels, at most REPLAY_STARTUP_STORES_WAIT_SECS).
    /// This is for readiness probes: an LWD outage should NOT mark the process unready,
    /// since the gateway still serves mapped backend aliases and cached LWD requests.
    /// LWD reachability is tracked by the `ohttp_lwd_reachable` gauge.
    async fn health_startup_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        // Not ready while the startup gate waits for the replay stores
        // (REPLAY_STARTUP_STORES_WAIT_SECS, bounded).
        if !health::is_replay_stores_ready(&state.config.network) {
            return (StatusCode::SERVICE_UNAVAILABLE, "starting".to_string()).into_response();
        }
        let status = format!("ready mode={}", state.config.mode);
        (StatusCode::OK, status).into_response()
    }

    async fn metrics_handler_impl() -> impl IntoResponse {
        use prometheus::{Encoder, TextEncoder};
        let encoder = TextEncoder::new();
        let metric_families = health::REGISTRY.gather();
        let mut buffer = Vec::new();

        if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
            warn!("Failed to encode metrics: {:?}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to encode metrics",
            )
                .into_response();
        }

        let output = String::from_utf8(buffer).unwrap_or_else(|_| {
            "# Encoding error
"
            .to_string()
        });
        (StatusCode::OK, output).into_response()
    }

    // Split into two servers:
    // - Public server (PORT): /gateway, /ohttp-configs, /ohttp-configs/signed, /health/startup
    //   (process up and the replay-store startup gate open), /healthz (replay protection and
    //   lightwalletd; a security-store reconnect counts only after a 2 s grace)
    // - Internal server (9090): /metrics, /health/live, /health/ready (observability only)
    let public_app = Router::new()
        .route(
            "/health/startup",
            get(health_startup_handler).fallback(ohttp_required_handler),
        )
        .route(
            "/healthz",
            get(healthz_handler).fallback(ohttp_required_handler),
        )
        // Any other method on these paths is not an Encapsulated Request: 426 (ZIP rule 4).
        .route(
            "/ohttp-configs",
            get(ohttp_configs_handler).fallback(ohttp_required_handler),
        )
        .route(
            "/ohttp-configs/signed",
            get(ohttp_configs_signed_handler).fallback(ohttp_required_handler),
        )
        .route(
            signing_v2::ENVELOPE_V2_PATH,
            get(ohttp_configs_signed_v2_handler).fallback(ohttp_required_handler),
        )
        .route(
            "/gateway",
            post(gateway_handler).fallback(ohttp_required_handler),
        )
        .layer(DefaultBodyLimit::max(MAX_ENCAPSULATED_REQUEST_BYTES));
    // Plain gRPC passthrough is ONLY available in proxy mode. In ohttp mode every request must
    // arrive encapsulated via /gateway, so a client that bypasses OHTTP fails loudly instead of
    // silently degrading to IP-hiding-only.
    let public_app = if config.mode == "proxy" {
        public_app.fallback(proxy::proxy_handler)
    } else {
        public_app.fallback(ohttp_required_handler)
    };
    let forward_app_state = app_state.clone();
    let public_app = public_app.with_state(app_state.clone());

    // Internal observability server
    let internal_app = Router::new()
        .route("/health", get(health_live_handler)) // Backward compat alias
        .route("/health/live", get(health_live_handler))
        .route("/health/ready", get(health_ready_handler)) // LWD-gated, observability only
        .route("/metrics", get(metrics_handler_impl))
        .with_state(app_state);

    let public_addr = format!("0.0.0.0:{}", config.port);
    // INTERNAL_BIND_ADDR (default 0.0.0.0:9090): health + metrics, never the public port.
    let internal_addr = server::internal_bind_addr_from_env()?;
    info!("Public server listening on {}", public_addr);
    info!(
        "Internal observability server listening on {}",
        internal_addr
    );

    let public_listener = tokio::net::TcpListener::bind(&public_addr).await?;
    let internal_listener = tokio::net::TcpListener::bind(internal_addr).await?;
    // WRITE_FORWARD_BIND_ADDR: the forwarded WRITEs of read origins, on a listener of its own
    // (never the public port), one route.
    let forward_server = match write_forward_receiver {
        Some(receiver) => {
            info!(
                tls = receiver.tls.as_ref().map_or("off", |t| t.mode.label()),
                "Forwarded WRITE listener on {} ({} accepted forwarding secret(s))",
                receiver.bind,
                receiver.secrets.len()
            );
            if forward_app_state.cache.is_none() {
                anyhow::bail!(
                    "WRITE_FORWARD_BIND_ADDR needs the replay check (REDIS_SECURITY_URL)"
                );
            }
            if !receiver_checks_second_store(&forward_app_state)
                || forward_app_state
                    .cache
                    .as_ref()
                    .is_some_and(|c| c.write_wait().is_none())
            {
                warn!("WRITE_FORWARD_BIND_ADDR: this gateway has no check at a second replay store or no replica wait: forwarded WRITEs that require them are declined here and decided at their read origin");
            }
            let listener = tokio::net::TcpListener::bind(receiver.bind).await?;
            // WRITE_FORWARD_TX_HINTS (default on): the final transactions read origins name are
            // stored here (final_tx_hints.rs), with a permanent tier only.
            let final_tx_hints = match &forward_app_state.cache {
                Some(cache)
                    if settings::write_forward_tx_hints()?
                        && store::CacheStore::permanent_tier(cache).is_some() =>
                {
                    info!(network = %config.network, "Final transaction hints of read origins taken");
                    Some(final_tx_hints::HintReceiver::for_cache(
                        Arc::new(cache.clone()),
                        forward_app_state.flights.clone(),
                        config.network.clone(),
                    ))
                }
                _ => None,
            };
            let app = Router::new()
                .route(write_forward::FORWARD_PATH, post(write_forward_handler))
                .route(final_tx_hints::HINT_PATH, post(final_tx_hint_handler))
                .fallback(|| async { StatusCode::NOT_FOUND })
                .layer(DefaultBodyLimit::max(MAX_ENCAPSULATED_REQUEST_BYTES))
                .with_state(Arc::new(ForwardState {
                    app: forward_app_state.clone(),
                    secrets: receiver.secrets,
                    require_tls: receiver
                        .tls
                        .as_ref()
                        .is_some_and(|t| t.mode == forward_tls::ListenerMode::Required),
                    final_tx_hints,
                }));
            Some((listener, app))
        }
        None => None,
    };

    // Request header read timeout (HEADER_READ_TIMEOUT_SECS): hyper's `header_read_timeout`
    // with a timer, which `axum::serve` does not set. It also bounds the idle time of a
    // keep-alive connection, so it must stay above the proxies' idle timeouts (server.rs).
    let header_read_timeout = server::header_read_timeout_from_env()?;
    match header_read_timeout {
        Some(timeout) => info!(
            timeout_secs = timeout.as_secs(),
            "Request header read timeout (also the keep-alive idle bound)"
        ),
        None => warn!(
            "Request header read timeout disabled ({}=0)",
            server::HEADER_READ_TIMEOUT_ENV
        ),
    }

    // Run the servers concurrently
    let forward = async {
        match forward_server {
            Some((listener, app)) => {
                server::serve_http2(
                    listener,
                    app.into_make_service(),
                    write_forward_listener_tls,
                )
                .await
            }
            None => Ok(()),
        }
    };
    tokio::try_join!(
        server::serve(
            public_listener,
            public_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            header_read_timeout,
        ),
        server::serve(
            internal_listener,
            internal_app.into_make_service(),
            header_read_timeout,
        ),
        forward,
    )?;

    Ok(())
}

pub struct AppState {
    pub config: Config,
    /// Multi-origin settings; `origin.label()` is the `origin` log field.
    pub origin: origin::OriginSettings,
    pub hpke: Option<hpke::KeyState>,
    pub cache: Option<cache::ResponseCache>,
    /// Per-block cache for GetBlockRange (present whenever the response cache is).
    pub block_cache: Option<Arc<block_cache::BlockRangeCache>>,
    /// Per-entry cache for GetSubtreeRoots (present whenever the response cache is).
    pub subtree_cache: Option<Arc<subtree_cache::SubtreeRootsCache>>,
    /// Chain follower: the tip and the height -> hash index (present whenever the cache is).
    pub follower: Option<Arc<chain::ChainFollower>>,
    /// Mempool fan-out: one upstream GetMempoolStream per process.
    pub mempool: Arc<mempool::MempoolFanout>,
    /// Singleflight for every other lightwalletd RPC.
    pub flights: Arc<singleflight::RpcFlights>,
    /// Direct upstream (SendTransaction, which is never coalesced).
    pub sources: Arc<lwd::LwdSources>,
    pub signing: Option<signing::SigningState>,
    /// The version 2 envelope's signer (`/ohttp-configs/signed/v2`), when its key pair is
    /// configured.
    pub signing_v2: Option<Arc<signing_v2::EnvelopeV2Signer>>,
    /// Global upstream request limit
    pub global_semaphore: Arc<Semaphore>,
    /// Per-backend request limits
    pub per_backend_semaphores: Arc<RwLock<HashMap<String, Arc<Semaphore>>>>,
    /// LWD-specific concurrency limit to prevent resource exhaustion
    pub lwd_semaphore: Arc<Semaphore>,
    /// Cache GET concurrency limit to prevent excessive Redis load
    pub cache_get_semaphore: Arc<Semaphore>,
    /// Large response concurrency limit to bound memory usage
    pub large_response_semaphore: Arc<Semaphore>,
    /// Third-party answer cache and per-backend upstream cap (THIRD_PARTY_CACHE_ROUTES,
    /// THIRD_PARTY_RATE_LIMITS; both off when unset).
    pub third_party: third_party_cache::ThirdParty,
    /// MAX_INFLIGHT_REQUESTS: OHTTP requests in flight, a permit per request until its body ends.
    pub request_semaphore: Arc<Semaphore>,
    /// REPLAY_WRITE_FORWARD_URL: WRITEs go to the gateway at the hub store (write_forward.rs).
    pub write_forward: Option<Arc<write_forward::Forwarder>>,
}

/// Largest Encapsulated Request the gateway reads (ZIP: Gateways and Relays accept at least 10 MiB).
const MAX_ENCAPSULATED_REQUEST_BYTES: usize = ohttp_chunked::MAX_ENCAPSULATED_REQUEST_BYTES;

/// Builds the one kind of answer the gateway gives once a request has been opened: a chunked
/// OHTTP response (`message/ohttp-chunked-res`) sealed under the request's context, streamed
/// in fixed-size chunks by `chunked_stream::encode_response_stream`.
struct ChunkedResponder {
    ctx: hpke::ResponseContext,
    chunk_size: usize,
    flush: Duration,
    network: String,
    /// Whether the final chunk is padded (padding.rs); set again once the inner path is known.
    pad: bool,
    /// MAX_UPSTREAM_RESPONSE_BYTES: the encoder keeps room for what the upstream may still send
    /// when it decides a stall flush.
    content_limit: usize,
    /// The request's MAX_INFLIGHT_REQUESTS permit, released when the response body ends.
    permit: tokio::sync::OwnedSemaphorePermit,
}

/// The sealed answer of the gateway at the hub store to a forwarded WRITE, streamed back to the
/// relay as it is (it is sealed to the client already). The request's MAX_INFLIGHT_REQUESTS
/// permit is held until its body ends; a body that sends nothing for `idle`
/// (REPLAY_WRITE_FORWARD_TIMEOUT_SECS) is cut off, which releases it.
fn forwarded_answer(
    answer: hyper::Response<hyper::body::Incoming>,
    responder: ChunkedResponder,
    idle: Duration,
) -> axum::response::Response {
    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    type BoxError = Box<dyn std::error::Error + Send + Sync>;
    let permit = responder.permit;
    let mut data = answer.into_body().into_data_stream();
    let body = async_stream::stream! {
        let _permit = permit;
        loop {
            match tokio::time::timeout(idle, data.next()).await {
                Ok(Some(item)) => yield item.map_err(|e| Box::new(e) as BoxError),
                Ok(None) => break,
                Err(_) => {
                    yield Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the forwarded answer stalled",
                    )) as BoxError);
                    break;
                }
            }
        }
    };
    (
        StatusCode::OK,
        [
            ("Content-Type", ohttp_chunked::CONTENT_TYPE_CHUNKED_RES),
            ("Cache-Control", "no-store"),
        ],
        Body::from_stream(body),
    )
        .into_response()
}

impl ChunkedResponder {
    fn new(
        ctx: hpke::ResponseContext,
        config: &Config,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            ctx,
            chunk_size: config.chunk_size,
            flush: Duration::from_millis(config.chunk_flush_ms),
            network: config.network.clone(),
            pad: padding::mode().pads(None),
            content_limit: config.max_upstream_response_bytes,
            permit,
        }
    }

    /// The padding of the answer to a request for `path`, under `RESPONSE_PADDING`.
    fn for_path(mut self, path: &str) -> Self {
        self.pad = padding::mode().pads(Some(path));
        self
    }

    /// Stream `upstream` as the inner response body and trailers.
    fn stream<S>(
        self,
        status: u16,
        mut headers: Vec<(String, String)>,
        upstream: S,
    ) -> axum::response::Response
    where
        S: Stream<Item = anyhow::Result<chunked_stream::UpFrame>> + Send + 'static,
    {
        use futures_util::StreamExt;
        // The Gateway clock, sealed to the Client, on every inner response (freshness.rs). An
        // upstream (a third-party backend) must not be able to set it: drop any copy first.
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(freshness::SERVER_TIME_HEADER));
        headers.push((
            freshness::SERVER_TIME_HEADER.to_string(),
            freshness::now_unix().to_string(),
        ));
        let body = chunked_stream::encode_response_stream_padded(
            self.ctx,
            status,
            headers,
            upstream,
            self.chunk_size,
            self.flush,
            self.network,
            self.pad,
            self.content_limit,
        );
        let permit = self.permit;
        // The request's `kem` label goes with the body, which is polled after the handler.
        let body = health::carry_request_kem(body);
        let body = async_stream::stream! {
            let _permit = permit;
            let mut body = Box::pin(body);
            while let Some(item) = body.next().await {
                yield item;
            }
        };
        (
            StatusCode::OK,
            [
                ("Content-Type", ohttp_chunked::CONTENT_TYPE_CHUNKED_RES),
                ("Cache-Control", "no-store"),
            ],
            Body::from_stream(body),
        )
            .into_response()
    }

    /// A response collected in memory (a third-party backend, a cache hit, an error). Its
    /// `headers` already hold any gRPC trailers, as the collecting proxy writes them. With a
    /// body, the `grpc-*` fields go back into the trailer section: gRPC puts the status in the
    /// headers only for a Trailers-Only response, one without a body.
    fn collected(self, resp: ohttp::InnerResponse) -> axum::response::Response {
        let (headers, trailers) = if resp.body.is_empty() {
            (resp.headers, vec![])
        } else {
            chunked_stream::split_grpc_trailers(resp.headers)
        };
        self.stream(
            resp.status,
            headers,
            chunked_stream::collected_upstream(resp.body, trailers),
        )
    }

    fn text(self, status: u16, body: &str) -> axum::response::Response {
        self.collected(ohttp::InnerResponse {
            status,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            body: body.as_bytes().to_vec(),
        })
    }

    /// An inner 200 with a gRPC error status and no body.
    fn grpc_error(self, code: &str, message: &str) -> axum::response::Response {
        self.collected(ohttp::InnerResponse {
            status: 200,
            headers: vec![
                ("content-type".to_string(), "application/grpc".to_string()),
                ("grpc-status".to_string(), code.to_string()),
                ("grpc-message".to_string(), message.to_string()),
            ],
            body: vec![],
        })
    }
}

/// The per-request log lines of the lightwalletd routes. They bypass `proxy.rs`, whose
/// "Forwarding to backend" line used to be the one place a request showed up with its
/// `client_trace_id`; operators correlate a device trace with the gateway on exactly that.
/// One line when the answer is dispatched (route, gRPC status when already known), one when
/// a streamed body ends (bytes, duration, outcome). Each carries `kem`, the suite of the
/// request's key (`-` before decapsulation); the Encapsulated Request's header, which the relay
/// sees in the clear, carries its KEM identifier.
struct RequestLog {
    request_id: Uuid,
    client_trace_id: Option<String>,
    network: String,
    /// ORIGIN_ID, or "-".
    origin: String,
    method: String,
    path: String,
    start: Instant,
}

impl RequestLog {
    fn trace(&self) -> &str {
        self.client_trace_id.as_deref().unwrap_or("-")
    }

    /// A complete answer (a cache hit, a follower tip, an error) is being sent.
    fn served(&self, route: &str, grpc_status: &str, bytes_out: usize) {
        info!(
            request_id = %self.request_id,
            client_trace_id = self.trace(),
            method = %self.method,
            path = %self.path,
            route,
            grpc_status,
            bytes_out,
            duration_ms = self.start.elapsed().as_millis() as u64,
            network = %self.network,
            origin = %self.origin,
            kem = health::request_kem(),
            hop = "lwd",
            "Serving lightwalletd request"
        );
    }

    /// An answer of the gateway itself (the third-party host list) is being sent.
    fn served_gateway(&self, route: &str, status: u16, bytes_out: usize) {
        info!(
            request_id = %self.request_id,
            client_trace_id = self.trace(),
            method = %self.method,
            path = %self.path,
            route,
            status,
            bytes_out,
            duration_ms = self.start.elapsed().as_millis() as u64,
            network = %self.network,
            origin = %self.origin,
            kem = health::request_kem(),
            hop = "gateway",
            "Serving gateway request"
        );
    }

    /// A complete third-party answer (`third_party_cache`: a cache hit, the per-backend cap's
    /// 429, or one upstream call) is being sent.
    fn served_third_party(&self, status: u16, bytes_out: usize) {
        info!(
            request_id = %self.request_id,
            client_trace_id = self.trace(),
            method = %self.method,
            path = %self.path,
            route = "third_party",
            status,
            bytes_out,
            duration_ms = self.start.elapsed().as_millis() as u64,
            network = %self.network,
            origin = %self.origin,
            kem = health::request_kem(),
            hop = "upstream",
            "Serving third-party request"
        );
    }

    /// A streamed answer is being sent; the end of `upstream` is logged with its byte count.
    fn stream<S>(
        &self,
        route: &'static str,
        grpc_status: &str,
        upstream: S,
    ) -> impl Stream<Item = anyhow::Result<chunked_stream::UpFrame>> + Send + 'static
    where
        S: Stream<Item = anyhow::Result<chunked_stream::UpFrame>> + Send + 'static,
    {
        info!(
            request_id = %self.request_id,
            client_trace_id = self.trace(),
            method = %self.method,
            path = %self.path,
            route,
            grpc_status,
            network = %self.network,
            origin = %self.origin,
            kem = health::request_kem(),
            hop = "lwd",
            "Streaming lightwalletd request"
        );
        let request_id = self.request_id;
        let client_trace_id = self.client_trace_id.clone();
        let network = self.network.clone();
        let origin = self.origin.clone();
        let path = self.path.clone();
        let start = self.start;
        // Taken now: the end is logged while the body streams, after the handler.
        let kem = health::request_kem();
        chunked_stream::on_end(upstream, move |end| {
            info!(
                request_id = %request_id,
                client_trace_id = client_trace_id.as_deref().unwrap_or("-"),
                path = %path,
                route,
                outcome = %end.outcome,
                grpc_status = end.grpc_status.as_deref().unwrap_or("-"),
                bytes_out = end.bytes,
                duration_ms = start.elapsed().as_millis() as u64,
                network = %network,
                origin = %origin,
                kem,
                hop = "lwd",
                "Lightwalletd response ended"
            );
        })
    }
}

// Fallback in ohttp mode: refuse plain gRPC so nothing can bypass encapsulation.
async fn ohttp_required_handler(req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    warn!(
        "Rejected non-OHTTP request {} {} (ohttp mode)",
        req.method(),
        req.uri().path()
    );
    health::record_request("rejected_plain", "ohttp");
    (
        StatusCode::UPGRADE_REQUIRED,
        [("Content-Type", "text/plain")],
        "OHTTP required: POST an encapsulated request to /gateway via a relay (RFC 9458)",
    )
        .into_response()
}

/// With `RELAY_SECRET_ON_KEY_CONFIG=require`, the 401 for a key configuration GET whose
/// `X-Relay-Secret` is missing, duplicated or wrong; `None` when the request may be answered.
fn key_config_unauthorized(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Option<axum::response::Response> {
    if state.config.relay_secret_on_key_config == config::RelaySecretOnKeyConfig::Off
        || config::authenticated_relay(&state.config.relay_secrets, headers).is_some()
    {
        return None;
    }
    warn!(
        network = %state.config.network,
        "Unauthorized key configuration request (X-Relay-Secret missing, duplicated or invalid)"
    );
    Some((StatusCode::UNAUTHORIZED, "Unauthorized").into_response())
}

// GET /ohttp-configs — Returns the HPKE key configuration (application/ohttp-keys)
async fn ohttp_configs_handler(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Some(response) = key_config_unauthorized(&state, &headers) {
        return response;
    }
    match &state.hpke {
        Some(hpke_state) => (
            StatusCode::OK,
            [
                ("Content-Type", "application/ohttp-keys"),
                ("Cache-Control", "max-age=300"),
            ],
            hpke_state.public_config(),
        )
            .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [("Content-Type", "text/plain")],
            b"OHTTP mode disabled".to_vec(),
        )
            .into_response(),
    }
}

// GET /ohttp-configs/signed — Returns signed HPKE key configuration (application/json)
async fn ohttp_configs_signed_handler(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Some(response) = key_config_unauthorized(&state, &headers) {
        return response;
    }
    signed_config_response(&state, None)
}

/// The answer of `/ohttp-configs/signed` once the request is admitted: at `now` (Unix seconds)
/// for the tests, at the clock's time as before for `None`.
fn signed_config_response(state: &AppState, now: Option<u64>) -> axum::response::Response {
    match (&state.hpke, &state.signing) {
        (Some(hpke_state), Some(signing_state)) => {
            let configs_bytes = hpke_state.public_config();
            let signed_config = match now {
                Some(now) => signing_state.envelope_at(&configs_bytes, now),
                None => signing_state.envelope(&configs_bytes),
            };

            match serde_json::to_vec(&signed_config) {
                Ok(json_bytes) => (
                    StatusCode::OK,
                    [
                        ("Content-Type", "application/json"),
                        ("Cache-Control", "max-age=300"),
                    ],
                    json_bytes,
                )
                    .into_response(),
                Err(e) => {
                    warn!("Failed to serialize signed config: {}", e);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        [("Content-Type", "text/plain")],
                        b"Serialization error".to_vec(),
                    )
                        .into_response()
                }
            }
        }
        (None, _) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [("Content-Type", "text/plain")],
            b"OHTTP mode disabled".to_vec(),
        )
            .into_response(),
        (_, None) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [("Content-Type", "text/plain")],
            b"Signing not configured".to_vec(),
        )
            .into_response(),
    }
}

// GET /ohttp-configs/signed/v2 — the version 2 envelope (application/octet-stream), signed
// ahead of its slot; 404 when its key pair is not configured. The version 1 envelope above is
// not changed by it.
async fn ohttp_configs_signed_v2_handler(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Some(response) = key_config_unauthorized(&state, &headers) {
        return response;
    }
    match state.signing_v2.as_ref().map(|s| s.current()) {
        Some(Some(envelope)) => (
            StatusCode::OK,
            [
                ("Content-Type", signing_v2::ENVELOPE_V2_MEDIA_TYPE),
                ("Cache-Control", "max-age=300"),
            ],
            envelope,
        )
            .into_response(),
        Some(None) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [("Content-Type", "text/plain"), ("Retry-After", "5")],
            b"Envelope not issued yet".to_vec(),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            [("Content-Type", "text/plain")],
            b"Version 2 envelope not configured".to_vec(),
        )
            .into_response(),
    }
}

/// Decapsulate the Encapsulated Request `body` (`ohttp_chunked`): the plaintext, the context
/// its answer is sealed under and its replay identity, or the outer answer when it cannot be
/// opened (503 without HPKE keys or when it is not admitted, 400 otherwise; none can be
/// encrypted).
#[allow(
    clippy::result_large_err,
    reason = "the error is the response itself, built once per refused request"
)]
async fn open_request(
    state: &Arc<AppState>,
    body: &admission::ChargedBody,
    request_id: Uuid,
    network: &str,
    relay: &str,
) -> Result<ohttp_chunked::OpenedRequest, axum::response::Response> {
    open_request_with(
        state,
        body,
        request_id,
        network,
        relay,
        admission::SuiteSlots::global(),
    )
    .await
}

/// [`open_request`] under the decapsulation bound `slots`.
///
/// In this order: the cheap checks of `ohttp_chunked::precheck` (header, suite, key id, the
/// exact `Nenc` length, the shortest request), which refuse a request that names nothing the
/// gateway holds before it waits for anything; then a decapsulation slot (a bounded, timed
/// wait, else the outer 503); then the KEM work and the opening of every chunk on a blocking
/// thread, so the runtime's workers stay free however many hybrid requests arrive.
#[allow(
    clippy::result_large_err,
    reason = "the error is the response itself, built once per refused request"
)]
async fn open_request_with(
    state: &Arc<AppState>,
    body: &admission::ChargedBody,
    request_id: Uuid,
    network: &str,
    relay: &str,
    slots: &'static admission::SuiteSlots,
) -> Result<ohttp_chunked::OpenedRequest, axum::response::Response> {
    let Some(hpke_state) = &state.hpke else {
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            network = %network,
            "OHTTP mode not enabled"
        );
        health::record_request_detailed(
            "disabled", "ohttp", network, "ohttp", "-", 503, "-", "-", "other", relay,
        );
        return Err((StatusCode::SERVICE_UNAVAILABLE, "OHTTP mode disabled").into_response());
    };
    let refused = |e: anyhow::Error| {
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            network = %network,
            error = %e,
            "OHTTP decapsulation failed"
        );
        health::record_decrypt_error();
        health::record_request_detailed(
            "decrypt_error",
            "ohttp",
            network,
            "ohttp",
            "-",
            400,
            "-",
            "-",
            "other",
            relay,
        );
        health::record_upstream_error(network, "-", "decrypt");
        (
            StatusCode::BAD_REQUEST,
            [("Content-Type", "text/plain")],
            "Bad Request",
        )
            .into_response()
    };
    let suite = ohttp_chunked::precheck(body.bytes(), hpke_state).map_err(&refused)?;
    let permit = match slots.for_suite(suite).admit().await {
        Ok(permit) => permit,
        Err(why) => {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                network = %network,
                reason = why.label(),
                "Encapsulated request not admitted to decapsulation"
            );
            health::record_admission_rejected(network, why.label());
            health::record_request_detailed(
                "gateway_busy",
                "ohttp",
                network,
                "ohttp",
                "-",
                503,
                "-",
                "-",
                "other",
                relay,
            );
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                [("Content-Type", "text/plain"), ("Retry-After", "1")],
                "Gateway busy",
            )
                .into_response());
        }
    };
    let started = Instant::now();
    let (task_state, task_body) = (state.clone(), body.clone());
    let opened = tokio::task::spawn_blocking(move || {
        // The slot and the body's budget charge are held until the work is done, also when the
        // request goes away meanwhile.
        let _permit = permit;
        let keys = task_state.hpke.as_ref().expect("checked above");
        ohttp_chunked::open_chunked_request(task_body.bytes(), keys)
    })
    .await;
    let opened = match opened {
        Ok(opened) => opened,
        Err(join) => {
            // The decapsulation itself failed (a panic on this input, or the runtime shutting
            // down): the same outer 400 to the relay, but counted and logged as what it is, so a
            // crash on some input is not lost among bad requests.
            tracing::error!(
                request_id = %request_id,
                network = %network,
                kem = suite.label(),
                panic = join.is_panic(),
                "OHTTP decapsulation task failed"
            );
            health::observe_decapsulate(network, relay, suite.label(), false, started.elapsed());
            health::record_request_detailed(
                "decapsulate_task_failed",
                "ohttp",
                network,
                "ohttp",
                "-",
                400,
                "-",
                "-",
                "other",
                relay,
            );
            return Err((
                StatusCode::BAD_REQUEST,
                [("Content-Type", "text/plain")],
                "Bad Request",
            )
                .into_response());
        }
    };
    health::observe_decapsulate(
        network,
        relay,
        suite.label(),
        opened.is_ok(),
        started.elapsed(),
    );
    match opened {
        Ok(v) => {
            health::set_request_kem(v.response_ctx.suite().label());
            Ok(v)
        }
        Err(e) => Err(refused(e)),
    }
}

// POST /gateway — OHTTP request handler
async fn gateway_handler(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(_peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> axum::response::Response {
    handle_ohttp(state, headers, body, Entry::Relay).await
}

/// The state of the forwarded-WRITE listener (`WRITE_FORWARD_BIND_ADDR`).
struct ForwardState {
    app: Arc<AppState>,
    secrets: Vec<config::RelaySecret>,
    /// WRITE_FORWARD_TLS=required: only requests the listener marked as TLS with a verified
    /// client certificate are run.
    require_tls: bool,
    /// WRITE_FORWARD_TX_HINTS: where the final transactions read origins name are stored
    /// (final_tx_hints.rs); None when off or without a permanent tier.
    final_tx_hints: Option<Arc<final_tx_hints::HintReceiver>>,
}

/// POST `final_tx_hints::HINT_PATH` on the forwarded-WRITE listener: the txids of final
/// transactions a read origin's read-only permanent tier could not take (final_tx_hints.rs).
/// Taken only over TLS (never in clear), with the forwarding secret, and a verified client
/// certificate where the listener requires one: `202` once queued (each then filled from this
/// gateway's own stores or upstream, off this request), `400` for a body of another shape,
/// `403` without TLS or the secret, `503` when this gateway takes no hints or its queue was
/// full for some of them. Nothing about a transaction is logged.
async fn final_tx_hint_handler(
    State(forward): State<Arc<ForwardState>>,
    transport: Option<axum::Extension<forward_tls::ForwardTransport>>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> axum::response::Response {
    let network = &forward.app.config.network;
    let transport = transport.map(|t| t.0);
    let over_tls = matches!(transport, Some(forward_tls::ForwardTransport::Tls { .. }));
    if !over_tls
        || !forward_tls::ForwardTransport::admits(forward.require_tls, transport)
        || write_forward::authenticated(&forward.secrets, &headers).is_none()
    {
        final_tx_hints::HintReceiver::refused(network);
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let Some(receiver) = &forward.final_tx_hints else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Not taken").into_response();
    };
    let Ok(bytes) = axum::body::to_bytes(body, final_tx_hints::MAX_HINT_BODY).await else {
        return (StatusCode::BAD_REQUEST, "Bad hint").into_response();
    };
    match receiver.accept(&bytes) {
        final_tx_hints::Accepted::Queued => StatusCode::ACCEPTED.into_response(),
        final_tx_hints::Accepted::Overloaded => {
            (StatusCode::SERVICE_UNAVAILABLE, "Busy").into_response()
        }
        final_tx_hints::Accepted::Malformed => {
            (StatusCode::BAD_REQUEST, "Bad hint").into_response()
        }
    }
}

/// POST `write_forward::FORWARD_PATH` on the forwarded-WRITE listener: an Encapsulated Request a
/// read origin forwarded (write_forward.rs), handled like one from a relay once its forwarding
/// secret matched, as a WRITE. No nonce is taken and nothing is run on the request head alone:
/// the nonce comes from the whole body, read before any store is asked (a forward that gives up
/// before its body was sent relies on that). Every answer but a sealed one, a replay (409) or
/// an unclear answer of the replay store (`DECLINE_UNCLEAR`, failed closed at the read origin)
/// means this gateway did not run it, and the read origin then decides it itself.
async fn write_forward_handler(
    State(forward): State<Arc<ForwardState>>,
    transport: Option<axum::Extension<forward_tls::ForwardTransport>>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> axum::response::Response {
    let network = forward.app.config.network.clone();
    // A decline for a lasting reason (the secret, readiness, a requirement): the read origin
    // stops trying for its backoff.
    let lasting = |mut response: axum::response::Response| {
        response.headers_mut().insert(
            write_forward::DECLINE_HEADER,
            axum::http::HeaderValue::from_static(write_forward::DECLINE_LASTING),
        );
        response
    };
    // `relay`: the forwarding secret's name once it matched, `-` before. A decline carries the
    // traffic class the WRITE would have once handled: the read origin's mark
    // (`write_forward::TRAFFIC_HEADER`), or a valid client trace id, as in `handle_ohttp_request`.
    let synthetic = request_id::extract_client_trace_id(&headers).is_some()
        || write_forward::is_synthetic(&headers);
    let declined = |status: &str, http: u16, relay: &str| {
        health::with_request_traffic(synthetic, || {
            health::record_request_detailed(
                status,
                "forwarded",
                &network,
                "forward",
                "-",
                http,
                "-",
                "-",
                "other",
                relay,
            )
        });
    };
    let matched = write_forward::authenticated(&forward.secrets, &headers);
    // A listener that requires TLS (WRITE_FORWARD_TLS=required) runs only what it received over
    // TLS with a verified client certificate (marked by the listener; no mark is not TLS).
    // Anything else gets the same lasting decline whatever its forwarding secret (no answer
    // tells a right secret from a wrong one without a certificate); nothing runs here, and the
    // read origin decides the WRITE and pauses forwarding. The secret is still checked for
    // the log and the metrics.
    if !forward_tls::ForwardTransport::admits(forward.require_tls, transport.map(|t| t.0)) {
        let relay = matched.map_or("-", |i| forward.secrets[i].name.as_str());
        let transport = transport.map(|t| t.0);
        if transport == Some(forward_tls::ForwardTransport::Cleartext) {
            if matched.is_some() && health::warn_due(&network, "forward_cleartext_refused") {
                warn!(network = %network, relay = %relay, "Forwarded WRITE in cleartext to a listener that requires TLS: declined (its forwarding secret was sent in clear: rotate it once every read origin uses TLS)");
            } else if matched.is_none()
                && health::warn_due(&network, "forward_cleartext_unauthorized")
            {
                warn!(network = %network, "Request in cleartext without a valid forwarding secret to a listener that requires TLS: declined");
            }
        } else if health::warn_due(&network, "forward_tls_unverified") {
            warn!(network = %network, relay = %relay, secret_matched = matched.is_some(), transport = ?transport, "Forwarded WRITE without a verified client certificate to a listener that requires one: declined");
        }
        declined("tls_required", 403, relay);
        return lasting((StatusCode::FORBIDDEN, "TLS required").into_response());
    }
    let Some(i) = matched else {
        if health::warn_due(&network, "forward_unauthorized") {
            warn!(network = %network, "Unauthorized forwarded WRITE (forwarding secret missing, duplicated or invalid)");
        }
        declined("unauthorized", 401, "-");
        return lasting((StatusCode::UNAUTHORIZED, "Unauthorized").into_response());
    };
    // Declined while not every replay peer and standby store is connected (at startup, or a
    // peer lost): a WRITE that needs one would fail closed here, while the read origin, which
    // asks the same stores over its own links, may still decide it.
    if forward
        .app
        .cache
        .as_ref()
        .is_some_and(|c| !c.replay_stores_connected())
    {
        declined("not_ready", 503, &forward.secrets[i].name);
        return lasting((StatusCode::SERVICE_UNAVAILABLE, "Not ready").into_response());
    }
    // What the read origin's own decision requires: this gateway must meet each of it, or the
    // read origin decides the WRITE itself (`write_forward::REQUIRES_HEADER`).
    let requires = headers
        .get(write_forward::REQUIRES_HEADER)
        .map(|v| {
            v.to_str()
                .map_err(|_| "not visible ASCII".to_string())
                .and_then(write_forward::Requirement::parse_list)
        })
        .unwrap_or(Ok(Vec::new()));
    let unmet = match &requires {
        Err(unknown) => Some(format!("unknown requirement {unknown:?}")),
        Ok(list) => list
            .iter()
            .find(|r| !receiver_meets(&forward.app, **r))
            .map(|r| format!("requirement {} not met", r.render())),
    };
    if let Some(why) = unmet {
        if health::warn_due(&network, "forward_requirement") {
            warn!(network = %network, reason = %why, "Forwarded WRITE declined: this gateway cannot decide it as the read origin would; decided there");
        }
        declined("requirement_unmet", 503, &forward.secrets[i].name);
        return lasting((StatusCode::SERVICE_UNAVAILABLE, "Requirement not met").into_response());
    }
    health::as_forwarded(handle_ohttp(
        forward.app.clone(),
        headers,
        body,
        Entry::Forwarded {
            name: &forward.secrets[i].name,
        },
    ))
    .await
}

/// Whether this gateway checks every WRITE at a second replay store synchronously: its peers
/// in `sync` mode, or the check of every WRITE at a fallback store
/// (`ResponseCache::checks_writes_at_fallback_store`).
fn receiver_checks_second_store(state: &AppState) -> bool {
    state.cache.as_ref().is_some_and(|c| {
        c.checks_writes_at_fallback_store()
            || c.replay_peers()
                .is_some_and(|p| p.mode() == origin::ReplayPeerMode::Sync && !p.is_empty())
    })
}

/// Whether this gateway meets one requirement of a forwarded WRITE: `replica-ack=N` = its own
/// store's replica wait for at least N replicas (`REPLAY_WRITE_WAIT_REPLICAS`).
fn receiver_meets(state: &AppState, requirement: write_forward::Requirement) -> bool {
    match requirement {
        write_forward::Requirement::SecondStore => receiver_checks_second_store(state),
        write_forward::Requirement::ReplicaAck(n) => state
            .cache
            .as_ref()
            .and_then(|c| c.write_wait())
            .is_some_and(|w| w.replicas >= n),
    }
}

/// What a read origin's own decision of a WRITE requires of the stores, stated to the receiving
/// gateway (`write_forward::REQUIRES_HEADER`): `second-store` with confirming standby stores
/// (the check of every WRITE at a fallback store), `replica-ack=N` with the hub's replica wait.
fn forward_requirements(cache: &cache::ResponseCache) -> Vec<write_forward::Requirement> {
    let mut requires = Vec::new();
    if cache.checks_writes_at_fallback_store() {
        requires.push(write_forward::Requirement::SecondStore);
    }
    let replicas = [
        cache.replay_peers().and_then(|p| p.wait()),
        cache.write_wait(),
    ]
    .into_iter()
    .flatten()
    .map(|w| w.replicas)
    .max();
    if let Some(n) = replicas.filter(|n| *n > 0) {
        requires.push(write_forward::Requirement::ReplicaAck(n));
    }
    requires
}

/// Where an Encapsulated Request came from.
enum Entry<'a> {
    /// A relay (`POST /gateway`), authenticated by its `X-Relay-Secret`.
    Relay,
    /// A read origin's forwarded WRITE, authenticated by the forwarding secret `name`: always a
    /// WRITE here, opened before the replay check (a request this gateway cannot open costs no
    /// nonce), and never forwarded again.
    Forwarded { name: &'a str },
}

/// One Encapsulated Request, from a relay or forwarded. The whole body is read before anything
/// takes its nonce (the nonce is computed from those bytes): a request whose body never arrived
/// takes nothing and runs nothing, which the forwarding client's `unsent` relies on.
async fn handle_ohttp(
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: Body,
    entry: Entry<'_>,
) -> axum::response::Response {
    // Every request counter of this request carries the suite of its key once it is opened, and
    // its durations are also observed without the time its body took to arrive.
    health::with_request_kem(health::with_request_body_read(handle_ohttp_request(
        state, headers, body, entry,
    )))
    .await
}

async fn handle_ohttp_request(
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: Body,
    entry: Entry<'_>,
) -> axum::response::Response {
    let start = Instant::now();
    let network = state.config.network.clone();

    // Track in-flight requests
    health::record_in_flight_inc(&network);
    let _guard = scopeguard::guard((), |_| {
        health::record_in_flight_dec(&network);
    });

    // Correlation ids, one per checkpoint:
    // - `request_id`: ALWAYS minted here (UUIDv4). It is the only id forwarded upstream
    //   (X-Request-Id / grpc-request-id) and the key of the gateway's log lines.
    // - `relay_request_id`: whatever the relay sent (X-Request-Id, else a relay's trace header), kept as an
    //   opaque validated token and logged only as a per-process HMAC (below). Untrusted input:
    //   strict charset/length, never forwarded, never echoed, only a structured log field.
    let request_id = Uuid::new_v4();
    let (relay_request_id_raw, relay_request_id_source, relay_id_state) =
        request_id::extract_relay_request_id(&headers);
    health::record_relay_request_id(&network, relay_id_state.as_str());
    // Truncate relay_request_id with HMAC for privacy
    let relay_request_id = relay_request_id_raw
        .as_deref()
        .map(enforcement::truncate_relay_id)
        .unwrap_or_else(|| "-".to_string());

    // Extract optional client_trace_id for debugging.
    // Privacy note: This is OPT-IN. A client_trace_id links the relay's view (client IP) with
    // the gateway's view (request content) for debugging. Do not use in regular traffic.
    let client_trace_id = request_id::extract_client_trace_id(&headers);
    // A request with a valid client trace id is synthetic traffic (synthetic checks, test tools
    // and debug builds send one, release clients do not); a forwarded WRITE also when the read
    // origin marked it so. Its request metrics carry `traffic="synthetic"`, refusals included.
    let synthetic = client_trace_id.is_some()
        || (matches!(entry, Entry::Forwarded { .. }) && write_forward::is_synthetic(&headers));
    if synthetic {
        health::set_request_synthetic();
    }

    // Privacy evidence: the gateway only ever sees the relay. `_peer` is the relay's address and no
    // client-identifying forwarding header should be present.
    let _forwarded_for = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-");

    // Validate relay secret (required unless explicitly disabled); the name of the relay whose
    // secret matched goes to the metrics and logs. A forwarded WRITE was authenticated by its
    // forwarding secret (`write_forward_handler`).
    let mut relay_name = "-";
    if let Entry::Forwarded { name, .. } = &entry {
        relay_name = *name;
    } else if !state.config.relay_secrets.is_empty() {
        // Reject duplicate X-Relay-Secret headers
        let secret_headers: Vec<_> = headers.get_all("X-Relay-Secret").iter().collect();
        if secret_headers.len() > 1 {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                network = %network,
                count = secret_headers.len(),
                "Multiple X-Relay-Secret headers"
            );
            health::record_request_detailed(
                "unauthorized",
                "ohttp",
                &network,
                "ohttp",
                "-",
                401,
                "-",
                "-",
                "other",
                "-",
            );
            return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        }

        // A header that is present but not visible ASCII is an invalid secret, not a missing one
        // (`HeaderValue::to_str` fails on it); the two are told apart in the log only, both 401.
        match headers.get("X-Relay-Secret").map(|v| v.to_str().ok()) {
            Some(header_secret) => {
                let matched = header_secret.and_then(|secret| {
                    config::match_relay_secret(&state.config.relay_secrets, secret.as_bytes())
                });
                if let Some(i) = matched {
                    relay_name = &state.config.relay_secrets[i].name;
                }
                let authenticated = matched.is_some();
                if !authenticated {
                    warn!(
                        request_id = %request_id,
                        kem = health::request_kem(),
                        network = %network,
                        visible_ascii = header_secret.is_some(),
                        "Unauthorized gateway request (invalid X-Relay-Secret)"
                    );
                    health::record_request_detailed(
                        "unauthorized",
                        "ohttp",
                        &network,
                        "ohttp",
                        "-",
                        401,
                        "-",
                        "-",
                        "other",
                        "-",
                    );
                    return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
                }
            }
            None => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    "Missing X-Relay-Secret"
                );
                health::record_request_detailed(
                    "unauthorized",
                    "ohttp",
                    &network,
                    "ohttp",
                    "-",
                    401,
                    "-",
                    "-",
                    "other",
                    "-",
                );
                return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            }
        }
    } else if !state.config.allow_unauthenticated_relay {
        // This should not happen due to startup check, but defend in depth
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            network = %network,
            "Configuration error: no relay secrets configured"
        );
        health::record_request_detailed(
            "config_error",
            "ohttp",
            &network,
            "ohttp",
            "-",
            503,
            "-",
            "-",
            "other",
            "-",
        );
        return (StatusCode::SERVICE_UNAVAILABLE, "Service misconfigured").into_response();
    }

    health::record_relay_request(&network, relay_name, request_id::edge_location(&headers));

    // Validate Content-Type for chunked OHTTP
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // Not an Encapsulated Request: 426 like any other plaintext request (ZIP rule 4; 415 is not
    // an outer status of the ZIP's outer response contract).
    if content_type != ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ {
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            network = %network,
            content_type = content_type,
            "Invalid Content-Type for chunked OHTTP request"
        );
        health::record_request_detailed(
            "invalid_content_type",
            "ohttp",
            &network,
            "ohttp",
            "-",
            426,
            "-",
            "-",
            "other",
            relay_name,
        );
        return (
            StatusCode::UPGRADE_REQUIRED,
            [("Content-Type", "text/plain")],
            "Expected Content-Type: message/ohttp-chunked-req",
        )
            .into_response();
    }

    // Global in-flight limit: shed load before any work, reading the body included (up to
    // 10 MiB each), as an outer 503 (no inner answer exists yet). The permit is held until the
    // response body ends; the body read below has a deadline so that a sender which trickles
    // bytes cannot hold a permit indefinitely.
    let inflight_permit = match state.request_semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                network = %network,
                "Global in-flight request limit reached (MAX_INFLIGHT_REQUESTS)"
            );
            health::record_request_detailed(
                "gateway_busy",
                "ohttp",
                &network,
                "ohttp",
                "-",
                503,
                "-",
                "-",
                "other",
                relay_name,
            );
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [("Content-Type", "text/plain"), ("Retry-After", "1")],
                "Gateway busy",
            )
                .into_response();
        }
    };

    let too_large = |declared: Option<usize>| {
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            network = %network,
            declared = ?declared,
            limit = MAX_ENCAPSULATED_REQUEST_BYTES,
            "Encapsulated request too large"
        );
        health::record_request_detailed(
            "request_too_large",
            "ohttp",
            &network,
            "ohttp",
            "-",
            413,
            "-",
            "-",
            "other",
            relay_name,
        );
        (StatusCode::PAYLOAD_TOO_LARGE, "Request entity too large").into_response()
    };
    // A declared length over the cap is refused before anything is read. A declared length is
    // never reserved: the budget below is charged by what arrives.
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|len| len > MAX_ENCAPSULATED_REQUEST_BYTES as u64) {
        return too_large(declared.map(|len| usize::try_from(len).unwrap_or(usize::MAX)));
    }

    // The body is read only now, after relay authentication: 413 for more than 10 MiB (ZIP
    // "Outer response contract"), never to a sender that did not authenticate (unless
    // ALLOW_UNAUTHENTICATED_RELAY=1). The whole body must arrive within BODY_READ_DEADLINE
    // (30 s) with no gap of BODY_IDLE_TIMEOUT (10 s), else 400 like any other unreadable body:
    // the permit taken above is released with the early return. The request body bytes the
    // process holds at once are bounded (admission.rs): the body's buffer is charged as it
    // grows with the frames that arrive, and the outer 503 refuses the request when it does
    // not fit (small bodies draw on a reserved share first). `charged` holds the charge until
    // the handler returns; a copy moved into a decapsulation keeps it as long.
    let charged = match admission::read_body(
        body,
        MAX_ENCAPSULATED_REQUEST_BYTES,
        enforcement::BODY_READ_DEADLINE,
        admission::BodyBudget::global(),
    )
    .await
    {
        Ok(b) => b,
        Err(admission::BodyReadError::TooLarge { .. }) => return too_large(None),
        Err(admission::BodyReadError::OverBudget) => {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                network = %network,
                "Request body budget exhausted"
            );
            health::record_admission_rejected(&network, admission::Refusal::BodyBudget.label());
            health::record_request_detailed(
                "gateway_busy",
                "ohttp",
                &network,
                "ohttp",
                "-",
                503,
                "-",
                "-",
                "other",
                relay_name,
            );
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [("Content-Type", "text/plain"), ("Retry-After", "1")],
                "Gateway busy",
            )
                .into_response();
        }
        Err(e) => {
            // A body that could not be read (the sender went away, stalled, or did not finish
            // within the deadline) is not a size violation.
            warn!(request_id = %request_id, network = %network, error = %e, "Encapsulated request unreadable");
            health::record_request_detailed(
                "body_unreadable",
                "ohttp",
                &network,
                "ohttp",
                "-",
                400,
                "-",
                "-",
                "other",
                relay_name,
            );
            return (StatusCode::BAD_REQUEST, "Request body unreadable").into_response();
        }
    };
    let body = charged.bytes().clone();

    // How long the body took to arrive, from the start of the handling: a relay that streams the
    // request body as it arrives from the client puts the client's upload time here. Every
    // request duration observed from now on is also observed without it
    // (`ohttp_request_processing_duration_seconds`). The body read is observed when the handler
    // ends, under the request's suite once it is decapsulated (`-` if it never is).
    let body_read = start.elapsed();
    health::set_request_body_read(body_read);
    let _body_read_observed = scopeguard::guard((), |_| {
        health::observe_body_read(&network, relay_name, body_read);
    });

    // Privacy audit (LOG_OUTER_HEADER_NAMES=1): which outer headers does the relay let through?
    // Names only, sorted, lowercase; values are never logged.
    if state.config.log_outer_header_names {
        let mut names: Vec<&str> = headers.keys().map(|k| k.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        info!(
            request_id = %request_id,
            network = %network,
            outer_header_names = %names.join(","),
            "Outer request headers received from relay"
        );
    }

    if let Some(ref trace_id) = client_trace_id {
        info!(
            request_id = %request_id,
            relay_request_id = relay_request_id,
            relay_request_id_source = relay_request_id_source,
            relay = relay_name,
            client_trace_id = %trace_id,
            bytes_in = body.len(),
            body_read_ms = body_read.as_millis() as u64,
            network = %network,
            origin = state.origin.label(),
            kem = health::request_kem(),
            hop = "ohttp",
            "Gateway received OHTTP request"
        );
    } else {
        info!(
            request_id = %request_id,
            relay_request_id = relay_request_id,
            relay_request_id_source = relay_request_id_source,
            relay = relay_name,
            bytes_in = body.len(),
            body_read_ms = body_read.as_millis() as u64,
            network = %network,
            origin = state.origin.label(),
            kem = health::request_kem(),
            hop = "ohttp",
            "Gateway received OHTTP request"
        );
    }

    // Stage 1: Chunked OHTTP decapsulation (failures here cannot be encrypted). The request is
    // fully decapsulated, every chunk and the final one included, before the replay check: a
    // request that does not decapsulate is an outer 400 and creates no replay entry, whatever
    // the state of the security store (with the store down, a request that opens gets the
    // outer 503 below, or the peer stores decide it under the unavailable fallback). A
    // forwarded WRITE this gateway cannot open (keys that differ from the read origin's, e.g.
    // during a rotation) is answered before any replay entry exists, so the read origin can
    // still decide it itself.
    let opened = match open_request(&state, &charged, request_id, &network, relay_name).await {
        Ok(v) => v,
        Err(response) => return response,
    };

    // Replay protection: the replay identity of the opened request
    // (`ohttp_chunked::OpenedRequest::replay_id`) is checked against the security Redis.
    let replay_id = opened.replay_id;
    // The local store gave no verdict and the unavailable fallback decides at the peer stores
    // once the inner request is classified (GW-REPLAY-INNER below).
    let mut local_unavailable = false;
    // What the local check saw; every later admission step needs it (`cache::LocalCheck`).
    let mut local_check: Option<cache::LocalCheck> = None;
    // The local check's duration: a stage of a WRITE (`ohttp_write_stage_duration_seconds`),
    // recorded once the inner request is classified.
    let local_started = Instant::now();
    if let Some(ref cache) = state.cache {
        let checked = cache.check_replay_detailed(&replay_id).await;
        let verdict = checked
            .as_ref()
            .map(|c| c.verdict())
            .map_err(|e| e.to_string());
        if let Ok(c) = checked {
            local_check = Some(c);
        }
        match verdict {
            Ok(cache::LocalReplayCheck::Replay) => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    origin = state.origin.label(),
                    "Replay detected"
                );
                health::record_request_detailed(
                    "replay", "ohttp", &network, "ohttp", "-", 409, "-", "-", "other", relay_name,
                );
                health::record_replay_rejected(&network);
                return (
                    StatusCode::CONFLICT,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"{"error":"replay"}"#,
                )
                    .into_response();
            }
            Ok(cache::LocalReplayCheck::New | cache::LocalReplayCheck::NewPeersUnconfirmed) => {
                // Not a replay, continue
            }
            Ok(cache::LocalReplayCheck::Unavailable) => local_unavailable = true,
            Err(e) => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    error = %e,
                    "Replay protection unavailable (security Redis failure)"
                );
                health::record_request_detailed(
                    "replay_unavailable",
                    "ohttp",
                    &network,
                    "ohttp",
                    "-",
                    503,
                    "-",
                    "-",
                    "other",
                    relay_name,
                );
                let mut response = (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Replay protection unavailable",
                )
                    .into_response();
                // Its SET NX may have landed: the read origin must not decide it after this
                // answer (it would find this request's own nonce and call it a replay).
                if let Entry::Forwarded { .. } = &entry {
                    response.headers_mut().insert(
                        write_forward::DECLINE_HEADER,
                        axum::http::HeaderValue::from_static(write_forward::DECLINE_UNCLEAR),
                    );
                }
                return response;
            }
        }
    } else {
        // No Redis at all: replay protection cannot run, so fail closed.
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            network = %network,
            "Replay protection unavailable (no Redis configured)"
        );
        health::record_request_detailed(
            "replay_unavailable",
            "ohttp",
            &network,
            "ohttp",
            "-",
            503,
            "-",
            "-",
            "other",
            relay_name,
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Replay protection unavailable",
        )
            .into_response();
    }

    let local_elapsed = local_started.elapsed();

    let ohttp_chunked::OpenedRequest {
        plaintext,
        response_ctx,
        ..
    } = opened;

    // Every answer from here on is sealed under this request's context.
    let responder = ChunkedResponder::new(response_ctx, &state.config, inflight_permit);

    // Stage 2: BHTTP parse (failures here can be encrypted)
    let (inner_request, inner_synthetic) = match ohttp::parse_inner_request_marked(&plaintext) {
        Ok(v) => v,
        Err(e) => {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                network = %network,
                error = %e,
                "BHTTP parse failed"
            );
            health::record_request_detailed(
                "parse_error",
                "ohttp",
                &network,
                "ohttp",
                "-",
                400,
                "-",
                "-",
                "other",
                relay_name,
            );
            return responder.text(400, "Bad Request");
        }
    };
    // The synthetic marker inside the request (`ohttp::SYNTHETIC_HEADER`) was removed by the
    // parser, so nothing below (and no backend) sees it; with it the request is synthetic traffic
    // from here on, also when a hop in front dropped its client trace id.
    if inner_synthetic {
        health::set_request_synthetic();
    }
    let synthetic = synthetic || inner_synthetic;
    let responder = responder.for_path(&inner_request.path);

    // Freshness (freshness.rs): refuse a request whose timestamp is outside the window before
    // anything is executed or served. When on, with the replay nonce (kept twice the window) this makes
    // every encapsulated request single-use for good, not only for REPLAY_TTL_SECS.
    let fresh_settings = freshness::settings();
    if fresh_settings.mode != freshness::Mode::Off {
        let verdict = freshness::check(
            &inner_request.headers,
            freshness::now_unix(),
            fresh_settings.window_secs,
        );
        health::record_freshness(&network, verdict.label());
        if freshness::refuses(fresh_settings.mode, verdict) {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                network = %network,
                verdict = ?verdict,
                "Request outside the freshness window (refused)"
            );
            health::record_request_detailed(
                "freshness",
                "ohttp",
                &network,
                "ohttp",
                "-",
                400,
                "-",
                "-",
                "other",
                relay_name,
            );
            return responder.collected(ohttp::InnerResponse {
                status: 400,
                headers: vec![
                    ("content-type".to_string(), "text/plain".to_string()),
                    (
                        freshness::REQUEST_HEADER.to_string(),
                        freshness::REJECTED.to_string(),
                    ),
                ],
                body: b"Request timestamp outside the freshness window".to_vec(),
            });
        }
    }

    // The dynamic-host view of this request, read once: the replay class, policy, labels, logged
    // route and the forward all use it, whatever a refresh does to the served set meanwhile.
    // The THIRD_PARTY_QUERY_RULES verdict is taken here once too, for the precheck and both
    // forwards.
    let route = proxy::RouteContext::resolve(&state.config, &inner_request)
        .with_query_verdict(&state.config, &inner_request);

    // Third-party paths are logged as their policy pattern at every level, debug included.
    let log = RequestLog {
        request_id,
        client_trace_id: client_trace_id.clone(),
        network: network.clone(),
        origin: state.origin.label().to_string(),
        method: inner_request.method.clone(),
        path: proxy::loggable_route_in(&state.config, &inner_request, &route),
        start,
    };
    debug!(
        request_id = %request_id,
        method = %inner_request.method,
        path = %log.path,
        authority = %inner_request.authority,
        network = %network,
        hop = "ohttp",
        "Decapsulated inner request"
    );

    // Resolve the backend from the inner :authority BEFORE touching the cache. The cache key is
    // path + body only, so a cached lightwalletd answer must never be returned to a request whose
    // authority is unknown (must get 403) or maps to a third-party upstream.
    let cache_allowed = proxy::resolve_backend_in(&state.config, &inner_request, &route).is_lwd();

    // The gateway's own host list (THIRD_PARTY_HOSTS_PUBLISH): answered below, after the replay
    // stages every inner request passes. Not a lightwalletd route, so the gateway host's
    // BACKENDS_POLICY entry does not apply to it.
    let host_list_request = cache_allowed && host_list::is_request(&state.config, &inner_request);
    // The replay class, decided once for all replay stages. READ: the host list; for a dynamic
    // host, what its lists call a READ (REPLAY_READ_ROUTES is not consulted for it); for
    // anything else, a route on REPLAY_READ_ROUTES. Everything else is a WRITE.
    let route_class = if let Entry::Forwarded { .. } = &entry {
        // The read origin classified it as a WRITE: decided as one here too, whatever this
        // gateway's own read routes say (they may differ for a moment, e.g. during a rollout).
        origin::RouteClass::Write
    } else if host_list_request {
        origin::RouteClass::Read
    } else {
        route.replay_class(
            &state.origin.replay_read_routes,
            cache_allowed,
            &inner_request,
        )
    };

    if route_class == origin::RouteClass::Write && local_check.is_some() {
        health::observe_write_stage(
            &network,
            health::WriteStage::Local,
            if local_unavailable {
                "unavailable"
            } else {
                "new"
            },
            local_elapsed,
        );
    }

    // The light client server's own operation policy (BACKENDS_POLICY entry of a GATEWAY_HOSTS
    // authority): inner 403 before the cache and before anything is forwarded.
    if cache_allowed
        && !host_list_request
        && proxy::gateway_host_policy_denies(&state.config, &inner_request)
    {
        warn!(
            policy = "deny",
            request_id = %request_id,
            kem = health::request_kem(),
            authority = %inner_request.authority,
            method = %inner_request.method,
            path = %inner_request.path,
            network = %network,
            "Operation denied by policy"
        );
        health::record_policy_denied("lwd");
        health::record_request_detailed(
            "policy_denied",
            "ohttp",
            &network,
            "ohttp",
            "-",
            403,
            "-",
            "lwd",
            "other",
            relay_name,
        );
        return responder.collected(ohttp::InnerResponse {
            status: 403,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            body: b"policy denied".to_vec(),
        });
    }

    // REPLAY_WRITE_FORWARD_URL (write_forward.rs): a WRITE the local store took as new (or gave
    // no verdict on) goes, as the Encapsulated Request the relay sent, to the gateway at the hub
    // store, which decides it at its own stores, runs it and seals the answer to the client.
    // READs never do. Forwarded WRITEs themselves are never forwarded again.
    if let (Entry::Relay, Some(forwarder), true) = (
        &entry,
        state.write_forward.as_ref(),
        route_class == origin::RouteClass::Write && local_check.is_some(),
    ) {
        let backend = route.backend_label(&state.config, &inner_request.authority);
        let method_label = health::normalize_method(&inner_request.method);
        // The `rpc` label of the request, as in ohttp_request_duration_seconds: for a request
        // the light client server answers, its method name; else `proxy::rpc_label_in`: the first
        // configured rule for a dynamic host or an alias, a known method name or `other` for
        // anything else (bounded, never the request's own path).
        let rpc = if cache_allowed {
            health::normalize_rpc_name(&inner_request.path, &inner_request.method)
        } else {
            proxy::rpc_label_in(&state.config, &inner_request, &route)
        };
        let requires = state
            .cache
            .as_ref()
            .map(forward_requirements)
            .unwrap_or_default();
        let kind = write_forward::RequestKind {
            backend: &backend,
            rpc: &rpc,
        };
        match forwarder
            .forward(body.clone(), &requires, kind, synthetic)
            .await
        {
            write_forward::Forwarded::Answer(answer) => {
                // The duration the client sees, observed here (the receiving gateway does not).
                health::record_duration(
                    &network,
                    "ohttp",
                    &backend,
                    &rpc,
                    start.elapsed().as_secs_f64(),
                );
                health::record_request_detailed(
                    "forwarded",
                    "ohttp",
                    &network,
                    "forward",
                    method_label,
                    200,
                    "-",
                    &backend,
                    "other",
                    relay_name,
                );
                info!(
                    request_id = %request_id,
                    client_trace_id = log.trace(),
                    method = %log.method,
                    path = %log.path,
                    duration_ms = start.elapsed().as_millis() as u64,
                    network = %network,
                    origin = %log.origin,
                    hop = "forward",
                    "WRITE answered by the gateway at the hub store"
                );
                return forwarded_answer(answer, responder, forwarder.config().timeout);
            }
            write_forward::Forwarded::Replay => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    origin = state.origin.label(),
                    "Replay detected at a peer origin (forwarded WRITE)"
                );
                health::record_replay_rejected(&network);
                if inner_request.is_grpc() {
                    health::record_request_detailed(
                        "replay", "ohttp", &network, "ohttp", "-", 200, "10", "-", "other",
                        relay_name,
                    );
                    log.served("replay", "10", 0);
                    return responder
                        .grpc_error("10", "Request aborted: replay detected at peer origin");
                }
                health::record_request_detailed(
                    "replay", "ohttp", &network, "ohttp", "-", 409, "-", "-", "other", relay_name,
                );
                log.served("replay", "-", 0);
                return responder.collected(ohttp::InnerResponse {
                    status: 409,
                    headers: vec![("content-type".to_string(), "text/plain".to_string())],
                    body: b"Conflict: replay detected".to_vec(),
                });
            }
            // No replay store was asked there: decided here, as without forwarding.
            write_forward::Forwarded::Declined(why) => {
                if health::warn_due(&network, "write_forward_declined") {
                    warn!(network = %network, reason = why, "WRITE not run by the gateway at the hub store, deciding it here");
                }
            }
            write_forward::Forwarded::Failed(why) => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    reason = why,
                    "Forwarded WRITE without an answer (fail-closed)"
                );
                if inner_request.is_grpc() {
                    health::record_request_detailed(
                        "replay_unavailable",
                        "ohttp",
                        &network,
                        "forward",
                        "-",
                        200,
                        "14",
                        "-",
                        "other",
                        relay_name,
                    );
                    log.served("replay_unavailable", "14", 0);
                    return responder
                        .grpc_error("14", "Service unavailable: the WRITE could not be decided");
                }
                health::record_request_detailed(
                    "replay_unavailable",
                    "ohttp",
                    &network,
                    "forward",
                    "-",
                    503,
                    "-",
                    "-",
                    "other",
                    relay_name,
                );
                log.served("replay_unavailable", "-", 0);
                return responder.collected(ohttp::InnerResponse {
                    status: 503,
                    headers: vec![("content-type".to_string(), "text/plain".to_string())],
                    body: b"Service unavailable: the WRITE could not be decided".to_vec(),
                });
            }
        }
    }

    // GW-REPLAY-INNER: Cross-origin replay protection by request class (REPLAY_PEER_MODE=async-reads|failover;
    // a no-op in sync mode, where check_replay above already consulted the peers). Decided
    // before anything is executed or served from the cache. The nonce is already in the local
    // store; a WRITE (anything not on REPLAY_READ_ROUTES) is checked at the peers synchronously
    // and a nonce a peer holds is refused like a local replay.
    // Returns inner responses so the relay learns nothing about side effects.
    // With `local_unavailable` the peer stores decide alone (admit_without_local).
    // REPLAY_ONE_SIDED_WRITE_ROUTES: whether this WRITE may run on one store's verdict
    // (write_fallback.rs, "Partition tolerance"). Not on the list: both stores must take it.
    let write_policy = cache::WritePolicy::for_route(route.one_sided_write(
        &state.origin.replay_one_sided_write_routes,
        cache_allowed,
        &inner_request,
    ));
    // The peer stage runs for every request the local check admitted (without peers it decides
    // nothing): its result, bound to this request's nonce, is what the later steps require.
    let mut peer_check: Option<cache::PeerCheck> = None;
    if let (Some(cache), Some(local)) = (state.cache.as_ref(), local_check.as_ref()) {
        let class = route_class;
        if local_unavailable || cache.replay_peers().is_some() {
            health::record_replay_class(&network, class.as_str());
        }
        let verdict = if local_unavailable {
            cache.admit_without_local(local, class, write_policy).await
        } else {
            cache
                .replicate_nonce_checked(local, class, write_policy)
                .await
        };
        match verdict {
            Ok(check) if !check.replay() => peer_check = Some(check),
            Ok(_) => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    origin = state.origin.label(),
                    class = class.as_str(),
                    "Replay detected at a peer origin"
                );
                // A sealed answer: counted here, also for a forwarded WRITE (the read origin
                // only streams it back).
                health::record_replay_rejected_sealed(&network);
                // GW-REPLAY-INNER: gRPC requests get grpc-status, third-party HTTP gets HTTP 409
                if inner_request.is_grpc() {
                    health::record_request_detailed(
                        "replay", "ohttp", &network, "ohttp", "-", 200, "10", "-", "other",
                        relay_name,
                    );
                    log.served("replay", "10", 0);
                    return responder
                        .grpc_error("10", "Request aborted: replay detected at peer origin");
                } else {
                    health::record_request_detailed(
                        "replay", "ohttp", &network, "ohttp", "-", 409, "-", "-", "other",
                        relay_name,
                    );
                    log.served("replay", "-", 0);
                    return responder.collected(ohttp::InnerResponse {
                        status: 409,
                        headers: vec![("content-type".to_string(), "text/plain".to_string())],
                        body: b"Conflict: replay detected".to_vec(),
                    });
                }
            }
            Err(e) => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    error = %e,
                    class = class.as_str(),
                    "Replay protection unavailable (peer origin failure, fail-closed)"
                );
                // GW-REPLAY-INNER: gRPC requests get grpc-status, third-party HTTP gets HTTP 503
                if inner_request.is_grpc() {
                    health::record_request_detailed(
                        "replay_unavailable",
                        "ohttp",
                        &network,
                        "ohttp",
                        "-",
                        200,
                        "14",
                        "-",
                        "other",
                        relay_name,
                    );
                    log.served("replay_unavailable", "14", 0);
                    return responder.grpc_error(
                        "14",
                        "Service unavailable: replay protection unavailable (peer origin failure)",
                    );
                } else {
                    health::record_request_detailed(
                        "replay_unavailable",
                        "ohttp",
                        &network,
                        "ohttp",
                        "-",
                        503,
                        "-",
                        "-",
                        "other",
                        relay_name,
                    );
                    log.served("replay_unavailable", "-", 0);
                    return responder.collected(ohttp::InnerResponse {
                        status: 503,
                        headers: vec![("content-type".to_string(), "text/plain".to_string())],
                        body: b"Service unavailable: replay protection unavailable".to_vec(),
                    });
                }
            }
        }
    }

    // GW-REPLAY-INNER: Same-store failover window (REPLAY_WRITE_WAIT_REPLICAS): a WRITE runs only once its
    // replay nonce is on the security Redis replicas, so promoting a replica cannot forget it.
    // While the local replicas cannot acknowledge (a resync after a failover) the WRITE is
    // confirmed at the peer stores instead, when there are any (write_fallback.rs).
    // READs skip this: a replayed READ changes no state. Decided before
    // anything is executed or served from the cache; fail-closed like the replay check.
    // Returns inner responses so the relay learns nothing about side effects.
    if let (Some(cache), Some(local), Some(check)) = (
        state.cache.as_ref().filter(|c| c.write_wait().is_some()),
        local_check.as_ref(),
        peer_check.as_ref().filter(|c| !c.local_bypassed()),
    ) {
        let class = route_class;
        if class == origin::RouteClass::Write {
            let result = cache.confirm_write_nonce(local, check).await;
            if let Ok(cache::WriteAdmission::Replay) = result {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    origin = state.origin.label(),
                    "Replay detected at a peer origin (WRITE confirmed at the peer stores)"
                );
                // A sealed answer: counted here, also for a forwarded WRITE (the read origin
                // only streams it back).
                health::record_replay_rejected_sealed(&network);
                // GW-REPLAY-INNER: gRPC requests get grpc-status, third-party HTTP gets HTTP 409
                if inner_request.is_grpc() {
                    health::record_request_detailed(
                        "replay", "ohttp", &network, "ohttp", "-", 200, "10", "-", "other",
                        relay_name,
                    );
                    log.served("replay", "10", 0);
                    return responder
                        .grpc_error("10", "Request aborted: replay detected at peer origin");
                } else {
                    health::record_request_detailed(
                        "replay", "ohttp", &network, "ohttp", "-", 409, "-", "-", "other",
                        relay_name,
                    );
                    log.served("replay", "-", 0);
                    return responder.collected(ohttp::InnerResponse {
                        status: 409,
                        headers: vec![("content-type".to_string(), "text/plain".to_string())],
                        body: b"Conflict: replay detected".to_vec(),
                    });
                }
            }
            if let Err(e) = result {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    network = %network,
                    error = %e,
                    "Replay protection unavailable (WRITE nonce not acknowledged by replicas, fail-closed)"
                );
                // GW-REPLAY-INNER: gRPC requests get grpc-status, third-party HTTP gets HTTP 503
                if inner_request.is_grpc() {
                    health::record_request_detailed(
                        "replay_unavailable",
                        "ohttp",
                        &network,
                        "ohttp",
                        "-",
                        200,
                        "14",
                        "-",
                        "other",
                        relay_name,
                    );
                    log.served("replay_unavailable", "14", 0);
                    return responder.grpc_error(
                        "14",
                        "Service unavailable: WRITE nonce not acknowledged by replicas",
                    );
                } else {
                    health::record_request_detailed(
                        "replay_unavailable",
                        "ohttp",
                        &network,
                        "ohttp",
                        "-",
                        503,
                        "-",
                        "-",
                        "other",
                        relay_name,
                    );
                    log.served("replay_unavailable", "-", 0);
                    return responder.collected(ohttp::InnerResponse {
                        status: 503,
                        headers: vec![("content-type".to_string(), "text/plain".to_string())],
                        body: b"Service unavailable: WRITE nonce not acknowledged".to_vec(),
                    });
                }
            }
        }
    }

    // GW-REPLAY-STANDBY: The WRITE passed every replay check and is about to run: its nonce goes
    // to the standby origins' stores too (REPLAY_STANDBY_URLS), asynchronously. A standby that
    // later takes over the WRITEs (shared store unreachable) then refuses a replay of it.
    if let (Some(cache), Some(local), Some(check)) = (
        state
            .cache
            .as_ref()
            .filter(|c| c.standby_replicator().is_some()),
        local_check.as_ref(),
        peer_check.take(),
    ) {
        let class = route_class;
        // Already confirmed there synchronously (the hub fallback or window).
        if class == origin::RouteClass::Write {
            cache.replicate_write_to_standby(local, check);
        }
    }

    // The host list: built from the configuration and the current dynamic hosts, no upstream.
    if host_list_request {
        let resp = host_list::answer(&state.config, &inner_request);
        let status = resp.status;
        health::record_request_detailed(
            if status == 503 {
                "unavailable"
            } else {
                "success"
            },
            "ohttp",
            &network,
            "ohttp",
            "GET",
            status,
            "-",
            "gateway",
            "other",
            relay_name,
        );
        health::record_duration(
            &network,
            "ohttp",
            "gateway",
            "third_party_hosts",
            start.elapsed().as_secs_f64(),
        );
        log.served_gateway("host_list", status, resp.body.len());
        return responder.collected(resp);
    }

    // GW-GRPC-COMPRESSED: Reject compressed gRPC messages on all lightwalletd RPCs (ZIP L602-604).
    // This check runs before cache lookup and before the block range check.
    if cache_allowed {
        if let Err(e) = enforcement::check_grpc_compression(&inner_request.body) {
            let error_msg = e.to_string();
            let label = if error_msg.contains("Malformed") {
                "framing_error"
            } else {
                "compression_error"
            };
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                path = %inner_request.path,
                error = %error_msg,
                "gRPC message rejected"
            );
            health::record_request_detailed(
                label,
                "ohttp",
                &network,
                "ohttp",
                health::normalize_method(&inner_request.method),
                200,
                "3",
                "lwd",
                "other",
                relay_name,
            );
            log.served(label, "3", 0);
            return responder.grpc_error("3", &error_msg);
        }
    }

    // Block range enforcement BEFORE any cache lookup (applies to hits and misses).
    // GW-BLOCKRANGE-MSG: Error messages distinguish span violations from other rejections.
    if let Err(e) = enforcement::check_block_range(
        &inner_request.path,
        &inner_request.body,
        state.config.max_block_range,
    ) {
        use enforcement::BlockRangeError;
        let message = match &e {
            BlockRangeError::SpanExceeded { span, max } => {
                format!(
                    "Block range of {} blocks exceeds the maximum of {}",
                    span, max
                )
            }
            BlockRangeError::Compression => {
                "Compressed gRPC messages are not supported".to_string()
            }
            BlockRangeError::MultiFrame => "Multi-frame or truncated gRPC request".to_string(),
            BlockRangeError::HeightlessBlockId => {
                "BlockID with height=0 not allowed (hash-only requests not supported)".to_string()
            }
            BlockRangeError::Other(msg) => msg.clone(),
        };
        warn!(
            request_id = %request_id,
            kem = health::request_kem(),
            path = %inner_request.path,
            max_range = state.config.max_block_range,
            error = %e,
            "GetBlockRange validation failed"
        );
        health::record_request_detailed(
            "range_error",
            "ohttp",
            &network,
            "ohttp",
            health::normalize_method(&inner_request.method),
            200,
            "3",
            "lwd",
            "other",
            relay_name,
        );
        log.served("range_error", "3", 0);
        return responder.grpc_error("3", &message);
    }

    let method_label = health::normalize_method(&inner_request.method);
    let backend = route.backend_label(&state.config, &inner_request.authority);
    let rpc = health::normalize_rpc_name(&inner_request.path, &inner_request.method);
    // Third-party requests: the policy entry that admits them (proxy::rpc_label).
    let backend_rpc = proxy::rpc_label_in(&state.config, &inner_request, &route);

    // Third-party backends: an answer from THIRD_PARTY_CACHE_ROUTES, or the per-backend cap's
    // inner 429 (THIRD_PARTY_RATE_LIMITS), before the usual streamed forward. The gateway cannot
    // see clients, so a backend's quota is protected per backend. A request the backend's policy
    // refuses (BACKENDS_POLICY, or a THIRD_PARTY_QUERY_RULES query shape) skips both: it gets the
    // inner 403 below and uses up no quota.
    // A dynamic host has neither: THIRD_PARTY_CACHE_ROUTES and THIRD_PARTY_RATE_LIMITS belong to
    // BACKENDS aliases; its cap is its source's `rate_limit`, counted in the forwarder.
    let is_dynamic_host = route.dynamic().is_some();
    // A coinbase alias (configuration file only): answered by its provider, which validates,
    // builds, signs and scrubs; never the generic forward below. A WRITE like every route of it.
    if let (false, false, Some(provider)) = (
        cache_allowed,
        is_dynamic_host,
        state.config.coinbase.get(&inner_request.authority),
    ) {
        let started = Instant::now();
        let resp = coinbase::answer(&state, &inner_request, &provider).await;
        if route_class == origin::RouteClass::Write {
            health::observe_write_stage(
                &network,
                health::WriteStage::UpstreamThirdParty,
                if resp.status < 500 { "ok" } else { "error" },
                started.elapsed(),
            );
        }
        health::record_request_detailed(
            coinbase::outcome_label(resp.status),
            "ohttp",
            &network,
            "ohttp",
            method_label,
            resp.status,
            "-",
            &backend,
            "mapped",
            relay_name,
        );
        health::record_duration(
            &network,
            "ohttp",
            &backend,
            &backend_rpc,
            start.elapsed().as_secs_f64(),
        );
        log.served_third_party(resp.status, resp.body.len());
        return responder.collected(resp);
    }
    if !cache_allowed
        && !is_dynamic_host
        && !proxy::policy_denies_in(&state.config, &inner_request, &route)
    {
        // The upstream call itself, when the cache and the cap let one through: the WRITE stage.
        let fetch = || async {
            let started = Instant::now();
            let fetched = proxy::forward_to_backend_in(&state, &inner_request, &route).await;
            if route_class == origin::RouteClass::Write {
                health::observe_write_stage(
                    &network,
                    health::WriteStage::UpstreamThirdParty,
                    match &fetched {
                        Ok(resp) if resp.status < 500 => "ok",
                        _ => "error",
                    },
                    started.elapsed(),
                );
            }
            fetched
        };
        if let Some(resp) = state
            .third_party
            .answer(
                state.cache.as_ref(),
                &network,
                &inner_request.authority,
                &inner_request.method,
                &inner_request.path,
                fetch,
            )
            .await
        {
            let status = resp.status;
            health::record_request_detailed(
                if status == 429 {
                    "third_party_limited"
                } else {
                    "success"
                },
                "ohttp",
                &network,
                "ohttp",
                method_label,
                status,
                "-",
                &backend,
                "mapped",
                relay_name,
            );
            health::record_duration(
                &network,
                "ohttp",
                &backend,
                &backend_rpc,
                start.elapsed().as_secs_f64(),
            );
            log.served_third_party(status, resp.body.len());
            return responder.collected(resp);
        }
    }

    // Third-party backends, and authorities proxy.rs rejects (403/400): now streamed like lightwalletd.
    if !cache_allowed {
        let started = Instant::now();
        let forwarded = proxy::forward_to_backend_stream_in(
            &state,
            &inner_request,
            request_id,
            client_trace_id.clone(),
            &route,
        )
        .await;
        if route_class == origin::RouteClass::Write {
            health::observe_write_stage(
                &network,
                health::WriteStage::UpstreamThirdParty,
                match &forwarded {
                    Ok((status, _, _)) if *status < 500 => "ok",
                    _ => "error",
                },
                started.elapsed(),
            );
        }
        let (status, headers, stream) = match forwarded {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    request_id = %request_id,
                    kem = health::request_kem(),
                    path = %log.path,
                    error = %e,
                    network = %network,
                    "Backend error"
                );
                health::record_request_detailed(
                    "upstream_error",
                    "ohttp",
                    &network,
                    "upstream",
                    method_label,
                    502,
                    "-",
                    &backend,
                    "other",
                    relay_name,
                );
                health::record_upstream_error(&network, &backend, "request_failed");
                return responder.text(502, "Bad Gateway");
            }
        };
        health::record_request_detailed(
            "success",
            "ohttp",
            &network,
            "ohttp",
            method_label,
            status,
            "-",
            &backend,
            "mapped",
            relay_name,
        );
        health::record_duration(
            &network,
            "ohttp",
            &backend,
            &backend_rpc,
            start.elapsed().as_secs_f64(),
        );
        return responder.stream(status, headers, log.stream("backend_stream", "-", stream));
    }

    // The gateway's own lightwalletd: streamed. GetBlockRange is assembled from the per-block cache,
    // GetLatestBlock is answered from the chain follower, GetMempoolStream joins the fan-out,
    // and every other RPC goes through the chain-validated per-request cache (hit: stream the
    // stored response; miss: one shared upstream call, stored behind the client).
    let grpc_headers = vec![("content-type".to_string(), "application/grpc".to_string())];
    let served = |status: u16, grpc_status: &str, route: &str| {
        health::record_request_detailed(
            "success",
            "ohttp",
            &network,
            "ohttp",
            method_label,
            status,
            grpc_status,
            &backend,
            route,
            relay_name,
        );
        health::record_duration(
            &network,
            "ohttp",
            &backend,
            &rpc,
            start.elapsed().as_secs_f64(),
        );
    };

    if inner_request.path == block_cache::GET_BLOCK_RANGE_PATH {
        if let (Some(block_cache), Some(range)) = (
            state.block_cache.as_ref(),
            block_cache::BlockRangeRequest::parse(&inner_request.body),
        ) {
            debug!(
                request_id = %request_id,
                start_height = range.start,
                end_height = range.end,
                network = %network,
                hop = "ohttp",
                "GetBlockRange via per-block cache"
            );
            served(200, "-", "lwd");
            return responder.stream(
                200,
                grpc_headers,
                log.stream("block_cache", "-", block_cache.serve(range)),
            );
        }
    }

    if inner_request.path == subtree_cache::GET_SUBTREE_ROOTS_PATH {
        if let (Some(subtree_cache), Some(req)) = (
            state.subtree_cache.as_ref(),
            subtree_cache::SubtreeRootsRequest::parse(&inner_request.body),
        ) {
            debug!(
                request_id = %request_id,
                protocol = req.protocol,
                start_index = req.start_index,
                max_entries = req.max_entries,
                network = %network,
                hop = "ohttp",
                "GetSubtreeRoots via per-entry cache"
            );
            served(200, "-", "lwd");
            return responder.stream(
                200,
                grpc_headers,
                log.stream(
                    "subtree_cache",
                    "-",
                    subtree_cache.serve(req, Some(request_id)),
                ),
            );
        }
    }

    if rpc == "GetLatestBlock" {
        if let Some(tip) = state.follower.as_ref().and_then(|f| f.tip()) {
            debug!(
                request_id = %request_id,
                height = tip.height,
                network = %network,
                hop = "ohttp",
                "GetLatestBlock answered from the chain follower"
            );
            health::record_cache_request(&network, "GetLatestBlock", "follower_tip");
            served(200, "0", "lwd");
            let body = cache::grpc_block_id(tip.height, &tip.hash);
            log.served("follower_tip", "0", body.len());
            return responder.stream(
                200,
                grpc_headers,
                chunked_stream::collected_upstream(
                    body,
                    vec![("grpc-status".to_string(), "0".to_string())],
                ),
            );
        }
        // No tip yet (cold start, Redis down): upstream, below.
        health::record_cache_request(&network, "GetLatestBlock", "bypass");
    }

    if rpc == "GetMempoolStream" {
        debug!(
            request_id = %request_id,
            network = %network,
            hop = "ohttp",
            "GetMempoolStream joined the mempool fan-out"
        );
        served(200, "-", "lwd");
        return responder.stream(
            200,
            grpc_headers,
            log.stream("mempool", "-", state.mempool.subscribe()),
        );
    }

    let mut cache_miss = None;
    if let Some(cache) = state.cache.as_ref() {
        let content_type = inner_request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        match cache
            .lookup(
                &inner_request.method,
                content_type,
                &inner_request.path,
                &inner_request.headers,
                &inner_request.body,
                &state.cache_get_semaphore,
            )
            .await
        {
            cache::CacheLookup::Hit(bytes) => {
                match ohttp::InnerResponse::decode(&bytes) {
                    Ok(mut resp) => {
                        // An entry stored before the `upstream_meta` rules is returned under them.
                        resp.headers = upstream_meta::returned_fields(resp.headers);
                        let grpc_status = resp.header("grpc-status").unwrap_or("-");
                        debug!(
                            request_id = %request_id,
                            path = %inner_request.path,
                            bytes_out = resp.body.len(),
                            network = %network,
                            hop = "ohttp",
                            "OHTTP request served from cache"
                        );
                        served(resp.status, grpc_status, "lwd");
                        log.served("cache_hit", grpc_status, resp.body.len());
                        return responder.collected(resp);
                    }
                    Err(e) => {
                        // A corrupt entry: answer from lightwalletd instead.
                        warn!(
                            request_id = %request_id,
                            kem = health::request_kem(),
                            path = %inner_request.path,
                            error = %e,
                            network = %network,
                            "Cache deserialization error"
                        );
                        health::record_upstream_error(&network, "cache", "deserialization");
                    }
                }
            }
            cache::CacheLookup::Miss(ticket) => cache_miss = Some(ticket),
            cache::CacheLookup::Bypass => {}
        }
    }

    // The cache's write path, run by the shared upstream call when the response ends cleanly.
    let on_complete: Option<singleflight::OnComplete> = match (state.cache.clone(), cache_miss) {
        (Some(cache), Some(ticket)) => Some(rpc_cache::on_answer(
            ticket,
            move |ticket, resp: ohttp::InnerResponse| {
                tokio::spawn(async move {
                    cache.store(ticket, &resp.encode()).await;
                });
            },
        )),
        _ => None,
    };

    // SendTransaction is never coalesced; everything else shares identical calls in flight.
    let client_headers = lwd::client_grpc_headers(&inner_request.headers);
    let upstream = if rpc == "SendTransaction" {
        use singleflight::RpcSource;
        health::record_upstream_call(&network, &rpc);
        let started = Instant::now();
        let sent = state
            .sources
            .call_with_headers(
                inner_request.path.clone(),
                inner_request.body.clone(),
                Some(request_id),
                client_headers,
            )
            .await;
        if route_class == origin::RouteClass::Write {
            health::observe_write_stage(
                &network,
                health::WriteStage::UpstreamLwd,
                if sent.is_ok() { "ok" } else { "error" },
                started.elapsed(),
            );
        }
        sent
    } else {
        state
            .flights
            .call_with_headers(
                &rpc,
                &inner_request.path,
                inner_request.body.clone(),
                Some(request_id),
                client_headers,
                cache::MAX_CACHEABLE_SIZE,
                on_complete,
            )
            .await
    };
    let resp = match upstream {
        Ok(r) => r,
        Err(e) if e.to_string().contains(lwd::BUSY) => {
            warn!(request_id = %request_id, "lightwalletd concurrency limit reached");
            health::record_request_detailed(
                "lwd_busy",
                "ohttp",
                &network,
                "lwd",
                method_label,
                200,
                "14",
                "lwd",
                "lwd",
                relay_name,
            );
            log.served("lwd_busy", "14", 0);
            if rpc == "SendTransaction" {
                send_outcome::record_no_answer(&network, relay_name);
            }
            return responder.grpc_error("14", "Service unavailable: too many concurrent requests");
        }
        Err(e) => {
            warn!(
                request_id = %request_id,
                kem = health::request_kem(),
                path = %inner_request.path,
                error = %e,
                network = %network,
                "Lightwalletd error"
            );
            health::record_lwd_error();
            health::record_request_detailed(
                "lwd_error",
                "ohttp",
                &network,
                "lwd",
                method_label,
                200,
                "14",
                "lwd",
                "upstream",
                relay_name,
            );
            health::record_upstream_error(&network, "lwd", "request_failed");
            log.served("lwd_error", "14", 0);
            if rpc == "SendTransaction" {
                send_outcome::record_no_answer(&network, relay_name);
            }
            return responder.grpc_error("14", "Service unavailable: lightwalletd call failed");
        }
    };

    let grpc_status = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("-")
        .to_string();
    debug!(
        request_id = %request_id,
        method = %inner_request.method,
        path = %log.path,
        authority = %inner_request.authority,
        http_status = resp.status,
        grpc_status = %grpc_status,
        duration_ms = start.elapsed().as_millis() as u64,
        network = %network,
        backend = &backend,
        hop = "ohttp",
        "OHTTP request streaming from lightwalletd"
    );
    served(resp.status, &grpc_status, "lwd");
    let body = chunked_stream::ensure_grpc_status(grpc_status != "-", resp.body);
    // The SendResponse's verdict, as a bounded label (send_outcome.rs); the answer itself is
    // never kept or logged.
    let body = send_outcome::observe(
        rpc == "SendTransaction",
        &network,
        relay_name,
        (grpc_status != "-").then(|| grpc_status.clone()),
        body,
    );
    let body = log.stream("lwd_stream", &grpc_status, body);
    responder.stream(resp.status, resp.headers, body)
}

/// The replay admission of `gateway_handler` end to end: a sealed request in, the decrypted inner
/// response out, the upstream calls counted at mocks. In each mode one replay peer never answers,
/// so every WRITE could only run on one store's verdict: with `SendTransaction` on
/// `REPLAY_ONE_SIDED_WRITE_ROUTES`, a third-party WRITE is refused before anything goes upstream
/// and `SendTransaction` passes the replay checks to its upstream.
#[cfg(test)]
mod handler_tests {
    use super::*;
    use ::hpke::{
        aead::AesGcm128, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
        Serializable,
    };
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use sha2::Digest;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SEND_TX: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction";
    /// A port nothing listens on: the replay peer never connects.
    const NO_PEER: &str = "redis://127.0.0.1:1";

    /// Whether the store at `url` answers (a bounded first connection). A missing store fails
    /// the test, unless `OHTTP_TEST_ALLOW_NO_STORE=1` outside CI (`store_policy`); with the
    /// failover topology on (`OHTTP_FAILOVER_REDIS`) always.
    async fn store_up(url: &str, what: &str) -> bool {
        use crate::store::test_support::{store_missing, STORE_CONNECT_TIMEOUT};
        let connect = async {
            let client = crate::store_conn::client(url)?;
            crate::store_conn::manager(client).await
        };
        let error = match tokio::time::timeout(STORE_CONNECT_TIMEOUT, connect).await {
            Ok(Ok(_)) => return true,
            Ok(Err(e)) => e.to_string(),
            Err(_) => format!("no connection within {STORE_CONNECT_TIMEOUT:?}"),
        };
        if std::env::var("OHTTP_FAILOVER_REDIS").is_ok() {
            panic!("{what} ({url}) not reachable with OHTTP_FAILOVER_REDIS set: {error}");
        }
        store_missing(&format!("{what} ({url})"), &error);
        false
    }

    /// An upstream mock: the third-party one counts the requests it gets and answers `200 ok`,
    /// the lightwalletd one counts the connections and closes them.
    async fn upstream(answer: bool) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // BACKENDS takes a URL, LWD_ADDR a bare `host:port`.
        let addr = listener.local_addr().unwrap();
        let url = if answer {
            format!("http://{addr}")
        } else {
            addr.to_string()
        };
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                if !answer {
                    // lightwalletd: counted per connection, closed at once.
                    h.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                // The third-party backend (h2c or HTTP/1.1): counted per request, `200 ok`.
                let h = h.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        move |_req: hyper::Request<hyper::body::Incoming>| {
                            h.fetch_add(1, Ordering::SeqCst);
                            async move {
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                                ))
                            }
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(sock), service)
                    .await;
                });
            }
        });
        (url, hits)
    }

    fn config(network: &str, security: &str, lwd: &str, third_party: &str) -> Config {
        let mut backends = HashMap::new();
        backends.insert("api.example.com".to_string(), third_party.to_string());
        Config {
            port: 0,
            lwd_addr: lwd.to_string(),
            mode: "ohttp".to_string(),
            relay_secrets: vec![],
            hpke_private_key: None,
            hpke_key_id: 1,
            hpke_keys: vec![(1, format!("{:064x}", 0xa1u64))],
            lwd_timeout_secs: 2,
            long_poll_max_initial_silence_secs: 25,
            long_poll_idle_secs: 3,
            sse_keepalive_secs: 20,
            redis_url: "redis://127.0.0.1:6379/0".to_string(),
            redis_security_url: security.to_string(),
            backends,
            backend_headers: HashMap::new(),
            backends_policy: HashMap::new(),
            backends_policy_default_allow: true,
            backends_require_pq: Default::default(),
            max_upstream_response_bytes: 64 * 1024 * 1024,
            max_inflight_upstream: 256,
            max_inflight_per_backend: 64,
            max_inflight_lwd: 128,
            max_inflight_lwd_heavy: 32,
            lwd_heavy_block_range: 100,
            max_block_range: 1000,
            lwd_permit_wait_ms: 2000,
            lwd_permit_max_waiters: 0,
            redis_op_timeout_ms: 1000,
            max_cache_get_concurrency: 64,
            max_large_response_concurrency: 2,
            large_response_threshold: 8 * 1024 * 1024,
            allow_unauthenticated_relay: true,
            proxy_allow_suffixes: vec![],
            network: network.to_string(),
            log_outer_header_names: false,
            gateway_hosts: vec!["lwd.example.com".to_string()],
            configs_signing_seed: None,
            relay_weights_file: None,
            chunk_size: 16384,
            chunk_flush_ms: 50,
            flexa_publishable_key: None,
            flexa_alias: None,
            near_alias: None,
            coinbase: Default::default(),
            dynamic_hosts: Default::default(),
            host_list: Default::default(),
            third_party_query_rules: Default::default(),
            relay_secret_on_key_config: config::RelaySecretOnKeyConfig::Off,
        }
    }

    fn varint(n: usize, out: &mut Vec<u8>) {
        if n < 64 {
            out.push(n as u8);
        } else {
            out.extend_from_slice(&[0x40 | (n >> 8) as u8, n as u8]);
        }
    }

    fn read_varint(bytes: &[u8]) -> (u64, &[u8]) {
        let first = bytes[0];
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for b in &bytes[1..len] {
            value = (value << 8) | u64::from(*b);
        }
        (value, &bytes[len..])
    }

    /// A known-length Binary HTTP request (RFC 9292 §3.1).
    fn bhttp(method: &str, authority: &str, path: &str, ct: &str, body: &[u8]) -> Vec<u8> {
        bhttp_with(method, authority, path, &[("content-type", ct)], body)
    }

    /// [`bhttp`] with the header fields `fields`, in order.
    fn bhttp_with(
        method: &str,
        authority: &str,
        path: &str,
        fields: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut m = vec![0];
        for field in [method, "https", authority, path] {
            varint(field.len(), &mut m);
            m.extend_from_slice(field.as_bytes());
        }
        let mut header = Vec::new();
        for (name, value) in fields {
            varint(name.len(), &mut header);
            header.extend_from_slice(name.as_bytes());
            varint(value.len(), &mut header);
            header.extend_from_slice(value.as_bytes());
        }
        varint(header.len(), &mut m);
        m.extend_from_slice(&header);
        varint(body.len(), &mut m);
        m.extend_from_slice(body);
        m.push(0);
        m
    }

    /// The client half of a chunked OHTTP request (one chunk, then the final one), and what
    /// opening the response needs (`enc`, the exported secret).
    fn seal(key_config: &[u8], request: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; hpke::N_K]) {
        let key_id = key_config[2];
        let mut hdr = vec![key_id];
        hdr.extend_from_slice(&0x0020u16.to_be_bytes());
        hdr.extend_from_slice(&0x0001u16.to_be_bytes());
        hdr.extend_from_slice(&0x0001u16.to_be_bytes());
        let mut info = b"message/bhttp chunked request".to_vec();
        info.push(0);
        info.extend_from_slice(&hdr);
        let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&key_config[5..37]).unwrap();
        let (enc, mut ctx) = ::hpke::setup_sender::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pk,
            &info,
        )
        .unwrap();
        let sealed = ctx.seal(request, b"").unwrap();
        let fin = ctx.seal(&[], b"final").unwrap();
        let mut out = hdr;
        out.extend_from_slice(&enc.to_bytes());
        varint(sealed.len(), &mut out);
        out.extend_from_slice(&sealed);
        out.push(0);
        out.extend_from_slice(&fin);
        let mut secret = [0u8; hpke::N_K];
        ctx.export(b"message/bhttp chunked response", &mut secret)
            .unwrap();
        (out, enc.to_bytes().to_vec(), secret)
    }

    /// The inner response: (status, every header and trailer as `name: value`, body).
    fn open(enc: &[u8], secret: &[u8], wire: &[u8]) -> (u64, String, Vec<u8>) {
        open_suite(enc, secret, wire, false)
    }

    /// [`open`] under the classic or (`hybrid`) the hybrid suite: a 32-byte response nonce,
    /// HKDF-SHA384 and AES-256-GCM.
    fn open_suite(enc: &[u8], secret: &[u8], wire: &[u8], hybrid: bool) -> (u64, String, Vec<u8>) {
        let nonce_len = if hybrid { 32 } else { hpke::N_N.max(hpke::N_K) };
        let (response_nonce, mut rest) = wire.split_at(nonce_len);
        let mut salt = enc.to_vec();
        salt.extend_from_slice(response_nonce);
        let mut base_nonce = [0u8; hpke::N_N];
        type Open = Box<dyn Fn(&[u8], Payload) -> Result<Vec<u8>, aes_gcm::Error>>;
        let decrypt: Open = if hybrid {
            let hkdf = hkdf::Hkdf::<sha2::Sha384>::new(Some(&salt), secret);
            let mut key = [0u8; 32];
            hkdf.expand(b"key", &mut key).unwrap();
            hkdf.expand(b"nonce", &mut base_nonce).unwrap();
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
            Box::new(move |n, p| cipher.decrypt(&aes_gcm::Nonce::try_from(n).unwrap(), p))
        } else {
            let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), secret);
            let mut key = [0u8; hpke::N_K];
            hkdf.expand(b"key", &mut key).unwrap();
            hkdf.expand(b"nonce", &mut base_nonce).unwrap();
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(&key).unwrap();
            Box::new(move |n, p| cipher.decrypt(&aes_gcm::Nonce::try_from(n).unwrap(), p))
        };
        let mut plain = Vec::new();
        let mut counter = 0u64;
        loop {
            let (len, tail) = read_varint(rest);
            let (sealed, aad, tail) = if len == 0 {
                (tail, &b"final"[..], &[][..])
            } else {
                let (s, t) = tail.split_at(len as usize);
                (s, &b""[..], t)
            };
            let chunk = decrypt(
                &chunked_stream::chunk_nonce(&base_nonce, counter),
                Payload { msg: sealed, aad },
            )
            .expect("the response opens under the client's keys");
            counter += 1;
            plain.extend_from_slice(&chunk);
            rest = tail;
            if len == 0 {
                break;
            }
        }
        // Binary HTTP response, known-length (1) or indeterminate-length (3) framing.
        let (framing, rest) = read_varint(&plain);
        let (status, mut rest) = read_varint(rest);
        let mut fields = String::new();
        let mut body = Vec::new();
        fn field_section(rest: &mut &[u8], sized: bool, out: &mut String) {
            let all = *rest;
            let mut section: &[u8] = if sized {
                let (n, tail) = read_varint(all);
                let (sec, tail) = tail.split_at(n as usize);
                *rest = tail;
                sec
            } else {
                all
            };
            loop {
                if section.is_empty() {
                    break;
                }
                let (n, tail) = read_varint(section);
                if n == 0 {
                    section = tail;
                    break;
                }
                let (name, tail) = tail.split_at(n as usize);
                let (v, tail) = read_varint(tail);
                let (value, tail) = tail.split_at(v as usize);
                out.push_str(&format!(
                    "{}: {}\n",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(value)
                ));
                section = tail;
            }
            if !sized {
                *rest = section;
            }
        }
        if framing == 1 {
            field_section(&mut rest, true, &mut fields);
            let (n, tail) = read_varint(rest);
            body.extend_from_slice(&tail[..n as usize]);
            rest = &tail[n as usize..];
            if !rest.is_empty() {
                field_section(&mut rest, true, &mut fields);
            }
        } else {
            field_section(&mut rest, false, &mut fields);
            loop {
                let (n, tail) = read_varint(rest);
                rest = tail;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&rest[..n as usize]);
                rest = &rest[n as usize..];
            }
            field_section(&mut rest, false, &mut fields);
        }
        (status, fields, body)
    }

    fn counter(name: &str, labels: &[(&str, &str)]) -> f64 {
        health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == name)
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| {
                labels.iter().all(|(n, v)| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == *n && l.value() == *v)
                })
            })
            .map(|m| m.get_counter().get_value())
            .sum()
    }

    /// Send `inner` through `gateway_handler`; the decrypted inner response.
    async fn post(state: &Arc<AppState>, inner: Vec<u8>) -> (u64, String, Vec<u8>) {
        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) = seal(&key_config, &inner);
        let (status, wire) = post_sealed(state, sealed).await;
        assert_eq!(status, StatusCode::OK, "an encapsulated answer");
        open(&enc, &secret, &wire)
    }

    /// Send one encapsulated request as it is (the same bytes twice = a replay).
    async fn post_sealed(state: &Arc<AppState>, sealed: Vec<u8>) -> (StatusCode, Vec<u8>) {
        post_sealed_traced(state, sealed, None).await
    }

    /// [`post_sealed`] with an `X-Client-Trace-Id` when `trace` is set, as a synthetic check
    /// sends it.
    async fn post_sealed_traced(
        state: &Arc<AppState>,
        sealed: Vec<u8>,
        trace: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "content-type",
            ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
        );
        if let Some(trace) = trace {
            headers.insert("x-client-trace-id", trace.parse().unwrap());
        }
        let response = gateway_handler(
            State(state.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
            headers,
            Body::from(sealed),
        )
        .await
        .into_response();
        let status = response.status();
        let wire = axum::body::to_bytes(response.into_body(), 1 << 24)
            .await
            .unwrap();
        (status, wire.to_vec())
    }

    fn app_state(
        config: Config,
        origin: origin::OriginSettings,
        cache: cache::ResponseCache,
    ) -> Arc<AppState> {
        app_state_with(config, origin, Some(cache))
    }

    /// [`app_state`] with `cache` optional (`None`: no store, for checks before the replay one).
    fn app_state_with(
        config: Config,
        origin: origin::OriginSettings,
        cache: Option<cache::ResponseCache>,
    ) -> Arc<AppState> {
        let lwd_semaphore = Arc::new(Semaphore::new(config.max_inflight_lwd));
        let sources = Arc::new(lwd::LwdSources::new(config.clone(), lwd_semaphore.clone()));
        let network = config.network.clone();
        Arc::new(AppState {
            hpke: Some(hpke::KeyState::new(&config).unwrap()),
            origin,
            cache,
            block_cache: None,
            subtree_cache: None,
            follower: None,
            mempool: Arc::new(mempool::MempoolFanout::new(
                sources.clone(),
                network.clone(),
            )),
            flights: Arc::new(singleflight::RpcFlights::new(sources.clone(), network)),
            sources,
            signing: None,
            signing_v2: None,
            global_semaphore: Arc::new(Semaphore::new(config.max_inflight_upstream)),
            per_backend_semaphores: Arc::new(RwLock::new(HashMap::new())),
            lwd_semaphore,
            cache_get_semaphore: Arc::new(Semaphore::new(config.max_cache_get_concurrency)),
            large_response_semaphore: Arc::new(Semaphore::new(
                config.max_large_response_concurrency,
            )),
            third_party: third_party_cache::ThirdParty::from_env(None, None).unwrap(),
            request_semaphore: Arc::new(Semaphore::new(16)),
            write_forward: None,
            config,
        })
    }

    /// A hybrid request (`hdr || enc || chunk || final chunk`) sealed to the hybrid entry of
    /// `doc` (the document of every key, hybrid last), and its response secret.
    fn seal_hybrid(doc: &[u8], request: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use ::hpke::{aead::AesGcm256, kdf::HkdfSha384, kem::MlKem1024P384};
        let entry = &doc[doc.len() - 1676..];
        let pk = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&entry[5..5 + 1665]).unwrap();
        let hdr = [entry[2], 0x00, 0x51, 0x00, 0x02, 0x00, 0x02];
        let mut info = b"message/bhttp chunked request".to_vec();
        info.push(0);
        info.extend_from_slice(&hdr);
        let (enc, mut ctx) = ::hpke::setup_sender::<AesGcm256, HkdfSha384, MlKem1024P384>(
            &OpModeS::Base,
            &pk,
            &info,
        )
        .unwrap();
        let sealed = ctx.seal(request, b"").unwrap();
        let fin = ctx.seal(&[], b"final").unwrap();
        let mut out = hdr.to_vec();
        out.extend_from_slice(&enc.to_bytes());
        varint(sealed.len(), &mut out);
        out.extend_from_slice(&sealed);
        out.push(0);
        out.extend_from_slice(&fin);
        let mut secret = vec![0u8; 32];
        ctx.export(b"message/bhttp chunked response", &mut secret)
            .unwrap();
        (out, enc.to_bytes().to_vec(), secret)
    }

    /// The keys of the admission tests: classic key 1, hybrid key 9.
    fn hybrid_config(network: &str) -> Config {
        let mut config = config(network, NO_PEER, "127.0.0.1:1", "http://127.0.0.1:1");
        config.hpke_keys = vec![
            (1, format!("{:064x}", 0xa1u64)),
            (9, format!("{}:{}", hpke::HYBRID_KEY_TAG, "b2".repeat(32))),
        ];
        config
    }

    /// The body of a key-configuration GET of `path` through the router's handlers.
    async fn key_config_get(state: &Arc<AppState>, v2: bool) -> (StatusCode, Vec<u8>) {
        let headers = axum::http::HeaderMap::new();
        let response = if v2 {
            ohttp_configs_signed_v2_handler(State(state.clone()), headers).await
        } else {
            ohttp_configs_signed_handler(State(state.clone()), headers)
                .await
                .into_response()
        };
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    /// `state` with the version 1 signing seed and, with `v2`, the version 2 key pair.
    fn with_signing(state: Arc<AppState>, v2: bool) -> Arc<AppState> {
        let mut state = Arc::try_unwrap(state).ok().unwrap();
        state.signing = Some(
            signing::SigningState::new(&"22".repeat(32), state.config.network.clone()).unwrap(),
        );
        if v2 {
            let keys = state.hpke.as_ref().unwrap();
            let signer = signing_v2::tests::test_signer(keys.public_config_all());
            signer
                .issue_at(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                )
                .unwrap();
            state.signing_v2 = Some(Arc::new(signer));
        }
        Arc::new(state)
    }

    /// The version 1 answer at a fixed time, status, headers and body pinned: the bytes of the
    /// gateway before the version 2 envelope existed, with a hybrid key and the version 2
    /// envelope configured.
    #[tokio::test]
    async fn the_v1_answer_is_pinned_with_v2_configured() {
        let mut cfg = config("mainnet", NO_PEER, "127.0.0.1:1", "http://127.0.0.1:1");
        cfg.hpke_key_id = 1;
        cfg.hpke_keys = vec![
            (1, "5a".repeat(32)),
            (2, "6b".repeat(32)),
            (9, format!("{}:{}", hpke::HYBRID_KEY_TAG, "b2".repeat(32))),
        ];
        let state = with_signing(app_state_with(cfg, origin_env("sync", true), None), true);
        let response = signed_config_response(&state, Some(1_700_000_000));
        assert_eq!(response.status(), StatusCode::OK);
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        assert_eq!(
            headers,
            [
                ("content-type".to_string(), "application/json".to_string()),
                ("cache-control".to_string(), "max-age=300".to_string()),
            ]
        );
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"v":1,"network":"mainnet","configs":"ACkBACCw0I81tGgzgUia+zKCXlkVLUfRm8ngUNbVqVSYTJ0eLAAEAAEAAQApAgAghGL7PweY+f4sOfOCO7Qc0+/+cLtcgXNb5GoUMTXFhFQABAABAAE=","not_before":1699998900,"not_after":1700020500,"key_id":"1325b850","sig":"rYSTYhDrPI1As5F9wSk1hvo5b/YO17NjIJcGQ2aOVOTSGtGAv6BClKujNghgTsvNMGnXiIiZ+UVEyHIzI+P+Bw=="}"#
        );
    }

    /// The version 2 envelope is served on its own path only when its key pair is configured,
    /// lists every advertised key (the hybrid one included), and leaves the version 1 envelope
    /// byte for byte as it is without it: classic keys only.
    #[tokio::test]
    async fn the_v2_envelope_has_its_own_path_and_leaves_v1_unchanged() {
        let net = "testnet";
        let plain = with_signing(
            app_state_with(hybrid_config(net), origin_env("sync", true), None),
            false,
        );
        let both = with_signing(
            app_state_with(hybrid_config(net), origin_env("sync", true), None),
            true,
        );
        let (status, v1_plain) = key_config_get(&plain, false).await;
        assert_eq!(status, StatusCode::OK);
        let (status, v1_both) = key_config_get(&both, false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            v1_plain, v1_both,
            "the v1 envelope does not change with v2 configured"
        );
        let v1: serde_json::Value = serde_json::from_slice(&v1_both).unwrap();
        use base64::Engine as _;
        let v1_configs = base64::engine::general_purpose::STANDARD
            .decode(v1["configs"].as_str().unwrap())
            .unwrap();
        let keys = both.hpke.as_ref().unwrap();
        assert_eq!(v1_configs, keys.public_config(), "classic keys only in v1");
        assert!(v1.get("e2").is_none() && v1.as_object().unwrap().len() == 7);
        // Not configured: 404. Configured: the envelope with every advertised key.
        let (status, _) = key_config_get(&plain, true).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, v2) = key_config_get(&both, true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&v2[..8], b"ZOHTTPE2");
        let all = keys.public_config_all();
        assert!(all.len() > keys.public_config().len());
        assert!(v2.windows(all.len()).any(|w| w == all.as_slice()));
        assert_eq!(v2.len(), 60 + 4 + all.len() + 4 + 97 + 29_825);
    }

    /// A flood of invalid requests is refused by the cheap checks before it waits for a
    /// decapsulation slot (with every slot taken, each still gets its 400 at once), a valid
    /// request beyond the bounded queue gets the outer 503, and a 7-byte body naming another
    /// suite gets the suite error, not a length error.
    #[tokio::test]
    async fn invalid_requests_never_wait_for_a_decapsulation_slot() {
        health::init_metrics();
        let net = "testnet-admission";
        let state = app_state_with(hybrid_config(net), origin_env("sync", true), None);
        let keys = state.hpke.as_ref().unwrap();
        let doc = keys.public_config_all();
        let slots: &'static admission::SuiteSlots =
            Box::leak(Box::new(admission::SuiteSlots::new(
                admission::Decapsulations::new(1, 0, Duration::from_millis(50), "x25519-test"),
                admission::Decapsulations::new(1, 0, Duration::from_millis(50), "hybrid-test"),
            )));
        let hybrid_slots = slots.for_suite(hpke::Suite::MlKem1024P384);
        let (valid, _, _) = seal_hybrid(&doc, b"a valid hybrid request");
        let (classic, _, _) = seal(&keys.public_config(), b"a valid classic request");

        // The 7-byte body: the suite is checked before the length.
        let e = ohttp_chunked::precheck(&[9, 0x00, 0x52, 0, 2, 0, 2], keys).unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "Unsupported HPKE suite kem=0x0052 kdf=0x0002 aead=0x0002"
        );
        assert!(ohttp_chunked::precheck(&valid[..7], keys).is_err());

        let held = hybrid_slots.admit().await.unwrap();
        let mut invalid: Vec<Vec<u8>> = Vec::new();
        for i in 0..300u32 {
            let mut body = valid.clone();
            match i % 5 {
                0 => body[2] = 0x52,               // another KEM
                1 => body[0] = 3,                  // an unknown key id
                2 => body[0] = 1,                  // the hybrid suite to the classic key
                3 => body.truncate(7 + 1665 - 1),  // `enc` cut short
                _ => body.truncate(7 + 1665 + 16), // shorter than an empty request
            }
            invalid.push(body);
        }
        let opened = futures_util::future::join_all(invalid.into_iter().map(|body| {
            let state = state.clone();
            async move {
                open_request_with(
                    &state,
                    &admission::ChargedBody::uncharged(bytes::Bytes::from(body)),
                    Uuid::new_v4(),
                    net,
                    "-",
                    slots,
                )
                .await
                .map(|_| ())
                .unwrap_err()
                .status()
            }
        }))
        .await;
        assert!(
            opened.iter().all(|s| *s == StatusCode::BAD_REQUEST),
            "{opened:?}"
        );
        assert_eq!(hybrid_slots.waiting(), 0, "no invalid request waited");
        // A valid request with every slot taken and no room to wait: the outer 503, counted.
        let before = counter(
            "ohttp_admission_rejected_total",
            &[("network", net), ("reason", "decapsulate_queue_full")],
        );
        let busy = open_request_with(
            &state,
            &admission::ChargedBody::uncharged(bytes::Bytes::from(valid.clone())),
            Uuid::new_v4(),
            net,
            "-",
            slots,
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            counter(
                "ohttp_admission_rejected_total",
                &[("network", net), ("reason", "decapsulate_queue_full")],
            ),
            before + 1.0
        );
        // The classic suite has slots of its own: with every hybrid slot taken and the hybrid
        // queue full, a classic request still opens at once.
        let plaintext = open_request_with(
            &state,
            &admission::ChargedBody::uncharged(bytes::Bytes::from(classic.clone())),
            Uuid::new_v4(),
            net,
            "-",
            slots,
        )
        .await
        .unwrap()
        .plaintext;
        assert!(plaintext.starts_with(b"a valid classic"));
        // The slot free again: both suites open, on blocking threads.
        drop(held);
        for body in [valid, classic] {
            let plaintext = open_request_with(
                &state,
                &admission::ChargedBody::uncharged(bytes::Bytes::from(body)),
                Uuid::new_v4(),
                net,
                "-",
                slots,
            )
            .await
            .unwrap()
            .plaintext;
            assert!(plaintext.starts_with(b"a valid"));
        }
        assert_eq!(hybrid_slots.available(), 1);
    }

    /// The samples of `ohttp_decapsulate_duration_seconds` whose labels include `labels`.
    fn decapsulations(labels: &[(&str, &str)]) -> u64 {
        health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == "ohttp_decapsulate_duration_seconds")
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| {
                labels.iter().all(|(n, v)| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == *n && l.value() == *v)
                })
            })
            .map(|m| m.get_histogram().get_sample_count())
            .sum()
    }

    /// Every decapsulation is observed under the relay that sent the request (the same value as
    /// the `relay` label of `ohttp_requests_total`), its suite and its result, so the suites can
    /// be read per relay: one series per relay, suite and result, and nothing else.
    #[tokio::test]
    async fn decapsulations_are_observed_per_relay_and_suite() {
        health::init_metrics();
        let net = "testnet-decap-relay";
        let state = app_state_with(hybrid_config(net), origin_env("sync", true), None);
        let keys = state.hpke.as_ref().unwrap();
        // A fresh encapsulation for every request.
        let hybrid = || seal_hybrid(&keys.public_config_all(), b"a hybrid request").0;
        let classic = || seal(&keys.public_config(), b"a classic request").0;
        // The hybrid suite's header and key, but a request that does not open.
        let mut broken = hybrid();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        let open = |body: Vec<u8>, relay: &'static str| {
            let state = state.clone();
            async move {
                open_request(
                    &state,
                    &admission::ChargedBody::uncharged(bytes::Bytes::from(body)),
                    Uuid::new_v4(),
                    net,
                    relay,
                )
                .await
                .is_ok()
            }
        };
        assert!(open(hybrid(), "edge-a").await);
        assert!(open(hybrid(), "edge-b").await);
        assert!(open(classic(), "edge-a").await);
        assert!(open(classic(), "-").await);
        assert!(!open(broken, "edge-b").await);

        let n = |relay: &str, kem: &str, result: &str| {
            decapsulations(&[
                ("network", net),
                ("relay", relay),
                ("kem", kem),
                ("result", result),
            ])
        };
        assert_eq!(n("edge-a", "mlkem1024p384", "ok"), 1);
        assert_eq!(n("edge-b", "mlkem1024p384", "ok"), 1);
        assert_eq!(n("edge-b", "mlkem1024p384", "error"), 1);
        assert_eq!(n("edge-a", "x25519", "ok"), 1);
        assert_eq!(n("-", "x25519", "ok"), 1);
        assert_eq!(decapsulations(&[("network", net)]), 5);
        // One series per relay, suite and result that was seen, each with exactly these labels.
        let series: Vec<Vec<String>> = health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == "ohttp_decapsulate_duration_seconds")
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| m.get_label().iter().any(|l| l.value() == net))
            .map(|m| m.get_label().iter().map(|l| l.name().to_string()).collect())
            .collect();
        assert_eq!(series.len(), 5, "{series:?}");
        for names in series {
            assert_eq!(names, ["kem", "network", "relay", "result"]);
        }
    }

    /// 26 senders that declare a 10 MiB body each (more than the 256 MiB body budget in all)
    /// and then stall do not make the gateway refuse a 4 KiB request with the outer 503: a
    /// declared length reserves nothing, so the request is read and goes on to the next step.
    #[tokio::test]
    async fn stalled_declared_uploads_do_not_refuse_a_small_request() {
        use futures_util::StreamExt;
        health::init_metrics();
        let net = "testnet-body-budget";
        let state = app_state_with(hybrid_config(net), origin_env("sync", true), None);
        // Room for the stalled senders and the request in the in-flight bound.
        state.request_semaphore.add_permits(64);
        let stalled: Vec<_> = (0..26)
            .map(|_| {
                let state = state.clone();
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(
                    "content-type",
                    ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
                );
                headers.insert("content-length", (10usize << 20).into());
                let body = Body::from_stream(
                    futures_util::stream::once(async {
                        Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"\x01\x00\x20"))
                    })
                    .chain(futures_util::stream::pending()),
                );
                tokio::spawn(async move {
                    gateway_handler(
                        State(state),
                        axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
                        headers,
                        body,
                    )
                    .await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let before = counter(
            "ohttp_admission_rejected_total",
            &[("network", net), ("reason", "body_budget")],
        );
        // Read past the body budget and decided by the step after it: here the cheap checks
        // before decapsulation (`precheck`: the bytes name no suite the gateway holds: the outer
        // 400), not the outer 503 "Gateway busy" of a budget.
        let (status, answer) = post_sealed(&state, vec![0x5a; 4096]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(answer, b"Bad Request", "read, not refused");
        assert_eq!(
            counter(
                "ohttp_admission_rejected_total",
                &[("network", net), ("reason", "body_budget")],
            ),
            before
        );
        for s in &stalled {
            assert!(!s.is_finished(), "the stalled senders are still being read");
        }
        for s in stalled {
            s.abort();
        }
    }

    /// Nothing reaches the upstream before the request's final chunk has opened: a final chunk
    /// that is missing, altered or followed by more bytes is the outer 400 with no upstream
    /// call, in both suites; the intact request then goes upstream once.
    #[tokio::test]
    async fn nothing_is_forwarded_before_the_final_chunk_opens() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let mut config = config(
            "testnet-handler-final",
            "redis://127.0.0.1:6379/1",
            &lwd,
            &tp,
        );
        config.hpke_keys = hybrid_config("unused").hpke_keys;
        // A single origin without replay peers: the request is run, so the upstream is reached.
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv::default()).unwrap();
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        let state = app_state(config, origin, cache);
        let keys = state.hpke.as_ref().unwrap();
        let request = |n: usize| {
            bhttp(
                "GET",
                "api.example.com",
                &format!("/v1/final-{n}-{}", Uuid::new_v4()),
                "application/json",
                b"",
            )
        };
        let mut n = 0;
        for hybrid in [false, true] {
            let mut seal_one = || {
                n += 1;
                if hybrid {
                    seal_hybrid(&keys.public_config_all(), &request(n)).0
                } else {
                    seal(&keys.public_config(), &request(n)).0
                }
            };
            type Mutation<'a> = Box<dyn Fn(&mut Vec<u8>) + 'a>;
            let cases: [(&str, Mutation<'_>); 4] = [
                (
                    "final chunk altered",
                    Box::new(|r: &mut Vec<u8>| *r.last_mut().unwrap() ^= 1),
                ),
                (
                    "final chunk missing",
                    Box::new(|r: &mut Vec<u8>| r.truncate(r.len() - 17)),
                ),
                (
                    "final chunk empty",
                    Box::new(|r: &mut Vec<u8>| r.truncate(r.len() - 16)),
                ),
                (
                    "bytes after the final chunk",
                    Box::new(|r: &mut Vec<u8>| r.extend_from_slice(&[0, 0])),
                ),
            ];
            for (what, change) in &cases {
                let mut sealed = seal_one();
                change(&mut sealed);
                let (status, _) = post_sealed(&state, sealed).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{what} (hybrid {hybrid})");
                assert_eq!(
                    tp_hits.load(Ordering::SeqCst),
                    0,
                    "{what}: nothing forwarded"
                );
            }
        }
        let (status, _, _) = post(&state, request(0)).await;
        assert_eq!(status, 200);
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1);
        assert_eq!(lwd_hits.load(Ordering::SeqCst), 0);
    }

    /// `ohttp_requests_total{relay}`: the `RELAY_SECRETS` entry that authenticated the request, the
    /// same name as `ohttp_relay_requests_total`; `-` for a request refused before (a missing,
    /// unknown or duplicated secret). Only configured names appear.
    #[tokio::test]
    async fn requests_are_counted_by_the_relay_that_authenticated_them() {
        health::init_metrics();
        let net = "testnet-relay-label";
        let mut cfg = config(
            net,
            "redis://127.0.0.1:1",
            "127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        cfg.allow_unauthenticated_relay = false;
        cfg.relay_secrets = config::parse_relay_secrets("edge-a=secret-a,edge-b=secret-b").unwrap();
        let state = app_state_with(cfg, read_routes_origin(), None);
        // A request that opens: the replay check comes after decapsulation.
        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, _, _) = seal(
            &key_config,
            &bhttp(
                "POST",
                "lwd.example.com",
                LIGHTD_INFO,
                "application/grpc",
                b"",
            ),
        );
        let send = |secrets: &[&str], content_type: &str| {
            let state = state.clone();
            let sealed = sealed.clone();
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("content-type", content_type.parse().unwrap());
            for s in secrets {
                headers.append("x-relay-secret", s.parse().unwrap());
            }
            async move {
                gateway_handler(
                    State(state),
                    axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
                    headers,
                    Body::from(sealed),
                )
                .await
                .into_response()
                .status()
            }
        };
        let chunked = ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ;
        assert_eq!(send(&["secret-b"], "text/plain").await, 426);
        // Authenticated, then refused: no replay store here.
        assert_eq!(send(&["secret-a"], chunked).await, 503);
        assert_eq!(send(&["wrong"], chunked).await, 401);
        assert_eq!(send(&[], chunked).await, 401);
        assert_eq!(send(&["secret-a", "secret-b"], chunked).await, 401);

        let at = |status: &str, relay: &str| {
            counter(
                "ohttp_requests_total",
                &[("network", net), ("status", status), ("relay", relay)],
            )
        };
        assert_eq!(at("invalid_content_type", "edge-b"), 1.0);
        assert_eq!(at("replay_unavailable", "edge-a"), 1.0);
        assert_eq!(at("unauthorized", "-"), 3.0);
        assert_eq!(
            counter(
                "ohttp_relay_requests_total",
                &[("network", net), ("relay", "edge-a")]
            ),
            1.0,
            "the same name as ohttp_relay_requests_total"
        );
        // Bounded: the configured names and `-` only.
        let relays: std::collections::BTreeSet<String> = health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == "ohttp_requests_total")
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "network" && l.value() == net)
            })
            .flat_map(|m| m.get_label().iter())
            .filter(|l| l.name() == "relay")
            .map(|l| l.value().to_string())
            .collect();
        assert_eq!(
            relays,
            ["-", "edge-a", "edge-b"].map(String::from).into(),
            "{relays:?}"
        );
        // The one request that was decapsulated (authenticated by edge-a, then refused at the
        // replay check) is observed under the same relay as its ohttp_requests_total series.
        assert_eq!(
            decapsulations(&[("network", net), ("relay", "edge-a"), ("result", "ok")]),
            1
        );
        assert_eq!(decapsulations(&[("network", net)]), 1);
    }

    /// The two requests of every case: the third-party WRITE refused (path `refused_path`,
    /// nothing upstream), `SendTransaction` admitted to its upstream.
    async fn check_case(
        state: Arc<AppState>,
        refused_path: &[&str],
        third_party: Arc<AtomicUsize>,
        lwd: Arc<AtomicUsize>,
    ) {
        let network = state.config.network.clone();
        let refused = |paths: &[&str]| -> f64 {
            paths
                .iter()
                .map(|p| {
                    counter(
                        "ohttp_replay_write_fallback_total",
                        &[
                            ("network", &network),
                            ("path", p),
                            ("result", "one_sided_refused"),
                        ],
                    )
                })
                .sum()
        };
        let nonce = Uuid::new_v4().to_string();
        let (status, _, body) = post(
            &state,
            bhttp(
                "POST",
                "api.example.com",
                "/v1/send",
                "application/json",
                format!("{{\"n\":\"{nonce}\"}}").as_bytes(),
            ),
        )
        .await;
        // Refused in the peer stage ("replay protection unavailable") or, in failover mode, by
        // the check of every WRITE after the local replica wait ("not acknowledged").
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, 503, "{text}");
        assert!(text.starts_with("Service unavailable"), "{text}");
        assert_eq!(refused(refused_path), 1.0);
        assert_eq!(
            third_party.load(Ordering::SeqCst),
            0,
            "nothing sent upstream"
        );

        let no_answer_before = health::send_tx_results(&network, "-", "no_answer");
        // `post` seals to the classic key (`public_config`).
        let classic_before = health::send_tx_results_of_kem(&network, "-", "x25519", "no_answer");

        // RawTransaction { data: <bytes> } in one gRPC frame.
        let mut raw = vec![0x0a, nonce.len() as u8];
        raw.extend_from_slice(nonce.as_bytes());
        let mut grpc = vec![0u8, 0, 0, 0, raw.len() as u8];
        grpc.extend_from_slice(&raw);
        let (_, fields, body) = post(
            &state,
            bhttp(
                "POST",
                "lwd.example.com",
                SEND_TX,
                "application/grpc",
                &grpc,
            ),
        )
        .await;
        let answer = format!("{fields}{}", String::from_utf8_lossy(&body));
        assert!(
            !answer.contains("replay protection unavailable"),
            "SendTransaction passed the replay checks: {answer}"
        );
        assert_eq!(refused(refused_path), 1.0);
        assert!(
            lwd.load(Ordering::SeqCst) >= 1,
            "SendTransaction went upstream: {answer}"
        );
        // The mock lightwalletd closes every connection: a SendTransaction without an answer.
        assert!(
            health::send_tx_results(&network, "-", "no_answer") > no_answer_before,
            "counted as no_answer: {answer}"
        );
        assert!(
            health::send_tx_results_of_kem(&network, "-", "x25519", "no_answer") > classic_before,
            "under the suite of the request: {answer}"
        );
    }

    fn origin_env(mode: &str, fail_closed: bool) -> origin::OriginSettings {
        let routes = format!("lwd=POST {SEND_TX}");
        origin::OriginSettings::parse_env(origin::RawOriginEnv {
            peer_urls: Some(NO_PEER),
            peer_mode: Some(mode),
            peer_fail_closed: Some("0"),
            peer_fail_closed_writes: Some(if fail_closed { "1" } else { "0" }),
            one_sided_write_routes: Some(&routes),
            ..origin::RawOriginEnv::default()
        })
        .unwrap()
    }

    /// The peer replica wait of the handler tests that need one (REPLAY_PEER_WAIT_REPLICAS=1,
    /// the default), set here instead of read from the process environment.
    const PEER_WAIT: Option<cache::WriteWaitConfig> = Some(cache::WriteWaitConfig {
        replicas: 1,
        timeout_ms: 100,
    });

    async fn base_cache(
        config: &Config,
        origin: &origin::OriginSettings,
        peer_wait: Option<cache::WriteWaitConfig>,
    ) -> cache::ResponseCache {
        let peers = cache::ReplayPeers::connect(
            &origin.replay_peer_urls,
            config.network.clone(),
            origin.replay_peer_timeout_ms,
            origin.replay_peer_fail_closed,
        )
        .await
        .with_mode(
            origin.replay_peer_mode,
            origin.replay_peer_fail_closed_writes,
        )
        .with_wait(peer_wait);
        cache::ResponseCache::connect(
            &config.redis_url,
            Some(&config.redis_security_url),
            config.network.clone(),
            "lwd.example.com".to_string(),
            config.redis_op_timeout_ms,
            config.max_block_range,
            &config.backends_policy,
        )
        .await
        .unwrap()
        .with_replay_peers(peers)
    }

    /// `sync` mode, `REPLAY_PEER_FAIL_CLOSED=0`.
    #[tokio::test]
    async fn sync_mode_refuses_an_unlisted_one_sided_write_and_admits_a_listed_one() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let config = config(
            "testnet-handler-sync",
            "redis://127.0.0.1:6379/1",
            &lwd,
            &tp,
        );
        let origin = origin_env("sync", true);
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        check_case(
            app_state(config, origin, cache),
            &["peer_tolerated"],
            tp_hits,
            lwd_hits,
        )
        .await;
    }

    /// The per-request log lines carry the request's suite, also the line logged when a
    /// streamed body ends after the handler returned; outside a request, `-`.
    #[test]
    fn request_log_lines_carry_the_suite() {
        use futures_util::{FutureExt, StreamExt};
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let out = Captured::default();
        let writer = out.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.clone())
            .finish();
        let log = RequestLog {
            request_id: Uuid::new_v4(),
            client_trace_id: None,
            network: "testnet-log-kem".to_string(),
            origin: "-".to_string(),
            method: "POST".to_string(),
            path: LIGHTD_INFO.to_string(),
            start: Instant::now(),
        };
        tracing::subscriber::with_default(subscriber, || {
            let body = health::with_request_kem(async {
                health::set_request_kem("mlkem1024p384");
                log.served("lwd", "0", 1);
                log.served_gateway("host_list", 200, 1);
                log.stream(
                    "lwd_stream",
                    "0",
                    futures_util::stream::iter(vec![Ok(chunked_stream::UpFrame::Data(
                        bytes::Bytes::from_static(b"x"),
                    ))]),
                )
            })
            .now_or_never()
            .unwrap();
            // The body ends outside the request's scope.
            assert_eq!(body.collect::<Vec<_>>().now_or_never().unwrap().len(), 1);
            log.served_third_party(200, 1);
        });
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        let kem_of = |message: &str| -> Vec<String> {
            text.lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter(|v| v["fields"]["message"] == message)
                .map(|v| v["fields"]["kem"].as_str().unwrap_or("absent").to_string())
                .collect()
        };
        assert_eq!(kem_of("Serving lightwalletd request"), ["mlkem1024p384"]);
        assert_eq!(kem_of("Serving gateway request"), ["mlkem1024p384"]);
        assert_eq!(kem_of("Streaming lightwalletd request"), ["mlkem1024p384"]);
        assert_eq!(kem_of("Lightwalletd response ended"), ["mlkem1024p384"]);
        assert_eq!(kem_of("Serving third-party request"), ["-"]);
    }

    /// A request's duration is observed under the suite it was sealed with, through the OHTTP
    /// handler: one classic and one hybrid request for the host list (answered by the gateway
    /// itself) give one observation under each suite and none under `-`.
    #[tokio::test]
    async fn request_durations_carry_the_suite_through_the_handler() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-handler-kem";
        let mut config = config(
            net,
            "redis://127.0.0.1:6379/1",
            "127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        config.hpke_keys = hybrid_config(net).hpke_keys;
        config.host_list = host_list::HostListSettings {
            mode: host_list::PublishMode::All,
            max_age_secs: 300,
        };
        let origin = origin_env("sync", true);
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        let state = app_state(config, origin, cache);
        let list = || {
            bhttp(
                "GET",
                "lwd.example.com",
                host_list::HOST_LIST_PATH,
                "application/json",
                b"",
            )
        };
        let keys = state.hpke.as_ref().unwrap();
        let (classic, _, _) = seal(&keys.public_config(), &list());
        let (hybrid, _, _) = seal_hybrid(&keys.public_config_all(), &list());
        for sealed in [classic, hybrid] {
            assert_eq!(post_sealed(&state, sealed).await.0, StatusCode::OK);
        }
        let observed = |kem: &str| -> u64 {
            health::REGISTRY
                .gather()
                .iter()
                .filter(|f| f.name() == "ohttp_request_duration_seconds")
                .flat_map(|f| f.get_metric().iter())
                .filter(|m| {
                    health::label_value(m, "network").as_deref() == Some(net)
                        && health::label_value(m, "rpc").as_deref() == Some("third_party_hosts")
                        && health::label_value(m, "kem").as_deref() == Some(kem)
                })
                .map(|m| m.get_histogram().get_sample_count())
                .sum()
        };
        assert_eq!(observed("x25519"), 1);
        assert_eq!(observed("mlkem1024p384"), 1);
        assert_eq!(observed("-"), 0);
        // The sealed chunks are counted while the body is polled, after the handler returned:
        // under each request's suite, carried into the response body.
        for (kem, seen) in [("x25519", true), ("mlkem1024p384", true), ("-", false)] {
            assert_eq!(
                counter("ohttp_chunks_sent_total", &[("network", net), ("kem", kem)]) > 0.0,
                seen,
                "{kem}"
            );
        }
        for kem in ["x25519", "mlkem1024p384"] {
            assert_eq!(
                counter("ohttp_requests_total", &[("network", net), ("kem", kem)]),
                1.0,
                "the same suite as ohttp_requests_total: {kem}"
            );
        }
    }

    /// A client whose body arrives slowly (half of it, a pause, the rest, as a relay that streams
    /// the request body forwards it) is seen in the body read, not in the processing duration:
    /// the request duration still counts from the start of the handling, the processing
    /// duration from the moment the body was read in full, and the arrival log line carries the
    /// body read. A request whose body arrives at once is observed in both too.
    #[tokio::test]
    async fn a_slow_request_body_counts_in_the_body_read_not_in_processing() {
        use futures_util::StreamExt;
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-handler-body-read";
        let mut config = config(
            net,
            "redis://127.0.0.1:6379/1",
            "127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        config.hpke_keys = hybrid_config(net).hpke_keys;
        config.host_list = host_list::HostListSettings {
            mode: host_list::PublishMode::All,
            max_age_secs: 300,
        };
        let origin = origin_env("sync", true);
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        let state = app_state(config, origin, cache);
        let list = || {
            bhttp(
                "GET",
                "lwd.example.com",
                host_list::HOST_LIST_PATH,
                "application/json",
                b"",
            )
        };
        let keys = state.hpke.as_ref().unwrap();
        let (slow, _, _) = seal_hybrid(&keys.public_config_all(), &list());
        let (fast, _, _) = seal_hybrid(&keys.public_config_all(), &list());

        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let out = Captured::default();
        let writer = out.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.clone())
            .finish();
        let _logs = tracing::subscriber::set_default(subscriber);
        // Other tests register the handler's callsites on their threads at the same time; one
        // that did so while this subscriber was being set may have cached that no subscriber
        // wants them. A refused request on a state of its own (another network label) registers
        // the arrival line's callsite here first, if no test has yet; then the interest of every
        // registered callsite is recomputed with this subscriber in place.
        let warmup = app_state_with(
            hybrid_config("testnet-handler-body-read-warmup"),
            origin_env("sync", true),
            None,
        );
        let (mut refused, _, _) = seal_hybrid(
            &warmup.hpke.as_ref().unwrap().public_config_all(),
            b"a request",
        );
        *refused.last_mut().unwrap() ^= 1;
        assert_eq!(
            post_sealed(&warmup, refused).await.0,
            StatusCode::BAD_REQUEST
        );
        tracing::callsite::rebuild_interest_cache();

        const PAUSE: Duration = Duration::from_millis(500);
        let half = slow.len() / 2;
        let parts = vec![
            bytes::Bytes::copy_from_slice(&slow[..half]),
            bytes::Bytes::copy_from_slice(&slow[half..]),
        ];
        let body = futures_util::stream::iter(parts.into_iter().enumerate()).then(
            |(i, part)| async move {
                if i == 1 {
                    tokio::time::sleep(PAUSE).await;
                }
                Ok::<_, std::io::Error>(part)
            },
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "content-type",
            ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
        );
        let response = gateway_handler(
            State(state.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
            headers,
            Body::from_stream(body),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        axum::body::to_bytes(response.into_body(), 1 << 24)
            .await
            .unwrap();
        assert_eq!(post_sealed(&state, fast).await.0, StatusCode::OK);

        // Both bodies were read under the hybrid suite (observed after decapsulation); the slow
        // one took the pause.
        let name = "ohttp_request_body_read_duration_seconds";
        let (count, read_sum) = histogram(name, net, None);
        assert_eq!(count, 2);
        assert_eq!(histogram(name, net, Some(("kem", "mlkem1024p384"))).0, 2);
        assert!(read_sum >= PAUSE.as_secs_f64(), "{read_sum}");
        // The request duration still holds the pause. The processing duration has the same
        // requests, under the same suite, each one its request duration less its body read, so
        // the pause is not in it.
        let (count, total) = histogram("ohttp_request_duration_seconds", net, None);
        assert_eq!(count, 2);
        assert!(total >= PAUSE.as_secs_f64(), "{total}");
        let name = "ohttp_request_processing_duration_seconds";
        let (count, processing_sum) = histogram(name, net, None);
        assert_eq!(count, 2);
        assert_eq!(histogram(name, net, Some(("kem", "mlkem1024p384"))).0, 2);
        assert!(
            (total - read_sum - processing_sum).abs() < 1e-6,
            "{total} = {read_sum} + {processing_sum}"
        );

        // The arrival lines carry the body reads, in whole milliseconds.
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        let body_read_ms: Vec<u64> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["fields"]["message"] == "Gateway received OHTTP request")
            .filter(|v| v["fields"]["network"] == net)
            .map(|v| v["fields"]["body_read_ms"].as_u64().expect("body_read_ms"))
            .collect();
        assert_eq!(body_read_ms.len(), 2, "{text}");
        assert!(
            body_read_ms
                .iter()
                .any(|&ms| ms >= PAUSE.as_millis() as u64),
            "{body_read_ms:?}"
        );
        // Each line drops less than 1 ms of its body read.
        let lost = read_sum * 1000.0 - body_read_ms.iter().sum::<u64>() as f64;
        assert!(
            (-1e-6..2.0 + 1e-6).contains(&lost),
            "{body_read_ms:?} {read_sum}"
        );
    }

    /// (count, sum) of the histogram `name` over the series whose `network` is `net` and whose
    /// label `label` (when given) has the value.
    fn histogram(name: &str, net: &str, label: Option<(&str, &str)>) -> (u64, f64) {
        health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == name)
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| health::label_value(m, "network").as_deref() == Some(net))
            .filter(|m| label.is_none_or(|(k, v)| health::label_value(m, k).as_deref() == Some(v)))
            .fold((0, 0.0), |(c, s), m| {
                let h = m.get_histogram();
                (c + h.get_sample_count(), s + h.get_sample_sum())
            })
    }

    /// The count of the counter or histogram `name` over the series whose labels include all of
    /// `labels`.
    fn samples(name: &str, labels: &[(&str, &str)]) -> u64 {
        health::REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == name)
            .flat_map(|f| {
                let histogram = f.get_field_type() == prometheus::proto::MetricType::HISTOGRAM;
                f.get_metric().iter().map(move |m| (histogram, m))
            })
            .filter(|(_, m)| {
                labels
                    .iter()
                    .all(|(k, v)| health::label_value(m, k).as_deref() == Some(*v))
            })
            .map(|(histogram, m)| {
                if histogram {
                    m.get_histogram().get_sample_count()
                } else {
                    m.get_counter().get_value() as u64
                }
            })
            .sum()
    }

    /// A request whose outer request carries a valid client trace id is `traffic="synthetic"`
    /// in the request counter and the three request histograms (request and processing
    /// durations, body read), and still in the deprecated traced copy; one without is `user`,
    /// and an invalid trace id is no trace id. A refusal before decapsulation carries the class
    /// too.
    #[tokio::test]
    async fn synthetic_requests_are_labelled_apart_from_user_requests() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-handler-traffic";
        let mut config = config(
            net,
            "redis://127.0.0.1:6379/1",
            "127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        config.host_list = host_list::HostListSettings {
            mode: host_list::PublishMode::All,
            max_age_secs: 300,
        };
        let origin = origin_env("sync", true);
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        let state = app_state(config, origin, cache);
        let keys = state.hpke.as_ref().unwrap();
        let list = || {
            bhttp(
                "GET",
                "lwd.example.com",
                host_list::HOST_LIST_PATH,
                "application/json",
                b"",
            )
        };
        for trace in [Some("synthetic-check-1"), None, Some("not a trace id")] {
            let (sealed, _, _) = seal(&keys.public_config(), &list());
            assert_eq!(
                post_sealed_traced(&state, sealed, trace).await.0,
                StatusCode::OK
            );
        }
        // Refused before decapsulation (does not open), with a trace id.
        let (mut broken, _, _) = seal(&keys.public_config(), &list());
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(
            post_sealed_traced(&state, broken, Some("synthetic-check-2"))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );

        let of =
            |name: &str, traffic: &str| samples(name, &[("network", net), ("traffic", traffic)]);
        for name in [
            "ohttp_request_duration_seconds",
            "ohttp_request_processing_duration_seconds",
        ] {
            assert_eq!(of(name, "synthetic"), 1, "{name}");
            assert_eq!(of(name, "user"), 2, "{name}");
        }
        assert_eq!(
            of("ohttp_request_body_read_duration_seconds", "synthetic"),
            2
        );
        assert_eq!(of("ohttp_request_body_read_duration_seconds", "user"), 2);
        assert_eq!(of("ohttp_requests_total", "synthetic"), 2);
        assert_eq!(of("ohttp_requests_total", "user"), 2);
        assert_eq!(
            samples(
                "ohttp_requests_total",
                &[
                    ("network", net),
                    ("traffic", "synthetic"),
                    ("status", "decrypt_error")
                ]
            ),
            1
        );
        // The deprecated copy: the synthetic observations, without the label.
        assert_eq!(
            samples("ohttp_traced_request_duration_seconds", &[("network", net)]),
            1
        );
    }

    /// A read origin marks a synthetic WRITE as such on the forwarded request
    /// (`write_forward::TRAFFIC_HEADER`), so the receiving gateway labels it `synthetic` as well;
    /// a user WRITE is `user` at both.
    #[tokio::test]
    async fn a_forwarded_synthetic_write_is_synthetic_at_both_gateways() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-traffic";
        let p = pair(net, "forward-secret", None).await;
        let key_config = p.read.hpke.as_ref().unwrap().public_config();
        for trace in [Some("synthetic-write-1"), None] {
            let (sealed, enc, secret) =
                seal(&key_config, &third_party_write(&Uuid::new_v4().to_string()));
            let (status, wire) = post_sealed_traced(&p.read, sealed, trace).await;
            assert_eq!(status, StatusCode::OK);
            let (inner, _, body) = open(&enc, &secret, &wire);
            assert_eq!((inner, body.as_slice()), (200, &b"ok"[..]));
        }
        assert_eq!(p.hub_tp.load(Ordering::SeqCst), 2, "both run at the hub");
        for traffic in ["synthetic", "user"] {
            // The receiving gateway: its count of the forwarded WRITE and its body read (under
            // the forwarding secret's name).
            assert_eq!(
                samples(
                    "ohttp_requests_total",
                    &[
                        ("network", net),
                        ("mode", "forwarded"),
                        ("traffic", traffic)
                    ]
                ),
                1,
                "{traffic}"
            );
            assert_eq!(
                samples(
                    "ohttp_request_body_read_duration_seconds",
                    &[
                        ("network", net),
                        ("relay", "origin-a"),
                        ("traffic", traffic)
                    ]
                ),
                1,
                "{traffic}"
            );
            // The read origin: the duration the client saw.
            assert_eq!(
                samples(
                    "ohttp_request_duration_seconds",
                    &[("network", net), ("traffic", traffic)]
                ),
                1,
                "{traffic}"
            );
        }
    }

    /// A request marked synthetic inside the encapsulated request (`ohttp::SYNTHETIC_HEADER`)
    /// and with no client trace id outside, as through a hop that drops it, is
    /// `traffic="synthetic"` once parsed; the third-party backend it reaches gets no marker (the
    /// parser removes it, `ohttp::tests::a_parsed_request_never_carries_the_synthetic_marker`; the
    /// forwarded-header lists would not pass it either). An unmarked request is `user`; the
    /// deprecated traced copy holds the marked one.
    #[tokio::test]
    async fn an_inner_marker_makes_a_request_synthetic() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-handler-inner-mark";
        // A third-party backend that keeps the header names of every request it gets.
        let names = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
        let seen = names.clone();
        let app = Router::new().fallback(move |headers: axum::http::HeaderMap| {
            let seen = seen.clone();
            async move {
                seen.lock()
                    .unwrap()
                    .push(headers.keys().map(|k| k.as_str().to_string()).collect());
                "ok"
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let config = config(net, "redis://127.0.0.1:6379/8", "127.0.0.1:1", &backend);
        let cache = own_store_cache(&config).await;
        let state = app_state(config, read_routes_origin(), cache);
        let keys = state.hpke.as_ref().unwrap();
        for marked in [true, false] {
            let mut fields = vec![("accept", "application/json")];
            if marked {
                fields.push((ohttp::SYNTHETIC_HEADER, "1"));
            }
            let request = bhttp_with("GET", "api.example.com", "/v1/status", &fields, b"");
            let (sealed, enc, secret) = seal(&keys.public_config(), &request);
            let (status, wire) = post_sealed(&state, sealed).await;
            assert_eq!(status, StatusCode::OK);
            let (inner, _, body) = open(&enc, &secret, &wire);
            assert_eq!((inner, body.as_slice()), (200, &b"ok"[..]));
        }
        let names = names.lock().unwrap().clone();
        assert_eq!(names.len(), 2);
        assert!(
            names
                .iter()
                .flatten()
                .all(|n| !n.eq_ignore_ascii_case(ohttp::SYNTHETIC_HEADER)),
            "{names:?}"
        );
        for name in [
            "ohttp_requests_total",
            "ohttp_request_duration_seconds",
            "ohttp_request_processing_duration_seconds",
            "ohttp_request_body_read_duration_seconds",
        ] {
            for traffic in ["synthetic", "user"] {
                assert_eq!(
                    samples(name, &[("network", net), ("traffic", traffic)]),
                    1,
                    "{name} {traffic}"
                );
            }
        }
        assert_eq!(
            samples("ohttp_traced_request_duration_seconds", &[("network", net)]),
            1
        );
    }

    /// The inner marker is read only once the request is parsed: a marked request refused before
    /// (here at the replay check, with no store) carries only the outer signal, `user`.
    #[tokio::test]
    async fn a_marked_request_refused_before_the_parse_is_user() {
        health::init_metrics();
        let net = "testnet-handler-inner-mark-refused";
        let state = app_state_with(hybrid_config(net), origin_env("sync", true), None);
        let keys = state.hpke.as_ref().unwrap();
        let request = bhttp_with(
            "GET",
            "lwd.example.com",
            host_list::HOST_LIST_PATH,
            &[
                ("accept", "application/json"),
                (ohttp::SYNTHETIC_HEADER, "1"),
            ],
            b"",
        );
        let (sealed, _, _) = seal(&keys.public_config(), &request);
        assert_eq!(
            post_sealed(&state, sealed).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let refused = |traffic: &str| {
            samples(
                "ohttp_requests_total",
                &[
                    ("network", net),
                    ("status", "replay_unavailable"),
                    ("traffic", traffic),
                ],
            )
        };
        assert_eq!((refused("user"), refused("synthetic")), (1, 0));
    }

    /// A read origin forwards a WRITE marked synthetic only inside the encapsulated request with
    /// the forwarding mark (`write_forward::TRAFFIC_HEADER`), so the hub labels its declines too.
    #[tokio::test]
    async fn an_inner_marked_write_is_forwarded_with_the_mark() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-inner-mark";
        // A receiving end that keeps the head of every request it gets and declines it.
        let heads = Arc::new(std::sync::Mutex::new(Vec::<axum::http::HeaderMap>::new()));
        let seen = heads.clone();
        let app = Router::new().route(
            write_forward::FORWARD_PATH,
            axum::routing::post(move |headers: axum::http::HeaderMap| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(headers);
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(server::serve_http2(listener, app.into_make_service(), None));
        let p = pair(net, "forward-secret", Some(&url)).await;
        let key_config = p.read.hpke.as_ref().unwrap().public_config();
        let write = bhttp_with(
            "POST",
            "api.example.com",
            "/v1/send",
            &[
                ("content-type", "application/json"),
                (ohttp::SYNTHETIC_HEADER, "1"),
            ],
            format!("{{\"n\":\"{}\"}}", Uuid::new_v4()).as_bytes(),
        );
        let (sealed, _, _) = seal(&key_config, &write);
        post_sealed(&p.read, sealed).await;
        let heads = heads.lock().unwrap().clone();
        assert_eq!(heads.len(), 1, "the WRITE was forwarded");
        assert!(write_forward::is_synthetic(&heads[0]));
    }

    /// Without a store: requests refused after their body was read carry their class (a valid
    /// client trace id: `synthetic`; none or an invalid one: `user`), and the forwarding mark
    /// means nothing on a request from a relay.
    #[tokio::test]
    async fn refusals_carry_the_traffic_class_without_a_store() {
        health::init_metrics();
        let net = "testnet-handler-traffic-refused";
        let state = app_state_with(hybrid_config(net), origin_env("sync", true), None);
        let keys = state.hpke.as_ref().unwrap();
        let send = |trace: Option<&'static str>, mark: bool| {
            let (mut sealed, _, _) = seal_hybrid(&keys.public_config_all(), b"a request");
            // Its last chunk no longer opens: refused after the body read, before any store.
            *sealed.last_mut().unwrap() ^= 1;
            let state = state.clone();
            async move {
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(
                    "content-type",
                    ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
                );
                if let Some(trace) = trace {
                    headers.insert("x-client-trace-id", trace.parse().unwrap());
                }
                if mark {
                    headers.insert(write_forward::TRAFFIC_HEADER, "synthetic".parse().unwrap());
                }
                let response = gateway_handler(
                    State(state),
                    axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
                    headers,
                    Body::from(sealed),
                )
                .await
                .into_response();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            }
        };
        send(Some("synthetic-check-3"), false).await;
        send(None, false).await;
        send(Some("not a trace id"), false).await;
        send(None, true).await;
        let refused = |traffic: &str| {
            samples(
                "ohttp_requests_total",
                &[
                    ("network", net),
                    ("status", "decrypt_error"),
                    ("traffic", traffic),
                ],
            )
        };
        assert_eq!((refused("synthetic"), refused("user")), (1, 3));
        let read = |traffic: &str| {
            samples(
                "ohttp_request_body_read_duration_seconds",
                &[("network", net), ("traffic", traffic)],
            )
        };
        assert_eq!((read("synthetic"), read("user")), (1, 3));
    }

    /// The forwarding client marks a synthetic WRITE with `write_forward::TRAFFIC_HEADER` and a
    /// user WRITE not at all, and never sends the client trace id on; the receiving gateway's
    /// declines (here a wrong forwarding secret) carry the class the WRITE would have once handled:
    /// the mark, or a valid client trace id. No store is involved.
    #[tokio::test]
    async fn the_traffic_class_crosses_the_forwarding_link_as_one_bit() {
        health::init_metrics();
        let net = "testnet-forward-traffic-mark";
        // A receiving end that keeps the head of every request it gets.
        let heads = Arc::new(std::sync::Mutex::new(Vec::<axum::http::HeaderMap>::new()));
        let seen = heads.clone();
        let app = Router::new().route(
            write_forward::FORWARD_PATH,
            axum::routing::post(move |headers: axum::http::HeaderMap| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(headers);
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(server::serve_http2(listener, app.into_make_service(), None));
        let config = write_forward::ForwardConfig::parse(
            Some(&url),
            Some("forward-secret"),
            Some("3000"),
            Some("2"),
            Some("1"),
        )
        .unwrap()
        .unwrap();
        let forwarder = write_forward::Forwarder::new(config, net.to_string()).unwrap();
        let kind = write_forward::RequestKind {
            backend: "lwd",
            rpc: "SendTransaction",
        };
        for synthetic in [true, false] {
            forwarder
                .forward(bytes::Bytes::from_static(b"sealed"), &[], kind, synthetic)
                .await;
            // Past the backoff after the decline.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let heads = heads.lock().unwrap().clone();
        assert_eq!(heads.len(), 2);
        assert!(write_forward::is_synthetic(&heads[0]));
        assert!(heads[1].get(write_forward::TRAFFIC_HEADER).is_none());
        assert!(heads.iter().all(|h| h.get("x-client-trace-id").is_none()));

        // The receiving gateway: a decline before the WRITE is handled carries the class it would
        // have once handled: the mark, or a valid client trace id.
        let state = Arc::new(ForwardState {
            app: app_state_with(hybrid_config(net), origin_env("sync", true), None),
            secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
            require_tls: false,
            final_tx_hints: None,
        });
        let cases = [
            (Some("synthetic"), None, None),
            (None, None, None),
            (Some("user"), Some("synthetic"), None),
            (None, None, Some("synthetic-write-2")),
            (None, None, Some("not a trace id")),
        ];
        for (mark, other, trace) in cases {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(write_forward::SECRET_HEADER, "wrong".parse().unwrap());
            for v in [mark, other].into_iter().flatten() {
                headers.append(write_forward::TRAFFIC_HEADER, v.parse().unwrap());
            }
            if let Some(trace) = trace {
                headers.insert("x-client-trace-id", trace.parse().unwrap());
            }
            let response =
                write_forward_handler(State(state.clone()), None, headers, Body::empty()).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let declined = |traffic: &str| {
            samples(
                "ohttp_requests_total",
                &[
                    ("network", net),
                    ("status", "unauthorized"),
                    ("mode", "forwarded"),
                    ("traffic", traffic),
                ],
            )
        };
        // Exactly one `synthetic` mark, or a valid trace id.
        assert_eq!((declined("synthetic"), declined("user")), (2, 3));
    }

    /// The body read is observed for every request whose body was read in full, refusals after
    /// it included (under `-`: never decapsulated), with no processing duration; a request
    /// refused before its body was read in full is not observed. A forwarded WRITE is observed at
    /// the receiving gateway under the forwarding secret's name. No store is involved: every
    /// request here is refused before the replay check.
    #[tokio::test]
    async fn the_body_read_is_observed_once_the_body_was_read_in_full() {
        health::init_metrics();
        let net = "testnet-handler-body-read-refused";
        let state = app_state_with(hybrid_config(net), origin_env("sync", true), None);
        let keys = state.hpke.as_ref().unwrap();
        let (mut sealed, _, _) = seal_hybrid(&keys.public_config_all(), b"a request");
        // Its last chunk no longer opens.
        *sealed.last_mut().unwrap() ^= 1;
        let headers = || {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                "content-type",
                ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
            );
            headers
        };
        let read = "ohttp_request_body_read_duration_seconds";
        let processing = "ohttp_request_processing_duration_seconds";

        // Refused after the body read: observed, under `-`.
        assert_eq!(
            post_sealed(&state, sealed.clone()).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(histogram(read, net, None).0, 1);
        assert_eq!(histogram(read, net, Some(("kem", "-"))).0, 1);
        assert_eq!(histogram(read, net, Some(("relay", "-"))).0, 1);

        // At the receiving gateway of a forwarded WRITE: under the forwarding secret's name.
        let response = health::as_forwarded(handle_ohttp(
            state.clone(),
            headers(),
            Body::from(sealed.clone()),
            Entry::Forwarded { name: "forwarder" },
        ))
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(histogram(read, net, None).0, 2);
        assert_eq!(histogram(read, net, Some(("relay", "forwarder"))).0, 1);

        // Refused before the body was read in full: not observed. A declared length over the
        // cap, and a body whose stream fails.
        let mut too_large = headers();
        too_large.insert(
            axum::http::header::CONTENT_LENGTH,
            (MAX_ENCAPSULATED_REQUEST_BYTES + 1).into(),
        );
        let response = gateway_handler(
            State(state.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
            too_large,
            Body::from(sealed.clone()),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let failing = futures_util::stream::iter(vec![
            Ok(bytes::Bytes::copy_from_slice(&sealed[..8])),
            Err(std::io::Error::other("the sender went away")),
        ]);
        let response = gateway_handler(
            State(state.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
            headers(),
            Body::from_stream(failing),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(histogram(read, net, None).0, 2);

        // None of these observed a request duration.
        assert_eq!(histogram("ohttp_request_duration_seconds", net, None).0, 0);
        assert_eq!(histogram(processing, net, None).0, 0);
    }

    /// The third-party host list (THIRD_PARTY_HOSTS_PUBLISH) through the OHTTP handler: answered
    /// by the gateway itself after the replay check, not subject to the gateway host's own
    /// policy, never forwarded; any other method on the path, and the path while publishing is
    /// off, is an ordinary request to the gateway host.
    #[tokio::test]
    async fn the_host_list_is_answered_inside_ohttp_after_the_replay_check() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let mut config = config(
            "testnet-handler-hostlist",
            "redis://127.0.0.1:6379/1",
            &lwd,
            &tp,
        );
        config.host_list = host_list::HostListSettings {
            mode: host_list::PublishMode::All,
            max_age_secs: 300,
        };
        // The gateway host admits lightwalletd RPCs only: as a lightwalletd route the list's
        // path would be refused.
        config.backends_policy.insert(
            "lwd.example.com".to_string(),
            vec![(
                "POST".to_string(),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/*".to_string(),
            )],
        );
        let origin = origin_env("sync", true);
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        let state = app_state(config.clone(), origin.clone(), cache);
        let list = |method: &str| {
            bhttp(
                method,
                "lwd.example.com",
                host_list::HOST_LIST_PATH,
                "application/json",
                b"",
            )
        };

        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) = seal(&key_config, &list("GET"));
        let (status, wire) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (inner_status, fields, body) = open(&enc, &secret, &wire);
        assert_eq!(inner_status, 200, "{}", String::from_utf8_lossy(&body));
        let json: serde_json::Value = serde_json::from_slice(&body).expect("the host list");
        assert_eq!(json["version"], 1);
        assert_eq!(json["scope"], "all");
        assert_eq!(json["hosts"][0]["host"], "api.example.com");
        assert_eq!(json["hosts"][0]["routes"][0], "* /*");
        assert!(fields.to_ascii_lowercase().contains("etag"), "{fields}");
        assert!(
            !String::from_utf8_lossy(&body).contains("127.0.0.1"),
            "no alias target in the list"
        );
        // It passed the replay check like any inner request: the same bytes again are refused.
        let (status, _) = post_sealed(&state, sealed).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "the same request again is a replay"
        );

        // Another method on the path is not the list: the gateway host's policy refuses it.
        let (inner_status, _, body) = post(&state, list("POST")).await;
        assert_eq!(inner_status, 403, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body, b"policy denied");

        // Publishing off (the default): the path is an ordinary path of the gateway host.
        let mut off = config;
        off.network = "testnet-handler-hostlist-off".to_string();
        off.host_list = host_list::HostListSettings::default();
        let cache = base_cache(&off, &origin, PEER_WAIT).await;
        let state = app_state(off, origin, cache);
        let (inner_status, _, body) = post(&state, list("GET")).await;
        assert_eq!(inner_status, 403, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body, b"policy denied");

        assert_eq!(tp_hits.load(Ordering::SeqCst), 0, "nothing forwarded");
        assert_eq!(lwd_hits.load(Ordering::SeqCst), 0, "nothing forwarded");
    }

    /// Send `bytes` as an Encapsulated Request: the outer status, headers and body.
    async fn post_outer(
        state: &Arc<AppState>,
        bytes: Vec<u8>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "content-type",
            ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
        );
        let response = gateway_handler(
            State(state.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9".parse().unwrap()),
            headers,
            Body::from(bytes),
        )
        .await
        .into_response();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), 1 << 24)
            .await
            .unwrap();
        (status, headers, body.to_vec())
    }

    /// Requests that do not decapsulate, each built from `sealed` (one chunk, then the final
    /// one, as `seal` frames it).
    fn malformed(sealed: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        malformed_at(sealed, 7 + hpke::N_ENC)
    }

    /// [`malformed`] of a request whose chunks start at `at` (`hdr` and `enc` of its suite).
    fn malformed_at(sealed: &[u8], at: usize) -> Vec<(&'static str, Vec<u8>)> {
        let (len, rest) = read_varint(&sealed[at..]);
        let prefix = sealed.len() - at - rest.len();
        let chunk_end = at + prefix + len as usize;
        assert_eq!(sealed[chunk_end], 0, "the final marker");
        let mut cases = Vec::new();
        // Non-shortest encodings are refused.
        let mut v = sealed[..at].to_vec();
        v.extend_from_slice(&(len | 0xc000_0000_0000_0000).to_be_bytes());
        v.extend_from_slice(rest);
        cases.push(("non-minimal chunk length", v));
        let mut v = sealed[..chunk_end].to_vec();
        v.extend_from_slice(&[0x40, 0x00]);
        v.extend_from_slice(&sealed[chunk_end + 1..]);
        cases.push(("non-minimal final marker", v));
        let mut v = sealed[..at].to_vec();
        v.push(0x40);
        cases.push(("truncated varint", v));
        cases.push(("truncated ciphertext", sealed[..chunk_end - 1].to_vec()));
        cases.push(("missing final chunk", sealed[..chunk_end].to_vec()));
        let mut v = sealed.to_vec();
        v.push(0);
        cases.push(("appended bytes", v));
        let mut v = sealed.to_vec();
        v[at + prefix] ^= 1;
        cases.push(("tampered non-final chunk", v));
        let mut v = sealed.to_vec();
        *v.last_mut().unwrap() ^= 1;
        cases.push(("tampered final chunk", v));
        for i in 0..7 {
            let mut v = sealed.to_vec();
            v[i] ^= 1;
            cases.push(("tampered hdr byte", v));
        }
        let mut v = sealed.to_vec();
        v[at - 1] ^= 0x80;
        cases.push(("enc with bit 255 flipped", v));
        cases.push(("truncated header", sealed[..at - 1].to_vec()));
        cases.push(("not a request", vec![0u8; 8]));
        cases
    }

    /// The replay check runs on the fully decapsulated request: every request that does not
    /// decapsulate gets the same outer 400 (status, headers and body), creates no replay entry
    /// and reaches no upstream; the request itself is admitted under the SHA-256 of its bytes,
    /// the same bytes again are a replay, and another encapsulation of the same inner request
    /// is a new request.
    #[tokio::test]
    async fn the_replay_check_runs_on_the_decapsulated_request() {
        let up = store_up("redis://127.0.0.1:6379", "the test Redis").await;
        // Never skipped in CI: there `store_up` fails the test rather than return false.
        assert!(
            up || std::env::var_os("CI").is_none(),
            "the test Redis is required in CI"
        );
        if !up {
            return;
        }
        health::init_metrics();
        // Its own network: the test counts every replay entry of it.
        let net = format!("testnet-handler-replay-{}", Uuid::new_v4().simple());
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let config = config(&net, "redis://127.0.0.1:6379/1", &lwd, &tp);
        let cache = own_store_cache(&config).await;
        let state = app_state(config, read_routes_origin(), cache);
        let inner = third_party_write(&Uuid::new_v4().to_string());
        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) = seal(&key_config, &inner);
        let cases = malformed(&sealed);

        let store = crate::store_conn::manager(
            crate::store_conn::client("redis://127.0.0.1:6379/1").unwrap(),
        )
        .await
        .unwrap();
        let replay_entries = || {
            let mut store = store.clone();
            let pattern = format!("replay:{net}:*");
            async move {
                let mut keys: Vec<String> = redis::cmd("KEYS")
                    .arg(pattern)
                    .query_async(&mut store)
                    .await
                    .unwrap();
                keys.sort();
                keys
            }
        };

        let mut first: Option<(axum::http::HeaderMap, Vec<u8>)> = None;
        let mut refused =
            |status: StatusCode, headers: axum::http::HeaderMap, body: Vec<u8>, what: &str| {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
                match &first {
                    None => first = Some((headers, body)),
                    Some((h, b)) => {
                        assert_eq!(&headers, h, "{what}: the same headers as every other 400");
                        assert_eq!(&body, b, "{what}: the same body as every other 400");
                    }
                }
            };
        for (what, bytes) in &cases {
            let (status, headers, body) = post_outer(&state, bytes.clone()).await;
            refused(status, headers, body, what);
        }
        assert_eq!(
            replay_entries().await,
            Vec::<String>::new(),
            "no replay entry"
        );
        assert_eq!(tp_hits.load(Ordering::SeqCst), 0, "no upstream call");
        assert_eq!(lwd_hits.load(Ordering::SeqCst), 0, "no upstream call");

        let (status, wire) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (inner_status, _, body) = open(&enc, &secret, &wire);
        assert_eq!(inner_status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body, b"ok");
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            replay_entries().await,
            vec![format!(
                "replay:{net}:{}",
                hex::encode(sha2::Sha256::digest(&sealed))
            )],
            "one replay entry, the SHA-256 of the bytes"
        );

        let (status, _) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "the same bytes again: a replay"
        );
        for (what, bytes) in &cases {
            let (status, headers, body) = post_outer(&state, bytes.clone()).await;
            refused(status, headers, body, what);
        }
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1, "upstream reached once");
        assert_eq!(replay_entries().await.len(), 1);
        assert_eq!(
            counter(
                "ohttp_requests_total",
                &[("network", net.as_str()), ("status", "decrypt_error")]
            ),
            (2 * cases.len()) as f64,
            "every malformed request is counted as decrypt_error"
        );

        let (inner_status, _, body) = post(&state, inner).await;
        assert_eq!(inner_status, 200, "another encapsulation: a new request");
        assert_eq!(body, b"ok");
        assert_eq!(tp_hits.load(Ordering::SeqCst), 2);
        assert_eq!(replay_entries().await.len(), 2);
        assert_eq!(lwd_hits.load(Ordering::SeqCst), 0);
    }

    /// [`malformed_at`] for the hybrid suite (`enc` of 1665 bytes), and every longer encoding
    /// of the chunk length and of the final marker (`40 00`, `80 00 00 00`, `c0 ..`).
    fn malformed_hybrid(sealed: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let at = 7 + 1665;
        let mut cases = malformed_at(sealed, at);
        let (len, rest) = read_varint(&sealed[at..]);
        let chunk_end = sealed.len() - rest.len() + len as usize;
        let minimal = sealed.len() - at - rest.len();
        for width in [2usize, 4, 8].into_iter().filter(|w| *w > minimal) {
            let tag = (width.trailing_zeros() as u64) << (8 * width - 2);
            let mut v = sealed[..at].to_vec();
            v.extend_from_slice(&(len | tag).to_be_bytes()[8 - width..]);
            v.extend_from_slice(rest);
            cases.push(("longer chunk length", v));
        }
        for marker in [
            &[0x40u8, 0x00][..],
            &[0x80, 0, 0, 0],
            &[0xc0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let mut v = sealed[..chunk_end].to_vec();
            v.extend_from_slice(marker);
            v.extend_from_slice(&sealed[chunk_end + 1..]);
            cases.push(("longer final marker", v));
        }
        cases
    }

    /// The decapsulation before the replay check, for the hybrid suite: every request that does
    /// not decapsulate (tampered or missing final chunk, any longer length encoding, the cases
    /// of [`malformed_at`]) is the same outer 400 and creates no replay entry, the intact
    /// request is admitted once under the SHA-256 of its bytes and is a replay the second time;
    /// without a security store the malformed ones stay 400 and the intact one is the outer 503.
    #[tokio::test]
    async fn the_replay_check_runs_on_the_decapsulated_hybrid_request() {
        let up = store_up("redis://127.0.0.1:6379", "the test Redis").await;
        assert!(
            up || std::env::var_os("CI").is_none(),
            "the test Redis is required in CI"
        );
        if !up {
            return;
        }
        health::init_metrics();
        let net = format!("testnet-handler-replay-hybrid-{}", Uuid::new_v4().simple());
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let mut config = config(&net, "redis://127.0.0.1:6379/1", &lwd, &tp);
        config.hpke_keys = hybrid_config(&net).hpke_keys;
        let cache = own_store_cache(&config).await;
        let state = app_state(config.clone(), read_routes_origin(), cache);
        let doc = state.hpke.as_ref().unwrap().public_config_all();
        let (sealed, enc, secret) =
            seal_hybrid(&doc, &third_party_write(&Uuid::new_v4().to_string()));
        assert_eq!(&sealed[1..3], &[0x00, 0x51]);
        let cases = malformed_hybrid(&sealed);

        let store = crate::store_conn::manager(
            crate::store_conn::client("redis://127.0.0.1:6379/1").unwrap(),
        )
        .await
        .unwrap();
        let replay_entries = || {
            let mut store = store.clone();
            let pattern = format!("replay:{net}:*");
            async move {
                let keys: Vec<String> = redis::cmd("KEYS")
                    .arg(pattern)
                    .query_async(&mut store)
                    .await
                    .unwrap();
                keys
            }
        };
        let mut first: Option<(axum::http::HeaderMap, Vec<u8>)> = None;
        for (what, bytes) in &cases {
            let (status, headers, body) = post_outer(&state, bytes.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
            let seen = first.get_or_insert_with(|| (headers.clone(), body.clone()));
            assert_eq!(seen, &(headers, body), "{what}: the same 400");
        }
        assert!(replay_entries().await.is_empty(), "no replay entry");
        assert_eq!(tp_hits.load(Ordering::SeqCst), 0, "no upstream call");

        let (status, wire) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (inner_status, _, body) = open_suite(&enc, &secret, &wire, true);
        assert_eq!(inner_status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(
            replay_entries().await,
            vec![format!(
                "replay:{net}:{}",
                hex::encode(sha2::Sha256::digest(&sealed))
            )]
        );
        let (status, _) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "the same bytes again: a replay"
        );
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1, "upstream reached once");
        assert_eq!(lwd_hits.load(Ordering::SeqCst), 0);

        // Without a security store.
        let state = app_state_with(config, read_routes_origin(), None);
        for (what, bytes) in &cases {
            let (status, _, _) = post_outer(&state, bytes.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}, no store");
        }
        let (status, _, body) = post_outer(&state, sealed).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, b"Replay protection unavailable");
        assert_eq!(
            tp_hits.load(Ordering::SeqCst),
            1,
            "no upstream call without a store"
        );
    }

    /// Without the security store: a request that does not decapsulate is the outer 400 in
    /// either store state; one that decapsulates is the outer 503 (replay protection
    /// unavailable).
    #[tokio::test]
    async fn without_the_security_store_only_requests_that_open_get_503() {
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let config = config(
            "testnet-handler-replay-no-store",
            "redis://127.0.0.1:1",
            "127.0.0.1:1",
            &tp,
        );
        let state = app_state_with(config, read_routes_origin(), None);
        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, _, _) = seal(&key_config, &third_party_write("no-store"));
        let mut bad_request = None;
        for (what, bytes) in malformed(&sealed) {
            let (status, headers, body) = post_outer(&state, bytes).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
            let seen = bad_request.get_or_insert_with(|| (headers.clone(), body.clone()));
            assert_eq!(seen, &(headers, body), "{what}: the same 400");
        }
        let (status, _, body) = post_outer(&state, sealed).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, b"Replay protection unavailable");
        assert_eq!(tp_hits.load(Ordering::SeqCst), 0, "no upstream call");
    }

    /// A TCP link to the test Redis that the test can cut: its connections close and new ones
    /// are refused.
    struct Link {
        url: String,
        cut: Arc<std::sync::atomic::AtomicBool>,
        tasks: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    }

    impl Link {
        async fn start(target: &'static str, db: u8) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("redis://{}/{db}", listener.local_addr().unwrap());
            let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let tasks = Arc::new(std::sync::Mutex::new(Vec::new()));
            let (c, t) = (cut.clone(), tasks.clone());
            let accept = tokio::spawn(async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    if c.load(Ordering::SeqCst) {
                        continue;
                    }
                    let conn = tokio::spawn(async move {
                        if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                    t.lock().unwrap().push(conn.abort_handle());
                }
            });
            tasks.lock().unwrap().push(accept.abort_handle());
            Self { url, cut, tasks }
        }

        fn cut(&self) {
            self.cut.store(true, Ordering::SeqCst);
            for task in self.tasks.lock().unwrap().drain(..) {
                task.abort();
            }
        }
    }

    /// A configured security store that stops answering (unavailable fallback off): a request
    /// that does not decapsulate is the same outer 400 in either store state; one that
    /// decapsulates is the outer 503 and reaches no upstream.
    #[tokio::test]
    async fn a_security_store_that_stops_answering_refuses_requests_that_open_with_503() {
        let up = store_up("redis://127.0.0.1:6379", "the test Redis").await;
        assert!(
            up || std::env::var_os("CI").is_none(),
            "the test Redis is required in CI"
        );
        if !up {
            return;
        }
        health::init_metrics();
        let link = Link::start("127.0.0.1:6379", 1).await;
        let (tp, tp_hits) = upstream(true).await;
        let net = format!("testnet-handler-replay-cut-{}", Uuid::new_v4().simple());
        let mut config = config(&net, &link.url, "127.0.0.1:1", &tp);
        config.redis_op_timeout_ms = 300;
        let cache = own_store_cache(&config)
            .await
            .with_unavailable_fallback(false);
        let state = app_state(config, read_routes_origin(), cache);

        // While the store answers, a request is admitted.
        let (inner_status, _, body) =
            post(&state, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!(inner_status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1);

        link.cut();
        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, _, _) = seal(&key_config, &third_party_write(&Uuid::new_v4().to_string()));
        let mut bad_request = None;
        for (what, bytes) in malformed(&sealed) {
            let (status, headers, body) = post_outer(&state, bytes).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
            let seen = bad_request.get_or_insert_with(|| (headers.clone(), body.clone()));
            assert_eq!(seen, &(headers, body), "{what}: the same 400");
        }
        let (status, _, body) = post_outer(&state, sealed).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(body, b"Replay protection unavailable");
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1, "nothing more upstream");
    }

    /// A coinbase alias through the OHTTP handler: answered by its provider (the upstream gets
    /// the request it built, signed), after the replay check like every WRITE (the same sealed
    /// request again is refused and nothing more goes upstream); its availability document
    /// needs no upstream call.
    #[tokio::test]
    async fn a_coinbase_alias_is_answered_by_its_provider_after_the_replay_check() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, _) = upstream(false).await;
        let (cdp, seen) = coinbase::tests::stub_with(200, br#"{"token":"tok"}"#).await;
        let alias = coinbase::tests::ALIAS;
        let mut config = config(
            &format!("mainnet-handler-coinbase-{}", Uuid::new_v4().simple()),
            "redis://127.0.0.1:6379/1",
            &lwd,
            &tp,
        );
        config.backends_policy_default_allow = false;
        config.backends.insert(alias.to_string(), cdp.clone());
        config.backends_policy.insert(
            alias.to_string(),
            zodl_ohttp_integrations::coinbase::ROUTES
                .iter()
                .map(|(m, p)| (m.to_string(), p.to_string()))
                .collect(),
        );
        config.coinbase = coinbase::Integrations::from_entries(vec![coinbase::tests::entry(
            &cdp,
            "onramp-handler",
            true,
            true,
        )]);
        let origin = origin::OriginSettings::default();
        // Every route of the alias is a WRITE.
        for (method, path) in zodl_ohttp_integrations::coinbase::ROUTES {
            assert_eq!(
                origin
                    .replay_read_routes
                    .classify(false, alias, method, path),
                origin::RouteClass::Write,
                "{method} {path}"
            );
        }
        let cache = base_cache(&config, &origin, None).await;
        let state = app_state(config, origin, cache);
        let body = coinbase::tests::session("");
        let session = bhttp(
            "POST",
            alias,
            "/v1/session",
            "application/json",
            body.as_bytes(),
        );

        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) = seal(&key_config, &session);
        let (status, wire) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (inner_status, fields, answer) = open(&enc, &secret, &wire);
        assert_eq!(inner_status, 200, "{}", String::from_utf8_lossy(&answer));
        assert!(fields.contains("application/json"), "{fields}");
        let json: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        assert!(json["url"]
            .as_str()
            .unwrap()
            .starts_with("https://pay.coinbase.com/buy/select-asset?sessionToken=tok&"));
        {
            let seen = seen.lock();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].target, "/onramp/v1/token");
            let authorization = seen[0]
                .headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.clone())
                .unwrap();
            let host = cdp.strip_prefix("http://").unwrap();
            assert_eq!(
                coinbase::tests::claims(&authorization)["uri"],
                format!("POST {host}/onramp/v1/token")
            );
        }
        // The same sealed request again: a replay, refused before the provider.
        let (status, _) = post_sealed(&state, sealed).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(seen.lock().len(), 1, "a replay mints nothing");

        // An invalid address: the provider's fixed answer, nothing upstream.
        let bad = body.replace(
            "t1RwUkDxFKCydymAzBtTwHtVyH9Tvf6CiiL",
            "t1RwUkDxFKCydymAzBtTwHtVyH9Tvf6CiiM",
        );
        assert_ne!(bad, body);
        let (inner_status, _, answer) = post(
            &state,
            bhttp(
                "POST",
                alias,
                "/v1/session",
                "application/json",
                bad.as_bytes(),
            ),
        )
        .await;
        assert_eq!(
            (inner_status, answer.as_slice()),
            (400, &br#"{"error":"invalid_address"}"#[..])
        );
        // The availability document, from the configuration.
        let (inner_status, _, answer) = post(
            &state,
            bhttp("GET", alias, "/v1/availability", "application/json", b""),
        )
        .await;
        assert_eq!(inner_status, 200);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&answer).unwrap()["enabled"],
            true
        );
        // Another route: the policy answer.
        let (inner_status, _, answer) = post(
            &state,
            bhttp("POST", alias, "/onramp/v1/token", "application/json", b"{}"),
        )
        .await;
        assert_eq!(
            (inner_status, answer.as_slice()),
            (403, &b"policy denied"[..])
        );
        assert_eq!(seen.lock().len(), 1);
        assert_eq!(tp_hits.load(Ordering::SeqCst), 0);
    }

    /// A recording third-party backend: the path and query of every request it gets; it
    /// answers `/v1/fiat/map` with a list document (`USD`, `EUR`) and anything else `200 ok`.
    async fn quotes_backend() -> (String, Arc<parking_lot::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let recorded = seen.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let path = req
                                .uri()
                                .path_and_query()
                                .map(|pq| pq.as_str().to_string())
                                .unwrap_or_default();
                            let body: &'static [u8] = if path == "/v1/fiat/map" {
                                br#"{"data":[{"symbol":"USD"},{"symbol":"EUR"}]}"#
                            } else {
                                b"ok"
                            };
                            recorded.lock().push(path);
                            async move {
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Full::new(bytes::Bytes::from_static(body)),
                                ))
                            }
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(sock), service)
                    .await;
                });
            }
        });
        (backend, seen)
    }

    /// A handler state whose alias `quotes.example` (to `backend`) allows `GET` on `paths`,
    /// with `rules`, `THIRD_PARTY_CACHE_ROUTES` on `GET /v1/quotes` and a cap of one upstream
    /// call per hour.
    async fn quotes_state(
        network: &str,
        backend: &str,
        paths: &[&str],
        rules: query_rules::QueryRules,
    ) -> Arc<AppState> {
        let (lwd, _) = upstream(false).await;
        let mut config = config(network, "redis://127.0.0.1:6379/3", &lwd, backend);
        // An alias no other handler test uses: the variables set below are process-wide.
        config
            .backends
            .insert("quotes.example".to_string(), backend.to_string());
        config.backends_policy_default_allow = false;
        config.backends_policy.insert(
            "quotes.example".to_string(),
            paths
                .iter()
                .map(|p| ("GET".to_string(), p.to_string()))
                .collect(),
        );
        config.third_party_query_rules = rules;
        config
            .third_party_query_rules
            .validate(&config.backends, &config.backends_policy)
            .unwrap();
        let origin = origin::OriginSettings::default();
        let cache = base_cache(&config, &origin, None).await;
        // ThirdParty::from_env (in app_state) reads both variables.
        config_source::with_vars(
            [
                (
                    "THIRD_PARTY_CACHE_ROUTES",
                    "quotes.example=GET /v1/quotes@300",
                ),
                ("THIRD_PARTY_RATE_LIMITS", "quotes.example=1/3600s"),
            ],
            || app_state(config, origin, cache),
        )
    }

    /// `ohttp_third_party_cache_total` (hits + misses) and `ohttp_third_party_limited_total` of
    /// `quotes.example` on `network`.
    fn quotes_counters(network: &str) -> (f64, f64, f64) {
        let lookups = |result: &str| {
            counter(
                "ohttp_third_party_cache_total",
                &[
                    ("network", network),
                    ("authority", "quotes.example"),
                    ("result", result),
                ],
            )
        };
        let limited = counter(
            "ohttp_third_party_limited_total",
            &[("network", network), ("authority", "quotes.example")],
        );
        (lookups("hit"), lookups("miss"), limited)
    }

    /// `{from:}` through the OHTTP handler with the cache and a cap of one call: before the first
    /// fetch (no fallback) nothing is admitted; the list fetch itself neither uses the cache nor
    /// spends the cap; a value not in the list is refused before both; a value in it reaches the
    /// upstream and spends the cap.
    #[tokio::test]
    async fn a_value_source_list_is_checked_before_the_cache_and_the_cap() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (backend, seen) = quotes_backend().await;
        let network = format!("testnet-handler-qsources-{}", Uuid::new_v4().simple());
        let sources = query_value_sources::QueryValueSources::parse(
            "fiat=quotes.example GET /v1/fiat/map#/data/*/symbol@300",
        )
        .unwrap();
        let rules = query_rules::QueryRules::parse_with_sources(
            "quotes.example=GET /v1/quotes?convert={from:fiat}",
            sources.clone(),
        )
        .unwrap();
        let state = quotes_state(&network, &backend, &["/v1/quotes", "/v1/fiat/map"], rules).await;
        let get = |path: &str| bhttp("GET", "quotes.example", path, "application/json", b"");
        let denied =
            |(status, _, body): (u64, String, Vec<u8>)| status == 403 && body == b"policy denied";

        // Fail closed until the first accepted fetch.
        assert!(denied(post(&state, get("/v1/quotes?convert=USD")).await));
        assert!(seen.lock().is_empty());

        assert_eq!(
            sources.refresh(&state, "fiat").await,
            query_value_sources::Outcome::Ok
        );
        assert_eq!(*seen.lock(), vec!["/v1/fiat/map".to_string()]);
        assert_eq!(quotes_counters(&network), (0.0, 0.0, 0.0));

        for refused in ["JPY", "usd", "USD&x=1"] {
            let path = format!("/v1/quotes?convert={refused}");
            assert!(denied(post(&state, get(&path)).await), "{path}");
        }
        assert_eq!(quotes_counters(&network), (0.0, 0.0, 0.0));
        assert_eq!(seen.lock().len(), 1);

        // In the list: upstream once (a miss, the cap's one call), then the cache.
        let (status, _, body) = post(&state, get("/v1/quotes?convert=USD")).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        let (status, _, _) = post(&state, get("/v1/quotes?convert=USD")).await;
        assert_eq!(status, 200);
        assert_eq!(quotes_counters(&network), (1.0, 1.0, 0.0));
        // Under the suite of the requests (`post` seals to the classic key).
        for (kem, n) in [("x25519", 2.0), ("-", 0.0)] {
            assert_eq!(
                counter(
                    "ohttp_third_party_cache_total",
                    &[("network", &network), ("kem", kem)]
                ),
                n,
                "{kem}"
            );
        }
        // The other listed value is its own key; the cap is spent.
        let (status, _, _) = post(&state, get("/v1/quotes?convert=EUR")).await;
        assert_eq!(status, 429);
        assert_eq!(
            *seen.lock(),
            vec![
                "/v1/fiat/map".to_string(),
                "/v1/quotes?convert=USD".to_string()
            ]
        );
    }

    /// THIRD_PARTY_QUERY_RULES through the OHTTP handler, with a cached route and an upstream cap
    /// of one call: a refused query gets the inner 403 without reading or filling the cache and
    /// without spending the cap, so the allowed query after it still gets the upstream's 200 (a
    /// spent cap would answer 429), and the one after that is a cache hit.
    #[tokio::test]
    async fn a_refused_query_costs_no_cache_lookup_and_no_upstream_call() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (backend, seen) = quotes_backend().await;
        // A network of its own: fresh cache keys and metric series on every run.
        let network = format!("testnet-handler-qrules-{}", Uuid::new_v4().simple());
        let rules =
            query_rules::QueryRules::parse("quotes.example=GET /v1/quotes?symbol={in:ZEC|BTC}")
                .unwrap();
        let state = quotes_state(&network, &backend, &["/v1/quotes"], rules).await;
        assert_eq!(state.third_party.summary(), (1, 1));
        let get = |path: &str| bhttp("GET", "quotes.example", path, "application/json", b"");
        let cache_lookups = |result: &str| {
            counter(
                "ohttp_third_party_cache_total",
                &[
                    ("network", &network),
                    ("authority", "quotes.example"),
                    ("result", result),
                ],
            )
        };
        let limited = || {
            counter(
                "ohttp_third_party_limited_total",
                &[("network", &network), ("authority", "quotes.example")],
            )
        };

        for path in [
            "/v1/quotes?symbol=ETH",
            "/v1/quotes?symbol=ZEC&x=1",
            "/v1/quotes?symbol=zec",
            "/v1/quotes",
            "/v1/quotes?symbol=ETH",
        ] {
            let (status, _, body) = post(&state, get(path)).await;
            assert_eq!(
                (status, body.as_slice()),
                (403, &b"policy denied"[..]),
                "{path}"
            );
        }
        assert_eq!(
            cache_lookups("hit") + cache_lookups("miss"),
            0.0,
            "no cache lookup"
        );
        assert_eq!(limited(), 0.0);
        assert!(seen.lock().is_empty(), "{:?}", seen.lock());

        // The cap's one call is still there: the allowed query goes upstream (a miss), then is
        // served from the cache.
        let (status, _, body) = post(&state, get("/v1/quotes?symbol=ZEC")).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!((cache_lookups("hit"), cache_lookups("miss")), (0.0, 1.0));
        let (status, _, body) = post(&state, get("/v1/quotes?symbol=ZEC")).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!((cache_lookups("hit"), cache_lookups("miss")), (1.0, 1.0));
        assert_eq!(*seen.lock(), vec!["/v1/quotes?symbol=ZEC".to_string()]);

        // Refused queries stay refused, with the cap now spent and an entry in the cache.
        let (status, _, body) = post(&state, get("/v1/quotes?symbol=ETH")).await;
        assert_eq!((status, body.as_slice()), (403, &b"policy denied"[..]));
        // The other admitted value is its own cache key; the spent cap answers it.
        let (status, _, _) = post(&state, get("/v1/quotes?symbol=BTC")).await;
        assert_eq!(status, 429);
        assert_eq!(limited(), 1.0);
        assert_eq!(seen.lock().len(), 1);
    }

    /// `async-reads`, `REPLAY_PEER_FAIL_CLOSED_WRITES=0` (an unreachable hub tolerated).
    #[tokio::test]
    async fn async_reads_refuses_an_unlisted_one_sided_write_and_admits_a_listed_one() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let config = config(
            "testnet-handler-async",
            "redis://127.0.0.1:6379/2",
            &lwd,
            &tp,
        );
        let origin = origin_env("async-reads", false);
        let cache = base_cache(&config, &origin, PEER_WAIT).await;
        check_case(
            app_state(config, origin, cache),
            &["peer_tolerated"],
            tp_hits,
            lwd_hits,
        )
        .await;
    }

    /// A fake peer store: `SET ... NX` / `XX` on a set of keys, `WAIT` acknowledged by one
    /// replica, anything else `+OK` (`PING`: `+PONG`). Whole RESP commands, pipelines included.
    async fn acking_store() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let keys = Arc::new(std::sync::Mutex::new(
            std::collections::HashSet::<String>::new(),
        ));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let keys = keys.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = vec![0u8; 8192];
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        while let Some((args, used)) = resp_command(&buf) {
                            buf.drain(..used);
                            let name = args.first().map(|a| a.to_ascii_uppercase());
                            let has =
                                |w: &str| args.iter().skip(3).any(|a| a.eq_ignore_ascii_case(w));
                            let reply: Vec<u8> = match name.as_deref() {
                                Some("PING") => b"+PONG\r\n".to_vec(),
                                Some("WAIT") => b":1\r\n".to_vec(),
                                Some("ROLE") => b"*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n".to_vec(),
                                Some("SET") if args.len() > 1 => {
                                    let mut k = keys.lock().unwrap();
                                    let key = args[1].clone();
                                    if has("NX") {
                                        if k.insert(key) {
                                            b"+OK\r\n".to_vec()
                                        } else {
                                            b"$-1\r\n".to_vec()
                                        }
                                    } else if has("XX") && !k.contains(&key) {
                                        b"$-1\r\n".to_vec()
                                    } else {
                                        k.insert(key);
                                        b"+OK\r\n".to_vec()
                                    }
                                }
                                Some("GET") => b"$-1\r\n".to_vec(),
                                _ => b"+OK\r\n".to_vec(),
                            };
                            if sock.write_all(&reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        format!("redis://{addr}")
    }

    /// A store that answers every SET with an error (as one whose reply was lost would leave the
    /// caller): PING and ROLE as a primary, anything else +OK.
    async fn erroring_store() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = vec![0u8; 8192];
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        while let Some((args, used)) = resp_command(&buf) {
                            buf.drain(..used);
                            let reply: &[u8] =
                                match args.first().map(|a| a.to_ascii_uppercase()).as_deref() {
                                    Some("PING") => b"+PONG\r\n",
                                    Some("ROLE") => b"*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n",
                                    Some("SET") => b"-ERR no verdict\r\n",
                                    _ => b"+OK\r\n",
                                };
                            if sock.write_all(reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        format!("redis://{addr}")
    }

    /// One whole RESP command (an array of bulk strings) at the start of `buf`, and its length.
    fn resp_command(buf: &[u8]) -> Option<(Vec<String>, usize)> {
        let line = |at: usize| -> Option<(&[u8], usize)> {
            let p = buf.get(at..)?.windows(2).position(|w| w == b"\r\n")?;
            Some((&buf[at..at + p], at + p + 2))
        };
        let (head, mut at) = line(0)?;
        let count: usize = std::str::from_utf8(head.get(1..)?).ok()?.parse().ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let (len, next) = line(at)?;
            let len: usize = std::str::from_utf8(len.get(1..)?).ok()?.parse().ok()?;
            let end = next + len;
            if buf.len() < end + 2 {
                return None;
            }
            args.push(String::from_utf8_lossy(&buf[next..end]).into_owned());
            at = end + 2;
        }
        Some((args, at))
    }

    /// `sync` mode with a reachable peer and REPLAY_PEER_FAIL_CLOSED=1: a WRITE that is not on
    /// REPLAY_ONE_SIDED_WRITE_ROUTES runs once both stores took its nonce (and, with the peer
    /// replica wait, the peer acknowledged it), and reaches its upstream exactly once (the same
    /// encapsulated request again is a replay).
    async fn strict_write_runs_once(
        network: &str,
        security: &str,
        peer: &str,
        peer_wait: Option<cache::WriteWaitConfig>,
    ) {
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, _) = upstream(false).await;
        let config = config(network, security, &lwd, &tp);
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv {
            peer_urls: Some(peer),
            // The test Redis is shared with tests that slow it down on purpose.
            peer_timeout_ms: Some("5000"),
            peer_mode: Some("sync"),
            peer_fail_closed: Some("1"),
            peer_fail_closed_writes: Some("1"),
            ..origin::RawOriginEnv::default()
        })
        .unwrap();
        let cache = base_cache(&config, &origin, peer_wait).await;
        if peer_wait.is_some() {
            // The peer WAIT connections open in the background.
            let peers = cache.replay_peers().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while peers.wait_conns_open().contains(&0) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "peer WAIT connections"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        let state = app_state(config, origin, cache);
        let nonce = Uuid::new_v4().to_string();
        let inner = bhttp(
            "POST",
            "api.example.com",
            "/v1/send",
            "application/json",
            format!("{{\"n\":\"{nonce}\"}}").as_bytes(),
        );
        let key_config = state.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) = seal(&key_config, &inner);
        let (status, wire) = post_sealed(&state, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (inner_status, _, body) = open(&enc, &secret, &wire);
        assert_eq!(inner_status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body, b"ok");
        assert_eq!(tp_hits.load(Ordering::SeqCst), 1);
        let (status, _) = post_sealed(&state, sealed).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "the same request again is a replay"
        );
        assert_eq!(
            tp_hits.load(Ordering::SeqCst),
            1,
            "upstream reached exactly once"
        );
    }

    /// Without the peer replica wait (the test Redis has no replica).
    #[tokio::test]
    async fn a_strict_write_with_both_stores_up_runs_once() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        strict_write_runs_once(
            "testnet-handler-strict",
            "redis://127.0.0.1:6379/4",
            "redis://127.0.0.1:6379/5",
            None,
        )
        .await;
    }

    /// With the peer replica wait on, against a peer store that acknowledges.
    #[tokio::test]
    async fn a_strict_write_acknowledged_at_the_peer_runs_once() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        let peer = acking_store().await;
        strict_write_runs_once(
            "testnet-handler-strict-wait",
            "redis://127.0.0.1:6379/6",
            &peer,
            PEER_WAIT,
        )
        .await;
    }

    /// `failover` mode with the peer fallback (the local replica wait on a primary with a
    /// replica: tests/failover/docker-compose.yml, `OHTTP_FAILOVER_REDIS=1`): the check of every
    /// WRITE at the peer gets no answer.
    #[tokio::test]
    async fn failover_mode_refuses_an_unlisted_one_sided_write_and_admits_a_listed_one() {
        if std::env::var("OHTTP_FAILOVER_REDIS").is_err() {
            eprintln!(
                "skipped: set OHTTP_FAILOVER_REDIS=1 with tests/failover/docker-compose.yml up"
            );
            return;
        }
        // tests/store_failover.rs swaps the two nodes while it runs (and may leave them swapped
        // if it is stopped), so ask them which is the primary.
        let security = format!("{}/3", crate::store::test_support::failover_roles().await.0);
        let security = security.as_str();
        assert!(store_up(security, "the failover test primary").await);
        assert!(store_up("redis://127.0.0.1:6379", "the test Redis").await);
        health::init_metrics();
        let (tp, tp_hits) = upstream(true).await;
        let (lwd, lwd_hits) = upstream(false).await;
        let config = config("testnet-handler-failover", security, &lwd, &tp);
        let origin = origin_env("failover", true);
        let wait = cache::WriteWaitConfig {
            replicas: 1,
            timeout_ms: 500,
        };
        let cache = base_cache(&config, &origin, PEER_WAIT)
            .await
            .with_write_wait(security, wait)
            .await
            .unwrap();
        check_case(
            app_state(config, origin, cache),
            &["check", "window"],
            tp_hits,
            lwd_hits,
        )
        .await;
    }

    /// A gateway that accepts forwarded WRITEs for `hub` (`WRITE_FORWARD_BIND_ADDR`, one
    /// forwarding secret `secret`): its URL.
    async fn forward_listener(hub: Arc<AppState>, secret: &str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secrets = config::parse_relay_secrets(&format!("origin-a={secret}")).unwrap();
        let app = Router::new()
            .route(
                write_forward::FORWARD_PATH,
                axum::routing::post(write_forward_handler),
            )
            .with_state(Arc::new(ForwardState {
                app: hub,
                secrets,
                require_tls: false,
                final_tx_hints: None,
            }));
        tokio::spawn(server::serve_http2(listener, app.into_make_service(), None));
        format!("http://{addr}")
    }

    /// `forward_listener` with its TLS listener (`WRITE_FORWARD_TLS`): its `https://` URL.
    async fn forward_listener_tls(
        hub: Arc<AppState>,
        secret: &str,
        tls: forward_tls::ServerTlsSettings,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secrets = config::parse_relay_secrets(&format!("origin-a={secret}")).unwrap();
        let require_tls = tls.mode == forward_tls::ListenerMode::Required;
        let tls = Arc::new(tls.load(&hub.config.network).unwrap());
        let app = Router::new()
            .route(
                write_forward::FORWARD_PATH,
                axum::routing::post(write_forward_handler),
            )
            .with_state(Arc::new(ForwardState {
                app: hub,
                secrets,
                require_tls,
                final_tx_hints: None,
            }));
        tokio::spawn(server::serve_http2(
            listener,
            app.into_make_service(),
            Some(tls),
        ));
        format!("https://{addr}")
    }

    /// `state` forwarding to the `https://` `url` with these TLS settings.
    fn forwarding_tls(
        state: Arc<AppState>,
        url: &str,
        secret: &str,
        tls: write_forward::RawClientTls<'_>,
    ) -> Arc<AppState> {
        let config = write_forward::ForwardConfig::parse_with_tls(
            Some(url),
            Some(secret),
            None,
            Some("5"),
            Some("60000"),
            tls,
        )
        .unwrap()
        .unwrap();
        let network = state.config.network.clone();
        let state = Arc::try_unwrap(state).ok().expect("not shared yet");
        Arc::new(AppState {
            write_forward: Some(Arc::new(
                write_forward::Forwarder::new(config, network).unwrap(),
            )),
            ..state
        })
    }

    /// `state` with `REPLAY_WRITE_FORWARD_URL=url` and the forwarding secret `secret`.
    fn forwarding(state: Arc<AppState>, url: &str, secret: &str) -> Arc<AppState> {
        forwarding_with(state, url, secret, "5")
    }

    /// `forwarding` with REPLAY_WRITE_FORWARD_TIMEOUT_SECS=`timeout_secs`.
    fn forwarding_with(
        state: Arc<AppState>,
        url: &str,
        secret: &str,
        timeout_secs: &str,
    ) -> Arc<AppState> {
        let config = write_forward::ForwardConfig::parse(
            Some(url),
            Some(secret),
            None,
            Some(timeout_secs),
            Some("60000"),
        )
        .unwrap()
        .unwrap();
        let network = state.config.network.clone();
        let state = Arc::try_unwrap(state).ok().expect("not shared yet");
        Arc::new(AppState {
            write_forward: Some(Arc::new(
                write_forward::Forwarder::new(config, network).unwrap(),
            )),
            ..state
        })
    }

    /// A security store of its own (`db`), no peers.
    async fn own_store_cache(config: &Config) -> cache::ResponseCache {
        cache::ResponseCache::connect(
            &config.redis_url,
            Some(&config.redis_security_url),
            config.network.clone(),
            "lwd.example.com".to_string(),
            config.redis_op_timeout_ms,
            config.max_block_range,
            &config.backends_policy,
        )
        .await
        .unwrap()
    }

    const LIGHTD_INFO: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo";

    fn read_routes_origin() -> origin::OriginSettings {
        let routes = format!("lwd=POST {LIGHTD_INFO}");
        origin::OriginSettings::parse_env(origin::RawOriginEnv {
            read_routes: Some(&routes),
            ..origin::RawOriginEnv::default()
        })
        .unwrap()
    }

    fn send_tx(nonce: &str) -> Vec<u8> {
        let mut raw = vec![0x0a, nonce.len() as u8];
        raw.extend_from_slice(nonce.as_bytes());
        let mut grpc = vec![0u8, 0, 0, 0, raw.len() as u8];
        grpc.extend_from_slice(&raw);
        bhttp(
            "POST",
            "lwd.example.com",
            SEND_TX,
            "application/grpc",
            &grpc,
        )
    }

    fn third_party_write(nonce: &str) -> Vec<u8> {
        bhttp(
            "POST",
            "api.example.com",
            "/v1/send",
            "application/json",
            format!("{{\"n\":\"{nonce}\"}}").as_bytes(),
        )
    }

    /// What a lightwalletd mock sends besides the answer itself: names and values that must
    /// never reach the Client.
    const LEAKY_NAMES: [&str; 7] = [
        "server",
        "x-foo",
        "grpc-x-custom",
        "date",
        "x-backend-trailer",
        "grpc-x-trailer",
        "grpc-status-details-bin",
    ];
    const LEAKY_VALUES: [&str; 4] = [
        "10.20.30.40",
        "/var/lib/lightwalletd",
        "node-7",
        "backend/9.9",
    ];
    const LEAKY_MESSAGE: &str = "dial tcp 10.20.30.40:9067: open /var/lib/lightwalletd/db: node-7";

    /// A lightwalletd (h2c) that answers every call with extra head fields (`server`, `x-foo`,
    /// a custom `grpc-*`, `date`) and extra trailers: `GetLightdInfo` with one data frame and
    /// `grpc-status: 13` whose message names an address and a path, `GetLatestTreeState`
    /// trailers-only with `grpc-status: 5` and such a message in the head, `GetTreeState` with
    /// a data frame and `grpc-status: 0` (plus a message of its own), `GetLatestBlock` with a
    /// data frame and no trailers, `GetTransaction` with an unknown-transaction error (three
    /// backend phrasings, chosen by the request's length). Counts the `GetTreeState` calls.
    async fn leaky_lwd(answer: &'static [u8]) -> (String, Arc<AtomicUsize>) {
        use hyper::body::Frame;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let tree_state_calls = Arc::new(AtomicUsize::new(0));
        let calls = tree_state_calls.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let calls = calls.clone();
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let path = req.uri().path().to_string();
                        if path.ends_with("/GetTreeState") {
                            calls.fetch_add(1, Ordering::SeqCst);
                        }
                        async move {
                            use http_body_util::BodyExt;
                            let request = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();
                            let mut head = hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("server", "backend/9.9 node-7")
                                .header("x-foo", "10.20.30.40")
                                .header("grpc-x-custom", "node-7")
                                .header("date", "Mon, 01 Jan 2024 00:00:00 GMT");
                            let mut trailers = hyper::HeaderMap::new();
                            trailers.insert("x-backend-trailer", "node-7".parse().unwrap());
                            trailers.insert("grpc-x-trailer", "10.20.30.40".parse().unwrap());
                            trailers.insert(
                                "grpc-status-details-bin",
                                "CA0SBm5vZGUtNw".parse().unwrap(),
                            );
                            let mut frame = vec![0u8, 0, 0, 0, answer.len() as u8];
                            frame.extend_from_slice(answer);
                            let frames = if path.ends_with("/GetTransaction") {
                                // An unknown transaction, as backends answer it: UNKNOWN
                                // with the node's sentence, INTERNAL with a text of its own,
                                // UNKNOWN percent-encoded (chosen by the request's length).
                                let (code, message) = match request.len() {
                                    7 => ("13", "transaction 7f7f not found on node-7 at 10.20.30.40"),
                                    8 => ("2", "Transaction%20not%20found%20on%20node-7%2010.20.30.40"),
                                    _ => ("2", "-5: No such mempool or blockchain transaction. Use gettransaction for wallet transactions. (node-7 10.20.30.40)"),
                                };
                                trailers.insert("grpc-status", code.parse().unwrap());
                                trailers.insert("grpc-message", message.parse().unwrap());
                                vec![Frame::trailers(trailers)]
                            } else if path.ends_with("/GetLatestBlock") {
                                // An answer without trailers: the gateway adds its own status.
                                vec![Frame::data(bytes::Bytes::from(frame))]
                            } else if path.ends_with("/GetLatestTreeState") {
                                head = head
                                    .header("grpc-status", "5")
                                    .header("grpc-message", LEAKY_MESSAGE);
                                vec![]
                            } else if path.ends_with("/GetTreeState") {
                                trailers.insert("grpc-status", "0".parse().unwrap());
                                trailers.insert(
                                    "grpc-message",
                                    "served by node-7 at 10.20.30.40".parse().unwrap(),
                                );
                                vec![
                                    Frame::data(bytes::Bytes::from(frame)),
                                    Frame::trailers(trailers),
                                ]
                            } else {
                                trailers.insert("grpc-status", "13".parse().unwrap());
                                trailers.insert("grpc-message", LEAKY_MESSAGE.parse().unwrap());
                                vec![
                                    Frame::data(bytes::Bytes::from(frame)),
                                    Frame::trailers(trailers),
                                ]
                            };
                            let body = http_body_util::StreamBody::new(futures_util::stream::iter(
                                frames.into_iter().map(Ok::<_, std::convert::Infallible>),
                            ));
                            Ok::<_, std::convert::Infallible>(head.body(body).unwrap())
                        }
                    },
                );
                tokio::spawn(async move {
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(sock), service)
                    .await;
                });
            }
        });
        (addr, tree_state_calls)
    }

    /// Store `body`'s answer to `path` in the response cache as a gateway before the
    /// `upstream_meta` rules stored it: every head field the old filter kept, every trailer,
    /// a status-0 message and `grpc-status-details-bin`.
    async fn store_legacy_answer(state: &Arc<AppState>, path: &str, request: &[u8], body: &[u8]) {
        let cache = state.cache.as_ref().unwrap();
        let cache::CacheLookup::Miss(ticket) = cache
            .lookup(
                "POST",
                "application/grpc",
                path,
                &[],
                request,
                &state.cache_get_semaphore,
            )
            .await
        else {
            panic!("a miss for a new request");
        };
        let field = |n: &str, v: &str| (n.to_string(), v.to_string());
        let legacy = ohttp::InnerResponse {
            status: 200,
            headers: vec![
                field("content-type", "application/grpc"),
                field("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
                field("grpc-x-custom", "node-7"),
                field("x-backend-trailer", "node-7"),
                field("grpc-status", "0"),
                field("grpc-message", "served by node-7 at 10.20.30.40"),
                field("grpc-status-details-bin", "CA0SBm5vZGUtNw"),
            ],
            body: body.to_vec(),
        };
        cache.store(ticket, &legacy.encode()).await;
    }

    /// A `GetTreeState` by a random block hash (cached as it is, no chain needed): the gRPC
    /// request body.
    fn tree_state_by_hash() -> Vec<u8> {
        let mut by_hash = vec![0x12, 32];
        by_hash.extend_from_slice(Uuid::new_v4().as_bytes());
        by_hash.extend_from_slice(Uuid::new_v4().as_bytes());
        let mut request = vec![0, 0, 0, 0, by_hash.len() as u8];
        request.extend_from_slice(&by_hash);
        request
    }

    /// The decrypted inner response's fields carry none of the mock's extra metadata.
    fn assert_no_upstream_metadata(fields: &str, what: &str) {
        for line in fields.lines() {
            let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
            assert!(
                !LEAKY_NAMES.contains(&name.as_str()),
                "{what}: {line}\n{fields}"
            );
        }
        for value in LEAKY_VALUES {
            assert!(!fields.contains(value), "{what}: {value}\n{fields}");
        }
    }

    /// Lightwalletd's own response metadata never reaches the Client: of the head only
    /// `content-type` and the gRPC fields, of the trailers only the gRPC status fields, the
    /// upstream's `grpc-message` replaced by a fixed text per status (trailers and a
    /// trailers-only head alike), and the same on a cache hit as on the fresh call.
    #[tokio::test]
    async fn lightwalletd_metadata_never_reaches_the_client() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        const ANSWER: &[u8] = b"\x0a\x04tree";
        let (lwd, tree_state_calls) = leaky_lwd(ANSWER).await;
        let config = config(
            "testnet-upstream-meta",
            "redis://127.0.0.1:6379/1",
            &lwd,
            "http://127.0.0.1:1",
        );
        let cache = own_store_cache(&config).await;
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv::default()).unwrap();
        let state = app_state(config, origin, cache);
        let rpc = |name: &str, body: &[u8]| {
            bhttp(
                "POST",
                "lwd.example.com",
                &format!("/cash.z.wallet.sdk.rpc.CompactTxStreamer/{name}"),
                "application/grpc",
                body,
            )
        };

        // An error in the trailers.
        let (status, fields, _) = post(&state, rpc("GetLightdInfo", &[0, 0, 0, 0, 0])).await;
        assert_eq!(status, 200);
        assert_no_upstream_metadata(&fields, "GetLightdInfo");
        assert!(fields.contains("grpc-status: 13\n"), "{fields}");
        assert!(fields.contains("grpc-message: internal\n"), "{fields}");

        // An unknown transaction: its status code, and only the phrases wallets match on.
        for (request, code, message) in [
            (
                vec![0u8, 0, 0, 0, 0],
                "2",
                "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
            ),
            (vec![0, 0, 0, 0, 2, 0x0a, 0], "13", "not found"),
            (vec![0, 0, 0, 0, 3, 0x0a, 1, 7], "2", "Transaction not found"),
        ] {
            let (status, fields, _) = post(&state, rpc("GetTransaction", &request)).await;
            assert_eq!(status, 200);
            assert_no_upstream_metadata(&fields, "GetTransaction");
            assert!(fields.contains(&format!("grpc-status: {code}\n")), "{fields}");
            assert!(
                fields.contains(&format!("grpc-message: {message}\n")),
                "{fields}"
            );
        }

        // An error in a trailers-only head.
        let (status, fields, body) =
            post(&state, rpc("GetLatestTreeState", &[0, 0, 0, 0, 0])).await;
        assert_eq!(status, 200);
        assert!(body.is_empty());
        assert_no_upstream_metadata(&fields, "GetLatestTreeState");
        assert!(fields.contains("grpc-status: 5\n"), "{fields}");
        assert!(fields.contains("grpc-message: not found\n"), "{fields}");

        // A success, fresh and then from the cache (`GetTreeState` by hash: stored as it is).
        let request = tree_state_by_hash();
        let mut want_body = vec![0u8, 0, 0, 0, ANSWER.len() as u8];
        want_body.extend_from_slice(ANSWER);
        let (status, fields, body) = post(&state, rpc("GetTreeState", &request)).await;
        assert_eq!((status, &body), (200, &want_body));
        assert_eq!(tree_state_calls.load(Ordering::SeqCst), 1);
        assert_no_upstream_metadata(&fields, "GetTreeState");
        assert!(fields.contains("grpc-status: 0\n"), "{fields}");
        assert!(!fields.contains("grpc-message"), "{fields}");
        let mut hit = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let before = tree_state_calls.load(Ordering::SeqCst);
            let answer = post(&state, rpc("GetTreeState", &request)).await;
            if tree_state_calls.load(Ordering::SeqCst) == before {
                hit = Some(answer);
                break;
            }
        }
        let (status, fields, body) = hit.expect("a cache hit");
        assert_eq!((status, &body), (200, &want_body));
        assert_no_upstream_metadata(&fields, "GetTreeState (cache hit)");
        assert!(fields.contains("grpc-status: 0\n"), "{fields}");
        assert!(!fields.contains("grpc-message"), "{fields}");

        // An answer stored before these rules: returned under them.
        let request = tree_state_by_hash();
        const TREE_STATE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState";
        store_legacy_answer(&state, TREE_STATE, &request, &want_body).await;
        let calls = tree_state_calls.load(Ordering::SeqCst);
        let (status, fields, body) = post(&state, rpc("GetTreeState", &request)).await;
        assert_eq!(
            tree_state_calls.load(Ordering::SeqCst),
            calls,
            "a cache hit"
        );
        assert_eq!((status, &body), (200, &want_body));
        assert_no_upstream_metadata(&fields, "GetTreeState (stored before)");
        assert!(fields.contains("grpc-status: 0\n"), "{fields}");
        assert!(!fields.contains("grpc-message"), "{fields}");
    }

    /// The plaintext proxy mode (MODE=proxy) with the response cache: an answer stored before
    /// the `upstream_meta` rules is returned under them, a fresh answer keeps the gateway's own
    /// message, and an error the gateway cannot forward is a fixed text.
    #[tokio::test]
    async fn the_proxy_mode_returns_no_lightwalletd_metadata() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        const ANSWER: &[u8] = b"\x0a\x04tree";
        let (lwd, tree_state_calls) = leaky_lwd(ANSWER).await;
        let mut config = config(
            "testnet-upstream-meta-proxy",
            "redis://127.0.0.1:6379/1",
            &lwd,
            "http://127.0.0.1:1",
        );
        config.mode = "proxy".to_string();
        let cache = own_store_cache(&config).await;
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv::default()).unwrap();
        let state = app_state(config, origin, cache);
        let call = |state: Arc<AppState>, name: &'static str, body: Vec<u8>| async move {
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/cash.z.wallet.sdk.rpc.CompactTxStreamer/{name}"))
                .header("host", "lwd.example.com")
                .header("content-type", "application/grpc")
                .body(Body::from(body))
                .unwrap();
            let response = proxy::proxy_handler(State(state), request)
                .await
                .into_response();
            let status = response.status();
            let fields: String = response
                .headers()
                .iter()
                .map(|(k, v)| format!("{k}: {}\n", v.to_str().unwrap_or("")))
                .collect();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, fields, body.to_vec())
        };
        let mut want_body = vec![0u8, 0, 0, 0, ANSWER.len() as u8];
        want_body.extend_from_slice(ANSWER);

        // Stored before: returned under the rules.
        let request = tree_state_by_hash();
        const TREE_STATE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState";
        store_legacy_answer(&state, TREE_STATE, &request, &want_body).await;
        let (status, fields, body) = call(state.clone(), "GetTreeState", request).await;
        assert_eq!(tree_state_calls.load(Ordering::SeqCst), 0, "a cache hit");
        assert_eq!((status, &body), (StatusCode::OK, &want_body));
        assert_no_upstream_metadata(&fields, "proxy GetTreeState (stored before)");
        assert!(fields.contains("grpc-status: 0\n"), "{fields}");
        assert!(!fields.contains("grpc-message"), "{fields}");

        // Fresh, without trailers: the gateway's own message, unchanged.
        let (status, fields, _) = call(state.clone(), "GetLatestBlock", vec![0, 0, 0, 0, 0]).await;
        assert_eq!(status, StatusCode::OK);
        assert_no_upstream_metadata(&fields, "proxy GetLatestBlock");
        assert!(fields.contains("grpc-status: 13\n"), "{fields}");
        assert!(
            fields.contains("grpc-message: lightwalletd closed stream without grpc-status\n"),
            "{fields}"
        );

        // An error from the backend's trailers: the fixed text.
        let (status, fields, _) = call(state.clone(), "GetLightdInfo", vec![0, 0, 0, 0, 0]).await;
        assert_eq!(status, StatusCode::OK);
        assert_no_upstream_metadata(&fields, "proxy GetLightdInfo");
        assert!(fields.contains("grpc-message: internal\n"), "{fields}");

        // No answer at all: a fixed text, not the error.
        let mut down = state.config.clone();
        down.lwd_addr = "127.0.0.1:1".to_string();
        let cache = own_store_cache(&down).await;
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv::default()).unwrap();
        let down = app_state(down, origin, cache);
        let (status, _, body) = call(down, "GetLightdInfo", vec![0, 0, 0, 0, 0]).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::BAD_GATEWAY, &b"Bad Gateway"[..])
        );
        // The same without a response cache.
        let mut uncached = state.config.clone();
        uncached.lwd_addr = "127.0.0.1:1".to_string();
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv::default()).unwrap();
        let uncached = app_state_with(uncached, origin, None);
        let (status, _, body) = call(uncached, "GetLightdInfo", vec![0, 0, 0, 0, 0]).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::BAD_GATEWAY, &b"Bad Gateway"[..])
        );
    }

    struct Pair {
        hub: Arc<AppState>,
        read: Arc<AppState>,
        hub_tp: Arc<AtomicUsize>,
        hub_lwd: Arc<AtomicUsize>,
        tp: Arc<AtomicUsize>,
        lwd: Arc<AtomicUsize>,
    }

    /// The gateway at the hub store (security store db 7) and a read origin (db 8) forwarding
    /// its WRITEs there with `secret` (the hub accepts `forward-secret`), each with upstreams of
    /// its own; `url` replaces the hub's listener (an unreachable one).
    async fn pair(net: &str, secret: &str, url: Option<&str>) -> Pair {
        pair_with(net, secret, url, |_| {}).await
    }

    /// `pair` with `tweak` applied to both gateways' configuration.
    async fn pair_with(
        net: &str,
        secret: &str,
        url: Option<&str>,
        tweak: impl Fn(&mut Config),
    ) -> Pair {
        let (hub_tp_url, hub_tp) = upstream(true).await;
        let (hub_lwd_url, hub_lwd) = upstream(false).await;
        let mut hub_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &hub_tp_url);
        tweak(&mut hub_config);
        let hub_cache = own_store_cache(&hub_config).await;
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let listener = forward_listener(hub.clone(), "forward-secret").await;
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, lwd) = upstream(false).await;
        let mut read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        tweak(&mut read_config);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding(
            app_state(read_config, read_routes_origin(), read_cache),
            url.unwrap_or(&listener),
            secret,
        );
        Pair {
            hub,
            read,
            hub_tp,
            hub_lwd,
            tp,
            lwd,
        }
    }

    /// REPLAY_WRITE_FORWARD_URL: the read origin's WRITEs (third-party and SendTransaction) are
    /// run by the gateway at the hub store, whose sealed answer reaches the client unchanged;
    /// READs stay at the read origin; a nonce the hub store holds is refused as a peer replay.
    #[tokio::test]
    async fn a_read_origin_forwards_its_writes_to_the_gateway_at_the_hub_store() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward";
        let p = pair(net, "forward-secret", None).await;

        let n = Uuid::new_v4().to_string();
        let (status, _, body) = post(&p.read, third_party_write(&n)).await;
        assert_eq!(
            (status, body.as_slice()),
            (200, &b"ok"[..]),
            "the hub's answer"
        );
        assert_eq!(p.hub_tp.load(Ordering::SeqCst), 1, "run at the hub");
        assert_eq!(p.tp.load(Ordering::SeqCst), 0, "not at the read origin");
        assert_eq!(health::write_forwards(net, "answered"), 1);

        let (_, fields, body) = post(&p.read, send_tx(&n)).await;
        let answer = format!("{fields}{}", String::from_utf8_lossy(&body));
        assert!(p.hub_lwd.load(Ordering::SeqCst) >= 1, "{answer}");
        assert_eq!(p.lwd.load(Ordering::SeqCst), 0, "{answer}");
        assert_eq!(health::write_forwards(net, "answered"), 2);
        // Counted once per side, told apart: the read origin's `forwarded`, the receiving
        // gateway's own outcome under mode="forwarded".
        assert_eq!(
            counter(
                "ohttp_requests_total",
                &[("network", net), ("status", "forwarded"), ("mode", "ohttp")]
            ),
            2.0
        );
        assert!(
            counter(
                "ohttp_requests_total",
                &[("network", net), ("mode", "forwarded")]
            ) >= 2.0
        );
        // The receiving gateway's series carry the forwarding secret's name; the read origin
        // (no relay secrets) counts `-`.
        assert_eq!(
            counter(
                "ohttp_requests_total",
                &[("network", net), ("mode", "forwarded")]
            ),
            counter(
                "ohttp_requests_total",
                &[
                    ("network", net),
                    ("mode", "forwarded"),
                    ("relay", "origin-a")
                ]
            )
        );
        assert_eq!(
            counter(
                "ohttp_requests_total",
                &[("network", net), ("status", "forwarded"), ("relay", "-")]
            ),
            2.0
        );
        // So are their decapsulations: at the receiving gateway under the forwarding secret's
        // name, at the read origin under `-`.
        assert_eq!(
            decapsulations(&[("network", net), ("relay", "origin-a")]),
            2
        );
        assert_eq!(decapsulations(&[("network", net), ("relay", "-")]), 2);
        assert_eq!(decapsulations(&[("network", net)]), 4);
        // Both sides label the WRITEs with the suite of the request (`post` seals to the classic
        // key): the read origin's forwards and forward stage, the receiving gateway's upstream
        // calls and SendTransaction outcome; nothing under `-`.
        for (kem, n) in [("x25519", 2.0), ("-", 0.0)] {
            assert_eq!(
                counter(
                    "ohttp_write_forward_total",
                    &[("network", net), ("result", "answered"), ("kem", kem)]
                ),
                n,
                "{kem}"
            );
            assert_eq!(
                health::write_stage_samples(&[
                    ("network", net),
                    ("stage", "forward"),
                    ("kem", kem)
                ]),
                n as u64,
                "{kem}"
            );
        }
        assert!(
            counter(
                "ohttp_upstream_requests_total",
                &[("network", net), ("kem", "x25519")]
            ) >= 1.0
        );
        assert_eq!(
            counter(
                "ohttp_upstream_requests_total",
                &[("network", net), ("kem", "-")]
            ),
            0.0
        );
        // The mock lightwalletd closes every connection: the receiving gateway counts the
        // SendTransaction as `no_answer`, under the request's suite.
        assert!(
            counter(
                "ohttp_send_tx_results_total",
                &[("network", net), ("relay", "origin-a"), ("kem", "x25519")]
            ) >= 1.0
        );
        assert_eq!(
            counter(
                "ohttp_send_tx_results_total",
                &[("network", net), ("relay", "origin-a"), ("kem", "-")]
            ),
            0.0
        );
        // The client's duration of both forwarded WRITEs, observed at the read origin only.
        let durations = |kem: &str| -> u64 {
            health::REGISTRY
                .gather()
                .iter()
                .filter(|f| f.name() == "ohttp_request_duration_seconds")
                .flat_map(|f| f.get_metric().iter())
                .filter(|m| {
                    health::label_value(m, "network").as_deref() == Some(net)
                        && health::label_value(m, "kem").as_deref() == Some(kem)
                })
                .map(|m| m.get_histogram().get_sample_count())
                .sum()
        };
        assert_eq!(durations("x25519"), 2);
        assert_eq!(durations("-"), 0);
        assert_eq!(
            counter(
                "ohttp_send_tx_results_total",
                &[("network", net), ("relay", "origin-a")]
            ),
            counter(
                "ohttp_send_tx_results_total",
                &[("network", net), ("relay", "origin-a"), ("kem", "x25519")]
            )
        );

        // A READ is decided and served at the read origin.
        let hub_lwd = p.hub_lwd.load(Ordering::SeqCst);
        let read = bhttp(
            "POST",
            "lwd.example.com",
            LIGHTD_INFO,
            "application/grpc",
            &[0, 0, 0, 0, 0],
        );
        post(&p.read, read).await;
        assert!(
            p.lwd.load(Ordering::SeqCst) >= 1,
            "the read origin's upstream"
        );
        assert_eq!(
            p.hub_lwd.load(Ordering::SeqCst),
            hub_lwd,
            "nothing forwarded"
        );
        assert_eq!(health::write_forwards(net, "answered"), 2);

        // The same Encapsulated Request first at the hub, then at the read origin (whose own
        // store has not seen it): the hub store holds the nonce, a replay.
        let key_config = p.read.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) = seal(&key_config, &third_party_write(&format!("{n}-again")));
        let (status, _) = post_sealed(&p.hub, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(p.hub_tp.load(Ordering::SeqCst), 2);
        let (status, wire) = post_sealed(&p.read, sealed).await;
        assert_eq!(status, StatusCode::OK, "an inner answer");
        let (inner, _, body) = open(&enc, &secret, &wire);
        assert_eq!(inner, 409, "{}", String::from_utf8_lossy(&body));
        assert_eq!(p.hub_tp.load(Ordering::SeqCst), 2, "not run again");
        assert_eq!(p.tp.load(Ordering::SeqCst), 0);
        assert_eq!(health::write_forwards(net, "replay"), 1);
        assert_eq!(health::write_stage_count(net, "forward", "answered"), 2);
        assert_eq!(
            health::write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("result", "replay"),
                ("backend", "api.example.com"),
                ("rpc", "other"),
            ]),
            1
        );
        // The forward stage tells the two kinds of WRITE apart: the light client server's
        // method name, and the third-party backend with its route label (`other`: this test's
        // policy has no entry for it). Never the request's own path.
        let forward_of = |backend: &str, rpc: &str| {
            health::write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("result", "answered"),
                ("backend", backend),
                ("rpc", rpc),
            ])
        };
        assert_eq!(forward_of("lwd", "SendTransaction"), 1);
        assert_eq!(forward_of("api.example.com", "other"), 1);
    }

    /// The forward stage's `backend` and `rpc` come from the configuration only: a third-party
    /// WRITE is labelled by the configured alias (whatever the case of the request's authority)
    /// or dynamic host source and by the method and pattern of the first configured rule that
    /// matches it (not the request's method, path or query); an authority the configuration does
    /// not know is `other`.
    #[tokio::test]
    async fn the_forward_stage_is_labelled_by_configured_names_only() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-labels";
        let p = pair_with(net, "forward-secret", None, |c| {
            c.backends_policy.insert(
                "api.example.com".to_string(),
                vec![("*".to_string(), "/v1/*".to_string())],
            );
            // A dynamic host source `labels` whose list serves `dyn.example.org` with the
            // routes `POST /round/*` (a dynamic host's class comes from its lists, and GET is the
            // only read route of the test source's list, so a POST is a WRITE), pointed at an
            // address nothing listens on (the request stays off the network).
            c.dynamic_hosts = dynamic_hosts::DynamicHosts::for_tests(
                "labels",
                "POST /round/*",
                &["https://dyn.example.org"],
                dynamic_hosts::Reserved::default(),
            );
            c.dynamic_hosts
                .redirect_unvalidated("dyn.example.org", "http://127.0.0.1:1");
        })
        .await;
        let n = Uuid::new_v4().to_string();
        let write = |authority: &str, path: &str, tag: &str| {
            bhttp(
                "POST",
                authority,
                path,
                "application/json",
                format!("{{\"n\":\"{n}-{tag}\"}}").as_bytes(),
            )
        };
        let (status, _, _) = post(&p.read, write("api.example.com", "/v1/send", "a")).await;
        assert_eq!(status, 200);
        // The alias in another case, a path with an id and a query: labelled by the configured
        // alias and rule (whatever the receiving gateway answers).
        post(
            &p.read,
            write("API.Example.COM", "/v1/accounts/0x1234abcd?id=987", "b"),
        )
        .await;
        // Not a configured authority: forwarded like any WRITE, labelled `other`.
        post(
            &p.read,
            write("unknown.example.org", "/v1/send/secret-id", "c"),
        )
        .await;
        // A host of the dynamic source, with an id and a query: the source's configured name
        // and its list's route, never the host or the path.
        post(&p.read, write("dyn.example.org", "/round/abc123?id=7", "d")).await;
        post(&p.read, send_tx(&n)).await;
        // All five were forwarded and answered by the receiving gateway.
        assert_eq!(health::write_forwards(net, "answered"), 5);

        let mut labels: Vec<(String, String)> =
            health::write_stage_series(&[("network", net), ("stage", "forward")])
                .iter()
                .map(|m| {
                    (
                        health::label_value(m, "backend").unwrap_or_default(),
                        health::label_value(m, "rpc").unwrap_or_default(),
                    )
                })
                .collect();
        labels.sort();
        labels.dedup();
        assert_eq!(
            labels,
            [
                ("api.example.com".to_string(), "* /v1/*".to_string()),
                ("dynamic:labels".to_string(), "POST /round/*".to_string()),
                ("lwd".to_string(), "SendTransaction".to_string()),
                ("other".to_string(), "other".to_string()),
            ],
            "only configured names, never the request's own authority, method, path or query"
        );
        assert_eq!(
            health::write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("result", "answered"),
                ("backend", "api.example.com"),
                ("rpc", "* /v1/*"),
            ]),
            2
        );
        // The unknown authority and the dynamic host were forwarded and the receiving gateway
        // answered them (with its own refusal or upstream error), each under its configured
        // names.
        for (backend, rpc) in [("other", "other"), ("dynamic:labels", "POST /round/*")] {
            assert_eq!(
                health::write_stage_samples(&[
                    ("network", net),
                    ("stage", "forward"),
                    ("result", "answered"),
                    ("backend", backend),
                    ("rpc", rpc),
                ]),
                1,
                "{backend} {rpc}"
            );
        }
        // The same pairs as the requests' own durations (ohttp_request_duration_seconds).
        let mut durations: Vec<(String, String)> = health::REGISTRY
            .gather()
            .into_iter()
            .filter(|f| f.name() == "ohttp_request_duration_seconds")
            .flat_map(|f| f.get_metric().to_vec())
            .filter(|m| health::label_value(m, "network").as_deref() == Some(net))
            .map(|m| {
                (
                    health::label_value(&m, "backend").unwrap_or_default(),
                    health::label_value(&m, "rpc").unwrap_or_default(),
                )
            })
            .collect();
        durations.sort();
        durations.dedup();
        assert_eq!(durations, labels);
        // The other stages keep empty `backend` and `rpc` labels.
        let local = health::write_stage_series(&[("network", net), ("stage", "local")]);
        assert!(!local.is_empty(), "the local stage ran");
        assert!(local
            .iter()
            .all(|m| health::label_value(m, "backend").as_deref() == Some("")
                && health::label_value(m, "rpc").as_deref() == Some("")));
    }

    /// A listener that requires TLS runs only requests its TLS path marked as carrying a
    /// verified client certificate: one without the mark (a serving path that forgot it), marked
    /// cleartext, or TLS without a verified certificate gets the lasting decline, whatever its
    /// forwarding secret; a verified TLS request with a wrong secret is refused as unauthorized.
    #[tokio::test]
    async fn a_required_tls_listener_runs_only_requests_marked_tls() {
        // No store needed: the gate comes before any.
        let net = "testnet-forward-tls-gate";
        let config = config(
            net,
            "redis://127.0.0.1:1/7",
            "127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        let origin = origin::OriginSettings::parse_env(origin::RawOriginEnv::default()).unwrap();
        let forward = Arc::new(ForwardState {
            app: app_state_with(config, origin, None),
            secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
            require_tls: true,
            final_tx_hints: None,
        });
        let call = |secret: &'static str, transport: Option<forward_tls::ForwardTransport>| {
            let forward = forward.clone();
            async move {
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(write_forward::SECRET_HEADER, secret.parse().unwrap());
                write_forward_handler(
                    State(forward),
                    transport.map(axum::Extension),
                    headers,
                    Body::from(vec![0u8; 64]),
                )
                .await
            }
        };
        use forward_tls::ForwardTransport;
        // The same answer with the right or a wrong secret: no oracle without a certificate.
        for secret in ["forward-secret", "wrong-secret"] {
            for transport in [
                None,
                Some(ForwardTransport::Cleartext),
                Some(ForwardTransport::Tls {
                    client_verified: false,
                }),
            ] {
                let response = call(secret, transport).await;
                assert_eq!(
                    response.status(),
                    StatusCode::FORBIDDEN,
                    "{secret} {transport:?}"
                );
                assert_eq!(
                    response
                        .headers()
                        .get(write_forward::DECLINE_HEADER)
                        .and_then(|v| v.to_str().ok()),
                    Some(write_forward::DECLINE_LASTING),
                    "{secret} {transport:?}"
                );
            }
        }
        // A verified TLS request with a wrong secret: refused as unauthorized.
        let response = call(
            "wrong-secret",
            Some(ForwardTransport::Tls {
                client_verified: true,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        // Marked TLS with a verified certificate: past both gates, to the request itself (not an
        // Encapsulated Request, no content type: 426).
        let response = call(
            "forward-secret",
            Some(ForwardTransport::Tls {
                client_verified: true,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UPGRADE_REQUIRED);
    }

    /// An `https://` REPLAY_WRITE_FORWARD_URL with a client certificate, to a listener with
    /// WRITE_FORWARD_TLS=required: the read origin's WRITEs are run by the gateway at the hub
    /// store over TLS (the forwarding secret still checked). A read origin whose client
    /// certificate that listener refuses decides its WRITEs itself, as with no connection, and
    /// never fails them closed; one still on cleartext gets a lasting decline and does the same.
    #[tokio::test]
    async fn writes_forwarded_over_tls_and_a_refused_certificate_is_decided_locally() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-tls";
        let pki = forward_tls::tests::pki();
        let (hub_tp_url, hub_tp) = upstream(true).await;
        let (hub_lwd_url, _) = upstream(false).await;
        let hub_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &hub_tp_url);
        let hub_cache = own_store_cache(&hub_config).await;
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let url = forward_listener_tls(
            hub.clone(),
            "forward-secret",
            forward_tls::ServerTlsSettings {
                mode: forward_tls::ListenerMode::Required,
                cert_file: pki.server.cert_file.clone(),
                key: Some(forward_tls::KeySecret::new(
                    write_forward::RECEIVER_KEY_SETTING,
                    &pki.server.key_b64,
                )),
                client_ca_file: pki.ca_file.clone(),
            },
        )
        .await;
        fn origin<'a>(
            pki: &'a forward_tls::tests::Pki,
            cert: Option<&'a forward_tls::tests::Leaf>,
        ) -> write_forward::RawClientTls<'a> {
            write_forward::RawClientTls {
                ca_file: Some(pki.ca_file.as_str()),
                server_name: Some("hub.test"),
                cert_file: cert.map(|c| c.cert_file.as_str()),
                key: cert.map(|c| c.key_b64.as_str()),
            }
        }
        /// A read origin of its own (upstreams, store db 8) forwarding to `url`: over TLS with
        /// `tls`, or in cleartext (`None`).
        async fn read_origin(
            net: &str,
            url: &str,
            tls: Option<write_forward::RawClientTls<'_>>,
        ) -> (Arc<AppState>, Arc<AtomicUsize>) {
            let (tp_url, tp) = upstream(true).await;
            let (lwd_url, _) = upstream(false).await;
            let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
            let read_cache = own_store_cache(&read_config).await;
            let state = app_state(read_config, read_routes_origin(), read_cache);
            let state = match tls {
                Some(tls) => forwarding_tls(state, url, "forward-secret", tls),
                None => forwarding(state, &url.replace("https://", "http://"), "forward-secret"),
            };
            (state, tp)
        }

        // A verified client certificate: run at the hub, answered through the read origin.
        let (read, tp) = read_origin(net, &url, Some(origin(&pki, Some(&pki.client)))).await;
        let n = Uuid::new_v4().to_string();
        let (status, _, body) = post(&read, third_party_write(&n)).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(hub_tp.load(Ordering::SeqCst), 1, "run at the hub");
        assert_eq!(tp.load(Ordering::SeqCst), 0);
        assert_eq!(health::write_forwards(net, "answered"), 1);
        let started = std::time::Instant::now();
        while health::write_forward_connections(net, "verified", "accepted") < 1 {
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            health::write_forward_connections(net, "verified", "accepted"),
            1
        );

        // No client certificate, and one of another authority: refused in the handshake, so
        // no connection; each read origin runs its WRITE itself.
        for (cert, label) in [(None, "missing"), (Some(&pki.client_other_ca), "invalid")] {
            let (read, tp) = read_origin(net, &url, Some(origin(&pki, cert))).await;
            let n = Uuid::new_v4().to_string();
            let (status, _, body) = post(&read, third_party_write(&n)).await;
            assert_eq!((status, body.as_slice()), (200, &b"ok"[..]), "{label}");
            assert_eq!(
                tp.load(Ordering::SeqCst),
                1,
                "{label}: run at the read origin"
            );
            // Counted by the listener's own task: waited for.
            let started = std::time::Instant::now();
            while health::write_forward_connections(net, label, "refused") < 1 {
                assert!(started.elapsed() < Duration::from_secs(5), "{label}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                health::write_forward_connections(net, label, "refused"),
                1,
                "{label}"
            );
        }
        assert_eq!(health::write_forwards(net, "connect"), 2);

        // Still on cleartext: a lasting decline, decided at the read origin.
        let (read, tp) = read_origin(net, &url, None).await;
        let n = Uuid::new_v4().to_string();
        let (status, _, _) = post(&read, third_party_write(&n)).await;
        assert_eq!(status, 200);
        assert_eq!(tp.load(Ordering::SeqCst), 1, "run at the read origin");
        assert_eq!(health::write_forwards(net, "declined"), 1);
        assert_eq!(
            hub_tp.load(Ordering::SeqCst),
            1,
            "nothing more ran at the hub"
        );
        // The same decline with another secret on that connection: nothing tells a right secret
        // from a wrong one without a certificate (both are counted as tls_required).
        let hub_status = |status: &str| {
            counter(
                "ohttp_requests_total",
                &[("network", net), ("mode", "forwarded"), ("status", status)],
            )
        };
        assert_eq!(hub_status("tls_required"), 1.0);
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding(
            app_state(read_config, read_routes_origin(), read_cache),
            &url.replace("https://", "http://"),
            "wrong-secret",
        );
        let n = Uuid::new_v4().to_string();
        let (status, _, _) = post(&read, third_party_write(&n)).await;
        assert_eq!(status, 200);
        assert_eq!(tp.load(Ordering::SeqCst), 1, "run at the read origin");
        assert_eq!(hub_status("unauthorized"), 0.0);
        assert_eq!(hub_status("tls_required"), 2.0);
        // Nothing failed closed.
        for result in ["timeout", "transport", "unclear"] {
            assert_eq!(health::write_forwards(net, result), 0, "{result}");
        }
    }

    /// Where the gateway at the hub store did not run the WRITE (no connection, a refused
    /// forwarding secret, a request it cannot open), the read origin decides it itself, as
    /// without forwarding; for the backoff afterwards without trying. A WRITE sent there that
    /// gets no answer in time fails closed, and nothing runs at the read origin.
    #[tokio::test]
    async fn a_write_the_hub_gateway_did_not_run_is_decided_locally_and_no_answer_fails_closed() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();

        let net = "testnet-forward-down";
        let p = pair(net, "forward-secret", Some("http://127.0.0.1:1")).await;
        let (status, _, body) = post(&p.read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(p.tp.load(Ordering::SeqCst), 1, "decided and run here");
        assert_eq!(health::write_forwards(net, "connect"), 1);
        // Not run there, decided here: the forward stage carries the request's labels too.
        assert_eq!(
            health::write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("result", "declined"),
                ("backend", "api.example.com"),
                ("rpc", "other"),
            ]),
            1
        );
        post(&p.read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!(p.tp.load(Ordering::SeqCst), 2);
        assert_eq!(
            health::write_forwards(net, "skipped"),
            1,
            "within the backoff"
        );
        assert_eq!(p.hub_tp.load(Ordering::SeqCst), 0);

        let net = "testnet-forward-secret";
        let p = pair(net, "wrong-secret", None).await;
        let (status, _, body) = post(&p.read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(p.tp.load(Ordering::SeqCst), 1);
        assert_eq!(p.hub_tp.load(Ordering::SeqCst), 0);
        assert_eq!(health::write_forwards(net, "declined"), 1);

        // The hub gateway with other keys cannot open the request: it answers 400 before its
        // replay check, so the nonce stays free and the read origin runs the WRITE itself.
        let net = "testnet-forward-keys";
        let (hub_tp_url, hub_tp) = upstream(true).await;
        let (hub_lwd_url, _) = upstream(false).await;
        let mut hub_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &hub_tp_url);
        hub_config.hpke_keys = vec![(1, format!("{:064x}", 0xb2u64))];
        let hub_cache = own_store_cache(&hub_config).await;
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let url = forward_listener(hub, "forward-secret").await;
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding(
            app_state(read_config, read_routes_origin(), read_cache),
            &url,
            "forward-secret",
        );
        let (status, _, body) = post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(tp.load(Ordering::SeqCst), 1, "run here");
        assert_eq!(hub_tp.load(Ordering::SeqCst), 0);
        assert_eq!(health::write_forwards(net, "declined_once"), 1);

        // The hub gateway's upstream never answers: the forwarded WRITE gets no answer within
        // REPLAY_WRITE_FORWARD_TIMEOUT_SECS and fails closed; the read origin runs nothing.
        let net = "testnet-forward-timeout";
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_url = format!("http://{}", silent.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = silent.accept().await {
                held.push(sock);
            }
        });
        let (hub_lwd_url, _) = upstream(false).await;
        let hub_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &silent_url);
        let hub_cache = own_store_cache(&hub_config).await;
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let url = forward_listener(hub, "forward-secret").await;
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding_with(
            app_state(read_config, read_routes_origin(), read_cache),
            &url,
            "forward-secret",
            "1",
        );
        let (status, _, body) = post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
        assert_eq!(tp.load(Ordering::SeqCst), 0, "nothing run here");
        assert_eq!(health::write_forwards(net, "timeout"), 1);
        // A WRITE that failed closed carries its request's labels too.
        assert_eq!(
            health::write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("result", "failed"),
                ("backend", "api.example.com"),
                ("rpc", "other"),
            ]),
            1
        );
    }

    /// The receiving gateway decides a forwarded WRITE at every store it checks itself, as a
    /// WRITE even where its own read routes would call it a READ: here a `sync`-mode peer that
    /// already holds the nonce makes it a replay, although the read origin's and the receiving
    /// gateway's own stores took it as new. A read origin that checks a second store is
    /// declined by a receiving gateway that does not.
    #[tokio::test]
    async fn a_forwarded_write_is_checked_at_the_receiving_gateways_stores() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-peer";
        let (hub_tp_url, hub_tp) = upstream(true).await;
        let (hub_lwd_url, _) = upstream(false).await;
        let hub_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &hub_tp_url);
        // The third-party POST is a READ by this gateway's own routes.
        let routes = format!("lwd=POST {LIGHTD_INFO};api.example.com=POST /v1/send");
        let hub_origin = origin::OriginSettings::parse_env(origin::RawOriginEnv {
            peer_urls: Some("redis://127.0.0.1:6379/10"),
            peer_mode: Some("sync"),
            peer_fail_closed: Some("1"),
            read_routes: Some(&routes),
            ..origin::RawOriginEnv::default()
        })
        .unwrap();
        let hub_cache = base_cache(&hub_config, &hub_origin, None).await;
        let hub = app_state(hub_config, hub_origin, hub_cache);
        assert!(receiver_checks_second_store(&hub));
        let url = forward_listener(hub, "forward-secret").await;
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding(
            app_state(read_config, read_routes_origin(), read_cache),
            &url,
            "forward-secret",
        );

        // Classified as a WRITE on both sides: the local stage is observed at each.
        let locals = health::write_stage_count(net, "local", "new");
        let (status, _, body) = post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(hub_tp.load(Ordering::SeqCst), 1);
        assert_eq!(health::write_stage_count(net, "local", "new"), locals + 2);

        let key_config = read.hpke.as_ref().unwrap().public_config();
        let (sealed, enc, secret) =
            seal(&key_config, &third_party_write(&Uuid::new_v4().to_string()));
        let key = format!(
            "replay:{net}:{}",
            hex::encode(sha2::Sha256::digest(&sealed))
        );
        let mut peer = crate::store_conn::manager(
            crate::store_conn::client("redis://127.0.0.1:6379/10").unwrap(),
        )
        .await
        .unwrap();
        let _: () = redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("EX")
            .arg(600)
            .query_async(&mut peer)
            .await
            .unwrap();
        let (status, wire) = post_sealed(&read, sealed).await;
        assert_eq!(status, StatusCode::OK);
        let (inner, _, body) = open(&enc, &secret, &wire);
        assert_eq!(inner, 409, "{}", String::from_utf8_lossy(&body));
        assert_eq!(hub_tp.load(Ordering::SeqCst), 1, "not run");
        assert_eq!(tp.load(Ordering::SeqCst), 0);
        assert_eq!(health::write_forwards(net, "replay"), 1);

        // A receiving gateway without a second store, asked by a read origin that has one.
        let (lone_tp_url, _) = upstream(true).await;
        let lone_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &lone_tp_url);
        let lone_cache = own_store_cache(&lone_config).await;
        let lone = app_state(lone_config, read_routes_origin(), lone_cache);
        assert!(!receiver_checks_second_store(&lone));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "content-type",
            ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
        );
        headers.insert(
            write_forward::SECRET_HEADER,
            "forward-secret".parse().unwrap(),
        );
        headers.insert(
            write_forward::REQUIRES_HEADER,
            "second-store".parse().unwrap(),
        );
        let response = write_forward_handler(
            State(Arc::new(ForwardState {
                app: lone,
                secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
                require_tls: false,
                final_tx_hints: None,
            })),
            None,
            headers,
            Body::from(vec![0u8; 64]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(write_forward::DECLINE_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(write_forward::DECLINE_LASTING)
        );
    }

    /// A receiving gateway whose own replay store answers without a verdict (its SET NX may have
    /// landed) marks its 503, and the read origin fails the WRITE closed instead of deciding it
    /// (it would find the request's own nonce and call it a replay). A receiving gateway whose
    /// replay peer is not connected declines for a lasting reason.
    #[tokio::test]
    async fn an_unclear_receiving_store_fails_closed_and_an_unready_receiver_declines() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-unclear";
        let (hub_tp_url, hub_tp) = upstream(true).await;
        let (hub_lwd_url, _) = upstream(false).await;
        let hub_config = config(net, &erroring_store().await, &hub_lwd_url, &hub_tp_url);
        let hub_cache = own_store_cache(&hub_config).await;
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let url = forward_listener(hub, "forward-secret").await;
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding(
            app_state(read_config, read_routes_origin(), read_cache),
            &url,
            "forward-secret",
        );
        let (status, _, body) = post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
        assert_eq!(tp.load(Ordering::SeqCst), 0);
        assert_eq!(hub_tp.load(Ordering::SeqCst), 0);
        assert_eq!(health::write_forwards(net, "unclear"), 1);
        // The next WRITE (another nonce) is decided here during the backoff.
        let (status, _, body) = post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(tp.load(Ordering::SeqCst), 1, "run here");
        assert_eq!(health::write_forwards(net, "skipped"), 1);

        // A sync-mode peer that is not connected: not ready.
        let net = "testnet-forward-unready";
        let (unready_tp, _) = upstream(true).await;
        let unready_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &unready_tp);
        let unready_origin = origin::OriginSettings::parse_env(origin::RawOriginEnv {
            peer_urls: Some(NO_PEER),
            peer_mode: Some("sync"),
            ..origin::RawOriginEnv::default()
        })
        .unwrap();
        let unready_cache = base_cache(&unready_config, &unready_origin, None).await;
        let unready = app_state(unready_config, unready_origin, unready_cache);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            write_forward::SECRET_HEADER,
            "forward-secret".parse().unwrap(),
        );
        let response = write_forward_handler(
            State(Arc::new(ForwardState {
                app: unready,
                secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
                require_tls: false,
                final_tx_hints: None,
            })),
            None,
            headers,
            Body::from(vec![0u8; 64]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(write_forward::DECLINE_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(write_forward::DECLINE_LASTING)
        );
    }

    /// An HTTP/2 server on `FORWARD_PATH` that records the requirements header of each request
    /// and answers `status` (no marker): a stand-in for a receiving gateway.
    async fn capture_listener(
        status: StatusCode,
    ) -> (String, Arc<parking_lot::Mutex<Vec<Option<String>>>>) {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let s = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            write_forward::FORWARD_PATH,
            axum::routing::post(move |headers: axum::http::HeaderMap| {
                let s = s.clone();
                async move {
                    s.lock().push(
                        headers
                            .get(write_forward::REQUIRES_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string),
                    );
                    status
                }
            }),
        );
        tokio::spawn(server::serve_http2(listener, app.into_make_service(), None));
        (format!("http://{addr}"), seen)
    }

    /// What a read origin states it requires: `replica-ack=N` from the hub's replica wait (an
    /// `async-reads` origin with a hub peer, as startup demands), nothing without one; the
    /// header reaches the receiving gateway. Three one-off declines in a row pause forwarding,
    /// and a URL that is not a receiving gateway (404) is a lasting decline.
    #[tokio::test]
    async fn a_read_origin_states_its_requirements_and_pauses_on_repeated_declines() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-requires";
        let hub_origin = || {
            origin::OriginSettings::parse_env(origin::RawOriginEnv {
                peer_urls: Some("redis://127.0.0.1:6379/9"),
                peer_mode: Some("async-reads"),
                ..origin::RawOriginEnv::default()
            })
            .unwrap()
        };
        let (tp_url, tp) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let config_a = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let with_wait = base_cache(&config_a, &hub_origin(), PEER_WAIT).await;
        assert_eq!(
            forward_requirements(&with_wait),
            vec![write_forward::Requirement::ReplicaAck(1)]
        );
        let without = base_cache(&config_a, &hub_origin(), None).await;
        assert!(forward_requirements(&without).is_empty());

        // The header on the wire; a one-off decline (503 without a marker) three times in a
        // row, then a pause.
        let (url, seen) = capture_listener(StatusCode::SERVICE_UNAVAILABLE).await;
        let read = forwarding(app_state(config_a, hub_origin(), with_wait), &url, "s");
        for _ in 0..4 {
            post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        }
        assert_eq!(
            seen.lock().first().cloned().flatten().as_deref(),
            Some("replica-ack=1")
        );
        assert_eq!(seen.lock().len(), 3, "the fourth was not forwarded");
        assert_eq!(health::write_forwards(net, "declined_once"), 3);
        assert_eq!(health::write_forwards(net, "skipped"), 1);
        // Each of them decided here instead: the hub's replica wait (no replica in the test
        // store) fails them closed, so nothing ran anywhere.
        assert_eq!(tp.load(Ordering::SeqCst), 0);

        // Not a receiving gateway at that URL: lasting at once.
        let net = "testnet-forward-404";
        let (url, seen) = capture_listener(StatusCode::NOT_FOUND).await;
        let (tp_url, _) = upstream(true).await;
        let config_b = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let cache_b = own_store_cache(&config_b).await;
        let read = forwarding(
            app_state(config_b, read_routes_origin(), cache_b),
            &url,
            "s",
        );
        post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        assert_eq!(seen.lock().len(), 1);
        assert_eq!(health::write_forwards(net, "declined"), 1);
        assert_eq!(health::write_forwards(net, "skipped"), 1);
    }

    /// A receiving gateway declines (lasting, no store asked) a WRITE whose stated replica
    /// requirement exceeds its own replica wait, or that states a requirement it does not
    /// know; one it meets goes on to the request itself (here a body it cannot open: 400).
    #[tokio::test]
    async fn a_receiving_gateway_declines_requirements_it_cannot_meet() {
        if !store_up("redis://127.0.0.1:6379", "the test Redis").await {
            return;
        }
        health::init_metrics();
        let net = "testnet-forward-meets";
        let (tp_url, _) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let security = "redis://127.0.0.1:6379/7";
        let hub_config = config(net, security, &lwd_url, &tp_url);
        let hub_cache = own_store_cache(&hub_config)
            .await
            .with_write_wait(
                security,
                cache::WriteWaitConfig {
                    replicas: 1,
                    timeout_ms: 50,
                },
            )
            .await
            .unwrap();
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let forward = Arc::new(ForwardState {
            app: hub,
            secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
            require_tls: false,
            final_tx_hints: None,
        });
        let ask = |requires: &'static str| {
            let forward = forward.clone();
            async move {
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(
                    "content-type",
                    ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ.parse().unwrap(),
                );
                headers.insert(
                    write_forward::SECRET_HEADER,
                    "forward-secret".parse().unwrap(),
                );
                headers.insert(write_forward::REQUIRES_HEADER, requires.parse().unwrap());
                let r =
                    write_forward_handler(State(forward), None, headers, Body::from(vec![0u8; 64]))
                        .await;
                let marker = r
                    .headers()
                    .get(write_forward::DECLINE_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                (r.status(), marker)
            }
        };
        let lasting = Some(write_forward::DECLINE_LASTING.to_string());
        assert_eq!(
            ask("replica-ack=2").await,
            (StatusCode::SERVICE_UNAVAILABLE, lasting.clone())
        );
        assert_eq!(
            ask("replica-ack=1,future-thing").await,
            (StatusCode::SERVICE_UNAVAILABLE, lasting)
        );
        assert_eq!(ask("replica-ack=1").await, (StatusCode::BAD_REQUEST, None));
    }

    /// The forwarded path costs one round trip between the gateways, not two: with the
    /// receiving listener on port `OHTTP_FORWARD_RTT_PORT` behind an added network delay (the
    /// test does not add it: e.g. `tc netem` on that port), the median time of a forwarded WRITE
    /// stays under `OHTTP_FORWARD_RTT_MAX_MS`. Skipped unless both are set.
    #[tokio::test]
    async fn a_forwarded_write_costs_one_round_trip() {
        let (Ok(port), Ok(max_ms)) = (
            std::env::var("OHTTP_FORWARD_RTT_PORT"),
            std::env::var("OHTTP_FORWARD_RTT_MAX_MS"),
        ) else {
            eprintln!("skipped: set OHTTP_FORWARD_RTT_PORT and OHTTP_FORWARD_RTT_MAX_MS");
            return;
        };
        let max_ms: u128 = max_ms.parse().unwrap();
        assert!(
            store_up("redis://127.0.0.1:6379", "the test Redis").await,
            "the latency test needs the test Redis"
        );
        health::init_metrics();
        let net = "testnet-forward-rtt";
        let (hub_tp_url, _) = upstream(true).await;
        let (hub_lwd_url, _) = upstream(false).await;
        let hub_config = config(net, "redis://127.0.0.1:6379/7", &hub_lwd_url, &hub_tp_url);
        let hub_cache = own_store_cache(&hub_config).await;
        let hub = app_state(hub_config, read_routes_origin(), hub_cache);
        let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        let secrets = config::parse_relay_secrets("origin-a=forward-secret").unwrap();
        let app = Router::new()
            .route(
                write_forward::FORWARD_PATH,
                axum::routing::post(write_forward_handler),
            )
            .with_state(Arc::new(ForwardState {
                app: hub,
                secrets,
                require_tls: false,
                final_tx_hints: None,
            }));
        tokio::spawn(server::serve_http2(listener, app.into_make_service(), None));
        let (tp_url, _) = upstream(true).await;
        let (lwd_url, _) = upstream(false).await;
        let read_config = config(net, "redis://127.0.0.1:6379/8", &lwd_url, &tp_url);
        let read_cache = own_store_cache(&read_config).await;
        let read = forwarding(
            app_state(read_config, read_routes_origin(), read_cache),
            &format!("http://127.0.0.1:{port}"),
            "forward-secret",
        );
        // Warm the pooled connection, then measure.
        post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
        let mut took = Vec::new();
        for _ in 0..20 {
            let started = Instant::now();
            let (status, _, _) = post(&read, third_party_write(&Uuid::new_v4().to_string())).await;
            assert_eq!(status, 200);
            took.push(started.elapsed().as_millis());
        }
        took.sort();
        eprintln!(
            "forwarded WRITE ms: p50={} p90={} all={took:?}",
            took[10], took[17]
        );
        assert!(
            took[10] < max_ms,
            "p50 {} ms >= {max_ms} ms: {took:?}",
            took[10]
        );
    }

    /// A fill of hinted transactions that records each txid and stores nothing.
    fn recording_fill(seen: Arc<std::sync::Mutex<Vec<[u8; 32]>>>) -> final_tx_hints::Fill {
        Arc::new(move |txid| {
            let seen = seen.clone();
            Box::pin(async move {
                seen.lock().unwrap().push(txid);
                "stored"
            })
        })
    }

    /// The hint route of the forwarded-WRITE listener takes txids only over TLS, with the
    /// forwarding secret and, where the listener requires one, a verified client certificate;
    /// it refuses a body of another shape, and answers 503 where hints are off.
    #[tokio::test]
    async fn final_tx_hints_are_taken_over_tls_with_the_secret_only() {
        health::init_metrics();
        let net = "testnet-final-tx-hint-handler";
        let seen = Arc::new(std::sync::Mutex::new(Vec::<[u8; 32]>::new()));
        let receiver =
            final_tx_hints::HintReceiver::spawn(recording_fill(seen.clone()), net.to_string(), 2);
        let forward = |require_tls: bool, hints: bool| {
            Arc::new(ForwardState {
                app: app_state_with(hybrid_config(net), origin_env("sync", true), None),
                secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
                require_tls,
                final_tx_hints: hints.then(|| receiver.clone()),
            })
        };
        let call = |forward: Arc<ForwardState>,
                    secret: &'static str,
                    transport: Option<forward_tls::ForwardTransport>,
                    body: Vec<u8>| async move {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(write_forward::SECRET_HEADER, secret.parse().unwrap());
            final_tx_hint_handler(
                State(forward),
                transport.map(axum::Extension),
                headers,
                Body::from(body),
            )
            .await
            .status()
            .as_u16()
        };
        let verified = Some(forward_tls::ForwardTransport::Tls {
            client_verified: true,
        });
        let unverified = Some(forward_tls::ForwardTransport::Tls {
            client_verified: false,
        });
        let cleartext = Some(forward_tls::ForwardTransport::Cleartext);
        let one = vec![7u8; 32];
        for (require_tls, secret, transport, want) in [
            (false, "forward-secret", None, 403),
            (false, "forward-secret", cleartext, 403),
            (false, "wrong", verified, 403),
            (true, "forward-secret", unverified, 403),
            (false, "forward-secret", unverified, 202),
            (true, "forward-secret", verified, 202),
        ] {
            assert_eq!(
                call(forward(require_tls, true), secret, transport, one.clone()).await,
                want,
                "{require_tls} {secret} {transport:?}"
            );
        }
        assert_eq!(
            health::final_tx_hints_count(net, "hub", "refused"),
            4,
            "each refusal counted"
        );
        for body in [
            vec![],
            vec![1u8; 31],
            vec![1u8; 33],
            vec![1u8; final_tx_hints::MAX_HINT_BODY + 32],
        ] {
            assert_eq!(
                call(forward(true, true), "forward-secret", verified, body).await,
                400
            );
        }
        assert_eq!(
            call(
                forward(true, false),
                "forward-secret",
                verified,
                one.clone()
            )
            .await,
            503
        );
        let started = std::time::Instant::now();
        while seen.lock().unwrap().is_empty() {
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*seen.lock().unwrap(), vec![[7u8; 32]], "filled once");
        assert_eq!(health::final_tx_hints_count(net, "hub", "repeat"), 1);
    }

    /// A read origin's hint sender posts through the WRITE forwarding client over TLS with its
    /// client certificate, and the receiving gateway fills what it named.
    #[tokio::test]
    async fn final_tx_hints_reach_the_hub_over_the_tls_forwarding_link() {
        health::init_metrics();
        let net = "testnet-final-tx-hint-tls";
        let pki = forward_tls::tests::pki();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<[u8; 32]>::new()));
        let receiver =
            final_tx_hints::HintReceiver::spawn(recording_fill(seen.clone()), net.to_string(), 2);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = forward_tls::ServerTlsSettings {
            mode: forward_tls::ListenerMode::Required,
            cert_file: pki.server.cert_file.clone(),
            key: Some(forward_tls::KeySecret::new(
                write_forward::RECEIVER_KEY_SETTING,
                &pki.server.key_b64,
            )),
            client_ca_file: pki.ca_file.clone(),
        };
        let tls = Arc::new(tls.load(net).unwrap());
        let app = Router::new()
            .route(
                final_tx_hints::HINT_PATH,
                axum::routing::post(final_tx_hint_handler),
            )
            .with_state(Arc::new(ForwardState {
                app: app_state_with(hybrid_config(net), origin_env("sync", true), None),
                secrets: config::parse_relay_secrets("origin-a=forward-secret").unwrap(),
                require_tls: true,
                final_tx_hints: Some(receiver),
            }));
        tokio::spawn(server::serve_http2(
            listener,
            app.into_make_service(),
            Some(tls),
        ));
        let config = write_forward::ForwardConfig::parse_with_tls(
            Some(&format!("https://{addr}")),
            Some("forward-secret"),
            None,
            Some("5"),
            Some("60000"),
            write_forward::RawClientTls {
                ca_file: Some(pki.ca_file.as_str()),
                server_name: Some("hub.test"),
                cert_file: Some(pki.client.cert_file.as_str()),
                key: Some(pki.client.key_b64.as_str()),
            },
        )
        .unwrap()
        .unwrap();
        let forwarder = Arc::new(write_forward::Forwarder::new(config, net.to_string()).unwrap());
        assert!(forwarder.is_tls());
        let sender =
            final_tx_hints::HintSender::spawn(forwarder, net.to_string(), Duration::from_secs(60));
        sender.offer(rpc_cache::FinalTxHint([3u8; 32]));
        sender.offer(rpc_cache::FinalTxHint([4u8; 32]));
        let started = std::time::Instant::now();
        while seen.lock().unwrap().len() < 2 {
            assert!(started.elapsed() < Duration::from_secs(10), "filled");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut got = seen.lock().unwrap().clone();
        got.sort();
        assert_eq!(got, vec![[3u8; 32], [4u8; 32]]);
        // The fills may end before the sender recorded the second answer.
        while health::final_tx_hints_count(net, "origin", "sent") < 2 {
            assert!(started.elapsed() < Duration::from_secs(10), "counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
