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

//! A store connection that follows a failover of a managed Redis.
//!
//! redis-rs' `ConnectionManager` replaces its connection only when the socket breaks (reset,
//! EOF, broken pipe). A managed Redis with automatic failover (one endpoint name that is moved
//! to the promoted replica) usually keeps the demoted primary running as a replica for a while:
//! its open connections stay up, every write is answered `READONLY` and `WAIT` is refused, and
//! nothing breaks the socket until that node restarts, which can take minutes. A connection that
//! hangs without an RST has the same effect.
//!
//! `StoreConn` wraps one `ConnectionManager` and replaces it with a freshly opened one when a
//! command reports such a signal: `READONLY`, `MOVED`, `MASTERDOWN`, `LOADING`, `UNBLOCKED`, a
//! refused `WAIT` on a replica, an I/O error, or consecutive timeouts. Every new connection
//! resolves the endpoint name again (redis-rs resolves on each connect, and the container's
//! resolver keeps no cache), so it reaches the node the name points at now. For a store that
//! must be a primary ([`Role::Primary`], the replay stores) the new connection is accepted only
//! once that node reports `ROLE master`; until then the old connection stays in place and keeps
//! failing, so callers stay fail-closed. One reconnect runs at a time, with a bounded backoff.
//!
//! Callers report every outcome (`observe_*`); nothing here retries a command.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{ErrorKind, RedisError, ServerErrorKind, Value};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{info, warn};

/// Budget of one connection attempt (TCP, TLS, AUTH), also used per attempt inside
/// `ConnectionManager`, so an address that no longer answers costs at most this long.
pub const STORE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// First and last delay between reconnect attempts.
const RECONNECT_MIN_BACKOFF: Duration = Duration::from_millis(100);
const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(2);
/// After a connection was replaced, signals are ignored for this long: they come from commands
/// that were still running on the old connection.
const SIGNAL_HOLDOFF: Duration = Duration::from_millis(500);
/// A replacement that has been running this long counts the store as down (`usable`).
const RECONNECT_GRACE: Duration = Duration::from_secs(2);
/// At most one `ROLE` check per this interval (after a short `WAIT`, and in housekeeping).
const ROLE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Budget of one `ROLE` check of an open connection. `ROLE` answers at once; housekeeping checks
/// several connections, and a hung one must not hold the others up for a connect timeout.
pub const ROLE_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// A node that answers `LOADING` (it restarted and reads its data set) is reached again by every
/// new connection. Each reconnect for `LOADING` doubles the hold-off before the next one, from
/// `SIGNAL_HOLDOFF` up to `SIGNAL_HOLDOFF * 2^LOADING_BACKOFF_STEPS` (8 s), until a command
/// succeeds.
const LOADING_BACKOFF_STEPS: u32 = 4;
/// `ConnectionManager`'s own retries of a refused connection (100 ms base, factor 2).
const MANAGER_RETRIES: usize = 3;
/// `ConnectionManager`'s own retries of the tests' stores (`manager`).
#[cfg(test)]
const DEFAULT_MANAGER_RETRIES: usize = 6;
/// The smallest first delay between two connection attempts inside `ConnectionManager`. redis-rs
/// draws the delay before retry `n` from `[d * 2^n, 2 * d * 2^n)`: with 2/3 of 100 ms, the delays
/// average 100 ms, 200 ms, 400 ms and so on (100 ms base, factor 2).
const MANAGER_MIN_DELAY: Duration = Duration::from_micros(66_667);

/// TCP keepalive of every store connection: the first probe after this long without traffic,
/// then every `KEEPALIVE_INTERVAL`, the connection given up after `KEEPALIVE_RETRIES` probes
/// without an answer (about 60 s for a peer that is gone without a reset). The system's own
/// timing (often two hours before the first probe) would leave such a connection open for far
/// longer. Command timeouts stay the backstop: a probe sees only a peer that stopped answering
/// at the TCP level, not a store that accepts and never replies.
const KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_RETRIES: u32 = 3;

/// TCP settings of every store connection: keepalive probes with `KEEPALIVE_TIME`,
/// `KEEPALIVE_INTERVAL` and `KEEPALIVE_RETRIES`. The latter two are set on Linux, Android,
/// macOS, iOS, FreeBSD and NetBSD (where socket2 has them; elsewhere the time only); read back
/// from the socket in a test on Linux only (`store_connections_have_the_keepalive_set`).
pub fn tcp_settings() -> redis::io::tcp::TcpSettings {
    let keepalive = socket2::TcpKeepalive::new().with_time(KEEPALIVE_TIME);
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    let keepalive = keepalive
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    redis::io::tcp::TcpSettings::default().set_keepalive(keepalive)
}

/// A client for the store at `url` (`redis://` or `rediss://`), with `tcp_settings`. redis-rs
/// builds the TLS configuration of a `rediss://` connection on rustls's process default provider
/// and takes no provider of its own: the gateway installs that default at startup (`main`),
/// before any client exists. Without one, a `rediss://` client is refused here (an error, not a
/// panic at its first connection); nothing is installed from here.
///
/// The TLS of a `rediss://` store is therefore that provider's (its key exchange groups and
/// cipher suites, in its order of preference): a change of the process default changes it too.
/// `a_rediss_store_with_a_trusted_certificate_answers` (the preferred group negotiated),
/// `the_store_tls_provider_keeps_a_classical_group` and `a_classical_only_tls_store_is_reached`
/// check it whichever provider is installed.
pub fn client<T: redis::IntoConnectionInfo>(url: T) -> redis::RedisResult<redis::Client> {
    redis::Client::open(checked_info(url)?)
}

/// The connection info of `url` for `client`: `tcp_settings`, the provider check, and RESP2 only
/// (a `?protocol=resp3` URL is refused, `InvalidClientConfig`): the store code relies on RESP2's
/// replies and on redis-rs reporting a broken connection to a command (with RESP3 the connection
/// manager reconnects by itself on a disconnect, without the `ROLE` check of `open_checked`).
fn checked_info<T: redis::IntoConnectionInfo>(url: T) -> redis::RedisResult<redis::ConnectionInfo> {
    let info = url.into_connection_info()?;
    // `rediss://...#insecure` (no certificate or name verification): never for a store, whatever
    // the TLS features of redis-rs (refused here, not only by a feature that is off).
    if matches!(
        info.addr(),
        redis::ConnectionAddr::TcpTls { insecure: true, .. }
    ) {
        return Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "store URLs verify TLS",
            TLS_VERIFIED_ONLY.to_string(),
        )));
    }
    if info.redis_settings().protocol() != redis::ProtocolVersion::RESP2 {
        return Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "store URLs use RESP2 only",
            RESP2_ONLY.to_string(),
        )));
    }
    if is_tls(&info) && rustls::crypto::CryptoProvider::get_default().is_none() {
        return Err(RedisError::from((
            ErrorKind::InvalidClientConfig,
            "no TLS provider",
            NO_TLS_PROVIDER.to_string(),
        )));
    }
    Ok(info.set_tcp_settings(tcp_settings()))
}

/// `client`, trusting the PEM certificate `root` instead of the webpki roots: a test's own trust
/// anchor (redis-rs takes one only through `Client::build_with_tls`); everything else as `client`.
#[cfg(test)]
fn client_trusting(url: &str, root: &str) -> redis::RedisResult<redis::Client> {
    // As `main`: the gateway's process default, before redis-rs builds a rustls configuration
    // (which would otherwise install rustls's own default).
    assert!(
        crate::forward_tls::install_default_provider(),
        "another rustls process default was installed before the gateway's"
    );
    redis::Client::build_with_tls(
        checked_info(url)?,
        redis::TlsCertificates {
            client_tls: None,
            root_cert: Some(root.as_bytes().to_vec()),
        },
    )
}

/// The detail of `checked_info`'s refusal of a `rediss://` URL without verification.
const TLS_VERIFIED_ONLY: &str =
    "store URLs verify TLS (no #insecure: certificate and name are always checked)";

/// The detail of `checked_info`'s refusal of a non-RESP2 URL.
const RESP2_ONLY: &str = "store URLs use RESP2 only (protocol=resp2 or no protocol parameter)";

/// The error of `client` for a `rediss://` URL without a process default provider.
const NO_TLS_PROVIDER: &str =
    "rediss:// needs the process default TLS provider, installed at startup";

/// At startup, before any store client: every store URL among `urls` (pairs of the setting's
/// name and its URL; empty URLs are skipped) is checked as `client` checks it (`checked_info`),
/// whether or not a TLS provider is installed, and any refusal fails the start: a `rediss://`
/// store without the process default TLS provider, a non-RESP2 URL (`?protocol=resp3`), a URL
/// that does not parse. So no store, a fail-open one (the cache, a replay peer, a standby)
/// included, is taken for unreachable instead (it would never connect). The error names the
/// setting, never the URL (it can hold a password).
pub fn validate_store_urls<'a, N: std::fmt::Display>(
    urls: impl IntoIterator<Item = (N, &'a str)>,
) -> anyhow::Result<()> {
    for (name, url) in urls {
        if url.is_empty() {
            continue;
        }
        match checked_info(url) {
            Ok(_) => {}
            Err(e) if is_no_tls_provider(&e) => anyhow::bail!("{name}: {NO_TLS_PROVIDER}"),
            Err(e) if e.detail() == Some(RESP2_ONLY) => anyhow::bail!("{name}: {RESP2_ONLY}"),
            Err(e) if e.detail() == Some(TLS_VERIFIED_ONLY) => {
                anyhow::bail!("{name}: {TLS_VERIFIED_ONLY}")
            }
            Err(_) => anyhow::bail!("{name}: not a valid store URL"),
        }
    }
    Ok(())
}

/// Every configured store URL, named for `validate_store_urls`: each store URL setting of
/// the settings table (`settings::store_url_settings`), read with `read` (the configuration
/// source: `config_source::var`), a list one entry by entry ("REPLAY_PEER_URLS entry 2"). An
/// unset setting is skipped; an empty value is kept (and skipped by the check); any other error
/// reading a setting is returned, naming it.
pub fn configured_store_urls(
    read: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> anyhow::Result<Vec<(String, String)>> {
    let mut urls = Vec::new();
    for setting in crate::settings::store_url_settings() {
        let value = match read(setting.env) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => continue,
            // Any other read error fails the start, naming the setting, never the value (a store
            // URL can hold a password). The gateway's reader (`config_source::var`) never
            // returns it: it reads the settings from the configuration files' maps of `String`
            // (never the environment), so a value is present and Unicode or not present; this arm
            // keeps a reader that can (a test's, an embedder's) from skipping a setting silently.
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{}: not valid Unicode", setting.env)
            }
        };
        if setting.kind == crate::settings::Kind::List {
            for (i, url) in split_store_url_list(&value).into_iter().enumerate() {
                urls.push((format!("{} entry {}", setting.env, i + 1), url.to_string()));
            }
        } else {
            urls.push((setting.env.to_string(), value));
        }
    }
    Ok(urls)
}

/// The entries of a store URL list setting (`REPLAY_PEER_URLS`, `REPLAY_STANDBY_URLS`), as the
/// configuration reads them (`origin::OriginSettings::parse_env`) and the start's check of
/// every store URL (`configured_store_urls`): none for a value that is blank, else every
/// comma-separated entry trimmed (an empty entry stays, for the configuration to refuse).
pub fn split_store_url_list(raw: &str) -> Vec<&str> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    raw.split(',').map(str::trim).collect()
}

/// Whether `e` is a failure of the TLS layer of a `rediss://` connection (an untrusted or
/// invalid certificate, a handshake the store's TLS refused): its kind, for a log line (never
/// the URL or the certificate's names), or None for any other error.
pub fn tls_failure(e: &RedisError) -> Option<&'static str> {
    if !e.is_io_error() {
        return None;
    }
    // Typed first: redis-rs keeps the I/O error as an `Arc<dyn Error>` (the `source` of the
    // RedisError), tokio-rustls the rustls error as the `io::Error`'s inner error.
    let typed = std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<Arc<dyn std::error::Error + Send + Sync>>())
        .and_then(|inner| inner.downcast_ref::<std::io::Error>())
        .and_then(|io| io.get_ref())
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    if let Some(tls) = typed {
        return Some(match tls {
            rustls::Error::InvalidCertificate(_) => "invalid certificate",
            rustls::Error::NoCertificatesPresented => "no certificate",
            rustls::Error::PeerIncompatible(_) => "peer incompatible",
            rustls::Error::AlertReceived(_) => "alert received",
            rustls::Error::PeerMisbehaved(_) => "peer misbehaved",
            // Any other rustls error: still a TLS failure (visible as one, never silent).
            _ => "tls error",
        });
    }
    // Fallback, should the error chain change: the rustls error's own message, which the I/O
    // error's display starts with, matched on its fixed prefixes at the start only.
    let text = e.to_string();
    [
        ("invalid peer certificate", "invalid certificate"),
        ("peer sent no certificates", "no certificate"),
        ("peer is incompatible", "peer incompatible"),
        ("received fatal alert", "alert received"),
        ("peer misbehaved", "peer misbehaved"),
    ]
    .into_iter()
    .find(|(prefix, _)| text.starts_with(prefix))
    .map(|(_, kind)| kind)
}

/// Whether `e` is the store's refusal of the connection's credentials or rights when it opens:
/// its kind, for a log line (never the user name or the reply's text), or None for any other
/// error. `AUTH` refused (`WRONGPASS`, or another error to `AUTH`: redis-rs's
/// `ErrorKind::AuthenticationFailed`), a command refused for missing authentication or ACL
/// rights (`NOAUTH`, `NOPERM`), or the `SELECT` of the URL's database refused (redis-rs reports
/// that as a general error with its own message, the server's code dropped).
pub fn auth_failure(e: &RedisError) -> Option<&'static str> {
    let known = |code: Option<&str>| match code {
        Some("WRONGPASS") => Some("WRONGPASS"),
        Some("NOAUTH") => Some("NOAUTH"),
        Some("NOPERM") => Some("NOPERM"),
        _ => None,
    };
    if e.kind() == ErrorKind::AuthenticationFailed {
        return Some(known(e.code()).unwrap_or("AUTH refused"));
    }
    if let Some(kind) = known(e.code()) {
        return Some(kind);
    }
    e.to_string()
        .starts_with("Redis server refused to switch database")
        .then_some("SELECT refused")
}

/// Whether `e` is `client`'s refusal of a `rediss://` URL without a process default provider: a
/// fault of the process (`main` installs the provider before any store client), never of the
/// store, so a caller that tolerates a missing store must not tolerate this. Only a `rediss://`
/// store needs the provider: a deployment with `redis://` stores only does not.
pub fn is_no_tls_provider(e: &RedisError) -> bool {
    e.kind() == ErrorKind::InvalidClientConfig && e.detail() == Some(NO_TLS_PROVIDER)
}

fn is_tls(info: &redis::ConnectionInfo) -> bool {
    matches!(info.addr(), redis::ConnectionAddr::TcpTls { .. })
}

/// The settings of a store connection opened without `ConnectionManager`: no response or connect
/// timeout of the client's own (callers bound their commands themselves, and a blocking `WAIT`
/// must not be cut short). For the tests, the integration tests included (unused by the binary).
#[allow(dead_code)]
pub fn async_config() -> redis::AsyncConnectionConfig {
    redis::AsyncConnectionConfig::new()
        .set_response_timeout(None)
        .set_connection_timeout(None)
}

/// `ConnectionManager` settings: `retries` connection retries (`MANAGER_MIN_DELAY`, factor 2),
/// no response timeout, `connect_timeout` per attempt.
fn manager_config(retries: usize, connect_timeout: Option<Duration>) -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_exponent_base(2.0)
        .set_min_delay(MANAGER_MIN_DELAY)
        .set_number_of_retries(retries)
        .set_response_timeout(None)
        .set_connection_timeout(connect_timeout)
}

/// A `ConnectionManager` for `client`, `DEFAULT_MANAGER_RETRIES` connection retries, each attempt
/// (TCP, TLS, connection setup) bounded by `STORE_CONNECT_TIMEOUT`, also the reconnects the
/// manager makes by itself after a broken connection: a store that accepts and never answers
/// cannot hold a reconnect, or the commands waiting for it, for longer than its retries. No
/// response timeout (callers bound their commands themselves). For tests: the cache Redis
/// takes `manager_with`, inside its own budget.
#[cfg(test)]
pub(crate) async fn manager(client: redis::Client) -> redis::RedisResult<ConnectionManager> {
    ConnectionManager::new_with_config(client, default_manager_config()).await
}

/// The settings of `manager`.
#[cfg(test)]
fn default_manager_config() -> ConnectionManagerConfig {
    manager_config(DEFAULT_MANAGER_RETRIES, Some(STORE_CONNECT_TIMEOUT))
}

/// `manager` with `retries` connection retries and `connect_timeout` per attempt, for a caller
/// that bounds the whole connection with a budget of its own (`manager_worst_case` must fit in
/// it).
pub async fn manager_with(
    client: redis::Client,
    retries: usize,
    connect_timeout: Duration,
) -> redis::RedisResult<ConnectionManager> {
    ConnectionManager::new_with_config(client, manager_config(retries, Some(connect_timeout))).await
}

/// The longest a `ConnectionManager` with `retries` retries and `connect_timeout` per attempt
/// takes to connect or give up: every attempt timed out, every delay at its longest (the delay
/// before retry `n` is below `2 * MANAGER_MIN_DELAY * 2^n`).
#[cfg(test)]
pub(crate) fn manager_worst_case(retries: usize, connect_timeout: Duration) -> Duration {
    let attempts = connect_timeout * (retries as u32 + 1);
    let delays = MANAGER_MIN_DELAY * 2 * ((1u32 << retries) - 1);
    attempts + delays
}

/// A pipeline of a `SET ... NX|XX` and then a `WAIT` (or `WAITAOF`) on `conn`, decoded in order:
/// the `SET` first. A `SET` refused by the store is that error; a `SET` that wrote nothing (nil:
/// the key exists for `NX`, is missing for `XX`) is `(None, not_set)`, whatever the `WAIT`
/// answered (an error of the `WAIT` then proves nothing about the nonce); after a `SET` that
/// wrote, its reply converted (a `Parse` error when it does not convert), then the `WAIT`'s
/// error or answer. An error of the connection is that error. An error the
/// `WAIT` answered after a `SET` that wrote nothing still says something about the connection
/// (`UNBLOCKED`, `WAIT` refused on a replica): it is handed to `on_wait_error`, the caller's
/// failover handling of that connection (`StoreConn::observe_error`,
/// `PeerLinks::command_failed`), as it would be with the pipeline's result.
pub async fn query_set_then_wait<W: redis::FromRedisValue>(
    pipe: &redis::Pipeline,
    conn: &mut impl redis::aio::ConnectionLike,
    not_set: W,
    on_wait_error: impl FnOnce(&RedisError),
) -> redis::RedisResult<(Option<String>, W)> {
    let mut pipe = pipe.clone();
    pipe.ignore_errors();
    let replies: Vec<Value> = pipe.query_async(conn).await?;
    let mut replies = replies.into_iter();
    // Not exactly two replies: a malformed reply (`Parse`), a command failure; callers fail
    // closed.
    let (Some(set), Some(wait), None) = (replies.next(), replies.next(), replies.next()) else {
        return Err(RedisError::from((
            ErrorKind::Parse,
            "SET and WAIT: not two replies",
        )));
    };
    match set {
        Value::ServerError(e) => {
            let set_error: RedisError = e.into();
            // The SET's refusal is the outcome, and the caller's failover handling sees it. A
            // WAIT error after it is handed on as well when the SET's refusal says nothing about
            // the node (NOREPLICAS, OOM, MISCONF, NOPERM), and when the SET's is a failover
            // signal that does not say the node is no longer the primary (LOADING) while the
            // WAIT's is one (UNBLOCKED, a refusal on a replica). Never after a SET refusal that
            // already says so (READONLY, MOVED, MASTERDOWN): the reason counted for the
            // replacement stays the SET's.
            if let Value::ServerError(w) = wait {
                let wait_error: RedisError = w.into();
                if !is_role_signal(&set_error)
                    && (!is_failover_signal(&set_error, Role::Primary)
                        || is_failover_signal(&wait_error, Role::Primary))
                {
                    on_wait_error(&wait_error);
                }
            }
            Err(set_error)
        }
        Value::Nil => {
            if let Value::ServerError(e) = wait {
                on_wait_error(&e.into());
            }
            Ok((None, not_set))
        }
        // A SET that wrote: its reply is converted first (a reply that does not convert is
        // that error, `Parse`, whatever the WAIT answered; a WAIT error then still reaches the
        // failover handling through `on_wait_error`), then the WAIT's error or answer.
        set => {
            let set: String = match redis::from_redis_value(set) {
                Ok(set) => set,
                Err(e) => {
                    if let Value::ServerError(w) = wait {
                        on_wait_error(&w.into());
                    }
                    return Err(e.into());
                }
            };
            match wait {
                Value::ServerError(e) => Err(e.into()),
                wait => Ok((Some(set), redis::from_redis_value(wait)?)),
            }
        }
    }
}

/// For the tests' fake stores: the complete commands at the start of `buf` (RESP arrays of bulk
/// strings, as a client sends them), each as its name in upper case, removed from `buf`; an
/// incomplete command stays for the next read. Panics on anything that is not such a command.
#[cfg(test)]
pub(crate) fn take_commands(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    fn line(buf: &[u8], at: usize, kind: u8) -> Option<(usize, usize)> {
        if at >= buf.len() {
            return None;
        }
        assert_eq!(buf.get(at), Some(&kind), "not a client command: {buf:?}");
        let end = at + buf[at..].windows(2).position(|w| w == b"\r\n")?;
        let n = std::str::from_utf8(&buf[at + 1..end])
            .ok()
            .and_then(|t| t.parse().ok())
            .unwrap_or_else(|| panic!("not a length: {buf:?}"));
        Some((n, end + 2))
    }
    fn command(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
        let (args, mut at) = line(buf, 0, b'*')?;
        let mut name = Vec::new();
        for i in 0..args {
            let (len, start) = line(buf, at, b'$')?;
            if buf.len() < start + len + 2 {
                return None;
            }
            assert_eq!(&buf[start + len..start + len + 2], b"\r\n");
            if i == 0 {
                name = buf[start..start + len].to_ascii_uppercase();
            }
            at = start + len + 2;
        }
        Some((name, at))
    }
    let mut names = Vec::new();
    while !buf.is_empty() {
        let Some((name, used)) = command(buf) else {
            break;
        };
        buf.drain(..used);
        names.push(name);
    }
    names
}

/// Run the pipeline `pipe` on `conn`. An empty pipeline sends nothing and its reply is an empty
/// array, converted to `T`: `()` and an empty `Vec` succeed, a tuple fails to convert (every
/// pipeline with a tuple reply has a fixed, non-empty set of commands, so it is never empty).
/// The same for an atomic one: redis-rs 0.25 returned the empty reply before looking at the
/// transaction mode (its `Pipeline::query_async`, src/pipeline.rs:178-179), without `MULTI` /
/// `EXEC`; and the gateway builds no atomic pipeline outside its tests. When commands of it fail,
/// the error is that of the first failed command (`first_error`); a connection lost between
/// replies is reported as that I/O error, as for a single command, and one lost inside a reply's
/// frame as a `Parse` error (a command failure, no failover signal).
pub async fn query_pipe<T: redis::FromRedisValue>(
    pipe: &redis::Pipeline,
    conn: &mut impl redis::aio::ConnectionLike,
) -> redis::RedisResult<T> {
    if pipe.is_empty() {
        return Ok(redis::from_redis_value(Value::Array(Vec::new()))?);
    }
    pipe.query_async(conn).await.map_err(first_error)
}

/// For an error of a pipeline or a transaction: the server error of one failed command (with that
/// reply's code and detail, as a single command reports it), the strongest verdict about the
/// node first: the first node-role signal (`is_role_signal`: `READONLY`, `MOVED`, `MASTERDOWN`,
/// `UNBLOCKED`, `WAIT` refused on a replica), which every connection to that node is acted on
/// for; else the first other failover signal (`LOADING`); else the first error. So neither an
/// ordinary command error (`WRONGTYPE`) nor a weaker signal (`LOADING`) before it hides it. Any
/// other error as is: redis-rs reports a pipeline whose connection broke between replies as that
/// I/O error (not as the server errors seen before it), so a lost connection stays one; a break
/// inside a reply's frame is a `Parse` error, a plain command failure.
pub fn first_error(e: RedisError) -> RedisError {
    let Some(errors) = e.clone().into_server_errors() else {
        return e;
    };
    let as_error = |se: &redis::ServerError| RedisError::from(se.clone());
    let Some((_, first)) = errors
        .iter()
        .find(|(_, se)| is_role_signal(&as_error(se)))
        .or_else(|| {
            errors
                .iter()
                .find(|(_, se)| is_failover_signal(&as_error(se), Role::Primary))
        })
        .or(errors.first())
    else {
        return e;
    };
    let flattened = RedisError::from(first.clone());
    // A single command's server error is that error already: returned as it is.
    if errors.len() == 1 && flattened == e {
        return e;
    }
    flattened
}

/// How long after a replacement a signal `reason` is ignored, after `loading_streak`
/// reconnects for `LOADING` in a row.
fn signal_holdoff(reason: &str, loading_streak: u32) -> Duration {
    if reason == "LOADING" {
        SIGNAL_HOLDOFF * (1u32 << loading_streak.min(LOADING_BACKOFF_STEPS))
    } else {
        SIGNAL_HOLDOFF
    }
}

/// The hold-off for a signal `reason`. Any signal other than `LOADING` (a role change,
/// `READONLY`, a broken connection) ends a `LOADING` streak first: its reconnect must not wait
/// for the `LOADING` backoff.
fn holdoff_after(reason: &str, loading_streak: &AtomicU32) -> Duration {
    if reason != "LOADING" {
        loading_streak.store(0, Ordering::Relaxed);
    }
    signal_holdoff(reason, loading_streak.load(Ordering::Relaxed))
}

/// Whether a failed reopen met a node that answers `LOADING`.
fn is_loading(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<RedisError>()
            .is_some_and(|r| r.kind() == ErrorKind::Server(ServerErrorKind::BusyLoading))
    }) || format!("{e:#}").contains("LOADING")
}

/// The pause before the next reopen attempt: `backoff`, or for a node that answers `LOADING`
/// the `LOADING` backoff after `streak` such answers (`signal_holdoff`), whichever is longer.
fn reopen_backoff(backoff: Duration, loading: bool, streak: u32) -> Duration {
    if loading {
        backoff.max(signal_holdoff("LOADING", streak))
    } else {
        backoff
    }
}

/// The pause before the next attempt to open a store connection after the failed attempt `e`:
/// `backoff`, or for a node that answers `LOADING` (`streak` such answers, counted here) at
/// least the `LOADING` backoff (`signal_holdoff`). The one rule of every reopen loop: a
/// `StoreConn` reconnect, and a replay peer's main, `WAIT` and retry connections.
pub fn reopen_pause(e: &anyhow::Error, backoff: Duration, streak: &mut u32) -> Duration {
    if is_loading(e) {
        *streak = streak.saturating_add(1);
        reopen_backoff(backoff, true, *streak)
    } else {
        // Another error in a LOADING period (a refused connection while the node restarts)
        // keeps the step reached: only a success ends the period.
        backoff
    }
}

/// What the store must be for a connection to it to be usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Writes must succeed (replay nonces, `WAIT`): a replica is a failover signal.
    Primary,
    /// Fail-open stores, some of which are read replicas on purpose: only a broken or hung
    /// connection is replaced.
    Any,
}

/// Whether `e` means that the connection no longer reaches a usable store.
pub fn is_failover_signal(e: &RedisError, role: Role) -> bool {
    // A conversion failure or a malformed frame: a plain command failure, never a signal.
    if e.kind() == ErrorKind::Parse {
        return false;
    }
    if e.is_io_error() || e.is_connection_dropped() || e.is_unrecoverable_error() {
        return true;
    }
    // A blocked WAIT/WAITAOF answered when its primary was demoted.
    if e.code() == Some("UNBLOCKED") {
        return true;
    }
    if role != Role::Primary {
        return false;
    }
    match e.kind() {
        ErrorKind::Server(
            ServerErrorKind::ReadOnly
            | ServerErrorKind::Moved
            | ServerErrorKind::MasterDown
            | ServerErrorKind::BusyLoading,
        ) => true,
        // "WAIT cannot be used with replica instances", the same for WAITAOF.
        ErrorKind::Server(ServerErrorKind::ResponseError) => {
            e.detail().is_some_and(|d| d.contains("replica"))
        }
        _ => false,
    }
}

/// `e` as text without network addresses: a URL, an IP address (with or without a port) or a
/// `host:port` becomes `<addr>`. For log lines of store errors, which can name the endpoint.
pub fn redact_addrs(e: &impl std::fmt::Display) -> String {
    let text = e.to_string();
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if token.is_empty() {
            return;
        }
        let lead: &[char] = &['(', '{', '<', '\'', '"'];
        let trail: &[char] = &[')', ']', '}', '>', ',', ';', '\'', '"', '.', ':'];
        let core = token.trim_start_matches(lead).trim_end_matches(trail);
        if !core.is_empty()
            && (looks_like_addr(core) || looks_like_addr(core.trim_matches(['[', ']'])))
        {
            out.push_str(&token.replacen(core, "<addr>", 1));
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for c in text.chars() {
        if c.is_whitespace() {
            flush(&mut token, &mut out);
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

/// Server error codes a log line may carry (`store_error`); any other code is logged as
/// `server error`. Never the detail after the code: a server can put anything there (an
/// address, a key, a value).
const LOGGED_CODES: &[&str] = &[
    "ERR",
    "READONLY",
    "MOVED",
    "ASK",
    "LOADING",
    "MASTERDOWN",
    "NOREPLICAS",
    "UNBLOCKED",
    "NOAUTH",
    "WRONGPASS",
    "NOPERM",
    "OOM",
    "BUSY",
    "BUSYKEY",
    "CLUSTERDOWN",
    "TRYAGAIN",
    "CROSSSLOT",
    "EXECABORT",
    "NOSCRIPT",
    "WRONGTYPE",
    "MISCONF",
    "NOPROTO",
];

/// A store error for a log line: its I/O kind (never its text, which can name the endpoint),
/// or its server code if listed in `LOGGED_CODES`, or the client's error category; never any
/// detail. The one function every store error goes through before it is logged.
pub fn store_error(e: &RedisError) -> String {
    if e.is_io_error() {
        return if e.is_timeout() {
            "I/O error: timed out".to_string()
        } else if e.is_connection_refusal() {
            "I/O error: connection refused".to_string()
        } else if e.is_connection_dropped() {
            "I/O error: connection dropped".to_string()
        } else {
            "I/O error".to_string()
        };
    }
    match e.code() {
        Some(code) if LOGGED_CODES.contains(&code) => code.to_string(),
        Some(_) => "server error".to_string(),
        None => format!("{:?}", e.kind()),
    }
}

/// Messages of this module's own connection checks that a log line may carry (`error_summary`).
const LOGGED_MESSAGES: &[&str] = &["ROLE timed out", "the endpoint still reaches a replica"];

/// `store_error` for an error from opening a store connection: the store error in it, an I/O
/// error's kind, a timeout, or one of `LOGGED_MESSAGES`; anything else is `connection failed`.
pub fn error_summary(e: &anyhow::Error) -> String {
    for cause in e.chain() {
        if let Some(r) = cause.downcast_ref::<RedisError>() {
            return store_error(r);
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return format!("I/O error: {:?}", io.kind());
        }
        if cause
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some()
        {
            return "timed out".to_string();
        }
    }
    let root = e.root_cause().to_string();
    if LOGGED_MESSAGES.contains(&root.as_str()) || root.starts_with("connect timed out after ") {
        root
    } else {
        "connection failed".to_string()
    }
}

fn looks_like_addr(s: &str) -> bool {
    // `endpoint=host:port`, `addr:192.0.2.1:6379` and the like: the part after the separator.
    if let Some((_, value)) = s.rsplit_once('=') {
        if !value.is_empty() && looks_like_addr(value) {
            return true;
        }
    }
    if s.contains("://") || s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if looks_like_hostname(s) {
        return true;
    }
    if s.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        let host_ok = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if host_ok && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// A bare host name: dot-separated labels of letters, digits and `-`, at least two, the last of
/// two or more letters (`store.example.com`, `node-1.cache.internal`). Version numbers and
/// decimals have a numeric last label.
fn looks_like_hostname(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels
            .last()
            .is_some_and(|l| l.len() >= 2 && l.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Whether `e` says something about the node rather than about one connection: it is no longer
/// the primary (`READONLY`, `MOVED`, `MASTERDOWN`, an unblocked `WAIT`, `WAIT` refused on a
/// replica). Every connection to that endpoint is then affected; an I/O error or a timeout on one
/// connection says nothing about the others.
pub fn is_role_signal(e: &RedisError) -> bool {
    if e.code() == Some("UNBLOCKED") {
        return true;
    }
    match e.kind() {
        ErrorKind::Server(
            ServerErrorKind::ReadOnly | ServerErrorKind::Moved | ServerErrorKind::MasterDown,
        ) => true,
        ErrorKind::Server(ServerErrorKind::ResponseError) => {
            e.detail().is_some_and(|d| d.contains("replica"))
        }
        _ => false,
    }
}

/// The metric label of a failover signal.
pub fn signal_reason(e: &RedisError) -> &'static str {
    match e.kind() {
        ErrorKind::Server(ServerErrorKind::ReadOnly) => "READONLY",
        ErrorKind::Server(ServerErrorKind::Moved) => "MOVED",
        ErrorKind::Server(ServerErrorKind::MasterDown) => "MASTERDOWN",
        ErrorKind::Server(ServerErrorKind::BusyLoading) => "LOADING",
        ErrorKind::Server(ServerErrorKind::ResponseError) => "ERR",
        _ if e.code() == Some("UNBLOCKED") => "UNBLOCKED",
        _ => "error",
    }
}

/// Whether `ROLE` was refused because the store cannot or may not answer it: an unknown command
/// (`ERR ...`) or an ACL that does not allow it (`NOPERM ...`). The role is then unknown and the
/// connection is accepted, as for a store without `ROLE`: a write on a replica still fails with
/// `READONLY` (a failover signal), so the replay checks stay fail-closed; only the early check
/// against a demoted node is lost. Rejecting such a connection instead would never accept one:
/// every reconnect after a failover signal, and every peer connection, would keep failing.
pub fn role_not_available(e: &RedisError) -> bool {
    e.kind() == ErrorKind::Server(ServerErrorKind::ResponseError) || e.code() == Some("NOPERM")
}

/// `ROLE`'s first element: Some(true) for a primary, Some(false) for anything else, None when
/// the store does not answer `ROLE` (treated as "unknown", accepted).
pub(crate) fn parse_role(v: &Value) -> Option<bool> {
    let Value::Array(items) = v else {
        return None;
    };
    match items.first()? {
        Value::BulkString(d) => Some(d.as_slice() == b"master"),
        Value::SimpleString(s) => Some(s == "master"),
        _ => None,
    }
}

pub struct StoreConn {
    store: &'static str,
    network: String,
    client: redis::Client,
    role: Role,
    timeout_threshold: u32,
    conn: ArcSwap<ConnectionManager>,
    /// Incremented on every replacement; `wait_for_reconnect` watches it.
    generation: watch::Sender<u64>,
    /// The running replacement and its cause, in one value so that starting one and saying why
    /// are a single step: `IDLE`, `RECONNECT_FAILOVER` (a failover signal: counted in
    /// `failover_generation`), `RECONNECT_QUIET` (one stuck connection, `retire_quietly`).
    reconnecting: AtomicU8,
    consecutive_timeouts: AtomicU32,
    epoch: Instant,
    /// Milliseconds since `epoch` of the last replacement / `ROLE` check (0 = never).
    last_swap_ms: AtomicU64,
    last_role_check_ms: AtomicU64,
    /// Whether the last `ROLE` answer on the current connection said primary (true until one
    /// says otherwise, and again once a new connection is accepted).
    role_primary: AtomicBool,
    /// Reconnects for `LOADING` since the last successful command (`LOADING_BACKOFF_STEPS`).
    loading_streak: AtomicU32,
    /// Milliseconds since `epoch` when the running reconnect started (0 = none).
    reconnect_since_ms: AtomicU64,
    /// Replacements caused by a failover signal (not by `retire_quietly`): what a change of the
    /// store means for the WRITE fallback's window.
    failover_generation: AtomicU64,
    /// Woken once a replacement is in place (a `WAIT` pool waiting for an open connection).
    replaced: std::sync::OnceLock<Arc<tokio::sync::Notify>>,
}

const IDLE: u8 = 0;
const RECONNECT_FAILOVER: u8 = 1;
const RECONNECT_QUIET: u8 = 2;

impl StoreConn {
    /// Open the first connection; an error fails, like `ConnectionManager::new`.
    pub async fn connect(
        url: &str,
        store: &'static str,
        network: String,
        role: Role,
    ) -> anyhow::Result<Arc<Self>> {
        let client = client(url)?;
        let conn = open(&client).await?;
        Ok(Self::from_parts(client, conn, store, network, role))
    }

    /// Wrap an open connection to the store `client` points at.
    pub fn from_parts(
        client: redis::Client,
        conn: ConnectionManager,
        store: &'static str,
        network: String,
        role: Role,
    ) -> Arc<Self> {
        let (generation, _) = watch::channel(0u64);
        Arc::new(Self {
            store,
            network,
            client,
            role,
            timeout_threshold: match role {
                Role::Primary => 2,
                Role::Any => 3,
            },
            conn: ArcSwap::from_pointee(conn),
            generation,
            reconnecting: AtomicU8::new(IDLE),
            consecutive_timeouts: AtomicU32::new(0),
            epoch: Instant::now(),
            last_swap_ms: AtomicU64::new(0),
            last_role_check_ms: AtomicU64::new(0),
            role_primary: AtomicBool::new(true),
            loading_streak: AtomicU32::new(0),
            reconnect_since_ms: AtomicU64::new(0),
            failover_generation: AtomicU64::new(0),
            replaced: std::sync::OnceLock::new(),
        })
    }

    /// The current connection (a cheap clone of the multiplexed handle).
    pub fn get(&self) -> ConnectionManager {
        (**self.conn.load()).clone()
    }

    /// How many times the connection was replaced.
    pub fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    /// How many times the connection was replaced after a failover signal (not counting
    /// `retire_quietly`).
    pub fn failover_generation(&self) -> u64 {
        self.failover_generation.load(Ordering::Relaxed)
    }

    pub fn observe_ok(&self) {
        if self.consecutive_timeouts.load(Ordering::Relaxed) != 0 {
            self.consecutive_timeouts.store(0, Ordering::Relaxed);
        }
        if self.loading_streak.load(Ordering::Relaxed) != 0 {
            self.loading_streak.store(0, Ordering::Relaxed);
        }
    }

    /// Whether the connection can be trusted to reach the primary right now: no replacement is
    /// running and the last `ROLE` answer said primary (choosing a connection for a command).
    pub fn usable_now(&self) -> bool {
        self.role != Role::Primary
            || (self.reconnecting.load(Ordering::Acquire) == IDLE
                && self.role_primary.load(Ordering::Relaxed))
    }

    /// `usable_now` for health (`/healthz`): a `PING` still succeeds on a demoted primary, so a
    /// store whose last `ROLE` said replica counts as down, and so does one whose replacement
    /// has been running for longer than `RECONNECT_GRACE` (a failover signal was seen and the
    /// endpoint does not yet reach a node that says `ROLE master`). A replacement that is done
    /// within the grace (most take milliseconds) does not count.
    pub fn usable(&self) -> bool {
        if self.role != Role::Primary {
            return true;
        }
        if !self.role_primary.load(Ordering::Relaxed) {
            return false;
        }
        if self.reconnecting.load(Ordering::Acquire) == IDLE {
            return true;
        }
        let since = self.reconnect_since_ms.load(Ordering::Relaxed);
        since == 0 || self.now_ms().saturating_sub(since) <= RECONNECT_GRACE.as_millis() as u64
    }

    pub fn observe_error(self: &Arc<Self>, e: &RedisError) {
        if is_failover_signal(e, self.role) {
            self.trigger(signal_reason(e));
        }
    }

    pub fn observe_timeout(self: &Arc<Self>) {
        let n = self.consecutive_timeouts.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= self.timeout_threshold {
            self.consecutive_timeouts.store(0, Ordering::Relaxed);
            self.trigger("timeout");
        }
    }

    /// Report a `RedisResult` (no outer timeout).
    pub fn observe<T>(self: &Arc<Self>, r: &redis::RedisResult<T>) {
        match r {
            Ok(_) => self.observe_ok(),
            Err(e) => self.observe_error(e),
        }
    }

    /// Report a command bounded by `tokio::time::timeout`.
    pub fn observe_timed<T>(
        self: &Arc<Self>,
        r: &Result<redis::RedisResult<T>, tokio::time::error::Elapsed>,
    ) {
        match r {
            Ok(r) => self.observe(r),
            Err(_) => self.observe_timeout(),
        }
    }

    /// Fewer replica acknowledgements than required: on a primary that is normal (a replica is
    /// lagging or resynchronising), on a demoted node it is not, so ask the node (rate-limited).
    pub fn observe_short_ack(self: &Arc<Self>) {
        if self.role != Role::Primary || !self.role_check_due() {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move { this.check_role().await });
    }

    /// Housekeeping: for a primary store, replace the connection if its node is no longer one
    /// (an idle gateway sees no `READONLY` to react to).
    pub async fn verify_primary(self: &Arc<Self>) {
        if self.role == Role::Primary && self.role_check_due() {
            self.check_role().await;
        }
    }

    /// `verify_primary` without its own timeout, for a caller that bounds the command itself
    /// and holds the connection until it is answered (a `WAIT` pool's housekeeping check:
    /// dropping the `ROLE` at a timeout of its own would hand the connection back with the
    /// command still on it).
    pub async fn verify_primary_unbounded(self: &Arc<Self>) {
        if self.role == Role::Primary && self.role_check_due() {
            let mut conn = self.get();
            let answer = redis::cmd("ROLE").query_async::<Value>(&mut conn).await;
            self.apply_role(answer);
        }
    }

    /// Whether a replacement of the connection is running.
    pub fn reconnecting(&self) -> bool {
        self.reconnecting.load(Ordering::Acquire) != IDLE
    }

    /// Wait until the connection was replaced after `since` (a `generation()`), at most `max`.
    pub async fn wait_for_reconnect(&self, since: u64, max: Duration) -> bool {
        let mut rx = self.generation.subscribe();
        let changed = timeout(max, rx.wait_for(|g| *g != since)).await;
        matches!(changed, Ok(Ok(_)))
    }

    fn now_ms(&self) -> u64 {
        // +1 so that 0 stays "never".
        self.epoch.elapsed().as_millis() as u64 + 1
    }

    fn role_check_due(&self) -> bool {
        let now = self.now_ms();
        let last = self.last_role_check_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < ROLE_CHECK_INTERVAL.as_millis() as u64 {
            return false;
        }
        self.last_role_check_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    async fn check_role(self: &Arc<Self>) {
        let mut conn = self.get();
        let answer = timeout(
            ROLE_CHECK_TIMEOUT,
            redis::cmd("ROLE").query_async::<Value>(&mut conn),
        )
        .await;
        if let Ok(answer) = answer {
            self.apply_role(answer);
        }
    }

    /// What a `ROLE` answer means for the connection.
    fn apply_role(self: &Arc<Self>, answer: redis::RedisResult<Value>) {
        match answer {
            Ok(v) => match parse_role(&v) {
                Some(false) => {
                    self.role_primary.store(false, Ordering::Relaxed);
                    self.trigger("role");
                }
                Some(true) => self.role_primary.store(true, Ordering::Relaxed),
                None => {}
            },
            Err(e) => self.observe_error(&e),
        }
    }

    /// Replace the connection (new name resolution, primary only) although no command reported a
    /// failover signal: for a node that still says `ROLE master` but has stopped acknowledging
    /// writes on any replica for a long time (a primary the endpoint may have left behind).
    pub fn force_reconnect(self: &Arc<Self>, reason: &'static str) {
        self.trigger(reason);
    }

    /// Woken once a replacement of this connection is in place (set once).
    pub fn set_replaced_notify(&self, notify: Arc<tokio::sync::Notify>) {
        let _ = self.replaced.set(notify);
    }

    /// Replace this connection only (it timed out; a `WAIT` connection of a pool), and only if
    /// it is still the one of `generation` (never its replacement): unlike a failover signal,
    /// `failover_generation` does not change, so nothing treats it as a change of the store.
    /// Whether a replacement was started.
    pub fn retire_quietly(self: &Arc<Self>, reason: &'static str, generation: u64) -> bool {
        self.start_reconnect(reason, RECONNECT_QUIET, Some(generation))
    }

    /// Start a reconnect for a failover signal unless one is running or the connection was just
    /// replaced. Whether one was started. A quiet one that is running is turned into a
    /// failover one (its replacement then counts as a change of the store).
    fn trigger(self: &Arc<Self>, reason: &'static str) -> bool {
        self.start_reconnect(reason, RECONNECT_FAILOVER, None)
    }

    /// Give up a quiet replacement just claimed (its connection was replaced meanwhile): back to
    /// idle, unless a failover signal turned it into a failover one meanwhile, whose reconnect
    /// must then run (false).
    fn abandon_quiet(&self) -> bool {
        self.reconnecting
            .compare_exchange(RECONNECT_QUIET, IDLE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn start_reconnect(
        self: &Arc<Self>,
        reason: &'static str,
        cause: u8,
        only_generation: Option<u64>,
    ) -> bool {
        let last = self.last_swap_ms.load(Ordering::Relaxed);
        let holdoff = holdoff_after(reason, &self.loading_streak);
        if last != 0 && self.now_ms().saturating_sub(last) < holdoff.as_millis() as u64 {
            return false;
        }
        if let Err(running) =
            self.reconnecting
                .compare_exchange(IDLE, cause, Ordering::AcqRel, Ordering::Acquire)
        {
            if cause == RECONNECT_FAILOVER
                && running == RECONNECT_QUIET
                && self
                    .reconnecting
                    .compare_exchange(
                        RECONNECT_QUIET,
                        RECONNECT_FAILOVER,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                // The running replacement now stands for this failover signal: counted under
                // its reason (the quiet one was counted as a timeout).
                crate::health::record_store_reconnect(&self.network, self.store, reason);
            }
            return false;
        }
        // The generation only changes while a replacement runs, and none ran from here on: if
        // it is still `only_generation`, the connection to replace is the current one.
        if only_generation.is_some_and(|g| g != self.generation()) && self.abandon_quiet() {
            return false;
        }
        self.reconnect_since_ms
            .store(self.now_ms(), Ordering::Relaxed);
        if reason == "LOADING" {
            self.loading_streak.fetch_add(1, Ordering::Relaxed);
        }
        if crate::health::warn_due(&self.network, "store_reconnect") {
            warn!(network = %self.network, store = self.store, reason, "Store connection failover signal: reconnecting");
        }
        crate::health::record_store_reconnect(&self.network, self.store, reason);
        let this = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let mut backoff = RECONNECT_MIN_BACKOFF;
            let mut attempts = 0u32;
            loop {
                attempts += 1;
                match this.open_usable().await {
                    Ok(conn) => {
                        this.conn.store(Arc::new(conn));
                        // open_usable accepted it on a node that says ROLE master (or knows no
                        // ROLE).
                        this.role_primary.store(true, Ordering::Relaxed);
                        this.consecutive_timeouts.store(0, Ordering::Relaxed);
                        this.last_swap_ms.store(this.now_ms(), Ordering::Relaxed);
                        // Counted before the generation moves (its watchers read it then).
                        let cause = this.reconnecting.load(Ordering::Acquire);
                        if cause != RECONNECT_QUIET {
                            this.failover_generation.fetch_add(1, Ordering::Relaxed);
                        }
                        this.generation.send_modify(|g| *g += 1);
                        this.reconnect_since_ms.store(0, Ordering::Relaxed);
                        // A failover signal that turned this quiet replacement into a failover
                        // one meanwhile is counted too.
                        let ended = this.reconnecting.swap(IDLE, Ordering::AcqRel);
                        if cause == RECONNECT_QUIET && ended != RECONNECT_QUIET {
                            this.failover_generation.fetch_add(1, Ordering::Relaxed);
                        }
                        if let Some(n) = this.replaced.get() {
                            n.notify_waiters();
                        }
                        crate::health::record_store_reconnect(
                            &this.network,
                            this.store,
                            "replaced",
                        );
                        info!(
                            network = %this.network,
                            store = this.store,
                            attempts,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "Store connection replaced"
                        );
                        return;
                    }
                    Err(e) => {
                        if crate::health::warn_due(&this.network, "store_reconnect_attempt") {
                            warn!(network = %this.network, store = this.store, attempts, error = %error_summary(&e), "Store reconnect attempt failed");
                        }
                        // A node that answers LOADING (restarted, reading its data set) is
                        // asked again after the LOADING backoff, not every RECONNECT_MIN_BACKOFF.
                        let mut streak = this.loading_streak.load(Ordering::Relaxed);
                        let pause = reopen_pause(&e, backoff, &mut streak);
                        this.loading_streak.store(streak, Ordering::Relaxed);
                        tokio::time::sleep(pause).await;
                        backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                    }
                }
            }
        });
        true
    }

    /// A new connection (new name resolution), accepted for a primary store only once its node
    /// reports `ROLE master` (or does not know `ROLE`).
    async fn open_usable(&self) -> anyhow::Result<ConnectionManager> {
        open_checked(&self.client, self.role).await
    }
}

/// The warning of `role_not_available` is logged once per process.
static ROLE_UNAVAILABLE_WARNED: AtomicBool = AtomicBool::new(false);

/// `open`, and for `Role::Primary` accept the connection only if its node reports `ROLE master`
/// (or does not know `ROLE`, or its ACL does not allow it: `role_not_available`): right after a
/// failover the endpoint name can still reach the demoted node for a few seconds.
pub async fn open_checked(client: &redis::Client, role: Role) -> anyhow::Result<ConnectionManager> {
    let mut conn = open(client).await?;
    if role == Role::Primary {
        let answer = timeout(
            STORE_CONNECT_TIMEOUT,
            redis::cmd("ROLE").query_async::<Value>(&mut conn),
        )
        .await
        .map_err(|_| anyhow::anyhow!("ROLE timed out"))?;
        match answer {
            Ok(v) if parse_role(&v) == Some(false) => {
                anyhow::bail!("the endpoint still reaches a replica")
            }
            Ok(_) => {}
            // A store without ROLE, or an ACL without it: accepted, its writes still report
            // READONLY.
            Err(e) if role_not_available(&e) => {
                if !ROLE_UNAVAILABLE_WARNED.swap(true, Ordering::Relaxed) {
                    warn!(error = %store_error(&e), "Store does not answer ROLE (unknown command or not allowed by its ACL): connections are accepted without the primary check; writes on a replica still fail with READONLY");
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(conn)
}

/// The budget of `open`, all attempts together: two attempts of `STORE_CONNECT_TIMEOUT`. It is a
/// cap, not the sum of the attempts: `MANAGER_RETRIES` are for a refused connection (each
/// attempt fails at once; their delays, under 1 s, fit), while an endpoint that does not answer
/// (the old primary right after a failover) gets two attempts at most before `open` gives up
/// and `StoreConn`'s reconnect loop resolves the name again. The same as with redis-rs 0.25.
pub const STORE_OPEN_BUDGET: Duration = Duration::from_secs(10);

/// Open a `ConnectionManager`: `MANAGER_RETRIES` retries, each attempt within
/// `STORE_CONNECT_TIMEOUT` (also the per-attempt timeout of its own reconnects), all of them
/// within `STORE_OPEN_BUDGET`.
pub async fn open(client: &redis::Client) -> anyhow::Result<ConnectionManager> {
    open_within(
        client,
        MANAGER_RETRIES,
        STORE_CONNECT_TIMEOUT,
        STORE_OPEN_BUDGET,
    )
    .await
}

/// `open` with its settings as arguments.
async fn open_within(
    client: &redis::Client,
    retries: usize,
    attempt: Duration,
    budget: Duration,
) -> anyhow::Result<ConnectionManager> {
    let manager =
        ConnectionManager::new_with_config(client.clone(), manager_config(retries, Some(attempt)));
    match timeout(budget, manager).await {
        Ok(conn) => Ok(conn?),
        Err(_) => anyhow::bail!("connect timed out after {budget:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loading_node_is_reopened_after_the_loading_backoff() {
        let b = Duration::from_millis(100);
        assert_eq!(reopen_backoff(b, false, 3), b);
        assert_eq!(reopen_backoff(b, true, 1), SIGNAL_HOLDOFF * 2);
        assert_eq!(
            reopen_backoff(b, true, 10),
            SIGNAL_HOLDOFF * (1 << LOADING_BACKOFF_STEPS)
        );
        let e = anyhow::Error::from(server_error(
            "LOADING Redis is loading the dataset in memory",
        ));
        assert!(is_loading(&e));
        assert!(!is_loading(&anyhow::anyhow!("connection refused")));
        // The same rule for every reopen loop.
        let mut streak = 0;
        assert_eq!(reopen_pause(&e, b, &mut streak), SIGNAL_HOLDOFF * 2);
        assert_eq!(reopen_pause(&e, b, &mut streak), SIGNAL_HOLDOFF * 4);
        assert_eq!(
            reopen_pause(&anyhow::anyhow!("connection refused"), b, &mut streak),
            b
        );
        assert_eq!(streak, 2, "another error keeps the LOADING step");
        assert_eq!(reopen_pause(&e, b, &mut streak), SIGNAL_HOLDOFF * 8);
    }

    /// A quiet retirement replaces only the connection of the generation it names (never a
    /// replacement), and is not counted as a change of the store.
    #[tokio::test]
    async fn a_quiet_retirement_replaces_only_the_named_generation() {
        use crate::store::test_support::{store_missing, STORE_CONNECT_TIMEOUT, TEST_STORE};
        let url = format!("redis://{TEST_STORE}");
        let connected = tokio::time::timeout(
            STORE_CONNECT_TIMEOUT,
            StoreConn::connect(&url, "test", "testnet-retire".to_string(), Role::Primary),
        )
        .await;
        let c = match connected {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return store_missing(&format!("the test store {url}"), &e),
            Err(_) => {
                return store_missing(
                    &format!("the test store {url}"),
                    &format!("no connection within {STORE_CONNECT_TIMEOUT:?}"),
                )
            }
        };
        let g = c.generation();
        assert!(
            !c.retire_quietly("timeout", g + 1),
            "not the current connection"
        );
        assert!(c.usable_now(), "nothing started");
        assert!(c.retire_quietly("timeout", g));
        assert!(c.wait_for_reconnect(g, Duration::from_secs(5)).await);
        assert_eq!(
            c.failover_generation(),
            0,
            "quiet: not a change of the store"
        );
        assert!(c.usable_now());
        // A quiet replacement given up for a stale generation goes back to idle, unless a
        // failover signal upgraded it meanwhile: then it stays claimed and runs.
        c.reconnecting.store(RECONNECT_QUIET, Ordering::Release);
        assert!(c.abandon_quiet());
        assert_eq!(c.reconnecting.load(Ordering::Acquire), IDLE);
        c.reconnecting.store(RECONNECT_FAILOVER, Ordering::Release);
        assert!(!c.abandon_quiet());
        assert_eq!(c.reconnecting.load(Ordering::Acquire), RECONNECT_FAILOVER);
        c.reconnecting.store(IDLE, Ordering::Release);
        // A failover signal that upgrades a running quiet replacement is counted under its own
        // reason.
        crate::health::init_metrics();
        let upgraded = || -> f64 {
            crate::health::REGISTRY
                .gather()
                .iter()
                .filter(|f| f.name() == "ohttp_store_reconnect_total")
                .flat_map(|f| f.get_metric().iter())
                .filter(|m| {
                    let l = m.get_label();
                    let has = |k: &str, v: &str| l.iter().any(|p| p.name() == k && p.value() == v);
                    has("network", "testnet-retire")
                        && has("store", "test")
                        && has("reason", "READONLY")
                })
                .map(|m| m.get_counter().get_value())
                .sum()
        };
        let before = upgraded();
        c.reconnecting.store(RECONNECT_QUIET, Ordering::Release);
        c.last_swap_ms.store(0, Ordering::Relaxed);
        assert!(!c.trigger("READONLY"), "a replacement is running already");
        assert_eq!(c.reconnecting.load(Ordering::Acquire), RECONNECT_FAILOVER);
        assert_eq!(upgraded(), before + 1.0);
        c.reconnecting.store(IDLE, Ordering::Release);
    }

    fn server_error(line: &str) -> RedisError {
        // Parse a RESP error line the way the client does.
        let mut parser = redis::Parser::new();
        match parser.parse_value(format!("-{line}\r\n").as_bytes()) {
            Ok(Value::ServerError(e)) => e.into(),
            Err(e) => e,
            Ok(v) => panic!("not an error: {v:?}"),
        }
    }

    #[test]
    fn test_failover_signals() {
        let readonly = server_error("READONLY You can't write against a read only replica.");
        assert!(is_failover_signal(&readonly, Role::Primary));
        assert!(!is_failover_signal(&readonly, Role::Any));
        let moved = server_error("MOVED 3999 127.0.0.1:6381");
        assert!(is_failover_signal(&moved, Role::Primary));
        let wait = server_error("ERR WAIT cannot be used with replica instances. Please also note that writes to replicas are just local and are not propagated.");
        assert!(is_failover_signal(&wait, Role::Primary));
        assert!(!is_failover_signal(&wait, Role::Any));
        let unblocked = server_error(
            "UNBLOCKED force unblock from blocking operation, instance state changed (master -> replica?)",
        );
        assert!(is_failover_signal(&unblocked, Role::Primary));
        assert!(is_failover_signal(&unblocked, Role::Any));
        assert!(is_failover_signal(
            &server_error("LOADING Redis is loading the dataset in memory"),
            Role::Primary
        ));
        assert!(is_failover_signal(
            &server_error(
                "MASTERDOWN Link with MASTER is down and replica-serve-stale-data is set to 'no'."
            ),
            Role::Primary
        ));
        let io: RedisError =
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset").into();
        assert!(is_failover_signal(&io, Role::Any));
        // Only signals about the node are role signals; a broken connection is not.
        assert!(is_role_signal(&readonly));
        assert!(is_role_signal(&moved));
        assert!(is_role_signal(&wait));
        assert!(is_role_signal(&unblocked));
        assert!(!is_role_signal(&io));
        assert!(!is_role_signal(&server_error(
            "LOADING Redis is loading the dataset in memory"
        )));
        // Ordinary command errors are not.
        let wrongtype =
            server_error("WRONGTYPE Operation against a key holding the wrong kind of value");
        assert!(!is_failover_signal(&wrongtype, Role::Primary));
        assert!(!is_failover_signal(
            &server_error("ERR unknown command 'ROLE'"),
            Role::Primary
        ));
        let noperm =
            server_error("NOPERM User default has no permissions to run the 'role' command");
        assert!(!is_failover_signal(&noperm, Role::Primary));
        // Both mean "the role cannot be asked": accepted like a store without ROLE.
        assert!(role_not_available(&noperm));
        assert!(role_not_available(&server_error(
            "ERR unknown command 'ROLE'"
        )));
        assert!(!role_not_available(&readonly));
        assert!(!role_not_available(&io));
    }

    #[test]
    fn store_errors_are_logged_without_addresses() {
        for (raw, want) in [
            (
                "Connection refused (os error 111) to 192.0.2.7:6379",
                "Connection refused (os error 111) to <addr>",
            ),
            (
                "failed to connect to [2001:db8::1]:6380.",
                "failed to connect to <addr>.",
            ),
            ("peer [::1] refused", "peer <addr>] refused"),
            (
                "dns error for store.example.com:6379: no record",
                "dns error for <addr>: no record",
            ),
            (
                "bad url redis://user:pw@store.example.com/2",
                "bad url <addr>",
            ),
            (
                "READONLY You can't write against a read only replica.",
                "READONLY You can't write against a read only replica.",
            ),
            ("timed out after 250ms", "timed out after 250ms"),
            ("MOVED 3999 192.0.2.5:6381", "MOVED 3999 <addr>"),
            ("ASK 12 node-2.cache.internal:6379", "ASK 12 <addr>"),
            ("no route to store.example.com", "no route to <addr>"),
            (
                "failed (endpoint=store.example.com:6380)",
                "failed (<addr>)",
            ),
            ("addr=192.0.2.9:6379 lost", "<addr> lost"),
            ("needs Redis 7.0 or later", "needs Redis 7.0 or later"),
        ] {
            assert_eq!(redact_addrs(&raw), want, "{raw}");
        }
        // Store errors: only a listed code (never its detail), an I/O error without its text.
        for (line, want) in [
            ("MOVED 3999 192.0.2.5:6381", "MOVED"),
            ("ASK 12 [2001:db8::7]:6379", "ASK"),
            (
                "READONLY You can't write against a read only replica.",
                "READONLY",
            ),
            ("ERR connect to 'cachehost:6379' failed", "ERR"),
            ("ERR endpoint=\"store-1.internal:6380\",retry", "ERR"),
            ("NOAUTH node=192.0.2.9:6379 wants a password", "NOAUTH"),
            ("CUSTOMCODE leaked store.example.com secret", "server error"),
        ] {
            assert_eq!(store_error(&server_error(line)), want, "{line}");
        }
        let io: RedisError = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connect to store.example.com:6379 refused",
        )
        .into();
        assert_eq!(store_error(&io), "I/O error: connection refused");
        // Errors of opening a connection: the store or I/O error in them, our own messages,
        // nothing else.
        let refused = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connect to [2001:db8::1]:6379 refused",
        ));
        assert_eq!(error_summary(&refused), "I/O error: ConnectionRefused");
        let server = anyhow::Error::from(server_error("ERR dial 'cachehost:6379'"))
            .context("opening store.example.com:6379");
        assert_eq!(error_summary(&server), "ERR");
        assert_eq!(
            error_summary(&anyhow::anyhow!("the endpoint still reaches a replica")),
            "the endpoint still reaches a replica"
        );
        assert_eq!(
            error_summary(&anyhow::anyhow!("dial cachehost:6379 (192.0.2.3) failed")),
            "connection failed"
        );
    }

    #[test]
    fn loading_backs_off_and_other_signals_do_not() {
        assert_eq!(signal_holdoff("READONLY", 7), SIGNAL_HOLDOFF);
        assert_eq!(signal_holdoff("LOADING", 0), SIGNAL_HOLDOFF);
        assert_eq!(signal_holdoff("LOADING", 1), SIGNAL_HOLDOFF * 2);
        assert_eq!(signal_holdoff("LOADING", 3), SIGNAL_HOLDOFF * 8);
        assert_eq!(signal_holdoff("LOADING", 4), Duration::from_secs(8));
        assert_eq!(signal_holdoff("LOADING", 40), Duration::from_secs(8));
        // A failover signal after a LOADING streak is not delayed, and ends the streak.
        let streak = AtomicU32::new(4);
        assert_eq!(holdoff_after("LOADING", &streak), Duration::from_secs(8));
        assert_eq!(holdoff_after("READONLY", &streak), SIGNAL_HOLDOFF);
        assert_eq!(streak.load(Ordering::Relaxed), 0);
        assert_eq!(holdoff_after("LOADING", &streak), SIGNAL_HOLDOFF);
    }

    #[test]
    fn test_parse_role() {
        let master = Value::Array(vec![
            Value::BulkString(b"master".to_vec()),
            Value::Int(0),
            Value::Array(vec![]),
        ]);
        assert_eq!(parse_role(&master), Some(true));
        let replica = Value::Array(vec![
            Value::BulkString(b"slave".to_vec()),
            Value::BulkString(b"192.0.2.1".to_vec()),
            Value::Int(6379),
            Value::BulkString(b"connected".to_vec()),
            Value::Int(0),
        ]);
        assert_eq!(parse_role(&replica), Some(false));
        assert_eq!(parse_role(&Value::Okay), None);
    }

    #[test]
    fn store_clients_keep_tcp_keepalive_on() {
        // As `main` does at startup (a `rediss://` client needs the process default provider).
        crate::forward_tls::install_default_provider();
        assert!(tcp_settings().keepalive().is_some());
        for url in [
            "redis://127.0.0.1:6379/3",
            "rediss://:pw@store.example:6380",
        ] {
            let c = client(url).unwrap();
            assert!(
                c.get_connection_info().tcp_settings().keepalive().is_some(),
                "{url}"
            );
        }
    }

    #[test]
    fn store_connections_have_no_client_timeouts() {
        let config = manager_config(MANAGER_RETRIES, Some(STORE_CONNECT_TIMEOUT));
        assert_eq!(config.response_timeout(), None);
        assert_eq!(config.connection_timeout(), Some(STORE_CONNECT_TIMEOUT));
        assert_eq!(config.number_of_retries(), MANAGER_RETRIES);
        assert_eq!(config.exponent_base(), 2.0);
        // The delays average 100 ms, 200 ms, ...: [d, 2d) has the mean 1.5 d.
        assert_eq!(config.min_delay().as_micros() * 3 / 2, 100_000);
        let config = default_manager_config();
        assert_eq!(config.response_timeout(), None);
        assert_eq!(config.connection_timeout(), Some(STORE_CONNECT_TIMEOUT));
        assert_eq!(config.number_of_retries(), DEFAULT_MANAGER_RETRIES);
    }

    #[test]
    fn a_parse_error_is_never_a_failover_signal() {
        // A conversion failure has the kind of a malformed reply (`ErrorKind::Parse`);
        // `a_malformed_reply_ends_the_connection` covers the malformed one. Either is a plain
        // command failure, for every role (redis-rs counts `Parse` as unrecoverable).
        let parse: RedisError =
            redis::from_redis_value::<i64>(Value::BulkString(b"not a number".to_vec()))
                .unwrap_err()
                .into();
        assert_eq!(parse.kind(), ErrorKind::Parse);
        assert!(!is_failover_signal(&parse, Role::Primary));
        assert!(!is_failover_signal(&parse, Role::Any));
        let auth: RedisError = (ErrorKind::AuthenticationFailed, "refused").into();
        assert!(is_failover_signal(&auth, Role::Any));
    }

    /// A refused `AUTH` while connecting (`ErrorKind::AuthenticationFailed`, which redis-rs
    /// retries by reconnecting) is a failover signal; a command refused with `NOAUTH` or
    /// `NOPERM` is none, for any role (redis-rs does not retry them): the command fails, which a
    /// security store's caller treats as a failed check (fail-closed), and no reconnect would
    /// help. The cache stays fail-open for all of them (`cache::CacheOpen::AuthFailed`).
    #[test]
    fn auth_and_acl_refusals_are_classified() {
        let auth: RedisError = (ErrorKind::AuthenticationFailed, "refused").into();
        assert!(auth.is_unrecoverable_error());
        assert!(is_failover_signal(&auth, Role::Primary));
        for line in [
            "NOAUTH Authentication required.",
            "NOPERM User x has no permissions to run the 'set' command",
        ] {
            let e: RedisError = match error_reply(line) {
                Value::ServerError(e) => e.into(),
                _ => unreachable!(),
            };
            assert!(!e.is_unrecoverable_error(), "{line}");
            assert!(!is_failover_signal(&e, Role::Primary), "{line}");
            assert!(!is_failover_signal(&e, Role::Any), "{line}");
        }
    }

    /// A fake store on a local port: it answers the connection setup (the two `CLIENT SETINFO`
    /// of redis-rs, `+OK` each), then, once `after` more commands came, sends `reply`, and then
    /// closes the connection (`close`) or keeps it open without answering.
    async fn fake_store(after: usize, reply: &'static [u8], close: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut buf, mut setup_done) = (Vec::new(), false);
            let mut chunk = [0u8; 4096];
            // Complete commands received so far (their names), in order.
            let mut taken: Vec<Vec<u8>> = Vec::new();
            loop {
                let n = match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                let commands = {
                    taken.extend(take_commands(&mut buf));
                    taken.len()
                };
                if !setup_done && commands >= 2 {
                    sock.write_all(b"+OK\r\n+OK\r\n").await.unwrap();
                    setup_done = true;
                }
                if setup_done && commands >= 2 + after {
                    sock.write_all(reply).await.unwrap();
                    if close {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
            }
        });
        format!("redis://{addr}")
    }

    #[tokio::test]
    async fn a_pipeline_whose_connection_breaks_after_a_server_error_is_a_failover_signal() {
        let url = fake_store(2, b"-ERR boom\r\n", true).await;
        let mut conn = client(url.as_str())
            .unwrap()
            .get_multiplexed_async_connection_with_config(&async_config())
            .await
            .unwrap();
        let mut pipe = redis::pipe();
        pipe.cmd("SET").arg("k").arg("v").cmd("GET").arg("k");
        let e = timeout(
            Duration::from_secs(5),
            query_pipe::<(String, String)>(&pipe, &mut conn),
        )
        .await
        .expect("answered")
        .unwrap_err();
        assert!(e.is_io_error(), "{e}");
        assert!(is_failover_signal(&e, Role::Any), "{e}");
    }

    /// `SET` + `WAIT` answered with one reply or with three: a malformed reply (`Parse`), a
    /// command failure (the caller fails closed, no failover signal), never taken for an
    /// outcome.
    #[tokio::test]
    async fn a_set_and_wait_without_two_replies_is_a_malformed_reply() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET")
            .arg("k")
            .arg("v")
            .arg("XX")
            .cmd("WAIT")
            .arg(1)
            .arg(10);
        for replies in [
            vec![Value::Okay],
            vec![Value::Okay, Value::Int(1), Value::Int(1)],
        ] {
            let n = replies.len();
            let e = query_set_then_wait::<i64>(&pipe, &mut Replies(replies), -1, |_| {})
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Parse, "{n} replies: {e}");
            assert!(!is_failover_signal(&e, Role::Primary), "{n} replies");
        }
    }

    /// `SET` + `WAIT` whose connection breaks after the `SET`'s `+OK`: the `WAIT`'s reply never
    /// came (no error of it can be hidden), the result is the I/O error, a failover signal for
    /// every role, handled by the caller with the result; nothing is handed to `on_wait_error`.
    /// With both replies in (`+OK`, then a `WAIT` error) and then the break, the result is the
    /// `WAIT`'s error itself, again handled by the caller with the result (handing it to
    /// `on_wait_error` as well would count it twice).
    #[tokio::test]
    async fn a_set_and_wait_cut_after_the_set_is_a_failover_signal_for_every_role() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET")
            .arg("k")
            .arg("v")
            .arg("NX")
            .cmd("WAIT")
            .arg(1)
            .arg(10);
        for (reply, wait_code) in [
            (&b"+OK\r\n"[..], None),
            (
                &b"+OK\r\n-UNBLOCKED force unblock from blocking operation\r\n"[..],
                Some("UNBLOCKED"),
            ),
        ] {
            let url = fake_store(2, reply, true).await;
            let mut conn = client(url.as_str())
                .unwrap()
                .get_multiplexed_async_connection_with_config(&async_config())
                .await
                .unwrap();
            let handed = std::sync::Mutex::new(false);
            let e = timeout(
                Duration::from_secs(5),
                query_set_then_wait::<i64>(&pipe, &mut conn, -1, |_| {
                    *handed.lock().unwrap() = true
                }),
            )
            .await
            .expect("answered")
            .unwrap_err();
            match wait_code {
                None => assert!(e.is_io_error() || e.is_connection_dropped(), "{e}"),
                Some(code) => assert_eq!(e.code(), Some(code), "{e}"),
            }
            assert!(is_failover_signal(&e, Role::Primary), "{e}");
            assert!(is_failover_signal(&e, Role::Any), "{e}");
            assert!(!*handed.lock().unwrap(), "{e}");
        }
    }

    #[tokio::test]
    async fn a_malformed_reply_ends_the_connection() {
        // `?` starts no RESP type: that command fails (no failover signal), the connection is
        // given up, and the next command on it reports an I/O error (a failover signal).
        let url = fake_store(1, b"?garbage\r\n", false).await;
        let mut conn = client(url.as_str())
            .unwrap()
            .get_multiplexed_async_connection_with_config(&async_config())
            .await
            .unwrap();
        let first = timeout(
            Duration::from_secs(5),
            redis::cmd("GET").arg("k").query_async::<Value>(&mut conn),
        )
        .await
        .expect("answered")
        .unwrap_err();
        assert_eq!(first.kind(), ErrorKind::Parse, "{first}");
        assert!(!is_failover_signal(&first, Role::Primary), "{first}");
        assert!(!is_failover_signal(&first, Role::Any), "{first}");
        let next = timeout(
            Duration::from_secs(5),
            redis::cmd("GET").arg("k").query_async::<Value>(&mut conn),
        )
        .await
        .expect("answered")
        .unwrap_err();
        assert!(next.is_io_error(), "{next}");
        assert!(is_failover_signal(&next, Role::Any), "{next}");
    }

    #[tokio::test]
    async fn an_empty_pipeline_with_a_tuple_reply_fails_without_sending() {
        // A store that never answers: anything sent would hang until the timeout.
        let url = fake_store(usize::MAX - 2, b"", false).await;
        let mut conn = client(url.as_str())
            .unwrap()
            .get_multiplexed_async_connection_with_config(&async_config())
            .await
            .unwrap();
        let pipe = redis::pipe();
        let r = timeout(
            Duration::from_secs(1),
            query_pipe::<(i64,)>(&pipe, &mut conn),
        )
        .await
        .expect("no round trip");
        assert_eq!(r.unwrap_err().kind(), ErrorKind::Parse);
        let r = timeout(
            Duration::from_secs(1),
            query_pipe::<Vec<i64>>(&pipe, &mut conn),
        )
        .await
        .expect("no round trip");
        assert!(r.unwrap().is_empty());
    }

    /// Replies of a pipeline as a connection would hand them back (no store).
    struct Replies(Vec<Value>);

    impl redis::aio::ConnectionLike for Replies {
        fn req_packed_command<'a>(
            &'a mut self,
            _: &'a redis::Cmd,
        ) -> redis::RedisFuture<'a, Value> {
            Box::pin(async { Err(RedisError::from((ErrorKind::Client, "single command"))) })
        }

        fn req_packed_commands<'a>(
            &'a mut self,
            _: &'a redis::Pipeline,
            _: usize,
            _: usize,
        ) -> redis::RedisFuture<'a, Vec<Value>> {
            let replies = self.0.clone();
            Box::pin(async move { Ok(replies) })
        }

        fn get_db(&self) -> i64 {
            0
        }
    }

    /// Pipelines with `.ignore()`d commands and server errors (redis-rs 1.8.6 filters the
    /// ignored results in place, #2703): an error of an ignored command is still the pipeline's
    /// error, the failover signal first (`first_error`); without errors, the results of the
    /// commands not ignored, in order.
    #[tokio::test]
    async fn pipelines_with_ignored_commands_report_their_errors() {
        let bulk = |s: &str| Value::BulkString(s.as_bytes().to_vec());
        let mut pipe = redis::pipe();
        pipe.cmd("SET")
            .arg("a")
            .arg(1)
            .ignore()
            .cmd("GET")
            .arg("a")
            .cmd("SET")
            .arg("b")
            .arg(2)
            .ignore()
            .cmd("GET")
            .arg("b");
        let ok: (String, String) = query_pipe(
            &pipe,
            &mut Replies(vec![Value::Okay, bulk("1"), Value::Okay, bulk("2")]),
        )
        .await
        .unwrap();
        assert_eq!(ok, ("1".to_string(), "2".to_string()));
        let readonly = "READONLY You can't write against a read only replica.";
        let wrongtype = "WRONGTYPE Operation against a key holding the wrong kind of value";
        for (replies, code) in [
            // An ignored command's error.
            (
                vec![Value::Okay, bulk("1"), error_reply(readonly), bulk("2")],
                "READONLY",
            ),
            // An ordinary error first, the failover signal in an ignored command after it.
            (
                vec![
                    error_reply(wrongtype),
                    bulk("1"),
                    error_reply(readonly),
                    bulk("2"),
                ],
                "READONLY",
            ),
            // Only an ordinary error, in a command not ignored.
            (
                vec![Value::Okay, error_reply(wrongtype), Value::Okay, bulk("2")],
                "WRONGTYPE",
            ),
        ] {
            let e = query_pipe::<(String, String)>(&pipe, &mut Replies(replies))
                .await
                .unwrap_err();
            assert_eq!(e.code(), Some(code), "{e}");
        }
    }

    /// A DNS answer without any address (redis-rs reports it as an I/O error since 1.8.6 for
    /// its own resolver too, #2754, as it always did for a configured one): an I/O error and a
    /// failover signal for every role, never a configuration error, so the reconnect loops
    /// retry it like any lost store.
    #[tokio::test]
    async fn an_empty_dns_answer_is_an_io_error_and_a_failover_signal() {
        struct NoAddresses;
        impl redis::io::AsyncDNSResolver for NoAddresses {
            fn resolve<'a, 'b: 'a>(
                &'a self,
                _host: &'b str,
                _port: u16,
            ) -> redis::RedisFuture<'a, Box<dyn Iterator<Item = std::net::SocketAddr> + Send + 'a>>
            {
                Box::pin(async {
                    Ok(Box::new(std::iter::empty())
                        as Box<dyn Iterator<Item = std::net::SocketAddr> + Send>)
                })
            }
        }
        let c = client("redis://store.example:6379").unwrap();
        let Err(e) = c
            .get_multiplexed_async_connection_with_config(
                &async_config().set_dns_resolver(NoAddresses),
            )
            .await
        else {
            panic!("connected without an address");
        };
        assert!(e.is_io_error(), "{e}");
        assert_ne!(e.kind(), ErrorKind::InvalidClientConfig, "{e}");
        assert!(is_failover_signal(&e, Role::Primary), "{e}");
        assert!(is_failover_signal(&e, Role::Any), "{e}");
    }

    /// `open` on a name that does not resolve (`.invalid`, RFC 6761): an error within its
    /// budget, an I/O error underneath (a failover signal), which `StoreConn`'s reconnect loop
    /// retries like any failed attempt.
    #[tokio::test]
    async fn open_reports_an_unresolvable_name_as_an_io_error() {
        let c = client("redis://store.invalid:6379").unwrap();
        let started = Instant::now();
        let Err(e) = open_within(
            &c,
            MANAGER_RETRIES,
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .await
        else {
            panic!("resolved an .invalid name");
        };
        assert!(started.elapsed() < Duration::from_secs(6), "{e}");
        let redis_error = e
            .chain()
            .find_map(|c| c.downcast_ref::<RedisError>())
            .unwrap_or_else(|| panic!("not a store error: {e:#}"));
        assert!(redis_error.is_io_error(), "{redis_error}");
        assert!(
            is_failover_signal(redis_error, Role::Primary),
            "{redis_error}"
        );
    }

    fn error_reply(line: &str) -> Value {
        match redis::Parser::new().parse_value(format!("-{line}\r\n").as_bytes()) {
            Ok(v @ Value::ServerError(_)) => v,
            other => panic!("not an error reply: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_pipeline_with_several_failed_commands_reports_the_first_failover_signal() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET").arg("a").arg(1).ignore();
        pipe.cmd("LPUSH").arg("a").arg(2);
        pipe.cmd("UNBLOCKED");
        pipe.cmd("WAIT").arg(1).arg(10);
        let mut conn = Replies(vec![
            Value::Okay,
            error_reply("WRONGTYPE Operation against a key holding the wrong kind of value"),
            error_reply("UNBLOCKED force unblock from blocking operation"),
            error_reply("ERR WAIT cannot be used with replica instances."),
        ]);
        let e = query_pipe::<(i64, i64, i64)>(&pipe, &mut conn)
            .await
            .unwrap_err();
        // The first error that says the node is not a usable primary, before the WRONGTYPE.
        assert_eq!(e.code(), Some("UNBLOCKED"));
        assert_eq!(store_error(&e), "UNBLOCKED");
        // Without such an error: the first one, with its code and detail.
        let mut conn = Replies(vec![
            Value::Okay,
            error_reply("WRONGTYPE Operation against a key holding the wrong kind of value"),
            error_reply("ERR value is not an integer or out of range"),
            Value::Int(0),
        ]);
        let e = query_pipe::<(i64, i64, i64)>(&pipe, &mut conn)
            .await
            .unwrap_err();
        assert_eq!(e.code(), Some("WRONGTYPE"));
        assert!(e.detail().is_some_and(|d| d.contains("wrong kind")));
        assert_eq!(store_error(&e), "WRONGTYPE");
        // A code redis-rs does not know (an extension error) keeps it too, as its signal.
        let mut conn = Replies(vec![
            Value::Okay,
            error_reply("UNBLOCKED force unblock from blocking operation"),
            Value::Int(0),
            Value::Int(0),
        ]);
        let e = query_pipe::<(i64, i64, i64)>(&pipe, &mut conn)
            .await
            .unwrap_err();
        assert_eq!(e.code(), Some("UNBLOCKED"));
        assert!(is_failover_signal(&e, Role::Any));
        // So does the refused WAIT's detail, behind an ordinary success.
        let mut conn = Replies(vec![
            Value::Okay,
            Value::Int(1),
            Value::Int(1),
            error_reply("ERR WAIT cannot be used with replica instances."),
        ]);
        let e = query_pipe::<(i64, i64, i64)>(&pipe, &mut conn)
            .await
            .unwrap_err();
        assert!(is_role_signal(&e), "{e}");
        assert!(is_failover_signal(&e, Role::Primary));
    }

    #[tokio::test]
    async fn a_failed_ignored_command_fails_its_pipeline() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET").arg("a").arg(1).arg("NX").ignore();
        pipe.cmd("SET").arg("b").arg(2).arg("NX").ignore();
        let mut conn = Replies(vec![
            Value::Okay,
            error_reply("READONLY You can't write against a read only replica."),
        ]);
        let e = query_pipe::<()>(&pipe, &mut conn).await.unwrap_err();
        assert_eq!(e.code(), Some("READONLY"));
        assert!(is_failover_signal(&e, Role::Primary));
        let mut conn = Replies(vec![Value::Okay, Value::Nil]);
        query_pipe::<()>(&pipe, &mut conn).await.unwrap();
    }

    #[tokio::test]
    async fn store_connections_wait_for_slow_replies() {
        // A reply after 1 s (longer than redis-rs' default response timeout of 500 ms), on a
        // connection of each kind.
        let Some(mut managed) = test_store().await else {
            return;
        };
        let key = format!("store-conn-missing:{}", std::process::id());
        let blpop = || redis::cmd("BLPOP").arg(&key).arg(1).clone();
        let started = Instant::now();
        let v: Value = blpop().query_async(&mut managed).await.unwrap();
        assert_eq!(v, Value::Nil);
        assert!(started.elapsed() >= Duration::from_millis(900));
        let url = format!("redis://{}", crate::store::test_support::TEST_STORE);
        let c = client(url.as_str()).unwrap();
        let mut opened = open(&c).await.unwrap();
        let v: Value = blpop().query_async(&mut opened).await.unwrap();
        assert_eq!(v, Value::Nil);
        let mut plain = c
            .get_multiplexed_async_connection_with_config(&async_config())
            .await
            .unwrap();
        let v: Value = blpop().query_async(&mut plain).await.unwrap();
        assert_eq!(v, Value::Nil);
    }

    /// A connection the store closes while idle is reported to the next command (an I/O error,
    /// a failover signal), and `StoreConn` replaces it through `open_checked` (the `ROLE` check):
    /// redis-rs (RESP2) does not replace an idle connection by itself.
    #[tokio::test]
    async fn a_connection_closed_while_idle_is_replaced_through_the_role_check() {
        use crate::store::test_support::{store_missing, STORE_CONNECT_TIMEOUT, TEST_STORE};
        let url = format!("redis://{TEST_STORE}");
        let c = match timeout(
            STORE_CONNECT_TIMEOUT,
            StoreConn::connect(&url, "test", "testnet-kill".to_string(), Role::Primary),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return store_missing(&url, &e),
            Err(e) => return store_missing(&url, &e),
        };
        // `StoreConn::connect`'s own client is one of `client`.
        assert!(c
            .client
            .get_connection_info()
            .tcp_settings()
            .keepalive()
            .is_some());
        let id: i64 = redis::cmd("CLIENT")
            .arg("ID")
            .query_async(&mut c.get())
            .await
            .unwrap();
        let mut admin = manager(client(url.as_str()).unwrap()).await.unwrap();
        let killed: i64 = redis::cmd("CLIENT")
            .arg("KILL")
            .arg("ID")
            .arg(id)
            .query_async(&mut admin)
            .await
            .unwrap();
        assert_eq!(killed, 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let g = c.generation();
        let r = timeout(
            Duration::from_secs(5),
            redis::cmd("PING").query_async::<String>(&mut c.get()),
        )
        .await
        .expect("answered");
        let e = r.as_ref().expect_err("the killed connection reports it");
        assert!(is_failover_signal(e, Role::Primary), "{e}");
        c.observe(&r);
        assert!(c.wait_for_reconnect(g, Duration::from_secs(10)).await);
        assert!(c.usable());
        let new_id: i64 = redis::cmd("CLIENT")
            .arg("ID")
            .query_async(&mut c.get())
            .await
            .unwrap();
        assert_ne!(new_id, id);
    }

    /// As `main` does at startup, then a TLS acceptor for `127.0.0.1` on the process default
    /// provider (the one store connections use), and its self-signed certificate (PEM).
    fn tls_store_acceptor() -> (tokio_rustls::TlsAcceptor, String) {
        crate::forward_tls::install_default_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .unwrap();
        (
            tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            cert.cert.pem(),
        )
    }

    /// A `rediss://` store whose certificate is trusted: the handshake (on the process default
    /// provider) and a command succeed. The trust anchor is the test's own (the store path's
    /// client otherwise trusts the webpki roots).
    #[tokio::test]
    async fn a_rediss_store_with_a_trusted_certificate_answers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (acceptor, pem) = tls_store_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (group_tx, group_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let group = format!(
                "{:?}",
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name())
            );
            let _ = group_tx.send(group);
            let (mut buf, mut chunk, mut setup_done) = (Vec::new(), [0u8; 4096], false);
            // Complete commands received so far (their names), in order.
            let mut taken: Vec<Vec<u8>> = Vec::new();
            loop {
                let n = match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                let commands = {
                    taken.extend(take_commands(&mut buf));
                    taken.len()
                };
                if !setup_done && commands >= 2 {
                    tls.write_all(b"+OK\r\n+OK\r\n").await.unwrap();
                    setup_done = true;
                }
                if setup_done && commands >= 3 {
                    tls.write_all(b"+PONG\r\n").await.unwrap();
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
            }
        });
        let c = client_trusting(&format!("rediss://{addr}"), &pem).unwrap();
        let mut conn = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered")
        .unwrap();
        let pong: String = timeout(
            Duration::from_secs(5),
            redis::cmd("PING").query_async(&mut conn),
        )
        .await
        .expect("answered")
        .unwrap();
        assert_eq!(pong, "PONG");
        // The group the process default prefers (its first), whichever provider it is.
        let preferred = format!(
            "{:?}",
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .kx_groups[0]
                .name()
        );
        assert_eq!(group_rx.await.unwrap(), format!("Some({preferred})"));
    }

    /// The provider store TLS runs on (the process default, `client`), whichever it is: it
    /// keeps a classical key exchange group a store without post-quantum groups can answer
    /// (P-256, which managed stores have), and the TLS 1.3 suite every TLS 1.3 server has.
    #[test]
    fn the_store_tls_provider_keeps_a_classical_group() {
        crate::forward_tls::install_default_provider();
        let p = rustls::crypto::CryptoProvider::get_default().unwrap();
        let groups: Vec<rustls::NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert!(
            groups.contains(&rustls::NamedGroup::secp256r1),
            "{groups:?}"
        );
        let suites: Vec<rustls::CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        assert!(
            suites.contains(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            "{suites:?}"
        );
        // TLS 1.3 only (the gateway's rustls has no TLS 1.2: a store limited to TLS 1.2 does
        // not connect), and the signatures of the usual certificate chains: RSA (PKCS#1 v1.5
        // and PSS) and ECDSA P-256 / P-384.
        assert!(
            p.cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13),
            "{suites:?}"
        );
        let schemes = p.signature_verification_algorithms.supported_schemes();
        for scheme in [
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
        ] {
            assert!(schemes.contains(&scheme), "{scheme:?}: {schemes:?}");
        }
    }

    /// A TLS store with `config` (certificate `pem`, trusted by the client): the store client
    /// connects and a `PING` is answered. The negotiated protocol version and group.
    async fn tls_store_ping(config: rustls::ServerConfig, pem: &str) -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<(String, String)>();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let session = &tls.get_ref().1;
            let _ = tx.send((
                format!("{:?}", session.protocol_version()),
                format!(
                    "{:?}",
                    session.negotiated_key_exchange_group().map(|g| g.name())
                ),
            ));
            let (mut buf, mut chunk, mut answered) = (Vec::new(), [0u8; 4096], 0usize);
            // Complete commands received so far (their names), in order.
            let mut taken: Vec<Vec<u8>> = Vec::new();
            loop {
                let n = match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                let commands = {
                    taken.extend(take_commands(&mut buf));
                    taken.len()
                };
                while answered < commands {
                    let reply: &[u8] = if answered < 2 {
                        b"+OK\r\n"
                    } else {
                        b"+PONG\r\n"
                    };
                    if tls.write_all(reply).await.is_err() {
                        return;
                    }
                    answered += 1;
                }
            }
        });
        let c = client_trusting(&format!("rediss://{addr}"), pem).unwrap();
        let mut conn = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered")
        .unwrap();
        let pong: String = redis::cmd("PING").query_async(&mut conn).await.unwrap();
        assert_eq!(pong, "PONG");
        rx.await.unwrap()
    }

    /// The installed default provider (both ends here), on the server side for `versions`.
    fn store_server_config(
        versions: &[&'static rustls::SupportedProtocolVersion],
        cert: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> rustls::ServerConfig {
        crate::forward_tls::install_default_provider();
        let provider = (**rustls::crypto::CryptoProvider::get_default().unwrap()).clone();
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap()
    }

    /// End to end through redis-rs and tokio-rustls (not a hand-built error): a store that
    /// requires a client certificate the client does not have refuses the handshake with a
    /// fatal alert (on TLS 1.3, read after the client's side of the handshake is done), which
    /// `tls_failure` names "alert received".
    #[tokio::test]
    async fn a_store_that_refuses_the_handshake_is_an_alert_received() {
        crate::forward_tls::install_default_provider();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone();
        let server = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let client_ca = rcgen::generate_simple_self_signed(vec!["client-ca".to_string()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(client_ca.cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(server.signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // After the refusal, read until the client closes: on TLS 1.3 the client
                    // writes its first command before it reads the alert, which a closed
                    // socket could turn into a reset.
                    if let Err((_, mut tcp)) = acceptor.accept(tcp).into_fallible().await {
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = tokio::io::AsyncReadExt::read(&mut tcp, &mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });
        let c = client_trusting(&format!("rediss://{addr}"), &server.cert.pem()).unwrap();
        let Err(e) = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered") else {
            panic!("connected without a client certificate");
        };
        assert_eq!(tls_failure(&e), Some("alert received"), "{e}");
    }

    /// A store that speaks TLS 1.2 at most (an OpenSSL server, as `pq_tls`'s tests use): refused
    /// at the handshake, a TLS failure (`tls_failure` names it), not a hang: the gateway's rustls
    /// offers TLS 1.3 only.
    #[tokio::test]
    async fn a_tls12_only_store_is_refused() {
        use crate::pq_tls::tests::{identity, spawn_server, Identity, Server};
        let (key, cert) = identity(Identity::Trusted);
        let pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
        let addr = spawn_server(Server::Tls12Only);
        let c = client_trusting(&format!("rediss://{addr}"), &pem).unwrap();
        let Err(e) = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered") else {
            panic!("connected to a store limited to TLS 1.2");
        };
        // The server's protocol_version alert (or, should it answer with TLS 1.2, rustls's own
        // refusal of that version).
        assert!(
            matches!(
                tls_failure(&e),
                Some("alert received" | "peer incompatible")
            ),
            "{e}"
        );
        // The control: the same certificate and trust anchor pass a TLS 1.3 handshake.
        let config = store_server_config(
            &[&rustls::version::TLS13],
            rustls::pki_types::CertificateDer::from(cert.to_der().unwrap()),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.private_key_to_pkcs8().unwrap().into()),
        );
        let (version, _) = tls_store_ping(config, &pem).await;
        assert_eq!(version, "Some(TLSv1_3)");
    }

    /// A store with an RSA certificate: reached (on TLS 1.3, the only version of the gateway's
    /// rustls).
    #[tokio::test]
    async fn a_store_with_an_rsa_certificate_is_reached() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        for (versions, want) in [(&[&rustls::version::TLS13][..], "Some(TLSv1_3)")] {
            let config = store_server_config(
                versions,
                cert.der().clone(),
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            );
            let (version, _) = tls_store_ping(config, &cert.pem()).await;
            assert_eq!(version, want);
        }
    }

    /// A store whose TLS knows only P-256 (a classical-only server): the store client still
    /// connects, on that group.
    #[tokio::test]
    async fn a_classical_only_tls_store_is_reached() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::forward_tls::install_default_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        // The installed default (the provider of both ends here), reduced to P-256.
        let mut provider = (**rustls::crypto::CryptoProvider::get_default().unwrap()).clone();
        provider
            .kx_groups
            .retain(|g| g.name() == rustls::NamedGroup::secp256r1);
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (group_tx, group_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = group_tx.send(format!(
                "{:?}",
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name())
            ));
            let (mut buf, mut chunk, mut setup_done) = (Vec::new(), [0u8; 4096], false);
            // Complete commands received so far (their names), in order.
            let mut taken: Vec<Vec<u8>> = Vec::new();
            loop {
                let n = match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                let commands = {
                    taken.extend(take_commands(&mut buf));
                    taken.len()
                };
                if !setup_done && commands >= 2 {
                    tls.write_all(b"+OK\r\n+OK\r\n").await.unwrap();
                    setup_done = true;
                }
                if setup_done && commands >= 3 {
                    tls.write_all(b"+PONG\r\n").await.unwrap();
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
            }
        });
        let c = client_trusting(&format!("rediss://{addr}"), &cert.cert.pem()).unwrap();
        let mut conn = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered")
        .unwrap();
        let pong: String = redis::cmd("PING").query_async(&mut conn).await.unwrap();
        assert_eq!(pong, "PONG");
        assert_eq!(group_rx.await.unwrap(), "Some(secp256r1)");
    }

    /// For a store of any role, a malformed reply is no signal: the client's connection manager
    /// replaces the broken connection by itself, and the next command succeeds.
    #[tokio::test]
    async fn a_managed_connection_recovers_from_a_malformed_reply_by_itself() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut first = true;
            while let Ok((mut sock, _)) = listener.accept().await {
                let garbage = std::mem::replace(&mut first, false);
                tokio::spawn(async move {
                    let (mut buf, mut chunk, mut answered) = (Vec::new(), [0u8; 4096], 0usize);
                    // Complete commands received so far (their names), in order.
                    let mut taken: Vec<Vec<u8>> = Vec::new();
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let commands = {
                            taken.extend(take_commands(&mut buf));
                            taken.len()
                        };
                        while answered < commands {
                            let reply: &[u8] = match (answered, garbage) {
                                (0 | 1, _) => b"+OK\r\n",
                                (_, true) => b"?garbage\r\n",
                                (_, false) => b"+PONG\r\n",
                            };
                            if sock.write_all(reply).await.is_err() {
                                return;
                            }
                            answered += 1;
                        }
                    }
                });
            }
        });
        let mut m = manager(client(format!("redis://{addr}")).unwrap())
            .await
            .unwrap();
        let e = redis::cmd("PING")
            .query_async::<String>(&mut m)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Parse, "{e}");
        assert!(!is_failover_signal(&e, Role::Any));
        assert!(!is_failover_signal(&e, Role::Primary));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match redis::cmd("PING").query_async::<String>(&mut m).await {
                Ok(pong) => {
                    assert_eq!(pong, "PONG");
                    break;
                }
                Err(e) => assert!(Instant::now() < deadline, "not recovered: {e}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn a_single_command_error_of_a_pipeline_is_kept_as_it_is() {
        // One failed command (an error code redis-rs does not know): the same error, its kind
        // (an extension error), code and detail, and the same classification as alone.
        let alone = server_error("NOREPLICAS Not enough good replicas to write.");
        assert_eq!(first_error(alone.clone()), alone);
        let mut pipe = redis::pipe();
        pipe.cmd("SET").arg("a").arg(1);
        let mut conn = Replies(vec![error_reply(
            "NOREPLICAS Not enough good replicas to write.",
        )]);
        let e = query_pipe::<(String,)>(&pipe, &mut conn).await.unwrap_err();
        assert_eq!(e.kind(), alone.kind());
        assert_eq!(e.kind(), ErrorKind::Extension);
        assert_eq!(e.code(), Some("NOREPLICAS"));
        assert_eq!(e.detail(), alone.detail());
        for role in [Role::Primary, Role::Any] {
            assert_eq!(
                is_failover_signal(&e, role),
                is_failover_signal(&alone, role)
            );
        }
    }

    /// `auth_failure`: the refusals of credentials or rights by kind, and no other error.
    #[test]
    fn auth_refusals_have_their_kind() {
        for (line, kind) in [
            ("NOAUTH Authentication required.", "NOAUTH"),
            (
                "NOPERM User x has no permissions to run the 'get' command",
                "NOPERM",
            ),
            ("WRONGPASS invalid username-password pair", "WRONGPASS"),
        ] {
            let e: RedisError = match error_reply(line) {
                Value::ServerError(e) => e.into(),
                _ => unreachable!(),
            };
            assert_eq!(auth_failure(&e), Some(kind), "{line}");
        }
        for line in [
            "ERR unknown command",
            "READONLY You can't write against a read only replica.",
            "LOADING Redis is loading the dataset in memory",
        ] {
            let e: RedisError = match error_reply(line) {
                Value::ServerError(e) => e.into(),
                _ => unreachable!(),
            };
            assert_eq!(auth_failure(&e), None, "{line}");
        }
        let io = RedisError::from(std::io::Error::other("NOAUTH in some text"));
        assert_eq!(auth_failure(&io), None);
    }

    /// The fake stores' parser: a command split over reads is taken once, when complete; an
    /// argument that looks like a command (a `*` after a line end) is no command.
    #[test]
    fn the_fake_stores_take_each_command_once() {
        let set = b"*3\r\n$3\r\nset\r\n$1\r\nk\r\n$8\r\nv\r\n*1\r\nx\r\n";
        let ping = b"*1\r\n$4\r\nPING\r\n";
        let mut buf = Vec::new();
        let mut taken = Vec::new();
        for byte in set.iter().chain(ping) {
            buf.push(*byte);
            taken.extend(take_commands(&mut buf));
        }
        assert_eq!(taken, vec![b"SET".to_vec(), b"PING".to_vec()]);
        assert!(buf.is_empty());
        let mut buf = [&set[..], &ping[..5]].concat();
        assert_eq!(take_commands(&mut buf), vec![b"SET".to_vec()]);
        assert_eq!(buf, &ping[..5]);
    }

    /// Every rustls error `tls_failure` names, as redis-rs reports it (the rustls error in an
    /// I/O error), has its kind; an I/O error that is not TLS has none.
    #[test]
    fn every_named_tls_error_has_its_kind() {
        let io = |e: rustls::Error| {
            RedisError::from(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        };
        let cases = [
            (
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
                "invalid certificate",
            ),
            (rustls::Error::NoCertificatesPresented, "no certificate"),
            (
                rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::KeyShareExtensionRequired,
                ),
                "peer incompatible",
            ),
            (
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
                "alert received",
            ),
            (
                rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::BadCertChainExtensions),
                "peer misbehaved",
            ),
        ];
        for (error, kind) in cases {
            let text = error.to_string();
            assert_eq!(tls_failure(&io(error)), Some(kind), "{text}");
        }
        let refused = RedisError::from(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert_eq!(tls_failure(&refused), None);
        let other_io = RedisError::from(std::io::Error::other("connection reset by peer"));
        assert_eq!(tls_failure(&other_io), None);
        // A prefix later in an unrelated I/O error's text: no TLS failure.
        for text in [
            "proxy said: invalid peer certificate",
            "connection reset (peer misbehaved earlier)",
        ] {
            let e = RedisError::from(std::io::Error::other(text));
            assert_eq!(tls_failure(&e), None, "{text}");
        }
    }

    /// The keepalive of `tcp_settings` on this process's one socket connected to `peer`: time,
    /// interval and probe count, read back from the socket.
    #[cfg(target_os = "linux")]
    fn assert_keepalive_on_the_socket_to(peer: std::net::SocketAddr) {
        use std::os::fd::FromRawFd;
        let mut found = 0;
        for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
            let entry = entry.unwrap();
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let is_socket = std::fs::read_link(entry.path())
                .is_ok_and(|l| l.to_string_lossy().starts_with("socket:"));
            if !is_socket {
                continue;
            }
            // Another test can close this descriptor (and the number be reused) at any time:
            // work on a duplicate of our own, made by a call that fails on a closed descriptor
            // (then skipped). A reused number is another socket, told apart by its peer.
            // SAFETY: fcntl with F_DUPFD_CLOEXEC only reads the descriptor table; on success
            // the new descriptor is ours alone and owned (closed) by the `Socket`.
            let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                continue;
            }
            let socket = unsafe { socket2::Socket::from_raw_fd(dup) };
            let to_store = socket
                .peer_addr()
                .ok()
                .and_then(|a| a.as_socket())
                .is_some_and(|a| a == peer);
            if !to_store {
                continue;
            }
            assert!(socket.keepalive().unwrap());
            assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_TIME);
            assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
            assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_RETRIES);
            found += 1;
        }
        assert_eq!(found, 1, "the store connection's socket");
    }

    /// The keepalive of `tcp_settings` is on the socket of a `redis://` store connection.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn store_connections_have_the_keepalive_set() {
        let url = fake_store(usize::MAX - 2, b"", false).await;
        let peer: std::net::SocketAddr = url.trim_start_matches("redis://").parse().unwrap();
        let _conn = client(url.as_str())
            .unwrap()
            .get_multiplexed_async_connection_with_config(&async_config())
            .await
            .unwrap();
        assert_keepalive_on_the_socket_to(peer);
    }

    /// The same keepalive on the socket of a connection made the production way, by `open`
    /// (`ConnectionManager`), not only by a multiplexed connection.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn manager_connections_have_the_keepalive_set() {
        let url = fake_store(usize::MAX - 2, b"", false).await;
        let peer: std::net::SocketAddr = url.trim_start_matches("redis://").parse().unwrap();
        let _conn = open(&client(url.as_str()).unwrap()).await.unwrap();
        assert_keepalive_on_the_socket_to(peer);
    }

    /// The same keepalive on the TCP socket under a `rediss://` store connection.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tls_store_connections_have_the_keepalive_set() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (acceptor, pem) = tls_store_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (mut buf, mut chunk, mut answered) = (Vec::new(), [0u8; 4096], 0usize);
            // Complete commands received so far (their names), in order.
            let mut taken: Vec<Vec<u8>> = Vec::new();
            loop {
                let n = match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                let commands = {
                    taken.extend(take_commands(&mut buf));
                    taken.len()
                };
                while answered < commands {
                    if tls.write_all(b"+OK\r\n").await.is_err() {
                        return;
                    }
                    answered += 1;
                }
            }
        });
        let c = client_trusting(&format!("rediss://{peer}"), &pem).unwrap();
        let _conn = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered")
        .unwrap();
        assert_keepalive_on_the_socket_to(peer);
    }

    /// The TLS classification is typed (the rustls error inside the I/O error): any rustls
    /// error is a TLS failure, a kind for those named, "tls error" for the others, never no
    /// outcome.
    #[test]
    fn every_rustls_error_is_a_tls_failure() {
        let io = |e: rustls::Error| {
            RedisError::from(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        };
        assert_eq!(
            tls_failure(&io(rustls::Error::General("anything".to_string()))),
            Some("tls error")
        );
        assert_eq!(
            tls_failure(&io(rustls::Error::DecryptError)),
            Some("tls error")
        );
        assert_eq!(
            tls_failure(&io(rustls::Error::NoCertificatesPresented)),
            Some("no certificate")
        );
    }

    /// `query_set_then_wait` with a refused `SET`, over the cross product of `SET` and `WAIT`
    /// answers: the strongest verdict about the node among both (a node-role signal over
    /// another failover signal over anything else) always reaches the caller's failover
    /// handling, as the result or handed to `on_wait_error`, and a `WAIT` error is never handed on
    /// after a `SET` refusal that already says the node is no longer the primary.
    #[tokio::test]
    async fn the_strongest_verdict_of_set_and_wait_reaches_the_failover_handling() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET")
            .arg("k")
            .arg("v")
            .arg("NX")
            .cmd("WAIT")
            .arg(1)
            .arg(10);
        let rank = |e: &RedisError| {
            if is_role_signal(e) {
                2
            } else if is_failover_signal(e, Role::Primary) {
                1
            } else {
                0
            }
        };
        let sets = [
            "READONLY You can't write against a read only replica.",
            "MOVED 3999 127.0.0.1:6381",
            "MASTERDOWN Link with MASTER is down and replica-serve-stale-data is set to 'no'.",
            "LOADING Redis is loading the dataset in memory",
            "NOREPLICAS Not enough good replicas to write.",
            "OOM command not allowed when used memory > 'maxmemory'.",
        ];
        let waits = [
            Some("READONLY You can't write against a read only replica."),
            Some("ERR WAIT cannot be used with replica instances."),
            Some("UNBLOCKED force unblock from blocking operation"),
            Some("MASTERDOWN Link with MASTER is down."),
            Some("LOADING Redis is loading the dataset in memory"),
            Some("ERR syntax error"),
            None,
        ];
        for set in sets {
            for wait in waits {
                let wait_reply = match wait {
                    Some(line) => error_reply(line),
                    None => Value::Int(1),
                };
                let handed = std::sync::Mutex::new(None::<RedisError>);
                let e = query_set_then_wait::<i64>(
                    &pipe,
                    &mut Replies(vec![error_reply(set), wait_reply]),
                    -1,
                    |w| *handed.lock().unwrap() = Some(w.clone()),
                )
                .await
                .unwrap_err();
                let set_error: RedisError = match error_reply(set) {
                    Value::ServerError(e) => e.into(),
                    _ => unreachable!(),
                };
                assert_eq!(
                    e.code(),
                    set_error.code(),
                    "{set} / {wait:?}: the SET's refusal"
                );
                let wait_rank = wait
                    .map(|line| match error_reply(line) {
                        Value::ServerError(e) => rank(&e.into()),
                        _ => unreachable!(),
                    })
                    .unwrap_or(0);
                let strongest = rank(&set_error).max(wait_rank);
                let handed = handed.lock().unwrap().take();
                let reached = rank(&e).max(handed.as_ref().map_or(0, rank));
                assert_eq!(reached, strongest, "{set} / {wait:?}");
                if is_role_signal(&set_error) {
                    assert!(handed.is_none(), "{set} / {wait:?}: nothing handed on");
                }
            }
        }
    }

    /// A pipeline whose errors are a weaker failover signal before a node-role one (`LOADING`,
    /// then `READONLY`; `LOADING`, then `WAIT` refused on a replica): the node-role signal is the
    /// error (every connection to the demoted node is acted on, the replay peers' included, not
    /// only the one that answered); `LOADING` alone stays `LOADING`; an ordinary error before
    /// `LOADING` gives `LOADING`.
    #[tokio::test]
    async fn a_node_role_signal_wins_over_a_weaker_failover_signal() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET").arg("a").arg(1).cmd("SET").arg("b").arg(2);
        let loading = "LOADING Redis is loading the dataset in memory";
        for (replies, code) in [
            (
                vec![
                    error_reply(loading),
                    error_reply("READONLY You can't write against a read only replica."),
                ],
                "READONLY",
            ),
            (
                vec![
                    error_reply(loading),
                    error_reply("ERR WAIT cannot be used with replica instances."),
                ],
                "ERR",
            ),
            (vec![error_reply(loading), Value::Okay], "LOADING"),
            (
                vec![
                    error_reply(
                        "WRONGTYPE Operation against a key holding the wrong kind of value",
                    ),
                    error_reply(loading),
                ],
                "LOADING",
            ),
        ] {
            let e = query_pipe::<(String, String)>(&pipe, &mut Replies(replies))
                .await
                .unwrap_err();
            assert_eq!(e.code(), Some(code), "{e}");
        }
    }

    /// A `WRONGTYPE` before a `READONLY` in one pipeline: the `READONLY` is what `StoreConn` is
    /// told, and the primary store's connection is replaced.
    #[tokio::test]
    async fn a_role_error_behind_an_ordinary_error_retires_the_primary_connection() {
        use crate::store::test_support::{store_missing, STORE_CONNECT_TIMEOUT, TEST_STORE};
        let mut pipe = redis::pipe();
        pipe.cmd("LPUSH").arg("a").arg(1).cmd("SET").arg("b").arg(2);
        let mut conn = Replies(vec![
            error_reply("WRONGTYPE Operation against a key holding the wrong kind of value"),
            error_reply("READONLY You can't write against a read only replica."),
        ]);
        let r = query_pipe::<(i64, String)>(&pipe, &mut conn).await;
        let e = r.as_ref().unwrap_err();
        assert_eq!(e.code(), Some("READONLY"));
        let url = format!("redis://{TEST_STORE}");
        let c = match timeout(
            STORE_CONNECT_TIMEOUT,
            StoreConn::connect(
                &url,
                "test",
                "testnet-role-behind".to_string(),
                Role::Primary,
            ),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return store_missing(&url, &e),
            Err(e) => return store_missing(&url, &e),
        };
        let g = c.generation();
        c.observe(&r);
        assert!(c.wait_for_reconnect(g, Duration::from_secs(3)).await);
    }

    #[tokio::test]
    async fn a_set_that_wrote_nothing_is_decoded_before_its_wait() {
        let mut pipe = redis::pipe();
        pipe.cmd("SET")
            .arg("k")
            .arg("v")
            .arg("NX")
            .cmd("WAIT")
            .arg(1)
            .arg(10);
        let set_wait = |replies: Vec<Value>| {
            let pipe = pipe.clone();
            async move { query_set_then_wait::<i64>(&pipe, &mut Replies(replies), -1, |_| {}).await }
        };
        // Nothing written (NX on an existing key, XX on a missing one): the SET's outcome,
        // whatever the WAIT answered.
        for wait in [
            error_reply("ERR WAIT cannot be used with replica instances."),
            error_reply("UNBLOCKED force unblock from blocking operation"),
            error_reply("NOREPLICAS Not enough good replicas to write."),
            Value::Int(1),
        ] {
            assert_eq!(set_wait(vec![Value::Nil, wait]).await.unwrap(), (None, -1));
        }
        // Written: the WAIT's error or answer.
        let e = set_wait(vec![
            Value::Okay,
            error_reply("ERR WAIT cannot be used with replica instances."),
        ])
        .await
        .unwrap_err();
        assert!(is_role_signal(&e), "{e}");
        assert_eq!(
            set_wait(vec![Value::Okay, Value::Int(1)]).await.unwrap(),
            (Some("OK".to_string()), 1)
        );
        // A SET refused for a reason that says nothing about the node: its error, and the
        // WAIT's role signal is still handed on.
        let handed = std::sync::Mutex::new(None::<String>);
        let e = query_set_then_wait::<i64>(
            &pipe,
            &mut Replies(vec![
                error_reply("NOREPLICAS Not enough good replicas to write."),
                error_reply("UNBLOCKED force unblock from blocking operation"),
            ]),
            -1,
            |w| *handed.lock().unwrap() = w.code().map(str::to_string),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code(), Some("NOREPLICAS"));
        assert_eq!(handed.lock().unwrap().as_deref(), Some("UNBLOCKED"));
        // A SET refused with an error that already says the node is no longer the primary
        // (MASTERDOWN, READONLY): the SET's error alone, the WAIT's is not handed on (the
        // replacement is counted with the SET's reason).
        for (set, wait, code) in [
            (
                "MASTERDOWN Link with MASTER is down and replica-serve-stale-data is set to 'no'.",
                "READONLY You can't write against a read only replica.",
                "MASTERDOWN",
            ),
            (
                "READONLY You can't write against a read only replica.",
                "ERR WAIT cannot be used with replica instances.",
                "READONLY",
            ),
            (
                "READONLY You can't write against a read only replica.",
                "UNBLOCKED force unblock from blocking operation",
                "READONLY",
            ),
        ] {
            let handed = std::sync::Mutex::new(None::<String>);
            let e = query_set_then_wait::<i64>(
                &pipe,
                &mut Replies(vec![error_reply(set), error_reply(wait)]),
                -1,
                |w| *handed.lock().unwrap() = w.code().map(str::to_string),
            )
            .await
            .unwrap_err();
            assert_eq!(e.code(), Some(code));
            assert_eq!(*handed.lock().unwrap(), None, "{set} / {wait}");
        }
        // A SET refused with a failover signal that does not say so (LOADING) and a WAIT
        // refused on a replica: the SET's error, and the WAIT's handed on as well.
        let handed = std::sync::Mutex::new(None::<String>);
        let e = query_set_then_wait::<i64>(
            &pipe,
            &mut Replies(vec![
                error_reply("LOADING Redis is loading the dataset in memory"),
                error_reply("ERR WAIT cannot be used with replica instances."),
            ]),
            -1,
            |w| *handed.lock().unwrap() = w.code().map(str::to_string),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code(), Some("LOADING"));
        assert_eq!(handed.lock().unwrap().as_deref(), Some("ERR"));
        // A SET that wrote but whose reply does not convert: that error (`Parse`), whatever
        // the WAIT answered; the WAIT's failover signal is handed on.
        let handed = std::sync::Mutex::new(None::<String>);
        let e = query_set_then_wait::<i64>(
            &pipe,
            &mut Replies(vec![
                Value::Array(Vec::new()),
                error_reply("UNBLOCKED force unblock from blocking operation"),
            ]),
            -1,
            |w| *handed.lock().unwrap() = w.code().map(str::to_string),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Parse, "{e}");
        assert_eq!(handed.lock().unwrap().as_deref(), Some("UNBLOCKED"));
        let handed = std::sync::Mutex::new(false);
        let e = query_set_then_wait::<i64>(
            &pipe,
            &mut Replies(vec![Value::Array(Vec::new()), Value::Int(1)]),
            -1,
            |_| *handed.lock().unwrap() = true,
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Parse, "{e}");
        assert!(!*handed.lock().unwrap());
        // An ordinary WAIT error after a failover-signal SET: not handed on.
        let handed = std::sync::Mutex::new(None::<String>);
        let _ = query_set_then_wait::<i64>(
            &pipe,
            &mut Replies(vec![
                error_reply("MASTERDOWN Link with MASTER is down."),
                error_reply("ERR syntax error"),
            ]),
            -1,
            |w| *handed.lock().unwrap() = w.code().map(str::to_string),
        )
        .await;
        assert_eq!(*handed.lock().unwrap(), None);
        // A SET the store refused: its error, before the WAIT's.
        let e = set_wait(vec![
            error_reply("READONLY You can't write against a read only replica."),
            error_reply("ERR WAIT cannot be used with replica instances."),
        ])
        .await
        .unwrap_err();
        assert_eq!(e.code(), Some("READONLY"));
        // WAITAOF's pair, the same way.
        let r = query_set_then_wait::<(i64, i64)>(
            &pipe,
            &mut Replies(vec![
                Value::Nil,
                error_reply(
                    "ERR WAITAOF cannot be used when numlocal is set but appendonly is disabled.",
                ),
            ]),
            (0, 0),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(r, (None, (0, 0)));
    }

    /// A store that answers the first connection and then, once that connection is closed,
    /// accepts and never answers: the commands waiting for the manager's own reconnect end with
    /// an error within its attempts' connect timeouts (they would wait for ever without one).
    #[tokio::test]
    async fn a_manager_reconnect_to_a_silent_store_is_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut first = true;
            let mut held = Vec::new();
            while let Ok((mut sock, _)) = listener.accept().await {
                if !std::mem::replace(&mut first, false) {
                    held.push(sock);
                    continue;
                }
                tokio::spawn(async move {
                    let (mut buf, mut chunk, mut answered) = (Vec::new(), [0u8; 4096], 0usize);
                    // Complete commands received so far (their names), in order.
                    let mut taken: Vec<Vec<u8>> = Vec::new();
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let commands = {
                            taken.extend(take_commands(&mut buf));
                            taken.len()
                        };
                        while answered < commands {
                            let reply: &[u8] = if answered < 2 {
                                b"+OK\r\n"
                            } else {
                                b"+PONG\r\n"
                            };
                            sock.write_all(reply).await.unwrap();
                            answered += 1;
                            // The first command after the setup is answered, then the store
                            // closes this connection.
                            if answered == 3 {
                                return;
                            }
                        }
                    }
                });
            }
        });
        let config = manager_config(2, Some(Duration::from_millis(200)));
        let mut m =
            ConnectionManager::new_with_config(client(format!("redis://{addr}")).unwrap(), config)
                .await
                .unwrap();
        let pong: String = redis::cmd("PING").query_async(&mut m).await.unwrap();
        assert_eq!(pong, "PONG");
        let started = Instant::now();
        // The broken connection, then the reconnect that never completes a setup.
        let mut errors = 0;
        while errors < 2 {
            let r = timeout(
                Duration::from_secs(10),
                redis::cmd("PING").query_async::<String>(&mut m),
            )
            .await
            .expect("bounded by the connect timeout");
            if r.is_err() {
                errors += 1;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        // `manager` bounds each attempt the same way, with its own budget.
        let defaults = default_manager_config();
        assert_eq!(defaults.connection_timeout(), Some(STORE_CONNECT_TIMEOUT));
        assert_eq!(defaults.response_timeout(), None);
    }

    /// A fake store scripted per connection: `script(connection, command)` is the reply and
    /// whether the store closes the connection after it (the connections numbered from 0 in
    /// the order they are accepted). Counts the `ROLE` commands.
    async fn per_connection_store(
        script: fn(usize, &[u8]) -> (&'static [u8], bool),
        roles: Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut index = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                let connection = index;
                index += 1;
                let roles = roles.clone();
                tokio::spawn(async move {
                    let (mut buf, mut chunk, mut answered) = (Vec::new(), [0u8; 4096], 0usize);
                    // Complete commands received so far (their names), in order.
                    let mut taken: Vec<Vec<u8>> = Vec::new();
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        taken.extend(take_commands(&mut buf));
                        let names = &taken;
                        while answered < names.len() {
                            if names[answered] == b"ROLE" {
                                roles.fetch_add(1, Ordering::SeqCst);
                            }
                            let (reply, close) = script(connection, &names[answered]);
                            if sock.write_all(reply).await.is_err() {
                                return;
                            }
                            answered += 1;
                            if close {
                                return;
                            }
                        }
                    }
                });
            }
        });
        format!("redis://{addr}")
    }

    const ROLE_REPLICA: &[u8] =
        b"*5\r\n$5\r\nslave\r\n$9\r\n192.0.2.1\r\n:6379\r\n$9\r\nconnected\r\n:0\r\n";

    /// The connection breaks after `WRONGTYPE` and `READONLY` replies, before the pipeline's last
    /// reply: redis-rs reports the I/O error only. That error is a failover signal for a primary
    /// store, so the connection is replaced through `open_checked` (the `ROLE` check): here the
    /// endpoint now reaches a replica, and the store is not used.
    #[tokio::test]
    async fn a_pipeline_cut_after_a_role_error_still_has_its_replacement_role_checked() {
        let roles = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let url = per_connection_store(
            |connection, name| match (connection, name) {
                (_, b"CLIENT") => (b"+OK\r\n", false),
                (0, b"LPUSH") => (
                    b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n",
                    false,
                ),
                (0, b"SET") => (
                    b"-READONLY You can't write against a read only replica.\r\n",
                    true,
                ),
                (_, b"ROLE") => (ROLE_REPLICA, false),
                _ => (b"+OK\r\n", false),
            },
            roles.clone(),
        )
        .await;
        let c = StoreConn::connect(
            &url,
            "test",
            "testnet-cut-pipeline".to_string(),
            Role::Primary,
        )
        .await
        .unwrap();
        let mut pipe = redis::pipe();
        pipe.cmd("LPUSH")
            .arg("a")
            .arg(1)
            .cmd("SET")
            .arg("b")
            .arg(2)
            .cmd("GET")
            .arg("c");
        let r = timeout(
            Duration::from_secs(5),
            query_pipe::<(i64, String, Option<String>)>(&pipe, &mut c.get()),
        )
        .await
        .expect("answered");
        let e = r.as_ref().unwrap_err();
        assert!(e.is_io_error(), "{e}");
        c.observe(&r);
        let deadline = Instant::now() + Duration::from_secs(5);
        while c.usable_now() || c.usable() {
            assert!(Instant::now() < deadline, "the replica is used");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            roles.load(Ordering::SeqCst) >= 1,
            "the reopen asked the ROLE"
        );
    }

    /// `open`'s budget: two whole attempts, and every delay of the retries of a refused
    /// connection.
    #[test]
    fn the_open_budget_covers_two_attempts_and_the_refused_retries() {
        assert_eq!(STORE_OPEN_BUDGET, STORE_CONNECT_TIMEOUT * 2);
        let delays = manager_worst_case(MANAGER_RETRIES, Duration::ZERO);
        assert!(delays < Duration::from_secs(1), "{delays:?}");
        assert!(STORE_CONNECT_TIMEOUT + delays < STORE_OPEN_BUDGET);
    }

    /// An endpoint that accepts and never answers: `open` gives up at its budget, which ends
    /// the attempts before all of them ran (a cap, `STORE_OPEN_BUDGET`); here with short
    /// settings: attempts of 200 ms, budget 500 ms.
    #[tokio::test]
    async fn open_gives_up_on_a_silent_endpoint_at_its_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = accepted.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                held.push(sock);
            }
        });
        let c = client(format!("redis://{addr}")).unwrap();
        let started = Instant::now();
        let Err(e) = open_within(
            &c,
            MANAGER_RETRIES,
            Duration::from_millis(200),
            Duration::from_millis(500),
        )
        .await
        else {
            panic!("connected to a silent endpoint");
        };
        let took = started.elapsed();
        assert!(e.to_string().contains("timed out"), "{e}");
        assert!(
            took >= Duration::from_millis(450) && took < Duration::from_millis(1200),
            "{took:?}"
        );
        // Two or three attempts began within the budget, never all four.
        let n = accepted.load(Ordering::SeqCst);
        assert!((2..=3).contains(&n), "{n} attempts");
    }

    /// `open`'s retries against a store that accepts and closes every connection: the initial
    /// attempt and `MANAGER_RETRIES` retries, and the delays between them sum to what
    /// `MANAGER_MIN_DELAY` gives: [7 d, 14 d) for 100 / 200 / 400 ms on average (d = 66.67 ms),
    /// i.e. [467 ms, 933 ms), plus the time the attempts themselves take here (up to 200 ms
    /// allowed, for a loaded test machine).
    #[tokio::test]
    async fn the_reconnect_pacing_is_what_the_settings_say() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(parking_lot::Mutex::new(Vec::<Instant>::new()));
        let seen = accepted.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                seen.lock().push(Instant::now());
                drop(sock);
            }
        });
        let c = client(format!("redis://{addr}")).unwrap();
        assert!(open(&c).await.is_err());
        let times = accepted.lock().clone();
        assert_eq!(times.len(), MANAGER_RETRIES + 1, "attempts");
        let backoff = *times.last().unwrap() - times[0];
        let d = MANAGER_MIN_DELAY.as_secs_f64();
        let low = Duration::from_secs_f64(7.0 * d);
        let high = Duration::from_secs_f64(14.0 * d) + Duration::from_millis(200);
        assert!(
            backoff >= low && backoff < high,
            "{backoff:?} not in [{low:?}, {high:?})"
        );
    }

    /// A `rediss://` store with a certificate nobody trusts: the connection fails cleanly
    /// (certificate verification on, no panic), on the process default provider.
    #[tokio::test]
    async fn a_rediss_store_with_an_untrusted_certificate_is_refused() {
        let (acceptor, _) = tls_store_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hello_tx, hello_rx) = tokio::sync::oneshot::channel::<bool>();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            // The handshake fails on the client's side: the server sees it aborted.
            let accepted = acceptor.accept(tcp).await.is_ok();
            let _ = hello_tx.send(accepted);
        });
        let c = client(format!("rediss://{addr}")).unwrap();
        let r = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered");
        let Err(e) = r else {
            panic!("an untrusted certificate is refused");
        };
        assert!(e.is_io_error(), "{e}");
        let text = e.to_string().to_lowercase();
        assert!(text.contains("certificate"), "{e}");
        assert_eq!(
            timeout(Duration::from_secs(5), hello_rx).await,
            Ok(Ok(false))
        );
    }

    /// Name verification of the store TLS: the store's certificate is trusted (the client's
    /// anchor) but issued for another name (`other.example`) than the address connected to
    /// (127.0.0.1): refused, `tls_failure` "invalid certificate".
    #[tokio::test]
    async fn a_rediss_store_with_a_certificate_for_another_name_is_refused() {
        crate::forward_tls::install_default_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["other.example".to_string()]).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
        let c = client_trusting(&format!("rediss://{addr}"), &cert.cert.pem()).unwrap();
        let Err(e) = timeout(
            Duration::from_secs(5),
            c.get_multiplexed_async_connection_with_config(&async_config()),
        )
        .await
        .expect("answered") else {
            panic!("a certificate for another name was accepted");
        };
        assert_eq!(tls_failure(&e), Some("invalid certificate"), "{e}");
    }

    #[test]
    fn the_first_error_of_a_pipeline_is_reported() {
        let first =
            server_error("WRONGTYPE Operation against a key holding the wrong kind of value");
        let flattened = first_error(server_error("ERR boom"));
        assert_eq!(flattened.code(), Some("ERR"));
        assert_eq!(flattened.detail(), Some("boom"));
        let io: RedisError =
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset").into();
        assert!(first_error(io).is_io_error());
        assert_eq!(first_error(first).code(), Some("WRONGTYPE"));
    }

    /// A connection to the test store, or None when the test is to be skipped
    /// (`store::test_support::store_policy`).
    async fn test_store() -> Option<ConnectionManager> {
        use crate::store::test_support::{store_missing, STORE_CONNECT_TIMEOUT, TEST_STORE};
        let url = format!("redis://{TEST_STORE}");
        match timeout(STORE_CONNECT_TIMEOUT, async {
            manager(client(url.as_str())?).await
        })
        .await
        {
            Ok(Ok(conn)) => Some(conn),
            Ok(Err(e)) => {
                store_missing(&url, &e);
                None
            }
            Err(e) => {
                store_missing(&url, &e);
                None
            }
        }
    }

    /// Store URLs are RESP2 only: `?protocol=resp3` is refused (`InvalidClientConfig`, not the
    /// missing-provider error), `?protocol=resp2` and no parameter are accepted.
    #[test]
    fn a_resp3_store_url_is_refused() {
        let Err(e) = client("redis://127.0.0.1:6379/0?protocol=resp3") else {
            panic!("a RESP3 URL was accepted");
        };
        assert_eq!(e.kind(), ErrorKind::InvalidClientConfig, "{e}");
        assert!(!is_no_tls_provider(&e));
        assert!(client("redis://127.0.0.1:6379/0?protocol=resp2").is_ok());
        assert!(client("redis://127.0.0.1:6379/0").is_ok());
    }

    /// The start's check and the configuration split a list the same way
    /// (`split_store_url_list`): the same raw value, with odd spacing and empty entries, gives the
    /// same URLs in the same order to `configured_store_urls` and to
    /// `origin::OriginSettings::parse_env`, and an empty entry the configuration refuses is one
    /// the check sees as well.
    #[test]
    fn the_start_check_and_the_configuration_split_lists_alike() {
        for raw in [
            " redis://a.example:6379 ,redis://b.example:6379?protocol=resp2 ",
            "   ",
            "",
            "redis://a.example:6379,,redis://b.example:6379",
            "redis://a.example:6379,",
            "\tredis://a.example:6379\t,\nredis://c.example:6379",
        ] {
            let ours: Vec<String> = configured_store_urls(|key: &str| {
                if key == "REPLAY_PEER_URLS" {
                    Ok(raw.to_string())
                } else {
                    Err(std::env::VarError::NotPresent)
                }
            })
            .unwrap()
            .into_iter()
            .map(|(_, url)| url)
            .collect();
            let configured =
                crate::origin::OriginSettings::parse_env(crate::origin::RawOriginEnv {
                    peer_urls: Some(raw),
                    ..crate::origin::RawOriginEnv::default()
                });
            match configured {
                Ok(o) => assert_eq!(ours, o.replay_peer_urls, "{raw:?}"),
                Err(e) => {
                    assert!(e.to_string().contains("empty entry"), "{raw:?}: {e}");
                    assert!(ours.iter().any(String::is_empty), "{raw:?}: {ours:?}");
                }
            }
        }
    }

    /// The start's check of every store URL (`validate_store_urls`, from `configured_store_urls`):
    /// a `?protocol=resp3` URL in `REDIS_URL`, in an entry of `REPLAY_PEER_URLS` or of
    /// `REPLAY_STANDBY_URLS` fails the start, naming the setting (the list entry), never the URL
    /// or its password; an unparsable URL as well; RESP2 URLs pass.
    #[test]
    fn the_start_refuses_a_resp3_store_url_naming_its_setting() {
        let resp3 = "redis://:s3cret@store.example:6379/0?protocol=resp3";
        for (setting, value, named) in [
            ("REDIS_URL", resp3.to_string(), "REDIS_URL"),
            (
                "REPLAY_PEER_URLS",
                format!("redis://peer-a.example:6379,{resp3}"),
                "REPLAY_PEER_URLS entry 2",
            ),
            (
                "REPLAY_STANDBY_URLS",
                resp3.to_string(),
                "REPLAY_STANDBY_URLS entry 1",
            ),
        ] {
            let read = |key: &str| {
                if key == setting {
                    Ok(value.clone())
                } else {
                    Err(std::env::VarError::NotPresent)
                }
            };
            let urls = configured_store_urls(read).unwrap();
            let e = validate_store_urls(urls.iter().map(|(n, u)| (n, u.as_str())))
                .unwrap_err()
                .to_string();
            assert!(e.starts_with(&format!("{named}: ")), "{setting}: {e}");
            assert!(e.contains("RESP2"), "{e}");
            assert!(!e.contains("s3cret") && !e.contains("store.example"), "{e}");
        }
        let e = validate_store_urls([("REDIS_URL", "redis://:s3cret@store.example:notaport")])
            .unwrap_err()
            .to_string();
        assert_eq!(e, "REDIS_URL: not a valid store URL");
        // `rediss://...#insecure` (no certificate or name check): refused, naming the setting.
        crate::forward_tls::install_default_provider();
        let e = validate_store_urls([(
            "REPLAY_PEER_URLS entry 1",
            "rediss://:s3cret@peer.example:6380#insecure",
        )])
        .unwrap_err()
        .to_string();
        assert_eq!(e, format!("REPLAY_PEER_URLS entry 1: {TLS_VERIFIED_ONLY}"));
        assert!(validate_store_urls([("REDIS_URL", "rediss://peer.example:6380")]).is_ok());
        assert!(validate_store_urls([
            ("REDIS_URL", "redis://store.example:6379/0?protocol=resp2"),
            ("REPLAY_PEER_URLS entry 1", "redis://peer.example:6379"),
            ("REDIS_PINNED_URL", ""),
        ])
        .is_ok());
    }

    /// An empty pipeline is what it was with redis-rs 0.25 (`Pipeline::query_async` there
    /// returned `Value::Bulk([])` for it without sending anything): an empty reply.
    #[tokio::test]
    async fn an_empty_pipeline_sends_nothing() {
        let Some(mut conn) = test_store().await else {
            return;
        };
        let pipe = redis::pipe();
        let none: Vec<bool> = query_pipe(&pipe, &mut conn).await.unwrap();
        assert!(none.is_empty());
        let () = query_pipe(&pipe, &mut conn).await.unwrap();
        let mut atomic = redis::pipe();
        atomic.atomic();
        let () = query_pipe(&atomic, &mut conn).await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_pipeline_reports_its_first_error() {
        let Some(mut conn) = test_store().await else {
            return;
        };
        let key = format!("store-conn-test:{}", std::process::id());
        let mut pipe = redis::pipe();
        pipe.cmd("SET")
            .arg(&key)
            .arg("v")
            .ignore()
            .cmd("LPUSH")
            .arg(&key)
            .arg("x")
            .cmd("INCR")
            .arg(&key);
        let e = query_pipe::<(i64, i64)>(&pipe, &mut conn)
            .await
            .unwrap_err();
        // The code and the detail of the LPUSH, as for the command alone.
        assert_eq!(e.code(), Some("WRONGTYPE"));
        assert!(e.detail().is_some_and(|d| d.contains("wrong kind")), "{e}");
        assert_eq!(store_error(&e), "WRONGTYPE");
        let mut tx = pipe.clone();
        tx.atomic();
        let e = query_pipe::<(i64, i64)>(&tx, &mut conn).await.unwrap_err();
        assert_eq!(e.code(), Some("WRONGTYPE"));
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .unwrap();
    }
}
