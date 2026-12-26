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

//! WRITE forwarding: a read origin hands its WRITEs to the gateway next to the hub store.
//!
//! A read origin (`REPLAY_PEER_MODE=async-reads`) decides each WRITE at the hub store, a long
//! round trip away, and then calls an upstream that is usually just as far. With
//! `REPLAY_WRITE_FORWARD_URL` it instead sends the Encapsulated Request of a WRITE, exactly the
//! bytes the relay sent, to a gateway that runs next to the hub store and accepts forwarded
//! WRITEs on a listener of its own (`WRITE_FORWARD_BIND_ADDR`, never the public port). That
//! gateway handles it as it handles a request from a relay: it computes the nonce from those
//! bytes, takes it at its own security store (the hub store) with its replica wait and its check
//! of every WRITE at its fallback store, decrypts it with the same keys, applies its own route
//! policy, freshness check and third-party rules, calls the upstream and seals the answer to the
//! client. The read origin streams that sealed answer back unchanged. Its own replay checks were
//! made before (the local `SET NX` on the same bytes); nothing about the request is decided on
//! its word, and no plaintext leaves it.
//!
//! What the read origin does with the answer (`Forwarded`):
//!
//! - an answer (`200`, `message/ohttp-chunked-res`): streamed back as it is;
//! - `409` (the hub store already held the nonce): the replay answer of a peer replay;
//! - any other answer of the receiving gateway (its secret check, busy, not ready, its replay
//!   store without a verdict, a request it could not open), or no connection at all: that
//!   gateway did not run the WRITE and will not, so the read origin decides it itself, exactly
//!   as without forwarding (`declined`, `declined_once`, `connect`), and after a lasting reason
//!   (no connection, the secret, readiness, a requirement, not a receiving gateway at that URL),
//!   after an unclear answer of its store, or after three one-off declines in a row, for
//!   `REPLAY_WRITE_FORWARD_BACKOFF_MS` does so at once (`skipped`);
//! - a WRITE whose time is up, or whose connection breaks, before the HTTP client asked for its
//!   body (still waiting for its connection): not a byte
//!   of its Encapsulated Request was sent, and none will be (its body is given up first), so it
//!   is decided here, as with no connection (`unsent`), and forwarding pauses for the backoff.
//!   Once the HTTP client has the body (it asks for it once the request is dispatched on a
//!   connection, before flow control or even its stream allows sending, and may hold it), the
//!   WRITE may be sent and fails closed as below;
//! - no answer in time, a connection that broke after the request was sent, or an answer saying
//!   its replay store gave no verdict after the nonce may have been stored (`DECLINE_UNCLEAR`):
//!   the receiving gateway may have taken the nonce (and in the first two cases run the WRITE),
//!   so it fails closed (inner `503` / grpc-status 14) rather than finding the request's own
//!   nonce and calling it a replay. The client retries with a new Encapsulated Request.
//!
//! Deciding locally after an answer is safe in any case: a WRITE runs only once the stores that
//! decide it took its nonce as new, and both paths ask the same stores for the same nonce; a
//! nonce the receiving gateway took before it declined makes the local decision a replay. The
//! path between the two gateways must not answer on the receiving gateway's behalf (no proxy
//! of its own between them): such an answer, after the receiving gateway ran the WRITE, would
//! give the client a replay answer instead of the result.
//!
//! The read origin states what its own decision of a WRITE requires (`REQUIRES_HEADER`: a check
//! at a second store, a replica acknowledgement of the nonce); a receiving gateway that cannot
//! meet a requirement declines, so forwarding never drops a check the read origin would make.
//! What the two cannot check against each other is configuration and must hold: the receiving
//! gateway's own store is the read origins' hub store, its second store (peers or fallback
//! store) is their standby stores, both list the same one-sided routes and fail-closed settings,
//! and its second store is never a forwarding origin's own store (an origin with its own
//! replica wait and no standby stores, a fallback store itself, is refused as a forwarder at
//! startup). The
//! receiving gateway takes every forwarded request for a WRITE, whatever its own read routes
//! say, and opens it before it asks its replay store, so a request it cannot open costs no
//! nonce.
//!
//! With an `http://` URL the link carries the Encapsulated Request, the sealed answer and the
//! forwarding secret in clear (cleartext HTTP/2): use it on a private network only. With an
//! `https://` URL it is TLS 1.3 (`forward_tls.rs`): the receiving gateway's certificate is
//! checked against `REPLAY_WRITE_FORWARD_TLS_CA_FILE`, the read origin may present a client
//! certificate of its own (`REPLAY_WRITE_FORWARD_TLS_CERT_FILE`), and the receiving gateway's
//! listener (`WRITE_FORWARD_TLS`) verifies one presented when `optional` (and counts what it
//! saw) and requires one when `required`. A TLS connection
//! that cannot be established, the client certificate refused included, is "no connection"
//! (the read origin decides the WRITE), as it is without TLS. A holder of the secret (and, with
//! `required`, of a client certificate) can submit Encapsulated Requests like a relay; replay
//! protection, freshness and the route policy still apply to them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};

use crate::config::RelaySecret;
use crate::forward_tls::{
    ClientTlsSettings, ForwardConnector, KeySecret, ListenerMode, ServerTlsSettings,
};

/// The secret setting of a read origin's TLS client key (`forward_tls::KeySecret`).
pub const CLIENT_KEY_SETTING: &str = "REPLAY_WRITE_FORWARD_TLS_KEY";
/// The secret setting of the receiving gateway's TLS listener key.
pub const RECEIVER_KEY_SETTING: &str = "WRITE_FORWARD_TLS_KEY";

/// The path forwarded WRITEs are posted to on the receiving gateway's listener.
pub const FORWARD_PATH: &str = "/ohttp-gateway/internal/v1/write";
/// The header carrying the forwarding secret.
pub const SECRET_HEADER: &str = "x-write-forward-secret";
/// Marks a forwarded WRITE whose request was synthetic traffic (`traffic="synthetic"`, see
/// `Forwarder::forward`), with the value `synthetic`: one bit, never the request's client trace
/// id, which stays at the read origin. A receiving gateway that predates it ignores it.
pub const TRAFFIC_HEADER: &str = "x-write-forward-traffic";

/// The forwarded request is marked synthetic: exactly one `TRAFFIC_HEADER`, `synthetic`.
pub fn is_synthetic(headers: &hyper::HeaderMap) -> bool {
    let mut values = headers.get_all(TRAFFIC_HEADER).iter();
    matches!((values.next(), values.next()), (Some(v), None) if v == "synthetic")
}
/// Set by the receiving gateway on some of its non-sealed answers (`classify`).
pub const DECLINE_HEADER: &str = "ohttp-write-forward-decline";
/// Its replay store gave no verdict after the nonce may have been stored there: the read
/// origin fails the WRITE closed instead of deciding it (it would find the request's own nonce).
pub const DECLINE_UNCLEAR: &str = "store-unclear";
/// Declined for a reason that lasts (the secret, readiness, a requirement): the read origin
/// decides it itself and stops forwarding for its backoff.
pub const DECLINE_LASTING: &str = "lasting";

/// What the read origin's own decision of a WRITE requires, as a comma-separated list
/// (`Requirement`): a receiving gateway that cannot meet one of them, or does not know it,
/// answers 503 without asking any store, so the read origin decides the WRITE with its own
/// checks (`declined`).
pub const REQUIRES_HEADER: &str = "ohttp-write-forward-requires";

/// One entry of `REQUIRES_HEADER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requirement {
    /// Every WRITE is also checked synchronously at a second store (the read origin's
    /// confirming standby stores).
    SecondStore,
    /// The deciding store must acknowledge the nonce on at least this many replicas before the
    /// WRITE runs (`replica-ack=N`: the read origin's hub check with `REPLAY_PEER_WAIT_REPLICAS`,
    /// or its own `REPLAY_WRITE_WAIT_REPLICAS`, the larger one).
    ReplicaAck(u32),
}

impl Requirement {
    pub fn render(self) -> String {
        match self {
            Requirement::SecondStore => "second-store".to_string(),
            Requirement::ReplicaAck(n) => format!("replica-ack={n}"),
        }
    }

    /// The entries of a `REQUIRES_HEADER` value; `Err` names the first one that is not known.
    pub fn parse_list(raw: &str) -> Result<Vec<Self>, String> {
        raw.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| match t.split_once('=') {
                None if t == "second-store" => Ok(Requirement::SecondStore),
                Some(("replica-ack", n)) => n
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0)
                    .map(Requirement::ReplicaAck)
                    .ok_or_else(|| t.chars().take(32).collect()),
                _ => Err(t.chars().take(32).collect()),
            })
            .collect()
    }
}

/// `REPLAY_WRITE_FORWARD_CONNECT_TIMEOUT_MS` default.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 1000;
/// `REPLAY_WRITE_FORWARD_TIMEOUT_SECS` default: above the receiving gateway's own upstream
/// timeouts (its answer starts once its upstream answered).
pub const DEFAULT_TIMEOUT_SECS: u64 = 90;
/// `REPLAY_WRITE_FORWARD_BACKOFF_MS` default.
pub const DEFAULT_BACKOFF_MS: u64 = 5000;
/// HTTP/2 PINGs of the forwarding connection, idle or not, and how long one may go unanswered:
/// a receiving gateway that vanished without closing the connection is noticed within a few
/// seconds; the WRITEs sent on it meanwhile fail closed, the next ones open a new connection or
/// are decided here.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(2);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);
/// One-off declines in a row after which forwarding pauses for the backoff as well.
const ONE_OFF_DECLINES_BEFORE_PAUSE: u64 = 3;

/// The forwarding side (`REPLAY_WRITE_FORWARD_*`).
#[derive(Clone, Debug)]
pub struct ForwardConfig {
    /// `http://host:port` or `https://host:port`, the path set to `FORWARD_PATH`.
    pub url: hyper::Uri,
    pub secret: String,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub backoff: Duration,
    /// With an `https://` URL: `REPLAY_WRITE_FORWARD_TLS_*`.
    pub tls: Option<ClientTlsSettings>,
}

/// The raw `REPLAY_WRITE_FORWARD_TLS_*` values (`ForwardConfig::parse_with_tls`). Its `Debug`
/// never shows the key.
#[derive(Clone, Copy, Default)]
pub struct RawClientTls<'a> {
    pub ca_file: Option<&'a str>,
    pub server_name: Option<&'a str>,
    pub cert_file: Option<&'a str>,
    pub key: Option<&'a str>,
}

impl std::fmt::Debug for RawClientTls<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawClientTls")
            .field("ca_file", &self.ca_file)
            .field("server_name", &self.server_name)
            .field("cert_file", &self.cert_file)
            .field("key", &self.key.map(|_| "<redacted>"))
            .finish()
    }
}

/// A setting's value, trimmed; `None` when unset or blank.
fn given(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

impl ForwardConfig {
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let get = |k: &str| crate::config_source::var(k).ok();
        let (ca_file, server_name, cert_file, key) = (
            get("REPLAY_WRITE_FORWARD_TLS_CA_FILE"),
            get("REPLAY_WRITE_FORWARD_TLS_SERVER_NAME"),
            get("REPLAY_WRITE_FORWARD_TLS_CERT_FILE"),
            get(CLIENT_KEY_SETTING).map(zeroize::Zeroizing::new),
        );
        Self::parse_with_tls(
            get("REPLAY_WRITE_FORWARD_URL").as_deref(),
            get("REPLAY_WRITE_FORWARD_SECRET").as_deref(),
            get("REPLAY_WRITE_FORWARD_CONNECT_TIMEOUT_MS").as_deref(),
            get("REPLAY_WRITE_FORWARD_TIMEOUT_SECS").as_deref(),
            get("REPLAY_WRITE_FORWARD_BACKOFF_MS").as_deref(),
            RawClientTls {
                ca_file: ca_file.as_deref(),
                server_name: server_name.as_deref(),
                cert_file: cert_file.as_deref(),
                key: key.as_deref().map(String::as_str),
            },
        )
    }

    /// `parse_with_tls` without TLS settings.
    pub fn parse(
        url: Option<&str>,
        secret: Option<&str>,
        connect_timeout_ms: Option<&str>,
        timeout_secs: Option<&str>,
        backoff_ms: Option<&str>,
    ) -> anyhow::Result<Option<Self>> {
        Self::parse_with_tls(
            url,
            secret,
            connect_timeout_ms,
            timeout_secs,
            backoff_ms,
            RawClientTls::default(),
        )
    }

    /// None when `url` is unset or empty. Errors never contain a secret. An `https://` URL needs
    /// `REPLAY_WRITE_FORWARD_TLS_CA_FILE`; the `REPLAY_WRITE_FORWARD_TLS_*` settings are refused
    /// with an `http://` one. The files are not read here, and the key is only kept:
    /// `ClientTlsSettings::check` (in `--check-config`) checks that a key comes with
    /// `REPLAY_WRITE_FORWARD_TLS_CERT_FILE` and decodes, without reading any file;
    /// `ClientTlsSettings::load` (at startup) reads the files and matches certificate and key.
    pub fn parse_with_tls(
        url: Option<&str>,
        secret: Option<&str>,
        connect_timeout_ms: Option<&str>,
        timeout_secs: Option<&str>,
        backoff_ms: Option<&str>,
        tls: RawClientTls<'_>,
    ) -> anyhow::Result<Option<Self>> {
        let tls_set: Vec<&str> = [
            ("REPLAY_WRITE_FORWARD_TLS_CA_FILE", tls.ca_file),
            ("REPLAY_WRITE_FORWARD_TLS_SERVER_NAME", tls.server_name),
            ("REPLAY_WRITE_FORWARD_TLS_CERT_FILE", tls.cert_file),
            (CLIENT_KEY_SETTING, tls.key),
        ]
        .into_iter()
        .filter(|(_, v)| given(*v).is_some())
        .map(|(k, _)| k)
        .collect();
        let Some(url) = given(url) else {
            if !tls_set.is_empty() {
                anyhow::bail!(
                    "{} set but REPLAY_WRITE_FORWARD_URL is not",
                    tls_set.join(",")
                );
            }
            return Ok(None);
        };
        let parsed: hyper::Uri = url
            .parse()
            .context("REPLAY_WRITE_FORWARD_URL is not a URL")?;
        let scheme = match parsed.scheme_str() {
            Some("http") => "http",
            Some("https") => "https",
            _ => anyhow::bail!(
                "REPLAY_WRITE_FORWARD_URL must be an http:// URL (cleartext HTTP/2 on a private network) or an https:// URL (TLS)"
            ),
        };
        if scheme == "http" && !tls_set.is_empty() {
            anyhow::bail!(
                "{} set but REPLAY_WRITE_FORWARD_URL is an http:// URL (TLS needs https://)",
                tls_set.join(",")
            );
        }
        let Some(authority) = parsed.authority() else {
            anyhow::bail!("REPLAY_WRITE_FORWARD_URL has no host");
        };
        if authority.port_u16().is_none() {
            anyhow::bail!("REPLAY_WRITE_FORWARD_URL must name a port");
        }
        if authority.as_str().contains('@') {
            anyhow::bail!("REPLAY_WRITE_FORWARD_URL must not carry credentials");
        }
        if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() {
            anyhow::bail!(
                "REPLAY_WRITE_FORWARD_URL takes no path or query (the path is {FORWARD_PATH})"
            );
        }
        let url: hyper::Uri = format!("{scheme}://{authority}{FORWARD_PATH}")
            .parse()
            .context("REPLAY_WRITE_FORWARD_URL")?;
        let tls = if scheme == "https" {
            let Some(ca_file) = given(tls.ca_file) else {
                anyhow::bail!(
                    "REPLAY_WRITE_FORWARD_URL is an https:// URL but REPLAY_WRITE_FORWARD_TLS_CA_FILE is not set"
                );
            };
            let settings = ClientTlsSettings {
                ca_file: ca_file.to_string(),
                server_name: given(tls.server_name).map(str::to_string),
                cert_file: given(tls.cert_file).map(str::to_string),
                key: given(tls.key).map(|k| KeySecret::new(CLIENT_KEY_SETTING, k)),
            };
            settings.check_name(authority.host())?;
            Some(settings)
        } else {
            None
        };
        let secret = secret.unwrap_or("");
        if secret.is_empty() {
            anyhow::bail!("REPLAY_WRITE_FORWARD_URL is set but REPLAY_WRITE_FORWARD_SECRET is not");
        }
        if !secret.bytes().all(|b| b.is_ascii_graphic()) {
            anyhow::bail!("REPLAY_WRITE_FORWARD_SECRET must be visible ASCII without spaces");
        }
        let millis = |name: &str, raw: Option<&str>, default: u64| -> anyhow::Result<u64> {
            match raw.map(str::trim).filter(|s| !s.is_empty()) {
                None => Ok(default),
                Some(v) => match v.parse::<u64>() {
                    Ok(n) if n > 0 => Ok(n),
                    _ => anyhow::bail!("{name} must be a positive integer, got '{v}'"),
                },
            }
        };
        Ok(Some(Self {
            url,
            tls,
            secret: secret.to_string(),
            connect_timeout: Duration::from_millis(millis(
                "REPLAY_WRITE_FORWARD_CONNECT_TIMEOUT_MS",
                connect_timeout_ms,
                DEFAULT_CONNECT_TIMEOUT_MS,
            )?),
            timeout: Duration::from_secs(millis(
                "REPLAY_WRITE_FORWARD_TIMEOUT_SECS",
                timeout_secs,
                DEFAULT_TIMEOUT_SECS,
            )?),
            backoff: Duration::from_millis(millis(
                "REPLAY_WRITE_FORWARD_BACKOFF_MS",
                backoff_ms,
                DEFAULT_BACKOFF_MS,
            )?),
        }))
    }
}

/// What forwarding one WRITE gave (`Forwarder::forward`).
#[derive(Debug)]
pub enum Forwarded {
    /// The receiving gateway's sealed answer, to be streamed back as it is.
    Answer(hyper::Response<hyper::body::Incoming>),
    /// The hub store already held the nonce.
    Replay,
    /// The receiving gateway did not run it (an answer other than a sealed one or a replay, or
    /// no connection): decide the WRITE here, as without forwarding.
    Declined(&'static str),
    /// The receiving gateway may have taken the nonce: fail closed.
    Failed(&'static str),
}

impl Forwarded {
    /// The `result` label of `ohttp_write_forward_total`.
    pub fn label(&self) -> &'static str {
        match self {
            Forwarded::Answer(_) => "answered",
            Forwarded::Replay => "replay",
            Forwarded::Declined(why) => why,
            Forwarded::Failed(why) => why,
        }
    }

    /// The `result` label of `ohttp_write_stage_duration_seconds{stage="forward"}`.
    fn stage_result(&self) -> &'static str {
        match self {
            Forwarded::Answer(_) => "answered",
            Forwarded::Replay => "replay",
            Forwarded::Declined(_) => "declined",
            Forwarded::Failed(_) => "failed",
        }
    }
}

/// What a forwarded WRITE is, as the `backend` and `rpc` labels of
/// `ohttp_write_stage_duration_seconds{stage="forward"}`, computed as the labels of
/// `ohttp_request_duration_seconds` are (`crate::proxy::RouteContext::backend_label`,
/// `crate::health::normalize_rpc_name`, `crate::proxy::rpc_label_in`), so a slow third-party
/// route and a light client server call are told apart. Both come from fixed or configured
/// sets (method names, aliases, dynamic host source names, the methods and patterns of policy
/// rules), never from a request's own method, path or query.
#[derive(Clone, Copy, Debug)]
pub struct RequestKind<'a> {
    pub backend: &'a str,
    pub rpc: &'a str,
}

/// The forwarding client of a read origin: one pooled HTTP/2 client (cleartext, or TLS with an
/// `https://` URL), with a pause after a declined WRITE or a failed connection attempt.
pub struct Forwarder {
    config: ForwardConfig,
    client: Client<ForwardConnector, TrackedBody>,
    network: String,
    base: Instant,
    /// Forwarding is skipped (`Declined("skipped")`) until this many ms after `base`.
    skip_until_ms: AtomicU64,
    /// One-off declines in a row (`ONE_OFF_DECLINES_BEFORE_PAUSE`).
    one_off_declines: AtomicU64,
}

impl Forwarder {
    /// With an `https://` URL this reads the TLS files (`ClientTlsSettings::load`); the key
    /// then lives in the TLS configuration only (the copy in `config` is dropped and wiped).
    pub fn new(mut config: ForwardConfig, network: String) -> anyhow::Result<Self> {
        let tls = match &mut config.tls {
            Some(settings) => {
                let loaded = settings.load(config.url.host().unwrap_or_default())?;
                settings.key = None;
                Some(std::sync::Arc::new(loaded))
            }
            None => None,
        };
        // TCP as before (the connect timeout, TCP_NODELAY); with TLS, the handshake and the
        // receiving gateway's first bytes within the connect timeout again (forward_tls.rs).
        let connector = ForwardConnector::new(config.connect_timeout, tls, &network);
        let client = Client::builder(TokioExecutor::new())
            .http2_only(true)
            .pool_timer(TokioTimer::new())
            // Kept open while idle (the PINGs below close a dead one): a WRITE after a quiet
            // minute must not pay a new TCP handshake, one more round trip between the gateways.
            .pool_idle_timeout(None)
            .timer(TokioTimer::new())
            .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .build(connector);
        Ok(Self {
            config,
            client,
            network,
            base: Instant::now(),
            skip_until_ms: AtomicU64::new(0),
            one_off_declines: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> &ForwardConfig {
        &self.config
    }

    /// Whether the link is TLS (an `https://` URL).
    pub fn is_tls(&self) -> bool {
        self.config.tls.is_some()
    }

    /// Post `body` to `path` of the receiving gateway's listener on the same pooled connection,
    /// with the forwarding secret, within `timeout`: the answer's status, None without one
    /// (no connection, no answer in time). Not a WRITE: no WRITE metric, backoff or decline
    /// count is touched (`final_tx_hints`).
    pub async fn post_internal(
        &self,
        path: &str,
        content_type: &'static str,
        body: Bytes,
        timeout: Duration,
    ) -> Option<u16> {
        let mut parts = self.config.url.clone().into_parts();
        parts.path_and_query = Some(path.parse().ok()?);
        let uri = hyper::Uri::from_parts(parts).ok()?;
        let (body, _) = TrackedBody::new(body);
        let request = hyper::Request::post(uri)
            .header(hyper::header::CONTENT_TYPE, content_type)
            .header(SECRET_HEADER, self.config.secret.as_str())
            .body(body)
            .ok()?;
        match tokio::time::timeout(timeout, self.client.request(request)).await {
            Ok(Ok(answer)) => Some(answer.status().as_u16()),
            _ => None,
        }
    }

    fn now_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64 + 1
    }

    /// Forward the Encapsulated Request `body` of a WRITE (`ohttp_write_forward_total`,
    /// `ohttp_write_stage_duration_seconds{stage="forward"}`, until the answer's head);
    /// `requires`: what this origin's own decision of a WRITE requires (`REQUIRES_HEADER`);
    /// `kind`: the request's bounded labels for the stage histogram; `synthetic`: the WRITE is
    /// synthetic traffic, marked with `TRAFFIC_HEADER` so that the receiving gateway labels it
    /// the same (`traffic="synthetic"`).
    pub async fn forward(
        &self,
        body: Bytes,
        requires: &[Requirement],
        kind: RequestKind<'_>,
        synthetic: bool,
    ) -> Forwarded {
        let started = Instant::now();
        let outcome = self.send(body, requires, synthetic).await;
        crate::health::record_write_forward(&self.network, outcome.label());
        crate::health::observe_forward_stage(
            &self.network,
            outcome.stage_result(),
            kind.backend,
            kind.rpc,
            started.elapsed(),
        );
        outcome
    }

    async fn send(&self, body: Bytes, requires: &[Requirement], synthetic: bool) -> Forwarded {
        if self.now_ms() < self.skip_until_ms.load(Ordering::Relaxed) {
            return Forwarded::Declined("skipped");
        }
        let mut request = hyper::Request::post(self.config.url.clone())
            .header(
                hyper::header::CONTENT_TYPE,
                crate::ohttp_chunked::CONTENT_TYPE_CHUNKED_REQ,
            )
            .header(SECRET_HEADER, self.config.secret.as_str());
        if !requires.is_empty() {
            let list: Vec<String> = requires.iter().map(|r| r.render()).collect();
            request = request.header(REQUIRES_HEADER, list.join(","));
        }
        if synthetic {
            request = request.header(TRAFFIC_HEADER, "synthetic");
        }
        let (body, sent) = TrackedBody::new(body);
        let request = match request.body(body) {
            Ok(r) => r,
            // A secret that is not a header value is refused at startup; never sent.
            Err(_) => return Forwarded::Declined("declined"),
        };
        let answer =
            match tokio::time::timeout(self.config.timeout, self.client.request(request)).await {
                // The time was up before the HTTP client asked for the body (still waiting for
                // a connection): not a byte of the
                // Encapsulated Request left here, and none will (`abandon`; the request head may
                // have), so the receiving gateway can neither take its nonce nor run it, as with
                // no connection.
                Err(_) if sent.abandon() => Forwarded::Declined("unsent"),
                Err(_) => Forwarded::Failed("timeout"),
                // No connection: TCP, or with TLS a connection the connector could not establish
                // (a failed handshake, a refused client certificate, no HTTP/2 preface from the
                // receiving gateway): nothing was sent.
                // (Its body was never asked for either: checked, so that a local decision never
                // follows a body that may have left.)
                Ok(Err(e)) if e.is_connect() && (sent.abandon() || sent.empty()) => {
                    Forwarded::Declined("connect")
                }
                // The connection broke before the HTTP client asked for the body: none of it was
                // sent, and none will be.
                Ok(Err(_)) if sent.abandon() => Forwarded::Declined("unsent"),
                Ok(Err(_)) => Forwarded::Failed("transport"),
                Ok(Ok(r)) => classify(r),
            };
        // Pause after a lasting decline, after an unclear store answer there (the next WRITEs
        // carry other nonces: deciding them here is as safe as after any decline), and after
        // ONE_OFF_DECLINES_BEFORE_PAUSE one-off declines in a row (busy, a request it could not
        // open: alone, the next WRITE may well be run there). Any other outcome ends a run of
        // them; counted across concurrent WRITEs, so "in a row" is approximate under load.
        let pause = match &answer {
            Forwarded::Declined("declined_once") => {
                self.one_off_declines.fetch_add(1, Ordering::Relaxed) + 1
                    >= ONE_OFF_DECLINES_BEFORE_PAUSE
            }
            Forwarded::Declined(_) | Forwarded::Failed("unclear") => true,
            _ => {
                self.one_off_declines.store(0, Ordering::Relaxed);
                false
            }
        };
        if pause {
            self.one_off_declines.store(0, Ordering::Relaxed);
            self.skip_until_ms.store(
                self.now_ms() + self.config.backoff.as_millis() as u64,
                Ordering::Relaxed,
            );
        }
        answer
    }
}

/// The body of a forwarded WRITE: the Encapsulated Request, and whether the HTTP client has
/// asked for it, which it does once the request is dispatched on an established connection,
/// possibly before its stream is open or has a flow-control window (`BODY_PENDING` ->
/// `BODY_POLLED`; it may then hold the bytes, so a polled body counts as possibly sent). A forward that gives up first marks it `BODY_ABANDONED`
/// (`BodyState::abandon`), after which the body yields no byte, only an error (the stream is
/// reset). The request head (the forwarding secret, the requirements) may have been sent by
/// then, the Encapsulated Request never: the receiving gateway may decline on the head alone,
/// but takes no nonce and runs nothing before it has read the whole body (the nonce is computed
/// from it: `handle_ohttp`), so it can neither take nor run the WRITE. The swap decides it once: either the body was asked for
/// (possibly sent: fail closed) or the forward gave up first (decided here).
struct TrackedBody {
    inner: Full<Bytes>,
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
}

const BODY_PENDING: u8 = 0;
const BODY_POLLED: u8 = 1;
const BODY_ABANDONED: u8 = 2;

/// The forward's handle on its `TrackedBody`; `empty`: the body has no bytes at all.
struct BodyState(std::sync::Arc<std::sync::atomic::AtomicU8>, bool);

impl BodyState {
    /// Whether the body has no bytes at all (nothing of it can be on the wire before the
    /// request head).
    fn empty(&self) -> bool {
        self.1
    }

    /// Give up on a body the HTTP client has not asked for: `true` when nothing of it was or
    /// will be sent.
    fn abandon(&self) -> bool {
        self.0
            .compare_exchange(
                BODY_PENDING,
                BODY_ABANDONED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

impl TrackedBody {
    fn new(body: Bytes) -> (Self, BodyState) {
        // An empty body is never asked for (the request head ends the stream): it counts as
        // sent from the start, so it is never taken for unsent.
        let empty = body.is_empty();
        let initial = if empty { BODY_POLLED } else { BODY_PENDING };
        let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(initial));
        (
            Self {
                inner: Full::new(body),
                state: state.clone(),
            },
            BodyState(state, empty),
        )
    }
}

impl hyper::body::Body for TrackedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match this.state.compare_exchange(
            BODY_PENDING,
            BODY_POLLED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) | Err(BODY_POLLED) => {
                hyper::body::Body::poll_frame(std::pin::Pin::new(&mut this.inner), cx)
                    .map(|frame| frame.map(|r| r.map_err(|never| match never {})))
            }
            Err(_) => std::task::Poll::Ready(Some(Err(std::io::Error::other(
                "the forward gave up before the request was sent",
            )))),
        }
    }

    fn is_end_stream(&self) -> bool {
        hyper::body::Body::is_end_stream(&self.inner)
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::Body::size_hint(&self.inner)
    }
}

/// The verdict on the receiving gateway's answer head: a sealed answer, a replay, an unclear
/// answer of its replay store (fail closed), or any other answer, which that gateway gives only
/// for a request it did not run (`lasting`: one whose reason will hold for the next ones too).
pub fn classify(answer: hyper::Response<hyper::body::Incoming>) -> Forwarded {
    let header = |name: &str| {
        answer
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let sealed =
        header("content-type").as_deref() == Some(crate::ohttp_chunked::CONTENT_TYPE_CHUNKED_RES);
    let decline = header(DECLINE_HEADER);
    match answer.status().as_u16() {
        200 if sealed => Forwarded::Answer(answer),
        409 => Forwarded::Replay,
        _ if decline.as_deref() == Some(DECLINE_UNCLEAR) => Forwarded::Failed("unclear"),
        _ if decline.as_deref() == Some(DECLINE_LASTING) => Forwarded::Declined("declined"),
        // Not a receiving gateway at that URL (no such route, method or protocol): lasting.
        404 | 405 | 426 => Forwarded::Declined("declined"),
        _ => Forwarded::Declined("declined_once"),
    }
}

/// The receiving side (`WRITE_FORWARD_*`): its own listener and the accepted secrets.
#[derive(Clone)]
pub struct ReceiverConfig {
    pub bind: std::net::SocketAddr,
    pub secrets: Vec<RelaySecret>,
    /// `WRITE_FORWARD_TLS` `optional` or `required`: the listener's TLS settings.
    pub tls: Option<ServerTlsSettings>,
}

impl std::fmt::Debug for ReceiverConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.secrets.iter().map(|s| s.name.as_str()).collect();
        f.debug_struct("ReceiverConfig")
            .field("bind", &self.bind)
            .field("secrets", &names)
            .field("tls", &self.tls)
            .finish()
    }
}

/// The raw `WRITE_FORWARD_TLS*` values (`ReceiverConfig::parse_with_tls`). Its `Debug` never
/// shows the key.
#[derive(Clone, Copy, Default)]
pub struct RawServerTls<'a> {
    pub mode: Option<&'a str>,
    pub cert_file: Option<&'a str>,
    pub key: Option<&'a str>,
    pub client_ca_file: Option<&'a str>,
}

impl std::fmt::Debug for RawServerTls<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawServerTls")
            .field("mode", &self.mode)
            .field("cert_file", &self.cert_file)
            .field("key", &self.key.map(|_| "<redacted>"))
            .field("client_ca_file", &self.client_ca_file)
            .finish()
    }
}

impl ReceiverConfig {
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let get = |k: &str| crate::config_source::var(k).ok();
        let (mode, cert_file, key, client_ca_file) = (
            get("WRITE_FORWARD_TLS"),
            get("WRITE_FORWARD_TLS_CERT_FILE"),
            get(RECEIVER_KEY_SETTING).map(zeroize::Zeroizing::new),
            get("WRITE_FORWARD_TLS_CLIENT_CA_FILE"),
        );
        Self::parse_with_tls(
            get("WRITE_FORWARD_BIND_ADDR").as_deref(),
            get("WRITE_FORWARD_SECRETS").as_deref(),
            RawServerTls {
                mode: mode.as_deref(),
                cert_file: cert_file.as_deref(),
                key: key.as_deref().map(String::as_str),
                client_ca_file: client_ca_file.as_deref(),
            },
        )
    }

    /// `parse_with_tls` without TLS settings (`WRITE_FORWARD_TLS` off).
    #[allow(dead_code)] // the tests
    pub fn parse(bind: Option<&str>, secrets: Option<&str>) -> anyhow::Result<Option<Self>> {
        Self::parse_with_tls(bind, secrets, RawServerTls::default())
    }

    /// None when `bind` is unset or empty. `secrets`: `RELAY_SECRETS` syntax (`name=secret`,
    /// comma-separated); the names label the metrics like relay names. `WRITE_FORWARD_TLS`
    /// `optional` or `required` needs `WRITE_FORWARD_TLS_CERT_FILE` and
    /// `WRITE_FORWARD_TLS_CLIENT_CA_FILE` (and the key, checked where the secrets are known:
    /// `ServerTlsSettings::check`); with `off` the other `WRITE_FORWARD_TLS_*` settings are
    /// refused. The files are not read here.
    pub fn parse_with_tls(
        bind: Option<&str>,
        secrets: Option<&str>,
        tls: RawServerTls<'_>,
    ) -> anyhow::Result<Option<Self>> {
        let mode = ListenerMode::parse(tls.mode)?;
        let tls_set: Vec<&str> = [
            ("WRITE_FORWARD_TLS_CERT_FILE", tls.cert_file),
            (RECEIVER_KEY_SETTING, tls.key),
            ("WRITE_FORWARD_TLS_CLIENT_CA_FILE", tls.client_ca_file),
        ]
        .into_iter()
        .filter(|(_, v)| given(*v).is_some())
        .map(|(k, _)| k)
        .collect();
        let Some(bind) = given(bind) else {
            if given(secrets).is_some() {
                anyhow::bail!("WRITE_FORWARD_SECRETS is set but WRITE_FORWARD_BIND_ADDR is not");
            }
            if mode != ListenerMode::Off || !tls_set.is_empty() {
                anyhow::bail!(
                    "WRITE_FORWARD_TLS settings are set but WRITE_FORWARD_BIND_ADDR is not"
                );
            }
            return Ok(None);
        };
        let tls = match mode {
            ListenerMode::Off => {
                if !tls_set.is_empty() {
                    anyhow::bail!("{} set but WRITE_FORWARD_TLS is off", tls_set.join(","));
                }
                None
            }
            ListenerMode::Optional | ListenerMode::Required => {
                let need = |name: &str, v: Option<&str>| {
                    given(v).map(str::to_string).ok_or_else(|| {
                        anyhow::anyhow!(
                            "WRITE_FORWARD_TLS is {} but {name} is not set",
                            mode.label()
                        )
                    })
                };
                Some(ServerTlsSettings {
                    mode,
                    cert_file: need("WRITE_FORWARD_TLS_CERT_FILE", tls.cert_file)?,
                    key: given(tls.key).map(|k| KeySecret::new(RECEIVER_KEY_SETTING, k)),
                    client_ca_file: need("WRITE_FORWARD_TLS_CLIENT_CA_FILE", tls.client_ca_file)?,
                })
            }
        };
        let bind: std::net::SocketAddr = bind.parse().map_err(|_| {
            anyhow::anyhow!("WRITE_FORWARD_BIND_ADDR must be IP:port, got '{bind}'")
        })?;
        let raw = secrets.map(str::trim).unwrap_or("");
        if raw.is_empty() {
            anyhow::bail!("WRITE_FORWARD_BIND_ADDR is set but WRITE_FORWARD_SECRETS is not");
        }
        let secrets = crate::config::parse_relay_secrets(raw)
            .map_err(|e| anyhow::anyhow!("WRITE_FORWARD_SECRETS: {e}"))?;
        Ok(Some(Self { bind, secrets, tls }))
    }
}

/// The entry of `secrets` whose secret a forwarded request carries: exactly one
/// `SECRET_HEADER`, visible ASCII, compared like a relay secret (`match_relay_secret`).
pub fn authenticated(secrets: &[RelaySecret], headers: &axum::http::HeaderMap) -> Option<usize> {
    let mut values = headers.get_all(SECRET_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    crate::config::match_relay_secret(secrets, value.to_str().ok()?.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: Option<&str>, secret: Option<&str>) -> anyhow::Result<Option<ForwardConfig>> {
        ForwardConfig::parse(url, secret, None, None, None)
    }

    #[test]
    fn the_forward_url_is_an_http_origin_with_a_port() {
        assert!(parse(None, None).unwrap().is_none());
        assert!(parse(Some(" "), Some("s")).unwrap().is_none());
        let c = parse(Some("http://10.0.0.1:8081"), Some("a-secret"))
            .unwrap()
            .unwrap();
        assert_eq!(
            c.url.to_string(),
            format!("http://10.0.0.1:8081{FORWARD_PATH}")
        );
        assert_eq!(
            c.connect_timeout,
            Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS)
        );
        assert_eq!(c.timeout, Duration::from_secs(DEFAULT_TIMEOUT_SECS));
        assert_eq!(c.backoff, Duration::from_millis(DEFAULT_BACKOFF_MS));
        assert!(parse(Some("http://gw.example.com:8081/"), Some("s")).is_ok());
        for bad in [
            "ftp://gw.example.com:8081",
            "http://gw.example.com",
            "http://gw.example.com:8081/other",
            "http://gw.example.com:8081/?a=b",
            "http://user:pw@gw.example.com:8081",
            "gw.example.com:8081",
        ] {
            assert!(parse(Some(bad), Some("s")).is_err(), "{bad}");
        }
    }

    /// The body of a forwarded WRITE is either asked for by the HTTP client first (then the
    /// forward cannot give up on it: possibly sent) or given up first (then it never yields a
    /// byte): the swap decides it once.
    #[test]
    fn a_forward_body_is_either_sent_or_abandoned_never_both() {
        use hyper::body::Body;
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        // Given up before it was asked for: no data, an error, and abandon only once.
        let (mut body, state) = TrackedBody::new(Bytes::from_static(b"encapsulated"));
        assert!(state.abandon());
        assert!(!state.abandon());
        match std::pin::Pin::new(&mut body).poll_frame(&mut cx) {
            std::task::Poll::Ready(Some(Err(_))) => {}
            other => panic!("{other:?}"),
        }
        // Asked for first: the whole body, and the forward can no longer give up on it.
        let (mut body, state) = TrackedBody::new(Bytes::from_static(b"encapsulated"));
        match std::pin::Pin::new(&mut body).poll_frame(&mut cx) {
            std::task::Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.into_data().unwrap(), &b"encapsulated"[..])
            }
            other => panic!("{other:?}"),
        }
        assert!(!state.abandon());
        assert!(matches!(
            std::pin::Pin::new(&mut body).poll_frame(&mut cx),
            std::task::Poll::Ready(None)
        ));
        // An empty body ends with the request head: never taken for unsent.
        let (_body, state) = TrackedBody::new(Bytes::new());
        assert!(!state.abandon());
    }

    #[test]
    fn an_https_forward_url_needs_a_trust_anchor_and_tls_settings_need_https() {
        let tls = |ca: Option<&'static str>| RawClientTls {
            ca_file: ca,
            ..RawClientTls::default()
        };
        let parse = |url: &str, raw: RawClientTls<'_>| {
            ForwardConfig::parse_with_tls(Some(url), Some("s"), None, None, None, raw)
        };
        let c = parse(
            "https://gw.example.com:8443",
            tls(Some("/run/secrets/ca.pem")),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            c.url.to_string(),
            format!("https://gw.example.com:8443{FORWARD_PATH}")
        );
        let t = c.tls.unwrap();
        assert_eq!(t.ca_file, "/run/secrets/ca.pem");
        // The client key never shows in the configuration's Debug.
        let keyed = parse(
            "https://gw.example.com:8443",
            RawClientTls {
                ca_file: Some("/ca.pem"),
                cert_file: Some("/cert.pem"),
                key: Some("a-key-value-sentinel"),
                ..RawClientTls::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(!format!("{keyed:?}").contains("a-key-value-sentinel"));
        assert!(t.cert_file.is_none() && t.key.is_none() && t.server_name.is_none());
        // No trust anchor: refused.
        let e = parse("https://gw.example.com:8443", tls(None)).unwrap_err();
        assert!(
            e.to_string().contains("REPLAY_WRITE_FORWARD_TLS_CA_FILE"),
            "{e}"
        );
        // TLS settings with an http:// URL, or without a URL: refused by name.
        let e = parse("http://gw.example.com:8081", tls(Some("/ca.pem"))).unwrap_err();
        assert!(e.to_string().contains("https://"), "{e}");
        let e = ForwardConfig::parse_with_tls(None, None, None, None, None, tls(Some("/ca.pem")))
            .unwrap_err();
        assert!(
            e.to_string().contains("REPLAY_WRITE_FORWARD_URL is not"),
            "{e}"
        );
        let key_only = RawClientTls {
            key: Some("a-key-value"),
            ..RawClientTls::default()
        };
        let e = parse("http://gw.example.com:8081", key_only).unwrap_err();
        assert!(!e.to_string().contains("a-key-value"), "{e}");
        // A server name that is not one.
        let bad_name = RawClientTls {
            ca_file: Some("/ca.pem"),
            server_name: Some("two words"),
            ..RawClientTls::default()
        };
        assert!(parse("https://gw.example.com:8443", bad_name).is_err());
        // An IP address URL needs no override, IPv6 included (its brackets are not part of
        // the name).
        let ip = parse("https://192.0.2.10:8443", tls(Some("/ca.pem")))
            .unwrap()
            .unwrap();
        ip.tls.unwrap().check("192.0.2.10").unwrap();
        let ip = parse("https://[::1]:8443", tls(Some("/ca.pem")))
            .unwrap()
            .unwrap();
        let host = ip.url.host().unwrap().to_string();
        ip.tls.unwrap().check(&host).unwrap();
        // Without TLS settings the http:// form is unchanged.
        assert!(parse("http://192.0.2.10:8081", RawClientTls::default())
            .unwrap()
            .unwrap()
            .tls
            .is_none());
    }

    #[test]
    fn the_listener_tls_settings_go_with_its_mode() {
        let raw = |mode: Option<&'static str>, cert: bool, ca: bool, key: bool| RawServerTls {
            mode,
            cert_file: cert.then_some("/run/secrets/listener.pem"),
            key: key.then_some("a-key-value"),
            client_ca_file: ca.then_some("/run/secrets/client-ca.pem"),
        };
        let parse = |r: RawServerTls<'_>| {
            ReceiverConfig::parse_with_tls(Some("0.0.0.0:8081"), Some("a=b"), r)
        };
        // Off (unset or `off`): no TLS, and the other settings are refused.
        assert!(parse(raw(None, false, false, false))
            .unwrap()
            .unwrap()
            .tls
            .is_none());
        assert!(parse(raw(Some("off"), false, false, false))
            .unwrap()
            .unwrap()
            .tls
            .is_none());
        let e = parse(raw(None, true, false, false)).unwrap_err();
        assert!(e.to_string().contains("WRITE_FORWARD_TLS is off"), "{e}");
        let e = parse(raw(Some("off"), false, false, true)).unwrap_err();
        assert!(!e.to_string().contains("a-key-value"), "{e}");
        // Optional / required: the certificate and the client trust anchors are required.
        for mode in ["optional", "required"] {
            let r = parse(raw(Some(mode), true, true, true)).unwrap().unwrap();
            let t = r.tls.as_ref().unwrap();
            assert_eq!(t.mode.label(), mode);
            assert!(!format!("{r:?}").contains("a-key-value"));
            assert!(parse(raw(Some(mode), false, true, true)).is_err());
            assert!(parse(raw(Some(mode), true, false, true)).is_err());
            // The key is checked where the secrets are known.
            let r = parse(raw(Some(mode), true, true, false)).unwrap().unwrap();
            assert!(r.tls.unwrap().check().is_err());
        }
        assert!(parse(raw(Some("on"), true, true, true)).is_err());
        // Without a listener address none of them may be set.
        assert!(ReceiverConfig::parse_with_tls(
            None,
            None,
            raw(Some("required"), true, true, true)
        )
        .is_err());
        assert!(ReceiverConfig::parse_with_tls(None, None, raw(None, false, true, false)).is_err());
        assert!(
            ReceiverConfig::parse_with_tls(None, None, RawServerTls::default())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn the_forward_secret_is_required_and_never_in_an_error() {
        let err = parse(Some("http://gw.example.com:8081"), None).unwrap_err();
        assert!(err.to_string().contains("REPLAY_WRITE_FORWARD_SECRET"));
        let err = parse(Some("http://gw.example.com:8081"), Some("has space secret")).unwrap_err();
        assert!(!err.to_string().contains("has space"), "{err}");
        let err = ForwardConfig::parse(
            Some("http://gw.example.com:8081"),
            Some("s"),
            Some("0"),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("CONNECT_TIMEOUT_MS"));
    }

    #[test]
    fn requirements_round_trip_and_unknown_ones_are_refused() {
        assert_eq!(
            Requirement::parse_list("second-store, replica-ack=2").unwrap(),
            vec![Requirement::SecondStore, Requirement::ReplicaAck(2)]
        );
        assert_eq!(Requirement::ReplicaAck(1).render(), "replica-ack=1");
        assert!(Requirement::parse_list("replica-ack").is_err());
        assert!(Requirement::parse_list("replica-ack=0").is_err());
        assert_eq!(Requirement::parse_list("").unwrap(), vec![]);
        assert_eq!(
            Requirement::parse_list("replica-ack=1,new-thing"),
            Err("new-thing".to_string())
        );
    }

    #[test]
    fn the_receiver_needs_an_address_and_secrets() {
        assert!(ReceiverConfig::parse(None, None).unwrap().is_none());
        assert!(ReceiverConfig::parse(None, Some("a=b")).is_err());
        assert!(ReceiverConfig::parse(Some("0.0.0.0:8081"), None).is_err());
        assert!(ReceiverConfig::parse(Some("localhost:8081"), Some("a=b")).is_err());
        let r = ReceiverConfig::parse(Some("0.0.0.0:8081"), Some("origin-a=s1,origin-b=s2"))
            .unwrap()
            .unwrap();
        assert_eq!(r.secrets.len(), 2);
        assert!(
            !format!("{r:?}").contains("s1"),
            "the secrets are not printed"
        );
        let mut headers = axum::http::HeaderMap::new();
        assert_eq!(authenticated(&r.secrets, &headers), None);
        headers.insert(SECRET_HEADER, "s2".parse().unwrap());
        assert_eq!(authenticated(&r.secrets, &headers), Some(1));
        headers.append(SECRET_HEADER, "s2".parse().unwrap());
        assert_eq!(authenticated(&r.secrets, &headers), None, "two headers");
        headers.remove(SECRET_HEADER);
        headers.insert(SECRET_HEADER, "s3".parse().unwrap());
        assert_eq!(authenticated(&r.secrets, &headers), None);
    }
}
