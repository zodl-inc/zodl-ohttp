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

// lwd — Lightweight lightwalletd helper calls.
//
// These functions reuse the same h2c call pattern as proxy.rs but are
// standalone (no Axum AppState) so they can be used from both the gateway
// binary for cache tip polling.

use crate::{config::Config, ohttp::InnerResponse};
use anyhow::{anyhow, Result};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioTimer},
};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::time::timeout;

const GRPC_CONTENT_TYPE: &str = "application/grpc";

/// The HTTP/2 client for a lightwalletd call. By default a new one per call, so every request
/// opens its own connection: behind a load-balanced service address that spreads connections over
/// several lightwalletd instances, a new call does not reuse a connection to an instance that has
/// already been taken out of service, which keeps failed calls during rolling restarts rare (the
/// connect retry of [`crate::lwd_endpoints::request`] covers an address that is joining or leaving).
///
/// `LWD_CONNECTION_POOL=1` shares one pooled client instead (idle connections kept 60 s, HTTP/2
/// PINGs every 20 s, a connection whose PING is not answered within 5 s is closed), which saves
/// the TCP handshake, one round trip, per call. For a gateway far from lightwalletd that is one
/// long round trip per cache miss and per SendTransaction. The trade-off: a pooled connection
/// stays on one instance until it closes, so a call in flight when that instance exits fails,
/// and an instance that hangs keeps getting calls until the PING closes the connection; calls
/// that keep running into their deadlines therefore replace the pooled client ([`reset_pool`]).
pub(crate) fn lwd_client() -> Client<HttpConnector, Full<axum::body::Bytes>> {
    match pooled() {
        Some(client) => (**client.load()).clone(),
        None => crate::lwd_endpoints::fresh_client(),
    }
}

type LwdClient = Client<HttpConnector, Full<axum::body::Bytes>>;

fn pooled() -> &'static Option<arc_swap::ArcSwap<LwdClient>> {
    static POOLED: OnceLock<Option<arc_swap::ArcSwap<LwdClient>>> = OnceLock::new();
    POOLED.get_or_init(|| {
        let on = crate::config_source::var("LWD_CONNECTION_POOL")
            .map(|v| connection_pool_on(&v))
            .unwrap_or(false);
        on.then(|| arc_swap::ArcSwap::from_pointee(new_pooled_client()))
    })
}

/// `LWD_CONNECTION_POOL`: `1`, `true` or `on` (trimmed, any case) is on, anything else off.
pub fn connection_pool_on(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on")
}

fn new_pooled_client() -> LwdClient {
    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .timer(TokioTimer::new())
        .http2_keep_alive_interval(Duration::from_secs(20))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        .build(crate::lwd_endpoints::connector())
}

/// Shortest time between two replacements of the pooled client.
const POOL_RESET_MIN_INTERVAL: Duration = Duration::from_secs(5);
/// Calls that ran into a deadline within [`POOL_RESET_WINDOW`] before the pooled client is
/// replaced: one slow call (a busy node, one slow address query) does not cost every caller its
/// warm connections; several in a short time point at a connection that hangs.
const POOL_RESET_TIMEOUTS: usize = 3;
const POOL_RESET_WINDOW: Duration = Duration::from_secs(10);

/// When the pooled client is replaced: after [`POOL_RESET_TIMEOUTS`] deadline hits within
/// [`POOL_RESET_WINDOW`], at most once per [`POOL_RESET_MIN_INTERVAL`].
#[derive(Default)]
struct ResetGate {
    hits: std::collections::VecDeque<Instant>,
    last_reset: Option<Instant>,
}

impl ResetGate {
    /// One deadline hit at `now`: whether the pool is replaced now.
    fn hit(&mut self, now: Instant) -> bool {
        while self
            .hits
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > POOL_RESET_WINDOW)
        {
            self.hits.pop_front();
        }
        self.hits.push_back(now);
        if self.hits.len() < POOL_RESET_TIMEOUTS
            || self
                .last_reset
                .is_some_and(|t| now.saturating_duration_since(t) < POOL_RESET_MIN_INTERVAL)
        {
            return false;
        }
        self.hits.clear();
        self.last_reset = Some(now);
        true
    }
}

/// A call ran into its deadline: replace the pooled client (no-op without the pool) once that
/// happened [`POOL_RESET_TIMEOUTS`] times within [`POOL_RESET_WINDOW`], so that new calls open
/// new connections instead of queueing on one to an instance that may hang. Calls in flight
/// keep their connection. At most once per [`POOL_RESET_MIN_INTERVAL`].
pub(crate) fn reset_pool(network: &str) {
    static GATE: std::sync::Mutex<Option<ResetGate>> = std::sync::Mutex::new(None);
    let Some(pool) = pooled() else { return };
    let mut gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
    if !gate
        .get_or_insert_with(ResetGate::default)
        .hit(Instant::now())
    {
        return;
    }
    pool.store(std::sync::Arc::new(new_pooled_client()));
    crate::health::record_lwd_pool_reset(network);
    tracing::warn!(
        network,
        "lightwalletd calls keep running into their deadlines: pooled connections replaced"
    );
}

/// Per-class deadlines of a lightwalletd call, below the overall `LWD_TIMEOUT_SECS`.
///
/// - `LWD_UNARY_TIMEOUT_SECS` (default 10): the whole call of an RPC with one answer
///   (`GetLatestBlock`, `GetTreeState`, `GetTransaction`, ...).
/// - `LWD_SEND_TIMEOUT_SECS` (default `LWD_TIMEOUT_SECS`): the whole `SendTransaction` call. A
///   broadcast that is cut leaves the client with an error for a transaction that may have been
///   sent, so it keeps the overall timeout unless set; it is never retried after it reached
///   lightwalletd. Counted as class `send`.
/// - `LWD_STREAM_IDLE_SECS` (default 20): for a server-streaming RPC (`GetBlockRange`,
///   `GetSubtreeRoots`, ...) the wait for the response head and for each next frame; a stream
///   that keeps sending runs up to `LWD_TIMEOUT_SECS`. The mempool long poll keeps its own rules.
/// - Transparent-address RPCs ([`LWD_ADDRESS_RPCS`]) keep `LWD_TIMEOUT_SECS` for their first
///   answer (a node's address query can be slow), streams of them get the idle bound after it.
///
/// A lightwalletd that accepts connections but does not answer (a hung process) thus costs a
/// read at most these bounds instead of `LWD_TIMEOUT_SECS`, and the client's retry (a fresh
/// request) can land on another instance. Calls cut by them are counted in
/// `ohttp_lwd_timeouts_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LwdDeadlines {
    pub unary: Duration,
    pub stream_idle: Duration,
    /// `LWD_SEND_TIMEOUT_SECS`; None = `LWD_TIMEOUT_SECS`.
    pub send: Option<Duration>,
}

pub const DEFAULT_LWD_UNARY_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_LWD_STREAM_IDLE: Duration = Duration::from_secs(20);

impl Default for LwdDeadlines {
    fn default() -> Self {
        Self {
            unary: DEFAULT_LWD_UNARY_TIMEOUT,
            stream_idle: DEFAULT_LWD_STREAM_IDLE,
            send: None,
        }
    }
}

impl LwdDeadlines {
    #[allow(dead_code, reason = "library API, unused by the binary")]
    pub fn parse(unary: Option<&str>, stream_idle: Option<&str>) -> Result<Self> {
        Self::parse_with_send(unary, stream_idle, None)
    }

    pub fn parse_with_send(
        unary: Option<&str>,
        stream_idle: Option<&str>,
        send: Option<&str>,
    ) -> Result<Self> {
        let secs = |name: &str, v: Option<&str>, default: Duration| -> Result<Duration> {
            match v.map(str::trim).filter(|v| !v.is_empty()) {
                None => Ok(default),
                Some(v) => match v.parse::<u64>() {
                    Ok(n) if n > 0 => Ok(Duration::from_secs(n)),
                    _ => Err(anyhow!("{name} must be a positive integer, got '{v}'")),
                },
            }
        };
        Ok(Self {
            unary: secs("LWD_UNARY_TIMEOUT_SECS", unary, DEFAULT_LWD_UNARY_TIMEOUT)?,
            stream_idle: secs("LWD_STREAM_IDLE_SECS", stream_idle, DEFAULT_LWD_STREAM_IDLE)?,
            send: match send.map(str::trim).filter(|v| !v.is_empty()) {
                None => None,
                Some(v) => Some(secs("LWD_SEND_TIMEOUT_SECS", Some(v), Duration::ZERO)?),
            },
        })
    }

    pub fn from_env() -> Result<Self> {
        Self::parse_with_send(
            crate::config_source::var("LWD_UNARY_TIMEOUT_SECS")
                .ok()
                .as_deref(),
            crate::config_source::var("LWD_STREAM_IDLE_SECS")
                .ok()
                .as_deref(),
            crate::config_source::var("LWD_SEND_TIMEOUT_SECS")
                .ok()
                .as_deref(),
        )
    }
}

static DEADLINES: OnceLock<LwdDeadlines> = OnceLock::new();

/// Set the deadlines once at startup (main); later calls are ignored.
pub fn init_deadlines(d: LwdDeadlines) {
    let _ = DEADLINES.set(d);
}

/// The deadlines in force (the defaults when `init_deadlines` was not called, as in tests).
pub fn deadlines() -> LwdDeadlines {
    DEADLINES.get().copied().unwrap_or_default()
}

/// The server-streaming RPCs of lightwalletd's `CompactTxStreamer` (service.proto); every other
/// RPC has one answer.
pub const LWD_STREAMING_RPCS: &[&str] = &[
    "GetBlockRange",
    "GetBlockRangeNullifiers",
    "GetTaddressTxids",
    "GetTaddressTransactions",
    "GetMempoolTx",
    "GetMempoolStream",
    "GetSubtreeRoots",
    "GetAddressUtxosStream",
];

/// Whether `path` (`/<service>/<method>`) is a server-streaming RPC.
pub fn is_streaming_rpc(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|m| LWD_STREAMING_RPCS.contains(&m))
}

/// RPCs whose first answer waits for a transparent-address index query of the node, which can
/// take long for a busy address: their head and first message (or, for one answer, the whole
/// call) keep `LWD_TIMEOUT_SECS`; a stream of them gets the idle bound between frames after
/// its first message.
pub const LWD_ADDRESS_RPCS: &[&str] = &[
    "GetTaddressTxids",
    "GetTaddressTransactions",
    "GetTaddressBalance",
    "GetTaddressBalanceStream",
    "GetAddressUtxos",
    "GetAddressUtxosStream",
];

fn is_address_rpc(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|m| LWD_ADDRESS_RPCS.contains(&m))
}

fn grpc_wrap(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(0u8);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// `http://{addr}{path}`, built from its parts so that the path can only be a path (ZIP "Gateway
/// behaviour" rule 5).
pub fn lwd_uri(addr: &str, path: &str) -> Result<hyper::Uri> {
    if !path.starts_with('/') {
        return Err(anyhow!("lightwalletd path must start with '/': {path:?}"));
    }
    hyper::Uri::builder()
        .scheme("http")
        .authority(addr)
        .path_and_query(path)
        .build()
        .map_err(|e| anyhow!("lightwalletd URI from {addr:?} and {path:?}: {e}"))
}

async fn call_lwd(config: &Config, path: &str, body: Vec<u8>) -> Result<InnerResponse> {
    call_lwd_via(config, path, body, None).await
}

/// [`call_lwd`], sent through `via` when given (an own lightwalletd call to those instances)
/// instead of `lwd_endpoints::request`.
async fn call_lwd_via(
    config: &Config,
    path: &str,
    body: Vec<u8>,
    via: Via<'_>,
) -> Result<InnerResponse> {
    use axum::body::Bytes;
    // The gateway's own call: a fresh request id for lightwalletd's logs.
    let request_id = uuid::Uuid::new_v4().to_string();
    let req = Request::builder()
        .method("POST")
        .uri(lwd_uri(&config.lwd_addr, path)?)
        .header("content-type", GRPC_CONTENT_TYPE)
        .header("te", "trailers")
        .header("x-request-id", &request_id)
        .header("grpc-request-id", &request_id)
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| anyhow!("request build: {e}"))?;

    // One answer: the unary deadline bounds the whole call.
    let overall = Duration::from_secs(config.lwd_timeout_secs).min(deadlines().unary);
    let deadline = Instant::now() + overall;

    let opts = crate::lwd_endpoints::CallOpts {
        network: &config.network,
        head: overall,
        class: Some("unary"),
        pooled: pooled().is_some(),
        may_hedge: true,
    };
    let sent = match via {
        None => crate::lwd_endpoints::request(req, opts).await,
        Some((set, hedging)) => {
            crate::lwd_endpoints::request_with(req, opts, true, Some(set), hedging).await
        }
    };
    let mut resp = match sent {
        Ok(r) => r,
        Err(crate::lwd_endpoints::RequestError::Timeout) => return Err(anyhow!("LWD timeout")),
        Err(e) => return Err(anyhow!("HTTP: {e}")),
    };
    // The height the answer names raises its instance's known tip (the chain follower's
    // `GetLatestBlock` among them) once the body is read.
    let mut witness = crate::lwd_endpoints::take_tip_witness(&mut resp);

    let status = resp.status().as_u16();
    let mut headers = crate::upstream_meta::head_fields(resp.headers());

    let mut body_out = resp.into_body();
    let mut body_bytes: Vec<u8> = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            crate::health::record_lwd_timeout(&config.network, "unary", "body");
            return Err(anyhow!("LWD response deadline"));
        }
        match timeout(remaining, body_out.frame()).await {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => {
                    witness.observe(&data);
                    body_bytes.extend_from_slice(&data)
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        headers.extend(crate::upstream_meta::trailer_fields(&trailers));
                    }
                }
            },
            Ok(Some(Err(e))) => return Err(anyhow!("body error: {e}")),
            Ok(None) => break,
            // The deadline passed mid-body: what arrived so far is not the answer.
            Err(_) => {
                crate::health::record_lwd_timeout(&config.network, "unary", "body");
                reset_pool(&config.network);
                return Err(anyhow!("LWD response deadline"));
            }
        }
    }

    Ok(InnerResponse {
        status,
        headers,
        body: body_bytes,
    })
}

/// Call `GetLatestBlock` and return the current chain-tip (height, hash).
pub async fn fetch_latest_block(config: &Config) -> Result<(u64, Vec<u8>)> {
    fetch_latest_block_via(config, None).await
}

/// [`fetch_latest_block`], sent through `via` when given ([`call_lwd_via`]).
async fn fetch_latest_block_via(config: &Config, via: Via<'_>) -> Result<(u64, Vec<u8>)> {
    use prost::Message;

    // BlockID proto definition (matches cache.rs)
    #[derive(Clone, PartialEq, prost::Message)]
    struct BlockId {
        #[prost(uint64, tag = "1")]
        height: u64,
        #[prost(bytes, tag = "2")]
        hash: Vec<u8>,
    }

    let resp = call_lwd_via(
        config,
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
        grpc_wrap(&[]),
        via,
    )
    .await?;

    // Parse protobuf (skip 5-byte gRPC frame header)
    let body = &resp.body;
    if body.len() < 5 {
        return Err(anyhow!(
            "GetLatestBlock response too short ({} bytes)",
            body.len()
        ));
    }

    let compressed = body[0];
    if compressed != 0 {
        return Err(anyhow!("GetLatestBlock: compressed response not supported"));
    }

    let length = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    if body.len() < 5 + length {
        return Err(anyhow!("GetLatestBlock: frame truncated"));
    }

    let protobuf_data = &body[5..5 + length];
    let block_id = BlockId::decode(protobuf_data)
        .map_err(|e| anyhow!("GetLatestBlock: protobuf decode error: {}", e))?;

    Ok((block_id.height, block_id.hash))
}

/// Call `GetLatestBlock` and return the current chain-tip height only (legacy compat).
#[allow(dead_code)]
pub async fn fetch_latest_height(config: &Config) -> Result<u64> {
    let (height, _) = fetch_latest_block(config).await?;
    Ok(height)
}

#[allow(dead_code)]
fn encode_block_range(start: u64, end: u64) -> Vec<u8> {
    fn encode_block_id(height: u64) -> Vec<u8> {
        let mut v = vec![0x08u8];
        let mut h = height;
        loop {
            let byte = (h & 0x7f) as u8;
            h >>= 7;
            if h == 0 {
                v.push(byte);
                break;
            } else {
                v.push(byte | 0x80);
            }
        }
        v
    }
    let start_id = encode_block_id(start);
    let end_id = encode_block_id(end);
    let mut msg = Vec::new();
    msg.push(0x0a);
    msg.push(start_id.len() as u8);
    msg.extend_from_slice(&start_id);
    msg.push(0x12);
    msg.push(end_id.len() as u8);
    msg.extend_from_slice(&end_id);
    msg
}

#[allow(dead_code)]
/// Call `GetBlockRange(start, end)` and return `(cache_key_body, serialized_InnerResponse)`.
pub async fn fetch_block_range_bytes(
    config: &Config,
    start: u64,
    end: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let proto = encode_block_range(start, end);
    let body = grpc_wrap(&proto);
    let resp = call_lwd(
        config,
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange",
        body.clone(),
    )
    .await?;
    let serialized = serde_json::to_vec(&resp)?;
    Ok((body, serialized))
}

#[cfg(test)]
mod tests {
    use prost::Message;

    // Regression test: CompactBlock wire-format field tags
    #[test]
    fn test_compactblock_proto_tags_fixed() {
        // Synthetic CompactBlock protobuf bytes in the lightwalletd wire format
        // Format: tag 2 (height) = 12345, tag 3 (hash) = 32 bytes of 0xAA
        let mut real_compact_block = vec![
            0x10, // Field 2 (height): tag=2, wire_type=varint
            0xB9, // 12345 in varint encoding
            0x60, 0x1A, // Field 3 (hash): tag=3, wire_type=length-delimited
            32,   // length
        ];
        real_compact_block.extend_from_slice(&[0xAA; 32]); // 32 bytes of 0xAA

        // Before fix: CompactBlock had tags 1/12, so decoding real data gives (0, [])
        // After fix: CompactBlock has tags 2/3, so decoding works correctly

        #[derive(Clone, PartialEq, prost::Message)]
        struct CompactBlockBroken {
            #[prost(uint64, tag = "1")]
            height: u64,
            #[prost(bytes, tag = "12")]
            hash: Vec<u8>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        struct CompactBlockFixed {
            #[prost(uint64, tag = "2")]
            height: u64,
            #[prost(bytes, tag = "3")]
            hash: Vec<u8>,
        }

        // Broken version decodes to (0, [])
        let broken = CompactBlockBroken::decode(&real_compact_block[..]).unwrap();
        assert_eq!(
            broken.height, 0,
            "BEFORE FIX: Wrong tags decode height to 0 (ancestry check never fires)"
        );
        assert_eq!(
            broken.hash.len(),
            0,
            "BEFORE FIX: Wrong tags decode hash to empty"
        );

        // Fixed version decodes correctly
        let fixed = CompactBlockFixed::decode(&real_compact_block[..]).unwrap();
        assert_eq!(fixed.height, 12345, "AFTER FIX: Correct tags decode height");
        assert_eq!(fixed.hash.len(), 32, "AFTER FIX: Correct tags decode hash");
        assert_eq!(fixed.hash[0], 0xAA);
    }

    #[test]
    fn lwd_uri_is_built_from_its_parts() {
        let path = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock";
        let uri = super::lwd_uri("lightwalletd:9067", path).unwrap();
        assert_eq!(uri.authority().unwrap().as_str(), "lightwalletd:9067");
        assert_eq!(uri.path(), path);
        // A path that would re-parse as another authority stays a path.
        let uri = super::lwd_uri("lightwalletd:9067", "//evil.example/x").unwrap();
        assert_eq!(uri.authority().unwrap().as_str(), "lightwalletd:9067");
        assert!(super::lwd_uri("lightwalletd:9067", "@evil.example/x").is_err());
        assert!(super::lwd_uri("lightwalletd:9067", "/a b").is_err());
    }

    #[test]
    fn client_grpc_metadata_goes_to_lightwalletd_except_what_the_gateway_owns() {
        let h = |k: &str, v: &str| (k.to_string(), v.to_string());
        let inner = vec![
            h("content-type", "application/grpc"),
            h("te", "trailers"),
            h("user-agent", "wallet/1.0"),
            h("Grpc-Timeout", "5S"),
            h("grpc-encoding", "identity"),
            h("grpc-accept-encoding", "gzip"),
            h("grpc-request-id", "client-chosen"),
            h("grpc-bad", "line\nbreak"),
            h("ohttp-freshness", "1760000000"),
        ];
        assert_eq!(
            super::client_grpc_headers(&inner),
            vec![
                h("content-type", "application/grpc"),
                h("grpc-timeout", "5S"),
                h("grpc-encoding", "identity")
            ]
        );
        let text = vec![h("content-type", "text/plain")];
        assert!(super::client_grpc_headers(&text).is_empty());
    }

    #[tokio::test]
    async fn permit_wait_succeeds_when_slot_frees_within_timeout() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let waiters = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Hold the only permit.
        let _held = sem.clone().try_acquire_owned().unwrap();

        // Spawn a waiter.
        let sem_clone = sem.clone();
        let waiters_clone = waiters.clone();
        let waiter = tokio::spawn(async move {
            super::LwdSources::acquire_with_wait(
                sem_clone,
                1000,
                10,
                &waiters_clone,
                "mainnet",
                "general",
            )
            .await
        });

        // Wait a bit to let the waiter start.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(waiters.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Release the permit.
        drop(_held);

        // Waiter should succeed.
        let result = waiter.await.unwrap();
        assert!(result.is_ok());
        assert_eq!(waiters.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn permit_wait_times_out_when_no_slot_frees() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let waiters = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Hold the only permit.
        let _held = sem.clone().try_acquire_owned().unwrap();

        // Try to wait with a short timeout.
        let result = super::LwdSources::acquire_with_wait(
            sem.clone(),
            50,
            10,
            &waiters,
            "mainnet",
            "general",
        )
        .await;

        assert!(result.is_err());
        assert_eq!(waiters.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn permit_wait_rejects_immediately_when_waiter_cap_reached() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let waiters = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Hold the only permit.
        let _held = sem.clone().try_acquire_owned().unwrap();

        // Fill the waiter cap.
        waiters.store(5, std::sync::atomic::Ordering::SeqCst);

        // Next waiter should be rejected immediately.
        let start = std::time::Instant::now();
        let result = super::LwdSources::acquire_with_wait(
            sem.clone(),
            1000,
            5,
            &waiters,
            "mainnet",
            "general",
        )
        .await;

        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
        assert_eq!(waiters.load(std::sync::atomic::Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn permit_wait_zero_ms_keeps_immediate_rejection() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let waiters = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Hold the only permit.
        let _held = sem.clone().try_acquire_owned().unwrap();

        // With wait_ms=0, should reject immediately.
        let start = std::time::Instant::now();
        let result = super::LwdSources::acquire_with_wait(
            sem.clone(),
            0,
            10,
            &waiters,
            "mainnet",
            "general",
        )
        .await;

        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(10));
        assert_eq!(waiters.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn waiter_cap_defaults_to_four_times_heavy_permit_count() {
        use super::Config;

        let config = Config {
            max_inflight_lwd: 128,
            max_inflight_lwd_heavy: 4,
            lwd_permit_wait_ms: 1000,
            lwd_permit_max_waiters: 0,
            network: "mainnet".to_string(),
            lwd_heavy_block_range: 100,
            ..test_config()
        };

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(128));
        let sources = super::LwdSources::new(config.clone(), sem.clone());

        // Hold all heavy permits.
        let _heavy_held: Vec<_> = (0..4)
            .map(|_| sources.heavy.clone().try_acquire_owned().unwrap())
            .collect();

        // The heavy waiter cap should be 4 * 4 = 16.
        // Fill it.
        for _ in 0..16 {
            sources
                .heavy_waiters
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        // Next acquire should reject immediately (waiter cap reached).
        let start = std::time::Instant::now();
        let result = super::LwdSources::acquire_with_wait(
            sources.heavy.clone(),
            config.lwd_permit_wait_ms,
            if config.lwd_permit_max_waiters == 0 {
                config.max_inflight_lwd_heavy.saturating_mul(4).max(1)
            } else {
                config.lwd_permit_max_waiters
            },
            &sources.heavy_waiters,
            &config.network,
            "heavy",
        )
        .await;

        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
    }

    /// A lightwalletd (h2) that sends the response head and part of the body, then stalls.
    async fn stalling_lwd() -> String {
        use hyper::body::Frame;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    |_req: hyper::Request<hyper::body::Incoming>| async move {
                        let frames = futures_util::stream::unfold(0u8, |n| async move {
                            match n {
                                0 => Some((
                                    Ok::<_, std::convert::Infallible>(Frame::data(
                                        axum::body::Bytes::from_static(&[0, 0, 0, 0, 10, 1, 2]),
                                    )),
                                    1,
                                )),
                                _ => {
                                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                                    None
                                }
                            }
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(http_body_util::StreamBody::new(frames))
                                .unwrap(),
                        )
                    },
                );
                tokio::spawn(async move {
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
                });
            }
        });
        addr.to_string()
    }

    #[tokio::test]
    async fn body_read_timeout_is_an_error_not_a_partial_body() {
        let mut config = test_config();
        config.lwd_addr = stalling_lwd().await;
        config.lwd_timeout_secs = 1;
        let start = std::time::Instant::now();
        let result = super::call_lwd(
            &config,
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
            super::grpc_wrap(&[]),
        )
        .await;
        assert!(
            result.is_err(),
            "a body cut by the deadline must not be returned as a success"
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        assert!(
            super::fetch_latest_block(&config).await.is_err(),
            "callers see the upstream failure"
        );
    }

    /// With every general permit of the request path taken, its own call is shed, while the
    /// repair's call to one instance runs on its reserved permit.
    #[tokio::test]
    async fn the_repair_calls_have_permits_the_request_load_cannot_take() {
        use crate::block_cache::BlockSource;
        use futures_util::StreamExt;
        let addr = trickling_lwd(1, std::time::Duration::from_millis(1)).await;
        let mut config = test_config();
        config.lwd_addr = addr.clone();
        config.lwd_permit_wait_ms = 0;
        let sources =
            super::LwdSources::new(config, std::sync::Arc::new(tokio::sync::Semaphore::new(0)))
                .with_reserved_permits(1);
        let body = crate::block_cache::BlockRangeRequest::grpc_body(1, 1, &[]);
        assert!(
            sources.fetch(body.clone()).await.is_err(),
            "the request path's call is shed"
        );
        let resp = sources
            .fetch_at(addr.parse().unwrap(), body.clone())
            .await
            .expect("the repair's call is not shed");
        assert_eq!(resp.status, 200);
        let frames: Vec<_> = resp.body.collect().await;
        assert!(frames.iter().all(|f| f.is_ok()));
        // Its permit came back with the end of the answer: a second call runs too (a leaked
        // permit would make it wait for good).
        let again = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sources.fetch_at(addr.parse().unwrap(), body),
        )
        .await;
        assert!(again.is_ok_and(|r| r.is_ok()));
    }

    /// A listener that holds every connection and counts them.
    async fn counting_lwd() -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
        });
        (addr, count)
    }

    /// A call sent to one instance reaches that instance only, also while a call with the same
    /// body goes to another one: no retry, no hedge, no other address, nothing shared.
    #[tokio::test]
    async fn a_call_to_one_instance_reaches_that_instance_only() {
        use std::sync::atomic::Ordering;
        let (a, a_seen) = counting_lwd().await;
        let (b, b_seen) = counting_lwd().await;
        let mut config = test_config();
        config.lwd_addr = b.to_string();
        let opts = |instance| super::StreamOpts {
            overall: Some(std::time::Duration::from_secs(1)),
            head: Some(std::time::Duration::from_millis(500)),
            instance: Some(instance),
            ..super::StreamOpts::default()
        };
        let body = super::grpc_wrap(&[]);
        let path = crate::block_cache::GET_BLOCK_RANGE_PATH;
        let r = super::call_lwd_stream_with(&config, path, body.clone(), None, Vec::new(), opts(a))
            .await;
        assert!(r.is_err(), "no head in time");
        assert_eq!(a_seen.load(Ordering::SeqCst), 1, "one call, no retry");
        assert_eq!(b_seen.load(Ordering::SeqCst), 0, "not the logical address");
        let (ra, rb) = futures_util::future::join(
            super::call_lwd_stream_with(&config, path, body.clone(), None, Vec::new(), opts(a)),
            super::call_lwd_stream_with(&config, path, body, None, Vec::new(), opts(b)),
        )
        .await;
        assert!(ra.is_err() && rb.is_err());
        assert_eq!(a_seen.load(Ordering::SeqCst), 2);
        assert_eq!(b_seen.load(Ordering::SeqCst), 1);
    }

    /// A lightwalletd that accepts connections and never answers (a stopped process: the
    /// kernel still completes the handshake).
    async fn hung_lwd() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        addr.to_string()
    }

    /// A lightwalletd (h2) that answers with `frames` data frames, one every `every`, then a
    /// clean grpc-status 0.
    async fn trickling_lwd(frames: u8, every: std::time::Duration) -> String {
        use hyper::body::Frame;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| async move {
                        let body = futures_util::stream::unfold(0u8, move |n| async move {
                            if n > frames {
                                return None;
                            }
                            tokio::time::sleep(every).await;
                            let frame = if n == frames {
                                let mut t = hyper::HeaderMap::new();
                                t.insert("grpc-status", "0".parse().unwrap());
                                Frame::trailers(t)
                            } else {
                                Frame::data(axum::body::Bytes::from_static(&[0, 0, 0, 0, 1, 7]))
                            };
                            Some((Ok::<_, std::convert::Infallible>(frame), n + 1))
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(http_body_util::StreamBody::new(body))
                                .unwrap(),
                        )
                    },
                );
                tokio::spawn(async move {
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
                });
            }
        });
        addr.to_string()
    }

    const TREE_STATE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState";
    const BLOCK_RANGE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange";
    const SHORT: super::LwdDeadlines = super::LwdDeadlines {
        unary: std::time::Duration::from_secs(1),
        stream_idle: std::time::Duration::from_secs(1),
        send: None,
    };

    fn opts_for(path: &str) -> super::StreamOpts {
        super::StreamOpts::for_path(
            path,
            std::time::Duration::from_secs(80),
            std::time::Duration::from_secs(3),
            SHORT,
        )
    }

    /// What `call_lwd_stream_with` returns.
    type Streamed<S> = anyhow::Result<(u16, Vec<(String, String)>, S)>;

    /// Drain a streamed call: Ok(frames) when it ended cleanly, Err at the first error.
    async fn drain<S>(r: Streamed<S>) -> anyhow::Result<usize>
    where
        S: futures_util::Stream<Item = anyhow::Result<crate::chunked_stream::UpFrame>>,
    {
        use futures_util::StreamExt;
        let (_, _, body) = r?;
        let mut body = std::pin::pin!(body);
        let mut n = 0;
        while let Some(f) = body.next().await {
            f?;
            n += 1;
        }
        Ok(n)
    }

    #[test]
    fn rpc_classes_and_their_deadlines() {
        assert!(super::is_streaming_rpc(BLOCK_RANGE));
        assert!(super::is_streaming_rpc(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetSubtreeRoots"
        ));
        assert!(!super::is_streaming_rpc(TREE_STATE));
        assert!(!super::is_streaming_rpc(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction"
        ));
        assert!(!super::is_streaming_rpc(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalanceStream"
        ));
        let unary = opts_for(TREE_STATE);
        assert_eq!(unary.overall, Some(SHORT.unary));
        assert_eq!(unary.head, Some(SHORT.unary));
        assert_eq!((unary.gap, unary.idle), (None, None));
        let stream = opts_for(BLOCK_RANGE);
        assert_eq!(stream.overall, Some(std::time::Duration::from_secs(80)));
        assert_eq!(stream.head, Some(SHORT.stream_idle));
        assert_eq!(stream.gap, Some(SHORT.stream_idle));
        // Transparent-address queries keep the overall timeout for their first answer.
        let balance = opts_for("/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalance");
        assert_eq!(balance.overall, Some(std::time::Duration::from_secs(80)));
        assert_eq!(balance.head, None);
        let txids = opts_for("/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids");
        assert_eq!(txids.head, Some(std::time::Duration::from_secs(80)));
        assert_eq!(txids.gap, Some(SHORT.stream_idle));
        let poll = opts_for("/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolStream");
        assert_eq!(poll.idle, Some(std::time::Duration::from_secs(3)));
        assert_eq!((poll.head, poll.gap, poll.class), (None, None, None));
        // LWD_TIMEOUT_SECS stays the upper bound.
        let tight = super::StreamOpts::for_path(
            TREE_STATE,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_secs(3),
            SHORT,
        );
        assert_eq!(tight.overall, Some(std::time::Duration::from_millis(500)));
        // SendTransaction: its own class, LWD_TIMEOUT_SECS unless LWD_SEND_TIMEOUT_SECS is set.
        const SEND: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction";
        let send = opts_for(SEND);
        assert_eq!(send.overall, Some(std::time::Duration::from_secs(80)));
        assert_eq!(send.head, Some(std::time::Duration::from_secs(80)));
        assert_eq!(send.class, Some("send"));
        let with_send = super::LwdDeadlines {
            send: Some(std::time::Duration::from_secs(30)),
            ..SHORT
        };
        let send = super::StreamOpts::for_path(
            SEND,
            std::time::Duration::from_secs(80),
            std::time::Duration::from_secs(3),
            with_send,
        );
        assert_eq!(send.overall, Some(std::time::Duration::from_secs(30)));
        // Transparent-address streams: the gap bound starts after the first message.
        assert!(txids.gap_after_first_data);
        assert!(!stream.gap_after_first_data);
    }

    #[test]
    fn the_pool_is_replaced_after_several_deadlines_only() {
        let mut gate = super::ResetGate::default();
        let t0 = std::time::Instant::now();
        let s = std::time::Duration::from_secs;
        assert!(!gate.hit(t0));
        assert!(!gate.hit(t0 + s(1)));
        assert!(gate.hit(t0 + s(2)), "third within the window");
        // Right after a replacement: not again within the minimum interval.
        assert!(!gate.hit(t0 + s(3)));
        assert!(!gate.hit(t0 + s(3)));
        assert!(!gate.hit(t0 + s(4)));
        assert!(gate.hit(t0 + s(7)));
        // Hits spread wider than the window never replace it.
        let mut gate = super::ResetGate::default();
        for i in 0..10 {
            assert!(!gate.hit(t0 + s(6 * i)));
        }
    }

    #[test]
    fn deadlines_parse() {
        assert_eq!(
            super::LwdDeadlines::parse(None, None).unwrap(),
            super::LwdDeadlines::default()
        );
        let d = super::LwdDeadlines::parse(Some("4"), Some(" 9 ")).unwrap();
        assert_eq!(d.unary, std::time::Duration::from_secs(4));
        assert_eq!(d.stream_idle, std::time::Duration::from_secs(9));
        assert!(super::LwdDeadlines::parse(Some("0"), None).is_err());
        assert!(super::LwdDeadlines::parse(None, Some("x")).is_err());
        assert_eq!(d.send, None);
        let d = super::LwdDeadlines::parse_with_send(None, None, Some("45")).unwrap();
        assert_eq!(d.send, Some(std::time::Duration::from_secs(45)));
        assert!(super::LwdDeadlines::parse_with_send(None, None, Some("0")).is_err());
        assert_eq!(
            super::LwdDeadlines::parse_with_send(None, None, Some(" ")).unwrap(),
            super::LwdDeadlines::default()
        );
    }

    #[tokio::test]
    async fn a_hung_lightwalletd_costs_a_unary_call_its_deadline_only() {
        let mut config = test_config();
        config.lwd_addr = hung_lwd().await;
        let start = std::time::Instant::now();
        let r = super::call_lwd_stream_with(
            &config,
            TREE_STATE,
            super::grpc_wrap(&[]),
            None,
            Vec::new(),
            opts_for(TREE_STATE),
        )
        .await;
        assert!(r.is_err());
        let took = start.elapsed();
        assert!(
            took >= std::time::Duration::from_millis(900)
                && took < std::time::Duration::from_secs(3),
            "{took:?}"
        );
    }

    #[tokio::test]
    async fn a_hung_lightwalletd_costs_a_stream_its_idle_bound_only() {
        let mut config = test_config();
        config.lwd_addr = hung_lwd().await;
        let start = std::time::Instant::now();
        let r = super::call_lwd_stream_with(
            &config,
            BLOCK_RANGE,
            super::grpc_wrap(&[]),
            None,
            Vec::new(),
            opts_for(BLOCK_RANGE),
        )
        .await;
        assert!(r.is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
    }

    #[tokio::test]
    async fn a_stream_that_goes_silent_ends_after_the_idle_bound() {
        let mut config = test_config();
        // One frame, then silence for 30 s.
        config.lwd_addr = stalling_lwd().await;
        let start = std::time::Instant::now();
        let r = drain(
            super::call_lwd_stream_with(
                &config,
                BLOCK_RANGE,
                super::grpc_wrap(&[]),
                None,
                Vec::new(),
                opts_for(BLOCK_RANGE),
            )
            .await,
        )
        .await;
        assert!(
            r.is_err(),
            "a silent stream is an error, not a short answer"
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
    }

    /// A lightwalletd (h2) that sends the response head at once, its first data frame after
    /// `delay`, then the trailers.
    async fn late_first_message_lwd(delay: std::time::Duration) -> String {
        late_message_lwd(delay, false).await
    }

    /// As [`late_first_message_lwd`]; with `prefix_first`, the first message's 5-byte prefix is
    /// sent at once and its payload after `delay`.
    async fn late_message_lwd(delay: std::time::Duration, prefix_first: bool) -> String {
        use hyper::body::Frame;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| async move {
                        let body = futures_util::stream::unfold(0u8, move |n| async move {
                            let frame = match (n, prefix_first) {
                                (0, true) => {
                                    Frame::data(axum::body::Bytes::from_static(&[0, 0, 0, 0, 1]))
                                }
                                (0, false) => {
                                    tokio::time::sleep(delay).await;
                                    Frame::data(axum::body::Bytes::from_static(&[0, 0, 0, 0, 1, 7]))
                                }
                                (1, true) => {
                                    tokio::time::sleep(delay).await;
                                    Frame::data(axum::body::Bytes::from_static(&[7]))
                                }
                                (1, false) | (2, true) => {
                                    let mut t = hyper::HeaderMap::new();
                                    t.insert("grpc-status", "0".parse().unwrap());
                                    Frame::trailers(t)
                                }
                                _ => return None,
                            };
                            Some((Ok::<_, std::convert::Infallible>(frame), n + 1))
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(http_body_util::StreamBody::new(body))
                                .unwrap(),
                        )
                    },
                );
                tokio::spawn(async move {
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
                });
            }
        });
        addr.to_string()
    }

    #[tokio::test]
    async fn an_address_stream_whose_head_comes_first_waits_for_its_first_message() {
        // Head at once, the first message after 1.5 s: longer than the 1 s idle bound.
        let mut config = test_config();
        config.lwd_addr = late_first_message_lwd(std::time::Duration::from_millis(1500)).await;
        const TXIDS: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids";
        let n = drain(
            super::call_lwd_stream_with(
                &config,
                TXIDS,
                super::grpc_wrap(&[]),
                None,
                Vec::new(),
                opts_for(TXIDS),
            )
            .await,
        )
        .await
        .expect("the first message of an address query keeps the overall deadline");
        assert_eq!(n, 2, "one data frame + the trailers");
        // Any other stream still gets the idle bound for its first frame.
        let r = drain(
            super::call_lwd_stream_with(
                &config,
                BLOCK_RANGE,
                super::grpc_wrap(&[]),
                None,
                Vec::new(),
                opts_for(BLOCK_RANGE),
            )
            .await,
        )
        .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn the_first_message_allowance_lasts_until_the_message_is_complete() {
        // The prefix of the first message at once, its payload after 1.5 s (> the 1 s gap).
        let mut config = test_config();
        config.lwd_addr = late_message_lwd(std::time::Duration::from_millis(1500), true).await;
        const TXIDS: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids";
        let n = drain(
            super::call_lwd_stream_with(
                &config,
                TXIDS,
                super::grpc_wrap(&[]),
                None,
                Vec::new(),
                opts_for(TXIDS),
            )
            .await,
        )
        .await
        .expect("a partial first message still has the overall deadline");
        assert_eq!(n, 3, "two data frames + the trailers");
    }

    #[test]
    fn first_message_is_complete_with_its_whole_length() {
        let mut m = super::FirstMessage::default();
        assert!(!m.push(&[0, 0]));
        assert!(!m.push(&[0, 0, 3]));
        assert!(!m.push(&[1, 2]));
        assert!(m.push(&[3, 9, 9]));
        let mut m = super::FirstMessage::default();
        assert!(m.push(&[0, 0, 0, 0, 0]), "an empty message");
        let mut m = super::FirstMessage::default();
        assert!(m.push(&[0, 0, 0, 0, 1, 7, 0, 0]));
    }

    #[tokio::test]
    async fn a_mempool_stream_without_a_head_ends_cleanly() {
        let mut config = test_config();
        config.lwd_addr = hung_lwd().await;
        config.lwd_timeout_secs = 1;
        let r = super::call_lwd_stream_with(
            &config,
            crate::mempool::GET_MEMPOOL_STREAM_PATH,
            super::grpc_wrap(&[]),
            None,
            Vec::new(),
            super::StreamOpts {
                overall: Some(std::time::Duration::from_secs(5)),
                ..super::StreamOpts::default()
            },
        )
        .await;
        let (status, _, body) = r.expect("an empty mempool, not an error");
        assert!(crate::health::lwd_mempool_no_head(&config.network) >= 1);
        assert_eq!(status, 200);
        use futures_util::StreamExt;
        let frames: Vec<_> = std::pin::pin!(body).collect().await;
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            Ok(crate::chunked_stream::UpFrame::Trailers(t)) => {
                assert!(t.iter().any(|(k, v)| k == "grpc-status" && v == "0"))
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_stream_that_keeps_sending_runs_past_the_idle_bound() {
        let mut config = test_config();
        // 12 frames 250 ms apart: 3 s in total, three times the 1 s idle bound.
        config.lwd_addr = trickling_lwd(12, std::time::Duration::from_millis(250)).await;
        let start = std::time::Instant::now();
        let n = drain(
            super::call_lwd_stream_with(
                &config,
                BLOCK_RANGE,
                super::grpc_wrap(&[]),
                None,
                Vec::new(),
                opts_for(BLOCK_RANGE),
            )
            .await,
        )
        .await
        .unwrap();
        assert_eq!(n, 13, "12 data frames + the trailers");
        assert!(start.elapsed() >= std::time::Duration::from_millis(2900));
    }

    #[tokio::test]
    async fn an_answer_names_the_tip_of_the_instance_that_gave_it() {
        use crate::lwd_endpoints::{tests as endpoints, EndpointSet};
        let config = test_config();
        let utxos = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxos";
        let (a, _) = endpoints::answering().await;
        let (b, _) = endpoints::answering().await;
        let now = std::time::Instant::now();
        async fn call(
            config: &crate::config::Config,
            set: &EndpointSet,
            path: &str,
            opts: super::StreamOpts,
        ) -> (u16, Option<u64>) {
            let (status, _, _, tip) = super::call_lwd_stream_via(
                config,
                path,
                super::grpc_wrap(&[]),
                None,
                Vec::new(),
                opts,
                Some((set, None)),
            )
            .await
            .unwrap();
            (status, tip)
        }
        // The switch on, both tips known: the answer carries the tip.
        let set = EndpointSet::fixed(vec![a, b])
            .with_tip_aware(true)
            .with_tip_max_age(std::time::Duration::from_secs(3600));
        set.record_tip(a, 499, now);
        set.record_tip(b, 499, now);
        let (_, tip) = call(&config, &set, utxos, opts_for(utxos)).await;
        assert_eq!(tip, Some(499));
        // The switch off: none.
        let off = EndpointSet::fixed(vec![a, b]);
        off.record_tip(a, 499, now);
        off.record_tip(b, 499, now);
        let (_, tip) = call(&config, &off, utxos, opts_for(utxos)).await;
        assert_eq!(tip, None);
        // A mempool stream without a head in time (answered as an empty mempool): none.
        let mempool = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolStream";
        let (h1, _) = endpoints::hanging().await;
        let (h2, _) = endpoints::hanging().await;
        let hung = EndpointSet::fixed(vec![h1, h2])
            .with_tip_aware(true)
            .with_tip_max_age(std::time::Duration::from_secs(3600));
        hung.record_tip(h1, 499, now);
        hung.record_tip(h2, 499, now);
        let opts = super::StreamOpts {
            head: Some(std::time::Duration::from_millis(300)),
            ..opts_for(mempool)
        };
        let (status, tip) = call(&config, &hung, mempool, opts).await;
        assert_eq!(status, 200);
        assert_eq!(tip, None);
    }

    #[tokio::test]
    async fn the_follower_s_fetches_raise_the_tip_of_the_instance_that_served_them() {
        use crate::lwd_endpoints::{tests as endpoints, EndpointSet};
        use futures_util::StreamExt;
        let mut config = test_config();
        // A label of its own: the counter below is read as a difference.
        config.network = "test-tip-follower".to_string();
        let network = config.network.clone();
        let now = std::time::Instant::now();
        let pair = |a, b| {
            let set = EndpointSet::fixed(vec![a, b])
                .with_tip_aware(true)
                .with_tip_max_age(std::time::Duration::from_secs(3600));
            set.record_tip(a, 100, now);
            set.record_tip(b, 100, now);
            set
        };
        let one_at = |set: &EndpointSet, a, b, height| {
            let tips = (set.known_tip(a), set.known_tip(b));
            tips == (Some(height), Some(100)) || tips == (Some(100), Some(height))
        };
        let before = crate::health::lwd_tip_learned(&network);
        // The follower's GetLatestBlock (`ChainSource::latest`): the instance that answered
        // is known at the new tip at once, without waiting for the next tip poll.
        let latest = crate::rpc_cache::grpc_block_id(101, &[0xaa; 32]);
        let (a, _) = endpoints::body_server(latest.clone()).await;
        let (b, _) = endpoints::body_server(latest).await;
        let set = pair(a, b);
        let (height, _) = super::fetch_latest_block_via(&config, Some((&set, None)))
            .await
            .unwrap();
        assert_eq!(height, 101);
        assert!(one_at(&set, a, b, 101));
        // Its GetBlockRange of the new blocks (`ChainSource::blocks`), read as a stream: once
        // the stream has been read.
        let path = crate::block_cache::GET_BLOCK_RANGE_PATH;
        let mut blocks = endpoints::compact_block(101, 0);
        blocks.extend(endpoints::compact_block(102, 0));
        let (a, _) = endpoints::body_server(blocks.clone()).await;
        let (b, _) = endpoints::body_server(blocks).await;
        let set = pair(a, b);
        let (status, _, stream, _) = super::call_lwd_stream_via(
            &config,
            path,
            crate::block_cache::BlockRangeRequest::grpc_body(101, 102, &[]),
            None,
            Vec::new(),
            opts_for(path),
            Some((&set, None)),
        )
        .await
        .unwrap();
        assert_eq!(status, 200);
        let frames: Vec<_> = stream.collect().await;
        assert!(frames.iter().all(|f| f.is_ok()));
        assert!(one_at(&set, a, b, 102));
        assert_eq!(crate::health::lwd_tip_learned(&network), before + 2);
        // The switch off: nothing is learned.
        let off = EndpointSet::fixed(vec![a, b]);
        let (_, _, stream, _) = super::call_lwd_stream_via(
            &config,
            path,
            crate::block_cache::BlockRangeRequest::grpc_body(101, 102, &[]),
            None,
            Vec::new(),
            opts_for(path),
            Some((&off, None)),
        )
        .await
        .unwrap();
        let _: Vec<_> = stream.collect().await;
        assert_eq!(crate::health::lwd_tip_learned(&network), before + 2);
    }

    #[test]
    fn a_call_after_a_split_gets_only_what_is_left_of_its_deadline() {
        let opts = super::StreamOpts {
            overall: Some(std::time::Duration::from_secs(80)),
            head: Some(std::time::Duration::from_secs(20)),
            gap: Some(std::time::Duration::from_secs(20)),
            ..Default::default()
        };
        let cut = super::within(
            opts,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert!(cut.overall.unwrap() <= std::time::Duration::from_secs(5));
        assert!(cut.head.unwrap() <= std::time::Duration::from_secs(5));
        assert_eq!(cut.gap, Some(std::time::Duration::from_secs(20)));
        let unbounded = super::StreamOpts {
            overall: None,
            ..opts
        };
        let cut = super::within(
            unbounded,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(cut.overall, None, "no overall bound is added");
        assert!(cut.head.unwrap() <= std::time::Duration::from_secs(5));
        let kept = super::within(
            opts,
            std::time::Instant::now() + std::time::Duration::from_secs(600),
        )
        .unwrap();
        assert_eq!(kept.overall, Some(std::time::Duration::from_secs(80)));
        assert_eq!(kept.head, Some(std::time::Duration::from_secs(20)));
        assert!(
            super::within(opts, std::time::Instant::now()).is_none(),
            "nothing left"
        );
        assert!(
            super::within(
                opts,
                std::time::Instant::now() + std::time::Duration::from_millis(20)
            )
            .is_none(),
            "less than MIN_CALL_TIME left: not worth a call"
        );
    }

    #[test]
    fn the_split_keeps_half_of_the_lightwalletd_permits_for_other_calls() {
        let mut config = test_config();
        config.max_inflight_lwd = 128;
        config.max_inflight_lwd_heavy = 8;
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(128));
        let on = super::LwdSources::new(config.clone(), sem.clone())
            .with_utxo_split(crate::utxo_split::SplitSettings::default());
        assert_eq!(on.utxo_split.as_ref().map(|s| s.max_inflight()), Some(4));
        config.max_inflight_lwd_heavy = 3;
        let off = super::LwdSources::new(config, sem)
            .with_utxo_split(crate::utxo_split::SplitSettings::default());
        assert!(off.utxo_split.is_none(), "fewer than two chunks: off");
    }

    fn test_config() -> crate::config::Config {
        crate::config::Config {
            port: 8080,
            lwd_addr: "localhost:9067".to_string(),
            mode: "ohttp".to_string(),
            relay_secrets: Vec::new(),
            hpke_private_key: None,
            hpke_key_id: 1,
            hpke_keys: Vec::new(),
            lwd_timeout_secs: 80,
            long_poll_max_initial_silence_secs: 25,
            long_poll_idle_secs: 3,
            sse_keepalive_secs: 20,
            redis_url: String::new(),
            redis_security_url: String::new(),
            backends: std::collections::HashMap::new(),
            backend_headers: std::collections::HashMap::new(),
            backends_policy: std::collections::HashMap::new(),
            backends_policy_default_allow: false,
            backends_require_pq: Default::default(),
            max_upstream_response_bytes: 64 * 1024 * 1024,
            max_inflight_upstream: 256,
            max_inflight_per_backend: 64,
            max_inflight_lwd: 128,
            max_inflight_lwd_heavy: 32,
            lwd_heavy_block_range: 100,
            max_block_range: 10000,
            redis_op_timeout_ms: 250,
            max_cache_get_concurrency: 64,
            max_large_response_concurrency: 2,
            large_response_threshold: 8 * 1024 * 1024,
            allow_unauthenticated_relay: false,
            proxy_allow_suffixes: Vec::new(),
            network: "mainnet".to_string(),
            log_outer_header_names: false,
            gateway_hosts: Vec::new(),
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
            relay_secret_on_key_config: super::super::config::RelaySecretOnKeyConfig::Off,
            lwd_permit_wait_ms: 2000,
            lwd_permit_max_waiters: 0,
        }
    }
}

/// How long a streamed call may run. `overall` None = no deadline;
/// `idle` Some = a long poll closed cleanly (grpc-status 0) after that much silence;
/// `head` Some = the response head must arrive within this (else `LWD_TIMEOUT_SECS`);
/// `gap` Some = no frame for this long ends the call with an error (a stream that went silent);
/// with `gap_after_first_data` only once the first complete gRPC message arrived (its 5-byte
/// prefix and the whole length it declares; before it, the rest of `overall`: a
/// transparent-address stream may send its head, or part of its first message, before the
/// node's query ends).
/// `class` labels the deadlines in `ohttp_lwd_timeouts_total` (None = not counted).
#[derive(Clone, Copy, Debug, Default)]
pub struct StreamOpts {
    pub overall: Option<Duration>,
    pub idle: Option<Duration>,
    pub head: Option<Duration>,
    pub gap: Option<Duration>,
    pub gap_after_first_data: bool,
    pub class: Option<&'static str>,
    /// A heavy call (`enforcement::is_heavy_lwd_call`): never hedged.
    pub heavy: bool,
    /// Sent to this instance address only (`lwd_endpoints::request_at`): no hedge, no retry.
    pub instance: Option<std::net::SocketAddr>,
}

impl StreamOpts {
    /// The deadlines of a call to `path` (see [`LwdDeadlines`]): a unary RPC is bounded as a
    /// whole by the unary deadline; a server-streaming one waits at most the stream idle bound
    /// for its head and for each frame, and runs up to `lwd_timeout`; the mempool long poll is
    /// closed cleanly after `long_poll_idle` of silence, as before.
    pub fn for_path(
        path: &str,
        lwd_timeout: Duration,
        long_poll_idle: Duration,
        d: LwdDeadlines,
    ) -> Self {
        if path.ends_with("/GetMempoolStream") {
            return Self {
                overall: Some(lwd_timeout),
                idle: Some(long_poll_idle),
                ..Self::default()
            };
        }
        if path.ends_with("/SendTransaction") {
            let send = d.send.map_or(lwd_timeout, |s| s.min(lwd_timeout));
            return Self {
                overall: Some(send),
                head: Some(send),
                class: Some("send"),
                ..Self::default()
            };
        }
        let address = is_address_rpc(path);
        if is_streaming_rpc(path) {
            let idle = d.stream_idle.min(lwd_timeout);
            return Self {
                overall: Some(lwd_timeout),
                head: Some(if address { lwd_timeout } else { idle }),
                gap: Some(idle),
                gap_after_first_data: address,
                class: Some("stream"),
                ..Self::default()
            };
        }
        if address {
            return Self {
                overall: Some(lwd_timeout),
                class: Some("unary"),
                ..Self::default()
            };
        }
        let unary = d.unary.min(lwd_timeout);
        Self {
            overall: Some(unary),
            head: Some(unary),
            class: Some("unary"),
            ..Self::default()
        }
    }
}

/// Whether the first complete gRPC message of a body has arrived: its 5-byte prefix (flag and
/// big-endian length) and the whole length it declares.
#[derive(Default)]
struct FirstMessage {
    prefix: Vec<u8>,
    /// Payload bytes still missing once the prefix is complete.
    missing: Option<usize>,
}

impl FirstMessage {
    /// Feed the next data frame; true once the first message is complete.
    fn push(&mut self, mut data: &[u8]) -> bool {
        if self.missing.is_none() {
            let take = (5 - self.prefix.len()).min(data.len());
            self.prefix.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.prefix.len() < 5 {
                return false;
            }
            let len = u32::from_be_bytes([
                self.prefix[1],
                self.prefix[2],
                self.prefix[3],
                self.prefix[4],
            ]) as usize;
            self.missing = Some(len);
        }
        let missing = self.missing.unwrap_or(0).saturating_sub(data.len());
        self.missing = Some(missing);
        missing == 0
    }
}

/// The error a source returns when the lightwalletd concurrency limit is reached.
pub const BUSY: &str = "lightwalletd concurrency limit reached";
/// Contains BUSY, so callers that match on BUSY answer it the same way (inner UNAVAILABLE).
pub const BUSY_HEAVY: &str = "lightwalletd concurrency limit reached (heavy calls)";

/// Call lightwalletd and return the response status, the response headers and a stream of body
/// frames and trailers (only the fields `upstream_meta` returns to the Client), under the
/// deadlines `opts` gives (each frame waits at most the remaining overall deadline; a long poll
/// is closed cleanly after the idle time without data).
///
/// `request_id` is forwarded as `X-Request-Id` and `grpc-request-id` so gateway and lightwalletd
/// logs can be matched (a fresh one for the gateway's own calls); `client_headers` are the
/// Client's gRPC request metadata ([`client_grpc_headers`]). The gateway itself uses
/// [`call_lwd_stream_answered`].
#[cfg(test)]
pub async fn call_lwd_stream_with(
    config: &Config,
    path: &str,
    body: Vec<u8>,
    request_id: Option<uuid::Uuid>,
    client_headers: Vec<(String, String)>,
    opts: StreamOpts,
) -> Result<(
    u16,
    Vec<(String, String)>,
    impl futures_util::Stream<Item = Result<crate::chunked_stream::UpFrame>> + Send + 'static,
)> {
    let (status, headers, stream, _) =
        call_lwd_stream_answered(config, path, body, request_id, client_headers, opts).await?;
    Ok((status, headers, stream))
}

/// [`call_lwd_stream_with`], and the tip the instance that answered was last known to have
/// (`lwd_endpoints::AnsweredTip`; None when it is not known).
pub async fn call_lwd_stream_answered(
    config: &Config,
    path: &str,
    body: Vec<u8>,
    request_id: Option<uuid::Uuid>,
    client_headers: Vec<(String, String)>,
    opts: StreamOpts,
) -> Result<(
    u16,
    Vec<(String, String)>,
    impl futures_util::Stream<Item = Result<crate::chunked_stream::UpFrame>> + Send + 'static,
    Option<u64>,
)> {
    call_lwd_stream_via(config, path, body, request_id, client_headers, opts, None).await
}

/// The instances a call is sent to in [`call_lwd_stream_via`] and [`call_lwd_via`] instead of
/// the process's own transport (`lwd_endpoints::init`): for tests (None otherwise). Not used
/// for a call to one instance (`StreamOpts::instance`).
type Via<'a> = Option<(
    &'a crate::lwd_endpoints::EndpointSet,
    Option<&'a crate::lwd_endpoints::Hedging>,
)>;

/// [`call_lwd_stream_answered`]: with `opts.instance`, sent to that address only
/// (`lwd_endpoints::request_at`, `via` not used); else through `via` when given (an own
/// lightwalletd call to those instances); else `lwd_endpoints::request`.
async fn call_lwd_stream_via(
    config: &Config,
    path: &str,
    body: Vec<u8>,
    request_id: Option<uuid::Uuid>,
    client_headers: Vec<(String, String)>,
    opts: StreamOpts,
    via: Via<'_>,
) -> Result<(
    u16,
    Vec<(String, String)>,
    impl futures_util::Stream<Item = Result<crate::chunked_stream::UpFrame>> + Send + 'static,
    Option<u64>,
)> {
    use axum::body::Bytes;
    use http_body_util::BodyExt;

    let content_type = client_headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map_or(GRPC_CONTENT_TYPE, |(_, value)| value.as_str());
    let request_id = request_id.unwrap_or_else(uuid::Uuid::new_v4);
    let mut builder = Request::builder()
        .method("POST")
        .uri(lwd_uri(&config.lwd_addr, path)?)
        .header("content-type", content_type)
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .header("user-agent", "ohttp-gateway/1.0")
        .header("x-request-id", request_id.to_string())
        .header("grpc-request-id", request_id.to_string());
    for (name, value) in client_headers
        .iter()
        .filter(|(name, _)| name != "content-type")
    {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let req = builder.body(Full::new(Bytes::from(body)))?;

    // Connecting and getting the head never waits longer than the configured timeout, or the
    // call's own head deadline.
    let connect = Duration::from_secs(config.lwd_timeout_secs);
    let connect = opts.head.map_or(connect, |h| h.min(connect));
    let deadline = opts.overall.map(|d| Instant::now() + d);
    let idle = opts.idle;
    let gap = opts.gap;
    let gap_after_first_data = opts.gap_after_first_data;
    let class = opts.class;
    let network = config.network.clone();

    let call = crate::lwd_endpoints::CallOpts {
        network: &network,
        head: connect,
        class,
        pooled: pooled().is_some(),
        may_hedge: !opts.heavy,
    };
    // The mempool stream sends its head with its first message: no head in time is an empty
    // mempool, answered as a clean end (grpc-status 0), not as an error.
    // A call to one instance (the final-entry repair's confirmation) goes there only.
    let sent = match (opts.instance, via) {
        (Some(addr), _) => crate::lwd_endpoints::request_at(req, addr, call).await,
        (None, None) => crate::lwd_endpoints::request(req, call).await,
        (None, Some((set, hedging))) => {
            crate::lwd_endpoints::request_with(req, call, true, Some(set), hedging).await
        }
    };
    let mut resp = match sent {
        Ok(resp) => Some(resp),
        Err(crate::lwd_endpoints::RequestError::Timeout) if path.ends_with("/GetMempoolStream") => {
            crate::health::record_lwd_mempool_no_head(&network);
            None
        }
        Err(e) => return Err(e.into()),
    };
    let (status, headers): (u16, Vec<(String, String)>) = match &resp {
        Some(resp) => (
            resp.status().as_u16(),
            crate::upstream_meta::head_fields(resp.headers()),
        ),
        None => (
            200,
            vec![("content-type".to_string(), GRPC_CONTENT_TYPE.to_string())],
        ),
    };

    let backend_tip = resp
        .as_ref()
        .and_then(|r| r.extensions().get::<crate::lwd_endpoints::AnsweredTip>())
        .map(|t| t.0);
    // The heights the answer names raise its instance's known tip (the chain follower's blocks
    // among them) once the stream ends or is dropped. A call to one instance carries no
    // answered tip and no witness.
    let mut witness = resp
        .as_mut()
        .map(crate::lwd_endpoints::take_tip_witness)
        .unwrap_or_default();
    let body_stream = resp.map(|r| r.into_body());

    let frame_stream = async_stream::stream! {
        use crate::chunked_stream::UpFrame;
        let Some(mut body_out) = body_stream else {
            yield Ok(UpFrame::Trailers(vec![("grpc-status".to_string(), "0".to_string())]));
            return;
        };
        // A long wait when nothing bounds the frame (tokio cannot represent Duration::MAX).
        let unbounded = Duration::from_secs(3600 * 24 * 365);
        let mut first_message = FirstMessage::default();
        let mut seen_data = false;

        loop {
            let remaining = match deadline {
                Some(d) => {
                    let r = d.saturating_duration_since(Instant::now());
                    if r.is_zero() {
                        if let Some(class) = class {
                            crate::health::record_lwd_timeout(&network, class, "body");
                        }
                        yield Err(anyhow!("LWD response deadline"));
                        break;
                    }
                    r
                }
                None => unbounded,
            };
            let wait = match idle {
                Some(i) => remaining.min(i),
                None => remaining,
            };
            // Before the first data frame of a stream whose first message may take long, the
            // rest of the overall deadline; the gap bound after it.
            let gap_now = gap.filter(|_| seen_data || !gap_after_first_data);
            let wait = match gap_now {
                Some(g) => wait.min(g),
                None => wait,
            };
            match timeout(wait, body_out.frame()).await {
                Ok(Some(Ok(frame))) => {
                    match frame.into_data() {
                        Ok(data) => {
                            if !seen_data {
                                seen_data = first_message.push(&data);
                            }
                            witness.observe(&data);
                            yield Ok(UpFrame::Data(data));
                        }
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                let trailer_vec = crate::upstream_meta::trailer_fields(&trailers);
                                if !trailer_vec.is_empty() {
                                    yield Ok(UpFrame::Trailers(trailer_vec));
                                }
                            }
                        }
                    }
                }
                Ok(Some(Err(e))) => {
                    yield Err(anyhow!("body error: {e}"));
                    break;
                }
                Ok(None) => break,
                Err(_) => {
                    if idle.is_some_and(|i| wait == i) {
                        // A long poll: close it with what arrived, as a success.
                        yield Ok(UpFrame::Trailers(vec![("grpc-status".to_string(), "0".to_string())]));
                        break;
                    }
                    if let Some(class) = class {
                        let phase = if gap_now.is_some_and(|g| wait == g) { "gap" } else { "body" };
                        crate::health::record_lwd_timeout(&network, class, phase);
                        reset_pool(&network);
                    }
                    yield Err(anyhow!("frame timeout"));
                    break;
                }
            }
        }
    };

    Ok((status, headers, frame_stream, backend_tip))
}

/// The Client's gRPC request metadata that goes to lightwalletd (ZIP "Gateway behaviour" rule 5):
/// a gRPC `content-type` (`application/grpc`, `application/grpc+proto`, ...) and every `grpc-*`
/// field except `grpc-accept-encoding` (the gateway asks for `identity`: the caches store,
/// validate and re-chunk plaintext) and `grpc-request-id` (the gateway sends its own). Names or
/// values that are not valid HTTP fields are dropped.
pub fn client_grpc_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let name = name.to_ascii_lowercase();
            let grpc_content_type =
                name == "content-type" && value.to_ascii_lowercase().starts_with(GRPC_CONTENT_TYPE);
            let forwarded = (grpc_content_type || name.starts_with("grpc-"))
                && !matches!(name.as_str(), "grpc-accept-encoding" | "grpc-request-id")
                && hyper::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
                && hyper::header::HeaderValue::from_str(value).is_ok();
            forwarded.then(|| (name, value.clone()))
        })
        .collect()
}

/// Longest an upstream mempool stream is held before the fan-out reopens it.
const MEMPOOL_STREAM_MAX: Duration = Duration::from_secs(20 * 60);

/// The gateway's own lightwalletd as every upstream the caches need. Each call takes a permit of the
/// lightwalletd concurrency limit for the life of its response stream; heavy calls
/// (`enforcement::is_heavy_lwd_call`) also take one of the smaller heavy limit, so heavy calls
/// alone cannot use up the permits that SendTransaction and the tip need (as long as the heavy
/// limit is below the general one).
#[derive(Clone)]
pub struct LwdSources {
    config: Config,
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    heavy: std::sync::Arc<tokio::sync::Semaphore>,
    /// The final-entry repair's own permits for its calls to one instance
    /// (`FINAL_REPAIR_CONFIRM_PERMITS`): the request load neither takes nor sheds them.
    reserved: std::sync::Arc<tokio::sync::Semaphore>,
    general_waiters: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    heavy_waiters: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// The split of many-address `GetAddressUtxos(Stream)` reads (`utxo_split`); None: off.
    utxo_split: Option<std::sync::Arc<crate::utxo_split::Splitter>>,
    /// For tests: the instances of a split, instead of `LWD_ENDPOINTS`.
    #[cfg(test)]
    split_instances: Option<Vec<std::net::SocketAddr>>,
}

impl LwdSources {
    pub fn new(config: Config, semaphore: std::sync::Arc<tokio::sync::Semaphore>) -> Self {
        let heavy = std::sync::Arc::new(tokio::sync::Semaphore::new(
            config.max_inflight_lwd_heavy.max(1),
        ));
        Self {
            config,
            semaphore,
            heavy,
            reserved: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::final_repair::DEFAULT_CONFIRM_PERMITS,
            )),
            general_waiters: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            heavy_waiters: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            utxo_split: None,
            #[cfg(test)]
            split_instances: None,
        }
    }

    /// Same, without a separate heavy cap (the backfill: all of its calls are long ranges).
    pub fn new_unclassed(
        config: Config,
        semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Self {
        let heavy =
            std::sync::Arc::new(tokio::sync::Semaphore::new(config.max_inflight_lwd.max(1)));
        Self {
            config,
            semaphore,
            heavy,
            reserved: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::final_repair::DEFAULT_CONFIRM_PERMITS,
            )),
            general_waiters: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            heavy_waiters: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            utxo_split: None,
            #[cfg(test)]
            split_instances: None,
        }
    }

    /// `lwd_utxo_split_*`: split many-address `GetAddressUtxos(Stream)` reads
    /// ([`crate::utxo_split`]); `addresses` 0 leaves them unsplit.
    ///
    /// The chunks in flight of the process are held to half of `MAX_INFLIGHT_LWD` and of
    /// `MAX_INFLIGHT_LWD_HEAVY` (these reads are heavy), so that they never take the permits
    /// the other calls rely on; below two the split is off.
    pub fn with_utxo_split(mut self, settings: crate::utxo_split::SplitSettings) -> Self {
        let cap = self
            .config
            .max_inflight_lwd
            .min(self.config.max_inflight_lwd_heavy)
            / 2;
        let applied = crate::utxo_split::SplitSettings {
            max_inflight: settings.max_inflight.min(cap),
            ..settings
        };
        if settings.addresses > 0 && applied.max_inflight < settings.max_inflight {
            tracing::info!(
                configured = settings.max_inflight,
                applied = applied.max_inflight,
                on = applied.max_inflight >= 2,
                "lwd_utxo_split_max_inflight held to half of MAX_INFLIGHT_LWD and MAX_INFLIGHT_LWD_HEAVY"
            );
        }
        let settings = applied;
        self.utxo_split = (settings.addresses > 0 && settings.max_inflight >= 2).then(|| {
            std::sync::Arc::new(crate::utxo_split::Splitter::new(
                settings,
                &self.config.network,
            ))
        });
        self
    }

    /// For tests: the instances a split sends its chunks to.
    #[cfg(test)]
    pub fn with_split_instances(mut self, addrs: Vec<std::net::SocketAddr>) -> Self {
        self.split_instances = Some(addrs);
        self
    }

    /// `FINAL_REPAIR_CONFIRM_PERMITS`: the permits of the repair's confirmation calls.
    pub fn with_reserved_permits(mut self, permits: usize) -> Self {
        self.reserved = std::sync::Arc::new(tokio::sync::Semaphore::new(permits.max(1)));
        self
    }

    /// Wait for a permit with bounds: reject immediately if the waiter count is at its cap, else
    /// wait up to `wait_ms` (0 = try_acquire, no wait). On success, record the wait time.
    async fn acquire_with_wait(
        semaphore: std::sync::Arc<tokio::sync::Semaphore>,
        wait_ms: u64,
        max_waiters: usize,
        waiters: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        network: &str,
        class: &str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        use std::sync::atomic::Ordering;

        // Immediate rejection if no wait configured.
        if wait_ms == 0 {
            return semaphore
                .clone()
                .try_acquire_owned()
                .map_err(|_| anyhow!("lightwalletd concurrency limit reached"));
        }

        // Try immediate first (the common path when permits are available).
        if let Ok(p) = semaphore.clone().try_acquire_owned() {
            return Ok(p);
        }

        // Check waiter cap.
        let current_waiters = waiters.fetch_add(1, Ordering::SeqCst);
        if current_waiters >= max_waiters {
            waiters.fetch_sub(1, Ordering::SeqCst);
            return Err(anyhow!("lightwalletd concurrency limit reached"));
        }

        // Guard decrements the waiter count on drop (timeout, cancellation, success).
        struct WaiterGuard {
            waiters: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Drop for WaiterGuard {
            fn drop(&mut self) {
                self.waiters
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _guard = WaiterGuard {
            waiters: waiters.clone(),
        };

        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_millis(wait_ms);

        match tokio::time::timeout(timeout, semaphore.acquire_owned()).await {
            Ok(Ok(p)) => {
                let wait_seconds = start.elapsed().as_secs_f64();
                crate::health::record_lwd_permit_wait(network, class, wait_seconds);
                Ok(p)
            }
            Ok(Err(_)) => {
                // Semaphore closed (never happens here, but handle it).
                Err(anyhow!("lightwalletd concurrency limit reached"))
            }
            Err(_) => {
                // Timeout
                Err(anyhow!("lightwalletd concurrency limit reached"))
            }
        }
    }

    fn stream(
        &self,
        path: String,
        body: Vec<u8>,
        request_id: Option<uuid::Uuid>,
        client_headers: Vec<(String, String)>,
        opts: StreamOpts,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::singleflight::RpcResponse>> {
        let config = self.config.clone();
        let semaphore = self.semaphore.clone();
        let heavy_sem = self.heavy.clone();
        let general_waiters = self.general_waiters.clone();
        let heavy_waiters = self.heavy_waiters.clone();
        let is_heavy =
            crate::enforcement::is_heavy_lwd_call(&path, &body, config.lwd_heavy_block_range);

        Box::pin(async move {
            // Heavy class first, so a refused or waiting heavy call never holds a general permit.
            let heavy_permit = if is_heavy {
                let max_waiters = if config.lwd_permit_max_waiters == 0 {
                    config.max_inflight_lwd_heavy.saturating_mul(4).max(1)
                } else {
                    config.lwd_permit_max_waiters
                };
                match Self::acquire_with_wait(
                    heavy_sem,
                    config.lwd_permit_wait_ms,
                    max_waiters,
                    &heavy_waiters,
                    &config.network,
                    "heavy",
                )
                .await
                {
                    Ok(p) => Some(p),
                    Err(_) => {
                        crate::health::record_lwd_shed(&config.network, "heavy");
                        return Err(anyhow!(BUSY_HEAVY));
                    }
                }
            } else {
                None
            };

            // General permit.
            let max_waiters = if config.lwd_permit_max_waiters == 0 {
                config.max_inflight_lwd.saturating_mul(4).max(1)
            } else {
                config.lwd_permit_max_waiters
            };
            let general_permit = match Self::acquire_with_wait(
                semaphore,
                config.lwd_permit_wait_ms,
                max_waiters,
                &general_waiters,
                &config.network,
                "general",
            )
            .await
            {
                Ok(p) => p,
                Err(_) => {
                    crate::health::record_lwd_shed(&config.network, "general");
                    return Err(if is_heavy {
                        anyhow!(BUSY_HEAVY)
                    } else {
                        anyhow!(BUSY)
                    });
                }
            };

            let opts = StreamOpts {
                heavy: is_heavy,
                ..opts
            };
            let (status, headers, stream, backend_tip) =
                call_lwd_stream_answered(&config, &path, body, request_id, client_headers, opts)
                    .await?;
            use futures_util::StreamExt as _;
            let body = crate::chunked_stream::hold_permit(stream, general_permit).boxed();
            let body = match heavy_permit {
                Some(h) => crate::chunked_stream::hold_permit(body, h).boxed(),
                None => body,
            };
            Ok(crate::singleflight::RpcResponse {
                status,
                headers,
                body,
                backend_tip,
            })
        })
    }

    fn default_opts(&self, path: &str) -> StreamOpts {
        StreamOpts::for_path(
            path,
            Duration::from_secs(self.config.lwd_timeout_secs),
            Duration::from_secs(self.config.long_poll_idle_secs),
            deadlines(),
        )
    }
}

impl crate::singleflight::RpcSource for LwdSources {
    fn call(
        &self,
        path: String,
        body: Vec<u8>,
        request_id: Option<uuid::Uuid>,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::singleflight::RpcResponse>> {
        self.call_with_headers(path, body, request_id, Vec::new())
    }

    /// A many-address `GetAddressUtxos(Stream)` read is split ([`crate::utxo_split`]) when the
    /// split is on; sent as it is when the split declines it.
    fn call_with_headers(
        &self,
        path: String,
        body: Vec<u8>,
        request_id: Option<uuid::Uuid>,
        headers: Vec<(String, String)>,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::singleflight::RpcResponse>> {
        let opts = self.default_opts(&path);
        let Some((splitter, plan)) = self
            .utxo_split
            .as_ref()
            .and_then(|s| s.plan(&path, &body).map(|p| (s.clone(), p)))
        else {
            return self.stream(path, body, request_id, headers, opts);
        };
        let this = self.clone();
        // The split, its tip checks, its chunks and a request then sent as it is: all within
        // the deadline of the one call.
        let end = Instant::now()
            + opts
                .overall
                .unwrap_or(Duration::from_secs(self.config.lwd_timeout_secs));
        Box::pin(async move {
            let backend: std::sync::Arc<dyn crate::utxo_split::SplitBackend> =
                std::sync::Arc::new(this.clone());
            match splitter
                .run(backend, plan, &path, request_id, &headers, end)
                .await
            {
                crate::utxo_split::Split::Answer(answer) => answer,
                crate::utxo_split::Split::Unsplit => match within(opts, end) {
                    Some(opts) => this.stream(path, body, request_id, headers, opts).await,
                    None => {
                        if let Some(class) = opts.class {
                            crate::health::record_lwd_timeout(&this.config.network, class, "head");
                        }
                        Err(anyhow!("LWD response deadline"))
                    }
                },
            }
        })
    }
}

/// Less than this left of a deadline is not worth a call.
const MIN_CALL_TIME: Duration = Duration::from_millis(50);

/// `opts` with its head and overall deadlines cut to what is left until `end`; None when less
/// than [`MIN_CALL_TIME`] is.
fn within(opts: StreamOpts, end: Instant) -> Option<StreamOpts> {
    let left = end.saturating_duration_since(Instant::now());
    if left < MIN_CALL_TIME {
        return None;
    }
    Some(StreamOpts {
        // A call without an overall bound gets none here either: only its head waits for `end`.
        overall: opts.overall.map(|o| o.min(left)),
        head: Some(opts.head.map_or(left, |h| h.min(left))),
        ..opts
    })
}

impl crate::utxo_split::SplitBackend for LwdSources {
    fn instances(
        &self,
        path: &str,
        body: &[u8],
        n: usize,
    ) -> futures_util::future::BoxFuture<'static, Vec<std::net::SocketAddr>> {
        #[cfg(test)]
        if let Some(addrs) = &self.split_instances {
            let addrs: Vec<_> = addrs.iter().copied().take(n).collect();
            return Box::pin(async move { addrs });
        }
        let (path, body) = (path.to_string(), body.to_vec());
        Box::pin(async move { crate::lwd_endpoints::split_instances(&path, &body, n).await })
    }

    fn call_at(
        &self,
        addr: std::net::SocketAddr,
        path: String,
        body: Vec<u8>,
        request_id: Option<uuid::Uuid>,
        headers: Vec<(String, String)>,
        end: Instant,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::singleflight::RpcResponse>> {
        let Some(opts) = within(self.default_opts(&path), end) else {
            return Box::pin(async { Err(anyhow!("LWD response deadline")) });
        };
        let opts = StreamOpts {
            instance: Some(addr),
            ..opts
        };
        self.stream(path, body, request_id, headers, opts)
    }
}

impl LwdSources {
    fn block_range(
        &self,
        body: Vec<u8>,
        instance: Option<std::net::SocketAddr>,
        reserved: bool,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::block_cache::UpstreamResponse>>
    {
        let path = crate::block_cache::GET_BLOCK_RANGE_PATH.to_string();
        let opts = StreamOpts {
            instance,
            heavy: crate::enforcement::is_heavy_lwd_call(
                &path,
                &body,
                self.config.lwd_heavy_block_range,
            ),
            ..self.default_opts(&path)
        };
        let fut = if reserved {
            self.stream_reserved(path, body, opts)
        } else {
            self.stream(path, body, None, Vec::new(), opts)
        };
        Box::pin(async move {
            let r = fut.await?;
            Ok(crate::block_cache::UpstreamResponse {
                status: r.status,
                headers: r.headers,
                body: r.body,
            })
        })
    }

    /// A call of the repair's confirmation (to one instance, or to `LWD_ADDR`) on its reserved
    /// permits: it waits for one (its caller
    /// bounds the wait) and holds it until its answer ends; the request path's general and
    /// heavy permits are neither taken nor able to shed it.
    fn stream_reserved(
        &self,
        path: String,
        body: Vec<u8>,
        opts: StreamOpts,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::singleflight::RpcResponse>> {
        let config = self.config.clone();
        let reserved = self.reserved.clone();
        Box::pin(async move {
            let permit = reserved
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("the repair's permits are closed"))?;
            let (status, headers, stream, backend_tip) =
                call_lwd_stream_answered(&config, &path, body, None, Vec::new(), opts).await?;
            use futures_util::StreamExt as _;
            let body = crate::chunked_stream::hold_permit(stream, permit).boxed();
            Ok(crate::singleflight::RpcResponse {
                status,
                headers,
                body,
                backend_tip,
            })
        })
    }
}

impl crate::block_cache::BlockSource for LwdSources {
    fn instance_addrs(
        &self,
    ) -> futures_util::future::BoxFuture<'static, Option<Vec<std::net::SocketAddr>>> {
        Box::pin(crate::lwd_endpoints::instance_addrs())
    }

    fn fetch(
        &self,
        body: Vec<u8>,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::block_cache::UpstreamResponse>>
    {
        self.block_range(body, None, false)
    }

    fn fetch_reserved(
        &self,
        body: Vec<u8>,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::block_cache::UpstreamResponse>>
    {
        self.block_range(body, None, true)
    }

    fn fetch_at(
        &self,
        addr: std::net::SocketAddr,
        body: Vec<u8>,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::block_cache::UpstreamResponse>>
    {
        self.block_range(body, Some(addr), true)
    }
}

impl crate::chain::ChainSource for LwdSources {
    fn latest(&self) -> futures_util::future::BoxFuture<'static, Result<crate::store::Tip>> {
        let config = self.config.clone();
        let semaphore = self.semaphore.clone();
        let general_waiters = self.general_waiters.clone();

        Box::pin(async move {
            let max_waiters = if config.lwd_permit_max_waiters == 0 {
                config.max_inflight_lwd.saturating_mul(4).max(1)
            } else {
                config.lwd_permit_max_waiters
            };
            let _permit = Self::acquire_with_wait(
                semaphore,
                config.lwd_permit_wait_ms,
                max_waiters,
                &general_waiters,
                &config.network,
                "general",
            )
            .await
            .map_err(|_| {
                crate::health::record_lwd_shed(&config.network, "general");
                anyhow!(BUSY)
            })?;
            let (height, hash) = fetch_latest_block(&config).await?;
            Ok(crate::store::Tip { height, hash })
        })
    }

    fn blocks(
        &self,
        start: u64,
        end: u64,
    ) -> futures_util::future::BoxFuture<'static, Result<Vec<crate::block_cache::FetchedBlock>>>
    {
        use crate::block_cache::{BlockRangeRequest, FetchedBlock, GrpcSplitter};
        use crate::chunked_stream::UpFrame;
        use futures_util::StreamExt;
        let path = crate::block_cache::GET_BLOCK_RANGE_PATH.to_string();
        let opts = self.default_opts(&path);
        let fut = self.stream(
            path,
            BlockRangeRequest::grpc_body(start, end, &[]),
            None,
            Vec::new(),
            opts,
        );
        Box::pin(async move {
            let r = fut.await?;
            if r.status != 200 {
                return Err(anyhow!("GetBlockRange answered HTTP {}", r.status));
            }
            let mut splitter = GrpcSplitter::default();
            let mut blocks = Vec::new();
            let mut trailers: Vec<(String, String)> = Vec::new();
            let mut body = r.body;
            while let Some(frame) = body.next().await {
                match frame? {
                    UpFrame::Data(d) => {
                        for f in splitter.push(&d) {
                            blocks.push(FetchedBlock::from_frame(f));
                        }
                    }
                    UpFrame::Trailers(t) => trailers.extend(t),
                }
            }
            let status = trailers
                .iter()
                .chain(r.headers.iter())
                .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
                .map(|(_, v)| v.as_str());
            if status != Some("0") {
                return Err(anyhow!(
                    "GetBlockRange({start},{end}) grpc-status {}",
                    status.unwrap_or("missing")
                ));
            }
            Ok(blocks)
        })
    }
}

impl crate::mempool::MempoolSource for LwdSources {
    fn open(
        &self,
    ) -> futures_util::future::BoxFuture<'static, Result<crate::singleflight::RpcResponse>> {
        self.stream(
            crate::mempool::GET_MEMPOOL_STREAM_PATH.to_string(),
            grpc_wrap(&[]),
            None,
            Vec::new(),
            StreamOpts {
                overall: Some(MEMPOOL_STREAM_MAX),
                ..StreamOpts::default()
            },
        )
    }
}
