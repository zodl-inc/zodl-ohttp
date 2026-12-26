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

//! Chain-validated per-request cache for the lightwalletd RPCs other than `GetBlockRange`.
//!
//! What reaches the node behind lightwalletd is `GetTreeState`, `GetTransaction`, `GetSubtreeRoots`, `GetAddressUtxos`
//! and the mempool; lightwalletd serves block ranges from its own store. So these are the
//! entries that matter, and none of them relies on a TTL for correctness: each is tied to chain
//! state and served only while that state is current (tip-scoped entries also carry a safety
//! expiry, [`TIP_SCOPED_TTL_SECS`]).
//!
//! - **Validated** entries carry the block height and hash they belong to and are served only
//!   if that hash is the follower's index hash at that height (with no index entry, they are
//!   trusted only below the index window). `GetTreeState(height)` takes the hash from the
//!   `TreeState.hash` field,
//!   `GetBlock`/`GetBlockNullifiers` from the CompactBlock, `GetTransaction` from the index at
//!   the transaction's height. Mempool transactions (height 0 or -1) are not cached.
//! - **Immutable** entries (`GetTreeState` by block hash) never change for that hash.
//! - **Tip-scoped** entries (`GetLightdInfo`, `GetLatestTreeState`, `GetAddressUtxos(Stream)`,
//!   and `GetSubtreeRoots` requests `subtree_cache` cannot key) are keyed by the current tip
//!   hash, so they are valid exactly until the next block, including after a reorg. Without a
//!   known tip they bypass the cache. Keyable `GetSubtreeRoots` requests are assembled per
//!   entry by `subtree_cache` instead. An answer that names its own chain position is stored
//!   and served only when it is at the tip of its key ([`matches_tip`]): a `GetLatestTreeState`
//!   whose height and hash are the tip's, a `GetLightdInfo` whose `blockHeight` is at least the
//!   tip height (it carries no hash, so this catches an instance that is behind, not one on
//!   another fork at the same height). An entry that does not match (written by an older
//!   gateway) is deleted on read and fetched again.
//!
//! - **Final transactions** (`GetTransaction` answers mined at least
//!   [`PERMANENT_DEPTH`](crate::store::PERMANENT_DEPTH) below a fresh tip) are also kept in the
//!   permanent tier when one is attached ([`CacheStore::permanent_tier`]), under
//!   [`permanent_tx_key`] (the request's hash, no epoch or policy), so they outlive a flush and
//!   reach every gateway that reads that store or a replica of it. Such an entry is bound to the
//!   permanent tier's block at its height: it is written only where no entry is (`SET NX`), only
//!   on a store that takes writes, only when that block (unfiltered pool) lists the requested
//!   txid and the index, where it has the height, names the same block, and only while the
//!   tier's `GetTransaction` bytes stay under [`PERMANENT_TX_BUDGET_BYTES`]. It is read when the
//!   cache tier has no current entry, and served only while that block and the index still name
//!   the block it was bound to, at a height not known not to be final, as an answer positioned
//!   at that height. The final-entry repair replaces the permanent blocks and rewrites the index
//!   of another chain, so a repaired height stops serving every transaction bound to the old
//!   block at once; a store that takes writes then deletes such an entry when it reads it with
//!   the block and the index agreeing, and the next answer takes its place. Final answers found
//!   in the cache tier are copied there too, off the request path.
//!
//!   The unfiltered block lists only the transactions with shielded parts. For one it leaves out
//!   (a transparent transaction), a store that takes writes asks the light client server for
//!   the block at that height with the transparent pool ([`TxListings`]: `GetBlockRange` of that
//!   one height with `poolTypes` `TRANSPARENT`, off the request path, a few at a time, the
//!   listings of recent heights kept in memory). The listing counts only when it is the block at
//!   that height with the hash of the tier's unfiltered block (which the index names too, as
//!   before) and lists the txid; the entry is then bound to that same block, so serving,
//!   staleness and repair are exactly those of a shielded transaction. A server that ignores the
//!   pool filter answers the shielded listing again, which confirms nothing more.
//!
//!   A gateway whose tier is a read-only replica cannot store a final answer: it names the
//!   transaction to the gateway at the hub (`final_tx_hints`), which fetches the answer from its
//!   own upstream and stores it with these same checks ([`fill_hinted`]). No byte of the answer
//!   the replica's gateway got is taken.
//!
//! Values are bincode `InnerResponse`s (validated ones behind a small header). The keys sit
//! under the epoch/version/policy prefix, so an epoch bump or a policy change still flushes.
//! The Redis plumbing (connections, pinned tier, replay, epoch) is `cache::ResponseCache`,
//! which implements the [`CacheStore`] this module works against.

use crate::block_cache::CompactBlockHead;
use crate::chunked_stream::UpFrame;
use crate::ohttp::InnerResponse;
use crate::singleflight::RpcFlights;
use crate::store::{
    hash_is_current, index_key, is_final, permanent_block_key, permanent_tx_bytes_key,
    permanent_tx_key, CacheStore, Tip, Validity, INDEX_WINDOW,
};
use bytes::Bytes;
use futures_util::StreamExt;
use prost::Message;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tracing::debug;

/// Largest serialized response admitted to the per-request cache (8 MiB).
pub const MAX_CACHEABLE_SIZE: usize = 8 * 1024 * 1024;
/// Safety expiry of tip-scoped entries; they are dead after the next block anyway.
pub const TIP_SCOPED_TTL_SECS: u64 = 600;
/// The permanent tier takes no more `GetTransaction` answers once the bytes they take there
/// reach this (4 GiB): [`permanent_tx_bytes_key`] counts them, reserved before each write and
/// returned when the budget was passed or an entry was already there (never on a deletion).
pub const PERMANENT_TX_BUDGET_BYTES: u64 = 4 << 30;
/// A `GetTransaction` miss waits at most this long for the permanent tier (then it is a miss).
pub const PERMANENT_TX_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);
/// Promotions ([`promote`]) one process runs at once; further ones are skipped.
pub const PROMOTION_PERMITS: usize = 4;
/// Keys a process remembers having tried to promote (the set is cleared when full).
pub const PROMOTION_TRIED_KEYS: usize = 4096;
/// A key whose promotion decided nothing (the transparent listing gave no verdict, a store did
/// not answer) may be tried again this long after.
pub const PROMOTION_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(60);
/// Transparent listings ([`TxListings`]) one process fetches at once; further ones are skipped
/// on the write path of an answer, and wait in promotions and hinted fills.
pub const TX_LISTING_PERMITS: usize = 2;
/// Heights whose transparent listing a process keeps (the oldest is dropped first).
pub const TX_LISTING_HEIGHTS: usize = 64;
/// Txids the kept transparent listings hold together at most (8 MiB of txids): the oldest are
/// dropped first, and a listing larger than this is not kept.
pub const TX_LISTING_TXIDS: usize = 1 << 18;
/// A transparent listing's upstream call is given up after this long.
pub const TX_LISTING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// A hinted transaction's upstream call ([`fill_hinted`]) is given up after this long.
pub const HINT_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// `PoolType::TRANSPARENT` of the light client protocol (`service.proto`).
const POOL_TRANSPARENT: i32 = 1;

const RPC_PREFIX: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/";

#[derive(Clone, PartialEq, prost::Message)]
pub struct BlockId {
    #[prost(uint64, tag = "1")]
    pub height: u64,
    #[prost(bytes, tag = "2")]
    pub hash: Vec<u8>,
}

/// TreeState: network 1, height 2, hash 3 (RPC display-order hex), time 4, trees 5/6.
#[derive(Clone, PartialEq, prost::Message)]
pub struct TreeStateHead {
    #[prost(uint64, tag = "2")]
    pub height: u64,
    #[prost(string, tag = "3")]
    pub hash: String,
}

/// LightdInfo (service.proto): blockHeight 7, the node's best chain height.
#[derive(Clone, PartialEq, prost::Message)]
struct LightdInfoHead {
    #[prost(uint64, tag = "7")]
    block_height: u64,
}

/// RawTransaction: data 1, height 2 (0 or u64::MAX for mempool transactions).
#[derive(Clone, PartialEq, prost::Message)]
struct RawTransactionHead {
    #[prost(uint64, tag = "2")]
    height: u64,
}

/// The transactions of a CompactBlock: height 2, hash 3, vtx 7.
#[derive(Clone, PartialEq, prost::Message)]
struct CompactBlockTxids {
    #[prost(uint64, tag = "2")]
    height: u64,
    #[prost(bytes, tag = "3")]
    hash: Vec<u8>,
    #[prost(message, repeated, tag = "7")]
    vtx: Vec<CompactTxId>,
}

/// CompactTx: txid 2.
#[derive(Clone, PartialEq, prost::Message)]
struct CompactTxId {
    #[prost(bytes, tag = "2")]
    txid: Vec<u8>,
}

/// Where a `GetTransaction` request's answer lives in the permanent tier: its key and the
/// requested txid.
#[derive(Clone, PartialEq, Eq)]
pub struct PermanentTx {
    pub key: String,
    txid: Vec<u8>,
}

/// Neither the txid nor the key is printed (nothing about a transaction is logged).
impl std::fmt::Debug for PermanentTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PermanentTx(..)")
    }
}

/// Where a validated entry's (height, hash) comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashSource {
    /// The response is a CompactBlock: height 2, hash 3.
    CompactBlock,
    /// The response is a TreeState: height 2, hash 3 as hex.
    TreeState,
    /// The response carries a height only (RawTransaction): the hash is the index's.
    Index,
}

/// How a request is cached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Policy {
    Bypass,
    /// Key fixed by the request; the entry carries the chain state it belongs to.
    Validated {
        key: String,
        source: HashSource,
    },
    /// Key fixed by the request; never changes.
    Immutable {
        key: String,
    },
    /// Keyed by the current tip hash.
    TipScoped {
        key: String,
    },
}

/// A miss ticket: what [`store`] needs once the response has been collected.
pub struct CacheMiss {
    pub key: String,
    pub epoch: u64,
    pub ttl: Option<u64>,
    pub validate: Option<HashSource>,
    pub is_grpc: bool,
    pub path: String,
    pub rpc: String,
    /// Set by `cache::ResponseCache` when the request is inside the pinned tier's range.
    pub pinned_height: Option<u64>,
    /// The tip a tip-scoped key belongs to: the answer must match it ([`matches_tip`]).
    pub tip: Option<Tip>,
    /// The tip the instance that gave the answer was last known to have, set by the write path
    /// once the answer is there (`lwd_endpoints::AnsweredTip`); None when it is not known. A
    /// tip-scoped answer without a chain position is not stored when this is below [`Self::tip`].
    pub backend_tip: Option<u64>,
    /// A `GetTransaction` request with a permanent tier attached: where a final answer goes.
    pub permanent: Option<PermanentTx>,
}

pub enum CacheLookup {
    Bypass,
    /// A bincode-serialized `InnerResponse`.
    Hit(Vec<u8>),
    Miss(CacheMiss),
}

/// The kind of the cached `GetBlock` answers in [`height_key`] (a reorg's invalidation
/// removes them at the replaced heights).
pub const CBLOCK_KIND: &str = "cblock";

/// `{prefix}{kind}:{height}`: the key of a height-keyed entry (used by the follower's reorg
/// invalidation too).
pub fn height_key(prefix: &str, kind: &str, height: u64) -> String {
    format!("{prefix}{kind}:{height}")
}

/// SHA-256 over length-framed (method, content-type without parameters, path, body).
fn framed_hash(method: &str, content_type: &str, path: &str, body: &[u8]) -> String {
    let normalized_ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut h = Sha256::new();
    h.update(b"zodl-cache-v4");
    for field in [
        method.as_bytes(),
        normalized_ct.as_bytes(),
        path.as_bytes(),
        body,
    ] {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field);
    }
    hex::encode(h.finalize())
}

/// The protobuf message of a single uncompressed gRPC frame, if `body` is exactly one.
pub fn grpc_message(body: &[u8]) -> Option<&[u8]> {
    if body.len() < 5 || body[0] != 0 {
        return None;
    }
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    if body.len() != 5 + len {
        return None;
    }
    Some(&body[5..])
}

/// gRPC-framed `BlockId { height, hash }`.
pub fn grpc_block_id(height: u64, hash: &[u8]) -> Vec<u8> {
    let msg = BlockId {
        height,
        hash: hash.to_vec(),
    }
    .encode_to_vec();
    let mut out = Vec::with_capacity(5 + msg.len());
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(&msg);
    out
}

/// Decide how `method path body` is cached. `tip_hash` is the follower's current tip hash.
pub fn policy(
    prefix: &str,
    method: &str,
    content_type: &str,
    path: &str,
    body: &[u8],
    tip_hash: Option<&[u8]>,
) -> Policy {
    let Some(rpc) = path.strip_prefix(RPC_PREFIX) else {
        return Policy::Bypass;
    };
    let framed = || framed_hash(method, content_type, path, body);
    match rpc {
        "GetTreeState" | "GetBlock" | "GetBlockNullifiers" => {
            let Some(id) = grpc_message(body).and_then(|m| BlockId::decode(m).ok()) else {
                return Policy::Bypass;
            };
            let (kind, source) = match rpc {
                "GetTreeState" => ("treestate", HashSource::TreeState),
                "GetBlock" => (CBLOCK_KIND, HashSource::CompactBlock),
                _ => ("nullifiers", HashSource::CompactBlock),
            };
            if id.height > 0 {
                Policy::Validated {
                    key: height_key(prefix, kind, id.height),
                    source,
                }
            } else if !id.hash.is_empty() {
                Policy::Immutable {
                    key: format!("{prefix}{kind}:h:{}", hex::encode(&id.hash)),
                }
            } else {
                Policy::Bypass
            }
        }
        "GetTransaction" => {
            if grpc_message(body).is_none() {
                return Policy::Bypass;
            }
            Policy::Validated {
                key: format!("{prefix}tx:{}", framed()),
                source: HashSource::Index,
            }
        }
        "GetSubtreeRoots"
        | "GetLightdInfo"
        | "GetLatestTreeState"
        | "GetAddressUtxos"
        | "GetAddressUtxosStream" => match tip_hash {
            Some(h) if !h.is_empty() => Policy::TipScoped {
                key: format!("{prefix}tip:{}:{}", hex::encode(h), framed()),
            },
            _ => Policy::Bypass,
        },
        _ => Policy::Bypass,
    }
}

const VALIDATED_TAG: u8 = 1;

/// `0x01 || height(8) || hash_len(1) || hash || payload`.
pub fn encode_validated(height: u64, hash: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + hash.len() + payload.len());
    out.push(VALIDATED_TAG);
    out.extend_from_slice(&height.to_be_bytes());
    out.push(hash.len().min(255) as u8);
    out.extend_from_slice(&hash[..hash.len().min(255)]);
    out.extend_from_slice(payload);
    out
}

/// `(height, hash, payload)` of a validated entry.
pub fn decode_validated(value: &[u8]) -> Option<(u64, &[u8], &[u8])> {
    if value.len() < 10 || value[0] != VALIDATED_TAG {
        return None;
    }
    let height = u64::from_be_bytes(value[1..9].try_into().ok()?);
    let n = value[9] as usize;
    let hash = value.get(10..10 + n)?;
    let payload = value.get(10 + n..)?;
    Some((height, hash, payload))
}

/// Whether `response` (bincode `InnerResponse`) is a success worth caching: status 200,
/// `grpc-status 0` for gRPC, at most [`MAX_CACHEABLE_SIZE`] bytes.
pub fn should_admit(response_bytes: &[u8], is_grpc: bool) -> bool {
    if response_bytes.len() > MAX_CACHEABLE_SIZE {
        return false;
    }
    match bincode::deserialize::<InnerResponse>(response_bytes) {
        Ok(resp) => {
            if resp.status != 200 {
                return false;
            }
            if is_grpc && resp.header("grpc-status").unwrap_or("-") != "0" {
                return false;
            }
            true
        }
        Err(_) => false,
    }
}

/// The (height, hash) a response belongs to, per `source`; the hash is empty for `Index`.
/// `None` when the response does not decode or is a mempool transaction.
pub fn chain_position(source: HashSource, response: &InnerResponse) -> Option<(u64, Vec<u8>)> {
    let msg = grpc_message(&response.body)?;
    match source {
        HashSource::CompactBlock => {
            let b = CompactBlockHead::decode(msg).ok()?;
            (b.height > 0 && !b.hash.is_empty()).then_some((b.height, b.hash))
        }
        HashSource::TreeState => {
            let t = TreeStateHead::decode(msg).ok()?;
            let hash = hex::decode(t.hash.trim()).ok()?;
            (t.height > 0 && !hash.is_empty()).then_some((t.height, hash))
        }
        HashSource::Index => {
            let t = RawTransactionHead::decode(msg).ok()?;
            (t.height > 0 && t.height != u64::MAX).then_some((t.height, vec![]))
        }
    }
}

/// Whether the tip-scoped answer `response` to `rpc` belongs to `tip`: `GetLightdInfo` when its
/// `blockHeight` is at least the tip height (the node may be a block ahead of lightwalletd's
/// own tip; a lower one is an instance behind), `GetLatestTreeState` when its height and hash
/// are the tip's (either byte order). Other tip-scoped answers carry no chain position: true.
/// An answer that does not decode: false.
pub fn matches_tip(rpc: &str, response: &InnerResponse, tip: &Tip) -> bool {
    match rpc {
        "GetLightdInfo" => grpc_message(&response.body)
            .and_then(|m| LightdInfoHead::decode(m).ok())
            .is_some_and(|i| i.block_height >= tip.height),
        "GetLatestTreeState" => {
            let Some(t) = grpc_message(&response.body).and_then(|m| TreeStateHead::decode(m).ok())
            else {
                return false;
            };
            let Ok(hash) = hex::decode(t.hash.trim()) else {
                return false;
            };
            let reversed: Vec<u8> = hash.iter().rev().copied().collect();
            t.height == tip.height && (hash == tip.hash || reversed == tip.hash)
        }
        _ => true,
    }
}

/// The RPCs whose tip-scoped answers [`matches_tip`] checks.
fn checks_tip(rpc: &str) -> bool {
    matches!(rpc, "GetLightdInfo" | "GetLatestTreeState")
}

/// Whether a stored tip-scoped entry `value` (bincode `InnerResponse`) of the RPC at `path` may
/// be served for `tip`: always for answers without a chain position, else [`matches_tip`].
pub fn tip_scoped_entry_matches(path: &str, value: &[u8], tip: &Tip) -> bool {
    let rpc = path.rsplit('/').next().unwrap_or("");
    !checks_tip(rpc)
        || bincode::deserialize::<InnerResponse>(value).is_ok_and(|r| matches_tip(rpc, &r, tip))
}

/// How a stored validated entry (`encode_validated`) stands against the index and `tip`; None
/// when it does not decode.
pub async fn validated_entry_validity(
    store: &dyn CacheStore,
    value: &[u8],
    tip: Option<&Tip>,
) -> Option<Validity> {
    let (height, hash, _) = decode_validated(value)?;
    if hash.is_empty() {
        // Stored as trusted (below the window at write time): still trusted below the window.
        return Some(match tip {
            Some(t) if height.saturating_add(INDEX_WINDOW) < t.height => Validity::Current,
            _ => Validity::Unknown,
        });
    }
    let index_hash = store
        .mget(vec![index_key(&store.chain_prefix(), height)])
        .await
        .into_iter()
        .next()
        .flatten();
    Some(hash_is_current(hash, height, index_hash.as_deref(), tip))
}

/// Look `method path body` up in `store`. Records `ohttp_cache_requests_total`. (The request
/// path uses [`lookup_promoting`].)
#[cfg(test)]
pub async fn lookup(
    store: &dyn CacheStore,
    network: &str,
    method: &str,
    content_type: &str,
    path: &str,
    body: &[u8],
) -> CacheLookup {
    lookup_promoting(store, network, method, content_type, path, body)
        .await
        .0
}

/// A final `GetTransaction` answer found in the cache tier, to be copied to the permanent tier
/// ([`promote`], with the answer the lookup returned).
pub struct Promotion {
    permanent: PermanentTx,
    height: u64,
}

impl Promotion {
    /// The permanent tier key it goes to.
    pub fn key(&self) -> &str {
        &self.permanent.key
    }
}

/// What bounds the promotions of one process: each key is tried once (until
/// [`PROMOTION_TRIED_KEYS`] keys were tried, then the set starts again, keeping the delays below
/// that still run, and skipping a new key while it holds nothing but them; one whose
/// promotion decided nothing may be tried again [`PROMOTION_RETRY_AFTER`] later), and at most
/// [`PROMOTION_PERMITS`] run at once (none waits for a permit: it is skipped, and tried again on
/// a later hit).
pub struct PromotionGate {
    /// Key -> None: tried; Some(t): may be tried again from `t` on.
    tried: parking_lot::Mutex<std::collections::HashMap<String, Option<std::time::Instant>>>,
    permits: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Default for PromotionGate {
    fn default() -> Self {
        Self::new(PROMOTION_PERMITS)
    }
}

impl PromotionGate {
    pub fn new(permits: usize) -> Self {
        Self {
            tried: Default::default(),
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(permits)),
        }
    }

    /// Let `key` be tried again [`PROMOTION_RETRY_AFTER`] from now (its promotion decided
    /// nothing), not at once: the hits of a popular transaction never drive the calls a
    /// promotion makes.
    pub fn retry_later(&self, key: &str) {
        self.retry_from(key, std::time::Instant::now() + PROMOTION_RETRY_AFTER);
    }

    fn retry_from(&self, key: &str, at: std::time::Instant) {
        self.tried.lock().insert(key.to_string(), Some(at));
    }

    /// A permit for promoting `key` now, None when it was tried already (and may not be tried
    /// again yet) or none is free.
    pub fn admit(&self, key: &str) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let mut tried = self.tried.lock();
        match tried.get(key) {
            Some(None) => return None,
            Some(Some(at)) if std::time::Instant::now() < *at => return None,
            _ => {}
        }
        let permit = self.permits.clone().try_acquire_owned().ok()?;
        if tried.len() >= PROMOTION_TRIED_KEYS && !tried.contains_key(key) {
            // Start again, but keep the delays still running (a promotion still in flight
            // that decides nothing sets its own again); with nothing else to drop, this key
            // waits (its permit is released).
            let now = std::time::Instant::now();
            tried.retain(|_, at| at.is_some_and(|at| now < at));
            if tried.len() >= PROMOTION_TRIED_KEYS {
                return None;
            }
        }
        tried.insert(key.to_string(), None);
        Some(permit)
    }
}

/// `lookup`, and for a final `GetTransaction` answer found in the cache tier while the
/// permanent tier takes writes, what [`promote`] copies there.
pub async fn lookup_promoting(
    store: &dyn CacheStore,
    network: &str,
    method: &str,
    content_type: &str,
    path: &str,
    body: &[u8],
) -> (CacheLookup, Option<Promotion>) {
    let rpc = crate::health::normalize_rpc_name(path, method);
    let tip = store.tip_cell().get();
    let epoch = store.epoch().await;
    let prefix = store.key_prefix(epoch);
    let pol = policy(
        &prefix,
        method,
        content_type,
        path,
        body,
        tip.as_ref().map(|t| t.hash.as_slice()),
    );
    let (key, ttl, validate, key_tip) = match pol {
        Policy::Bypass => {
            crate::health::record_cache_request(network, &rpc, "bypass");
            return (CacheLookup::Bypass, None);
        }
        Policy::Validated { key, source } => (key, None, Some(source), None),
        Policy::Immutable { key } => (key, None, None, None),
        Policy::TipScoped { key } => (key, Some(TIP_SCOPED_TTL_SECS), None, tip.clone()),
    };
    let permanent = match validate {
        Some(HashSource::Index) if store.permanent_tier().is_some() => {
            permanent_tx(network, method, content_type, path, body)
        }
        _ => None,
    };
    let is_grpc = path.starts_with(RPC_PREFIX);
    let miss = |result: &str| {
        crate::health::record_cache_request(network, &rpc, result);
        CacheLookup::Miss(CacheMiss {
            key: key.clone(),
            epoch,
            ttl,
            validate,
            is_grpc,
            path: path.to_string(),
            rpc: rpc.clone(),
            pinned_height: None,
            tip: key_tip.clone(),
            backend_tip: None,
            permanent: permanent.clone(),
        })
    };

    let value = store
        .mget(vec![key.clone()])
        .await
        .into_iter()
        .next()
        .flatten();
    if value.is_none() {
        debug!(path, epoch, network, "cache miss");
    }
    let Some(source) = validate else {
        let Some(value) = value else {
            return (miss("miss"), None);
        };
        if let Some(t) = &key_tip {
            if !tip_scoped_entry_matches(path, &value, t) {
                // Not at the tip of its key (left by an older gateway): fetched again.
                store.del(vec![key.clone()]).await;
                crate::health::record_cache_tip_mismatch(network, &rpc, "lookup");
                return (miss("miss"), None);
            }
        }
        crate::health::record_cache_request(network, &rpc, "hit");
        return (CacheLookup::Hit(value.to_vec()), None);
    };
    let found = match value {
        Some(value) => validated_value(store, &key, &value, tip.as_ref()).await,
        None => Err("miss"),
    };
    match found {
        Ok((height, payload)) => {
            debug!(path, height, source = ?source, network, "validated cache hit");
            crate::health::record_cache_request(network, &rpc, "hit");
            let promotion = permanent
                .filter(|_| promotable(store, height))
                .map(|permanent| Promotion { permanent, height });
            (CacheLookup::Hit(payload), promotion)
        }
        Err(result) => {
            if let Some(p) = &permanent {
                let read = tokio::time::timeout(
                    PERMANENT_TX_READ_TIMEOUT,
                    permanent_lookup(store, network, &rpc, p),
                )
                .await;
                match read {
                    Ok(Some(payload)) => {
                        debug!(path, network, "permanent tier hit");
                        crate::health::record_cache_request(network, &rpc, "permanent_hit");
                        return (CacheLookup::Hit(payload), None);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        crate::health::record_cache_redis_timeout(network, "perm_tx_read_timeout")
                    }
                }
            }
            (miss(result), None)
        }
    }
}

/// The payload of the validated entry `value` stored under `key`, with its height, when it is
/// current; else the miss result (a stale or undecodable entry is deleted, as before).
async fn validated_value(
    store: &dyn CacheStore,
    key: &str,
    value: &[u8],
    tip: Option<&Tip>,
) -> Result<(u64, Vec<u8>), &'static str> {
    let Some(validity) = validated_entry_validity(store, value, tip).await else {
        store.del(vec![key.to_string()]).await;
        return Err("miss");
    };
    let Some((height, _, payload)) = decode_validated(value) else {
        return Err("miss");
    };
    match validity {
        Validity::Current => Ok((height, payload.to_vec())),
        Validity::Stale => {
            store.del(vec![key.to_string()]).await;
            Err("validated_stale")
        }
        Validity::Unknown => Err("unvalidated"),
    }
}

/// The permanent tier place of a `GetTransaction` request by txid; None for any other request.
/// Only the canonical form is kept there (`POST`, content type `application/grpc` without
/// parameters as the cache tier compares it, a body that is one uncompressed frame of a
/// `TxFilter` holding only its 32-byte `hash`), so a transaction has one permanent entry: the
/// other forms of the same request stay in the cache tier.
fn permanent_tx(
    network: &str,
    method: &str,
    content_type: &str,
    path: &str,
    body: &[u8],
) -> Option<PermanentTx> {
    if path.strip_prefix(RPC_PREFIX) != Some("GetTransaction")
        || method != "POST"
        || !content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/grpc")
    {
        return None;
    }
    // One uncompressed frame of 34 bytes: field 3, length 32, the txid.
    let txid = body.strip_prefix(&[0, 0, 0, 0, 34, 0x1a, 0x20][..])?;
    (txid.len() == 32).then(|| PermanentTx {
        key: permanent_tx_key(
            network,
            &framed_hash("POST", "application/grpc", path, body),
        ),
        txid: txid.to_vec(),
    })
}

/// The same 32-byte hash in either byte order (block hashes and txids travel in both).
fn same_hash(a: &[u8], b: &[u8]) -> bool {
    !a.is_empty() && a.len() == b.len() && (a == b || a.iter().eq(b.iter().rev()))
}

/// Whether a final `GetTransaction` answer at `height` found in the cache tier is worth copying
/// to the permanent tier: one that takes writes, at or above its floor, final against a fresh
/// tip.
fn promotable(store: &dyn CacheStore, height: u64) -> bool {
    let Some((perm, min_height)) = store.permanent_tier() else {
        return false;
    };
    perm.writable()
        && height >= min_height
        && store.tip_cell().get().is_some_and(|t| is_final(height, &t))
}

/// Read the permanent tier entry of `p` and return its answer when it may be served: it decodes,
/// its height is at or above the tier's floor and not known not to be final, its answer is
/// positioned at that height, and the tier's block at that height (unfiltered pool) and the
/// index both name the block it was bound to (with no index entry, only below the index
/// window), at a height not above a fresh tip. An entry naming another block is counted
/// (`permanent_stale`); a store that takes writes deletes it when the block and the index agree
/// with each other (the repair has replaced that block), so the next answer can take its place.
/// Fail-open: an error reads as a miss.
async fn permanent_lookup(
    store: &dyn CacheStore,
    network: &str,
    rpc: &str,
    p: &PermanentTx,
) -> Option<Vec<u8>> {
    let (perm, min_height) = store.permanent_tier()?;
    let value = perm.mget(vec![p.key.clone()]).await.into_iter().next()??;
    let (height, hash, payload) = decode_validated(&value)?;
    let tip = store.tip_cell().get();
    if height < min_height
        || tip.as_ref().is_some_and(|t| height > t.height)
        || crate::block_cache::known_not_final_since(
            Some(height),
            tip.as_ref(),
            store.tip_cell().highest(),
        )
    {
        return None;
    }
    let positioned = bincode::deserialize::<InnerResponse>(payload)
        .ok()
        .and_then(|r| chain_position(HashSource::Index, &r))
        .is_some_and(|(h, _)| h == height);
    if !positioned {
        return None;
    }
    let (block, index) = futures_util::join!(
        perm.mget_checked(vec![permanent_block_key(network, "", height)]),
        store.mget_checked(vec![index_key(&store.chain_prefix(), height)]),
    );
    let block_hash = block?
        .into_iter()
        .next()
        .flatten()
        .and_then(|b| CompactBlockHead::decode(&b[..]).ok())
        .filter(|b| b.height == height && !b.hash.is_empty())?
        .hash;
    let index_hash = index?.into_iter().next().flatten();
    if index_hash.is_none()
        && !tip
            .as_ref()
            .is_some_and(|t| height.saturating_add(INDEX_WINDOW) < t.height)
    {
        // No index entry inside the window: the block alone does not vouch for it.
        return None;
    }
    let bound_to_block = same_hash(hash, &block_hash);
    if bound_to_block && index_hash.as_ref().is_none_or(|i| same_hash(hash, i)) {
        return Some(payload.to_vec());
    }
    crate::health::record_cache_request(network, rpc, "permanent_stale");
    let references_agree = index_hash
        .as_ref()
        .is_none_or(|i| same_hash(&block_hash, i));
    if !bound_to_block && references_agree && perm.writable() {
        // Deleted only if it is still the entry judged stale: a gateway that deleted it and
        // stored the next answer in between keeps that one, except in the moment between this
        // read and the `DEL`, which costs only a rewrite by the next answer.
        let again = perm
            .mget(vec![p.key.clone()])
            .await
            .into_iter()
            .next()
            .flatten();
        if again.as_deref() == Some(&value[..]) {
            perm.del_checked(vec![p.key.clone()]).await;
        }
    }
    None
}

/// What [`permanent_put`] did with a final answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PermanentPut {
    /// Not final against a fresh tip (or no fresh tip, or below the tier's floor): not offered.
    NotFinal,
    /// Written.
    Stored,
    /// An entry was there already (`SET NX`).
    Present,
    /// The tier is a read-only replica: nothing is written.
    ReadOnly,
    /// The tier's block at its height does not list the txid, is missing, or the index names
    /// another block (or has no entry inside its window): not written.
    Unconfirmed,
    /// The block leaves the txid out and its transparent listing gave no verdict (no fetch
    /// permit, no answer, a listing of another block): not written, and worth asking again.
    Undecided,
    /// The tier's `GetTransaction` bytes reached [`PERMANENT_TX_BUDGET_BYTES`].
    Full,
    /// A store did not answer.
    Error,
}

impl PermanentPut {
    /// The `ohttp_cache_requests_total` result of an answer to a miss.
    fn result(self) -> &'static str {
        match self {
            Self::NotFinal => "not_final",
            Self::Stored => "final_stored",
            Self::Present => "final_present",
            Self::ReadOnly => "final_read_only",
            // Counted as unconfirmed; `ohttp_permanent_tx_listing_total` tells why.
            Self::Unconfirmed | Self::Undecided => "final_unconfirmed",
            Self::Full => "final_full",
            Self::Error => "final_error",
        }
    }

    /// The `ohttp_final_tx_hints_total{side="hub"}` result of a hinted transaction.
    fn hint_result(self) -> &'static str {
        match self {
            Self::NotFinal => "not_final",
            Self::Stored => "stored",
            Self::Present => "present",
            Self::ReadOnly => "read_only",
            Self::Unconfirmed => "unconfirmed",
            Self::Undecided => "undecided",
            Self::Full => "full",
            Self::Error => "error",
        }
    }
}

/// Write the `GetTransaction` answer `response` (bincode `InnerResponse`, as the backend sent it)
/// mined at `height` to the permanent tier under `p` when it is final against a fresh tip, at or
/// above the tier's floor, the tier takes writes, the tier's block at that height (unfiltered
/// pool) lists the requested txid, the index names that block (or, with no index entry, the
/// height is below the index window) and its bytes fit in the budget (reserved first). The entry
/// is bound to that block's hash and written only where no entry is (`SET NX`). A transaction
/// the block leaves out is looked up in the transparent listing of that block ([`TxListings`]);
/// `wait`: wait for a listing permit (a caller that bounds its own concurrency) instead of
/// leaving the answer unconfirmed when none is free.
async fn permanent_put(
    store: &dyn CacheStore,
    network: &str,
    p: &PermanentTx,
    height: u64,
    response: &[u8],
    wait: bool,
) -> PermanentPut {
    let Some((perm, min_height)) = store.permanent_tier() else {
        return PermanentPut::NotFinal;
    };
    let Some(tip) = store.tip_cell().get() else {
        return PermanentPut::NotFinal;
    };
    if height < min_height || !is_final(height, &tip) {
        return PermanentPut::NotFinal;
    }
    if !perm.writable() {
        return PermanentPut::ReadOnly;
    }
    let budget_key = permanent_tx_bytes_key(network);
    let (found, index) = futures_util::join!(
        perm.mget_checked(vec![
            permanent_block_key(network, "", height),
            budget_key.clone()
        ]),
        store.mget_checked(vec![index_key(&store.chain_prefix(), height)]),
    );
    let (Some(found), Some(index)) = (found, index) else {
        return PermanentPut::Error;
    };
    let mut found = found.into_iter();
    let (block, used) = (found.next().flatten(), found.next().flatten());
    let Some(block) = block
        .and_then(|b| CompactBlockTxids::decode(&b[..]).ok())
        .filter(|b| b.height == height && !b.hash.is_empty())
    else {
        return PermanentPut::Unconfirmed;
    };
    let indexed = match index.into_iter().next().flatten() {
        Some(i) => same_hash(&block.hash, &i),
        None => height.saturating_add(INDEX_WINDOW) < tip.height,
    };
    if !indexed {
        return PermanentPut::Unconfirmed;
    }
    // A transaction the unfiltered block leaves out (one without shielded parts): the listing
    // of the same block with the transparent pool, where this store has one (`TxListings`).
    if !block.vtx.iter().any(|t| same_hash(&t.txid, &p.txid)) {
        let Some(listings) = store.tx_listings() else {
            return PermanentPut::Unconfirmed;
        };
        // No upstream call for an answer the budget could not take anyway.
        if budget_spent(used.as_deref()) {
            return PermanentPut::Full;
        }
        match listings
            .lists(network, height, &block.hash, &p.txid, wait)
            .await
        {
            Listed::Yes => {}
            Listed::No => return PermanentPut::Unconfirmed,
            Listed::Unknown => return PermanentPut::Undecided,
        }
        // The listing may have taken a while: the block and the index must still name the
        // block it confirmed (a repair in between would leave an entry bound to the old one).
        match still_names(store, perm, network, height, &block.hash, &tip).await {
            Some(true) => {}
            Some(false) => return PermanentPut::Unconfirmed,
            None => return PermanentPut::Error,
        }
    }
    let value = encode_validated(height, &block.hash, response);
    if budget_spent(used.as_deref()) {
        return PermanentPut::Full;
    }
    // Reserve the bytes first, so concurrent writers never pass the budget together; returned
    // when the budget was passed or an entry was already there (best effort: a lost refund only
    // leaves the budget smaller), kept when the `SET NX` was not answered (it may have
    // written).
    let len = value.len() as i64;
    let Some(total) = perm.incr_by(budget_key.clone(), len).await else {
        return if perm.writable() {
            PermanentPut::Error
        } else {
            PermanentPut::ReadOnly
        };
    };
    if total > PERMANENT_TX_BUDGET_BYTES as i64 {
        perm.incr_by(budget_key, -len).await;
        return PermanentPut::Full;
    }
    let written = perm.set_nx(p.key.clone(), Bytes::from(value)).await;
    if written == Some(false) {
        perm.incr_by(budget_key, -len).await;
    }
    match written {
        Some(true) => PermanentPut::Stored,
        Some(false) => PermanentPut::Present,
        None if !perm.writable() => PermanentPut::ReadOnly,
        None => PermanentPut::Error,
    }
}

/// Whether the tier's block at `height` is still the block `hash` and the index still names it
/// (or, with no index entry, `height` is below the index window of `tip`). None when a store
/// does not answer.
async fn still_names(
    store: &dyn CacheStore,
    perm: &dyn crate::store::PermanentStore,
    network: &str,
    height: u64,
    hash: &[u8],
    tip: &Tip,
) -> Option<bool> {
    let (block, index) = futures_util::join!(
        perm.mget_checked(vec![permanent_block_key(network, "", height)]),
        store.mget_checked(vec![index_key(&store.chain_prefix(), height)]),
    );
    let (block, index) = (block?, index?);
    let block_named = block
        .into_iter()
        .next()
        .flatten()
        .and_then(|b| CompactBlockHead::decode(&b[..]).ok())
        .is_some_and(|b| b.height == height && same_hash(&b.hash, hash));
    Some(
        block_named
            && match index.into_iter().next().flatten() {
                Some(i) => same_hash(hash, &i),
                None => height.saturating_add(INDEX_WINDOW) < tip.height,
            },
    )
}

/// Whether the budget counter `used` of the tier's `GetTransaction` bytes is spent: at or above
/// [`PERMANENT_TX_BUDGET_BYTES`], or unreadable. No counter is 0. Signed: a refund that lands
/// after an operator deleted the counter leaves it below 0.
fn budget_spent(used: Option<&[u8]>) -> bool {
    match used {
        None => false,
        Some(u) => std::str::from_utf8(u)
            .ok()
            .and_then(|u| u.parse::<i64>().ok())
            .is_none_or(|u| u >= PERMANENT_TX_BUDGET_BYTES as i64),
    }
}

/// Copy the final `GetTransaction` answer `response` found in the cache tier
/// ([`lookup_promoting`]) to the permanent tier, unless an entry is there already. Counted
/// `permanent_promoted` when written. True when nothing was decided (the transparent listing
/// gave no verdict, a store did not answer): the caller may let a later hit try the key again.
pub async fn promote(
    store: &dyn CacheStore,
    network: &str,
    promotion: Promotion,
    response: &[u8],
) -> bool {
    let Some((perm, _)) = store.permanent_tier() else {
        return false;
    };
    let p = &promotion.permanent;
    if perm
        .mget(vec![p.key.clone()])
        .await
        .into_iter()
        .next()
        .flatten()
        .is_some()
        || !should_admit(response, true)
    {
        return false;
    }
    // Promotions are bounded by their own permits (`PromotionGate`): they wait for a listing.
    match permanent_put(store, network, p, promotion.height, response, true).await {
        PermanentPut::Stored => {
            crate::health::record_cache_request(network, "GetTransaction", "permanent_promoted");
            false
        }
        PermanentPut::Undecided | PermanentPut::Error => true,
        _ => false,
    }
}

/// `BlockRange` (`service.proto`: start 1, end 2, poolTypes 3) of a listing request.
#[derive(Clone, PartialEq, prost::Message)]
struct PoolBlockRange {
    #[prost(message, optional, tag = "1")]
    start: Option<BlockId>,
    #[prost(message, optional, tag = "2")]
    end: Option<BlockId>,
    #[prost(int32, repeated, tag = "3")]
    pool_types: Vec<i32>,
}

/// The gRPC body of `GetBlockRange` of `height` alone with the transparent pool.
fn transparent_listing_body(height: u64) -> Vec<u8> {
    let id = || {
        Some(BlockId {
            height,
            hash: vec![],
        })
    };
    let msg = PoolBlockRange {
        start: id(),
        end: id(),
        pool_types: vec![POOL_TRANSPARENT],
    }
    .encode_to_vec();
    let mut out = Vec::with_capacity(5 + msg.len());
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(&msg);
    out
}

/// Where a final transaction the tier's unfiltered block leaves out is confirmed (see the
/// module docs): the light client server's listing of the block at its height with the
/// transparent pool. Asked by [`permanent_put`] only, so only on a store that takes writes and
/// off the request path. At most [`TX_LISTING_PERMITS`] calls run at once (the write path of an
/// answer does not wait for a permit: the answer stays unconfirmed, and a later one asks again;
/// promotions and hinted fills, bounded by their own permits, wait), each bounded by
/// [`TX_LISTING_TIMEOUT`] and [`MAX_CACHEABLE_SIZE`]. The txids of the last
/// [`TX_LISTING_HEIGHTS`] listings that named the tier's block are kept with that block's hash
/// (at most [`TX_LISTING_TXIDS`] txids together), so the transactions of one block cost one
/// call.
pub struct TxListings {
    flights: Arc<RpcFlights>,
    permits: Arc<tokio::sync::Semaphore>,
    memo: parking_lot::Mutex<ListingMemo>,
}

/// What the transparent listing of a block says about a txid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listed {
    Yes,
    No,
    /// No listing of that block was had (no permit, no answer, another block).
    Unknown,
}

/// A kept transparent listing: the block hash, and the txids it lists.
type Listing = (Vec<u8>, Arc<Vec<[u8; 32]>>);

#[derive(Default)]
struct ListingMemo {
    /// Height -> its kept listing.
    by_height: std::collections::HashMap<u64, Listing>,
    /// Heights in the order they were kept.
    order: std::collections::VecDeque<u64>,
    /// Txids of all kept listings.
    txids: usize,
}

impl TxListings {
    pub fn new(flights: Arc<RpcFlights>) -> Self {
        Self::with_permits(flights, TX_LISTING_PERMITS)
    }

    pub fn with_permits(flights: Arc<RpcFlights>, permits: usize) -> Self {
        Self {
            flights,
            // At least one: a caller that waits must get one.
            permits: Arc::new(tokio::sync::Semaphore::new(permits.max(1))),
            memo: Default::default(),
        }
    }

    /// Whether the transparent listing of the block `hash` at `height` lists `txid` (either
    /// byte order); `wait`: wait for a fetch permit instead of giving up (`busy`). Counted in
    /// `ohttp_permanent_tx_listing_total`.
    async fn lists(
        &self,
        network: &str,
        height: u64,
        hash: &[u8],
        txid: &[u8],
        wait: bool,
    ) -> Listed {
        let result = self.check(height, hash, txid, wait).await;
        crate::health::record_permanent_tx_listing(network, result);
        match result {
            "listed" => Listed::Yes,
            "not_listed" => Listed::No,
            // busy, failed, other_block: no verdict about the tier's block.
            _ => Listed::Unknown,
        }
    }

    async fn check(&self, height: u64, hash: &[u8], txid: &[u8], wait: bool) -> &'static str {
        let verdict = |txids: &[[u8; 32]]| {
            if txids.iter().any(|t| same_hash(t, txid)) {
                "listed"
            } else {
                "not_listed"
            }
        };
        if let Some(txids) = self.remembered(height, hash) {
            return verdict(&txids);
        }
        let permit = if wait {
            self.permits.clone().acquire_owned().await.ok()
        } else {
            self.permits.clone().try_acquire_owned().ok()
        };
        let Some(_permit) = permit else {
            return "busy";
        };
        // Fetched by another answer meanwhile (while this one waited for its permit).
        if let Some(txids) = self.remembered(height, hash) {
            return verdict(&txids);
        }
        let Some(resp) = fetch_collected(
            &self.flights,
            "GetBlockRange",
            transparent_listing_body(height),
            TX_LISTING_TIMEOUT,
        )
        .await
        else {
            return "failed";
        };
        let Some(block) = listed_block(&resp) else {
            return "failed";
        };
        // Another block at that height (a server on another chain, or behind): it confirms
        // nothing about the tier's block, and is not kept.
        if block.height != height || !same_hash(&block.hash, hash) {
            return "other_block";
        }
        // A txid of another length is no transaction this request can name.
        let txids: Vec<[u8; 32]> = block
            .vtx
            .iter()
            .filter_map(|t| t.txid.as_slice().try_into().ok())
            .collect();
        let result = verdict(&txids);
        self.remember(height, hash, txids);
        result
    }

    /// The kept listing of the block `hash` at `height`; None for none, or one of another block.
    fn remembered(&self, height: u64, hash: &[u8]) -> Option<Arc<Vec<[u8; 32]>>> {
        let memo = self.memo.lock();
        let (kept, txids) = memo.by_height.get(&height)?;
        same_hash(kept, hash).then(|| txids.clone())
    }

    /// Keep `txids` as the listing of the block `hash` at `height` (replacing another block's
    /// there), dropping the oldest listings past [`TX_LISTING_HEIGHTS`] or [`TX_LISTING_TXIDS`];
    /// a listing larger than [`TX_LISTING_TXIDS`] alone is not kept.
    fn remember(&self, height: u64, hash: &[u8], txids: Vec<[u8; 32]>) {
        if txids.len() > TX_LISTING_TXIDS {
            return;
        }
        let mut memo = self.memo.lock();
        let n = txids.len();
        match memo
            .by_height
            .insert(height, (hash.to_vec(), Arc::new(txids)))
        {
            Some((_, old)) => memo.txids -= old.len(),
            None => memo.order.push_back(height),
        }
        memo.txids += n;
        while memo.order.len() > TX_LISTING_HEIGHTS || memo.txids > TX_LISTING_TXIDS {
            let Some(old) = memo.order.pop_front() else {
                break;
            };
            if let Some((_, gone)) = memo.by_height.remove(&old) {
                memo.txids -= gone.len();
            }
        }
    }
}

/// The one block of a listing answer: a success (`200`, `grpc-status 0`) whose body is exactly
/// one gRPC frame of a CompactBlock with a height and a hash.
fn listed_block(resp: &InnerResponse) -> Option<CompactBlockTxids> {
    if resp.status != 200 || resp.header("grpc-status") != Some("0") {
        return None;
    }
    CompactBlockTxids::decode(grpc_message(&resp.body)?)
        .ok()
        .filter(|b| b.height > 0 && !b.hash.is_empty())
}

/// One unary or short streamed call `rpc` with `body` through `flights` (shared with identical
/// calls in flight), collected: status, headers with the trailers, the body. None when it fails,
/// its body passes [`MAX_CACHEABLE_SIZE`], or it takes longer than `timeout` (the shared call
/// itself runs on for any other caller).
async fn fetch_collected(
    flights: &RpcFlights,
    rpc: &str,
    body: Vec<u8>,
    timeout: std::time::Duration,
) -> Option<InnerResponse> {
    let path = format!("{RPC_PREFIX}{rpc}");
    let call = async {
        let resp = flights
            .call(rpc, &path, body, None, MAX_CACHEABLE_SIZE, None)
            .await
            .ok()?;
        let mut headers = resp.headers;
        let mut out: Vec<u8> = Vec::new();
        let mut stream = resp.body;
        while let Some(item) = stream.next().await {
            match item.ok()? {
                UpFrame::Data(d) => {
                    if out.len() + d.len() > MAX_CACHEABLE_SIZE {
                        return None;
                    }
                    out.extend_from_slice(&d);
                }
                UpFrame::Trailers(t) => headers.extend(t),
            }
        }
        Some(InnerResponse {
            status: resp.status,
            headers,
            body: out,
        })
    };
    tokio::time::timeout(timeout, call).await.ok().flatten()
}

/// Store the final answer of the transaction `txid` that a gateway with a read-only permanent
/// tier named (`final_tx_hints`), as this gateway would store its own answer: from this
/// gateway's cache tier when it holds a current answer, else from this gateway's own upstream
/// (`GetTransaction` of the canonical request, through `flights`), into the cache tier and then
/// the permanent tier with every check of [`permanent_put`]. Nothing of the naming gateway's
/// answer is used: it sends the txid only. Returns the `result` of
/// `ohttp_final_tx_hints_total{side="hub"}`; nothing about the transaction is logged.
pub async fn fill_hinted(
    store: &dyn CacheStore,
    flights: &RpcFlights,
    network: &str,
    txid: &[u8; 32],
) -> &'static str {
    let Some((perm, _)) = store.permanent_tier() else {
        return "no_tier";
    };
    if !perm.writable() {
        return "read_only";
    }
    let Some(tip) = store.tip_cell().get() else {
        return "no_tip";
    };
    let body = crate::prefetch::get_transaction_body(txid);
    let path = format!("{RPC_PREFIX}GetTransaction");
    let Some(p) = permanent_tx(network, "POST", "application/grpc", &path, &body) else {
        return "error";
    };
    let Some(found) = perm
        .mget_checked(vec![p.key.clone(), permanent_tx_bytes_key(network)])
        .await
    else {
        return "error";
    };
    let mut found = found.into_iter();
    let (entry, used) = (found.next().flatten(), found.next().flatten());
    if entry.is_some() {
        // Served as it is: present. One bound to a block the repair has replaced is deleted
        // here as a lookup deletes it (the read origin that named it cannot), and the
        // transaction is filled again; one kept (the block and the index disagree, or a store
        // did not answer) may be filled on a later hint.
        if permanent_lookup(store, network, "GetTransaction", &p)
            .await
            .is_some()
        {
            return "present";
        }
        match perm.mget_checked(vec![p.key.clone()]).await {
            None => return "error",
            Some(again) if again.first().is_some_and(|v| v.is_some()) => return "kept",
            Some(_) => {}
        }
    }
    if budget_spent(used.as_deref()) {
        return "full";
    }
    let epoch = store.epoch().await;
    let prefix = store.key_prefix(epoch);
    let Policy::Validated { key, source } = policy(
        &prefix,
        "POST",
        "application/grpc",
        &path,
        &body,
        Some(&tip.hash),
    ) else {
        return "error";
    };
    // This gateway's cache tier holds a current answer: copied as a promotion is.
    if let Some(value) = store
        .mget(vec![key.clone()])
        .await
        .into_iter()
        .next()
        .flatten()
    {
        if let Ok((height, payload)) = validated_value(store, &key, &value, Some(&tip)).await {
            if !should_admit(&payload, true) {
                return "not_stored";
            }
            return permanent_put(store, network, &p, height, &payload, true)
                .await
                .hint_result();
        }
    }
    let Some(resp) = fetch_collected(flights, "GetTransaction", body, HINT_FETCH_TIMEOUT).await
    else {
        return "fetch_failed";
    };
    let Ok(bytes) = bincode::serialize(&resp) else {
        return "error";
    };
    // Not a success (an error status of the server): nothing was learnt about the transaction.
    if !should_admit(&bytes, true) {
        return "fetch_failed";
    }
    let miss = CacheMiss {
        key,
        epoch,
        ttl: None,
        validate: Some(source),
        is_grpc: true,
        path,
        rpc: "GetTransaction".to_string(),
        pinned_height: None,
        tip: None,
        backend_tip: None,
        permanent: Some(p.clone()),
    };
    // Hinted fills are bounded by their own permits: they wait for a listing permit.
    match store_tiers(store, network, miss, Some(&p), &bytes, true).await {
        Some(put) => put.hint_result(),
        // A mempool transaction, or an answer without a chain position.
        None => "not_stored",
    }
}

/// The permanent tier key of the `GetTransaction` request `body` (`POST`, `application/grpc`).
#[cfg(test)]
pub(crate) fn test_permanent_tx_key(network: &str, body: &[u8]) -> String {
    permanent_tx(
        network,
        "POST",
        "application/grpc",
        &format!("{RPC_PREFIX}GetTransaction"),
        body,
    )
    .expect("a GetTransaction by txid")
    .key
}

/// The write path of a shared upstream call (`singleflight::OnComplete`) for the miss ticket
/// `ticket`: sets the tip the instance that answered was known to have
/// ([`CacheMiss::backend_tip`]) and hands the ticket and the answer to `write`.
pub fn on_answer(
    ticket: CacheMiss,
    write: impl FnOnce(CacheMiss, InnerResponse) + Send + 'static,
) -> crate::singleflight::OnComplete {
    Box::new(move |resp: InnerResponse, backend_tip: Option<u64>| {
        let mut ticket = ticket;
        ticket.backend_tip = backend_tip;
        write(ticket, resp);
    })
}

/// A final `GetTransaction` answer that a read-only permanent tier could not take: the
/// transaction it names (protocol byte order, as requested), for the gateway at the hub
/// (`final_tx_hints`). Never printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FinalTxHint(pub [u8; 32]);

impl std::fmt::Debug for FinalTxHint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FinalTxHint(..)")
    }
}

/// Store `response` (bincode `InnerResponse`) under the miss ticket. A final transaction the
/// permanent tier did not take because it is a read-only replica is returned, so that the
/// gateway at the hub can store it ([`fill_hinted`]).
pub async fn store(
    store: &dyn CacheStore,
    network: &str,
    miss: CacheMiss,
    response: &[u8],
) -> Option<FinalTxHint> {
    let permanent = miss.permanent.clone();
    let rpc = miss.rpc.clone();
    let put = store_tiers(store, network, miss, permanent.as_ref(), response, false).await?;
    crate::health::record_cache_request(network, &rpc, put.result());
    if put != PermanentPut::ReadOnly {
        return None;
    }
    permanent?.txid.as_slice().try_into().ok().map(FinalTxHint)
}

/// The cache tier, then for a positioned answer with a permanent place `p` the permanent tier:
/// what [`permanent_put`] did, None when it was not asked.
async fn store_tiers(
    store: &dyn CacheStore,
    network: &str,
    miss: CacheMiss,
    p: Option<&PermanentTx>,
    response: &[u8],
    wait: bool,
) -> Option<PermanentPut> {
    let height = store_cache_tier(store, network, miss, response).await?;
    // A final transaction also goes to the permanent tier, after the cache tier. `wait`: only
    // a caller that bounds its own concurrency waits for a listing permit (not the write path
    // of every answer).
    Some(permanent_put(store, network, p?, height, response, wait).await)
}

/// The cache tier half of [`store`]: the height of a validated answer with a chain position
/// (whether the cache tier took it or not), else None.
async fn store_cache_tier(
    store: &dyn CacheStore,
    network: &str,
    miss: CacheMiss,
    response: &[u8],
) -> Option<u64> {
    let path = miss.path.as_str();
    if !should_admit(response, miss.is_grpc) {
        debug!(
            path,
            network, "response not admitted to cache (non-success)"
        );
        return None;
    }
    if let Some(tip) = &miss.tip {
        if !tip_scoped_entry_matches(path, response, tip) {
            debug!(
                path,
                network, "not cached: the answer is not at the tip of its key"
            );
            crate::health::record_cache_tip_mismatch(network, &miss.rpc, "store");
            return None;
        }
        // An answer without a chain position of its own (`GetAddressUtxos`, a `GetSubtreeRoots`
        // `subtree_cache` cannot key) reflects the tip of the instance that gave it: one known to
        // be behind the tip of the key may miss what the last blocks changed.
        let rpc = path.rsplit('/').next().unwrap_or("");
        if !checks_tip(rpc) && miss.backend_tip.is_some_and(|b| b < tip.height) {
            debug!(
                path,
                network, "not cached: the instance that answered is behind the tip of its key"
            );
            crate::health::record_cache_tip_mismatch(network, &miss.rpc, "store_behind");
            return None;
        }
    }
    let mut positioned = None;
    let value: Vec<u8> = match miss.validate {
        None => response.to_vec(),
        Some(source) => {
            let resp = bincode::deserialize::<InnerResponse>(response).ok()?;
            let Some((height, mut hash)) = chain_position(source, &resp) else {
                debug!(
                    path,
                    network, "not cached: no chain position (mempool or undecodable)"
                );
                crate::health::record_cache_request(network, &miss.rpc, "not_positioned");
                return None;
            };
            positioned = Some(height);
            if hash.is_empty() {
                let index_hash = store
                    .mget(vec![index_key(&store.chain_prefix(), height)])
                    .await
                    .into_iter()
                    .next()
                    .flatten();
                match index_hash {
                    Some(h) => hash = h.to_vec(),
                    None => {
                        let trusted = store
                            .tip_cell()
                            .get()
                            .is_some_and(|t| height.saturating_add(INDEX_WINDOW) < t.height);
                        if !trusted {
                            debug!(
                                path,
                                height, network, "not cached: no index entry inside the window"
                            );
                            crate::health::record_cache_request(network, &miss.rpc, "not_indexed");
                            return positioned;
                        }
                    }
                }
            }
            encode_validated(height, &hash, response)
        }
    };
    store
        .set(miss.key, Bytes::from(value), miss.ttl, Some(miss.epoch))
        .await;
    debug!(path, epoch = miss.epoch, network, "cache write");
    positioned
}

/// The vendored lightwalletd protocol files (`proto/lightwalletd`, see its README) and a
/// textual lookup of field numbers, for tests that pin the hand-written messages to them.
#[cfg(test)]
pub(crate) mod vendored_proto {
    pub const COMPACT_FORMATS: &str = include_str!("../proto/lightwalletd/compact_formats.proto");
    pub const SERVICE: &str = include_str!("../proto/lightwalletd/service.proto");

    /// The field number of `field` in `message` of `proto`.
    pub fn field_number(proto: &str, message: &str, field: &str) -> Option<u32> {
        let start = proto.find(&format!("message {message} {{"))?;
        let body = &proto[start..];
        let body = &body[..body.find("\n}")?];
        body.lines().find_map(|line| {
            let line = line.split("//").next()?.trim();
            let (decl, number) = line.split_once('=')?;
            if decl.split_whitespace().last()? != field {
                return None;
            }
            number.trim().trim_end_matches(';').trim().parse().ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_support::MemStore;
    use crate::store::Tip;
    use std::sync::Arc;

    const CT: &str = "application/grpc";

    fn frame(msg: &[u8]) -> Vec<u8> {
        crate::block_cache::grpc_frame(msg).to_vec()
    }

    /// Only a 200 with `grpc-status` exactly `0` is a success worth storing: `00` (returned to
    /// the Client as it came) is not.
    #[test]
    fn only_grpc_status_0_is_admitted() {
        let answer = |status: &str| {
            bincode::serialize(&InnerResponse {
                status: 200,
                headers: vec![("grpc-status".to_string(), status.to_string())],
                body: frame(b"x"),
            })
            .unwrap()
        };
        assert!(should_admit(&answer("0"), true));
        assert!(!should_admit(&answer("00"), true));
        assert!(!should_admit(&answer("05"), true));
    }

    fn ok_response(body: Vec<u8>) -> Vec<u8> {
        bincode::serialize(&InnerResponse {
            status: 200,
            headers: vec![
                ("content-type".to_string(), CT.to_string()),
                ("grpc-status".to_string(), "0".to_string()),
            ],
            body,
        })
        .unwrap()
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct RawTransaction {
        #[prost(bytes, tag = "1")]
        data: Vec<u8>,
        #[prost(uint64, tag = "2")]
        height: u64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct TreeState {
        #[prost(string, tag = "1")]
        network: String,
        #[prost(uint64, tag = "2")]
        height: u64,
        #[prost(string, tag = "3")]
        hash: String,
        #[prost(uint32, tag = "4")]
        time: u32,
        #[prost(string, tag = "5")]
        sapling_tree: String,
    }

    fn path(rpc: &str) -> String {
        format!("{RPC_PREFIX}{rpc}")
    }

    fn store_with_tip(height: u64) -> Arc<MemStore> {
        let s = Arc::new(MemStore::default());
        s.tip.set(Tip {
            height,
            hash: vec![0xaa; 32],
        });
        s
    }

    fn set_index(s: &MemStore, height: u64, hash: &[u8]) {
        s.put(&index_key(&s.chain_prefix(), height), hash.to_vec());
    }

    async fn lookup_miss(s: &MemStore, p: &str, body: &[u8]) -> CacheMiss {
        match lookup(s, "testnet", "POST", CT, p, body).await {
            CacheLookup::Miss(m) => m,
            CacheLookup::Hit(_) => panic!("unexpected hit"),
            CacheLookup::Bypass => panic!("unexpected bypass"),
        }
    }

    async fn lookup_hit(s: &MemStore, p: &str, body: &[u8]) -> Vec<u8> {
        match lookup(s, "testnet", "POST", CT, p, body).await {
            CacheLookup::Hit(v) => v,
            CacheLookup::Miss(_) => panic!("unexpected miss"),
            CacheLookup::Bypass => panic!("unexpected bypass"),
        }
    }

    #[test]
    fn policies_by_rpc() {
        let prefix = "p:";
        let tip = [7u8; 32];
        // GetTreeState by height: validated; by hash: immutable; empty: bypass.
        assert_eq!(
            policy(
                prefix,
                "POST",
                CT,
                &path("GetTreeState"),
                &grpc_block_id(500, &[]),
                Some(&tip)
            ),
            Policy::Validated {
                key: "p:treestate:500".to_string(),
                source: HashSource::TreeState
            }
        );
        assert_eq!(
            policy(
                prefix,
                "POST",
                CT,
                &path("GetTreeState"),
                &grpc_block_id(0, &[1, 2]),
                Some(&tip)
            ),
            Policy::Immutable {
                key: "p:treestate:h:0102".to_string()
            }
        );
        assert_eq!(
            policy(
                prefix,
                "POST",
                CT,
                &path("GetTreeState"),
                &grpc_block_id(0, &[]),
                Some(&tip)
            ),
            Policy::Bypass
        );
        assert!(matches!(
            policy(prefix, "POST", CT, &path("GetBlock"), &grpc_block_id(9, &[]), None),
            Policy::Validated { key, source: HashSource::CompactBlock } if key == "p:cblock:9"
        ));
        assert!(matches!(
            policy(prefix, "POST", CT, &path("GetTransaction"), &frame(&[0x1a, 1, 9]), None),
            Policy::Validated { key, source: HashSource::Index } if key.starts_with("p:tx:")
        ));
        // Tip-scoped: the tip hash is in the key; no tip: bypass.
        let k1 = policy(
            prefix,
            "POST",
            CT,
            &path("GetSubtreeRoots"),
            &frame(&[8, 1]),
            Some(&tip),
        );
        assert!(
            matches!(&k1, Policy::TipScoped { key } if key.starts_with(&format!("p:tip:{}:", hex::encode(tip))))
        );
        let k2 = policy(
            prefix,
            "POST",
            CT,
            &path("GetSubtreeRoots"),
            &frame(&[8, 1]),
            Some(&[8u8; 32]),
        );
        assert_ne!(k1, k2);
        assert_eq!(
            policy(
                prefix,
                "POST",
                CT,
                &path("GetLightdInfo"),
                &frame(&[]),
                None
            ),
            Policy::Bypass
        );
        for rpc in [
            "GetLightdInfo",
            "GetLatestTreeState",
            "GetAddressUtxos",
            "GetAddressUtxosStream",
        ] {
            assert!(
                matches!(
                    policy(prefix, "POST", CT, &path(rpc), &frame(&[]), Some(&tip)),
                    Policy::TipScoped { .. }
                ),
                "{rpc}"
            );
        }
        // Never cached.
        for rpc in [
            "SendTransaction",
            "GetMempoolStream",
            "GetMempoolTx",
            "GetLatestBlock",
            "GetTaddressTxids",
            "Ping",
        ] {
            assert_eq!(
                policy(prefix, "POST", CT, &path(rpc), &frame(&[]), Some(&tip)),
                Policy::Bypass,
                "{rpc}"
            );
        }
        assert_eq!(
            policy(prefix, "GET", "", "/v1/other", b"", Some(&tip)),
            Policy::Bypass
        );
    }

    #[test]
    fn validated_entry_roundtrip() {
        let v = encode_validated(123, &[1, 2, 3], b"payload");
        assert_eq!(
            decode_validated(&v),
            Some((123, &[1u8, 2, 3][..], &b"payload"[..]))
        );
        assert_eq!(decode_validated(b"garbage"), None);
        assert_eq!(
            decode_validated(&ok_response(vec![])),
            None,
            "a plain entry is not validated"
        );
    }

    #[tokio::test]
    async fn mempool_transaction_is_not_cached_mined_one_is_and_a_reorg_invalidates_it() {
        let s = store_with_tip(1000);
        let p = path("GetTransaction");
        let req = frame(&[0x1a, 2, 0xab, 0xcd]);
        // Mempool: height 0, and height -1 (u64::MAX) as the node RPC reports it.
        for h in [0u64, u64::MAX] {
            let miss = lookup_miss(&s, &p, &req).await;
            let resp = ok_response(frame(
                &RawTransaction {
                    data: vec![1, 2, 3],
                    height: h,
                }
                .encode_to_vec(),
            ));
            store(&*s, "testnet", miss, &resp).await;
            assert!(
                s.keys_with(":tx:").is_empty(),
                "height {h} must not be cached"
            );
        }
        // Mined at 950, inside the window, index known: cached with the index hash.
        set_index(&s, 950, &[5u8; 32]);
        let miss = lookup_miss(&s, &p, &req).await;
        let resp = ok_response(frame(
            &RawTransaction {
                data: vec![1, 2, 3],
                height: 950,
            }
            .encode_to_vec(),
        ));
        store(&*s, "testnet", miss, &resp).await;
        assert_eq!(s.keys_with(":tx:").len(), 1);
        assert_eq!(lookup_hit(&s, &p, &req).await, resp);
        // Reorg at 950: the index changes, the entry is stale, dropped, a miss again.
        set_index(&s, 950, &[6u8; 32]);
        let miss = lookup_miss(&s, &p, &req).await;
        assert!(s.keys_with(":tx:").is_empty(), "stale entry deleted");
        // Refetched and stored under the new hash.
        store(&*s, "testnet", miss, &resp).await;
        assert_eq!(lookup_hit(&s, &p, &req).await, resp);
        // Inside the window with no index entry: not cached.
        let s2 = store_with_tip(1000);
        let miss = lookup_miss(&s2, &p, &req).await;
        store(&*s2, "testnet", miss, &resp).await;
        assert!(s2.keys_with(":tx:").is_empty());
        // Below the window: trusted without an index entry.
        let s3 = store_with_tip(5000);
        let miss = lookup_miss(&s3, &p, &req).await;
        store(&*s3, "testnet", miss, &resp).await;
        assert_eq!(lookup_hit(&s3, &p, &req).await, resp);
    }

    #[tokio::test]
    async fn tree_state_by_height_is_validated_in_either_byte_order() {
        let s = store_with_tip(1000);
        let p = path("GetTreeState");
        let req = grpc_block_id(900, &[]);
        let internal: Vec<u8> = (0u8..32).collect();
        let mut display = internal.clone();
        display.reverse();
        set_index(&s, 900, &internal);
        let miss = lookup_miss(&s, &p, &req).await;
        assert_eq!(miss.key, format!("{}treestate:900", s.key_prefix(42)));
        let resp = ok_response(frame(
            &TreeState {
                network: "test".to_string(),
                height: 900,
                hash: hex::encode(&display),
                time: 1,
                sapling_tree: "00".to_string(),
            }
            .encode_to_vec(),
        ));
        store(&*s, "testnet", miss, &resp).await;
        assert_eq!(lookup_hit(&s, &p, &req).await, resp);
        assert_eq!(
            s.ttl(&format!("{}treestate:900", s.key_prefix(42))),
            Some(None),
            "no TTL"
        );
        // The chain moves under it.
        set_index(&s, 900, &[1u8; 32]);
        lookup_miss(&s, &p, &req).await;
        assert!(s
            .get(&format!("{}treestate:900", s.key_prefix(42)))
            .is_none());
        // By hash: immutable, served without any index.
        let req_h = grpc_block_id(0, &internal);
        let miss = lookup_miss(&s, &p, &req_h).await;
        store(&*s, "testnet", miss, &resp).await;
        assert_eq!(lookup_hit(&s, &p, &req_h).await, resp);
        // A failed response is never stored.
        let miss = lookup_miss(&s, &p, &grpc_block_id(901, &[])).await;
        let failed = bincode::serialize(&InnerResponse {
            status: 200,
            headers: vec![("grpc-status".to_string(), "5".to_string())],
            body: vec![],
        })
        .unwrap();
        store(&*s, "testnet", miss, &failed).await;
        assert!(s
            .get(&format!("{}treestate:901", s.key_prefix(42)))
            .is_none());
    }

    #[tokio::test]
    async fn tip_scoped_entries_change_with_the_tip() {
        let s = Arc::new(MemStore::default());
        let p = path("GetSubtreeRoots");
        let req = frame(&[8, 1, 16, 2]);
        // No tip yet: bypass.
        assert!(matches!(
            lookup(&*s, "testnet", "POST", CT, &p, &req).await,
            CacheLookup::Bypass
        ));
        let tip_a = Tip {
            height: 100,
            hash: vec![0xa; 32],
        };
        let tip_b = Tip {
            height: 101,
            hash: vec![0xb; 32],
        };
        s.tip.set(tip_a.clone());
        let miss = lookup_miss(&s, &p, &req).await;
        assert_eq!(miss.ttl, Some(TIP_SCOPED_TTL_SECS));
        let resp_a = ok_response(b"roots-at-a".to_vec());
        store(&*s, "testnet", miss, &resp_a).await;
        assert_eq!(lookup_hit(&s, &p, &req).await, resp_a);
        // New block: a different key, so a miss; the answer at B is stored separately.
        s.tip.set(tip_b.clone());
        let miss = lookup_miss(&s, &p, &req).await;
        let resp_b = ok_response(b"roots-at-b".to_vec());
        store(&*s, "testnet", miss, &resp_b).await;
        assert_eq!(lookup_hit(&s, &p, &req).await, resp_b);
        assert_eq!(s.keys_with(":tip:").len(), 2);
        // Back at A (a reorg to the old tip): the old answer is still right and still there.
        s.tip.set(tip_a);
        assert_eq!(lookup_hit(&s, &p, &req).await, resp_a);
        // GetLightdInfo shares the mechanism.
        let info = ok_response(frame(&LightdInfoHead { block_height: 100 }.encode_to_vec()));
        let miss = lookup_miss(&s, &path("GetLightdInfo"), &frame(&[])).await;
        store(&*s, "testnet", miss, &info).await;
        assert_eq!(
            lookup_hit(&s, &path("GetLightdInfo"), &frame(&[])).await,
            info
        );
    }

    #[test]
    fn decoded_fields_match_the_vendored_service_proto() {
        use super::vendored_proto::{field_number, SERVICE};
        assert_eq!(field_number(SERVICE, "LightdInfo", "blockHeight"), Some(7));
        assert_eq!(
            LightdInfoHead { block_height: 1 }.encode_to_vec(),
            vec![7 << 3, 1]
        );
        assert_eq!(field_number(SERVICE, "TreeState", "height"), Some(2));
        assert_eq!(field_number(SERVICE, "TreeState", "hash"), Some(3));
        let t = TreeStateHead {
            height: 1,
            hash: "a".to_string(),
        }
        .encode_to_vec();
        assert_eq!(t, vec![2 << 3, 1, (3 << 3) | 2, 1, b'a']);
    }

    #[tokio::test]
    async fn a_stored_tip_scoped_entry_of_another_tip_is_not_served() {
        let s = Arc::new(MemStore::default());
        s.tip.set(Tip {
            height: 700,
            hash: vec![0x11; 32],
        });
        let p = path("GetLightdInfo");
        // An entry under the tip's key with the answer of an instance behind, as an older
        // gateway (without the store check) wrote it.
        let miss = lookup_miss(&s, &p, &frame(&[])).await;
        let poisoned = ok_response(frame(&LightdInfoHead { block_height: 699 }.encode_to_vec()));
        s.put(&miss.key, poisoned);
        let before = crate::health::cache_tip_mismatches("testnet-read", "GetLightdInfo", "lookup");
        match lookup(&*s, "testnet-read", "POST", CT, &p, &frame(&[])).await {
            CacheLookup::Miss(m) => assert_eq!(m.key, miss.key),
            _ => panic!("a mismatching entry is a miss"),
        }
        assert_eq!(s.get(&miss.key), None, "deleted");
        assert_eq!(
            crate::health::cache_tip_mismatches("testnet-read", "GetLightdInfo", "lookup"),
            before + 1
        );
        // The right answer is stored and served again.
        let miss = lookup_miss(&s, &p, &frame(&[])).await;
        let info = ok_response(frame(&LightdInfoHead { block_height: 700 }.encode_to_vec()));
        store(&*s, "testnet", miss, &info).await;
        assert_eq!(lookup_hit(&s, &p, &frame(&[])).await, info);
    }

    #[tokio::test]
    async fn a_tip_scoped_answer_of_another_tip_is_not_cached() {
        let s = Arc::new(MemStore::default());
        // A hash that differs from its reverse, to check both byte orders.
        let hash: Vec<u8> = (0u8..32).collect();
        s.tip.set(Tip {
            height: 500,
            hash: hash.clone(),
        });
        let info = |h: u64| ok_response(frame(&LightdInfoHead { block_height: h }.encode_to_vec()));
        // An instance one block behind answers: not cached, the next request misses again.
        let miss = lookup_miss(&s, &path("GetLightdInfo"), &frame(&[])).await;
        assert_eq!(miss.tip.as_ref().map(|t| t.height), Some(500));
        store(&*s, "testnet", miss, &info(499)).await;
        let miss = lookup_miss(&s, &path("GetLightdInfo"), &frame(&[])).await;
        store(
            &*s,
            "testnet",
            miss,
            &ok_response(b"not a LightdInfo".to_vec()),
        )
        .await;
        let miss = lookup_miss(&s, &path("GetLightdInfo"), &frame(&[])).await;
        store(&*s, "testnet", miss, &info(500)).await;
        assert_eq!(
            lookup_hit(&s, &path("GetLightdInfo"), &frame(&[])).await,
            info(500)
        );
        // A node a block ahead of lightwalletd's tip: still the answer at this tip.
        s.del(s.keys_with(":tip:")).await;
        let miss = lookup_miss(&s, &path("GetLightdInfo"), &frame(&[])).await;
        store(&*s, "testnet", miss, &info(501)).await;
        assert_eq!(
            lookup_hit(&s, &path("GetLightdInfo"), &frame(&[])).await,
            info(501)
        );

        let tree = |h: u64, hash: &[u8]| {
            ok_response(frame(
                &TreeState {
                    network: "test".to_string(),
                    height: h,
                    hash: hex::encode(hash),
                    time: 0,
                    sapling_tree: String::new(),
                }
                .encode_to_vec(),
            ))
        };
        let p = path("GetLatestTreeState");
        // Same height, another fork.
        let miss = lookup_miss(&s, &p, &frame(&[])).await;
        store(&*s, "testnet", miss, &tree(500, &[0xee; 32])).await;
        // The tip's block one height lower.
        let miss = lookup_miss(&s, &p, &frame(&[])).await;
        store(&*s, "testnet", miss, &tree(499, &hash)).await;
        let miss = lookup_miss(&s, &p, &frame(&[])).await;
        // The tip, in RPC display order (reversed).
        let display: Vec<u8> = hash.iter().rev().copied().collect();
        store(&*s, "testnet", miss, &tree(500, &display)).await;
        assert_eq!(lookup_hit(&s, &p, &frame(&[])).await, tree(500, &display));
    }

    #[tokio::test]
    async fn get_block_is_validated_by_its_own_hash() {
        let s = store_with_tip(1000);
        let chain = crate::block_cache::test_support::FakeChain::new(1000);
        let p = path("GetBlock");
        let req = grpc_block_id(990, &[]);
        set_index(&s, 990, &chain.hash_at(990));
        let miss = lookup_miss(&s, &p, &req).await;
        let resp = ok_response(frame(&chain.msg(990)));
        store(&*s, "testnet", miss, &resp).await;
        assert_eq!(lookup_hit(&s, &p, &req).await, resp);
        chain.reorg_from(990, 3);
        set_index(&s, 990, &chain.hash_at(990));
        lookup_miss(&s, &p, &req).await;
    }

    #[tokio::test]
    async fn store_outage_is_a_miss_and_a_dropped_write() {
        let s = store_with_tip(5000);
        s.down.store(true, std::sync::atomic::Ordering::SeqCst);
        let p = path("GetSubtreeRoots");
        let miss = lookup_miss(&s, &p, &frame(&[])).await;
        store(&*s, "testnet", miss, &ok_response(b"x".to_vec())).await;
        lookup_miss(&s, &p, &frame(&[])).await;
        assert!(s.data.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_position_less_answer_from_an_instance_behind_is_not_cached() {
        let network = "testnet-behind";
        let s = store_with_tip(500);
        let req = frame(b"\x0a\x03t1a");
        for rpc in [
            "GetAddressUtxos",
            "GetAddressUtxosStream",
            "GetSubtreeRoots",
        ] {
            let p = path(rpc);
            let before = crate::health::cache_tip_mismatches(network, rpc, "store_behind");
            // The instance that answered is known to be a block behind the key's tip.
            let mut miss = lookup_miss(&s, &p, &req).await;
            miss.backend_tip = Some(499);
            store(&*s, network, miss, &ok_response(b"behind".to_vec())).await;
            lookup_miss(&s, &p, &req).await;
            assert_eq!(
                crate::health::cache_tip_mismatches(network, rpc, "store_behind"),
                before + 1,
                "{rpc}"
            );
            // At (or above) the tip: cached.
            let mut miss = lookup_miss(&s, &p, &req).await;
            miss.backend_tip = Some(500);
            let at_tip = ok_response(b"at-tip".to_vec());
            store(&*s, network, miss, &at_tip).await;
            assert_eq!(lookup_hit(&s, &p, &req).await, at_tip, "{rpc}");
        }
        // The tip of the instance is not known (one address, the switch off): cached as before.
        let p = path("GetAddressUtxos");
        let other = frame(b"\x0a\x03t1b");
        let miss = lookup_miss(&s, &p, &other).await;
        assert_eq!(miss.backend_tip, None);
        let unknown = ok_response(b"unknown".to_vec());
        store(&*s, network, miss, &unknown).await;
        assert_eq!(lookup_hit(&s, &p, &other).await, unknown);
        // An answer that names its own position keeps its own check: a GetLightdInfo at the
        // tip is cached even when the instance's last known tip is lower.
        let info_path = path("GetLightdInfo");
        let mut miss = lookup_miss(&s, &info_path, &frame(&[])).await;
        miss.backend_tip = Some(499);
        let info = ok_response(frame(&LightdInfoHead { block_height: 500 }.encode_to_vec()));
        store(&*s, network, miss, &info).await;
        assert_eq!(lookup_hit(&s, &info_path, &frame(&[])).await, info);
    }

    /// The write path as the gateway builds it: a shared upstream call whose answer carries the
    /// tip of the instance that gave it, and an `on_complete` that sets it on the miss ticket.
    async fn through_flights(s: &Arc<MemStore>, p: &str, req: &[u8], tip: Option<u64>) {
        use crate::singleflight::{OnComplete, RpcFlights, RpcResponse, RpcSource};
        struct Source(Option<u64>);
        impl RpcSource for Source {
            fn call(
                &self,
                _path: String,
                _body: Vec<u8>,
                _request_id: Option<uuid::Uuid>,
            ) -> futures_util::future::BoxFuture<'static, anyhow::Result<RpcResponse>> {
                use crate::chunked_stream::UpFrame;
                let tip = self.0;
                Box::pin(async move {
                    let stream = async_stream::stream! {
                        yield Ok(UpFrame::Data(Bytes::from_static(b"utxos")));
                        yield Ok(UpFrame::Trailers(vec![("grpc-status".to_string(), "0".to_string())]));
                    };
                    Ok(RpcResponse {
                        status: 200,
                        headers: vec![("content-type".to_string(), CT.to_string())],
                        body: Box::pin(stream),
                        backend_tip: tip,
                    })
                })
            }
        }
        let flights = RpcFlights::new(Arc::new(Source(tip)), "testnet".to_string());
        let ticket = lookup_miss(s, p, req).await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let store_ = s.clone();
        let on_complete: OnComplete = on_answer(ticket, move |ticket, resp| {
            tokio::spawn(async move {
                store(
                    &*store_,
                    "testnet-flights",
                    ticket,
                    &bincode::serialize(&resp).unwrap(),
                )
                .await;
                let _ = done.send(());
            });
        });
        let resp = flights
            .call(
                "GetAddressUtxos",
                p,
                req.to_vec(),
                None,
                MAX_CACHEABLE_SIZE,
                Some(on_complete),
            )
            .await
            .unwrap();
        let mut body = resp.body;
        use futures_util::StreamExt;
        while body.next().await.is_some() {}
        wait.await.unwrap();
    }

    #[tokio::test]
    async fn the_backend_tip_of_a_shared_call_reaches_the_cache() {
        let s = store_with_tip(500);
        let p = path("GetAddressUtxos");
        let req = frame(b"\x0a\x03t1c");
        let before = crate::health::cache_tip_mismatches(
            "testnet-flights",
            "GetAddressUtxos",
            "store_behind",
        );
        through_flights(&s, &p, &req, Some(499)).await;
        lookup_miss(&s, &p, &req).await;
        assert_eq!(
            crate::health::cache_tip_mismatches(
                "testnet-flights",
                "GetAddressUtxos",
                "store_behind"
            ),
            before + 1
        );
        through_flights(&s, &p, &req, Some(500)).await;
        lookup_hit(&s, &p, &req).await;
        let other = frame(b"\x0a\x03t1d");
        through_flights(&s, &p, &other, None).await;
        lookup_hit(&s, &p, &other).await;
    }
}

/// Final `GetTransaction` answers in the permanent tier.
#[cfg(test)]
mod permanent_tx_tests {
    use super::*;
    use crate::health::cache_request_count;
    use crate::store::test_support::{MemPermanent, MemStore};
    use crate::store::PermanentStore;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    const CT: &str = "application/grpc";
    const TIP: u64 = 10_000;
    /// Final and inside the index window: the index has it.
    const H: u64 = 9_500;

    #[derive(Clone, PartialEq, prost::Message)]
    struct RawTransaction {
        #[prost(bytes, tag = "1")]
        data: Vec<u8>,
        #[prost(uint64, tag = "2")]
        height: u64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct TxFilter {
        #[prost(bytes, tag = "3")]
        hash: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct CompactTx {
        #[prost(uint64, tag = "1")]
        index: u64,
        #[prost(bytes, tag = "2")]
        txid: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct CompactBlock {
        #[prost(uint64, tag = "2")]
        height: u64,
        #[prost(bytes, tag = "3")]
        hash: Vec<u8>,
        #[prost(bytes, tag = "4")]
        prev_hash: Vec<u8>,
        #[prost(message, repeated, tag = "7")]
        vtx: Vec<CompactTx>,
    }

    fn frame(msg: &[u8]) -> Vec<u8> {
        crate::block_cache::grpc_frame(msg).to_vec()
    }

    fn path() -> String {
        format!("{RPC_PREFIX}GetTransaction")
    }

    fn txid(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    fn request(txid: &[u8]) -> Vec<u8> {
        frame(
            &TxFilter {
                hash: txid.to_vec(),
            }
            .encode_to_vec(),
        )
    }

    /// The backend's answer for a transaction mined at `height`.
    fn answer(height: u64) -> Vec<u8> {
        bincode::serialize(&InnerResponse {
            status: 200,
            headers: vec![
                ("content-type".to_string(), CT.to_string()),
                ("grpc-status".to_string(), "0".to_string()),
            ],
            body: frame(
                &RawTransaction {
                    data: vec![0x55; 300],
                    height,
                }
                .encode_to_vec(),
            ),
        })
        .unwrap()
    }

    fn block_hash(height: u64, fork: u8) -> Vec<u8> {
        let mut h = vec![fork; 32];
        h[..8].copy_from_slice(&height.to_be_bytes());
        h
    }

    /// The permanent tier's unfiltered block at `height` of `fork`, listing `txids`.
    fn put_block(perm: &MemPermanent, net: &str, height: u64, fork: u8, txids: &[Vec<u8>]) {
        let block = CompactBlock {
            height,
            hash: block_hash(height, fork),
            prev_hash: block_hash(height - 1, fork),
            vtx: txids
                .iter()
                .enumerate()
                .map(|(i, t)| CompactTx {
                    index: i as u64,
                    txid: t.clone(),
                })
                .collect(),
        };
        perm.put(&permanent_block_key(net, "", height), block.encode_to_vec());
    }

    fn set_index(s: &MemStore, height: u64, fork: u8) {
        s.put(
            &index_key(&s.chain_prefix(), height),
            block_hash(height, fork),
        );
    }

    /// A gateway at tip `TIP` with `perm` as its permanent tier (floor 1000).
    fn gateway(perm: &Arc<MemPermanent>) -> Arc<MemStore> {
        let s = Arc::new(MemStore::default());
        s.tip.set(Tip {
            height: TIP,
            hash: vec![0xaa; 32],
        });
        assert!(s
            .permanent
            .set((perm.clone() as Arc<dyn PermanentStore>, 1000))
            .is_ok());
        s
    }

    /// A gateway, its permanent tier, and the block of fork 0 at `H` (indexed) listing txid 1.
    fn rig(net: &str) -> (Arc<MemStore>, Arc<MemPermanent>) {
        let perm = Arc::new(MemPermanent::default());
        let s = gateway(&perm);
        put_block(&perm, net, H, 0, &[txid(9), txid(1)]);
        set_index(&s, H, 0);
        (s, perm)
    }

    fn perm_key(net: &str, txid: &[u8]) -> String {
        permanent_tx(net, "POST", CT, &path(), &request(txid))
            .expect("a GetTransaction by txid")
            .key
    }

    async fn look(s: &MemStore, net: &str, txid: &[u8]) -> CacheLookup {
        lookup(s, net, "POST", CT, &path(), &request(txid)).await
    }

    /// A miss, then the backend's `response` stored through the ticket.
    async fn miss_then_store(s: &MemStore, net: &str, txid: &[u8], response: &[u8]) {
        let CacheLookup::Miss(m) = look(s, net, txid).await else {
            panic!("expected a miss");
        };
        store(s, net, m, response).await;
    }

    fn hit(found: CacheLookup) -> Vec<u8> {
        match found {
            CacheLookup::Hit(v) => v,
            CacheLookup::Miss(_) => panic!("unexpected miss"),
            CacheLookup::Bypass => panic!("unexpected bypass"),
        }
    }

    fn is_miss(found: &CacheLookup) -> bool {
        matches!(found, CacheLookup::Miss(_))
    }

    #[tokio::test]
    async fn a_final_transaction_is_written_to_the_permanent_tier() {
        let net = "ptx-written";
        let (s, perm) = rig(net);
        let response = answer(H);
        miss_then_store(&s, net, &txid(1), &response).await;
        let stored = perm.get(&perm_key(net, &txid(1))).expect("written");
        assert_eq!(
            stored,
            Bytes::from(encode_validated(H, &block_hash(H, 0), &response)),
            "the backend's bytes, bound to the block at its height"
        );
        assert_eq!(
            perm.get(&permanent_tx_bytes_key(net)),
            Some(Bytes::from(stored.len().to_string())),
            "counted against the budget"
        );
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_stored"),
            1
        );
        // The cache tier is written as before.
        assert!(matches!(look(&s, net, &txid(1)).await, CacheLookup::Hit(v) if v == response));
        assert_eq!(cache_request_count(net, "GetTransaction", "hit"), 1);
        // The other byte order of the txid in the block is the same transaction.
        let mut reversed = txid(2);
        reversed[0] = 7;
        let mut listed = reversed.clone();
        listed.reverse();
        put_block(&perm, net, H - 1, 0, &[listed]);
        set_index(&s, H - 1, 0);
        miss_then_store(&s, net, &reversed, &answer(H - 1)).await;
        assert!(perm.get(&perm_key(net, &reversed)).is_some());
    }

    #[tokio::test]
    async fn non_final_and_unconfirmed_answers_are_not_written_to_the_permanent_tier() {
        let net = "ptx-not-written";
        let (s, perm) = rig(net);
        // 99 below the tip: not final, cache tier only.
        let near = TIP - 99;
        put_block(&perm, net, near, 0, &[txid(1)]);
        set_index(&s, near, 0);
        miss_then_store(&s, net, &txid(1), &answer(near)).await;
        assert!(perm.get(&perm_key(net, &txid(1))).is_none());
        assert_eq!(cache_request_count(net, "GetTransaction", "not_final"), 1);
        assert!(
            !is_miss(&look(&s, net, &txid(1)).await),
            "cache tier as before"
        );
        // Final, but the block at its height does not list the txid (another chain's answer,
        // or a transaction the unfiltered block leaves out).
        miss_then_store(&s, net, &txid(3), &answer(H)).await;
        // Final, the block lists it, but the index names another block there.
        put_block(&perm, net, H - 2, 0, &[txid(4)]);
        set_index(&s, H - 2, 1);
        miss_then_store(&s, net, &txid(4), &answer(H - 2)).await;
        // Final, inside the index window, with no index entry.
        put_block(&perm, net, H - 3, 0, &[txid(5)]);
        miss_then_store(&s, net, &txid(5), &answer(H - 3)).await;
        // Final, no block entry at its height.
        set_index(&s, H - 4, 0);
        miss_then_store(&s, net, &txid(6), &answer(H - 4)).await;
        // Below the tier's floor.
        miss_then_store(&s, net, &txid(7), &answer(999)).await;
        for t in [3, 4, 5, 6, 7] {
            assert!(perm.get(&perm_key(net, &txid(t))).is_none(), "txid {t}");
        }
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_unconfirmed"),
            4
        );
        assert_eq!(cache_request_count(net, "GetTransaction", "not_final"), 2);
        // No fresh tip: finality is never guessed.
        put_block(&perm, net, H - 5, 0, &[txid(8)]);
        set_index(&s, H - 5, 0);
        s.tip.clear();
        miss_then_store(&s, net, &txid(8), &answer(H - 5)).await;
        assert!(perm.get(&perm_key(net, &txid(8))).is_none());
        assert_eq!(perm.writes.load(Ordering::SeqCst), 0, "nothing was written");
    }

    /// Only the canonical form of a request by txid has a permanent entry, so one transaction
    /// cannot take the budget many times over.
    #[tokio::test]
    async fn only_the_canonical_request_is_kept_in_the_permanent_tier() {
        let net = "ptx-canonical";
        let (s, perm) = rig(net);
        let canonical = request(&txid(1));
        let with_index = frame(&[grpc_message(&canonical).unwrap(), &[0x10, 0x01]].concat());
        let with_block = frame(&[&[0x0a, 0x00][..], grpc_message(&canonical).unwrap()].concat());
        for (ct, body) in [
            (CT, with_index),
            (CT, with_block),
            ("application/grpc+proto", canonical.clone()),
        ] {
            let CacheLookup::Miss(m) = lookup(&*s, net, "POST", ct, &path(), &body).await else {
                panic!("expected a miss");
            };
            assert!(m.permanent.is_none());
            store(&*s, net, m, &answer(H)).await;
        }
        assert_eq!(perm.writes.load(Ordering::SeqCst), 0, "nothing written");
        // A byte after the frame is not the canonical form either.
        let trailing = [&canonical[..], &[0]].concat();
        assert!(permanent_tx(net, "POST", CT, &path(), &trailing).is_none());
        // A content type parameter or another case is the same form, with the same key.
        for ct in ["application/grpc; charset=utf-8", "Application/GRPC"] {
            let CacheLookup::Miss(m) = lookup(&*s, net, "POST", ct, &path(), &canonical).await
            else {
                panic!("expected a miss");
            };
            assert_eq!(m.permanent.expect("canonical").key, perm_key(net, &txid(1)));
        }
    }

    #[tokio::test]
    async fn a_mempool_answer_is_not_kept_in_the_permanent_tier() {
        let net = "ptx-mempool";
        let (s, perm) = rig(net);
        for height in [0, u64::MAX] {
            miss_then_store(&s, net, &txid(1), &answer(height)).await;
        }
        assert_eq!(perm.len(), 1, "only the block");
        assert_eq!(perm.writes.load(Ordering::SeqCst), 0);
        assert_eq!(
            cache_request_count(net, "GetTransaction", "not_positioned"),
            2
        );
    }

    #[tokio::test]
    async fn a_cache_miss_is_served_from_the_permanent_tier() {
        let net = "ptx-read";
        let (writer, perm) = rig(net);
        let response = answer(H);
        miss_then_store(&writer, net, &txid(1), &response).await;
        // A gateway with an empty cache tier that reads the same store (or a replica of it).
        let reader = gateway(&perm);
        set_index(&reader, H, 0);
        perm.replica.store(true, Ordering::SeqCst);
        assert_eq!(hit(look(&reader, net, &txid(1)).await), response);
        assert_eq!(
            cache_request_count(net, "GetTransaction", "permanent_hit"),
            1
        );
        assert_eq!(
            cache_request_count(net, "GetTransaction", "miss"),
            1,
            "the writer's"
        );
        // Without an index entry at its height (an evicted key): not served inside the index
        // window, where the block alone does not vouch for it ...
        let cold = gateway(&perm);
        assert!(is_miss(&look(&cold, net, &txid(1)).await));
        // ... and served below it, as the cache tier trusts it there.
        perm.replica.store(false, Ordering::SeqCst);
        let deep = TIP - INDEX_WINDOW - 1;
        put_block(&perm, net, deep, 0, &[txid(3)]);
        miss_then_store(&writer, net, &txid(3), &answer(deep)).await;
        assert!(
            perm.get(&perm_key(net, &txid(3))).is_some(),
            "written below the window"
        );
        perm.replica.store(true, Ordering::SeqCst);
        assert_eq!(hit(look(&cold, net, &txid(3)).await), answer(deep));
        // A tip that went back below its finality, in a process that never saw it final: not
        // served from there.
        let behind = Arc::new(MemStore::default());
        behind.tip.set(Tip {
            height: H + 50,
            hash: vec![0xbb; 32],
        });
        let _ = behind
            .permanent
            .set((perm.clone() as Arc<dyn PermanentStore>, 1000));
        set_index(&behind, H, 0);
        assert!(is_miss(&look(&behind, net, &txid(1)).await));
        // An entry whose answer is not positioned at its height is not served either.
        let odd = perm_key(net, &txid(2));
        perm.put(&odd, encode_validated(H, &block_hash(H, 0), &answer(H + 1)));
        assert!(is_miss(&look(&reader, net, &txid(2)).await));
        // Below the tier's floor: not served.
        let low = perm_key(net, &txid(4));
        put_block(&perm, net, 999, 0, &[txid(4)]);
        set_index(&reader, 999, 0);
        perm.put(
            &low,
            encode_validated(999, &block_hash(999, 0), &answer(999)),
        );
        assert!(is_miss(&look(&reader, net, &txid(4)).await));
        assert_eq!(
            perm.writes.load(Ordering::SeqCst),
            4,
            "the writer's two reservations and sets"
        );
    }

    /// In one process: a tip that went back but stays above the height's finality against the
    /// highest tip seen still serves it; a tip below the height itself does not.
    #[tokio::test]
    async fn a_tip_below_the_height_is_not_served_from_the_permanent_tier() {
        let net = "ptx-tip-back";
        let (s, perm) = rig(net);
        miss_then_store(&s, net, &txid(1), &answer(H)).await;
        let g = gateway(&perm);
        set_index(&g, H, 0);
        g.tip.set(Tip {
            height: H + 50,
            hash: vec![0xcc; 32],
        });
        assert!(
            !is_miss(&look(&g, net, &txid(1)).await),
            "final against the highest tip"
        );
        g.tip.set(Tip {
            height: H - 1,
            hash: vec![0xdd; 32],
        });
        assert!(is_miss(&look(&g, net, &txid(1)).await), "above the tip");
    }

    /// A permanent tier that does not answer delays a miss by at most the read timeout.
    #[tokio::test(start_paused = true)]
    async fn a_permanent_tier_that_does_not_answer_is_a_miss_in_time() {
        let net = "ptx-slow";
        let (s, perm) = rig(net);
        *perm.slow_mget.lock().unwrap() = Some(std::time::Duration::from_secs(30));
        let started = tokio::time::Instant::now();
        assert!(is_miss(&look(&s, net, &txid(1)).await));
        assert!(
            started.elapsed() <= PERMANENT_TX_READ_TIMEOUT + std::time::Duration::from_millis(50)
        );
    }

    #[test]
    fn promotions_are_tried_once_per_key_and_a_few_at_a_time() {
        let gate = PromotionGate::new(1);
        let first = gate.admit("a").expect("a permit");
        assert!(gate.admit("a").is_none(), "tried already");
        assert!(gate.admit("b").is_none(), "no permit free");
        drop(first);
        assert!(gate.admit("b").is_some(), "not marked tried while skipped");
        assert!(gate.admit("a").is_none());
    }

    #[tokio::test]
    async fn a_replica_never_writes() {
        let net = "ptx-replica";
        let (s, perm) = rig(net);
        perm.replica.store(true, Ordering::SeqCst);
        miss_then_store(&s, net, &txid(1), &answer(H)).await;
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_read_only"),
            1
        );
        // The cache tier has it: a hit, and nothing to promote on a replica.
        let (found, promotion) =
            lookup_promoting(&*s, net, "POST", CT, &path(), &request(&txid(1))).await;
        assert!(matches!(found, CacheLookup::Hit(_)));
        assert!(promotion.is_none());
        // An entry of a replaced block is not served and not deleted there.
        let stale = perm_key(net, &txid(2));
        perm.put(&stale, encode_validated(H, &block_hash(H, 1), &answer(H)));
        assert!(is_miss(&look(&s, net, &txid(2)).await));
        assert!(perm.get(&stale).is_some());
        assert_eq!(
            perm.writes.load(Ordering::SeqCst),
            0,
            "no write was even tried"
        );
        assert!(perm.del_sizes.lock().unwrap().is_empty());
    }

    /// The repair replaces the permanent block and rewrites the index of a height that belonged
    /// to another chain: the transactions bound to the old block stop being served, a store that
    /// takes writes deletes them, and the next answer is stored bound to the new block.
    #[tokio::test]
    async fn a_repaired_height_stops_serving_its_transactions() {
        let net = "ptx-repair";
        let (s, perm) = rig(net);
        miss_then_store(&s, net, &txid(1), &answer(H)).await;
        let key = perm_key(net, &txid(1));
        let reader = gateway(&perm);
        set_index(&reader, H, 0);
        assert!(!is_miss(&look(&reader, net, &txid(1)).await), "served");
        // A block replaced while the index still names the old one: not served, and kept, as
        // the two disagree.
        put_block(&perm, net, H, 1, &[txid(1)]);
        assert!(is_miss(&look(&reader, net, &txid(1)).await));
        assert!(
            perm.get(&key).is_some(),
            "the block and the index disagree: kept"
        );
        put_block(&perm, net, H, 0, &[txid(9), txid(1)]);
        // The repair writes the cache Redis first: index rewritten, block not yet replaced.
        set_index(&reader, H, 1);
        assert!(is_miss(&look(&reader, net, &txid(1)).await));
        assert!(
            perm.get(&key).is_some(),
            "the block and the index disagree: kept"
        );
        // Then the permanent block (here the new block lists the transaction too).
        put_block(&perm, net, H, 1, &[txid(1)]);
        perm.replica.store(true, Ordering::SeqCst);
        assert!(is_miss(&look(&reader, net, &txid(1)).await));
        assert!(perm.get(&key).is_some(), "a replica deletes nothing");
        perm.replica.store(false, Ordering::SeqCst);
        let found = look(&reader, net, &txid(1)).await;
        assert!(
            perm.get(&key).is_none(),
            "deleted by a store that takes writes"
        );
        assert!(
            cache_request_count(net, "GetTransaction", "permanent_stale") >= 4,
            "counted"
        );
        let CacheLookup::Miss(m) = found else {
            panic!("expected a miss");
        };
        let response = answer(H);
        store(&*reader, net, m, &response).await;
        assert_eq!(
            perm.get(&key),
            Some(Bytes::from(encode_validated(
                H,
                &block_hash(H, 1),
                &response
            ))),
            "bound to the new block"
        );
        let fresh = gateway(&perm);
        set_index(&fresh, H, 1);
        assert_eq!(hit(look(&fresh, net, &txid(1)).await), response);
    }

    #[tokio::test]
    async fn a_final_answer_found_in_the_cache_tier_is_promoted() {
        let net = "ptx-promote";
        let perm = Arc::new(MemPermanent::default());
        // Stored by a gateway before the permanent tier took transactions.
        let s = Arc::new(MemStore::default());
        s.tip.set(Tip {
            height: TIP,
            hash: vec![0xaa; 32],
        });
        set_index(&s, H, 0);
        put_block(&perm, net, H, 0, &[txid(1)]);
        let response = answer(H);
        miss_then_store(&s, net, &txid(1), &response).await;
        assert!(s
            .permanent
            .set((perm.clone() as Arc<dyn PermanentStore>, 1000))
            .is_ok());
        let (found, promotion) =
            lookup_promoting(&*s, net, "POST", CT, &path(), &request(&txid(1))).await;
        assert_eq!(hit(found), response);
        promote(&*s, net, promotion.expect("a final hit"), &response).await;
        assert_eq!(
            perm.get(&perm_key(net, &txid(1))),
            Some(Bytes::from(encode_validated(
                H,
                &block_hash(H, 0),
                &response
            )))
        );
        assert_eq!(
            cache_request_count(net, "GetTransaction", "permanent_promoted"),
            1
        );
        // Once there, a later hit copies nothing again.
        let writes = perm.writes.load(Ordering::SeqCst);
        let (_, again) = lookup_promoting(&*s, net, "POST", CT, &path(), &request(&txid(1))).await;
        promote(&*s, net, again.expect("a final hit"), &response).await;
        assert_eq!(perm.writes.load(Ordering::SeqCst), writes);
    }

    #[tokio::test]
    async fn the_permanent_tier_takes_no_transactions_past_its_budget() {
        let net = "ptx-budget";
        let (s, perm) = rig(net);
        perm.put(
            &permanent_tx_bytes_key(net),
            (PERMANENT_TX_BUDGET_BYTES - 10).to_string(),
        );
        miss_then_store(&s, net, &txid(1), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(1))).is_none());
        assert_eq!(cache_request_count(net, "GetTransaction", "final_full"), 1);
        assert_eq!(
            perm.get(&permanent_tx_bytes_key(net)),
            Some(Bytes::from((PERMANENT_TX_BUDGET_BYTES - 10).to_string())),
            "the reservation was returned"
        );
        // An unreadable counter is spent too.
        perm.put(&permanent_tx_bytes_key(net), "x");
        miss_then_store(&s, net, &txid(9), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(9))).is_none());
        assert_eq!(cache_request_count(net, "GetTransaction", "final_full"), 2);
        // A reservation without an answer writes nothing.
        perm.remove(&permanent_tx_bytes_key(net));
        perm.fail_incr.store(true, Ordering::SeqCst);
        let s = gateway(&perm);
        set_index(&s, H, 0);
        miss_then_store(&s, net, &txid(9), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(9))).is_none());
        assert_eq!(cache_request_count(net, "GetTransaction", "final_error"), 1);
        // A reservation that the `SET NX` then does not use is returned.
        perm.fail_incr.store(false, Ordering::SeqCst);
        perm.put(&perm_key(net, &txid(9)), "there");
        let s = gateway(&perm);
        set_index(&s, H, 0);
        miss_then_store(&s, net, &txid(9), &answer(H)).await;
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_present"),
            1
        );
        assert_eq!(
            perm.get(&permanent_tx_bytes_key(net)),
            Some(Bytes::from("0")),
            "returned"
        );
        // A `SET NX` without an answer may have written: its reservation is kept.
        perm.remove(&perm_key(net, &txid(9)));
        perm.set_nx_unanswered.store(true, Ordering::SeqCst);
        let s = gateway(&perm);
        set_index(&s, H, 0);
        miss_then_store(&s, net, &txid(9), &answer(H)).await;
        let stored = perm.get(&perm_key(net, &txid(9))).expect("applied");
        assert_eq!(cache_request_count(net, "GetTransaction", "final_error"), 2);
        assert_eq!(
            perm.get(&permanent_tx_bytes_key(net)),
            Some(Bytes::from(stored.len().to_string())),
            "kept"
        );
        // A counter below 0 (a refund after an operator deleted it) still takes writes.
        perm.set_nx_unanswered.store(false, Ordering::SeqCst);
        perm.put(&permanent_tx_bytes_key(net), "-5");
        miss_then_store(&s, net, &txid(1), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(1))).is_some());
    }

    /// The light client server behind a hub: `GetTransaction` answers a RawTransaction at
    /// `tx_height` (`answer`'s bytes), `GetBlockRange` the block kept in `blocks` for the
    /// requested height. Records each call's path and body.
    #[derive(Default)]
    struct Upstream {
        tx_height: std::sync::Mutex<Option<u64>>,
        blocks: std::sync::Mutex<std::collections::HashMap<u64, Vec<u8>>>,
        calls: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
        fail: std::sync::atomic::AtomicBool,
        /// Run once at the next listing call (a repair while the listing is fetched).
        on_listing: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Upstream {
        fn calls_to(&self, rpc: &str) -> Vec<Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _)| p.ends_with(rpc))
                .map(|(_, b)| b.clone())
                .collect()
        }

        /// The transparent listing at `height` of `fork`, listing `txids`.
        fn list(&self, height: u64, fork: u8, txids: &[Vec<u8>]) {
            let block = CompactBlock {
                height,
                hash: block_hash(height, fork),
                prev_hash: block_hash(height - 1, fork),
                vtx: txids
                    .iter()
                    .enumerate()
                    .map(|(i, t)| CompactTx {
                        index: i as u64,
                        txid: t.clone(),
                    })
                    .collect(),
            };
            self.blocks
                .lock()
                .unwrap()
                .insert(height, block.encode_to_vec());
        }
    }

    impl crate::singleflight::RpcSource for Upstream {
        fn call(
            &self,
            path: String,
            body: Vec<u8>,
            _request_id: Option<uuid::Uuid>,
        ) -> futures_util::future::BoxFuture<
            'static,
            anyhow::Result<crate::singleflight::RpcResponse>,
        > {
            self.calls
                .lock()
                .unwrap()
                .push((path.clone(), body.clone()));
            let msg = if self.fail.load(Ordering::SeqCst) {
                None
            } else if path.ends_with("GetTransaction") {
                self.tx_height.lock().unwrap().map(|height| {
                    RawTransaction {
                        data: vec![0x55; 300],
                        height,
                    }
                    .encode_to_vec()
                })
            } else {
                if let Some(f) = self.on_listing.lock().unwrap().take() {
                    f();
                }
                let range = PoolBlockRange::decode(grpc_message(&body).unwrap()).unwrap();
                let height = range.start.unwrap().height;
                self.blocks.lock().unwrap().get(&height).cloned()
            };
            Box::pin(async move {
                let Some(msg) = msg else {
                    anyhow::bail!("unavailable");
                };
                let stream = async_stream::stream! {
                    yield Ok(UpFrame::Data(Bytes::from(frame(&msg))));
                    yield Ok(UpFrame::Trailers(vec![("grpc-status".to_string(), "0".to_string())]));
                };
                Ok(crate::singleflight::RpcResponse {
                    status: 200,
                    headers: vec![("content-type".to_string(), CT.to_string())],
                    body: Box::pin(stream),
                    backend_tip: None,
                })
            })
        }
    }

    /// A server that answers every call with `grpc-status 14`.
    struct ErrorUpstream;

    impl crate::singleflight::RpcSource for ErrorUpstream {
        fn call(
            &self,
            _path: String,
            _body: Vec<u8>,
            _request_id: Option<uuid::Uuid>,
        ) -> futures_util::future::BoxFuture<
            'static,
            anyhow::Result<crate::singleflight::RpcResponse>,
        > {
            Box::pin(async move {
                let stream = async_stream::stream! {
                    yield Ok(UpFrame::Trailers(vec![("grpc-status".to_string(), "14".to_string())]));
                };
                Ok(crate::singleflight::RpcResponse {
                    status: 200,
                    headers: vec![("content-type".to_string(), CT.to_string())],
                    body: Box::pin(stream),
                    backend_tip: None,
                })
            })
        }
    }

    /// `rig` whose store confirms transparent transactions through `upstream` (`permits` fetches
    /// at once).
    fn transparent_rig(
        net: &str,
        permits: usize,
    ) -> (Arc<MemStore>, Arc<MemPermanent>, Arc<Upstream>) {
        let (s, perm) = rig(net);
        let upstream = Arc::new(Upstream::default());
        let flights = Arc::new(RpcFlights::new(upstream.clone(), net.to_string()));
        assert!(s
            .tx_listings
            .set(Arc::new(TxListings::with_permits(flights, permits)))
            .is_ok());
        (s, perm, upstream)
    }

    /// Another gateway of the same process (its listings) on the same tier, with an empty
    /// cache tier and the index naming `fork` at `H`.
    fn sibling(s: &MemStore, perm: &Arc<MemPermanent>, fork: u8) -> Arc<MemStore> {
        let g = gateway(perm);
        set_index(&g, H, fork);
        assert!(g
            .tx_listings
            .set(s.tx_listings.get().expect("listings").clone())
            .is_ok());
        g
    }

    #[test]
    fn the_listing_request_names_one_height_and_the_transparent_pool() {
        let body = transparent_listing_body(H);
        let range = PoolBlockRange::decode(grpc_message(&body).unwrap()).unwrap();
        assert_eq!(range.start.unwrap().height, H);
        assert_eq!(range.end.unwrap().height, H);
        assert_eq!(range.pool_types, vec![POOL_TRANSPARENT]);
        // The field numbers and the enum value of the vendored protocol.
        use super::vendored_proto::{field_number, SERVICE};
        assert_eq!(field_number(SERVICE, "BlockRange", "start"), Some(1));
        assert_eq!(field_number(SERVICE, "BlockRange", "end"), Some(2));
        assert_eq!(field_number(SERVICE, "BlockRange", "poolTypes"), Some(3));
        assert!(SERVICE.contains(&format!("TRANSPARENT = {POOL_TRANSPARENT};")));
    }

    /// A final transaction the unfiltered block leaves out is written once the transparent
    /// listing of that same block lists it, bound to that block; the listing of a block is
    /// fetched once for all its transactions.
    #[tokio::test]
    async fn a_transparent_transaction_is_confirmed_by_the_listing_of_its_block() {
        let net = "ptx-transparent";
        let (s, perm, upstream) = transparent_rig(net, 2);
        upstream.list(H, 0, &[txid(9), txid(5), txid(6)]);
        let response = answer(H);
        miss_then_store(&s, net, &txid(5), &response).await;
        assert_eq!(
            perm.get(&perm_key(net, &txid(5))),
            Some(Bytes::from(encode_validated(
                H,
                &block_hash(H, 0),
                &response
            ))),
            "bound to the tier's block"
        );
        assert_eq!(
            upstream.calls_to("GetBlockRange"),
            vec![transparent_listing_body(H)]
        );
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_stored"),
            1
        );
        // Another transaction of the same block: no second call. One it does not list either.
        miss_then_store(&s, net, &txid(6), &answer(H)).await;
        miss_then_store(&s, net, &txid(7), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(6))).is_some());
        assert!(perm.get(&perm_key(net, &txid(7))).is_none());
        assert_eq!(upstream.calls_to("GetBlockRange").len(), 1);
        assert_eq!(crate::health::permanent_tx_listing_count(net, "listed"), 2);
        assert_eq!(
            crate::health::permanent_tx_listing_count(net, "not_listed"),
            1
        );
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_unconfirmed"),
            1
        );
        // A shielded transaction the unfiltered block lists needs no listing.
        miss_then_store(&s, net, &txid(1), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(1))).is_some());
        assert_eq!(upstream.calls_to("GetBlockRange").len(), 1);
        // Served like any permanent entry from a replica's gateway.
        let reader = gateway(&perm);
        set_index(&reader, H, 0);
        perm.replica.store(true, Ordering::SeqCst);
        assert_eq!(hit(look(&reader, net, &txid(5)).await), response);
    }

    /// A listing of another block at that height (a server on another chain) confirms nothing
    /// and is not kept; no listing is fetched where the other checks already fail.
    #[tokio::test]
    async fn a_listing_of_another_block_confirms_nothing() {
        let net = "ptx-transparent-fork";
        let (s, perm, upstream) = transparent_rig(net, 2);
        upstream.list(H, 1, &[txid(5)]);
        miss_then_store(&s, net, &txid(5), &answer(H)).await;
        miss_then_store(&sibling(&s, &perm, 0), net, &txid(5), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(5))).is_none());
        assert_eq!(
            crate::health::permanent_tx_listing_count(net, "other_block"),
            2
        );
        assert_eq!(upstream.calls_to("GetBlockRange").len(), 2, "not kept");
        // The index names another block, there is no index entry inside the window, no block,
        // not final, a replica: no listing is asked for.
        upstream.list(H - 2, 0, &[txid(4)]);
        put_block(&perm, net, H - 2, 0, &[]);
        set_index(&s, H - 2, 1);
        miss_then_store(&s, net, &txid(4), &answer(H - 2)).await;
        put_block(&perm, net, H - 3, 0, &[]);
        upstream.list(H - 3, 0, &[txid(10)]);
        miss_then_store(&s, net, &txid(10), &answer(H - 3)).await;
        set_index(&s, H - 4, 0);
        upstream.list(H - 4, 0, &[txid(11)]);
        miss_then_store(&s, net, &txid(11), &answer(H - 4)).await;
        let near = TIP - 99;
        put_block(&perm, net, near, 0, &[]);
        set_index(&s, near, 0);
        upstream.list(near, 0, &[txid(12)]);
        miss_then_store(&s, net, &txid(12), &answer(near)).await;
        perm.replica.store(true, Ordering::SeqCst);
        miss_then_store(&s, net, &txid(8), &answer(H)).await;
        assert_eq!(upstream.calls_to("GetBlockRange").len(), 2);
        for t in [4, 8, 10, 11, 12] {
            assert!(perm.get(&perm_key(net, &txid(t))).is_none(), "txid {t}");
        }
    }

    /// The repair replaces the block at a height: a transparent entry bound to the old block
    /// stops being served and is deleted like a shielded one, and the next answer is confirmed
    /// against the listing of the new block (the kept listing of the old one does not count).
    #[tokio::test]
    async fn a_repaired_height_confirms_against_the_new_block() {
        let net = "ptx-transparent-repair";
        let (s, perm, upstream) = transparent_rig(net, 2);
        upstream.list(H, 0, &[txid(5)]);
        miss_then_store(&s, net, &txid(5), &answer(H)).await;
        let key = perm_key(net, &txid(5));
        assert!(perm.get(&key).is_some());
        put_block(&perm, net, H, 1, &[txid(1)]);
        let reader = gateway(&perm);
        set_index(&reader, H, 1);
        let CacheLookup::Miss(m) = look(&reader, net, &txid(5)).await else {
            panic!("a stale entry is not served");
        };
        assert!(perm.get(&key).is_none(), "deleted, block and index agree");
        // The server has not moved yet: its listing is of the old block, and the listing kept
        // in this process names the old block too.
        let g = sibling(&s, &perm, 1);
        store(&*g, net, m, &answer(H)).await;
        assert!(perm.get(&key).is_none());
        upstream.list(H, 1, &[txid(5)]);
        miss_then_store(&sibling(&s, &perm, 1), net, &txid(5), &answer(H)).await;
        assert_eq!(
            perm.get(&key),
            Some(Bytes::from(encode_validated(
                H,
                &block_hash(H, 1),
                &answer(H)
            ))),
            "bound to the new block"
        );
    }

    /// A repair that replaces the block while its listing is fetched: the listing confirmed the
    /// old block, and nothing is written bound to it.
    #[tokio::test]
    async fn a_repair_during_the_listing_writes_nothing() {
        let net = "ptx-transparent-race";
        let (s, perm, upstream) = transparent_rig(net, 2);
        upstream.list(H, 0, &[txid(5)]);
        let p = perm.clone();
        *upstream.on_listing.lock().unwrap() = Some(Box::new(move || {
            put_block(&p, "ptx-transparent-race", H, 1, &[txid(1)]);
        }));
        miss_then_store(&s, net, &txid(5), &answer(H)).await;
        assert_eq!(crate::health::permanent_tx_listing_count(net, "listed"), 1);
        assert!(perm.get(&perm_key(net, &txid(5))).is_none());
        assert_eq!(perm.writes.load(Ordering::SeqCst), 0, "nothing reserved");
        assert_eq!(
            cache_request_count(net, "GetTransaction", "final_unconfirmed"),
            1
        );
    }

    /// Fetches beyond the permits are skipped, a failed fetch confirms nothing, and neither
    /// is kept.
    #[tokio::test]
    async fn listings_are_bounded_and_fail_open() {
        let net = "ptx-transparent-bounded";
        let (s, perm, upstream) = transparent_rig(net, 1);
        // Its one permit is taken: the write path of an answer does not wait for it.
        let held = s
            .tx_listings
            .get()
            .unwrap()
            .permits
            .clone()
            .try_acquire_owned();
        assert!(held.is_ok());
        upstream.list(H, 0, &[txid(5)]);
        miss_then_store(&s, net, &txid(5), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(5))).is_none());
        assert_eq!(crate::health::permanent_tx_listing_count(net, "busy"), 1);
        assert!(upstream.calls_to("GetBlockRange").is_empty());
        let (s, perm, upstream) = transparent_rig("ptx-transparent-failed", 1);
        let net = "ptx-transparent-failed";
        upstream.fail.store(true, Ordering::SeqCst);
        upstream.list(H, 0, &[txid(5)]);
        miss_then_store(&s, net, &txid(5), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(5))).is_none());
        assert_eq!(crate::health::permanent_tx_listing_count(net, "failed"), 1);
        // A promotion whose listing gave no verdict says so, so its key may be tried again.
        let (found, promotion) =
            lookup_promoting(&*s, net, "POST", CT, &path(), &request(&txid(5))).await;
        let response = hit(found);
        assert!(promote(&*s, net, promotion.expect("a final hit"), &response).await);
        let gate = PromotionGate::new(1);
        drop(gate.admit("k").expect("a permit"));
        assert!(gate.admit("k").is_none());
        gate.retry_later("k");
        assert!(gate.admit("k").is_none(), "not at once");
        gate.retry_from("k", std::time::Instant::now());
        assert!(gate.admit("k").is_some(), "once the delay passed");
        assert!(gate.admit("k").is_none(), "tried again");
        // A delay set for a key the set no longer holds (started again meanwhile) holds too.
        gate.retry_later("unknown");
        assert!(gate.admit("unknown").is_none());
        // Starting again keeps the running delays.
        let gate = PromotionGate::new(1);
        gate.retry_later("cooling");
        for i in 0..PROMOTION_TRIED_KEYS {
            drop(gate.admit(&format!("k{i}")).expect("a permit"));
        }
        assert!(gate.tried.lock().contains_key("cooling"));
        drop(gate.admit("one more").expect("a permit"));
        assert!(gate.admit("cooling").is_none(), "still delayed");
        assert_eq!(
            gate.tried.lock().len(),
            3,
            "cooling, the last of the loop, one more"
        );
        // Full of running delays: a new key is not admitted, and no delay is dropped.
        let gate = PromotionGate::new(1);
        for i in 0..PROMOTION_TRIED_KEYS {
            gate.retry_later(&format!("d{i}"));
        }
        assert!(gate.admit("new").is_none());
        assert!(gate.admit("d0").is_none());
        assert_eq!(gate.tried.lock().len(), PROMOTION_TRIED_KEYS);
        assert_eq!(
            gate.permits.available_permits(),
            1,
            "the permit was released"
        );
        upstream.fail.store(false, Ordering::SeqCst);
        miss_then_store(&sibling(&s, &perm, 0), net, &txid(5), &answer(H)).await;
        assert!(perm.get(&perm_key(net, &txid(5))).is_some(), "asked again");
    }

    #[test]
    fn the_memory_of_listings_is_bounded() {
        let flights = Arc::new(RpcFlights::new(
            Arc::new(Upstream::default()),
            "ptx-memo".to_string(),
        ));
        let l = TxListings::new(flights);
        for h in 0..(TX_LISTING_HEIGHTS as u64 + 10) {
            l.remember(h, &block_hash(h, 0), vec![[1; 32]]);
        }
        assert!(
            l.remembered(0, &block_hash(0, 0)).is_none(),
            "the oldest dropped"
        );
        let last = TX_LISTING_HEIGHTS as u64 + 9;
        assert!(l.remembered(last, &block_hash(last, 0)).is_some());
        assert!(
            l.remembered(last, &block_hash(last, 1)).is_none(),
            "another block"
        );
        assert_eq!(l.memo.lock().by_height.len(), TX_LISTING_HEIGHTS);
        assert_eq!(l.memo.lock().order.len(), TX_LISTING_HEIGHTS);
        assert_eq!(l.memo.lock().txids, TX_LISTING_HEIGHTS);
        // By txids too: a large listing drops the oldest ones, a listing past the cap alone is
        // not kept, and a listing replaced at its height is counted once.
        l.remember(
            1_000,
            &block_hash(1_000, 0),
            vec![[2; 32]; TX_LISTING_TXIDS - 3],
        );
        assert_eq!(l.memo.lock().txids, TX_LISTING_TXIDS);
        assert_eq!(l.memo.lock().by_height.len(), 4);
        l.remember(
            1_001,
            &block_hash(1_001, 0),
            vec![[3; 32]; TX_LISTING_TXIDS + 1],
        );
        assert!(l.remembered(1_001, &block_hash(1_001, 0)).is_none());
        l.remember(1_000, &block_hash(1_000, 1), vec![[4; 32]; 5]);
        assert!(l.remembered(1_000, &block_hash(1_000, 1)).is_some());
        let memo = l.memo.lock();
        assert_eq!(
            memo.txids,
            memo.by_height.values().map(|(_, t)| t.len()).sum::<usize>()
        );
        assert_eq!(memo.order.len(), memo.by_height.len());
    }

    /// A read-only tier's gateway gets the transaction back from `store`, to name it to the
    /// hub; a store that takes writes, or an answer that is not final, gives none.
    #[tokio::test]
    async fn a_replica_returns_the_final_transaction_it_could_not_store() {
        let net = "ptx-hint";
        let (s, perm) = rig(net);
        let ticket = |s: &Arc<MemStore>, t: u8| {
            let s = s.clone();
            async move {
                match look(&s, net, &txid(t)).await {
                    CacheLookup::Miss(m) => m,
                    _ => panic!("expected a miss"),
                }
            }
        };
        assert_eq!(store(&*s, net, ticket(&s, 1).await, &answer(H)).await, None);
        perm.replica.store(true, Ordering::SeqCst);
        assert_eq!(
            store(&*s, net, ticket(&s, 2).await, &answer(H)).await,
            Some(FinalTxHint([2; 32]))
        );
        assert_eq!(
            store(&*s, net, ticket(&s, 3).await, &answer(TIP - 10)).await,
            None,
            "not final"
        );
        assert_eq!(format!("{:?}", FinalTxHint([2; 32])), "FinalTxHint(..)");
    }

    /// The hub stores a hinted transaction from its own upstream through every check of the
    /// permanent tier, a transparent one included; once there, nothing more is fetched.
    #[tokio::test]
    async fn the_hub_fills_a_hinted_transaction_from_its_own_upstream() {
        let net = "ptx-fill";
        let (s, perm, upstream) = transparent_rig(net, 2);
        let flights = RpcFlights::new(upstream.clone(), net.to_string());
        let t = |n: u8| -> [u8; 32] { txid(n).try_into().unwrap() };
        *upstream.tx_height.lock().unwrap() = Some(H);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(1)).await, "stored");
        assert_eq!(
            perm.get(&perm_key(net, &txid(1))),
            Some(Bytes::from(encode_validated(
                H,
                &block_hash(H, 0),
                &answer(H)
            ))),
            "this gateway's own answer, bound to the block"
        );
        assert_eq!(
            upstream.calls_to("GetTransaction"),
            vec![request(&txid(1))],
            "the canonical request"
        );
        assert!(
            matches!(look(&s, net, &txid(1)).await, CacheLookup::Hit(v) if v == answer(H)),
            "the cache tier has it too"
        );
        assert_eq!(fill_hinted(&*s, &flights, net, &t(1)).await, "present");
        assert_eq!(upstream.calls_to("GetTransaction").len(), 1);
        // Transparent: confirmed with the listing.
        upstream.list(H, 0, &[txid(5)]);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(5)).await, "stored");
        assert_eq!(fill_hinted(&*s, &flights, net, &t(6)).await, "unconfirmed");
        // A current answer in the cache tier is copied without an upstream call.
        let calls = upstream.calls_to("GetTransaction").len();
        perm.remove(&perm_key(net, &txid(1)));
        assert_eq!(fill_hinted(&*s, &flights, net, &t(1)).await, "stored");
        assert_eq!(upstream.calls_to("GetTransaction").len(), calls);
        // An entry bound to a block the repair replaced (block and index agree on the new one)
        // is deleted and filled again, bound to the new block; one the block and the index
        // disagree about is kept.
        put_block(&perm, net, H, 1, &[txid(1)]);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(1)).await, "kept");
        assert!(perm.get(&perm_key(net, &txid(1))).is_some());
        set_index(&s, H, 1);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(1)).await, "stored");
        assert_eq!(
            perm.get(&perm_key(net, &txid(1))),
            Some(Bytes::from(encode_validated(
                H,
                &block_hash(H, 1),
                &answer(H)
            )))
        );
        put_block(&perm, net, H, 0, &[txid(9), txid(1)]);
        set_index(&s, H, 0);
        // An error answer of the server is a failed fetch, not a decision.
        let errors = Arc::new(ErrorUpstream);
        let failing = RpcFlights::new(errors, net.to_string());
        assert_eq!(fill_hinted(&*s, &failing, net, &t(3)).await, "fetch_failed");
        // A spent budget: nothing is fetched.
        let calls = upstream.calls.lock().unwrap().len();
        perm.put(
            &permanent_tx_bytes_key(net),
            PERMANENT_TX_BUDGET_BYTES.to_string(),
        );
        assert_eq!(fill_hinted(&*s, &flights, net, &t(4)).await, "full");
        assert_eq!(upstream.calls.lock().unwrap().len(), calls);
        perm.remove(&permanent_tx_bytes_key(net));
        // Not final, a mempool answer, a failed call.
        *upstream.tx_height.lock().unwrap() = Some(TIP - 10);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(7)).await, "not_final");
        *upstream.tx_height.lock().unwrap() = Some(0);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(8)).await, "not_stored");
        upstream.fail.store(true, Ordering::SeqCst);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(9)).await, "fetch_failed");
        upstream.fail.store(false, Ordering::SeqCst);
        // A replica's gateway, a gateway without a tip: nothing is fetched.
        let calls = upstream.calls.lock().unwrap().len();
        perm.replica.store(true, Ordering::SeqCst);
        assert_eq!(fill_hinted(&*s, &flights, net, &t(2)).await, "read_only");
        perm.replica.store(false, Ordering::SeqCst);
        s.tip.clear();
        assert_eq!(fill_hinted(&*s, &flights, net, &t(2)).await, "no_tip");
        let bare = Arc::new(MemStore::default());
        assert_eq!(fill_hinted(&*bare, &flights, net, &t(2)).await, "no_tier");
        assert_eq!(upstream.calls.lock().unwrap().len(), calls);
    }
}
