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

//! Per-block cache for `GetBlockRange`, validated against the chain follower's index.
//!
//! Every CompactBlock is one entry:
//!
//! - **Key** `{prefix}block:{pool_types}:{height}` where `prefix` is the per-request cache's
//!   `ohttp:{network}:{backend}:{epoch}:v{KEY_VERSION}:{policy_hash}:` and `pool_types` is the
//!   request's pool filter, canonicalised (sorted, deduplicated, comma-joined; empty when
//!   absent). The value is the serialized CompactBlock message (no 5-byte gRPC prefix).
//! - **No TTL.** A cached block is served only if its hash equals the follower's index hash at
//!   that height (`{chain}index:{height}`, fetched in the same MGET). Below the index window
//!   (depth > [`INDEX_WINDOW`]) cached blocks are trusted. Eviction is Redis `allkeys-lru`.
//!   The tip zone is cached like everything else, since validation replaces the old
//!   "never cache the tip" rule.
//! - **Permanent tier** (optional, `PermanentStore` on a disk-backed Redis-protocol store): a block whose height is at
//!   least `PERMANENT_DEPTH` (100) below a fresh tip and at or above the network's Sapling
//!   activation is final, so it is stored under `perm:{network}:block:v1:{pool}:{height}` with
//!   no TTL and no further index validation; it is read before the cache Redis for such heights
//!   (or, at or above the floor, for every height when the tip is unknown: an entry there is
//!   final by construction). Blocks
//!   above the finality depth stay in the cache Redis under index validation; a final block
//!   found in the cache Redis is copied to the permanent tier. Keys are per pool filter, like
//!   the cache tier: lightwalletd's filtering is never re-implemented here.
//! - **Three levels**: a per-process in-memory LRU (`local::LocalCache`, values up to its admission
//!   cap) is consulted before either store for block bytes; index entries always come from the
//!   cache Redis.
//! - **Serving** walks the heights in request order (ascending or descending, as lightwalletd
//!   does), streams every valid cached block at once, groups the missing heights into maximal
//!   contiguous gaps and fetches each gap from lightwalletd as one `GetBlockRange`, streaming
//!   and storing each block as it arrives.
//! - **Continuity**: at every boundary the next block must chain to the previous one
//!   (`prevHash`/`hash`). The last block is held back until its successor confirms it; on a
//!   mismatch the cached entries involved are deleted and the rest of the range is fetched from
//!   lightwalletd without consulting the cache again. Blocks with unknown hashes are not a
//!   mismatch, and two upstream blocks that do not chain are passed through as lightwalletd sent
//!   them. With `FINAL_REPAIR`, an entry involved that is final (a permanent entry, or a cache
//!   entry at least `PERMANENT_DEPTH` below the tip) is not deleted: one fetch cannot tell
//!   whether the entry or the backend is on another chain. It is dropped from the local LRU and
//!   the lower height of the pair is reported to the chain follower, whose repair checks the
//!   stored final entries against its index (`final_repair`). After any mismatch the rest of
//!   the range stores none of its final blocks, permanent entries are written only where none
//!   is (`SET NX`: only the repair replaces one), and a fetched final block is not put in the
//!   LRU.
//! - **Singleflight**: identical gap fetches share one upstream call (`singleflight::Flights`).

use crate::chunked_stream::UpFrame;
use crate::local::LocalCache;
use crate::singleflight::{Flights, Reader};
use crate::store::{
    hash_is_current, index_key, is_final, permanent_block_key, CacheStore, PermanentStore, Tip,
    Validity,
};
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt};
use prost::Message;
use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// The one RPC this cache serves (exact path; `GetBlockRangeNullifiers` is a different RPC).
pub const GET_BLOCK_RANGE_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange";

/// Heights looked up per MGET while walking a range (block keys plus index keys).
const MGET_BATCH: usize = 64;
/// Blocks queued for storing per upstream fetch; one writer task drains the queue behind the
/// response. Writes are best-effort: a block that finds the queue full is served but not stored.
const STORE_QUEUE: usize = 4096;

#[derive(Clone, PartialEq, prost::Message)]
struct BlockId {
    #[prost(uint64, tag = "1")]
    height: u64,
    #[prost(bytes, tag = "2")]
    hash: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BlockRange {
    #[prost(message, optional, tag = "1")]
    start: Option<BlockId>,
    #[prost(message, optional, tag = "2")]
    end: Option<BlockId>,
}

/// The chain-linking fields of a CompactBlock (compact_formats.proto: height 2, hash 3,
/// prevHash 4). Other fields are skipped by prost.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CompactBlockHead {
    #[prost(uint64, tag = "2")]
    pub height: u64,
    #[prost(bytes, tag = "3")]
    pub hash: Vec<u8>,
    #[prost(bytes, tag = "4")]
    pub prev_hash: Vec<u8>,
}

/// A parsed `GetBlockRange` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRangeRequest {
    pub start: u64,
    pub end: u64,
    /// Pool filter values (field 3), as sent.
    pub pool_types: Vec<u64>,
    /// The raw bytes of every field other than start and end, appended verbatim to the gap
    /// requests sent upstream so lightwalletd applies the same filter.
    extra: Vec<u8>,
}

pub(crate) fn read_pb_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

impl BlockRangeRequest {
    /// Parse one uncompressed gRPC frame holding a `BlockRange`. Returns `None` for anything the
    /// cache cannot key: compressed or multi-frame bodies, missing or zero heights, unknown
    /// fields. Such requests are streamed from lightwalletd without the block cache.
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 5 || body[0] != 0 {
            return None;
        }
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        if body.len() != 5 + len {
            return None;
        }
        let msg = &body[5..];
        let mut pos = 0usize;
        let mut start = None;
        let mut end = None;
        let mut pool_types = Vec::new();
        let mut extra = Vec::new();
        while pos < msg.len() {
            let field_start = pos;
            let tag = read_pb_varint(msg, &mut pos)?;
            let field = tag >> 3;
            let wire_type = tag & 7;
            match (field, wire_type) {
                (1, 2) | (2, 2) => {
                    let l = usize::try_from(read_pb_varint(msg, &mut pos)?).ok()?;
                    let bytes = msg.get(pos..pos.checked_add(l)?)?;
                    pos += l;
                    let id = BlockId::decode(bytes).ok()?;
                    if field == 1 {
                        start = Some(id.height);
                    } else {
                        end = Some(id.height);
                    }
                }
                (3, 0) => {
                    pool_types.push(read_pb_varint(msg, &mut pos)?);
                    extra.extend_from_slice(&msg[field_start..pos]);
                }
                (3, 2) => {
                    let l = usize::try_from(read_pb_varint(msg, &mut pos)?).ok()?;
                    let packed = msg.get(pos..pos.checked_add(l)?)?;
                    let mut p = 0usize;
                    while p < packed.len() {
                        pool_types.push(read_pb_varint(packed, &mut p)?);
                    }
                    pos += l;
                    extra.extend_from_slice(&msg[field_start..pos]);
                }
                _ => return None,
            }
        }
        let (start, end) = (start?, end?);
        if start == 0 || end == 0 {
            return None;
        }
        Some(Self {
            start,
            end,
            pool_types,
            extra,
        })
    }

    pub fn ascending(&self) -> bool {
        self.start <= self.end
    }

    /// The heights in the order lightwalletd sends them.
    pub fn heights(&self) -> Vec<u64> {
        if self.ascending() {
            (self.start..=self.end).collect()
        } else {
            (self.end..=self.start).rev().collect()
        }
    }

    /// The canonical pool filter for the cache key: sorted, deduplicated, comma-joined.
    pub fn pool_key(&self) -> String {
        let mut pools = self.pool_types.clone();
        pools.sort_unstable();
        pools.dedup();
        pools
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// A gRPC request body for `GetBlockRange(start, end)` with this request's extra fields.
    pub fn grpc_body(start: u64, end: u64, extra: &[u8]) -> Vec<u8> {
        let mut msg = BlockRange {
            start: Some(BlockId {
                height: start,
                hash: vec![],
            }),
            end: Some(BlockId {
                height: end,
                hash: vec![],
            }),
        }
        .encode_to_vec();
        msg.extend_from_slice(extra);
        grpc_frame_vec(&msg)
    }
}

fn grpc_frame_vec(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + msg.len());
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// `0x00 || be32(len) || msg`.
pub fn grpc_frame(msg: &[u8]) -> Bytes {
    Bytes::from(grpc_frame_vec(msg))
}

/// Reassembles gRPC length-prefixed messages from arbitrary byte chunks.
#[derive(Default)]
pub struct GrpcSplitter {
    buf: BytesMut,
}

impl GrpcSplitter {
    /// Push bytes; returns every complete frame (5-byte prefix included).
    pub fn push(&mut self, data: &[u8]) -> Vec<Bytes> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();
        while self.buf.len() >= 5 {
            let len =
                u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if self.buf.len() < 5 + len {
                break;
            }
            frames.push(self.buf.split_to(5 + len).freeze());
        }
        frames
    }

    /// Bytes left over that never formed a frame.
    pub fn remainder(&self) -> usize {
        self.buf.len()
    }
}

/// The block key of `height` under `prefix` for pool filter `pool`.
pub fn block_key(prefix: &str, pool: &str, height: u64) -> String {
    format!("{prefix}block:{pool}:{height}")
}

/// Pool filters seen by this process, so a reorg can delete every block key variant.
#[derive(Default)]
pub struct PoolKeys(parking_lot::Mutex<BTreeSet<String>>);

impl PoolKeys {
    pub fn note(&self, pool: &str) {
        self.0.lock().insert(pool.to_string());
    }

    /// Every pool key seen, always including the empty filter.
    pub fn all(&self) -> Vec<String> {
        let mut v: Vec<String> = self.0.lock().iter().cloned().collect();
        if !v.iter().any(|p| p.is_empty()) {
            v.insert(0, String::new());
        }
        v
    }
}

/// An upstream `GetBlockRange` answer.
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: BoxStream<'static, Result<UpFrame>>,
}

/// Where blocks are fetched from: lightwalletd, or a fake in tests.
pub trait BlockSource: Send + Sync {
    /// Send a `GetBlockRange` gRPC request body.
    fn fetch(&self, body: Vec<u8>) -> BoxFuture<'static, Result<UpstreamResponse>>;

    /// The instance addresses these requests can reach, each to be asked on its own with
    /// [`Self::fetch_at`]: an empty list for one address that is not resolved into instances
    /// (asked with [`Self::fetch_reserved`]); None when unknown.
    fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<std::net::SocketAddr>>> {
        Box::pin(async { None })
    }

    /// [`Self::fetch`] for the final-entry repair's confirmation: on permits of its own where
    /// the source has them (the request load does not shed it).
    fn fetch_reserved(&self, body: Vec<u8>) -> BoxFuture<'static, Result<UpstreamResponse>> {
        self.fetch(body)
    }

    /// [`Self::fetch`] sent to the instance at `addr` only: no hedge, no retry, no other
    /// address (on the repair's permits, as [`Self::fetch_reserved`]).
    fn fetch_at(
        &self,
        addr: std::net::SocketAddr,
        body: Vec<u8>,
    ) -> BoxFuture<'static, Result<UpstreamResponse>> {
        let _ = (addr, body);
        Box::pin(async { Err(anyhow::anyhow!("no per-instance calls on this source")) })
    }
}

/// One block as fetched or cached.
pub struct FetchedBlock {
    /// The decoded height, `None` when the message did not decode (then its hashes are empty, so
    /// it is never a continuity mismatch, and it is not stored).
    pub height: Option<u64>,
    pub hash: Vec<u8>,
    pub prev_hash: Vec<u8>,
    /// The full gRPC frame to forward.
    pub frame: Bytes,
}

impl FetchedBlock {
    pub fn from_frame(frame: Bytes) -> Self {
        let decoded = if frame.len() >= 5 && frame[0] == 0 {
            CompactBlockHead::decode(&frame[5..]).ok()
        } else {
            None
        };
        match decoded {
            Some(h) if h.height > 0 => Self {
                height: Some(h.height),
                hash: h.hash,
                prev_hash: h.prev_hash,
                frame,
            },
            _ => Self {
                height: None,
                hash: vec![],
                prev_hash: vec![],
                frame,
            },
        }
    }

    /// The cache value: the message without the gRPC prefix.
    pub fn message(&self) -> Bytes {
        self.frame.slice(5..)
    }
}

/// Whether `height` is known not to be final: both known, and not final against `tip` nor
/// against the highest tip seen before (`highest`): a height once final stays so when the tip
/// goes back (a backend behind on another chain).
pub(crate) fn known_not_final_since(height: Option<u64>, tip: Option<&Tip>, highest: u64) -> bool {
    matches!((height, tip), (Some(h), Some(t))
        if h.saturating_add(crate::store::PERMANENT_DEPTH) > t.height.max(highest))
}

/// A block for the fetch's writer: its tier, key, value, height, and whether its height was
/// final, or not known not to be, when it was queued.
type StoreItem = (Tier, String, Bytes, u64, bool);

/// Whether `next` chains to `prev` in the given direction. Unknown hashes are not a mismatch.
fn chains(prev: &FetchedBlock, next: &FetchedBlock, ascending: bool) -> bool {
    if prev.hash.is_empty()
        || prev.prev_hash.is_empty()
        || next.hash.is_empty()
        || next.prev_hash.is_empty()
    {
        return true;
    }
    if ascending {
        next.prev_hash == prev.hash
    } else {
        prev.prev_hash == next.hash
    }
}

#[derive(Clone)]
enum FetchItem {
    Block(Arc<FetchedBlock>),
    /// The end of the upstream call: its trailers, or a synthesized `grpc-status` (14 when the
    /// call could not be made, 13 when it broke off) so the client sees a well-formed failure
    /// instead of a reset.
    Trailers(Vec<(String, String)>),
}

fn grpc_failure(code: &str, message: String) -> FetchItem {
    FetchItem::Trailers(vec![
        ("grpc-status".to_string(), code.to_string()),
        ("grpc-message".to_string(), message),
    ])
}

fn grpc_status_of(fields: &[(String, String)]) -> Option<&str> {
    fields
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
        .map(|(_, v)| v.as_str())
}

/// The per-block cache engine. One per gateway process.
pub struct BlockRangeCache {
    store: Arc<dyn CacheStore>,
    source: Arc<dyn BlockSource>,
    local: Option<Arc<LocalCache>>,
    pools: Arc<PoolKeys>,
    flights: Arc<Flights<FetchItem>>,
    network: String,
    /// The permanent tier and its lowest height.
    permanent: Option<Arc<dyn PermanentStore>>,
    permanent_min_height: u64,
    /// `FINAL_REPAIR`: final entries are never deleted or overwritten here; a final entry that
    /// does not chain is reported to the chain follower's repair (`final_repair`).
    final_repair: bool,
    /// Unix milliseconds of the last report of a height to the repair (0: none).
    suspect_reported_ms: AtomicU64,
}

/// Which store a block entry lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tier {
    Permanent,
    Cache,
}

/// A block found in a tier.
struct Found {
    block: Arc<FetchedBlock>,
    key: String,
    tier: Tier,
    /// A permanent entry, or a cache tier entry whose height was final (or not known not to
    /// be: no tip) when it was read.
    final_entry: bool,
}

/// A block in the assembly, with where it came from.
struct Blk {
    block: Arc<FetchedBlock>,
    from_cache: bool,
    /// Position in the request's height list.
    idx: usize,
    key: String,
    tier: Tier,
    /// See [`Found::final_entry`] (false for a fetched block).
    final_entry: bool,
}

enum Segment {
    Cached(Blk),
    Fetch { from: usize, to: usize },
}

impl BlockRangeCache {
    pub fn new(
        store: Arc<dyn CacheStore>,
        source: Arc<dyn BlockSource>,
        local: Option<Arc<LocalCache>>,
        pools: Arc<PoolKeys>,
        network: String,
    ) -> Self {
        Self {
            store,
            source,
            local,
            pools,
            flights: Arc::new(Flights::new()),
            network,
            permanent: None,
            permanent_min_height: 0,
            final_repair: false,
            suspect_reported_ms: AtomicU64::new(0),
        }
    }

    /// `FINAL_REPAIR` (see the field).
    pub fn with_final_repair(mut self, on: bool) -> Self {
        self.final_repair = on;
        self
    }

    /// Whether `height` is known not to be final against `tip` and the highest tip this
    /// process has seen (see [`known_not_final_since`]).
    fn known_not_final(&self, height: Option<u64>, tip: Option<&Tip>) -> bool {
        known_not_final_since(height, tip, self.store.tip_cell().highest())
    }

    /// Attach the permanent tier for heights `>= min_height`.
    pub fn with_permanent(mut self, permanent: Arc<dyn PermanentStore>, min_height: u64) -> Self {
        self.permanent = Some(permanent);
        self.permanent_min_height = min_height;
        self
    }

    pub fn pools(&self) -> Arc<PoolKeys> {
        self.pools.clone()
    }

    /// Whether `height` is read from the permanent tier: configured, at or above its floor and
    /// final against the tip, or the tip unknown (anything stored there is final).
    fn permanent_read(&self, height: u64, tip: Option<&Tip>) -> bool {
        self.permanent.is_some()
            && height >= self.permanent_min_height
            && tip.is_none_or(|t| is_final(height, t))
    }

    /// Whether `height` is written to the permanent tier: as above, but only against a fresh
    /// tip (never guess finality), and not while the tier is a read-only replica (the block then
    /// stays in the cache tier).
    fn permanent_write(&self, height: u64, tip: Option<&Tip>) -> bool {
        self.permanent.as_ref().is_some_and(|p| p.writable())
            && height >= self.permanent_min_height
            && tip.is_some_and(|t| is_final(height, t))
    }

    /// Decode a stored entry, checking it is the block of `height`.
    fn decode_entry(bytes: &Bytes, height: u64) -> Option<FetchedBlock> {
        let block = FetchedBlock::from_frame(grpc_frame(bytes));
        (block.height == Some(height) && !block.hash.is_empty()).then_some(block)
    }

    /// Copy final blocks found in the cache tier to the permanent tier, off the request path.
    fn promote(&self, entries: Vec<(String, Bytes)>) {
        let Some(perm) = self.permanent.clone() else {
            return;
        };
        if entries.is_empty() {
            return;
        }
        let network = self.network.clone();
        let nx = self.final_repair;
        tokio::spawn(async move {
            let mut n = 0u64;
            for (key, value) in entries {
                let written = if nx {
                    perm.set_nx(key, value).await == Some(true)
                } else {
                    perm.set(key, value).await
                };
                if written {
                    n += 1;
                }
            }
            crate::health::record_block_permanent(&network, "promoted", n);
        });
    }

    /// Look `heights` up: the local LRU first for block bytes, then the permanent tier for the
    /// heights it covers, then one MGET on the cache Redis for the index entries of every
    /// remaining height plus the blocks the LRU did not have. A block is returned only when it
    /// is final (permanent tier) or current (index match, or below the window).
    async fn lookup(
        &self,
        prefix: &str,
        chain: &str,
        pool: &str,
        heights: &[u64],
    ) -> Vec<Option<Found>> {
        let n = heights.len();
        let tip = self.store.tip_cell().get();
        // Values read from a store are admitted to the LRU only if no clear came in between.
        let generation = self.local.as_ref().map_or(0, |l| l.generation());
        let mut out: Vec<Option<Found>> = (0..n).map(|_| None).collect();

        // 1. Permanent tier.
        if let Some(perm) = &self.permanent {
            let mut pending: Vec<usize> = Vec::new();
            for i in 0..n {
                if !self.permanent_read(heights[i], tip.as_ref()) {
                    continue;
                }
                let key = permanent_block_key(&self.network, pool, heights[i]);
                match self.local.as_ref().and_then(|l| l.get(&key)) {
                    Some(bytes) => match Self::decode_entry(&bytes, heights[i]) {
                        Some(block) => {
                            out[i] = Some(Found {
                                block: Arc::new(block),
                                key,
                                tier: Tier::Permanent,
                                final_entry: true,
                            })
                        }
                        None => {
                            if let Some(l) = &self.local {
                                l.invalidate(&key);
                            }
                            pending.push(i);
                        }
                    },
                    None => pending.push(i),
                }
            }
            if !pending.is_empty() {
                let keys: Vec<String> = pending
                    .iter()
                    .map(|i| permanent_block_key(&self.network, pool, heights[*i]))
                    .collect();
                let values = perm.mget(keys.clone()).await;
                let mut hits = 0u64;
                let mut bad = Vec::new();
                for (j, i) in pending.iter().copied().enumerate() {
                    let Some(bytes) = values.get(j).cloned().flatten() else {
                        continue;
                    };
                    match Self::decode_entry(&bytes, heights[i]) {
                        Some(block) => {
                            hits += 1;
                            if let Some(l) = &self.local {
                                l.insert_at(generation, keys[j].clone(), bytes);
                            }
                            out[i] = Some(Found {
                                block: Arc::new(block),
                                key: keys[j].clone(),
                                tier: Tier::Permanent,
                                final_entry: true,
                            });
                        }
                        None => bad.push(keys[j].clone()),
                    }
                }
                crate::health::record_block_permanent(&self.network, "hit", hits);
                crate::health::record_block_permanent(
                    &self.network,
                    "miss",
                    pending.len() as u64 - hits,
                );
                if !bad.is_empty() {
                    warn!(network = %self.network, n = bad.len(), "undecodable permanent entries dropped");
                    perm.del(bad).await;
                }
            }
        }

        // 2. Cache tier for everything still missing.
        let rest: Vec<usize> = (0..n).filter(|i| out[*i].is_none()).collect();
        if rest.is_empty() {
            return out;
        }
        let m = rest.len();
        let block_keys: Vec<String> = rest
            .iter()
            .map(|i| block_key(prefix, pool, heights[*i]))
            .collect();
        let local: Vec<Option<Bytes>> = match &self.local {
            Some(l) => block_keys.iter().map(|k| l.get(k)).collect(),
            None => vec![None; m],
        };
        let mut keys: Vec<String> = rest.iter().map(|i| index_key(chain, heights[*i])).collect();
        let redis_slots: Vec<usize> = (0..m).filter(|j| local[*j].is_none()).collect();
        keys.extend(redis_slots.iter().map(|j| block_keys[*j].clone()));
        let values = self.store.mget(keys).await;

        let mut redis_pos = m;
        let mut stale_keys = Vec::new();
        let mut promote = Vec::new();
        for (j, i) in rest.iter().copied().enumerate() {
            let index_hash = values.get(j).cloned().flatten();
            let (bytes, from_local) = match &local[j] {
                Some(b) => (Some(b.clone()), true),
                None => {
                    let v = values.get(redis_pos).cloned().flatten();
                    redis_pos += 1;
                    (v, false)
                }
            };
            let Some(bytes) = bytes else {
                continue;
            };
            let Some(block) = Self::decode_entry(&bytes, heights[i]) else {
                // Undecodable or mislabelled entry: drop it and treat as a miss.
                stale_keys.push(block_keys[j].clone());
                continue;
            };
            match hash_is_current(&block.hash, heights[i], index_hash.as_deref(), tip.as_ref()) {
                Validity::Current => {
                    if !from_local {
                        if let Some(l) = &self.local {
                            l.insert_at(generation, block_keys[j].clone(), bytes.clone());
                        }
                    }
                    if self.permanent_write(heights[i], tip.as_ref()) {
                        promote.push((
                            permanent_block_key(&self.network, pool, heights[i]),
                            bytes.clone(),
                        ));
                    }
                    out[i] = Some(Found {
                        block: Arc::new(block),
                        key: block_keys[j].clone(),
                        tier: Tier::Cache,
                        final_entry: !self.known_not_final(Some(heights[i]), tip.as_ref()),
                    });
                }
                Validity::Stale => {
                    crate::health::record_block_cache_stale(&self.network);
                    if self.final_repair && !self.known_not_final(Some(heights[i]), tip.as_ref()) {
                        // A final entry the index does not name: either may be on another
                        // chain. Not served, not deleted: left to the repair.
                        if let Some(l) = &self.local {
                            l.invalidate(&block_keys[j]);
                        }
                        self.report_suspect(Some(heights[i]), pool);
                    } else {
                        stale_keys.push(block_keys[j].clone());
                    }
                }
                Validity::Unknown => {
                    crate::health::record_block_cache_unvalidated(&self.network);
                    if from_local {
                        // Cannot validate the local copy: fall back to Redis next time.
                        if let Some(l) = &self.local {
                            l.invalidate(&block_keys[j]);
                        }
                    }
                }
            }
        }
        if !stale_keys.is_empty() {
            if let Some(l) = &self.local {
                for k in &stale_keys {
                    l.invalidate(k);
                }
            }
            self.store.del(stale_keys).await;
        }
        self.promote(promote);
        out
    }

    /// Start or join the upstream fetch of `[start, end]` (request order) with `extra` fields;
    /// its final blocks are stored only with `store_final`.
    #[allow(clippy::too_many_arguments)]
    fn fetch_blocks(
        self: &Arc<Self>,
        start: u64,
        end: u64,
        extra: &[u8],
        prefix: &str,
        pool: &str,
        epoch: u64,
        store_final: bool,
    ) -> Reader<FetchItem> {
        let flight_key = format!(
            "{start}-{end}:{pool}:{}:{}",
            hex::encode(extra),
            u8::from(store_final)
        );
        let this = self.clone();
        let body = BlockRangeRequest::grpc_body(start, end, extra);
        let prefix = prefix.to_string();
        let pool = pool.to_string();
        let (reader, joined) =
            self.flights
                .join_or_start(flight_key, move |shared| -> BoxFuture<'static, ()> {
                    Box::pin(async move {
                        this.run_fetch(&shared, body, &prefix, &pool, epoch, store_final)
                            .await;
                    })
                });
        if joined {
            crate::health::record_singleflight_join(&self.network, "GetBlockRange");
            debug!(network = %self.network, start, end, "singleflight join");
        }
        reader
    }

    /// The upstream call behind one singleflight entry: forwards every frame to the replay
    /// buffer and stores each decoded block (none at a final height unless `store_final`).
    async fn run_fetch(
        self: &Arc<Self>,
        shared: &Arc<crate::singleflight::Shared<FetchItem>>,
        body: Vec<u8>,
        prefix: &str,
        pool: &str,
        epoch: u64,
        store_final: bool,
    ) {
        crate::health::record_upstream_call(&self.network, "GetBlockRange");
        let resp = match self.source.fetch(body).await {
            Ok(r) => r,
            Err(e) => {
                warn!(network = %self.network, error = %e, "block range upstream call failed");
                shared.push(grpc_failure("14", "upstream unavailable".to_string()));
                return;
            }
        };
        if resp.status != 200 {
            shared.push(grpc_failure(
                "14",
                format!("upstream answered HTTP {}", resp.status),
            ));
            return;
        }
        // Trailers-only response: the status came in the headers.
        if grpc_status_of(&resp.headers).is_some() {
            let trailers: Vec<(String, String)> = resp
                .headers
                .into_iter()
                .filter(|(k, _)| crate::upstream_meta::is_returned_trailer(k))
                .collect();
            shared.push(FetchItem::Trailers(trailers));
            return;
        }

        // One writer per fetch stores the blocks in order behind the response; the fetch never
        // waits on Redis. Final blocks go to the permanent tier, the rest to the cache Redis.
        let (store_tx, mut store_rx) = mpsc::channel::<StoreItem>(STORE_QUEUE);
        let store = self.store.clone();
        let permanent = self.permanent.clone();
        let network = self.network.clone();
        // With FINAL_REPAIR an entry once stored is replaced only by the repair.
        let nx = self.final_repair;
        tokio::spawn(async move {
            while let Some((tier, key, value, height, queued_final)) = store_rx.recv().await {
                // Classified again when written: the height may have become final meanwhile.
                let final_or_unknown = queued_final
                    || !known_not_final_since(
                        Some(height),
                        store.tip_cell().get().as_ref(),
                        store.tip_cell().highest(),
                    );
                match (tier, &permanent) {
                    (Tier::Permanent, Some(p)) => {
                        let written = if nx {
                            p.set_nx(key, value).await == Some(true)
                        } else {
                            p.set(key, value).await
                        };
                        if written {
                            crate::health::record_block_permanent(&network, "stored", 1);
                        }
                    }
                    // A final (or unknown) height in the cache tier: also only where none is.
                    _ if nx && final_or_unknown => store.set_nx(key, value, epoch).await,
                    _ => store.set(key, value, None, Some(epoch)).await,
                }
            }
        });
        let tip = self.store.tip_cell().get();

        let mut splitter = GrpcSplitter::default();
        let mut trailers: Vec<(String, String)> = Vec::new();
        let mut blocks = 0u64;
        let mut body = resp.body;
        while let Some(frame) = body.next().await {
            match frame {
                Ok(UpFrame::Data(data)) => {
                    for frame in splitter.push(&data) {
                        let block = Arc::new(FetchedBlock::from_frame(frame));
                        blocks += 1;
                        if store_final || self.known_not_final(block.height, tip.as_ref()) {
                            self.maybe_store(&store_tx, &block, prefix, pool, tip.as_ref());
                        }
                        shared.push(FetchItem::Block(block));
                    }
                }
                Ok(UpFrame::Trailers(t)) => trailers.extend(t),
                Err(e) => {
                    warn!(network = %self.network, error = %e, "block range upstream stream failed");
                    crate::health::record_upstream_blocks(&self.network, blocks);
                    shared.push(grpc_failure("13", "upstream stream failed".to_string()));
                    return;
                }
            }
        }
        crate::health::record_upstream_blocks(&self.network, blocks);
        if splitter.remainder() > 0 {
            shared.push(grpc_failure(
                "13",
                "upstream ended inside a gRPC frame".to_string(),
            ));
            return;
        }
        if grpc_status_of(&trailers).is_none() {
            trailers.push(("grpc-status".to_string(), "13".to_string()));
            trailers.push((
                "grpc-message".to_string(),
                "lightwalletd closed stream without grpc-status".to_string(),
            ));
        }
        shared.push(FetchItem::Trailers(trailers));
    }

    /// Queue `block` for the fetch's writer (permanent tier when final against `tip`, else the
    /// cache Redis) and put it in the local LRU under that tier's key.
    fn maybe_store(
        &self,
        store_tx: &mpsc::Sender<StoreItem>,
        block: &Arc<FetchedBlock>,
        prefix: &str,
        pool: &str,
        tip: Option<&Tip>,
    ) {
        let Some(height) = block.height else { return };
        if block.hash.is_empty() {
            return;
        }
        let (tier, key) = if self.permanent_write(height, tip) {
            (
                Tier::Permanent,
                permanent_block_key(&self.network, pool, height),
            )
        } else {
            (Tier::Cache, block_key(prefix, pool, height))
        };
        // With FINAL_REPAIR a block whose height is final, or not known not to be (no tip), is
        // written only where no entry is and not put in the LRU from a fetch: the stored entry
        // may be another one, and is read from its tier.
        let final_or_unknown = !self.known_not_final(Some(height), tip);
        if let Some(l) = self
            .local
            .as_ref()
            .filter(|_| !(self.final_repair && final_or_unknown))
        {
            l.insert(key.clone(), block.message());
        }
        if store_tx
            .try_send((tier, key, block.message(), height, final_or_unknown))
            .is_err()
        {
            debug!(network = %self.network, height, "block cache write skipped (store queue full)");
        }
    }

    /// Serve a `GetBlockRange`: the body frames and the final trailers of the inner response
    /// (status 200, `content-type: application/grpc`). The trailers are an upstream error's when
    /// a gap fetch fails, otherwise a synthesized `grpc-status: 0`.
    pub fn serve(
        self: &Arc<Self>,
        req: BlockRangeRequest,
    ) -> impl Stream<Item = Result<UpFrame>> + Send + 'static {
        let this = self.clone();
        async_stream::stream! {
            let heights = req.heights();
            let ascending = req.ascending();
            let pool = req.pool_key();
            this.pools.note(&pool);
            let extra = req.extra.clone();
            let n = heights.len();
            let epoch = this.store.epoch().await;
            let prefix = this.store.key_prefix(epoch);
            let chain = this.store.chain_prefix();

            let mut idx = 0usize;
            let mut use_cache = true;
            // False once a stored final entry did not chain (`FINAL_REPAIR`): the rest of the
            // range is served from upstream without storing its final blocks.
            let mut store_final = true;
            let mut held: Option<Blk> = None;
            let mut lookahead: VecDeque<(usize, Option<Found>)> = VecDeque::new();
            let mut hits = 0u64;
            let mut misses = 0u64;
            let mut final_trailers: Option<Vec<(String, String)>> = None;

            'outer: while idx < n {
                // 1. Decide the next segment.
                let segment = if !use_cache {
                    Segment::Fetch { from: idx, to: n - 1 }
                } else {
                    if lookahead.is_empty() {
                        let to = (idx + MGET_BATCH).min(n);
                        let found = this.lookup(&prefix, &chain, &pool, &heights[idx..to]).await;
                        lookahead.extend((idx..to).zip(found));
                    }
                    let (i, cached) = lookahead.pop_front().expect("lookahead filled");
                    debug_assert_eq!(i, idx);
                    match cached {
                        Some(found) => {
                            hits += 1;
                            Segment::Cached(Blk {
                                block: found.block,
                                from_cache: true,
                                idx,
                                key: found.key,
                                tier: found.tier,
                                final_entry: found.final_entry,
                            })
                        }
                        None => {
                            misses += 1;
                            // Extend the gap over every following miss (maximal contiguous gap).
                            let mut to = idx;
                            loop {
                                if lookahead.is_empty() {
                                    if to + 1 >= n {
                                        break;
                                    }
                                    let batch_end = (to + 1 + MGET_BATCH).min(n);
                                    let found = this.lookup(&prefix, &chain, &pool, &heights[to + 1..batch_end]).await;
                                    lookahead.extend((to + 1..batch_end).zip(found));
                                }
                                match lookahead.front() {
                                    Some((_, None)) => {
                                        lookahead.pop_front();
                                        to += 1;
                                        misses += 1;
                                    }
                                    _ => break,
                                }
                            }
                            Segment::Fetch { from: idx, to }
                        }
                    }
                };

                // 2. Run it, holding back one block until its successor confirms the chain.
                match segment {
                    Segment::Cached(blk) => {
                        match held.take() {
                            None => held = Some(blk),
                            Some(prev) if chains(&prev.block, &blk.block, ascending) => {
                                yield Ok(UpFrame::Data(prev.block.frame.clone()));
                                held = Some(blk);
                            }
                            Some(prev) => {
                                crate::health::record_block_cache_continuity_mismatch(&this.network);
                                let mut stale = vec![&blk];
                                if prev.from_cache {
                                    stale.push(&prev);
                                }
                                let pair = [prev.block.height, blk.block.height];
                                // A kept final entry is met again by every request until the
                                // repair replaces it: logged at most once a minute (counted
                                // every time).
                                let kept = this.drop_or_report(&stale, pair, &pool).await;
                                if kept {
                                    store_final = false;
                                }
                                if !kept || crate::health::warn_due(&this.network, "final_mismatch") {
                                    warn!(
                                        network = %this.network,
                                        prev_height = ?prev.block.height,
                                        next_height = ?blk.block.height,
                                        "block cache continuity mismatch; refetching the rest of the range"
                                    );
                                }
                                use_cache = false;
                                lookahead.clear();
                                if prev.from_cache {
                                    idx = prev.idx;
                                } else {
                                    yield Ok(UpFrame::Data(prev.block.frame.clone()));
                                    idx = blk.idx;
                                }
                                continue 'outer;
                            }
                        }
                        idx += 1;
                    }
                    Segment::Fetch { from, to } => {
                        // With FINAL_REPAIR, once a range left the cache after a mismatch, its
                        // final blocks are not stored.
                        let fetch_store_final = store_final && (use_cache || !this.final_repair);
                        let mut reader = this.fetch_blocks(heights[from], heights[to], &extra, &prefix, &pool, epoch, fetch_store_final);
                        let mut restart: Option<usize> = None;
                        let mut pos = from;
                        while let Some(item) = reader.next().await {
                            match item {
                                FetchItem::Block(block) => {
                                    let blk = Blk {
                                        block,
                                        from_cache: false,
                                        idx: pos.min(to),
                                        key: String::new(),
                                        tier: Tier::Cache,
                                        final_entry: false,
                                    };
                                    pos += 1;
                                    match held.take() {
                                        None => held = Some(blk),
                                        Some(prev) if chains(&prev.block, &blk.block, ascending) => {
                                            yield Ok(UpFrame::Data(prev.block.frame.clone()));
                                            held = Some(blk);
                                        }
                                        Some(prev) if prev.from_cache => {
                                            // The cached block we were holding is stale: drop it,
                                            // refetch from its height without the cache.
                                            crate::health::record_block_cache_continuity_mismatch(&this.network);
                                            let pair = [prev.block.height, blk.block.height];
                                            let kept = this.drop_or_report(&[&prev], pair, &pool).await;
                                            if kept {
                                                store_final = false;
                                            }
                                            if !kept || crate::health::warn_due(&this.network, "final_mismatch") {
                                                warn!(
                                                    network = %this.network,
                                                    prev_height = ?prev.block.height,
                                                    next_height = ?blk.block.height,
                                                    "cached block does not chain to upstream; refetching"
                                                );
                                            }
                                            use_cache = false;
                                            lookahead.clear();
                                            restart = Some(prev.idx);
                                            break;
                                        }
                                        Some(prev) => {
                                            // Two upstream blocks that do not chain: lightwalletd's
                                            // word is final, pass them through.
                                            yield Ok(UpFrame::Data(prev.block.frame.clone()));
                                            held = Some(blk);
                                        }
                                    }
                                }
                                FetchItem::Trailers(t) => {
                                    if grpc_status_of(&t) != Some("0") {
                                        final_trailers = Some(t);
                                        break 'outer;
                                    }
                                }
                            }
                        }
                        idx = match restart {
                            Some(r) => r,
                            None => to + 1,
                        };
                    }
                }
            }

            if let Some(prev) = held.take() {
                yield Ok(UpFrame::Data(prev.block.frame.clone()));
            }
            crate::health::record_block_cache_hits(&this.network, hits);
            crate::health::record_block_cache_misses(&this.network, misses);
            debug!(network = %this.network, start = req.start, end = req.end, hits, misses, "block range served");
            yield Ok(UpFrame::Trailers(
                final_trailers.unwrap_or_else(|| vec![("grpc-status".to_string(), "0".to_string())]),
            ));
        }
    }

    /// The stored entries `stale` of the pair of heights `pair` did not chain. Without
    /// `FINAL_REPAIR`, or when none of them is final (as classified when it was read: a
    /// permanent entry, or a cache tier entry whose height was not known not to be final),
    /// they are deleted from the local LRU and from their tier, as always. With it, a final one
    /// is only dropped from the local LRU: one fetch is no proof that it is the stored entry and
    /// not the backend that is on another chain, so the chain follower's repair is asked to
    /// check it, with the lower height of the pair and the request's pool filter (at most once
    /// every `SUSPECT_REPORT_EVERY` per process); the others are deleted. Returns whether a
    /// final entry was involved.
    async fn drop_or_report(&self, stale: &[&Blk], pair: [Option<u64>; 2], pool: &str) -> bool {
        let final_involved = self.final_repair && stale.iter().any(|b| b.final_entry);
        let mut drop = Vec::new();
        for b in stale {
            if final_involved && b.final_entry {
                if let Some(l) = &self.local {
                    l.invalidate(&b.key);
                }
            } else {
                drop.push((b.key.clone(), b.tier));
            }
        }
        self.drop_entries(drop).await;
        if final_involved {
            // The lower height of the pair: the repair walks down to it and below.
            self.report_suspect(pair.into_iter().flatten().min(), pool);
        }
        final_involved
    }

    /// Ask the repair to check the stored final entries down from `height`: the suspect key is
    /// written only when absent, at most once every `SUSPECT_REPORT_EVERY` per process, off the
    /// request path.
    fn report_suspect(&self, height: Option<u64>, pool: &str) {
        use crate::final_repair::{
            encode_mismatch, suspect_key, SUSPECT_REPORT_EVERY, SUSPECT_TTL_SECS,
        };
        crate::health::record_final_suspect(&self.network);
        let Some(height) = height else { return };
        // Deeper than the repair walks: counted, not written (it would only hold the key).
        if self.store.tip_cell().get().is_some_and(|t| {
            t.height.saturating_sub(height) > crate::final_repair::MAX_REPAIR_DEPTH
        }) {
            return;
        }
        let now = crate::store::unix_ms_now().max(1);
        let last = self.suspect_reported_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < SUSPECT_REPORT_EVERY.as_millis() as u64 {
            return;
        }
        if self
            .suspect_reported_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let store = self.store.clone();
        let value = encode_mismatch(height, pool);
        tokio::spawn(async move {
            store
                .set_nx_px(
                    suspect_key(&store.chain_prefix()),
                    value,
                    SUSPECT_TTL_SECS * 1000,
                )
                .await;
        });
    }

    /// Delete entries from the local LRU and from the tier each lives in.
    async fn drop_entries(&self, keys: Vec<(String, Tier)>) {
        if keys.is_empty() {
            return;
        }
        if let Some(l) = &self.local {
            for (k, _) in &keys {
                l.invalidate(k);
            }
        }
        let (perm, cache): (Vec<_>, Vec<_>) =
            keys.into_iter().partition(|(_, t)| *t == Tier::Permanent);
        if !cache.is_empty() {
            self.store
                .del(cache.into_iter().map(|(k, _)| k).collect())
                .await;
        }
        if let (Some(p), false) = (&self.permanent, perm.is_empty()) {
            p.del(perm.into_iter().map(|(k, _)| k).collect()).await;
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// A full CompactBlock as lightwalletd encodes it (fields 1..=6; vtx omitted).
    #[derive(Clone, PartialEq, prost::Message)]
    struct FullBlock {
        #[prost(uint32, tag = "1")]
        proto_version: u32,
        #[prost(uint64, tag = "2")]
        height: u64,
        #[prost(bytes, tag = "3")]
        hash: Vec<u8>,
        #[prost(bytes, tag = "4")]
        prev_hash: Vec<u8>,
        #[prost(uint32, tag = "5")]
        time: u32,
        #[prost(bytes, tag = "6")]
        header: Vec<u8>,
    }

    pub fn hash_at(height: u64, fork: u8) -> Vec<u8> {
        Sha256::digest([&height.to_be_bytes()[..], &[fork]].concat()).to_vec()
    }

    fn full_block(height: u64, hash: Vec<u8>, prev_hash: Vec<u8>) -> Vec<u8> {
        FullBlock {
            proto_version: 4,
            height,
            hash,
            prev_hash,
            time: 1_700_000_000 + height as u32,
            header: vec![0xab; 40 + (height % 7) as usize],
        }
        .encode_to_vec()
    }

    /// A block of `height` with the given hashes.
    pub fn block_with(height: u64, hash: Vec<u8>, prev_hash: Vec<u8>) -> Vec<u8> {
        full_block(height, hash, prev_hash)
    }

    /// A block of `fork` whose parent is also of `fork` (a stale entry for tests).
    pub fn block_msg(height: u64, fork: u8) -> Vec<u8> {
        full_block(height, hash_at(height, fork), hash_at(height - 1, fork))
    }

    /// The fake lightwalletd's chain: a tip and fork segments (`reorg_from(h, f)` makes every
    /// height >= h belong to fork `f`). Shared by the block cache and chain follower fakes.
    pub struct FakeChain {
        tip: AtomicU64,
        forks: Mutex<Vec<(u64, u8)>>,
        pub latest_calls: AtomicUsize,
        pub range_calls: Mutex<Vec<(u64, u64)>>,
        pub down: AtomicBool,
        /// Milliseconds every block fetch of the chain follower's source takes.
        pub blocks_delay_ms: AtomicU64,
        /// Milliseconds every `latest` call of the chain follower's source takes.
        pub latest_delay_ms: AtomicU64,
    }

    impl FakeChain {
        pub fn new(tip: u64) -> Self {
            Self {
                tip: AtomicU64::new(tip),
                forks: Mutex::new(vec![]),
                latest_calls: AtomicUsize::new(0),
                range_calls: Mutex::new(vec![]),
                down: AtomicBool::new(false),
                blocks_delay_ms: AtomicU64::new(0),
                latest_delay_ms: AtomicU64::new(0),
            }
        }
        pub fn tip(&self) -> u64 {
            self.tip.load(Ordering::SeqCst)
        }
        pub fn set_tip(&self, tip: u64) {
            self.tip.store(tip, Ordering::SeqCst);
        }
        pub fn reorg_from(&self, height: u64, fork: u8) {
            self.forks.lock().unwrap().push((height, fork));
        }
        pub fn fork_at(&self, height: u64) -> u8 {
            self.forks
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|(from, _)| height >= *from)
                .map(|(_, f)| *f)
                .unwrap_or(0)
        }
        pub fn hash_at(&self, height: u64) -> Vec<u8> {
            hash_at(height, self.fork_at(height))
        }
        /// The canonical CompactBlock at `height`, chained to the canonical parent.
        pub fn msg(&self, height: u64) -> Vec<u8> {
            full_block(height, self.hash_at(height), self.hash_at(height - 1))
        }
        pub fn frames_for(&self, start: u64, end: u64) -> Vec<Bytes> {
            let heights: Vec<u64> = if start <= end {
                (start..=end).collect()
            } else {
                (end..=start).rev().collect()
            };
            heights
                .into_iter()
                .filter(|h| *h <= self.tip())
                .map(|h| grpc_frame(&self.msg(h)))
                .collect()
        }
    }

    /// A fake lightwalletd `GetBlockRange`, splitting its output at odd byte offsets.
    pub struct FakeLwd {
        pub chain: Arc<FakeChain>,
        pub calls: Mutex<Vec<(u64, u64, Vec<u8>)>>,
        pub delay: Option<std::time::Duration>,
    }

    impl FakeLwd {
        pub fn new(chain: Arc<FakeChain>) -> Self {
            Self {
                chain,
                calls: Mutex::new(vec![]),
                delay: None,
            }
        }
    }

    impl BlockSource for FakeLwd {
        fn fetch(&self, body: Vec<u8>) -> BoxFuture<'static, Result<UpstreamResponse>> {
            let req = BlockRangeRequest::parse(&body).expect("gap request parses");
            self.calls
                .lock()
                .unwrap()
                .push((req.start, req.end, req.extra.clone()));
            let delay = self.delay;
            let chain = self.chain.clone();
            Box::pin(async move {
                let mut all = Vec::new();
                for f in chain.frames_for(req.start, req.end) {
                    all.extend_from_slice(&f);
                }
                let body = async_stream::stream! {
                    if let Some(d) = delay {
                        tokio::time::sleep(d).await;
                    }
                    // 37-byte pieces so frames straddle Data boundaries.
                    for piece in all.chunks(37) {
                        yield Ok(UpFrame::Data(Bytes::copy_from_slice(piece)));
                    }
                    yield Ok(UpFrame::Trailers(vec![("grpc-status".to_string(), "0".to_string())]));
                };
                Ok(UpstreamResponse {
                    status: 200,
                    headers: vec![("content-type".to_string(), "application/grpc".to_string())],
                    body: Box::pin(body),
                })
            })
        }
    }

    pub fn concat(frames: &[Bytes]) -> Vec<u8> {
        frames.iter().flat_map(|b| b.to_vec()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::store::test_support::{MemPermanent, MemStore};
    use crate::store::Tip;

    fn request(start: u64, end: u64) -> BlockRangeRequest {
        BlockRangeRequest::parse(&BlockRangeRequest::grpc_body(start, end, &[])).unwrap()
    }

    async fn collect(
        cache: &Arc<BlockRangeCache>,
        req: BlockRangeRequest,
    ) -> (Vec<u8>, Vec<(String, String)>) {
        let frames: Vec<UpFrame> = cache
            .serve(req)
            .map(|f| f.expect("no stream error"))
            .collect()
            .await;
        let mut body = Vec::new();
        let mut trailers = Vec::new();
        for f in frames {
            match f {
                UpFrame::Data(d) => body.extend_from_slice(&d),
                UpFrame::Trailers(t) => trailers.extend(t),
            }
        }
        (body, trailers)
    }

    struct Rig {
        store: Arc<MemStore>,
        chain: Arc<FakeChain>,
        lwd: Arc<FakeLwd>,
        cache: Arc<BlockRangeCache>,
        local: Option<Arc<LocalCache>>,
        permanent: Option<Arc<MemPermanent>>,
    }

    impl Rig {
        fn new(chain_tip: u64, known_tip: Option<u64>, local: bool) -> Self {
            Self::build(chain_tip, known_tip, local, None)
        }

        /// A rig with the permanent tier for heights `>= min_height`.
        fn with_permanent(
            chain_tip: u64,
            known_tip: Option<u64>,
            local: bool,
            min_height: u64,
        ) -> Self {
            Self::build(chain_tip, known_tip, local, Some(min_height))
        }

        fn build(
            chain_tip: u64,
            known_tip: Option<u64>,
            local: bool,
            permanent_min: Option<u64>,
        ) -> Self {
            let store = Arc::new(MemStore::default());
            let chain = Arc::new(FakeChain::new(chain_tip));
            if let Some(t) = known_tip {
                store.tip.set(Tip {
                    height: t,
                    hash: chain.hash_at(t),
                });
            }
            let lwd = Arc::new(FakeLwd::new(chain.clone()));
            let local = local.then(|| Arc::new(LocalCache::new(1 << 24, "testnet".to_string())));
            let cache = BlockRangeCache::new(
                store.clone(),
                lwd.clone(),
                local.clone(),
                Arc::new(PoolKeys::default()),
                "testnet".to_string(),
            );
            let (cache, permanent) = match permanent_min {
                Some(min) => {
                    let p = Arc::new(MemPermanent::default());
                    (cache.with_permanent(p.clone(), min), Some(p))
                }
                None => (cache, None),
            };
            Self {
                store,
                chain,
                lwd,
                cache: Arc::new(cache),
                local,
                permanent,
            }
        }

        fn key(&self, height: u64) -> String {
            block_key(&self.store.key_prefix(42), "", height)
        }

        fn perm_key(&self, height: u64) -> String {
            permanent_block_key("testnet", "", height)
        }

        fn perm(&self) -> &Arc<MemPermanent> {
            self.permanent.as_ref().expect("permanent tier")
        }

        /// The same rig with `FINAL_REPAIR` on.
        fn repairing(mut self) -> Self {
            let cache = Arc::try_unwrap(self.cache).ok().expect("one owner");
            self.cache = Arc::new(cache.with_final_repair(true));
            self
        }

        /// The height reported to the repair, if any.
        async fn suspect(&self) -> Option<String> {
            settle().await;
            self.store
                .lock_holder(crate::final_repair::suspect_key(&self.store.chain_prefix()))
                .await
                .flatten()
        }

        /// Put the canonical block at `height` in the store (and the index when `indexed`).
        fn cache_block(&self, height: u64, indexed: bool) {
            self.store.put(&self.key(height), self.chain.msg(height));
            if indexed {
                self.index(height, self.chain.hash_at(height));
            }
        }

        fn index(&self, height: u64, hash: Vec<u8>) {
            self.store
                .put(&index_key(&self.store.chain_prefix(), height), hash);
        }

        fn calls(&self) -> Vec<(u64, u64)> {
            self.lwd
                .calls
                .lock()
                .unwrap()
                .iter()
                .map(|(s, e, _)| (*s, *e))
                .collect()
        }
    }

    /// Wait for the spawned store writes.
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn parses_pool_types_and_rejects_unknown_fields() {
        let mut body = BlockRangeRequest::grpc_body(10, 20, &[]);
        assert_eq!(
            BlockRangeRequest::parse(&body),
            Some(BlockRangeRequest {
                start: 10,
                end: 20,
                pool_types: vec![],
                extra: vec![],
            })
        );
        // Field 3, unpacked varints 2 then 1: canonical key "1,2", extra bytes preserved.
        let extra = vec![0x18, 2, 0x18, 1];
        body = BlockRangeRequest::grpc_body(10, 20, &extra);
        let req = BlockRangeRequest::parse(&body).unwrap();
        assert_eq!(req.pool_types, vec![2, 1]);
        assert_eq!(req.pool_key(), "1,2");
        assert_eq!(req.extra, extra);
        // Packed form gives the same key.
        let packed =
            BlockRangeRequest::parse(&BlockRangeRequest::grpc_body(10, 20, &[0x1a, 2, 2, 1]))
                .unwrap();
        assert_eq!(packed.pool_key(), "1,2");
        // Unknown field 9 and height 0 are not cacheable.
        assert!(
            BlockRangeRequest::parse(&BlockRangeRequest::grpc_body(10, 20, &[0x48, 1])).is_none()
        );
        assert!(BlockRangeRequest::parse(&BlockRangeRequest::grpc_body(0, 20, &[])).is_none());
        // Compressed frame.
        let mut compressed = BlockRangeRequest::grpc_body(10, 20, &[]);
        compressed[0] = 1;
        assert!(BlockRangeRequest::parse(&compressed).is_none());
        // A field length near 2^64 (the offset plus it would overflow) is refused, not a panic.
        for tag in [0x0a, 0x12, 0x1a] {
            let mut msg = vec![tag];
            msg.extend_from_slice(&[0xff; 9]);
            msg.push(0x01);
            assert!(BlockRangeRequest::parse(&grpc_frame_vec(&msg)).is_none());
        }
    }

    #[tokio::test]
    async fn interleaved_hits_and_gaps_equal_upstream_byte_for_byte() {
        // Tip far above: the range is below the index window, cached blocks are trusted.
        let rig = Rig::new(10_000, Some(10_000), false);
        for h in (1000..=1004).chain(1010..=1011) {
            rig.cache_block(h, false);
        }
        let (body, trailers) = collect(&rig.cache, request(1000, 1020)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(1000, 1020)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
        // Two maximal gaps, nothing else, went upstream.
        assert_eq!(rig.calls(), vec![(1005, 1009), (1012, 1020)]);
        settle().await;
        // Every fetched block is now stored, without a TTL.
        for h in 1000..=1020 {
            assert_eq!(
                rig.store.get(&rig.key(h)),
                Some(Bytes::from(rig.chain.msg(h))),
                "height {h}"
            );
            assert_eq!(rig.store.ttl(&rig.key(h)), Some(None), "no TTL at {h}");
        }
    }

    #[tokio::test]
    async fn descending_ranges_walk_in_request_order() {
        let rig = Rig::new(10_000, Some(10_000), false);
        for h in 1003..=1005 {
            rig.cache_block(h, false);
        }
        let (body, _) = collect(&rig.cache, request(1008, 1000)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(1008, 1000)));
        assert_eq!(rig.calls(), vec![(1008, 1006), (1002, 1000)]);
    }

    #[tokio::test]
    async fn pool_types_key_and_upstream_filter() {
        let rig = Rig::new(10_000, Some(10_000), false);
        let extra = vec![0x18, 2];
        let req =
            BlockRangeRequest::parse(&BlockRangeRequest::grpc_body(500, 503, &extra)).unwrap();
        let (body, _) = collect(&rig.cache, req).await;
        assert_eq!(body, concat(&rig.chain.frames_for(500, 503)));
        assert_eq!(
            rig.lwd.calls.lock().unwrap().clone(),
            vec![(500, 503, extra)]
        );
        settle().await;
        let prefix = rig.store.key_prefix(42);
        assert!(rig.store.get(&block_key(&prefix, "2", 500)).is_some());
        assert!(rig.store.get(&rig.key(500)).is_none());
        assert_eq!(
            rig.cache.pools().all(),
            vec!["".to_string(), "2".to_string()]
        );
    }

    #[tokio::test]
    async fn validated_stale_block_is_dropped_and_refetched() {
        // Inside the window: 2000..=2010 indexed; the cached 2005 is from another fork.
        let rig = Rig::new(2100, Some(2100), false);
        for h in 2000..=2010 {
            if h == 2005 {
                rig.store.put(&rig.key(h), block_msg(h, 1));
                rig.index(h, rig.chain.hash_at(h));
            } else {
                rig.cache_block(h, true);
            }
        }
        let (body, trailers) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
        // Only the stale height was a miss (validation, not continuity, caught it).
        assert_eq!(rig.calls(), vec![(2005, 2005)]);
        settle().await;
        assert_eq!(
            rig.store.get(&rig.key(2005)),
            Some(Bytes::from(rig.chain.msg(2005))),
            "stale entry replaced by the upstream block"
        );
    }

    #[tokio::test]
    async fn unindexed_blocks_inside_the_window_are_not_served() {
        let rig = Rig::new(2100, Some(2100), false);
        for h in 2000..=2010 {
            rig.cache_block(h, false);
        }
        let (body, _) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(rig.calls(), vec![(2000, 2010)], "all misses, one gap");
        // The entries are kept: the index may still arrive.
        assert!(rig.store.get(&rig.key(2000)).is_some());
        // Once indexed, they are served without any upstream call.
        for h in 2000..=2010 {
            rig.index(h, rig.chain.hash_at(h));
        }
        let (body, _) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(rig.calls().len(), 1);
    }

    #[tokio::test]
    async fn unknown_tip_serves_only_indexed_blocks() {
        let rig = Rig::new(10_000, None, false);
        rig.cache_block(10, true);
        rig.cache_block(11, false);
        let (body, _) = collect(&rig.cache, request(10, 12)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(10, 12)));
        assert_eq!(rig.calls(), vec![(11, 12)]);
    }

    #[tokio::test]
    async fn tip_zone_blocks_are_stored() {
        let rig = Rig::new(1000, Some(1000), false);
        let (body, _) = collect(&rig.cache, request(990, 1000)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(990, 1000)));
        settle().await;
        for h in 990..=1000 {
            assert_eq!(
                rig.store.get(&rig.key(h)),
                Some(Bytes::from(rig.chain.msg(h))),
                "{h}"
            );
        }
    }

    #[tokio::test]
    async fn continuity_catches_a_stale_trusted_block() {
        // Below the window (no index): 2005 is from another fork, caught by prevHash/hash.
        let rig = Rig::new(10_000, Some(10_000), false);
        for h in 2000..=2010 {
            if h == 2005 {
                rig.store.put(&rig.key(h), block_msg(h, 1));
            } else {
                rig.cache_block(h, false);
            }
        }
        let (body, trailers) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
        // The mismatch was found at 2004 -> 2005 (2004 held, 2005 cached): both keys dropped and
        // the rest refetched from 2004 without the cache.
        assert_eq!(rig.calls(), vec![(2004, 2010)]);
        settle().await;
        assert_eq!(
            rig.store.get(&rig.key(2005)),
            Some(Bytes::from(rig.chain.msg(2005)))
        );
    }

    #[tokio::test]
    async fn cached_block_that_does_not_chain_to_upstream_is_replaced() {
        let rig = Rig::new(10_000, Some(10_000), false);
        // 3000 cached from the wrong fork, 3001.. missing: the held cached block fails against
        // the first upstream block and is refetched.
        rig.store.put(&rig.key(3000), block_msg(3000, 1));
        let (body, _) = collect(&rig.cache, request(3000, 3003)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(3000, 3003)));
        assert_eq!(rig.calls(), vec![(3001, 3003), (3000, 3003)]);
    }

    #[tokio::test]
    async fn local_lru_serves_blocks_without_reading_them_from_redis() {
        let rig = Rig::new(2100, Some(2100), true);
        let local = rig.local.clone().unwrap();
        let (body, _) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(rig.calls(), vec![(2000, 2010)]);
        settle().await;
        // Fetched blocks are in the local LRU and in Redis.
        assert!(local.get(&rig.key(2000)).is_some());
        assert!(rig.store.get(&rig.key(2000)).is_some());
        for h in 2000..=2010 {
            rig.index(h, rig.chain.hash_at(h));
        }
        rig.store.mgets.lock().unwrap().clear();
        let (body, _) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(rig.calls().len(), 1, "served from cache");
        // The MGET asked Redis for the index only.
        let mgets = rig.store.mgets.lock().unwrap().clone();
        assert_eq!(mgets.len(), 1);
        assert!(
            mgets[0].iter().all(|k| k.contains(":chain:v1:index:")),
            "{:?}",
            mgets[0]
        );
        assert_eq!(mgets[0].len(), 11);
        // A reorg under a local copy is caught by the index: the stale local entry is dropped.
        rig.chain.reorg_from(2010, 1);
        rig.index(2010, rig.chain.hash_at(2010));
        let (body, _) = collect(&rig.cache, request(2009, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2009, 2010)));
        assert_eq!(rig.calls().last(), Some(&(2010, 2010)));
        settle().await;
        assert_eq!(
            local.get(&rig.key(2010)),
            Some(Bytes::from(rig.chain.msg(2010)))
        );
    }

    #[tokio::test]
    async fn identical_gaps_share_one_upstream_call() {
        let store = Arc::new(MemStore::default());
        let chain = Arc::new(FakeChain::new(10_000));
        store.tip.set(Tip {
            height: 10_000,
            hash: chain.hash_at(10_000),
        });
        let lwd = Arc::new(FakeLwd {
            chain: chain.clone(),
            calls: std::sync::Mutex::new(vec![]),
            delay: Some(std::time::Duration::from_millis(50)),
        });
        let cache = Arc::new(BlockRangeCache::new(
            store.clone(),
            lwd.clone(),
            None,
            Arc::new(PoolKeys::default()),
            "testnet".to_string(),
        ));
        let (a, b, c) = tokio::join!(
            collect(&cache, request(100, 160)),
            collect(&cache, request(100, 160)),
            collect(&cache, request(100, 160)),
        );
        let want = concat(&chain.frames_for(100, 160));
        assert_eq!(a.0, want);
        assert_eq!(b.0, want);
        assert_eq!(c.0, want);
        assert_eq!(lwd.calls.lock().unwrap().len(), 1, "singleflight");
        assert_eq!(cache.flights.in_flight(), 0);
    }

    #[tokio::test]
    async fn upstream_grpc_error_is_forwarded_as_trailers() {
        struct Failing;
        impl BlockSource for Failing {
            fn fetch(&self, _body: Vec<u8>) -> BoxFuture<'static, Result<UpstreamResponse>> {
                Box::pin(async {
                    Ok(UpstreamResponse {
                        status: 200,
                        headers: vec![
                            ("content-type".to_string(), "application/grpc".to_string()),
                            ("grpc-status".to_string(), "14".to_string()),
                            ("grpc-message".to_string(), "unavailable".to_string()),
                        ],
                        body: Box::pin(futures_util::stream::empty()),
                    })
                })
            }
        }
        let store = Arc::new(MemStore::default());
        let cache = Arc::new(BlockRangeCache::new(
            store,
            Arc::new(Failing),
            None,
            Arc::new(PoolKeys::default()),
            "testnet".to_string(),
        ));
        let (body, trailers) = collect(&cache, request(1, 3)).await;
        assert!(body.is_empty());
        assert_eq!(
            trailers,
            vec![
                ("grpc-status".to_string(), "14".to_string()),
                ("grpc-message".to_string(), "unavailable".to_string()),
            ]
        );
    }

    /// The Client never gets an upstream call's error text, and a trailers-only answer ends
    /// with its trailer fields only.
    #[tokio::test]
    async fn upstream_failures_end_with_fixed_texts_and_trailer_fields_only() {
        /// 0: the call fails, 1: a trailers-only error, 2: the stream breaks after the head.
        struct Broken(u8);
        impl BlockSource for Broken {
            fn fetch(&self, _body: Vec<u8>) -> BoxFuture<'static, Result<UpstreamResponse>> {
                let mode = self.0;
                Box::pin(async move {
                    if mode == 0 {
                        return Err(anyhow::anyhow!("connect 10.1.2.3:9067: /srv/lwd refused"));
                    }
                    if mode == 2 {
                        return Ok(UpstreamResponse {
                            status: 200,
                            headers: vec![(
                                "content-type".to_string(),
                                "application/grpc".to_string(),
                            )],
                            body: Box::pin(futures_util::stream::iter(vec![Err(anyhow::anyhow!(
                                "connect 10.1.2.3:9067 /srv/lwd: cut"
                            ))])),
                        });
                    }
                    Ok(UpstreamResponse {
                        status: 200,
                        headers: vec![
                            ("content-type".to_string(), "application/grpc".to_string()),
                            ("grpc-encoding".to_string(), "identity".to_string()),
                            ("grpc-status".to_string(), "5".to_string()),
                            ("grpc-message".to_string(), "not found".to_string()),
                        ],
                        body: Box::pin(futures_util::stream::empty()),
                    })
                })
            }
        }
        for (mode, want) in [
            (
                0,
                [
                    ("grpc-status", "14"),
                    ("grpc-message", "upstream unavailable"),
                ],
            ),
            (1, [("grpc-status", "5"), ("grpc-message", "not found")]),
            (
                2,
                [
                    ("grpc-status", "13"),
                    ("grpc-message", "upstream stream failed"),
                ],
            ),
        ] {
            let cache = Arc::new(BlockRangeCache::new(
                Arc::new(MemStore::default()),
                Arc::new(Broken(mode)),
                None,
                Arc::new(PoolKeys::default()),
                "testnet".to_string(),
            ));
            let (body, trailers) = collect(&cache, request(1, 3)).await;
            assert!(body.is_empty());
            let want: Vec<(String, String)> = want
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect();
            assert_eq!(trailers, want);
        }
    }

    #[tokio::test]
    async fn upstream_short_range_ends_cleanly() {
        // lightwalletd only has blocks up to 505: the client gets 500..=505 and grpc-status 0,
        // as it would directly.
        let rig = Rig::new(505, Some(505), false);
        let (body, trailers) = collect(&rig.cache, request(500, 510)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(500, 505)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
    }

    #[tokio::test]
    async fn fetched_blocks_are_routed_by_height_between_tiers() {
        // Tip 10_000: heights <= 9_900 are final (permanent), above stay in the cache Redis.
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000);
        let (body, _) = collect(&rig.cache, request(9_890, 9_910)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(9_890, 9_910)));
        settle().await;
        for h in 9_890..=9_900 {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(rig.chain.msg(h))),
                "final height {h} in the permanent tier"
            );
            assert_eq!(
                rig.store.get(&rig.key(h)),
                None,
                "{h} not in the cache tier"
            );
        }
        for h in 9_901..=9_910 {
            assert_eq!(rig.perm().get(&rig.perm_key(h)), None, "{h} not permanent");
            assert_eq!(
                rig.store.get(&rig.key(h)),
                Some(Bytes::from(rig.chain.msg(h))),
                "{h} in the cache tier"
            );
        }
        // Below the permanent floor: cache tier even though final.
        let (_, _) = collect(&rig.cache, request(500, 502)).await;
        settle().await;
        assert_eq!(rig.perm().get(&rig.perm_key(500)), None);
        assert!(rig.store.get(&rig.key(500)).is_some());
    }

    #[tokio::test]
    async fn permanent_hits_never_call_upstream_nor_the_cache_redis() {
        // No tip known at all: permanent entries are still served (final by construction).
        let rig = Rig::with_permanent(10_000, None, false, 1000);
        for h in 2000..=2020 {
            rig.perm().put(&rig.perm_key(h), rig.chain.msg(h));
        }
        let (body, trailers) = collect(&rig.cache, request(2000, 2020)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2020)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
        assert!(rig.calls().is_empty(), "no upstream call");
        assert!(
            rig.store.mgets.lock().unwrap().is_empty(),
            "no cache Redis round trip when every height is permanent"
        );
        // Descending order too.
        let (body, _) = collect(&rig.cache, request(2020, 2000)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2020, 2000)));
        assert!(rig.calls().is_empty());
    }

    #[tokio::test]
    async fn permanent_misses_fall_through_to_cache_then_upstream() {
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000);
        // 3000..=3002 permanent, 3003 in the cache tier (trusted below the window), 3004 nowhere.
        for h in 3000..=3002 {
            rig.perm().put(&rig.perm_key(h), rig.chain.msg(h));
        }
        rig.cache_block(3003, false);
        let (body, _) = collect(&rig.cache, request(3000, 3004)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(3000, 3004)));
        assert_eq!(rig.calls(), vec![(3004, 3004)]);
        settle().await;
        // The final block found in the cache tier was copied to the permanent tier, and the
        // fetched one was stored there directly.
        assert_eq!(
            rig.perm().get(&rig.perm_key(3003)),
            Some(Bytes::from(rig.chain.msg(3003)))
        );
        assert_eq!(
            rig.perm().get(&rig.perm_key(3004)),
            Some(Bytes::from(rig.chain.msg(3004)))
        );
        assert_eq!(rig.store.get(&rig.key(3004)), None);
    }

    #[tokio::test]
    async fn permanent_tier_down_is_fail_open() {
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000);
        rig.perm()
            .down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (body, trailers) = collect(&rig.cache, request(4000, 4005)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(4000, 4005)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
        assert_eq!(rig.calls(), vec![(4000, 4005)]);
    }

    #[tokio::test]
    async fn permanent_keys_are_per_pool_filter() {
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000);
        let extra = vec![0x18, 2];
        let req =
            BlockRangeRequest::parse(&BlockRangeRequest::grpc_body(5000, 5002, &extra)).unwrap();
        let (body, _) = collect(&rig.cache, req.clone()).await;
        assert_eq!(body, concat(&rig.chain.frames_for(5000, 5002)));
        settle().await;
        assert!(rig
            .perm()
            .get(&permanent_block_key("testnet", "2", 5000))
            .is_some());
        assert_eq!(
            rig.perm().get(&rig.perm_key(5000)),
            None,
            "unfiltered variant untouched"
        );
        // The unfiltered request is a miss and goes upstream with no filter: lightwalletd's
        // filtering is never re-implemented in the gateway.
        let (body, _) = collect(&rig.cache, request(5000, 5002)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(5000, 5002)));
        assert_eq!(
            rig.lwd.calls.lock().unwrap().clone(),
            vec![(5000, 5002, extra), (5000, 5002, vec![])]
        );
        // The filtered request is now a permanent hit.
        let before = rig.calls().len();
        let (_, _) = collect(&rig.cache, req).await;
        assert_eq!(rig.calls().len(), before);
    }

    #[tokio::test]
    async fn oversized_blocks_bypass_the_local_lru_but_are_stored() {
        let rig = Rig::with_permanent(10_000, Some(10_000), true, 1000);
        let local = rig.local.clone().unwrap();
        // A 100 KiB block at 6000, a normal one at 6001.
        let big = {
            let mut m = rig.chain.msg(6000);
            // Field 7 (vtx) as one length-delimited blob of 100 KiB.
            m.push(0x3a);
            let len = 100 * 1024u64;
            let mut l = len;
            while l >= 0x80 {
                m.push((l as u8 & 0x7f) | 0x80);
                l >>= 7;
            }
            m.push(l as u8);
            m.extend(std::iter::repeat_n(0u8, len as usize));
            m
        };
        rig.perm().put(&rig.perm_key(6000), big.clone());
        rig.perm().put(&rig.perm_key(6001), rig.chain.msg(6001));
        let (body, _) = collect(&rig.cache, request(6000, 6001)).await;
        let mut want = grpc_frame(&big).to_vec();
        want.extend_from_slice(&grpc_frame(&rig.chain.msg(6001)));
        assert_eq!(body, want);
        assert!(rig.calls().is_empty());
        assert_eq!(
            local.get(&rig.perm_key(6000)),
            None,
            "over the cap: not in the LRU"
        );
        assert!(local.get(&rig.perm_key(6001)).is_some());
        // A small fetched block: stored in the tier and admitted to the LRU.
        let (_, _) = collect(&rig.cache, request(6002, 6002)).await;
        settle().await;
        assert!(rig.perm().get(&rig.perm_key(6002)).is_some());
        assert!(
            local.get(&rig.perm_key(6002)).is_some(),
            "small fetched block is admitted"
        );
    }

    #[tokio::test]
    async fn with_repair_a_stale_permanent_entry_is_reported_and_left_to_the_repair() {
        // 3000..=3004 hold blocks of another chain in the permanent tier; their neighbours are
        // canonical. The first broken link (2999 -> 3000) is found between two final entries.
        // 3007..=3008 are not stored at all.
        let rig = Rig::with_permanent(10_000, Some(10_000), true, 1000).repairing();
        for h in 2998..=3006 {
            let msg = if (3000..=3004).contains(&h) {
                block_msg(h, 1)
            } else {
                rig.chain.msg(h)
            };
            rig.perm().put(&rig.perm_key(h), msg);
        }
        let local = rig.local.clone().unwrap();
        let (body, trailers) = collect(&rig.cache, request(2998, 3008)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2998, 3008)));
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
        // The rest of the range came from upstream, from the held block on.
        assert_eq!(rig.calls(), vec![(2999, 3008)]);
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:2999"));
        // Nothing was deleted from the permanent tier, nor overwritten by the refetch: one
        // fetch is no proof; the follower's repair checks it against the index.
        for h in 3000..=3004 {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(block_msg(h, 1))),
                "{h} left to the repair"
            );
        }
        // The refetched final blocks were stored nowhere, not even where nothing was, and the
        // pair that did not chain was dropped from the LRU.
        for h in 3007..=3008 {
            assert_eq!(rig.perm().get(&rig.perm_key(h)), None, "{h}");
            assert_eq!(rig.store.get(&rig.key(h)), None, "{h}");
            assert_eq!(local.get(&rig.perm_key(h)), None, "{h}");
        }
        assert_eq!(local.get(&rig.perm_key(3000)), None);
        assert_eq!(local.get(&rig.perm_key(2999)), None);
    }

    #[tokio::test]
    async fn without_repair_a_stale_permanent_entry_is_dropped_and_refetched_as_before() {
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000);
        for h in 2998..=3006 {
            let msg = if (3000..=3004).contains(&h) {
                block_msg(h, 1)
            } else {
                rig.chain.msg(h)
            };
            rig.perm().put(&rig.perm_key(h), msg);
        }
        let (body, _) = collect(&rig.cache, request(2998, 3006)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2998, 3006)));
        assert_eq!(rig.calls(), vec![(2999, 3006)]);
        settle().await;
        assert_eq!(rig.suspect().await, None, "nothing reported");
        for h in 2999..=3006 {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(rig.chain.msg(h))),
                "{h} replaced by the refetch"
            );
        }
    }

    #[tokio::test]
    async fn with_repair_a_backend_on_another_chain_does_not_replace_correct_final_entries() {
        // 4000..=4010 are stored and correct. The backend answering the gap 4011..=4012 is on
        // another chain from 4005: its 4011 does not chain to the stored 4010.
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000).repairing();
        for h in 4000..=4010 {
            rig.perm().put(&rig.perm_key(h), rig.chain.msg(h));
        }
        let correct: Vec<Vec<u8>> = (4000..=4010).map(|h| rig.chain.msg(h)).collect();
        rig.chain.reorg_from(4005, 2);
        let (body, _) = collect(&rig.cache, request(4000, 4012)).await;
        // The client gets what the backend answers from the held block on, as before.
        let mut want = Vec::new();
        for msg in &correct[..10] {
            want.extend_from_slice(&grpc_frame(msg));
        }
        want.extend_from_slice(&concat(&rig.chain.frames_for(4010, 4012)));
        assert_eq!(body, want);
        assert_eq!(rig.calls(), vec![(4011, 4012), (4010, 4012)]);
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:4010"));
        settle().await;
        // The stored entries stay as they were: the refetch from 4010 stored nothing final.
        // (The first gap's blocks were written through, as before, where nothing was stored;
        // the repair checks them against the index like any other final entry.)
        for h in 4000..=4010 {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(correct[(h - 4000) as usize].clone())),
                "{h} untouched"
            );
        }
    }

    #[tokio::test]
    async fn with_repair_a_non_final_entry_that_does_not_chain_is_dropped_as_before() {
        // Inside the finality depth: 2095's hash is the index's, but its parent link is wrong.
        let rig = Rig::new(2100, Some(2100), false).repairing();
        for h in 2090..=2099 {
            rig.cache_block(h, true);
        }
        rig.store.put(
            &rig.key(2095),
            block_with(2095, rig.chain.hash_at(2095), vec![0xee; 32]),
        );
        let (body, _) = collect(&rig.cache, request(2090, 2099)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2090, 2099)));
        assert_eq!(rig.calls(), vec![(2094, 2099)]);
        assert_eq!(rig.suspect().await, None, "not a final entry");
        settle().await;
        assert_eq!(
            rig.store.get(&rig.key(2095)),
            Some(Bytes::from(rig.chain.msg(2095))),
            "dropped and replaced by the refetch"
        );
    }

    #[tokio::test]
    async fn suspects_are_reported_once_per_interval_and_never_over_a_pending_one() {
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000).repairing();
        let key = crate::final_repair::suspect_key(&rig.store.chain_prefix());
        rig.store
            .set_nx_px(key.clone(), "reorg:2500:3000".to_string(), 60_000)
            .await;
        rig.perm().put(&rig.perm_key(3000), block_msg(3000, 1));
        rig.perm().put(&rig.perm_key(2999), rig.chain.msg(2999));
        let _ = collect(&rig.cache, request(2999, 3000)).await;
        assert_eq!(
            rig.suspect().await.as_deref(),
            Some("reorg:2500:3000"),
            "kept"
        );
        rig.store
            .release_lock(key.clone(), "reorg:2500:3000".to_string())
            .await;
        let _ = collect(&rig.cache, request(2999, 3000)).await;
        assert_eq!(rig.suspect().await, None, "within the interval");
    }

    #[tokio::test]
    async fn with_repair_a_refetch_after_any_mismatch_stores_no_final_block() {
        // Descending from the tip zone: 5060..=5050 cached (not final, indexed), 5049..=5001
        // missing, 5000..=4990 stored final and correct. The backend answering the gap left the
        // chain at 4995: its 5049 does not chain to the held 5050, a non-final entry.
        let rig = Rig::with_permanent(5100, Some(5100), false, 1000).repairing();
        for h in 5050..=5060 {
            rig.cache_block(h, true);
        }
        let correct: Vec<Vec<u8>> = (4990..=5000).map(|h| rig.chain.msg(h)).collect();
        // 4997 is not stored at all.
        for h in (4990..=5000).filter(|h| *h != 4997) {
            rig.perm().put(&rig.perm_key(h), rig.chain.msg(h));
        }
        rig.chain.reorg_from(4995, 2);
        let _ = collect(&rig.cache, request(5060, 4990)).await;
        settle().await;
        for h in (4990..=5000).filter(|h| *h != 4997) {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(correct[(h - 4990) as usize].clone())),
                "{h} untouched"
            );
        }
        assert_eq!(rig.perm().get(&rig.perm_key(4997)), None, "not stored");
        assert_eq!(rig.store.get(&rig.key(4997)), None, "not stored");
    }

    #[tokio::test]
    async fn with_repair_a_failed_permanent_read_overwrites_nothing() {
        // The permanent tier answers nothing (as on an error) while it takes writes; the
        // backend answering is on another chain from 6000.
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000).repairing();
        let correct: Vec<Vec<u8>> = (6000..=6005).map(|h| rig.chain.msg(h)).collect();
        for h in 6000..=6005 {
            rig.perm().put(&rig.perm_key(h), rig.chain.msg(h));
        }
        rig.chain.reorg_from(6000, 2);
        rig.perm()
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (body, _) = collect(&rig.cache, request(6000, 6005)).await;
        assert_eq!(
            body,
            concat(&rig.chain.frames_for(6000, 6005)),
            "served from upstream"
        );
        settle().await;
        for h in 6000..=6005 {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(correct[(h - 6000) as usize].clone())),
                "{h} untouched"
            );
        }
    }

    #[tokio::test]
    async fn with_repair_a_final_cache_tier_entry_is_reported_not_deleted() {
        // No permanent tier: final blocks live in the cache tier, trusted below the window.
        let rig = Rig::new(10_000, Some(10_000), false).repairing();
        for h in 2000..=2010 {
            if h == 2005 {
                rig.store.put(&rig.key(h), block_msg(h, 1));
            } else {
                rig.cache_block(h, false);
            }
        }
        let (body, _) = collect(&rig.cache, request(2000, 2010)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(2000, 2010)));
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:2004"));
        settle().await;
        assert_eq!(
            rig.store.get(&rig.key(2005)),
            Some(Bytes::from(block_msg(2005, 1))),
            "left to the repair"
        );
    }

    #[tokio::test]
    async fn with_repair_a_failed_cache_read_overwrites_no_final_cache_entry() {
        // No permanent tier; the cache Redis answers nothing (as on an error) while it takes
        // writes; the backend answering is on another chain from 7000.
        let rig = Rig::new(10_000, Some(10_000), true).repairing();
        let correct: Vec<Vec<u8>> = (7000..=7005).map(|h| rig.chain.msg(h)).collect();
        for h in 7000..=7005 {
            rig.cache_block(h, false);
        }
        rig.chain.reorg_from(7000, 2);
        rig.store
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (body, _) = collect(&rig.cache, request(7000, 7005)).await;
        assert_eq!(
            body,
            concat(&rig.chain.frames_for(7000, 7005)),
            "served from upstream"
        );
        settle().await;
        for h in 7000..=7005 {
            assert_eq!(
                rig.store.get(&rig.key(h)),
                Some(Bytes::from(correct[(h - 7000) as usize].clone())),
                "{h} untouched"
            );
            assert_eq!(
                rig.local.as_ref().unwrap().get(&rig.key(h)),
                None,
                "{h} not in the LRU"
            );
        }
    }

    #[tokio::test]
    async fn with_repair_a_fetched_final_block_is_stored_but_not_put_in_the_lru() {
        let rig = Rig::with_permanent(10_000, Some(10_000), true, 1000).repairing();
        let local = rig.local.clone().unwrap();
        let (_, _) = collect(&rig.cache, request(3000, 3003)).await;
        settle().await;
        for h in 3000..=3003 {
            assert_eq!(
                rig.perm().get(&rig.perm_key(h)),
                Some(Bytes::from(rig.chain.msg(h)))
            );
            assert_eq!(local.get(&rig.perm_key(h)), None, "{h}");
        }
        // A block above the finality depth is put in the LRU as before.
        let (_, _) = collect(&rig.cache, request(9_990, 9_991)).await;
        assert!(local.get(&rig.key(9_990)).is_some());
    }

    #[tokio::test]
    async fn with_repair_an_entry_read_without_a_tip_is_not_deleted() {
        // No tip known: an indexed cache tier entry is served, and a backend on another chain
        // answering the next gap does not make it go.
        let rig = Rig::new(10_000, None, false).repairing();
        rig.cache_block(5000, true);
        let correct = rig.chain.msg(5000);
        rig.chain.reorg_from(5000, 2);
        let (_, _) = collect(&rig.cache, request(5000, 5002)).await;
        settle().await;
        assert_eq!(rig.store.get(&rig.key(5000)), Some(Bytes::from(correct)));
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:5000"));
    }

    #[tokio::test]
    async fn with_repair_the_lower_height_of_a_mixed_pair_is_reported() {
        // Descending: the held stored final 3001 (another chain) does not chain to the
        // upstream 3000: the lower height of the pair, 3000, is reported.
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000).repairing();
        rig.perm().put(&rig.perm_key(3001), block_msg(3001, 1));
        let _ = collect(&rig.cache, request(3001, 3000)).await;
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:3000"));
        // Ascending: the held upstream 3010 does not chain to the stored final 3011: 3010.
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000).repairing();
        rig.perm().put(&rig.perm_key(3011), block_msg(3011, 1));
        let _ = collect(&rig.cache, request(3010, 3011)).await;
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:3010"));
    }

    #[tokio::test]
    async fn with_repair_a_final_entry_the_index_does_not_name_is_reported_not_deleted() {
        // Inside the index window but final: the index names other blocks at 1900..=1905.
        let rig = Rig::new(2100, Some(2100), false).repairing();
        for h in 1900..=1905 {
            rig.cache_block(h, false);
            rig.index(h, hash_at(h, 1));
        }
        let (body, _) = collect(&rig.cache, request(1900, 1905)).await;
        assert_eq!(
            body,
            concat(&rig.chain.frames_for(1900, 1905)),
            "from upstream"
        );
        assert_eq!(rig.suspect().await.as_deref(), Some("mismatch:1900"));
        for h in 1900..=1905 {
            assert_eq!(
                rig.store.get(&rig.key(h)),
                Some(Bytes::from(rig.chain.msg(h))),
                "{h} kept"
            );
        }
        // Not final (within 100 of the tip): dropped and replaced as before.
        rig.store.put(&rig.key(2050), block_msg(2050, 3));
        rig.index(2050, rig.chain.hash_at(2050));
        let _ = collect(&rig.cache, request(2050, 2050)).await;
        settle().await;
        assert_eq!(
            rig.store.get(&rig.key(2050)),
            Some(Bytes::from(rig.chain.msg(2050))),
            "replaced by the refetch"
        );
    }

    #[tokio::test]
    async fn with_repair_an_entry_read_as_final_stays_when_the_tip_goes_during_the_fetch() {
        let store = Arc::new(MemStore::default());
        let chain = Arc::new(FakeChain::new(10_000));
        store.tip.set(Tip {
            height: 10_000,
            hash: chain.hash_at(10_000),
        });
        let lwd = Arc::new(FakeLwd {
            chain: chain.clone(),
            calls: std::sync::Mutex::new(vec![]),
            delay: Some(std::time::Duration::from_millis(100)),
        });
        let cache = Arc::new(
            BlockRangeCache::new(
                store.clone(),
                lwd,
                None,
                Arc::new(PoolKeys::default()),
                "testnet".to_string(),
            )
            .with_final_repair(true),
        );
        let key = block_key(&store.key_prefix(42), "", 5000);
        store.put(&key, chain.msg(5000));
        let correct = chain.msg(5000);
        chain.reorg_from(5000, 2);
        let served = tokio::spawn({
            let cache = cache.clone();
            async move { collect(&cache, request(5000, 5002)).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        store.tip.clear();
        served.await.unwrap();
        settle().await;
        assert_eq!(store.get(&key), Some(Bytes::from(correct)));
        assert_eq!(
            store
                .lock_holder(crate::final_repair::suspect_key(&store.chain_prefix()))
                .await
                .flatten()
                .as_deref(),
            Some("mismatch:5000"),
            "reported"
        );
    }

    #[tokio::test]
    async fn with_repair_a_value_read_before_a_flush_is_not_put_in_the_lru_after_it() {
        let rig = Rig::with_permanent(10_000, Some(10_000), true, 1000).repairing();
        let local = rig.local.clone().unwrap();
        rig.perm().put(&rig.perm_key(3000), rig.chain.msg(3000));
        *rig.perm().slow_mget.lock().unwrap() = Some(std::time::Duration::from_millis(100));
        let served = tokio::spawn({
            let cache = rig.cache.clone();
            async move { collect(&cache, request(3000, 3000)).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        local.clear();
        served.await.unwrap();
        assert_eq!(local.get(&rig.perm_key(3000)), None);
    }

    #[tokio::test]
    async fn with_repair_the_copy_of_a_final_cache_block_keeps_a_permanent_entry() {
        // The permanent read answers nothing (as on an error); the cache tier has the block, the
        // permanent tier another entry: the copy writes only where none is.
        let rig = Rig::with_permanent(10_000, Some(10_000), false, 1000).repairing();
        rig.cache_block(3000, false);
        rig.perm()
            .put(&rig.perm_key(3000), b"entry already there".to_vec());
        rig.perm()
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (body, _) = collect(&rig.cache, request(3000, 3000)).await;
        assert_eq!(body, concat(&rig.chain.frames_for(3000, 3000)));
        settle().await;
        assert_eq!(
            rig.perm().get(&rig.perm_key(3000)),
            Some(Bytes::from_static(b"entry already there"))
        );
        assert!(
            rig.store.get(&rig.key(3000)).is_some(),
            "the cache copy stays"
        );
    }

    #[tokio::test]
    async fn with_repair_a_final_entry_stays_final_when_the_tip_goes_back() {
        // No permanent tier; 2000 was final against the tip seen first (10000); then the tip
        // goes back to 2050 (a backend behind on another chain).
        let rig = Rig::new(10_000, Some(10_000), false).repairing();
        rig.cache_block(2000, true);
        let (_, _) = collect(&rig.cache, request(2000, 2000)).await;
        rig.store.tip.set(Tip {
            height: 2050,
            hash: rig.chain.hash_at(2050),
        });
        let correct = rig.chain.msg(2000);
        rig.chain.reorg_from(2000, 2);
        let (_, _) = collect(&rig.cache, request(2000, 2002)).await;
        settle().await;
        assert_eq!(rig.store.get(&rig.key(2000)), Some(Bytes::from(correct)));
    }

    #[tokio::test]
    async fn with_repair_a_report_deeper_than_the_repair_walks_is_not_written() {
        let rig = Rig::with_permanent(30_000, Some(30_000), false, 1000).repairing();
        rig.perm().put(&rig.perm_key(5000), block_msg(5000, 1));
        rig.perm().put(&rig.perm_key(4999), rig.chain.msg(4999));
        let _ = collect(&rig.cache, request(4999, 5000)).await;
        assert_eq!(rig.suspect().await, None);
    }

    #[test]
    fn splitter_reassembles_frames_across_pushes() {
        let chain = FakeChain::new(10);
        let frames = chain.frames_for(1, 3);
        let all = concat(&frames);
        let mut splitter = GrpcSplitter::default();
        let mut out = Vec::new();
        for piece in all.chunks(11) {
            out.extend(splitter.push(piece));
        }
        assert_eq!(out, frames);
        assert_eq!(splitter.remainder(), 0);
    }
}
