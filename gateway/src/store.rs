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

//! The key-value store behind the chain-validated cache, as a trait.
//!
//! `cache::ResponseCache` implements it on Redis (fail-open: every error reads as "not
//! there" and writes are dropped); tests use [`test_support::MemStore`]. Two key families
//! live in it:
//!
//! - **Cached entries** under `key_prefix(epoch)` =
//!   `ohttp:{network}:{backend}:{epoch}:v{KEY_VERSION}:{policy_hash}:` (blocks, tree states,
//!   transactions, tip-scoped answers). Writes are epoch-checked.
//! - **Chain state** under `chain_prefix()` = `ohttp:{network}:{backend}:chain:v1:`: the
//!   `height -> hash` index, the tip and the leader lock. It is chain truth, not a cached
//!   answer, so neither the epoch nor the policy hash is part of it; bumping the epoch flushes
//!   every epoch-prefixed answer and keeps the index (the permanent tier has its own keys and
//!   survives it).

use bytes::Bytes;
use futures_util::future::BoxFuture;
use std::sync::Arc;
use std::time::Duration;

/// The chain tip as the follower knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tip {
    pub height: u64,
    pub hash: Vec<u8>,
}

/// A tip older than this is treated as unknown: tip-scoped answers then go upstream, and
/// validated entries are served only on a matching index entry.
pub const TIP_STALE_AFTER: Duration = Duration::from_secs(30);

/// The in-memory tip shared by the follower (writer) and the request paths (readers).
#[derive(Default)]
pub struct TipCell {
    inner: arc_swap::ArcSwapOption<(Tip, tokio::time::Instant)>,
    /// The highest tip height this process has seen (or been told of, see `final_repair`):
    /// never lowered, not by a lower tip nor by `clear`. A height once final against it stays
    /// final (`FINAL_REPAIR`).
    highest: std::sync::atomic::AtomicU64,
}

impl TipCell {
    pub fn new() -> Self {
        Self::default()
    }

    /// The tip, unless none was seen or the last one is older than [`TIP_STALE_AFTER`].
    pub fn get(&self) -> Option<Tip> {
        let v = self.inner.load_full()?;
        if v.1.elapsed() > TIP_STALE_AFTER {
            return None;
        }
        Some(v.0.clone())
    }

    /// The last tip seen, however old.
    pub fn get_any(&self) -> Option<Tip> {
        self.inner.load_full().map(|v| v.0.clone())
    }

    pub fn set(&self, tip: Tip) {
        self.set_at(tip, tokio::time::Instant::now());
    }

    /// Set `tip` as seen at `at` (not now): it goes stale [`TIP_STALE_AFTER`] after `at`.
    /// A tip other than the last one (a new block or a reorg) also starts a round of the
    /// lightwalletd tip poll at once (`lwd_endpoints::poll_tips_now`). Its height is what the
    /// choice of a lightwalletd instance for a read the cache checks against its key's tip
    /// looks for (`lwd_endpoints::note_chain_tip`), until it goes stale.
    pub fn set_at(&self, tip: Tip, at: tokio::time::Instant) {
        self.raise(tip.height);
        self.store_at(tip, at);
    }

    /// [`Self::set_at`] of a tip that is only a backend's word (a follower serving its own
    /// lightwalletd's tip): served, and told to the instance choice, the same way, but the
    /// highest tip seen stays.
    pub fn set_held_at(&self, tip: Tip, at: tokio::time::Instant) {
        self.store_at(tip, at);
    }

    fn store_at(&self, tip: Tip, at: tokio::time::Instant) {
        let changed = self.inner.load().as_ref().is_none_or(|v| v.0 != tip);
        crate::lwd_endpoints::note_chain_tip(Some((tip.height, (at + TIP_STALE_AFTER).into_std())));
        self.inner.store(Some(Arc::new((tip, at))));
        if changed {
            crate::lwd_endpoints::poll_tips_now();
        }
    }

    /// Raise the highest tip height seen to `height` (never lowers it).
    pub fn raise(&self, height: u64) {
        self.highest
            .fetch_max(height, std::sync::atomic::Ordering::Relaxed);
    }

    /// The highest tip height seen (0: none).
    pub fn highest(&self) -> u64 {
        self.highest.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Forget the highest tip height seen, as a process started afresh (tests).
    #[cfg(test)]
    pub fn forget_highest(&self) {
        self.highest.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// Forget the tip (unknown until the next `set`).
    pub fn clear(&self) {
        self.inner.store(None);
        crate::lwd_endpoints::note_chain_tip(None);
    }
}

/// A cached entry is always checked against the index when the index has its height; with no
/// index entry it is trusted only at depth > this below the tip (Zebra cannot reorg more than
/// 99 blocks).
pub const INDEX_WINDOW: u64 = 1000;

/// Blocks at depth >= this below a fresh tip are final (Zebra cannot reorg more than 99
/// blocks) and belong to the permanent tier.
pub const PERMANENT_DEPTH: u64 = 100;

/// Whether `height` is final against `tip`: at least [`PERMANENT_DEPTH`] below it.
pub fn is_final(height: u64, tip: &Tip) -> bool {
    height.saturating_add(PERMANENT_DEPTH) <= tip.height
}

/// Sapling activation height of `network`: the default lower bound of the permanent tier
/// (wallets never scan below it).
pub fn sapling_activation(network: &str) -> u64 {
    match network {
        "mainnet" => 419_200,
        _ => 280_000,
    }
}

/// The permanent tier key of the block at `height` for pool filter `pool`:
/// `perm:{network}:block:v1:{pool}:{height}`. No backend host, epoch or policy hash: a final
/// CompactBlock is the same whichever lightwalletd served it, so the data outlives backend
/// swaps and epoch bumps. `v1` is bumped only on a value format change.
pub fn permanent_block_key(network: &str, pool: &str, height: u64) -> String {
    format!("perm:{network}:block:v1:{pool}:{height}")
}

/// The permanent tier key of a final `GetTransaction` answer: `perm:{network}:tx:v1:{hash}`,
/// where `hash` is the hash of the request the cache tier keys it by (`rpc_cache`). No backend
/// host, epoch or policy hash, as for blocks.
pub fn permanent_tx_key(network: &str, request_hash: &str) -> String {
    format!("perm:{network}:tx:v1:{request_hash}")
}

/// The permanent tier counter of the bytes its `GetTransaction` answers take
/// ([`permanent_tx_key`]): `perm:{network}:txbytes:v1`.
pub fn permanent_tx_bytes_key(network: &str) -> String {
    format!("perm:{network}:txbytes:v1")
}

/// The permanent tier (a disk-backed Redis-protocol store): final blocks, no TTL, never evicted.
/// Fail-open like the cache: errors read as misses and dropped writes.
pub trait PermanentStore: Send + Sync {
    /// Values for `keys`, in order.
    fn mget(&self, keys: Vec<String>) -> BoxFuture<'_, Vec<Option<Bytes>>>;
    /// Store `value` under `key` with no expiry; true when written.
    fn set(&self, key: String, value: Bytes) -> BoxFuture<'_, bool>;
    /// Store `value` under `key` only where no entry is (`SET NX`), so that an entry once
    /// stored is never replaced: Some(true) when written, Some(false) when an entry was there,
    /// None when not answered (or a read-only replica).
    fn set_nx(&self, key: String, value: Bytes) -> BoxFuture<'_, Option<bool>>;
    /// [`Self::set_nx`] for every entry: whether each was written, None when any was not
    /// answered.
    fn set_many_nx(&self, entries: Vec<(String, Bytes)>) -> BoxFuture<'_, Option<Vec<bool>>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                out.push(self.set_nx(k, v).await?);
            }
            Some(out)
        })
    }
    /// Store every entry (the backfill's bulk path); true when all were written.
    fn set_many(&self, entries: Vec<(String, Bytes)>) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            for (k, v) in entries {
                if !self.set(k, v).await {
                    return false;
                }
            }
            true
        })
    }
    fn del(&self, keys: Vec<String>) -> BoxFuture<'_, ()>;
    /// [`Self::mget`] that tells an error from misses: None when the store did not answer.
    fn mget_checked(&self, keys: Vec<String>) -> BoxFuture<'_, Option<Vec<Option<Bytes>>>> {
        Box::pin(async move { Some(self.mget(keys).await) })
    }
    /// [`Self::del`] that reports whether the store confirmed it.
    fn del_checked(&self, keys: Vec<String>) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.del(keys).await;
            true
        })
    }
    /// Whether writes can go to this store now (false while it is a read-only replica: the
    /// callers keep such data in the cache tier instead).
    fn writable(&self) -> bool {
        true
    }
    /// `INCRBY key delta`: the new value, None when not answered (or a read-only replica, or a
    /// store without counters).
    fn incr_by(&self, _key: String, _delta: i64) -> BoxFuture<'_, Option<i64>> {
        Box::pin(async { None })
    }
}

/// What [`PinnedTier::stale`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinnedStale {
    /// Pinned entries found at the heights given.
    pub present: u64,
    /// The heights whose entry names another block than the one given.
    pub heights: Vec<u64>,
    /// The writer the entries were compared as (its generation: what it held, read through it
    /// or from a copy whose values it vouched for); None when they were read from a store that
    /// is a read-only replica (they can only be counted).
    pub writer: Option<u64>,
}

/// The pinned tree-state tier as the repair of final entries uses it (`final_repair`).
pub trait PinnedTier: Send + Sync {
    /// The pinned entries at the heights of `blocks` (height, CompactBlock hash) whose tree
    /// state names another block, as the store pinned entries are written to holds them, or
    /// read from the pinned store when that one is a read-only replica. None when a store did
    /// not answer (or its role is not known): nothing can be decided.
    fn stale(&self, blocks: Vec<(u64, Vec<u8>)>) -> BoxFuture<'_, Option<PinnedStale>>;
    /// Delete the entries `found` names, through the writer they were compared as: Some(true)
    /// when deleted, Some(false) when they were read from a read-only replica or the writer
    /// answers read-only (nothing deleted), None when that writer is no longer the one chosen
    /// or did not answer.
    fn delete(&self, found: PinnedStale) -> BoxFuture<'_, Option<bool>>;
}

/// Whether `named` (a hash as an answer carries it, in either byte order) names the block
/// whose CompactBlock hash is `block`.
pub fn names_block(named: &[u8], block: &[u8]) -> bool {
    named == block || named.iter().rev().eq(block.iter())
}

/// Key-value operations the cache needs. Every method is fail-open: an error reads as a miss
/// (`None` values) and a dropped write.
pub trait CacheStore: Send + Sync {
    /// The current cache epoch (operator-bumpable to flush every epoch-prefixed cached answer;
    /// the permanent tier is not affected).
    fn epoch(&self) -> BoxFuture<'_, u64>;
    /// Prefix of every cached entry of `epoch`.
    fn key_prefix(&self, epoch: u64) -> String;
    /// Prefix of the chain state (index, tip, lock).
    fn chain_prefix(&self) -> String;
    /// The in-memory tip.
    fn tip_cell(&self) -> &TipCell;
    /// The permanent tier final `GetTransaction` answers are kept in, and its lowest height
    /// (`rpc_cache`); None without one.
    fn permanent_tier(&self) -> Option<(&dyn PermanentStore, u64)> {
        None
    }
    /// Where a final transaction the permanent tier's unfiltered block leaves out is confirmed
    /// (`rpc_cache::TxListings`); None without one.
    fn tx_listings(&self) -> Option<&crate::rpc_cache::TxListings> {
        None
    }
    /// Values for `keys`, in order.
    fn mget(&self, keys: Vec<String>) -> BoxFuture<'_, Vec<Option<Bytes>>>;
    /// [`Self::mget`] that tells an error from misses: None when the store did not answer.
    fn mget_checked(&self, keys: Vec<String>) -> BoxFuture<'_, Option<Vec<Option<Bytes>>>> {
        Box::pin(async move { Some(self.mget(keys).await) })
    }
    /// Store `value`; `ttl_secs` None = no expiry (LRU only); `epoch` Some = write only while
    /// the shared epoch still equals it.
    fn set(
        &self,
        key: String,
        value: Bytes,
        ttl_secs: Option<u64>,
        epoch: Option<u64>,
    ) -> BoxFuture<'_, ()>;
    fn del(&self, keys: Vec<String>) -> BoxFuture<'_, ()>;
    /// Store `value` under `key` with no expiry, only where no entry is and only while the
    /// shared epoch still equals `epoch` (an epoch-checked `set` with `NX`).
    fn set_nx(&self, key: String, value: Bytes, epoch: u64) -> BoxFuture<'_, ()>;
    /// [`Self::set_nx`] of several entries in one round trip; false on an error.
    fn set_many_nx(&self, entries: Vec<(String, Bytes)>, epoch: u64) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            for (k, v) in entries {
                self.set_nx(k, v, epoch).await;
            }
            true
        })
    }
    /// `SET key value NX PX ttl_ms`: Some(true) when acquired, Some(false) when held by
    /// another value, None on error.
    fn set_nx_px(&self, key: String, value: String, ttl_ms: u64) -> BoxFuture<'_, Option<bool>>;
    /// Extend `key` by `ttl_ms` only if it still holds `value` (one atomic script).
    fn pexpire_if_equal(
        &self,
        key: String,
        value: String,
        ttl_ms: u64,
    ) -> BoxFuture<'_, Option<bool>>;
    /// `SET key value PX ttl_ms` only while `guard_key` still holds `guard` and `key` is still
    /// held by `holder` (`None`: not held at all), in one atomic script: Some(true) when taken,
    /// Some(false) when the guard or the holder changed, None on error. The chain follower takes
    /// over a leader whose tip stopped moving this way: it never takes over from a leader that
    /// has just moved it, nor from another follower that took over from the same stale leader
    /// a moment before.
    fn take_lock_if(
        &self,
        key: String,
        value: String,
        ttl_ms: u64,
        guard_key: String,
        guard: Bytes,
        holder: Option<String>,
    ) -> BoxFuture<'_, Option<bool>>;
    /// Write `entries` (key, value, TTL in seconds; 0 = no expiry) only while `lock` holds exactly `value`
    /// (one atomic script), and hold `lock` for `ttl_ms` again: Some(true) when written,
    /// Some(false) when the lock is held by another value or by nobody, None on error. A leader
    /// replaced while a tick was in flight cannot overwrite the index or the tip of the process
    /// that replaced it, also not after that one released the lock again; one whose lock lapsed
    /// stops leading and acquires it again on its next tick.
    fn set_if_lock_held(
        &self,
        lock: String,
        value: String,
        ttl_ms: u64,
        entries: Vec<(String, Bytes, u64)>,
    ) -> BoxFuture<'_, Option<bool>>;
    /// Delete `keys` only while `lock` holds exactly `value` (one atomic script): Some(true)
    /// when deleted, Some(false) when the lock is not held by `value`, None on error.
    fn del_if_lock_held(
        &self,
        lock: String,
        value: String,
        keys: Vec<String>,
    ) -> BoxFuture<'_, Option<bool>>;
    /// The value `key` (a lock) holds: Some(None) when it is not held, None on error.
    fn lock_holder(&self, key: String) -> BoxFuture<'_, Option<Option<String>>>;
    /// Whether the shared epoch still equals `epoch` (the check an epoch-checked `set` makes
    /// before its write): None on error.
    fn epoch_current(&self, epoch: u64) -> BoxFuture<'_, Option<bool>>;
    /// Store the big-endian `value` under `key` with `ttl_secs`, only if the stored value is
    /// lower (or absent, or not a 4-byte value), in one atomic step; the epoch is checked
    /// before (as an epoch-checked `set`). Some(true) when written, Some(false) when the stored
    /// value is as high or the epoch changed, None on error (nothing written).
    fn set_max_u32(
        &self,
        key: String,
        value: u32,
        ttl_secs: u64,
        epoch: u64,
    ) -> BoxFuture<'_, Option<bool>>;
    /// Delete `key` only if it still holds `value` (one atomic script).
    fn release_lock(&self, key: String, value: String) -> BoxFuture<'_, Option<bool>>;
    /// `SET key value PX ttl_ms` only while `key` holds `held` (`None`: absent), in one atomic
    /// script: Some(true) when set, Some(false) when it holds something else, None on error.
    /// A value is never removed without its replacement being written.
    fn swap_lock(
        &self,
        key: String,
        held: Option<String>,
        value: String,
        ttl_ms: u64,
    ) -> BoxFuture<'_, Option<bool>>;
}

/// The index key of `height`.
pub fn index_key(chain_prefix: &str, height: u64) -> String {
    format!("{chain_prefix}index:{height}")
}

/// The stored tip: `height || hash`.
pub fn tip_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}tip")
}

/// When the leader last moved the stored tip: Unix milliseconds, decimal. A separate key, so
/// that a gateway that does not know it still reads the tip as before.
pub fn tip_at_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}tip_at")
}

/// When the leader last confirmed the stored tip (its lightwalletd answered with it, or it
/// moved it): Unix milliseconds, decimal, rewritten on every such leader tick. Followers keep
/// the tip fresh only while this value changes, so a leader that stops confirming (a stuck
/// lightwalletd) lets the tip go stale everywhere. Absent (an older leader): followers refresh
/// on every read, as before.
pub fn tip_seen_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}tip_seen")
}

/// What binds the stored `tip_at` to the tip it was written with:
/// `1:<tip_at, Unix ms, decimal>:<nonce, 16 lowercase hex digits>:<lowercase hex of the tip
/// value as stored, encode_tip>`. A leader writes it only together with `tip_at`, in the same
/// fenced script, with a new random nonce on every write (the next nonce of the replaced
/// stamp's line when it replaces the `tip_at` of a tip that did not move, see
/// `chain::next_stamp_nonce`), and never stamps a `tip_at` it only
/// read. Followers use it as positive evidence only, under the rules of `chain::TipAtRead`
/// (when a stamp vouches for a read, when it says nothing, and what stands when only this key
/// is lost). A separate key, so that a
/// gateway that does not know it reads the other keys as before.
pub fn tip_stamp_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}tip_stamp")
}

/// A parsed `{chain}tip_stamp` value (see [`tip_stamp_key`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TipStamp {
    /// The `tip_at` value written with it.
    pub tip_at_ms: u64,
    /// The write's random nonce.
    pub nonce: u64,
    /// The exact bytes of the tip value written with it (`encode_tip`).
    pub tip: Vec<u8>,
}

pub fn encode_tip_stamp(tip_at_ms: u64, nonce: u64, tip: &Tip) -> Bytes {
    Bytes::from(format!(
        "1:{tip_at_ms}:{nonce:016x}:{}",
        hex::encode(encode_tip(tip))
    ))
}

/// A `{chain}tip_stamp` value; None for anything that is not exactly the format
/// [`encode_tip_stamp`] writes (another version, missing or extra fields, a decimal with a
/// sign, spaces or leading zeros, hex that is not lowercase or has an odd length, a tip value
/// `encode_tip` cannot write: fewer than 8 bytes, or height 0).
pub fn decode_tip_stamp(bytes: &[u8]) -> Option<TipStamp> {
    let lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut fields = std::str::from_utf8(bytes).ok()?.split(':');
    let (version, ms, nonce, tip) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if fields.next().is_some() || version != "1" {
        return None;
    }
    if ms.is_empty() || !ms.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let tip_at_ms: u64 = ms.parse().ok()?;
    if tip_at_ms.to_string() != ms || nonce.len() != 16 || !lower_hex(nonce) {
        return None;
    }
    if tip.len() % 2 != 0 || !lower_hex(tip) {
        return None;
    }
    let tip = hex::decode(tip).ok()?;
    // Only a tip value `encode_tip` writes (a height above 0, then the hash).
    decode_tip(&tip)?;
    Some(TipStamp {
        tip_at_ms,
        nonce: u64::from_str_radix(nonce, 16).ok()?,
        tip,
    })
}

pub fn encode_unix_ms(ms: u64) -> Bytes {
    Bytes::from(ms.to_string())
}

pub fn decode_unix_ms(bytes: &[u8]) -> Option<u64> {
    std::str::from_utf8(bytes).ok()?.trim().parse().ok()
}

/// The wall clock in Unix milliseconds (shared between processes, unlike `Instant`).
pub fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn lock_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}leader")
}

pub fn encode_tip(tip: &Tip) -> Bytes {
    let mut v = Vec::with_capacity(8 + tip.hash.len());
    v.extend_from_slice(&tip.height.to_be_bytes());
    v.extend_from_slice(&tip.hash);
    Bytes::from(v)
}

pub fn decode_tip(bytes: &[u8]) -> Option<Tip> {
    if bytes.len() < 8 {
        return None;
    }
    let height = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    if height == 0 {
        return None;
    }
    Some(Tip {
        height,
        hash: bytes[8..].to_vec(),
    })
}

/// Whether a cached entry carrying `hash` is current given the index's `index_hash` and the
/// tip. `None` index: trusted only below the window. Both byte orders of a hash are accepted:
/// CompactBlock hashes are in internal order, the node RPC's strings (TreeState.hash)
/// in display order.
pub fn hash_is_current(
    hash: &[u8],
    height: u64,
    index_hash: Option<&[u8]>,
    tip: Option<&Tip>,
) -> Validity {
    match index_hash {
        Some(canonical) => {
            if hash == canonical {
                return Validity::Current;
            }
            let mut rev = hash.to_vec();
            rev.reverse();
            if rev == canonical {
                Validity::Current
            } else {
                Validity::Stale
            }
        }
        None => match tip {
            Some(t) if height.saturating_add(INDEX_WINDOW) < t.height => Validity::Current,
            _ => Validity::Unknown,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validity {
    /// Serve it.
    Current,
    /// The chain moved under it: do not serve, drop it.
    Stale,
    /// Inside the window with no index entry (cold index, evicted key): do not serve, keep it.
    Unknown,
}

#[cfg(test)]
mod tip_cell_tests {
    use super::*;

    fn polls() -> u64 {
        crate::lwd_endpoints::tests::POLL_TIPS_NOW.with(|n| n.get())
    }

    #[test]
    fn a_new_tip_starts_a_poll_round_and_the_same_tip_does_not() {
        let cell = TipCell::new();
        let tip = |height, hash: u8| Tip {
            height,
            hash: vec![hash; 32],
        };
        let start = polls();
        cell.set(tip(100, 1));
        assert_eq!(polls(), start + 1, "the first tip");
        cell.set(tip(100, 1));
        cell.set_at(
            tip(100, 1),
            tokio::time::Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(polls(), start + 1, "the same tip again (refreshed)");
        cell.set(tip(100, 2));
        assert_eq!(polls(), start + 2, "the same height on another chain");
        cell.set(tip(101, 3));
        assert_eq!(polls(), start + 3, "a new block");
        cell.clear();
        cell.set(tip(101, 3));
        assert_eq!(polls(), start + 4, "after a clear");
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// The two nodes of tests/failover/docker-compose.yml (host ports 6391 and 6392) as
    /// `(primary, replica)` URLs, whichever is which now: tests/store_failover.rs swaps their
    /// roles while it runs. Panics unless exactly one answers as a primary and the other as a
    /// replica (each asked with `ROLE`, 5 s at most).
    pub async fn failover_roles() -> (&'static str, &'static str) {
        const A: &str = "redis://127.0.0.1:6391";
        const B: &str = "redis://127.0.0.1:6392";
        async fn primary(url: &str) -> Option<bool> {
            let ask = async {
                let client = redis::Client::open(url).ok()?;
                let mut c = redis::aio::ConnectionManager::new(client).await.ok()?;
                let v: redis::Value = redis::cmd("ROLE").query_async(&mut c).await.ok()?;
                crate::store_conn::parse_role(&v)
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), ask)
                .await
                .ok()
                .flatten()
        }
        match (primary(A).await, primary(B).await) {
            (Some(true), Some(false)) => (A, B),
            (Some(false), Some(true)) => (B, A),
            other => panic!("expected one primary and one replica (6391, 6392), got {other:?}"),
        }
    }

    /// A fake store: a HashMap with lock expiry on the tokio clock. Shared between the chain
    /// follower, block cache and response cache tests.
    pub struct MemStore {
        pub data: Mutex<HashMap<String, (Bytes, Option<u64>)>>,
        pub locks: Mutex<HashMap<String, (String, tokio::time::Instant)>>,
        pub mgets: Mutex<Vec<Vec<String>>>,
        /// `Some((n, holder))`: the n-th fenced write from now succeeds, then `holder` takes the
        /// lock (a process replaced between two batches of one tick).
        pub steal_lock_after: Mutex<Option<(usize, String)>>,
        /// The keys of every accepted fenced write (`set_if_lock_held`), one list per script.
        pub fenced_writes: Mutex<Vec<Vec<String>>>,
        pub tip: TipCell,
        pub epoch: u64,
        /// When set, every read answers "nothing" and every write is dropped (Redis down).
        pub down: std::sync::atomic::AtomicBool,
        /// `Some((part, delay))`: an `mget` of a key containing `part` takes `delay`.
        pub slow_mget: Mutex<Option<(String, Duration)>>,
        /// Reads answer "nothing" (fail-open, as on an error) while writes still work.
        pub fail_reads: std::sync::atomic::AtomicBool,
        /// Every `mget_checked` fails (the other operations work).
        pub fail_checked_reads: std::sync::atomic::AtomicBool,
        /// `set` drops writes of keys containing this.
        pub drop_sets_with: Mutex<Option<String>>,
        /// `set_nx_px` fails (no answer) for keys containing this.
        pub fail_lock_writes_with: Mutex<Option<String>>,
        /// `set_nx_px` or `swap_lock` fails (no answer) once for a key containing this.
        pub fail_lock_write_once: Mutex<Option<String>>,
        /// `swap_lock` of a key containing this is applied once and gives no answer.
        pub swap_unanswered_once: Mutex<Option<String>>,
        /// `Some(n)`: the next n `del_if_lock_held` work, the ones after fail (no answer).
        pub fenced_dels_before_failing: Mutex<Option<usize>>,
        /// `del_if_lock_held` calls made.
        pub fenced_dels: std::sync::atomic::AtomicUsize,
        /// `del_if_lock_held` answers this much later (after deleting).
        pub fenced_del_delay: Mutex<Option<Duration>>,
        /// The next `set_if_lock_held` with a key containing this fails (no answer, nothing
        /// written).
        pub fail_fenced_write_once: Mutex<Option<String>>,
        /// The next `set_if_lock_held` with a key containing this is applied and gives no
        /// answer (a timeout after the script ran).
        pub fenced_write_unanswered_once: Mutex<Option<String>>,
        /// The next `del_if_lock_held` of a key containing this is applied and gives no answer.
        pub fenced_del_unanswered_once: Mutex<Option<String>>,
        /// The next `del_if_lock_held` of a key containing this deletes nothing and gives no
        /// answer.
        pub fail_fenced_del_once: Mutex<Option<String>>,
        /// `epoch_current` answers that the epoch moved on.
        pub epoch_moved: std::sync::atomic::AtomicBool,
        /// [`CacheStore::permanent_tier`].
        pub permanent: std::sync::OnceLock<(Arc<dyn PermanentStore>, u64)>,
        /// [`CacheStore::tx_listings`].
        pub tx_listings: std::sync::OnceLock<Arc<crate::rpc_cache::TxListings>>,
    }

    impl Default for MemStore {
        fn default() -> Self {
            Self {
                data: Mutex::new(HashMap::new()),
                locks: Mutex::new(HashMap::new()),
                mgets: Mutex::new(Vec::new()),
                steal_lock_after: Mutex::new(None),
                fenced_writes: Mutex::new(Vec::new()),
                tip: TipCell::new(),
                epoch: 42,
                down: std::sync::atomic::AtomicBool::new(false),
                slow_mget: Mutex::new(None),
                fail_reads: std::sync::atomic::AtomicBool::new(false),
                fail_checked_reads: std::sync::atomic::AtomicBool::new(false),
                drop_sets_with: Mutex::new(None),
                fail_lock_writes_with: Mutex::new(None),
                fail_lock_write_once: Mutex::new(None),
                swap_unanswered_once: Mutex::new(None),
                fenced_dels_before_failing: Mutex::new(None),
                fenced_dels: std::sync::atomic::AtomicUsize::new(0),
                fenced_del_delay: Mutex::new(None),
                fail_fenced_write_once: Mutex::new(None),
                fenced_write_unanswered_once: Mutex::new(None),
                fenced_del_unanswered_once: Mutex::new(None),
                fail_fenced_del_once: Mutex::new(None),
                epoch_moved: std::sync::atomic::AtomicBool::new(false),
                permanent: std::sync::OnceLock::new(),
                tx_listings: std::sync::OnceLock::new(),
            }
        }
    }

    impl MemStore {
        pub fn is_down(&self) -> bool {
            self.down.load(std::sync::atomic::Ordering::SeqCst)
        }
        pub fn get(&self, key: &str) -> Option<Bytes> {
            self.data.lock().unwrap().get(key).map(|(v, _)| v.clone())
        }
        pub fn ttl(&self, key: &str) -> Option<Option<u64>> {
            self.data.lock().unwrap().get(key).map(|(_, t)| *t)
        }
        pub fn put(&self, key: &str, value: impl Into<Bytes>) {
            self.data
                .lock()
                .unwrap()
                .insert(key.to_string(), (value.into(), None));
        }
        pub fn keys_with(&self, part: &str) -> Vec<String> {
            let mut v: Vec<String> = self
                .data
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.contains(part))
                .cloned()
                .collect();
            v.sort();
            v
        }
    }

    impl CacheStore for MemStore {
        fn epoch(&self) -> BoxFuture<'_, u64> {
            Box::pin(async move { self.epoch })
        }
        fn mget_checked(&self, keys: Vec<String>) -> BoxFuture<'_, Option<Vec<Option<Bytes>>>> {
            Box::pin(async move {
                if self.is_down()
                    || self
                        .fail_checked_reads
                        .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return None;
                }
                Some(self.mget(keys).await)
            })
        }
        fn key_prefix(&self, epoch: u64) -> String {
            format!("ohttp:testnet:lwd:{epoch}:v3:deadbeef:")
        }
        fn chain_prefix(&self) -> String {
            "ohttp:testnet:lwd:chain:v1:".to_string()
        }
        fn tip_cell(&self) -> &TipCell {
            &self.tip
        }
        fn permanent_tier(&self) -> Option<(&dyn PermanentStore, u64)> {
            self.permanent.get().map(|(p, min)| (p.as_ref(), *min))
        }
        fn tx_listings(&self) -> Option<&crate::rpc_cache::TxListings> {
            self.tx_listings.get().map(|l| l.as_ref())
        }
        fn mget(&self, keys: Vec<String>) -> BoxFuture<'_, Vec<Option<Bytes>>> {
            Box::pin(async move {
                self.mgets.lock().unwrap().push(keys.clone());
                let slow = self
                    .slow_mget
                    .lock()
                    .unwrap()
                    .clone()
                    .filter(|(part, _)| keys.iter().any(|k| k.contains(part.as_str())));
                if let Some((_, delay)) = slow {
                    tokio::time::sleep(delay).await;
                }
                if self.is_down() || self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
                    return vec![None; keys.len()];
                }
                let data = self.data.lock().unwrap();
                keys.iter()
                    .map(|k| data.get(k).map(|(v, _)| v.clone()))
                    .collect()
            })
        }
        fn set(
            &self,
            key: String,
            value: Bytes,
            ttl_secs: Option<u64>,
            epoch: Option<u64>,
        ) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                if self.is_down() {
                    return;
                }
                if let Some(e) = epoch {
                    assert_eq!(e, self.epoch, "epoch-checked write with a stale epoch");
                }
                let dropped = self
                    .drop_sets_with
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|part| key.contains(part.as_str()));
                if !dropped {
                    self.data.lock().unwrap().insert(key, (value, ttl_secs));
                }
            })
        }
        fn set_nx(&self, key: String, value: Bytes, epoch: u64) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                if self.is_down() || epoch != self.epoch {
                    return;
                }
                self.data
                    .lock()
                    .unwrap()
                    .entry(key)
                    .or_insert((value, None));
            })
        }
        fn del(&self, keys: Vec<String>) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                if self.is_down() {
                    return;
                }
                let mut data = self.data.lock().unwrap();
                for k in keys {
                    data.remove(&k);
                }
            })
        }
        fn set_nx_px(
            &self,
            key: String,
            value: String,
            ttl_ms: u64,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                let failing = self
                    .fail_lock_writes_with
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|part| key.contains(part.as_str()));
                let once = {
                    let mut once = self.fail_lock_write_once.lock().unwrap();
                    let hit = once
                        .as_ref()
                        .is_some_and(|part| key.contains(part.as_str()));
                    if hit {
                        *once = None;
                    }
                    hit
                };
                if self.is_down() || failing || once {
                    return None;
                }
                let now = tokio::time::Instant::now();
                let mut locks = self.locks.lock().unwrap();
                if let Some((_, exp)) = locks.get(&key) {
                    if *exp > now {
                        return Some(false);
                    }
                }
                locks.insert(key, (value, now + Duration::from_millis(ttl_ms)));
                Some(true)
            })
        }
        fn pexpire_if_equal(
            &self,
            key: String,
            value: String,
            ttl_ms: u64,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                let now = tokio::time::Instant::now();
                let mut locks = self.locks.lock().unwrap();
                match locks.get_mut(&key) {
                    Some((held, exp)) if *held == value && *exp > now => {
                        *exp = now + Duration::from_millis(ttl_ms);
                        Some(true)
                    }
                    _ => Some(false),
                }
            })
        }
        fn take_lock_if(
            &self,
            key: String,
            value: String,
            ttl_ms: u64,
            guard_key: String,
            guard: Bytes,
            holder: Option<String>,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                let data = self.data.lock().unwrap();
                if data.get(&guard_key).map(|(v, _)| v) != Some(&guard) {
                    return Some(false);
                }
                let now = tokio::time::Instant::now();
                let mut locks = self.locks.lock().unwrap();
                let current = locks
                    .get(&key)
                    .filter(|(_, exp)| *exp > now)
                    .map(|(v, _)| v.clone());
                if current != holder {
                    return Some(false);
                }
                locks.insert(key, (value, now + Duration::from_millis(ttl_ms)));
                Some(true)
            })
        }
        fn del_if_lock_held(
            &self,
            lock: String,
            value: String,
            keys: Vec<String>,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                self.fenced_dels
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                {
                    let mut left = self.fenced_dels_before_failing.lock().unwrap();
                    match left.as_mut() {
                        Some(0) => return None,
                        Some(n) => *n -= 1,
                        None => {}
                    }
                }
                if self.is_down() {
                    return None;
                }
                let now = tokio::time::Instant::now();
                let held = self
                    .locks
                    .lock()
                    .unwrap()
                    .get(&lock)
                    .is_some_and(|(v, exp)| *v == value && *exp > now);
                if !held {
                    return Some(false);
                }
                {
                    let mut once = self.fail_fenced_del_once.lock().unwrap();
                    let hit = once
                        .as_ref()
                        .is_some_and(|part| keys.iter().any(|k| k.contains(part.as_str())));
                    if hit {
                        *once = None;
                        return None;
                    }
                }
                let unanswered = {
                    let mut once = self.fenced_del_unanswered_once.lock().unwrap();
                    let hit = once
                        .as_ref()
                        .is_some_and(|part| keys.iter().any(|k| k.contains(part.as_str())));
                    if hit {
                        *once = None;
                    }
                    hit
                };
                {
                    let mut data = self.data.lock().unwrap();
                    for k in keys {
                        data.remove(&k);
                    }
                }
                if unanswered {
                    return None;
                }
                let delay = *self.fenced_del_delay.lock().unwrap();
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                Some(true)
            })
        }
        fn set_max_u32(
            &self,
            key: String,
            value: u32,
            ttl_secs: u64,
            epoch: u64,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                if epoch != self.epoch {
                    return Some(false);
                }
                let mut data = self.data.lock().unwrap();
                let current = data
                    .get(&key)
                    .and_then(|(v, _)| <[u8; 4]>::try_from(&v[..]).ok())
                    .map(u32::from_be_bytes);
                if current.is_some_and(|c| c >= value) {
                    return Some(false);
                }
                data.insert(
                    key,
                    (Bytes::copy_from_slice(&value.to_be_bytes()), Some(ttl_secs)),
                );
                Some(true)
            })
        }
        fn epoch_current(&self, epoch: u64) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                if self.epoch_moved.load(std::sync::atomic::Ordering::SeqCst) {
                    return Some(false);
                }
                Some(epoch == self.epoch)
            })
        }
        fn lock_holder(&self, key: String) -> BoxFuture<'_, Option<Option<String>>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                let now = tokio::time::Instant::now();
                Some(
                    self.locks
                        .lock()
                        .unwrap()
                        .get(&key)
                        .filter(|(_, exp)| *exp > now)
                        .map(|(v, _)| v.clone()),
                )
            })
        }
        fn set_if_lock_held(
            &self,
            lock: String,
            value: String,
            ttl_ms: u64,
            entries: Vec<(String, Bytes, u64)>,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                {
                    let mut once = self.fail_fenced_write_once.lock().unwrap();
                    let hit = once.as_ref().is_some_and(|part| {
                        entries.iter().any(|(k, _, _)| k.contains(part.as_str()))
                    });
                    if hit {
                        *once = None;
                        return None;
                    }
                }
                let unanswered = {
                    let mut once = self.fenced_write_unanswered_once.lock().unwrap();
                    let hit = once.as_ref().is_some_and(|part| {
                        entries.iter().any(|(k, _, _)| k.contains(part.as_str()))
                    });
                    if hit {
                        *once = None;
                    }
                    hit
                };
                let now = tokio::time::Instant::now();
                let mut locks = self.locks.lock().unwrap();
                let held = locks
                    .get(&lock)
                    .is_some_and(|(v, exp)| *v == value && *exp > now);
                if !held {
                    return Some(false);
                }
                locks.insert(lock.clone(), (value, now + Duration::from_millis(ttl_ms)));
                self.fenced_writes
                    .lock()
                    .unwrap()
                    .push(entries.iter().map(|(k, _, _)| k.clone()).collect());
                let mut data = self.data.lock().unwrap();
                for (k, v, ttl) in entries {
                    data.insert(k, (v, (ttl > 0).then_some(ttl)));
                }
                if unanswered {
                    return None;
                }
                // Test hook: another process takes the lock right after this write.
                let mut steal = self.steal_lock_after.lock().unwrap();
                if let Some((n, thief)) = steal.as_mut() {
                    if *n <= 1 {
                        locks.insert(lock, (thief.clone(), now + Duration::from_secs(3600)));
                        *steal = None;
                    } else {
                        *n -= 1;
                    }
                }
                Some(true)
            })
        }
        fn swap_lock(
            &self,
            key: String,
            held: Option<String>,
            value: String,
            ttl_ms: u64,
        ) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                let failing = self
                    .fail_lock_writes_with
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|part| key.contains(part.as_str()));
                let once = {
                    let mut once = self.fail_lock_write_once.lock().unwrap();
                    let hit = once
                        .as_ref()
                        .is_some_and(|part| key.contains(part.as_str()));
                    if hit {
                        *once = None;
                    }
                    hit
                };
                if self.is_down() || failing || once {
                    return None;
                }
                let unanswered = {
                    let mut once = self.swap_unanswered_once.lock().unwrap();
                    let hit = once
                        .as_ref()
                        .is_some_and(|part| key.contains(part.as_str()));
                    if hit {
                        *once = None;
                    }
                    hit
                };
                let now = tokio::time::Instant::now();
                let mut locks = self.locks.lock().unwrap();
                let current = locks
                    .get(&key)
                    .filter(|(_, exp)| *exp > now)
                    .map(|(v, _)| v.clone());
                if current != held {
                    return Some(false);
                }
                locks.insert(key, (value, now + Duration::from_millis(ttl_ms)));
                if unanswered {
                    None
                } else {
                    Some(true)
                }
            })
        }
        fn release_lock(&self, key: String, value: String) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                let mut locks = self.locks.lock().unwrap();
                if locks.get(&key).is_some_and(|(v, _)| *v == value) {
                    locks.remove(&key);
                    return Some(true);
                }
                Some(false)
            })
        }
    }

    /// A fake permanent tier.
    #[derive(Default)]
    pub struct MemPermanent {
        pub data: Mutex<HashMap<String, Bytes>>,
        pub mgets: Mutex<Vec<Vec<String>>>,
        pub down: std::sync::atomic::AtomicBool,
        /// A read-only replica: `writable()` is false and writes are refused.
        pub replica: std::sync::atomic::AtomicBool,
        /// Writes attempted (refused ones included).
        pub writes: std::sync::atomic::AtomicUsize,
        /// Reads answer "nothing" (fail-open, as on an error) while writes still work.
        pub fail_reads: std::sync::atomic::AtomicBool,
        /// The number of keys of every `del` sent.
        pub del_sizes: Mutex<Vec<usize>>,
        /// Every `mget` takes this long.
        pub slow_mget: Mutex<Option<Duration>>,
        /// `Some(n)`: the next n `del_checked` work, the ones after fail (nothing deleted).
        pub dels_before_failing: Mutex<Option<usize>>,
        /// Runs once after the next `del_checked` (another process takes a lock, say).
        pub after_del: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        /// `incr_by` gives no answer (and changes nothing).
        pub fail_incr: std::sync::atomic::AtomicBool,
        /// `set_nx` is applied and gives no answer (a reply lost after the write).
        pub set_nx_unanswered: std::sync::atomic::AtomicBool,
    }

    impl MemPermanent {
        pub fn is_down(&self) -> bool {
            self.down.load(std::sync::atomic::Ordering::SeqCst)
        }
        pub fn get(&self, key: &str) -> Option<Bytes> {
            self.data.lock().unwrap().get(key).cloned()
        }
        pub fn put(&self, key: &str, value: impl Into<Bytes>) {
            self.data
                .lock()
                .unwrap()
                .insert(key.to_string(), value.into());
        }
        pub fn remove(&self, key: &str) {
            self.data.lock().unwrap().remove(key);
        }
        pub fn len(&self) -> usize {
            self.data.lock().unwrap().len()
        }
    }

    impl PermanentStore for MemPermanent {
        fn mget_checked(&self, keys: Vec<String>) -> BoxFuture<'_, Option<Vec<Option<Bytes>>>> {
            Box::pin(async move {
                if self.is_down() {
                    return None;
                }
                Some(self.mget(keys).await)
            })
        }
        fn del_checked(&self, keys: Vec<String>) -> BoxFuture<'_, bool> {
            Box::pin(async move {
                {
                    let mut left = self.dels_before_failing.lock().unwrap();
                    match left.as_mut() {
                        Some(0) => return false,
                        Some(n) => *n -= 1,
                        None => {}
                    }
                }
                let ok = !self.is_down() && self.writable();
                self.del(keys).await;
                let hook = self.after_del.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook();
                }
                ok
            })
        }
        fn mget(&self, keys: Vec<String>) -> BoxFuture<'_, Vec<Option<Bytes>>> {
            Box::pin(async move {
                self.mgets.lock().unwrap().push(keys.clone());
                let slow = *self.slow_mget.lock().unwrap();
                if let Some(delay) = slow {
                    tokio::time::sleep(delay).await;
                }
                if self.is_down() || self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
                    return vec![None; keys.len()];
                }
                let data = self.data.lock().unwrap();
                keys.iter().map(|k| data.get(k).cloned()).collect()
            })
        }
        fn set(&self, key: String, value: Bytes) -> BoxFuture<'_, bool> {
            Box::pin(async move {
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.is_down() || !self.writable() {
                    return false;
                }
                self.data.lock().unwrap().insert(key, value);
                true
            })
        }
        fn set_nx(&self, key: String, value: Bytes) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.is_down() || !self.writable() {
                    return None;
                }
                let mut data = self.data.lock().unwrap();
                if data.contains_key(&key) {
                    return Some(false);
                }
                data.insert(key, value);
                if self
                    .set_nx_unanswered
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return None;
                }
                Some(true)
            })
        }
        fn del(&self, keys: Vec<String>) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.del_sizes.lock().unwrap().push(keys.len());
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.is_down() || !self.writable() {
                    return;
                }
                let mut data = self.data.lock().unwrap();
                for k in keys {
                    data.remove(&k);
                }
            })
        }
        fn writable(&self) -> bool {
            !self.replica.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn incr_by(&self, key: String, delta: i64) -> BoxFuture<'_, Option<i64>> {
            Box::pin(async move {
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.is_down()
                    || !self.writable()
                    || self.fail_incr.load(std::sync::atomic::Ordering::SeqCst)
                {
                    return None;
                }
                let mut data = self.data.lock().unwrap();
                let now = data
                    .get(&key)
                    .map(|v| std::str::from_utf8(v).ok()?.parse::<i64>().ok())
                    .unwrap_or(Some(0))?
                    + delta;
                data.insert(key, Bytes::from(now.to_string()));
                Some(now)
            })
        }
    }

    /// The test store of every store-backed test of the crate.
    pub const TEST_STORE: &str = "127.0.0.1:6379";
    /// Set to exactly `1`, outside CI, to let the store-backed tests pass without a test store.
    pub const ALLOW_NO_STORE: &str = "OHTTP_TEST_ALLOW_NO_STORE";
    /// Bound of the first connection of a store-backed test.
    pub const STORE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    /// What a store-backed test does after its first connection to the test store.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StorePolicy {
        Run,
        /// Returns early (passes), with one line on stderr.
        Skip,
        Fail,
    }

    /// The policy for the test store: run when it is reachable; otherwise fail, unless `CI` is
    /// not set and the opt-out (`OHTTP_TEST_ALLOW_NO_STORE=1`) is (it is ignored in CI).
    pub fn store_policy(reachable: bool, ci: bool, allow_no_store: bool) -> StorePolicy {
        match (reachable, ci, allow_no_store) {
            (true, _, _) => StorePolicy::Run,
            (false, false, true) => StorePolicy::Skip,
            (false, _, _) => StorePolicy::Fail,
        }
    }

    /// A store-backed test could not make its first connection to `what` (`error`: why):
    /// fails the test, or returns after one line on stderr when the policy says skip (the
    /// caller then returns).
    #[track_caller]
    pub fn store_missing(what: &str, error: &dyn std::fmt::Display) {
        store_unusable(&format!("{what} is not reachable: {error}"));
    }

    /// A store-backed test cannot use the test store (`problem`: what failed, e.g. a command
    /// the store refused that the test needs): the same policy as [`store_missing`].
    #[track_caller]
    pub fn store_unusable(problem: &str) {
        let ci = std::env::var_os("CI").is_some();
        let allowed = std::env::var(ALLOW_NO_STORE).is_ok_and(|v| v == "1");
        if store_policy(false, ci, allowed) == StorePolicy::Skip {
            eprintln!("test skipped: {problem} ({ALLOW_NO_STORE}=1)");
            return;
        }
        panic!(
            "{problem}. Run a Redis on {TEST_STORE} (CI has one as a service), or set \
             {ALLOW_NO_STORE}=1 outside CI to skip the tests that need it"
        );
    }

    #[test]
    fn the_test_store_policy() {
        use StorePolicy::*;
        // (reachable, CI set, opt-out set) -> policy
        for (reachable, ci, allowed, policy) in [
            (true, false, false, Run),
            (true, true, false, Run),
            (true, false, true, Run),
            (true, true, true, Run),
            (false, false, false, Fail),
            (false, true, false, Fail),
            (false, true, true, Fail),
            (false, false, true, Skip),
        ] {
            assert_eq!(
                store_policy(reachable, ci, allowed),
                policy,
                "reachable {reachable}, CI {ci}, opt-out {allowed}"
            );
        }
    }

    #[tokio::test]
    async fn a_held_tip_does_not_raise_the_highest_tip_seen() {
        let cell = TipCell::new();
        cell.set(Tip {
            height: 100,
            hash: vec![1],
        });
        cell.set_held_at(
            Tip {
                height: 500,
                hash: vec![2],
            },
            tokio::time::Instant::now(),
        );
        assert_eq!(cell.get().map(|t| t.height), Some(500), "served");
        assert_eq!(cell.highest(), 100);
        // Told to the instance choice as any tip: a new held tip starts a poll round, the
        // same one again does not.
        let polls = || crate::lwd_endpoints::tests::POLL_TIPS_NOW.with(|n| n.get());
        let before = polls();
        cell.set_held_at(
            Tip {
                height: 501,
                hash: vec![4],
            },
            tokio::time::Instant::now(),
        );
        assert_eq!(polls(), before + 1, "a new held tip");
        cell.set_held_at(
            Tip {
                height: 501,
                hash: vec![4],
            },
            tokio::time::Instant::now(),
        );
        assert_eq!(polls(), before + 1, "the same held tip again");
        assert_eq!(cell.highest(), 100, "still not raised");
        cell.clear();
        cell.set(Tip {
            height: 90,
            hash: vec![3],
        });
        assert_eq!(cell.highest(), 100, "never lowered");
    }

    #[test]
    fn tip_stamp_codec() {
        let tip = Tip {
            height: 1_000_001,
            hash: vec![0xab, 0x01, 0xff],
        };
        let raw = encode_tip_stamp(1_700_000_000_123, 0x0123_4567_89ab_cdef, &tip);
        assert_eq!(
            &raw[..],
            b"1:1700000000123:0123456789abcdef:00000000000f4241ab01ff"
        );
        assert_eq!(
            decode_tip_stamp(&raw),
            Some(TipStamp {
                tip_at_ms: 1_700_000_000_123,
                nonce: 0x0123_4567_89ab_cdef,
                tip: encode_tip(&tip).to_vec(),
            })
        );
        // A tip with an empty hash; the smallest values.
        let bare = Tip {
            height: 7,
            hash: vec![],
        };
        let raw = encode_tip_stamp(0, 0, &bare);
        assert_eq!(&raw[..], b"1:0:0000000000000000:0000000000000007");
        let stamp = decode_tip_stamp(&raw).unwrap();
        assert_eq!(decode_tip(&stamp.tip), Some(bare));
        assert_eq!((stamp.tip_at_ms, stamp.nonce), (0, 0));
        for bad in [
            &b""[..],
            b"2:5:0123456789abcdef:0000000000000007",
            b"01:5:0123456789abcdef:0000000000000007",
            b"1:5:0123456789abcdef",
            b"1:5:0123456789abcdef:0000000000000007:",
            b"1:5:0123456789abcdef:0000000000000007:00",
            b"1::0123456789abcdef:0000000000000007",
            b"1:+5:0123456789abcdef:0000000000000007",
            b"1:05:0123456789abcdef:0000000000000007",
            b"1: 5:0123456789abcdef:0000000000000007",
            b"1:18446744073709551616:0123456789abcdef:0000000000000007",
            b"1:5:0123456789abcde:0000000000000007",
            b"1:5:0123456789abcdef0:0000000000000007",
            b"1:5:0123456789ABCDEF:0000000000000007",
            b"1:5:0123456789abcdeg:0000000000000007",
            b"1:5:0123456789abcdef:000000000000000",
            b"1:5:0123456789abcdef:000000000000000G",
            b"1:5:0123456789abcdef:00000000000000AB",
            b"1:5:0123456789abcdef:0000000000000007\n",
            b"1:5:0123456789abcdef:0000000000000007 ",
            b"\xff:5:0123456789abcdef:0000000000000007",
            // Not a tip value: empty, shorter than a height, height 0.
            b"1:5:0123456789abcdef:",
            b"1:5:0123456789abcdef:00000000000007",
            b"1:5:0123456789abcdef:0000000000000000",
            b"1:5:0123456789abcdef:0000000000000000ab",
        ] {
            assert_eq!(
                decode_tip_stamp(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn permanent_depth_and_key() {
        let tip = Tip {
            height: 1000,
            hash: vec![],
        };
        assert!(is_final(900, &tip));
        assert!(!is_final(901, &tip));
        assert_eq!(sapling_activation("mainnet"), 419_200);
        assert_eq!(sapling_activation("testnet"), 280_000);
        assert_eq!(
            permanent_block_key("mainnet", "", 5),
            "perm:mainnet:block:v1::5"
        );
        assert_eq!(
            permanent_block_key("testnet", "1,2", 5),
            "perm:testnet:block:v1:1,2:5"
        );
    }

    #[test]
    fn tip_roundtrip_and_validity() {
        let tip = Tip {
            height: 77,
            hash: vec![1, 2, 3],
        };
        assert_eq!(decode_tip(&encode_tip(&tip)), Some(tip.clone()));
        assert_eq!(decode_tip(&[0u8; 8]), None);
        let canonical = [9u8, 8, 7];
        assert_eq!(
            hash_is_current(&[9, 8, 7], 10, Some(&canonical), Some(&tip)),
            Validity::Current
        );
        assert_eq!(
            hash_is_current(&[7, 8, 9], 10, Some(&canonical), Some(&tip)),
            Validity::Current,
            "display order accepted"
        );
        assert_eq!(
            hash_is_current(&[1, 1, 1], 10, Some(&canonical), Some(&tip)),
            Validity::Stale
        );
        let far = Tip {
            height: 5000,
            hash: vec![],
        };
        assert_eq!(
            hash_is_current(&[1], 10, None, Some(&far)),
            Validity::Current,
            "below the window, trusted"
        );
        assert_eq!(
            hash_is_current(&[1], 4500, None, Some(&far)),
            Validity::Unknown
        );
        assert_eq!(hash_is_current(&[1], 10, None, None), Validity::Unknown);
    }
}
