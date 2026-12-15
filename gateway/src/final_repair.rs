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

//! Repair of the stored final entries after the backends moved to another chain deeper than
//! the finality depth (`FINAL_REPAIR`, on by default).
//!
//! The permanent tier, the pinned tier and the blocks the cache tier trusts below the index
//! window are never invalidated by a reorg of the index: a block 100 or more below the tip is
//! final. A backend can still end up on another chain past that depth (it followed a chain the
//! network abandoned and was then moved to the right one). The entries of the old chain then
//! stay, and wallets get block ranges that do not link.
//!
//! - **Only the repair replaces a final entry.** With the switch on, every other writer of the
//!   permanent tier writes only where no entry is (`SET NX`): the request path's write-through
//!   and its copy of final cache-tier blocks, the chain follower's block writes and moves (a
//!   reorg's refetch included), and the `backfill` command. Blocks whose height is final (or,
//!   on the request path, not known not to be) go to the cache tier that way too, and none is
//!   put in the LRU from a fetch; a reorg's invalidation leaves the cache tier's final blocks,
//!   and a cache tier block at a final height that the index does not name is not served, not
//!   deleted, and reported. A `GetBlockRange` that finds a final entry (as classified when it
//!   was read) that does not chain to its neighbour deletes nothing: it serves lightwalletd's
//!   blocks for the rest of its range, stores none of the final ones, and reports the lower
//!   height of the pair (`block_cache`). A value read from a store before an LRU flush is not
//!   admitted after it.
//! - **Transactions**: the permanent tier's final `GetTransaction` answers (`rpc_cache`) are
//!   bound to the hash of the tier's unfiltered block at their height and served only while
//!   that block and the index name it, so replacing a block here stops serving every
//!   transaction bound to the old one; the walk does not visit them. They are the one final
//!   entry a request path deletes: a writer that reads one whose bound block the tier and the
//!   index no longer name (and agree on) deletes it, and the next answer takes its place.
//! - **Who**: only the chain follower's leader, one batch of [`REPAIR_BATCH`] heights per idle
//!   tick (the tick pause bounds the rate), walking down from its indexed tip.
//! - **Trust**: an entry is replaced only by a block that is on the follower's indexed chain
//!   and that the backends answer the same way more than once:
//!   - the walk starts at the indexed tip and its hash, and every batch must be a complete
//!     `prevHash` chain whose top block is the one the batch above names as its parent;
//!   - a batch that finds stale entries mutates only after the span of heights it found them
//!     at is fetched again through the follower's source and from every instance of the
//!     request path's source on its own (`BlockSource::fetch_at`: one call per resolved
//!     address, no hedge, no retry, no other address), each answering exactly the batch's
//!     blocks. The check is deterministic: one instance that answers other blocks always
//!     blocks the batch (`blocked_disagreement`, never a repair by majority; the gauge
//!     `ohttp_final_repair_instance_disagreed{network,address}` names it), and one that
//!     answers nothing or only part of the span leaves it `unconfirmed`
//!     (`ohttp_final_repair_instance_unanswered`). The calls run on the repair's own permits
//!     (`FINAL_REPAIR_CONFIRM_PERMITS`, default 4), which the request load neither takes nor
//!     sheds; with more instances, they are asked in chunks of that size, one chunk per idle
//!     tick ([`CONFIRM_DEADLINE`] each, [`CONFIRM_TOTAL_DEADLINE`] in all), and nothing changes
//!     until every instance answered. Safety comes before progress: the repair
//!     tries again every 5 minutes until every instance and the index agree (the instance
//!     named may be the correct one when the index follows the other chain);
//!   - nothing is changed while the request path's source has fewer distinct instances than
//!     `FINAL_REPAIR_MIN_BACKENDS` (default 2; an unknown count is fewer): one backend cannot
//!     be told from a backend on another chain, so a batch with stale entries it could change
//!     ends `insufficient_backends` and keeps the request (the request path keeps such entries
//!     as with any other report; entries on a store that takes no writes are counted `kept`
//!     before this check, as they need no corroboration). The identity counted is the socket
//!     address: every resolved address, deduplicated, the larger count per IP family
//!     (`ohttp_final_repair_instances`). No answer of lightwalletd tells instances apart: the
//!     fields of `GetLightdInfo` (version, vendor, build, chain, activation heights, branch
//!     id, node build) are the same for every instance of one build and configuration and the
//!     heights move, so two instances of one image cannot be told from one instance reached
//!     twice. Each address must therefore be a distinct instance;
//!   - no walk starts before the leader's index is [`SETTLE_BLOCKS`] above the first tip it held
//!     as leader (or indexed at a cold start), nor before it is [`SETTLE_BLOCKS`] above the
//!     higher tip of the last chain switch (`{chain}final_switch`, also remembered by the
//!     process; until a switch's records are written no walk starts). An index that one backend
//!     moves between two chains switches again before it settles, as long as it stays less
//!     than 10 blocks on each;
//!   - a batch that does not link (or a failed fetch) is fetched again on the next tick; after
//!     [`MAX_UNANCHORED`] in a row the walk ends (`unanchored`).
//!
//!   A single backend that is the only one the gateway reaches is the gateway's only view of
//!   the chain: its index, and everything else, follows it. A backend that forges block hashes
//!   is outside this: CompactBlocks carry no proof the gateway could check.
//! - **What**: at every final height of a batch (100 or more below the tip the walk started
//!   at): the permanent entries of at most [`MAX_REPAIR_POOLS`] pool filters (the unfiltered
//!   one, the reported one, then those this process has seen), the cache tier's block entries
//!   of the same filters, its height-validated answers (tree states, nullifiers, blocks) and
//!   index entry, and the pinned tree state. An entry that names another block is stale. A
//!   stale permanent entry of the unfiltered pool is replaced by the walk's block; other stale
//!   permanent and pinned entries are deleted (the write-through and the pinned sweep fill them
//!   again); a stale index entry is rewritten with the walk's hash and the cached answers at
//!   its height deleted. The cache Redis is written first, under the leader lock (fenced like
//!   a reorg's invalidation); the permanent and pinned tiers only after that write or a check
//!   that the lock is still this process's. Pinned entries are deleted only through the
//!   writer they were read through. Every store command carries at most 256 keys. Nothing is written to a permanent store that is a
//!   read-only replica, or to a pinned store that takes no writes: such entries are only
//!   counted (`action="kept"`), and their primary's own repair replaces them; a marker
//!   ([`kept_key`]) makes later walks go down to them and compare their pools, and the first
//!   finished walk that covers them and finds nothing stale clears every process's LRU once
//!   (more than [`MAX_KEPT_POOLS`] filters make the marker name every pool: then every such
//!   walk clears them, until the marker expires). Reads are checked: a store error ends the
//!   walk (`store_error`) instead of reading as "nothing".
//! - **Triggers**: a reorg of the index deeper than the finality depth (its fork point 100 or
//!   more below the old tip), or of unknown depth: no fork point found within the walk-back, or
//!   the walk-back stopped at a missing index entry (except the retry of a reorg whose
//!   invalidation or block write failed, or of a reorg to a lower tip whose tip write
//!   failed), both a chain switch; and a height reported by a request path. Both go to
//!   `{chain}final_suspect`, a key handled like a lock (`SET NX PX`, replaced or deleted only
//!   with the value read): `reorg:<fork>:<tip>` (a day of expiry, replacing a reported height,
//!   keeping the lower of two forks) or `mismatch:<height>[:<pool>]` (an hour, written only
//!   when absent, at most once per process every [`SUSPECT_REPORT_EVERY`]). The leader reads it on idle ticks and deletes it when a
//!   walk ends `done`, `bounded` or `too_deep`; any other end keeps it for a later walk, which
//!   starts [`SUSPECT_COOLDOWN`] later at the earliest (as does the next walk after one that
//!   started from a report). A leader change or a reorg ends the walk; the suspect stays.
//! - **Audit**: with no request pending, the leader walks the whole repair depth every
//!   `FINAL_REPAIR_AUDIT_HOURS` (default 6, `0` off; `trigger="audit"`), under the same rules,
//!   bound and trust as any walk, so stale entries whose request was lost (a failed write and
//!   a leader change in the same tick) are found too. An audit that finishes (`done`,
//!   `bounded`) under the lock writes [`audit_key`] for the period (one audit per period
//!   across processes); any other end starts it again after the cooldown, and one cut off by
//!   a reorg or a leader change on the next settled idle tick.
//! - **Leader changes**: a failed leader tick hands the lock over, which ends the walk
//!   (`aborted`) and starts the settling again for whoever leads next: a walk needs about
//!   [`SETTLE_BLOCKS`] blocks without a failed leader tick to start.
//! - **End**: once the walk is below its target height (the reported height, or the reorg's
//!   fork point), [`CLEAN_BATCHES`] batches in a row with no stale entry end it (`done`); at most the repair depth below the tip (`bounded`, [`MAX_REPAIR_DEPTH`]). A
//!   height deeper than that is not walked (`too_deep`).
//! - **Per-process LRUs**: before a batch changes anything, the generation it will owe is
//!   recorded (`{chain}final_generation_owed`, written only when absent, released only with
//!   its own value) and the record must be confirmed; an earlier record (of this or another
//!   leader) is published and released first. Without a confirmed record nothing is changed
//!   (`store_error`), so no change is ever owed without a record a later leader publishes.
//!   The value is then written to `{chain}final_generation` and read back; until it reads
//!   back, every tick tries again. Every process reads it every [`GENERATION_POLL_EVERY`]
//!   ticks and clears its in-memory LRU when it changed. Likewise a chain switch's records are
//!   written and confirmed before its reorg invalidates anything, and a kept batch's marker
//!   before its walk goes on.
//! - **Metrics**: `ohttp_block_cache_stale_final_total{network,tier,action}` (tier `permanent`,
//!   `cache`, `index`, `pinned`; action `removed`, `kept` or `unconfirmed`),
//!   `ohttp_final_repair_total{network,trigger,result}`, `ohttp_chain_deep_reorgs_total`,
//!   `ohttp_block_cache_final_suspects_total`, `ohttp_local_cache_flushes_total`,
//!   `ohttp_final_repair_instances{network}`,
//!   `ohttp_final_repair_instance_disagreed{network,address}`,
//!   `ohttp_final_repair_instance_unanswered{network,address}`.

use crate::block_cache::{
    block_key, grpc_frame, BlockRangeRequest, BlockSource, FetchedBlock, GrpcSplitter, PoolKeys,
};
use crate::chain::{ChainSource, INDEX_TTL_SECS, LOCK_TTL_MS};
use crate::chunked_stream::UpFrame;
use crate::local::LocalCache;
use crate::store::{
    index_key, lock_key, names_block, permanent_block_key, CacheStore, PermanentStore, PinnedTier,
    Tip, PERMANENT_DEPTH,
};
use bytes::Bytes;
use futures_util::StreamExt;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tracing::{info, warn};

/// Heights fetched and compared per idle tick of the leader.
pub const REPAIR_BATCH: u64 = 100;
/// The walk never goes deeper than this below the indexed tip.
pub const MAX_REPAIR_DEPTH: u64 = 20_000;
/// Batches in a row that do not link to the batch above (or fail) before the walk ends.
pub const MAX_UNANCHORED: u32 = 3;
/// Expiry of a reported height.
pub const SUSPECT_TTL_SECS: u64 = 3600;
/// Expiry of a chain switch's request and of its tip record.
pub const SWITCH_TTL_SECS: u64 = 86_400;
/// After a walk started by a request path, or one that ended without finishing, the next one
/// starts this much later at the earliest.
pub const SUSPECT_COOLDOWN: Duration = Duration::from_secs(300);
/// A process reports a height at most this often.
pub const SUSPECT_REPORT_EVERY: Duration = Duration::from_secs(10);
/// Every process reads the repair generation every this many follower ticks.
pub const GENERATION_POLL_EVERY: u64 = 5;
/// No walk starts before the indexed tip is this many blocks above the first tip the leader
/// held and above the higher tip of the last chain switch.
pub const SETTLE_BLOCKS: u64 = 10;
/// Pool filters compared per height at most.
pub const MAX_REPAIR_POOLS: usize = 8;
/// Batches in a row below the target with no stale entry that end a walk.
pub const CLEAN_BATCHES: u32 = 2;
/// Each second answer of a batch (those of one chunk fetched at once) must arrive within this
/// (well inside the leader lock's lease): otherwise the batch changes nothing (`unconfirmed`).
pub const CONFIRM_DEADLINE: Duration = Duration::from_secs(5);
/// A confirmation asked in chunks must end within this from its first chunk.
pub const CONFIRM_TOTAL_DEADLINE: Duration = Duration::from_secs(120);
/// `FINAL_REPAIR_CONFIRM_PERMITS` unset.
pub const DEFAULT_CONFIRM_PERMITS: usize = 4;
/// Whether a batch may have changed stored entries without the generation being written
/// (across processes and restarts; deleted once a generation is read back).
pub fn owed_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}final_generation_owed")
}
/// Keys per store command (deletes).
const KEY_CHUNK: usize = 256;
/// Keys per read (values are whole blocks): as the request path's lookups.
const READ_CHUNK: usize = 64;
/// The fork of a pending switch record that only raises the tip (`after_switch`).
const NO_FORK: u64 = u64::MAX;
/// The height-validated answers of the cache tier (`rpc_cache`): their entries carry the block
/// they belong to.
const VALIDATED_KINDS: [&str; 3] = ["treestate", "nullifiers", "cblock"];

/// `before_invalidation` calls per network (tests).
#[cfg(test)]
static BEFORE_INVALIDATION_CALLS: std::sync::Mutex<std::collections::BTreeMap<String, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// How often `before_invalidation` was called for `network` (tests).
#[cfg(test)]
pub fn before_invalidation_count(network: &str) -> usize {
    BEFORE_INVALIDATION_CALLS
        .lock()
        .unwrap()
        .get(network)
        .copied()
        .unwrap_or(0)
}

/// The height a repair should walk to (see the module documentation).
pub fn suspect_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}final_suspect")
}

/// The higher tip of the last chain switch (decimal): no walk before the index settles above it.
pub fn switch_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}final_switch")
}

/// Written by a batch that found stale entries on a store that takes no writes:
/// `<lowest height>[:<pool>]...`, the lowest stale height of such batches and the pool filters
/// with a stale permanent entry, or `<lowest height>:*` once more than [`MAX_KEPT_POOLS`] had
/// some, or one that is not a canonical key of at most 64 bytes (a lock-like key, merged: the lower height, the pools together; a day of expiry,
/// renewed by every write, also of the value it holds). While it lives every walk goes down to
/// that height and compares those pools; the first finished walk that covers both and finds
/// nothing stale (the primary's repair has replaced the entries by then, but the LRU copies
/// stay) publishes one generation and releases it. A `*` marker is not released: every
/// covering clean walk publishes a generation until it expires.
pub fn kept_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}final_kept")
}

/// Written (`SET NX PX`, for the audit period) when an audit walk finishes (`done`, `bounded`)
/// while this process still holds the lock: no audit starts while it lives. Any other end
/// writes none (the audit starts again after the cooldown, as a kept request does), nor does a
/// walk cut off by a reorg or a leader change (the next settled idle tick starts it again).
pub fn audit_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}final_audit")
}

/// `FINAL_REPAIR_MIN_BACKENDS` unset.
pub const DEFAULT_MIN_BACKENDS: usize = 2;
/// `FINAL_REPAIR_AUDIT_HOURS` unset.
pub const DEFAULT_AUDIT_EVERY: Duration = Duration::from_secs(6 * 3600);

/// Pool filters a [`kept_key`] value names at most: with the unfiltered one they fit in a walk
/// (a walk whose reported filter pushes one of them out leaves the marker).
const MAX_KEPT_POOLS: usize = MAX_REPAIR_POOLS - 1;

/// A [`kept_key`] value: `<height>[:<pool>]...`, or `<height>:*` (every pool filter).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Kept {
    height: u64,
    pools: BTreeSet<String>,
    /// More filtered pools than [`MAX_KEPT_POOLS`] had kept entries: no walk can be shown to
    /// have compared them all, so a covering clean walk clears the LRUs and leaves the marker
    /// (until it expires, a day after the last kept batch).
    all: bool,
}

impl Kept {
    /// From the filtered pools a batch kept entries of (any number).
    fn of(height: u64, pools: &BTreeSet<String>) -> Kept {
        let mut kept = Kept {
            height,
            ..Kept::default()
        };
        kept.add_pools(pools.iter());
        kept
    }

    fn add_pools<'a>(&mut self, pools: impl Iterator<Item = &'a String>) {
        for p in pools {
            if self.all {
                return;
            }
            if !valid_pool(p) {
                // Not a canonical filter key: never written raw, it stands for every pool.
                self.pools.clear();
                self.all = true;
                return;
            }
            self.pools.insert(p.clone());
            if self.pools.len() > MAX_KEPT_POOLS {
                self.pools.clear();
                self.all = true;
            }
        }
    }

    fn encode(&self) -> String {
        let mut out = self.height.to_string();
        if self.all {
            out.push_str(":*");
        }
        for p in &self.pools {
            out.push(':');
            out.push_str(p);
        }
        out
    }

    /// A value naming more pools than fit, or one that does not parse after its height, reads
    /// as every pool.
    fn decode(raw: &str) -> Option<Kept> {
        let mut parts = raw.split(':');
        let height = parts.next()?.parse::<u64>().ok().filter(|h| *h > 0)?;
        let mut kept = Kept {
            height,
            ..Kept::default()
        };
        let rest: Vec<&str> = parts.collect();
        if rest.iter().any(|p| !valid_pool(p)) {
            kept.all = true;
        } else {
            let pools: Vec<String> = rest.iter().map(|p| p.to_string()).collect();
            kept.add_pools(pools.iter());
        }
        Some(kept)
    }

    /// The lower height, the pools of both (every pool once they do not fit).
    fn merge(&mut self, other: &Kept) {
        self.height = self.height.min(other.height);
        if other.all {
            self.pools.clear();
            self.all = true;
        }
        self.add_pools(other.pools.iter());
    }
}

/// Changed by every batch that removed a stale entry: processes clear their LRU when it changes.
pub fn generation_key(chain_prefix: &str) -> String {
    format!("{chain_prefix}final_generation")
}

/// What started a walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// A reorg of the index deeper than the finality depth, or of unknown depth.
    Reorg,
    /// A request path found a final entry that does not chain to its neighbour.
    Mismatch,
    /// The periodic walk with no request pending (`FINAL_REPAIR_AUDIT_HOURS`).
    Audit,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Trigger::Reorg => "reorg",
            Trigger::Mismatch => "mismatch",
            Trigger::Audit => "audit",
        }
    }
}

/// A decoded `{chain}final_suspect` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suspect {
    pub trigger: Trigger,
    /// The fork point, or the reported height.
    pub height: u64,
    /// A chain switch: its higher tip.
    pub tip: Option<u64>,
    /// A report: its pool filter (absent: the unfiltered one).
    pub pool: Option<String>,
}

/// Whether `pool` is a canonical non-empty pool filter key (`block_cache::BlockRangeRequest::
/// pool_key`): digits and commas, at most 64 bytes.
pub fn valid_pool(pool: &str) -> bool {
    !pool.is_empty() && pool.len() <= 64 && pool.bytes().all(|b| b.is_ascii_digit() || b == b',')
}

/// `mismatch:<height>`, or `mismatch:<height>:<pool>` for a filtered request.
pub fn encode_mismatch(height: u64, pool: &str) -> String {
    if valid_pool(pool) {
        format!("mismatch:{height}:{pool}")
    } else {
        format!("mismatch:{height}")
    }
}

/// `reorg:<fork>:<tip>`.
pub fn encode_reorg(fork: u64, tip: u64) -> String {
    format!("reorg:{fork}:{tip}")
}

pub fn decode_suspect(raw: &str) -> Option<Suspect> {
    let parts: Vec<&str> = raw.split(':').collect();
    let positive = |s: &str| s.parse::<u64>().ok().filter(|h| *h > 0);
    match parts.as_slice() {
        ["reorg", fork, tip] => Some(Suspect {
            trigger: Trigger::Reorg,
            height: positive(fork)?,
            tip: Some(positive(tip)?),
            pool: None,
        }),
        ["mismatch", h] => Some(Suspect {
            trigger: Trigger::Mismatch,
            height: positive(h)?,
            tip: None,
            pool: None,
        }),
        ["mismatch", h, pool] if valid_pool(pool) => Some(Suspect {
            trigger: Trigger::Mismatch,
            height: positive(h)?,
            tip: None,
            pool: Some(pool.to_string()),
        }),
        _ => None,
    }
}

/// What the follower lends a step of the repair.
pub struct Ctx<'a> {
    pub store: &'a dyn CacheStore,
    pub source: &'a dyn ChainSource,
    /// The request path's block source, for the second answer before a mutation.
    pub blocks: Option<&'a dyn BlockSource>,
    pub permanent: Option<&'a dyn PermanentStore>,
    pub permanent_min_height: u64,
    pub pinned: Option<&'a dyn PinnedTier>,
    pub local: Option<&'a LocalCache>,
    pub pools: &'a PoolKeys,
    pub network: &'a str,
    pub token: &'a str,
}

/// How a step ended for the follower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing to do, or the walk goes on (or ended) normally.
    Ok,
    /// The lock is held by another process: stop leading.
    LostLock,
}

/// Per-tier counts of stale entries: removed, kept (a store that takes no writes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stale {
    pub permanent: (u64, u64),
    pub cache: (u64, u64),
    pub index: (u64, u64),
    pub pinned: (u64, u64),
}

impl Stale {
    fn removed(&self) -> u64 {
        self.permanent.0 + self.cache.0 + self.index.0 + self.pinned.0
    }

    fn kept(&self) -> u64 {
        self.permanent.1 + self.cache.1 + self.index.1 + self.pinned.1
    }

    fn add(&mut self, other: &Stale) {
        for (a, b) in [
            (&mut self.permanent, other.permanent),
            (&mut self.cache, other.cache),
            (&mut self.index, other.index),
            (&mut self.pinned, other.pinned),
        ] {
            a.0 += b.0;
            a.1 += b.1;
        }
    }

    fn record(&self, network: &str) {
        for (tier, (removed, kept)) in [
            ("permanent", self.permanent),
            ("cache", self.cache),
            ("index", self.index),
            ("pinned", self.pinned),
        ] {
            crate::health::record_stale_final(network, tier, "removed", removed);
            crate::health::record_stale_final(network, tier, "kept", kept);
        }
    }
}

/// One walk in progress.
#[derive(Clone, Debug)]
struct Walk {
    trigger: Trigger,
    /// Below this height, clean batches end the walk.
    target: u64,
    /// The suspect value the walk started from (deleted when it finishes).
    suspect: String,
    /// The pool filters compared (see [`FinalRepair::pools`]).
    pools: Vec<String>,
    /// The indexed tip at the start: only heights final against it are compared.
    tip: u64,
    /// The next (highest) height to fetch.
    next: u64,
    /// The hash the block at `next` must have.
    expect: Vec<u8>,
    /// The walk does not go below this height.
    lowest: u64,
    /// Batches in a row that did not link or failed.
    unanchored: u32,
    /// Clean batches in a row below the target.
    clean: u32,
    /// Stale entries found so far.
    stale: Stale,
    /// The lowest and highest stale heights found.
    stale_span: Option<(u64, u64)>,
    /// The confirmation of the batch at `next`, while it is asked in chunks.
    confirming: Option<Confirming>,
}

/// The repair state of one chain follower.
pub struct FinalRepair {
    enabled: bool,
    max_depth: u64,
    /// No stored entry is changed while the request path's source has fewer instances.
    min_backends: usize,
    /// How often an audit walk runs (None: never).
    audit_every: Option<Duration>,
    /// The instance addresses the per-instance gauges carry now.
    labelled: parking_lot::Mutex<BTreeSet<String>>,
    /// Instances one confirmation chunk asks (`FINAL_REPAIR_CONFIRM_PERMITS`).
    confirm_chunk: usize,
    /// The bound of a whole confirmation asked in chunks ([`CONFIRM_TOTAL_DEADLINE`]).
    confirm_total: Duration,
    walk: parking_lot::Mutex<Option<Walk>>,
    /// The trigger of the walk a batch holds out of `walk` while it runs (so a reset, a reorg
    /// or a cut-off tick still counts its end).
    in_flight: parking_lot::Mutex<Option<Trigger>>,
    /// Moves on every reset and reorg: a batch in flight then does not put its walk back.
    epoch: AtomicU64,
    /// No walk starts before this.
    cooldown_until: parking_lot::Mutex<Option<tokio::time::Instant>>,
    /// The generation read last: None before the first read, then the non-empty value (or
    /// None: absent).
    seen_generation: parking_lot::Mutex<Option<Option<Bytes>>>,
    /// The pending generation this process already cleared its own LRU for.
    flushed_for: parking_lot::Mutex<Option<Bytes>>,
    /// A read of the generation failed before the first successful one.
    poll_failed: std::sync::atomic::AtomicBool,
    /// An owed record of another (or an earlier) leader this process publishes for.
    adopted_owed: parking_lot::Mutex<Option<String>>,
    /// Where the next walk's window of seen pool filters starts.
    pool_cursor: std::sync::atomic::AtomicUsize,
    /// The first tip this process held as leader (or indexed at a cold start).
    leader_from: parking_lot::Mutex<Option<u64>>,
    /// The higher tip of the last chain switch this process saw, and when (settling also
    /// against it when the stored record is gone; for as long as the record lives).
    switch_tip: parking_lot::Mutex<Option<(u64, tokio::time::Instant)>>,
    /// A chain switch whose records (fork, tip) are not written yet: retried before any walk.
    switch_unwritten: parking_lot::Mutex<Option<(u64, u64)>>,
    /// A [`kept_key`] value not written yet: retried before any walk (kept across a reset).
    kept_unwritten: parking_lot::Mutex<Option<Kept>>,
    /// A batch may have changed stored entries and the generation is not written yet: every
    /// tick tries again.
    publish_pending: std::sync::atomic::AtomicBool,
    /// The generation value being published (kept across retries; a new write of stored
    /// entries starts a new one).
    pending_generation: parking_lot::Mutex<Option<Bytes>>,
}

/// What one batch found and did.
#[derive(Default)]
struct BatchResult {
    present: u64,
    stale: Stale,
    /// Stale entries left per tier (permanent, cache, index, pinned) because the second
    /// answers differed or failed.
    unconfirmed: [u64; 4],
    stale_span: Option<(u64, u64)>,
    /// The filtered pools with a stale permanent entry.
    stale_pools: BTreeSet<String>,
    /// Keys to drop from this process's LRU.
    invalidate: Vec<String>,
}

impl BatchResult {
    fn note_stale(&mut self, height: u64) {
        self.stale_span = Some(match self.stale_span {
            None => (height, height),
            Some((lo, hi)) => (lo.min(height), hi.max(height)),
        });
    }
}

/// What [`FinalRepair::start`] did.
enum Started {
    Walk(Box<Walk>),
    Nothing,
    LostLock,
}

#[derive(Debug, PartialEq, Eq)]
enum BatchError {
    LostLock,
    Store,
    Unconfirmed,
    /// Fewer instances behind the request path's source than `min_backends`.
    InsufficientBackends,
    /// An instance of the request path's source answered other blocks.
    Disagreement,
    /// More instances are still to be asked on the next tick (whatever those asked so far
    /// answered).
    Pending,
}

/// A batch's confirmation in progress (`compare`), kept in its walk: its span, its blocks, the
/// instance list it asks, how far it got, and what the instances asked so far answered.
#[derive(Clone, Debug)]
struct Confirming {
    lo: u64,
    hi: u64,
    want: Vec<(u64, Vec<u8>)>,
    targets: Vec<Option<SocketAddr>>,
    next: usize,
    disagreed: Vec<String>,
    unanswered: Vec<String>,
    started: tokio::time::Instant,
}

impl FinalRepair {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            max_depth: MAX_REPAIR_DEPTH,
            // Both set from the settings by the gateway (`with_min_backends`,
            // `with_audit_every`); left at "trust one backend, no audit" here.
            min_backends: 1,
            audit_every: None,
            labelled: parking_lot::Mutex::new(BTreeSet::new()),
            confirm_chunk: DEFAULT_CONFIRM_PERMITS,
            confirm_total: CONFIRM_TOTAL_DEADLINE,
            walk: parking_lot::Mutex::new(None),
            in_flight: parking_lot::Mutex::new(None),
            epoch: AtomicU64::new(0),
            cooldown_until: parking_lot::Mutex::new(None),
            seen_generation: parking_lot::Mutex::new(None),
            flushed_for: parking_lot::Mutex::new(None),
            poll_failed: std::sync::atomic::AtomicBool::new(false),
            adopted_owed: parking_lot::Mutex::new(None),
            pool_cursor: std::sync::atomic::AtomicUsize::new(0),
            leader_from: parking_lot::Mutex::new(None),
            switch_tip: parking_lot::Mutex::new(None),
            switch_unwritten: parking_lot::Mutex::new(None),
            kept_unwritten: parking_lot::Mutex::new(None),
            publish_pending: std::sync::atomic::AtomicBool::new(false),
            pending_generation: parking_lot::Mutex::new(None),
        }
    }

    /// `FINAL_REPAIR_MIN_BACKENDS`.
    pub fn with_min_backends(mut self, min_backends: usize) -> Self {
        self.min_backends = min_backends.max(1);
        self
    }

    /// `FINAL_REPAIR_CONFIRM_PERMITS`: instances one confirmation chunk asks.
    pub fn with_confirm_chunk(mut self, chunk: usize) -> Self {
        self.confirm_chunk = chunk.max(1);
        self
    }

    /// Another bound of a whole confirmation (tests).
    #[cfg(test)]
    pub fn with_confirm_total(mut self, total: Duration) -> Self {
        self.confirm_total = total;
        self
    }

    /// `FINAL_REPAIR_AUDIT_HOURS` (None: off).
    pub fn with_audit_every(mut self, every: Option<Duration>) -> Self {
        self.audit_every = every.filter(|d| !d.is_zero());
        self
    }

    /// Another bound of the walk depth (tests).
    #[cfg(test)]
    pub fn with_max_depth(mut self, max_depth: u64) -> Self {
        self.max_depth = max_depth;
        self
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether a walk is in progress (tests).
    #[cfg(test)]
    pub fn walking(&self) -> bool {
        self.walk.lock().is_some()
    }

    /// Whether no walk may start now (tests).
    #[cfg(test)]
    pub fn cooling_down(&self) -> bool {
        self.cooldown_until
            .lock()
            .is_some_and(|t| tokio::time::Instant::now() < t)
    }

    /// End the cooldown (tests).
    #[cfg(test)]
    pub fn clear_cooldown(&self) {
        *self.cooldown_until.lock() = None;
    }

    /// This process holds `tip` as leader (taken over, or indexed at a cold start): the first
    /// one counts for the settling rule.
    pub fn note_leader_tip(&self, tip: u64) {
        self.leader_from.lock().get_or_insert(tip);
    }

    /// The process stopped leading: drop the walk (the suspect key stays for the next leader).
    pub fn reset(&self, network: &str) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        *self.leader_from.lock() = None;
        // Only the leader's confirmations set them.
        self.clear_instance_gauges(network, true);
        self.end_walk(network, "aborted");
    }

    /// End the walk in the slot, or the one a batch holds, with `result` (counted).
    fn end_walk(&self, network: &str, result: &str) {
        let in_slot = self.walk.lock().take().map(|w| w.trigger);
        let held = self.in_flight.lock().take();
        if let Some(trigger) = in_slot.or(held) {
            crate::health::record_final_repair(network, trigger.as_str(), result);
        }
    }

    /// The index reorged from `old_tip` to the fork point `fork` (`exhausted`: no fork point was
    /// found within the walk-back, or it was taken at a missing index entry, so the real one
    /// may be lower), towards `new_tip`, and the
    /// invalidation above the fork was written under the lock. Every reorg ends a walk in
    /// progress. Deeper than the finality depth, stored final entries above the fork may belong
    /// to the old chain: counted, logged, and (switch on) the higher tip is recorded for the
    /// settling rule and a walk down to the fork point requested. Returns whether it was that
    /// deep.
    pub async fn on_reorg(
        &self,
        ctx: &Ctx<'_>,
        old_tip: u64,
        new_tip: u64,
        fork: u64,
        exhausted: bool,
    ) -> bool {
        if self.enabled {
            self.epoch.fetch_add(1, Ordering::SeqCst);
            self.end_walk(ctx.network, "restarted");
        }
        if !exhausted && fork.saturating_add(PERMANENT_DEPTH) > old_tip {
            return false;
        }
        crate::health::record_deep_reorg(ctx.network);
        warn!(
            network = %ctx.network,
            fork,
            old_tip,
            new_tip,
            fork_point_found = !exhausted,
            repair = self.enabled,
            "chain switch deeper than the finality depth: stored final entries above the fork point may belong to the old chain"
        );
        if !self.enabled {
            return true;
        }
        // Only the indexed tip counts here: the new one is the backend's word until its blocks
        // are written (`after_switch`).
        let _ = new_tip;
        let tip = old_tip;
        let fork = fork.max(1);
        // Heights final before the switch stay final in this process (`TipCell::highest`).
        ctx.store.tip_cell().raise(tip);
        self.remember_switch_tip(tip);
        let pending = {
            let mut unwritten = self.switch_unwritten.lock();
            let merged = match *unwritten {
                Some((f, t)) => (f.min(fork), t.max(tip)),
                None => (fork, tip),
            };
            *unwritten = Some(merged);
            merged
        };
        self.write_switch(ctx, pending).await;
        true
    }

    /// Before a reorg's invalidation (fork point `fork`, old tip `old_tip`, `unknown`: no fork
    /// point found, or one taken at a missing index entry): a chain switch writes its records
    /// first and they must be confirmed, so that no invalidation of a switch happens without
    /// a durable request of its walk (a failed write followed by a leader change lost it),
    /// and only while this process holds the lock. Some(true): written (or not a switch);
    /// Some(false): another process holds the lock (nothing written); None: not written or
    /// the lock not read; the caller then invalidates nothing and fails its tick.
    pub async fn before_invalidation(
        &self,
        ctx: &Ctx<'_>,
        old_tip: u64,
        fork: u64,
        unknown: bool,
    ) -> Option<bool> {
        #[cfg(test)]
        {
            *BEFORE_INVALIDATION_CALLS
                .lock()
                .unwrap()
                .entry(ctx.network.to_string())
                .or_default() += 1;
        }
        if !self.enabled || (!unknown && fork.saturating_add(PERMANENT_DEPTH) > old_tip) {
            return Some(true);
        }
        match ctx
            .store
            .lock_holder(lock_key(&ctx.store.chain_prefix()))
            .await?
        {
            Some(holder) if holder == ctx.token => {}
            _ => return Some(false),
        }
        let fork = fork.max(1);
        // Not registered as pending: only an invalidation written makes a switch one to retry
        // (`on_reorg`); a failed write here fails the tick, and its retry computes it again.
        let merged = match *self.switch_unwritten.lock() {
            Some((f, t)) => (f.min(fork), t.max(old_tip)),
            None => (fork, old_tip),
        };
        self.write_switch(ctx, merged).await.then_some(true)
    }

    /// The chain switch's reorg wrote its new tip `tip` (its blocks fetched and chained): the
    /// higher tip of the switch (settling, and the finality mark) takes it if it is above the
    /// old one. The walk's request keeps its own (the settling counts the highest of all).
    pub async fn after_switch(&self, ctx: &Ctx<'_>, tip: u64) {
        if !self.enabled {
            return;
        }
        ctx.store.tip_cell().raise(tip);
        self.remember_switch_tip(tip);
        // Through the records a switch still has to write, so a failure is retried.
        let pending = {
            let mut unwritten = self.switch_unwritten.lock();
            let merged = match *unwritten {
                Some((f, t)) => (f, t.max(tip)),
                None => (NO_FORK, tip),
            };
            *unwritten = Some(merged);
            merged
        };
        self.write_switch(ctx, pending).await;
    }

    /// Remember `tip` as the higher tip of the last chain switch (for `SWITCH_TTL_SECS`).
    fn remember_switch_tip(&self, tip: u64) {
        let mut remembered = self.switch_tip.lock();
        let now = tokio::time::Instant::now();
        let kept = remembered
            .filter(|(_, at)| now.duration_since(*at) < Duration::from_secs(SWITCH_TTL_SECS))
            .map_or(0, |(t, _)| t);
        *remembered = Some((kept.max(tip), now));
    }

    /// The remembered higher tip of the last chain switch, while it lives.
    fn remembered_switch_tip(&self) -> Option<u64> {
        let now = tokio::time::Instant::now();
        (*self.switch_tip.lock())
            .filter(|(_, at)| now.duration_since(*at) < Duration::from_secs(SWITCH_TTL_SECS))
            .map(|(t, _)| t)
    }

    /// Write the records of a chain switch (fork, tip): the higher tip for the settling rule,
    /// and the request of a walk down to the fork point (a pending chain switch with a lower
    /// fork point keeps it). Cleared from memory once both are written.
    async fn write_switch(&self, ctx: &Ctx<'_>, (fork, tip): (u64, u64)) -> bool {
        let chain = ctx.store.chain_prefix();
        // The highest tip of the record held, of what this write already took out of the key,
        // and of this switch.
        let switch_written = replace_value(ctx.store, switch_key(&chain), |held, carried| {
            let highest = [held, carried]
                .into_iter()
                .flatten()
                .filter_map(|h| h.parse::<u64>().ok())
                .fold(tip, u64::max);
            highest.to_string()
        })
        .await;
        // A pending chain switch keeps the lower fork and the higher tip; a pending report is
        // replaced (the switch's walk goes down to its fork point and beyond). Only the tip
        // record for a raise of the tip alone (`after_switch`).
        // Without its switch record, a switch does not replace a pending report.
        if !switch_written {
            return false;
        }
        let suspect_written = fork == NO_FORK
            || replace_value(ctx.store, suspect_key(&chain), |held, carried| {
                let (fork, tip) = [held, carried]
                    .into_iter()
                    .flatten()
                    .filter_map(decode_suspect)
                    .filter(|s| s.trigger == Trigger::Reorg)
                    .fold((fork, tip), |(f, t), s| {
                        (f.min(s.height), s.tip.map_or(t, |st| t.max(st)))
                    });
                encode_reorg(fork, tip)
            })
            .await;
        let written = suspect_written;
        if written {
            let mut unwritten = self.switch_unwritten.lock();
            if *unwritten == Some((fork, tip)) {
                *unwritten = None;
            }
        }
        written
    }

    /// Every process, every [`GENERATION_POLL_EVERY`] ticks: clear the LRU once the repair
    /// generation changed. The first successful read clears it too and remembers what it finds
    /// (an absent key too); later, only a new non-empty value counts: an absent key or a
    /// failed read changes nothing.
    pub async fn poll_generation(&self, ctx: &Ctx<'_>) {
        if !self.enabled {
            return;
        }
        // The higher tip of the last chain switch: a height final before it stays final here
        // too, also in a process started after it.
        if let Some(Some(tip)) = ctx
            .store
            .lock_holder(switch_key(&ctx.store.chain_prefix()))
            .await
        {
            if let Ok(tip) = tip.parse::<u64>() {
                ctx.store.tip_cell().raise(tip);
            }
        }
        let Some(local) = ctx.local else { return };
        let Some(read) = ctx
            .store
            .mget_checked(vec![generation_key(&ctx.store.chain_prefix())])
            .await
            .map(|v| v.into_iter().next().flatten().filter(|v| !v.is_empty()))
        else {
            self.poll_failed.store(true, Ordering::SeqCst);
            return;
        };
        // (clear the LRU, count and log it)
        let (clear, report) = {
            let mut seen = self.seen_generation.lock();
            match (&*seen, read) {
                // The first successful read: whatever this process put in its LRU before may
                // predate a repair it did not see. Worth a count only after a failed read.
                (None, read) => {
                    *seen = Some(read);
                    (true, self.poll_failed.load(Ordering::SeqCst))
                }
                (Some(_), None) => (false, false),
                (Some(before), Some(value)) => {
                    let changed = before.as_ref() != Some(&value);
                    *seen = Some(Some(value));
                    (changed, changed)
                }
            }
        };
        if clear {
            local.clear();
        }
        if report {
            crate::health::record_local_cache_flush(ctx.network);
            info!(network = %ctx.network, "stored final entries were repaired: in-memory cache cleared");
        }
    }

    /// Leader, idle tick, indexed tip `tip`: start a walk if one is requested, else fetch and
    /// compare its next batch.
    pub async fn step(&self, ctx: &Ctx<'_>, tip: &Tip) -> Step {
        if !self.enabled {
            return Step::Ok;
        }
        // A leader that took the lock without noting its first tip (a stale leader's takeover)
        // starts settling now.
        self.note_leader_tip(tip.height);
        // A generation another (or an earlier) leader owed: published with the value it
        // recorded, then its record is released.
        if !self.publish_pending.load(Ordering::SeqCst) && self.walk.lock().is_none() {
            if let Some(Some(owed)) = ctx
                .store
                .lock_holder(owed_key(&ctx.store.chain_prefix()))
                .await
            {
                // A new value (the owed one may have been published already, before a later
                // batch it stands for too); the record is released once that one reads back.
                *self.pending_generation.lock() = None;
                *self.adopted_owed.lock() = Some(owed);
                self.publish_pending.store(true, Ordering::SeqCst);
            }
        }
        self.retry_publish(ctx).await;
        // A batch whose tick was cut off left its walk out of the slot: ended.
        if let Some(trigger) = self.in_flight.lock().take() {
            crate::health::record_final_repair(ctx.network, trigger.as_str(), "aborted");
        }
        let epoch = self.epoch.load(Ordering::SeqCst);
        let walk = self.walk.lock().take();
        let walk = match walk {
            Some(w) => w,
            None => match self.start(ctx, tip).await {
                Started::Walk(w) => *w,
                Started::Nothing => return Step::Ok,
                Started::LostLock => return Step::LostLock,
            },
        };
        *self.in_flight.lock() = Some(walk.trigger);
        self.batch(ctx, walk, epoch).await
    }

    /// Publish a generation still owed by an earlier batch (every tick of the follower, and
    /// before every batch).
    pub async fn retry_publish(&self, ctx: &Ctx<'_>) {
        if self.publish_pending.load(Ordering::SeqCst) {
            self.publish(ctx).await;
        }
    }

    /// Delete the suspect `raw` while this process holds the lock: LostLock when another one
    /// does (nothing deleted); a store error deletes nothing either.
    async fn release_suspect(&self, ctx: &Ctx<'_>, raw: String) -> Step {
        let chain = ctx.store.chain_prefix();
        match ctx.store.lock_holder(lock_key(&chain)).await {
            Some(Some(holder)) if holder == ctx.token => {
                ctx.store.release_lock(suspect_key(&chain), raw).await;
                Step::Ok
            }
            Some(_) => Step::LostLock,
            None => Step::Ok,
        }
    }

    /// Read the suspect key and start a walk for it, once the index has settled.
    async fn start(&self, ctx: &Ctx<'_>, tip: &Tip) -> Started {
        // A chain switch whose records are not written: write them first, no walk meanwhile.
        let unwritten = *self.switch_unwritten.lock();
        if let Some(pending) = unwritten {
            if !self.write_switch(ctx, pending).await {
                return Started::Nothing;
            }
        }
        // So is a kept-entries marker.
        let kept_pending = self.kept_unwritten.lock().clone();
        if let Some(pending) = kept_pending {
            if !self.write_kept(ctx, pending).await {
                return Started::Nothing;
            }
        }
        if self
            .cooldown_until
            .lock()
            .is_some_and(|t| tokio::time::Instant::now() < t)
        {
            return Started::Nothing;
        }
        if tip.hash.is_empty() || tip.height <= PERMANENT_DEPTH {
            return Started::Nothing;
        }
        // The leader's own index must have settled since it took the lead.
        let Some(from) = *self.leader_from.lock() else {
            return Started::Nothing;
        };
        if tip.height < from.saturating_add(SETTLE_BLOCKS) {
            return Started::Nothing;
        }
        let chain = ctx.store.chain_prefix();
        let key = suspect_key(&chain);
        let Some(held) = ctx.store.lock_holder(key.clone()).await else {
            return Started::Nothing;
        };
        let (raw, suspect) = match held {
            Some(raw) => match decode_suspect(&raw) {
                Some(suspect) => (raw, suspect),
                None => {
                    return match self.release_suspect(ctx, raw).await {
                        Step::LostLock => Started::LostLock,
                        Step::Ok => Started::Nothing,
                    };
                }
            },
            // No request: an audit walk once the last one is a period old (`audit_key`, written
            // when an audit ends; a failed read starts none).
            None => {
                if self.audit_every.is_none()
                    || ctx.store.lock_holder(audit_key(&chain)).await != Some(None)
                {
                    return Started::Nothing;
                }
                let audit = Suspect {
                    trigger: Trigger::Audit,
                    height: 1,
                    tip: None,
                    pool: None,
                };
                (String::new(), audit)
            }
        };
        // ... and above the last chain switch: the stored record, the request's own and the
        // one this process remembers. A failed read is not settled.
        let Some(stored) = ctx.store.lock_holder(switch_key(&chain)).await else {
            return Started::Nothing;
        };
        let settled_above = stored
            .and_then(|v| v.parse::<u64>().ok())
            .into_iter()
            .chain(suspect.tip)
            .chain(self.remembered_switch_tip())
            .max()
            .unwrap_or(0);
        if tip.height < settled_above.saturating_add(SETTLE_BLOCKS) {
            return Started::Nothing;
        }
        let trigger = suspect.trigger;
        let lowest = tip.height.saturating_sub(self.max_depth).max(1);
        // An audit walks the whole depth.
        let target = if trigger == Trigger::Audit {
            lowest
        } else {
            suspect.height
        }
        .min(tip.height - PERMANENT_DEPTH);
        let depth = tip.height - target;
        if depth > self.max_depth {
            crate::health::record_final_repair(ctx.network, trigger.as_str(), "too_deep");
            warn!(network = %ctx.network, trigger = trigger.as_str(), depth, max_depth = self.max_depth, "stored final entry repair not started: deeper than the repair bound");
            self.cool_down();
            return match self.release_suspect(ctx, raw).await {
                Step::LostLock => Started::LostLock,
                Step::Ok => Started::Nothing,
            };
        }
        // Entries kept on a store that takes no writes: the walk goes down to them (within its
        // bound) and compares their pools. A failed read starts nothing.
        let Some(kept) = ctx.store.lock_holder(kept_key(&chain)).await else {
            return Started::Nothing;
        };
        let kept = kept.as_deref().and_then(Kept::decode).unwrap_or_default();
        let target = if kept.height > 0 {
            target.min(kept.height.max(lowest))
        } else {
            target
        };
        let kept_pools: Vec<String> = kept.pools.into_iter().collect();
        crate::health::record_final_repair(ctx.network, trigger.as_str(), "started");
        info!(network = %ctx.network, trigger = trigger.as_str(), depth, target, "stored final entry repair started");
        Started::Walk(Box::new(Walk {
            trigger,
            target,
            suspect: raw,
            pools: self.pools(ctx, suspect.pool.as_ref(), &kept_pools),
            tip: tip.height,
            next: tip.height,
            expect: tip.hash.clone(),
            lowest,
            unanchored: 0,
            clean: 0,
            stale: Stale::default(),
            stale_span: None,
            confirming: None,
        }))
    }

    fn cool_down(&self) {
        *self.cooldown_until.lock() = Some(tokio::time::Instant::now() + SUSPECT_COOLDOWN);
    }

    /// Every per-instance gauge to 0 (`remove`: removed, as when this process stops leading).
    fn clear_instance_gauges(&self, network: &str, remove: bool) {
        let mut labelled = self.labelled.lock();
        for addr in labelled.iter() {
            if remove {
                crate::health::remove_final_repair_instance(network, addr);
            } else {
                crate::health::set_final_repair_instance(network, addr, false, false);
            }
        }
        if remove {
            labelled.clear();
        }
    }

    /// Remove the gauges of addresses no longer resolved.
    fn forget_instances(&self, network: &str, addrs: &[SocketAddr]) {
        let now: BTreeSet<String> = addrs.iter().map(|a| a.to_string()).collect();
        let mut labelled = self.labelled.lock();
        for gone in labelled.difference(&now) {
            crate::health::remove_final_repair_instance(network, gone);
        }
        labelled.retain(|a| now.contains(a));
    }

    /// Set the per-instance gauges of the instances just asked: `disagreed` answered other
    /// blocks, `unanswered` no complete answer.
    fn report_instances(
        &self,
        network: &str,
        targets: &[Option<SocketAddr>],
        disagreed: &[String],
        unanswered: &[String],
    ) {
        // Only the instances asked (one chunk); those no longer resolved go in
        // `forget_instances`.
        let asked: BTreeSet<String> = targets.iter().flatten().map(|a| a.to_string()).collect();
        let mut labelled = self.labelled.lock();
        for addr in &asked {
            crate::health::set_final_repair_instance(
                network,
                addr,
                disagreed.contains(addr),
                unanswered.contains(addr),
            );
        }
        labelled.extend(asked);
    }

    /// Put `walk` back for the next tick, unless a reset or a reorg happened since `epoch`.
    fn put_back(&self, walk: Walk, epoch: u64) {
        let mut slot = self.walk.lock();
        // A reset or a reorg since counted its end already (it took `in_flight`).
        if self.in_flight.lock().take().is_some() && self.epoch.load(Ordering::SeqCst) == epoch {
            *slot = Some(walk);
        }
    }

    /// Fetch, check and compare the next batch of `walk`.
    async fn batch(&self, ctx: &Ctx<'_>, mut walk: Walk, epoch: u64) -> Step {
        let lo = walk
            .next
            .saturating_sub(REPAIR_BATCH - 1)
            .max(walk.lowest)
            .max(1);
        let blocks = match ctx.source.blocks(lo, walk.next).await {
            Ok(b) if anchored(&b, lo, walk.next, &walk.expect) => b,
            _ => {
                walk.unanchored += 1;
                if walk.unanchored >= MAX_UNANCHORED {
                    return self.finish(ctx, walk, "unanchored").await;
                }
                self.put_back(walk, epoch);
                return Step::Ok;
            }
        };
        walk.unanchored = 0;
        let final_top = walk.tip.saturating_sub(PERMANENT_DEPTH);
        let finals: Vec<&FetchedBlock> = blocks
            .iter()
            .filter(|b| b.height.is_some_and(|h| h <= final_top))
            .collect();
        let mut out = BatchResult::default();
        let result = if finals.is_empty() {
            Ok(())
        } else {
            self.compare(ctx, &mut walk, &finals, &mut out).await
        };
        // Not every instance is asked yet: the batch runs again on the next idle tick, and
        // counts once it ends. What it found that needs no confirmation is done now: the LRU
        // copies of its stale entries go, and entries kept on a store that takes no writes get
        // their marker.
        if matches!(result, Err(BatchError::Pending)) {
            if let Some(local) = ctx.local {
                for k in &out.invalidate {
                    local.invalidate(k);
                }
            }
            if out.stale.kept() > 0 {
                let kept = Kept::of(out.stale_span.map_or(lo, |(low, _)| low), &out.stale_pools);
                if !self.write_kept(ctx, kept).await {
                    // The walk ends here: what this batch found counts.
                    out.stale.record(ctx.network);
                    walk.stale.add(&out.stale);
                    walk.confirming = None;
                    return self.finish(ctx, walk, "store_error").await;
                }
            }
            self.put_back(walk, epoch);
            return Step::Ok;
        }
        // Any other end of the batch ends its confirmation.
        walk.confirming = None;
        // What the batch did counts, whatever ended it.
        out.stale.record(ctx.network);
        for (tier, n) in ["permanent", "cache", "index", "pinned"]
            .into_iter()
            .zip(out.unconfirmed)
        {
            crate::health::record_stale_final(ctx.network, tier, "unconfirmed", n);
        }
        walk.stale.add(&out.stale);
        if let Some((a, b)) = out.stale_span {
            walk.stale_span = Some(match walk.stale_span {
                None => (a, b),
                Some((x, y)) => (x.min(a), y.max(b)),
            });
        }
        if let Some(local) = ctx.local {
            for k in &out.invalidate {
                local.invalidate(k);
            }
        }
        self.retry_publish(ctx).await;
        if out.stale.kept() > 0 {
            let kept = Kept::of(out.stale_span.map_or(lo, |(low, _)| low), &out.stale_pools);
            // Not written: the walk ends here and the request stays (the marker is retried
            // before any walk, `start`), so no kept entry goes without its marker; a lost
            // lock is still reported as such.
            if !self.write_kept(ctx, kept).await && !matches!(result, Err(BatchError::LostLock)) {
                return self.finish(ctx, walk, "store_error").await;
            }
        }
        match result {
            Ok(()) => {}
            Err(BatchError::LostLock) => {
                self.finish(ctx, walk, "lost_lock").await;
                return Step::LostLock;
            }
            Err(BatchError::Store) => return self.finish(ctx, walk, "store_error").await,
            Err(BatchError::Unconfirmed) => return self.finish(ctx, walk, "unconfirmed").await,
            Err(BatchError::InsufficientBackends) => {
                return self.finish(ctx, walk, "insufficient_backends").await
            }
            Err(BatchError::Disagreement) => {
                return self.finish(ctx, walk, "blocked_disagreement").await
            }
            Err(BatchError::Pending) => {
                self.put_back(walk, epoch);
                return Step::Ok;
            }
        }
        let top = walk.next;
        walk.next = lo - 1;
        walk.expect = blocks[0].prev_hash.clone();
        // Below the target: a batch with no stale entry counts as clean (reads are checked, so
        // one with no entry at all is really empty), one with stale entries starts the count
        // again.
        if top <= walk.target {
            if out.stale.removed() + out.stale.kept() > 0 {
                walk.clean = 0;
            } else {
                walk.clean += 1;
            }
        }
        if walk.clean >= CLEAN_BATCHES {
            self.finish(ctx, walk, "done").await
        } else if lo <= walk.lowest {
            self.finish(ctx, walk, "bounded").await
        } else {
            self.put_back(walk, epoch);
            Step::Ok
        }
    }

    /// The pool filters a walk compares: the unfiltered one, the reported one, those a
    /// [`kept_key`] marker names, then a window of those this process has seen that moves on
    /// with every walk (so that filters a client made up cannot hold the places for good), at
    /// most [`MAX_REPAIR_POOLS`] in all.
    fn pools(&self, ctx: &Ctx<'_>, reported: Option<&String>, kept: &[String]) -> Vec<String> {
        let mut out = vec![String::new()];
        for p in reported.into_iter().chain(kept) {
            if !p.is_empty() && !out.contains(p) && out.len() < MAX_REPAIR_POOLS {
                out.push(p.clone());
            }
        }
        let others: Vec<String> = ctx
            .pools
            .all()
            .into_iter()
            .filter(|p| !out.contains(p))
            .collect();
        let room = MAX_REPAIR_POOLS.saturating_sub(out.len());
        if !others.is_empty() && room > 0 {
            let start = self.pool_cursor.fetch_add(room, Ordering::Relaxed) % others.len();
            out.extend(
                others
                    .iter()
                    .cycle()
                    .skip(start)
                    .take(room.min(others.len()))
                    .cloned(),
            );
        }
        out
    }

    /// Compare the stored entries at the heights of `blocks` (all anchored and final) with
    /// them; once a second answer confirms the blocks, replace or remove the stale ones. `out`
    /// holds what was found and done, also when an error ends the batch.
    async fn compare(
        &self,
        ctx: &Ctx<'_>,
        walk: &mut Walk,
        blocks: &[&FetchedBlock],
        out: &mut BatchResult,
    ) -> Result<(), BatchError> {
        let pools = walk.pools.clone();
        let chain = ctx.store.chain_prefix();
        let epoch = ctx.store.epoch().await;
        // The cache tier's keys under an epoch the store confirms: an epoch read that failed
        // would make every cached entry read as absent.
        if ctx.store.epoch_current(epoch).await != Some(true) {
            return Err(BatchError::Store);
        }
        let prefix = ctx.store.key_prefix(epoch);
        let height = |b: &FetchedBlock| b.height.unwrap_or(0);

        // 1. Find. The permanent tier.
        let mut perm_replace: Vec<(String, Bytes)> = Vec::new();
        let mut perm_delete: Vec<String> = Vec::new();
        if let Some(perm) = ctx.permanent {
            let mut keys: Vec<(String, &str, &FetchedBlock)> = Vec::new();
            for b in blocks
                .iter()
                .filter(|b| height(b) >= ctx.permanent_min_height)
            {
                for p in &pools {
                    keys.push((
                        permanent_block_key(ctx.network, p, height(b)),
                        p.as_str(),
                        b,
                    ));
                }
            }
            for chunk in keys.chunks(READ_CHUNK) {
                let values = perm
                    .mget_checked(chunk.iter().map(|(k, _, _)| k.clone()).collect())
                    .await
                    .ok_or(BatchError::Store)?;
                for ((key, pool, block), value) in chunk.iter().zip(values) {
                    let Some(bytes) = value else { continue };
                    out.present += 1;
                    if entry_names(&bytes, block) {
                        continue;
                    }
                    out.note_stale(height(block));
                    if pool.is_empty() {
                        perm_replace.push((key.clone(), block.message()));
                    } else {
                        out.stale_pools.insert(pool.to_string());
                        perm_delete.push(key.clone());
                    }
                }
            }
        }

        // The cache Redis: index entries, block entries, height-validated answers.
        let mut index_rewrite: Vec<(String, Bytes, u64)> = Vec::new();
        let mut cache_delete: BTreeSet<String> = BTreeSet::new();
        let mut cache_stale_keys: BTreeSet<String> = BTreeSet::new();
        let mut stale_cache = 0u64;
        {
            enum Slot<'b> {
                Index(&'b FetchedBlock),
                Block(&'b FetchedBlock),
                Validated(&'b FetchedBlock),
            }
            let mut keys: Vec<(String, Slot)> = Vec::new();
            for b in blocks {
                keys.push((index_key(&chain, height(b)), Slot::Index(b)));
                for p in &pools {
                    keys.push((block_key(&prefix, p, height(b)), Slot::Block(b)));
                }
                for kind in VALIDATED_KINDS {
                    keys.push((
                        crate::cache::height_key(&prefix, kind, height(b)),
                        Slot::Validated(b),
                    ));
                }
            }
            let mut stale_index_heights: BTreeSet<u64> = BTreeSet::new();
            for chunk in keys.chunks(READ_CHUNK) {
                let values = ctx
                    .store
                    .mget_checked(chunk.iter().map(|(k, _)| k.clone()).collect())
                    .await
                    .ok_or(BatchError::Store)?;
                for ((key, slot), value) in chunk.iter().zip(values) {
                    let Some(v) = value else { continue };
                    out.present += 1;
                    match slot {
                        Slot::Index(b) => {
                            if v.as_ref() != b.hash.as_slice() {
                                out.note_stale(height(b));
                                stale_index_heights.insert(height(b));
                                index_rewrite.push((
                                    key.clone(),
                                    Bytes::from(b.hash.clone()),
                                    INDEX_TTL_SECS,
                                ));
                            }
                        }
                        Slot::Block(b) => {
                            if !entry_names(&v, b) {
                                out.note_stale(height(b));
                                stale_cache += 1;
                                cache_stale_keys.insert(key.clone());
                                cache_delete.insert(key.clone());
                            }
                        }
                        Slot::Validated(b) => {
                            let stale = crate::rpc_cache::decode_validated(&v).is_some_and(
                                |(h, hash, _)| h == height(b) && !names_block(hash, &b.hash),
                            );
                            if stale {
                                out.note_stale(height(b));
                                stale_cache += 1;
                                cache_stale_keys.insert(key.clone());
                                cache_delete.insert(key.clone());
                            }
                        }
                    }
                }
            }
            // The cached answers at a height whose index entry was stale go with it.
            for (key, slot) in &keys {
                let b = match slot {
                    Slot::Block(b) | Slot::Validated(b) => b,
                    Slot::Index(_) => continue,
                };
                if stale_index_heights.contains(&height(b)) {
                    cache_delete.insert(key.clone());
                }
            }
        }

        // The pinned tier.
        let mut pinned_found: Option<crate::store::PinnedStale> = match ctx.pinned {
            Some(pinned) => {
                let r = pinned
                    .stale(blocks.iter().map(|b| (height(b), b.hash.clone())).collect())
                    .await
                    .ok_or(BatchError::Store)?;
                out.present += r.present;
                for h in &r.heights {
                    out.note_stale(*h);
                }
                Some(r)
            }
            None => None,
        };
        // What cannot be written anyway (a read-only permanent store, pinned entries read with
        // no writer) is only counted kept, before any gate: it needs neither the backends'
        // corroboration nor the lock, and the kept marker (`batch`) stands for it.
        if let Some(perm) = ctx.permanent {
            if !perm.writable() && !(perm_replace.is_empty() && perm_delete.is_empty()) {
                out.stale.permanent.1 += (perm_replace.len() + perm_delete.len()) as u64;
                out.invalidate
                    .extend(perm_replace.drain(..).map(|(k, _)| k));
                out.invalidate.append(&mut perm_delete);
            }
        }
        if pinned_found
            .as_ref()
            .is_some_and(|f| f.writer.is_none() && !f.heights.is_empty())
        {
            out.stale.pinned.1 += pinned_found.take().map_or(0, |f| f.heights.len()) as u64;
        }
        let pinned_stale = pinned_found.as_ref().map_or(0, |r| r.heights.len()) as u64;

        let n_perm = (perm_replace.len() + perm_delete.len()) as u64;
        let found = n_perm + index_rewrite.len() as u64 + stale_cache + pinned_stale;
        if found == 0 {
            return Ok(());
        }

        let unchanged = [
            n_perm,
            stale_cache,
            index_rewrite.len() as u64,
            pinned_stale,
        ];
        let (lo, hi) = out.stale_span.unwrap_or((0, 0));
        // The instances behind the request path's source, each asked on its own below. With
        // fewer than the minimum (one cannot be told from a backend on another chain), nothing
        // is changed; unknown counts as fewer.
        let addrs = match ctx.blocks {
            Some(source) => source.instance_addrs().await,
            None => None,
        };
        if let Some(list) = addrs.as_deref() {
            self.forget_instances(ctx.network, list);
        }
        let instances = addrs
            .as_deref()
            .map(crate::lwd_endpoints::distinct_instances);
        crate::health::set_final_repair_instances(ctx.network, instances);
        if self.min_backends > 1 && instances.is_none_or(|n| n < self.min_backends) {
            out.unconfirmed = unchanged;
            warn!(network = %ctx.network, lowest = lo, highest = hi, instances = ?instances, addresses = ?addrs, min_backends = self.min_backends, "stored final entry repair: fewer lightwalletd instances than the minimum; nothing changed");
            return Err(BatchError::InsufficientBackends);
        }

        // 2. Confirm: the stale span fetched again through the follower's source and from every
        // instance of the request path's source on its own (no hedge, no retry, no other
        // address), each answering exactly the batch's blocks. Without the request path's
        // source there is no second source: nothing confirms.
        let expected: Vec<(u64, &[u8])> = blocks
            .iter()
            .filter(|b| (lo..=hi).contains(&height(b)))
            .map(|b| (height(b), b.hash.as_slice()))
            .collect();
        let Some(source) = ctx.blocks else {
            out.unconfirmed = unchanged;
            warn!(network = %ctx.network, lowest = lo, highest = hi, "stored final entry repair: no second block source; nothing changed");
            return Err(BatchError::Unconfirmed);
        };
        // One call through `fetch_reserved` when the source has no instance list (`LWD_ADDR`
        // alone).
        let targets: Vec<Option<SocketAddr>> = match addrs.as_deref() {
            Some(list) if !list.is_empty() => list.iter().copied().map(Some).collect(),
            _ => vec![None],
        };
        // In chunks of the repair's own permit budget, one chunk per idle tick (the batch is
        // read and compared again each time). The confirmation is of one batch span, one set
        // of blocks and one instance list: if any of them changes between chunks, it ends
        // unconfirmed, unless an instance still listed already answered other blocks (that
        // disagreement stands). Every instance is asked before the verdict, so an instance that does
        // not answer in an early chunk does not hide one that disagrees in a later one; the
        // whole confirmation is bounded by `confirm_total`.
        let want: Vec<(u64, Vec<u8>)> = expected.iter().map(|(h, x)| (*h, x.to_vec())).collect();
        let mut confirming = match walk.confirming.take() {
            None => Confirming {
                lo,
                hi,
                want,
                targets: targets.clone(),
                next: 0,
                disagreed: Vec::new(),
                unanswered: Vec::new(),
                started: tokio::time::Instant::now(),
            },
            Some(c) if c.lo == lo && c.hi == hi && c.want == want && c.targets == targets => c,
            Some(c) => {
                out.unconfirmed = unchanged;
                // A disagreement recorded so far, of an instance still listed, stands.
                let still: Vec<&String> = c
                    .disagreed
                    .iter()
                    .filter(|d| targets.iter().flatten().any(|a| a.to_string() == **d))
                    .collect();
                if !still.is_empty() {
                    warn!(network = %ctx.network, lowest = lo, highest = hi, disagreed = ?still, "stored final entry repair: lightwalletd instances answer other blocks; nothing changed until every instance agrees");
                    return Err(BatchError::Disagreement);
                }
                warn!(network = %ctx.network, lowest = lo, highest = hi, "stored final entry repair: the batch or the instance list changed during its confirmation; nothing changed");
                return Err(BatchError::Unconfirmed);
            }
        };
        if confirming.started.elapsed() > self.confirm_total {
            out.unconfirmed = unchanged;
            // The verdict recorded so far stands: a disagreement is not hidden by the bound.
            if !confirming.disagreed.is_empty() {
                warn!(network = %ctx.network, lowest = lo, highest = hi, disagreed = ?confirming.disagreed, unanswered = ?confirming.unanswered, "stored final entry repair: lightwalletd instances answer other blocks; nothing changed until every instance agrees");
                return Err(BatchError::Disagreement);
            }
            warn!(network = %ctx.network, lowest = lo, highest = hi, "stored final entry repair: the confirmation did not end in time; nothing changed");
            return Err(BatchError::Unconfirmed);
        }
        let end = (confirming.next + self.confirm_chunk).min(targets.len());
        let chunk: Vec<Option<SocketAddr>> = targets[confirming.next..end].to_vec();
        let (follower, answers) = futures_util::future::join(
            within_deadline(async { ctx.source.blocks(lo, hi).await.ok() }),
            futures_util::future::join_all(
                chunk
                    .iter()
                    .map(|t| within_deadline(fetch_range(source, *t, lo, hi))),
            ),
        )
        .await;
        let mut disagreed: Vec<String> = Vec::new();
        let mut unanswered: Vec<String> = Vec::new();
        for (target, answer) in chunk.iter().zip(answers) {
            let name = target.map_or_else(|| "default".to_string(), |a| a.to_string());
            match Answer::of(answer.as_deref(), &expected) {
                Answer::Same => {}
                Answer::Other => disagreed.push(name),
                Answer::Incomplete => unanswered.push(name),
            }
        }
        self.report_instances(ctx.network, &chunk, &disagreed, &unanswered);
        confirming.disagreed.extend(disagreed);
        confirming.unanswered.extend(unanswered);
        if Answer::of(follower.as_deref(), &expected) != Answer::Same {
            confirming.unanswered.push("follower".to_string());
        }
        confirming.next = end;
        let late = confirming.started.elapsed() > self.confirm_total;
        if confirming.next < targets.len() && !late {
            // More instances to ask: the next idle tick asks the next chunk.
            walk.confirming = Some(confirming);
            return Err(BatchError::Pending);
        }
        if !confirming.disagreed.is_empty() {
            out.unconfirmed = unchanged;
            warn!(network = %ctx.network, lowest = lo, highest = hi, disagreed = ?confirming.disagreed, unanswered = ?confirming.unanswered, "stored final entry repair: lightwalletd instances answer other blocks; nothing changed until every instance agrees");
            return Err(BatchError::Disagreement);
        }
        if late || !confirming.unanswered.is_empty() {
            out.unconfirmed = unchanged;
            warn!(network = %ctx.network, lowest = lo, highest = hi, unanswered = ?confirming.unanswered, late, "stored final entry repair: not every source answered the same blocks again in time; nothing changed");
            return Err(BatchError::Unconfirmed);
        }

        // 3. Mutate. Before the first write, the generation this batch owes other processes
        // is recorded in the cache Redis and the record is confirmed (`secure_owed`): a later
        // leader publishes it if this process cannot. Without a confirmed record nothing is
        // changed. The cache Redis first, under the lock; or check the lock.
        let lock = lock_key(&chain);
        let owed = self.secure_owed(ctx).await?;
        // Owed from now on, whatever is written next.
        *self.pending_generation.lock() = Some(Bytes::from(owed));
        self.publish_pending.store(true, Ordering::SeqCst);
        if !index_rewrite.is_empty() {
            let r = ctx
                .store
                .set_if_lock_held(
                    lock.clone(),
                    ctx.token.to_string(),
                    LOCK_TTL_MS,
                    index_rewrite.clone(),
                )
                .await;
            match r {
                Some(true) => out.stale.index.0 += index_rewrite.len() as u64,
                Some(false) => return Err(BatchError::LostLock),
                None => return Err(BatchError::Store),
            }
        }
        let cache_delete: Vec<String> = cache_delete.into_iter().collect();
        for chunk in cache_delete.chunks(KEY_CHUNK) {
            let r = ctx
                .store
                .del_if_lock_held(lock.clone(), ctx.token.to_string(), chunk.to_vec())
                .await;
            match r {
                Some(true) => {
                    out.stale.cache.0 += chunk
                        .iter()
                        .filter(|k| cache_stale_keys.contains(*k))
                        .count() as u64;
                    out.invalidate.extend(chunk.iter().cloned());
                }
                Some(false) => return Err(BatchError::LostLock),
                None => return Err(BatchError::Store),
            }
        }
        if index_rewrite.is_empty() && cache_delete.is_empty() {
            match ctx.store.lock_holder(lock).await {
                Some(Some(holder)) if holder == ctx.token => {}
                Some(_) => return Err(BatchError::LostLock),
                None => return Err(BatchError::Store),
            }
        }

        // Before every write of the permanent and pinned tiers (not fenced themselves): the lock
        // is still this process's.
        let lock = lock_key(&chain);
        let still_held = || async {
            match ctx.store.lock_holder(lock.clone()).await {
                Some(Some(holder)) if holder == ctx.token => Ok(()),
                Some(_) => Err(BatchError::LostLock),
                None => Err(BatchError::Store),
            }
        };
        // The permanent tier: nothing is sent to a read-only replica (one found read-only by a
        // write refused on the way counts what is left as kept).
        if let Some(perm) = ctx.permanent {
            out.invalidate
                .extend(perm_replace.iter().map(|(k, _)| k.clone()));
            out.invalidate.extend(perm_delete.iter().cloned());
            for chunk in perm_replace.chunks(KEY_CHUNK) {
                let n = chunk.len() as u64;
                if !perm.writable() {
                    out.stale.permanent.1 += n;
                    continue;
                }
                still_held().await?;
                if perm.set_many(chunk.to_vec()).await {
                    out.stale.permanent.0 += n;
                } else if !perm.writable() {
                    out.stale.permanent.1 += n;
                } else {
                    return Err(BatchError::Store);
                }
            }
            for chunk in perm_delete.chunks(KEY_CHUNK) {
                let n = chunk.len() as u64;
                if !perm.writable() {
                    out.stale.permanent.1 += n;
                    continue;
                }
                still_held().await?;
                if perm.del_checked(chunk.to_vec()).await {
                    out.stale.permanent.0 += n;
                } else if !perm.writable() {
                    out.stale.permanent.1 += n;
                } else {
                    return Err(BatchError::Store);
                }
            }
        }

        // The pinned tier: deleted only on the store whose entries were compared.
        if let (Some(pinned), Some(found)) = (ctx.pinned, pinned_found) {
            if !found.heights.is_empty() {
                if found.writer.is_some() {
                    still_held().await?;
                }
                match pinned.delete(found).await {
                    Some(true) => out.stale.pinned.0 += pinned_stale,
                    Some(false) => out.stale.pinned.1 += pinned_stale,
                    None => return Err(BatchError::Store),
                }
            }
        }
        Ok(())
    }

    /// Record the generation a batch is about to owe, before its first write, and confirm the
    /// record (`{chain}final_generation_owed`): nothing is ever changed without a record a
    /// later leader can publish. A generation this process still owes is published first; so
    /// is one an earlier batch recorded (of this or another leader): its value is written to
    /// the generation key, read back and its record released, and only then is this batch's
    /// value written where none is. Any failure, or an answer that may hide a write: nothing is
    /// changed (`store_error`), and a record that may have been written is published by the
    /// next batch or leader.
    async fn secure_owed(&self, ctx: &Ctx<'_>) -> Result<String, BatchError> {
        let key = owed_key(&ctx.store.chain_prefix());
        for _ in 0..3 {
            if self.publish_pending.load(Ordering::SeqCst) {
                self.publish(ctx).await;
                if self.publish_pending.load(Ordering::SeqCst) {
                    return Err(BatchError::Store);
                }
            }
            match ctx.store.lock_holder(key.clone()).await {
                None => return Err(BatchError::Store),
                Some(Some(earlier)) => {
                    *self.pending_generation.lock() = Some(Bytes::from(earlier.clone()));
                    *self.adopted_owed.lock() = Some(earlier);
                    self.publish_pending.store(true, Ordering::SeqCst);
                }
                Some(None) => {
                    let ours = uuid::Uuid::new_v4().to_string();
                    match ctx
                        .store
                        .set_nx_px(key.clone(), ours.clone(), SWITCH_TTL_SECS * 1000)
                        .await
                    {
                        Some(true) => return Ok(ours),
                        Some(false) => continue,
                        None => return Err(BatchError::Store),
                    }
                }
            }
        }
        Err(BatchError::Store)
    }

    /// Ask every process to clear its LRU (a new generation, read back to make sure), and
    /// clear this one's. Until the generation is written, every tick tries again.
    async fn publish(&self, ctx: &Ctx<'_>) {
        let key = generation_key(&ctx.store.chain_prefix());
        let generation = self
            .pending_generation
            .lock()
            .get_or_insert_with(|| Bytes::from(uuid::Uuid::new_v4().to_string()))
            .clone();
        // This process's own LRU: once per value owed (the retries only write and read back).
        let first = {
            let mut flushed = self.flushed_for.lock();
            let first = flushed.as_ref() != Some(&generation);
            *flushed = Some(generation.clone());
            first
        };
        if first {
            if let Some(local) = ctx.local {
                local.clear();
                crate::health::record_local_cache_flush(ctx.network);
            }
        }
        ctx.store
            .set(key.clone(), generation.clone(), None, None)
            .await;
        let read = ctx.store.mget_checked(vec![key]).await;
        if read.and_then(|v| v.into_iter().next().flatten()).as_ref() == Some(&generation) {
            *self.seen_generation.lock() = Some(Some(generation.clone()));
            let done = {
                let mut pending = self.pending_generation.lock();
                if pending.as_ref() == Some(&generation) {
                    *pending = None;
                    self.publish_pending.store(false, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            };
            if done {
                // Only the record of this value (or of the one adopted): one another writer owes
                // stays.
                let chain = ctx.store.chain_prefix();
                ctx.store
                    .release_lock(
                        owed_key(&chain),
                        String::from_utf8_lossy(&generation).into_owned(),
                    )
                    .await;
                let adopted = self.adopted_owed.lock().take();
                if let Some(owed) = adopted {
                    ctx.store.release_lock(owed_key(&chain), owed).await;
                }
            }
        }
    }

    /// Merge `kept` into the [`kept_key`] marker; until that is written it stays in
    /// `kept_unwritten`. Whether it was written.
    async fn write_kept(&self, ctx: &Ctx<'_>, kept: Kept) -> bool {
        let pending = {
            let mut unwritten = self.kept_unwritten.lock();
            let mut merged = kept;
            if let Some(earlier) = unwritten.as_ref() {
                merged.merge(earlier);
            }
            *unwritten = Some(merged.clone());
            merged
        };
        let chain = ctx.store.chain_prefix();
        let written = replace_value(ctx.store, kept_key(&chain), |held, carried| {
            let mut merged = pending.clone();
            for value in [held, carried].into_iter().flatten() {
                if let Some(k) = Kept::decode(value) {
                    merged.merge(&k);
                }
            }
            merged.encode()
        })
        .await;
        if written {
            let mut unwritten = self.kept_unwritten.lock();
            if unwritten.as_ref() == Some(&pending) {
                *unwritten = None;
            }
        }
        written
    }

    /// False: the marker could not be read, or the flush not recorded (the marker stays).
    /// A clean walk after one that kept stale entries (`kept_key`): once the walk went below
    /// the marker's height and compared its pools, the store that took no writes holds the
    /// primary's repaired entries, but every process may still have the old ones in its LRU,
    /// so one generation is owed (as by a batch that removed something: the owed record
    /// first, then published), and the marker is released. A walk that did not cover it
    /// leaves it. Called while this process holds the lock.
    async fn flush_after_kept(&self, ctx: &Ctx<'_>, walk: &Walk) -> bool {
        let chain = ctx.store.chain_prefix();
        let marker = match ctx.store.lock_holder(kept_key(&chain)).await {
            None => return false,
            Some(None) => return true,
            Some(Some(marker)) => marker,
        };
        let kept = Kept::decode(&marker);
        if let Some(kept) = &kept {
            if walk.next >= kept.height || !kept.pools.iter().all(|p| walk.pools.contains(p)) {
                return true;
            }
        }
        // The flush owed from now on is recorded and confirmed first, as for a batch that
        // changes stored entries; without that the marker stays for a later walk.
        let Ok(owed) = self.secure_owed(ctx).await else {
            return false;
        };
        *self.pending_generation.lock() = Some(Bytes::from(owed));
        self.publish_pending.store(true, Ordering::SeqCst);
        info!(
            network = %ctx.network,
            "stored final entries kept earlier read clean now: in-memory caches cleared"
        );
        self.publish(ctx).await;
        // Every pool: no walk compared them all, so every covering clean walk clears the LRUs
        // again until the marker expires.
        if !kept.is_some_and(|k| k.all) {
            ctx.store.release_lock(kept_key(&chain), marker).await;
        }
        true
    }

    /// End `walk` with `result`: count and log it; a finished walk (`done`, `bounded`) deletes
    /// the suspect it started from, while this process still holds the lock.
    async fn finish(&self, ctx: &Ctx<'_>, walk: Walk, result: &str) -> Step {
        *self.in_flight.lock() = None;
        crate::health::record_final_repair(ctx.network, walk.trigger.as_str(), result);
        let (lowest_stale, highest_stale) = walk.stale_span.unwrap_or((0, 0));
        if walk.stale.removed() > 0 {
            warn!(
                network = %ctx.network,
                trigger = walk.trigger.as_str(),
                result,
                lowest_stale,
                highest_stale,
                permanent_removed = walk.stale.permanent.0,
                permanent_kept = walk.stale.permanent.1,
                cache_removed = walk.stale.cache.0,
                index_rewritten = walk.stale.index.0,
                pinned_removed = walk.stale.pinned.0,
                pinned_kept = walk.stale.pinned.1,
                "stored final entries of another chain repaired"
            );
        } else {
            info!(
                network = %ctx.network,
                trigger = walk.trigger.as_str(),
                result,
                kept = walk.stale.kept(),
                "stored final entry repair ended without removing anything"
            );
        }
        let finished = result == "done" || result == "bounded";
        if !finished || walk.trigger == Trigger::Mismatch {
            self.cool_down();
        }
        let audit_every = self.audit_every.filter(|_| walk.trigger == Trigger::Audit);
        if finished {
            let chain = ctx.store.chain_prefix();
            match ctx.store.lock_holder(lock_key(&chain)).await {
                Some(Some(holder)) if holder == ctx.token => {
                    if walk.stale.removed() + walk.stale.kept() == 0
                        && !self.flush_after_kept(ctx, &walk).await
                    {
                        // The request stays for a later walk to flush.
                        self.cool_down();
                        return Step::Ok;
                    }
                    // Every instance asked as this walk went agrees now.
                    self.clear_instance_gauges(ctx.network, false);
                    // An audit started from no request.
                    if !walk.suspect.is_empty() {
                        ctx.store
                            .release_lock(suspect_key(&chain), walk.suspect)
                            .await;
                    }
                    // A finished audit holds the next one off for the period; if that is not
                    // written, the cooldown spaces the next one.
                    if let Some(every) = audit_every {
                        let written = ctx
                            .store
                            .set_nx_px(
                                audit_key(&chain),
                                ctx.token.to_string(),
                                every.as_millis() as u64,
                            )
                            .await;
                        if written.is_none() {
                            self.cool_down();
                        }
                    }
                }
                Some(_) => return Step::LostLock,
                None => {
                    if audit_every.is_some() {
                        self.cool_down();
                    }
                }
            }
        }
        Step::Ok
    }
}

/// Set the lock-like `key` to what `merge` makes of the value it holds, in one atomic swap
/// with the value read (`swap_lock`): the value held is never removed without its merge being
/// written, so a failed or unanswered write loses nothing (the next write merges what is
/// there). An unchanged value has its expiry started again. Tries again when another writer
/// came in between. Whether the key holds the merged value at the end.
async fn replace_value(
    store: &dyn CacheStore,
    key: String,
    merge: impl Fn(Option<&str>, Option<&str>) -> String,
) -> bool {
    let ttl_ms = SWITCH_TTL_SECS * 1000;
    for _ in 0..5 {
        let Some(held) = store.lock_holder(key.clone()).await else {
            continue;
        };
        let value = merge(held.as_deref(), None);
        if held.as_deref() == Some(value.as_str()) {
            // Unchanged: its expiry starts again.
            match store
                .pexpire_if_equal(key.clone(), value.clone(), ttl_ms)
                .await
            {
                Some(true) => return true,
                Some(false) => continue,
                None => return false,
            }
        }
        match store.swap_lock(key.clone(), held, value, ttl_ms).await {
            Some(true) => return true,
            Some(false) => continue,
            None => return false,
        }
    }
    false
}

/// `answer`, or None when it does not come within [`CONFIRM_DEADLINE`].
async fn within_deadline(
    answer: impl std::future::Future<Output = Option<Vec<FetchedBlock>>>,
) -> Option<Vec<FetchedBlock>> {
    tokio::time::timeout(CONFIRM_DEADLINE, answer)
        .await
        .ok()
        .flatten()
}

/// How one second answer compares with the walk's blocks.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// Exactly the walk's blocks.
    Same,
    /// A block of another hash at one of the heights asked for.
    Other,
    /// No answer, or not exactly the walk's blocks in order (missing, repeated, extra or
    /// reordered blocks, none of another hash: a failed, lagging or broken answer).
    Incomplete,
}

impl Answer {
    fn of(answer: Option<&[FetchedBlock]>, want: &[(u64, &[u8])]) -> Answer {
        let Some(blocks) = answer else {
            return Answer::Incomplete;
        };
        // Another block at a height asked for: the instance is on another chain.
        if blocks.iter().any(|b| {
            want.iter()
                .any(|(h, hash)| b.height == Some(*h) && b.hash.as_slice() != *hash)
        }) {
            return Answer::Other;
        }
        let same = blocks.len() == want.len()
            && blocks
                .iter()
                .zip(want)
                .all(|(b, (h, hash))| b.height == Some(*h) && b.hash.as_slice() == *hash);
        if same {
            Answer::Same
        } else {
            // Missing, repeated, extra or reordered blocks of the same chain: not an answer.
            Answer::Incomplete
        }
    }
}

/// `GetBlockRange(lo, hi)` through a block source (from the instance at `at` only, when given),
/// decoded; None on any failure.
async fn fetch_range(
    source: &dyn BlockSource,
    at: Option<SocketAddr>,
    lo: u64,
    hi: u64,
) -> Option<Vec<FetchedBlock>> {
    let body = BlockRangeRequest::grpc_body(lo, hi, &[]);
    let resp = match at {
        Some(addr) => source.fetch_at(addr, body).await,
        None => source.fetch_reserved(body).await,
    }
    .ok()?;
    if resp.status != 200 {
        return None;
    }
    let mut splitter = GrpcSplitter::default();
    let mut blocks = Vec::new();
    let mut status_ok = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
        .map(|(_, v)| v == "0");
    let most = hi.saturating_sub(lo).saturating_add(1) as usize;
    let mut body = resp.body;
    while let Some(frame) = body.next().await {
        match frame.ok()? {
            UpFrame::Data(d) => {
                for f in splitter.push(&d) {
                    // Only the heights and hashes are compared: the payload is not kept.
                    let mut block = FetchedBlock::from_frame(f);
                    block.frame = Bytes::new();
                    blocks.push(block);
                    if blocks.len() > most {
                        return None;
                    }
                }
            }
            UpFrame::Trailers(t) => {
                if let Some((_, v)) = t
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
                {
                    status_ok = Some(v == "0");
                }
            }
        }
    }
    (status_ok == Some(true) && splitter.remainder() == 0).then_some(blocks)
}

/// Whether `blocks` are exactly the heights `lo..=hi`, every one with its hashes, each the
/// parent of the next, and the block at `hi` the one with hash `expect`.
fn anchored(blocks: &[FetchedBlock], lo: u64, hi: u64, expect: &[u8]) -> bool {
    let n = hi.saturating_sub(lo).saturating_add(1);
    if blocks.len() as u64 != n || expect.is_empty() {
        return false;
    }
    let heights_ok = blocks.iter().enumerate().all(|(i, b)| {
        b.height == Some(lo + i as u64) && !b.hash.is_empty() && !b.prev_hash.is_empty()
    });
    heights_ok
        && blocks.windows(2).all(|w| w[1].prev_hash == w[0].hash)
        && blocks.last().is_some_and(|b| b.hash == expect)
}

/// Whether the stored CompactBlock `bytes` is `block` (same height and hash).
fn entry_names(bytes: &Bytes, block: &FetchedBlock) -> bool {
    let stored = FetchedBlock::from_frame(grpc_frame(bytes));
    stored.height == block.height
        && !stored.hash.is_empty()
        && stored.hash == block.hash
        && (stored.prev_hash.is_empty()
            || block.prev_hash.is_empty()
            || stored.prev_hash == block.prev_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_cache::test_support::{block_msg, hash_at, FakeChain, FakeLwd};
    use crate::chain::test_support::FakeChainSource;
    use crate::chain::{ChainFollower, Outcome};
    use crate::store::test_support::{MemPermanent, MemStore};
    use crate::store::PinnedStale;
    use futures_util::future::BoxFuture;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    #[test]
    fn suspect_codec() {
        assert_eq!(encode_reorg(12, 900), "reorg:12:900");
        assert_eq!(encode_mismatch(7, ""), "mismatch:7");
        assert_eq!(encode_mismatch(7, "1,2"), "mismatch:7:1,2");
        assert_eq!(encode_mismatch(7, "x"), "mismatch:7", "not a pool key");
        assert_eq!(
            decode_suspect("reorg:12:900"),
            Some(Suspect {
                trigger: Trigger::Reorg,
                height: 12,
                tip: Some(900),
                pool: None
            })
        );
        assert_eq!(
            decode_suspect("mismatch:7:1,2"),
            Some(Suspect {
                trigger: Trigger::Mismatch,
                height: 7,
                tip: None,
                pool: Some("1,2".to_string())
            })
        );
        for bad in [
            "",
            "reorg",
            "reorg:12",
            "reorg:0:9",
            "reorg:5:0",
            "x:5",
            "mismatch:",
            "mismatch:-1",
            "mismatch:1:",
            "mismatch:1:a",
            "mismatch:1:2:3",
        ] {
            assert_eq!(decode_suspect(bad), None, "{bad}");
        }
    }

    fn block(h: u64, hash: u8, prev: u8) -> FetchedBlock {
        FetchedBlock {
            height: Some(h),
            hash: vec![hash],
            prev_hash: vec![prev],
            frame: Bytes::new(),
        }
    }

    #[test]
    fn anchoring_needs_every_height_and_every_link() {
        let chain = vec![block(10, 1, 0), block(11, 2, 1), block(12, 3, 2)];
        assert!(anchored(&chain, 10, 12, &[3]));
        assert!(!anchored(&chain, 10, 12, &[4]), "another top block");
        assert!(!anchored(&chain[..2], 10, 12, &[3]), "a height missing");
        assert!(!anchored(&chain, 10, 12, &[]), "no anchor");
        let broken = vec![block(10, 1, 0), block(11, 2, 9), block(12, 3, 2)];
        assert!(!anchored(&broken, 10, 12, &[3]), "a link missing");
        let shifted = vec![block(11, 1, 0), block(12, 2, 1), block(13, 3, 2)];
        assert!(!anchored(&shifted, 10, 12, &[3]), "other heights");
        let mut no_prev = vec![block(10, 1, 0), block(11, 2, 1), block(12, 3, 2)];
        no_prev[0].prev_hash.clear();
        assert!(!anchored(&no_prev, 10, 12, &[3]), "a hash missing");
    }

    /// A pinned tier: height -> the block hash its tree state names (display order).
    #[derive(Default)]
    struct FakePinned {
        entries: Mutex<HashMap<u64, Vec<u8>>>,
        read_only: AtomicBool,
        fail: AtomicBool,
        deletes: AtomicU64,
    }

    impl FakePinned {
        fn put(&self, height: u64, block_hash: &[u8]) {
            let mut named = block_hash.to_vec();
            named.reverse();
            self.entries.lock().unwrap().insert(height, named);
        }
        fn has(&self, height: u64) -> bool {
            self.entries.lock().unwrap().contains_key(&height)
        }
    }

    impl PinnedTier for FakePinned {
        fn stale(&self, blocks: Vec<(u64, Vec<u8>)>) -> BoxFuture<'_, Option<PinnedStale>> {
            Box::pin(async move {
                if self.fail.load(Ordering::SeqCst) {
                    return None;
                }
                let mut out = PinnedStale {
                    writer: (!self.read_only.load(Ordering::SeqCst)).then_some(1),
                    ..PinnedStale::default()
                };
                let entries = self.entries.lock().unwrap();
                for (h, hash) in blocks {
                    let Some(named) = entries.get(&h) else {
                        continue;
                    };
                    out.present += 1;
                    if !names_block(named, &hash) {
                        out.heights.push(h);
                    }
                }
                Some(out)
            })
        }
        fn delete(&self, found: PinnedStale) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                if found.writer.is_none() {
                    return Some(false);
                }
                let mut entries = self.entries.lock().unwrap();
                for h in found.heights {
                    entries.remove(&h);
                    self.deletes.fetch_add(1, Ordering::SeqCst);
                }
                Some(true)
            })
        }
    }

    /// The request path's backends: a pool of instances answering in turn (call `i` from
    /// instance `i % n`).
    struct Pool {
        instances: Vec<Arc<FakeLwd>>,
        calls: AtomicU64,
    }

    impl BlockSource for Pool {
        fn fetch(
            &self,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            let i = self.calls.fetch_add(1, Ordering::SeqCst) as usize % self.instances.len();
            self.instances[i].fetch(body)
        }

        fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
            let addrs = (0..self.instances.len()).map(instance_addr).collect();
            Box::pin(async move { Some(addrs) })
        }

        fn fetch_at(
            &self,
            addr: SocketAddr,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.instances[instance_index(addr)].fetch(body)
        }
    }

    /// The (documentation-range) address of the fake instance `i`.
    fn instance_addr(i: usize) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, i as u8 + 1], 9067))
    }

    fn instance_index(addr: SocketAddr) -> usize {
        match addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets()[3] as usize - 1,
            std::net::IpAddr::V6(_) => 0,
        }
    }

    /// A range whose fetch runs an action first (another process takes the lock, a reset).
    type Hook = Option<((u64, u64), Box<dyn FnOnce() + Send>)>;

    /// The follower's lightwalletd for the tests that need it to misbehave: tips from
    /// `latest`, blocks from `good` unless a call for a range starting at or below `bad_from`
    /// is one of the next `bad_calls` (answered from `bad`, or failed with `fail`). `hook`: a
    /// fetch of exactly this range runs the action first.
    struct Switch {
        latest: Arc<FakeChain>,
        good: Arc<FakeChain>,
        bad: Arc<FakeChain>,
        bad_from: u64,
        bad_calls: Mutex<u64>,
        fail: AtomicBool,
        empty: AtomicBool,
        hook: Mutex<Hook>,
    }

    impl Switch {
        fn new(latest: Arc<FakeChain>, good: Arc<FakeChain>, bad: Arc<FakeChain>) -> Self {
            Self {
                latest,
                good,
                bad,
                bad_from: 0,
                bad_calls: Mutex::new(0),
                fail: AtomicBool::new(false),
                empty: AtomicBool::new(false),
                hook: Mutex::new(None),
            }
        }
    }

    impl ChainSource for Switch {
        fn latest(&self) -> BoxFuture<'static, anyhow::Result<Tip>> {
            FakeChainSource(self.latest.clone()).latest()
        }
        fn blocks(
            &self,
            start: u64,
            end: u64,
        ) -> BoxFuture<'static, anyhow::Result<Vec<FetchedBlock>>> {
            let hook = self
                .hook
                .lock()
                .unwrap()
                .take_if(|(r, _)| *r == (start, end));
            if let Some((_, action)) = hook {
                action();
            }
            let bad = start <= self.bad_from && {
                let mut left = self.bad_calls.lock().unwrap();
                let bad = *left > 0;
                *left = left.saturating_sub(1);
                bad
            };
            if bad && self.fail.load(Ordering::SeqCst) {
                return Box::pin(async { anyhow::bail!("lwd down") });
            }
            if bad && self.empty.load(Ordering::SeqCst) {
                return Box::pin(async { Ok(Vec::new()) });
            }
            let chain = if bad { &self.bad } else { &self.good };
            FakeChainSource(chain.clone()).blocks(start, end)
        }
    }

    /// Another process takes the follower's lock.
    fn steal_lock(store: &MemStore) {
        store.locks.lock().unwrap().insert(
            lock_key(&store.chain_prefix()),
            (
                "another".to_string(),
                tokio::time::Instant::now() + Duration::from_secs(60),
            ),
        );
    }

    struct Net {
        network: String,
        store: Arc<MemStore>,
        perm: Arc<MemPermanent>,
        pinned: Arc<FakePinned>,
        pools: Arc<PoolKeys>,
        chain: Arc<FakeChain>,
        local: Arc<LocalCache>,
        f: Arc<ChainFollower>,
    }

    impl Net {
        /// A follower of `network` on `source` (its tips and blocks), the request path's
        /// blocks from `chain`.
        fn new(
            network: &str,
            chain: Arc<FakeChain>,
            source: Arc<dyn ChainSource>,
            repair: FinalRepair,
        ) -> Self {
            Self::with_blocks(
                network,
                chain.clone(),
                source,
                Arc::new(FakeLwd::new(chain)),
                repair,
            )
        }

        /// [`Self::new`] with the request path's block source given.
        fn with_blocks(
            network: &str,
            chain: Arc<FakeChain>,
            source: Arc<dyn ChainSource>,
            blocks: Arc<dyn BlockSource>,
            repair: FinalRepair,
        ) -> Self {
            let store = Arc::new(MemStore::default());
            let perm = Arc::new(MemPermanent::default());
            let pinned = Arc::new(FakePinned::default());
            let pools = Arc::new(PoolKeys::default());
            let local = Arc::new(LocalCache::new(1 << 24, network.to_string()));
            let f = Arc::new(
                ChainFollower::new(
                    store.clone(),
                    source,
                    Some(local.clone()),
                    pools.clone(),
                    network.to_string(),
                )
                .with_permanent(perm.clone(), 500)
                .with_pinned(pinned.clone())
                .with_block_source(blocks)
                .with_repair(repair),
            );
            Self {
                network: network.to_string(),
                store,
                perm,
                pinned,
                pools,
                chain,
                local,
                f,
            }
        }

        /// A leader that indexed its first tip at 990, backfilled its window, then followed
        /// `tips` to 1000 (settled: 10 blocks above its first tip).
        async fn indexed(
            network: &str,
            chain: Arc<FakeChain>,
            tips: &[&FakeChain],
            source: Arc<dyn ChainSource>,
            repair: FinalRepair,
        ) -> Self {
            Self::settle(Self::new(network, chain, source, repair), tips).await
        }

        /// Index `net`'s first tip at 990, backfill, then follow `tips` to 1000.
        async fn settle(net: Self, tips: &[&FakeChain]) -> Self {
            for c in tips {
                c.set_tip(990);
            }
            assert_eq!(net.f.tick().await, Outcome::Cold { tip: 990 });
            for _ in 0..12 {
                assert_eq!(net.f.tick().await, Outcome::Idle);
            }
            for c in tips {
                c.set_tip(1000);
            }
            assert_eq!(
                net.f.tick().await,
                Outcome::Advanced {
                    from: 991,
                    to: 1000
                }
            );
            net
        }

        /// [`Self::indexed`] on `chain` alone.
        async fn on(network: &str, chain: Arc<FakeChain>, repair: FinalRepair) -> Self {
            Self::indexed(
                network,
                chain.clone(),
                &[&chain],
                Arc::new(FakeChainSource(chain.clone())),
                repair,
            )
            .await
        }

        fn perm_key(&self, pool: &str, h: u64) -> String {
            permanent_block_key(&self.network, pool, h)
        }

        fn perm_at(&self, h: u64) -> Option<Bytes> {
            self.perm.get(&self.perm_key("", h))
        }

        fn put_perm(&self, h: u64, msg: Vec<u8>) {
            self.perm.put(&self.perm_key("", h), msg);
        }

        fn index(&self, h: u64) -> Option<Vec<u8>> {
            self.store
                .get(&index_key(&self.store.chain_prefix(), h))
                .map(|v| v.to_vec())
        }

        async fn suspect(&self) -> Option<String> {
            self.store
                .lock_holder(suspect_key(&self.store.chain_prefix()))
                .await
                .flatten()
        }

        async fn report(&self, value: &str) {
            assert_eq!(
                self.store
                    .set_nx_px(
                        suspect_key(&self.store.chain_prefix()),
                        value.to_string(),
                        SUSPECT_TTL_SECS * 1000
                    )
                    .await,
                Some(true)
            );
        }

        fn result(&self, trigger: &str, result: &str) -> u64 {
            crate::health::final_repair_count(&self.network, trigger, result)
        }

        fn stale(&self, tier: &str, action: &str) -> u64 {
            crate::health::stale_final_count(&self.network, tier, action)
        }

        /// Idle ticks until a walk started and is over (at most `n`); the number of ticks.
        async fn walk(&self, n: usize) -> usize {
            let mut started = false;
            for i in 1..=n {
                assert_eq!(self.f.tick().await, Outcome::Idle);
                started |= self.f.repair().walking();
                let over = !self.f.repair().walking()
                    && (self.suspect().await.is_none() || self.f.repair().cooling_down());
                if over && (started || self.f.repair().cooling_down()) {
                    return i;
                }
            }
            panic!("the walk did not end in {n} ticks");
        }

        fn generation(&self) -> Option<Bytes> {
            self.store.get(&generation_key(&self.store.chain_prefix()))
        }
    }

    /// The backends followed another chain from 700 for long enough that its blocks reached
    /// the permanent tier (up to 900) and the index, then were moved back at the same tip
    /// height: the walk-back finds no fork point within its bound (200), so the reorg
    /// invalidates 800 and up and refetches them.
    async fn switched_back(network: &str, repair: bool) -> Net {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let net = Net::on(network, chain.clone(), FinalRepair::new(repair)).await;
        assert_eq!(net.perm_at(750), Some(Bytes::from(block_msg(750, 1))));
        net.pinned.put(650, &hash_at(650, 0));
        net.pinned.put(750, &hash_at(750, 1));
        net.local
            .insert("unrelated".to_string(), Bytes::from_static(b"x"));
        chain.reorg_from(700, 0);
        assert_eq!(
            net.f.tick().await,
            Outcome::Reorg {
                fork: 799,
                depth: 201,
                tip: 1000
            }
        );
        net
    }

    #[tokio::test]
    async fn a_chain_switch_past_the_finality_depth_is_repaired_down_to_the_fork() {
        let net = switched_back("testnet-repair-switch", true).await;
        assert_eq!(net.suspect().await.as_deref(), Some("reorg:799:1000"));
        // The reorg's refetch wrote no permanent entry over the old chain's: only the repair
        // replaces one.
        assert_eq!(net.perm_at(850), Some(Bytes::from(block_msg(850, 1))));
        assert_eq!(net.perm_at(750), Some(Bytes::from(block_msg(750, 1))));
        // The index has not settled on the new chain yet: no walk.
        for _ in 0..3 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
            assert!(!net.f.repair().walking());
        }
        net.chain.set_tip(1000 + SETTLE_BLOCKS);
        assert!(matches!(net.f.tick().await, Outcome::Advanced { .. }));
        let ticks = net.walk(20).await;
        // 1010..=911 (not final, not compared), 910..=811, 810..=711, 710..=611 (stale), then
        // two clean batches below the fork point: 610..=511, 510..=411.
        assert_eq!(ticks, 6);
        assert_eq!(net.result("reorg", "done"), 1);
        for h in 500..=910 {
            assert_eq!(net.perm_at(h), Some(Bytes::from(net.chain.msg(h))), "{h}");
        }
        // The old chain's index entries below the walk-back bound are rewritten.
        for h in 690..=810 {
            assert_eq!(net.index(h), Some(net.chain.hash_at(h)), "{h}");
        }
        assert!(!net.pinned.has(750), "stale tree state deleted");
        assert!(net.pinned.has(650), "canonical tree state kept");
        assert_eq!(net.stale("permanent", "removed"), 201);
        assert_eq!(net.stale("index", "removed"), 100);
        assert_eq!(net.stale("pinned", "removed"), 1);
        assert!(
            net.generation().is_some(),
            "other processes clear their LRU"
        );
        assert_eq!(net.local.get("unrelated"), None, "own LRU cleared");
        assert_eq!(net.suspect().await, None);
        assert_eq!(net.f.tick().await, Outcome::Idle);
        assert!(!net.f.repair().walking());
    }

    #[tokio::test]
    async fn without_repair_a_chain_switch_leaves_the_final_entries_as_before() {
        let net = switched_back("testnet-repair-off", false).await;
        assert_eq!(net.suspect().await, None);
        for _ in 0..10 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
        }
        // As before: the reorg's refetch rewrote 800..=900, nothing deeper changed.
        assert_eq!(net.perm_at(850), Some(Bytes::from(net.chain.msg(850))));
        assert_eq!(net.perm_at(750), Some(Bytes::from(block_msg(750, 1))));
        assert_eq!(net.index(750), Some(hash_at(750, 1)));
        assert!(net.pinned.has(750));
        assert_eq!(net.generation(), None);
    }

    #[tokio::test]
    async fn an_index_on_another_chain_cannot_make_the_repair_delete_correct_entries() {
        // The follower's own lightwalletd left the network's chain at 600; the request path's
        // backend did not. Every stored final entry is correct.
        let good = Arc::new(FakeChain::new(1000));
        let bad = Arc::new(FakeChain::new(1000));
        bad.reorg_from(600, 2);
        let net = Net::indexed(
            "testnet-repair-bad-index",
            good.clone(),
            &[&good, &bad],
            Arc::new(FakeChainSource(bad.clone())),
            FinalRepair::new(true),
        )
        .await;
        for h in 500..=900 {
            net.put_perm(h, good.msg(h));
        }
        net.pinned.put(650, &good.hash_at(650));
        let writes = net.perm.writes.load(Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "blocked_disagreement"), 1);
        for h in 500..=900 {
            assert_eq!(net.perm_at(h), Some(Bytes::from(good.msg(h))), "{h}");
        }
        assert_eq!(
            net.perm.writes.load(Ordering::SeqCst),
            writes,
            "no write, no delete"
        );
        assert!(net.pinned.has(650));
        assert_eq!(net.pinned.deletes.load(Ordering::SeqCst), 0);
        assert_eq!(net.generation(), None);
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"), "kept");
        assert!(net.stale("permanent", "unconfirmed") > 0);
    }

    #[tokio::test]
    async fn an_index_moved_between_two_chains_within_the_settling_never_starts_a_walk() {
        // Two backends on chains that left each other at 600, both growing; once switched on,
        // the follower asks one for two ticks, then the other for two: every other tick is a
        // chain switch, every other one idle.
        let a = Arc::new(FakeChain::new(1000));
        let b = Arc::new(FakeChain::new(1000));
        b.reorg_from(600, 2);
        struct Alternate {
            chains: [Arc<FakeChain>; 2],
            on: AtomicBool,
            turn: AtomicU64,
            last: AtomicU64,
        }
        impl ChainSource for Alternate {
            fn latest(&self) -> BoxFuture<'static, anyhow::Result<Tip>> {
                let i = if self.on.load(Ordering::SeqCst) {
                    (self.turn.fetch_add(1, Ordering::SeqCst) / 2) % 2
                } else {
                    0
                };
                self.last.store(i, Ordering::SeqCst);
                FakeChainSource(self.chains[i as usize].clone()).latest()
            }
            fn blocks(
                &self,
                start: u64,
                end: u64,
            ) -> BoxFuture<'static, anyhow::Result<Vec<FetchedBlock>>> {
                let i = self.last.load(Ordering::SeqCst) as usize;
                FakeChainSource(self.chains[i].clone()).blocks(start, end)
            }
        }
        let source = Arc::new(Alternate {
            chains: [a.clone(), b.clone()],
            on: AtomicBool::new(false),
            turn: AtomicU64::new(0),
            last: AtomicU64::new(0),
        });
        let net = Net::indexed(
            "testnet-repair-alternate",
            a.clone(),
            &[&a, &b],
            source.clone(),
            FinalRepair::new(true),
        )
        .await;
        source.on.store(true, Ordering::SeqCst);
        let (mut switches, mut idle) = (0, 0);
        for i in 0..40u64 {
            if i % 2 == 0 {
                a.set_tip(1001 + i / 2);
                b.set_tip(1001 + i / 2);
            }
            match net.f.tick().await {
                Outcome::Reorg { .. } => switches += 1,
                Outcome::Idle => idle += 1,
                _ => {}
            }
            assert!(!net.f.repair().walking(), "tick {i}");
        }
        assert!(
            switches >= 9 && idle >= 9,
            "{switches} switches, {idle} idle ticks"
        );
        assert!(net.suspect().await.is_some_and(|s| s.starts_with("reorg:")));
        assert_eq!(net.result("reorg", "started"), 0);
    }

    #[tokio::test]
    async fn a_batch_that_does_not_link_is_fetched_again_and_too_many_keep_the_report() {
        let good = Arc::new(FakeChain::new(1000));
        let bad = Arc::new(FakeChain::new(1000));
        bad.reorg_from(550, 2);
        let mut switch = Switch::new(good.clone(), good.clone(), bad);
        switch.bad_from = 650;
        let source = Arc::new(switch);
        let net = Net::indexed(
            "testnet-repair-unanchored",
            good.clone(),
            &[&good],
            source.clone(),
            FinalRepair::new(true),
        )
        .await;
        let before: Vec<Option<Bytes>> = (500..=900).map(|h| net.perm_at(h)).collect();
        // One bad answer: fetched again, the walk goes on and finds nothing.
        *source.bad_calls.lock().unwrap() = 1;
        net.report("mismatch:620").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "done"), 1);
        assert_eq!(net.suspect().await, None);
        // Every answer bad, then every call failing: the walk ends and the report stays.
        for fail in [false, true] {
            net.f.repair().clear_cooldown();
            source.fail.store(fail, Ordering::SeqCst);
            *source.bad_calls.lock().unwrap() = u64::MAX;
            if net.suspect().await.is_none() {
                net.report("mismatch:620").await;
            }
            net.walk(20).await;
            assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"));
        }
        assert_eq!(net.result("mismatch", "unanchored"), 2);
        let after: Vec<Option<Bytes>> = (500..=900).map(|h| net.perm_at(h)).collect();
        assert_eq!(before, after);
        assert_eq!(net.generation(), None, "nothing stale found");
    }

    #[tokio::test]
    async fn a_lock_lost_during_a_batch_writes_nothing_more() {
        let chain = Arc::new(FakeChain::new(1000));
        let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
        let net = Net::indexed(
            "testnet-repair-lost-lock",
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        // Another process takes the lock while the stale height is fetched again.
        let store = net.store.clone();
        *switch.hook.lock().unwrap() = Some(((620, 620), Box::new(move || steal_lock(&store))));
        let writes = net.perm.writes.load(Ordering::SeqCst);
        net.report("mismatch:620").await;
        let mut lost = false;
        for _ in 0..10 {
            if net.f.tick().await == Outcome::Follower {
                lost = true;
                break;
            }
        }
        assert!(lost, "the leader stopped leading");
        assert_eq!(net.result("mismatch", "lost_lock"), 1);
        assert_eq!(net.perm.writes.load(Ordering::SeqCst), writes);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"), "kept");
    }

    #[tokio::test]
    async fn a_store_error_ends_the_walk_and_keeps_the_report() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-store-error",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.perm.down.store(true, Ordering::SeqCst);
        net.report("mismatch:620").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"));
        net.perm.down.store(false, Ordering::SeqCst);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        // Later, with the store back: repaired.
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert_eq!(net.perm_at(620), Some(Bytes::from(chain.msg(620))));
        assert_eq!(net.suspect().await, None);
    }

    #[tokio::test]
    async fn on_a_read_only_store_nothing_is_written_or_deleted() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-read-only",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        for h in 600..=650 {
            net.put_perm(h, block_msg(h, 1));
        }
        net.pinned.put(620, &hash_at(620, 1));
        net.perm.replica.store(true, Ordering::SeqCst);
        net.pinned.read_only.store(true, Ordering::SeqCst);
        let writes = net.perm.writes.load(Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(
            net.perm.writes.load(Ordering::SeqCst),
            writes,
            "nothing sent"
        );
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(block_msg(620, 1))),
            "kept"
        );
        assert!(net.pinned.has(620), "kept");
        assert_eq!(net.stale("permanent", "kept"), 51);
        assert_eq!(net.stale("pinned", "kept"), 1);
        assert_eq!(net.stale("permanent", "removed"), 0);
        assert_eq!(net.generation(), None, "nothing removed: no LRU flush");
        // The index and the cache tier are this process's own: correct, untouched.
        assert_eq!(net.index(620), Some(chain.hash_at(620)));
    }

    /// A group on a read-only store kept stale entries; once its primary's repair replicated,
    /// the next clean walk clears every LRU once (a generation), a second one does not.
    #[tokio::test]
    async fn a_clean_walk_after_kept_entries_clears_the_lru_once() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-then-clean",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        for h in 600..=650 {
            net.put_perm(h, block_msg(h, 1));
        }
        net.perm.replica.store(true, Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.stale("permanent", "kept"), 51);
        assert_eq!(net.generation(), None, "kept only: no LRU flush");
        let marker = kept_key(&net.store.chain_prefix());
        assert!(net
            .store
            .lock_holder(marker.clone())
            .await
            .flatten()
            .is_some());
        // The primary's repair replicates.
        for h in 600..=650 {
            net.put_perm(h, chain.msg(h));
        }
        let _ = net
            .store
            .release_lock(
                suspect_key(&net.store.chain_prefix()),
                "mismatch:650".to_string(),
            )
            .await;
        net.f.repair().clear_cooldown();
        net.report("mismatch:650").await;
        net.walk(20).await;
        let first = net.generation();
        assert!(first.is_some(), "one LRU flush");
        assert_eq!(
            net.store.lock_holder(marker.clone()).await.flatten(),
            None,
            "released"
        );
        assert_eq!(
            net.store
                .lock_holder(owed_key(&net.store.chain_prefix()))
                .await
                .flatten(),
            None
        );
        // A second clean walk: no further flush.
        let _ = net
            .store
            .release_lock(
                suspect_key(&net.store.chain_prefix()),
                "mismatch:650".to_string(),
            )
            .await;
        net.f.repair().clear_cooldown();
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.generation(), first, "no second flush");
        assert_eq!(net.stale("permanent", "removed"), 0);
    }

    impl Net {
        async fn kept_marker(&self) -> Option<String> {
            self.store
                .lock_holder(kept_key(&self.store.chain_prefix()))
                .await
                .flatten()
        }

        /// Report `value` again for a new walk (the last one's request gone, no cooldown).
        async fn report_again(&self, value: &str) {
            if let Some(held) = self.suspect().await {
                let _ = self
                    .store
                    .release_lock(suspect_key(&self.store.chain_prefix()), held)
                    .await;
            }
            self.f.repair().clear_cooldown();
            self.report(value).await;
        }
    }

    /// A walk for a report above the kept run goes down to it: while the replica is still
    /// stale it counts them kept again and clears nothing; once corrected, the same report
    /// clears every LRU once.
    #[tokio::test]
    async fn a_walk_above_kept_entries_goes_down_to_them_before_clearing_the_lru() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-range",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        for h in 600..=650 {
            net.put_perm(h, block_msg(h, 1));
        }
        net.perm.replica.store(true, Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.stale("permanent", "kept"), 51);
        assert_eq!(net.kept_marker().await.as_deref(), Some("600"));
        // Still stale: a report at 900 walks down to 600 and clears nothing.
        net.report_again("mismatch:900").await;
        net.walk(40).await;
        assert_eq!(net.stale("permanent", "kept"), 102, "compared again");
        assert_eq!(net.generation(), None);
        assert_eq!(net.kept_marker().await.as_deref(), Some("600"));
        // Corrected underneath: the same report clears the LRUs once.
        for h in 600..=650 {
            net.put_perm(h, chain.msg(h));
        }
        net.report_again("mismatch:900").await;
        net.walk(40).await;
        assert!(net.generation().is_some(), "one LRU flush");
        assert_eq!(net.kept_marker().await, None, "released");
    }

    /// An entry kept in a filtered pool is compared by a later walk of an unfiltered report on
    /// a process that never saw that filter; the marker goes only once it reads clean.
    #[tokio::test]
    async fn a_kept_filtered_entry_is_compared_by_a_later_unfiltered_walk() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-pool",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let key = net.perm_key("5", 620);
        net.perm.put(&key, block_msg(620, 1));
        net.perm.replica.store(true, Ordering::SeqCst);
        net.report("mismatch:650:5").await;
        net.walk(20).await;
        assert_eq!(net.stale("permanent", "kept"), 1);
        assert_eq!(net.kept_marker().await.as_deref(), Some("620:5"));
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.stale("permanent", "kept"), 2, "the filter compared");
        assert_eq!(net.generation(), None);
        // The primary's repair deleted it.
        net.perm.remove(&key);
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        assert!(net.generation().is_some(), "one LRU flush");
        assert_eq!(net.kept_marker().await, None);
    }

    /// Kept entries in all seven filters: the marker names them all, and only a walk that
    /// compared every one of them (on a process that never saw any) clears and releases it.
    #[tokio::test]
    async fn a_kept_marker_names_seven_filters_and_needs_them_all() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-seven",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let pools = ["1", "2", "3", "4", "5", "6", "7"];
        for p in pools {
            net.perm.put(&net.perm_key(p, 620), block_msg(620, 1));
        }
        net.perm.replica.store(true, Ordering::SeqCst);
        // Each filter only as a reported one: this process's seen filters stay empty.
        for p in pools {
            net.report_again(&format!("mismatch:650:{p}")).await;
            net.walk(20).await;
        }
        assert_eq!(
            net.kept_marker().await.as_deref(),
            Some("620:1:2:3:4:5:6:7")
        );
        // Six corrected, one still stale: counted kept, nothing cleared, the marker stays.
        for p in &pools[..6] {
            net.perm.remove(&net.perm_key(p, 620));
        }
        let kept = net.stale("permanent", "kept");
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.stale("permanent", "kept"), kept + 1);
        assert_eq!(net.generation(), None);
        assert!(net.kept_marker().await.is_some());
        // All corrected, but a reported filter outside them pushes one out: the marker stays.
        net.perm.remove(&net.perm_key("7", 620));
        net.report_again("mismatch:650:9").await;
        net.walk(20).await;
        assert_eq!(net.generation(), None);
        assert!(net.kept_marker().await.is_some());
        // A walk that compares all seven.
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        assert!(net.generation().is_some(), "one LRU flush");
        assert_eq!(net.kept_marker().await, None);
    }

    /// A swap that was applied but gave no answer loses nothing: it counts as not written,
    /// and the next write merges what the key holds.
    #[tokio::test]
    async fn an_unanswered_write_loses_nothing() {
        let store = MemStore::default();
        let key = "t:final_kept".to_string();
        let write = |v: &'static str| {
            replace_value(&store, key.clone(), move |held, carried| {
                let mut merged = Kept::decode(v).unwrap();
                for value in [held, carried].into_iter().flatten() {
                    if let Some(k) = Kept::decode(value) {
                        merged.merge(&k);
                    }
                }
                merged.encode()
            })
        };
        assert!(write("600:5").await);
        *store.swap_unanswered_once.lock().unwrap() = Some("final_kept".to_string());
        assert!(!write("700:7").await, "unanswered: not known to be written");
        assert!(write("650:8").await);
        assert_eq!(
            store.lock_holder(key.clone()).await.flatten().as_deref(),
            Some("600:5:7:8")
        );
        // A write that fails throughout keeps the value held.
        *store.fail_lock_writes_with.lock().unwrap() = Some("final_kept".to_string());
        assert!(!write("500:9").await);
        assert_eq!(
            store.lock_holder(key).await.flatten().as_deref(),
            Some("600:5:7:8"),
            "nothing removed"
        );
    }

    /// The marker's expiry starts again when a kept batch writes the value it already holds.
    #[tokio::test(start_paused = true)]
    async fn an_unchanged_marker_value_renews_its_expiry() {
        let store = MemStore::default();
        let key = "t:final_kept".to_string();
        let write = |v: &'static str| {
            replace_value(&store, key.clone(), move |held, carried| {
                let mut merged = Kept::decode(v).unwrap();
                for value in [held, carried].into_iter().flatten() {
                    if let Some(k) = Kept::decode(value) {
                        merged.merge(&k);
                    }
                }
                merged.encode()
            })
        };
        assert!(write("600:5").await);
        tokio::time::advance(Duration::from_secs(23 * 3600)).await;
        assert!(write("600:5").await);
        tokio::time::advance(Duration::from_secs(2 * 3600)).await;
        assert_eq!(
            store.lock_holder(key.clone()).await.flatten().as_deref(),
            Some("600:5"),
            "still there 25 h after the first write"
        );
        tokio::time::advance(Duration::from_secs(SWITCH_TTL_SECS)).await;
        assert_eq!(store.lock_holder(key).await.flatten(), None);
    }

    /// Kept entries in eight filters (more than a marker names): the marker names every pool,
    /// and every clean walk that covers its height clears the LRUs and leaves it.
    #[tokio::test]
    async fn a_kept_marker_over_seven_filters_names_every_pool() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-all",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let pools = ["1", "2", "3", "4", "5", "6", "7", "8"];
        for p in pools {
            net.perm.put(&net.perm_key(p, 620), block_msg(620, 1));
        }
        net.perm.replica.store(true, Ordering::SeqCst);
        for p in pools {
            net.report_again(&format!("mismatch:650:{p}")).await;
            net.walk(20).await;
        }
        assert_eq!(net.kept_marker().await.as_deref(), Some("620:*"));
        assert_eq!(Kept::decode("620:*").map(|k| k.all), Some(true));
        let long: BTreeSet<String> = ["1,".repeat(33)].into_iter().collect();
        assert_eq!(
            Kept::of(620, &long).encode(),
            "620:*",
            "a filter that is no key"
        );
        assert_eq!(
            Kept::decode("620:1:2:3:4:5:6:7:8").map(|k| k.all),
            Some(true),
            "more than fit"
        );
        for p in pools {
            net.perm.remove(&net.perm_key(p, 620));
        }
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        let first = net.generation();
        assert!(first.is_some(), "an LRU flush");
        assert_eq!(net.kept_marker().await.as_deref(), Some("620:*"), "stays");
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        assert!(net.generation().is_some());
        assert_ne!(net.generation(), first, "flushed again");
        assert_eq!(net.kept_marker().await.as_deref(), Some("620:*"));
    }

    /// With fewer instances behind the request path's source than the minimum, a batch with
    /// stale entries changes nothing and ends `insufficient_backends` (the request stays); with
    /// two, the same repair goes through.
    #[tokio::test]
    async fn a_single_backend_repairs_nothing_two_repair() {
        for (n, repaired) in [(1usize, false), (2, true)] {
            let chain = Arc::new(FakeChain::new(1000));
            let pool = Arc::new(Pool {
                instances: (0..n)
                    .map(|_| Arc::new(FakeLwd::new(chain.clone())))
                    .collect(),
                calls: AtomicU64::new(0),
            });
            let network = format!("testnet-repair-backends-{n}");
            let net = Net::settle(
                Net::with_blocks(
                    &network,
                    chain.clone(),
                    Arc::new(FakeChainSource(chain.clone())),
                    pool,
                    FinalRepair::new(true).with_min_backends(2),
                ),
                &[&chain],
            )
            .await;
            net.put_perm(620, block_msg(620, 1));
            let writes = net.perm.writes.load(Ordering::SeqCst);
            net.report("mismatch:650").await;
            net.walk(20).await;
            if repaired {
                assert_eq!(net.perm_at(620), Some(Bytes::from(chain.msg(620))));
                assert_eq!(net.result("mismatch", "insufficient_backends"), 0);
                assert_eq!(net.suspect().await, None);
            } else {
                assert_eq!(
                    net.perm_at(620),
                    Some(Bytes::from(block_msg(620, 1))),
                    "kept"
                );
                assert_eq!(
                    net.perm.writes.load(Ordering::SeqCst),
                    writes,
                    "nothing sent"
                );
                assert_eq!(net.result("mismatch", "insufficient_backends"), 1);
                assert_eq!(net.stale("permanent", "unconfirmed"), 1);
                assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"), "kept");
            }
        }
    }

    /// The request was lost: the audit walk still finds and repairs the stale entry, ends
    /// `bounded`, and no second audit starts within the period.
    #[tokio::test]
    async fn an_audit_walk_repairs_without_a_request() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-audit",
            chain.clone(),
            FinalRepair::new(true)
                .with_max_depth(400)
                .with_audit_every(Some(Duration::from_secs(3600))),
        )
        .await;
        net.put_perm(650, block_msg(650, 1));
        net.report("mismatch:650").await;
        // The request is gone (its write lost with a leader).
        let _ = net
            .store
            .release_lock(
                suspect_key(&net.store.chain_prefix()),
                "mismatch:650".to_string(),
            )
            .await;
        net.walk(20).await;
        assert_eq!(
            net.perm_at(650),
            Some(Bytes::from(chain.msg(650))),
            "repaired"
        );
        assert_eq!(net.result("audit", "started"), 1);
        assert_eq!(net.result("audit", "bounded"), 1);
        assert!(net
            .store
            .lock_holder(audit_key(&net.store.chain_prefix()))
            .await
            .flatten()
            .is_some());
        // Within the period: no other audit.
        net.put_perm(651, block_msg(651, 1));
        for _ in 0..10 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
            assert!(!net.f.repair().walking());
        }
        assert_eq!(net.result("audit", "started"), 1);
        assert_eq!(net.perm_at(651), Some(Bytes::from(block_msg(651, 1))));
    }

    /// Off in `FinalRepair::new` and with a zero period (`FINAL_REPAIR_AUDIT_HOURS=0`): no
    /// walk without a request.
    #[tokio::test]
    async fn no_audit_walk_when_off() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-audit-off",
            chain.clone(),
            FinalRepair::new(true).with_audit_every(Some(Duration::ZERO)),
        )
        .await;
        net.put_perm(650, block_msg(650, 1));
        for _ in 0..10 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
            assert!(!net.f.repair().walking());
        }
        assert_eq!(net.result("audit", "started"), 0);
    }

    fn audit_net_repair() -> FinalRepair {
        FinalRepair::new(true)
            .with_max_depth(400)
            .with_audit_every(Some(Duration::from_secs(3600)))
    }

    impl Net {
        async fn audit_marker(&self) -> Option<String> {
            self.store
                .lock_holder(audit_key(&self.store.chain_prefix()))
                .await
                .flatten()
        }
    }

    /// An audit that loses the lock, while confirming a stale batch or on its last clean batch,
    /// writes no audit period key.
    #[tokio::test]
    async fn an_audit_that_loses_the_lock_writes_no_period() {
        for stale in [true, false] {
            let chain = Arc::new(FakeChain::new(1000));
            let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
            let network = format!("testnet-repair-audit-lost-{stale}");
            let net = Net::indexed(
                &network,
                chain.clone(),
                &[&chain],
                switch.clone(),
                audit_net_repair(),
            )
            .await;
            let tip = net.store.tip_cell().get().unwrap().height;
            let range = if stale {
                net.put_perm(650, block_msg(650, 1));
                (650, 650)
            } else {
                let lowest = tip - 400;
                (lowest, lowest)
            };
            let store = net.store.clone();
            *switch.hook.lock().unwrap() = Some((range, Box::new(move || steal_lock(&store))));
            let mut lost = false;
            for _ in 0..20 {
                if net.f.tick().await == Outcome::Follower {
                    lost = true;
                    break;
                }
            }
            assert!(lost, "the leader stopped leading ({stale})");
            assert_eq!(net.result("audit", "started"), 1);
            assert_eq!(net.audit_marker().await, None, "no period ({stale})");
        }
    }

    /// A store error ends the audit without a period key: it starts again after the cooldown
    /// and, finished, writes one.
    #[tokio::test]
    async fn an_audit_ended_by_a_store_error_starts_again() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-audit-error",
            chain.clone(),
            audit_net_repair(),
        )
        .await;
        net.put_perm(650, block_msg(650, 1));
        net.perm.down.store(true, Ordering::SeqCst);
        net.walk(20).await;
        assert_eq!(net.result("audit", "store_error"), 1);
        assert_eq!(net.audit_marker().await, None);
        net.perm.down.store(false, Ordering::SeqCst);
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert_eq!(net.result("audit", "started"), 2);
        assert_eq!(net.result("audit", "bounded"), 1);
        assert_eq!(net.perm_at(650), Some(Bytes::from(chain.msg(650))));
        assert!(net.audit_marker().await.is_some());
    }

    /// An audit cut off by a reset writes no period key and starts again once the index
    /// settled for the next lead.
    #[tokio::test]
    async fn an_audit_cut_off_by_a_reset_starts_again() {
        let chain = Arc::new(FakeChain::new(1000));
        let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
        let net = Net::indexed(
            "testnet-repair-audit-reset",
            chain.clone(),
            &[&chain],
            switch.clone(),
            audit_net_repair(),
        )
        .await;
        let tip = net.store.tip_cell().get().unwrap().height;
        let follower = Arc::downgrade(&net.f);
        *switch.hook.lock().unwrap() = Some((
            (tip - 199, tip - 100),
            Box::new(move || {
                if let Some(f) = follower.upgrade() {
                    f.repair().reset("testnet-repair-audit-reset");
                }
            }),
        ));
        for _ in 0..4 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
        }
        assert_eq!(net.result("audit", "aborted"), 1);
        assert_eq!(net.audit_marker().await, None);
        // The lead again, settled: the audit starts again and finishes.
        chain.set_tip(tip + SETTLE_BLOCKS);
        for _ in 0..20 {
            let _ = net.f.tick().await;
            if net.audit_marker().await.is_some() {
                break;
            }
        }
        assert_eq!(net.result("audit", "started"), 2);
        assert!(net.audit_marker().await.is_some());
    }

    /// A pool whose calls through `fetch` always reach a good instance (as a hedge or a
    /// failover would route them), while `fetch_at` asks the instance named.
    struct Routed(Arc<Pool>);

    impl BlockSource for Routed {
        fn fetch(
            &self,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.0.instances[0].fetch(body)
        }
        fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
            self.0.instance_addrs()
        }
        fn fetch_at(
            &self,
            addr: SocketAddr,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.0.fetch_at(addr, body)
        }
    }

    /// A pool that records which instance each call to one instance went to.
    struct Counting(Arc<Pool>, Mutex<Vec<SocketAddr>>);

    impl BlockSource for Counting {
        fn fetch(
            &self,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.0.instances[0].fetch(body)
        }
        fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
            self.0.instance_addrs()
        }
        fn fetch_at(
            &self,
            addr: SocketAddr,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.1.lock().unwrap().push(addr);
            self.0.fetch_at(addr, body)
        }
    }

    /// `n` instances (the last one on another chain when `bad`), a chunk of 2: per tick, the
    /// calls to one instance and the stored entry at 620, until the walk ended.
    async fn chunked(
        network: &str,
        n: usize,
        bad: bool,
    ) -> (Net, Arc<Counting>, Vec<(Vec<SocketAddr>, Option<Bytes>)>) {
        let good = Arc::new(FakeChain::new(1000));
        let other = Arc::new(FakeChain::new(1000));
        other.reorg_from(600, 2);
        let instances = (0..n)
            .map(|i| {
                Arc::new(FakeLwd::new(if bad && i == n - 1 {
                    other.clone()
                } else {
                    good.clone()
                }))
            })
            .collect();
        let source = Arc::new(Counting(
            Arc::new(Pool {
                instances,
                calls: AtomicU64::new(0),
            }),
            Mutex::new(Vec::new()),
        ));
        let net = Net::settle(
            Net::with_blocks(
                network,
                good.clone(),
                Arc::new(FakeChainSource(good.clone())),
                source.clone(),
                FinalRepair::new(true)
                    .with_min_backends(2)
                    .with_confirm_chunk(2),
            ),
            &[&good],
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:650").await;
        let mut per_tick = Vec::new();
        for _ in 0..30 {
            let before = source.1.lock().unwrap().len();
            assert_eq!(net.f.tick().await, Outcome::Idle);
            let asked = source.1.lock().unwrap()[before..].to_vec();
            per_tick.push((asked, net.perm_at(620)));
            if !net.f.repair().walking()
                && (net.suspect().await.is_none() || net.f.repair().cooling_down())
            {
                break;
            }
        }
        (net, source, per_tick)
    }

    /// A pool larger than the confirmation chunk: asked in chunks of 2 over idle ticks, every
    /// instance once, nothing written before the last chunk answered, counted once.
    #[tokio::test]
    async fn a_pool_larger_than_the_budget_is_confirmed_in_chunks() {
        let network = "testnet-repair-confirm-chunks";
        let (net, source, per_tick) = chunked(network, 5, false).await;
        let asking: Vec<&(Vec<SocketAddr>, Option<Bytes>)> =
            per_tick.iter().filter(|(c, _)| !c.is_empty()).collect();
        assert!(asking.iter().all(|(c, _)| c.len() <= 2), "{per_tick:?}");
        assert_eq!(asking.len(), 3, "three chunks: {per_tick:?}");
        let stale = Some(Bytes::from(block_msg(620, 1)));
        assert_eq!(asking[0].1, stale, "nothing written after the first chunk");
        assert_eq!(asking[1].1, stale, "nor after the second");
        let asked: BTreeSet<SocketAddr> = source.1.lock().unwrap().iter().copied().collect();
        assert_eq!(asked.len(), 5);
        assert_eq!(source.1.lock().unwrap().len(), 5, "each instance once");
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(FakeChain::new(1000).msg(620)))
        );
        assert_eq!(net.result("mismatch", "started"), 1);
        assert_eq!(net.result("mismatch", "done"), 1);
        assert_eq!(net.stale("permanent", "removed"), 1, "counted once");
    }

    /// The instance on another chain is in the last chunk: the batch is still blocked, nothing
    /// written at any chunk, counted once, and the gauge names it.
    #[tokio::test]
    async fn one_disagreeing_instance_in_a_later_chunk_blocks() {
        let network = "testnet-repair-confirm-chunks-bad";
        let (net, source, per_tick) = chunked(network, 5, true).await;
        let bad = instance_addr(4);
        let asking: Vec<&(Vec<SocketAddr>, Option<Bytes>)> =
            per_tick.iter().filter(|(c, _)| !c.is_empty()).collect();
        assert_eq!(asking.len(), 3, "{per_tick:?}");
        assert_eq!(asking[2].0, vec![bad], "asked in the last chunk");
        let stale = Some(Bytes::from(block_msg(620, 1)));
        assert!(
            asking.iter().all(|(_, v)| *v == stale),
            "nothing written at any chunk"
        );
        assert_eq!(source.1.lock().unwrap().len(), 5);
        assert_eq!(net.result("mismatch", "started"), 1);
        assert_eq!(net.result("mismatch", "blocked_disagreement"), 1);
        assert_eq!(net.stale("permanent", "unconfirmed"), 1, "counted once");
        assert_eq!(net.perm_at(620), stale, "nothing written");
        assert_eq!(
            crate::health::final_repair_instance_disagreed(network, &bad.to_string()),
            1
        );
    }

    /// A pool the tests can change between chunks: which instances are listed, which fail,
    /// and one that answers late.
    struct Flex {
        pool: Arc<Pool>,
        listed: Mutex<Vec<usize>>,
        failing: Mutex<BTreeSet<usize>>,
        late: Mutex<Option<(usize, Duration)>>,
        calls: Mutex<Vec<SocketAddr>>,
    }

    impl Flex {
        fn new(pool: Arc<Pool>) -> Self {
            let n = pool.instances.len();
            Self {
                pool,
                listed: Mutex::new((0..n).collect()),
                failing: Mutex::new(BTreeSet::new()),
                late: Mutex::new(None),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl BlockSource for Flex {
        fn fetch(
            &self,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.pool.instances[0].fetch(body)
        }
        fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
            let addrs = self
                .listed
                .lock()
                .unwrap()
                .iter()
                .map(|i| instance_addr(*i))
                .collect();
            Box::pin(async move { Some(addrs) })
        }
        fn fetch_at(
            &self,
            addr: SocketAddr,
            body: Vec<u8>,
        ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>> {
            self.calls.lock().unwrap().push(addr);
            let i = instance_index(addr);
            if self.failing.lock().unwrap().contains(&i) {
                return Box::pin(async { Err(anyhow::anyhow!("connection refused")) });
            }
            let answer = self.pool.fetch_at(addr, body);
            let late = *self.late.lock().unwrap();
            match late {
                Some((late, delay)) if late == i => Box::pin(async move {
                    tokio::time::sleep(delay).await;
                    answer.await
                }),
                _ => answer,
            }
        }
    }

    /// `n` instances of one chain (those in `bad` on another), a chunk of 2, a stale
    /// permanent entry at 620 reported.
    async fn flex_net(
        network: &str,
        n: usize,
        bad: &[usize],
        repair: FinalRepair,
    ) -> (Net, Arc<Flex>, Arc<FakeChain>) {
        let good = Arc::new(FakeChain::new(1000));
        let other = Arc::new(FakeChain::new(1000));
        other.reorg_from(600, 2);
        let instances = (0..n)
            .map(|i| {
                Arc::new(FakeLwd::new(if bad.contains(&i) {
                    other.clone()
                } else {
                    good.clone()
                }))
            })
            .collect();
        let source = Arc::new(Flex::new(Arc::new(Pool {
            instances,
            calls: AtomicU64::new(0),
        })));
        let net = Net::settle(
            Net::with_blocks(
                network,
                good.clone(),
                Arc::new(FakeChainSource(good.clone())),
                source.clone(),
                repair.with_min_backends(2).with_confirm_chunk(2),
            ),
            &[&good],
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:650").await;
        (net, source, good)
    }

    /// Idle ticks until the first chunk was asked.
    async fn until_asked(net: &Net, source: &Flex) {
        for _ in 0..20 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
            if !source.calls.lock().unwrap().is_empty() {
                return;
            }
        }
        panic!("no chunk asked");
    }

    /// The instance list shrinks to the instances already asked between two chunks: the
    /// confirmation is of one list, so the batch ends unconfirmed and nothing is written.
    #[tokio::test]
    async fn an_instance_list_changed_between_chunks_confirms_nothing() {
        let (net, source, _) =
            flex_net("testnet-repair-chunks-list", 5, &[], FinalRepair::new(true)).await;
        until_asked(&net, &source).await;
        *source.listed.lock().unwrap() = vec![0, 1];
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "unconfirmed"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }

    /// The batch's stale span widens between two chunks: unconfirmed, nothing written.
    #[tokio::test]
    async fn a_span_changed_between_chunks_confirms_nothing() {
        let (net, source, _) =
            flex_net("testnet-repair-chunks-span", 5, &[], FinalRepair::new(true)).await;
        until_asked(&net, &source).await;
        net.put_perm(610, block_msg(610, 1));
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "unconfirmed"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        assert_eq!(net.perm_at(610), Some(Bytes::from(block_msg(610, 1))));
    }

    /// A confirmation left in the middle (the walk ends on batches that do not link) goes
    /// with its walk: the next walk confirms from the start and repairs.
    #[tokio::test]
    async fn a_confirmation_ends_with_its_walk() {
        let good = Arc::new(FakeChain::new(1000));
        let switch = Arc::new(Switch {
            bad_from: u64::MAX,
            ..Switch::new(good.clone(), good.clone(), good.clone())
        });
        let source = Arc::new(Flex::new(Arc::new(Pool {
            instances: (0..5)
                .map(|_| Arc::new(FakeLwd::new(good.clone())))
                .collect(),
            calls: AtomicU64::new(0),
        })));
        let net = Net::settle(
            Net::with_blocks(
                "testnet-repair-chunks-unanchored",
                good.clone(),
                switch.clone(),
                source.clone(),
                FinalRepair::new(true)
                    .with_min_backends(2)
                    .with_confirm_chunk(2),
            ),
            &[&good],
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:650").await;
        until_asked(&net, &source).await;
        switch.fail.store(true, Ordering::SeqCst);
        *switch.bad_calls.lock().unwrap() = 3;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "unanchored"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        assert_eq!(source.calls.lock().unwrap().len(), 2, "one chunk asked");
        switch.fail.store(false, Ordering::SeqCst);
        let asked_before = source.calls.lock().unwrap().len();
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(good.msg(620))),
            "repaired"
        );
        assert_eq!(net.result("mismatch", "done"), 1);
        assert_eq!(asked_before, 2);
        assert_eq!(
            source.calls.lock().unwrap().len(),
            7,
            "every instance asked again, from the start"
        );
    }

    /// A disagreement recorded in an earlier chunk stands when the bound passes before the
    /// next chunk: the batch ends `blocked_disagreement`.
    #[tokio::test(start_paused = true)]
    async fn a_disagreement_stands_when_the_bound_passes_between_chunks() {
        let (net, source, _) = flex_net(
            "testnet-repair-chunks-bound-disagree",
            5,
            &[0],
            FinalRepair::new(true).with_confirm_total(Duration::from_secs(3)),
        )
        .await;
        until_asked(&net, &source).await;
        tokio::time::advance(Duration::from_secs(4)).await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "blocked_disagreement"), 1);
        assert_eq!(net.result("mismatch", "unconfirmed"), 0);
        assert_eq!(
            source.calls.lock().unwrap().len(),
            2,
            "no chunk after the bound"
        );
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }

    /// A disagreement recorded in an earlier chunk stands when the batch's span changes before
    /// the next chunk: the batch ends `blocked_disagreement`, nothing written.
    #[tokio::test]
    async fn a_disagreement_stands_when_the_span_changes_between_chunks() {
        let (net, source, _) = flex_net(
            "testnet-repair-chunks-span-disagree",
            5,
            &[0],
            FinalRepair::new(true),
        )
        .await;
        until_asked(&net, &source).await;
        net.put_perm(610, block_msg(610, 1));
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "blocked_disagreement"), 1);
        assert_eq!(net.result("mismatch", "unconfirmed"), 0);
        assert_eq!(source.calls.lock().unwrap().len(), 2);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        assert_eq!(net.perm_at(610), Some(Bytes::from(block_msg(610, 1))));
    }

    /// The kept marker of a pending batch cannot be written: the walk ends `store_error`, and
    /// the kept entries it found are counted.
    #[tokio::test]
    async fn a_pending_batch_whose_marker_fails_counts_what_it_kept() {
        let (net, _source, _) = flex_net(
            "testnet-repair-chunks-kept-fail",
            5,
            &[],
            FinalRepair::new(true),
        )
        .await;
        net.perm.replica.store(true, Ordering::SeqCst);
        let prefix = net.store.key_prefix(net.store.epoch);
        net.store
            .put(&block_key(&prefix, "", 630), block_msg(630, 1));
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_kept".to_string());
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert_eq!(net.stale("permanent", "kept"), 1);
    }

    /// The last chunk's answer comes after the whole confirmation's bound: nothing written.
    #[tokio::test(start_paused = true)]
    async fn a_confirmation_past_its_bound_confirms_nothing() {
        let (net, source, _) = flex_net(
            "testnet-repair-chunks-late",
            5,
            &[],
            FinalRepair::new(true).with_confirm_total(Duration::from_secs(3)),
        )
        .await;
        *source.late.lock().unwrap() = Some((4, Duration::from_secs(4)));
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "unconfirmed"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        assert!(source.calls.lock().unwrap().contains(&instance_addr(4)));
    }

    /// An instance that does not answer in the first chunk does not hide one that answers
    /// other blocks in the last: every instance is asked, the batch is blocked, and both
    /// gauges are set.
    #[tokio::test]
    async fn an_early_unanswered_instance_does_not_hide_a_later_disagreement() {
        let network = "testnet-repair-chunks-hidden";
        let (net, source, _) = flex_net(network, 5, &[4], FinalRepair::new(true)).await;
        source.failing.lock().unwrap().insert(0);
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "blocked_disagreement"), 1);
        assert_eq!(
            source.calls.lock().unwrap().len(),
            5,
            "every instance asked"
        );
        let (first, last) = (instance_addr(0).to_string(), instance_addr(4).to_string());
        assert_eq!(
            crate::health::final_repair_instance_unanswered(network, &first),
            1
        );
        assert_eq!(
            crate::health::final_repair_instance_disagreed(network, &last),
            1
        );
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }

    /// A pending batch's entries kept on a read-only store get their marker at once: when they
    /// and the writable stale entry are corrected underneath before the next chunk, the walk
    /// finds nothing stale, and its clean end still clears every LRU.
    #[tokio::test]
    async fn kept_entries_of_a_pending_batch_get_their_marker() {
        let (net, source, good) =
            flex_net("testnet-repair-chunks-kept", 5, &[], FinalRepair::new(true)).await;
        net.perm.replica.store(true, Ordering::SeqCst);
        let prefix = net.store.key_prefix(net.store.epoch);
        let cached = block_key(&prefix, "", 630);
        net.store.put(&cached, block_msg(630, 1));
        until_asked(&net, &source).await;
        assert!(net.kept_marker().await.is_some(), "written while pending");
        net.put_perm(620, good.msg(620));
        net.store.data.lock().unwrap().remove(&cached);
        net.walk(20).await;
        assert!(net.generation().is_some(), "the LRUs were cleared");
        assert_eq!(net.kept_marker().await, None);
    }

    /// A confirmation through the gateway's own lightwalletd client while every permit of the
    /// request path is taken: it runs on the repair's permits and repairs, through the
    /// default target (`LWD_ADDR` alone) and through a listed address.
    #[tokio::test]
    async fn a_confirmation_completes_with_every_request_path_permit_taken() {
        struct Listed(Arc<crate::lwd::LwdSources>, SocketAddr);
        impl BlockSource for Listed {
            fn fetch(
                &self,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.fetch(body)
            }
            fn fetch_reserved(
                &self,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.fetch_reserved(body)
            }
            fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
                let addr = self.1;
                Box::pin(async move { Some(vec![addr]) })
            }
            fn fetch_at(
                &self,
                addr: SocketAddr,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.fetch_at(addr, body)
            }
        }
        for listed in [false, true] {
            let chain = Arc::new(FakeChain::new(1000));
            let addr = chain_lwd(chain.clone()).await;
            let mut config = crate::config::test_config();
            config.lwd_addr = addr.to_string();
            config.lwd_permit_wait_ms = 0;
            let lwd = Arc::new(
                crate::lwd::LwdSources::new(config, Arc::new(tokio::sync::Semaphore::new(0)))
                    .with_reserved_permits(2),
            );
            assert!(
                lwd.fetch(BlockRangeRequest::grpc_body(620, 620, &[]))
                    .await
                    .is_err(),
                "the request path's own call is shed"
            );
            let source: Arc<dyn BlockSource> = if listed {
                Arc::new(Listed(lwd.clone(), addr))
            } else {
                lwd.clone()
            };
            let network = format!("testnet-repair-reserved-{listed}");
            let net = Net::settle(
                Net::with_blocks(
                    &network,
                    chain.clone(),
                    Arc::new(FakeChainSource(chain.clone())),
                    source,
                    FinalRepair::new(true),
                ),
                &[&chain],
            )
            .await;
            net.put_perm(620, block_msg(620, 1));
            net.report("mismatch:650").await;
            net.walk(20).await;
            assert_eq!(
                net.perm_at(620),
                Some(Bytes::from(chain.msg(620))),
                "{listed}"
            );
            assert_eq!(net.result("mismatch", "done"), 1, "{listed}");
        }
    }

    /// A lightwalletd (h2) answering `GetBlockRange` from `chain`.
    async fn chain_lwd(chain: Arc<FakeChain>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let chain = chain.clone();
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let chain = chain.clone();
                        async move {
                            use http_body_util::BodyExt;
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();
                            let mut data = Vec::new();
                            if let Some(r) = BlockRangeRequest::parse(&body) {
                                for f in chain.frames_for(r.start, r.end) {
                                    data.extend_from_slice(&f);
                                }
                            }
                            let mut trailers = hyper::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let frames = vec![
                                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(
                                    Bytes::from(data),
                                )),
                                Ok(hyper::body::Frame::trailers(trailers)),
                            ];
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(http_body_util::StreamBody::new(
                                        futures_util::stream::iter(frames),
                                    ))
                                    .unwrap(),
                            )
                        }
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
        addr
    }

    /// One instance on another chain among n blocks every confirmation, whatever routing
    /// `fetch` would do: each instance is asked on its own. The walk ends
    /// `blocked_disagreement`, nothing changes, and the gauge names that instance's address.
    #[tokio::test]
    async fn one_disagreeing_instance_among_n_always_blocks() {
        for n in [2usize, 3, 5] {
            let good = Arc::new(FakeChain::new(1000));
            let bad = Arc::new(FakeChain::new(1000));
            bad.reorg_from(600, 2);
            let mut instances: Vec<Arc<FakeLwd>> = (0..n - 1)
                .map(|_| Arc::new(FakeLwd::new(good.clone())))
                .collect();
            instances.push(Arc::new(FakeLwd::new(bad.clone())));
            let pool = Arc::new(Pool {
                instances,
                calls: AtomicU64::new(0),
            });
            let network = format!("testnet-repair-disagree-{n}");
            let net = Net::settle(
                Net::with_blocks(
                    &network,
                    good.clone(),
                    Arc::new(FakeChainSource(good.clone())),
                    Arc::new(Routed(pool)),
                    FinalRepair::new(true).with_min_backends(2),
                ),
                &[&good],
            )
            .await;
            net.put_perm(620, block_msg(620, 1));
            let writes = net.perm.writes.load(Ordering::SeqCst);
            net.report("mismatch:650").await;
            for round in 1..=3u64 {
                net.f.repair().clear_cooldown();
                net.walk(20).await;
                assert_eq!(net.result("mismatch", "blocked_disagreement"), round, "{n}");
            }
            assert_eq!(
                net.perm.writes.load(Ordering::SeqCst),
                writes,
                "{n}: nothing sent"
            );
            assert_eq!(
                net.perm_at(620),
                Some(Bytes::from(block_msg(620, 1))),
                "{n}"
            );
            let bad_addr = instance_addr(n - 1).to_string();
            assert_eq!(
                crate::health::final_repair_instance_disagreed(&network, &bad_addr),
                1
            );
            for i in 0..n - 1 {
                let addr = instance_addr(i).to_string();
                assert_eq!(
                    crate::health::final_repair_instance_disagreed(&network, &addr),
                    0
                );
            }
            assert_eq!(
                net.suspect().await.as_deref(),
                Some("mismatch:650"),
                "{n}: kept"
            );
            // Corrected underneath: the next walk finds nothing stale, asks no one, ends
            // `done`, and the gauges read 0.
            net.put_perm(620, good.msg(620));
            net.report_again("mismatch:650").await;
            net.walk(20).await;
            assert_eq!(net.result("mismatch", "done"), 1, "{n}");
            assert_eq!(
                crate::health::final_repair_instance_disagreed(&network, &bad_addr),
                0
            );
            assert!(crate::health::final_repair_instance_labelled(
                &network, &bad_addr
            ));
        }
    }

    /// An instance that does not answer makes the batch unconfirmed: nothing changes.
    #[tokio::test]
    async fn an_unreachable_instance_leaves_the_batch_unconfirmed() {
        struct Gone(Arc<Pool>);
        impl BlockSource for Gone {
            fn fetch(
                &self,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.instances[0].fetch(body)
            }
            fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
                self.0.instance_addrs()
            }
            fn fetch_at(
                &self,
                addr: SocketAddr,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                if instance_index(addr) == 1 {
                    return Box::pin(async { Err(anyhow::anyhow!("connection refused")) });
                }
                self.0.fetch_at(addr, body)
            }
        }
        let good = Arc::new(FakeChain::new(1000));
        let pool = Arc::new(Pool {
            instances: vec![
                Arc::new(FakeLwd::new(good.clone())),
                Arc::new(FakeLwd::new(good.clone())),
            ],
            calls: AtomicU64::new(0),
        });
        let net = Net::settle(
            Net::with_blocks(
                "testnet-repair-unreachable",
                good.clone(),
                Arc::new(FakeChainSource(good.clone())),
                Arc::new(Gone(pool)),
                FinalRepair::new(true).with_min_backends(2),
            ),
            &[&good],
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "unconfirmed"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        let gone = instance_addr(1).to_string();
        assert_eq!(
            crate::health::final_repair_instance_unanswered("testnet-repair-unreachable", &gone),
            1
        );
        assert_eq!(
            crate::health::final_repair_instance_disagreed("testnet-repair-unreachable", &gone),
            0
        );
    }

    /// The per-instance gauges: an address no longer resolved loses its gauge at the next
    /// check (also when the pool fell below the minimum); a reset (no longer leading) removes
    /// them all; a finished walk sets them to 0.
    #[tokio::test]
    async fn the_instance_gauges_follow_the_pool_and_the_lead() {
        struct Shrinking(Arc<Pool>, AtomicU64);
        impl BlockSource for Shrinking {
            fn fetch(
                &self,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.instances[0].fetch(body)
            }
            fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
                let n = self.1.load(Ordering::SeqCst) as usize;
                let addrs = (0..n).map(instance_addr).collect();
                Box::pin(async move { Some(addrs) })
            }
            fn fetch_at(
                &self,
                addr: SocketAddr,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.fetch_at(addr, body)
            }
        }
        let network = "testnet-repair-gauges";
        let good = Arc::new(FakeChain::new(1000));
        let bad = Arc::new(FakeChain::new(1000));
        bad.reorg_from(600, 2);
        let source = Arc::new(Shrinking(
            Arc::new(Pool {
                instances: vec![
                    Arc::new(FakeLwd::new(good.clone())),
                    Arc::new(FakeLwd::new(bad.clone())),
                ],
                calls: AtomicU64::new(0),
            }),
            AtomicU64::new(2),
        ));
        let net = Net::settle(
            Net::with_blocks(
                network,
                good.clone(),
                Arc::new(FakeChainSource(good.clone())),
                source.clone(),
                FinalRepair::new(true).with_min_backends(2),
            ),
            &[&good],
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:650").await;
        net.walk(20).await;
        let bad_addr = instance_addr(1).to_string();
        assert_eq!(
            crate::health::final_repair_instance_disagreed(network, &bad_addr),
            1
        );
        // The disagreeing instance is removed: the pool is below the minimum, and its gauge goes.
        source.1.store(1, Ordering::SeqCst);
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "insufficient_backends"), 1);
        assert!(!crate::health::final_repair_instance_labelled(
            network, &bad_addr
        ));
        assert!(crate::health::final_repair_instance_labelled(
            network,
            &instance_addr(0).to_string()
        ));
        // No longer leading: every gauge goes.
        net.f.repair().reset(network);
        assert!(!crate::health::final_repair_instance_labelled(
            network,
            &instance_addr(0).to_string()
        ));
    }

    /// The owed record is confirmed before any write: when it cannot be written, nothing is
    /// changed; an earlier batch's record is published before this batch writes its own.
    #[tokio::test]
    async fn nothing_changes_without_a_confirmed_owed_record() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on("testnet-repair-owed", chain.clone(), FinalRepair::new(true)).await;
        net.put_perm(620, block_msg(620, 1));
        *net.store.fail_lock_writes_with.lock().unwrap() =
            Some("final_generation_owed".to_string());
        let writes = net.perm.writes.load(Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert_eq!(
            net.perm.writes.load(Ordering::SeqCst),
            writes,
            "nothing sent"
        );
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        // An earlier batch's record (another leader's, not published): published first.
        let owed = owed_key(&net.store.chain_prefix());
        assert_eq!(
            net.store
                .set_nx_px(owed.clone(), "earlier".to_string(), SWITCH_TTL_SECS * 1000)
                .await,
            Some(true)
        );
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(chain.msg(620))),
            "repaired"
        );
        assert_eq!(
            net.store.lock_holder(owed).await.flatten(),
            None,
            "both released"
        );
        let generation = net.generation().unwrap();
        assert_ne!(
            generation,
            Bytes::from_static(b"earlier"),
            "this batch's own came after"
        );
    }

    /// A shallow reorg between two audit batches ends the audit (`restarted`) without a period
    /// key; the next idle tick starts it again, and it finishes and writes one.
    #[tokio::test]
    async fn an_audit_cut_off_by_a_reorg_starts_again() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-audit-reorg",
            chain.clone(),
            audit_net_repair(),
        )
        .await;
        assert_eq!(net.f.tick().await, Outcome::Idle);
        assert!(net.f.repair().walking(), "the audit started");
        // A shallow reorg: the last two blocks replaced.
        chain.reorg_from(999, 7);
        let mut reorged = false;
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                reorged = true;
                break;
            }
        }
        assert!(reorged, "the reorg was seen");
        assert_eq!(net.result("audit", "restarted"), 1);
        assert_eq!(net.audit_marker().await, None);
        for _ in 0..20 {
            let _ = net.f.tick().await;
            if net.audit_marker().await.is_some() {
                break;
            }
        }
        assert_eq!(net.result("audit", "started"), 2);
        assert_eq!(net.result("audit", "bounded"), 1);
        assert!(net.audit_marker().await.is_some());
    }

    /// An owed record written while a batch runs (another leader's) is published and released
    /// by that batch before it writes its own: two flushes, no record left.
    #[tokio::test]
    async fn an_earlier_owed_record_is_published_before_the_batch_writes() {
        let chain = Arc::new(FakeChain::new(1000));
        let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
        let network = "testnet-repair-owed-earlier";
        let net = Net::indexed(
            network,
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        let store = net.store.clone();
        let owed = owed_key(&net.store.chain_prefix());
        let planted = owed.clone();
        *switch.hook.lock().unwrap() = Some((
            (620, 620),
            Box::new(move || {
                store.locks.lock().unwrap().insert(
                    planted,
                    (
                        "earlier".to_string(),
                        tokio::time::Instant::now() + Duration::from_secs(60),
                    ),
                );
            }),
        ));
        let flushes = crate::health::local_cache_flush_count(network);
        net.report("mismatch:620").await;
        net.walk(20).await;
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(chain.msg(620))),
            "repaired"
        );
        assert_eq!(
            net.store.lock_holder(owed).await.flatten(),
            None,
            "both released"
        );
        assert_eq!(crate::health::local_cache_flush_count(network), flushes + 2);
        assert_ne!(net.generation(), Some(Bytes::from_static(b"earlier")));
    }

    /// A clean covering walk whose flush cannot be recorded leaves the marker and the request:
    /// nothing is published; once writes work, the next walk publishes exactly one.
    #[tokio::test]
    async fn a_kept_flush_without_a_confirmed_record_keeps_the_marker() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-owed",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        assert_eq!(
            net.store
                .set_nx_px(
                    kept_key(&net.store.chain_prefix()),
                    "620".to_string(),
                    SWITCH_TTL_SECS * 1000
                )
                .await,
            Some(true)
        );
        *net.store.fail_lock_writes_with.lock().unwrap() =
            Some("final_generation_owed".to_string());
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.generation(), None);
        assert_eq!(net.kept_marker().await.as_deref(), Some("620"), "kept");
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"), "kept");
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert!(net.generation().is_some(), "one flush");
        assert_eq!(net.kept_marker().await, None);
    }

    /// A switch whose `after_switch` write failed starts no walk until it is written.
    #[tokio::test]
    async fn an_unwritten_switch_tip_holds_every_walk_until_written() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-after-switch",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_switch".to_string());
        net.f
            .repair()
            .after_switch(&net.f.repair_ctx_for_tests(), 900)
            .await;
        net.report("mismatch:650").await;
        for _ in 0..3 {
            assert_eq!(net.f.tick().await, Outcome::Idle);
            assert!(!net.f.repair().walking());
        }
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "started"), 1);
    }

    /// A deep reorg whose records cannot be written is not counted and invalidates nothing.
    #[tokio::test]
    async fn a_switch_without_its_records_is_not_counted() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let network = "testnet-repair-switch-unwritten-count";
        let net = Net::on(network, chain.clone(), FinalRepair::new(true)).await;
        let reorgs = crate::health::chain_reorg_count(network);
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_".to_string());
        chain.reorg_from(700, 0);
        assert!(!matches!(net.f.tick().await, Outcome::Reorg { .. }));
        assert_eq!(
            crate::health::chain_reorg_count(network),
            reorgs,
            "not counted"
        );
        assert_eq!(net.index(800), Some(hash_at(800, 1)), "nothing invalidated");
    }

    /// A deep reorg whose lock is taken during its walk-back writes no record: a pending
    /// report and the switch record stay as they were, nothing is invalidated or counted.
    #[tokio::test]
    async fn a_switch_whose_lock_was_taken_writes_nothing() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
        let network = "testnet-repair-switch-unfenced";
        let net = Net::indexed(
            network,
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.report("mismatch:880").await;
        let (reorgs, deep) = (
            crate::health::chain_reorg_count(network),
            crate::health::deep_reorg_count(network),
        );
        let store = net.store.clone();
        *switch.hook.lock().unwrap() = Some(((993, 1000), Box::new(move || steal_lock(&store))));
        chain.reorg_from(700, 0);
        assert_eq!(net.f.tick().await, Outcome::Follower);
        assert!(switch.hook.lock().unwrap().is_none(), "the walk-back ran");
        assert_eq!(
            net.suspect().await.as_deref(),
            Some("mismatch:880"),
            "unchanged"
        );
        assert_eq!(
            net.store
                .lock_holder(switch_key(&net.store.chain_prefix()))
                .await
                .flatten(),
            None
        );
        assert_eq!(net.index(800), Some(hash_at(800, 1)), "nothing invalidated");
        assert_eq!(crate::health::chain_reorg_count(network), reorgs);
        assert_eq!(crate::health::deep_reorg_count(network), deep);
    }

    /// An owed record that appears while a covering clean walk runs (after the tick's
    /// adoption) is published and released by that walk's kept flush before its own.
    #[tokio::test]
    async fn a_kept_flush_publishes_an_earlier_owed_record_first() {
        let chain = Arc::new(FakeChain::new(1000));
        let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
        let network = "testnet-repair-kept-owed-earlier";
        let net = Net::indexed(
            network,
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        let chain_prefix = net.store.chain_prefix();
        assert_eq!(
            net.store
                .set_nx_px(
                    kept_key(&chain_prefix),
                    "620".to_string(),
                    SWITCH_TTL_SECS * 1000
                )
                .await,
            Some(true)
        );
        let store = net.store.clone();
        let planted = owed_key(&chain_prefix);
        *switch.hook.lock().unwrap() = Some((
            (401, 500),
            Box::new(move || {
                store.locks.lock().unwrap().insert(
                    planted,
                    (
                        "earlier".to_string(),
                        tokio::time::Instant::now() + Duration::from_secs(60),
                    ),
                );
            }),
        ));
        let flushes = crate::health::local_cache_flush_count(network);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert!(
            switch.hook.lock().unwrap().is_none(),
            "planted during the walk"
        );
        assert_eq!(crate::health::local_cache_flush_count(network), flushes + 2);
        assert_ne!(net.generation(), Some(Bytes::from_static(b"earlier")));
        assert_eq!(
            net.store
                .lock_holder(owed_key(&chain_prefix))
                .await
                .flatten(),
            None
        );
        assert_eq!(net.kept_marker().await, None);
        assert_eq!(net.suspect().await, None);
    }

    /// A deep reorg seen while its records cannot be written, the backend then back on the
    /// indexed chain: nothing of that switch is left to write later; the pending report is
    /// the one walked.
    #[tokio::test]
    async fn a_switch_that_never_happened_leaves_nothing_pending() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let network = "testnet-repair-switch-flapped";
        let net = Net::on(network, chain.clone(), FinalRepair::new(true)).await;
        net.report("mismatch:880").await;
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_".to_string());
        chain.reorg_from(700, 0);
        assert!(!matches!(net.f.tick().await, Outcome::Reorg { .. }));
        assert_eq!(
            net.suspect().await.as_deref(),
            Some("mismatch:880"),
            "not lost"
        );
        chain.reorg_from(700, 1);
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        // The failed tick handed the lock over: the next lead settles again.
        for _ in 0..5 {
            if matches!(net.f.tick().await, Outcome::Idle | Outcome::Cold { .. }) {
                break;
            }
        }
        chain.set_tip(chain.tip() + SETTLE_BLOCKS);
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Advanced { .. }) {
                break;
            }
        }
        net.walk(20).await;
        assert_eq!(net.result("reorg", "started"), 0);
        assert_eq!(
            net.result("mismatch", "started"),
            1,
            "the report was walked"
        );
        assert_eq!(
            net.store
                .lock_holder(switch_key(&net.store.chain_prefix()))
                .await
                .flatten(),
            None
        );
        assert!(!net.suspect().await.is_some_and(|s| s.starts_with("reorg:")));
    }

    /// Only the switch record fails: the pending report, with its pool filter, is not
    /// replaced; once the backend is back on the indexed chain, the report is the one walked.
    #[tokio::test]
    async fn a_failed_switch_record_leaves_a_pending_report_as_it_was() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let network = "testnet-repair-switch-record-only";
        let net = Net::on(network, chain.clone(), FinalRepair::new(true)).await;
        net.report("mismatch:880:5").await;
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_switch".to_string());
        chain.reorg_from(700, 0);
        assert!(!matches!(net.f.tick().await, Outcome::Reorg { .. }));
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:880:5"));
        assert_eq!(net.index(800), Some(hash_at(800, 1)), "nothing invalidated");
        chain.reorg_from(700, 1);
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        for _ in 0..5 {
            if matches!(net.f.tick().await, Outcome::Idle | Outcome::Cold { .. }) {
                break;
            }
        }
        chain.set_tip(chain.tip() + SETTLE_BLOCKS);
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Advanced { .. }) {
                break;
            }
        }
        net.walk(20).await;
        assert_eq!(net.result("reorg", "started"), 0);
        assert_eq!(
            net.result("mismatch", "started"),
            1,
            "the report was walked"
        );
        assert_eq!(
            net.store
                .lock_holder(switch_key(&net.store.chain_prefix()))
                .await
                .flatten(),
            None
        );
    }

    /// An instance that accepts the call and never answers: the batch returns at the
    /// confirmation deadline, unconfirmed, with nothing written and the request kept.
    #[tokio::test(start_paused = true)]
    async fn a_silent_instance_ends_the_batch_at_the_deadline() {
        struct Silent(Arc<Pool>);
        impl BlockSource for Silent {
            fn fetch(
                &self,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                self.0.instances[0].fetch(body)
            }
            fn instance_addrs(&self) -> BoxFuture<'static, Option<Vec<SocketAddr>>> {
                self.0.instance_addrs()
            }
            fn fetch_at(
                &self,
                addr: SocketAddr,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                if instance_index(addr) == 1 {
                    return Box::pin(futures_util::future::pending());
                }
                self.0.fetch_at(addr, body)
            }
        }
        let network = "testnet-repair-silent";
        let good = Arc::new(FakeChain::new(1000));
        let pool = Arc::new(Pool {
            instances: vec![
                Arc::new(FakeLwd::new(good.clone())),
                Arc::new(FakeLwd::new(good.clone())),
            ],
            calls: AtomicU64::new(0),
        });
        let net = Net::settle(
            Net::with_blocks(
                network,
                good.clone(),
                Arc::new(FakeChainSource(good.clone())),
                Arc::new(Silent(pool)),
                FinalRepair::new(true).with_min_backends(2),
            ),
            &[&good],
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        let writes = net.perm.writes.load(Ordering::SeqCst);
        net.report("mismatch:650").await;
        let started = tokio::time::Instant::now();
        net.walk(20).await;
        assert!(
            started.elapsed() >= CONFIRM_DEADLINE,
            "waited for the deadline"
        );
        assert_eq!(net.result("mismatch", "unconfirmed"), 1);
        let silent = instance_addr(1).to_string();
        assert_eq!(
            crate::health::final_repair_instance_unanswered(network, &silent),
            1
        );
        assert_eq!(
            crate::health::final_repair_instance_disagreed(network, &silent),
            0
        );
        assert_eq!(
            net.perm.writes.load(Ordering::SeqCst),
            writes,
            "nothing written"
        );
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"), "kept");
    }

    /// An unknown instance count with a minimum of two changes nothing.
    #[tokio::test]
    async fn an_unknown_instance_count_repairs_nothing() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-backends-unknown",
            chain.clone(),
            FinalRepair::new(true).with_min_backends(2),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "insufficient_backends"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }

    /// On a read-only store, entries are counted kept and the marker written whatever the
    /// pool: too few instances, or one that does not confirm; once the store is corrected
    /// underneath, the next clean walk clears every LRU once.
    #[tokio::test]
    async fn kept_entries_need_no_corroboration() {
        for case in ["one-instance", "not-confirming"] {
            let good = Arc::new(FakeChain::new(1000));
            let bad = Arc::new(FakeChain::new(1000));
            bad.reorg_from(600, 2);
            let (instances, min) = if case == "one-instance" {
                (vec![Arc::new(FakeLwd::new(good.clone()))], 2)
            } else {
                (
                    vec![
                        Arc::new(FakeLwd::new(bad.clone())),
                        Arc::new(FakeLwd::new(good.clone())),
                    ],
                    1,
                )
            };
            let pool = Arc::new(Pool {
                instances,
                calls: AtomicU64::new(0),
            });
            let network = format!("testnet-repair-kept-{case}");
            let net = Net::settle(
                Net::with_blocks(
                    &network,
                    good.clone(),
                    Arc::new(FakeChainSource(good.clone())),
                    pool,
                    FinalRepair::new(true).with_min_backends(min),
                ),
                &[&good],
            )
            .await;
            net.put_perm(620, block_msg(620, 1));
            net.perm.replica.store(true, Ordering::SeqCst);
            net.report("mismatch:650").await;
            net.walk(20).await;
            assert_eq!(net.stale("permanent", "kept"), 1, "{case}");
            assert_eq!(net.result("mismatch", "insufficient_backends"), 0, "{case}");
            assert_eq!(net.kept_marker().await.as_deref(), Some("620"), "{case}");
            assert_eq!(net.generation(), None, "{case}");
            net.put_perm(620, good.msg(620));
            net.report_again("mismatch:650").await;
            net.walk(20).await;
            assert!(net.generation().is_some(), "{case}: one LRU flush");
            assert_eq!(net.kept_marker().await, None, "{case}");
        }
    }

    /// A marker below the walk's bound is not covered by a walk: it stays, nothing is cleared.
    #[tokio::test]
    async fn a_kept_marker_deeper_than_the_walk_bound_stays() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-deep",
            chain.clone(),
            FinalRepair::new(true).with_max_depth(300),
        )
        .await;
        assert_eq!(
            net.store
                .set_nx_px(
                    kept_key(&net.store.chain_prefix()),
                    "500".to_string(),
                    SWITCH_TTL_SECS * 1000
                )
                .await,
            Some(true)
        );
        net.report("mismatch:850").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "bounded"), 1);
        assert_eq!(net.generation(), None);
        assert_eq!(net.kept_marker().await.as_deref(), Some("500"));
    }

    /// The marker's write failed: it is written before the next walk, which (the replica
    /// corrected meanwhile) clears the LRU of another process too.
    #[tokio::test]
    async fn a_failed_kept_marker_write_is_retried_before_the_next_walk() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-kept-unwritten",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let other_local = Arc::new(LocalCache::new(1 << 20, "testnet".to_string()));
        let other = ChainFollower::new(
            net.store.clone(),
            Arc::new(FakeChainSource(chain.clone())),
            Some(other_local.clone()),
            Arc::new(PoolKeys::default()),
            net.network.clone(),
        )
        .with_final_repair(true);
        assert_eq!(other.tick().await, Outcome::Follower);
        for h in 600..=650 {
            net.put_perm(h, block_msg(h, 1));
        }
        net.perm.replica.store(true, Ordering::SeqCst);
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_kept".to_string());
        net.report("mismatch:650").await;
        net.walk(20).await;
        // The walk ends at the batch whose marker was not written.
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert!(net.stale("permanent", "kept") > 0);
        assert_eq!(net.kept_marker().await, None, "not written");
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        let key = net.perm_key("", 620);
        other_local.insert(key.clone(), Bytes::from(block_msg(620, 1)));
        for h in 600..=650 {
            net.put_perm(h, chain.msg(h));
        }
        net.report_again("mismatch:650").await;
        net.walk(20).await;
        assert!(net.generation().is_some(), "one LRU flush");
        assert_eq!(net.kept_marker().await, None, "written, then released");
        for _ in 0..GENERATION_POLL_EVERY {
            assert_eq!(other.tick().await, Outcome::Follower);
        }
        assert_eq!(other_local.get(&key), None, "cleared");
    }

    #[tokio::test]
    async fn a_reported_pool_filter_is_compared_and_the_pool_set_is_bounded() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-pools",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // Fifty filters seen by this process; the reported one ("2") is not among them.
        for p in 100..150 {
            net.pools.note(&p.to_string());
        }
        net.perm.put(&net.perm_key("2", 620), block_msg(620, 1));
        net.perm.mgets.lock().unwrap().clear();
        net.report("mismatch:620:2").await;
        net.walk(20).await;
        assert_eq!(net.perm.get(&net.perm_key("2", 620)), None, "deleted");
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(chain.msg(620))),
            "untouched"
        );
        let mgets = net.perm.mgets.lock().unwrap().clone();
        assert!(!mgets.is_empty());
        let mut pools = BTreeSet::new();
        for keys in &mgets {
            assert!(
                keys.len() <= KEY_CHUNK,
                "{} keys in one command",
                keys.len()
            );
            for k in keys {
                pools.insert(k.rsplit_once(':').unwrap().0.to_string());
            }
        }
        assert!(pools.len() <= MAX_REPAIR_POOLS, "{pools:?}");
        let dels = net.perm.del_sizes.lock().unwrap().clone();
        assert!(!dels.is_empty());
        assert!(dels.iter().all(|n| *n <= KEY_CHUNK), "{dels:?}");
        assert!(pools.contains(&format!("perm:{}:block:v1:2", net.network)));
    }

    #[tokio::test]
    async fn the_walk_is_bounded_and_a_deeper_height_is_not_walked() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-bounded",
            chain.clone(),
            FinalRepair::new(true).with_max_depth(300),
        )
        .await;
        for h in 600..=800 {
            net.put_perm(h, block_msg(h, 1));
        }
        let calls = chain.range_calls.lock().unwrap().len();
        net.report("mismatch:780").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "bounded"), 1);
        // 1000..=901, 900..=801, 800..=701 (stale: fetched once more), then 700 alone (the
        // bound, stale: once more).
        assert_eq!(chain.range_calls.lock().unwrap().len() - calls, 6);
        for h in 700..=800 {
            assert_eq!(net.perm_at(h), Some(Bytes::from(chain.msg(h))), "{h}");
        }
        assert_eq!(
            net.perm_at(699),
            Some(Bytes::from(block_msg(699, 1))),
            "past the bound"
        );
        // 350 below the tip: not walked at all.
        net.f.repair().clear_cooldown();
        let calls = chain.range_calls.lock().unwrap().len();
        net.report("reorg:650:900").await;
        net.walk(5).await;
        assert_eq!(net.result("reorg", "too_deep"), 1);
        assert_eq!(chain.range_calls.lock().unwrap().len(), calls);
        assert_eq!(net.perm_at(650), Some(Bytes::from(block_msg(650, 1))));
    }

    #[tokio::test]
    async fn other_processes_clear_their_lru_once_a_repair_removed_something() {
        let chain = Arc::new(FakeChain::new(1000));
        let leader = Net::on("testnet-repair-lru", chain.clone(), FinalRepair::new(true)).await;
        let other_local = Arc::new(LocalCache::new(1 << 20, "testnet".to_string()));
        let other = ChainFollower::new(
            leader.store.clone(),
            Arc::new(FakeChainSource(chain.clone())),
            Some(other_local.clone()),
            Arc::new(PoolKeys::default()),
            leader.network.clone(),
        )
        .with_final_repair(true);
        assert_eq!(other.tick().await, Outcome::Follower);
        let key = leader.perm_key("", 620);
        other_local.insert(key.clone(), Bytes::from(block_msg(620, 1)));
        leader.put_perm(620, block_msg(620, 1));
        leader.report("mismatch:620").await;
        leader.walk(20).await;
        assert_eq!(leader.perm_at(620), Some(Bytes::from(chain.msg(620))));
        assert!(other_local.get(&key).is_some());
        for _ in 0..GENERATION_POLL_EVERY {
            assert_eq!(other.tick().await, Outcome::Follower);
        }
        assert_eq!(other_local.get(&key), None, "cleared");
    }

    #[tokio::test]
    async fn a_pool_with_one_instance_on_the_index_chain_does_not_confirm() {
        // The follower's own lightwalletd left the network's chain at 600, and so did one of
        // the two instances of the request path's pool: the other one, asked on its own,
        // answers other blocks.
        let good = Arc::new(FakeChain::new(1000));
        let bad = Arc::new(FakeChain::new(1000));
        bad.reorg_from(600, 2);
        let pool = Arc::new(Pool {
            instances: vec![
                Arc::new(FakeLwd::new(bad.clone())),
                Arc::new(FakeLwd::new(good.clone())),
            ],
            calls: AtomicU64::new(0),
        });
        let net = Net::settle(
            Net::with_blocks(
                "testnet-repair-pool",
                good.clone(),
                Arc::new(FakeChainSource(bad.clone())),
                pool,
                FinalRepair::new(true),
            ),
            &[&good, &bad],
        )
        .await;
        for h in 500..=900 {
            net.put_perm(h, good.msg(h));
        }
        let writes = net.perm.writes.load(Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "blocked_disagreement"), 1);
        // The gauge names the instance that differs from the index: here the good one.
        let (bad_addr, good_addr) = (instance_addr(0).to_string(), instance_addr(1).to_string());
        assert_eq!(
            crate::health::final_repair_instance_disagreed("testnet-repair-pool", &good_addr),
            1
        );
        assert_eq!(
            crate::health::final_repair_instance_disagreed("testnet-repair-pool", &bad_addr),
            0
        );
        assert_eq!(net.perm.writes.load(Ordering::SeqCst), writes);
        for h in 500..=900 {
            assert_eq!(net.perm_at(h), Some(Bytes::from(good.msg(h))), "{h}");
        }
    }

    #[tokio::test]
    async fn a_generation_that_was_not_written_is_written_on_a_later_tick() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-publish",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        *net.store.drop_sets_with.lock().unwrap() = Some("final_generation".to_string());
        net.report("mismatch:620").await;
        net.walk(20).await;
        assert_eq!(
            net.perm_at(620),
            Some(Bytes::from(chain.msg(620))),
            "repaired"
        );
        assert_eq!(net.generation(), None, "the write was lost");
        *net.store.drop_sets_with.lock().unwrap() = None;
        chain.set_tip(1001);
        assert!(matches!(net.f.tick().await, Outcome::Advanced { .. }));
        assert!(
            net.generation().is_some(),
            "written on the next tick, an advancing one"
        );
    }

    #[tokio::test]
    async fn a_report_is_dropped_only_while_the_lock_is_held() {
        // A report too deep to walk is dropped, but not by a process that lost the lock.
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-takeover",
            chain.clone(),
            FinalRepair::new(true).with_max_depth(300),
        )
        .await;
        net.report("mismatch:650").await;
        steal_lock(&net.store);
        let tip = Tip {
            height: 1000,
            hash: chain.hash_at(1000),
        };
        assert_eq!(
            net.f
                .repair()
                .step(&net.f.repair_ctx_for_tests(), &tip)
                .await,
            Step::LostLock
        );
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"));
    }

    #[tokio::test]
    async fn a_switch_whose_records_cannot_be_written_invalidates_nothing() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let net = Net::on(
            "testnet-repair-unwritten",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // The switch's records cannot be written for now: its reorg invalidates nothing.
        *net.store.fail_lock_writes_with.lock().unwrap() = Some("final_".to_string());
        chain.reorg_from(700, 0);
        for _ in 0..3 {
            assert!(!matches!(net.f.tick().await, Outcome::Reorg { .. }));
        }
        assert_eq!(net.index(800), Some(hash_at(800, 1)), "nothing invalidated");
        assert_eq!(net.suspect().await, None);
        // Once they can be written, the reorg runs, its request is there, and the walk
        // follows (after the settling above the switch's tip).
        *net.store.fail_lock_writes_with.lock().unwrap() = None;
        assert!(matches!(net.f.tick().await, Outcome::Reorg { .. }));
        assert!(net.suspect().await.is_some_and(|s| s.starts_with("reorg:")));
        chain.set_tip(1000 + SETTLE_BLOCKS);
        assert!(matches!(net.f.tick().await, Outcome::Advanced { .. }));
        net.walk(40).await;
        assert_eq!(net.result("reorg", "done"), 1);
        assert_eq!(net.perm_at(750), Some(Bytes::from(chain.msg(750))));
    }

    #[tokio::test]
    async fn a_reorg_stopped_at_an_index_hole_counts_as_a_chain_switch() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on("testnet-repair-hole", chain.clone(), FinalRepair::new(true)).await;
        net.store
            .data
            .lock()
            .unwrap()
            .remove(&index_key(&net.store.chain_prefix(), 950));
        chain.reorg_from(900, 3);
        assert!(matches!(
            net.f.tick().await,
            Outcome::Reorg { fork: 950, .. }
        ));
        assert_eq!(net.suspect().await.as_deref(), Some("reorg:950:1000"));
    }

    #[tokio::test]
    async fn the_retry_of_a_reorg_whose_refetch_failed_is_not_a_chain_switch() {
        let chain = Arc::new(FakeChain::new(1000));
        let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
        switch.bad_from = 998;
        let switch = Arc::new(switch);
        let net = Net::indexed(
            "testnet-repair-retry",
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        // A reorg of three blocks whose refetch fails once (before anything is invalidated).
        let s2 = switch.clone();
        *switch.hook.lock().unwrap() = Some((
            (998, 1000),
            Box::new(move || {
                *s2.bad_calls.lock().unwrap() = 1;
                s2.fail.store(true, Ordering::SeqCst);
            }),
        ));
        chain.reorg_from(998, 3);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        // The retry is the same reorg again, not a chain switch.
        let mut reorged = false;
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Reorg { fork: 997, .. }) {
                reorged = true;
                break;
            }
        }
        assert!(reorged);
        assert_eq!(crate::health::deep_reorg_count("testnet-repair-retry"), 0);
        assert_eq!(net.suspect().await, None);
    }

    #[tokio::test]
    async fn a_cache_or_pinned_read_error_ends_the_walk_and_keeps_the_report() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-read-errors",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:620").await;
        net.store.fail_checked_reads.store(true, Ordering::SeqCst);
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        net.store.fail_checked_reads.store(false, Ordering::SeqCst);
        net.pinned.fail.store(true, Ordering::SeqCst);
        net.f.repair().clear_cooldown();
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 2);
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"));
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }

    #[tokio::test]
    async fn a_reset_during_a_batch_does_not_put_the_walk_back() {
        let chain = Arc::new(FakeChain::new(1000));
        let switch = Arc::new(Switch::new(chain.clone(), chain.clone(), chain.clone()));
        let net = Net::indexed(
            "testnet-repair-reset",
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        let follower = Arc::downgrade(&net.f);
        *switch.hook.lock().unwrap() = Some((
            (801, 900),
            Box::new(move || {
                if let Some(f) = follower.upgrade() {
                    f.repair().reset("testnet-repair-reset");
                }
            }),
        ));
        net.report("mismatch:620").await;
        assert_eq!(net.f.tick().await, Outcome::Idle);
        assert!(net.f.repair().walking(), "first batch done");
        assert_eq!(net.f.tick().await, Outcome::Idle);
        assert!(!net.f.repair().walking(), "reset during the second batch");
        assert_eq!(net.result("mismatch", "aborted"), 1, "its end counted");
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"));
    }

    #[tokio::test]
    async fn fetched_final_blocks_stay_out_of_the_lru_with_repair() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-lru-writes",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // The backfill and the advance wrote final blocks: in the permanent tier, not the LRU.
        assert!(net.perm_at(600).is_some());
        assert_eq!(net.local.get(&net.perm_key("", 600)), None);
    }

    #[tokio::test]
    async fn a_second_answer_with_a_repeated_or_an_extra_block_does_not_confirm() {
        /// Answers the span fetch (the first call) with one block too many or with a block
        /// repeated in place of another, then honestly.
        #[derive(Clone, Copy, Debug)]
        enum Bend {
            Extra,
            Repeated,
            Missing,
            Reordered,
        }
        struct Bent {
            chain: Arc<FakeChain>,
            bend: Bend,
            calls: AtomicU64,
        }
        impl BlockSource for Bent {
            fn fetch(
                &self,
                body: Vec<u8>,
            ) -> BoxFuture<'static, anyhow::Result<crate::block_cache::UpstreamResponse>>
            {
                let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
                let req = BlockRangeRequest::parse(&body).expect("range");
                let mut frames = self.chain.frames_for(req.start, req.end);
                if first && frames.len() > 1 {
                    match self.bend {
                        Bend::Extra => frames.push(frames[frames.len() - 1].clone()),
                        Bend::Repeated => frames[0] = frames[1].clone(),
                        Bend::Missing => {
                            frames.remove(0);
                        }
                        Bend::Reordered => frames.swap(0, 1),
                    }
                }
                Box::pin(async move {
                    let mut all = Vec::new();
                    for f in frames {
                        all.extend_from_slice(&f);
                    }
                    let body = futures_util::stream::iter(vec![
                        Ok(UpFrame::Data(Bytes::from(all))),
                        Ok(UpFrame::Trailers(vec![(
                            "grpc-status".to_string(),
                            "0".to_string(),
                        )])),
                    ]);
                    Ok(crate::block_cache::UpstreamResponse {
                        status: 200,
                        headers: vec![],
                        body: Box::pin(body),
                    })
                })
            }
        }
        for bend in [Bend::Extra, Bend::Repeated, Bend::Missing, Bend::Reordered] {
            let network = format!("testnet-repair-bent-{bend:?}");
            let chain = Arc::new(FakeChain::new(1000));
            let net = Net::settle(
                Net::with_blocks(
                    &network,
                    chain.clone(),
                    Arc::new(FakeChainSource(chain.clone())),
                    Arc::new(Bent {
                        chain: chain.clone(),
                        bend,
                        calls: AtomicU64::new(0),
                    }),
                    FinalRepair::new(true),
                ),
                &[&chain],
            )
            .await;
            for h in 620..=621 {
                net.put_perm(h, block_msg(h, 1));
            }
            let writes = net.perm.writes.load(Ordering::SeqCst);
            net.report("mismatch:620").await;
            net.walk(20).await;
            assert_eq!(net.result("mismatch", "unconfirmed"), 1, "{bend:?}");
            assert_eq!(net.perm.writes.load(Ordering::SeqCst), writes);
            assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
        }
    }

    #[tokio::test]
    async fn many_stale_filtered_entries_are_deleted_in_bounded_commands() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on("testnet-repair-many", chain.clone(), FinalRepair::new(true)).await;
        for p in ["1", "2", "3", "4", "5", "6", "7"] {
            net.pools.note(p);
            for h in 601..=700 {
                net.perm.put(&net.perm_key(p, h), block_msg(h, 1));
            }
        }
        net.perm.del_sizes.lock().unwrap().clear();
        net.report("mismatch:650").await;
        net.walk(20).await;
        for p in ["1", "2", "3", "4", "5", "6", "7"] {
            for h in 601..=700 {
                assert_eq!(net.perm.get(&net.perm_key(p, h)), None, "{p} {h}");
            }
        }
        let dels = net.perm.del_sizes.lock().unwrap().clone();
        assert!(dels.iter().sum::<usize>() >= 700, "{dels:?}");
        assert!(dels.iter().all(|n| *n <= KEY_CHUNK), "{dels:?}");
    }

    #[tokio::test]
    async fn the_follower_never_replaces_or_deletes_a_final_cache_tier_block() {
        // Final blocks live in the cache tier: no permanent tier, or one that is a replica.
        for replica in [false, true] {
            let network = format!("testnet-repair-cache-tier-{replica}");
            let chain = Arc::new(FakeChain::new(1000));
            let store = Arc::new(MemStore::default());
            let perm = Arc::new(MemPermanent::default());
            perm.replica.store(replica, Ordering::SeqCst);
            let mut f = ChainFollower::new(
                store.clone(),
                Arc::new(FakeChainSource(chain.clone())),
                None,
                Arc::new(PoolKeys::default()),
                network.clone(),
            )
            .with_block_source(Arc::new(FakeLwd::new(chain.clone())))
            .with_final_repair(true);
            if replica {
                f = f.with_permanent(perm.clone(), 500);
            }
            let f = Arc::new(f);
            assert!(matches!(f.tick().await, Outcome::Cold { .. }));
            let prefix = store.key_prefix(store.epoch);
            // Correct final blocks in the cache tier; one the follower would write anyway.
            for h in [600, 850] {
                store.put(&block_key(&prefix, "", h), chain.msg(h));
            }
            store.put(
                &block_key(&prefix, "", 700),
                b"entry already there".to_vec(),
            );
            for _ in 0..12 {
                assert_eq!(f.tick().await, Outcome::Idle);
            }
            // The backfill wrote the index and, where none was, the blocks.
            assert_eq!(
                store.get(&index_key(&store.chain_prefix(), 600)),
                Some(Bytes::from(chain.hash_at(600)))
            );
            assert_eq!(
                store.get(&block_key(&prefix, "", 700)),
                Some(Bytes::from_static(b"entry already there")),
                "not replaced"
            );
            assert_eq!(
                store.get(&block_key(&prefix, "", 650)),
                Some(Bytes::from(chain.msg(650))),
                "written where none was"
            );
            // A chain switch's invalidation and refetch leave the final blocks.
            store.put(&block_key(&prefix, "", 950), chain.msg(950));
            chain.reorg_from(700, 4);
            assert!(matches!(f.tick().await, Outcome::Reorg { .. }));
            assert_eq!(
                store.get(&block_key(&prefix, "", 850)),
                Some(Bytes::from(block_msg(850, 0))),
                "final: left to the repair"
            );
            assert_eq!(
                store.get(&block_key(&prefix, "", 950)),
                Some(Bytes::from(chain.msg(950))),
                "not final: invalidated and refetched as before"
            );
        }
    }

    #[tokio::test]
    async fn a_pending_deep_report_does_not_take_a_chain_switch_out_of_reach() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let net = Net::on(
            "testnet-repair-deep-report",
            chain.clone(),
            FinalRepair::new(true).with_max_depth(400),
        )
        .await;
        // A report far deeper than the walk goes is pending when the chain switches back.
        net.report("mismatch:100").await;
        chain.reorg_from(700, 0);
        assert!(matches!(net.f.tick().await, Outcome::Reorg { .. }));
        assert_eq!(net.suspect().await.as_deref(), Some("reorg:799:1000"));
        chain.set_tip(1000 + SETTLE_BLOCKS);
        assert!(matches!(net.f.tick().await, Outcome::Advanced { .. }));
        net.walk(20).await;
        assert_eq!(net.perm_at(750), Some(Bytes::from(chain.msg(750))));
    }

    #[tokio::test]
    async fn a_final_entry_with_the_right_hash_and_another_parent_is_stale() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-parent",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(
            620,
            crate::block_cache::test_support::block_with(620, chain.hash_at(620), vec![0xee; 32]),
        );
        net.report("mismatch:620").await;
        net.walk(20).await;
        assert_eq!(net.perm_at(620), Some(Bytes::from(chain.msg(620))));
    }

    #[tokio::test]
    async fn a_failed_write_after_others_still_publishes_and_keeps_the_report() {
        struct FailingDelete(FakePinned);
        impl PinnedTier for FailingDelete {
            fn stale(&self, blocks: Vec<(u64, Vec<u8>)>) -> BoxFuture<'_, Option<PinnedStale>> {
                self.0.stale(blocks)
            }
            fn delete(&self, _found: PinnedStale) -> BoxFuture<'_, Option<bool>> {
                Box::pin(async { None })
            }
        }
        let chain = Arc::new(FakeChain::new(1000));
        let pinned = Arc::new(FailingDelete(FakePinned::default()));
        pinned.0.put(620, &hash_at(620, 1));
        let store = Arc::new(MemStore::default());
        let perm = Arc::new(MemPermanent::default());
        let local = Arc::new(LocalCache::new(1 << 20, "t".to_string()));
        let f = Arc::new(
            ChainFollower::new(
                store.clone(),
                Arc::new(FakeChainSource(chain.clone())),
                Some(local.clone()),
                Arc::new(PoolKeys::default()),
                "testnet-repair-failed-write".to_string(),
            )
            .with_permanent(perm.clone(), 500)
            .with_pinned(pinned.clone())
            .with_block_source(Arc::new(FakeLwd::new(chain.clone())))
            .with_final_repair(true),
        );
        let net = Net {
            network: "testnet-repair-failed-write".to_string(),
            store,
            perm,
            pinned: Arc::new(FakePinned::default()),
            pools: Arc::new(PoolKeys::default()),
            chain: chain.clone(),
            local,
            f,
        };
        let net = Net::settle(net, &[&chain]).await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:620").await;
        net.walk(20).await;
        // The permanent entry was replaced, then the pinned delete failed: the walk ended on
        // the error, the report stays, and the other processes are told all the same.
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(chain.msg(620))));
        assert!(net.generation().is_some());
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"));
    }

    #[tokio::test]
    async fn the_move_of_final_blocks_keeps_an_entry_already_there() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-promote",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // 905 becomes final with the next block; its cache copy is the chain's, the permanent
        // tier already has another entry there.
        let prefix = net.store.key_prefix(net.store.epoch);
        net.put_perm(905, b"entry already there".to_vec());
        assert!(net.store.get(&block_key(&prefix, "", 905)).is_some());
        chain.set_tip(1005);
        assert!(matches!(net.f.tick().await, Outcome::Advanced { .. }));
        assert_eq!(
            net.perm_at(905),
            Some(Bytes::from_static(b"entry already there"))
        );
        assert!(
            net.store.get(&block_key(&prefix, "", 905)).is_some(),
            "the cache copy stays"
        );
        assert_eq!(net.perm_at(904), Some(Bytes::from(chain.msg(904))), "moved");
    }

    #[tokio::test]
    async fn a_walk_over_heights_with_nothing_stored_ends_after_two_batches() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-empty",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // Nothing stored at 100..=400 (below the permanent floor; index entries and cached
        // blocks gone).
        let prefix = net.store.key_prefix(net.store.epoch);
        for h in 100..=400 {
            let mut data = net.store.data.lock().unwrap();
            data.remove(&index_key(&net.store.chain_prefix(), h));
            data.remove(&block_key(&prefix, "", h));
        }
        net.report("mismatch:350").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "done"), 1);
    }

    #[tokio::test]
    async fn a_write_chunk_failing_after_an_earlier_one_keeps_what_was_done() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-chunks",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // 7 filtered pools x 100 heights = 700 stale deletes: three commands; the second fails.
        let pools = ["1", "2", "3", "4", "5", "6", "7"];
        for p in pools {
            net.pools.note(p);
            for h in 601..=700 {
                net.perm.put(&net.perm_key(p, h), block_msg(h, 1));
            }
        }
        *net.perm.dels_before_failing.lock().unwrap() = Some(1);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        let left = pools
            .iter()
            .flat_map(|p| (601..=700).map(move |h| (*p, h)))
            .filter(|(p, h)| net.perm.get(&net.perm_key(p, *h)).is_some())
            .count();
        assert_eq!(
            left,
            700 - KEY_CHUNK,
            "the first command's keys are gone, no more"
        );
        assert_eq!(net.stale("permanent", "removed"), KEY_CHUNK as u64);
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"));
        assert!(net.generation().is_some(), "the other processes are told");
    }

    #[tokio::test]
    async fn a_final_cache_tier_block_stays_final_when_the_tip_goes_back() {
        // No permanent tier, or one that is a replica. A backend on a chain that left at 850
        // and is behind (tip 950) takes the index back: 875 was final against the tip
        // before, and stays so.
        for replica in [false, true] {
            let network = format!("testnet-repair-rollback-{replica}");
            let chain = Arc::new(FakeChain::new(1000));
            let store = Arc::new(MemStore::default());
            let perm = Arc::new(MemPermanent::default());
            perm.replica.store(true, Ordering::SeqCst);
            let mut f = ChainFollower::new(
                store.clone(),
                Arc::new(FakeChainSource(chain.clone())),
                None,
                Arc::new(PoolKeys::default()),
                network.clone(),
            )
            .with_block_source(Arc::new(FakeLwd::new(chain.clone())))
            .with_final_repair(true);
            if replica {
                f = f.with_permanent(perm.clone(), 500);
            }
            let f = Arc::new(f);
            assert!(matches!(f.tick().await, Outcome::Cold { .. }));
            for _ in 0..12 {
                assert_eq!(f.tick().await, Outcome::Idle);
            }
            let prefix = store.key_prefix(store.epoch);
            assert_eq!(
                store.get(&block_key(&prefix, "", 875)),
                Some(Bytes::from(chain.msg(875)))
            );
            chain.reorg_from(850, 5);
            chain.set_tip(950);
            assert!(matches!(f.tick().await, Outcome::Reorg { fork: 849, .. }));
            assert_eq!(
                store.get(&block_key(&prefix, "", 875)),
                Some(Bytes::from(block_msg(875, 0))),
                "not replaced by the refetch"
            );
            // A request path of a process started after the switch: told of the higher tip by the
            // switch record, it does not take 875 for a non-final entry.
            store.tip.forget_highest();
            let other = ChainFollower::new(
                store.clone(),
                Arc::new(FakeChainSource(chain.clone())),
                Some(Arc::new(LocalCache::new(1 << 20, network.clone()))),
                Arc::new(PoolKeys::default()),
                network.clone(),
            )
            .with_final_repair(true);
            let _ = other.tick().await;
            assert!(store.tip.highest() >= 1000, "{}", store.tip.highest());
        }
    }

    #[tokio::test]
    async fn the_retry_of_a_failed_reorg_onto_another_chain_is_a_chain_switch() {
        let chain = Arc::new(FakeChain::new(1000));
        let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
        switch.bad_from = 998;
        let switch = Arc::new(switch);
        let net = Net::indexed(
            "testnet-repair-retry-deep",
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        let s2 = switch.clone();
        *switch.hook.lock().unwrap() = Some((
            (998, 1000),
            Box::new(move || {
                *s2.bad_calls.lock().unwrap() = 1;
                s2.fail.store(true, Ordering::SeqCst);
            }),
        ));
        chain.reorg_from(998, 3);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        // Before the retry the backend moved to a chain that left at 700.
        chain.reorg_from(700, 6);
        let mut switched = false;
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                switched = true;
                break;
            }
        }
        assert!(switched);
        assert_eq!(
            crate::health::deep_reorg_count("testnet-repair-retry-deep"),
            1
        );
        assert!(net.suspect().await.is_some_and(|s| s.starts_with("reorg:")));
    }

    #[tokio::test]
    async fn a_failed_refetch_leaves_no_hole_after_losing_the_lead() {
        let chain = Arc::new(FakeChain::new(1000));
        let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
        switch.bad_from = 998;
        let switch = Arc::new(switch);
        let net = Net::indexed(
            "testnet-repair-retry-lost",
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        let s2 = switch.clone();
        *switch.hook.lock().unwrap() = Some((
            (998, 1000),
            Box::new(move || {
                *s2.bad_calls.lock().unwrap() = 1;
                s2.fail.store(true, Ordering::SeqCst);
            }),
        ));
        chain.reorg_from(998, 3);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        // The refetch is made before anything is invalidated: its failure leaves no hole.
        assert!(net.index(998).is_some(), "nothing invalidated");
        // Another process leads for a while: this one lost the lead.
        steal_lock(&net.store);
        assert_eq!(net.f.tick().await, Outcome::Follower);
        net.store
            .locks
            .lock()
            .unwrap()
            .remove(&lock_key(&net.store.chain_prefix()));
        // Leading again, it meets no hole: a plain reorg, not a chain switch.
        let mut reorged = false;
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                reorged = true;
                break;
            }
        }
        assert!(reorged);
        assert_eq!(
            crate::health::deep_reorg_count("testnet-repair-retry-lost"),
            0
        );
    }

    /// A reorg of three blocks whose block write fails once after the invalidation: a hole
    /// at 998..=1000.
    async fn a_reorg_whose_block_write_failed(network: &str) -> (Net, Arc<FakeChain>, Arc<Switch>) {
        let chain = Arc::new(FakeChain::new(1000));
        let bad = Arc::new(FakeChain::new(1000));
        bad.reorg_from(997, 5);
        let mut switch = Switch::new(chain.clone(), chain.clone(), bad);
        switch.bad_from = 998;
        let switch = Arc::new(switch);
        let net = Net::indexed(
            network,
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        *net.store.fail_fenced_write_once.lock().unwrap() = Some("index:998".to_string());
        chain.reorg_from(998, 3);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        assert!(net.index(998).is_none(), "invalidated, not rewritten");
        (net, chain, switch)
    }

    #[tokio::test]
    async fn the_retry_of_a_reorg_whose_block_write_failed_meets_its_hole() {
        let network = "testnet-repair-retry-write";
        let (net, _chain, _switch) = a_reorg_whose_block_write_failed(network).await;
        let mut reorged = None;
        for _ in 0..3 {
            if let Outcome::Reorg { fork, .. } = net.f.tick().await {
                reorged = Some(fork);
                break;
            }
        }
        assert_eq!(reorged, Some(997));
        assert_eq!(net.index(998), Some(hash_at(998, 3)));
        assert_eq!(crate::health::deep_reorg_count(network), 0);
    }

    #[tokio::test]
    async fn the_retry_of_a_reorg_whose_block_write_failed_checks_its_refetch_link() {
        let network = "testnet-repair-retry-write-unlinked";
        let (net, _chain, switch) = a_reorg_whose_block_write_failed(network).await;
        // The retry's refetch is answered from a chain that does not link to 997.
        let s2 = switch.clone();
        *switch.hook.lock().unwrap() = Some((
            (998, 1000),
            Box::new(move || *s2.bad_calls.lock().unwrap() = 1),
        ));
        let before = crate::health::chain_reorg_unlinked_count(network);
        match net.f.tick().await {
            Outcome::Error(e) => assert!(e.contains("does not link"), "{e}"),
            o => panic!("expected an error, got {o:?}"),
        }
        assert_eq!(
            crate::health::chain_reorg_unlinked_count(network),
            before + 1
        );
        assert!(net.index(998).is_none());
        let mut reorged = None;
        for _ in 0..3 {
            if let Outcome::Reorg { fork, .. } = net.f.tick().await {
                reorged = Some(fork);
                break;
            }
        }
        assert_eq!(reorged, Some(997));
        assert_eq!(net.index(998), Some(hash_at(998, 3)));
    }

    #[tokio::test]
    async fn a_hole_left_by_a_failed_block_write_is_a_chain_switch_after_losing_the_lead() {
        let network = "testnet-repair-retry-write-lost";
        let (net, _chain, _switch) = a_reorg_whose_block_write_failed(network).await;
        steal_lock(&net.store);
        assert_eq!(net.f.tick().await, Outcome::Follower);
        net.store
            .locks
            .lock()
            .unwrap()
            .remove(&lock_key(&net.store.chain_prefix()));
        let mut reorged = false;
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                reorged = true;
                break;
            }
        }
        assert!(reorged);
        assert_eq!(crate::health::deep_reorg_count(network), 1);
    }

    #[tokio::test]
    async fn a_switch_record_that_failed_once_is_written() {
        let chain = Arc::new(FakeChain::new(1000));
        chain.reorg_from(700, 1);
        let net = Net::on(
            "testnet-repair-switch-once",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        *net.store.fail_lock_write_once.lock().unwrap() = Some("final_switch".to_string());
        chain.reorg_from(700, 0);
        // The failed write fails the tick before anything is invalidated; its retry writes it.
        let mut reorged = false;
        for _ in 0..4 {
            if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                reorged = true;
                break;
            }
        }
        assert!(reorged);
        assert_eq!(
            net.store
                .lock_holder(switch_key(&net.store.chain_prefix()))
                .await
                .flatten()
                .as_deref(),
            Some("1000")
        );
    }

    #[tokio::test]
    async fn a_failed_index_read_in_a_walk_back_is_not_a_chain_switch() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-walk-back-read",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        chain.reorg_from(1000, 3);
        net.store.fail_checked_reads.store(true, Ordering::SeqCst);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        net.store.fail_checked_reads.store(false, Ordering::SeqCst);
        let mut reorged = false;
        for _ in 0..3 {
            if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                reorged = true;
                break;
            }
        }
        assert!(reorged);
        assert_eq!(
            crate::health::deep_reorg_count("testnet-repair-walk-back-read"),
            0
        );
        assert_eq!(net.suspect().await, None);
    }

    #[tokio::test]
    async fn a_generation_owed_by_a_leader_that_is_gone_is_published_by_the_next() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on("testnet-repair-owed", chain.clone(), FinalRepair::new(true)).await;
        // A leader recorded that it owes generation "g1" and is gone.
        assert_eq!(
            net.store
                .set_nx_px(
                    owed_key(&net.store.chain_prefix()),
                    "g1".to_string(),
                    60_000
                )
                .await,
            Some(true)
        );
        assert_eq!(net.f.tick().await, Outcome::Idle);
        let published = net.generation().expect("published");
        assert_ne!(published, Bytes::from_static(b"g1"), "a new value");
        assert_eq!(
            net.store
                .lock_holder(owed_key(&net.store.chain_prefix()))
                .await,
            Some(None),
            "released"
        );
    }

    #[tokio::test]
    async fn a_cache_delete_chunk_failing_after_an_earlier_one_keeps_what_was_done() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-cache-chunks",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let prefix = net.store.key_prefix(net.store.epoch);
        let pools = ["1", "2", "3", "4", "5", "6", "7"];
        for p in pools {
            net.pools.note(p);
            for h in 601..=700 {
                net.store.put(&block_key(&prefix, p, h), block_msg(h, 1));
            }
        }
        *net.store.fenced_dels_before_failing.lock().unwrap() = Some(1);
        let before = net.store.fenced_dels.load(Ordering::SeqCst);
        net.report("mismatch:650").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert_eq!(
            net.store.fenced_dels.load(Ordering::SeqCst) - before,
            2,
            "no command after the one that failed"
        );
        let left = pools
            .iter()
            .flat_map(|p| (601..=700).map(move |h| (*p, h)))
            .filter(|(p, h)| net.store.get(&block_key(&prefix, p, *h)).is_some())
            .count();
        assert_eq!(left, 700 - KEY_CHUNK);
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:650"));
        assert!(net.generation().is_some(), "the other processes are told");
    }

    #[tokio::test]
    async fn a_tip_the_backend_claims_does_not_move_the_finality_mark() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-claimed-tip",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        chain.reorg_from(700, 7);
        chain.set_tip(1_000_000_000);
        assert!(matches!(net.f.tick().await, Outcome::Reorg { .. }));
        let highest = net.store.tip.highest();
        assert!(highest <= 1_100, "{highest}");
        let recorded: u64 = net
            .store
            .lock_holder(switch_key(&net.store.chain_prefix()))
            .await
            .flatten()
            .unwrap()
            .parse()
            .unwrap();
        assert!(recorded <= 1_100, "{recorded}");
        // Once the index is past the switch's tip, the walk starts.
        chain.set_tip(1_110);
        let mut started = false;
        for _ in 0..10 {
            let _ = net.f.tick().await;
            if net.f.repair().walking() || net.result("reorg", "started") > 0 {
                started = true;
                break;
            }
        }
        assert!(started);
    }

    #[tokio::test]
    async fn without_repair_a_failed_index_read_is_no_chain_switch_alert() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-off-read",
            chain.clone(),
            FinalRepair::new(false),
        )
        .await;
        chain.reorg_from(1000, 3);
        net.store.fail_checked_reads.store(true, Ordering::SeqCst);
        let _ = net.f.tick().await;
        assert_eq!(
            crate::health::deep_reorg_count("testnet-repair-off-read"),
            0
        );
    }

    #[tokio::test]
    async fn a_tick_cut_off_during_an_applied_delete_still_owes_a_generation() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-cut-off",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let prefix = net.store.key_prefix(net.store.epoch);
        net.store
            .put(&block_key(&prefix, "", 620), block_msg(620, 1));
        net.report("mismatch:620").await;
        *net.store.fenced_del_delay.lock().unwrap() = Some(Duration::from_secs(5));
        let mut cut = false;
        for _ in 0..10 {
            if tokio::time::timeout(Duration::from_millis(500), net.f.tick())
                .await
                .is_err()
            {
                cut = true;
                break;
            }
        }
        assert!(cut, "the tick with the delete was cut off");
        assert_eq!(net.store.get(&block_key(&prefix, "", 620)), None, "applied");
        assert_eq!(net.generation(), None);
        *net.store.fenced_del_delay.lock().unwrap() = None;
        let _ = net.f.tick().await;
        assert!(net.generation().is_some(), "published on a later tick");
        assert_eq!(
            net.result("mismatch", "aborted"),
            1,
            "the cut-off walk's end counted"
        );
    }

    #[tokio::test]
    async fn a_first_read_after_a_failed_one_clears_the_lru() {
        let chain = Arc::new(FakeChain::new(1000));
        let leader = Net::on(
            "testnet-repair-first-read",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let other_local = Arc::new(LocalCache::new(1 << 20, "t".to_string()));
        let other = ChainFollower::new(
            leader.store.clone(),
            Arc::new(FakeChainSource(chain.clone())),
            Some(other_local.clone()),
            Arc::new(PoolKeys::default()),
            leader.network.clone(),
        )
        .with_final_repair(true);
        // The first read fails; meanwhile the LRU fills.
        leader
            .store
            .fail_checked_reads
            .store(true, Ordering::SeqCst);
        assert_eq!(other.tick().await, Outcome::Follower);
        leader
            .store
            .fail_checked_reads
            .store(false, Ordering::SeqCst);
        other_local.insert("filled meanwhile".to_string(), Bytes::from_static(b"x"));
        for _ in 0..GENERATION_POLL_EVERY {
            assert_eq!(other.tick().await, Outcome::Follower);
        }
        assert_eq!(other_local.get("filled meanwhile"), None, "cleared");
    }

    #[tokio::test]
    async fn a_lock_lost_between_two_permanent_writes_stops_the_second() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-lost-between",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        let pools = ["1", "2", "3", "4", "5", "6", "7"];
        for p in pools {
            net.pools.note(p);
            for h in 601..=700 {
                net.perm.put(&net.perm_key(p, h), block_msg(h, 1));
            }
        }
        let store = net.store.clone();
        *net.perm.after_del.lock().unwrap() = Some(Box::new(move || steal_lock(&store)));
        net.perm.del_sizes.lock().unwrap().clear();
        net.report("mismatch:650").await;
        for _ in 0..10 {
            if net.f.tick().await == Outcome::Follower {
                break;
            }
        }
        assert_eq!(net.result("mismatch", "lost_lock"), 1);
        assert_eq!(
            net.perm.del_sizes.lock().unwrap().len(),
            1,
            "one command, no more"
        );
    }

    #[tokio::test]
    async fn without_a_second_source_nothing_is_confirmed() {
        let chain = Arc::new(FakeChain::new(1000));
        let store = Arc::new(MemStore::default());
        let perm = Arc::new(MemPermanent::default());
        let f = Arc::new(
            ChainFollower::new(
                store.clone(),
                Arc::new(FakeChainSource(chain.clone())),
                None,
                Arc::new(PoolKeys::default()),
                "testnet-repair-no-second".to_string(),
            )
            .with_permanent(perm.clone(), 500)
            .with_final_repair(true),
        );
        let net = Net {
            network: "testnet-repair-no-second".to_string(),
            store,
            perm,
            pinned: Arc::new(FakePinned::default()),
            pools: Arc::new(PoolKeys::default()),
            chain: chain.clone(),
            local: Arc::new(LocalCache::new(1 << 20, "t".to_string())),
            f,
        };
        let net = Net::settle(net, &[&chain]).await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:620").await;
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "unconfirmed"), 1);
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }

    #[tokio::test]
    async fn the_retry_of_a_deep_switch_keeps_it_a_switch() {
        // A fork 151 below the old tip, found by the walk-back (deep by depth), new tip 1015.
        // First the refetch fails once; then, in another run, the tip write fails once. The
        // retry still counts as that switch: its tip record is the new tip, and no walk starts
        // before 10 blocks above it.
        for refetch_fails in [true, false] {
            let network = format!("testnet-repair-retry-switch-{refetch_fails}");
            let chain = Arc::new(FakeChain::new(1000));
            let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
            switch.bad_from = 850;
            let switch = Arc::new(switch);
            let net = Net::indexed(
                &network,
                chain.clone(),
                &[&chain],
                switch.clone(),
                FinalRepair::new(true),
            )
            .await;
            if refetch_fails {
                let s2 = switch.clone();
                *switch.hook.lock().unwrap() = Some((
                    (850, 1015),
                    Box::new(move || {
                        *s2.bad_calls.lock().unwrap() = 1;
                        s2.fail.store(true, Ordering::SeqCst);
                    }),
                ));
            } else {
                *net.store.fail_fenced_write_once.lock().unwrap() =
                    Some("chain:v1:tip".to_string());
            }
            chain.reorg_from(850, 3);
            chain.set_tip(1015);
            assert!(matches!(net.f.tick().await, Outcome::Error(_)), "{network}");
            if !refetch_fails {
                // The blocks were written before the tip write failed: the switch's tip is
                // raised already, for whichever process takes the retry.
                assert_eq!(
                    net.store
                        .lock_holder(switch_key(&net.store.chain_prefix()))
                        .await
                        .flatten()
                        .as_deref(),
                    Some("1015"),
                    "{network}"
                );
            }
            let mut done = false;
            for _ in 0..3 {
                if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                    done = true;
                    break;
                }
            }
            assert!(done, "{network}");
            assert_eq!(
                net.store
                    .lock_holder(switch_key(&net.store.chain_prefix()))
                    .await
                    .flatten()
                    .as_deref(),
                Some("1015"),
                "{network}"
            );
            assert!(net.suspect().await.is_some_and(|s| s.starts_with("reorg:")));
            for _ in 0..3 {
                let _ = net.f.tick().await;
                assert!(!net.f.repair().walking(), "{network}");
            }
        }
        // The tip write fails and another process takes the retry: it knows the new tip from
        // the record, and starts no walk before 10 blocks above it.
        let network = "testnet-repair-retry-switch-other";
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(network, chain.clone(), FinalRepair::new(true)).await;
        *net.store.fail_fenced_write_once.lock().unwrap() = Some("chain:v1:tip".to_string());
        chain.reorg_from(850, 3);
        chain.set_tip(1015);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        let other = ChainFollower::new(
            net.store.clone(),
            Arc::new(FakeChainSource(chain.clone())),
            None,
            Arc::new(PoolKeys::default()),
            network.to_string(),
        )
        .with_permanent(net.perm.clone(), 500)
        .with_block_source(Arc::new(FakeLwd::new(chain.clone())))
        .with_final_repair(true);
        let mut led = false;
        for _ in 0..4 {
            let _ = other.tick().await;
            led |= other.is_leader();
            assert!(!other.repair().walking());
        }
        assert!(led, "the other process took the lead");
        assert_eq!(
            net.store
                .lock_holder(switch_key(&net.store.chain_prefix()))
                .await
                .flatten()
                .as_deref(),
            Some("1015")
        );
    }

    #[tokio::test]
    async fn a_cold_start_on_a_claimed_tip_without_its_block_indexes_nothing() {
        let chain = Arc::new(FakeChain::new(990));
        let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
        switch.bad_from = 990;
        let switch = Arc::new(switch);
        let s2 = switch.clone();
        *switch.hook.lock().unwrap() = Some((
            (990, 990),
            Box::new(move || {
                *s2.bad_calls.lock().unwrap() = 1;
                s2.empty.store(true, Ordering::SeqCst);
            }),
        ));
        let net = Net::new(
            "testnet-repair-cold-claim",
            chain.clone(),
            switch,
            FinalRepair::new(true),
        );
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        assert_eq!(net.store.tip.highest(), 0);
    }

    #[tokio::test]
    async fn an_empty_refetch_does_not_take_the_backends_tip_claim() {
        let chain = Arc::new(FakeChain::new(1000));
        let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
        switch.bad_from = 800;
        let switch = Arc::new(switch);
        let net = Net::indexed(
            "testnet-repair-empty-refetch",
            chain.clone(),
            &[&chain],
            switch.clone(),
            FinalRepair::new(true),
        )
        .await;
        let s2 = switch.clone();
        *switch.hook.lock().unwrap() = Some((
            (800, 1099),
            Box::new(move || {
                *s2.bad_calls.lock().unwrap() = 1;
                s2.empty.store(true, Ordering::SeqCst);
            }),
        ));
        chain.reorg_from(700, 7);
        chain.set_tip(1_000_000_000);
        assert!(matches!(net.f.tick().await, Outcome::Error(_)));
        assert!(
            net.store.tip.highest() <= 1_000,
            "{}",
            net.store.tip.highest()
        );
        let recorded = net
            .store
            .lock_holder(switch_key(&net.store.chain_prefix()))
            .await
            .flatten();
        assert!(
            recorded
                .as_deref()
                .is_none_or(|r| r.parse::<u64>().unwrap() <= 1_000),
            "{recorded:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_finished_or_failed_walk_waits_out_the_cooldown() {
        // After a finished walk, after a store error and after an unconfirmed batch: a report
        // starts no walk while the cooldown runs, and one once it is over.
        for end in ["done", "store_error", "blocked_disagreement"] {
            let network = format!("testnet-repair-cooldown-{end}");
            let chain = Arc::new(FakeChain::new(1000));
            let bad = Arc::new(FakeChain::new(1000));
            bad.reorg_from(500, 9);
            // The request path's source answers from another chain while
            // `blocked_disagreement` is wanted.
            let pool = Arc::new(Pool {
                instances: vec![Arc::new(FakeLwd::new(if end == "blocked_disagreement" {
                    bad.clone()
                } else {
                    chain.clone()
                }))],
                calls: AtomicU64::new(0),
            });
            let net = Net::settle(
                Net::with_blocks(
                    &network,
                    chain.clone(),
                    Arc::new(FakeChainSource(chain.clone())),
                    pool,
                    FinalRepair::new(true),
                ),
                &[&chain],
            )
            .await;
            net.put_perm(620, block_msg(620, 1));
            if end == "store_error" {
                net.store.fail_checked_reads.store(true, Ordering::SeqCst);
            }
            net.report("mismatch:620").await;
            net.walk(20).await;
            assert_eq!(net.result("mismatch", end), 1, "{end}");
            net.store.fail_checked_reads.store(false, Ordering::SeqCst);
            assert!(net.f.repair().cooling_down(), "{end}");
            if net.suspect().await.is_none() {
                net.put_perm(630, block_msg(630, 1));
                net.report("mismatch:630").await;
            }
            // Ticking every 2 s (the lock stays held): no walk until the cooldown is over.
            let started = net.result("mismatch", "started");
            let step = Duration::from_secs(2);
            let mut waited = Duration::ZERO;
            while waited + step < SUSPECT_COOLDOWN {
                tokio::time::advance(step).await;
                waited += step;
                assert_eq!(net.f.tick().await, Outcome::Idle, "{end}");
                assert_eq!(
                    net.result("mismatch", "started"),
                    started,
                    "{end} at {waited:?}"
                );
            }
            tokio::time::advance(step).await;
            assert_eq!(net.f.tick().await, Outcome::Idle);
            assert_eq!(
                net.result("mismatch", "started"),
                started + 1,
                "{end}: over"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_remembered_switch_tip_expires_with_its_record() {
        let repair = FinalRepair::new(true);
        repair.remember_switch_tip(1000);
        assert_eq!(repair.remembered_switch_tip(), Some(1000));
        tokio::time::advance(Duration::from_secs(SWITCH_TTL_SECS + 1)).await;
        assert_eq!(repair.remembered_switch_tip(), None);
    }

    #[tokio::test]
    async fn the_retry_of_a_shallow_reorg_after_a_new_block_is_not_a_chain_switch() {
        for repair in [true, false] {
            let network = format!("testnet-repair-retry-moved-{repair}");
            let chain = Arc::new(FakeChain::new(1000));
            let mut switch = Switch::new(chain.clone(), chain.clone(), chain.clone());
            switch.bad_from = 998;
            let switch = Arc::new(switch);
            let net = Net::indexed(
                &network,
                chain.clone(),
                &[&chain],
                switch.clone(),
                FinalRepair::new(repair),
            )
            .await;
            let s2 = switch.clone();
            *switch.hook.lock().unwrap() = Some((
                (998, 1000),
                Box::new(move || {
                    *s2.bad_calls.lock().unwrap() = 1;
                    s2.fail.store(true, Ordering::SeqCst);
                }),
            ));
            chain.reorg_from(998, 3);
            assert!(matches!(net.f.tick().await, Outcome::Error(_)), "{network}");
            // A block arrives before the retry.
            chain.set_tip(1001);
            let mut reorged = false;
            for _ in 0..3 {
                if matches!(net.f.tick().await, Outcome::Reorg { .. }) {
                    reorged = true;
                    break;
                }
            }
            assert!(reorged, "{network}");
            assert_eq!(crate::health::deep_reorg_count(&network), 0, "{network}");
            assert_eq!(net.suspect().await, None, "{network}");
        }
    }

    #[tokio::test]
    async fn the_compared_pool_filters_move_on_from_walk_to_walk() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-pool-window",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        // Twenty filters seen: the first walk's window cannot hold them all.
        for p in 100..120 {
            net.pools.note(&p.to_string());
        }
        let mut compared = BTreeSet::new();
        for round in 0..4 {
            net.perm.mgets.lock().unwrap().clear();
            net.f.repair().clear_cooldown();
            net.report(&format!("mismatch:{}", 650 + round)).await;
            net.walk(20).await;
            for keys in net.perm.mgets.lock().unwrap().iter() {
                for k in keys {
                    compared.insert(k.rsplit_once(':').unwrap().0.to_string());
                }
            }
        }
        for p in 100..120 {
            assert!(
                compared.contains(&format!("perm:{}:block:v1:{p}", net.network)),
                "{p} compared in one of the walks"
            );
        }
    }

    #[tokio::test]
    async fn an_epoch_the_store_does_not_confirm_ends_the_walk() {
        let chain = Arc::new(FakeChain::new(1000));
        let net = Net::on(
            "testnet-repair-epoch",
            chain.clone(),
            FinalRepair::new(true),
        )
        .await;
        net.put_perm(620, block_msg(620, 1));
        net.report("mismatch:620").await;
        net.store.epoch_moved.store(true, Ordering::SeqCst);
        net.walk(20).await;
        assert_eq!(net.result("mismatch", "store_error"), 1);
        assert_eq!(net.suspect().await.as_deref(), Some("mismatch:620"));
        assert_eq!(net.perm_at(620), Some(Bytes::from(block_msg(620, 1))));
    }
}
