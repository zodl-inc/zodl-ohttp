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

//! How a lightwalletd call reaches an instance, and its one retry.
//!
//! Every call to the gateway's own lightwalletd (`LWD_ADDR`) goes through [`request`]:
//!
//! - **Connect timeout** (`LWD_CONNECT_TIMEOUT_MS`, default 2000): a connection that is not
//!   established in time is a connect error. An instance whose network is cut drops the SYN
//!   instead of refusing it, and without a bound the call waited for its whole deadline.
//! - **Instances** (`LWD_ENDPOINTS`, optional): a `host:port` name that resolves to one address
//!   per lightwalletd instance (for example a headless service). The gateway resolves it (again
//!   after [`RESOLVE_EVERY`]) and sends each call to one of the addresses at random (unless the
//!   tip-aware choice narrows it, below), skipping an
//!   address whose last attempt failed less than [`EJECT_FOR`] ago (unless every address did).
//!   `LWD_ADDR` stays the logical name (logs, the chain follower's namespace); it is used as before
//!   when `LWD_ENDPOINTS` is unset or has not resolved yet. Without it, a retry is a new
//!   connection to `LWD_ADDR`, which a load-balanced address may or may not send elsewhere.
//! - **One instance on purpose** ([`request_at`]): a call to one given address only, with no
//!   instance choice, no retry, no hedge, no ejection of the address and no `/healthz`
//!   outcome; not counted in flight, no answered tip, and its answer does not raise the
//!   instance's known tip (the final-entry repair asks every instance the same question this
//!   way).
//! - **One deadline**: the call's head deadline is fixed before the instance list is resolved and
//!   covers the resolution and every attempt, so a slow resolution never extends it.
//! - **One retry**:
//!   - after a connect error, for every call (no byte of the request reached lightwalletd, so
//!     nothing can run twice, `SendTransaction` included);
//!   - after an error that says the request was not written to the connection
//!     ([`RequestError::not_written`]: the HTTP client got the request back unsent, or the
//!     connection was closed between its handshake and the request), for every call as well;
//!   - for an idempotent call (every `CompactTxStreamer` RPC except `SendTransaction`) also after
//!     any other transport error. A `SendTransaction` that may have been written is never sent
//!     twice by the gateway: every error that does not prove the opposite fails it.
//! - **Hedged reads**: an idempotent read whose response head has not arrived after the hedge
//!   delay (`LWD_HEDGE_DELAY_MS`, default half of the head deadline) is sent a second time to a
//!   *different* instance of `LWD_ENDPOINTS` (none: no hedge; which one, and when none is sent
//!   although another instance exists: the tip-aware choice below), while the first attempt keeps
//!   running. The first head wins; both share the call's
//!   whole head deadline, so a read that is merely slow is no longer cut at half of it. The
//!   other attempt is not cancelled (a cancelled call makes lightwalletd cancel the node RPC
//!   behind it, which can cost the node an RPC slot): it runs to its end in a task of its own
//!   and its answer is discarded ([`detach_loser`]), unless as many detached attempts as
//!   `LWD_HEDGE_MAX_INFLIGHT` are running already (then it is cancelled, as before), or its
//!   request was not given to a connection yet (then it is dropped: nothing was sent). The
//!   loser is not a failure (not a timeout, not a failed call, no pool replacement); an
//!   attempt that fails is settled as failed even when the other one then answers. An instance
//!   that loses two hedges in a row, without a response head from it in between, is skipped for
//!   [`EJECT_FOR`] at that and each further loss (`event="loser_skipped"`), so one that accepts
//!   calls and never answers leaves the rotation. Never hedged:
//!   `SendTransaction` and any path that is not a `CompactTxStreamer` read, heavy calls
//!   (`enforcement::is_heavy_lwd_call`: long block ranges, transactions, transparent-address
//!   and subtree queries), `GetMempoolStream` and the transparent-address RPCs, and calls to
//!   other backends. Two bounds: a hedge takes a permit of its own (`LWD_HEDGE_MAX_INFLIGHT`,
//!   default an eighth of `MAX_INFLIGHT_LWD`, at most 16), taken when the hedge is sent and
//!   held until the race ends (also while the first attempt still runs after the hedge
//!   failed; a read that is not hedged holds none), and the rate cap ([`HedgeRate`]): six
//!   hedges a minute are always allowed, above that hedges stay at most one in ten of the
//!   hedgeable reads of the last minute. Hedges are
//!   not counted in `MAX_INFLIGHT_LWD` (the caller's permit covers the attempt whose answer
//!   it gets), nor are detached losers, which hold a permit of a second set of the same size
//!   and none of the caller's: hedging adds at most `LWD_HEDGE_MAX_INFLIGHT` hedges in flight
//!   plus as many detached losers to the concurrent lightwalletd calls, and 10 % more
//!   calls plus at most six a minute. Counted in `ohttp_lwd_hedges_total`.
//!
//!   Every attempt cut by the call's deadline while the call still waits for it counts in
//!   `ohttp_lwd_timeouts_total`, also when another attempt answers afterwards. A detached
//!   loser cut by that deadline does not (the call has its answer): it counts as
//!   `ohttp_lwd_hedges_total{event="loser_expired"}`.
//!
//!   The retry goes to another instance when `LWD_ENDPOINTS` has one, always on a new connection.
//!   Only the phase up to the response head is retried: a call that fails after its head arrived
//!   is not (part of the answer may already be on its way to the client).
//! - **Tip-aware choice** (`LWD_TIP_AWARE`, default on; `LWD_TIP_POLL_MS`, default 250;
//!   `LWD_TIP_READ_SLACK_BLOCKS`, default 1): instances may publish a new tip at different
//!   times, and the chain follower's tip moves with the first one. A read that names a height
//!   at or just above it, sent to an instance that does not have that height yet, waits and
//!   fails or is rescued by the hedge; an answer without a chain position from such an
//!   instance may be cached for the whole block. So every `LWD_TIP_POLL_MS`, and once more as
//!   soon as the chain tip the process knows changes (after the round in flight, if any;
//!   [`poll_tips_now`]), each resolved address is sent a `GetLatestBlock` ([`poll_tips`]; not
//!   while the name resolves to one address, and then no tip is kept) and the height it
//!   answers is kept as its known tip, for three poll intervals (at least 5 s,
//!   [`tip_max_age`]) after the poll was sent. Between polls, an answer that names a block the
//!   instance has (a `GetLatestBlock`, a block of `GetBlock` or `GetBlockRange`, the chain
//!   follower's fetches of a new tip and its blocks among them) raises that instance's known
//!   tip to it once the answer is read ([`TipWitness`]): only a tip a poll established and
//!   that has not aged out, without extending its age, never above what a poll sent after the
//!   answer's head came found; a tip is never lowered or made known that way. Among the instances that
//!   did not fail recently:
//!   - a read that names a height ([`need_of`]: a block, a block range's higher end, a tree
//!     state by height) goes to one known to have it, else to one with the highest known tip;
//!     its retry goes to another one known to have it, else to the other one with the highest
//!     known tip, and so does its hedge, except when the first attempt is at the only
//!     instance known to have the height: then the hedge goes to the other one with the
//!     highest known tip only when that tip is at most `LWD_TIP_READ_SLACK_BLOCKS` below the
//!     height and the read has one answer (not a block range, whose stream would fail at its
//!     top): it may have the block by now, and an error head from it does not win the race.
//!     No hedge is sent otherwise (decided once, on the tips known when the hedge delay ends),
//!     unless the latest poll of the first attempt's instance failed (it may hang): then the
//!     hedge goes to the other one with the highest known tip as for any read;
//!   - `GetLightdInfo` and `GetLatestTreeState`, whose answer the cache keeps only at the tip
//!     of its key, go to one known to be at the chain tip the process knows
//!     ([`note_chain_tip`]), else to one above it, on every attempt; when none is (or that tip
//!     is not known or stale), as the reads below;
//!   - a read of the tip, or of an answer that reflects the instance's tip (`GetLatestBlock`,
//!     `GetSubtreeRoots`, the transparent-address queries), goes to one
//!     whose known tip is at most `LWD_TIP_READ_SLACK_BLOCKS` below the highest known tip, so
//!     that the instance that is ahead after a new block does not take all of them; its retry
//!     and, where the read is hedged (`GetSubtreeRoots` and the transparent-address queries
//!     never are), its hedge go to another one within that slack of the highest other known
//!     tip (an instance behind gives an older answer instead of a failure; such an answer is
//!     not cached);
//!   - other reads go at random as before; their hedge and retry to the other instance with
//!     the highest known tip;
//!   - calls that are not reads (`SendTransaction`) keep the random choice on every attempt.
//!
//!   Where the tips leave more than one instance, the one with fewer attempts in flight
//!   (waiting for their response head; not the mempool long poll) of two drawn at random
//!   takes the read ([`two_choices`]).
//!   An instance whose tip is not known is left out of the choices the tips narrow once
//!   another one's is known (the first attempt of a read that needs no height, and calls that
//!   are not reads, still go to any instance); with no known tip the choice is random, as with
//!   the switch off. Only the request and the instances' state
//!   decide: nothing about the client. The answer carries the answering instance's known tip,
//!   the lower of the ones known when its attempt was sent and when its head came
//!   ([`AnsweredTip`]), and the per-request cache does not keep an answer without a chain
//!   position from an instance below the tip of its cache key (`rpc_cache::store`), also when
//!   it was chosen within the slack. With `LWD_TIP_AWARE` on, a fixed `LWD_HEDGE_DELAY_MS`
//!   below `LWD_TIP_POLL_MS` is refused at startup ([`Settings::checked`]). Metrics
//!   `ohttp_lwd_tip_picks_total`, `ohttp_lwd_tip_polls_total`, `ohttp_lwd_tip_learned_total`,
//!   `ohttp_lwd_backend_tip_lag_blocks`, `ohttp_lwd_hedges_total{event="below_ignored"}`.
//! - **Outcome** of every call to the own lightwalletd (after the retry) goes to the `/healthz`
//!   error window (`health::record_lwd_call`). For the reads whose head may take long
//!   (`GetMempoolStream`, the transparent-address RPCs) only connect and transport errors count
//!   there and eject an instance: a head that is merely late is not a lightwalletd failure.

use axum::body::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::Full;
use hyper::Request;
use hyper_util::client::legacy::{
    connect::{capture_connection, CaptureConnection, Connect, HttpConnector},
    Client,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

type LwdClient = Client<HttpConnector, Full<Bytes>>;

/// How often the instance addresses of `LWD_ENDPOINTS` are resolved again.
pub const RESOLVE_EVERY: Duration = Duration::from_secs(5);
/// How long an address whose attempt failed is skipped while another one is available.
pub const EJECT_FOR: Duration = Duration::from_secs(30);
/// Longest wait of a call for the first resolution of `LWD_ENDPOINTS`.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);
/// A resolution still running after this is abandoned (the next one may start).
const REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause before the retry after a connect error.
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);

/// A detached loser of a hedge ([`detach_loser`]) reads its answer's body for this long at most.
const DETACHED_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// A detached loser of a hedge reads this much of its answer's body at most.
const DETACHED_DRAIN_MAX_BYTES: usize = 8 * 1024 * 1024;
/// A detached loser of a hedge lets other tasks run after this many frames of its body.
const DETACHED_DRAIN_YIELD_EVERY: u32 = 64;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_millis(2000);
/// How often each instance address is asked for its tip (`LWD_TIP_POLL_MS`). One small unary
/// call per instance every 250 ms, on a connection kept for it: four a second per instance and
/// gateway process, each of which can also cost the node behind the instance one RPC
/// (depending on the lightwalletd version).
pub const DEFAULT_TIP_POLL: Duration = Duration::from_millis(250);
/// Longest wait for one tip poll answer (shorter when the poll interval is).
const TIP_POLL_TIMEOUT: Duration = Duration::from_millis(2000);
/// Shortest wait for one tip poll answer, also when the poll interval is shorter: a poll cut by
/// its timeout is a cancelled call, which makes lightwalletd cancel the node RPC behind it, so
/// a briefly slow answer is waited for rather than cancelled. Rounds never overlap, so an
/// instance that does not answer delays the next round by this much.
const TIP_POLL_MIN_TIMEOUT: Duration = Duration::from_millis(1000);
/// How many blocks below the highest known tip an instance may be and still take a read of the
/// tip (`LWD_TIP_READ_SLACK_BLOCKS`).
pub const DEFAULT_TIP_READ_SLACK: u64 = 1;
/// The largest `LWD_TIP_READ_SLACK_BLOCKS`.
const TIP_READ_SLACK_MAX: u64 = 10;
/// The first bytes of each message of an answer that [`TipWitness`] reads for a height: the
/// height is the first field of a `BlockID` and of a `CompactBlock`.
const WITNESS_PREFIX: usize = 64;
/// A tip poll answer (one `BlockID`) is read up to this many bytes.
const TIP_POLL_MAX_BYTES: usize = 4096;
/// A known tip older than this is not known any more (at least; three poll intervals when that
/// is longer): an instance whose polls keep failing is then left out of the choices the tips
/// narrow while another instance's tip is known; with no tip known the choice is random.
const TIP_MAX_AGE_MIN: Duration = Duration::from_secs(5);
/// The range of `LWD_TIP_POLL_MS` other than `0`.
const TIP_POLL_RANGE_MS: std::ops::RangeInclusive<u64> = 100..=10_000;
/// The path of the tip poll.
pub const GET_LATEST_BLOCK_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock";
/// Hedges in flight per process at most (`LWD_HEDGE_MAX_INFLIGHT`).
pub const DEFAULT_HEDGE_MAX_INFLIGHT: usize = 16;

/// When a read is hedged (`LWD_HEDGE_DELAY_MS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HedgeDelay {
    /// Half of the call's head deadline (the default: the time the first attempt used to be cut).
    Half,
    /// A fixed delay (at most the head deadline).
    Fixed(Duration),
    /// No hedging (`LWD_HEDGE_DELAY_MS=0`).
    Off,
}

impl HedgeDelay {
    /// The delay for a call with head deadline `head`; None = no hedge.
    pub fn for_head(self, head: Duration) -> Option<Duration> {
        match self {
            HedgeDelay::Half => Some(head / 2),
            HedgeDelay::Fixed(d) => Some(d.min(head)),
            HedgeDelay::Off => None,
        }
    }
}

/// `LWD_ADDR`, `LWD_ENDPOINTS`, `LWD_CONNECT_TIMEOUT_MS`, `LWD_HEDGE_DELAY_MS`,
/// `LWD_HEDGE_MAX_INFLIGHT`, `LWD_TIP_AWARE`, `LWD_TIP_POLL_MS` and
/// `LWD_TIP_READ_SLACK_BLOCKS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `LWD_ADDR`: requests to this authority are the gateway's own lightwalletd calls.
    pub lwd_addr: String,
    /// `LWD_ENDPOINTS`: `host:port` resolving to one address per instance.
    pub endpoints: Option<String>,
    pub connect_timeout: Duration,
    pub hedge_delay: HedgeDelay,
    pub hedge_max_inflight: usize,
    /// `LWD_TIP_AWARE` (default on): the instance of a read is chosen by the tips the instances
    /// are known to have (see the module documentation).
    pub tip_aware: bool,
    /// `LWD_TIP_POLL_MS` (default [`DEFAULT_TIP_POLL`]; `0`: no poll, so no tip is known and
    /// the choice stays random): how often each instance is asked for its tip.
    pub tip_poll: Option<Duration>,
    /// `LWD_TIP_READ_SLACK_BLOCKS` (default [`DEFAULT_TIP_READ_SLACK`]): a read of the tip may
    /// go to an instance whose known tip is this many blocks below the highest known tip at
    /// most, and the hedge of a read of a height no other instance is known to have may go to
    /// one this many blocks below that height at most (see the module documentation).
    pub tip_read_slack: u64,
}

impl Settings {
    pub fn parse(
        lwd_addr: &str,
        endpoints: Option<&str>,
        connect_timeout_ms: Option<&str>,
    ) -> anyhow::Result<Self> {
        let endpoints = match endpoints.map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some(v) => {
                let port_ok = v
                    .rsplit_once(':')
                    .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
                if !port_ok || v.contains('/') {
                    anyhow::bail!("LWD_ENDPOINTS must be host:port, got '{v}'");
                }
                Some(v.to_string())
            }
        };
        let connect_timeout = match connect_timeout_ms.map(str::trim).filter(|v| !v.is_empty()) {
            None => DEFAULT_CONNECT_TIMEOUT,
            Some(v) => match v.parse::<u64>() {
                Ok(n) if n > 0 => Duration::from_millis(n),
                _ => anyhow::bail!("LWD_CONNECT_TIMEOUT_MS must be a positive integer, got '{v}'"),
            },
        };
        Ok(Self {
            lwd_addr: lwd_addr.to_string(),
            endpoints,
            connect_timeout,
            hedge_delay: HedgeDelay::Half,
            hedge_max_inflight: DEFAULT_HEDGE_MAX_INFLIGHT,
            tip_aware: true,
            tip_poll: Some(DEFAULT_TIP_POLL),
            tip_read_slack: DEFAULT_TIP_READ_SLACK,
        })
    }

    /// `LWD_TIP_AWARE` (`1`/`true` on, `0`/`false` off, unset or blank: on; anything else an
    /// error), `LWD_TIP_POLL_MS` (unset or blank: [`DEFAULT_TIP_POLL`]; `0`: no poll; else
    /// 100 to 10000) and `LWD_TIP_READ_SLACK_BLOCKS` (unset or blank:
    /// [`DEFAULT_TIP_READ_SLACK`]; else 0 to 10).
    pub fn with_tip_tracking(
        mut self,
        tip_aware: Option<&str>,
        poll_ms: Option<&str>,
        read_slack: Option<&str>,
    ) -> anyhow::Result<Self> {
        self.tip_aware = crate::prefetch::parse_flag("LWD_TIP_AWARE", tip_aware, true)?;
        self.tip_poll = match poll_ms.map(str::trim).filter(|v| !v.is_empty()) {
            None => Some(DEFAULT_TIP_POLL),
            Some(v) => match v.parse::<u64>() {
                Ok(0) => None,
                Ok(n) if TIP_POLL_RANGE_MS.contains(&n) => Some(Duration::from_millis(n)),
                _ => anyhow::bail!(
                    "LWD_TIP_POLL_MS must be 0 or an integer from {} to {}, got '{v}'",
                    TIP_POLL_RANGE_MS.start(),
                    TIP_POLL_RANGE_MS.end()
                ),
            },
        };
        self.tip_read_slack = match read_slack.map(str::trim).filter(|v| !v.is_empty()) {
            None => DEFAULT_TIP_READ_SLACK,
            Some(v) => match v.parse::<u64>() {
                Ok(n) if n <= TIP_READ_SLACK_MAX => n,
                _ => anyhow::bail!(
                    "LWD_TIP_READ_SLACK_BLOCKS must be an integer from 0 to {TIP_READ_SLACK_MAX}, got '{v}'"
                ),
            },
        };
        Ok(self)
    }

    /// Refuses a fixed `LWD_HEDGE_DELAY_MS` below `LWD_TIP_POLL_MS` while the choice follows
    /// the tips of the `LWD_ENDPOINTS` instances (`LWD_TIP_AWARE` on, the poll on): whether and
    /// where a read is hedged is decided on the tips known when the hedge delay ends, and a
    /// tip can be one poll interval old then. Without `LWD_ENDPOINTS` there is no hedge and no
    /// tip, and nothing is refused.
    pub fn checked(self) -> anyhow::Result<Self> {
        if let (Some(_), true, HedgeDelay::Fixed(delay), Some(poll)) = (
            self.endpoints.as_ref(),
            self.tip_aware,
            self.hedge_delay,
            self.tip_poll,
        ) {
            if delay < poll {
                anyhow::bail!(
                    "LWD_HEDGE_DELAY_MS ({} ms) must not be below LWD_TIP_POLL_MS ({} ms) while LWD_TIP_AWARE is on with LWD_ENDPOINTS: the hedge is decided on the tips known when its delay ends, which can be one poll interval old. Raise LWD_HEDGE_DELAY_MS or lower LWD_TIP_POLL_MS",
                    delay.as_millis(),
                    poll.as_millis()
                );
            }
        }
        Ok(self)
    }

    /// `LWD_HEDGE_DELAY_MS` (unset: half of the head deadline; `0`: off) and
    /// `LWD_HEDGE_MAX_INFLIGHT` (unset: [`default_hedge_max_inflight`] of `max_inflight_lwd`,
    /// the `MAX_INFLIGHT_LWD` permits; at least 1, at most `Semaphore::MAX_PERMITS`).
    pub fn with_hedging(
        mut self,
        delay_ms: Option<&str>,
        max_inflight: Option<&str>,
        max_inflight_lwd: usize,
    ) -> anyhow::Result<Self> {
        self.hedge_delay = match delay_ms.map(str::trim).filter(|v| !v.is_empty()) {
            None => HedgeDelay::Half,
            Some(v) => match v.parse::<u64>() {
                Ok(0) => HedgeDelay::Off,
                Ok(n) => HedgeDelay::Fixed(Duration::from_millis(n)),
                Err(_) => {
                    anyhow::bail!("LWD_HEDGE_DELAY_MS must be a non-negative integer, got '{v}'")
                }
            },
        };
        self.hedge_max_inflight = match max_inflight.map(str::trim).filter(|v| !v.is_empty()) {
            None => default_hedge_max_inflight(max_inflight_lwd),
            Some(v) => match v.parse::<usize>() {
                Ok(n) if n > 0 && n <= tokio::sync::Semaphore::MAX_PERMITS => n,
                _ => anyhow::bail!(
                    "LWD_HEDGE_MAX_INFLIGHT must be an integer from 1 to {}, got '{v}'",
                    tokio::sync::Semaphore::MAX_PERMITS
                ),
            },
        };
        Ok(self)
    }

    pub fn from_env(lwd_addr: &str) -> anyhow::Result<Self> {
        // The same value and default as `Config::max_inflight_lwd`.
        let max_inflight_lwd = crate::config_source::var("MAX_INFLIGHT_LWD")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(128);
        Self::parse(
            lwd_addr,
            crate::config_source::var("LWD_ENDPOINTS").ok().as_deref(),
            crate::config_source::var("LWD_CONNECT_TIMEOUT_MS")
                .ok()
                .as_deref(),
        )?
        .with_hedging(
            crate::config_source::var("LWD_HEDGE_DELAY_MS")
                .ok()
                .as_deref(),
            crate::config_source::var("LWD_HEDGE_MAX_INFLIGHT")
                .ok()
                .as_deref(),
            max_inflight_lwd,
        )?
        .with_tip_tracking(
            crate::config_source::var("LWD_TIP_AWARE").ok().as_deref(),
            crate::config_source::var("LWD_TIP_POLL_MS").ok().as_deref(),
            crate::config_source::var("LWD_TIP_READ_SLACK_BLOCKS")
                .ok()
                .as_deref(),
        )?
        .checked()
    }
}

/// The default of `LWD_HEDGE_MAX_INFLIGHT`: an eighth of the lightwalletd permits
/// (`MAX_INFLIGHT_LWD`), at most [`DEFAULT_HEDGE_MAX_INFLIGHT`], at least 1.
pub fn default_hedge_max_inflight(max_inflight_lwd: usize) -> usize {
    (max_inflight_lwd / 8).clamp(1, DEFAULT_HEDGE_MAX_INFLIGHT)
}

struct Transport {
    settings: Settings,
    endpoints: Option<EndpointSet>,
    hedging: Hedging,
}

static TRANSPORT: OnceLock<Transport> = OnceLock::new();

/// Set once at startup (main); later calls are ignored. Without it (tests) no request counts as
/// a call to the own lightwalletd: no instance choice, no read retry, no `/healthz` outcome.
pub fn init(settings: Settings) {
    // Without the poll no tip is known, and the choice is the random one: the set does not
    // follow tips then (nor learns them from answers, see [`TipWitness`]).
    let endpoints = settings.endpoints.clone().map(|name| {
        EndpointSet::new(name)
            .with_tip_aware(settings.tip_aware && settings.tip_poll.is_some())
            .with_tip_max_age(tip_max_age(settings.tip_poll))
            .with_tip_read_slack(settings.tip_read_slack)
    });
    let hedging = Hedging::new(settings.hedge_delay, settings.hedge_max_inflight);
    let _ = TRANSPORT.set(Transport {
        settings,
        endpoints,
        hedging,
    });
}

/// The lightwalletd instances requests can go to: every resolved `LWD_ENDPOINTS` address
/// (deduplicated, in order; one that failed recently included, as it comes back into rotation
/// by itself), or an empty list for `LWD_ADDR` alone (or `LWD_ENDPOINTS` not resolved yet: the
/// calls go to `LWD_ADDR`). None before [`init`] (tests). Several names, ports or proxy
/// addresses of one instance cannot be told apart here: they count as several.
pub async fn instance_addrs() -> Option<Vec<SocketAddr>> {
    let transport = TRANSPORT.get()?;
    Some(instance_addrs_of(transport.endpoints.as_ref()).await)
}

/// [`instance_addrs`] of `endpoints`.
async fn instance_addrs_of(endpoints: Option<&EndpointSet>) -> Vec<SocketAddr> {
    match endpoints {
        Some(set) => dedup_addrs(set.addrs().await),
        None => Vec::new(),
    }
}

/// `addrs` without repeats, sorted.
pub fn dedup_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let set: std::collections::BTreeSet<SocketAddr> = addrs.into_iter().collect();
    set.into_iter().collect()
}

/// Send `req` to the instance at `addr` only: no hedge, no retry, no other address, and no
/// effect on the instance choice of other calls (a failure here does not skip `addr`). For
/// asking every instance the same question (the final-entry repair's confirmation).
pub async fn request_at(
    req: Request<Full<Bytes>>,
    addr: SocketAddr,
    opts: CallOpts<'_>,
) -> Result<hyper::Response<hyper::body::Incoming>, RequestError> {
    let deadline = Instant::now() + opts.head;
    // Not counted in the instance's in-flight load: it takes no part in the instance choice.
    let result = attempt(&fresh_client(), &req, Some(addr), deadline, None)
        .head
        .await;
    if matches!(result, Err(RequestError::Timeout)) {
        if let Some(class) = opts.class {
            crate::health::record_lwd_timeout(opts.network, class, "head");
        }
    }
    result
}

/// Distinct addresses per IP family, the larger count, at least one.
pub fn distinct_instances(addrs: &[SocketAddr]) -> usize {
    let v4: std::collections::HashSet<&SocketAddr> = addrs.iter().filter(|a| a.is_ipv4()).collect();
    let v6: std::collections::HashSet<&SocketAddr> = addrs.iter().filter(|a| a.is_ipv6()).collect();
    v4.len().max(v6.len()).max(1)
}

/// Hedges at most this share of the hedgeable reads of the last [`HEDGE_RATE_WINDOW`]
/// (one in ten).
pub const HEDGE_RATE_DIVISOR: u64 = 10;
/// The window of [`HEDGE_RATE_DIVISOR`] and [`HEDGE_RATE_FLOOR`].
pub const HEDGE_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Hedges allowed per [`HEDGE_RATE_WINDOW`] whatever the number of reads: with few reads the
/// one-in-ten rule alone allowed none, and a read on an instance that hangs then failed at its
/// whole deadline. Six a minute also find such an instance again after each time it was
/// skipped (two lost hedges, see [`LOST_HEDGES_TO_SKIP`]).
pub const HEDGE_RATE_FLOOR: u64 = 6;
/// Consecutive hedges an instance must lose (the hedge's head came while its own attempt still
/// had none) before each further loss makes it skipped for [`EJECT_FOR`].
pub const LOST_HEDGES_TO_SKIP: u32 = 2;

/// The rate cap of hedges: hedgeable reads and hedges sent, per second of the last
/// [`HEDGE_RATE_WINDOW`]. Up to [`HEDGE_RATE_FLOOR`] hedges per window are always allowed; above
/// that a hedge is sent only while hedges stay at most one in [`HEDGE_RATE_DIVISOR`] of the
/// reads in the window. A slow lightwalletd (every read past the hedge delay) thus costs at
/// most 10 % more calls, plus at most six a minute.
pub struct HedgeRate {
    epoch: Instant,
    buckets: parking_lot::Mutex<std::collections::VecDeque<(u64, u64, u64)>>,
}

impl Default for HedgeRate {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            buckets: Default::default(),
        }
    }
}

impl HedgeRate {
    fn bucket(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }

    fn current(
        buckets: &mut std::collections::VecDeque<(u64, u64, u64)>,
        sec: u64,
    ) -> &mut (u64, u64, u64) {
        let window = HEDGE_RATE_WINDOW.as_secs();
        while buckets.front().is_some_and(|(s, _, _)| s + window <= sec) {
            buckets.pop_front();
        }
        if buckets.back().is_none_or(|(s, _, _)| *s != sec) {
            buckets.push_back((sec, 0, 0));
        }
        buckets.back_mut().expect("just pushed")
    }

    /// A hedgeable read started at `now`.
    pub fn record_read(&self, now: Instant) {
        let sec = self.bucket(now);
        Self::current(&mut self.buckets.lock(), sec).1 += 1;
    }

    /// Whether a hedge may be sent at `now`; counts it when it may.
    pub fn try_hedge(&self, now: Instant) -> bool {
        let sec = self.bucket(now);
        let mut buckets = self.buckets.lock();
        Self::current(&mut buckets, sec);
        let (reads, hedges) = buckets
            .iter()
            .fold((0, 0), |(r, h), (_, br, bh)| (r + br, h + bh));
        if hedges >= HEDGE_RATE_FLOOR && (hedges + 1) * HEDGE_RATE_DIVISOR > reads {
            return false;
        }
        Self::current(&mut buckets, sec).2 += 1;
        true
    }
}

/// How [`request_with`] hedges: the delay, the permits of hedges in flight, the permits of
/// detached losers and the rate cap.
#[derive(Clone)]
pub struct Hedging {
    pub delay: HedgeDelay,
    pub permits: Arc<tokio::sync::Semaphore>,
    /// One per attempt that lost its race and runs to its end detached ([`detach_loser`]): as
    /// many as `permits`, and apart from them, so that losers on an instance that hangs do not
    /// use up the hedges.
    pub detached: Arc<tokio::sync::Semaphore>,
    pub rate: Arc<HedgeRate>,
}

impl Hedging {
    pub fn new(delay: HedgeDelay, max_inflight: usize) -> Self {
        let max = max_inflight.clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        Self {
            delay,
            permits: Arc::new(tokio::sync::Semaphore::new(max)),
            detached: Arc::new(tokio::sync::Semaphore::new(max)),
            rate: Arc::new(HedgeRate::default()),
        }
    }
}

/// The connect timeout in force.
pub fn connect_timeout() -> Duration {
    TRANSPORT
        .get()
        .map_or(DEFAULT_CONNECT_TIMEOUT, |t| t.settings.connect_timeout)
}

/// An HTTP connector with the connect timeout and `TCP_NODELAY`.
pub fn connector() -> HttpConnector {
    let mut c = HttpConnector::new();
    c.set_connect_timeout(Some(connect_timeout()));
    c.set_nodelay(true);
    c
}

/// A client of its own (a new connection), HTTP/2 only.
pub fn fresh_client() -> LwdClient {
    Client::builder(hyper_util::rt::TokioExecutor::new())
        .http2_only(true)
        .build(connector())
}

/// Whether `path` may be sent twice: a `CompactTxStreamer` RPC other than `SendTransaction`
/// (all of them only read).
pub fn is_idempotent(path: &str) -> bool {
    match path.strip_prefix("/cash.z.wallet.sdk.rpc.CompactTxStreamer/") {
        Some(method) => !method.is_empty() && !method.contains('/') && method != "SendTransaction",
        None => false,
    }
}

/// Reads whose response head may take most of the call's deadline: the mempool long poll and
/// the transparent-address queries (`lwd::LWD_ADDRESS_RPCS`).
fn waits_for_its_head(path: &str) -> bool {
    let method = path.rsplit('/').next().unwrap_or("");
    method == "GetMempoolStream" || crate::lwd::LWD_ADDRESS_RPCS.contains(&method)
}

/// The resolved instance addresses of `LWD_ENDPOINTS` and the ones that failed recently.
pub struct EndpointSet {
    name: String,
    /// The choice of an instance follows the tips the instances are known to have
    /// ([`Self::pick_for`]).
    tip_aware: bool,
    /// A tip older than this is not known any more ([`tip_max_age`]).
    tip_max_age: Duration,
    /// `LWD_TIP_READ_SLACK_BLOCKS` ([`Self::with_tip_read_slack`]).
    tip_read_slack: u64,
    /// The chain follower's tip height, and when it goes stale ([`Self::set_chain_tip`]).
    chain_tip: parking_lot::Mutex<Option<(u64, Instant)>>,
    state: Arc<parking_lot::Mutex<EndpointState>>,
    /// Woken when a resolution ends.
    resolved: Arc<tokio::sync::Notify>,
    /// Resolutions started (for tests).
    resolutions: Arc<std::sync::atomic::AtomicUsize>,
}

/// What is known of an address's tip ([`EndpointState::tips`]).
#[derive(Clone, Copy, Debug)]
struct KnownTip {
    height: u64,
    /// When the last poll the address answered was sent: the tip's age counts from it, and
    /// only a poll extends it.
    polled_at: Instant,
    /// When an answer showed `height` (above what that poll answered); None when `height` is
    /// the poll's.
    raised_at: Option<Instant>,
    /// The latest poll of the address failed (no answer in time, an error): it may hang. Its
    /// tip stays known for the choice, but no hedge is held back for it (`EndpointSet::choose`).
    poll_failed: bool,
}

#[derive(Default)]
struct EndpointState {
    addrs: Vec<SocketAddr>,
    resolved_at: Option<Instant>,
    failed: HashMap<SocketAddr, Instant>,
    /// Consecutive hedges each address lost (see [`EndpointSet::hedge_lost`]).
    lost_hedges: HashMap<SocketAddr, u32>,
    /// The tip each address is known to have ([`KnownTip`]): from the tip poll ([`poll_tips`]),
    /// raised since by answers ([`TipWitness`]). Empty while the list has fewer than two
    /// addresses.
    tips: HashMap<SocketAddr, KnownTip>,
    /// The attempts in flight per address, while the choice follows tips ([`InFlight`]).
    in_flight: HashMap<SocketAddr, Arc<std::sync::atomic::AtomicUsize>>,
    /// A resolution is running (at most one at a time).
    refreshing: bool,
}

impl EndpointState {
    /// A new resolved list `found` (not empty): what is kept per address follows it, and no tip
    /// is kept while it has fewer than two addresses (nothing polls them then).
    fn set_addrs(&mut self, found: Vec<SocketAddr>) {
        self.failed.retain(|a, _| found.contains(a));
        self.lost_hedges.retain(|a, _| found.contains(a));
        self.tips.retain(|a, _| found.contains(a));
        self.in_flight.retain(|a, _| found.contains(a));
        if found.len() < 2 {
            self.tips.clear();
        }
        self.addrs = found;
    }

    /// The tip of `addr` when it is known and younger than `max_age` at `now`.
    fn fresh_tip(&self, addr: &SocketAddr, now: Instant, max_age: Duration) -> Option<u64> {
        self.tips
            .get(addr)
            .filter(|t| now.saturating_duration_since(t.polled_at) < max_age)
            .map(|t| t.height)
    }

    /// The attempts in flight at `addr` ([`InFlight`]).
    fn load(&self, addr: &SocketAddr) -> usize {
        self.in_flight
            .get(addr)
            .map_or(0, |n| n.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// `addr` served an answer that names `height` at `at` ([`TipWitness`]): its known tip is
    /// raised to `height` when that is higher. Only a tip the poll established and that has
    /// not aged out is raised, and its age is not extended: an answer never makes a tip known
    /// (with every poll failing the choice stays the random one), never lowers one, and does
    /// not raise one a poll sent after `at` answered (the instance may have followed a reorg
    /// to a shorter chain since). True when it was raised.
    fn learn(&mut self, addr: SocketAddr, height: u64, at: Instant, max_age: Duration) -> bool {
        let Some(known) = self.tips.get_mut(&addr) else {
            return false;
        };
        let fresh = Instant::now().saturating_duration_since(known.polled_at) < max_age;
        if !fresh || at < known.polled_at || height <= known.height {
            return false;
        }
        known.height = height;
        known.raised_at = Some(at);
        true
    }
}

/// How long a known tip counts for a poll interval of `poll` ([`TIP_MAX_AGE_MIN`], or three
/// intervals when that is longer).
pub fn tip_max_age(poll: Option<Duration>) -> Duration {
    poll.map_or(TIP_MAX_AGE_MIN, |p| {
        p.saturating_mul(3).max(TIP_MAX_AGE_MIN)
    })
}

impl EndpointSet {
    pub fn new(name: String) -> Self {
        Self {
            name,
            tip_aware: false,
            tip_max_age: TIP_MAX_AGE_MIN,
            tip_read_slack: DEFAULT_TIP_READ_SLACK,
            chain_tip: Default::default(),
            state: Default::default(),
            resolved: Default::default(),
            resolutions: Default::default(),
        }
    }

    /// This set with the tip-aware choice on or off (off by default).
    pub fn with_tip_aware(mut self, on: bool) -> Self {
        self.tip_aware = on;
        self
    }

    /// Whether the choice of an instance follows the known tips.
    pub fn tip_aware(&self) -> bool {
        self.tip_aware
    }

    /// This set with known tips counting for `max_age` ([`tip_max_age`]).
    pub fn with_tip_max_age(mut self, max_age: Duration) -> Self {
        self.tip_max_age = max_age;
        self
    }

    /// This set with `LWD_TIP_READ_SLACK_BLOCKS` `slack` ([`DEFAULT_TIP_READ_SLACK`] by
    /// default).
    pub fn with_tip_read_slack(mut self, slack: u64) -> Self {
        self.tip_read_slack = slack;
        self
    }

    /// `addr` answered the tip poll sent at `at` with `height`: its known tip, counting from
    /// `at`. Kept as given, also when lower than before (the instance followed a reorg to a
    /// shorter chain, or was replaced), except below a higher height an answer showed after
    /// `at` ([`TipWitness`]): the poll's answer may be older than that one, which is kept (its
    /// age counting from `at`). Not kept for an address that is not in the list, or while the
    /// list has fewer than two addresses.
    pub fn record_tip(&self, addr: SocketAddr, height: u64, at: Instant) {
        let mut s = self.state.lock();
        if s.addrs.len() < 2 || !s.addrs.contains(&addr) {
            return;
        }
        let tip = match s.tips.get(&addr) {
            Some(known) if known.raised_at.is_some_and(|r| r > at) && known.height > height => {
                KnownTip {
                    polled_at: at,
                    ..*known
                }
            }
            _ => KnownTip {
                height,
                polled_at: at,
                raised_at: None,
                poll_failed: false,
            },
        };
        s.tips.insert(
            addr,
            KnownTip {
                poll_failed: false,
                ..tip
            },
        );
    }

    /// The latest tip poll of `addr` failed ([`KnownTip::poll_failed`]; cleared by its next
    /// answer, [`Self::record_tip`]).
    pub fn poll_failed(&self, addr: SocketAddr) {
        if let Some(t) = self.state.lock().tips.get_mut(&addr) {
            t.poll_failed = true;
        }
    }

    /// The chain follower's tip: its height and the instant it goes stale (None: unknown).
    /// Reads the cache checks against the tip of their key go to instances known to be at it
    /// ([`Need::CheckedTip`]) until then.
    pub fn set_chain_tip(&self, tip: Option<(u64, Instant)>) {
        *self.chain_tip.lock() = tip;
    }

    /// The chain follower's tip height, while it is not stale.
    fn chain_tip(&self) -> Option<u64> {
        let tip = *self.chain_tip.lock();
        tip.filter(|(_, stale_at)| Instant::now() < *stale_at)
            .map(|(height, _)| height)
    }

    /// An attempt to `addr` starts: counted in flight until the [`InFlight`] is dropped. None
    /// (nothing counted) when the choice does not follow tips or `addr` is not in the list.
    fn in_flight(&self, addr: Option<SocketAddr>) -> Option<InFlight> {
        let addr = addr.filter(|_| self.tip_aware)?;
        let mut s = self.state.lock();
        if !s.addrs.contains(&addr) {
            return None;
        }
        let n = s.in_flight.entry(addr).or_default().clone();
        n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(InFlight(n))
    }

    /// The tip `addr` is known to have (from the tip poll, or raised by an answer since,
    /// [`TipWitness`]); None when nothing is known yet, when that is older than the tip's age
    /// limit ([`tip_max_age`]), while the list has fewer than two addresses, or when the choice
    /// does not follow tips.
    pub fn known_tip(&self, addr: SocketAddr) -> Option<u64> {
        if !self.tip_aware {
            return None;
        }
        let s = self.state.lock();
        if s.addrs.len() < 2 {
            return None;
        }
        s.fresh_tip(&addr, Instant::now(), self.tip_max_age)
    }
    /// For tests: a fixed address list that is never resolved again.
    #[cfg(test)]
    pub fn fixed(addrs: Vec<SocketAddr>) -> Self {
        let set = Self::new(String::new());
        {
            let mut s = set.state.lock();
            s.addrs = addrs;
            s.resolved_at = Some(Instant::now() + Duration::from_secs(3600));
        }
        set
    }

    /// The current addresses; resolved again once [`RESOLVE_EVERY`] has passed. A failed or
    /// empty resolution keeps the previous list.
    pub async fn addrs(&self) -> Vec<SocketAddr> {
        self.addrs_until(Instant::now() + RESOLVE_TIMEOUT).await
    }

    /// [`Self::addrs`], waiting until `deadline` at most. One resolution runs at a time, in a
    /// task of its own: once the list is older than [`RESOLVE_EVERY`] the first caller starts
    /// it, and every caller (that one included) gets the previous list at once meanwhile. Only
    /// while there is no list yet (the first resolution) does a caller wait for it, at most
    /// [`RESOLVE_TIMEOUT`] and never past `deadline`; it then gets an empty list (the call goes
    /// to `LWD_ADDR`) if the resolution has not ended.
    pub async fn addrs_until(&self, deadline: Instant) -> Vec<SocketAddr> {
        let resolved = self.resolved.notified();
        {
            let mut s = self.state.lock();
            if s.resolved_at.is_some_and(|t| t.elapsed() < RESOLVE_EVERY) || self.name.is_empty() {
                return s.addrs.clone();
            }
            if !s.refreshing {
                s.refreshing = true;
                self.spawn_refresh();
            }
            if !s.addrs.is_empty() {
                return s.addrs.clone();
            }
        }
        let wait = deadline
            .min(Instant::now() + RESOLVE_TIMEOUT)
            .saturating_duration_since(Instant::now());
        let _ = tokio::time::timeout(wait, resolved).await;
        self.state.lock().addrs.clone()
    }

    /// Resolve the name in a task of its own and store the result. One runs at a time; it is
    /// abandoned after [`REFRESH_TIMEOUT`] (the flag is cleared, the previous list kept), so a
    /// resolver that hangs delays the next resolution by that much at most.
    fn spawn_refresh(&self) {
        let name = self.name.clone();
        let state = self.state.clone();
        let resolved = self.resolved.clone();
        self.resolutions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(async move {
            let started = Instant::now();
            let found =
                tokio::time::timeout(REFRESH_TIMEOUT, tokio::net::lookup_host(name.as_str())).await;
            if started.elapsed() > RESOLVE_TIMEOUT {
                tracing::debug!(name = %name, "LWD_ENDPOINTS resolution was slow");
                tracing::warn!(
                    took_ms = started.elapsed().as_millis() as u64,
                    "LWD_ENDPOINTS resolution was slow; the previous list was used meanwhile"
                );
            }
            {
                let mut s = state.lock();
                s.resolved_at = Some(Instant::now());
                s.refreshing = false;
                match found {
                    Ok(Ok(found)) => {
                        let mut found: Vec<SocketAddr> = found.collect();
                        found.sort();
                        found.dedup();
                        if found.is_empty() {
                            tracing::debug!(name = %name, "LWD_ENDPOINTS resolved to no address");
                            tracing::warn!(
                                "LWD_ENDPOINTS resolved to no address; keeping the previous list"
                            );
                        } else {
                            s.set_addrs(found);
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(name = %name, error = %e, "LWD_ENDPOINTS did not resolve");
                        tracing::warn!("LWD_ENDPOINTS did not resolve; keeping the previous list")
                    }
                    Err(_) => {
                        tracing::debug!(name = %name, "LWD_ENDPOINTS resolution abandoned");
                        tracing::warn!(timeout_secs = REFRESH_TIMEOUT.as_secs(), "LWD_ENDPOINTS resolution did not end in time; keeping the previous list")
                    }
                }
            }
            resolved.notify_waiters();
        });
    }

    /// An address of `addrs` other than `avoid`, at random among those that did not fail in the
    /// last [`EJECT_FOR`] (or among all others when every one did); `avoid` itself when it is the
    /// only one; None for an empty list. The choice of a read that needs no height
    /// ([`Need::Any`]); see [`Self::pick_for`].
    #[cfg(test)]
    pub fn pick(
        &self,
        addrs: &[SocketAddr],
        avoid: Option<SocketAddr>,
        now: Instant,
    ) -> Option<SocketAddr> {
        let turn = if avoid.is_some() {
            Turn::Retry
        } else {
            Turn::First
        };
        self.pick_for(addrs, avoid, now, Some(Need::Any), turn).0
    }

    /// An address of `addrs` other than `avoid` for the `turn` of a call that needs `need`, and
    /// how the known tips decided it ([`TipChoice`], None when they removed no candidate). `need`
    /// None (a call that is not a read): the random choice on every turn.
    ///
    /// The instances that did not fail recently (or all others when every one did) are
    /// narrowed down by the tips they are known to have, when the choice follows tips
    /// ([`Self::with_tip_aware`]) and at least one of them has a known tip; then the choice
    /// among what is left takes the one with fewer attempts in flight of two drawn at random
    /// ([`two_choices`]):
    ///
    /// - [`Need::Height`] `h`: those known to have `h`; when none is, those with the highest
    ///   known tip, except for a hedge whose first attempt (`avoid`) went to an instance known
    ///   to have `h`: then those with the highest known tip only when that is at most the
    ///   slack (`LWD_TIP_READ_SLACK_BLOCKS`) below `h`, else no instance (None, and
    ///   [`TipChoice::NoneAtHeight`]);
    /// - [`Need::Tip`]: those whose known tip is at most the slack below the highest known tip;
    /// - [`Need::CheckedTip`]: those known to be at the chain follower's tip
    ///   ([`Self::set_chain_tip`]), else those above it, else as [`Need::Tip`];
    /// - the hedge or retry of [`Need::Any`]: those with the highest known tip;
    /// - the first attempt of [`Need::Any`]: every one, at random, as without tips.
    ///
    /// An instance whose tip is not known (no answer to the poll yet, or none for the tip's
    /// age limit, [`tip_max_age`]) is left out of the choices the tips narrow once another
    /// one's is known (the first attempt of a read that needs no height, and calls that are not
    /// reads, still go to any instance). With no known tip
    /// (the first poll has not answered, the poll is off or keeps failing, the choice does not
    /// follow tips) the choice is the random one.
    pub fn pick_for(
        &self,
        addrs: &[SocketAddr],
        avoid: Option<SocketAddr>,
        now: Instant,
        need: Option<Need>,
        turn: Turn,
    ) -> (Option<SocketAddr>, Option<TipChoice>) {
        let (addr, choice, _) = self.choose(addrs, avoid, now, need, turn);
        (addr, choice)
    }

    /// [`Self::pick_for`], and whether the choice is the hedge within the slack below the
    /// height ([`HedgePick::below`]), decided under the same lock.
    fn choose(
        &self,
        addrs: &[SocketAddr],
        avoid: Option<SocketAddr>,
        now: Instant,
        need: Option<Need>,
        turn: Turn,
    ) -> (Option<SocketAddr>, Option<TipChoice>, bool) {
        use rand::seq::IndexedRandom as _;
        let others: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|a| Some(*a) != avoid)
            .collect();
        if others.is_empty() {
            return (avoid.filter(|a| addrs.contains(a)), None, false);
        }
        let s = self.state.lock();
        let healthy: Vec<SocketAddr> = others
            .iter()
            .copied()
            .filter(|a| {
                s.failed
                    .get(a)
                    .is_none_or(|t| now.saturating_duration_since(*t) >= EJECT_FOR)
            })
            .collect();
        let pool = if healthy.is_empty() {
            &others
        } else {
            &healthy
        };
        let narrowed = match need {
            Some(need) if self.tip_aware && (pool.len() > 1 || turn == Turn::Hedge) => {
                let tips: HashMap<SocketAddr, u64> = pool
                    .iter()
                    .filter_map(|a| s.fresh_tip(a, now, self.tip_max_age).map(|t| (*a, t)))
                    .collect();
                // The first attempt's instance whose latest poll failed may hang: a hedge is not
                // held back on the ground that it has the height.
                let avoid_tip = avoid
                    .filter(|a| s.tips.get(a).is_none_or(|t| !t.poll_failed))
                    .and_then(|a| s.fresh_tip(&a, now, self.tip_max_age));
                by_tip(
                    pool,
                    &tips,
                    need,
                    turn,
                    avoid_tip,
                    self.tip_read_slack,
                    self.chain_tip(),
                )
            }
            _ => Narrowed::Unchanged,
        };
        // The tips removed no candidate (a single one, or every one qualifies): not counted
        // as a tip choice.
        let steered =
            |narrowed: &[SocketAddr], choice| (narrowed.len() < pool.len()).then_some(choice);
        match narrowed {
            Narrowed::Unchanged => (pool.choose(&mut rand::rng()).copied(), None, false),
            Narrowed::To(narrowed, choice) => (
                two_choices(&s, &narrowed),
                steered(&narrowed, choice),
                false,
            ),
            Narrowed::Below(narrowed) => (
                two_choices(&s, &narrowed),
                steered(&narrowed, TipChoice::Highest),
                true,
            ),
            Narrowed::Nothing => (None, Some(TipChoice::NoneAtHeight), false),
        }
    }

    /// The hedge of a read that needs `need` ([`Self::pick_for`]): an address of `addrs` other
    /// than `avoid`, or None when there is no other one (a hedge only goes to a different
    /// instance) or when `avoid` is known to have the height `need` names, no other one is,
    /// and none of the others is known to be within the slack below it. For tests; the hedge
    /// itself uses [`Self::hedge_pick`].
    #[cfg(test)]
    pub fn pick_hedge(
        &self,
        addrs: &[SocketAddr],
        avoid: Option<SocketAddr>,
        now: Instant,
        need: Need,
    ) -> (Option<SocketAddr>, Option<TipChoice>) {
        let pick = self.hedge_pick(addrs, avoid, now, need);
        (pick.addr, pick.choice)
    }

    /// [`Self::pick_hedge`], with [`HedgePick::below`].
    fn hedge_pick(
        &self,
        addrs: &[SocketAddr],
        avoid: Option<SocketAddr>,
        now: Instant,
        need: Need,
    ) -> HedgePick {
        let (addr, choice, below) = self.choose(addrs, avoid, now, Some(need), Turn::Hedge);
        match addr.filter(|a| Some(*a) != avoid) {
            Some(a) => HedgePick {
                addr: Some(a),
                choice,
                below,
            },
            None => HedgePick {
                addr: None,
                choice: choice.filter(|c| *c == TipChoice::NoneAtHeight),
                below: false,
            },
        }
    }

    pub fn mark_failed(&self, addr: SocketAddr, now: Instant) {
        self.state.lock().failed.insert(addr, now);
    }

    /// A response head came from `addr`: it is a candidate again, and its lost hedges are
    /// forgotten.
    pub fn mark_ok(&self, addr: SocketAddr) {
        let mut s = self.state.lock();
        s.failed.remove(&addr);
        s.lost_hedges.remove(&addr);
    }

    /// `addr` lost a hedge: the hedge's head came while its own attempt still had none. One
    /// loss means little (it was only slower once). From the [`LOST_HEDGES_TO_SKIP`]th loss in
    /// a row on, each one makes the address skipped for [`EJECT_FOR`] (as a failed one is: still
    /// used when every other address is skipped too); true then. The count is reset by a head
    /// from the address ([`Self::mark_ok`]), not by the skip, so an instance that accepts calls
    /// and never answers is skipped again at its first loss after each skip ends. Without this
    /// it stayed in rotation and took its share of the reads, of which the rate cap leaves
    /// most without a hedge.
    pub fn hedge_lost(&self, addr: SocketAddr, now: Instant) -> bool {
        let mut s = self.state.lock();
        let lost = s.lost_hedges.entry(addr).or_insert(0);
        *lost = lost.saturating_add(1);
        if *lost < LOST_HEDGES_TO_SKIP {
            return false;
        }
        s.failed.insert(addr, now);
        true
    }

    /// Up to `n` distinct addresses of `addrs` for the first attempts of reads that need
    /// `need`, each chosen as [`Self::pick_for`] chooses one among those not chosen yet, less
    /// the ones whose known tip is below the highest known tip among them (when one is known):
    /// the chunks of a split transparent-address read (`utxo_split`, which checks the tips of
    /// the instances itself before and after).
    pub fn pick_distinct(
        &self,
        addrs: &[SocketAddr],
        n: usize,
        now: Instant,
        need: Need,
    ) -> Vec<SocketAddr> {
        let mut left = dedup_addrs(addrs.to_vec());
        let mut out: Vec<(SocketAddr, Option<u64>)> = Vec::new();
        while out.len() < n && !left.is_empty() {
            let (Some(addr), _) = self.pick_for(&left, None, now, Some(need), Turn::First) else {
                break;
            };
            left.retain(|a| *a != addr);
            out.push((addr, self.known_tip(addr)));
        }
        let top = out.iter().filter_map(|(_, t)| *t).max();
        out.into_iter()
            .filter(|(_, t)| top.is_none() || *t == top)
            .map(|(a, _)| a)
            .collect()
    }
}

/// Up to `n` distinct instances of `LWD_ENDPOINTS` for the chunks of a split read of `path`
/// with `body` ([`EndpointSet::pick_distinct`]); empty without `LWD_ENDPOINTS` (or before
/// [`init`], or while it has not resolved), and while it resolves to fewer than two distinct
/// addresses: the chunks and their tip checks must reach one backend per address.
pub async fn split_instances(path: &str, body: &[u8], n: usize) -> Vec<SocketAddr> {
    let Some(set) = TRANSPORT.get().and_then(|t| t.endpoints.as_ref()) else {
        return Vec::new();
    };
    let addrs = set.addrs().await;
    // One address may front several instances: the tip checks of a split would not see the
    // state its chunks read. As the tip poll, only with two instances or more.
    if distinct_instances(&addrs) < 2 {
        return Vec::new();
    }
    set.pick_distinct(&addrs, n, Instant::now(), need_of(path, body))
}

/// The hedge [`EndpointSet::hedge_pick`] chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HedgePick {
    addr: Option<SocketAddr>,
    /// How the known tips decided it ([`EndpointSet::pick_for`]).
    choice: Option<TipChoice>,
    /// The hedge of a read of a height only the first attempt's instance is known to have,
    /// sent to an instance within the slack below that height ([`Narrowed::Below`]): an error
    /// head from it does not win the race (`hedged`).
    below: bool,
}

/// The chain position a read needs from the instance that answers it ([`need_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// None in particular: any instance answers it the same.
    Any,
    /// The block at this height (the highest one a request names).
    Height(u64),
    /// The instance's current tip: the answer reflects the tip of the instance that gives it.
    Tip,
    /// [`Need::Tip`] for an answer that the cache keeps only when it is at the tip of its key,
    /// the chain follower's tip (`GetLightdInfo`, `GetLatestTreeState`, `rpc_cache::matches_tip`):
    /// an instance known to be at that tip, else one above it, else as [`Need::Tip`].
    CheckedTip,
}

/// How the known tips decided the choice of an instance when they removed a candidate
/// ([`EndpointSet::pick_for`]); the `choice` of `ohttp_lwd_tip_picks_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TipChoice {
    /// Among the instances known to have the height the read names (for [`Need::CheckedTip`]:
    /// the chain follower's tip height).
    AtHeight,
    /// Among the instances with the highest known tip: a read of the tip (also those at most
    /// `LWD_TIP_READ_SLACK_BLOCKS` below it), the hedge or retry of a read that names no
    /// height, a read of a height none of the instances it can go to is known to have, or the
    /// hedge of a read of a height only the first attempt's instance is known to have (when the
    /// highest other tip is at most `LWD_TIP_READ_SLACK_BLOCKS` below the height).
    Highest,
    /// No hedge: the first attempt went to an instance known to have the height the read
    /// names, no other instance is known to have it, and none is known to be within
    /// `LWD_TIP_READ_SLACK_BLOCKS` below it.
    NoneAtHeight,
}

impl TipChoice {
    pub fn label(self) -> &'static str {
        match self {
            TipChoice::AtHeight => "at_height",
            TipChoice::Highest => "highest",
            TipChoice::NoneAtHeight => "none_at_height",
        }
    }
}

/// Which attempt of a call an instance is chosen for; the `attempt` of
/// `ohttp_lwd_tip_picks_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    First,
    /// The hedge of a read without a head yet (the first attempt still runs).
    Hedge,
    /// The one retry after the first attempt failed.
    Retry,
}

impl Turn {
    pub fn label(self) -> &'static str {
        match self {
            Turn::First => "first",
            Turn::Hedge => "hedge",
            Turn::Retry => "retry",
        }
    }
}

/// What the known tips make of a pool of instances ([`by_tip`]).
#[derive(Debug, PartialEq, Eq)]
enum Narrowed {
    /// The tips do not narrow it: the random choice.
    Unchanged,
    To(Vec<SocketAddr>, TipChoice),
    /// The hedge of a read of a height only the first attempt's instance is known to have:
    /// the others with the highest known tip, within the slack below the height
    /// ([`TipChoice::Highest`]; see [`HedgePick::below`]).
    Below(Vec<SocketAddr>),
    /// No instance: a hedge whose first attempt is at an instance known to have the height,
    /// while no other one is (or is within the slack below it).
    Nothing,
}

/// `pool` narrowed down by the known `tips` (of `pool`'s instances, the ones not known left
/// out) for the `turn` of a call that needs `need`; `avoid_tip`: the known tip of the instance
/// of the first attempt, for a hedge (None while its latest poll failed); `slack`:
/// `LWD_TIP_READ_SLACK_BLOCKS`; `chain_tip`: the chain follower's tip height. See
/// [`EndpointSet::pick_for`].
fn by_tip(
    pool: &[SocketAddr],
    tips: &HashMap<SocketAddr, u64>,
    need: Need,
    turn: Turn,
    avoid_tip: Option<u64>,
    slack: u64,
    chain_tip: Option<u64>,
) -> Narrowed {
    let known: Vec<(SocketAddr, u64)> = pool
        .iter()
        .filter_map(|a| tips.get(a).map(|t| (*a, *t)))
        .collect();
    let at_least = |h: u64| -> Vec<SocketAddr> {
        known
            .iter()
            .filter(|(_, t)| *t >= h)
            .map(|(a, _)| *a)
            .collect()
    };
    let highest = known.iter().map(|(_, t)| *t).max();
    if let (Need::Height(h), Turn::Hedge) = (need, turn) {
        let at = at_least(h);
        if !at.is_empty() {
            return Narrowed::To(at, TipChoice::AtHeight);
        }
        if avoid_tip.is_some_and(|t| t >= h) {
            // The first attempt is at an instance that has the height and no other one is
            // known to. The others' known tips are up to one poll interval old, so one that
            // was a block or two behind may have the block by now: the hedge goes to the one
            // with the highest known tip when that is within the slack below the height (it
            // answers the block, or an error head, which does not win the race; `hedged` sends
            // it for reads of one answer only). Further below, or with no other tip known, a
            // hedge would only spend a permit.
            return match highest {
                Some(top) if top.saturating_add(slack) >= h => Narrowed::Below(at_least(top)),
                _ => Narrowed::Nothing,
            };
        }
    }
    let Some(highest) = highest else {
        return Narrowed::Unchanged;
    };
    match (need, turn) {
        (Need::Height(h), _) if h <= highest => Narrowed::To(at_least(h), TipChoice::AtHeight),
        // The cache keeps such an answer only when it is at the tip of its key, the chain
        // follower's tip (a tree state at exactly that height and hash): the instances known
        // to be at it, else those above it, else the slack rule below.
        (Need::CheckedTip, _) => {
            let at = |keep: &dyn Fn(u64) -> bool| -> Vec<SocketAddr> {
                known
                    .iter()
                    .filter(|(_, t)| keep(*t))
                    .map(|(a, _)| *a)
                    .collect()
            };
            match chain_tip {
                Some(c) if known.iter().any(|(_, t)| *t == c) => {
                    Narrowed::To(at(&|t| t == c), TipChoice::AtHeight)
                }
                Some(c) if highest > c => Narrowed::To(at(&|t| t > c), TipChoice::AtHeight),
                _ => Narrowed::To(at_least(highest.saturating_sub(slack)), TipChoice::Highest),
            }
        }
        // A read of the tip also goes to an instance a little behind the highest one, so that
        // the one that is ahead after a new block does not take every read of the tip until
        // the others' polls show them at it. Its answer carries its own tip: one without a
        // chain position is then not cached under a newer tip (`rpc_cache::store`).
        (Need::Tip, _) => Narrowed::To(at_least(highest.saturating_sub(slack)), TipChoice::Highest),
        (Need::Height(_), _) | (Need::Any, Turn::Hedge | Turn::Retry) => {
            Narrowed::To(at_least(highest), TipChoice::Highest)
        }
        (Need::Any, Turn::First) => Narrowed::Unchanged,
    }
}

/// Of `candidates` (not empty), the one with fewer attempts in flight ([`InFlight`]) of two
/// drawn at random (either one, at random, when they have as many): the "power of two choices"
/// spreads the reads over the instances the tips leave without sending them all to the least
/// loaded one. Uses only the instances' own state, nothing about a client.
fn two_choices(s: &EndpointState, candidates: &[SocketAddr]) -> Option<SocketAddr> {
    use rand::seq::IndexedRandom as _;
    use rand::RngExt as _;
    let mut rng = rand::rng();
    let pair: Vec<SocketAddr> = candidates.sample(&mut rng, 2).copied().collect();
    match pair.as_slice() {
        [] => None,
        [one] => Some(*one),
        [x, y] => Some(match s.load(x).cmp(&s.load(y)) {
            std::cmp::Ordering::Less => *x,
            std::cmp::Ordering::Greater => *y,
            std::cmp::Ordering::Equal => {
                if rng.random_bool(0.5) {
                    *x
                } else {
                    *y
                }
            }
        }),
        _ => unreachable!("two at most"),
    }
}

/// One attempt in flight at an instance ([`EndpointSet::in_flight`]): counted from the moment
/// it is made until its response head came, it failed, or it was dropped; a loser of a hedge
/// that runs on detached counts until its own head. `GetMempoolStream` is not counted (its
/// head waits for a transaction). Read by [`two_choices`].
struct InFlight(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// `BlockID` (service.proto): height 1, hash 2.
#[derive(Clone, PartialEq, prost::Message)]
struct BlockIdMsg {
    #[prost(uint64, tag = "1")]
    height: u64,
    #[prost(bytes = "vec", tag = "2")]
    hash: Vec<u8>,
}

/// `BlockRange` (service.proto): start 1, end 2 (other fields are not read).
#[derive(Clone, PartialEq, prost::Message)]
struct BlockRangeMsg {
    #[prost(message, optional, tag = "1")]
    start: Option<BlockIdMsg>,
    #[prost(message, optional, tag = "2")]
    end: Option<BlockIdMsg>,
}

/// The chain position the `CompactTxStreamer` read `path` with the gRPC request `body` needs,
/// read from the request alone:
///
/// - a block by height (`GetBlock`, `GetBlockNullifiers`, `GetTreeState`): that height (by
///   hash: [`Need::Any`]);
/// - a block range (`GetBlockRange`, `GetBlockRangeNullifiers`): the higher of its two ends;
/// - the tip and answers that carry no chain position but reflect the answering instance's
///   tip (`GetLatestBlock`, `GetSubtreeRoots`, the transparent-address queries): [`Need::Tip`];
/// - `GetLightdInfo` and `GetLatestTreeState`, whose answer the cache checks against the tip of
///   its key: [`Need::CheckedTip`];
/// - everything else, and a body that is not one uncompressed gRPC message that decodes:
///   [`Need::Any`].
pub fn need_of(path: &str, body: &[u8]) -> Need {
    use prost::Message;
    let Some(method) = path.strip_prefix("/cash.z.wallet.sdk.rpc.CompactTxStreamer/") else {
        return Need::Any;
    };
    let message = || crate::rpc_cache::grpc_message(body);
    match method {
        "GetBlock" | "GetBlockNullifiers" | "GetTreeState" => {
            match message().and_then(|m| BlockIdMsg::decode(m).ok()) {
                Some(id) if id.height > 0 => Need::Height(id.height),
                _ => Need::Any,
            }
        }
        "GetBlockRange" | "GetBlockRangeNullifiers" => {
            let Some(range) = message().and_then(|m| BlockRangeMsg::decode(m).ok()) else {
                return Need::Any;
            };
            let height = |id: &Option<BlockIdMsg>| id.as_ref().map_or(0, |b| b.height);
            match height(&range.start).max(height(&range.end)) {
                0 => Need::Any,
                h => Need::Height(h),
            }
        }
        "GetLightdInfo" | "GetLatestTreeState" => Need::CheckedTip,
        "GetLatestBlock"
        | "GetSubtreeRoots"
        | "GetAddressUtxos"
        | "GetAddressUtxosStream"
        | "GetTaddressBalance"
        | "GetTaddressBalanceStream"
        | "GetTaddressTxids"
        | "GetTaddressTransactions" => Need::Tip,
        _ => Need::Any,
    }
}

/// Response extension of an answer of the own lightwalletd ([`request`]): the tip the instance
/// that answered was last known to have, when the choice follows tips and that tip is known.
/// The cache reads it to leave out an answer without a chain position from an instance behind
/// the chain follower's tip (`rpc_cache::store`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnsweredTip(pub u64);

/// The field of the messages of an answer to the `CompactTxStreamer` read `path` that names a
/// block the answering instance has (a `uint64` of the top-level message), for [`TipWitness`]:
/// `BlockID.height` (`GetLatestBlock`, what the tip poll reads) and `CompactBlock.height`
/// (`GetBlock`, `GetBlockNullifiers`, `GetBlockRange`, `GetBlockRangeNullifiers`); None for
/// every other path. Not `LightdInfo.blockHeight` nor the tree states: they come from the node
/// behind the instance, which may be a block ahead of the blocks the instance serves.
fn answer_height_field(path: &str) -> Option<u32> {
    match path.strip_prefix("/cash.z.wallet.sdk.rpc.CompactTxStreamer/")? {
        "GetLatestBlock" => Some(1),
        "GetBlock" | "GetBlockNullifiers" | "GetBlockRange" | "GetBlockRangeNullifiers" => Some(2),
        _ => None,
    }
}

/// Response extension that [`take_tip_witness`] turns into a [`TipWitness`]: where the answer
/// came from and which field names its height.
#[derive(Clone)]
struct WitnessSeed {
    state: Arc<parking_lot::Mutex<EndpointState>>,
    max_age: Duration,
    addr: SocketAddr,
    /// When the answer's head came: every height the answer names counts as of then, however
    /// late its body is read.
    head_at: Instant,
    field: u32,
    network: Arc<str>,
}

/// Reads the heights an answer of an instance names while its body is read, and raises the
/// instance's known tip to the highest of them when it is dropped (`EndpointState::learn`):
/// a `GetLatestBlock` answer, a block of `GetBlock` or `GetBlockRange`. So an instance is
/// known to have a block as soon as it served it, for example to the chain follower, which
/// fetches every new tip and its blocks, without waiting for the next tip poll. Only a tip
/// the poll established and that has not aged out is raised, without extending its age; a
/// tip is never lowered or made known this way. The heights count as of when the answer's
/// head came, however late its body is read: a poll sent after that finds better.
///
/// Only the first [`WITNESS_PREFIX`] bytes of each gRPC message are looked at; the rest is
/// skipped by its length, nothing else is kept. A message whose height is not within them
/// teaches nothing; a compressed message ends the reading. Empty (it learns
/// nothing) for an answer that is not from one of the `LWD_ENDPOINTS` instances, when the
/// choice does not follow tips, and for every other read.
#[derive(Default)]
pub struct TipWitness(Option<Box<Witness>>);

struct Witness {
    seed: WitnessSeed,
    /// The 5-byte prefix of the next message, as far as it came.
    head: [u8; 5],
    head_len: usize,
    /// Bytes of the current message still to come; None between messages.
    left: Option<usize>,
    /// The first bytes of the current message.
    prefix: Vec<u8>,
    /// The highest height seen.
    highest: Option<u64>,
    /// Stop reading: a compressed message.
    done: bool,
}

/// The [`TipWitness`] of `resp` (an answer of [`request`]), taken out of its extensions.
pub fn take_tip_witness<B>(resp: &mut hyper::Response<B>) -> TipWitness {
    TipWitness(resp.extensions_mut().remove::<WitnessSeed>().map(|seed| {
        Box::new(Witness {
            seed,
            head: [0; 5],
            head_len: 0,
            left: None,
            prefix: Vec::new(),
            highest: None,
            done: false,
        })
    }))
}

impl TipWitness {
    /// The next bytes of the answer's body (gRPC messages, split anywhere).
    pub fn observe(&mut self, mut data: &[u8]) {
        let Some(w) = self.0.as_mut() else {
            return;
        };
        while !data.is_empty() && !w.done {
            match w.left {
                None => {
                    let take = (5 - w.head_len).min(data.len());
                    w.head[w.head_len..w.head_len + take].copy_from_slice(&data[..take]);
                    w.head_len += take;
                    data = &data[take..];
                    if w.head_len < 5 {
                        return;
                    }
                    w.head_len = 0;
                    if w.head[0] != 0 {
                        w.done = true;
                        return;
                    }
                    let len = u32::from_be_bytes([w.head[1], w.head[2], w.head[3], w.head[4]]);
                    w.left = Some(len as usize);
                    w.prefix.clear();
                }
                Some(left) => {
                    let take = left.min(data.len());
                    let room = WITNESS_PREFIX.saturating_sub(w.prefix.len());
                    w.prefix.extend_from_slice(&data[..take.min(room)]);
                    w.left = Some(left - take);
                    data = &data[take..];
                }
            }
            if w.left == Some(0) {
                w.message_end();
            }
        }
    }
}

impl Witness {
    fn message_end(&mut self) {
        self.left = None;
        if let Some(height) = varint_field(&self.prefix, self.seed.field).filter(|h| *h > 0) {
            if self.highest.is_none_or(|h| height > h) {
                self.highest = Some(height);
            }
        }
        self.prefix.clear();
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        let Some(height) = self.highest else {
            return;
        };
        let at = self.seed.head_at;
        let raised = self
            .seed
            .state
            .lock()
            .learn(self.seed.addr, height, at, self.seed.max_age);
        if raised {
            crate::health::record_lwd_tip_learned(&self.seed.network);
        }
    }
}

/// The value of the `uint64` field `field` of the protobuf message that starts with `buf` (its
/// first bytes only): None when `buf` ends before it, or holds something that is not protobuf.
fn varint_field(buf: &[u8], field: u32) -> Option<u64> {
    fn varint(buf: &mut &[u8]) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = buf.split_first()?;
            *buf = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    let mut buf = buf;
    while !buf.is_empty() {
        let key = varint(&mut buf)?;
        let skip = match key & 7 {
            0 => {
                let value = varint(&mut buf)?;
                if key >> 3 == u64::from(field) {
                    return Some(value);
                }
                0
            }
            1 => 8,
            2 => usize::try_from(varint(&mut buf)?).ok()?,
            5 => 4,
            _ => return None,
        };
        buf = buf.get(skip..)?;
    }
    None
}

/// The timeout of one tip poll answer for the poll interval `every`.
fn tip_poll_timeout(every: Duration) -> Duration {
    every.clamp(TIP_POLL_MIN_TIMEOUT, TIP_POLL_TIMEOUT)
}

/// Start the tip poll of the own lightwalletd's instances (once, after [`init`]): when
/// `LWD_ENDPOINTS` is set, `LWD_TIP_AWARE` is on and `LWD_TIP_POLL_MS` is not `0`, every
/// `LWD_TIP_POLL_MS`, and as soon as the chain tip the process knows changes
/// ([`poll_tips_now`]), each resolved address is sent a `GetLatestBlock` ([`poll_tips`]).
/// Nothing is polled while the name resolves to a single address (there is no choice to make).
pub fn spawn_tip_poller(network: &str) {
    let Some(t) = TRANSPORT.get() else {
        return;
    };
    let (Some(set), true, Some(every)) = (
        t.endpoints.as_ref(),
        t.settings.tip_aware,
        t.settings.tip_poll,
    ) else {
        return;
    };
    let network = network.to_string();
    tokio::spawn(async move { run_tip_poller(set, &network, every, &TIP_CHANGED).await });
}

/// The chain tip the process knows: its height and the instant it goes stale (None: unknown;
/// `store::TipCell`), for the choice of [`Need::CheckedTip`] reads
/// ([`EndpointSet::set_chain_tip`]). Without `LWD_ENDPOINTS` nothing happens.
pub fn note_chain_tip(tip: Option<(u64, Instant)>) {
    if let Some(set) = TRANSPORT.get().and_then(|t| t.endpoints.as_ref()) {
        set.set_chain_tip(tip);
    }
}

/// Woken when the chain tip the process knows changes ([`poll_tips_now`]).
static TIP_CHANGED: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

/// The chain tip the process knows changed (a new block or a reorg): the tip poll runs a round
/// now instead of at its next tick, so that the instance that has the new block is known to
/// have it within one poll round trip, or after the round in flight (at most the poll timeout
/// later while an address does not answer). A change during a round makes one more round
/// after it.
/// Without a poller nothing happens.
pub fn poll_tips_now() {
    #[cfg(test)]
    tests::POLL_TIPS_NOW.with(|n| n.set(n.get() + 1));
    TIP_CHANGED.notify_one();
}

/// The tip poll of `set`: a round ([`poll_tips`]) every `every`, and one at once when `wake` is
/// notified ([`poll_tips_now`]; the next tick then counts from it). Rounds never overlap.
async fn run_tip_poller(
    set: &EndpointSet,
    network: &str,
    every: Duration,
    wake: &tokio::sync::Notify,
) {
    let mut clients = TipPollClients::default();
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = wake.notified() => tick.reset(),
        }
        poll_tips(&mut clients, set, network, tip_poll_timeout(every)).await;
    }
}

/// The tip poll's connections: one client (one HTTP/2 connection) per address, replaced after
/// a failed poll of that address only, dropped when the address leaves the list, and all of
/// them while the list has fewer than two addresses.
pub type TipPollClients = HashMap<SocketAddr, LwdClient>;

/// One round of the tip poll: a `GetLatestBlock` to each address of `set` at once, each bounded
/// by `timeout`, on the address's own connection ([`TipPollClients`]). An address that answers
/// has its tip recorded, unless it left the list or the list shrank below two addresses
/// meanwhile ([`EndpointSet::record_tip`]); one that does not keeps the tip it had until the
/// tip's age limit ([`tip_max_age`]), then its tip is not known. The poll is not a call of the
/// gateway: it is not retried, hedged or counted in `/healthz`, and a failed poll does not
/// skip the instance. Sets `ohttp_lwd_backend_tip_lag_blocks` (per position in the sorted
/// address list, never an address) and counts `ohttp_lwd_tip_polls_total`. With a single
/// address nothing is sent, and no tip and no connection is kept. Returns the number of
/// addresses that did not answer.
pub async fn poll_tips(
    clients: &mut TipPollClients,
    set: &EndpointSet,
    network: &str,
    timeout: Duration,
) -> usize {
    let addrs = set.addrs().await;
    clients.retain(|a, _| addrs.contains(a));
    if addrs.len() < 2 {
        set.state.lock().tips.clear();
        clients.clear();
        crate::health::clear_lwd_backend_tip_lag(network);
        return 0;
    }
    let polls: Vec<_> = addrs
        .iter()
        .map(|addr| {
            let client = clients.entry(*addr).or_insert_with(fresh_client).clone();
            let addr = *addr;
            async move {
                let sent = Instant::now();
                let answer = poll_tip(&client, addr, timeout).await;
                // Recorded as it arrives: an instance that does not answer delays no other. As
                // of when the poll was sent: an answer seen since then may know better.
                match answer {
                    Some(height) => set.record_tip(addr, height, sent),
                    None => set.poll_failed(addr),
                }
                answer
            }
        })
        .collect();
    let answers = futures_util::future::join_all(polls).await;
    let now = Instant::now();
    for (addr, answer) in addrs.iter().zip(&answers) {
        match answer {
            Some(_) => crate::health::record_lwd_tip_poll(network, "ok"),
            None => {
                // A new connection for the next poll of this address: one that hangs is not
                // reused.
                clients.remove(addr);
                crate::health::record_lwd_tip_poll(network, "failed");
            }
        }
    }
    let tips: Vec<Option<u64>> = {
        let s = set.state.lock();
        addrs
            .iter()
            .map(|a| s.fresh_tip(a, now, set.tip_max_age))
            .collect()
    };
    let highest = tips.iter().flatten().copied().max();
    let lags: Vec<i64> = tips
        .iter()
        .map(|t| match (t, highest) {
            (Some(t), Some(h)) => i64::try_from(h - t).unwrap_or(i64::MAX),
            _ => -1,
        })
        .collect();
    crate::health::set_lwd_backend_tip_lag(network, &lags);
    answers.iter().filter(|a| a.is_none()).count()
}

/// The tip height `addr` answers `GetLatestBlock` with, within `timeout`; None for any error,
/// a status other than OK, an answer that is not one `BlockID` with a height, or more than
/// [`TIP_POLL_MAX_BYTES`].
async fn poll_tip<C>(
    client: &Client<C, Full<Bytes>>,
    addr: SocketAddr,
    timeout: Duration,
) -> Option<u64>
where
    C: Connect + Clone + Send + Sync + 'static,
{
    use http_body_util::BodyExt;
    use prost::Message;
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{addr}{GET_LATEST_BLOCK_PATH}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .ok()?;
    let answer = async {
        let resp = client.request(req).await.ok()?;
        let ok = |v: Option<&hyper::header::HeaderValue>| v.is_none_or(|v| v.as_bytes() == b"0");
        if resp.status() != 200 || !ok(resp.headers().get("grpc-status")) {
            return None;
        }
        let collected = http_body_util::Limited::new(resp.into_body(), TIP_POLL_MAX_BYTES)
            .collect()
            .await
            .ok()?;
        let status = collected.trailers().and_then(|t| t.get("grpc-status"));
        if status.is_none_or(|v| v.as_bytes() != b"0") {
            return None;
        }
        let body = collected.to_bytes();
        let id = BlockIdMsg::decode(crate::rpc_cache::grpc_message(&body)?).ok()?;
        (id.height > 0).then_some(id.height)
    };
    tokio::time::timeout(timeout, answer).await.ok().flatten()
}

/// Why a call to lightwalletd got no response head.
#[derive(Debug)]
pub enum RequestError {
    /// No head within the call's head deadline.
    Timeout,
    Http(hyper_util::client::legacy::Error),
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::Timeout => write!(f, "deadline has elapsed"),
            RequestError::Http(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RequestError {}

impl RequestError {
    fn is_connect(&self) -> bool {
        matches!(self, RequestError::Http(e) if e.is_connect())
    }

    /// The error says that no byte of the request was written to a connection, so the call may
    /// be sent again whatever it is. From the HTTP client's sources (hyper 1.x, HTTP/2), the
    /// error it wraps is one of exactly two kinds then:
    ///
    /// - *canceled*: the connection gave the request back unsent (it was not ready, or its
    ///   task ended with the request still queued and unread). The client itself sends such a
    ///   request again when the connection was a reused pooled one; this is the same error on
    ///   a connection that was new.
    /// - *closed*: the connection was closed between its handshake and the moment the request
    ///   would have been handed to it.
    ///
    /// This is read from the sources of the HTTP client at the versions of the lock file
    /// (hyper 1.12, hyper-util 0.1.21), not promised by their documentation: check it again
    /// when either is updated. There, *canceled* is made only where the request is still in
    /// hand (`client::conn::http2::SendRequest::try_send_request`, and the drop of a queued
    /// request the connection task never took), *closed* only by `SendRequest::poll_ready`,
    /// and every failure after the connection task took the request is an HTTP/2, I/O or
    /// user error. `a_request_the_connection_gave_back_was_not_written` and the tests of a
    /// refused stream and of a connection that shuts down or fails after the request hold
    /// both sides.
    ///
    /// Every other error is ambiguous and false here: the client reports a failed handshake,
    /// a request the connection refused to start and a stream or connection that failed after
    /// the request was written as the same kind. A connect error is not covered either (see
    /// `is_connect`), nor is a deadline.
    pub fn not_written(&self) -> bool {
        match self {
            RequestError::Http(e) => std::error::Error::source(e)
                .and_then(|cause| cause.downcast_ref::<hyper::Error>())
                .is_some_and(hyper_not_written),
            RequestError::Timeout => false,
        }
    }
}

/// See [`RequestError::not_written`].
fn hyper_not_written(e: &hyper::Error) -> bool {
    e.is_canceled() || e.is_closed()
}

/// The call-specific part of [`request`].
#[derive(Clone, Copy, Debug)]
pub struct CallOpts<'a> {
    pub network: &'a str,
    /// Bound on connecting and receiving the response head (both attempts together).
    pub head: Duration,
    /// For `ohttp_lwd_timeouts_total` (None: not counted there).
    pub class: Option<&'static str>,
    /// Use the shared pooled client for the first attempt (`LWD_CONNECTION_POOL`).
    pub pooled: bool,
    /// The call may be hedged (a read that is not a heavy call, see
    /// `enforcement::is_heavy_lwd_call`; the other conditions are checked here).
    pub may_hedge: bool,
}

/// Send `req` and return its response head, with the instance choice, the hedge and the one
/// retry described in the module documentation.
pub async fn request(
    req: Request<Full<Bytes>>,
    opts: CallOpts<'_>,
) -> Result<hyper::Response<hyper::body::Incoming>, RequestError> {
    let (own, endpoints, hedging) = match TRANSPORT.get() {
        Some(t) => (
            req.uri()
                .authority()
                .is_some_and(|a| a.as_str() == t.settings.lwd_addr),
            t.endpoints.as_ref(),
            Some(t.hedging.clone()),
        ),
        None => (false, None, None),
    };
    request_with(
        req,
        opts,
        own,
        if own { endpoints } else { None },
        hedging.as_ref(),
    )
    .await
}

/// A response head, or why there is none.
type Head = Result<hyper::Response<hyper::body::Incoming>, RequestError>;

/// One attempt in flight. It owns what it needs, so the loser of a hedge can outlive its call.
struct Attempt {
    head: BoxFuture<'static, Head>,
    /// Tells whether the HTTP client has given the request to a connection yet.
    connection: CaptureConnection,
}

impl Attempt {
    /// The request was given to a connection: it may be at lightwalletd. False while the
    /// attempt was not polled, still connects, or failed before that: dropping it then sends
    /// nothing and cancels nothing. True is not proof that it was sent: it stays true when a
    /// pooled connection gave the request back and the client is connecting again for it.
    /// Such a loser is detached like one that was sent, and its call then runs as any other
    /// (one more read; nothing is cancelled by it).
    fn handed_over(&self) -> bool {
        self.connection.connection_metadata().is_some()
    }
}

/// One attempt's result, the instance it went to, whether a hedge was sent (the call's
/// second send: no retry after it), whether a failure was already settled and counted, and
/// the tip the instance was known to have when the attempt was sent.
type Attempted = (Head, Option<SocketAddr>, bool, bool, Option<u64>);

/// [`request`] with the transport given: `own` = a call to the gateway's own lightwalletd;
/// `hedging` None = no hedged reads.
pub async fn request_with(
    req: Request<Full<Bytes>>,
    opts: CallOpts<'_>,
    own: bool,
    endpoints: Option<&EndpointSet>,
    hedging: Option<&Hedging>,
) -> Head {
    let client = if opts.pooled {
        crate::lwd::lwd_client()
    } else {
        fresh_client()
    };
    request_on(&client, req, opts, own, endpoints, hedging).await
}

/// [`request_with`] with the client of the first attempt given (the retry and the hedge always
/// use a new connection of their own).
async fn request_on<C>(
    client: &Client<C, Full<Bytes>>,
    req: Request<Full<Bytes>>,
    opts: CallOpts<'_>,
    own: bool,
    endpoints: Option<&EndpointSet>,
    hedging: Option<&Hedging>,
) -> Head
where
    C: Connect + Clone + Send + Sync + 'static,
{
    // One absolute deadline, fixed before the instances are resolved: resolution and every
    // attempt share it.
    let start = Instant::now();
    let deadline = start + opts.head;
    let path = req.uri().path().to_string();
    let retry_reads = own && is_idempotent(&path);
    // The mempool long poll sends its head with its first message, and an address query may
    // legitimately take most of its deadline: no hedge, and a late head is not a failure of
    // the instance. Both still get the retry after a transport error.
    let slow_head = waits_for_its_head(&path);
    let addrs = match endpoints {
        Some(set) => set.addrs_until(deadline).await,
        None => Vec::new(),
    };
    // The chain position the read needs, from its request (only when the choice follows tips
    // and the call may be sent to any instance).
    // None for a call that is not a read: the random choice on every attempt.
    let need = match endpoints {
        Some(set) if set.tip_aware() && retry_reads => {
            Some(need_of(&path, &body_bytes(req.body())))
        }
        _ => None,
    };
    // The field of the answer that names a height its instance has ([`TipWitness`]).
    let witness = need.and_then(|_| answer_height_field(&path));
    let pick = |avoid: Option<SocketAddr>, turn: Turn| {
        endpoints.and_then(|set| {
            let (addr, choice) = set.pick_for(&addrs, avoid, Instant::now(), need, turn);
            if let Some(choice) = choice {
                crate::health::record_lwd_tip_pick(opts.network, turn.label(), choice.label());
            }
            addr
        })
    };

    let first_addr = pick(None, Turn::First);
    // The tip the instance was known to have when the attempt was sent (see `stamped`).
    let first_tip = tip_of(endpoints, first_addr);
    // The attempts in flight per instance ([`two_choices`]), except the mempool long poll: it
    // waits for its head until a transaction comes, which says nothing of the instance's load.
    let long_poll = path.rsplit('/').next() == Some("GetMempoolStream");
    let in_flight = |addr: Option<SocketAddr>| {
        endpoints
            .filter(|_| !long_poll)
            .and_then(|set| set.in_flight(addr))
    };
    let first = attempt(client, &req, first_addr, deadline, in_flight(first_addr));
    let hedge = match (hedging, endpoints) {
        (Some(h), Some(set)) if retry_reads && !slow_head && opts.may_hedge => h
            .delay
            .for_head(opts.head)
            .filter(|d| *d < opts.head)
            .map(|d| (start + d, h, set)),
        _ => None,
    };
    let (result, addr, hedge_sent, accounted, sent_tip) = match hedge {
        None => (first.head.await, first_addr, false, false, first_tip),
        Some((at, h, set)) => {
            h.rate.record_read(start);
            hedged(
                first,
                first_addr,
                first_tip,
                at,
                h,
                set,
                &addrs,
                &req,
                deadline,
                opts,
                need.unwrap_or(Need::Any),
            )
            .await
        }
    };
    let err = match result {
        Ok(resp) => {
            settle(endpoints, addr, true);
            if own {
                crate::health::record_lwd_call(opts.network, true);
            }
            return Ok(stamped(
                resp,
                endpoints,
                addr,
                sent_tip,
                witness,
                opts.network,
            ));
        }
        Err(e) => e,
    };
    let timed_out = matches!(err, RequestError::Timeout);
    // A late head of a slow-head read is not a failure of the instance (C10).
    let instance_failed = !(timed_out && slow_head);
    if instance_failed && !accounted {
        settle(endpoints, addr, false);
    }
    if timed_out && !accounted {
        if let Some(class) = opts.class {
            crate::health::record_lwd_timeout(opts.network, class, "head");
        }
        if !slow_head {
            crate::lwd::reset_pool(opts.network);
        }
    }
    let connect = err.is_connect();
    // Not written to the connection: as safe to send again as after a connect error, for
    // every call. A read gets its retry after any transport error anyway.
    let unsent = !connect && err.not_written();
    let retry = !hedge_sent && (connect || unsent || (retry_reads && !timed_out));
    let remaining = deadline.saturating_duration_since(Instant::now());
    if !retry || remaining.is_zero() {
        if own && instance_failed {
            crate::health::record_lwd_call(opts.network, false);
        }
        return Err(err);
    }

    let second_addr = pick(addr, Turn::Retry);
    let second_tip = tip_of(endpoints, second_addr);
    if connect {
        tracing::debug!(to = ?second_addr, "lightwalletd connect retry");
        tracing::warn!(error = %err, "lightwalletd connect failed, retrying once");
        crate::health::record_lwd_connect_retry();
        tokio::time::sleep(CONNECT_RETRY_DELAY.min(remaining)).await;
    } else if unsent && !retry_reads {
        tracing::warn!(error = %err, "lightwalletd connection ended before the request was written to it, sending it once on a new connection");
        let call = if path.ends_with("/SendTransaction") {
            "send"
        } else {
            "other"
        };
        crate::health::record_lwd_unsent_retry(opts.network, call);
    } else {
        tracing::debug!(to = ?second_addr, "lightwalletd read retry");
        tracing::warn!(error = %err, path = %req.uri().path(), "lightwalletd read failed before its answer, retrying once");
        crate::health::record_lwd_read_retry(opts.network, "error");
    }
    // Always a new connection: a pooled one may be the one that hangs.
    let second = attempt(
        &fresh_client(),
        &req,
        second_addr,
        deadline,
        in_flight(second_addr),
    )
    .head
    .await;
    let ok = second.is_ok();
    let timed_out = matches!(second, Err(RequestError::Timeout));
    let instance_failed = !ok && !(timed_out && slow_head);
    if ok || instance_failed {
        settle(endpoints, second_addr, ok);
        if own {
            crate::health::record_lwd_call(opts.network, ok);
        }
    }
    if timed_out {
        if let Some(class) = opts.class {
            crate::health::record_lwd_timeout(opts.network, class, "head");
        }
    }
    second.map(|resp| {
        stamped(
            resp,
            endpoints,
            second_addr,
            second_tip,
            witness,
            opts.network,
        )
    })
}

/// The known tip of `addr` ([`EndpointSet::known_tip`]).
fn tip_of(endpoints: Option<&EndpointSet>, addr: Option<SocketAddr>) -> Option<u64> {
    endpoints
        .zip(addr)
        .and_then(|(set, addr)| set.known_tip(addr))
}

/// `resp` with [`AnsweredTip`]: the lower of the ones known of `sent_tip`, the tip `addr` (the
/// instance that answered) was known to have when the attempt was sent, and the one it is
/// known to have now (the one known, when only one is). A poll that records a newer tip while
/// the call runs does not make the answer look newer than the tip known when it was sent; when
/// none was known then, the tip known when the head came is used (a tip on the answer can only
/// keep it out of the cache). A tip that aged out meanwhile still counts. None of either (the
/// switch off, one address, no poll answer): no tip on the answer. With `witness` (the field
/// of [`answer_height_field`]) the answer also carries what [`take_tip_witness`] needs to
/// learn from its body the height `addr` has; the heights it names do not change its own tip.
fn stamped(
    mut resp: hyper::Response<hyper::body::Incoming>,
    endpoints: Option<&EndpointSet>,
    addr: Option<SocketAddr>,
    sent_tip: Option<u64>,
    witness: Option<u32>,
    network: &str,
) -> hyper::Response<hyper::body::Incoming> {
    let tip = match (sent_tip, tip_of(endpoints, addr)) {
        (Some(sent), Some(now)) => Some(sent.min(now)),
        (sent, now) => sent.or(now),
    };
    if let Some(tip) = tip {
        resp.extensions_mut().insert(AnsweredTip(tip));
    }
    if let (Some(set), Some(addr), Some(field)) = (endpoints, addr, witness) {
        resp.extensions_mut().insert(WitnessSeed {
            state: set.state.clone(),
            max_age: set.tip_max_age,
            addr,
            head_at: Instant::now(),
            field,
            network: Arc::from(network),
        });
    }
    resp
}

/// The bytes of a request body that is all in memory.
fn body_bytes(body: &Full<Bytes>) -> Bytes {
    use futures_util::FutureExt;
    use http_body_util::BodyExt;
    match body.clone().collect().now_or_never() {
        Some(Ok(collected)) => collected.to_bytes(),
        _ => Bytes::new(),
    }
}

/// Race `first` against a hedge to a different instance started at `hedge_at` (when the first
/// has no head by then, another instance exists, a hedge permit is free and the rate cap allows
/// one). The first head wins; the other attempt, when it is still running, goes on in a task
/// of its own ([`detach_loser`]). The loser of the race
/// is not a failure: it is not counted as a timeout or as a failed call, and does not count
/// towards replacing the pool (it was only slower); an instance that loses hedges in a row is
/// skipped for a while ([`EndpointSet::hedge_lost`]). An attempt that fails while the other still runs is
/// settled as failed at once (its instance is skipped), and the other one is awaited; when both
/// fail, the first attempt's error is returned for the caller to settle and count.
#[allow(clippy::too_many_arguments)]
async fn hedged(
    mut first: Attempt,
    first_addr: Option<SocketAddr>,
    first_tip: Option<u64>,
    hedge_at: Instant,
    hedging: &Hedging,
    set: &EndpointSet,
    addrs: &[SocketAddr],
    req: &Request<Full<Bytes>>,
    deadline: Instant,
    opts: CallOpts<'_>,
    need: Need,
) -> Attempted {
    tokio::select! {
        r = &mut first.head => return (r, first_addr, false, false, first_tip),
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(hedge_at)) => {}
    }
    let pick = set.hedge_pick(addrs, first_addr, Instant::now(), need);
    let (choice, below) = (pick.choice, pick.below);
    // A stream (a block range) from an instance below its top sends a head and the blocks it
    // has, and its error only in the trailers: such a hedge would win with a stream that fails
    // at the top block. The hedge within the slack is for reads of one answer only.
    let second_addr = pick
        .addr
        .filter(|_| !(below && crate::lwd::is_streaming_rpc(req.uri().path())));
    let choice = match (second_addr, pick.addr) {
        (None, Some(_)) => Some(TipChoice::NoneAtHeight),
        _ => choice,
    };
    let Some(second_addr) = second_addr else {
        if choice == Some(TipChoice::NoneAtHeight) {
            // No other instance is known to have the height, or to be within the slack below
            // it: a hedge would only spend a permit.
            crate::health::record_lwd_tip_pick(opts.network, "hedge", "none_at_height");
        }
        return (first.head.await, first_addr, false, false, first_tip);
    };
    let Ok(permit) = hedging.permits.clone().try_acquire_owned() else {
        crate::health::record_lwd_hedge(opts.network, "no_permit");
        return (first.head.await, first_addr, false, false, first_tip);
    };
    if !hedging.rate.try_hedge(Instant::now()) {
        crate::health::record_lwd_hedge(opts.network, "rate_limited");
        // Not hedged: the permit goes back before the wait for the first attempt, which may
        // last until the deadline.
        drop(permit);
        return (first.head.await, first_addr, false, false, first_tip);
    }
    // Held until the race ends (this function returns), also while the first attempt still
    // runs after the hedge failed.
    let _permit = permit;
    crate::health::record_lwd_hedge(opts.network, "started");
    if let Some(choice) = choice {
        crate::health::record_lwd_tip_pick(opts.network, "hedge", choice.label());
    }
    tracing::debug!(path = %req.uri().path(), to = %second_addr, "lightwalletd read without a head yet: hedged on another instance");
    let second_tip = set.known_tip(second_addr);
    // `below`: sent within the slack below the height of a read only the first attempt's
    // instance is known to have (`by_tip`). It answers the block if it got it since its tip
    // was last known, else an error head at once, which must not win over the first attempt
    // (known to have the height) and fail the read. Such a head ends the hedge; the call
    // waits for the first attempt, and answers with the hedge's error head only when the first
    // attempt failed already. Every other hedge's error head wins as before.
    let mut second = attempt(
        &fresh_client(),
        req,
        Some(second_addr),
        deadline,
        set.in_flight(Some(second_addr)),
    );
    let mut first_err: Option<RequestError> = None;
    let mut second_failed = false;
    loop {
        tokio::select! {
            r = &mut first.head, if first_err.is_none() => match r {
                Ok(resp) => {
                    if !second_failed {
                        // The hedge is still running: it lost.
                        detach_loser(hedging, opts.network, second);
                    }
                    return (Ok(resp), first_addr, true, false, first_tip);
                }
                Err(e) => {
                    if second_failed {
                        return (Err(e), first_addr, true, false, None);
                    }
                    // Settled now: the hedge may still answer for the call.
                    settle(Some(set), first_addr, false);
                    if matches!(e, RequestError::Timeout) {
                        if let Some(class) = opts.class {
                            crate::health::record_lwd_timeout(opts.network, class, "head");
                        }
                    }
                    first_err = Some(e);
                }
            },
            r = &mut second.head, if !second_failed => match r {
                Ok(resp) if below && first_err.is_none() && is_error_head(&resp) => {
                    // The instance answered (it is not skipped): it does not have the height.
                    crate::health::record_lwd_hedge(opts.network, "below_ignored");
                    set.mark_ok(second_addr);
                    second_failed = true;
                }
                Ok(resp) => {
                    crate::health::record_lwd_hedge(opts.network, "won");
                    // The first attempt still has no head: its instance lost this hedge. Not a
                    // failure of lightwalletd (no timeout, no /healthz outcome, no pool
                    // replacement); only an instance that keeps losing is skipped for a while.
                    if let (None, Some(lost)) = (&first_err, first_addr) {
                        if set.hedge_lost(lost, Instant::now()) {
                            crate::health::record_lwd_hedge(opts.network, "loser_skipped");
                            tracing::debug!(addr = %lost, "lightwalletd instance keeps losing hedges: skipped");
                        }
                    }
                    if first_err.is_none() {
                        detach_loser(hedging, opts.network, first);
                    }
                    return (Ok(resp), Some(second_addr), true, false, second_tip);
                }
                Err(e) => {
                    settle(Some(set), Some(second_addr), false);
                    if matches!(e, RequestError::Timeout) {
                        if let Some(class) = opts.class {
                            crate::health::record_lwd_timeout(opts.network, class, "head");
                        }
                    }
                    if let Some(first) = first_err.take() {
                        // Both failed; the first was settled and counted above.
                        return (Err(first), first_addr, true, true, None);
                    }
                    second_failed = true;
                }
            },
        }
    }
}

/// A response head that says the call failed: an HTTP status other than 200, or a gRPC status
/// other than OK in the head (a trailers-only answer).
fn is_error_head<B>(resp: &hyper::Response<B>) -> bool {
    resp.status() != hyper::StatusCode::OK
        || resp
            .headers()
            .get("grpc-status")
            .is_some_and(|v| v.as_bytes() != b"0")
}

fn settle(endpoints: Option<&EndpointSet>, addr: Option<SocketAddr>, ok: bool) {
    let (Some(set), Some(addr)) = (endpoints, addr) else {
        return;
    };
    if ok {
        set.mark_ok(addr);
    } else {
        tracing::debug!(addr = %addr, "lightwalletd instance failed");
        tracing::warn!(
            eject_secs = EJECT_FOR.as_secs(),
            "lightwalletd instance failed: skipped while another one answers"
        );
        set.mark_failed(addr, Instant::now());
    }
}

/// The attempt that lost a hedge race, still without a head: instead of being cancelled it runs
/// to its end in a task of its own, and its answer is discarded. A cancelled call makes
/// lightwalletd cancel the node RPC behind it, which can cost the node an RPC slot.
///
/// - **Bounds**: the head by the call's own head deadline (inside the attempt), the body by
///   [`DETACHED_DRAIN_TIMEOUT`] and [`DETACHED_DRAIN_MAX_BYTES`]. The body is read because a
///   server stream sends its head with its first message while the call still runs: dropping
///   it there would cancel the call all the same. A loser cut by one of the bounds is
///   cancelled then, as every call that runs into its deadline (`event="loser_expired"`).
/// - **Permits**: one of [`Hedging::detached`] (as many as `LWD_HEDGE_MAX_INFLIGHT`), held
///   until the task is gone. None free: the loser is cancelled as before
///   (`event="loser_cancelled"`). It holds no hedge permit (that one goes back when the race
///   ends, so losers on an instance that hangs do not use up the hedges) and no permit of the
///   caller (`MAX_INFLIGHT_LWD` covers the attempt whose answer the caller reads), so it never
///   keeps a request waiting; it is one more call at lightwalletd, at most
///   `LWD_HEDGE_MAX_INFLIGHT` of them at a time.
/// - **No outcome**: whatever the loser ends with settles nothing (no `/healthz` outcome, no
///   timeout counted, the instance neither skipped nor cleared: a late head does not reset its
///   lost hedges), exactly as when it was cancelled.
///
/// A loser whose request was not given to a connection yet (never polled, or still
/// connecting) is dropped instead, without an event: nothing of it is at lightwalletd, and
/// detaching it would send a call after the answer is there.
///
/// When the caller itself goes away during the race, both attempts are dropped as before.
fn detach_loser(hedging: &Hedging, network: &str, loser: Attempt) {
    if !loser.handed_over() {
        return;
    }
    let Ok(permit) = hedging.detached.clone().try_acquire_owned() else {
        crate::health::record_lwd_hedge(network, "loser_cancelled");
        // Dropped here: cancelled.
        return;
    };
    crate::health::record_lwd_hedge(network, "loser_detached");
    let network = network.to_string();
    tokio::spawn(async move {
        let _permit = permit;
        let ended = match loser.head.await {
            Ok(resp) => {
                // For the tests: the loser has its head and reads its body from here on.
                #[cfg(test)]
                crate::health::record_lwd_hedge(&network, tests::LOSER_HAS_ITS_HEAD);
                drained(
                    resp.into_body(),
                    DETACHED_DRAIN_TIMEOUT,
                    DETACHED_DRAIN_MAX_BYTES,
                )
                .await
            }
            // Cut by the head deadline: the attempt dropped its request.
            Err(RequestError::Timeout) => false,
            Err(RequestError::Http(_)) => true,
        };
        if !ended {
            crate::health::record_lwd_hedge(&network, "loser_expired");
        }
    });
}

/// Read `body` to its end and discard it; false when `timeout` passed or more than
/// `max_bytes` came first (the caller drops it, which cancels the call): the data of its
/// frames, a frame without data counted as one byte. A body that ends with an error has
/// ended.
async fn drained<B>(mut body: B, timeout: Duration, max_bytes: usize) -> bool
where
    B: hyper::body::Body + Unpin,
{
    use bytes::Buf;
    use http_body_util::BodyExt;
    let end = tokio::time::Instant::now() + timeout;
    let mut left = max_bytes;
    let mut frames = 0u32;
    loop {
        // Checked here as well: a timeout polls its future first, so frames that are always
        // ready would never let it fire.
        if tokio::time::Instant::now() >= end {
            return false;
        }
        // Frames that are always ready never let this task wait: it gives way to the others
        // now and then.
        frames = frames.wrapping_add(1);
        if frames.is_multiple_of(DETACHED_DRAIN_YIELD_EVERY) {
            tokio::task::yield_now().await;
        }
        match tokio::time::timeout_at(end, body.frame()).await {
            Err(_) => return false,
            Ok(None) | Ok(Some(Err(_))) => return true,
            Ok(Some(Ok(frame))) => {
                // Every frame costs at least one byte of the bound: frames without data
                // (empty ones, trailers) cannot go on for ever either.
                let n = frame.data_ref().map_or(0, |data| data.remaining()).max(1);
                if n > left {
                    return false;
                }
                left -= n;
            }
        }
    }
}

/// One attempt: `req` (sent to `addr` instead of its authority when given) on `client`, until
/// `deadline`, counted in `in_flight` until its head came. The future owns the request and its
/// handle on the client; nothing is sent before it is polled.
fn attempt<C>(
    client: &Client<C, Full<Bytes>>,
    req: &Request<Full<Bytes>>,
    addr: Option<SocketAddr>,
    deadline: Instant,
    in_flight: Option<InFlight>,
) -> Attempt
where
    C: Connect + Clone + Send + Sync + 'static,
{
    let mut copy = Request::new(req.body().clone());
    *copy.method_mut() = req.method().clone();
    *copy.uri_mut() = match addr {
        Some(addr) => with_authority(req.uri(), addr),
        None => req.uri().clone(),
    };
    *copy.version_mut() = req.version();
    *copy.headers_mut() = req.headers().clone();
    let deadline = tokio::time::Instant::from_std(deadline);
    let connection = capture_connection(&mut copy);
    let sent = client.request(copy);
    Attempt {
        head: Box::pin(async move {
            // Counted until the head came, the attempt failed or it was dropped.
            let _in_flight = in_flight;
            match tokio::time::timeout_at(deadline, sent).await {
                Ok(Ok(resp)) => Ok(resp),
                Ok(Err(e)) => Err(RequestError::Http(e)),
                Err(_) => Err(RequestError::Timeout),
            }
        }),
        connection,
    }
}

/// `uri` with its authority replaced by `addr` (scheme and path kept).
fn with_authority(uri: &hyper::Uri, addr: SocketAddr) -> hyper::Uri {
    let mut parts = uri.clone().into_parts();
    match hyper::http::uri::Authority::try_from(addr.to_string().as_str()) {
        Ok(a) => parts.authority = Some(a),
        Err(_) => return uri.clone(),
    }
    hyper::Uri::from_parts(parts).unwrap_or_else(|_| uri.clone())
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn instances_are_deduplicated_and_counted_per_family() {
        use super::{dedup_addrs, distinct_instances};
        let a: std::net::SocketAddr = "192.0.2.1:9067".parse().unwrap();
        let b: std::net::SocketAddr = "192.0.2.2:9067".parse().unwrap();
        let a6: std::net::SocketAddr = "[2001:db8::1]:9067".parse().unwrap();
        let b6: std::net::SocketAddr = "[2001:db8::2]:9067".parse().unwrap();
        assert_eq!(dedup_addrs(vec![b, a, b]), vec![a, b], "one address once");
        assert_eq!(distinct_instances(&[]), 1, "an empty list goes to LWD_ADDR");
        assert_eq!(distinct_instances(&[a, a]), 1, "a duplicate");
        assert_eq!(distinct_instances(&[a, a6]), 1, "dual-stack");
        assert_eq!(distinct_instances(&[a, b, a6]), 2);
        assert_eq!(distinct_instances(&[a, a6, b6]), 2);
    }

    /// The instances listed: every resolved address once, a recently failed one included; none
    /// without `LWD_ENDPOINTS`.
    #[tokio::test]
    async fn every_resolved_address_is_listed_once_failed_ones_included() {
        use super::{instance_addrs_of, EndpointSet};
        let a: std::net::SocketAddr = "192.0.2.1:9067".parse().unwrap();
        let b: std::net::SocketAddr = "192.0.2.2:9067".parse().unwrap();
        let set = EndpointSet::fixed(vec![a, b, a]);
        set.mark_failed(b, std::time::Instant::now());
        assert_eq!(instance_addrs_of(Some(&set)).await, vec![a, b]);
        assert!(instance_addrs_of(None).await.is_empty());
    }

    /// A call to one address goes there only: after that address closed the connection, no
    /// retry goes to it again or to the logical address the URI names.
    #[tokio::test]
    async fn a_call_to_one_address_does_not_go_elsewhere() {
        use super::{request_at, CallOpts};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let closing = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let logical = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = (closing.local_addr().unwrap(), logical.local_addr().unwrap());
        let (a_seen, b_seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let seen = a_seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = closing.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        let seen = b_seen.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = logical.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        let req = hyper::Request::builder()
            .method("POST")
            .uri(format!(
                "http://{b}/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange"
            ))
            .body(http_body_util::Full::new(axum::body::Bytes::new()))
            .unwrap();
        let opts = CallOpts {
            network: "test",
            head: std::time::Duration::from_secs(2),
            class: None,
            pooled: false,
            may_hedge: true,
        };
        assert!(request_at(req, a, opts).await.is_err());
        assert_eq!(
            a_seen.load(Ordering::SeqCst),
            1,
            "one connection to the address"
        );
        assert_eq!(
            b_seen.load(Ordering::SeqCst),
            0,
            "none to the logical address"
        );
    }

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    thread_local! {
        /// Calls of [`poll_tips_now`] on this thread (for the tests of who calls it).
        pub(crate) static POLL_TIPS_NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// Counted in test builds, as an `event` of the hedge counter, when a detached loser has
    /// its response head and starts to read its body (`detach_loser`).
    pub(super) const LOSER_HAS_ITS_HEAD: &str = "test_loser_has_its_head";

    const READ: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock";
    const WRITE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction";

    fn opts(head_ms: u64) -> CallOpts<'static> {
        opts_on("test-endpoints", head_ms)
    }

    fn opts_on(network: &'static str, head_ms: u64) -> CallOpts<'static> {
        CallOpts {
            network,
            head: Duration::from_millis(head_ms),
            class: None,
            pooled: false,
            may_hedge: true,
        }
    }

    /// The default hedging (half of the head deadline), with enough recent reads that the rate
    /// cap allows hedges.
    fn hedging() -> Hedging {
        warm(Hedging::new(HedgeDelay::Half, DEFAULT_HEDGE_MAX_INFLIGHT))
    }

    fn warm(h: Hedging) -> Hedging {
        for _ in 0..100 {
            h.rate.record_read(Instant::now());
        }
        h
    }

    fn req(addr: &str, path: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method("POST")
            .uri(format!("http://{addr}{path}"))
            .header("content-type", "application/grpc")
            .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
            .unwrap()
    }

    /// An h2c server that answers every request with an empty gRPC OK and counts them.
    pub(crate) async fn answering() -> (SocketAddr, Arc<AtomicUsize>) {
        serve(None).await
    }

    /// An h2c server that accepts the connection and never answers (a hung process); counts
    /// the requests it received.
    pub(crate) async fn hanging() -> (SocketAddr, Arc<AtomicUsize>) {
        serve(Some(Duration::from_secs(60))).await
    }

    /// An h2c server that answers every request after `delay` (a slow but working instance).
    async fn slow(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
        serve(Some(delay)).await
    }

    async fn serve(delay: Option<Duration>) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let seen = seen.clone();
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            if let Some(delay) = delay {
                                tokio::time::sleep(delay).await;
                            }
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(Full::new(Bytes::new()))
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
        (addr, count)
    }

    /// An address that refuses connections (a port nothing listens on).
    async fn refusing() -> SocketAddr {
        // Bound but never listening: a connection is refused, and the port stays taken for
        // the rest of the run, so a listener of a test running in parallel cannot get it.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let a = socket.local_addr().unwrap();
        std::mem::forget(socket);
        a
    }

    #[test]
    fn only_compact_tx_streamer_reads_are_idempotent() {
        assert!(is_idempotent(READ));
        assert!(is_idempotent(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange"
        ));
        assert!(!is_idempotent(WRITE));
        assert!(!is_idempotent("/cash.z.wallet.sdk.rpc.CompactTxStreamer/"));
        assert!(!is_idempotent("/other.Service/GetLatestBlock"));
        assert!(!is_idempotent("/api/v1/quote"));
    }

    #[test]
    fn settings_parse() {
        let s = Settings::parse("lwd:9067", None, None).unwrap();
        assert_eq!(s.endpoints, None);
        assert_eq!(s.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
        let s = Settings::parse("lwd:9067", Some(" lwd-instances:9067 "), Some("500")).unwrap();
        assert_eq!(s.endpoints.as_deref(), Some("lwd-instances:9067"));
        assert_eq!(s.connect_timeout, Duration::from_millis(500));
        assert!(Settings::parse("lwd:9067", Some("lwd-instances"), None).is_err());
        assert!(Settings::parse("lwd:9067", Some(":9067"), None).is_err());
        assert!(Settings::parse("lwd:9067", Some("http://a:1"), None).is_err());
        assert!(Settings::parse("lwd:9067", None, Some("0")).is_err());
        assert!(Settings::parse("lwd:9067", None, Some("x")).is_err());
    }

    #[test]
    fn pick_skips_failed_and_avoided_addresses() {
        let a: SocketAddr = "192.0.2.1:9067".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:9067".parse().unwrap();
        let c: SocketAddr = "192.0.2.3:9067".parse().unwrap();
        let set = EndpointSet::fixed(vec![a, b, c]);
        let now = Instant::now();
        set.mark_failed(a, now);
        for _ in 0..50 {
            let p = set.pick(&[a, b, c], Some(b), now).unwrap();
            assert_eq!(p, c, "a failed recently, b is avoided");
        }
        // Every other address failed: still one of them (never the avoided one).
        set.mark_failed(c, now);
        for _ in 0..50 {
            let p = set.pick(&[a, b, c], Some(b), now).unwrap();
            assert!(p == a || p == c);
        }
        // After EJECT_FOR a failed address is a candidate again; a success clears it at once.
        set.mark_ok(c);
        let later = now + EJECT_FOR;
        let mut seen_a = false;
        for _ in 0..200 {
            seen_a |= set.pick(&[a, b, c], Some(b), later).unwrap() == a;
        }
        assert!(seen_a);
        // One address: the avoided one is all there is; none at all: None.
        assert_eq!(set.pick(&[a], Some(a), now), Some(a));
        assert_eq!(set.pick(&[], None, now), None);
    }

    #[tokio::test]
    async fn read_moves_to_another_instance_when_the_first_hangs() {
        let (hung, hung_count) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        // Make sure the first pick is the hung instance.
        set.mark_failed(good, Instant::now());
        let start = Instant::now();
        let resp = request_with(
            req("lwd:9067", READ),
            opts(2000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .expect("the retry on the other instance answers");
        assert_eq!(resp.status(), 200);
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_millis(1900),
            "hedged on the other instance after half the head deadline, took {took:?}"
        );
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 1);
        // The answering instance is no longer skipped; the slower one lost a race, which is not
        // a failure: it is not ejected either.
        assert!(!set.state.lock().failed.contains_key(&good));
        assert!(!set.state.lock().failed.contains_key(&hung));
    }

    #[tokio::test]
    async fn send_transaction_is_never_sent_twice() {
        let (hung, hung_count) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let start = Instant::now();
        let r = request_with(
            req("lwd:9067", WRITE),
            opts(1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "a WRITE keeps the whole head deadline"
        );
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 0, "no second send");
    }

    #[tokio::test]
    async fn connect_error_moves_any_call_to_another_instance() {
        let dead = refusing().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![dead, good]);
        set.mark_failed(good, Instant::now());
        let resp = request_with(
            req("lwd:9067", WRITE),
            opts(2000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .expect("nothing reached the refusing address: the WRITE may go to the other one");
        assert_eq!(resp.status(), 200);
        assert_eq!(good_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn without_instances_a_read_is_not_hedged() {
        // Only the authority: there is no other instance to hedge on, so the one attempt keeps
        // the whole head deadline.
        let (hung, hung_count) = hanging().await;
        let start = Instant::now();
        let r = request_with(
            req(&hung.to_string(), READ),
            opts(1000),
            true,
            None,
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_millis(1500),
            "took {took:?}"
        );
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_slow_read_is_not_cut_at_half_its_deadline() {
        // Both instances answer after 1.5 s of a 2 s head deadline. Cutting the first attempt
        // at 1 s and giving the retry the other second failed both; the hedge keeps the first
        // running, and its head wins.
        let (a, a_count) = slow(Duration::from_millis(1500)).await;
        let (b, b_count) = slow(Duration::from_millis(1500)).await;
        let set = EndpointSet::fixed(vec![a, b]);
        let network = "test-hedge-slow";
        let before_won = crate::health::lwd_hedges(network, "won");
        let start = Instant::now();
        let resp = request_with(
            req("lwd:9067", READ),
            opts_on(network, 2000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .expect("the first attempt answers within the whole deadline");
        assert_eq!(resp.status(), 200);
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(1400) && took < Duration::from_millis(1900),
            "took {took:?}"
        );
        assert_eq!(
            a_count.load(Ordering::SeqCst) + b_count.load(Ordering::SeqCst),
            2,
            "the read and its hedge"
        );
        assert!(crate::health::lwd_hedges(network, "started") >= 1);
        assert_eq!(crate::health::lwd_hedges(network, "won"), before_won);
    }

    #[tokio::test]
    async fn a_hedge_that_wins_is_counted_and_the_loser_not_ejected() {
        let (hung, hung_count) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let network = "test-hedge-won";
        request_with(
            req("lwd:9067", READ),
            opts_on(network, 1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .unwrap();
        assert_eq!(crate::health::lwd_hedges(network, "started"), 1);
        assert_eq!(crate::health::lwd_hedges(network, "won"), 1);
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 1);
        assert!(
            !set.state.lock().failed.contains_key(&hung),
            "a loser is not a failure"
        );
        assert!(!set.state.lock().failed.contains_key(&good));
    }

    #[tokio::test]
    async fn a_failed_hedge_is_settled_and_the_first_attempt_still_answers() {
        // The first attempt answers after 1.5 s of 2 s; the hedge (after 1 s) goes to an
        // instance that refuses the connection.
        let (slow_one, slow_count) = slow(Duration::from_millis(1500)).await;
        let dead = refusing().await;
        let set = EndpointSet::fixed(vec![slow_one, dead]);
        // Marked failed a moment ago, so that the first pick is the slow instance.
        let marked = Instant::now();
        set.mark_failed(dead, marked);
        let network = "test-hedge-failed";
        let resp = request_with(
            req("lwd:9067", READ),
            opts_on(network, 2000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .expect("the first attempt answers");
        assert_eq!(resp.status(), 200);
        assert_eq!(slow_count.load(Ordering::SeqCst), 1);
        assert_eq!(crate::health::lwd_hedges(network, "started"), 1);
        assert!(
            set.state
                .lock()
                .failed
                .get(&dead)
                .is_some_and(|t| *t > marked),
            "the failed hedge is settled"
        );
        assert!(!set.state.lock().failed.contains_key(&slow_one));
    }

    #[tokio::test]
    async fn both_attempts_failing_is_one_failed_call() {
        let (hung, hung_count) = hanging().await;
        let dead = refusing().await;
        let set = EndpointSet::fixed(vec![hung, dead]);
        let marked = Instant::now();
        set.mark_failed(dead, marked);
        let network = "test-hedge-both";
        let r = request_with(
            req("lwd:9067", READ),
            opts_on(network, 1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(crate::health::lwd_hedges(network, "started"), 1);
        let failed = set.state.lock().failed.clone();
        assert!(failed.contains_key(&hung));
        assert!(failed.get(&dead).is_some_and(|t| *t > marked));
    }

    #[tokio::test]
    async fn heavy_calls_and_reads_past_the_rate_cap_are_not_hedged() {
        let (hung, _) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let heavy = CallOpts {
            may_hedge: false,
            ..opts(600)
        };
        let r = request_with(
            req("lwd:9067", READ),
            heavy,
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(good_count.load(Ordering::SeqCst), 0);
        // The floor of the rate cap is used up and there are fewer than ten reads for each
        // hedge: no hedge.
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let network = "test-hedge-rate";
        let capped = Hedging::new(HedgeDelay::Half, 16);
        for _ in 0..HEDGE_RATE_FLOOR {
            assert!(capped.rate.try_hedge(Instant::now()));
        }
        let r = request_with(
            req("lwd:9067", READ),
            opts_on(network, 600),
            true,
            Some(&set),
            Some(&capped),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(crate::health::lwd_hedges(network, "rate_limited"), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hedges_stay_at_most_one_in_ten_reads_of_the_window() {
        let rate = HedgeRate::default();
        let t0 = Instant::now();
        // The floor first; above it, one hedge per ten reads of the window.
        for _ in 0..HEDGE_RATE_FLOOR {
            assert!(rate.try_hedge(t0));
        }
        for _ in 0..69 {
            rate.record_read(t0);
        }
        assert!(!rate.try_hedge(t0), "69 reads: no seventh hedge");
        rate.record_read(t0);
        assert!(rate.try_hedge(t0));
        assert!(!rate.try_hedge(t0), "one in ten");
        for _ in 0..10 {
            rate.record_read(t0 + Duration::from_secs(1));
        }
        assert!(rate.try_hedge(t0 + Duration::from_secs(1)));
        assert!(!rate.try_hedge(t0 + Duration::from_secs(1)));
        // A window later the old reads and hedges are gone.
        let later = t0 + HEDGE_RATE_WINDOW + Duration::from_secs(2);
        for _ in 0..HEDGE_RATE_FLOOR {
            assert!(rate.try_hedge(later));
        }
        for _ in 0..69 {
            rate.record_read(later);
        }
        assert!(!rate.try_hedge(later));
        rate.record_read(later);
        assert!(rate.try_hedge(later));
    }

    #[test]
    fn the_rate_cap_has_a_floor() {
        let t0 = Instant::now();
        // No read at all in the window, or a few: six hedges, the seventh is refused.
        for reads in [0, 3] {
            let rate = HedgeRate::default();
            for _ in 0..reads {
                rate.record_read(t0);
            }
            for n in 1..=HEDGE_RATE_FLOOR {
                assert!(rate.try_hedge(t0), "hedge {n} with {reads} reads");
            }
            assert!(!rate.try_hedge(t0), "the seventh with {reads} reads");
            // Still refused a little later, allowed again a window later.
            assert!(!rate.try_hedge(t0 + Duration::from_secs(30)));
            assert!(rate.try_hedge(t0 + HEDGE_RATE_WINDOW + Duration::from_secs(1)));
        }
    }

    #[test]
    fn an_instance_is_skipped_from_its_second_lost_hedge_in_a_row() {
        let a: SocketAddr = "192.0.2.1:9067".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:9067".parse().unwrap();
        let set = EndpointSet::fixed(vec![a, b]);
        let now = Instant::now();
        let skipped = |addr: &SocketAddr| set.state.lock().failed.contains_key(addr);
        assert!(!set.hedge_lost(a, now), "one lost hedge means little");
        assert!(!skipped(&a));
        // A head from it in between: the count starts again.
        set.mark_ok(a);
        assert!(!set.hedge_lost(a, now));
        assert!(!skipped(&a));
        assert!(set.hedge_lost(a, now), "the second in a row");
        assert!(skipped(&a));
        // The skip does not reset the count: once it is over, the next loss skips again.
        set.state.lock().failed.remove(&a);
        assert!(set.hedge_lost(a, now));
        assert!(skipped(&a));
        // Per address.
        assert!(!set.hedge_lost(b, now));
        assert!(!skipped(&b));
    }

    #[tokio::test]
    async fn an_instance_that_keeps_losing_hedges_is_skipped_without_a_failure() {
        let (hung, hung_count) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        let network = "test-hedge-loser";
        let call = CallOpts {
            class: Some("unary"),
            ..opts_on(network, 600)
        };
        let h = hedging();
        for round in 1..=2u64 {
            // Make sure the first pick is the hung instance.
            set.mark_failed(good, Instant::now());
            request_with(req("lwd:9067", READ), call, true, Some(&set), Some(&h))
                .await
                .expect("the hedge answers");
            assert_eq!(
                set.state.lock().failed.contains_key(&hung),
                round == 2,
                "round {round}"
            );
            assert_eq!(
                crate::health::lwd_hedges(network, "loser_skipped"),
                round - 1
            );
        }
        assert_eq!(hung_count.load(Ordering::SeqCst), 2);
        assert_eq!(good_count.load(Ordering::SeqCst), 2);
        // Not a failure of lightwalletd: no timeout, no failed call.
        assert_eq!(crate::health::lwd_timeouts(network, "unary", "head"), 0);
        assert_eq!(crate::health::lwd_call_totals(network), (2, 0));
        // The next read goes to the answering instance directly.
        let start = Instant::now();
        request_with(req("lwd:9067", READ), call, true, Some(&set), Some(&h))
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(250));
        assert_eq!(hung_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_read_the_rate_cap_leaves_unhedged_holds_no_hedge_permit() {
        let (hung, _) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        // One hedge permit; the rate cap refuses (its floor is used up, no reads).
        let h = Hedging::new(HedgeDelay::Half, 1);
        for _ in 0..HEDGE_RATE_FLOOR {
            assert!(h.rate.try_hedge(Instant::now()));
        }
        let network = "test-hedge-permit-back";
        // The first read waits on the hung instance until its deadline, not hedged.
        let pending = request_with(
            req("lwd:9067", READ),
            opts_on(network, 2000),
            true,
            Some(&set),
            Some(&h),
        );
        let later = async {
            tokio::time::sleep(Duration::from_millis(1400)).await;
            assert_eq!(crate::health::lwd_hedges(network, "rate_limited"), 1);
            assert_eq!(
                h.permits.available_permits(),
                1,
                "a read that is not hedged holds no hedge permit"
            );
            // Enough reads for the cap now: a second read is hedged while the first still waits.
            for _ in 0..200 {
                h.rate.record_read(Instant::now());
            }
            set.mark_failed(good, Instant::now());
            request_with(
                req("lwd:9067", READ),
                opts_on(network, 400),
                true,
                Some(&set),
                Some(&h),
            )
            .await
        };
        let (first, second) = tokio::join!(pending, later);
        assert!(matches!(first, Err(RequestError::Timeout)));
        assert!(second.is_ok(), "hedged on the answering instance");
        assert_eq!(crate::health::lwd_hedges(network, "started"), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn no_hedge_without_another_instance_or_a_permit_or_when_off() {
        let (only, only_count) = slow(Duration::from_millis(700)).await;
        let set = EndpointSet::fixed(vec![only]);
        let r = request_with(
            req("lwd:9067", READ),
            opts(1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(
            r.is_ok(),
            "one instance: the one attempt keeps the whole deadline"
        );
        assert_eq!(only_count.load(Ordering::SeqCst), 1);

        let (hung, hung_count) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let exhausted = warm(Hedging::new(HedgeDelay::Half, 1));
        let _held = exhausted.permits.clone().try_acquire_owned().unwrap();
        let network = "test-hedge-permit";
        let r = request_with(
            req("lwd:9067", READ),
            opts_on(network, 600),
            true,
            Some(&set),
            Some(&exhausted),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(crate::health::lwd_hedges(network, "no_permit"), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 0);

        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let off = Hedging::new(HedgeDelay::Off, 16);
        let r = request_with(
            req("lwd:9067", READ),
            opts(600),
            true,
            Some(&set),
            Some(&off),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(good_count.load(Ordering::SeqCst), 0);
        assert_eq!(hung_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn hedging_settings_parse() {
        let s = Settings::parse("lwd:9067", None, None).unwrap();
        assert_eq!(s.hedge_delay, HedgeDelay::Half);
        assert_eq!(s.hedge_max_inflight, DEFAULT_HEDGE_MAX_INFLIGHT);
        let s = s.with_hedging(Some("250"), Some("4"), 128).unwrap();
        assert_eq!(s.hedge_delay, HedgeDelay::Fixed(Duration::from_millis(250)));
        assert_eq!(s.hedge_max_inflight, 4);
        let s = s.with_hedging(Some("0"), None, 128).unwrap();
        assert_eq!(s.hedge_delay, HedgeDelay::Off);
        assert_eq!(s.hedge_max_inflight, 16);
        assert_eq!(
            s.clone()
                .with_hedging(None, None, 40)
                .unwrap()
                .hedge_max_inflight,
            5,
            "an eighth of MAX_INFLIGHT_LWD"
        );
        assert_eq!(
            s.clone()
                .with_hedging(None, None, 4)
                .unwrap()
                .hedge_max_inflight,
            1
        );
        assert!(s.clone().with_hedging(Some("x"), None, 128).is_err());
        assert!(s.clone().with_hedging(None, Some("0"), 128).is_err());
        let too_many = (tokio::sync::Semaphore::MAX_PERMITS + 1).to_string();
        assert!(s.with_hedging(None, Some(&too_many), 128).is_err());
        let head = Duration::from_secs(10);
        assert_eq!(
            HedgeDelay::Half.for_head(head),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            HedgeDelay::Fixed(Duration::from_secs(30)).for_head(head),
            Some(head)
        );
        assert_eq!(HedgeDelay::Off.for_head(head), None);
    }

    #[tokio::test]
    async fn one_resolution_at_a_time_and_the_previous_list_meanwhile() {
        let set = Arc::new(EndpointSet::new("localhost:9067".to_string()));
        // The first resolution: every caller waits for the same one.
        let calls: Vec<_> = (0..32)
            .map(|_| {
                let set = set.clone();
                tokio::spawn(async move { set.addrs().await })
            })
            .collect();
        let mut lists = Vec::new();
        for c in calls {
            lists.push(c.await.unwrap());
        }
        assert_eq!(set.resolutions.load(Ordering::SeqCst), 1);
        assert!(!lists[0].is_empty(), "localhost resolves");
        assert!(lists.iter().all(|l| *l == lists[0]));
        // An old list: callers get it at once while one new resolution runs.
        set.state.lock().resolved_at = Some(Instant::now() - RESOLVE_EVERY * 2);
        let start = Instant::now();
        for _ in 0..32 {
            assert_eq!(set.addrs().await, lists[0]);
        }
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(set.resolutions.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn slow_head_reads_keep_their_whole_deadline() {
        let (hung, hung_count) = hanging().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, good]);
        set.mark_failed(good, Instant::now());
        let path = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalance";
        let start = Instant::now();
        let r = request_with(
            req("lwd:9067", path),
            opts(1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert!(start.elapsed() >= Duration::from_millis(900));
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 0);
        // A late head of such a read is not a failure of the instance: not ejected.
        assert!(!set.state.lock().failed.contains_key(&hung));
    }

    #[tokio::test]
    async fn other_backends_are_not_retried_after_a_timeout() {
        let (hung, hung_count) = hanging().await;
        let r = request_with(
            req(&hung.to_string(), READ),
            opts(500),
            false,
            None,
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
    }

    /// What a [`gated`] upstream saw.
    struct Gated {
        addr: SocketAddr,
        /// Requests received.
        received: Arc<AtomicUsize>,
        /// Handlers that ran to their end (the answer's head was handed to the server).
        finished: Arc<AtomicUsize>,
        /// Handlers that are gone, finished or dropped (the handler of a request the client
        /// cancels is dropped before its end).
        ended: Arc<AtomicUsize>,
        /// Answer bodies whose one message was produced.
        produced: Arc<AtomicUsize>,
        /// One permit lets one handler answer.
        head: Arc<tokio::sync::Semaphore>,
        /// One permit lets one answer's body produce its message (only with `streamed`).
        body: Arc<tokio::sync::Semaphore>,
    }

    /// Counts a handler that is gone, however it ended.
    struct Ended(Arc<AtomicUsize>);

    impl Drop for Ended {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// An h2c server whose handlers wait for the test: each request is answered once a permit
    /// is added to `head`. The answer's body is one message: with `streamed` it is produced
    /// once a permit is added to `body` (the head goes out before it), without, at once. No
    /// timing: the test decides what happens when.
    async fn gated(streamed: bool) -> Gated {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = Gated {
            addr: listener.local_addr().unwrap(),
            received: Default::default(),
            finished: Default::default(),
            ended: Default::default(),
            produced: Default::default(),
            head: Arc::new(tokio::sync::Semaphore::new(0)),
            body: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let handles = (
            state.received.clone(),
            state.finished.clone(),
            state.ended.clone(),
            state.produced.clone(),
            state.head.clone(),
            state.body.clone(),
        );
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let handles = handles.clone();
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (received, finished, ended, produced, head, body) = handles.clone();
                        async move {
                            let _ended = Ended(ended);
                            received.fetch_add(1, Ordering::SeqCst);
                            head.acquire().await.unwrap().forget();
                            let message = futures_util::stream::once(Box::pin(async move {
                                if streamed {
                                    body.acquire().await.unwrap().forget();
                                    produced.fetch_add(1, Ordering::SeqCst);
                                }
                                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(
                                    Bytes::from_static(&[0, 0, 0, 0, 0]),
                                ))
                            }));
                            finished.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(http_body_util::StreamBody::new(message))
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
        state
    }

    /// Wait until `done` holds, for at most 10 s (a bound for a broken test, not a margin:
    /// nothing here depends on how long it takes).
    async fn eventually(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "never happened: {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The head deadline of the detached-loser tests: the hedge goes out after half of it,
    /// and the other half is the room a loser has before its deadline.
    const DETACH_HEAD_MS: u64 = 6000;

    #[tokio::test]
    async fn the_loser_of_a_hedge_runs_to_its_end() {
        // The first attempt goes to an instance that answers only when the test lets it;
        // the hedge is answered at once and wins. The first attempt is not cancelled.
        let slow_one = gated(false).await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![slow_one.addr, good]);
        set.mark_failed(good, Instant::now());
        let h = hedging();
        let network = "test-hedge-detached";
        request_with(
            req("lwd:9067", READ),
            opts_on(network, DETACH_HEAD_MS),
            true,
            Some(&set),
            Some(&h),
        )
        .await
        .expect("the hedge answers");
        assert_eq!(crate::health::lwd_hedges(network, "won"), 1);
        assert_eq!(crate::health::lwd_hedges(network, "loser_detached"), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 1);
        assert_eq!(slow_one.received.load(Ordering::SeqCst), 1);
        assert_eq!(slow_one.ended.load(Ordering::SeqCst), 0, "still running");
        assert_eq!(
            h.detached.available_permits(),
            DEFAULT_HEDGE_MAX_INFLIGHT - 1,
            "the detached loser holds a permit of its own"
        );
        assert_eq!(
            h.permits.available_permits(),
            DEFAULT_HEDGE_MAX_INFLIGHT,
            "the hedge permit went back when the race ended"
        );
        slow_one.head.add_permits(1);
        eventually("the loser ran to its end and gave its permit back", || {
            slow_one.finished.load(Ordering::SeqCst) == 1
                && h.detached.available_permits() == DEFAULT_HEDGE_MAX_INFLIGHT
        })
        .await;
        assert_eq!(crate::health::lwd_hedges(network, "loser_cancelled"), 0);
        assert_eq!(crate::health::lwd_hedges(network, "loser_expired"), 0);
        // Its late answer settles nothing: neither skipped nor cleared.
        assert!(!set.state.lock().failed.contains_key(&slow_one.addr));
        assert_eq!(set.state.lock().lost_hedges.get(&slow_one.addr), Some(&1));
        assert_eq!(crate::health::lwd_call_totals(network), (1, 0));
    }

    #[tokio::test]
    async fn a_hedge_that_loses_runs_to_its_end_too() {
        // Both instances answer only when the test lets them: the first attempt once the
        // hedge has arrived at the other one, the hedge after the call has its answer.
        let first = gated(false).await;
        let second = gated(false).await;
        let set = Arc::new(EndpointSet::fixed(vec![first.addr, second.addr]));
        set.mark_failed(second.addr, Instant::now());
        let h = hedging();
        let network = "test-hedge-detached-second";
        let call = {
            let (set, h) = (set.clone(), h.clone());
            tokio::spawn(async move {
                request_with(
                    req("lwd:9067", READ),
                    opts_on(network, DETACH_HEAD_MS),
                    true,
                    Some(&*set),
                    Some(&h),
                )
                .await
                .map(|resp| resp.status())
            })
        };
        eventually("the hedge arrived", || {
            second.received.load(Ordering::SeqCst) == 1
        })
        .await;
        first.head.add_permits(1);
        let status = call.await.unwrap().expect("the first attempt answers");
        assert_eq!(status, 200);
        assert_eq!(first.received.load(Ordering::SeqCst), 1);
        assert_eq!(crate::health::lwd_hedges(network, "won"), 0);
        assert_eq!(crate::health::lwd_hedges(network, "loser_detached"), 1);
        assert_eq!(second.ended.load(Ordering::SeqCst), 0, "still running");
        second.head.add_permits(1);
        eventually("the hedge ran to its end and gave its permit back", || {
            second.finished.load(Ordering::SeqCst) == 1
                && h.detached.available_permits() == DEFAULT_HEDGE_MAX_INFLIGHT
        })
        .await;
        assert_eq!(crate::health::lwd_hedges(network, "loser_expired"), 0);
    }

    #[tokio::test]
    async fn without_a_free_permit_the_loser_is_cancelled_and_counted() {
        let slow_one = gated(false).await;
        let (good, _) = answering().await;
        let set = EndpointSet::fixed(vec![slow_one.addr, good]);
        set.mark_failed(good, Instant::now());
        let h = warm(Hedging::new(HedgeDelay::Half, 1));
        let held = h.detached.clone().try_acquire_owned().unwrap();
        let network = "test-hedge-detached-full";
        request_with(
            req("lwd:9067", READ),
            opts_on(network, DETACH_HEAD_MS),
            true,
            Some(&set),
            Some(&h),
        )
        .await
        .expect("the hedge answers");
        assert_eq!(crate::health::lwd_hedges(network, "loser_cancelled"), 1);
        assert_eq!(crate::health::lwd_hedges(network, "loser_detached"), 0);
        assert_eq!(slow_one.received.load(Ordering::SeqCst), 1);
        // The instance sees the cancellation: its handler is dropped, never let through.
        eventually("the loser's handler was dropped", || {
            slow_one.ended.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(
            slow_one.finished.load(Ordering::SeqCst),
            0,
            "cancelled, as before"
        );
        drop(held);
        assert_eq!(h.detached.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_detached_loser_that_never_answers_ends_at_its_deadline() {
        // Never let through: the loser has no head at the call's head deadline.
        let hung = gated(false).await;
        let (good, _) = answering().await;
        let set = EndpointSet::fixed(vec![hung.addr, good]);
        set.mark_failed(good, Instant::now());
        let h = warm(Hedging::new(HedgeDelay::Half, 2));
        let network = "test-hedge-detached-expired";
        let call = CallOpts {
            class: Some("unary"),
            ..opts_on(network, 1000)
        };
        request_with(req("lwd:9067", READ), call, true, Some(&set), Some(&h))
            .await
            .expect("the hedge answers");
        assert_eq!(crate::health::lwd_hedges(network, "loser_detached"), 1);
        eventually("the loser was cut by the head deadline", || {
            crate::health::lwd_hedges(network, "loser_expired") == 1
                && h.detached.available_permits() == 2
        })
        .await;
        // Cut means cancelled: the instance's handler is dropped.
        eventually("the loser's handler was dropped", || {
            hung.ended.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(hung.received.load(Ordering::SeqCst), 1);
        assert_eq!(hung.finished.load(Ordering::SeqCst), 0);
        // Not a failure of lightwalletd, as when the loser was cancelled.
        assert_eq!(crate::health::lwd_timeouts(network, "unary", "head"), 0);
        assert_eq!(crate::health::lwd_call_totals(network), (1, 0));
        assert!(!set.state.lock().failed.contains_key(&hung.addr));
    }

    #[tokio::test]
    async fn a_detached_loser_reads_its_streamed_answer_to_the_end() {
        // The loser's head goes out when the test lets it, the one message of its body only
        // after that: dropping the answer at its head would cancel the stream before the
        // message is produced.
        let streaming = gated(true).await;
        let (good, _) = answering().await;
        let set = EndpointSet::fixed(vec![streaming.addr, good]);
        set.mark_failed(good, Instant::now());
        let h = hedging();
        let network = "test-hedge-detached-stream";
        request_with(
            req("lwd:9067", READ),
            opts_on(network, DETACH_HEAD_MS),
            true,
            Some(&set),
            Some(&h),
        )
        .await
        .expect("the hedge answers");
        assert_eq!(crate::health::lwd_hedges(network, "loser_detached"), 1);
        streaming.head.add_permits(1);
        eventually("the loser has its head and reads its body", || {
            crate::health::lwd_hedges(network, LOSER_HAS_ITS_HEAD) == 1
        })
        .await;
        // The head is with the loser, its body still open (the message waits for the test):
        // the loser goes on, and holds its permit. One that dropped the answer at its head
        // would have given the permit back with it.
        assert_eq!(
            h.detached.available_permits(),
            DEFAULT_HEDGE_MAX_INFLIGHT - 1,
            "held while the body is read"
        );
        assert_eq!(streaming.produced.load(Ordering::SeqCst), 0);
        streaming.body.add_permits(1);
        eventually("the body was read to its end", || {
            streaming.produced.load(Ordering::SeqCst) == 1
                && h.detached.available_permits() == DEFAULT_HEDGE_MAX_INFLIGHT
        })
        .await;
        assert_eq!(crate::health::lwd_hedges(network, "loser_expired"), 0);
    }

    /// The two errors of the HTTP client that say a request was not written, made the way the
    /// client meets them: a connection whose task is gone.
    #[tokio::test]
    async fn a_request_the_connection_gave_back_was_not_written() {
        let (io, _peer) = tokio::io::duplex(64 * 1024);
        let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(io),
        )
        .await
        .expect("the handshake only writes");
        drop(conn);
        let Err(closed) = sender.ready().await else {
            panic!("the connection is gone");
        };
        assert!(closed.is_closed(), "{closed:?}");
        assert!(hyper_not_written(&closed));
        let Err(unsent) = sender.try_send_request(req("lwd:9067", WRITE)).await else {
            panic!("the connection is gone");
        };
        assert!(unsent.message().is_some(), "the request came back");
        let unsent = unsent.into_error();
        assert!(unsent.is_canceled(), "{unsent:?}");
        assert!(hyper_not_written(&unsent));
        assert!(!RequestError::Timeout.not_written());
    }

    /// A connection that takes everything written to it (and keeps it for the test) and reads
    /// as closed at once: its HTTP/2 handshake (which only writes) succeeds, and the
    /// connection ends before the request is written to it.
    struct ClosedAfterHandshake {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl hyper::rt::Read for ClosedAfterHandshake {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            // Nothing read: the end of the stream.
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for ClosedAfterHandshake {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl hyper_util::client::legacy::connect::Connection for ClosedAfterHandshake {
        fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
            hyper_util::client::legacy::connect::Connected::new()
        }
    }

    /// Gives out [`ClosedAfterHandshake`] connections; `written` is everything the client
    /// wrote to any of them.
    #[derive(Clone, Default)]
    struct ClosedConnector {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl tower::Service<hyper::Uri> for ClosedConnector {
        type Response = ClosedAfterHandshake;
        type Error = std::io::Error;
        type Future = std::future::Ready<Result<ClosedAfterHandshake, std::io::Error>>;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, _dst: hyper::Uri) -> Self::Future {
            std::future::ready(Ok(ClosedAfterHandshake {
                written: self.written.clone(),
            }))
        }
    }

    /// The length of the HTTP/2 client connection preface.
    const H2_PREFACE_LEN: usize = 24;

    /// The (type, stream id) of every HTTP/2 frame in `bytes`, which must be a client
    /// connection preface followed by whole frames and nothing else.
    fn h2_frames(bytes: &[u8]) -> Vec<(u8, u32)> {
        assert!(
            bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
            "no connection preface"
        );
        let mut bytes = &bytes[H2_PREFACE_LEN..];
        let mut frames = Vec::new();
        while !bytes.is_empty() {
            assert!(bytes.len() >= 9, "a truncated frame header");
            let len = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
            let stream = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;
            assert!(bytes.len() >= 9 + len, "a truncated frame");
            frames.push((bytes[3], stream));
            bytes = &bytes[9 + len..];
        }
        frames
    }

    #[test]
    fn h2_frames_reads_whole_frames_only() {
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        assert_eq!(bytes.len(), H2_PREFACE_LEN);
        assert!(h2_frames(&bytes).is_empty());
        // SETTINGS on stream 0, then HEADERS on stream 1 with a payload of two bytes.
        bytes.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&[0, 0, 2, 1, 4, 0, 0, 0, 1, 0x82, 0x86]);
        assert_eq!(h2_frames(&bytes), vec![(4, 0), (1, 1)]);
        for truncated in [&bytes[..bytes.len() - 1], &bytes[..H2_PREFACE_LEN + 4]] {
            let truncated = truncated.to_vec();
            assert!(std::panic::catch_unwind(move || h2_frames(&truncated)).is_err());
        }
    }

    #[tokio::test]
    async fn a_send_that_was_not_written_is_sent_once_on_a_new_connection() {
        // The first attempt's connection ends between its handshake and the request; the
        // other instance answers.
        let connector = ClosedConnector::default();
        let client: Client<ClosedConnector, Full<Bytes>> =
            Client::builder(hyper_util::rt::TokioExecutor::new())
                .http2_only(true)
                .build(connector.clone());
        let (good, good_count) = answering().await;
        let closed: SocketAddr = "192.0.2.1:9067".parse().unwrap();
        let set = EndpointSet::fixed(vec![closed, good]);
        set.mark_failed(good, Instant::now());
        let network = "test-unsent-send";
        let resp = request_on(
            &client,
            req("lwd:9067", WRITE),
            opts_on(network, 2000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .expect("not written the first time: sent once on a new connection");
        assert_eq!(resp.status(), 200);
        assert_eq!(good_count.load(Ordering::SeqCst), 1, "sent exactly once");
        assert_eq!(crate::health::lwd_unsent_retries(network, "send"), 1);
        assert!(set.state.lock().failed.contains_key(&closed));
        assert_eq!(crate::health::lwd_call_totals(network), (1, 0));
        // Every byte the first connection was given: the preface and whole connection-level
        // frames (stream 0), no frame of a request.
        let written = connector.written.lock().unwrap().clone();
        let frames = h2_frames(&written);
        assert!(
            frames.iter().all(|(_, stream)| *stream == 0),
            "nothing of the request was written: {frames:?}"
        );
        // One retry only: when the retry fails too (here: nothing listens), the call fails
        // with the retry's error and nothing is sent a third time.
        let dead = refusing().await;
        let set = EndpointSet::fixed(vec![dead]);
        let network = "test-unsent-once";
        let err = request_on(
            &client,
            req("lwd:9067", WRITE),
            opts_on(network, 2000),
            true,
            Some(&set),
            None,
        )
        .await
        .expect_err("the retry is refused");
        assert!(!err.not_written(), "{err:?}");
        assert_eq!(crate::health::lwd_unsent_retries(network, "send"), 1);
        assert_eq!(crate::health::lwd_call_totals(network), (0, 1));
    }

    /// A raw HTTP/2 server that lets the client open its first stream and then either
    /// refuses it (`RST_STREAM` with `REFUSED_STREAM`) or announces a shutdown that leaves it
    /// out (`GOAWAY` with last stream 0), without ever answering; counts the request HEADERS
    /// frames it received.
    async fn turning_the_request_away(goaway: bool) -> (SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut preface = [0u8; H2_PREFACE_LEN];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    // The server's (empty) SETTINGS.
                    if stream
                        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    loop {
                        let mut header = [0u8; 9];
                        if stream.read_exact(&mut header).await.is_err() {
                            return;
                        }
                        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
                        let mut payload = vec![0u8; len as usize];
                        if stream.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        // HEADERS: the request.
                        if header[3] != 1 {
                            continue;
                        }
                        seen.fetch_add(1, Ordering::SeqCst);
                        let id = [header[5], header[6], header[7], header[8]];
                        let frame: Vec<u8> = if goaway {
                            // GOAWAY, last stream 0, NO_ERROR.
                            vec![0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                        } else {
                            // RST_STREAM on the request's stream, REFUSED_STREAM (7).
                            vec![0, 0, 4, 3, 0, id[0], id[1], id[2], id[3], 0, 0, 0, 7]
                        };
                        if stream.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, count)
    }

    /// A stream the peer refused and a shutdown that leaves the request out: the peer says
    /// it did not process the request, but the request was written. Not "not written": a
    /// `SendTransaction` is not sent again.
    #[tokio::test]
    async fn a_send_the_peer_turned_away_after_it_was_written_is_not_sent_again() {
        for goaway in [false, true] {
            let (turning_away, received) = turning_the_request_away(goaway).await;
            let (good, good_count) = answering().await;
            let set = EndpointSet::fixed(vec![turning_away, good]);
            set.mark_failed(good, Instant::now());
            let network = if goaway {
                "test-unsent-goaway"
            } else {
                "test-unsent-refused"
            };
            let err = request_with(
                req("lwd:9067", WRITE),
                opts_on(network, 2000),
                true,
                Some(&set),
                Some(&hedging()),
            )
            .await
            .expect_err("written: never sent a second time");
            assert!(
                matches!(err, RequestError::Http(_)),
                "goaway {goaway}: {err:?}"
            );
            assert!(!err.not_written(), "goaway {goaway}: {err:?}");
            assert_eq!(received.load(Ordering::SeqCst), 1);
            assert_eq!(good_count.load(Ordering::SeqCst), 0, "no second send");
            assert_eq!(crate::health::lwd_unsent_retries(network, "send"), 0);
        }
    }

    /// The bounds of reading a detached loser's body.
    #[tokio::test(start_paused = true)]
    async fn the_body_of_a_detached_loser_is_read_within_its_bounds() {
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        type Item = Result<Frame<Bytes>, std::convert::Infallible>;
        let chunk = || -> Item { Ok(Frame::data(Bytes::from_static(&[0u8; 1024]))) };
        let limit = Duration::from_secs(10);
        // Exactly the byte bound, then the end: read to the end.
        let exact = StreamBody::new(futures_util::stream::iter((0..4).map(|_| chunk())));
        assert!(drained(exact, limit, 4096).await);
        // One byte more than the bound: given up.
        let over = StreamBody::new(futures_util::stream::iter(vec![
            chunk(),
            Ok(Frame::data(Bytes::from_static(&[0u8; 1]))),
        ]));
        assert!(!drained(over, limit, 1024).await);
        // A body that never ends: given up at the byte bound.
        let endless = StreamBody::new(futures_util::stream::repeat_with(chunk));
        assert!(!drained(endless, limit, 64 * 1024).await);
        // A body that stalls: given up at the time bound, not before.
        let stalled = StreamBody::new(futures_util::stream::pending::<Item>());
        let start = tokio::time::Instant::now();
        assert!(!drained(stalled, limit, 4096).await);
        assert_eq!(start.elapsed(), limit);
        // An empty body has ended.
        assert!(drained(Full::new(Bytes::new()), limit, 0).await);
        // Frames without data, for ever: each costs one byte of the bound.
        let empty = || -> Item { Ok(Frame::data(Bytes::new())) };
        let hollow = StreamBody::new(futures_util::stream::repeat_with(empty));
        assert!(!drained(hollow, limit, 4096).await);
        // A few of them and the end: read to the end.
        let few = StreamBody::new(futures_util::stream::iter((0..3).map(|_| empty())));
        assert!(drained(few, limit, 4096).await);
    }

    /// Frames that are always ready do not outlast the time bound (a timeout alone polls
    /// its future first and would never fire). On the real clock: nothing waits here, so a
    /// paused one would not move.
    #[tokio::test]
    async fn the_time_bound_of_a_detached_loser_holds_for_frames_that_are_always_ready() {
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        type Item = Result<Frame<Bytes>, std::convert::Infallible>;
        let ready = StreamBody::new(futures_util::stream::repeat_with(|| -> Item {
            Ok(Frame::data(Bytes::new()))
        }));
        let limit = Duration::from_millis(50);
        // Another task of this (single-threaded) runtime: it runs only when the reader
        // gives way.
        let beats = Arc::new(AtomicUsize::new(0));
        let heartbeat = {
            let beats = beats.clone();
            tokio::spawn(async move {
                loop {
                    beats.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                }
            })
        };
        let start = Instant::now();
        assert!(!drained(ready, limit, usize::MAX).await);
        assert!(start.elapsed() >= limit);
        assert!(
            beats.load(Ordering::SeqCst) > 1,
            "other tasks ran while the body was read"
        );
        heartbeat.abort();
    }

    /// A connector whose connections are never established: counts the attempts it was asked
    /// for and the ones that were abandoned (their future dropped).
    #[derive(Clone, Default)]
    struct PendingConnector {
        calls: Arc<AtomicUsize>,
        abandoned: Arc<AtomicUsize>,
    }

    impl tower::Service<hyper::Uri> for PendingConnector {
        type Response = ClosedAfterHandshake;
        type Error = std::io::Error;
        type Future = std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<ClosedAfterHandshake, std::io::Error>>
                    + Send,
            >,
        >;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, _dst: hyper::Uri) -> Self::Future {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let abandoned = Ended(self.abandoned.clone());
            Box::pin(async move {
                let _abandoned = abandoned;
                std::future::pending::<Result<ClosedAfterHandshake, std::io::Error>>().await
            })
        }
    }

    /// A loser whose request was not given to a connection is dropped, not detached:
    /// detaching it would send the call after the answer is there. Both cases: an attempt
    /// that was never polled, and one that is still connecting.
    #[tokio::test]
    async fn a_loser_that_was_not_sent_yet_is_dropped_without_sending() {
        let h = hedging();
        let network = "test-hedge-detached-unsent";
        let connector = PendingConnector::default();
        let client: Client<PendingConnector, Full<Bytes>> =
            Client::builder(hyper_util::rt::TokioExecutor::new())
                .http2_only(true)
                .build(connector.clone());
        let deadline = Instant::now() + Duration::from_secs(30);
        // Never polled: not even a connection was asked for, and none is after the drop.
        let unsent = attempt(&client, &req("lwd:9067", READ), None, deadline, None);
        assert!(!unsent.handed_over());
        detach_loser(&h, network, unsent);
        assert_eq!(connector.calls.load(Ordering::SeqCst), 0, "nothing started");
        // Still connecting: polled until the client asked for its connection, which is never
        // established.
        let mut connecting = attempt(&client, &req("lwd:9067", READ), None, deadline, None);
        let start = Instant::now();
        while connector.calls.load(Ordering::SeqCst) == 0 {
            assert!(futures_util::poll!(&mut connecting.head).is_pending());
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the client never asked for a connection"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(futures_util::poll!(&mut connecting.head).is_pending());
        assert!(!connecting.handed_over());
        assert_eq!(connector.abandoned.load(Ordering::SeqCst), 0);
        detach_loser(&h, network, connecting);
        // Dropped: the connection attempt is abandoned, so no request can follow it.
        eventually("the connection attempt was abandoned", || {
            connector.abandoned.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
        assert_eq!(crate::health::lwd_hedges(network, "loser_detached"), 0);
        assert_eq!(crate::health::lwd_hedges(network, "loser_cancelled"), 0);
        assert_eq!(h.detached.available_permits(), DEFAULT_HEDGE_MAX_INFLIGHT);
        // One that got its answer was given to a connection.
        let (other, _) = answering().await;
        let mut sent = attempt(
            &fresh_client(),
            &req(&other.to_string(), READ),
            None,
            Instant::now() + Duration::from_secs(10),
            None,
        );
        (&mut sent.head).await.expect("answered");
        assert!(sent.handed_over());
    }

    /// An h2c server that takes a request and then drops its connection without an answer;
    /// counts the requests it received.
    async fn dropping_after_the_request() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                let got = Arc::new(tokio::sync::Notify::new());
                let notify = got.clone();
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (seen, notify) = (seen.clone(), notify.clone());
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            notify.notify_one();
                            std::future::pending::<()>().await;
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::new(),
                            )))
                        }
                    },
                );
                tokio::spawn(async move {
                    let builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    let conn =
                        builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                    tokio::select! {
                        _ = conn => {}
                        _ = got.notified() => {}
                    }
                });
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn a_send_whose_connection_fails_after_the_request_is_not_sent_again() {
        let (dropping, received) = dropping_after_the_request().await;
        let (good, good_count) = answering().await;
        let set = EndpointSet::fixed(vec![dropping, good]);
        set.mark_failed(good, Instant::now());
        let network = "test-unsent-ambiguous";
        let err = request_with(
            req("lwd:9067", WRITE),
            opts_on(network, 2000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await
        .expect_err("the request reached the instance: never sent a second time");
        assert!(matches!(err, RequestError::Http(_)), "{err:?}");
        assert!(!err.not_written(), "{err:?}");
        assert_eq!(received.load(Ordering::SeqCst), 1);
        assert_eq!(good_count.load(Ordering::SeqCst), 0, "no second send");
        assert_eq!(crate::health::lwd_unsent_retries(network, "send"), 0);
        assert_eq!(crate::health::lwd_call_totals(network), (0, 1));
    }

    /// An h2c server that answers the first request of every connection and then closes that
    /// connection; counts connections and requests.
    async fn one_request_per_connection() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let (accepted, seen) = (connections.clone(), requests.clone());
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                let seen = seen.clone();
                let got = Arc::new(tokio::sync::Notify::new());
                let notify = got.clone();
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (seen, notify) = (seen.clone(), notify.clone());
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            notify.notify_one();
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    },
                );
                tokio::spawn(async move {
                    let builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    let conn =
                        builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = got.notified() => {
                            // The answer in flight is completed, then the connection closed.
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        });
        (addr, connections, requests)
    }

    /// A TCP connection that counts when the client is done with it (dropped).
    struct Watched {
        io: hyper_util::rt::TokioIo<tokio::net::TcpStream>,
        _closed: Ended,
    }

    impl hyper::rt::Read for Watched {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            hyper::rt::Read::poll_read(std::pin::Pin::new(&mut self.io), cx, buf)
        }
    }

    impl hyper::rt::Write for Watched {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            hyper::rt::Write::poll_write(std::pin::Pin::new(&mut self.io), cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut self.io), cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut self.io), cx)
        }
    }

    impl hyper_util::client::legacy::connect::Connection for Watched {
        fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
            hyper_util::client::legacy::connect::Connected::new()
        }
    }

    /// Connects over TCP and counts the connections it opened and the ones the client is
    /// done with.
    #[derive(Clone, Default)]
    struct WatchedConnector {
        opened: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
    }

    impl tower::Service<hyper::Uri> for WatchedConnector {
        type Response = Watched;
        type Error = std::io::Error;
        type Future = std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Watched, std::io::Error>> + Send>,
        >;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, dst: hyper::Uri) -> Self::Future {
            let (opened, closed) = (self.opened.clone(), self.closed.clone());
            Box::pin(async move {
                let host = dst.host().unwrap_or("127.0.0.1").to_string();
                let port = dst.port_u16().unwrap_or(80);
                let stream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                opened.fetch_add(1, Ordering::SeqCst);
                Ok(Watched {
                    io: hyper_util::rt::TokioIo::new(stream),
                    _closed: Ended(closed),
                })
            })
        }
    }

    /// A send after the upstream closed the connection the client had pooled arrives exactly
    /// once, on a new connection. The test waits until the client itself is done with the
    /// first connection (no timing); from there the client opens a new one for the send,
    /// which is the client library's handling, kept visible here.
    #[tokio::test]
    async fn a_send_after_the_upstream_closed_the_pooled_connection_is_received_once() {
        let (upstream, connections, requests) = one_request_per_connection().await;
        // One client for both calls: the second would find the first one's connection in
        // its pool.
        let connector = WatchedConnector::default();
        let client: Client<WatchedConnector, Full<Bytes>> =
            Client::builder(hyper_util::rt::TokioExecutor::new())
                .http2_only(true)
                .build(connector.clone());
        let authority = upstream.to_string();
        let network = "test-unsent-pooled";
        request_on(
            &client,
            req(&authority, READ),
            opts_on(network, 5000),
            true,
            None,
            None,
        )
        .await
        .expect("the read answers");
        assert_eq!(connector.opened.load(Ordering::SeqCst), 1);
        // The upstream closes the connection after its answer; the client ends its side.
        eventually("the client is done with the first connection", || {
            connector.closed.load(Ordering::SeqCst) == 1
        })
        .await;
        let resp = request_on(
            &client,
            req(&authority, WRITE),
            opts_on(network, 5000),
            true,
            None,
            None,
        )
        .await
        .expect("sent on a new connection");
        assert_eq!(resp.status(), 200);
        assert_eq!(
            connector.opened.load(Ordering::SeqCst),
            2,
            "a new connection for the send"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
        assert_eq!(requests.load(Ordering::SeqCst), 2, "the send arrived once");
    }

    const GET_BLOCK: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock";

    /// A gRPC-framed `BlockID` at `height`, built by another encoder than the one `need_of` and
    /// the tip poll decode with.
    fn block_id(height: u64) -> Vec<u8> {
        crate::rpc_cache::grpc_block_id(height, &[])
    }

    #[test]
    fn decoded_fields_match_the_vendored_service_proto() {
        use crate::rpc_cache::vendored_proto::{field_number, SERVICE};
        use prost::Message;
        assert_eq!(field_number(SERVICE, "BlockID", "height"), Some(1));
        assert_eq!(field_number(SERVICE, "BlockID", "hash"), Some(2));
        assert_eq!(field_number(SERVICE, "BlockRange", "start"), Some(1));
        assert_eq!(field_number(SERVICE, "BlockRange", "end"), Some(2));
        assert_eq!(
            BlockIdMsg {
                height: 1,
                hash: vec![2],
            }
            .encode_to_vec(),
            vec![1 << 3, 1, (2 << 3) | 2, 1, 2]
        );
        let id = |height| BlockIdMsg {
            height,
            hash: vec![],
        };
        assert_eq!(
            BlockRangeMsg {
                start: Some(id(1)),
                end: Some(id(2)),
            }
            .encode_to_vec(),
            vec![(1 << 3) | 2, 2, 1 << 3, 1, (2 << 3) | 2, 2, 1 << 3, 2]
        );
    }

    fn block_req(addr: &str, height: u64) -> Request<Full<Bytes>> {
        Request::builder()
            .method("POST")
            .uri(format!("http://{addr}{GET_BLOCK}"))
            .header("content-type", "application/grpc")
            .body(Full::new(Bytes::from(block_id(height))))
            .unwrap()
    }

    fn three() -> (SocketAddr, SocketAddr, SocketAddr) {
        (
            "192.0.2.1:9067".parse().unwrap(),
            "192.0.2.2:9067".parse().unwrap(),
            "192.0.2.3:9067".parse().unwrap(),
        )
    }

    /// `addr` answered the tip poll with `height` just now.
    fn tip(set: &EndpointSet, addr: SocketAddr, height: u64) {
        set.record_tip(addr, height, Instant::now());
    }

    /// The addresses `pick_for` returns over many tries.
    fn seen(
        set: &EndpointSet,
        addrs: &[SocketAddr],
        avoid: Option<SocketAddr>,
        need: Need,
        turn: Turn,
    ) -> std::collections::BTreeSet<SocketAddr> {
        (0..300)
            .filter_map(|_| {
                set.pick_for(addrs, avoid, Instant::now(), Some(need), turn)
                    .0
            })
            .collect()
    }

    #[test]
    fn need_of_reads_the_position_from_the_request() {
        use prost::Message;
        let p = |m: &str| format!("/cash.z.wallet.sdk.rpc.CompactTxStreamer/{m}");
        assert_eq!(need_of(&p("GetBlock"), &block_id(7)), Need::Height(7));
        assert_eq!(
            need_of(&p("GetBlockNullifiers"), &block_id(8)),
            Need::Height(8)
        );
        assert_eq!(need_of(&p("GetTreeState"), &block_id(9)), Need::Height(9));
        // By hash, or not one gRPC message: no height.
        let by_hash = crate::block_cache::grpc_frame(
            &BlockIdMsg {
                height: 0,
                hash: vec![1; 32],
            }
            .encode_to_vec(),
        );
        assert_eq!(need_of(&p("GetTreeState"), &by_hash), Need::Any);
        assert_eq!(need_of(&p("GetBlock"), b"\x00\x00"), Need::Any);
        // A range: its higher end, whichever order (and with the pool types after it).
        let range = |start: u64, end: u64| {
            let mut msg = BlockRangeMsg {
                start: Some(BlockIdMsg {
                    height: start,
                    hash: vec![],
                }),
                end: Some(BlockIdMsg {
                    height: end,
                    hash: vec![],
                }),
            }
            .encode_to_vec();
            msg.extend_from_slice(&[3 << 3, 1]);
            crate::block_cache::grpc_frame(&msg)
        };
        assert_eq!(
            need_of(&p("GetBlockRange"), &range(10, 20)),
            Need::Height(20)
        );
        assert_eq!(
            need_of(&p("GetBlockRange"), &range(20, 10)),
            Need::Height(20)
        );
        assert_eq!(
            need_of(&p("GetBlockRangeNullifiers"), &range(5, 6)),
            Need::Height(6)
        );
        for m in ["GetLightdInfo", "GetLatestTreeState"] {
            assert_eq!(need_of(&p(m), &[0, 0, 0, 0, 0]), Need::CheckedTip, "{m}");
        }
        for m in [
            "GetLatestBlock",
            "GetSubtreeRoots",
            "GetAddressUtxos",
            "GetAddressUtxosStream",
            "GetTaddressBalance",
            "GetTaddressBalanceStream",
            "GetTaddressTxids",
            "GetTaddressTransactions",
        ] {
            assert_eq!(need_of(&p(m), &[0, 0, 0, 0, 0]), Need::Tip, "{m}");
        }
        for m in ["GetTransaction", "GetMempoolTx", "SendTransaction"] {
            assert_eq!(need_of(&p(m), &[0, 0, 0, 0, 0]), Need::Any, "{m}");
        }
        assert_eq!(need_of("/other.Service/GetBlock", &block_id(7)), Need::Any);
    }

    #[test]
    fn a_read_of_a_height_goes_to_an_instance_known_to_have_it() {
        let (a, b, c) = three();
        let all = [a, b, c];
        // Reads of the tip go to the highest known tip only (no slack; see
        // `a_read_of_the_tip_may_go_to_an_instance_within_the_slack`).
        let set = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_read_slack(0);
        let first = |need| seen(&set, &all, None, need, Turn::First);
        tip(&set, a, 100);
        tip(&set, b, 99);
        // c's tip is not known: left out while another one's is.
        assert_eq!(first(Need::Height(100)), [a].into());
        assert_eq!(first(Need::Height(99)), [a, b].into());
        assert_eq!(
            set.pick_for(
                &all,
                None,
                Instant::now(),
                Some(Need::Height(100)),
                Turn::First
            )
            .1,
            Some(TipChoice::AtHeight)
        );
        // A height no instance is known to have: the highest known tip.
        assert_eq!(first(Need::Height(101)), [a].into());
        assert_eq!(
            set.pick_for(
                &all,
                None,
                Instant::now(),
                Some(Need::Height(101)),
                Turn::First
            )
            .1,
            Some(TipChoice::Highest)
        );
        // The tip: the highest known tip; ties are shared at random.
        assert_eq!(first(Need::Tip), [a].into());
        tip(&set, b, 100);
        assert_eq!(first(Need::Tip), [a, b].into());
        // A read that needs no height: every instance, as before.
        assert_eq!(first(Need::Any), [a, b, c].into());
        assert_eq!(
            set.pick_for(&all, None, Instant::now(), Some(Need::Any), Turn::First)
                .1,
            None
        );
        // A failed instance is still skipped first, whatever its tip.
        tip(&set, c, 200);
        set.mark_failed(c, Instant::now());
        assert_eq!(first(Need::Tip), [a, b].into());
        // A tip may go down (a reorg to a shorter chain): kept as answered.
        set.mark_ok(c);
        tip(&set, c, 98);
        assert_eq!(set.known_tip(c), Some(98));
        assert_eq!(first(Need::Height(99)), [a, b].into());
    }

    #[test]
    fn the_hedge_and_the_retry_go_to_the_highest_other_tip() {
        let (a, b, c) = three();
        let all = [a, b, c];
        // Without slack (with it: `the_hedge_of_a_height_only_the_first_has_goes_within_the_slack`).
        let set = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_read_slack(0);
        tip(&set, a, 100);
        tip(&set, b, 99);
        tip(&set, c, 98);
        // A read that names no height, or the tip: the other instance with the highest tip.
        for need in [Need::Any, Need::Tip] {
            for turn in [Turn::Hedge, Turn::Retry] {
                assert_eq!(seen(&set, &all, Some(a), need, turn), [b].into());
                assert_eq!(seen(&set, &all, Some(b), need, turn), [a].into());
            }
            let (addr, choice) = set.pick_hedge(&all, Some(c), Instant::now(), need);
            assert_eq!((addr, choice), (Some(a), Some(TipChoice::Highest)));
        }
        // A height: among the others known to have it, at random.
        tip(&set, c, 99);
        assert_eq!(
            seen(&set, &all, Some(a), Need::Height(99), Turn::Hedge),
            [b, c].into()
        );
        // Both others have it: the tips removed no candidate, nothing is counted.
        assert_eq!(
            set.pick_hedge(&all, Some(a), Instant::now(), Need::Height(99))
                .1,
            None
        );
        // The first attempt is at the only instance known to have it: no hedge; the retry
        // takes the highest.
        assert_eq!(
            set.pick_hedge(&all, Some(a), Instant::now(), Need::Height(100)),
            (None, Some(TipChoice::NoneAtHeight))
        );
        assert_eq!(
            seen(&set, &all, Some(a), Need::Height(100), Turn::Retry),
            [b, c].into()
        );
        tip(&set, c, 98);
        assert_eq!(
            seen(&set, &all, Some(a), Need::Height(100), Turn::Retry),
            [b].into()
        );
        // No instance is known to have it (the poll has not seen the block yet): the hedge, as
        // the retry, takes the highest other tip.
        assert_eq!(
            set.pick_hedge(&all, Some(a), Instant::now(), Need::Height(101)),
            (Some(b), Some(TipChoice::Highest))
        );
        // The first attempt is known to have it and the others' tips are not known: no hedge
        // to an instance not known to have it either, whatever the slack.
        let unknown = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&unknown, a, 100);
        assert_eq!(
            unknown.pick_hedge(&all, Some(a), Instant::now(), Need::Height(100)),
            (None, Some(TipChoice::NoneAtHeight))
        );
        // The highest other one is skipped after a failure: the next one.
        set.mark_failed(b, Instant::now());
        assert_eq!(
            seen(&set, &all, Some(a), Need::Any, Turn::Hedge),
            [c].into()
        );
        // One address: no other one for a hedge.
        assert_eq!(
            set.pick_hedge(&[a], Some(a), Instant::now(), Need::Tip),
            (None, None)
        );
    }

    #[test]
    fn unknown_tips_fall_back_to_the_random_choice() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        for need in [Need::Tip, Need::Height(100), Need::Any] {
            assert_eq!(seen(&set, &all, None, need, Turn::First), [a, b, c].into());
            assert_eq!(
                set.pick_for(&all, None, Instant::now(), Some(need), Turn::First)
                    .1,
                None
            );
            for turn in [Turn::Hedge, Turn::Retry] {
                assert_eq!(seen(&set, &all, Some(a), need, turn), [b, c].into());
            }
        }
        assert_eq!(set.known_tip(a), None);
    }

    #[test]
    fn with_the_switch_off_the_choice_stays_random() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec());
        assert!(!set.tip_aware());
        tip(&set, a, 100);
        tip(&set, b, 99);
        tip(&set, c, 98);
        for need in [Need::Tip, Need::Height(100), Need::Any] {
            assert_eq!(seen(&set, &all, None, need, Turn::First), [a, b, c].into());
            for turn in [Turn::Hedge, Turn::Retry] {
                assert_eq!(seen(&set, &all, Some(a), need, turn), [b, c].into());
            }
            assert_eq!(
                set.pick_for(&all, None, Instant::now(), Some(need), Turn::First)
                    .1,
                None
            );
            assert_eq!(set.pick_hedge(&all, Some(a), Instant::now(), need).1, None);
        }
        // No tip reaches an answer either (the cache keeps its old rule).
        assert_eq!(set.known_tip(a), None);
    }

    #[test]
    fn known_tips_age_out_and_follow_the_address_list() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_max_age(tip_max_age(Some(Duration::from_secs(1))));
        assert_eq!(tip_max_age(Some(Duration::from_secs(1))), TIP_MAX_AGE_MIN);
        assert_eq!(
            tip_max_age(Some(Duration::from_secs(4))),
            Duration::from_secs(12)
        );
        assert_eq!(tip_max_age(None), TIP_MAX_AGE_MIN);
        // Older than the limit (every poll since failed): not known, the random choice.
        let old = Instant::now() - TIP_MAX_AGE_MIN - Duration::from_secs(1);
        set.record_tip(a, 100, old);
        set.record_tip(b, 99, old);
        assert_eq!(set.known_tip(a), None);
        assert_eq!(
            seen(&set, &all, None, Need::Height(100), Turn::First),
            [a, b, c].into()
        );
        // One fresh tip: that instance only.
        tip(&set, b, 99);
        assert_eq!(seen(&set, &all, None, Need::Tip, Turn::First), [b].into());
        // An address not in the list is not recorded.
        let gone: SocketAddr = "192.0.2.9:9067".parse().unwrap();
        tip(&set, gone, 500);
        assert!(!set.state.lock().tips.contains_key(&gone));
        // The list shrinks: the tips of the addresses that left are dropped; down to one
        // address, no tip is kept or recorded (nothing polls it), so no answer carries one.
        set.state.lock().set_addrs(vec![a, b]);
        assert_eq!(set.known_tip(b), Some(99));
        set.state.lock().set_addrs(vec![b]);
        assert!(set.state.lock().tips.is_empty());
        tip(&set, b, 100);
        assert_eq!(set.known_tip(b), None);
        assert_eq!(seen(&set, &[b], None, Need::Tip, Turn::First), [b].into());
    }

    #[test]
    fn a_choice_is_counted_only_when_the_tips_removed_a_candidate() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_read_slack(0);
        let choice = |need| {
            set.pick_for(&all, None, Instant::now(), Some(need), Turn::First)
                .1
        };
        // Every instance has the height, every tip ties: nothing was steered.
        tip(&set, a, 100);
        tip(&set, b, 100);
        tip(&set, c, 101);
        assert_eq!(choice(Need::Height(100)), None);
        tip(&set, c, 100);
        assert_eq!(choice(Need::Tip), None);
        // One below: steered.
        tip(&set, c, 99);
        assert_eq!(choice(Need::Height(100)), Some(TipChoice::AtHeight));
        assert_eq!(choice(Need::Tip), Some(TipChoice::Highest));
        // Within the slack every instance qualifies for a read of the tip: not counted.
        let slack = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&slack, a, 100);
        tip(&slack, b, 100);
        tip(&slack, c, 99);
        assert_eq!(
            slack
                .pick_for(&all, None, Instant::now(), Some(Need::Tip), Turn::First)
                .1,
            None
        );
    }

    #[test]
    fn a_single_candidate_is_not_counted_as_a_tip_choice() {
        let (a, b, _) = three();
        let two = [a, b];
        let set = EndpointSet::fixed(two.to_vec())
            .with_tip_aware(true)
            .with_tip_read_slack(0);
        tip(&set, a, 100);
        tip(&set, b, 100);
        for need in [Need::Any, Need::Tip, Need::Height(100)] {
            assert_eq!(
                set.pick_hedge(&two, Some(a), Instant::now(), need),
                (Some(b), None),
                "{need:?}"
            );
        }
        // Only the first one has the height: still no hedge, and that is counted.
        tip(&set, b, 99);
        assert_eq!(
            set.pick_hedge(&two, Some(a), Instant::now(), Need::Height(100)),
            (None, Some(TipChoice::NoneAtHeight))
        );
    }

    #[test]
    fn settings_parse_the_tip_tracking() {
        let base = Settings::parse("lwd:9067", None, None).unwrap();
        assert!(base.tip_aware);
        assert_eq!(base.tip_poll, Some(Duration::from_millis(250)));
        assert_eq!(DEFAULT_TIP_POLL, Duration::from_millis(250));
        assert_eq!(base.tip_read_slack, 1);
        let s = base.clone().with_tip_tracking(None, None, None).unwrap();
        assert_eq!(s, base);
        let s = base
            .clone()
            .with_tip_tracking(Some(" "), Some(""), Some(" "))
            .unwrap();
        assert_eq!(s, base);
        let s = base
            .clone()
            .with_tip_tracking(Some("0"), Some("0"), Some("0"))
            .unwrap();
        assert!(!s.tip_aware);
        assert_eq!(s.tip_poll, None);
        assert_eq!(s.tip_read_slack, 0);
        let s = base
            .clone()
            .with_tip_tracking(Some("true"), Some("1000"), Some("10"))
            .unwrap();
        assert!(s.tip_aware);
        assert_eq!(s.tip_poll, Some(Duration::from_millis(1000)));
        assert_eq!(s.tip_read_slack, 10);
        for ok in ["100", "10000"] {
            assert!(
                base.clone().with_tip_tracking(None, Some(ok), None).is_ok(),
                "{ok}"
            );
        }
        assert!(base
            .clone()
            .with_tip_tracking(Some("on"), None, None)
            .is_err());
        for bad in ["-1", "x", "1", "99", "10001", "3600000"] {
            assert!(
                base.clone()
                    .with_tip_tracking(None, Some(bad), None)
                    .is_err(),
                "{bad}"
            );
        }
        for bad in ["-1", "x", "11", "1.5"] {
            assert!(
                base.clone()
                    .with_tip_tracking(None, None, Some(bad))
                    .is_err(),
                "{bad}"
            );
        }
        // A poll is not cut before 1 s, also at the default interval of 250 ms.
        assert_eq!(
            tip_poll_timeout(Duration::from_millis(100)),
            TIP_POLL_MIN_TIMEOUT
        );
        assert_eq!(
            tip_poll_timeout(DEFAULT_TIP_POLL),
            Duration::from_millis(1000)
        );
        assert_eq!(
            tip_poll_timeout(Duration::from_millis(1500)),
            Duration::from_millis(1500)
        );
        assert_eq!(tip_poll_timeout(Duration::from_secs(10)), TIP_POLL_TIMEOUT);
        assert_eq!(tip_max_age(Some(DEFAULT_TIP_POLL)), TIP_MAX_AGE_MIN);
    }

    #[test]
    fn a_hedge_delay_below_the_tip_poll_interval_is_refused() {
        let with = |endpoints: Option<&str>, delay: &str, aware: &str, poll: &str| {
            Settings::parse("lwd:9067", endpoints, None)
                .unwrap()
                .with_hedging(Some(delay), None, 128)
                .unwrap()
                .with_tip_tracking(Some(aware), Some(poll), None)
                .unwrap()
                .checked()
        };
        let lwd = Some("lwd-endpoints:9067");
        let e = with(lwd, "200", "1", "250").unwrap_err().to_string();
        assert!(
            e.contains("LWD_HEDGE_DELAY_MS (200 ms)") && e.contains("LWD_TIP_POLL_MS (250 ms)"),
            "{e}"
        );
        assert!(with(lwd, "249", "1", "250").is_err());
        // At or above the interval, hedging off, the default delay (half of the head deadline),
        // the switch or the poll off, or no LWD_ENDPOINTS: accepted.
        for (endpoints, delay, aware, poll) in [
            (lwd, "250", "1", "250"),
            (lwd, "0", "1", "250"),
            (lwd, "", "1", "250"),
            (lwd, "200", "0", "250"),
            (lwd, "200", "1", "0"),
            (None, "200", "1", "250"),
        ] {
            assert!(
                with(endpoints, delay, aware, poll).is_ok(),
                "{endpoints:?} {delay} {aware} {poll}"
            );
        }
    }

    #[tokio::test]
    async fn a_read_of_a_height_is_sent_to_the_instance_that_has_it() {
        let network = "test-tip-read";
        let (ahead, ahead_count) = answering().await;
        let (behind, behind_count) = answering().await;
        // The test is about the choice, not the age limit: tips recorded once stay known.
        let set = EndpointSet::fixed(vec![ahead, behind])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, ahead, 100);
        tip(&set, behind, 99);
        let before = crate::health::lwd_tip_picks(network, "first", "at_height");
        for _ in 0..20 {
            let resp = request_with(
                block_req("lwd:9067", 100),
                opts_on(network, 2000),
                true,
                Some(&set),
                Some(&hedging()),
            )
            .await
            .expect("answers");
            assert_eq!(
                resp.extensions().get::<AnsweredTip>(),
                Some(&AnsweredTip(100))
            );
        }
        assert_eq!(ahead_count.load(Ordering::SeqCst), 20);
        assert_eq!(behind_count.load(Ordering::SeqCst), 0);
        assert_eq!(
            crate::health::lwd_tip_picks(network, "first", "at_height"),
            before + 20
        );
        // An older height: both, and each answer names its instance's tip.
        let mut tips = std::collections::BTreeSet::new();
        for _ in 0..60 {
            let resp = request_with(
                block_req("lwd:9067", 90),
                opts_on(network, 2000),
                true,
                Some(&set),
                Some(&hedging()),
            )
            .await
            .expect("answers");
            tips.insert(resp.extensions().get::<AnsweredTip>().unwrap().0);
        }
        assert_eq!(tips, [99, 100].into());
        // The switch off: random again, and no tip on the answer.
        let off = EndpointSet::fixed(vec![ahead, behind]);
        tip(&off, ahead, 100);
        tip(&off, behind, 99);
        let behind_before = behind_count.load(Ordering::SeqCst);
        for _ in 0..60 {
            let resp = request_with(
                block_req("lwd:9067", 100),
                opts_on(network, 2000),
                true,
                Some(&off),
                Some(&hedging()),
            )
            .await
            .expect("answers");
            assert!(resp.extensions().get::<AnsweredTip>().is_none());
        }
        assert!(
            behind_count.load(Ordering::SeqCst) > behind_before,
            "the switch off sends reads of 100 to the instance at 99 as well"
        );
    }

    /// Hedging after 100 ms, with enough recent reads that the rate cap allows it.
    fn quick_hedging() -> Hedging {
        warm(Hedging::new(
            HedgeDelay::Fixed(Duration::from_millis(100)),
            DEFAULT_HEDGE_MAX_INFLIGHT,
        ))
    }

    /// A read of `height` on `set` with a 10 s head deadline and a hedge after 100 ms, while two
    /// gated instances hold their answers: both must get one attempt (the first and the hedge)
    /// and `other` none, then both answer.
    async fn hedged_between(
        set: Arc<EndpointSet>,
        height: u64,
        network: &'static str,
        gate: Arc<tokio::sync::Semaphore>,
        counts: [Arc<AtomicUsize>; 2],
        other: Arc<AtomicUsize>,
    ) -> hyper::Response<hyper::body::Incoming> {
        let call = tokio::spawn(async move {
            request_with(
                block_req("lwd:9067", height),
                opts_on(network, 10_000),
                true,
                Some(&set),
                Some(&quick_hedging()),
            )
            .await
        });
        eventually("the first attempt and the hedge", || {
            counts.iter().all(|c| c.load(Ordering::SeqCst) == 1)
        })
        .await;
        assert_eq!(other.load(Ordering::SeqCst), 0);
        gate.add_permits(2);
        call.await.unwrap().expect("answers")
    }

    #[tokio::test]
    async fn the_hedge_of_a_read_goes_to_another_instance_with_the_height() {
        let network = "test-tip-hedge";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (one, one_count) = gated_server(gate.clone()).await;
        let (two, two_count) = gated_server(gate.clone()).await;
        let (last, last_count) = answering().await;
        let set = Arc::new(
            EndpointSet::fixed(vec![one, two, last])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, one, 100);
        tip(&set, two, 100);
        tip(&set, last, 99);
        // The first attempt goes to one of the two with 100, the hedge to the other one: last
        // (at 99) is not known to have 100.
        let resp =
            hedged_between(set, 100, network, gate, [one_count, two_count], last_count).await;
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(100))
        );
        assert_eq!(
            crate::health::lwd_tip_picks(network, "hedge", "at_height"),
            1
        );
    }

    #[tokio::test]
    async fn a_read_above_every_known_tip_is_still_hedged() {
        let network = "test-tip-hedge-above";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (one, one_count) = gated_server(gate.clone()).await;
        let (two, two_count) = gated_server(gate.clone()).await;
        let (last, last_count) = answering().await;
        let set = Arc::new(
            EndpointSet::fixed(vec![one, two, last])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, one, 100);
        tip(&set, two, 100);
        tip(&set, last, 99);
        // 101: no instance is known to have it (the poll has not seen it yet). The first
        // attempt goes to one of the two at 100, and the hedge, as a retry would, to the other
        // one with the highest tip.
        hedged_between(set, 101, network, gate, [one_count, two_count], last_count).await;
        assert_eq!(crate::health::lwd_tip_picks(network, "hedge", "highest"), 1);
    }

    #[tokio::test]
    async fn a_read_of_a_height_no_other_instance_has_is_not_hedged() {
        let network = "test-tip-no-hedge";
        let (hung, hung_count) = hanging().await;
        let (next, next_count) = answering().await;
        let (last, last_count) = answering().await;
        // Without slack: next (99) is not close enough to 100 for the hedge.
        let set = EndpointSet::fixed(vec![hung, next, last])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600))
            .with_tip_read_slack(0);
        tip(&set, hung, 100);
        tip(&set, next, 99);
        tip(&set, last, 98);
        let started_before = crate::health::lwd_hedges(network, "started");
        let r = request_with(
            block_req("lwd:9067", 100),
            opts_on(network, 1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(
            hung_count.load(Ordering::SeqCst),
            1,
            "the only one with 100"
        );
        assert_eq!(next_count.load(Ordering::SeqCst), 0, "no hedge");
        assert_eq!(last_count.load(Ordering::SeqCst), 0);
        assert_eq!(
            crate::health::lwd_hedges(network, "started"),
            started_before
        );
        assert_eq!(
            crate::health::lwd_tip_picks(network, "hedge", "none_at_height"),
            1
        );
    }

    #[tokio::test]
    async fn the_retry_of_a_read_goes_to_the_highest_other_tip() {
        let network = "test-tip-retry";
        let dead = refusing().await;
        let (next, next_count) = answering().await;
        let (last, last_count) = answering().await;
        let set = EndpointSet::fixed(vec![dead, next, last])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, dead, 100);
        tip(&set, next, 99);
        tip(&set, last, 98);
        for _ in 0..5 {
            // The dead one is skipped after its failure; mark it ok again so that the first
            // pick goes to it each time.
            set.mark_ok(dead);
            let resp = request_with(
                block_req("lwd:9067", 100),
                opts_on(network, 2000),
                true,
                Some(&set),
                Some(&hedging()),
            )
            .await
            .expect("the retry answers");
            assert_eq!(
                resp.extensions().get::<AnsweredTip>(),
                Some(&AnsweredTip(99))
            );
        }
        assert_eq!(next_count.load(Ordering::SeqCst), 5);
        assert_eq!(last_count.load(Ordering::SeqCst), 0);
        assert_eq!(crate::health::lwd_tip_picks(network, "retry", "highest"), 5);
    }

    /// An h2c server that answers every request with an empty gRPC OK once `gate` gives it a
    /// permit, and counts the requests it received.
    async fn gated_server(gate: Arc<tokio::sync::Semaphore>) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, gate) = (seen.clone(), gate.clone());
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (seen, gate) = (seen.clone(), gate.clone());
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            gate.acquire().await.unwrap().forget();
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(Full::new(Bytes::new()))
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
        (addr, count)
    }

    #[tokio::test]
    async fn an_answer_carries_the_tip_known_when_its_call_was_sent() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (a, a_count) = gated_server(gate.clone()).await;
        let (b, b_count) = gated_server(gate.clone()).await;
        let set = Arc::new(
            EndpointSet::fixed(vec![a, b])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, a, 99);
        tip(&set, b, 99);
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 99),
                    opts_on("test-tip-sent", 5000),
                    true,
                    Some(&set),
                    None,
                )
                .await
            })
        };
        let sent = || a_count.load(Ordering::SeqCst) + b_count.load(Ordering::SeqCst);
        eventually("the call reached an instance", || sent() == 1).await;
        // A poll records a newer tip while the answer (computed at 99) is on its way.
        tip(&set, a, 100);
        tip(&set, b, 100);
        gate.add_permits(1);
        let resp = call.await.unwrap().expect("answers");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(99))
        );
        // The other way round (the tip went down meanwhile): the lower one as well.
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 99),
                    opts_on("test-tip-sent", 5000),
                    true,
                    Some(&set),
                    None,
                )
                .await
            })
        };
        eventually("the call reached an instance", || sent() == 2).await;
        tip(&set, a, 98);
        tip(&set, b, 98);
        gate.add_permits(1);
        let resp = call.await.unwrap().expect("answers");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(98))
        );
    }

    #[tokio::test]
    async fn a_call_that_is_not_a_read_keeps_the_random_choice() {
        let network = "test-tip-write";
        let dead = refusing().await;
        let (next, next_count) = answering().await;
        let (last, last_count) = answering().await;
        let set = EndpointSet::fixed(vec![dead, next, last])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, dead, 100);
        tip(&set, next, 99);
        tip(&set, last, 98);
        for _ in 0..40 {
            // The first attempt goes to the dead one (the others are skipped); its connect
            // retry goes to one of the others.
            set.mark_ok(dead);
            set.mark_failed(next, Instant::now());
            set.mark_failed(last, Instant::now());
            request_with(
                req("lwd:9067", WRITE),
                opts_on(network, 2000),
                true,
                Some(&set),
                Some(&hedging()),
            )
            .await
            .expect("the connect retry answers");
        }
        assert!(next_count.load(Ordering::SeqCst) > 0);
        assert!(
            last_count.load(Ordering::SeqCst) > 0,
            "not only the highest tip"
        );
        assert_eq!(crate::health::lwd_tip_picks(network, "retry", "highest"), 0);
        assert_eq!(crate::health::lwd_tip_picks(network, "first", "highest"), 0);
    }

    #[tokio::test]
    async fn an_answer_keeps_a_tip_that_aged_out_or_appeared_during_its_call() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (a, a_count) = gated_server(gate.clone()).await;
        let (b, b_count) = gated_server(gate.clone()).await;
        let set = Arc::new(
            EndpointSet::fixed(vec![a, b])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(5)),
        );
        let sent = || a_count.load(Ordering::SeqCst) + b_count.load(Ordering::SeqCst);
        let call = |set: Arc<EndpointSet>| {
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 90),
                    opts_on("test-tip-aged", 5000),
                    true,
                    Some(&set),
                    None,
                )
                .await
            })
        };
        // Known (behind) when the call was sent, aged out before its answer came.
        tip(&set, a, 99);
        tip(&set, b, 99);
        let first = call(set.clone());
        eventually("the call reached an instance", || sent() == 1).await;
        let old = Instant::now() - Duration::from_secs(6);
        set.record_tip(a, 99, old);
        set.record_tip(b, 99, old);
        assert_eq!(set.known_tip(a), None);
        gate.add_permits(1);
        let resp = first.await.unwrap().expect("answers");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(99))
        );
        // Not known when the call was sent (the tips aged out), known (behind) when its answer
        // came.
        let second = call(set.clone());
        eventually("the call reached an instance", || sent() == 2).await;
        tip(&set, a, 98);
        tip(&set, b, 98);
        gate.add_permits(1);
        let resp = second.await.unwrap().expect("answers");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(98))
        );
    }

    #[tokio::test]
    async fn a_winning_hedge_carries_its_own_instance_s_tip() {
        let network = "test-tip-hedge-stamp";
        let (hung, hung_count) = hanging().await;
        let (target, _) = answering().await;
        let set = Arc::new(
            EndpointSet::fixed(vec![hung, target])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, hung, 100);
        tip(&set, target, 101);
        // The first attempt to the hung one (target skipped for it), the hedge to target.
        set.mark_failed(target, Instant::now());
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 100),
                    opts_on(network, 1000),
                    true,
                    Some(&set),
                    Some(&hedging()),
                )
                .await
            })
        };
        eventually("the first attempt reached the hung instance", || {
            hung_count.load(Ordering::SeqCst) == 1
        })
        .await;
        set.mark_ok(target);
        let resp = call.await.unwrap().expect("the hedge answers");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(101))
        );
    }

    #[tokio::test]
    async fn a_first_attempt_that_wins_over_its_hedge_carries_its_own_tip() {
        let network = "test-tip-first-stamp";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (first, first_count) = gated_server(gate.clone()).await;
        let (hung, hung_count) = hanging().await;
        let set = Arc::new(
            EndpointSet::fixed(vec![first, hung])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, first, 101);
        tip(&set, hung, 100);
        // The first attempt to the gated one (hung is skipped for it); the hedge after 100 ms
        // to hung (the only other address, skipped or not).
        set.mark_failed(hung, Instant::now());
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 100),
                    opts_on(network, 10_000),
                    true,
                    Some(&set),
                    Some(&quick_hedging()),
                )
                .await
            })
        };
        eventually("the first attempt and the hedge", || {
            first_count.load(Ordering::SeqCst) == 1 && hung_count.load(Ordering::SeqCst) == 1
        })
        .await;
        gate.add_permits(1);
        let resp = call.await.unwrap().expect("the first attempt answers");
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(101))
        );
    }

    #[tokio::test]
    async fn a_poll_answer_is_recorded_as_it_arrives() {
        let (a, _) = tip_server(Some(100)).await;
        let (d, _) = hanging().await;
        let set = EndpointSet::fixed(vec![a, d])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        let mut clients = TipPollClients::default();
        // The round can only end at the timeout (d never answers): a's tip must be known
        // while it still runs.
        let round = poll_tips(
            &mut clients,
            &set,
            "test-tip-arrival",
            Duration::from_secs(3),
        );
        tokio::pin!(round);
        while set.known_tip(a) != Some(100) {
            tokio::select! {
                biased;
                _ = &mut round => panic!("the round ended before a's tip was recorded"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        assert_eq!(round.await, 1, "the hanging address fails at the timeout");
        assert_eq!(set.known_tip(a), Some(100));
    }

    /// An h2c server that answers `GetLatestBlock` with `height` (none: with grpc-status 14),
    /// and counts the requests.
    async fn tip_server(height: Option<u64>) -> (SocketAddr, Arc<AtomicUsize>) {
        tip_server_at(Arc::new(std::sync::atomic::AtomicU64::new(
            height.unwrap_or(0),
        )))
        .await
    }

    /// [`tip_server`] answering the current value of `height` (`0`: grpc-status 14).
    async fn tip_server_at(
        height: Arc<std::sync::atomic::AtomicU64>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, height) = (seen.clone(), height.clone());
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let seen = seen.clone();
                        let height = match height.load(Ordering::SeqCst) {
                            0 => None,
                            h => Some(h),
                        };
                        async move {
                            assert_eq!(req.uri().path(), GET_LATEST_BLOCK_PATH);
                            seen.fetch_add(1, Ordering::SeqCst);
                            let mut trailers = hyper::HeaderMap::new();
                            let (data, status) = match height {
                                Some(h) => (Bytes::from(block_id(h)), "0"),
                                None => (Bytes::new(), "14"),
                            };
                            trailers.insert("grpc-status", status.parse().unwrap());
                            let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> =
                                vec![Ok(Frame::data(data)), Ok(Frame::trailers(trailers))];
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(StreamBody::new(futures_util::stream::iter(frames)))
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
        (addr, count)
    }

    #[tokio::test]
    async fn the_tip_poll_records_each_instance_s_tip() {
        let network = "test-tip-poll";
        let (a, a_count) = tip_server(Some(100)).await;
        let (b, _) = tip_server(Some(98)).await;
        let (c, _) = tip_server(None).await;
        // d holds its (empty, so failed) answer until the test lets it go: the round ends when
        // the test says, not when a short timeout runs out.
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (d, _) = gated_server(gate.clone()).await;
        let mut addrs = vec![a, b, c, d];
        addrs.sort();
        let set = EndpointSet::fixed(addrs.clone())
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, d, 97);
        let mut clients = TipPollClients::default();
        let timeout = Duration::from_secs(10);
        let (failed, _) = tokio::join!(poll_tips(&mut clients, &set, network, timeout), async {
            eventually("a and b answered", || {
                set.known_tip(a) == Some(100) && set.known_tip(b) == Some(98)
            })
            .await;
            gate.add_permits(1);
        });
        assert_eq!(failed, 2);
        assert_eq!(set.known_tip(a), Some(100));
        assert_eq!(set.known_tip(b), Some(98));
        assert_eq!(set.known_tip(c), None, "an error answer records nothing");
        // A failed poll marks a known tip (no hedge is held back for it); an answer clears it.
        assert!(set.state.lock().tips[&d].poll_failed);
        assert!(!set.state.lock().tips[&a].poll_failed);
        assert_eq!(
            set.known_tip(d),
            Some(97),
            "no answer with a height: the last known tip stays (within its age limit)"
        );
        assert_eq!(a_count.load(Ordering::SeqCst), 1);
        assert_eq!(crate::health::lwd_tip_polls(network, "ok"), 2);
        assert_eq!(crate::health::lwd_tip_polls(network, "failed"), 2);
        // The clients of the addresses that failed are replaced at the next poll, the others
        // kept.
        let mut kept: Vec<SocketAddr> = clients.keys().copied().collect();
        kept.sort();
        let mut answered = vec![a, b];
        answered.sort();
        assert_eq!(kept, answered);
        let lag = |addr: SocketAddr| {
            let position = addrs.iter().position(|x| *x == addr).unwrap();
            crate::health::lwd_backend_tip_lag(network, position)
        };
        assert_eq!(lag(a), Some(0));
        assert_eq!(lag(b), Some(2));
        assert_eq!(lag(c), Some(-1));
        assert_eq!(lag(d), Some(3));
        // A second round sets the same series in place.
        gate.add_permits(1);
        poll_tips(&mut clients, &set, network, timeout).await;
        assert_eq!(a_count.load(Ordering::SeqCst), 2);
        assert_eq!(lag(b), Some(2));
        // Failed polls skip no instance and are no call of the gateway (no /healthz outcome).
        assert!(set.state.lock().failed.is_empty());
        assert!(set.state.lock().lost_hedges.is_empty());
        assert_eq!(crate::health::lwd_call_totals(network), (0, 0));
        // One address: nothing is sent, no tip is kept, and the lag is no longer reported.
        let single = EndpointSet::fixed(vec![a]).with_tip_aware(true);
        assert_eq!(poll_tips(&mut clients, &single, network, timeout).await, 0);
        assert_eq!(a_count.load(Ordering::SeqCst), 2);
        assert!(
            clients.is_empty(),
            "no connection kept for a single address"
        );
        assert_eq!(single.known_tip(a), None);
        assert_eq!(crate::health::lwd_backend_tip_lag(network, 0), None);
    }

    #[tokio::test]
    async fn a_new_chain_tip_starts_a_poll_round_at_once() {
        let height = Arc::new(std::sync::atomic::AtomicU64::new(99));
        let (a, _) = tip_server_at(height.clone()).await;
        let (b, _) = tip_server_at(height.clone()).await;
        let set = Arc::new(
            EndpointSet::fixed(vec![a, b])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        let wake = Arc::new(tokio::sync::Notify::new());
        let poller = {
            let (set, wake) = (set.clone(), wake.clone());
            tokio::spawn(async move {
                run_tip_poller(&set, "test-tip-wake", Duration::from_secs(3600), &wake).await
            })
        };
        // The first round runs at once.
        eventually("the first round", || set.known_tip(a) == Some(99)).await;
        // A new block: the instances have it, the poll learns it without waiting for its next tick (an hour away).
        height.store(100, Ordering::SeqCst);
        // What a new chain tip does (`TipCell::set_at`, tested in `store`), on this poller's own
        // notifier.
        wake.notify_one();
        eventually("a round after the wake-up", || {
            set.known_tip(a) == Some(100) && set.known_tip(b) == Some(100)
        })
        .await;
        poller.abort();
    }

    #[tokio::test]
    async fn a_tip_change_during_a_round_makes_one_more_round() {
        let height = Arc::new(std::sync::atomic::AtomicU64::new(99));
        let (a, _) = tip_server_at(height.clone()).await;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (g, g_count) = gated_server(gate.clone()).await;
        let set = Arc::new(
            EndpointSet::fixed(vec![a, g])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        let wake = Arc::new(tokio::sync::Notify::new());
        let poller = {
            let (set, wake) = (set.clone(), wake.clone());
            tokio::spawn(async move {
                run_tip_poller(&set, "test-tip-wake-busy", Duration::from_secs(3600), &wake).await
            })
        };
        // Round one is in flight, held by g.
        eventually("round one is in flight", || {
            g_count.load(Ordering::SeqCst) == 1 && set.known_tip(a) == Some(99)
        })
        .await;
        // A new tip while it runs: one more round after it (the next tick is an hour away).
        height.store(100, Ordering::SeqCst);
        wake.notify_one();
        gate.add_permits(2);
        eventually("round two", || {
            set.known_tip(a) == Some(100) && g_count.load(Ordering::SeqCst) == 2
        })
        .await;
        poller.abort();
    }

    #[test]
    fn the_chunks_of_a_split_read_go_to_distinct_instances_at_the_highest_tip() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&set, a, 100);
        tip(&set, b, 100);
        tip(&set, c, 99);
        for _ in 0..50 {
            let mut got = set.pick_distinct(&all, 3, Instant::now(), Need::Tip);
            got.sort();
            assert_eq!(got, vec![a, b], "the one a block behind is left out");
            // One: as any read of the tip, within the slack.
            assert_eq!(
                set.pick_distinct(&all, 1, Instant::now(), Need::Tip).len(),
                1
            );
            let two = set.pick_distinct(&all, 2, Instant::now(), Need::Tip);
            assert!(!two.is_empty() && !two.contains(&c), "{two:?}");
        }
        // Within a wider slack it may be chosen, and is still left out.
        let wide = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_read_slack(2);
        tip(&wide, a, 100);
        tip(&wide, b, 99);
        tip(&wide, c, 98);
        assert_eq!(
            wide.pick_distinct(&all, 3, Instant::now(), Need::Tip),
            vec![a]
        );
        // No known tip: distinct instances at random, as many as asked for.
        let random = EndpointSet::fixed(all.to_vec());
        let got = random.pick_distinct(&[a, b, c, a], 2, Instant::now(), Need::Tip);
        assert_eq!(got.len(), 2);
        assert_ne!(got[0], got[1]);
        assert_eq!(
            random
                .pick_distinct(&all, 5, Instant::now(), Need::Tip)
                .len(),
            3
        );
        assert!(random
            .pick_distinct(&[], 2, Instant::now(), Need::Tip)
            .is_empty());
    }

    #[test]
    fn a_read_of_the_tip_may_go_to_an_instance_within_the_slack() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let with = |slack| {
            let set = EndpointSet::fixed(all.to_vec())
                .with_tip_aware(true)
                .with_tip_read_slack(slack);
            tip(&set, a, 100);
            tip(&set, b, 99);
            tip(&set, c, 98);
            set
        };
        let first = |set: &EndpointSet, need| seen(set, &all, None, need, Turn::First);
        // The default: one block below the highest known tip.
        let set = with(DEFAULT_TIP_READ_SLACK);
        assert_eq!(first(&set, Need::Tip), [a, b].into());
        assert_eq!(
            set.pick_for(&all, None, Instant::now(), Some(Need::Tip), Turn::First)
                .1,
            Some(TipChoice::Highest)
        );
        // Its hedge and retry: the others within the slack of the highest other tip.
        for turn in [Turn::Hedge, Turn::Retry] {
            assert_eq!(seen(&set, &all, Some(a), Need::Tip, turn), [b, c].into());
            assert_eq!(seen(&set, &all, Some(b), Need::Tip, turn), [a].into());
        }
        // A read that names a height still needs an instance known to have it.
        assert_eq!(first(&set, Need::Height(100)), [a].into());
        assert_eq!(first(&set, Need::Height(99)), [a, b].into());
        // The hedge and retry of a read that needs no height keep the highest other tip.
        assert_eq!(
            seen(&set, &all, Some(a), Need::Any, Turn::Retry),
            [b].into()
        );
        // No slack: the highest only; more slack: more instances.
        assert_eq!(first(&with(0), Need::Tip), [a].into());
        assert_eq!(first(&with(2), Need::Tip), [a, b, c].into());
        // An instance whose tip is not known is still left out.
        let unknown = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&unknown, a, 100);
        tip(&unknown, b, 99);
        assert_eq!(first(&unknown, Need::Tip), [a, b].into());
    }

    #[test]
    fn tied_instances_share_the_reads_evenly() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        for addr in all {
            tip(&set, addr, 100);
        }
        for need in [Need::Tip, Need::Height(100)] {
            let mut counts: HashMap<SocketAddr, usize> = HashMap::new();
            for _ in 0..3000 {
                let (addr, _) = set.pick_for(&all, None, Instant::now(), Some(need), Turn::First);
                *counts.entry(addr.unwrap()).or_default() += 1;
            }
            for addr in all {
                let n = counts.get(&addr).copied().unwrap_or(0);
                assert!((800..=1200).contains(&n), "{need:?} {addr}: {n} of 3000");
            }
        }
    }

    #[test]
    fn the_eligible_instance_with_fewer_attempts_in_flight_is_preferred() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        for addr in all {
            tip(&set, addr, 100);
        }
        // a has two attempts in flight, b one: a is never chosen while it is drawn with
        // another one, b only when drawn with a.
        let held: Vec<InFlight> = [a, a, b]
            .into_iter()
            .map(|addr| set.in_flight(Some(addr)).unwrap())
            .collect();
        assert_eq!(set.state.lock().load(&a), 2);
        assert_eq!(
            seen(&set, &all, None, Need::Tip, Turn::First),
            [b, c].into()
        );
        let mut counts: HashMap<SocketAddr, usize> = HashMap::new();
        for _ in 0..3000 {
            let (addr, _) = set.pick_for(&all, None, Instant::now(), Some(Need::Tip), Turn::First);
            *counts.entry(addr.unwrap()).or_default() += 1;
        }
        // c: whenever drawn (two pairs of three); b: when drawn with a (one of three).
        let c_share = counts[&c];
        assert!((1800..=2200).contains(&c_share), "{counts:?}");
        // Two candidates: the less loaded one, always.
        assert_eq!(
            seen(&set, &[a, b], None, Need::Tip, Turn::First),
            [b].into()
        );
        drop(held);
        assert_eq!(set.state.lock().load(&a), 0);
        assert_eq!(
            seen(&set, &[a, b], None, Need::Tip, Turn::First),
            [a, b].into()
        );
        // The random choice (no tip narrows it) does not look at the load, and nothing is
        // counted while the choice does not follow tips.
        let _held = set.in_flight(Some(a));
        assert_eq!(
            seen(&set, &all, None, Need::Any, Turn::First),
            [a, b, c].into()
        );
        let off = EndpointSet::fixed(all.to_vec());
        assert!(off.in_flight(Some(a)).is_none());
        // An address that is not in the list is not counted.
        assert!(set
            .in_flight(Some("192.0.2.9:9067".parse().unwrap()))
            .is_none());
    }

    #[test]
    fn the_hedge_of_a_height_only_the_first_has_goes_within_the_slack() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&set, a, 100);
        tip(&set, b, 99);
        tip(&set, c, 98);
        // Only a is known to have 100; b is one block below it, within the default slack: the
        // hedge goes to b (it may have the block by now), not to c, and is marked so that its
        // error head does not win.
        assert_eq!(
            set.pick_hedge(&all, Some(a), Instant::now(), Need::Height(100)),
            (Some(b), Some(TipChoice::Highest))
        );
        assert!(
            set.hedge_pick(&all, Some(a), Instant::now(), Need::Height(100))
                .below
        );
        // Not marked: a hedge to an instance known to have the height, and the hedge of a
        // read above every known tip (the first attempt is not known to have it either).
        assert!(
            !set.hedge_pick(&all, Some(a), Instant::now(), Need::Height(99))
                .below
        );
        let above = set.hedge_pick(&all, Some(a), Instant::now(), Need::Height(101));
        assert_eq!((above.addr, above.below), (Some(b), false));
        // Two below: no hedge.
        tip(&set, b, 98);
        assert_eq!(
            set.pick_hedge(&all, Some(a), Instant::now(), Need::Height(100)),
            (None, Some(TipChoice::NoneAtHeight))
        );
        // A larger slack reaches it.
        let wide = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_read_slack(2);
        tip(&wide, a, 100);
        tip(&wide, b, 98);
        tip(&wide, c, 97);
        assert_eq!(
            wide.pick_hedge(&all, Some(a), Instant::now(), Need::Height(100)),
            (Some(b), Some(TipChoice::Highest))
        );
        // The retry is unchanged: the highest other tip.
        assert_eq!(
            seen(&set, &all, Some(a), Need::Height(100), Turn::Retry),
            [b, c].into()
        );
    }

    /// A seed of the [`TipWitness`] of an answer of `addr` in `set` that names its height in
    /// field `field`, counted under the label `network`.
    fn witness_for(set: &EndpointSet, addr: SocketAddr, field: u32, network: &str) -> TipWitness {
        let mut resp = hyper::Response::new(());
        resp.extensions_mut().insert(WitnessSeed {
            state: set.state.clone(),
            max_age: set.tip_max_age,
            addr,
            head_at: Instant::now(),
            field,
            network: Arc::from(network),
        });
        take_tip_witness(&mut resp)
    }

    /// A gRPC-framed `CompactBlock` at `height` with `extra` bytes of transactions after it.
    pub(crate) fn compact_block(height: u64, extra: usize) -> Vec<u8> {
        let mut msg = vec![2 << 3];
        prost::encoding::encode_varint(height, &mut msg);
        msg.extend_from_slice(&[(3 << 3) | 2, 32]);
        msg.extend_from_slice(&[0xab; 32]);
        if extra > 0 {
            msg.push((7 << 3) | 2);
            prost::encoding::encode_varint(extra as u64, &mut msg);
            msg.extend(std::iter::repeat_n(0u8, extra));
        }
        crate::block_cache::grpc_frame(&msg).to_vec()
    }

    #[test]
    fn the_answer_height_fields_match_the_vendored_protos() {
        use crate::rpc_cache::vendored_proto::{field_number, COMPACT_FORMATS, SERVICE};
        let p = |m: &str| format!("/cash.z.wallet.sdk.rpc.CompactTxStreamer/{m}");
        let block = field_number(COMPACT_FORMATS, "CompactBlock", "height");
        for (method, field) in [
            ("GetLatestBlock", field_number(SERVICE, "BlockID", "height")),
            ("GetBlock", block),
            ("GetBlockNullifiers", block),
            ("GetBlockRange", block),
            ("GetBlockRangeNullifiers", block),
        ] {
            assert!(field.is_some(), "{method}");
            assert_eq!(answer_height_field(&p(method)), field, "{method}");
        }
        // The height is the first field of both messages (`CompactBlock` field 1 is
        // reserved): it is within the first bytes the witness reads.
        assert_eq!(field_number(SERVICE, "BlockID", "height"), Some(1));
        assert_eq!(block, Some(2));
        assert!(COMPACT_FORMATS.contains("    reserved 1;"));
        // The node's height (LightdInfo, tree states) and every other answer: nothing.
        for method in [
            "GetLightdInfo",
            "GetTreeState",
            "GetLatestTreeState",
            "GetTransaction",
            "GetAddressUtxos",
            "GetSubtreeRoots",
            "SendTransaction",
        ] {
            assert_eq!(answer_height_field(&p(method)), None, "{method}");
        }
        assert_eq!(answer_height_field("/other.Service/GetBlock"), None);
    }

    #[test]
    fn an_answer_raises_the_known_tip_of_its_instance() {
        const NETWORK: &str = "test-tip-witness";
        let (a, b, c) = three();
        let set = EndpointSet::fixed(vec![a, b, c])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, a, 100);
        tip(&set, b, 100);
        let learned = || crate::health::lwd_tip_learned(NETWORK);
        let before = learned();
        // A block range, split at every byte, with a large block between: the highest height.
        let mut body = compact_block(101, 0);
        body.extend(compact_block(103, 5000));
        body.extend(compact_block(102, 0));
        let mut w = witness_for(&set, a, 2, NETWORK);
        for byte in &body {
            w.observe(std::slice::from_ref(byte));
        }
        assert_eq!(set.known_tip(a), Some(100), "learned when the answer ends");
        drop(w);
        assert_eq!(set.known_tip(a), Some(103));
        assert_eq!(learned(), before + 1);
        // Never lowered by an answer (an older block), and not counted.
        let mut w = witness_for(&set, a, 2, NETWORK);
        w.observe(&compact_block(90, 0));
        drop(w);
        assert_eq!(set.known_tip(a), Some(103));
        assert_eq!(learned(), before + 1);
        // An instance whose tip is not known (no poll answer) gets none from an answer.
        let mut w = witness_for(&set, c, 2, NETWORK);
        w.observe(&compact_block(102, 0));
        drop(w);
        assert_eq!(set.known_tip(c), None);
        assert!(!set.state.lock().tips.contains_key(&c));
        // A GetLatestBlock answer (field 1).
        let mut w = witness_for(&set, b, 1, NETWORK);
        w.observe(&block_id(105));
        drop(w);
        assert_eq!(set.known_tip(b), Some(105));
        // Nothing from a compressed message, a height past the first bytes of its message, an
        // answer cut before its message ended, or an address that left the list.
        let mut compressed = compact_block(200, 0);
        compressed[0] = 1;
        let mut late = vec![(1 << 3) | 2, 100];
        late.extend(std::iter::repeat_n(b'v', 100));
        late.extend_from_slice(&[2 << 3, 200, 1]);
        let late = crate::block_cache::grpc_frame(&late).to_vec();
        let cut = compact_block(200, 100);
        for (field, bytes) in [
            (2, compressed),
            (2, late),
            (2, cut[..cut.len() - 1].to_vec()),
        ] {
            let mut w = witness_for(&set, b, field, NETWORK);
            w.observe(&bytes);
            drop(w);
            assert_eq!(set.known_tip(b), Some(105));
        }
        let gone: SocketAddr = "192.0.2.9:9067".parse().unwrap();
        let mut w = witness_for(&set, gone, 2, NETWORK);
        w.observe(&compact_block(300, 0));
        drop(w);
        assert!(!set.state.lock().tips.contains_key(&gone));
        // An empty witness (an answer of no instance, or the choice off) reads nothing.
        let mut none = TipWitness::default();
        none.observe(&compact_block(400, 0));
    }

    #[test]
    fn a_learned_tip_ages_and_yields_to_a_newer_poll() {
        let (a, b, _) = three();
        let set = EndpointSet::fixed(vec![a, b])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(5));
        let max_age = set.tip_max_age;
        let learn = |height, at| set.state.lock().learn(a, height, at, max_age);
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        // Nothing polled yet: nothing to raise.
        assert!(!learn(101, t0));
        set.record_tip(a, 100, t0);
        // An answer seen at t1 shows 103 (a long stream, read to its end later); a poll sent
        // at t2 finds 100 (a reorg to a shorter chain); an answer at t3 shows 101.
        let (t1, t2, t3) = (t0 + ms(1), t0 + ms(2), t0 + ms(3));
        set.record_tip(a, 100, t2);
        assert!(learn(101, t3));
        assert_eq!(set.known_tip(a), Some(101));
        // The answer of t1, older than the poll of t2, does not raise it, also after the later
        // answer raised it.
        assert!(!learn(103, t1));
        assert_eq!(set.known_tip(a), Some(101));
        // Never lowered by an answer.
        assert!(!learn(99, t3 + ms(1)));
        // A poll sent before the answer of t3, with a lower tip, does not lower it, but its
        // time counts: an answer older than that poll does not raise it.
        set.record_tip(a, 100, t2 + Duration::from_micros(500));
        assert_eq!(set.known_tip(a), Some(101));
        assert!(!learn(102, t2));
        // A poll sent after it does lower it (only the poll lowers a tip).
        set.record_tip(a, 99, t3 + ms(5));
        assert_eq!(set.known_tip(a), Some(99));
        // A learned tip ages with the poll that established it: an answer neither extends the
        // age nor brings back a tip that aged out.
        let learn_b = |height, at| set.state.lock().learn(b, height, at, max_age);
        set.record_tip(b, 100, Instant::now() - Duration::from_secs(6));
        assert_eq!(set.known_tip(b), None);
        assert!(!learn_b(120, Instant::now()));
        assert_eq!(set.known_tip(b), None);
        let polled = Instant::now() - Duration::from_secs(4);
        set.record_tip(b, 100, polled);
        assert!(learn_b(120, Instant::now()));
        assert_eq!(set.known_tip(b), Some(120));
        assert_eq!(set.state.lock().tips[&b].polled_at, polled);
    }

    #[test]
    fn an_answer_counts_as_of_its_head_however_late_its_body_is_read() {
        const NETWORK: &str = "test-tip-witness-head";
        let (a, b, _) = three();
        let set = EndpointSet::fixed(vec![a, b])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, a, 100);
        // The head of a range came; a poll is sent after it and finds 100 (the instance
        // followed a reorg to a shorter chain); then the body is read, with block 103.
        let mut w = witness_for(&set, a, 2, NETWORK);
        std::thread::sleep(Duration::from_millis(2));
        tip(&set, a, 100);
        w.observe(&compact_block(103, 0));
        drop(w);
        assert_eq!(set.known_tip(a), Some(100));
        // An answer whose head came after that poll raises it.
        let mut w = witness_for(&set, a, 2, NETWORK);
        w.observe(&compact_block(103, 0));
        drop(w);
        assert_eq!(set.known_tip(a), Some(103));
    }

    #[test]
    fn with_every_poll_failing_answers_make_no_tip_known() {
        const NETWORK: &str = "test-tip-witness-stale";
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec())
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(5));
        // The last polls answered long ago (every poll since failed); answers keep coming.
        let old = Instant::now() - Duration::from_secs(6);
        for addr in all {
            set.record_tip(addr, 100, old);
        }
        for addr in [a, b] {
            let mut w = witness_for(&set, addr, 2, NETWORK);
            w.observe(&compact_block(150, 0));
        }
        for addr in all {
            assert_eq!(set.known_tip(addr), None);
        }
        // The random choice (and so no tip on an answer, `tip_of`).
        for need in [Need::Tip, Need::Height(150), Need::Height(100)] {
            assert_eq!(seen(&set, &all, None, need, Turn::First), all.into());
            assert_eq!(
                set.pick_for(&all, None, Instant::now(), Some(need), Turn::First)
                    .1,
                None
            );
        }
    }

    /// An h2c server that answers every request with `body` and grpc-status 0 in its trailers.
    pub(crate) async fn body_server(body: Vec<u8>) -> (SocketAddr, Arc<AtomicUsize>) {
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let body = Bytes::from(body);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, body) = (seen.clone(), body.clone());
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (seen, body) = (seen.clone(), body.clone());
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            let mut trailers = hyper::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> =
                                vec![Ok(Frame::data(body)), Ok(Frame::trailers(trailers))];
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(StreamBody::new(futures_util::stream::iter(frames)))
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
        (addr, count)
    }

    /// An h2c server that answers every request at once with a trailers-only gRPC error
    /// (`NOT_FOUND`), as an instance does for a block it does not have.
    async fn error_server() -> (SocketAddr, Arc<AtomicUsize>) {
        error_server_gated(None).await
    }

    /// [`error_server`], answering once `gate` (when given) gives it a permit.
    async fn error_server_gated(
        gate: Option<Arc<tokio::sync::Semaphore>>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, gate) = (seen.clone(), gate.clone());
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (seen, gate) = (seen.clone(), gate.clone());
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            if let Some(gate) = gate {
                                gate.acquire().await.unwrap().forget();
                            }
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "5")
                                    .body(Full::new(Bytes::new()))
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
        (addr, count)
    }

    /// A read of 100 whose first attempt goes to a gated instance at 100 and whose hedge
    /// (after 100 ms) goes to `other` at 99, within the slack; the gate opens once the hedge
    /// had its answer and `settled` holds.
    async fn hedged_below(
        network: &'static str,
        other: (SocketAddr, Arc<AtomicUsize>),
        settled: impl Fn() -> bool,
    ) -> Head {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (first, first_count) = gated_server(gate.clone()).await;
        let (other, other_count) = other;
        let set = Arc::new(
            EndpointSet::fixed(vec![first, other])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, first, 100);
        tip(&set, other, 99);
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 100),
                    opts_on(network, 10_000),
                    true,
                    Some(&set),
                    Some(&quick_hedging()),
                )
                .await
            })
        };
        eventually("the first attempt and the hedge", || {
            first_count.load(Ordering::SeqCst) == 1 && other_count.load(Ordering::SeqCst) == 1
        })
        .await;
        eventually("the hedge's answer", settled).await;
        gate.add_permits(1);
        call.await.unwrap()
    }

    #[tokio::test]
    async fn the_error_head_of_a_hedge_below_the_height_does_not_win() {
        let network = "test-tip-hedge-below-error";
        let resp = hedged_below(network, error_server().await, || {
            crate::health::lwd_hedges(network, "below_ignored") == 1
        })
        .await
        .expect("the first attempt answers");
        assert_eq!(resp.headers().get("grpc-status").unwrap(), "0");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(100))
        );
        assert_eq!(crate::health::lwd_hedges(network, "started"), 1);
        assert_eq!(crate::health::lwd_hedges(network, "won"), 0);
    }

    #[tokio::test]
    async fn a_hedge_below_the_height_that_got_the_block_wins() {
        let network = "test-tip-hedge-below-block";
        let resp = hedged_below(network, answering().await, || {
            crate::health::lwd_hedges(network, "won") == 1
        })
        .await
        .expect("the hedge answers");
        assert_eq!(
            resp.extensions().get::<AnsweredTip>(),
            Some(&AnsweredTip(99))
        );
        assert_eq!(crate::health::lwd_hedges(network, "below_ignored"), 0);
    }

    #[tokio::test]
    async fn an_attempt_counts_in_flight_until_its_head() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (a, a_count) = gated_server(gate.clone()).await;
        let (b, b_count) = gated_server(gate.clone()).await;
        let set = Arc::new(
            EndpointSet::fixed(vec![a, b])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, a, 100);
        tip(&set, b, 100);
        let load = || {
            let s = set.state.lock();
            s.load(&a) + s.load(&b)
        };
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    req("lwd:9067", READ),
                    opts_on("test-tip-in-flight", 5000),
                    true,
                    Some(&set),
                    None,
                )
                .await
            })
        };
        eventually("the call reached an instance", || {
            a_count.load(Ordering::SeqCst) + b_count.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(load(), 1);
        gate.add_permits(1);
        call.await.unwrap().expect("answers");
        assert_eq!(load(), 0);
        // A call that was dropped before its head: not counted either.
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    req("lwd:9067", READ),
                    opts_on("test-tip-in-flight", 5000),
                    true,
                    Some(&set),
                    None,
                )
                .await
            })
        };
        eventually("the second call reached an instance", || {
            a_count.load(Ordering::SeqCst) + b_count.load(Ordering::SeqCst) == 2
        })
        .await;
        assert_eq!(load(), 1);
        call.abort();
        let _ = call.await;
        assert_eq!(load(), 0);
        gate.add_permits(1);
    }

    #[tokio::test]
    async fn a_read_of_the_tip_within_the_slack_carries_the_lower_tip() {
        let network = "test-tip-slack-stamp";
        let (ahead, ahead_count) = answering().await;
        let (behind, behind_count) = answering().await;
        let set = EndpointSet::fixed(vec![ahead, behind])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, ahead, 100);
        tip(&set, behind, 99);
        let mut tips = std::collections::BTreeSet::new();
        for _ in 0..40 {
            let resp = request_with(
                req("lwd:9067", READ),
                opts_on(network, 2000),
                true,
                Some(&set),
                None,
            )
            .await
            .expect("answers");
            tips.insert(resp.extensions().get::<AnsweredTip>().unwrap().0);
        }
        // Both take reads of the tip; the answers of the one behind name its own tip, so the
        // cache does not keep one without a chain position under the tip 100
        // (`rpc_cache::store`, phase `store_behind`).
        assert!(ahead_count.load(Ordering::SeqCst) > 0);
        assert!(behind_count.load(Ordering::SeqCst) > 0);
        assert_eq!(tips, [99, 100].into());
    }

    #[tokio::test]
    async fn an_answer_read_through_its_witness_raises_its_instance_s_tip() {
        let network = "test-tip-learn-answer";
        let (a, _) = body_server(compact_block(101, 0)).await;
        let (b, _) = body_server(compact_block(101, 0)).await;
        let set = EndpointSet::fixed(vec![a, b])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, a, 100);
        tip(&set, b, 100);
        let before = crate::health::lwd_tip_learned(network);
        // A read of 100 (both have it) whose answer is the block 101 (as a range's top would
        // be): the instance that answered is known at 101 once the body is read.
        let mut resp = request_with(
            block_req("lwd:9067", 100),
            opts_on(network, 2000),
            true,
            Some(&set),
            None,
        )
        .await
        .expect("answers");
        let mut witness = take_tip_witness(&mut resp);
        use http_body_util::BodyExt;
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        witness.observe(&body);
        assert_eq!((set.known_tip(a), set.known_tip(b)), (Some(100), Some(100)));
        drop(witness);
        let tips = (set.known_tip(a), set.known_tip(b));
        assert!(
            tips == (Some(101), Some(100)) || tips == (Some(100), Some(101)),
            "{tips:?}"
        );
        assert_eq!(crate::health::lwd_tip_learned(network), before + 1);
        // The switch off: no witness on the answer.
        let off = EndpointSet::fixed(vec![a, b]);
        let mut resp = request_with(
            block_req("lwd:9067", 100),
            opts_on(network, 2000),
            true,
            Some(&off),
            None,
        )
        .await
        .expect("answers");
        assert!(take_tip_witness(&mut resp).0.is_none());
    }

    #[tokio::test]
    async fn the_error_head_of_a_hedge_of_a_read_above_every_tip_still_wins() {
        let network = "test-tip-hedge-above-error";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (first, first_count) = gated_server(gate.clone()).await;
        let (other, other_count) = error_server().await;
        let set = Arc::new(
            EndpointSet::fixed(vec![first, other])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, first, 100);
        tip(&set, other, 99);
        // 101: no instance is known to have it, the first attempt goes to the highest (gated),
        // the hedge to the other one, whose error head wins as before.
        let r = request_with(
            block_req("lwd:9067", 101),
            opts_on(network, 10_000),
            true,
            Some(&set),
            Some(&quick_hedging()),
        )
        .await
        .expect("the hedge's error head");
        assert_eq!(r.headers().get("grpc-status").unwrap(), "5");
        assert_eq!(
            (
                first_count.load(Ordering::SeqCst),
                other_count.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
        assert_eq!(crate::health::lwd_hedges(network, "won"), 1);
        assert_eq!(crate::health::lwd_hedges(network, "below_ignored"), 0);
        gate.add_permits(1);
    }

    #[tokio::test]
    async fn a_block_range_gets_no_hedge_below_its_top() {
        let network = "test-tip-hedge-below-range";
        let (hung, hung_count) = hanging().await;
        let (other, other_count) = answering().await;
        let set = EndpointSet::fixed(vec![hung, other])
            .with_tip_aware(true)
            .with_tip_max_age(Duration::from_secs(3600));
        tip(&set, hung, 100);
        tip(&set, other, 99);
        // A range up to 100: the first attempt at the only instance known to have it. The
        // other one, a block below, would stream the blocks it has and fail at the top in its
        // trailers: no hedge.
        let range = Request::builder()
            .method("POST")
            .uri("http://lwd:9067/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange")
            .header("content-type", "application/grpc")
            .body(Full::new(Bytes::from(
                crate::block_cache::BlockRangeRequest::grpc_body(99, 100, &[]),
            )))
            .unwrap();
        let r = request_with(
            range,
            opts_on(network, 1000),
            true,
            Some(&set),
            Some(&hedging()),
        )
        .await;
        assert!(matches!(r, Err(RequestError::Timeout)));
        assert_eq!(hung_count.load(Ordering::SeqCst), 1);
        assert_eq!(other_count.load(Ordering::SeqCst), 0, "no hedge");
        assert_eq!(crate::health::lwd_hedges(network, "started"), 0);
        assert_eq!(
            crate::health::lwd_tip_picks(network, "hedge", "none_at_height"),
            1
        );
    }

    #[tokio::test]
    async fn the_mempool_long_poll_is_not_counted_in_flight() {
        let (a, a_count) = hanging().await;
        let (b, _) = answering().await;
        let set = Arc::new(
            EndpointSet::fixed(vec![a, b])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, a, 100);
        tip(&set, b, 100);
        // The long poll to a (b is skipped for it), waiting for its head.
        set.mark_failed(b, Instant::now());
        let poll = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    req(
                        "lwd:9067",
                        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolStream",
                    ),
                    opts_on("test-tip-mempool", 10_000),
                    true,
                    Some(&set),
                    None,
                )
                .await
            })
        };
        eventually("the long poll reached a", || {
            a_count.load(Ordering::SeqCst) == 1
        })
        .await;
        set.mark_ok(b);
        assert_eq!(set.state.lock().load(&a), 0);
        // So the tied instances still share the reads of the tip.
        assert_eq!(
            seen(&set, &[a, b], None, Need::Tip, Turn::First),
            [a, b].into()
        );
        poll.abort();
    }

    #[test]
    fn a_read_the_cache_checks_goes_to_an_instance_at_the_chain_tip() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&set, a, 100);
        tip(&set, b, 99);
        tip(&set, c, 98);
        let chain =
            |height| set.set_chain_tip(Some((height, Instant::now() + Duration::from_secs(30))));
        let first = |set: &EndpointSet| seen(set, &all, None, Need::CheckedTip, Turn::First);
        // The chain tip unknown: the slack rule of a read of the tip.
        assert_eq!(first(&set), [a, b].into());
        // At 100: only the instance known to be there (an answer from b, at 99, would not be
        // kept under the tip 100).
        chain(100);
        assert_eq!(first(&set), [a].into());
        assert_eq!(
            set.pick_for(
                &all,
                None,
                Instant::now(),
                Some(Need::CheckedTip),
                Turn::First
            )
            .1,
            Some(TipChoice::AtHeight)
        );
        // Its retry: none of the others is at or above 100, so the slack rule among them.
        assert_eq!(
            seen(&set, &all, Some(a), Need::CheckedTip, Turn::Retry),
            [b, c].into()
        );
        // At 99: the instance at it, not the one ahead (a tree state at 100 is not the key's).
        chain(99);
        assert_eq!(first(&set), [b].into());
        // None exactly at it: those above it.
        tip(&set, b, 98);
        assert_eq!(first(&set), [a].into());
        // Above every known tip, unknown again, or stale: the slack rule.
        chain(101);
        assert_eq!(first(&set), [a].into());
        tip(&set, b, 99);
        assert_eq!(first(&set), [a, b].into());
        chain(99);
        assert_eq!(first(&set), [b].into());
        set.set_chain_tip(Some((99, Instant::now())));
        assert_eq!(first(&set), [a, b].into(), "stale");
        chain(99);
        set.set_chain_tip(None);
        assert_eq!(first(&set), [a, b].into());
        // Other reads of the tip do not look at it.
        chain(99);
        assert_eq!(
            seen(&set, &all, None, Need::Tip, Turn::First),
            [a, b].into()
        );
    }

    #[test]
    fn no_hedge_is_held_back_for_an_instance_whose_last_poll_failed() {
        let (a, b, c) = three();
        let all = [a, b, c];
        let set = EndpointSet::fixed(all.to_vec()).with_tip_aware(true);
        tip(&set, a, 100);
        tip(&set, b, 98);
        tip(&set, c, 97);
        let hedge = |need| set.hedge_pick(&all, Some(a), Instant::now(), need);
        // Only a has 100 and the others are beyond the slack: no hedge.
        assert_eq!(hedge(Need::Height(100)).addr, None);
        // a's latest poll failed (it may hang): an ordinary hedge to the highest other tip.
        set.poll_failed(a);
        let pick = hedge(Need::Height(100));
        assert_eq!(
            (pick.addr, pick.choice, pick.below),
            (Some(b), Some(TipChoice::Highest), false)
        );
        // Its tip still counts for the first attempt.
        assert_eq!(
            seen(&set, &all, None, Need::Height(100), Turn::First),
            [a].into()
        );
        // The next answer of its poll: held back again.
        tip(&set, a, 100);
        assert_eq!(hedge(Need::Height(100)).addr, None);
        // An address without a known tip is not marked.
        let other: SocketAddr = "192.0.2.9:9067".parse().unwrap();
        set.poll_failed(other);
        assert!(!set.state.lock().tips.contains_key(&other));
    }

    #[tokio::test]
    async fn reads_at_an_instance_whose_last_poll_failed_are_hedged() {
        for (network, block_range) in [
            ("test-tip-hedge-poll-failed", false),
            ("test-tip-hedge-poll-failed-range", true),
        ] {
            let (hung, hung_count) = hanging().await;
            let (other, other_count) = answering().await;
            let set = EndpointSet::fixed(vec![hung, other])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600))
                .with_tip_read_slack(0);
            tip(&set, hung, 100);
            tip(&set, other, 99);
            set.poll_failed(hung);
            let read = if block_range {
                Request::builder()
                    .method("POST")
                    .uri("http://lwd:9067/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange")
                    .header("content-type", "application/grpc")
                    .body(Full::new(Bytes::from(
                        crate::block_cache::BlockRangeRequest::grpc_body(99, 100, &[]),
                    )))
                    .unwrap()
            } else {
                block_req("lwd:9067", 100)
            };
            request_with(
                read,
                opts_on(network, 5000),
                true,
                Some(&set),
                Some(&quick_hedging()),
            )
            .await
            .expect("the hedge answers");
            assert_eq!(
                (
                    hung_count.load(Ordering::SeqCst),
                    other_count.load(Ordering::SeqCst)
                ),
                (1, 1),
                "{network}"
            );
            assert_eq!(crate::health::lwd_hedges(network, "won"), 1, "{network}");
        }
    }

    /// An h2c server that fails every request (its stream is reset) once `gate` gives it a
    /// permit.
    async fn gated_failing(gate: Arc<tokio::sync::Semaphore>) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, gate) = (seen.clone(), gate.clone());
                let service = hyper::service::service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| {
                        let (seen, gate) = (seen.clone(), gate.clone());
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            gate.acquire().await.unwrap().forget();
                            Err::<hyper::Response<Full<Bytes>>, _>(std::io::Error::other("failed"))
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
        (addr, count)
    }

    /// A read of 100 at `first` (known at 100) hedged within the slack to `other` (at 99).
    async fn below_between(
        network: &'static str,
        first: SocketAddr,
        other: SocketAddr,
    ) -> (Arc<EndpointSet>, tokio::task::JoinHandle<Head>) {
        let set = Arc::new(
            EndpointSet::fixed(vec![first, other])
                .with_tip_aware(true)
                .with_tip_max_age(Duration::from_secs(3600)),
        );
        tip(&set, first, 100);
        tip(&set, other, 99);
        let call = {
            let set = set.clone();
            tokio::spawn(async move {
                request_with(
                    block_req("lwd:9067", 100),
                    opts_on(network, 10_000),
                    true,
                    Some(&set),
                    Some(&quick_hedging()),
                )
                .await
            })
        };
        (set, call)
    }

    #[tokio::test]
    async fn after_an_ignored_error_head_a_failing_first_attempt_fails_the_read() {
        let network = "test-tip-below-then-first-fails";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (first, first_count) = gated_failing(gate.clone()).await;
        let (other, other_count) = error_server().await;
        let (_, call) = below_between(network, first, other).await;
        eventually("the hedge's error head was ignored", || {
            crate::health::lwd_hedges(network, "below_ignored") == 1
        })
        .await;
        gate.add_permits(1);
        let r = call.await.unwrap();
        assert!(matches!(r, Err(RequestError::Http(_))), "{r:?}");
        // Nothing is sent a third time (a hedged read has no retry).
        assert_eq!(
            (
                first_count.load(Ordering::SeqCst),
                other_count.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
    }

    #[tokio::test]
    async fn the_error_head_of_a_hedge_below_the_height_answers_once_the_first_failed() {
        let network = "test-tip-first-fails-then-below";
        let first_gate = Arc::new(tokio::sync::Semaphore::new(0));
        let hedge_gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (first, first_count) = gated_failing(first_gate.clone()).await;
        let (other, other_count) = error_server_gated(Some(hedge_gate.clone())).await;
        let (set, call) = below_between(network, first, other).await;
        eventually("the first attempt and the hedge", || {
            first_count.load(Ordering::SeqCst) == 1 && other_count.load(Ordering::SeqCst) == 1
        })
        .await;
        // The first attempt fails while the hedge is pending (it is settled as failed at
        // once); then the hedge's error head is the answer.
        first_gate.add_permits(1);
        eventually("the first attempt failed", || {
            set.state.lock().failed.contains_key(&first)
        })
        .await;
        hedge_gate.add_permits(1);
        let r = call.await.unwrap().expect("the hedge's error head");
        assert_eq!(r.headers().get("grpc-status").unwrap(), "5");
        assert_eq!(crate::health::lwd_hedges(network, "below_ignored"), 0);
        assert_eq!(crate::health::lwd_hedges(network, "won"), 1);
    }
}
