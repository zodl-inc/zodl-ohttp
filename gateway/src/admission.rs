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

//! Admission of Encapsulated Requests before their expensive work: the bound on concurrent
//! decapsulations (with a bounded, timed wait) and the budget of request body bytes held in
//! memory at once. Both refuse with the outer 503 (no inner answer exists yet), counted in
//! `ohttp_admission_rejected_total`.
//!
//! Decapsulation is the most expensive step a request costs before it is authenticated (the
//! hybrid suite's ML-KEM-1024 and P-384 work above all). The gateway makes the cheap checks
//! first (`ohttp_chunked::precheck`: header, suite, key id, exact `Nenc` length), then takes a
//! slot here, then runs the KEM on a blocking thread, so a flood of valid-looking requests
//! waits in a bounded queue and cannot occupy the runtime's workers.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::hpke::Suite;

/// Why a request was not admitted (the `reason` label of `ohttp_admission_rejected_total`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Every decapsulation slot of the request's suite was busy and its wait queue full.
    QueueFull,
    /// No decapsulation slot of the request's suite came free within the wait.
    QueueTimeout,
    /// The request body would take the in-flight body bytes over their budget.
    BodyBudget,
}

impl Refusal {
    /// The metric label.
    pub fn label(self) -> &'static str {
        match self {
            Refusal::QueueFull => "decapsulate_queue_full",
            Refusal::QueueTimeout => "decapsulate_queue_timeout",
            Refusal::BodyBudget => "body_budget",
        }
    }
}

/// A bound on concurrent decapsulations with a bounded wait queue: `permits` run at once, at
/// most `max_waiting` more wait, each at most `max_wait`. `kem` labels its
/// `ohttp_decapsulate_waiting` gauge.
pub struct Decapsulations {
    permits: Semaphore,
    waiting: AtomicUsize,
    max_waiting: usize,
    max_wait: Duration,
    kem: &'static str,
}

impl Decapsulations {
    pub fn new(permits: usize, max_waiting: usize, max_wait: Duration, kem: &'static str) -> Self {
        Self {
            permits: Semaphore::new(permits.max(1)),
            waiting: AtomicUsize::new(0),
            max_waiting,
            max_wait,
            kem,
        }
    }

    /// A slot, at once if one is free, else after a bounded wait.
    pub async fn admit(&self) -> Result<SemaphorePermit<'_>, Refusal> {
        if let Ok(permit) = self.permits.try_acquire() {
            return Ok(permit);
        }
        let before = self.waiting.fetch_add(1, Ordering::SeqCst);
        crate::health::set_decapsulate_waiting(self.kem, before + 1);
        let _waiting = scopeguard::guard((), |()| {
            let now = self.waiting.fetch_sub(1, Ordering::SeqCst) - 1;
            crate::health::set_decapsulate_waiting(self.kem, now);
        });
        if before >= self.max_waiting {
            return Err(Refusal::QueueFull);
        }
        match tokio::time::timeout(self.max_wait, self.permits.acquire()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_closed)) => Err(Refusal::QueueFull),
            Err(_elapsed) => Err(Refusal::QueueTimeout),
        }
    }

    /// Requests waiting for a slot now.
    #[allow(dead_code, reason = "library API, unused by the binary")]
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Slots free now.
    #[allow(dead_code, reason = "library API, unused by the binary")]
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }
}

/// The decapsulation slots of each suite: separate slots and separate wait queues, so a flood
/// of one suite (above all hybrid requests that pass the cheap checks and cost the gateway the
/// whole ML-KEM-1024 and P-384 work, while the sender does no cryptography at all) fills only
/// its own queue and never refuses a request of the other suite.
pub struct SuiteSlots {
    classic: Decapsulations,
    hybrid: Decapsulations,
}

impl SuiteSlots {
    pub fn new(classic: Decapsulations, hybrid: Decapsulations) -> Self {
        Self { classic, hybrid }
    }

    /// The process's bound: per suite, one slot per available core (the decapsulations run on
    /// blocking threads, so the runtime's workers stay free whatever they cost; under a flood
    /// of both the two suites share the cores), 16 waiting per slot, each at most 2 s (a
    /// hybrid decapsulation takes about 1-2 ms of one core).
    pub fn global() -> &'static SuiteSlots {
        static GLOBAL: OnceLock<SuiteSlots> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
            let pool = |kem| Decapsulations::new(cores, 16 * cores, Duration::from_secs(2), kem);
            SuiteSlots::new(
                pool(Suite::X25519.label()),
                pool(Suite::MlKem1024P384.label()),
            )
        })
    }

    /// The slots of `suite`.
    pub fn for_suite(&self, suite: Suite) -> &Decapsulations {
        match suite {
            Suite::X25519 => &self.classic,
            Suite::MlKem1024P384 => &self.hybrid,
        }
    }
}

/// The budget of request body bytes the process holds at once, in KiB units, in two shares: the
/// general share, and a share reserved for small bodies ([`SMALL_BODY`]), so that slow large
/// bodies that hold the whole general share never lock small requests out.
pub struct BodyBudget {
    general: Arc<Semaphore>,
    small: Arc<Semaphore>,
    total_units: usize,
}

/// Bytes per unit of [`BodyBudget`].
const UNIT: usize = 1024;

/// The bodies the reserved share of a [`BodyBudget`] is for: those of at most 64 KiB (the
/// requests of a wallet are a few KiB). [`read_body`] charges such a body at most
/// [`SMALL_BODY_CHARGE`].
pub const SMALL_BODY: usize = 64 * 1024;

/// The most a body may be charged and still draw on the reserved share: what [`read_body`]
/// charges at most for a body of [`SMALL_BODY`] bytes, whatever its framing (its buffer of
/// 64 KiB and, while the bytes move into it, the buffer of 32 KiB before it).
pub const SMALL_BODY_CHARGE: usize = SMALL_BODY + SMALL_BODY / 2;

/// The share of a [`BodyBudget`] a [`BodyCharge`] holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Share {
    General,
    Small,
}

/// The bytes of one request body charged to a [`BodyBudget`], given back when dropped.
pub struct BodyCharge {
    permit: OwnedSemaphorePermit,
    share: Share,
    budget: &'static BodyBudget,
}

impl Drop for BodyCharge {
    fn drop(&mut self) {
        // The permit is released after this returns: count it out first.
        let held = self.permit.num_permits();
        crate::health::set_inflight_body_bytes(
            self.budget.used_units().saturating_sub(held) * UNIT,
        );
    }
}

impl BodyCharge {
    /// Bytes charged (in whole units).
    pub fn bytes(&self) -> usize {
        self.permit.num_permits() * UNIT
    }
}

impl BodyBudget {
    /// `bytes` in all, `reserved` of them only for bodies charged at most
    /// [`SMALL_BODY_CHARGE`] (which take the general share too when the reserved one is full).
    pub fn new(bytes: usize, reserved: usize) -> Self {
        let total_units = bytes.div_ceil(UNIT).min(Semaphore::MAX_PERMITS);
        let small_units = reserved.div_ceil(UNIT).min(total_units);
        Self {
            general: Arc::new(Semaphore::new(total_units - small_units)),
            small: Arc::new(Semaphore::new(small_units)),
            total_units,
        }
    }

    /// The process's budget: 256 MiB of request bodies at once, 32 MiB of it reserved for small
    /// bodies (about 340 at [`SMALL_BODY`] while they grow, thousands of typical ones; enough
    /// concurrent small bodies, slow ones included, can still fill it). Large bodies share the
    /// other 224 MiB: 22 bodies at the 10 MiB cap once read, at least 12 growing at once (each
    /// needs 18 MiB during its last growth).
    pub fn global() -> &'static BodyBudget {
        static GLOBAL: OnceLock<BodyBudget> = OnceLock::new();
        GLOBAL.get_or_init(|| BodyBudget::new(256 << 20, 32 << 20))
    }

    fn units_for(bytes: usize) -> usize {
        bytes.div_ceil(UNIT)
    }

    fn used_units(&self) -> usize {
        self.total_units - self.general.available_permits() - self.small.available_permits()
    }

    fn take(share: &Arc<Semaphore>, units: usize) -> Option<OwnedSemaphorePermit> {
        share
            .clone()
            .try_acquire_many_owned(u32::try_from(units).ok()?)
            .ok()
    }

    /// Charge `bytes`, or `None` if the budget has not that much left (nothing is charged).
    pub fn charge(&'static self, bytes: usize) -> Option<BodyCharge> {
        let units = Self::units_for(bytes);
        let small = (bytes <= SMALL_BODY_CHARGE)
            .then(|| Self::take(&self.small, units))
            .flatten();
        let (permit, share) = match small {
            Some(permit) => (permit, Share::Small),
            None => (Self::take(&self.general, units)?, Share::General),
        };
        crate::health::set_inflight_body_bytes(self.used_units() * UNIT);
        Some(BodyCharge {
            permit,
            share,
            budget: self,
        })
    }

    /// Grow `charge` to `bytes` in all; `false` (and nothing more charged) if the budget has
    /// not that much left. A charge of the reserved share that grows past
    /// [`SMALL_BODY_CHARGE`], or does not fit what is left of it, moves to the general share
    /// whole.
    pub fn grow(&'static self, charge: &mut BodyCharge, bytes: usize) -> bool {
        let want = Self::units_for(bytes);
        let held = charge.permit.num_permits();
        if want <= held {
            return true;
        }
        if charge.share == Share::Small && bytes <= SMALL_BODY_CHARGE {
            if let Some(more) = Self::take(&self.small, want - held) {
                charge.permit.merge(more);
                crate::health::set_inflight_body_bytes(self.used_units() * UNIT);
                return true;
            }
        }
        match charge.share {
            Share::General => {
                let Some(more) = Self::take(&self.general, want - held) else {
                    return false;
                };
                charge.permit.merge(more);
            }
            Share::Small => {
                let Some(whole) = Self::take(&self.general, want) else {
                    return false;
                };
                // The reserved units go back as the old permit is dropped.
                drop(std::mem::replace(&mut charge.permit, whole));
                charge.share = Share::General;
            }
        }
        crate::health::set_inflight_body_bytes(self.used_units() * UNIT);
        true
    }

    /// Shrink `charge` to `bytes` in all (nothing if it holds no more), giving the rest back.
    pub fn shrink(&'static self, charge: &mut BodyCharge, bytes: usize) {
        let want = Self::units_for(bytes);
        let held = charge.permit.num_permits();
        if want < held {
            drop(charge.permit.split(held - want));
            crate::health::set_inflight_body_bytes(self.used_units() * UNIT);
        }
    }

    /// Bytes charged now.
    #[allow(dead_code, reason = "library API, unused by the binary")]
    pub fn used(&self) -> usize {
        self.used_units() * UNIT
    }

    /// Bytes of the general share not charged now.
    #[allow(dead_code, reason = "library API, unused by the binary")]
    pub fn general_available(&self) -> usize {
        self.general.available_permits() * UNIT
    }
}

/// A request body read under a [`BodyBudget`], with its charge. Every copy (`clone`) shares
/// the charge, which is given back when the last copy is dropped: a copy moved into work that
/// outlives the request (a decapsulation on a blocking thread, which runs to its end even
/// when the request goes away) keeps the bytes charged as long as they exist.
#[derive(Clone)]
pub struct ChargedBody {
    bytes: Bytes,
    charge: Option<Arc<BodyCharge>>,
}

impl std::fmt::Debug for ChargedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChargedBody")
            .field("len", &self.bytes.len())
            .field("charged", &self.charged())
            .finish()
    }
}

impl ChargedBody {
    /// The body.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    /// Bytes charged for it (whole units; 0 for an empty body).
    pub fn charged(&self) -> usize {
        self.charge.as_ref().map_or(0, |c| c.bytes())
    }

    /// A body charged to no budget (tests of the steps after the read).
    #[cfg(test)]
    pub fn uncharged(bytes: Bytes) -> Self {
        Self {
            bytes,
            charge: None,
        }
    }
}

/// How long a request body may go without a single byte arriving ([`read_body`]): a sender
/// that stops in the middle of its body is refused after this, well before the deadline of the
/// whole body. A relay forwards an Encapsulated Request at line rate, so a gap this long is a
/// stalled sender.
pub const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Why [`read_body`] returned no body.
#[derive(Debug)]
pub enum BodyReadError {
    /// More than the limit: outer 413.
    TooLarge { limit: usize },
    /// Holding the next frame would take the in-flight body bytes over the budget: outer 503.
    OverBudget,
    /// The stream broke before the end: outer 400 `body_unreadable`.
    Unreadable(axum::Error),
    /// The end did not arrive within the deadline: outer 400 `body_unreadable`.
    TimedOut(Duration),
    /// No byte arrived for [`BODY_IDLE_TIMEOUT`]: outer 400 `body_unreadable`.
    Stalled,
}

impl std::fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyReadError::TooLarge { limit } => {
                write!(f, "request body longer than {limit} bytes")
            }
            BodyReadError::OverBudget => write!(f, "request body budget exhausted"),
            BodyReadError::Unreadable(e) => write!(f, "{e}"),
            BodyReadError::TimedOut(deadline) => write!(
                f,
                "request body not received within {} s",
                deadline.as_secs()
            ),
            BodyReadError::Stalled => write!(
                f,
                "no request body bytes for {} s",
                BODY_IDLE_TIMEOUT.as_secs()
            ),
        }
    }
}

/// The buffer a request body is read into: one allocation, grown as the frames arrive, its
/// whole capacity charged to the budget.
struct BodyBuffer {
    buf: BytesMut,
    charge: BodyCharge,
    budget: &'static BodyBudget,
    limit: usize,
    /// The capacity the buffer grows to at most unless the body is longer: the declared length
    /// when the HTTP stack knows it exactly (so a body of a declared length is read into a
    /// buffer of exactly its length), else `limit`. A body longer than its declared length
    /// lifts it to `limit`, so the buffer keeps doubling.
    ceiling: usize,
    /// How many times the buffer was replaced by a larger one.
    grows: usize,
}

impl BodyBuffer {
    fn new(
        budget: &'static BodyBudget,
        limit: usize,
        declared: Option<u64>,
    ) -> Result<Self, BodyReadError> {
        let ceiling = declared
            .and_then(|len| usize::try_from(len).ok())
            .map_or(limit, |len| len.min(limit));
        Ok(Self {
            buf: BytesMut::new(),
            charge: budget.charge(0).ok_or(BodyReadError::OverBudget)?,
            budget,
            limit,
            ceiling,
            grows: 0,
        })
    }

    /// The capacity of the next buffer for a body of `needed` bytes: at least twice the current
    /// one (so the copies of a body cost at most about twice its length in all), a power of two
    /// of at least one unit, at most the ceiling unless `needed` is more.
    fn next_capacity(&self, needed: usize) -> usize {
        needed
            .max(self.buf.capacity().saturating_mul(2))
            .max(UNIT)
            .checked_next_power_of_two()
            .unwrap_or(usize::MAX)
            .min(self.ceiling)
            .max(needed)
    }

    /// Append one frame (copied: the frame, which the HTTP stack may have cut from a larger
    /// read buffer, is dropped by the caller right after). A buffer that must grow is replaced
    /// by a larger one: both are charged while the bytes move, then the new one alone.
    fn push(&mut self, data: &[u8]) -> Result<(), BodyReadError> {
        let needed = self.buf.len().saturating_add(data.len());
        if needed > self.limit {
            return Err(BodyReadError::TooLarge { limit: self.limit });
        }
        if needed > self.buf.capacity() {
            if needed > self.ceiling {
                // Longer than its declared length (not with the HTTP stack's own bodies, which
                // enforce it): doubling again, never a reallocation per frame.
                self.ceiling = self.limit;
            }
            let capacity = self.next_capacity(needed);
            let old = self.buf.capacity();
            if !self
                .budget
                .grow(&mut self.charge, old.saturating_add(capacity))
            {
                return Err(BodyReadError::OverBudget);
            }
            let mut grown = BytesMut::with_capacity(capacity);
            grown.extend_from_slice(&self.buf);
            self.buf = grown;
            self.grows += 1;
            self.budget.shrink(&mut self.charge, self.buf.capacity());
        }
        // Within the capacity: no reallocation.
        self.buf.extend_from_slice(data);
        debug_assert!(self.buf.capacity() <= self.charge.bytes());
        Ok(())
    }

    fn finish(self) -> ChargedBody {
        ChargedBody {
            bytes: self.buf.freeze(),
            charge: Some(Arc::new(self.charge)),
        }
    }
}

/// The whole request body, at most `limit` bytes, complete within `deadline` and with no gap of
/// [`BODY_IDLE_TIMEOUT`] between two frames, charged to `budget` as it arrives.
///
/// Nothing is reserved from a declared length: the body is read into one buffer, which grows
/// (to at least twice its size each time) as the frames arrive, and whose whole capacity is
/// charged before it is allocated, the old buffer and the new one both while the bytes move
/// into the new one. A frame that does not fit refuses the request with
/// [`BodyReadError::OverBudget`], everything charged so far given back. Each frame is copied
/// into the buffer and dropped at once, so the number of frames costs nothing (a body sent in
/// frames of one byte holds what one frame does), and the end of the body costs no copy: the
/// buffer is the body. A declared length the HTTP stack knows exactly only caps the buffer's
/// growth at that length, so such a body is charged exactly its length; a sender that declares
/// a large body and then stalls holds only what it sent. The one allocation not charged is the
/// frame being read (the HTTP stack's read buffer, a few hundred KiB at most).
///
/// A body charged at most [`SMALL_BODY_CHARGE`] (every body of at most [`SMALL_BODY`] bytes)
/// draws on the reserved share of the budget first. On expiry or cancellation the body is
/// dropped (which closes the request stream) and its charge given back.
pub async fn read_body(
    body: axum::body::Body,
    limit: usize,
    deadline: Duration,
    budget: &'static BodyBudget,
) -> Result<ChargedBody, BodyReadError> {
    use http_body_util::BodyExt;
    use hyper::body::Body as _;

    let read = async move {
        let mut body = body;
        let mut buffer = BodyBuffer::new(budget, limit, body.size_hint().exact())?;
        loop {
            let frame = match tokio::time::timeout(BODY_IDLE_TIMEOUT, body.frame()).await {
                Err(_idle) => return Err(BodyReadError::Stalled),
                Ok(None) => break,
                Ok(Some(Err(e))) => return Err(BodyReadError::Unreadable(e)),
                Ok(Some(Ok(frame))) => frame,
            };
            // Trailers of the outer request carry nothing the gateway reads.
            let Ok(data) = frame.into_data() else {
                continue;
            };
            buffer.push(&data)?;
        }
        Ok(buffer.finish())
    };
    match tokio::time::timeout(deadline, read).await {
        Ok(read) => read,
        Err(_elapsed) => Err(BodyReadError::TimedOut(deadline)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_wait_queue_is_bounded_in_length_and_time() {
        let d: &'static Decapsulations = Box::leak(Box::new(Decapsulations::new(
            1,
            2,
            Duration::from_millis(200),
            "test",
        )));
        let held = d.admit().await.unwrap();
        assert_eq!(d.available(), 0);
        // Two may wait; the third is refused at once.
        let waiters: Vec<_> = (0..2).map(|_| tokio::spawn(d.admit())).collect();
        while d.waiting() < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(d.admit().await.err(), Some(Refusal::QueueFull));
        assert_eq!(
            d.waiting(),
            2,
            "a refused request does not stay in the queue"
        );
        // A slot coming free admits a waiter; the other times out.
        drop(held);
        let mut outcomes = Vec::new();
        for w in waiters {
            // Kept, not dropped: the admitted one holds its slot until both are decided.
            outcomes.push(w.await.unwrap());
        }
        outcomes.sort_by_key(|o| o.is_err());
        assert!(outcomes[0].is_ok());
        assert_eq!(outcomes[1].as_ref().err(), Some(&Refusal::QueueTimeout));
        assert_eq!(d.waiting(), 0);
        drop(outcomes);
        assert_eq!(d.available(), 1);
    }

    #[test]
    fn the_body_budget_bounds_the_bytes_held_at_once() {
        let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(10 * UNIT, 0)));
        let a = budget.charge(4 * UNIT).unwrap();
        let mut b = budget.charge(UNIT + 1).unwrap(); // rounds up to 2 units
        assert_eq!(budget.used(), 6 * UNIT);
        assert!(budget.charge(5 * UNIT).is_none(), "over the budget");
        assert_eq!(budget.used(), 6 * UNIT, "a refusal charges nothing");
        assert!(budget.grow(&mut b, 6 * UNIT));
        assert_eq!(budget.used(), 10 * UNIT);
        assert!(!budget.grow(&mut b, 7 * UNIT));
        assert!(budget.charge(1).is_none());
        assert!(budget.charge(0).is_some(), "an empty body costs nothing");
        drop(a);
        assert_eq!(budget.used(), 6 * UNIT);
        drop(b);
        assert_eq!(budget.used(), 0);
        assert!(budget.charge(10 * UNIT).is_some());
    }

    fn leaked_budget(bytes: usize) -> &'static BodyBudget {
        leaked_shares(bytes, 0)
    }

    fn leaked_shares(bytes: usize, reserved: usize) -> &'static BodyBudget {
        Box::leak(Box::new(BodyBudget::new(bytes, reserved)))
    }

    /// A body that sends `head` and then nothing, the connection held open.
    fn stalled(head: usize) -> axum::body::Body {
        use futures_util::StreamExt;
        axum::body::Body::from_stream(
            futures_util::stream::once(async move {
                Ok::<_, std::io::Error>(Bytes::from(vec![1u8; head]))
            })
            .chain(futures_util::stream::pending()),
        )
    }

    /// A body without a declared length, in `frames` frames of `frame` bytes.
    fn framed(frames: usize, frame: usize) -> axum::body::Body {
        axum::body::Body::from_stream(futures_util::stream::iter(
            (0..frames).map(move |_| Ok::<_, std::io::Error>(Bytes::from(vec![2u8; frame]))),
        ))
    }

    /// The 256 MiB budget, 26 senders that declare 10 MiB each (more than the budget in all)
    /// and then stall after a few bytes: nothing is reserved from what they declare, so a
    /// 4 KiB request is still read, and each stalled sender holds only what it sent.
    #[tokio::test(start_paused = true)]
    async fn stalled_large_declared_uploads_do_not_exhaust_the_budget() {
        let budget = leaked_shares(256 << 20, 32 << 20);
        let stalls: Vec<_> = (0..26)
            .map(|_| {
                let body = stalled(100);
                // A declared length is not even looked at: the header stays with the request.
                tokio::spawn(read_body(body, 10 << 20, Duration::from_secs(30), budget))
            })
            .collect();
        while budget.used() < 26 * UNIT {
            tokio::task::yield_now().await;
        }
        assert_eq!(budget.used(), 26 * UNIT, "one unit per stalled sender");
        let small = read_body(
            axum::body::Body::from(vec![3u8; 4096]),
            10 << 20,
            Duration::from_secs(30),
            budget,
        )
        .await
        .expect("a 4 KiB request is not refused");
        assert_eq!(small.bytes().len(), 4096);
        assert_eq!(small.charged(), 4096);
        drop(small);
        // The stalled senders are refused at the idle timeout, and their charge given back.
        tokio::time::sleep(BODY_IDLE_TIMEOUT + Duration::from_millis(1)).await;
        for s in stalls {
            assert!(matches!(s.await.unwrap(), Err(BodyReadError::Stalled)));
        }
        assert_eq!(budget.used(), 0);
    }

    /// Bodies without a declared length are charged frame by frame: many at once never hold
    /// more than the budget; those that do not fit are refused with the charge given back, and
    /// the bytes kept by the others never exceed what is charged.
    #[tokio::test]
    async fn concurrent_bodies_without_a_length_never_exceed_the_budget() {
        let budget = leaked_budget(64 * UNIT);
        // 16 bodies of 8 x 2 KiB = 16 KiB each, 256 KiB in all against a 64 KiB budget: they
        // are read together (each read is held open until all are read, so their charges
        // overlap) and at most four fit.
        let gate = Arc::new(tokio::sync::Barrier::new(17));
        let reads: Vec<_> = (0..16)
            .map(|_| {
                let gate = gate.clone();
                tokio::spawn(async move {
                    let read =
                        read_body(framed(8, 2048), 1 << 20, Duration::from_secs(30), budget).await;
                    if let Ok(body) = &read {
                        assert!(body.charged() >= body.bytes().len());
                    }
                    assert!(budget.used() <= 64 * UNIT);
                    gate.wait().await;
                    read
                })
            })
            .collect();
        gate.wait().await;
        let mut kept = 0usize;
        let mut refused = 0usize;
        let mut bodies = Vec::new();
        for r in reads {
            match r.await.unwrap() {
                Ok(body) => {
                    kept += body.bytes().len();
                    bodies.push(body);
                }
                Err(BodyReadError::OverBudget) => refused += 1,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(kept <= 64 * UNIT, "{kept} bytes kept");
        assert!(refused >= 12, "{refused} refused");
        assert_eq!(budget.used(), kept, "the kept bodies are charged exactly");
        drop(bodies);
        assert_eq!(budget.used(), 0);
        // A body over the limit is a 413, not a budget refusal, and charges nothing after.
        assert!(matches!(
            read_body(framed(4, 1024), 3000, Duration::from_secs(30), budget).await,
            Err(BodyReadError::TooLarge { limit: 3000 })
        ));
        assert_eq!(budget.used(), 0);
        // The join of several frames is charged while both copies exist, then once.
        let joined = read_body(framed(8, 2048), 1 << 20, Duration::from_secs(30), budget)
            .await
            .unwrap();
        assert_eq!(joined.bytes().len(), 16 * UNIT);
        assert_eq!(budget.used(), 16 * UNIT);
        drop(joined);
        // The deadline of the whole body.
        assert!(matches!(
            read_body(stalled(1), 1 << 20, Duration::from_millis(20), budget).await,
            Err(BodyReadError::TimedOut(_))
        ));
        assert_eq!(budget.used(), 0);
    }

    /// A read that is cancelled (the request went away) gives its charge back; a copy of a read
    /// body moved into blocking work keeps the charge until that work ends, even when the
    /// request is gone.
    #[tokio::test]
    async fn cancellation_releases_and_detached_work_keeps_the_charge() {
        let budget = leaked_budget(64 * UNIT);
        let read = tokio::spawn(read_body(
            stalled(8 * UNIT),
            1 << 20,
            Duration::from_secs(30),
            budget,
        ));
        while budget.used() < 8 * UNIT {
            tokio::task::yield_now().await;
        }
        read.abort();
        assert!(read.await.unwrap_err().is_cancelled());
        assert_eq!(budget.used(), 0, "a cancelled read gives its charge back");

        let body = read_body(
            axum::body::Body::from(vec![4u8; 4 * UNIT]),
            1 << 20,
            Duration::from_secs(30),
            budget,
        )
        .await
        .unwrap();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let detached = body.clone();
        let work = tokio::task::spawn_blocking(move || {
            wait.recv().unwrap();
            detached.bytes().len()
        });
        drop(body); // the request is gone
        assert_eq!(
            budget.used(),
            4 * UNIT,
            "the blocking work still holds the bytes"
        );
        go.send(()).unwrap();
        assert_eq!(work.await.unwrap(), 4 * UNIT);
        assert_eq!(budget.used(), 0);
    }

    /// A flood of one suite fills only that suite's slots and queue: requests of the other
    /// suite are still admitted at once.
    #[tokio::test]
    async fn a_hybrid_flood_does_not_refuse_classic_requests() {
        let slots: &'static SuiteSlots = Box::leak(Box::new(SuiteSlots::new(
            Decapsulations::new(1, 1, Duration::from_millis(100), "classic-test"),
            Decapsulations::new(1, 1, Duration::from_millis(100), "hybrid-test"),
        )));
        let hybrid = slots.for_suite(Suite::MlKem1024P384);
        let held = hybrid.admit().await.unwrap();
        let waiter = tokio::spawn(hybrid.admit());
        while hybrid.waiting() < 1 {
            tokio::task::yield_now().await;
        }
        for _ in 0..100 {
            assert_eq!(hybrid.admit().await.err(), Some(Refusal::QueueFull));
        }
        // The classic suite is untouched: admitted at once, repeatedly.
        for _ in 0..100 {
            let permit = slots.for_suite(Suite::X25519).admit().await.unwrap();
            drop(permit);
        }
        assert_eq!(slots.for_suite(Suite::X25519).waiting(), 0);
        drop(held);
        drop(waiter.await.unwrap().unwrap());
    }

    /// The deadline of the whole body holds for a sender that trickles (a byte every 5 s, never
    /// idle for the idle timeout); a sender that stops is refused at the idle timeout.
    #[tokio::test(start_paused = true)]
    async fn a_trickling_body_is_refused_at_the_deadline_a_stopped_one_when_idle() {
        let budget = leaked_budget(64 * UNIT);
        let trickle = axum::body::Body::from_stream(futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Some((Ok::<_, std::io::Error>(Bytes::from_static(b"x")), ()))
        }));
        let deadline = crate::enforcement::BODY_READ_DEADLINE;
        let read = tokio::spawn(read_body(trickle, 1 << 20, deadline, budget));
        tokio::time::sleep(deadline - Duration::from_millis(1)).await;
        assert!(!read.is_finished());
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert!(matches!(
            read.await.unwrap(),
            Err(BodyReadError::TimedOut(_))
        ));

        let stopped = tokio::spawn(read_body(stalled(3), 1 << 20, deadline, budget));
        tokio::time::sleep(BODY_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert!(!stopped.is_finished());
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert!(matches!(
            stopped.await.unwrap(),
            Err(BodyReadError::Stalled)
        ));

        // A broken stream keeps its own class.
        let broken = axum::body::Body::from_stream(futures_util::stream::iter(vec![Err::<
            Bytes,
            std::io::Error,
        >(
            std::io::Error::other("connection reset"),
        )]));
        assert!(matches!(
            read_body(broken, 10, deadline, budget).await,
            Err(BodyReadError::Unreadable(_))
        ));
        assert_eq!(budget.used(), 0);
    }

    /// A body without a declared length: `frames` frames of one byte each, the i-th byte `i`.
    fn one_byte_frames(frames: usize) -> axum::body::Body {
        axum::body::Body::from_stream(futures_util::stream::iter(
            (0..frames).map(|i| Ok::<_, std::io::Error>(Bytes::copy_from_slice(&[i as u8]))),
        ))
    }

    /// A body of a declared length that the HTTP stack knows exactly, sent in frames of one
    /// byte.
    struct DeclaredOneByteFrames {
        left: usize,
        declared: u64,
    }

    impl hyper::body::Body for DeclaredOneByteFrames {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            if self.left == 0 {
                return std::task::Poll::Ready(None);
            }
            self.left -= 1;
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(b"e")))))
        }

        fn size_hint(&self) -> hyper::body::SizeHint {
            hyper::body::SizeHint::with_exact(self.declared)
        }
    }

    /// Frames of one byte are copied into one buffer as they arrive: no frame is kept, the body
    /// is the buffer (its bytes in order), and its whole capacity is charged, which after every
    /// frame is at least what the buffer holds and at most twice its length rounded to a unit.
    #[tokio::test]
    async fn one_byte_frames_are_coalesced_into_one_charged_buffer() {
        let budget = leaked_budget(1 << 20);
        let body = read_body(
            one_byte_frames(100_000),
            1 << 20,
            Duration::from_secs(30),
            budget,
        )
        .await
        .unwrap();
        assert_eq!(body.bytes().len(), 100_000);
        assert!(body.bytes().iter().enumerate().all(|(i, b)| *b == i as u8));
        assert_eq!(body.charged(), 128 * UNIT, "the buffer's capacity");
        assert_eq!(budget.used(), 128 * UNIT);
        drop(body);
        assert_eq!(budget.used(), 0);

        // Frame by frame.
        let mut buffer = BodyBuffer::new(budget, 1 << 20, None).unwrap();
        for i in 0..70_000usize {
            buffer.push(&[i as u8]).unwrap();
            let (len, capacity, charged) = (
                buffer.buf.len(),
                buffer.buf.capacity(),
                buffer.charge.bytes(),
            );
            assert!(
                capacity >= len && charged >= capacity,
                "{i}: {capacity} {charged}"
            );
            assert!(
                charged <= (2 * len).max(UNIT).div_ceil(UNIT) * UNIT,
                "{i}: {charged}"
            );
            assert_eq!(budget.used(), charged);
        }
        drop(buffer);
        assert_eq!(budget.used(), 0);
    }

    /// The copy into a larger buffer is charged, and the end of a body costs nothing more: a
    /// body of 64 KiB in frames of one byte, without a declared length, needs 96 KiB of budget
    /// while its 32 KiB buffer moves into a 64 KiB one (refused under 64 KiB; read under 96 KiB,
    /// where joining the frames at the end would have needed 128 KiB) and is then charged
    /// 64 KiB. A declared length caps the last buffer at it: a 48 KiB body is read into a buffer
    /// of exactly 48 KiB, needing 80 KiB of budget at most.
    #[tokio::test]
    async fn the_copies_of_a_growing_buffer_are_charged_and_the_end_costs_none() {
        let len = 64 * UNIT;
        let tight = leaked_budget(len);
        assert!(matches!(
            read_body(
                one_byte_frames(len),
                1 << 20,
                Duration::from_secs(30),
                tight
            )
            .await,
            Err(BodyReadError::OverBudget)
        ));
        assert_eq!(tight.used(), 0, "the refusal gives everything back");

        let roomy = leaked_budget(len + len / 2);
        let body = read_body(
            one_byte_frames(len),
            1 << 20,
            Duration::from_secs(30),
            roomy,
        )
        .await
        .unwrap();
        assert_eq!((body.bytes().len(), body.charged()), (len, len));
        assert_eq!(roomy.used(), len);
        drop(body);

        let declared = |len: usize| {
            axum::body::Body::new(DeclaredOneByteFrames {
                left: len,
                declared: len as u64,
            })
        };
        let len = 48 * UNIT;
        let short = leaked_budget(79 * UNIT);
        assert!(matches!(
            read_body(declared(len), 1 << 20, Duration::from_secs(30), short).await,
            Err(BodyReadError::OverBudget)
        ));
        let exact = leaked_budget(80 * UNIT);
        let body = read_body(declared(len), 1 << 20, Duration::from_secs(30), exact)
            .await
            .unwrap();
        assert_eq!((body.bytes().len(), body.charged()), (len, len));
        assert_eq!(exact.used(), len);
        drop(body);
        assert_eq!(exact.used(), 0);
    }

    /// A body longer than the length it declares (not one of the HTTP stack's, which enforce it)
    /// is read with the buffer doubling again past the declared length, not reallocated for each
    /// frame.
    #[tokio::test]
    async fn a_body_longer_than_declared_keeps_doubling() {
        let budget = leaked_budget(1 << 20);
        let mut buffer = BodyBuffer::new(budget, 1 << 20, Some(1024)).unwrap();
        for i in 0..64 * UNIT {
            buffer.push(&[i as u8]).unwrap();
        }
        assert_eq!(buffer.buf.len(), 64 * UNIT);
        assert!(buffer.grows <= 8, "{} reallocations", buffer.grows);
        assert_eq!(buffer.charge.bytes(), 64 * UNIT);
        let lying = axum::body::Body::new(DeclaredOneByteFrames {
            left: 64 * UNIT,
            declared: 1024,
        });
        let body = read_body(lying, 1 << 20, Duration::from_secs(30), budget)
            .await
            .unwrap();
        assert_eq!((body.bytes().len(), body.charged()), (64 * UNIT, 64 * UNIT));
    }

    /// A read of endless one-byte frames that is cancelled gives back everything it charged.
    #[tokio::test]
    async fn a_cancelled_read_of_one_byte_frames_gives_its_charge_back() {
        let budget = leaked_budget(1 << 20);
        let endless = axum::body::Body::from_stream(futures_util::stream::unfold((), |()| async {
            tokio::task::yield_now().await;
            Some((Ok::<_, std::io::Error>(Bytes::from_static(b"z")), ()))
        }));
        let read = tokio::spawn(read_body(endless, 1 << 20, Duration::from_secs(30), budget));
        while budget.used() < 32 * UNIT {
            tokio::task::yield_now().await;
        }
        read.abort();
        assert!(read.await.unwrap_err().is_cancelled());
        assert_eq!(budget.used(), 0);
    }

    /// The reserved share: a charge of at most [`SMALL_BODY_CHARGE`] takes it first, a larger
    /// one only the general share; a small charge that grows past the limit (or finds the
    /// reserved share full) moves to the general share whole, giving the reserved units back.
    #[test]
    fn small_charges_have_a_reserved_share() {
        let budget = leaked_shares(1 << 20, 256 * UNIT);
        let large = budget.charge(768 * UNIT).unwrap();
        assert_eq!(budget.general_available(), 0);
        assert!(
            budget.charge(SMALL_BODY_CHARGE + 1).is_none(),
            "general share full"
        );
        let mut small: Vec<_> = (0..64).map(|_| budget.charge(4 * UNIT).unwrap()).collect();
        assert_eq!(budget.used(), 1 << 20);
        assert!(budget.charge(UNIT).is_none(), "both shares full");
        drop(small.pop());
        let mut growing = budget.charge(4 * UNIT).unwrap();
        assert!(
            !budget.grow(&mut growing, SMALL_BODY_CHARGE + UNIT),
            "past the limit it needs the general share"
        );
        assert_eq!(
            growing.bytes(),
            4 * UNIT,
            "a refused growth charges nothing"
        );
        drop(large);
        assert!(budget.grow(&mut growing, SMALL_BODY_CHARGE + UNIT));
        assert_eq!(growing.share, Share::General);
        assert_eq!(
            budget.used(),
            63 * 4 * UNIT + SMALL_BODY_CHARGE + UNIT,
            "the reserved units went back"
        );
        drop((small, growing));
        assert_eq!(budget.used(), 0);
    }

    /// A body that sends `frame` bytes every `every` until `total`, then holds the connection
    /// open.
    fn trickle(total: usize, frame: usize, every: Duration) -> axum::body::Body {
        axum::body::Body::from_stream(futures_util::stream::unfold(
            0usize,
            move |sent| async move {
                if sent >= total {
                    futures_util::future::pending::<()>().await;
                }
                tokio::time::sleep(every).await;
                Some((
                    Ok::<_, std::io::Error>(Bytes::from(vec![6u8; frame])),
                    sent + frame,
                ))
            },
        ))
    }

    /// The process's budget, 26 senders that trickle a 10 MiB body each (512 KiB a second, so
    /// within the deadline and never idle), and more large bodies until the general share is
    /// full: a large request is then refused, and a 4 KiB request is still read, from the
    /// reserved share.
    #[tokio::test(start_paused = true)]
    async fn trickling_large_bodies_do_not_refuse_a_small_request() {
        let budget = leaked_shares(256 << 20, 32 << 20);
        let limit = 10 << 20;
        let deadline = crate::enforcement::BODY_READ_DEADLINE;
        let reads: Vec<_> = (0..26)
            .map(|_| {
                let body = trickle(limit, 512 * UNIT, Duration::from_secs(1));
                tokio::spawn(read_body(body, limit, deadline, budget))
            })
            .collect();
        // Every body is sent by now; the reads wait for the end. More than the general share
        // in all: some were refused while they grew, the outer 503, their charge given back.
        tokio::time::sleep(Duration::from_secs(21)).await;
        let mut refused = 0;
        let mut waiting = Vec::new();
        for read in reads {
            if read.is_finished() {
                assert!(matches!(
                    read.await.unwrap(),
                    Err(BodyReadError::OverBudget)
                ));
                refused += 1;
            } else {
                waiting.push(read);
            }
        }
        let mut reads = waiting;
        assert!((4..26).contains(&refused), "{refused} of 26 refused");
        assert!(
            budget.used() >= 192 << 20,
            "the trickling bodies hold {} bytes",
            budget.used()
        );
        assert!(budget.used() <= (256 - 32) << 20, "only the general share");
        // Fill what is left of the general share with stalled bodies of 1 MiB.
        for _ in 0..64 {
            let before = budget.used();
            let read = tokio::spawn(read_body(stalled(1 << 20), limit, deadline, budget));
            while !read.is_finished() && budget.used() == before {
                tokio::task::yield_now().await;
            }
            if read.is_finished() {
                assert!(matches!(
                    read.await.unwrap(),
                    Err(BodyReadError::OverBudget)
                ));
                break;
            }
            reads.push(read);
        }
        assert!(budget.general_available() < 1 << 20);
        assert!(matches!(
            read_body(
                axum::body::Body::from(vec![7u8; 2 << 20]),
                limit,
                deadline,
                budget
            )
            .await,
            Err(BodyReadError::OverBudget)
        ));
        let small = read_body(
            axum::body::Body::from(vec![8u8; 4096]),
            limit,
            deadline,
            budget,
        )
        .await
        .expect("a 4 KiB request is not refused");
        assert_eq!((small.bytes().len(), small.charged()), (4096, 4096));
        drop(small);
        for read in reads {
            read.abort();
            let _ = read.await;
        }
        assert_eq!(budget.used(), 0);
    }
}
