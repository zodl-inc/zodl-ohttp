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

//! Final transactions a read origin cannot store, stored by the gateway at the hub.
//!
//! A read origin's permanent tier (and its cache tier) is a replica of the hub's stores: a final
//! `GetTransaction` answer it fetched cannot be written there (`rpc_cache`, result
//! `final_read_only`), so the next request for the same transaction at a read origin misses
//! again. With WRITE forwarding over TLS (`REPLAY_WRITE_FORWARD_URL` with `https://`) such a
//! read origin names the transaction to the gateway at the hub, on the same authenticated link
//! (`POST` [`HINT_PATH`] on its forwarded-WRITE listener, the forwarding secret, the client
//! certificate of that link). The gateway at the hub then stores it as it stores its own
//! answers (`rpc_cache::fill_hinted`): from its own cache tier when that holds a current answer,
//! else from its own upstream, into its cache tier and its permanent tier with every check of
//! the permanent tier (the final depth, the block at that height, the index, the budget). The
//! read origin sends the txid only, never the answer's bytes, so nothing it got is trusted; its
//! replicas then serve the answer.
//!
//! - **Off the request path.** A read origin queues the txid once the answer was stored
//!   (`ResponseCache::store`, which runs after the answer) without waiting ([`HintSender::offer`]:
//!   a full queue drops it); one task sends the queue in batches of at most
//!   [`MAX_HINTS_PER_POST`]. Nothing waits for the gateway at the hub, which answers `202` once
//!   it queued them and fills them with a few tasks ([`HUB_FILL_PERMITS`]), dropping what does
//!   not fit its queue.
//! - **Bounded.** The read origin takes a transaction once per [`RECENT_TTL`] (counted from the
//!   `202` of its batch), the hub once per the shorter [`HUB_RECENT_TTL`] (from its `202`), each
//!   remembering up to [`RECENT_TXIDS`] txids (all forgotten at once when the set is full): not
//!   once per request.
//!   A batch that was not taken (no connection, no answer in [`POST_TIMEOUT`], any status but
//!   `202`, a `503` when the hub's queue was full for some of it) is dropped, its txids may be
//!   named again, and the read origin sends nothing for `REPLAY_WRITE_FORWARD_BACKOFF_MS`. At the
//!   hub a fill that decided nothing (no answer, an error answer, no verdict of the transparent
//!   listing, a tip behind) is forgotten at once, so the next hint of that transaction fills it
//!   again; the read origin, which cannot tell, names a transaction that still misses again
//!   after the TTL.
//! - **Private.** Only over TLS: with an `http://` URL nothing is sent (the link would carry the
//!   txids in clear), and the gateway at the hub refuses hints that did not arrive over TLS. The
//!   upstream behind the hub serves the read origins' own calls already, so it learns nothing
//!   new. Nothing about a transaction is logged on either side.
//!
//! `ohttp_final_tx_hints_total{side, result}` counts both sides (`side="origin"`: `queued`,
//! `repeat`, `dropped`, `sent`, `refused`, `failed`, `skipped`; `side="hub"`: `queued`, `repeat`,
//! `dropped`, `refused`, and the result of each fill).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use tokio::sync::mpsc;

use crate::rpc_cache::FinalTxHint;
use crate::singleflight::RpcFlights;
use crate::store::CacheStore;

/// The path hints are posted to on the receiving gateway's forwarded-WRITE listener.
pub const HINT_PATH: &str = "/ohttp-gateway/internal/v1/final-tx";
/// The content type of a hint batch: the txids, 32 bytes each, nothing else.
pub const HINT_CONTENT_TYPE: &str = "application/octet-stream";
/// Txids one batch carries at most.
pub const MAX_HINTS_PER_POST: usize = 64;
/// The largest hint body a receiving gateway reads.
pub const MAX_HINT_BODY: usize = MAX_HINTS_PER_POST * 32;
/// Txids waiting on either side at most; more are dropped.
pub const HINT_QUEUE: usize = 1024;
/// Txids each side remembers having taken (the set is cleared when full).
pub const RECENT_TXIDS: usize = 4096;
/// A batch the receiving gateway did not answer in this time was not taken.
pub const POST_TIMEOUT: Duration = Duration::from_secs(5);
/// Fills the gateway at the hub runs at once.
pub const HUB_FILL_PERMITS: usize = 2;
/// A txid taken longer ago than this may be taken again: a read origin cannot tell whether the
/// hub's fill of what it named succeeded, so it names a transaction that still misses again
/// after this, and the hub fills it again (an entry bound to a block the repair replaced).
pub const RECENT_TTL: Duration = Duration::from_secs(600);
/// The hub's TTL, shorter than the read origin's (whose TTL starts again once the hub answered
/// `202`, after the hub took the txid), so a transaction named again after [`RECENT_TTL`] is
/// filled again.
pub const HUB_RECENT_TTL: Duration = Duration::from_secs(540);

/// The txids one side took recently, so that a transaction is named or filled once per TTL
/// ([`RECENT_TTL`] at a read origin, [`HUB_RECENT_TTL`] at the hub; up to [`RECENT_TXIDS`], all
/// forgotten at once when full).
struct Recent {
    taken: parking_lot::Mutex<HashMap<[u8; 32], Instant>>,
    ttl: Duration,
}

impl Default for Recent {
    fn default() -> Self {
        Self::with_ttl(RECENT_TTL)
    }
}

impl Recent {
    fn with_ttl(ttl: Duration) -> Self {
        Self {
            taken: Default::default(),
            ttl,
        }
    }

    /// True when `txid` was not taken within the TTL (and is now taken).
    fn take(&self, txid: &[u8; 32]) -> bool {
        let now = Instant::now();
        let mut taken = self.taken.lock();
        if taken
            .get(txid)
            .is_some_and(|at| now.duration_since(*at) < self.ttl)
        {
            return false;
        }
        if taken.len() >= RECENT_TXIDS && !taken.contains_key(txid) {
            taken.clear();
        }
        taken.insert(*txid, now);
        true
    }

    fn forget(&self, txid: &[u8; 32]) {
        self.taken.lock().remove(txid);
    }

    /// Take `txid` from now (again, or anew when the set was cleared meanwhile).
    fn restart(&self, txid: &[u8; 32]) {
        self.taken.lock().insert(*txid, Instant::now());
    }
}

/// Where a read origin posts a batch: the receiving gateway's listener (`write_forward`), or a
/// fake in tests. The answer's status, None without one.
pub trait HintPoster: Send + Sync {
    fn post(&self, body: Bytes) -> BoxFuture<'_, Option<u16>>;
}

impl HintPoster for crate::write_forward::Forwarder {
    fn post(&self, body: Bytes) -> BoxFuture<'_, Option<u16>> {
        Box::pin(self.post_internal(HINT_PATH, HINT_CONTENT_TYPE, body, POST_TIMEOUT))
    }
}

/// A read origin's side: the queue of txids to name, and the task that sends it.
pub struct HintSender {
    queue: mpsc::Sender<[u8; 32]>,
    recent: Arc<Recent>,
    network: String,
}

impl HintSender {
    /// Start the sending task: batches go to `poster`; after one that was not taken nothing is
    /// sent for `backoff`.
    pub fn spawn(poster: Arc<dyn HintPoster>, network: String, backoff: Duration) -> Arc<Self> {
        let (queue, rx) = mpsc::channel(HINT_QUEUE);
        let recent = Arc::new(Recent::default());
        tokio::spawn(send_loop(
            rx,
            poster,
            recent.clone(),
            network.clone(),
            backoff,
        ));
        Arc::new(Self {
            queue,
            recent,
            network,
        })
    }

    /// Queue `hint` without waiting: counted `queued`, `repeat` (named recently) or `dropped`
    /// (the queue is full).
    pub fn offer(&self, hint: FinalTxHint) {
        let result = if !self.recent.take(&hint.0) {
            "repeat"
        } else if self.queue.try_send(hint.0).is_ok() {
            "queued"
        } else {
            self.recent.forget(&hint.0);
            "dropped"
        };
        crate::health::record_final_tx_hints(&self.network, "origin", result, 1);
    }
}

async fn send_loop(
    mut rx: mpsc::Receiver<[u8; 32]>,
    poster: Arc<dyn HintPoster>,
    recent: Arc<Recent>,
    network: String,
    backoff: Duration,
) {
    let base = Instant::now();
    let paused_until = AtomicU64::new(0);
    let now_ms = || base.elapsed().as_millis() as u64 + 1;
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < MAX_HINTS_PER_POST {
            match rx.try_recv() {
                Ok(txid) => batch.push(txid),
                Err(_) => break,
            }
        }
        let n = batch.len() as u64;
        let result = if now_ms() < paused_until.load(Ordering::Relaxed) {
            "skipped"
        } else {
            let body = Bytes::from(batch.concat());
            match poster.post(body).await {
                Some(202) => "sent",
                Some(_) => "refused",
                None => "failed",
            }
        };
        if result == "sent" {
            // The hub took them before its 202: the TTL here starts after the hub's, however
            // long they waited in the queue.
            for txid in &batch {
                recent.restart(txid);
            }
        } else {
            // Not taken: may be named again by a later answer.
            for txid in &batch {
                recent.forget(txid);
            }
            if result != "skipped" {
                paused_until.store(now_ms() + backoff.as_millis() as u64, Ordering::Relaxed);
            }
        }
        crate::health::record_final_tx_hints(&network, "origin", result, n);
    }
}

/// How the gateway at the hub fills one hinted transaction: the `result` it is counted under.
pub type Fill = Arc<dyn Fn([u8; 32]) -> BoxFuture<'static, &'static str> + Send + Sync>;

/// Whether a fill's result leaves the transaction to be filled again on its next hint: nothing
/// was decided about it (no answer or an error answer of the server, no verdict of the
/// transparent listing, no tip, a tier that is not writable now, a tip behind its height). The
/// others are taken for [`HUB_RECENT_TTL`].
fn retryable(result: &str) -> bool {
    matches!(
        result,
        "fetch_failed" | "error" | "undecided" | "kept" | "no_tip" | "read_only" | "not_final"
    )
}

/// What [`HintReceiver::accept`] did with a hint body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Every txid queued or taken recently (`202`).
    Queued,
    /// The queue was full for some (`503`: the read origin backs off and may name them again).
    Overloaded,
    /// Not 1 to [`MAX_HINTS_PER_POST`] txids (`400`).
    Malformed,
}

/// The side of the gateway at the hub: the queue of hinted txids and its fill tasks.
pub struct HintReceiver {
    queue: mpsc::Sender<[u8; 32]>,
    recent: Arc<Recent>,
    network: String,
}

impl HintReceiver {
    /// Fill hinted transactions into `cache` (its cache tier and permanent tier) from its own
    /// upstream through `flights` (`rpc_cache::fill_hinted`).
    pub fn for_cache(
        cache: Arc<dyn CacheStore>,
        flights: Arc<RpcFlights>,
        network: String,
    ) -> Arc<Self> {
        let net = network.clone();
        let fill: Fill = Arc::new(move |txid: [u8; 32]| {
            let cache = cache.clone();
            let flights = flights.clone();
            let net = net.clone();
            Box::pin(
                async move { crate::rpc_cache::fill_hinted(&*cache, &flights, &net, &txid).await },
            )
        });
        Self::spawn(fill, network, HUB_FILL_PERMITS)
    }

    /// Start the fill tasks: `fill` runs for each queued txid, at most `permits` at once.
    pub fn spawn(fill: Fill, network: String, permits: usize) -> Arc<Self> {
        let (queue, mut rx) = mpsc::channel::<[u8; 32]>(HINT_QUEUE);
        let recent = Arc::new(Recent::with_ttl(HUB_RECENT_TTL));
        let permits = Arc::new(tokio::sync::Semaphore::new(permits.max(1)));
        let (r, net) = (recent.clone(), network.clone());
        tokio::spawn(async move {
            while let Some(txid) = rx.recv().await {
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    return;
                };
                let (fill, recent, net) = (fill.clone(), r.clone(), net.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let result = fill(txid).await;
                    if retryable(result) {
                        recent.forget(&txid);
                    }
                    crate::health::record_final_tx_hints(&net, "hub", result, 1);
                });
            }
        });
        Arc::new(Self {
            queue,
            recent,
            network,
        })
    }

    /// Queue the txids of a hint body (32 bytes each, at least one, at most
    /// [`MAX_HINTS_PER_POST`]): each counted `queued`, `repeat` or `dropped`. Nothing is queued
    /// from a body of another shape.
    pub fn accept(&self, body: &[u8]) -> Accepted {
        if body.is_empty() || !body.len().is_multiple_of(32) || body.len() > MAX_HINT_BODY {
            return Accepted::Malformed;
        }
        let mut dropped = false;
        for txid in body.as_chunks::<32>().0 {
            let txid = *txid;
            let result = if !self.recent.take(&txid) {
                "repeat"
            } else if self.queue.try_send(txid).is_ok() {
                "queued"
            } else {
                self.recent.forget(&txid);
                dropped = true;
                "dropped"
            };
            crate::health::record_final_tx_hints(&self.network, "hub", result, 1);
        }
        if dropped {
            Accepted::Overloaded
        } else {
            Accepted::Queued
        }
    }

    /// Count a hint request refused before its body was read (no TLS, the secret).
    pub fn refused(network: &str) {
        crate::health::record_final_tx_hints(network, "hub", "refused", 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::final_tx_hints_count;
    use std::sync::Mutex;

    fn txid(n: u8) -> [u8; 32] {
        [n; 32]
    }

    /// Records every body and answers with the next of `answers` (the last one repeated).
    struct FakePoster {
        bodies: Mutex<Vec<Vec<u8>>>,
        answers: Mutex<Vec<Option<u16>>>,
        gate: Option<Arc<tokio::sync::Semaphore>>,
        /// Posts started (before the gate).
        started: AtomicU64,
    }

    impl FakePoster {
        fn new(answers: Vec<Option<u16>>) -> Arc<Self> {
            Arc::new(Self {
                bodies: Mutex::new(Vec::new()),
                answers: Mutex::new(answers),
                gate: None,
                started: AtomicU64::new(0),
            })
        }
    }

    impl HintPoster for FakePoster {
        fn post(&self, body: Bytes) -> BoxFuture<'_, Option<u16>> {
            Box::pin(async move {
                self.started.fetch_add(1, Ordering::SeqCst);
                if let Some(g) = &self.gate {
                    g.acquire().await.unwrap().forget();
                }
                self.bodies.lock().unwrap().push(body.to_vec());
                let mut answers = self.answers.lock().unwrap();
                if answers.len() > 1 {
                    answers.remove(0)
                } else {
                    answers[0]
                }
            })
        }
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        let started = Instant::now();
        while !f() {
            assert!(started.elapsed() < Duration::from_secs(5), "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_read_origin_names_each_transaction_once_in_batches() {
        crate::health::init_metrics();
        let net = "hints-origin-batches";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let poster = Arc::new(FakePoster {
            bodies: Mutex::new(Vec::new()),
            answers: Mutex::new(vec![Some(202)]),
            gate: Some(gate.clone()),
            started: AtomicU64::new(0),
        });
        let sender = HintSender::spawn(poster.clone(), net.to_string(), Duration::from_secs(60));
        // The first batch holds one txid (the task takes it at once and waits in the post);
        // the next ones queue behind it and leave together.
        sender.offer(FinalTxHint(txid(1)));
        until("the first post started", || {
            poster.started.load(Ordering::SeqCst) == 1
        })
        .await;
        for n in 2..=(MAX_HINTS_PER_POST as u8 + 2) {
            sender.offer(FinalTxHint(txid(n)));
        }
        sender.offer(FinalTxHint(txid(2)));
        assert_eq!(final_tx_hints_count(net, "origin", "repeat"), 1);
        gate.add_permits(3);
        until("three batches sent", || {
            poster.bodies.lock().unwrap().len() == 3
        })
        .await;
        let bodies = poster.bodies.lock().unwrap().clone();
        assert_eq!(bodies[0], txid(1).to_vec());
        assert_eq!(bodies[1].len(), MAX_HINTS_PER_POST * 32, "a full batch");
        assert_eq!(bodies[2], txid(MAX_HINTS_PER_POST as u8 + 2).to_vec());
        until("counted", || {
            final_tx_hints_count(net, "origin", "sent") == MAX_HINTS_PER_POST as u64 + 2
        })
        .await;
    }

    #[tokio::test]
    async fn a_batch_not_taken_pauses_the_sender_and_may_be_named_again() {
        crate::health::init_metrics();
        let net = "hints-origin-refused";
        let poster = FakePoster::new(vec![Some(404), None, Some(202)]);
        let sender = HintSender::spawn(poster.clone(), net.to_string(), Duration::from_millis(200));
        sender.offer(FinalTxHint(txid(1)));
        until("refused", || {
            final_tx_hints_count(net, "origin", "refused") == 1
        })
        .await;
        // Within the backoff: dropped without a post.
        sender.offer(FinalTxHint(txid(1)));
        until("skipped", || {
            final_tx_hints_count(net, "origin", "skipped") == 1
        })
        .await;
        assert_eq!(poster.bodies.lock().unwrap().len(), 1);
        tokio::time::sleep(Duration::from_millis(250)).await;
        sender.offer(FinalTxHint(txid(1)));
        until("failed", || {
            final_tx_hints_count(net, "origin", "failed") == 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        sender.offer(FinalTxHint(txid(1)));
        until("sent", || final_tx_hints_count(net, "origin", "sent") == 1).await;
        assert_eq!(final_tx_hints_count(net, "origin", "repeat"), 0);
        sender.offer(FinalTxHint(txid(1)));
        assert_eq!(
            final_tx_hints_count(net, "origin", "repeat"),
            1,
            "taken once sent"
        );
    }

    #[tokio::test]
    async fn a_full_queue_drops_without_waiting() {
        crate::health::init_metrics();
        let net = "hints-origin-full";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let poster = Arc::new(FakePoster {
            bodies: Mutex::new(Vec::new()),
            answers: Mutex::new(vec![Some(202)]),
            gate: Some(gate),
            started: AtomicU64::new(0),
        });
        let sender = HintSender::spawn(poster, net.to_string(), Duration::from_secs(60));
        let mut n = 0u32;
        // One batch in the post, at most HINT_QUEUE waiting: the rest is dropped.
        for i in 0..(HINT_QUEUE + MAX_HINTS_PER_POST + 50) as u32 {
            let mut t = [0u8; 32];
            t[..4].copy_from_slice(&i.to_be_bytes());
            sender.offer(FinalTxHint(t));
            n += 1;
        }
        let queued = final_tx_hints_count(net, "origin", "queued");
        let dropped = final_tx_hints_count(net, "origin", "dropped");
        assert_eq!(queued + dropped, n as u64);
        assert!(dropped > 0 && queued <= (HINT_QUEUE + MAX_HINTS_PER_POST) as u64);
    }

    #[tokio::test]
    async fn the_hub_fills_each_hinted_transaction_once_a_few_at_a_time() {
        crate::health::init_metrics();
        let net = "hints-hub";
        let running = Arc::new(AtomicU64::new(0));
        let most = Arc::new(AtomicU64::new(0));
        let filled = Arc::new(Mutex::new(Vec::<[u8; 32]>::new()));
        let (r, m, f) = (running.clone(), most.clone(), filled.clone());
        let fill: Fill = Arc::new(move |txid| {
            let (r, m, f) = (r.clone(), m.clone(), f.clone());
            Box::pin(async move {
                let now = r.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                r.fetch_sub(1, Ordering::SeqCst);
                f.lock().unwrap().push(txid);
                if txid == [3; 32] {
                    "fetch_failed"
                } else {
                    "stored"
                }
            })
        });
        let hub = HintReceiver::spawn(fill, net.to_string(), 2);
        assert_eq!(hub.accept(&[]), Accepted::Malformed);
        assert_eq!(hub.accept(&[0u8; 33]), Accepted::Malformed);
        assert_eq!(
            hub.accept(&vec![0u8; MAX_HINT_BODY + 32]),
            Accepted::Malformed
        );
        let body: Vec<u8> = (1..=6u8).flat_map(txid).collect();
        assert_eq!(hub.accept(&body), Accepted::Queued);
        assert_eq!(hub.accept(&txid(1)), Accepted::Queued);
        assert_eq!(final_tx_hints_count(net, "hub", "repeat"), 1);
        until("filled", || filled.lock().unwrap().len() == 6).await;
        assert!(most.load(Ordering::SeqCst) <= 2, "at most two at once");
        until("counted", || {
            final_tx_hints_count(net, "hub", "stored") == 5
        })
        .await;
        until("counted", || {
            final_tx_hints_count(net, "hub", "fetch_failed") == 1
        })
        .await;
        // A failed fill may be hinted again; a stored one is not filled twice.
        assert_eq!(hub.accept(&[txid(3), txid(2)].concat()), Accepted::Queued);
        until("refilled", || filled.lock().unwrap().len() == 7).await;
        assert_eq!(filled.lock().unwrap()[6], txid(3));
        assert_eq!(final_tx_hints_count(net, "hub", "repeat"), 2);
    }

    #[test]
    fn a_txid_is_taken_once_per_ttl() {
        let recent = Recent::with_ttl(Duration::from_millis(30));
        assert!(recent.take(&txid(1)));
        assert!(!recent.take(&txid(1)));
        std::thread::sleep(Duration::from_millis(40));
        assert!(recent.take(&txid(1)), "taken again after the TTL");
        assert!(!recent.take(&txid(1)));
        recent.forget(&txid(1));
        assert!(recent.take(&txid(1)));
        // A restart counts the TTL from then.
        let recent = Recent::with_ttl(Duration::from_millis(60));
        assert!(recent.take(&txid(2)));
        std::thread::sleep(Duration::from_millis(40));
        recent.restart(&txid(2));
        recent.restart(&txid(3));
        std::thread::sleep(Duration::from_millis(40));
        assert!(!recent.take(&txid(2)), "within the TTL from the restart");
        assert!(!recent.take(&txid(3)), "also one the set no longer held");
        // Bounded: full, the set starts again (a txid already in it does not clear it).
        let recent = Recent::default();
        for i in 0..RECENT_TXIDS as u32 {
            let mut t = [0u8; 32];
            t[..4].copy_from_slice(&i.to_be_bytes());
            assert!(recent.take(&t));
        }
        assert!(!recent.take(&[0; 32]));
        assert_eq!(recent.taken.lock().len(), RECENT_TXIDS);
        assert!(recent.take(&txid(0xee)));
        assert_eq!(recent.taken.lock().len(), 1);
    }

    /// A body some of whose txids find the hub's queue full is answered as overloaded, and
    /// those txids may be named again.
    #[tokio::test]
    async fn a_full_hub_queue_is_overloaded() {
        crate::health::init_metrics();
        let net = "hints-hub-full";
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let g = gate.clone();
        let fill: Fill = Arc::new(move |_| {
            let g = g.clone();
            Box::pin(async move {
                g.acquire().await.unwrap().forget();
                "stored"
            })
        });
        let hub = HintReceiver::spawn(fill, net.to_string(), 1);
        let mut overloaded = 0;
        let mut i = 0u32;
        while overloaded == 0 {
            let body: Vec<u8> = (0..MAX_HINTS_PER_POST as u32)
                .flat_map(|k| {
                    let mut t = [0u8; 32];
                    t[..4].copy_from_slice(&(i * 1000 + k).to_be_bytes());
                    t
                })
                .collect();
            match hub.accept(&body) {
                Accepted::Queued => {}
                Accepted::Overloaded => overloaded += 1,
                Accepted::Malformed => panic!("well-formed"),
            }
            i += 1;
            assert!(i < 100, "the queue is bounded");
        }
        let dropped = final_tx_hints_count(net, "hub", "dropped");
        assert!(dropped > 0);
        let mut again = [0u8; 32];
        again[..4].copy_from_slice(&((i - 1) * 1000 + MAX_HINTS_PER_POST as u32 - 1).to_be_bytes());
        assert_eq!(
            hub.accept(&again),
            Accepted::Overloaded,
            "forgotten, still full"
        );
        assert_eq!(final_tx_hints_count(net, "hub", "dropped"), dropped + 1);
        gate.add_permits(1 << 16);
    }
}
