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

//! A `GetAddressUtxos` or `GetAddressUtxosStream` read of many addresses, sent to lightwalletd
//! as several reads of a few addresses each, run at once, and answered as the one read.
//!
//! A backend may read the addresses of one request only a few at a time (a bound per request
//! that keeps concurrent many-address requests from taking all of its threads), so the answer
//! to many addresses waits for one round of reads per that many addresses. Sent as several
//! requests of `lwd_utxo_split_addresses` addresses each, to the instances of `LWD_ENDPOINTS`,
//! the rounds run side by side; the backend keeps its own bound per request.
//!
//! **What is split.** Only a request whose body is one uncompressed gRPC message that decodes
//! as `GetAddressUtxosArg` and encodes back to the same bytes (so no field is unknown here),
//! with more distinct addresses than `lwd_utxo_split_addresses`, at most
//! [`MAX_CHUNKS`] times that many addresses in all (both backends, lightwalletd and a
//! lightwalletd-compatible server with an address index of its own, refuse 10,000 and more,
//! before removing repeats), and `maxEntries` 0. Every other request is sent as it is.
//!
//! **The answer is the one the request gets unsplit.** Both backends answer each distinct
//! address once (a repeated address is dropped where it repeats, so the chunks list distinct
//! addresses, in request order) and order the outputs by block height, then by the position
//! of their transaction in the block, then by output index (lightwalletd keeps the order its
//! node answers, which is that one for Zebra's index; a server with an address index of its
//! own merges per height and sorts by transaction position and output index). The position of a transaction in its block is not
//! in the answer: two chunks' outputs at one height can be put in order only when they belong
//! to one transaction (then by output index). When chunks answer outputs of different
//! transactions at one height, the request is sent unsplit instead (`outcome="unmergeable"`).
//! `startHeight` goes to every chunk as it is: both backends apply it per output.
//! `maxEntries` other than 0 is not split: the backends cut at different places (lightwalletd
//! after that many outputs; a server with its own index may cut only at a height boundary, and
//! refuse a first height of more outputs), and which one answers is not known here.
//!
//! **One tip.** Every chunk must be answered at one chain tip. Before the first chunk is sent,
//! each instance chosen for the chunks is asked `GetLatestBlock`; the chunks go only to the
//! instances that answered the highest tip (height and hash), and once every chunk has ended,
//! those instances are asked again. Only when every answer, before and after, names that same
//! block (and no output is above it) is the merged answer returned; otherwise the request is
//! sent unsplit (`outcome="tip_unknown"` or `"tip_moved"`). Both backends answer
//! `GetLatestBlock` from the state the address query reads (lightwalletd: its node's best
//! block; a server with its own index: the tip it reads at), so a chunk can only have been answered at that block.
//! For that, the merged answer is returned only once every chunk has ended: up to
//! [`BUFFER_MAX_BYTES`] of chunk answers are kept (beyond that, `outcome="oversize"`, the
//! request is sent unsplit), and a stream's first message leaves when every chunk has ended.
//!
//! **Errors.** When a chunk fails (an error status, a broken answer, no head within its
//! deadline), the request fails with the failure of the first such chunk in request order, as
//! the backend fails with the first address in request order that it cannot read; its head and
//! trailers are returned, without its messages. A chunk its instance did not answer at all (a
//! transport error, which a call sent as it is retries on another instance) or that the
//! lightwalletd concurrency limit refused (the one call of the request unsplit takes one
//! permit, not several) has the request sent unsplit (`outcome="chunk_unanswered"`).
//!
//! **Deadline.** The tip checks (each at most [`TIP_CHECK_TIMEOUT`]), the chunks and a request
//! then sent as it is all run within the deadline of the one call; a chunk not started by then
//! is not sent and the request fails with that deadline.
//! No further chunk is started after a failure; those in flight run to their end (a
//! cancelled read can cost the node behind lightwalletd an RPC slot).
//!
//! **Bounds.** A split takes `lwd_utxo_split_request_inflight` chunk permits (at least two;
//! fewer free: the request is sent unsplit, `outcome="no_permit"`) of the process's
//! `lwd_utxo_split_max_inflight` (held to half of `MAX_INFLIGHT_LWD` and of
//! `MAX_INFLIGHT_LWD_HEAVY`), and runs that many chunks at once at most; each chunk also takes
//! the lightwalletd permits of any call.
//!
//! **Cancellation.** The request path runs the split in the task of its shared call
//! (`singleflight`, spawned, never aborted when its readers leave), so the chunks in flight run
//! to their end there.
//!
//! **Where the chunks go.** Only to the gateway's own lightwalletd instances (`LWD_ENDPOINTS`),
//! chosen as a read of the tip is, less those below the highest known tip
//! (`lwd_endpoints::split_instances`), one chunk after another over the chosen instances.
//! Without `LWD_ENDPOINTS`, or while it resolves to fewer than two distinct addresses, nothing
//! is split: each address must be one backend (an address that spreads connections over
//! instances would leave the tip unchecked). Each instance sees a part of the request's
//! addresses, under the request's own request id; together they see the request.
//!
//! **What the backends must do** (both do at the versions this was written against): answer
//! `GetLatestBlock` from the state the address query reads (a lightwalletd that asks its node,
//! not one that answers from its block cache); behind lightwalletd, a node that orders the
//! outputs of one height by transaction position and output index (Zebra's index; zcashd's
//! order within a height is not that one); and no cap on a unary answer below
//! [`UNARY_MAX_ROWS`] outputs (a merge of chunks that each fit would hide it): where one of
//! these does not hold, set `lwd_utxo_split_addresses` to 0.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::StreamExt;
use prost::Message;

use crate::chunked_stream::UpFrame;
use crate::singleflight::RpcResponse;

pub const GET_ADDRESS_UTXOS_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxos";
pub const GET_ADDRESS_UTXOS_STREAM_PATH: &str =
    "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxosStream";

/// `lwd_utxo_split_addresses`: requests of more distinct addresses than this are split into
/// chunks of at most this many.
pub const DEFAULT_SPLIT_ADDRESSES: usize = 16;
/// `lwd_utxo_split_request_inflight`: chunks of one request in flight at most.
pub const DEFAULT_REQUEST_INFLIGHT: usize = 4;
/// `lwd_utxo_split_max_inflight`: chunks of all requests of the process in flight at most.
pub const DEFAULT_MAX_INFLIGHT: usize = 16;
/// Chunks of one request at most: a request of more than this many times
/// `lwd_utxo_split_addresses` addresses is sent unsplit.
pub const MAX_CHUNKS: usize = 64;
/// The chunk answers of one request kept at most, in bytes.
pub const BUFFER_MAX_BYTES: usize = crate::rpc_cache::MAX_CACHEABLE_SIZE;
/// A merged unary answer of more outputs than this is not returned (the request is sent
/// unsplit, `outcome="oversize"`): a backend may refuse to answer that many in one message
/// (a cap of 100,000 outputs and 16 MiB is common), which a merge must not hide.
pub const UNARY_MAX_ROWS: usize = 10_000;

/// The settings of the split ([`crate::settings`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitSettings {
    /// 0: off.
    pub addresses: usize,
    pub request_inflight: usize,
    pub max_inflight: usize,
}

impl Default for SplitSettings {
    fn default() -> Self {
        Self {
            addresses: DEFAULT_SPLIT_ADDRESSES,
            request_inflight: DEFAULT_REQUEST_INFLIGHT,
            max_inflight: DEFAULT_MAX_INFLIGHT,
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct UtxosArg {
    #[prost(string, repeated, tag = "1")]
    addresses: Vec<String>,
    #[prost(uint64, tag = "2")]
    start_height: u64,
    #[prost(uint32, tag = "3")]
    max_entries: u32,
}

/// The fields of a `GetAddressUtxosReply` the merge orders by.
#[derive(Clone, PartialEq, prost::Message)]
struct ReplyHead {
    #[prost(bytes, tag = "1")]
    txid: Vec<u8>,
    #[prost(int32, tag = "2")]
    index: i32,
    #[prost(uint64, tag = "5")]
    height: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BlockId {
    #[prost(uint64, tag = "1")]
    height: u64,
    #[prost(bytes, tag = "2")]
    hash: Vec<u8>,
}

/// Unary (`GetAddressUtxos`, one `GetAddressUtxosReplyList`) or stream
/// (`GetAddressUtxosStream`, one `GetAddressUtxosReply` per message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Unary,
    Stream,
}

/// A request to split: its chunks' gRPC bodies, in request order.
#[derive(Debug)]
pub struct Plan {
    pub kind: Kind,
    pub chunks: Vec<Vec<u8>>,
}

/// Why a request is sent as it is.
#[derive(Debug, PartialEq, Eq)]
pub enum Unsplit {
    /// Not a request the split is for (another RPC, the split off, at most
    /// `lwd_utxo_split_addresses` distinct addresses, a body that is not one message):
    /// not counted.
    Quiet,
    /// A request of more addresses that is sent as it is: counted with this outcome.
    Counted(&'static str),
}

fn grpc_frame(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + message.len());
    out.push(0);
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// The chunks of `body` sent to `path`, or why it is sent as it is.
pub fn plan(path: &str, body: &[u8], addresses: usize) -> Result<Plan, Unsplit> {
    let kind = match path {
        GET_ADDRESS_UTXOS_PATH => Kind::Unary,
        GET_ADDRESS_UTXOS_STREAM_PATH => Kind::Stream,
        _ => return Err(Unsplit::Quiet),
    };
    if addresses == 0 {
        return Err(Unsplit::Quiet);
    }
    let Some(message) = crate::rpc_cache::grpc_message(body) else {
        return Err(Unsplit::Quiet);
    };
    let Ok(arg) = UtxosArg::decode(message) else {
        return Err(Unsplit::Quiet);
    };
    let mut seen = std::collections::HashSet::new();
    let distinct: Vec<&String> = arg
        .addresses
        .iter()
        .filter(|a| seen.insert(a.as_str()))
        .collect();
    if distinct.len() <= addresses {
        return Err(Unsplit::Quiet);
    }
    if arg.encode_to_vec() != message {
        return Err(Unsplit::Counted("unsplit_body"));
    }
    if arg.max_entries != 0 {
        return Err(Unsplit::Counted("unsplit_max_entries"));
    }
    if arg.addresses.len() > addresses.saturating_mul(MAX_CHUNKS) {
        return Err(Unsplit::Counted("unsplit_addresses"));
    }
    // As even as possible: 17 addresses in chunks of 16 are 9 and 8.
    let n = distinct.len().div_ceil(addresses);
    let (base, extra) = (distinct.len() / n, distinct.len() % n);
    let mut chunks = Vec::with_capacity(n);
    let mut at = 0;
    for i in 0..n {
        let len = base + usize::from(i < extra);
        let part = UtxosArg {
            addresses: distinct[at..at + len]
                .iter()
                .map(|a| (*a).clone())
                .collect(),
            start_height: arg.start_height,
            max_entries: 0,
        };
        at += len;
        chunks.push(grpc_frame(&part.encode_to_vec()));
    }
    Ok(Plan { kind, chunks })
}

/// One output of a chunk's answer: its encoded `GetAddressUtxosReply` and what orders it.
#[derive(Clone, Debug)]
pub struct Row {
    pub height: u64,
    pub txid: Vec<u8>,
    pub index: i32,
    pub bytes: Bytes,
}

/// Why chunk answers cannot be merged into the answer of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmergeable {
    /// Not the messages expected (compressed, cut, a field the merge does not know).
    Malformed,
    /// Outputs of different transactions at one height in different chunks, or a chunk not
    /// in height order, or one output twice.
    Order,
}

fn decode_row(bytes: Bytes) -> Result<Row, Unmergeable> {
    let head = ReplyHead::decode(bytes.as_ref()).map_err(|_| Unmergeable::Malformed)?;
    Ok(Row {
        height: head.height,
        txid: head.txid,
        index: head.index,
        bytes,
    })
}

/// The messages of the gRPC body `data`: whole uncompressed frames only.
fn grpc_messages(data: &Bytes) -> Result<Vec<Bytes>, Unmergeable> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        if data.len() - at < 5 || data[at] != 0 {
            return Err(Unmergeable::Malformed);
        }
        let len =
            u32::from_be_bytes([data[at + 1], data[at + 2], data[at + 3], data[at + 4]]) as usize;
        let start = at + 5;
        let end = start.checked_add(len).ok_or(Unmergeable::Malformed)?;
        if end > data.len() {
            return Err(Unmergeable::Malformed);
        }
        out.push(data.slice(start..end));
        at = end;
    }
    Ok(out)
}

fn varint(buf: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *buf.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The rows of one chunk's answer body.
pub fn rows(kind: Kind, data: &Bytes) -> Result<Vec<Row>, Unmergeable> {
    let messages = grpc_messages(data)?;
    match kind {
        Kind::Stream => messages.into_iter().map(decode_row).collect(),
        Kind::Unary => {
            let [list] = <[Bytes; 1]>::try_from(messages).map_err(|_| Unmergeable::Malformed)?;
            let mut out = Vec::new();
            let mut at = 0;
            while at < list.len() {
                // Only field 1 (`addressUtxos`), length-delimited.
                if varint(&list, &mut at) != Some((1 << 3) | 2) {
                    return Err(Unmergeable::Malformed);
                }
                let len = varint(&list, &mut at).ok_or(Unmergeable::Malformed)? as usize;
                let end = at.checked_add(len).ok_or(Unmergeable::Malformed)?;
                if end > list.len() {
                    return Err(Unmergeable::Malformed);
                }
                out.push(decode_row(list.slice(at..end))?);
                at = end;
            }
            Ok(out)
        }
    }
}

/// The rows of the chunks (in request order) as the request's answer orders them: by height;
/// at one height, the rows of one chunk as it ordered them, or the rows of one transaction
/// from several chunks by output index. Anything else at one height is [`Unmergeable::Order`].
pub fn merge(chunks: &[Vec<Row>]) -> Result<Vec<&Row>, Unmergeable> {
    for rows in chunks {
        if rows.windows(2).any(|w| w[0].height > w[1].height) {
            return Err(Unmergeable::Order);
        }
    }
    let mut at = vec![0usize; chunks.len()];
    let mut out = Vec::with_capacity(chunks.iter().map(Vec::len).sum());
    loop {
        let Some(height) = chunks
            .iter()
            .zip(&at)
            .filter_map(|(rows, &i)| rows.get(i).map(|r| r.height))
            .min()
        else {
            return Ok(out);
        };
        let mut runs: Vec<&[Row]> = Vec::new();
        for (rows, i) in chunks.iter().zip(at.iter_mut()) {
            let start = *i;
            while rows.get(*i).is_some_and(|r| r.height == height) {
                *i += 1;
            }
            if *i > start {
                runs.push(&rows[start..*i]);
            }
        }
        if let [run] = runs.as_slice() {
            out.extend(run.iter());
            continue;
        }
        let txid = &runs[0][0].txid;
        if runs.iter().flat_map(|r| r.iter()).any(|r| &r.txid != txid) {
            return Err(Unmergeable::Order);
        }
        let mut one_tx: Vec<&Row> = runs.iter().flat_map(|r| r.iter()).collect();
        one_tx.sort_by_key(|r| r.index);
        if one_tx.windows(2).any(|w| w[0].index == w[1].index) {
            return Err(Unmergeable::Order);
        }
        out.extend(one_tx);
    }
}

/// The calls of a split: the instances for its chunks, and a call to one of them.
pub trait SplitBackend: Send + Sync {
    /// Up to `n` distinct instances for the chunks of a read of `path` with `body`, chosen as
    /// a read of the tip is; empty when the calls cannot be sent to given instances.
    fn instances(&self, path: &str, body: &[u8], n: usize) -> BoxFuture<'static, Vec<SocketAddr>>;

    /// Send `body` to `path` at the instance `addr` only, under the permits of any call, its
    /// head and its whole answer within `end` at the latest.
    fn call_at(
        &self,
        addr: SocketAddr,
        path: String,
        body: Vec<u8>,
        request_id: Option<uuid::Uuid>,
        headers: Vec<(String, String)>,
        end: Instant,
    ) -> BoxFuture<'static, Result<RpcResponse>>;
}

/// The outcome of [`Splitter::run`].
pub enum Split {
    /// The request's answer.
    Answer(Result<RpcResponse>),
    /// Send the request unsplit (the outcome is counted).
    Unsplit,
}

/// A chunk's answer as it came: head, data (unless the chunks' bytes went over the bound),
/// trailers, and how it ended.
struct ChunkAnswer {
    status: u16,
    head: Vec<(String, String)>,
    data: Vec<u8>,
    trailers: Vec<(String, String)>,
    /// The body failed after the head (the stream's error).
    body_error: Option<String>,
}

impl ChunkAnswer {
    fn grpc_status(&self) -> Option<&str> {
        fn find(fields: &[(String, String)]) -> Option<&str> {
            fields
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
                .map(|(_, v)| v.as_str())
        }
        find(&self.trailers).or_else(|| find(&self.head))
    }

    fn ok(&self) -> bool {
        self.status == 200 && self.body_error.is_none() && self.grpc_status() == Some("0")
    }
}

enum Chunk {
    /// Not started: an earlier one failed or the answers went over the bound.
    Skipped,
    /// No answer head: the call's deadline (or the request's) passed.
    Failed(String),
    /// No answer head from the instance (a transport error), or refused by the lightwalletd
    /// concurrency limit: the request is sent as it is ([`unanswered`]).
    Unanswered,
    Answered(ChunkAnswer),
}

/// Whether `e`, the error of a call without a response head, leaves the request to be sent
/// as it is: a transport error (not the deadline), which a call sent as it is retries on
/// another instance, or the lightwalletd concurrency limit, which the one call of the request
/// unsplit may still pass (a split takes several permits).
fn unanswered(e: &anyhow::Error) -> bool {
    let text = e.to_string();
    text.contains(crate::lwd::BUSY)
        || text.contains(crate::lwd::BUSY_HEAVY)
        || e.downcast_ref::<crate::lwd_endpoints::RequestError>()
            .is_some_and(|r| !matches!(r, crate::lwd_endpoints::RequestError::Timeout))
}

/// Read `resp` to its end. Data counts in `total`; once that is over [`BUFFER_MAX_BYTES`],
/// `over` is set and data is no longer kept (the answer is still read to its end).
async fn collect(resp: RpcResponse, total: &AtomicUsize, over: &AtomicBool) -> ChunkAnswer {
    let mut answer = ChunkAnswer {
        status: resp.status,
        head: resp.headers,
        data: Vec::new(),
        trailers: Vec::new(),
        body_error: None,
    };
    let mut body = resp.body;
    while let Some(item) = body.next().await {
        match item {
            Ok(UpFrame::Data(d)) => {
                let now = total.fetch_add(d.len(), Ordering::Relaxed) + d.len();
                if now > BUFFER_MAX_BYTES {
                    over.store(true, Ordering::Relaxed);
                }
                if !over.load(Ordering::Relaxed) {
                    answer.data.extend_from_slice(&d);
                }
            }
            Ok(UpFrame::Trailers(t)) => answer.trailers.extend(t),
            Err(e) => {
                answer.body_error = Some(e.to_string());
                break;
            }
        }
    }
    answer
}

/// The longest wait for a tip check (the tip poll's bound).
pub const TIP_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// The tip `addr` answers `GetLatestBlock` with (height, hash), within [`TIP_CHECK_TIMEOUT`]
/// and `end`; None when it does not.
async fn tip_at(
    backend: &Arc<dyn SplitBackend>,
    addr: SocketAddr,
    end: Instant,
    network: &str,
) -> Option<(u64, Vec<u8>)> {
    let end = end.min(Instant::now() + TIP_CHECK_TIMEOUT);
    let check = async {
        crate::health::record_upstream_calls(network, "GetLatestBlock", 1);
        let resp = backend
            .call_at(
                addr,
                crate::lwd_endpoints::GET_LATEST_BLOCK_PATH.to_string(),
                grpc_frame(&[]),
                None,
                Vec::new(),
                end,
            )
            .await
            .ok()?;
        Some(collect(resp, &AtomicUsize::new(0), &AtomicBool::new(false)).await)
    };
    let answer = tokio::time::timeout(end.saturating_duration_since(Instant::now()), check)
        .await
        .ok()??;
    if !answer.ok() {
        return None;
    }
    let message = crate::rpc_cache::grpc_message(&answer.data)?;
    let id = BlockId::decode(message).ok()?;
    (!id.hash.is_empty()).then_some((id.height, id.hash))
}

/// The split of the requests of one process (its chunk permits are shared).
pub struct Splitter {
    settings: SplitSettings,
    permits: Arc<tokio::sync::Semaphore>,
    network: String,
}

impl Splitter {
    pub fn new(settings: SplitSettings, network: &str) -> Self {
        Self {
            settings,
            permits: Arc::new(tokio::sync::Semaphore::new(settings.max_inflight.max(1))),
            network: network.to_string(),
        }
    }

    /// The chunks of a request to `path` with `body`; None: send it as it is (counted when it
    /// is a request of more addresses than a chunk).
    pub fn plan(&self, path: &str, body: &[u8]) -> Option<Plan> {
        match plan(path, body, self.settings.addresses) {
            Ok(p) => Some(p),
            Err(Unsplit::Quiet) => None,
            Err(Unsplit::Counted(outcome)) => {
                crate::health::record_lwd_utxo_split(&self.network, rpc_of(path), outcome);
                None
            }
        }
    }

    /// Run `plan` for the request to `path` within `end`: its answer, or [`Split::Unsplit`].
    /// Chunk calls beyond the one the caller counts are counted in
    /// `ohttp_upstream_calls_total`, and so is each tip check, when it is attempted (also one
    /// refused for lack of time or permits).
    ///
    /// The caller's future may be dropped: the request path runs it in the task of its shared
    /// call (`singleflight`, spawned and never aborted), so the chunks in flight run to their end
    /// there; dropped anyway, its permits return with it.
    pub async fn run(
        &self,
        backend: Arc<dyn SplitBackend>,
        plan: Plan,
        path: &str,
        request_id: Option<uuid::Uuid>,
        headers: &[(String, String)],
        end: Instant,
    ) -> Split {
        let rpc = rpc_of(path);
        let sent = AtomicUsize::new(0);
        let (outcome, split) = self
            .run_inner(backend, plan, path, request_id, headers, &sent, end)
            .await;
        if let Some(outcome) = outcome {
            crate::health::record_lwd_utxo_split(&self.network, rpc, outcome);
        }
        // The caller counted one call: the one it sends unsplit, or the first chunk.
        let sent = sent.load(Ordering::Relaxed);
        let extra = match split {
            Split::Answer(_) => sent.saturating_sub(1),
            Split::Unsplit => sent,
        };
        crate::health::record_upstream_calls(&self.network, rpc, extra);
        split
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_inner(
        &self,
        backend: Arc<dyn SplitBackend>,
        plan: Plan,
        path: &str,
        request_id: Option<uuid::Uuid>,
        headers: &[(String, String)],
        sent: &AtomicUsize,
        end: Instant,
    ) -> (Option<&'static str>, Split) {
        let want = self.settings.request_inflight.min(plan.chunks.len()).max(2);
        // No instance to send chunks to (no `LWD_ENDPOINTS`, or one address): nothing to count.
        let candidates = backend.instances(path, &plan.chunks[0], want).await;
        if candidates.is_empty() {
            return (None, Split::Unsplit);
        }
        let Some(permits) = (2..=want).rev().find_map(|k| {
            self.permits
                .clone()
                .try_acquire_many_owned(k as u32)
                .ok()
                .map(|p| (p, k))
        }) else {
            return (Some("no_permit"), Split::Unsplit);
        };
        let (_permits, inflight) = permits;
        // As many tip checks as chunk permits: no more calls at once than the permits allow.
        let mut candidates = candidates;
        candidates.truncate(inflight);

        let network = self.network.as_str();
        let tips = futures_util::future::join_all(
            candidates
                .iter()
                .map(|&addr| tip_at(&backend, addr, end, network)),
        )
        .await;
        // The highest tip; at that height, the block most instances name (the first of them
        // on a tie).
        let Some(top) = tips.iter().flatten().map(|(h, _)| *h).max() else {
            return (Some("tip_unknown"), Split::Unsplit);
        };
        let at_top: Vec<&(u64, Vec<u8>)> =
            tips.iter().flatten().filter(|(h, _)| *h == top).collect();
        let Some(tip) = at_top
            .iter()
            .max_by_key(|t| {
                let votes = at_top.iter().filter(|o| **o == **t).count();
                let first = at_top.iter().position(|o| *o == **t).unwrap_or(0);
                (votes, std::cmp::Reverse(first))
            })
            .map(|t| (*t).clone())
        else {
            return (Some("tip_unknown"), Split::Unsplit);
        };
        let instances: Vec<SocketAddr> = candidates
            .iter()
            .zip(&tips)
            .filter(|(_, t)| t.as_ref() == Some(&tip))
            .map(|(a, _)| *a)
            .collect();
        if instances.is_empty() {
            return (Some("tip_unknown"), Split::Unsplit);
        }

        let stop = AtomicBool::new(false);
        let over = AtomicBool::new(false);
        let total = AtomicUsize::new(0);
        let n_chunks = plan.chunks.len();
        let mut chunks: Vec<(usize, Chunk)> =
            futures_util::stream::iter(plan.chunks.into_iter().enumerate())
                .map(|(i, body)| {
                    let addr = instances[i % instances.len()];
                    let backend = backend.clone();
                    let (stop, over, total) = (&stop, &over, &total);
                    async move {
                        if stop.load(Ordering::Relaxed) {
                            return (i, Chunk::Skipped);
                        }
                        if Instant::now() >= end {
                            // The request's deadline passed before this chunk started.
                            stop.store(true, Ordering::Relaxed);
                            return (i, Chunk::Failed("LWD response deadline".to_string()));
                        }
                        sent.fetch_add(1, Ordering::Relaxed);
                        let chunk = match backend
                            .call_at(
                                addr,
                                path.to_string(),
                                body,
                                request_id,
                                headers.to_vec(),
                                end,
                            )
                            .await
                        {
                            Ok(resp) => {
                                let answer = collect(resp, total, over).await;
                                if !answer.ok() {
                                    stop.store(true, Ordering::Relaxed);
                                }
                                Chunk::Answered(answer)
                            }
                            Err(e) => {
                                stop.store(true, Ordering::Relaxed);
                                if unanswered(&e) {
                                    Chunk::Unanswered
                                } else {
                                    Chunk::Failed(e.to_string())
                                }
                            }
                        };
                        if over.load(Ordering::Relaxed) {
                            stop.store(true, Ordering::Relaxed);
                        }
                        (i, chunk)
                    }
                })
                .buffer_unordered(inflight)
                .collect()
                .await;
        chunks.sort_by_key(|(i, _)| *i);
        debug_assert_eq!(chunks.len(), n_chunks);

        // The first failed chunk in request order fails the request; one the instance did not
        // answer at all has the request sent unsplit (with the transport's retry).
        for (_, chunk) in &chunks {
            match chunk {
                Chunk::Unanswered => return (Some("chunk_unanswered"), Split::Unsplit),
                Chunk::Failed(e) => {
                    return (Some("chunk_error"), Split::Answer(Err(anyhow!("{e}"))))
                }
                Chunk::Answered(a) if !a.ok() => {
                    return (Some("chunk_error"), Split::Answer(Ok(failed_answer(a))));
                }
                _ => {}
            }
        }
        if over.load(Ordering::Relaxed) {
            return (Some("oversize"), Split::Unsplit);
        }
        let answers: Vec<ChunkAnswer> = chunks
            .into_iter()
            .filter_map(|(_, c)| match c {
                Chunk::Answered(a) => Some(a),
                _ => None,
            })
            .collect();
        if answers.len() != n_chunks {
            // Not reachable: chunks are skipped only after a failure or the bound.
            return (Some("unmergeable"), Split::Unsplit);
        }

        let after = futures_util::future::join_all(
            instances
                .iter()
                .map(|&addr| tip_at(&backend, addr, end, network)),
        )
        .await;
        if after.iter().any(|t| t.as_ref() != Some(&tip)) {
            return (Some("tip_moved"), Split::Unsplit);
        }

        let mut all_rows = Vec::with_capacity(answers.len());
        let mut answers = answers;
        for a in answers.iter_mut() {
            match rows(plan.kind, &Bytes::from(std::mem::take(&mut a.data))) {
                Ok(r) => all_rows.push(r),
                Err(_) => return (Some("unmergeable"), Split::Unsplit),
            }
        }
        if all_rows.iter().flatten().any(|r| r.height > tip.0) {
            return (Some("tip_moved"), Split::Unsplit);
        }
        let merged = match merge(&all_rows) {
            Ok(m) => m,
            Err(_) => return (Some("unmergeable"), Split::Unsplit),
        };
        if plan.kind == Kind::Unary && merged.len() > UNARY_MAX_ROWS {
            return (Some("oversize"), Split::Unsplit);
        }
        let body = encode(plan.kind, &merged);
        let head: Vec<(String, String)> = answers[0]
            .head
            .iter()
            .filter(|(k, _)| {
                !k.to_ascii_lowercase().starts_with("grpc-status")
                    && !k.eq_ignore_ascii_case("grpc-message")
            })
            .cloned()
            .collect();
        let mut frames: Vec<Result<UpFrame>> =
            body.into_iter().map(|d| Ok(UpFrame::Data(d))).collect();
        frames.push(Ok(UpFrame::Trailers(vec![(
            "grpc-status".to_string(),
            "0".to_string(),
        )])));
        (
            Some("split"),
            Split::Answer(Ok(RpcResponse {
                status: answers[0].status,
                headers: head,
                body: futures_util::stream::iter(frames).boxed(),
                backend_tip: Some(tip.0),
            })),
        )
    }
}

/// The RPC name of `path` (metrics label).
fn rpc_of(path: &str) -> &'static str {
    if path == GET_ADDRESS_UTXOS_STREAM_PATH {
        "GetAddressUtxosStream"
    } else {
        "GetAddressUtxos"
    }
}

/// A failed chunk's answer as the request's: its head and trailers, none of its messages, and
/// the error of its body when it broke.
fn failed_answer(a: &ChunkAnswer) -> RpcResponse {
    let mut frames: Vec<Result<UpFrame>> = Vec::new();
    if !a.trailers.is_empty() {
        frames.push(Ok(UpFrame::Trailers(a.trailers.clone())));
    }
    if let Some(e) = &a.body_error {
        frames.push(Err(anyhow!("{e}")));
    }
    RpcResponse {
        status: a.status,
        headers: a.head.clone(),
        body: futures_util::stream::iter(frames).boxed(),
        backend_tip: None,
    }
}

/// Data frames of at most this many bytes (whole messages; a larger message is one frame).
const FRAME_BYTES: usize = 64 * 1024;

/// The gRPC body of the merged answer: one `GetAddressUtxosReplyList` (unary), or one message
/// per output (stream), in data frames of about [`FRAME_BYTES`].
pub fn encode(kind: Kind, rows: &[&Row]) -> Vec<Bytes> {
    match kind {
        Kind::Unary => {
            let mut list = Vec::new();
            for r in rows {
                prost::encoding::encode_key(
                    1,
                    prost::encoding::WireType::LengthDelimited,
                    &mut list,
                );
                prost::encoding::encode_varint(r.bytes.len() as u64, &mut list);
                list.extend_from_slice(&r.bytes);
            }
            vec![Bytes::from(grpc_frame(&list))]
        }
        Kind::Stream => {
            let mut out = Vec::new();
            let mut frame = Vec::new();
            for r in rows {
                frame.extend_from_slice(&grpc_frame(&r.bytes));
                if frame.len() >= FRAME_BYTES {
                    out.push(Bytes::from(std::mem::take(&mut frame)));
                }
            }
            if !frame.is_empty() {
                out.push(Bytes::from(frame));
            }
            out
        }
    }
}

#[cfg(test)]
#[path = "utxo_split_tests.rs"]
mod tests;

#[cfg(test)]
impl Splitter {
    /// The chunk permits free now.
    pub(crate) fn free_permits(&self) -> usize {
        self.permits.available_permits()
    }

    /// `lwd_utxo_split_max_inflight` as applied.
    pub(crate) fn max_inflight(&self) -> usize {
        self.settings.max_inflight
    }
}
