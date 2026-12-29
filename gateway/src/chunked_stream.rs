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

//! Streaming chunked OHTTP response encoding (draft-ietf-ohai-chunked-ohttp-08 §6.2).
//!
//! The plaintext is an indeterminate-length Binary HTTP response (RFC 9292 §3.2): framing
//! indicator 3, status, header section, content chunks, trailer section, then padding. It is
//! re-sliced into fixed-size AEAD chunks so chunk boundaries do not follow message boundaries:
//!
//! - Every non-final chunk carries exactly `chunk_size` bytes of plaintext, except a stall
//!   flush (next item).
//! - A shorter non-final chunk is emitted only when the upstream stalls: no frame arrives for
//!   `flush` while plaintext is waiting. That trades a little privacy for latency, and it is
//!   the one place where timing and sizes say something about the upstream (a slow
//!   lightwalletd, or a cache miss between two cache hits). `CHUNK_FLUSH_MS` controls it.
//! - The final chunk is padded with zero bytes after the trailer section (RFC 9292 §3.8) up
//!   to `chunk_size`, so without stall flushes the relay sees `N x chunk_size` plus the AEAD
//!   and framing overhead, unless the response is unpadded (`RESPONSE_PADDING`, see
//!   `padding.rs`): then it ends with the trailers.

use crate::hpke::{ResponseContext, ResponseKey, Suite, N_N};
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use rand::TryRng as _;
use std::time::Duration;

const AAD_FINAL: &[u8] = b"final";

/// One frame of an upstream (inner) response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpFrame {
    /// Body bytes. Empty frames are ignored by the encoder.
    Data(Bytes),
    /// Trailer fields, written after the content terminator. Several frames accumulate.
    Trailers(Vec<(String, String)>),
}

/// Seals successive chunks under the chunked-response AEAD key (§6.2): AES-128-GCM for the
/// classic suite, AES-256-GCM for the hybrid one.
pub struct ChunkSealer {
    aead_key: ResponseKey,
    base_nonce: [u8; N_N],
    counter: u64,
}

/// The largest sealed response a client reads: the largest backend body it accepts (256 MiB)
/// plus 1 MiB for the framing (the client's `GATEWAY_MAX_SEALED_RESPONSE_BYTES`).
pub const CLIENT_MAX_SEALED_RESPONSE_BYTES: usize = 268_435_456 + 1024 * 1024;

/// The largest backend body a client accepts: 256 MiB (the client's limit).
pub const MAX_RESPONSE_CONTENT_BYTES: usize = 268_435_456;

/// Room kept for the header and trailer fields and the Binary HTTP framing of a response
/// around its body, in [`max_response_content`].
pub const RESPONSE_FRAMING_ALLOWANCE: usize = 512 * 1024;

/// Room kept for stall flushes in [`max_response_content`], so that a response whose upstream
/// may still send the largest body allowed can flush too (each flush costs one more tag and
/// length prefix on the wire than the same plaintext in full chunks, about 20 bytes). The
/// encoder decides each flush from the room the response has left ([`encode_within`]); a
/// response whose upstream limit is below the cap has room for every flush in practice.
pub const FLUSH_ALLOWANCE: usize = 64 * 1024;

/// The largest backend body relayed at `chunk_size` (`MAX_UPSTREAM_RESPONSE_BYTES` is capped at
/// it): the largest message whose sealed response stays within
/// [`CLIENT_MAX_SEALED_RESPONSE_BYTES`] under both suites (the hybrid one is the longer: its
/// nonce and its spill chunk), less [`RESPONSE_FRAMING_ALLOWANCE`], less [`FLUSH_ALLOWANCE`]
/// and one sealed chunk (the realignment after flushes), and at most
/// [`MAX_RESPONSE_CONTENT_BYTES`]. The same cap for both suites, so no response is accepted
/// under one and refused under the other
/// (`the_largest_response_fits_the_client_limit_in_both_suites`); below 256 MiB only for small
/// chunk sizes, whose per-chunk overhead is larger.
pub fn max_response_content(chunk_size: usize) -> usize {
    let fits = |m: usize| {
        [Suite::X25519, Suite::MlKem1024P384].iter().all(|s| {
            sealed_response_len(*s, chunk_size, m)
                .is_some_and(|len| len <= CLIENT_MAX_SEALED_RESPONSE_BYTES as u64)
        })
    };
    // The longest message that fits, by bisection (the sealed length grows with the message).
    let (mut lo, mut hi) = (0usize, CLIENT_MAX_SEALED_RESPONSE_BYTES);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo.saturating_sub(RESPONSE_FRAMING_ALLOWANCE)
        .saturating_sub(FLUSH_ALLOWANCE)
        .saturating_sub(sealed_chunk_wire_len(chunk_size.max(1)) as usize)
        .min(MAX_RESPONSE_CONTENT_BYTES)
}

/// The most chunks (final chunk included) a response may have: as many as the largest sealed
/// response a client reads holds at the smallest possible chunk (a 1-byte length prefix, 1
/// byte of plaintext and the 16-byte tag), plus the final chunk; the client's cap. The chunk
/// nonce is `aead_nonce XOR counter`, so this keeps the counter far below `2^96`; checked
/// before every seal.
pub const MAX_RESPONSE_CHUNKS: u64 = (CLIENT_MAX_SEALED_RESPONSE_BYTES / 18) as u64 + 1;

impl ChunkSealer {
    /// `response_nonce` must be the suite's `max(Nn, Nk)` bytes (16 classic, 32 hybrid). Since
    /// the hybrid suite, a classic sealer refuses a nonce of any other length than 16 (it used
    /// to derive keys from any): the response on the wire is unchanged, as the gateway always
    /// draws 16 bytes for a classic response.
    pub fn new(response_ctx: &ResponseContext, response_nonce: &[u8]) -> Result<Self> {
        let (aead_key, base_nonce) = response_ctx.derive_response_keys(response_nonce)?;
        Ok(Self {
            aead_key,
            base_nonce,
            counter: 0,
        })
    }

    /// `varint(len) || Seal(chunk)` for a non-final chunk, `varint(0) || Seal(chunk)` with
    /// AAD "final" for the final one. The nonce is `base_nonce XOR counter`.
    pub fn seal(&mut self, plaintext: &[u8], final_chunk: bool) -> Result<Bytes> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};

        if !final_chunk && plaintext.is_empty() {
            return Err(anyhow!("non-final chunk must not be empty"));
        }
        if self.counter >= MAX_RESPONSE_CHUNKS {
            return Err(anyhow!(
                "more than {MAX_RESPONSE_CHUNKS} chunks in one response"
            ));
        }
        if self.counter == u64::MAX {
            return Err(anyhow!("chunk counter overflow"));
        }

        let chunk_nonce = chunk_nonce(&self.base_nonce, self.counter);
        let aad = if final_chunk { AAD_FINAL } else { b"" };
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let nonce = Nonce::from(chunk_nonce);
        let sealed = match &self.aead_key {
            ResponseKey::Aes128(key) => Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("Invalid AEAD key"))?
                .encrypt(&nonce, payload),
            ResponseKey::Aes256(key) => Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("Invalid AEAD key"))?
                .encrypt(&nonce, payload),
        }
        .map_err(|_| anyhow!("AEAD seal failed"))?;
        self.counter += 1;

        let mut out = BytesMut::with_capacity(8 + sealed.len());
        write_varint(&mut out, if final_chunk { 0 } else { sealed.len() as u64 });
        out.extend_from_slice(&sealed);
        Ok(out.freeze())
    }
}

/// `aead_nonce XOR encode(Nn, counter)`: the counter in the low-order bytes.
pub fn chunk_nonce(base_nonce: &[u8; N_N], counter: u64) -> [u8; N_N] {
    let mut nonce = *base_nonce;
    let counter_bytes = counter.to_be_bytes();
    let offset = N_N - counter_bytes.len();
    for (i, b) in counter_bytes.iter().enumerate() {
        nonce[offset + i] ^= b;
    }
    nonce
}

/// A QUIC variable-length integer (RFC 9000 §16).
pub fn write_varint(out: &mut BytesMut, value: u64) {
    match value {
        0..=0x3f => out.extend_from_slice(&[value as u8]),
        0x40..=0x3fff => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => {
            out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes())
        }
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn write_field_section(buf: &mut BytesMut, fields: &[(String, String)]) {
    for (name, value) in fields {
        write_varint(buf, name.len() as u64);
        buf.extend_from_slice(name.as_bytes());
        write_varint(buf, value.len() as u64);
        buf.extend_from_slice(value.as_bytes());
    }
    write_varint(buf, 0);
}

fn io_err(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Seal an inner response as a chunked OHTTP response body.
///
/// The stream yields the wire bytes: the response nonce, then every sealed chunk (length
/// prefix included), the final one last. `status` and `headers` are written before the
/// first upstream frame; `upstream` supplies the body and the trailers. An upstream error
/// ends the stream with an error, which hyper turns into a reset: the client never gets a
/// final chunk, so it knows the response is truncated.
// Library API and tests; the binary seals through `encode_response_stream_padded`.
#[allow(dead_code)]
pub fn encode_response_stream<S>(
    ctx: ResponseContext,
    status: u16,
    headers: Vec<(String, String)>,
    upstream: S,
    chunk_size: usize,
    flush: Duration,
    network: String,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send
where
    S: Stream<Item = Result<UpFrame>> + Send + 'static,
{
    let content_limit = max_response_content(chunk_size);
    encode_response_stream_padded(
        ctx,
        status,
        headers,
        upstream,
        chunk_size,
        flush,
        network,
        true,
        content_limit,
    )
}

/// [`encode_response_stream`], with the final chunk padded to `chunk_size` only when `pad`.
/// `content_limit` is the most body the upstream may send (`MAX_UPSTREAM_RESPONSE_BYTES`, which
/// the forwarding enforces): the encoder keeps room for the rest of it when it decides a stall
/// flush ([`encode_within`]).
#[allow(clippy::too_many_arguments)]
pub fn encode_response_stream_padded<S>(
    ctx: ResponseContext,
    status: u16,
    headers: Vec<(String, String)>,
    upstream: S,
    chunk_size: usize,
    flush: Duration,
    network: String,
    pad: bool,
    content_limit: usize,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send
where
    S: Stream<Item = Result<UpFrame>> + Send + 'static,
{
    encode_within(
        ctx,
        status,
        headers,
        upstream,
        chunk_size,
        flush,
        network,
        pad,
        CLIENT_MAX_SEALED_RESPONSE_BYTES as u64,
        content_limit,
    )
}

/// The wire length of one sealed non-final chunk of `plaintext_len` bytes: its length prefix,
/// the ciphertext and the tag.
fn sealed_chunk_wire_len(plaintext_len: usize) -> u64 {
    let sealed = plaintext_len as u64 + 16;
    sealed + varint_len(sealed)
}

/// The length of the QUIC variable-length integer `value` (RFC 9000 §16).
fn varint_len(value: u64) -> u64 {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// The most the end of a response can take on the wire: a spill chunk and a final chunk, each of
/// `chunk_size`.
fn end_reserve_len(chunk_size: usize) -> u64 {
    sealed_chunk_wire_len(chunk_size) + 1 + chunk_size as u64 + 16
}

/// The most the rest of a response can take on the wire from a chunk boundary on, when `message`
/// bytes more may still come: sealed without a flush as [`sealed_response_len`] models it (full
/// chunks, the spill, the final chunk), and one chunk for the realignment of the chunk
/// boundaries the stall flushes moved.
fn rest_wire_len(suite: Suite, chunk_size: usize, message: u64) -> u64 {
    usize::try_from(message)
        .ok()
        .and_then(|m| sealed_response_len(suite, chunk_size, m))
        .map_or(u64::MAX, |len| {
            (len - suite.response_nonce_len() as u64)
                .saturating_add(sealed_chunk_wire_len(chunk_size))
        })
}

/// The flush gate of [`encode_within`]: whether a stall flush of `flush` wire bytes leaves, in
/// the `room` the response has left, room for the rest (`rest` message bytes the model still
/// allows, `None` once the message is past it: no flush) and for the largest end, which the
/// flushed chunk keeps room for itself (`Emitter::chunk`). For the hybrid suite the rest of an
/// empty message is 16 bytes less than that end (its final chunk is 16 bytes shorter), so both
/// bounds count.
fn flush_fits(room: u64, flush: u64, rest: Option<u64>, suite: Suite, chunk_size: usize) -> bool {
    rest.is_some_and(|rest| {
        flush
            .saturating_add(rest_wire_len(suite, chunk_size, rest).max(end_reserve_len(chunk_size)))
            <= room
    })
}

/// The sealing side of [`encode_within`]: seals chunks and counts their wire bytes against
/// the budget before each is emitted.
struct Emitter<'a> {
    sealer: ChunkSealer,
    /// Bytes of the sealed response emitted so far.
    wire: u64,
    budget: u64,
    network: &'a str,
    kem: &'static str,
}

impl Emitter<'_> {
    /// Whether `more` bytes still fit the budget.
    fn fits(&self, more: u64) -> bool {
        self.wire.saturating_add(more) <= self.budget
    }

    fn over_budget(&self) -> std::io::Error {
        crate::health::record_response_wire_budget_exceeded(self.network, self.kem);
        io_err("the response would exceed the largest a client reads")
    }

    /// `plaintext` sealed as a non-final chunk, if it fits the budget with `reserve` bytes kept
    /// after it.
    fn chunk(
        &mut self,
        plaintext: &[u8],
        kind: &str,
        reserve: u64,
    ) -> Result<Bytes, std::io::Error> {
        let len = sealed_chunk_wire_len(plaintext.len());
        if !self.fits(len.saturating_add(reserve)) {
            return Err(self.over_budget());
        }
        let sealed = self.sealer.seal(plaintext, false).map_err(|e| {
            crate::health::record_encrypt_error();
            io_err(e)
        })?;
        debug_assert_eq!(sealed.len() as u64, len);
        self.wire += sealed.len() as u64;
        crate::health::record_chunk_sent(self.network, kind);
        Ok(sealed)
    }

    /// `plaintext` sealed as the final chunk, if it fits the budget.
    fn last(&mut self, plaintext: &[u8], kind: &str) -> Result<Bytes, std::io::Error> {
        if !self.fits(1 + 16 + plaintext.len() as u64) {
            return Err(self.over_budget());
        }
        let sealed = self.sealer.seal(plaintext, true).map_err(|e| {
            crate::health::record_encrypt_error();
            io_err(e)
        })?;
        self.wire += sealed.len() as u64;
        crate::health::record_chunk_sent(self.network, kind);
        Ok(sealed)
    }
}

/// [`encode_response_stream_padded`] under a wire budget of `wire_budget` bytes: the sealed
/// response (nonce, every chunk with its length prefix and tag, the final chunk) never exceeds
/// it, whatever the upstream's framing (each upstream data frame adds a Binary HTTP length
/// prefix) and however many stall flushes it causes (each adds a length prefix and a tag).
///
/// A stall flush is made whenever the response has room for it: the flushed chunk, then the
/// rest of the message the upstream may still send (what `content_limit` still allows, plus
/// [`RESPONSE_FRAMING_ALLOWANCE`] for the framing and the trailers, less what was written
/// already) sealed in full chunks with its end, and one chunk for the realignment. Only a
/// response without that room waits for the upstream instead of flushing (until a full chunk or
/// the end), so a long trickling stream keeps being delivered as it arrives: the number of
/// flushes is not limited, only their cost (about 20 bytes each) against what is left of the
/// budget. At the default upstream limit that is room for millions of flushes; at the largest
/// limit [`max_response_content`] allows, for those its [`FLUSH_ALLOWANCE`] holds.
///
/// Every chunk is counted before it is emitted. During the upstream body, a chunk is emitted
/// only if the response still has room after it for the largest end it can have (a spill chunk
/// and a final chunk, each of `chunk_size`). After the upstream ended, each remaining chunk must fit what is left. A chunk
/// that does not fit ends the stream with an error and no final chunk, which the client sees
/// as a truncated response (`ohttp_response_wire_budget_exceeded_total`), the same as an
/// upstream that sends more than `MAX_UPSTREAM_RESPONSE_BYTES`. A response whose body is at
/// most [`max_response_content`] and whose upstream frames are not tiny never reaches it.
#[allow(clippy::too_many_arguments)]
fn encode_within<S>(
    ctx: ResponseContext,
    status: u16,
    headers: Vec<(String, String)>,
    upstream: S,
    chunk_size: usize,
    flush: Duration,
    network: String,
    pad: bool,
    wire_budget: u64,
    content_limit: usize,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send
where
    S: Stream<Item = Result<UpFrame>> + Send + 'static,
{
    let chunk_size = chunk_size.max(1);
    // The most message the response may carry: the upstream's limit and the framing around it.
    let permitted = (content_limit as u64).saturating_add(RESPONSE_FRAMING_ALLOWANCE as u64);
    // The most the rest of a response can take on the wire from a chunk boundary on, when
    // `message` bytes more may still come: sealed without a flush as `sealed_response_len`
    // models it (full chunks, the spill, the final chunk), and one chunk for the realignment of
    // the chunk boundaries the stall flushes moved.
    let suite = ctx.suite;
    // The final chunk's padded length: `chunk_size` classic, minus the hybrid suite's longer
    // response nonce otherwise, so that padded responses of both suites are the same length.
    let final_len = final_chunk_len(ctx.suite, chunk_size);
    // The most the end of a response can take: a spill chunk and a final chunk.
    let end_reserve = end_reserve_len(chunk_size);
    async_stream::stream! {
        let nonce_len = ctx.suite.response_nonce_len();
        let mut response_nonce = vec![0u8; nonce_len];
        rand::rngs::SysRng
            .try_fill_bytes(&mut response_nonce)
            .expect("the operating system's random source failed");
        let sealer = match ChunkSealer::new(&ctx, &response_nonce) {
            Ok(s) => s,
            Err(e) => {
                crate::health::record_encrypt_error();
                yield Err(io_err(e));
                return;
            }
        };
        if nonce_len as u64 + end_reserve > wire_budget {
            crate::health::record_response_wire_budget_exceeded(&network, ctx.suite.label());
            yield Err(io_err("the wire budget does not hold the smallest response"));
            return;
        }
        yield Ok(Bytes::from(response_nonce));

        let mut out = Emitter {
            sealer,
            wire: nonce_len as u64,
            budget: wire_budget,
            network: &network,
            kem: ctx.suite.label(),
        };

        let mut buf = BytesMut::with_capacity(chunk_size * 2);
        write_varint(&mut buf, 3);
        write_varint(&mut buf, status as u64);
        write_field_section(&mut buf, &headers);
        // Message bytes written so far (emitted or still in `buf`).
        let mut written = buf.len() as u64;

        let mut upstream = Box::pin(upstream);
        let mut trailers: Vec<(String, String)> = Vec::new();
        let mut upstream_done = false;

        while !upstream_done {
            // Fast path: full chunks only.
            while buf.len() >= chunk_size {
                match out.chunk(&buf.split_to(chunk_size), "full", end_reserve) {
                    Ok(sealed) => yield Ok(sealed),
                    Err(e) => { yield Err(e); return; }
                }
            }

            // Wait for the next frame; with plaintext waiting, give up after `flush` and
            // emit a short chunk (the stall leak documented above), unless the response would
            // then have no room left for the rest the upstream may send and its end.
            // No flush once the message is past what the model allows (framing beyond
            // `RESPONSE_FRAMING_ALLOWANCE`): the room it keeps would no longer cover the rest.
            // The rest is at least the largest end, which the flushed chunk itself keeps room
            // for (`Emitter::chunk`), so a flush the gate allows is never cut there.
            let may_flush = !buf.is_empty()
                && flush_fits(
                    out.budget.saturating_sub(out.wire),
                    sealed_chunk_wire_len(buf.len()),
                    permitted.checked_sub(written),
                    suite,
                    chunk_size,
                );
            let next = if !may_flush {
                upstream.next().await
            } else {
                tokio::select! {
                    frame = upstream.next() => frame,
                    _ = tokio::time::sleep(flush) => {
                        match out.chunk(&buf.split(), "flush", end_reserve) {
                            Ok(sealed) => yield Ok(sealed),
                            Err(e) => { yield Err(e); return; }
                        }
                        continue;
                    }
                }
            };

            match next {
                Some(Ok(UpFrame::Data(data))) => {
                    // A zero-length chunk would be the content terminator.
                    if !data.is_empty() {
                        let before = buf.len();
                        write_varint(&mut buf, data.len() as u64);
                        buf.extend_from_slice(&data);
                        written += (buf.len() - before) as u64;
                    }
                }
                Some(Ok(UpFrame::Trailers(t))) => trailers.extend(t),
                Some(Err(e)) => {
                    yield Err(io_err(e));
                    return;
                }
                None => upstream_done = true,
            }
        }

        // Content terminator, trailer section, then the final chunk (padded to chunk_size
        // unless the response is unpadded).
        write_varint(&mut buf, 0);
        write_field_section(&mut buf, &trailers);
        // From here each chunk must fit what is left, with room for the final chunk.
        let final_wire = 1 + 16 + if pad { final_len } else { chunk_size } as u64;
        while buf.len() > chunk_size {
            match out.chunk(&buf.split_to(chunk_size), "full", final_wire) {
                Ok(sealed) => yield Ok(sealed),
                Err(e) => { yield Err(e); return; }
            }
        }
        if pad {
            // `buf` holds the rest of the encoded, unpadded message (at most `chunk_size`
            // bytes: what the final chunk carries); the spill is decided from its length alone.
            if buf.len() > final_len {
                // Spill: the rest fits a classic final chunk but not this suite's, so the
                // response takes one more whole chunk (padding runs across it), never a final
                // chunk longer than its class.
                crate::health::record_response_class_spill(&network, ctx.suite.label());
                buf.resize(chunk_size + final_len, 0);
                match out.chunk(&buf.split_to(chunk_size), "full", final_wire) {
                    Ok(sealed) => yield Ok(sealed),
                    Err(e) => { yield Err(e); return; }
                }
            }
            buf.resize(final_len, 0);
        }
        match out.last(&buf, if pad { "final" } else { "final_unpadded" }) {
            Ok(sealed) => yield Ok(sealed),
            Err(e) => yield Err(e),
        }
    }
}

/// The plaintext length of a padded final chunk under `suite`: `chunk_size` for the classic
/// suite; for a suite whose response nonce is longer than the classic 16 bytes, `chunk_size`
/// minus the difference, so that the sealed response (nonce, chunks, final chunk) has the same
/// length in both suites. Checked arithmetic: a chunk size too small for the difference (below
/// any accepted `CHUNK_SIZE`) keeps `chunk_size`.
pub fn final_chunk_len(suite: Suite, chunk_size: usize) -> usize {
    let classic = Suite::X25519.response_nonce_len();
    suite
        .response_nonce_len()
        .checked_sub(classic)
        .and_then(|extra| chunk_size.checked_sub(extra))
        .filter(|len| *len > 0)
        .unwrap_or(chunk_size)
}

/// The length on the wire of a padded response whose encoded inner message is `message_len`
/// bytes, sealed under `suite` in chunks of `chunk_size` without a stall flush: the response
/// nonce, every full chunk, the spill chunk if the rest does not fit this suite's final chunk,
/// and the final chunk, each with its length prefix and tag. `None` on overflow. The model of
/// [`encode_response_stream_padded`] the size tests compare against.
pub fn sealed_response_len(suite: Suite, chunk_size: usize, message_len: usize) -> Option<u64> {
    const TAG: u64 = 16;
    let chunk = chunk_size.max(1) as u64;
    let final_len = final_chunk_len(suite, chunk_size) as u64;
    let message = message_len as u64;
    // Full chunks while more than one chunk is left, then the spill if the rest is too long.
    let mut full = message.saturating_sub(1) / chunk;
    let rest = message.checked_sub(full.checked_mul(chunk)?)?;
    if rest > final_len {
        full = full.checked_add(1)?;
    }
    let sealed_chunk = chunk.checked_add(TAG)?;
    let varint = match sealed_chunk {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    };
    (suite.response_nonce_len() as u64)
        .checked_add(full.checked_mul(sealed_chunk.checked_add(varint)?)?)?
        .checked_add(1 + final_len + TAG)
}

/// A collected inner response as an upstream: the body frame (if any), then the trailers (if any).
pub fn collected_upstream(
    body: Vec<u8>,
    trailers: Vec<(String, String)>,
) -> impl Stream<Item = Result<UpFrame>> + Send {
    let mut frames = Vec::with_capacity(2);
    if !body.is_empty() {
        frames.push(Ok(UpFrame::Data(Bytes::from(body))));
    }
    if !trailers.is_empty() {
        frames.push(Ok(UpFrame::Trailers(trailers)));
    }
    futures_util::stream::iter(frames)
}

/// Forward `upstream` while holding `permit` until it ends (or is dropped).
pub fn hold_permit<S>(
    upstream: S,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> impl Stream<Item = Result<UpFrame>> + Send + 'static
where
    S: Stream<Item = Result<UpFrame>> + Send + 'static,
{
    async_stream::stream! {
        let _permit = permit;
        let mut upstream = Box::pin(upstream);
        while let Some(item) = upstream.next().await {
            yield item;
        }
    }
}

/// A header or trailer section: `(name, value)` fields in order.
pub type Fields = Vec<(String, String)>;

/// Split the `grpc-*` fields off a collected response's headers, as the collecting proxy
/// folded them in: `(headers, trailers)`. The order within each part is kept.
pub fn split_grpc_trailers(headers: Fields) -> (Fields, Fields) {
    headers
        .into_iter()
        .partition(|(name, _)| !name.to_ascii_lowercase().starts_with("grpc-"))
}

/// How an upstream stream ended, for the per-request log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndOutcome {
    /// The stream ended cleanly.
    Complete,
    /// The stream yielded an error (the client gets a truncated response).
    Failed(String),
    /// The consumer dropped the stream before it ended (the client went away).
    Dropped,
}

impl std::fmt::Display for EndOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EndOutcome::Complete => f.write_str("complete"),
            EndOutcome::Failed(e) => write!(f, "failed: {e}"),
            EndOutcome::Dropped => f.write_str("dropped"),
        }
    }
}

/// The tally of one upstream stream at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEnd {
    pub bytes: usize,
    pub frames: usize,
    /// The `grpc-status` trailer, when the stream carried one.
    pub grpc_status: Option<String>,
    pub outcome: EndOutcome,
}

/// Forward `upstream` unchanged and, once the returned stream has been polled, call `on_end`
/// exactly once when it ends: cleanly, with an error, or because the consumer dropped it.
/// Dropping it before the first poll does not call `on_end`.
pub fn on_end<S, F>(upstream: S, on_end: F) -> impl Stream<Item = Result<UpFrame>> + Send + 'static
where
    S: Stream<Item = Result<UpFrame>> + Send + 'static,
    F: FnOnce(StreamEnd) + Send + 'static,
{
    struct Guard<F: FnOnce(StreamEnd)> {
        end: StreamEnd,
        on_end: Option<F>,
    }
    impl<F: FnOnce(StreamEnd)> Guard<F> {
        fn finish(&mut self, outcome: EndOutcome) {
            if let Some(f) = self.on_end.take() {
                let mut end = self.end.clone();
                end.outcome = outcome;
                f(end);
            }
        }
    }
    impl<F: FnOnce(StreamEnd)> Drop for Guard<F> {
        fn drop(&mut self) {
            self.finish(EndOutcome::Dropped);
        }
    }

    async_stream::stream! {
        let mut guard = Guard {
            end: StreamEnd {
                bytes: 0,
                frames: 0,
                grpc_status: None,
                outcome: EndOutcome::Dropped,
            },
            on_end: Some(on_end),
        };
        let mut upstream = Box::pin(upstream);
        while let Some(item) = upstream.next().await {
            match &item {
                Ok(UpFrame::Data(d)) => {
                    guard.end.bytes += d.len();
                    guard.end.frames += 1;
                }
                Ok(UpFrame::Trailers(t)) => {
                    if let Some((_, v)) = t.iter().find(|(k, _)| k.eq_ignore_ascii_case("grpc-status")) {
                        guard.end.grpc_status = Some(v.clone());
                    }
                }
                Err(e) => {
                    guard.finish(EndOutcome::Failed(e.to_string()));
                }
            }
            yield item;
        }
        guard.finish(EndOutcome::Complete);
    }
}

fn grpc_status_trailers(code: &str, message: String) -> Vec<(String, String)> {
    vec![
        ("grpc-status".to_string(), code.to_string()),
        ("grpc-message".to_string(), message),
    ]
}

/// A lightwalletd response stream as the Client must receive it (ZIP "Gateway behaviour"
/// rule 7): when the stream ends without a `grpc-status`, `grpc-status: 13` is appended, and an
/// upstream error before any `grpc-status` ends it with `grpc-status: 13` trailers instead of a
/// reset (after one, the stream just ends). `head_has_status`:
/// the response head already carried one (trailers-only response).
pub fn ensure_grpc_status<S>(
    head_has_status: bool,
    upstream: S,
) -> impl Stream<Item = Result<UpFrame>> + Send + 'static
where
    S: Stream<Item = Result<UpFrame>> + Send + 'static,
{
    async_stream::stream! {
        let mut has_status = head_has_status;
        let mut upstream = Box::pin(upstream);
        while let Some(item) = upstream.next().await {
            match item {
                Ok(UpFrame::Trailers(t)) => {
                    if t.iter().any(|(k, _)| k.eq_ignore_ascii_case("grpc-status")) {
                        has_status = true;
                    }
                    yield Ok(UpFrame::Trailers(t));
                }
                Ok(frame) => yield Ok(frame),
                Err(e) => {
                    // The error's text stays in the gateway's log: the Client gets a fixed one.
                    tracing::warn!(error = %e, status_sent = has_status, "lightwalletd stream failed");
                    if !has_status {
                        yield Ok(UpFrame::Trailers(grpc_status_trailers(
                            "13",
                            "upstream stream failed".to_string(),
                        )));
                    }
                    return;
                }
            }
        }
        if !has_status {
            yield Ok(UpFrame::Trailers(grpc_status_trailers(
                "13",
                "lightwalletd closed the stream without grpc-status".to_string(),
            )));
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! A client-side opener for tests: the inverse of [`ChunkSealer`].
    use super::*;

    /// Open the wire bytes of one response (nonce, chunks, final chunk). Returns the
    /// plaintext of every chunk and the plaintext lengths per chunk in order.
    pub fn open_wire(ctx: &ResponseContext, wire: &[u8]) -> (Vec<u8>, Vec<usize>) {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};

        let nonce_len = ctx.suite.response_nonce_len();
        let (response_nonce, mut rest) = wire.split_at(nonce_len);
        let (key, base_nonce) = ctx.derive_response_keys(response_nonce).unwrap();
        let decrypt = |nonce: &[u8], payload: Payload<'_, '_>| match &key {
            ResponseKey::Aes128(k) => Aes128Gcm::new_from_slice(k)
                .unwrap()
                .decrypt(&Nonce::try_from(nonce).unwrap(), payload),
            ResponseKey::Aes256(k) => Aes256Gcm::new_from_slice(k)
                .unwrap()
                .decrypt(&Nonce::try_from(nonce).unwrap(), payload),
        };
        let mut plaintext = Vec::new();
        let mut lengths = Vec::new();
        let mut counter = 0u64;
        loop {
            let (len, tail) = read_varint(rest);
            rest = tail;
            let (sealed, aad, tail) = if len == 0 {
                (rest, &b"final"[..], &[][..])
            } else {
                let (s, t) = rest.split_at(len as usize);
                (s, &b""[..], t)
            };
            let chunk = decrypt(
                &chunk_nonce(&base_nonce, counter),
                Payload { msg: sealed, aad },
            )
            .expect("chunk opens");
            counter += 1;
            lengths.push(chunk.len());
            plaintext.extend_from_slice(&chunk);
            rest = tail;
            if len == 0 {
                break;
            }
        }
        (plaintext, lengths)
    }

    pub fn read_varint(bytes: &[u8]) -> (u64, &[u8]) {
        let first = bytes[0];
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for b in &bytes[1..len] {
            value = (value << 8) | u64::from(*b);
        }
        (value, &bytes[len..])
    }

    /// Parse an indeterminate-length BHTTP response: (status, headers, body, trailers).
    /// Trailing zero padding is accepted; anything else after the trailers fails.
    #[allow(clippy::type_complexity)]
    pub fn parse_indeterminate(
        plaintext: &[u8],
    ) -> (u16, Vec<(String, String)>, Vec<u8>, Vec<(String, String)>) {
        let (framing, mut rest) = read_varint(plaintext);
        assert_eq!(framing, 3);
        let (status, tail) = read_varint(rest);
        rest = tail;
        let section = |rest: &mut &[u8]| {
            let mut fields = Vec::new();
            loop {
                let (n, tail) = read_varint(rest);
                *rest = tail;
                if n == 0 {
                    break;
                }
                let (name, tail) = rest.split_at(n as usize);
                let (v, tail) = read_varint(tail);
                let (value, tail) = tail.split_at(v as usize);
                *rest = tail;
                fields.push((
                    String::from_utf8(name.to_vec()).unwrap(),
                    String::from_utf8(value.to_vec()).unwrap(),
                ));
            }
            fields
        };
        let headers = section(&mut rest);
        let mut body = Vec::new();
        loop {
            let (n, tail) = read_varint(rest);
            rest = tail;
            if n == 0 {
                break;
            }
            let (chunk, tail) = rest.split_at(n as usize);
            body.extend_from_slice(chunk);
            rest = tail;
        }
        let trailers = section(&mut rest);
        assert!(rest.iter().all(|b| *b == 0), "non-zero padding");
        (status as u16, headers, body, trailers)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::hpke::N_K;

    /// AES-GCM tag length.
    const N_T: usize = 16;

    fn ctx() -> ResponseContext {
        ResponseContext {
            suite: Suite::X25519,
            enc: vec![7u8; 32],
            secret: zeroize::Zeroizing::new(vec![9u8; 16]),
        }
    }

    fn hybrid_ctx() -> ResponseContext {
        ResponseContext {
            suite: Suite::MlKem1024P384,
            enc: vec![7u8; 1665],
            secret: zeroize::Zeroizing::new(vec![9u8; 32]),
        }
    }

    fn trailers() -> Vec<(String, String)> {
        vec![
            ("grpc-status".to_string(), "0".to_string()),
            ("grpc-message".to_string(), "".to_string()),
        ]
    }

    /// A slow upstream: `frames` each after `gap`, then the trailers, then end.
    fn slow_upstream(
        frames: Vec<Bytes>,
        gap: Duration,
    ) -> impl Stream<Item = Result<UpFrame>> + Send {
        async_stream::stream! {
            for f in frames {
                tokio::time::sleep(gap).await;
                yield Ok(UpFrame::Data(f));
            }
            yield Ok(UpFrame::Trailers(trailers()));
        }
    }

    #[test]
    fn the_final_chunk_of_the_hybrid_suite_makes_up_for_its_longer_nonce() {
        assert_eq!(final_chunk_len(Suite::X25519, 16384), 16384);
        assert_eq!(final_chunk_len(Suite::MlKem1024P384, 16384), 16384 - 16);
        assert_eq!(final_chunk_len(Suite::MlKem1024P384, 17), 1);
        assert_eq!(
            final_chunk_len(Suite::MlKem1024P384, 16),
            16,
            "too small: no change"
        );
        assert_eq!(final_chunk_len(Suite::MlKem1024P384, 0), 0);
        for chunk_size in [
            crate::config::MIN_CHUNK_SIZE,
            16384,
            crate::config::MAX_CHUNK_SIZE,
        ] {
            assert_eq!(
                Suite::MlKem1024P384.response_nonce_len()
                    + final_chunk_len(Suite::MlKem1024P384, chunk_size),
                Suite::X25519.response_nonce_len() + chunk_size
            );
        }
    }

    /// Padded responses of both suites, every content length around the final chunk's
    /// boundary: the same length on the wire, or exactly one more chunk under the hybrid suite
    /// (the spill, counted); the content always recovered.
    #[tokio::test]
    async fn padded_responses_are_as_long_in_both_suites_except_at_the_spill() {
        let chunk_size = 1024;
        let mut spills = 0;
        for body_len in 900..2200usize {
            let body = vec![0x61u8; body_len];
            let mut lens = Vec::new();
            for context in [ctx(), hybrid_ctx()] {
                let suite = context.suite;
                let wire: Vec<u8> = encode_response_stream_padded(
                    context,
                    200,
                    vec![],
                    collected_upstream(body.clone(), trailers()),
                    chunk_size,
                    Duration::from_secs(3600),
                    "spill-test".to_string(),
                    true,
                    64 << 20,
                )
                .map(|r| r.unwrap())
                .collect::<Vec<Bytes>>()
                .await
                .concat();
                let opener_ctx = if suite == Suite::X25519 {
                    ctx()
                } else {
                    hybrid_ctx()
                };
                let (plaintext, lengths) = open_wire(&opener_ctx, &wire);
                let (_, _, got_body, _) = parse_indeterminate(&plaintext);
                assert_eq!(got_body, body, "{body_len}");
                let (last, rest) = lengths.split_last().unwrap();
                assert!(rest.iter().all(|l| *l == chunk_size));
                assert_eq!(*last, final_chunk_len(suite, chunk_size), "{body_len}");
                lens.push(wire.len());
            }
            if lens[0] != lens[1] {
                assert_eq!(lens[1], lens[0] + 2 + chunk_size + N_T, "{body_len}");
                spills += 1;
            }
        }
        // The window is the 16 bytes below each boundary that fits a classic final chunk.
        assert!(spills >= 16, "{spills}");
    }

    /// The encoded, unpadded inner message of a 200 with `body` and the test trailers.
    fn message_len(body_len: usize) -> usize {
        // framing 3, status 200 (2 bytes), empty header section, the body as one content chunk,
        // the content terminator, then the trailer section.
        let mut trailer_section = BytesMut::new();
        write_field_section(&mut trailer_section, &trailers());
        let mut prefix = BytesMut::new();
        if body_len > 0 {
            write_varint(&mut prefix, body_len as u64);
        }
        1 + 2 + 1 + prefix.len() + body_len + 1 + trailer_section.len()
    }

    /// The body length whose encoded message is exactly `len` bytes, if one is.
    fn body_for_message(len: usize) -> Option<usize> {
        (0..len).find(|b| message_len(*b) == len)
    }

    async fn padded_wire(context: ResponseContext, body_len: usize, chunk_size: usize) -> Vec<u8> {
        encode_response_stream_padded(
            context,
            200,
            vec![],
            collected_upstream(vec![0x61u8; body_len], trailers()),
            chunk_size,
            Duration::from_secs(3600),
            "spill-vectors".to_string(),
            true,
            64 << 20,
        )
        .map(|r| r.unwrap())
        .collect::<Vec<Bytes>>()
        .await
        .concat()
    }

    /// Exact wire vectors at the spill boundaries, both suites, two chunk sizes: the rest of
    /// the message after the last full chunk at `final_len`, `final_len + 1`, `chunk_size` and
    /// `chunk_size + 1` bytes (hybrid `final_len` is `chunk_size - 16`). Each asserts the chunk
    /// plaintext lengths exactly and the wire length against a formula written out here, so a
    /// response that spills when it should not, or by more than one chunk, fails.
    #[tokio::test]
    async fn the_spill_takes_exactly_one_chunk_at_its_boundaries() {
        for chunk_size in [1024usize, 16384] {
            let sealed = |len: usize| {
                let varint = if len + N_T <= 0x3fff { 2 } else { 4 };
                varint + len + N_T
            };
            for (suite, context) in [
                (Suite::X25519, ctx as fn() -> ResponseContext),
                (Suite::MlKem1024P384, hybrid_ctx as fn() -> ResponseContext),
            ] {
                let nonce = suite.response_nonce_len();
                let final_len = final_chunk_len(suite, chunk_size);
                // (message length, expected plaintext lengths of every chunk)
                let cases = [
                    (final_len, vec![final_len]),
                    // Hybrid: the spill. Classic (`final_len` = `chunk_size`): one full chunk
                    // and a 1-byte rest padded to a final chunk.
                    (final_len + 1, vec![chunk_size, final_len]),
                    (
                        chunk_size,
                        if final_len < chunk_size {
                            vec![chunk_size, final_len]
                        } else {
                            vec![chunk_size]
                        },
                    ),
                    (
                        chunk_size + 1,
                        if final_len < chunk_size {
                            vec![chunk_size, final_len]
                        } else {
                            vec![chunk_size, chunk_size]
                        },
                    ),
                    (
                        2 * chunk_size + final_len + 1,
                        if final_len < chunk_size {
                            vec![chunk_size, chunk_size, chunk_size, final_len]
                        } else {
                            vec![chunk_size, chunk_size, chunk_size, chunk_size]
                        },
                    ),
                ];
                for (message, want) in cases {
                    let Some(body_len) = body_for_message(message) else {
                        panic!("no body gives a {message}-byte message");
                    };
                    let wire = padded_wire(context(), body_len, chunk_size).await;
                    let (plaintext, lengths) = open_wire(&context(), &wire);
                    assert_eq!(lengths, want, "{suite:?} {chunk_size} {message}");
                    let (_, _, body, _) = parse_indeterminate(&plaintext);
                    assert_eq!(body.len(), body_len);
                    let (last, full) = want.split_last().unwrap();
                    let expected: usize =
                        nonce + full.iter().map(|l| sealed(*l)).sum::<usize>() + 1 + last + N_T;
                    assert_eq!(wire.len(), expected, "{suite:?} {chunk_size} {message}");
                    assert_eq!(
                        sealed_response_len(suite, chunk_size, message),
                        Some(expected as u64),
                        "{suite:?} {chunk_size} {message}"
                    );
                }
            }
            // Both suites have the same length except where the hybrid one spilled.
            for message in [
                final_chunk_len(Suite::MlKem1024P384, chunk_size),
                chunk_size + 1,
            ] {
                assert_eq!(
                    sealed_response_len(Suite::X25519, chunk_size, message),
                    sealed_response_len(Suite::MlKem1024P384, chunk_size, message)
                );
            }
        }
    }

    /// The largest response (the 256 MiB body cap with 512 KiB of headers and framing) fits the
    /// client's sealed limit in both suites and at every chunk size, the hybrid spill included,
    /// and its chunk count stays far under the counter cap.
    #[test]
    fn the_largest_response_fits_the_client_limit_in_both_suites() {
        for chunk_size in [
            crate::config::MIN_CHUNK_SIZE,
            4096,
            16384,
            crate::config::MAX_CHUNK_SIZE,
        ] {
            let cap = max_response_content(chunk_size);
            assert!(cap <= MAX_RESPONSE_CONTENT_BYTES);
            assert!(
                cap > MAX_RESPONSE_CONTENT_BYTES - 8 * 1024 * 1024,
                "{chunk_size}: {cap}"
            );
            if chunk_size >= 16384 {
                assert_eq!(cap, MAX_RESPONSE_CONTENT_BYTES, "{chunk_size}");
            }
            for suite in [Suite::X25519, Suite::MlKem1024P384] {
                for message in [
                    cap + RESPONSE_FRAMING_ALLOWANCE,
                    cap + RESPONSE_FRAMING_ALLOWANCE - 15,
                ] {
                    let len = sealed_response_len(suite, chunk_size, message).unwrap();
                    assert!(
                        len <= CLIENT_MAX_SEALED_RESPONSE_BYTES as u64,
                        "{suite:?} {chunk_size}: {len}"
                    );
                    assert!(len / (chunk_size as u64) < MAX_RESPONSE_CHUNKS);
                }
            }
        }
        // No overflow anywhere in the model.
        for message in [0, 1, usize::MAX / 2, usize::MAX] {
            let _ = sealed_response_len(Suite::MlKem1024P384, 16384, message);
        }
    }

    /// The sealer refuses a chunk past the counter cap.
    #[test]
    fn the_sealer_stops_at_the_counter_cap() {
        for context in [ctx(), hybrid_ctx()] {
            let nonce = vec![1u8; context.suite.response_nonce_len()];
            let mut sealer = ChunkSealer::new(&context, &nonce).unwrap();
            sealer.counter = MAX_RESPONSE_CHUNKS - 1;
            sealer.seal(b"last", true).unwrap();
            assert!(sealer.seal(b"one more", true).is_err());
            assert!(sealer.seal(b"one more", false).is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fixed_size_chunks_and_padding() {
        let chunk_size = 1024;
        let body: Vec<Bytes> = (0..10u8).map(|i| Bytes::from(vec![i; 700])).collect();
        let expected_body: Vec<u8> = body.iter().flat_map(|b| b.to_vec()).collect();
        // Frames arrive every 5 ms, well inside the 50 ms flush: no stall flush happens.
        let upstream = slow_upstream(body, Duration::from_millis(5));
        let headers = vec![("content-type".to_string(), "application/grpc".to_string())];
        let wire: Vec<Bytes> = encode_response_stream(
            ctx(),
            200,
            headers.clone(),
            upstream,
            chunk_size,
            Duration::from_millis(50),
            "test".to_string(),
        )
        .map(|r| r.unwrap())
        .collect()
        .await;

        // Item 0 is the nonce; every non-final sealed chunk on the wire has the same length.
        assert_eq!(wire[0].len(), N_N.max(N_K));
        let sealed_lens: Vec<usize> = wire[1..].iter().map(|b| b.len()).collect();
        assert!(sealed_lens.len() >= 7, "{sealed_lens:?}");
        let non_final = &sealed_lens[..sealed_lens.len() - 1];
        assert!(
            non_final.iter().all(|l| *l == non_final[0]),
            "{sealed_lens:?}"
        );
        // The final chunk has a 1-byte length prefix (0) instead of 2 bytes for 1040.
        assert_eq!(*sealed_lens.last().unwrap(), 1 + chunk_size + N_T);

        let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
        let (plaintext, lengths) = open_wire(&ctx(), &flat);
        assert!(lengths.iter().all(|l| *l == chunk_size), "{lengths:?}");
        let (status, got_headers, got_body, got_trailers) = parse_indeterminate(&plaintext);
        assert_eq!(status, 200);
        assert_eq!(got_headers, headers);
        assert_eq!(got_body, expected_body);
        assert_eq!(got_trailers, trailers());
    }

    #[tokio::test(start_paused = true)]
    async fn first_chunk_leaves_before_upstream_ends() {
        let chunk_size = 512;
        // Two 2000-byte frames 10 s apart: the first frame alone fills three full chunks.
        let upstream = slow_upstream(
            vec![Bytes::from(vec![1u8; 2000]), Bytes::from(vec![2u8; 2000])],
            Duration::from_secs(10),
        );
        let mut stream = Box::pin(encode_response_stream(
            ctx(),
            200,
            vec![],
            upstream,
            chunk_size,
            Duration::from_millis(50),
            "test".to_string(),
        ));
        let started = tokio::time::Instant::now();
        let _nonce = stream.next().await.unwrap().unwrap();
        // The header bytes stall for 50 ms and leave as a short chunk (the documented leak).
        let first = stream.next().await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(first.len() < 2 + chunk_size + N_T);
        // The first full chunk leaves with the first frame, at 10 s, not with the end at 20 s.
        let second = stream.next().await.unwrap().unwrap();
        assert_eq!(second.len(), 2 + chunk_size + N_T);
        assert!(started.elapsed() >= Duration::from_secs(10));
        assert!(started.elapsed() < Duration::from_secs(11));
        let rest: Vec<Bytes> = stream.map(|r| r.unwrap()).collect().await;
        assert!(started.elapsed() >= Duration::from_secs(20));
        assert!(!rest.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn stall_flushes_a_short_chunk_and_the_rest_stays_fixed() {
        let chunk_size = 1024;
        // One small frame, then a 1 s stall, then a big one.
        let upstream = slow_upstream(
            vec![Bytes::from(vec![1u8; 100]), Bytes::from(vec![2u8; 3000])],
            Duration::from_secs(1),
        );
        let wire: Vec<Bytes> = encode_response_stream(
            ctx(),
            200,
            vec![],
            upstream,
            chunk_size,
            Duration::from_millis(50),
            "test".to_string(),
        )
        .map(|r| r.unwrap())
        .collect()
        .await;
        let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
        let (plaintext, lengths) = open_wire(&ctx(), &flat);
        // Two short chunks (headers alone, then the 100-byte frame), full chunks after.
        assert!(lengths[0] < chunk_size);
        assert!(lengths[1] < chunk_size);
        assert!(lengths[2..].iter().all(|l| *l == chunk_size), "{lengths:?}");
        let (_, _, body, _) = parse_indeterminate(&plaintext);
        assert_eq!(body.len(), 3100);
    }

    /// The chunks of a stream until its end or its first error: (wire bytes, ended with an
    /// error).
    async fn drain(
        stream: impl Stream<Item = Result<Bytes, std::io::Error>> + Send,
    ) -> (Vec<u8>, bool) {
        let mut stream = Box::pin(stream);
        let mut wire = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(b) => wire.extend_from_slice(&b),
                Err(_) => return (wire, true),
            }
        }
        (wire, false)
    }

    /// Many tiny upstream frames (each adds a Binary HTTP length prefix: twice the body here)
    /// against a wire budget sized for the body in one frame: the encoder stops before the
    /// chunk that would cross the budget, never emits more than the budget, and sends no final
    /// chunk; the same body in one frame fits. Both suites.
    #[tokio::test]
    async fn fragmented_upstream_frames_never_cross_the_wire_budget() {
        let chunk_size = 1024;
        let body_len = 64 * 1024;
        for context in [ctx as fn() -> ResponseContext, hybrid_ctx] {
            let suite = context().suite;
            let budget = sealed_response_len(suite, chunk_size, message_len(body_len)).unwrap()
                + 2 * sealed_chunk_wire_len(chunk_size);
            let tiny = futures_util::stream::iter(
                (0..body_len).map(|_| Ok(UpFrame::Data(Bytes::from_static(b"a")))),
            )
            .chain(futures_util::stream::iter([Ok(UpFrame::Trailers(
                trailers(),
            ))]));
            let (wire, failed) = drain(encode_within(
                context(),
                200,
                vec![],
                tiny,
                chunk_size,
                Duration::from_secs(3600),
                "wire-budget-test".to_string(),
                true,
                budget,
                body_len,
            ))
            .await;
            assert!(failed, "the fragmented response is cut");
            assert!(wire.len() as u64 <= budget, "{} > {budget}", wire.len());
            assert!(
                wire.len() as u64 + 4 * sealed_chunk_wire_len(chunk_size) > budget,
                "it stopped at the budget, not before"
            );
            // The same body in one frame fits and opens.
            let (wire, failed) = drain(encode_within(
                context(),
                200,
                vec![],
                collected_upstream(vec![0x61; body_len], trailers()),
                chunk_size,
                Duration::from_secs(3600),
                "wire-budget-test".to_string(),
                true,
                budget,
                body_len,
            ))
            .await;
            assert!(!failed);
            assert!(wire.len() as u64 <= budget);
            let (plaintext, _) = open_wire(&context(), &wire);
            assert_eq!(parse_indeterminate(&plaintext).2.len(), body_len);
        }
    }

    /// A long trickling stream keeps being delivered: an upstream that stalls after each of
    /// 5000 tiny frames (more flushes than any fixed allowance of the old model held) is flushed
    /// at every stall when the response has room for the rest of what its upstream may send,
    /// and completes and opens. Under a budget with little room beyond that rest, flushes stop
    /// once the room is spent (the encoder waits for full chunks), and the response still
    /// completes within the budget. Both suites.
    #[tokio::test(start_paused = true)]
    async fn a_long_trickling_stream_keeps_being_flushed_while_there_is_room() {
        let chunk_size = 1024;
        let frames = 5000;
        let frame = 4;
        let upstream = || {
            slow_upstream(
                (0..frames)
                    .map(|_| Bytes::from(vec![0x62u8; frame]))
                    .collect(),
                Duration::from_millis(100),
            )
        };
        let content_limit = frames * frame;
        let short_chunks = |lengths: &[usize]| {
            lengths[..lengths.len() - 1]
                .iter()
                .filter(|l| **l < chunk_size)
                .count()
        };
        for context in [ctx as fn() -> ResponseContext, hybrid_ctx] {
            let suite = context().suite;
            // The client's limit, the gateway's default upstream limit.
            let (wire, failed) = drain(encode_within(
                context(),
                200,
                vec![],
                upstream(),
                chunk_size,
                Duration::from_millis(50),
                "flush-room-test".to_string(),
                true,
                CLIENT_MAX_SEALED_RESPONSE_BYTES as u64,
                64 << 20,
            ))
            .await;
            assert!(!failed, "the response completes");
            let (plaintext, lengths) = open_wire(&context(), &wire);
            assert_eq!(parse_indeterminate(&plaintext).2.len(), frames * frame);
            assert!(
                short_chunks(&lengths) >= frames - 1,
                "every stall flushed: {}",
                short_chunks(&lengths)
            );

            // Room for the most the upstream may send without a flush, the realignment, and
            // about 200 flushes more.
            let budget = sealed_response_len(
                suite,
                chunk_size,
                content_limit + RESPONSE_FRAMING_ALLOWANCE,
            )
            .unwrap()
                + sealed_chunk_wire_len(chunk_size)
                + 200 * 20;
            let (wire, failed) = drain(encode_within(
                context(),
                200,
                vec![],
                upstream(),
                chunk_size,
                Duration::from_millis(50),
                "flush-room-test".to_string(),
                true,
                budget,
                content_limit,
            ))
            .await;
            assert!(!failed, "the response completes");
            assert!(wire.len() as u64 <= budget, "{} > {budget}", wire.len());
            let (plaintext, lengths) = open_wire(&context(), &wire);
            assert_eq!(parse_indeterminate(&plaintext).2.len(), frames * frame);
            let short = short_chunks(&lengths);
            assert!(
                (100..frames / 2).contains(&short),
                "flushes until the room is spent: {short}"
            );
        }
    }

    /// An upstream of `frames` frames of `frame` bytes, each after `gap`, then `trailers`.
    fn stalling_upstream(
        frames: usize,
        frame: usize,
        gap: Duration,
        trailers: Vec<(String, String)>,
    ) -> impl Stream<Item = Result<UpFrame>> + Send {
        async_stream::stream! {
            for i in 0..frames {
                tokio::time::sleep(gap).await;
                yield Ok(UpFrame::Data(Bytes::from(vec![i as u8; frame])));
            }
            yield Ok(UpFrame::Trailers(trailers));
        }
    }

    fn short_chunks(lengths: &[usize], chunk_size: usize) -> usize {
        lengths[..lengths.len() - 1]
            .iter()
            .filter(|l| **l < chunk_size)
            .count()
    }

    /// Stall flushes padded and unpadded, with trailers longer than three chunks, in both
    /// suites, and at the largest chunk size with the upstream limit at
    /// [`max_response_content`]: every stall is flushed, and the response completes with its
    /// body and trailers intact (a flush the gate allows always leaves room for the largest end).
    #[tokio::test(start_paused = true)]
    async fn stall_flushes_with_large_trailers_unpadded_and_at_the_largest_chunk() {
        let big = vec![("grpc-message".to_string(), "t".repeat(3 * 1024 + 7))];
        for context in [ctx as fn() -> ResponseContext, hybrid_ctx] {
            for (chunk_size, pad, limit) in [
                (1024, true, 64 << 20),
                (1024, false, 64 << 20),
                (
                    crate::config::MAX_CHUNK_SIZE,
                    true,
                    max_response_content(crate::config::MAX_CHUNK_SIZE),
                ),
                (
                    crate::config::MAX_CHUNK_SIZE,
                    false,
                    max_response_content(crate::config::MAX_CHUNK_SIZE),
                ),
            ] {
                let frames = 40;
                let (wire, failed) = drain(encode_within(
                    context(),
                    200,
                    vec![],
                    stalling_upstream(frames, 7, Duration::from_millis(100), big.clone()),
                    chunk_size,
                    Duration::from_millis(50),
                    "flush-edge-test".to_string(),
                    pad,
                    CLIENT_MAX_SEALED_RESPONSE_BYTES as u64,
                    limit,
                ))
                .await;
                assert!(!failed, "{chunk_size} {pad}: the response completes");
                let (plaintext, lengths) = open_wire(&context(), &wire);
                let (_, _, body, got_trailers) = parse_indeterminate(&plaintext);
                assert_eq!(body.len(), frames * 7);
                assert_eq!(got_trailers, big);
                assert!(
                    short_chunks(&lengths, chunk_size) >= frames - 1,
                    "{chunk_size} {pad}: every stall flushed: {}",
                    short_chunks(&lengths, chunk_size)
                );
            }
        }
    }

    /// The flush gate at the edge of the budget, hybrid suite: with no rest left, the rest is
    /// 16 bytes less than the end the flushed chunk must keep room for, so a flush with room for
    /// the rest but not for that end is refused (it would cut the response); with room for the
    /// end it is made; past the model, never.
    #[test]
    fn the_flush_gate_keeps_room_for_the_largest_end() {
        let chunk_size = 1024;
        let suite = Suite::MlKem1024P384;
        let flush = sealed_chunk_wire_len(7);
        let end = end_reserve_len(chunk_size);
        assert_eq!(rest_wire_len(suite, chunk_size, 0) + 16, end);
        assert_eq!(rest_wire_len(Suite::X25519, chunk_size, 0), end);
        for room in [flush + end - 16, flush + end - 1] {
            assert!(
                !flush_fits(room, flush, Some(0), suite, chunk_size),
                "room for the rest only: {room}"
            );
        }
        assert!(flush_fits(flush + end, flush, Some(0), suite, chunk_size));
        assert!(!flush_fits(u64::MAX, flush, None, suite, chunk_size));
        // With a rest, the rest bounds it.
        let rest = 10_000u64;
        let need = flush + rest_wire_len(suite, chunk_size, rest);
        assert!(flush_fits(need, flush, Some(rest), suite, chunk_size));
        assert!(!flush_fits(need - 1, flush, Some(rest), suite, chunk_size));
    }

    /// Once the message is past what the model allows (an upstream limit of nothing, so only
    /// the framing allowance: here 600 frames of 1 KiB after a 512 KiB allowance), no stall is
    /// flushed any more: the encoder waits for full chunks. The response still completes.
    #[tokio::test(start_paused = true)]
    async fn no_flush_once_the_message_is_past_the_model() {
        let chunk_size = 16384;
        let frames = 600;
        for context in [ctx as fn() -> ResponseContext, hybrid_ctx] {
            let (wire, failed) = drain(encode_within(
                context(),
                200,
                vec![],
                stalling_upstream(frames, 1024, Duration::from_millis(100), trailers()),
                chunk_size,
                Duration::from_millis(50),
                "flush-model-test".to_string(),
                true,
                CLIENT_MAX_SEALED_RESPONSE_BYTES as u64,
                0,
            ))
            .await;
            assert!(!failed);
            let (plaintext, lengths) = open_wire(&context(), &wire);
            assert_eq!(parse_indeterminate(&plaintext).2.len(), frames * 1024);
            let short = short_chunks(&lengths, chunk_size);
            // About 510 frames (1027 bytes each with their prefix) fit the allowance.
            assert!((400..540).contains(&short), "{short} flushes");
        }
    }

    /// The streaming encoder at the real client limit: the largest body
    /// [`max_response_content`] allows, sent as frames of 16 KiB (the shape of a large gRPC
    /// response), fits [`CLIENT_MAX_SEALED_RESPONSE_BYTES`] under both suites with the frames'
    /// own length prefixes counted (the model's allowance covers them).
    #[test]
    fn the_framing_allowance_covers_frames_of_16_kib_at_the_cap() {
        for chunk_size in [1024usize, 16384, crate::config::MAX_CHUNK_SIZE] {
            let cap = max_response_content(chunk_size);
            let frames = cap.div_ceil(16384);
            // Each frame's length prefix is 4 bytes at 16 KiB; headers and trailers of 64 KiB.
            let message = cap + 4 * frames + 64 * 1024;
            for suite in [Suite::X25519, Suite::MlKem1024P384] {
                let len = sealed_response_len(suite, chunk_size, message).unwrap();
                assert!(
                    len <= CLIENT_MAX_SEALED_RESPONSE_BYTES as u64,
                    "{chunk_size} {suite:?}: {len}"
                );
            }
        }
    }

    #[tokio::test]
    async fn small_body_is_one_padded_final_chunk() {
        let wire: Vec<Bytes> = encode_response_stream(
            ctx(),
            403,
            vec![("content-type".to_string(), "text/plain".to_string())],
            collected_upstream(b"policy denied".to_vec(), vec![]),
            2048,
            Duration::from_millis(50),
            "test".to_string(),
        )
        .map(|r| r.unwrap())
        .collect()
        .await;
        assert_eq!(wire.len(), 2);
        let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
        let (plaintext, lengths) = open_wire(&ctx(), &flat);
        assert_eq!(lengths, vec![2048]);
        let (status, _, body, trailers) = parse_indeterminate(&plaintext);
        assert_eq!(status, 403);
        assert_eq!(body, b"policy denied");
        assert!(trailers.is_empty());
    }

    #[tokio::test]
    async fn unpadded_final_chunk_ends_with_the_trailers() {
        let wire: Vec<Bytes> = encode_response_stream_padded(
            ctx(),
            200,
            vec![("content-type".to_string(), "application/grpc".to_string())],
            collected_upstream(
                b"tip".to_vec(),
                vec![("grpc-status".to_string(), "0".to_string())],
            ),
            2048,
            Duration::from_millis(50),
            "test".to_string(),
            false,
            64 << 20,
        )
        .map(|r| r.unwrap())
        .collect()
        .await;
        assert_eq!(wire.len(), 2);
        let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
        let (plaintext, lengths) = open_wire(&ctx(), &flat);
        assert_eq!(lengths, vec![plaintext.len()]);
        assert!(plaintext.len() < 100, "unpadded: {} bytes", plaintext.len());
        let (status, _, body, trailers) = parse_indeterminate(&plaintext);
        assert_eq!(status, 200);
        assert_eq!(body, b"tip");
        assert_eq!(trailers, vec![("grpc-status".to_string(), "0".to_string())]);
    }

    #[tokio::test]
    async fn unpadded_keeps_full_non_final_chunks() {
        let wire: Vec<Bytes> = encode_response_stream_padded(
            ctx(),
            200,
            vec![],
            collected_upstream(vec![7u8; 5000], vec![]),
            2048,
            Duration::from_millis(50),
            "test".to_string(),
            false,
            64 << 20,
        )
        .map(|r| r.unwrap())
        .collect()
        .await;
        let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
        let (plaintext, lengths) = open_wire(&ctx(), &flat);
        assert_eq!(&lengths[..2], &[2048, 2048]);
        assert!(lengths[2] < 2048);
        let (_, _, body, _) = parse_indeterminate(&plaintext);
        assert_eq!(body, vec![7u8; 5000]);
    }

    #[tokio::test]
    async fn trailers_longer_than_a_chunk_are_not_duplicated() {
        let big = "x".repeat(3000);
        let upstream = collected_upstream(
            b"abc".to_vec(),
            vec![("grpc-message".to_string(), big.clone())],
        );
        let wire: Vec<Bytes> = encode_response_stream(
            ctx(),
            200,
            vec![],
            upstream,
            1024,
            Duration::from_millis(50),
            "test".to_string(),
        )
        .map(|r| r.unwrap())
        .collect()
        .await;
        let flat: Vec<u8> = wire.iter().flat_map(|b| b.to_vec()).collect();
        let (plaintext, lengths) = open_wire(&ctx(), &flat);
        assert!(lengths.iter().all(|l| *l == 1024), "{lengths:?}");
        let (_, _, body, trailers) = parse_indeterminate(&plaintext);
        assert_eq!(body, b"abc");
        assert_eq!(trailers, vec![("grpc-message".to_string(), big)]);
    }

    #[tokio::test]
    async fn upstream_error_ends_the_stream_without_a_final_chunk() {
        let upstream = async_stream::stream! {
            yield Ok(UpFrame::Data(Bytes::from(vec![1u8; 10])));
            yield Err(anyhow!("boom"));
        };
        let items: Vec<Result<Bytes, std::io::Error>> = encode_response_stream(
            ctx(),
            200,
            vec![],
            upstream,
            1024,
            Duration::from_millis(50),
            "test".to_string(),
        )
        .collect()
        .await;
        assert!(items.last().unwrap().is_err());
        // Only the nonce was emitted before the error.
        assert_eq!(items.len(), 2);
    }

    async fn frames(s: impl Stream<Item = Result<UpFrame>> + Send + 'static) -> Vec<UpFrame> {
        s.map(|r| r.unwrap()).collect().await
    }

    #[tokio::test]
    async fn ensure_grpc_status_appends_13_when_the_stream_ends_without_one() {
        let upstream =
            futures_util::stream::iter(vec![Ok(UpFrame::Data(Bytes::from_static(b"x")))]);
        let out = frames(ensure_grpc_status(false, upstream)).await;
        assert_eq!(out[0], UpFrame::Data(Bytes::from_static(b"x")));
        let UpFrame::Trailers(t) = &out[1] else {
            panic!("{out:?}")
        };
        assert_eq!(t[0], ("grpc-status".to_string(), "13".to_string()));
        assert_eq!(t[1].0, "grpc-message");
        assert_eq!(out.len(), 2);
    }

    #[tokio::test]
    async fn ensure_grpc_status_turns_an_upstream_error_into_13_trailers() {
        let upstream = async_stream::stream! {
            yield Ok(UpFrame::Data(Bytes::from(vec![1u8; 10])));
            yield Err(anyhow!("connect 10.1.2.3:9067 /srv/lwd: cut"));
            yield Ok(UpFrame::Data(Bytes::from(vec![2u8; 10])));
        };
        let out = frames(ensure_grpc_status(false, upstream)).await;
        assert_eq!(out.len(), 2, "nothing after the error: {out:?}");
        let UpFrame::Trailers(t) = &out[1] else {
            panic!("{out:?}")
        };
        assert_eq!(t[0], ("grpc-status".to_string(), "13".to_string()));
        // A fixed text: the upstream error's own stays in the gateway's log.
        assert_eq!(
            t[1],
            (
                "grpc-message".to_string(),
                "upstream stream failed".to_string()
            )
        );
    }

    #[tokio::test]
    async fn ensure_grpc_status_keeps_an_upstream_status() {
        let ok = vec![("grpc-status".to_string(), "0".to_string())];
        let upstream = futures_util::stream::iter(vec![
            Ok(UpFrame::Data(Bytes::from_static(b"x"))),
            Ok(UpFrame::Trailers(ok.clone())),
        ]);
        let out = frames(ensure_grpc_status(false, upstream)).await;
        assert_eq!(
            out,
            vec![
                UpFrame::Data(Bytes::from_static(b"x")),
                UpFrame::Trailers(ok)
            ]
        );
        // Trailers-only: the head carried the status, nothing is appended.
        let empty = futures_util::stream::iter(Vec::<Result<UpFrame>>::new());
        let out = frames(ensure_grpc_status(true, empty)).await;
        assert!(out.is_empty());
    }

    #[test]
    fn split_grpc_trailers_keeps_order_within_each_part() {
        let headers = vec![
            ("content-type".to_string(), "application/grpc".to_string()),
            ("grpc-status".to_string(), "0".to_string()),
            ("date".to_string(), "x".to_string()),
            ("Grpc-Message".to_string(), "ok".to_string()),
        ];
        let (headers, trailers) = split_grpc_trailers(headers);
        assert_eq!(
            headers,
            vec![
                ("content-type".to_string(), "application/grpc".to_string()),
                ("date".to_string(), "x".to_string()),
            ]
        );
        assert_eq!(
            trailers,
            vec![
                ("grpc-status".to_string(), "0".to_string()),
                ("Grpc-Message".to_string(), "ok".to_string()),
            ]
        );
    }

    /// A collected response with a body carries its status in the trailer section on the
    /// wire, where a client that streams the response expects it (gRPC Trailers-Only is for
    /// empty bodies). Regression: cache hits used to answer with a header-carried status.
    #[tokio::test]
    async fn a_collected_body_puts_grpc_status_in_the_trailer_section() {
        let (headers, trailers) = split_grpc_trailers(vec![
            ("content-type".to_string(), "application/grpc".to_string()),
            ("grpc-status".to_string(), "0".to_string()),
        ]);
        let wire: Vec<Bytes> = encode_response_stream(
            ctx(),
            200,
            headers,
            collected_upstream(b"body".to_vec(), trailers),
            64,
            Duration::from_millis(10),
            "test".into(),
        )
        .map(|r| r.expect("chunk"))
        .collect()
        .await;
        let wire: Vec<u8> = wire.concat();
        let (plaintext, _) = open_wire(&ctx(), &wire);
        // After the body: content terminator (0), then the trailer section with grpc-status.
        let body_end = plaintext
            .windows(4)
            .position(|w| w == b"body")
            .expect("body")
            + 4;
        let tail = &plaintext[body_end..];
        assert_eq!(tail[0], 0, "content terminator");
        assert_eq!(
            &tail[1..1 + 1 + 11],
            &[11, b'g', b'r', b'p', b'c', b'-', b's', b't', b'a', b't', b'u', b's'][..]
        );
        // And the header section does not carry it.
        let head = &plaintext[..body_end];
        assert!(!head.windows(11).any(|w| w == b"grpc-status"));
    }

    #[tokio::test]
    async fn on_end_reports_bytes_frames_status_and_outcome() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<StreamEnd>::new()));

        let s = seen.clone();
        let items: Vec<Result<UpFrame>> = on_end(
            futures_util::stream::iter(vec![
                Ok(UpFrame::Data(Bytes::from_static(b"abc"))),
                Ok(UpFrame::Data(Bytes::from_static(b"de"))),
                Ok(UpFrame::Trailers(vec![("grpc-status".into(), "0".into())])),
            ]),
            move |end| s.lock().unwrap().push(end),
        )
        .collect()
        .await;
        assert_eq!(items.len(), 3);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[StreamEnd {
                bytes: 5,
                frames: 2,
                grpc_status: Some("0".into()),
                outcome: EndOutcome::Complete,
            }]
        );

        let s = seen.clone();
        let failing = async_stream::stream! {
            yield Ok(UpFrame::Data(Bytes::from_static(b"x")));
            yield Err(anyhow!("cut"));
        };
        let _: Vec<Result<UpFrame>> = on_end(failing, move |end| s.lock().unwrap().push(end))
            .collect()
            .await;
        assert_eq!(seen.lock().unwrap().len(), 2, "reported once");
        assert_eq!(
            seen.lock().unwrap()[1].outcome,
            EndOutcome::Failed("cut".into())
        );

        let s = seen.clone();
        let mut dropped = Box::pin(on_end(
            futures_util::stream::iter(vec![
                Ok(UpFrame::Data(Bytes::from_static(b"1"))),
                Ok(UpFrame::Data(Bytes::from_static(b"2"))),
            ]),
            move |end| s.lock().unwrap().push(end),
        ));
        let _ = dropped.next().await;
        drop(dropped);
        assert_eq!(seen.lock().unwrap().len(), 3);
        assert_eq!(seen.lock().unwrap()[2].outcome, EndOutcome::Dropped);
        assert_eq!(seen.lock().unwrap()[2].bytes, 1);
    }

    #[test]
    fn varint_encoding() {
        let mut buf = BytesMut::new();
        write_varint(&mut buf, 0);
        assert_eq!(&buf[..], &[0x00]);
        buf.clear();
        write_varint(&mut buf, 63);
        assert_eq!(&buf[..], &[0x3f]);
        buf.clear();
        write_varint(&mut buf, 64);
        assert_eq!(&buf[..], &[0x40, 0x40]);
        buf.clear();
        write_varint(&mut buf, 16384);
        assert_eq!(&buf[..], &[0x80, 0x00, 0x40, 0x00]);
    }
}
