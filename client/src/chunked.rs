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

//! Chunked OHTTP (draft-ietf-ohai-chunked-ohttp-08) — client-side encapsulation and decapsulation.
//!
//! Requests are sent as chunked messages (single chunk + final chunk). Responses are opened
//! chunk by chunk as the bytes arrive ([`ChunkedResponseDecoder`]): the inner message is an
//! indeterminate-length Binary HTTP response (RFC 9292 §3.2), so its status and headers, then
//! every body chunk, then the trailers come out as [`ResponseEvent`]s before the response has
//! ended. The gateway pads the final chunk with zero bytes (RFC 9292 §3.8); the decoder
//! accepts any number of them after the trailers and refuses anything else.

use crate::encapsulation::{KeyConfig, SuiteKeyConfig, N_N, N_T};
use crate::suite::{PqFloor, Suite};
use crate::{Error, Response};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use hpke::aead::{AesGcm128, AesGcm256};
use hpke::kdf::{HkdfSha256, HkdfSha384};
use hpke::kem::{MlKem1024P384, X25519HkdfSha256};
use hpke::{Deserializable, OpModeS, Serializable};
use rand_core::{CryptoRng, Rng};
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

/// AAD for the final chunk.
const AAD_FINAL: &[u8] = b"final";

/// Request header length: `key_id(8) kem_id(16) kdf_id(16) aead_id(16)`.
const REQUEST_HEADER_LEN: usize = 7;

/// The largest plaintext a response chunk (final or not) may carry, 64 KiB.
///
/// The gateway seals every non-final chunk with exactly `CHUNK_SIZE` bytes of plaintext (fewer
/// only on a stall flush) and the final chunk with at most `CHUNK_SIZE` (padded up to it unless
/// the response is unpadded); `CHUNK_SIZE` defaults to 16384 and is what every deployment runs.
/// The cap is four times that, so a gateway may raise `CHUNK_SIZE` up to 65536 without breaking
/// clients; a larger `CHUNK_SIZE` is refused by every client.
pub const MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES: usize = 64 * 1024;

/// The largest sealed response chunk accepted: [`MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES`] plus the
/// 16-byte AEAD tag, 65552 bytes (the varint length prefix, at most 8 bytes, is not counted).
///
/// A chunk's length comes from the relay's unauthenticated bytes and the chunk is opened only
/// once all of it has arrived, so without this cap a hostile relay could make the decoder
/// buffer up to the whole-response limit ([`crate::GATEWAY_MAX_SEALED_RESPONSE_BYTES`], about
/// 257 MiB) before the tag check fails. A declared length above it fails with
/// [`Error::BhttpFormat`] as soon as the length prefix is read, without waiting for the rest
/// of the chunk, and so does a final chunk growing past it. The cap bounds what the decoder
/// keeps across [`ChunkedResponseDecoder::push`] calls, not one call's input: the bytes of the
/// call that carries an oversized length prefix are already in its buffer when the prefix is
/// read.
pub const MAX_SEALED_RESPONSE_CHUNK_BYTES: usize = MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES + N_T;

/// The most chunks (final chunk included) a response may have: as many as the largest sealed
/// response a client reads ([`crate::GATEWAY_MAX_SEALED_RESPONSE_BYTES`]) can hold at the
/// smallest possible chunk (a 1-byte length prefix, 1 byte of plaintext and the 16-byte tag),
/// plus the final chunk. A response chunk's nonce is `aead_nonce XOR counter`; this bounds the
/// counter far below `2^96` (draft-ietf-ohai-chunked-ohttp-08 §6.2), checked before every
/// chunk is opened.
pub(crate) const MAX_RESPONSE_CHUNKS: u64 =
    (crate::GATEWAY_MAX_SEALED_RESPONSE_BYTES / 18) as u64 + 1;

/// The error for a response with more chunks than [`MAX_RESPONSE_CHUNKS`].
fn too_many_chunks() -> Error {
    Error::BhttpFormat(format!(
        "more than {MAX_RESPONSE_CHUNKS} chunks in one response"
    ))
}

/// The error for a sealed chunk above [`MAX_SEALED_RESPONSE_CHUNK_BYTES`].
fn chunk_too_long(len: u64) -> Error {
    Error::BhttpFormat(format!(
        "sealed chunk of {len} bytes exceeds the {MAX_SEALED_RESPONSE_CHUNK_BYTES}-byte limit"
    ))
}

/// Content type for chunked OHTTP requests.
pub const CONTENT_TYPE_CHUNKED_REQ: &str = "message/ohttp-chunked-req";

/// Content type for chunked OHTTP responses.
pub const CONTENT_TYPE_CHUNKED_RES: &str = "message/ohttp-chunked-res";

/// Encapsulate a request as a chunked OHTTP message (draft-ietf-ohai-chunked-ohttp-08 §6.1)
/// under the classic suite.
///
/// The request is sent as a single chunk followed by a final chunk (zero-length prefix); an
/// empty request as the final chunk alone, since a non-final chunk must not be empty.
/// Returns the sealed request and a response opener.
pub fn encapsulate_chunked_request(
    config: &KeyConfig,
    request: &[u8],
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    let mut rng = OsEntropy { failed: false };
    let result = encapsulate_chunked_request_with_rng(config, request, &mut rng)?;
    if rng.failed {
        return Err(Error::Seal("the random source failed".into()));
    }
    Ok(result)
}

/// Encapsulate a chunked request with a specific RNG (for testing).
pub fn encapsulate_chunked_request_with_rng<R: CryptoRng>(
    config: &KeyConfig,
    request: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    prepare_classic(config, rng)?.seal_unchecked(request)
}

/// [`encapsulate_chunked_request`] under the suite of `config`, the classic or the hybrid one.
/// For the hybrid suite, `request` should be padded for it
/// ([`crate::encode_request_for_suite`]), so that the sealed request is as long as a classic
/// one of the same size class.
///
/// The same as [`prepare_chunked_request_for`] followed at once by
/// [`PreparedChunkedRequest::seal_unchecked`]. Not checked against a post-quantum floor or a
/// suite pinned for the request: a caller that keeps a configuration across calls (from a cache,
/// or restored with [`SuiteKeyConfig::from_bytes`]) seals with
/// [`encapsulate_chunked_request_checked`].
pub fn encapsulate_chunked_request_for(
    config: &SuiteKeyConfig,
    request: &[u8],
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    let mut rng = OsEntropy { failed: false };
    let result = encapsulate_chunked_request_for_with_rng(config, request, &mut rng)?;
    if rng.failed {
        return Err(Error::Seal("the random source failed".into()));
    }
    Ok(result)
}

/// [`encapsulate_chunked_request_for`] with a specific RNG (for testing). The classic suite
/// draws from `rng` exactly as [`encapsulate_chunked_request_with_rng`] does.
pub fn encapsulate_chunked_request_for_with_rng<R: CryptoRng>(
    config: &SuiteKeyConfig,
    request: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    prepare_chunked_request_for_with_rng(config, rng)?.seal_unchecked(request)
}

/// The suite of one request across its attempts. A request is sealed afresh for every attempt
/// (the gateway refuses a repeated encapsulation as a replay), and every attempt must use the
/// suite of the first one: a configuration that changed suite between two attempts (a
/// rotation, a cache restored under another suite) is refused rather than taken, so a request
/// is never sent under one suite and then under another. Keep one per request (start with
/// [`SuitePin::new`]) and pass it to every sealing of that request
/// ([`encapsulate_chunked_request_checked`], [`PreparedChunkedRequest::seal_for`]); across a
/// foreign-function boundary, keep [`SuitePin::suite`] and rebuild it with
/// [`SuitePin::from_suite`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuitePin(Option<Suite>);

impl SuitePin {
    /// No suite yet: the first sealing of the request pins it.
    pub const fn new() -> Self {
        SuitePin(None)
    }

    /// The pin of a request whose earlier attempts were sealed under `suite` (`None`: none
    /// were).
    pub const fn from_suite(suite: Option<Suite>) -> Self {
        SuitePin(suite)
    }

    /// The suite the request's attempts are sealed under, once one was.
    pub const fn suite(&self) -> Option<Suite> {
        self.0
    }

    /// Pin `suite` at the first call; at a later one, [`Error::KeyConfig`] for any other suite
    /// (the pin is unchanged). The checked sealings do this themselves, once the request is
    /// sealed.
    pub fn pin(&mut self, suite: Suite) -> Result<(), Error> {
        self.admits(suite)?;
        self.0 = Some(suite);
        Ok(())
    }

    /// [`Error::KeyConfig`] if another suite is pinned; nothing changes.
    pub(crate) fn admits(&self, suite: Suite) -> Result<(), Error> {
        match self.0 {
            Some(pinned) if pinned != suite => Err(Error::KeyConfig(format!(
                "the key configuration changed from the {pinned} suite to the {suite} suite \
                 during the request; the request is not sent under another suite"
            ))),
            _ => Ok(()),
        }
    }
}

/// The checks of every checked sealing, before anything is sealed: `suite` at or above
/// `floor`, and the suite `pin` holds for the request if it holds one. Nothing is pinned here:
/// a sealing pins its suite ([`SuitePin::pin`]) only once it has sealed the request, so an
/// attempt that fails before (an unusable key, a failed random source, a request that cannot be
/// encoded) leaves the request free to be sealed under another suite.
pub(crate) fn check_suite(suite: Suite, floor: PqFloor, pin: &SuitePin) -> Result<(), Error> {
    if !floor.admits(suite) {
        return Err(Error::KeyConfig(format!(
            "the {suite} suite is below the post-quantum floor {floor}"
        )));
    }
    pin.admits(suite)
}

/// [`encapsulate_chunked_request_for`] under the checks a caller that keeps configurations
/// needs: the configuration's suite must be at or above `floor` (also for a configuration
/// restored with [`SuiteKeyConfig::from_bytes`], which carries no floor of its own) and the
/// suite `pin` holds for the request, else [`Error::KeyConfig`] and nothing is sealed; the
/// first successful sealing of a request pins its suite (a sealing that fails pins nothing).
/// This is the inline sealing of a pool of [`PreparedChunkedRequest`]s when the pool is empty.
///
/// A hybrid key the crate's key parser refuses (a restored configuration that selection never
/// checked) is a third [`Error::KeyConfig`], with the message selection gives ("the gateway's
/// key is not usable for its suite"), and refuses the configuration: drop it. To tell it from a
/// floor or pin refusal by the error class alone, check [`PqFloor::admits`] and the pin first,
/// or prepare with [`prepare_chunked_request_for`], whose only [`Error::KeyConfig`] it is.
///
/// `request` should be encoded for the configuration's suite
/// ([`crate::encode_request_for_suite`]); [`encapsulate_request_checked`] does both.
pub fn encapsulate_chunked_request_checked(
    config: &SuiteKeyConfig,
    floor: PqFloor,
    pin: &mut SuitePin,
    request: &[u8],
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    check_suite(config.suite(), floor, pin)?;
    let sealed = encapsulate_chunked_request_for(config, request)?;
    pin.pin(config.suite())?;
    Ok(sealed)
}

/// [`encapsulate_chunked_request_checked`] with a specific RNG (for testing).
pub fn encapsulate_chunked_request_checked_with_rng<R: CryptoRng>(
    config: &SuiteKeyConfig,
    floor: PqFloor,
    pin: &mut SuitePin,
    request: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    check_suite(config.suite(), floor, pin)?;
    let sealed = encapsulate_chunked_request_for_with_rng(config, request, rng)?;
    pin.pin(config.suite())?;
    Ok(sealed)
}

/// [`encapsulate_chunked_request_checked`] of `request` encoded for the configuration's suite
/// ([`crate::encode_request_for_suite`]: padded so that the sealed request is as long as a
/// classic one of the same size class).
pub fn encapsulate_request_checked(
    config: &SuiteKeyConfig,
    floor: PqFloor,
    pin: &mut SuitePin,
    request: &crate::Request,
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    check_suite(config.suite(), floor, pin)?;
    let encoded = crate::encode_request_for_suite(request, config.suite())?;
    let sealed = encapsulate_chunked_request_for(config, &encoded)?;
    pin.pin(config.suite())?;
    Ok(sealed)
}

/// Prepare the sealing of one request to `config` ahead of the request: the part of
/// [`encapsulate_chunked_request_for`] that does not depend on the request (the KEM's
/// encapsulation, the HPKE key schedule and the secret the response is opened with), which is
/// nearly all of its cost under the hybrid suite. [`PreparedChunkedRequest::seal_for`] then seals
/// the request with AEAD alone, to the same bytes [`encapsulate_chunked_request_for`] gives
/// from the same random draws.
///
/// This is the building block of a pool of sender contexts kept by the caller, filled off the
/// request path (for example on background threads when the application starts or comes to
/// the foreground) so that a request does not wait for the KEM. Such a pool must:
///
/// - seal with [`PreparedChunkedRequest::seal_for`] (or
///   [`PreparedChunkedRequest::seal_request_for`]) under the configuration and floor current at
///   that moment and the request's [`SuitePin`]: it refuses a context that is not for that
///   configuration, one below the floor, and one of another suite than the request's earlier
///   attempts;
/// - discard every context it holds when the key configuration changes, its suite, key id or
///   public key;
/// - treat an [`Error::KeyConfig`] from preparing as the refusal of the configuration (from
///   preparing it only ever means a key HPKE refuses: a restored configuration that selection
///   never checked, see [`crate::KeySelection::validate_key`]): drop the configuration, prepare
///   nothing more for it and seal nothing to it, as if selection had refused its document;
/// - keep a context only for a short time ([`PreparedChunkedRequest::age`]), and never persist
///   one or send it anywhere: a context is the secret of the request it will seal (it is
///   zeroized when dropped);
/// - never let a context outlive a copy of the process's memory: not across a `fork` (without
///   `exec`), a virtual machine or container snapshot, or an application state restored from
///   one. Two copies of one context would seal two requests under the same key and nonce;
///   drop the pool at any such event;
/// - fall back to [`encapsulate_chunked_request_checked`] (or [`encapsulate_request_checked`])
///   when it is empty, with the same configuration, floor and pin, never to an unchecked
///   sealing.
///
/// The crate keeps no pool itself, and nothing about a context is shared with another: each
/// one has its own encapsulated key, and seals exactly one request.
pub fn prepare_chunked_request_for(
    config: &SuiteKeyConfig,
) -> Result<PreparedChunkedRequest, Error> {
    let mut rng = OsEntropy { failed: false };
    let result = prepare_chunked_request_for_with_rng(config, &mut rng)?;
    if rng.failed {
        return Err(Error::Seal("the random source failed".into()));
    }
    Ok(result)
}

/// [`prepare_chunked_request_for`] with a specific RNG (for testing). It draws from `rng`
/// exactly what [`encapsulate_chunked_request_for_with_rng`] draws, so preparing and then
/// sealing gives the bytes the inline call gives from the same RNG.
pub fn prepare_chunked_request_for_with_rng<R: CryptoRng>(
    config: &SuiteKeyConfig,
    rng: &mut R,
) -> Result<PreparedChunkedRequest, Error> {
    match config {
        SuiteKeyConfig::X25519(c) => prepare_classic(c, rng),
        SuiteKeyConfig::MlKem1024P384(c) => Ok(PreparedChunkedRequest {
            public_key_digest: public_key_digest(&c.public_key()[..]),
            sender: Sender::MlKem1024P384(prepare_sender(
                Suite::MlKem1024P384HkdfSha384Aes256Gcm,
                c.key_id(),
                &sealing_key(c)?,
                rng,
            )?),
            prepared_at: std::time::Instant::now(),
        }),
    }
}

/// The hybrid key of `config` for a sealing, through the parser selection uses
/// ([`crate::KeySelection::validate_key`]): a key it refuses (only possible for a configuration
/// that was never selected, one restored with [`SuiteKeyConfig::from_bytes`]) fails the sealing
/// with the [`Error::KeyConfig`] selection gives, before anything is drawn or sealed, inline or
/// in a pool.
fn sealing_key(
    config: &crate::HybridKeyConfig,
) -> Result<<MlKem1024P384 as hpke::Kem>::PublicKey, Error> {
    #[cfg(test)]
    if tests::refused_at_sealing(&config.public_key()[..]) {
        return Err(crate::encapsulation::unusable_key());
    }
    config.hpke_public_key()
}

/// [`prepare_chunked_request_for_with_rng`] for a classic configuration.
fn prepare_classic<R: CryptoRng>(
    config: &KeyConfig,
    rng: &mut R,
) -> Result<PreparedChunkedRequest, Error> {
    let public_key = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(config.public_key())
        .map_err(|e| Error::Seal(e.to_string()))?;
    Ok(PreparedChunkedRequest {
        public_key_digest: public_key_digest(config.public_key()),
        sender: Sender::X25519(prepare_sender(
            Suite::X25519HkdfSha256Aes128Gcm,
            config.key_id(),
            &public_key,
            rng,
        )?),
        prepared_at: std::time::Instant::now(),
    })
}

/// SHA-256 of a gateway public key: what a prepared context remembers of its configuration's
/// key, to recognise it ([`PreparedChunkedRequest::is_for`]) without keeping a copy of it.
fn public_key_digest(public_key: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    Sha256::digest(public_key).into()
}

/// The sealing of one request, prepared ahead of it by [`prepare_chunked_request_for`]: an
/// encapsulated key and the HPKE sender context set up with it (at sequence number 0), and the
/// secret the response will be opened with.
///
/// Single use: [`PreparedChunkedRequest::seal_for`] (and the other sealings) take it by value,
/// and it is neither `Clone` nor `Copy` (checked at compile time), so one encapsulated key never
/// seals two requests (the gateway would refuse the second as a replay). It is `Send` and `Sync`, so it
/// can be prepared on one thread and sealed on another. Its secrets (the AEAD key and base
/// nonce, the exporter secret and the response secret) are zeroized when it is dropped, sealed
/// or not; its `Debug` output shows none of them.
///
/// ```
/// # use zodl_ohttp_client::{prepare_chunked_request_for, Error, PqFloor, SuiteKeyConfig, SuitePin};
/// # fn demo(config: &SuiteKeyConfig, request: &[u8]) -> Result<(), Error> {
/// // Ahead of the request (for example on a background thread):
/// let prepared = prepare_chunked_request_for(config)?;
/// // On the request path, under the configuration and floor current then, with the request's
/// // pin (one per request, kept across its attempts):
/// let mut pin = SuitePin::new();
/// let (sealed, opener) = prepared.seal_for(config, PqFloor::Pq1, &mut pin, request)?;
/// # let _ = (sealed, opener);
/// # Ok(())
/// # }
/// ```
///
/// A context cannot be cloned:
///
/// ```compile_fail
/// # use zodl_ohttp_client::{prepare_chunked_request_for, SuiteKeyConfig};
/// # fn demo(config: &SuiteKeyConfig) {
/// let prepared = prepare_chunked_request_for(config).unwrap();
/// let again = prepared.clone();
/// # }
/// ```
///
/// nor sealed twice:
///
/// ```compile_fail
/// # use zodl_ohttp_client::{prepare_chunked_request_for, SuiteKeyConfig};
/// # fn demo(config: &SuiteKeyConfig) {
/// let prepared = prepare_chunked_request_for(config).unwrap();
/// let first = prepared.seal_unchecked(b"first");
/// let second = prepared.seal_unchecked(b"second");
/// # }
/// ```
pub struct PreparedChunkedRequest {
    /// [`public_key_digest`] of the configuration's public key.
    public_key_digest: [u8; 32],
    sender: Sender,
    /// When it was prepared ([`PreparedChunkedRequest::age`]).
    prepared_at: std::time::Instant,
}

// Single use by type: a prepared context is neither `Clone` nor `Copy` (which would let one
// encapsulated key and nonce sequence seal two requests), and it is `Send` and `Sync`. Checked
// at compile time: an `impl` of `Clone` or `Copy` makes the trait selection below ambiguous.
const _: fn() = || {
    trait AmbiguousIfImpl<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
    struct IsClone;
    impl<T: Clone> AmbiguousIfImpl<IsClone> for T {}
    struct IsCopy;
    impl<T: Copy> AmbiguousIfImpl<IsCopy> for T {}
    let _ = <PreparedChunkedRequest as AmbiguousIfImpl<_>>::some_item;
    let _ = <ChunkedResponseOpener as AmbiguousIfImpl<_>>::some_item;
    fn send_sync<T: Send + Sync>() {}
    send_sync::<PreparedChunkedRequest>();
};

/// A prepared sender context of each suite, on the heap: a prepared context is moved (into a
/// pool, across threads, out of it) by its pointer alone, so no move leaves a copy of the AEAD
/// key schedule, base nonce or exporter secret behind; the one copy is wiped when the context is
/// dropped. What this does not reach: the stack copies `hpke` makes while it builds the context
/// and returns it to [`prepare_sender`], before it is boxed, are not wiped.
enum Sender {
    X25519(Box<SenderContext<AesGcm128, HkdfSha256, X25519HkdfSha256>>),
    MlKem1024P384(Box<SenderContext<AesGcm256, HkdfSha384, MlKem1024P384>>),
}

/// A sender context of the suite `(A, Kdf, K)`: everything of a sealed request but its chunks.
struct SenderContext<A: hpke::aead::Aead, Kdf: hpke::kdf::Kdf, K: hpke::Kem> {
    suite: Suite,
    /// `key_id(8) kem_id(16) kdf_id(16) aead_id(16)`, also bound into the context's `info`.
    header: [u8; REQUEST_HEADER_LEN],
    /// The encapsulated key (public: sent in the clear after the header).
    enc: Vec<u8>,
    /// At sequence number 0. Zeroizes its key, base nonce and exporter secret on drop.
    context: hpke::aead::AeadCtxS<A, Kdf, K>,
    /// `Export("message/bhttp chunked response", max(Nn, Nk))`.
    secret: Zeroizing<Vec<u8>>,
}

/// Everything of a chunked request under the suite `(A, Kdf, K)` that comes before its first
/// `Seal`: the header, `enc` and the sender context from `SetupBaseS`, and the response secret.
fn prepare_sender<A, Kdf, K, R>(
    suite: Suite,
    key_id: u8,
    public_key: &K::PublicKey,
    rng: &mut R,
) -> Result<Box<SenderContext<A, Kdf, K>>, Error>
where
    A: hpke::aead::Aead,
    Kdf: hpke::kdf::Kdf,
    K: hpke::Kem,
    R: CryptoRng,
{
    let seal_error = |e: hpke::HpkeError| Error::Seal(e.to_string());

    // Build header
    let mut header = [0u8; REQUEST_HEADER_LEN];
    header[0] = key_id;
    header[1..3].copy_from_slice(&suite.kem_id().to_be_bytes());
    header[3..5].copy_from_slice(&suite.kdf_id().to_be_bytes());
    header[5..7].copy_from_slice(&suite.aead_id().to_be_bytes());

    let mut info = Vec::with_capacity(36); // "message/bhttp chunked request" + 0 + 7
    info.extend_from_slice(b"message/bhttp chunked request");
    info.push(0);
    info.extend_from_slice(&header);

    let (enc, context) = setup_sender_bounded::<A, Kdf, K, R>(public_key, &info, rng)?;
    // Boxed at once: from here the context is moved by its pointer only (`Sender`).
    let mut prepared = Box::new(SenderContext {
        suite,
        header,
        enc: enc.to_bytes().to_vec(),
        context,
        secret: Zeroizing::new(vec![0u8; suite.response_nonce_len()]),
    });

    // Export secret for response decryption: max(Nn, Nk) bytes. An export does not depend on
    // the context's sequence number (RFC 9180 §5.3), so exporting it before the request is
    // sealed gives the bytes exporting it after would.
    let response_label = b"message/bhttp chunked response";
    let SenderContext {
        context, secret, ..
    } = &mut *prepared;
    context
        .export(response_label, &mut secret[..])
        .map_err(seal_error)?;
    Ok(prepared)
}

impl<A: hpke::aead::Aead, Kdf: hpke::kdf::Kdf, K: hpke::Kem> SenderContext<A, Kdf, K> {
    /// `hdr || enc || varint(len) || Seal(request) || varint(0) || Seal("", "final")`, and the
    /// opener of its response.
    #[allow(
        clippy::boxed_local,
        reason = "sealed where it is: the AEAD state is never moved out of its box"
    )]
    fn seal(
        mut self: Box<Self>,
        request: &[u8],
    ) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
        // Seal the single chunk (non-final)
        let sealed_chunk = if request.is_empty() {
            Vec::new()
        } else {
            self.context
                .seal(request, b"")
                .map_err(|e| Error::Seal(e.to_string()))?
        };

        // Seal the final chunk (empty, with "final" AAD)
        let sealed_final = self
            .context
            .seal(&[], AAD_FINAL)
            .map_err(|e| Error::Seal(e.to_string()))?;

        // Build the complete request: hdr || enc || varint(len) || sealed_chunk || varint(0) || sealed_final
        let mut out = Vec::with_capacity(
            REQUEST_HEADER_LEN + self.enc.len() + 8 + sealed_chunk.len() + 1 + sealed_final.len(),
        );
        out.extend_from_slice(&self.header);
        out.extend_from_slice(&self.enc);
        if !sealed_chunk.is_empty() {
            write_varint(&mut out, sealed_chunk.len() as u64)?;
            out.extend_from_slice(&sealed_chunk);
        }
        write_varint(&mut out, 0)?; // Final chunk marker
        out.extend_from_slice(&sealed_final);

        let opener = ChunkedResponseOpener {
            suite: self.suite,
            enc: self.enc,
            secret: self.secret,
        };

        Ok((out, opener))
    }

    /// The heap bytes of this context (it is boxed: [`Sender`]) and of what it holds.
    fn heap_bytes(&self) -> usize {
        core::mem::size_of::<Self>() + self.enc.capacity() + self.secret.capacity()
    }
}

impl PreparedChunkedRequest {
    /// The suite this context seals under.
    pub fn suite(&self) -> Suite {
        match &self.sender {
            Sender::X25519(s) => s.suite,
            Sender::MlKem1024P384(s) => s.suite,
        }
    }

    /// The key id of the configuration this context was prepared for.
    pub fn key_id(&self) -> u8 {
        match &self.sender {
            Sender::X25519(s) => s.header[0],
            Sender::MlKem1024P384(s) => s.header[0],
        }
    }

    /// Whether this context was prepared for `config`: the same suite, key id and public key.
    /// A pool checks it to drop the contexts of a configuration that is no longer current.
    pub fn is_for(&self, config: &SuiteKeyConfig) -> bool {
        self.suite() == config.suite()
            && self.key_id() == config.key_id()
            && self.public_key_digest == public_key_digest(config.public_key())
    }

    /// The memory this context takes, in bytes (its own size and what it holds on the heap),
    /// for sizing a pool. Under the hybrid suite most of it is the 1665-byte encapsulated key.
    pub fn approx_bytes(&self) -> usize {
        core::mem::size_of::<Self>()
            + match &self.sender {
                Sender::X25519(s) => s.heap_bytes(),
                Sender::MlKem1024P384(s) => s.heap_bytes(),
            }
    }

    /// How long ago this context was prepared. A pool keeps a context only briefly: drop one
    /// older than the pool's limit (seconds to a few minutes) instead of sealing with it.
    pub fn age(&self) -> std::time::Duration {
        self.prepared_at.elapsed()
    }

    /// Seal `request` with this context, unchecked: the bytes and the response opener
    /// [`encapsulate_chunked_request_for`] gives from the same random draws. Consumes the
    /// context.
    ///
    /// Not checked against the current key configuration, a post-quantum floor or the
    /// request's pinned suite. Only for a context sealed right after it was prepared for a
    /// configuration already checked; a pool seals with [`PreparedChunkedRequest::seal_for`].
    pub fn seal_unchecked(self, request: &[u8]) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
        match self.sender {
            Sender::X25519(s) => s.seal(request),
            Sender::MlKem1024P384(s) => s.seal(request),
        }
    }

    /// Seal `request` with this context, only if its suite is at or above `floor`, it is for
    /// `config` (the configuration current now: [`PreparedChunkedRequest::is_for`]), and its
    /// suite is the one `pin` holds for the request (the first successful sealing of a request
    /// pins it; one that fails pins nothing): else [`Error::KeyConfig`], nothing is sealed and
    /// the context is dropped (a pool discards
    /// it and prepares a new one for the current configuration, or seals inline with
    /// [`encapsulate_chunked_request_checked`]). The bytes are those of
    /// [`PreparedChunkedRequest::seal_unchecked`].
    ///
    /// `request` should be encoded for the context's suite ([`crate::encode_request_for_suite`]
    /// with [`PreparedChunkedRequest::suite`]); [`PreparedChunkedRequest::seal_request_for`]
    /// does both.
    pub fn seal_for(
        self,
        config: &SuiteKeyConfig,
        floor: PqFloor,
        pin: &mut SuitePin,
        request: &[u8],
    ) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
        self.check(config, floor, pin)?;
        let suite = self.suite();
        let sealed = self.seal_unchecked(request)?;
        pin.pin(suite)?;
        Ok(sealed)
    }

    /// [`PreparedChunkedRequest::seal_for`] of `request` encoded for this context's suite
    /// ([`crate::encode_request_for_suite`]), so that the padding always matches the suite the
    /// request is sealed under.
    pub fn seal_request_for(
        self,
        config: &SuiteKeyConfig,
        floor: PqFloor,
        pin: &mut SuitePin,
        request: &crate::Request,
    ) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
        self.check(config, floor, pin)?;
        let suite = self.suite();
        let encoded = crate::encode_request_for_suite(request, suite)?;
        let sealed = self.seal_unchecked(&encoded)?;
        pin.pin(suite)?;
        Ok(sealed)
    }

    /// The checks of [`PreparedChunkedRequest::seal_for`]: the floor, the configuration, then
    /// the pin. Nothing is pinned here: the sealing pins its suite once it has sealed.
    fn check(&self, config: &SuiteKeyConfig, floor: PqFloor, pin: &SuitePin) -> Result<(), Error> {
        if !floor.admits(self.suite()) {
            return Err(Error::KeyConfig(format!(
                "a context of the {} suite is below the post-quantum floor {floor}",
                self.suite()
            )));
        }
        if !self.is_for(config) {
            return Err(Error::KeyConfig(
                "the context was prepared for another key configuration".into(),
            ));
        }
        check_suite(self.suite(), floor, pin)
    }
}

impl core::fmt::Debug for PreparedChunkedRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedChunkedRequest")
            .field("suite", &self.suite())
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

/// The caller's RNG (the `rand_core` traits of this crate's API) as the RNG `hpke` takes. Every
/// call is passed through as it is, so a request draws the same bytes from the caller's RNG, up
/// to [`MAX_SENDER_DRAW`] bytes per sender context.
///
/// The bound: `hpke` takes an infallible RNG, and the P-384 ephemeral scalar of the hybrid suite
/// is drawn by rejection sampling with no limit (a zero or a value at or above the group order
/// is drawn again), so a random source that only gives rejected values (one that fails into
/// zeros, a broken generator) would never end the encapsulation. Past the bound the caller's
/// RNG is no longer read: the draws are bytes no sampling rejects (so `hpke` returns), the
/// context is marked `exhausted`, and the sealing that drew it fails with [`Error::Seal`]; what
/// was computed from those bytes is dropped, never sent.
struct HpkeRng<'a, R> {
    rng: &'a mut R,
    drawn: usize,
    exhausted: bool,
}

/// The most bytes one sender context draws from the caller's RNG ([`HpkeRng`]). A sealing draws
/// 32 bytes classic, and 32 (ML-KEM-1024) plus 48 per P-384 scalar candidate hybrid: 80 bytes
/// unless a candidate is rejected (zero or at or above the group order: ≈ 2^-194 per draw). The
/// bound leaves room for 84 candidates, so only a broken random source reaches it.
const MAX_SENDER_DRAW: usize = 4096;

/// `SetupBaseS` of `hpke` with the caller's RNG behind [`HpkeRng`]: the one way this crate sets
/// up a sender context, so that a source that reached the bound is never ignored: the context
/// computed from the stand-in bytes is dropped and the sealing fails with [`Error::Seal`].
#[allow(
    clippy::type_complexity,
    reason = "the two values hpke's own setup returns"
)]
fn setup_sender_bounded<A, Kdf, K, R>(
    public_key: &K::PublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<(K::EncappedKey, hpke::aead::AeadCtxS<A, Kdf, K>), Error>
where
    A: hpke::aead::Aead,
    Kdf: hpke::kdf::Kdf,
    K: hpke::Kem,
    R: CryptoRng,
{
    let mut hpke_rng = HpkeRng::new(rng);
    let (enc, context) =
        hpke::setup_sender_with_rng::<A, Kdf, K>(&OpModeS::Base, public_key, info, &mut hpke_rng)
            .map_err(|e| Error::Seal(e.to_string()))?;
    if hpke_rng.exhausted {
        drop((enc, context));
        return Err(Error::Seal(
            "the random source gave no usable ephemeral key".into(),
        ));
    }
    Ok((enc, context))
}

impl<'a, R> HpkeRng<'a, R> {
    fn new(rng: &'a mut R) -> Self {
        Self {
            rng,
            drawn: 0,
            exhausted: false,
        }
    }
}

impl<R: Rng> HpkeRng<'_, R> {
    fn fill(&mut self, dst: &mut [u8]) {
        if self.exhausted || self.drawn.saturating_add(dst.len()) > MAX_SENDER_DRAW {
            self.exhausted = true;
            // A non-zero value below every order and modulus the suites sample against.
            dst.fill(1);
            return;
        }
        self.drawn += dst.len();
        self.rng.fill_bytes(dst);
    }
}

impl<R: Rng> hpke::rand_core::TryRng for HpkeRng<'_, R> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        if self.exhausted || self.drawn.saturating_add(4) > MAX_SENDER_DRAW {
            let mut bytes = [0u8; 4];
            self.fill(&mut bytes);
            return Ok(u32::from_le_bytes(bytes));
        }
        self.drawn += 4;
        Ok(self.rng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        if self.exhausted || self.drawn.saturating_add(8) > MAX_SENDER_DRAW {
            let mut bytes = [0u8; 8];
            self.fill(&mut bytes);
            return Ok(u64::from_le_bytes(bytes));
        }
        self.drawn += 8;
        Ok(self.rng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl<R: CryptoRng> hpke::rand_core::TryCryptoRng for HpkeRng<'_, R> {}

/// Opens chunked OHTTP responses.
pub struct ChunkedResponseOpener {
    suite: Suite,
    enc: Vec<u8>,
    /// `Export("message/bhttp chunked response", max(Nn, Nk))`.
    secret: Zeroizing<Vec<u8>>,
}

impl ChunkedResponseOpener {
    /// The suite the request was sealed under, and its response is opened under.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Decrypt a chunked response (draft-ietf-ohai-chunked-ohttp-08 §6.2).
    ///
    /// The response format is:
    /// - Response nonce: `random(max(Nn, Nk))`, 16 bytes classic and 32 hybrid
    /// - Non-final chunks: `varint(len) || sealed_chunk`
    /// - Final chunk: `varint(0) || sealed_final_chunk` (AAD = "final")
    ///
    /// A response that ends before its final chunk is [`Error::Truncated`] (a chunk length that
    /// is itself cut short is [`Error::BhttpFormat`], as is a chunk longer than
    /// [`MAX_SEALED_RESPONSE_CHUNK_BYTES`], or a non-final chunk whose plaintext is empty); a
    /// chunk that does not open, final or not, is [`Error::Open`].
    pub fn open(&self, response: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce_len = self.suite.response_nonce_len();
        if response.len() < nonce_len {
            return Err(Error::Truncated);
        }

        let (response_nonce, mut rest) = response.split_at(nonce_len);

        // Derive AEAD key and nonce
        let (aead_key, aead_nonce) = self.derive_keys(response_nonce)?;

        let mut plaintext = Vec::new();
        let mut counter: u64 = 0;

        loop {
            if rest.is_empty() {
                return Err(Error::Truncated);
            }
            let (chunk_len, tail) = read_varint(rest)?;
            rest = tail;

            if chunk_len == 0 {
                // Final chunk
                let sealed_final = rest;
                if sealed_final.len() > MAX_SEALED_RESPONSE_CHUNK_BYTES {
                    return Err(chunk_too_long(sealed_final.len() as u64));
                }
                let final_chunk =
                    open_chunk(&aead_key, &aead_nonce, counter, sealed_final, AAD_FINAL)?;
                plaintext.extend_from_slice(&final_chunk);
                break;
            }

            // Non-final chunk
            if chunk_len > MAX_SEALED_RESPONSE_CHUNK_BYTES as u64 {
                return Err(chunk_too_long(chunk_len));
            }
            let Some(chunk_len) = usize::try_from(chunk_len)
                .ok()
                .filter(|len| *len <= rest.len())
            else {
                return Err(Error::Truncated);
            };
            let (sealed_chunk, tail) = rest.split_at(chunk_len);
            rest = tail;

            let chunk = open_chunk(&aead_key, &aead_nonce, counter, sealed_chunk, b"")?;
            if chunk.is_empty() {
                return Err(Error::BhttpFormat(
                    "non-final chunk with empty plaintext".into(),
                ));
            }
            plaintext.extend_from_slice(&chunk);
            counter += 1;
        }

        Ok(plaintext)
    }

    /// An incremental decoder for the response to this request.
    pub fn decoder(&self) -> ChunkedResponseDecoder {
        ChunkedResponseDecoder::from_opener(self)
    }

    /// Open a complete chunked response and decode the inner message.
    pub fn open_response(&self, response: &[u8]) -> Result<Response, Error> {
        let mut decoder = self.decoder();
        let mut events = decoder.push(response)?;
        events.extend(decoder.finish()?);
        collect_response(events)
    }

    /// Derive AEAD key and nonce for response decryption.
    fn derive_keys(&self, response_nonce: &[u8]) -> Result<(ResponseKey, [u8; N_N]), Error> {
        derive_response_keys(self.suite, &self.enc, &self.secret[..], response_nonce)
    }
}

/// The AEAD key of a response: AES-128-GCM classic, AES-256-GCM hybrid. Wiped when dropped.
#[derive(Clone)]
enum ResponseKey {
    Aes128([u8; 16]),
    Aes256([u8; 32]),
}

impl Drop for ResponseKey {
    fn drop(&mut self) {
        match self {
            ResponseKey::Aes128(k) => k.zeroize(),
            ResponseKey::Aes256(k) => k.zeroize(),
        }
    }
}

/// §6.2: `prk = Extract(enc || response_nonce, secret)`, key and nonce expanded from it, with
/// the suite's KDF (HKDF-SHA256 classic, HKDF-SHA384 hybrid).
fn derive_response_keys(
    suite: Suite,
    enc: &[u8],
    secret: &[u8],
    response_nonce: &[u8],
) -> Result<(ResponseKey, [u8; N_N]), Error> {
    let mut salt = enc.to_vec();
    salt.extend_from_slice(response_nonce);
    let expand_error = |what: &str| Error::Seal(format!("HKDF expand ({what}) failed"));

    let mut aead_nonce = [0u8; N_N];
    // The key is expanded into the value that is returned (wiped when dropped), never into a
    // local array that would be copied and left behind.
    let mut key = match suite {
        Suite::X25519HkdfSha256Aes128Gcm => ResponseKey::Aes128([0; 16]),
        Suite::MlKem1024P384HkdfSha384Aes256Gcm => ResponseKey::Aes256([0; 32]),
    };
    let expanded = match (&mut key, suite) {
        (ResponseKey::Aes128(k), Suite::X25519HkdfSha256Aes128Gcm) => {
            let hkdf = Hkdf::<Sha256>::new(Some(&salt), secret);
            hkdf.expand(b"key", k)
                .and_then(|()| hkdf.expand(b"nonce", &mut aead_nonce))
        }
        (ResponseKey::Aes256(k), Suite::MlKem1024P384HkdfSha384Aes256Gcm) => {
            let hkdf = Hkdf::<Sha384>::new(Some(&salt), secret);
            hkdf.expand(b"key", k)
                .and_then(|()| hkdf.expand(b"nonce", &mut aead_nonce))
        }
        _ => unreachable!("the key follows the suite"),
    };
    expanded.map_err(|_| expand_error("key or nonce"))?;
    Ok((key, aead_nonce))
}

/// One step of an inner response as it is decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseEvent {
    /// The final status and the header fields (interim 1xx responses are skipped).
    Head {
        /// The status code.
        status: u16,
        /// The header fields, names as the gateway wrote them, values as lossy UTF-8.
        headers: Vec<(String, String)>,
    },
    /// Body bytes as they arrive; one Binary HTTP content chunk may span several events.
    Data(Vec<u8>),
    /// The trailer fields (empty when the response has none).
    Trailers(Vec<(String, String)>),
    /// The response is complete and authenticated: the final chunk opened and the message
    /// ended inside it. Emitted by [`ChunkedResponseDecoder::finish`] only.
    End,
}

/// The events of one response as a [`Response`]: the trailers are appended to the headers,
/// as the gateway's collecting proxy wrote them (so `response.header("grpc-status")` works).
pub fn collect_response(events: Vec<ResponseEvent>) -> Result<Response, Error> {
    let mut status = None;
    let mut headers = Vec::new();
    let mut body = Vec::new();
    for event in events {
        match event {
            ResponseEvent::Head {
                status: s,
                headers: h,
            } => {
                status = Some(s);
                headers = h;
            }
            ResponseEvent::Data(d) => body.extend_from_slice(&d),
            ResponseEvent::Trailers(t) => headers.extend(t),
            ResponseEvent::End => {}
        }
    }
    Ok(Response {
        status: status.ok_or(Error::NotAResponse)?,
        headers,
        body,
    })
}

/// Learn the Gateway clock from a response head (crate::freshness). Every chunk is
/// authenticated on its own, so a head event is already the Gateway's.
fn observe_head(events: &[ResponseEvent]) {
    for event in events {
        if let ResponseEvent::Head { headers, .. } = event {
            crate::freshness::observe_response_headers(headers);
        }
    }
}

/// Opens a chunked response incrementally: feed the relay's bytes to [`push`](Self::push) as
/// they arrive, then call [`finish`](Self::finish) when the HTTP body ends.
///
/// Every non-final chunk is opened as soon as it is complete and its plaintext parsed as far
/// as it goes, so the first [`ResponseEvent::Data`] comes out long before the response ends.
/// The final chunk runs to the end of the body, so it is opened by `finish`, which also checks
/// that the message ended (trailer section seen) and that only zero padding followed.
pub struct ChunkedResponseDecoder {
    suite: Suite,
    enc: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
    keys: Option<(ResponseKey, [u8; N_N])>,
    counter: u64,
    /// Undecrypted bytes: the nonce, then a chunk being assembled, then the final chunk.
    wire: Vec<u8>,
    in_final: bool,
    finished: bool,
    parser: BhttpParser,
}

impl ChunkedResponseDecoder {
    /// A decoder for the response the opener's request gets.
    pub fn from_opener(opener: &ChunkedResponseOpener) -> Self {
        Self {
            suite: opener.suite,
            enc: opener.enc.clone(),
            secret: opener.secret.clone(),
            keys: None,
            counter: 0,
            wire: Vec::new(),
            in_final: false,
            finished: false,
            parser: BhttpParser::default(),
        }
    }

    /// Feed more bytes of the sealed response. Returns the events they completed. Fails with
    /// [`Error::Open`] when a chunk does not open (as [`finish`](Self::finish) does for the
    /// final chunk), and with [`Error::BhttpFormat`] when a non-final chunk opens to an empty
    /// plaintext, as soon as a chunk length above [`MAX_SEALED_RESPONSE_CHUNK_BYTES`] is read
    /// (without waiting for the rest of the chunk), or when the final chunk would grow past it
    /// (checked before `bytes` is appended). The slice is appended to the internal buffer before
    /// the length prefixes in it are read, so a single call that carries an oversized length
    /// prefix has its whole slice buffered before it fails.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<ResponseEvent>, Error> {
        if self.finished {
            return Err(Error::BhttpFormat("decoder already finished".into()));
        }
        if self.in_final {
            let total = self.wire.len().saturating_add(bytes.len());
            if total > MAX_SEALED_RESPONSE_CHUNK_BYTES {
                return Err(chunk_too_long(total as u64));
            }
        }
        self.wire.extend_from_slice(bytes);
        let mut events = Vec::new();
        loop {
            if self.in_final {
                // The final chunk runs to the end of the body: opened by `finish`.
                if self.wire.len() > MAX_SEALED_RESPONSE_CHUNK_BYTES {
                    return Err(chunk_too_long(self.wire.len() as u64));
                }
                break;
            }
            let (aead_key, aead_nonce) = match &self.keys {
                Some(k) => k.clone(),
                None => {
                    let nonce_len = self.suite.response_nonce_len();
                    if self.wire.len() < nonce_len {
                        break;
                    }
                    let keys = derive_response_keys(
                        self.suite,
                        &self.enc,
                        &self.secret[..],
                        &self.wire[..nonce_len],
                    )?;
                    self.wire.drain(..nonce_len);
                    self.keys = Some(keys.clone());
                    keys
                }
            };
            let Some((len, prefix)) = try_varint(&self.wire)? else {
                break;
            };
            if len == 0 {
                self.wire.drain(..prefix);
                self.in_final = true;
                continue;
            }
            // Bounded before waiting for the chunk: the length is unauthenticated.
            if len > MAX_SEALED_RESPONSE_CHUNK_BYTES as u64 {
                return Err(chunk_too_long(len));
            }
            // Checked: on a 32-bit target `prefix + len` can overflow before any byte arrives.
            let end = usize::try_from(len)
                .ok()
                .and_then(|len| len.checked_add(prefix))
                .ok_or_else(|| Error::BhttpFormat("chunk too long".into()))?;
            if self.wire.len() < end {
                break;
            }
            let sealed: Vec<u8> = self.wire.drain(..end).skip(prefix).collect();
            let plaintext = open_chunk(&aead_key, &aead_nonce, self.counter, &sealed, b"")?;
            if plaintext.is_empty() {
                return Err(Error::BhttpFormat(
                    "non-final chunk with empty plaintext".into(),
                ));
            }
            self.counter += 1;
            events.extend(self.parser.feed(&plaintext)?);
        }
        observe_head(&events);
        Ok(events)
    }

    /// The body has ended: open the final chunk and check the message is complete. Fails with
    /// [`Error::Truncated`] when the body ended before the final chunk began (the exchange
    /// broke off), with [`Error::Open`] when the final chunk does not open, and with
    /// [`Error::BhttpFormat`] when the message is cut short or followed by anything but zero
    /// padding.
    pub fn finish(&mut self) -> Result<Vec<ResponseEvent>, Error> {
        if self.finished {
            return Err(Error::BhttpFormat("decoder already finished".into()));
        }
        self.finished = true;
        if !self.in_final {
            return Err(Error::Truncated);
        }
        let (aead_key, aead_nonce) = self.keys.clone().ok_or(Error::Truncated)?;
        let sealed = std::mem::take(&mut self.wire);
        let plaintext = open_chunk(&aead_key, &aead_nonce, self.counter, &sealed, AAD_FINAL)?;
        let mut events = self.parser.feed(&plaintext)?;
        self.parser.finish()?;
        observe_head(&events);
        events.push(ResponseEvent::End);
        Ok(events)
    }
}

/// A QUIC varint at the start of `bytes`: `(value, length)`, or `None` when incomplete.
fn try_varint(bytes: &[u8]) -> Result<Option<(u64, usize)>, Error> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return Ok(None);
    }
    let mut value = u64::from(first & 0x3f);
    for b in &bytes[1..len] {
        value = (value << 8) | u64::from(*b);
    }
    Ok(Some((value, len)))
}

#[derive(Default)]
enum ParseState {
    #[default]
    Framing,
    Status,
    /// The field section of an interim (1xx) response, discarded.
    InterimHeaders,
    Headers {
        status: u16,
        fields: Vec<(String, String)>,
    },
    ContentLength,
    Content {
        remaining: u64,
    },
    Trailers {
        fields: Vec<(String, String)>,
    },
    Padding,
}

/// An incremental parser of an indeterminate-length Binary HTTP response (RFC 9292 §3.2).
#[derive(Default)]
struct BhttpParser {
    buf: Vec<u8>,
    state: ParseState,
}

impl BhttpParser {
    fn feed(&mut self, bytes: &[u8]) -> Result<Vec<ResponseEvent>, Error> {
        self.buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        loop {
            match std::mem::take(&mut self.state) {
                ParseState::Framing => {
                    let Some((framing, n)) = try_varint(&self.buf)? else {
                        self.state = ParseState::Framing;
                        break;
                    };
                    self.buf.drain(..n);
                    match framing {
                        3 => self.state = ParseState::Status,
                        0 | 2 => return Err(Error::NotAResponse),
                        other => {
                            return Err(Error::BhttpFormat(format!(
                                "unsupported framing indicator {other}"
                            )))
                        }
                    }
                }
                ParseState::Status => {
                    let Some((status, n)) = try_varint(&self.buf)? else {
                        self.state = ParseState::Status;
                        break;
                    };
                    self.buf.drain(..n);
                    if !(100..=599).contains(&status) {
                        return Err(Error::BhttpFormat(format!("status {status} out of range")));
                    }
                    self.state = if (100..=199).contains(&status) {
                        ParseState::InterimHeaders
                    } else {
                        ParseState::Headers {
                            status: status as u16,
                            fields: Vec::new(),
                        }
                    };
                }
                ParseState::InterimHeaders => match self.try_field()? {
                    FieldStep::Incomplete => {
                        self.state = ParseState::InterimHeaders;
                        break;
                    }
                    FieldStep::Field(_) => self.state = ParseState::InterimHeaders,
                    FieldStep::End => self.state = ParseState::Status,
                },
                ParseState::Headers { status, mut fields } => match self.try_field()? {
                    FieldStep::Incomplete => {
                        self.state = ParseState::Headers { status, fields };
                        break;
                    }
                    FieldStep::Field(f) => {
                        fields.push(f);
                        self.state = ParseState::Headers { status, fields };
                    }
                    FieldStep::End => {
                        events.push(ResponseEvent::Head {
                            status,
                            headers: fields,
                        });
                        self.state = ParseState::ContentLength;
                    }
                },
                ParseState::ContentLength => {
                    let Some((len, n)) = try_varint(&self.buf)? else {
                        self.state = ParseState::ContentLength;
                        break;
                    };
                    self.buf.drain(..n);
                    self.state = if len == 0 {
                        ParseState::Trailers { fields: Vec::new() }
                    } else {
                        ParseState::Content { remaining: len }
                    };
                }
                ParseState::Content { remaining } => {
                    if self.buf.is_empty() {
                        self.state = ParseState::Content { remaining };
                        break;
                    }
                    let take = usize::try_from(remaining)
                        .unwrap_or(usize::MAX)
                        .min(self.buf.len());
                    let data: Vec<u8> = self.buf.drain(..take).collect();
                    events.push(ResponseEvent::Data(data));
                    let remaining = remaining - take as u64;
                    self.state = if remaining == 0 {
                        ParseState::ContentLength
                    } else {
                        ParseState::Content { remaining }
                    };
                }
                ParseState::Trailers { mut fields } => match self.try_field()? {
                    FieldStep::Incomplete => {
                        self.state = ParseState::Trailers { fields };
                        break;
                    }
                    FieldStep::Field(f) => {
                        fields.push(f);
                        self.state = ParseState::Trailers { fields };
                    }
                    FieldStep::End => {
                        events.push(ResponseEvent::Trailers(fields));
                        self.state = ParseState::Padding;
                    }
                },
                ParseState::Padding => {
                    // RFC 9292 §3.8: any number of zero bytes; anything else is invalid.
                    if self.buf.iter().any(|b| *b != 0) {
                        return Err(Error::BhttpFormat("non-zero padding".into()));
                    }
                    self.buf.clear();
                    self.state = ParseState::Padding;
                    break;
                }
            }
        }
        Ok(events)
    }

    /// One field line, or the section terminator (a zero-length name).
    fn try_field(&mut self) -> Result<FieldStep, Error> {
        let Some((name_len, n1)) = try_varint(&self.buf)? else {
            return Ok(FieldStep::Incomplete);
        };
        if name_len == 0 {
            self.buf.drain(..n1);
            return Ok(FieldStep::End);
        }
        // Checked sums: on a 32-bit target the lengths alone can overflow `usize`.
        let too_long = || Error::BhttpFormat("field too long".into());
        let name_end = usize::try_from(name_len)
            .ok()
            .and_then(|len| len.checked_add(n1))
            .ok_or_else(too_long)?;
        let Some(rest) = self.buf.get(name_end..) else {
            return Ok(FieldStep::Incomplete);
        };
        let Some((value_len, n2)) = try_varint(rest)? else {
            return Ok(FieldStep::Incomplete);
        };
        let value_start = name_end + n2;
        let total = usize::try_from(value_len)
            .ok()
            .and_then(|len| len.checked_add(value_start))
            .ok_or_else(too_long)?;
        if self.buf.len() < total {
            return Ok(FieldStep::Incomplete);
        }
        let name = String::from_utf8_lossy(&self.buf[n1..name_end]).into_owned();
        let value = String::from_utf8_lossy(&self.buf[value_start..total]).into_owned();
        self.buf.drain(..total);
        Ok(FieldStep::Field((name, value)))
    }

    /// The message must have reached its trailer terminator.
    fn finish(&self) -> Result<(), Error> {
        match self.state {
            ParseState::Padding => Ok(()),
            _ => Err(Error::BhttpFormat("response cut short".into())),
        }
    }
}

enum FieldStep {
    Incomplete,
    Field((String, String)),
    End,
}

/// Open a single chunk with the derived AEAD key and counter-based nonce.
fn open_chunk(
    aead_key: &ResponseKey,
    aead_nonce: &[u8; N_N],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    // XOR nonce with counter
    let mut chunk_nonce = *aead_nonce;
    let counter_bytes = counter.to_be_bytes();
    let offset = N_N.saturating_sub(8);
    for (i, &b) in counter_bytes.iter().enumerate() {
        if offset + i < N_N {
            chunk_nonce[offset + i] ^= b;
        }
    }

    // Too short to hold a tag: it cannot authenticate either.
    if ciphertext.len() < N_T {
        return Err(Error::Open);
    }

    let mut buffer = ciphertext.to_vec();
    if counter >= MAX_RESPONSE_CHUNKS {
        return Err(too_many_chunks());
    }
    let invalid_key = |_| Error::Seal("Invalid AEAD key".into());

    let tag_pos = buffer.len() - N_T;
    let tag = Tag::try_from(&buffer[tag_pos..]).map_err(|_| Error::Open)?;
    buffer.truncate(tag_pos);

    let nonce = Nonce::from(chunk_nonce);
    match aead_key {
        ResponseKey::Aes128(key) => Aes128Gcm::new_from_slice(key)
            .map_err(invalid_key)?
            .decrypt_inout_detached(&nonce, aad, buffer.as_mut_slice().into(), &tag),
        ResponseKey::Aes256(key) => Aes256Gcm::new_from_slice(key)
            .map_err(invalid_key)?
            .decrypt_inout_detached(&nonce, aad, buffer.as_mut_slice().into(), &tag),
    }
    .map_err(|_| Error::Open)?;

    Ok(buffer)
}

/// Read a QUIC variable-length integer.
fn read_varint(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let format_error = || Error::BhttpFormat("truncated varint".into());
    let (&first, rest) = bytes.split_first().ok_or_else(format_error)?;
    let mut value = u64::from(first & 0x3f);
    let len = 1usize << (first >> 6);
    if rest.len() < len - 1 {
        return Err(format_error());
    }
    for i in 1..len {
        value = (value << 8) | u64::from(rest[i - 1]);
    }
    Ok((value, &rest[len - 1..]))
}

/// Write a QUIC variable-length integer.
fn write_varint(out: &mut Vec<u8>, value: u64) -> Result<(), Error> {
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => {
            out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes())
        }
        0x4000_0000..=0x3fff_ffff_ffff_ffff => {
            out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes())
        }
        _ => return Err(Error::Seal("Varint value too large".into())),
    }
    Ok(())
}

/// The operating system's random source as the infallible generator `hpke` takes.
struct OsEntropy {
    failed: bool,
}

impl OsEntropy {
    fn fill(&mut self, dest: &mut [u8]) {
        #[cfg(test)]
        let fail = tests::OS_ENTROPY_FAILS.with(|f| f.get());
        #[cfg(not(test))]
        let fail = false;
        if fail || getrandom::fill(dest).is_err() {
            self.failed = true;
            dest.fill(0);
        }
    }
}

impl rand_core::TryRng for OsEntropy {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsEntropy {}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    std::thread_local! {
        /// Makes the operating system's random source fail on this thread (tests of a failed
        /// draw).
        pub(super) static OS_ENTROPY_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Hybrid public keys every sealing on this thread refuses as HPKE refuses an unusable
        /// key, though selection accepts them (no valid encoding is refused by the
        /// encapsulation itself, so the refusal of a selected key is only reachable this way).
        static REFUSED_AT_SEALING: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Whether [`refuse_at_sealing`] named `public_key` on this thread.
    pub(super) fn refused_at_sealing(public_key: &[u8]) -> bool {
        REFUSED_AT_SEALING.with(|r| r.borrow().iter().any(|k| k == public_key))
    }

    /// Makes every sealing on this thread refuse the hybrid `public_key` until the guard is
    /// dropped. Thread-local: a test must seal on its own thread (`#[tokio::test]` runs its
    /// future on a current-thread runtime).
    #[must_use]
    pub(crate) fn refuse_at_sealing(public_key: &[u8]) -> RefusedAtSealing {
        REFUSED_AT_SEALING.with(|r| r.borrow_mut().push(public_key.to_vec()));
        RefusedAtSealing(public_key.to_vec())
    }

    /// The guard of [`refuse_at_sealing`].
    pub(crate) struct RefusedAtSealing(Vec<u8>);

    impl Drop for RefusedAtSealing {
        fn drop(&mut self) {
            REFUSED_AT_SEALING.with(|r| {
                let mut keys = r.borrow_mut();
                if let Some(i) = keys.iter().position(|k| *k == self.0) {
                    keys.remove(i);
                }
            });
        }
    }

    /// Build an indeterminate-length response: framing 3, status, headers, body in `chunks`,
    /// trailers, then `padding` zero bytes.
    fn indeterminate(
        status: u64,
        headers: &[(&str, &str)],
        chunks: &[&[u8]],
        trailers: &[(&str, &str)],
        padding: usize,
    ) -> Vec<u8> {
        let mut out = vec![3u8];
        write_varint(&mut out, status).unwrap();
        for (n, v) in headers {
            write_varint(&mut out, n.len() as u64).unwrap();
            out.extend_from_slice(n.as_bytes());
            write_varint(&mut out, v.len() as u64).unwrap();
            out.extend_from_slice(v.as_bytes());
        }
        out.push(0);
        for c in chunks {
            write_varint(&mut out, c.len() as u64).unwrap();
            out.extend_from_slice(c);
        }
        out.push(0);
        for (n, v) in trailers {
            write_varint(&mut out, n.len() as u64).unwrap();
            out.extend_from_slice(n.as_bytes());
            write_varint(&mut out, v.len() as u64).unwrap();
            out.extend_from_slice(v.as_bytes());
        }
        out.push(0);
        out.extend(std::iter::repeat_n(0u8, padding));
        out
    }

    #[test]
    fn parser_emits_the_same_events_for_every_split() {
        let message = indeterminate(
            200,
            &[
                ("content-type", "application/grpc"),
                ("x-long", &"v".repeat(70)),
            ],
            &[b"hello ", b"world", &[7u8; 300]],
            &[("grpc-status", "0")],
            37,
        );
        let mut whole = BhttpParser::default();
        let mut expected = whole.feed(&message).unwrap();
        whole.finish().unwrap();
        // Data events merge: compare the collected view.
        let want = collect_response(expected.clone()).unwrap();
        assert_eq!(want.status, 200);
        assert_eq!(want.header("x-long").unwrap().len(), 70);
        assert_eq!(want.header("grpc-status"), Some("0"));
        assert_eq!(want.body.len(), 6 + 5 + 300);
        expected.retain(|e| !matches!(e, ResponseEvent::Data(_)));
        for step in [1usize, 2, 3, 5, 64] {
            let mut parser = BhttpParser::default();
            let mut events = Vec::new();
            for piece in message.chunks(step) {
                events.extend(parser.feed(piece).unwrap());
            }
            parser.finish().unwrap();
            assert_eq!(
                collect_response(events.clone()).unwrap(),
                want,
                "step {step}"
            );
            events.retain(|e| !matches!(e, ResponseEvent::Data(_)));
            assert_eq!(events, expected, "step {step}");
        }
    }

    #[test]
    fn parser_rejects_non_zero_padding_and_short_messages() {
        let mut message = indeterminate(200, &[], &[b"x"], &[], 4);
        let mut parser = BhttpParser::default();
        parser.feed(&message).unwrap();
        parser.finish().unwrap();
        let last = message.len() - 1;
        message[last] = 1;
        let mut parser = BhttpParser::default();
        assert!(matches!(parser.feed(&message), Err(Error::BhttpFormat(_))));
        // Cut inside the trailer section.
        let cut = indeterminate(200, &[], &[b"x"], &[("grpc-status", "0")], 0);
        let mut parser = BhttpParser::default();
        parser.feed(&cut[..cut.len() - 3]).unwrap();
        assert!(matches!(parser.finish(), Err(Error::BhttpFormat(_))));
    }

    #[test]
    fn parser_skips_interim_responses_and_refuses_requests() {
        // 103 with one field, then the final 200.
        let mut message = vec![3u8, 0x40, 103, 4];
        message.extend_from_slice(b"link");
        message.extend_from_slice(&[1, b'x', 0]);
        message.extend_from_slice(&indeterminate(200, &[], &[b"ok"], &[], 0)[1..]);
        let mut parser = BhttpParser::default();
        let events = parser.feed(&message).unwrap();
        parser.finish().unwrap();
        let response = collect_response(events).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        let mut parser = BhttpParser::default();
        assert!(matches!(parser.feed(&[0, 3]), Err(Error::NotAResponse)));
    }

    #[test]
    fn parser_survives_lengths_at_the_varint_maximum() {
        // Waits for the bytes on a 64-bit target, refuses on a 32-bit one; never overflows.
        let max = [0xffu8; 8];
        let name = [&[3u8, 0x40, 200][..], &max].concat();
        let value = [&[3u8, 0x40, 200, 1, b'a'][..], &max].concat();
        for message in [name, value] {
            let mut parser = BhttpParser::default();
            if let Ok(events) = parser.feed(&message) {
                assert!(events.is_empty());
            }
            assert!(parser.finish().is_err());
        }
    }

    /// `Seal(key, aead_nonce XOR counter, aad, plaintext)`, the gateway's per-chunk sealing.
    fn seal_chunk(
        key: &ResponseKey,
        aead_nonce: &[u8; N_N],
        counter: u64,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        use aes_gcm::aead::Aead;
        let mut nonce = *aead_nonce;
        for (n, c) in nonce[N_N - 8..].iter_mut().zip(counter.to_be_bytes()) {
            *n ^= c;
        }
        let payload = aes_gcm::aead::Payload {
            msg: plaintext,
            aad,
        };
        match key {
            ResponseKey::Aes128(k) => Aes128Gcm::new_from_slice(k)
                .unwrap()
                .encrypt(&Nonce::from(nonce), payload),
            ResponseKey::Aes256(k) => Aes256Gcm::new_from_slice(k)
                .unwrap()
                .encrypt(&Nonce::from(nonce), payload),
        }
        .unwrap()
    }

    /// The chunked response profile's negative cases on authenticated chunks, both suites,
    /// through `open` and the streaming decoder: reordered and duplicated chunks, a response cut
    /// before its final chunk, a chunk after the final one, an empty non-final chunk, the final
    /// chunk under the wrong AAD and a non-final chunk under the final AAD. None completes, and
    /// the decoder never emits `End`.
    #[test]
    fn the_response_framing_negatives_in_both_suites() {
        for suite in [
            Suite::X25519HkdfSha256Aes128Gcm,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm,
        ] {
            let opener = ChunkedResponseOpener {
                suite,
                enc: vec![3u8; suite.n_enc()],
                secret: Zeroizing::new(vec![4u8; suite.response_nonce_len()]),
            };
            let nonce = vec![6u8; suite.response_nonce_len()];
            let (key, aead_nonce) =
                derive_response_keys(suite, &opener.enc, &opener.secret, &nonce).unwrap();
            let message = indeterminate(200, &[], &[b"hello, world"], &[], 0);
            let parts: Vec<&[u8]> = vec![&message[..4], &message[4..9], &message[9..]];
            // (plaintext, counter, aad) of each chunk, then whether it is the final one.
            let wire = |chunks: &[(&[u8], u64, &[u8], bool)]| {
                let mut out = nonce.clone();
                for (pt, counter, aad, last) in chunks {
                    let sealed = seal_chunk(&key, &aead_nonce, *counter, pt, aad);
                    write_varint(&mut out, if *last { 0 } else { sealed.len() as u64 }).unwrap();
                    out.extend_from_slice(&sealed);
                }
                out
            };
            let ok = wire(&[
                (parts[0], 0, b"", false),
                (parts[1], 1, b"", false),
                (parts[2], 2, b"", false),
                (b"", 3, AAD_FINAL, true),
            ]);
            assert_eq!(opener.open(&ok).unwrap(), message);
            let response = opener.open_response(&ok).unwrap();
            assert_eq!(response.body, b"hello, world");
            let decide = |bytes: &[u8]| -> Result<(), Error> {
                opener.open(bytes)?;
                Ok(())
            };
            let streamed = |bytes: &[u8]| -> Result<Vec<ResponseEvent>, Error> {
                let mut decoder = opener.decoder();
                let mut events = decoder.push(bytes)?;
                events.extend(decoder.finish()?);
                Ok(events)
            };
            let cases: Vec<(&str, Vec<u8>)> = vec![
                (
                    "reordered",
                    wire(&[
                        (parts[1], 1, b"", false),
                        (parts[0], 0, b"", false),
                        (parts[2], 2, b"", false),
                        (b"", 3, AAD_FINAL, true),
                    ]),
                ),
                (
                    "duplicated",
                    wire(&[
                        (parts[0], 0, b"", false),
                        (parts[0], 0, b"", false),
                        (parts[1], 1, b"", false),
                        (parts[2], 2, b"", false),
                        (b"", 3, AAD_FINAL, true),
                    ]),
                ),
                (
                    "cut before the final chunk",
                    wire(&[
                        (parts[0], 0, b"", false),
                        (parts[1], 1, b"", false),
                        (parts[2], 2, b"", false),
                    ]),
                ),
                ("cut inside the final chunk", ok[..ok.len() - 1].to_vec()),
                ("a chunk after the final one", {
                    let mut w = ok.clone();
                    let extra = seal_chunk(&key, &aead_nonce, 4, b"more", b"");
                    write_varint(&mut w, extra.len() as u64).unwrap();
                    w.extend_from_slice(&extra);
                    w
                }),
                (
                    "an empty non-final chunk",
                    wire(&[
                        (parts[0], 0, b"", false),
                        (b"", 1, b"", false),
                        (parts[1], 2, b"", false),
                        (parts[2], 3, b"", false),
                        (b"", 4, AAD_FINAL, true),
                    ]),
                ),
                (
                    "the final chunk without the final AAD",
                    wire(&[
                        (parts[0], 0, b"", false),
                        (parts[1], 1, b"", false),
                        (parts[2], 2, b"", false),
                        (b"", 3, b"", true),
                    ]),
                ),
                (
                    "a non-final chunk under the final AAD",
                    wire(&[
                        (parts[0], 0, AAD_FINAL, false),
                        (parts[1], 1, b"", false),
                        (parts[2], 2, b"", false),
                        (b"", 3, AAD_FINAL, true),
                    ]),
                ),
                (
                    "the final chunk's counter skipped",
                    wire(&[
                        (parts[0], 0, b"", false),
                        (parts[1], 1, b"", false),
                        (parts[2], 2, b"", false),
                        (b"", 4, AAD_FINAL, true),
                    ]),
                ),
            ];
            for (what, bytes) in &cases {
                assert!(decide(bytes).is_err(), "{suite}: {what} opened");
                match streamed(bytes) {
                    Ok(events) => panic!("{suite}: {what} completed: {events:?}"),
                    Err(Error::Open | Error::Truncated | Error::BhttpFormat(_)) => {}
                    Err(e) => panic!("{suite}: {what}: {e:?}"),
                }
            }
        }
    }

    /// The counter cap: a chunk at the last allowed counter opens, the next one is refused
    /// before any decryption, in both suites.
    #[test]
    fn the_response_counter_is_capped_in_both_suites() {
        assert!(MAX_RESPONSE_CHUNKS > (crate::GATEWAY_MAX_SEALED_RESPONSE_BYTES / 18) as u64);
        for suite in [
            Suite::X25519HkdfSha256Aes128Gcm,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm,
        ] {
            let enc = vec![7u8; suite.n_enc()];
            let secret = vec![9u8; suite.response_nonce_len()];
            let nonce = vec![5u8; suite.response_nonce_len()];
            let (key, aead_nonce) = derive_response_keys(suite, &enc, &secret, &nonce).unwrap();
            let last = MAX_RESPONSE_CHUNKS - 1;
            let sealed = seal_chunk(&key, &aead_nonce, last, b"x", AAD_FINAL);
            assert_eq!(
                open_chunk(&key, &aead_nonce, last, &sealed, AAD_FINAL).unwrap(),
                b"x"
            );
            let beyond = seal_chunk(&key, &aead_nonce, MAX_RESPONSE_CHUNKS, b"x", AAD_FINAL);
            assert!(matches!(
                open_chunk(&key, &aead_nonce, MAX_RESPONSE_CHUNKS, &beyond, AAD_FINAL),
                Err(Error::BhttpFormat(_))
            ));
            // The decoder carries the counter: one at the cap fails its next chunk.
            let mut decoder = ChunkedResponseDecoder {
                suite,
                enc: enc.clone(),
                secret: Zeroizing::new(secret.clone()),
                keys: None,
                counter: MAX_RESPONSE_CHUNKS,
                wire: Vec::new(),
                in_final: false,
                finished: false,
                parser: BhttpParser::default(),
            };
            let mut wire = nonce.clone();
            let chunk = seal_chunk(&key, &aead_nonce, MAX_RESPONSE_CHUNKS, b"\x03", b"");
            write_varint(&mut wire, chunk.len() as u64).unwrap();
            wire.extend_from_slice(&chunk);
            assert!(matches!(decoder.push(&wire), Err(Error::BhttpFormat(_))));
        }
    }

    #[test]
    fn test_varint_roundtrip() {
        let test_values = vec![0u64, 63, 64, 16383, 16384, 0x3fff_ffff, 0x4000_0000];
        for value in test_values {
            let mut buf = Vec::new();
            write_varint(&mut buf, value).unwrap();
            let (decoded, rest) = read_varint(&buf).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(rest.len(), 0);
        }
    }

    // ---- Prepared sender contexts ---------------------------------------------------------

    /// The sealing of this crate before it was split into a prepare and a seal, kept verbatim
    /// (the response secret exported after both seals): what a prepared context and the inline
    /// path must both reproduce.
    fn reference_seal<A, Kdf, K, R>(
        suite: Suite,
        key_id: u8,
        public_key: &[u8],
        request: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, ChunkedResponseOpener), Error>
    where
        A: hpke::aead::Aead,
        Kdf: hpke::kdf::Kdf,
        K: hpke::Kem,
        R: CryptoRng,
    {
        let seal_error = |e: hpke::HpkeError| Error::Seal(e.to_string());
        let mut header = [0u8; REQUEST_HEADER_LEN];
        header[0] = key_id;
        header[1..3].copy_from_slice(&suite.kem_id().to_be_bytes());
        header[3..5].copy_from_slice(&suite.kdf_id().to_be_bytes());
        header[5..7].copy_from_slice(&suite.aead_id().to_be_bytes());
        let mut info = Vec::with_capacity(36);
        info.extend_from_slice(b"message/bhttp chunked request");
        info.push(0);
        info.extend_from_slice(&header);
        let public_key = K::PublicKey::from_bytes(public_key).map_err(seal_error)?;
        let (enc, mut context) = setup_sender_bounded::<A, Kdf, K, R>(&public_key, &info, rng)?;
        let sealed_chunk = if request.is_empty() {
            Vec::new()
        } else {
            context.seal(request, b"").map_err(seal_error)?
        };
        let sealed_final = context.seal(&[], AAD_FINAL).map_err(seal_error)?;
        let enc = enc.to_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(&header);
        out.extend_from_slice(&enc);
        if !sealed_chunk.is_empty() {
            write_varint(&mut out, sealed_chunk.len() as u64)?;
            out.extend_from_slice(&sealed_chunk);
        }
        write_varint(&mut out, 0)?;
        out.extend_from_slice(&sealed_final);
        let mut secret = Zeroizing::new(vec![0u8; suite.response_nonce_len()]);
        context
            .export(b"message/bhttp chunked response", &mut secret[..])
            .map_err(seal_error)?;
        let opener = ChunkedResponseOpener {
            suite,
            enc: enc.to_vec(),
            secret,
        };
        Ok((out, opener))
    }

    /// [`reference_seal`] under the suite of `config`.
    fn reference_for<R: CryptoRng>(
        config: &SuiteKeyConfig,
        request: &[u8],
        rng: &mut R,
    ) -> (Vec<u8>, ChunkedResponseOpener) {
        match config {
            SuiteKeyConfig::X25519(c) => {
                reference_seal::<AesGcm128, HkdfSha256, X25519HkdfSha256, R>(
                    Suite::X25519HkdfSha256Aes128Gcm,
                    c.key_id(),
                    c.public_key(),
                    request,
                    rng,
                )
            }
            SuiteKeyConfig::MlKem1024P384(c) => {
                reference_seal::<AesGcm256, HkdfSha384, MlKem1024P384, R>(
                    Suite::MlKem1024P384HkdfSha384Aes256Gcm,
                    c.key_id(),
                    &c.public_key()[..],
                    request,
                    rng,
                )
            }
        }
        .unwrap()
    }

    /// A deterministic RNG for the tests: SHA-256 of the seed and a block counter.
    struct SeededRng {
        seed: u64,
        block: u64,
        buffer: Vec<u8>,
    }

    impl SeededRng {
        fn new(seed: u64) -> Self {
            SeededRng {
                seed,
                block: 0,
                buffer: Vec::new(),
            }
        }
    }

    impl rand_core::TryRng for SeededRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            use sha2::Digest;
            while self.buffer.len() < dest.len() {
                let mut h = Sha256::new();
                h.update(self.seed.to_le_bytes());
                h.update(self.block.to_le_bytes());
                self.block += 1;
                self.buffer.extend_from_slice(&h.finalize());
            }
            let rest = self.buffer.split_off(dest.len());
            dest.copy_from_slice(&self.buffer);
            self.buffer = rest;
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for SeededRng {}

    /// A key document of one configuration: `key_id`, `kem`, `public_key`, one `(kdf, aead)`.
    fn document(key_id: u8, kem: u16, public_key: &[u8], kdf: u16, aead: u16) -> Vec<u8> {
        let mut entry = vec![key_id];
        entry.extend_from_slice(&kem.to_be_bytes());
        entry.extend_from_slice(public_key);
        entry.extend_from_slice(&4u16.to_be_bytes());
        entry.extend_from_slice(&kdf.to_be_bytes());
        entry.extend_from_slice(&aead.to_be_bytes());
        let mut out = (entry.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&entry);
        out
    }

    /// A classic and a hybrid configuration of keys derived from `ikm`.
    fn configs(key_id: u8, ikm: u8) -> [SuiteKeyConfig; 2] {
        use hpke::Kem as _;
        let (_, classic) = X25519HkdfSha256::derive_keypair(&[ikm; 32]);
        let (_, hybrid) = MlKem1024P384::derive_keypair(&[ikm; 32]);
        let classic = document(key_id, 0x0020, &classic.to_bytes(), 1, 1);
        let hybrid = document(key_id, 0x0051, &hybrid.to_bytes(), 2, 2);
        let classic = SuiteKeyConfig::select(&classic, PqFloor::None).unwrap();
        let hybrid = SuiteKeyConfig::select(&hybrid, PqFloor::Pq1).unwrap();
        assert_eq!(classic.suite(), Suite::X25519HkdfSha256Aes128Gcm);
        assert_eq!(hybrid.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);
        [classic, hybrid]
    }

    /// Prepare + seal, the inline path and the reference give the same request, `enc` and
    /// response secret (exported before the seals in the first two, after them in the
    /// reference: RFC 9180 §5.3) from the same seed.
    fn assert_same(config: &SuiteKeyConfig, request: &[u8], seed: u64) {
        let (want, want_opener) = reference_for(config, request, &mut SeededRng::new(seed));
        let (inline, inline_opener) =
            encapsulate_chunked_request_for_with_rng(config, request, &mut SeededRng::new(seed))
                .unwrap();
        let prepared =
            prepare_chunked_request_for_with_rng(config, &mut SeededRng::new(seed)).unwrap();
        assert_eq!(prepared.suite(), config.suite());
        assert_eq!(prepared.key_id(), config.key_id());
        assert!(prepared.is_for(config));
        let (sealed, opener) = prepared.seal_unchecked(request).unwrap();
        let what = format!(
            "{} suite, {} bytes, seed {seed}",
            config.suite(),
            request.len()
        );
        assert!(inline == want, "inline: {what}");
        assert!(sealed == want, "prepared: {what}");
        assert_eq!(
            Some(sealed.len() as u64),
            crate::bhttp_codec::sealed_request_len(config.suite(), request.len() as u64),
            "the framing model: {what}"
        );
        for o in [&inline_opener, &opener] {
            assert_eq!(o.suite, want_opener.suite, "{what}");
            assert_eq!(o.enc, want_opener.enc, "{what}");
            assert_eq!(&o.secret[..], &want_opener.secret[..], "{what}");
        }
        if let SuiteKeyConfig::X25519(c) = config {
            let classic =
                encapsulate_chunked_request_with_rng(c, request, &mut SeededRng::new(seed))
                    .unwrap();
            assert!(classic.0 == want, "classic inline: {what}");
        }
    }

    /// Many seeds, both suites, every length where the framing changes (the empty request, and
    /// the varint of the sealed chunk going from 1 to 2 and from 2 to 4 bytes).
    #[test]
    fn prepare_and_seal_is_the_inline_sealing_for_many_seeds() {
        let lengths = [
            0usize, 1, 2, 46, 47, 48, 49, 100, 1000, 16366, 16367, 16368, 16369,
        ];
        for (i, config) in configs(3, 0x11)
            .iter()
            .chain(&configs(200, 0x22))
            .enumerate()
        {
            for seed in 0..48u64 {
                let len = lengths[seed as usize % lengths.len()];
                let request: Vec<u8> = (0..len).map(|b| (b as u8) ^ (seed as u8)).collect();
                assert_same(config, &request, seed * 4 + i as u64);
            }
        }
    }

    /// At every size class boundary of both paths up to 64 KiB (the class and its neighbours,
    /// the hybrid suite's capacity of the class and its neighbours) and at the largest class
    /// (its capacity and the class), in both suites: the lengths requests are sealed at.
    #[test]
    fn prepare_and_seal_is_the_inline_sealing_at_every_size_class_boundary() {
        use crate::bhttp_codec::{next_request_class, padded_request_len, padded_request_len_for};
        let [classic, hybrid] = configs(5, 0x33);
        let mut lengths = std::collections::BTreeSet::new();
        for path in [
            &b"/x"[..],
            crate::bhttp_codec::SEND_TRANSACTION_PATH.as_bytes(),
        ] {
            let mut classes = vec![padded_request_len(path, 0)];
            while let Some(next) = next_request_class(path, *classes.last().unwrap()) {
                classes.push(next);
            }
            let largest = *classes.last().unwrap();
            for (i, &class) in classes.iter().enumerate() {
                if class > 64 << 10 && class != largest {
                    continue;
                }
                // The hybrid capacity of this class: what its smallest message is padded to.
                let previous = if i == 0 { 0 } else { classes[i - 1] };
                let capacity = padded_request_len_for(
                    path,
                    previous + 1,
                    Suite::MlKem1024P384HkdfSha384Aes256Gcm,
                )
                .unwrap();
                assert!(capacity <= class);
                if class == largest {
                    // Each about 10 MiB: the two lengths sealed there.
                    lengths.extend([capacity, class]);
                } else {
                    lengths.extend([
                        class - 1,
                        class,
                        class + 1,
                        capacity - 1,
                        capacity,
                        capacity + 1,
                    ]);
                }
            }
        }
        assert!(lengths.contains(&crate::MAX_REQUEST_CONTENT_BYTES));
        let mut request = Vec::new();
        for (i, &len) in lengths.iter().enumerate() {
            request.resize(len, 0x5c);
            assert_same(&classic, &request, i as u64);
            assert_same(&hybrid, &request, i as u64);
        }
    }

    /// The response direction (§6.2) against values computed outside this crate's dependencies (an
    /// HKDF written over HMAC and an AES-GCM of another implementation): the key and nonce derived
    /// from a fixed `enc`, export secret and response nonce, and a non-final and a final chunk
    /// sealed under them, for both suites. Opening those chunks and the derived values are pinned
    /// byte for byte, whatever releases of the AEAD and KDF crates the build resolves. The values:
    /// `scripts/response-direction-vector.py`.
    #[test]
    fn the_response_direction_matches_an_independent_computation() {
        struct Case {
            suite: Suite,
            enc_len: usize,
            secret_len: usize,
            nonce_len: usize,
            key: &'static str,
            nonce: &'static str,
            chunk: &'static str,
            last: &'static str,
        }
        let cases = [
            Case {
                suite: Suite::X25519HkdfSha256Aes128Gcm,
                enc_len: 32,
                secret_len: 16,
                nonce_len: 16,
                key: "0a609dfdb6b4d3749b8b727f1463720d",
                nonce: "3244c946157a13ca947e70c0",
                chunk: "75e13252f8b0813bd6ef15f254749d48d308d504b0eabe6e896b8d3339a4cbbd",
                last: "4ce828687f71923ef7f436c3c7b66884",
            },
            Case {
                suite: Suite::MlKem1024P384HkdfSha384Aes256Gcm,
                enc_len: 1665,
                secret_len: 32,
                nonce_len: 32,
                key: "382811759d055bf86731a0ebd5b8a0a392c62448b151c8591c763dede4b2bba6",
                nonce: "d76334df3114ee88d8fdd310",
                chunk: "893a9803fbfa7becd2dc76d466531adff18b9887d73b1503963c42f4cfa5fed3",
                last: "db1a828d4d16c48a1965969a0c9cc3bb",
            },
        ];
        for case in cases {
            let enc: Vec<u8> = (0..case.enc_len).map(|i| (i * 7 + 1) as u8).collect();
            let secret: Vec<u8> = (0..case.secret_len).map(|i| (0x40 + i) as u8).collect();
            let response_nonce: Vec<u8> = (0..case.nonce_len).map(|i| (0xa0 + i) as u8).collect();
            let (key, nonce) =
                derive_response_keys(case.suite, &enc, &secret, &response_nonce).unwrap();
            let key_bytes = match &key {
                ResponseKey::Aes128(k) => k.to_vec(),
                ResponseKey::Aes256(k) => k.to_vec(),
            };
            assert_eq!(hex::encode(key_bytes), case.key, "{:?}", case.suite);
            assert_eq!(hex::encode(nonce), case.nonce, "{:?}", case.suite);
            let chunk = hex::decode(case.chunk).unwrap();
            let last = hex::decode(case.last).unwrap();
            assert_eq!(
                open_chunk(&key, &nonce, 0, &chunk, b"").unwrap(),
                b"a response chunk"
            );
            assert_eq!(open_chunk(&key, &nonce, 1, &last, AAD_FINAL).unwrap(), b"");
            assert_eq!(seal_chunk(&key, &nonce, 0, b"a response chunk", b""), chunk);
            assert_eq!(seal_chunk(&key, &nonce, 1, b"", AAD_FINAL), last);
            // Another counter, another AAD or one changed byte does not open.
            assert!(open_chunk(&key, &nonce, 1, &chunk, b"").is_err());
            assert!(open_chunk(&key, &nonce, 1, &last, b"").is_err());
            let mut flipped = chunk.clone();
            flipped[0] ^= 1;
            assert!(open_chunk(&key, &nonce, 0, &flipped, b"").is_err());
        }
    }

    /// The secrets of a context are zeroized on drop: hpke's AEAD state (the AES key schedule
    /// and the GHASH key, with the `zeroize` feature of its `aes-gcm`) as well as its own base
    /// nonce and exporter secret, and the response secret (`Zeroizing`). The base nonce type is
    /// checked here (`Zeroize`, with drop glue: hpke 0.15.2, pinned exactly, zeroizes it in its
    /// `Drop`); the exporter secret's type is private to hpke, whose `Drop` for it zeroizes it
    /// in the same pinned release (`src/setup.rs`). The response ciphers are the same aes-gcm
    /// types as hpke's and wipe their AES key schedule and GHASH key on drop as well.
    #[test]
    fn a_context_zeroizes_its_secrets_and_moves_between_threads() {
        fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroized_on_drop::<<AesGcm128 as hpke::aead::Aead>::AeadImpl>();
        zeroized_on_drop::<<AesGcm256 as hpke::aead::Aead>::AeadImpl>();
        zeroized_on_drop::<Aes128Gcm>();
        zeroized_on_drop::<Aes256Gcm>();
        zeroized_on_drop::<aes_gcm::aes::Aes128>();
        zeroized_on_drop::<aes_gcm::aes::Aes256>();
        fn wiped_when_dropped<T: zeroize::Zeroize>() -> bool {
            core::mem::needs_drop::<T>()
        }
        assert!(wiped_when_dropped::<hpke::aead::AeadNonce<AesGcm128>>());
        assert!(wiped_when_dropped::<hpke::aead::AeadNonce<AesGcm256>>());
        assert!(wiped_when_dropped::<Zeroizing<Vec<u8>>>());
        fn send_and_sync<T: Send + Sync>() {}
        send_and_sync::<PreparedChunkedRequest>();
    }

    /// `Debug` names the suite and key id only, never the encapsulated key or a secret.
    #[test]
    fn a_context_debug_shows_no_secret() {
        for config in configs(7, 0x44) {
            let prepared =
                prepare_chunked_request_for_with_rng(&config, &mut SeededRng::new(1)).unwrap();
            let shown = format!("{prepared:?}");
            assert_eq!(
                shown,
                format!(
                    "PreparedChunkedRequest {{ suite: {:?}, key_id: 7, .. }}",
                    config.suite()
                )
            );
            let (secret, enc) = match &prepared.sender {
                Sender::X25519(s) => (hex::encode(&s.secret[..]), hex::encode(&s.enc)),
                Sender::MlKem1024P384(s) => (hex::encode(&s.secret[..]), hex::encode(&s.enc)),
            };
            assert!(!shown.contains(&secret[..8]) && !shown.contains(&enc[..8]));
            assert!(!format!("{prepared:#?}").contains(&secret[..8]));
        }
    }

    /// `approx_bytes` counts the context and its heap: the encapsulated key and the response
    /// secret.
    #[test]
    fn a_context_reports_its_size() {
        let [classic, hybrid] = configs(8, 0x55);
        let classic =
            prepare_chunked_request_for_with_rng(&classic, &mut SeededRng::new(2)).unwrap();
        let hybrid = prepare_chunked_request_for_with_rng(&hybrid, &mut SeededRng::new(2)).unwrap();
        let own = core::mem::size_of::<PreparedChunkedRequest>();
        let classic_box =
            core::mem::size_of::<SenderContext<AesGcm128, HkdfSha256, X25519HkdfSha256>>();
        let hybrid_box =
            core::mem::size_of::<SenderContext<AesGcm256, HkdfSha384, MlKem1024P384>>();
        assert_eq!(classic.approx_bytes(), own + classic_box + 32 + 16);
        assert_eq!(hybrid.approx_bytes(), own + hybrid_box + 1665 + 32);
        // Moved by its pointer: the context's own size does not grow with the AEAD state.
        #[cfg(target_pointer_width = "64")]
        assert!(own <= 64, "{own}");
        assert!(
            hybrid.approx_bytes() < 16 * 1024,
            "{}",
            hybrid.approx_bytes()
        );
    }

    /// A sealing that fails pins no suite, whatever failed: a restored configuration whose key
    /// is not usable, the random source, a request that cannot be encoded; on every checked path
    /// (inline, pooled). The request can then be sealed under another suite, which the first
    /// successful sealing pins.
    #[test]
    fn a_failed_sealing_pins_no_suite() {
        let [classic, hybrid] = configs(3, 0x21);
        let floor = PqFloor::None;
        let mut pin = SuitePin::new();

        // A restored hybrid configuration whose ML-KEM key fails the modulus check: refused
        // as selection refuses it.
        let mut bytes = hybrid.to_bytes();
        bytes[3..].fill(0xff);
        let unusable = SuiteKeyConfig::from_bytes(&bytes).unwrap();
        assert!(matches!(
            encapsulate_chunked_request_checked(&unusable, floor, &mut pin, b"req"),
            Err(Error::KeyConfig(_))
        ));
        assert!(matches!(
            encapsulate_chunked_request_checked_with_rng(
                &unusable,
                floor,
                &mut pin,
                b"req",
                &mut SeededRng::new(5)
            ),
            Err(Error::KeyConfig(_))
        ));
        // A restored classic configuration HPKE refuses (the all-zero key): as before.
        let mut bytes = classic.to_bytes();
        bytes[1..].fill(0);
        let unusable = SuiteKeyConfig::from_bytes(&bytes).unwrap();
        assert!(matches!(
            encapsulate_chunked_request_checked(&unusable, floor, &mut pin, b"req"),
            Err(Error::Seal(_))
        ));
        assert!(matches!(
            prepare_chunked_request_for(&unusable),
            Err(Error::Seal(_))
        ));
        assert_eq!(pin.suite(), None, "an unusable key pins nothing");

        // A request too large to encode for the suite.
        let huge = crate::Request {
            method: "POST".into(),
            authority: "backend.test".into(),
            path: "/x".into(),
            headers: vec![],
            body: vec![1; crate::bhttp_codec::MAX_REQUEST_CONTENT_BYTES],
        };
        assert!(matches!(
            encapsulate_request_checked(&hybrid, floor, &mut pin, &huge),
            Err(Error::TooLarge { .. })
        ));
        let prepared =
            prepare_chunked_request_for_with_rng(&hybrid, &mut SeededRng::new(6)).unwrap();
        assert!(matches!(
            prepared.seal_request_for(&hybrid, floor, &mut pin, &huge),
            Err(Error::TooLarge { .. })
        ));
        assert_eq!(pin.suite(), None, "an encoding failure pins nothing");

        // The random source fails: the operating system's (which then gives zeros, a P-384
        // scalar the hybrid suite rejects every time) under both suites, and a deterministic
        // source whose every P-384 draw is rejected.
        OS_ENTROPY_FAILS.with(|f| f.set(true));
        let empty = crate::Request {
            body: vec![],
            ..huge.clone()
        };
        let failed = [
            encapsulate_chunked_request_checked(&classic, floor, &mut pin, b"req"),
            encapsulate_request_checked(&classic, floor, &mut pin, &empty),
            encapsulate_chunked_request_checked(&hybrid, floor, &mut pin, b"req"),
            encapsulate_request_checked(&hybrid, floor, &mut pin, &empty),
        ];
        let pooled = [
            prepare_chunked_request_for(&classic).err(),
            prepare_chunked_request_for(&hybrid).err(),
        ];
        OS_ENTROPY_FAILS.with(|f| f.set(false));
        assert!(failed.iter().all(|r| matches!(r, Err(Error::Seal(_)))));
        assert!(
            pooled.iter().all(|e| matches!(e, Some(Error::Seal(_)))),
            "a context prepared from a failed random source is never returned"
        );
        assert!(matches!(
            encapsulate_chunked_request_checked_with_rng(
                &hybrid,
                floor,
                &mut pin,
                b"req",
                &mut RejectingRng::new(usize::MAX, 9)
            ),
            Err(Error::Seal(_))
        ));
        assert!(matches!(
            prepare_chunked_request_for_with_rng(&hybrid, &mut RejectingRng::new(usize::MAX, 9)),
            Err(Error::Seal(_))
        ));
        assert_eq!(pin.suite(), None, "a failed random source pins nothing");

        // The retry under the hybrid suite is sealed and pins it; the classic suite is then
        // refused, inline and pooled, and nothing changes the pin.
        encapsulate_chunked_request_checked(&hybrid, floor, &mut pin, b"req").unwrap();
        let hybrid_suite = Some(Suite::MlKem1024P384HkdfSha384Aes256Gcm);
        assert_eq!(pin.suite(), hybrid_suite);
        assert!(matches!(
            encapsulate_chunked_request_checked(&classic, floor, &mut pin, b"req"),
            Err(Error::KeyConfig(_))
        ));
        let prepared =
            prepare_chunked_request_for_with_rng(&classic, &mut SeededRng::new(7)).unwrap();
        assert!(matches!(
            prepared.seal_for(&classic, floor, &mut pin, b"req"),
            Err(Error::KeyConfig(_))
        ));
        assert_eq!(pin.suite(), hybrid_suite);
        // A pooled context of the pinned suite seals.
        let prepared =
            prepare_chunked_request_for_with_rng(&hybrid, &mut SeededRng::new(8)).unwrap();
        prepared.seal_for(&hybrid, floor, &mut pin, b"req").unwrap();

        // The other direction: a hybrid sealing that fails (its random source never gives a
        // usable scalar) pins nothing; the retry under the classic suite seals and pins it, and
        // the hybrid suite is then refused.
        let mut pin = SuitePin::new();
        assert!(matches!(
            encapsulate_chunked_request_checked_with_rng(
                &hybrid,
                floor,
                &mut pin,
                b"req",
                &mut RejectingRng::new(usize::MAX, 14)
            ),
            Err(Error::Seal(_))
        ));
        assert_eq!(pin.suite(), None);
        encapsulate_chunked_request_checked_with_rng(
            &classic,
            floor,
            &mut pin,
            b"req",
            &mut SeededRng::new(15),
        )
        .unwrap();
        assert_eq!(pin.suite(), Some(Suite::X25519HkdfSha256Aes128Gcm));
        assert!(matches!(
            encapsulate_chunked_request_checked(&hybrid, floor, &mut pin, b"req"),
            Err(Error::KeyConfig(_))
        ));
        assert_eq!(pin.suite(), Some(Suite::X25519HkdfSha256Aes128Gcm));
    }

    /// A source that must never be drawn from.
    struct UntouchedRng;

    impl rand_core::TryRng for UntouchedRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            panic!("drawn from for a key that is refused")
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            panic!("drawn from for a key that is refused")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            panic!("drawn from for a key that is refused")
        }
    }

    impl rand_core::TryCryptoRng for UntouchedRng {}

    /// Selection checks a hybrid key by its encoding only, under every preset, and leaves its
    /// encapsulation to the first sealing: a key that sealing refuses is selected, then refused
    /// by every sealing (each inline path and the pool's), before anything is drawn, with the
    /// error selection gives an unusable key, nothing sealed and nothing pinned. Another key
    /// seals as before, and a classic key is still sealed to at selection.
    #[test]
    fn a_hybrid_key_is_refused_at_its_first_sealing_with_the_selection_error() {
        use hpke::Kem as _;
        let (_, refused) = MlKem1024P384::derive_keypair(&[0x61; 32]);
        let refused = refused.to_bytes().to_vec();
        let guard = refuse_at_sealing(&refused);
        let doc = document(4, 0x0051, &refused, 2, 2);
        let request = crate::Request::new("GET", "backend.test", "/x");
        // What selection answers for a key whose encoding is refused.
        let mut invalid = refused.clone();
        invalid[1568..].fill(0);
        let selection_error =
            SuiteKeyConfig::select(&document(4, 0x0051, &invalid, 2, 2), PqFloor::None)
                .unwrap_err()
                .to_string();
        for selection in crate::encapsulation::tests::PRESETS {
            for floor in [PqFloor::None, PqFloor::Pq1] {
                let config = SuiteKeyConfig::select_with(&doc, &selection, floor).unwrap();
                assert_eq!(config.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);
                let mut pin = SuitePin::new();
                let errors = [
                    prepare_chunked_request_for(&config).err(),
                    prepare_chunked_request_for_with_rng(&config, &mut UntouchedRng).err(),
                    encapsulate_chunked_request_for(&config, b"req").err(),
                    encapsulate_chunked_request_for_with_rng(&config, b"req", &mut UntouchedRng)
                        .err(),
                    encapsulate_chunked_request_checked(&config, floor, &mut pin, b"req").err(),
                    encapsulate_chunked_request_checked_with_rng(
                        &config,
                        floor,
                        &mut pin,
                        b"req",
                        &mut UntouchedRng,
                    )
                    .err(),
                    encapsulate_request_checked(&config, floor, &mut pin, &request).err(),
                ];
                for (i, error) in errors.into_iter().enumerate() {
                    let error = error.unwrap_or_else(|| panic!("sealing {i} sealed"));
                    assert!(
                        matches!(error, Error::KeyConfig(_)),
                        "sealing {i}: {error:?}"
                    );
                    assert_eq!(error.to_string(), selection_error, "sealing {i}");
                }
                assert_eq!(pin.suite(), None, "a refused key pins nothing");
                // Restored from its byte form, the same.
                let restored = SuiteKeyConfig::from_bytes(&config.to_bytes()).unwrap();
                assert!(matches!(
                    prepare_chunked_request_for(&restored),
                    Err(Error::KeyConfig(_))
                ));
            }
        }
        drop(guard);
        let config = SuiteKeyConfig::select(&doc, PqFloor::Pq1).unwrap();
        prepare_chunked_request_for(&config).unwrap();
        // Another hybrid key on the same thread is selected and seals, inline and pooled.
        let [_, hybrid] = configs(5, 0x62);
        let mut pin = SuitePin::new();
        encapsulate_chunked_request_checked(&hybrid, PqFloor::Pq1, &mut pin, b"req").unwrap();
        prepare_chunked_request_for(&hybrid)
            .unwrap()
            .seal_for(&hybrid, PqFloor::Pq1, &mut pin, b"req")
            .unwrap();
        // The classic suite is unchanged: an all-zero key is refused at selection under the
        // library's rules (sealed to there), and sealing to a restored one is a `Seal` error.
        let zero = document(4, 0x0020, &[0; 32], 1, 1);
        assert!(matches!(
            SuiteKeyConfig::select(&zero, PqFloor::None),
            Err(Error::KeyConfig(_))
        ));
        assert!(
            SuiteKeyConfig::select_with(&zero, &crate::KeySelection::ANDROID, PqFloor::None)
                .is_ok()
        );
    }

    /// Selection never seals to a hybrid key: with the operating system's random source
    /// failing (every sealing then fails), a document of a hybrid key alone is still selected
    /// under every preset, the library's (`validate_key`) included.
    #[test]
    fn selection_does_not_seal_to_a_hybrid_key() {
        use hpke::Kem as _;
        let (_, key) = MlKem1024P384::derive_keypair(&[0x63; 32]);
        let doc = document(6, 0x0051, &key.to_bytes(), 2, 2);
        let config = SuiteKeyConfig::select(&doc, PqFloor::Pq1).unwrap();
        OS_ENTROPY_FAILS.with(|f| f.set(true));
        let selected: Vec<_> = crate::encapsulation::tests::PRESETS
            .iter()
            .map(|selection| SuiteKeyConfig::select_with(&doc, selection, PqFloor::Pq1))
            .collect();
        let sealed = encapsulate_chunked_request_for(&config, b"req");
        OS_ENTROPY_FAILS.with(|f| f.set(false));
        for (selection, chosen) in crate::encapsulation::tests::PRESETS.iter().zip(selected) {
            assert_eq!(
                chosen.as_ref().ok(),
                Some(&config),
                "{selection:?}: {chosen:?}"
            );
        }
        assert!(matches!(sealed, Err(Error::Seal(_))), "the source did fail");
    }

    /// Every invalid hybrid key that selection refuses, restored with `from_bytes` (never
    /// selected), is refused by every sealing, inline and pooled, with selection's error, before
    /// anything is drawn, and pins nothing.
    #[test]
    fn a_restored_invalid_hybrid_key_is_refused_by_every_sealing() {
        let request = crate::Request::new("GET", "backend.test", "/x");
        for (name, key) in crate::encapsulation::tests::invalid_hybrid_keys() {
            let selection_error =
                SuiteKeyConfig::select(&document(4, 0x0051, &key, 2, 2), PqFloor::None)
                    .unwrap_err()
                    .to_string();
            let mut bytes = 0x0051u16.to_be_bytes().to_vec();
            bytes.push(4);
            bytes.extend_from_slice(&key);
            let config = SuiteKeyConfig::from_bytes(&bytes).unwrap();
            let mut pin = SuitePin::new();
            let errors = [
                prepare_chunked_request_for(&config).err(),
                prepare_chunked_request_for_with_rng(&config, &mut UntouchedRng).err(),
                encapsulate_chunked_request_for(&config, b"req").err(),
                encapsulate_chunked_request_for_with_rng(&config, b"req", &mut UntouchedRng).err(),
                encapsulate_chunked_request_checked(&config, PqFloor::Pq1, &mut pin, b"req").err(),
                encapsulate_chunked_request_checked_with_rng(
                    &config,
                    PqFloor::Pq1,
                    &mut pin,
                    b"req",
                    &mut UntouchedRng,
                )
                .err(),
                encapsulate_request_checked(&config, PqFloor::Pq1, &mut pin, &request).err(),
            ];
            for (i, error) in errors.into_iter().enumerate() {
                let error = error.unwrap_or_else(|| panic!("{name}: sealing {i} sealed"));
                assert!(
                    matches!(error, Error::KeyConfig(_)),
                    "{name}: sealing {i}: {error:?}"
                );
                assert_eq!(error.to_string(), selection_error, "{name}: sealing {i}");
            }
            assert_eq!(pin.suite(), None, "{name}: a refused key pins nothing");
        }
    }

    /// A deterministic source whose bytes 32 to `32 + 48 * rejected` are `0xff` (after the 32
    /// bytes ML-KEM-1024 draws first: `rejected` P-384 scalar draws at or above the group
    /// order, each rejected), the rest from [`SeededRng`]; it counts what was drawn.
    struct RejectingRng {
        rejected_bytes: usize,
        drawn: usize,
        inner: SeededRng,
    }

    impl RejectingRng {
        fn new(rejected: usize, seed: u64) -> Self {
            Self {
                rejected_bytes: rejected.saturating_mul(48),
                drawn: 0,
                inner: SeededRng::new(seed),
            }
        }
    }

    impl rand_core::TryRng for RejectingRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            self.inner.fill_bytes(dest);
            for byte in dest.iter_mut() {
                if self.drawn >= 32 && self.drawn - 32 < self.rejected_bytes {
                    *byte = 0xff;
                }
                self.drawn += 1;
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for RejectingRng {}

    /// The ephemeral P-384 scalar of the hybrid suite is drawn by rejection sampling: a sealing
    /// draws exactly 80 bytes (32 classic) when nothing is rejected; rejected candidates are
    /// drawn again, 83 of them and then a usable one seal normally; 84 rejected candidates
    /// reach the bound, the sealing fails with [`Error::Seal`], and the caller's RNG is not read
    /// again after that (4064 bytes drawn either way: 32 + 84 * 48).
    #[test]
    fn rejected_ephemeral_scalars_are_drawn_again_within_a_bound() {
        let [classic, hybrid] = configs(5, 0x31);
        let mut rng = RejectingRng::new(0, 10);
        prepare_chunked_request_for_with_rng(&classic, &mut rng).unwrap();
        assert_eq!(rng.drawn, 32);
        let mut rng = RejectingRng::new(0, 10);
        prepare_chunked_request_for_with_rng(&hybrid, &mut rng).unwrap();
        assert_eq!(
            rng.drawn, 80,
            "an hpke upgrade changed what a hybrid sealing draws"
        );

        let mut rng = RejectingRng::new(83, 11);
        let prepared = prepare_chunked_request_for_with_rng(&hybrid, &mut rng).unwrap();
        assert_eq!(rng.drawn, 32 + 84 * 48);
        assert!(prepared.is_for(&hybrid));
        let (sealed, _opener) = prepared.seal_unchecked(b"request").unwrap();
        assert_eq!(&sealed[1..3], &[0x00, 0x51]);

        for rejected in [84, usize::MAX] {
            let mut rng = RejectingRng::new(rejected, 12);
            assert!(matches!(
                prepare_chunked_request_for_with_rng(&hybrid, &mut rng),
                Err(Error::Seal(_))
            ));
            assert_eq!(rng.drawn, 32 + 84 * 48, "nothing read after the bound");
            let mut rng = RejectingRng::new(rejected, 13);
            assert!(matches!(
                encapsulate_chunked_request_for_with_rng(&hybrid, b"request", &mut rng),
                Err(Error::Seal(_))
            ));
            assert_eq!(rng.drawn, 32 + 84 * 48);
        }
    }
}
