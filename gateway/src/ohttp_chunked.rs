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

//! Chunked OHTTP (draft-ietf-ohai-chunked-ohttp-08) — request decapsulation.
//!
//! Responses are sealed by `chunked_stream::encode_response_stream`. Both suites of `hpke.rs`
//! use this framing; only `Nenc`, the KDF, the AEAD and `max(Nn, Nk)` differ.

use crate::hpke::{KeyState, ResponseContext, Suite};
use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};

/// Content type for chunked OHTTP requests.
pub const CONTENT_TYPE_CHUNKED_REQ: &str = "message/ohttp-chunked-req";

/// Content type for chunked OHTTP responses.
pub const CONTENT_TYPE_CHUNKED_RES: &str = "message/ohttp-chunked-res";

/// AAD for the final chunk.
const AAD_FINAL: &[u8] = b"final";

/// `key_id(1) || kem_id(2) || kdf_id(2) || aead_id(2)`
const HDR_LEN: usize = 7;

/// An Encapsulated Request whose every chunk, the final one included, has been opened.
pub struct OpenedRequest {
    /// The Binary HTTP request (known-length per the ZIP; either framing is accepted).
    pub plaintext: Vec<u8>,
    /// The context the response is sealed under.
    pub response_ctx: ResponseContext,
    /// The replay identity: `<hex>` of the request's replay entry `replay:<network>:<hex>` (see
    /// `open_chunked_request`).
    pub replay_id: [u8; 32],
}

/// The checks of an Encapsulated Request that cost no KEM work, in this order: the header is
/// complete, it names a suite the gateway speaks, its key id is a key of that suite, and the
/// body holds at least the suite's shortest request (`hdr`, the exact `Nenc` bytes of `enc`, an
/// empty final chunk). Returns the suite. [`open_chunked_request`] makes them
/// first; the gateway also makes them before a request may wait for a decapsulation slot, so a
/// request that names nothing the gateway holds is refused before it costs anything else.
pub fn precheck(body: &[u8], key_state: &KeyState) -> Result<Suite> {
    let truncated = |need: usize| {
        anyhow!("truncated: {need} bytes needed, {} remain", body.len())
            .context("Failed to read chunked request header")
    };
    let hdr = body.get(..HDR_LEN).ok_or_else(|| truncated(HDR_LEN))?;
    let kem_id = u16::from_be_bytes([hdr[1], hdr[2]]);
    let kdf_id = u16::from_be_bytes([hdr[3], hdr[4]]);
    let aead_id = u16::from_be_bytes([hdr[5], hdr[6]]);
    let Some(suite) = Suite::from_ids(kem_id, kdf_id, aead_id) else {
        return Err(anyhow!(
            "Unsupported HPKE suite kem=0x{:04x} kdf=0x{:04x} aead=0x{:04x}",
            kem_id,
            kdf_id,
            aead_id
        ));
    };
    let suite = key_state.suite_of(hdr[0], suite)?;
    if body.len() < HDR_LEN + suite.n_enc() {
        return Err(truncated(HDR_LEN + suite.n_enc()));
    }
    if body.len() < suite.min_request_len() {
        return Err(anyhow!(
            "Encapsulated request of {} bytes is shorter than any request of the {} suite",
            body.len(),
            suite.label()
        ));
    }
    Ok(suite)
}

/// Open a chunked OHTTP request (draft-ietf-ohai-chunked-ohttp-08 §4, §6.1).
///
/// The request format is:
/// - Header: `key_id || kem_id || kdf_id || aead_id || enc`
/// - Non-final chunks: `varint(len) || sealed_chunk`
/// - Final chunk: `varint(0) || sealed_final_chunk` (AAD = "final")
///
/// Returns the plaintext (a Binary HTTP request, known-length per the ZIP; either framing is
/// accepted), the response context and the replay identity. It fails unless every chunk, the
/// final one included, opens.
///
/// Acceptance policy: a chunk length or the final marker must use the shortest QUIC varint
/// encoding of its value. This is stricter than RFC 9000 §16, which also permits longer
/// encodings; the first-party client always writes the shortest one.
///
/// The replay identity (`OpenedRequest::replay_id`) is the SHA-256 of `hdr || enc`, then every
/// chunk with its length prefix, then the final marker and the final chunk; for an accepted
/// request it is the SHA-256 of `body`.
///
/// `body` is the whole Encapsulated Request, bounded by the caller (the handler reads at most
/// `MAX_ENCAPSULATED_REQUEST_BYTES`). Every declared length is checked against the bytes that
/// remain before it is used, so nothing is allocated from a declared length.
pub fn open_chunked_request(body: &[u8], key_state: &KeyState) -> Result<OpenedRequest> {
    // The cheap checks first: header, suite, key id, exact `Nenc`, shortest request.
    let suite = precheck(body, key_state)?;
    // `precheck` checked that the header and `enc` are there.
    let (header, mut rest) = body.split_at(HDR_LEN + suite.n_enc());
    let hdr = &header[..HDR_LEN];
    let enc = &header[HDR_LEN..];

    // Set up HPKE decapsulation context
    let (mut open_chunk, secret, suite) =
        key_state.setup_chunked_decapsulation(hdr[0], hdr, enc)?;
    // Built at once: every later error drops it, which clears the exported secret.
    let response_ctx = ResponseContext {
        suite,
        enc: enc.to_vec(),
        secret,
    };

    let mut identity = Sha256::new();
    identity.update(header);

    // Decrypt chunks (the plaintext grows only by chunks that opened)
    let mut plaintext = Vec::new();
    let mut chunks = 0u64;
    loop {
        chunks += 1;
        if chunks > MAX_REQUEST_CHUNKS {
            return Err(anyhow!("More than {MAX_REQUEST_CHUNKS} request chunks"));
        }
        let chunk_len = read_varint(&mut rest)?;

        if chunk_len == 0 {
            // Final chunk: the rest of the body.
            let sealed_final = std::mem::take(&mut rest);
            let final_chunk = open_chunk(sealed_final, AAD_FINAL)?;
            identity.update(canonical_varint(0));
            identity.update(sealed_final);
            plaintext.extend_from_slice(&final_chunk);
            break;
        }

        // Non-final chunk: its declared length must fit in what remains of the body.
        let sealed_chunk = take(&mut rest, chunk_len).context("Failed to read sealed chunk")?;

        let chunk = open_chunk(sealed_chunk, b"")?;

        if chunk.is_empty() {
            return Err(anyhow!("Non-final chunk must not be empty"));
        }

        identity.update(canonical_varint(chunk_len));
        identity.update(sealed_chunk);
        plaintext.extend_from_slice(&chunk);
    }

    Ok(OpenedRequest {
        plaintext,
        response_ctx,
        replay_id: identity.finalize().into(),
    })
}

/// The largest Encapsulated Request the gateway reads and opens (its body limit; ZIP: gateways
/// and relays accept at least 10 MiB).
pub const MAX_ENCAPSULATED_REQUEST_BYTES: usize = 10 * 1024 * 1024;

/// The most chunks a request may have, the final one included: as many as a request at the
/// size limit holds at the smallest chunk (a 1-byte length prefix, 1 byte of plaintext and the
/// 16-byte tag), plus the final chunk. Far below the HPKE sequence number's limit.
pub const MAX_REQUEST_CHUNKS: u64 = (MAX_ENCAPSULATED_REQUEST_BYTES / 18) as u64 + 1;

/// The next `n` bytes of `rest`, or an error when fewer remain.
fn take<'a>(rest: &mut &'a [u8], n: u64) -> Result<&'a [u8]> {
    let available = rest.len();
    let n = usize::try_from(n)
        .ok()
        .filter(|n| *n <= available)
        .ok_or_else(|| anyhow!("truncated: {n} bytes needed, {available} remain"))?;
    let (taken, tail) = rest.split_at(n);
    *rest = tail;
    Ok(taken)
}

/// Read a QUIC variable-length integer; only the shortest encoding of a value is accepted.
fn read_varint(rest: &mut &[u8]) -> Result<u64> {
    let first = *rest.first().ok_or_else(|| anyhow!("Truncated varint"))?;
    let len = 1usize << (first >> 6);
    let bytes = take(rest, len as u64).context("Truncated varint")?;
    let mut value = u64::from(first & 0x3f);
    for b in &bytes[1..] {
        value = (value << 8) | u64::from(*b);
    }
    if varint_len(value) != len {
        return Err(anyhow!(
            "Non-minimal varint encoding ({len} bytes for {value})"
        ));
    }
    Ok(value)
}

/// The length of the shortest QUIC varint encoding of `value` (at most 2^62 - 1).
fn varint_len(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// The shortest QUIC varint encoding of a value, on the stack.
struct Varint {
    bytes: [u8; 8],
    len: usize,
}

impl AsRef<[u8]> for Varint {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[8 - self.len..]
    }
}

/// The shortest QUIC varint encoding of `value`.
fn canonical_varint(value: u64) -> Varint {
    debug_assert!(value < 1 << 62, "{value} has no varint encoding");
    let len = varint_len(value);
    let tag = (len.trailing_zeros() as u64) << (8 * len - 2);
    Varint {
        bytes: (value | tag).to_be_bytes(),
        len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpke;
    use ::hpke::{
        aead::AesGcm128, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
        Serializable,
    };

    fn varint(bytes: &[u8]) -> Result<u64> {
        let mut rest = bytes;
        let value = read_varint(&mut rest)?;
        assert!(
            rest.is_empty(),
            "{bytes:02x?}: the whole varint is consumed"
        );
        Ok(value)
    }

    #[test]
    fn test_read_varint() {
        for (bytes, want) in [
            (vec![0x00u8], 0u64),
            (vec![0x3f], 63),
            (vec![0x40, 0x40], 64),
            (vec![0x7f, 0xff], 16383),
            (vec![0x80, 0x00, 0x40, 0x00], 16384),
            (vec![0xbf, 0xff, 0xff, 0xff], 0x3fff_ffff),
            (vec![0xc0, 0, 0, 0, 0x40, 0, 0, 0], 0x4000_0000),
            (vec![0xff; 8], (1 << 62) - 1),
        ] {
            assert_eq!(varint(&bytes).unwrap(), want);
        }
    }

    /// Non-shortest encodings are refused.
    #[test]
    fn test_read_varint_refuses_non_minimal_encodings() {
        for bytes in [
            vec![0x40u8, 0x00],
            vec![0x40, 0x3f],
            vec![0x80, 0x00, 0x00, 0x00],
            vec![0x80, 0x00, 0x3f, 0xff],
            vec![0xc0, 0, 0, 0, 0, 0, 0, 0],
            vec![0xc0, 0, 0, 0, 0x3f, 0xff, 0xff, 0xff],
        ] {
            let error = varint(&bytes).unwrap_err();
            assert!(
                error.to_string().contains("Non-minimal varint"),
                "{bytes:02x?}: {error}"
            );
        }
    }

    #[test]
    fn test_read_varint_refuses_truncated_encodings() {
        for bytes in [
            vec![],
            vec![0x40u8],
            vec![0x80, 0x00, 0x40],
            vec![0xc0, 0, 0, 0, 0x40, 0, 0],
        ] {
            let mut rest = &bytes[..];
            let error = format!("{:#}", read_varint(&mut rest).unwrap_err());
            assert!(error.contains("Truncated varint"), "{bytes:02x?}: {error}");
        }
    }

    #[test]
    fn canonical_varint_is_the_shortest_encoding() {
        for value in [
            0u64,
            1,
            63,
            64,
            16383,
            16384,
            0x3fff_ffff,
            0x4000_0000,
            (1 << 62) - 1,
        ] {
            let mut want = bytes::BytesMut::new();
            crate::chunked_stream::write_varint(&mut want, value);
            assert_eq!(canonical_varint(value).as_ref(), &want[..], "{value}");
            assert_eq!(varint(canonical_varint(value).as_ref()).unwrap(), value);
        }
    }

    fn keys() -> KeyState {
        KeyState::from_keys(&[(1, format!("{:064x}", 0xa1u64))], &[]).unwrap()
    }

    /// A request sealed to `keys` as a client seals it, before framing: `hdr || enc`, the sealed
    /// non-final chunks and the sealed final chunk.
    struct Sealed {
        header: Vec<u8>,
        chunks: Vec<Vec<u8>>,
        last: Vec<u8>,
    }

    fn seal(keys: &KeyState, chunks: &[&[u8]], last: &[u8]) -> Sealed {
        let config = keys.public_config();
        let mut header = vec![config[2]];
        header.extend_from_slice(&hpke::KEM_ID.to_be_bytes());
        header.extend_from_slice(&hpke::KDF_ID.to_be_bytes());
        header.extend_from_slice(&hpke::AEAD_ID.to_be_bytes());
        let mut info = b"message/bhttp chunked request".to_vec();
        info.push(0);
        info.extend_from_slice(&header);
        let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&config[5..37]).unwrap();
        let (enc, mut ctx) = ::hpke::setup_sender::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pk,
            &info,
        )
        .unwrap();
        header.extend_from_slice(&enc.to_bytes());
        let chunks = chunks.iter().map(|c| ctx.seal(c, b"").unwrap()).collect();
        let last = ctx.seal(last, AAD_FINAL).unwrap();
        Sealed {
            header,
            chunks,
            last,
        }
    }

    /// `value` as a QUIC varint of `width` bytes (1, 2, 4 or 8).
    fn varint_of_width(value: u64, width: usize) -> Vec<u8> {
        let tag = u64::from(width.trailing_zeros()) << (8 * width - 2);
        (value | tag).to_be_bytes()[8 - width..].to_vec()
    }

    impl Sealed {
        /// The request on the wire, chunk `i`'s length prefix `width(i)` bytes wide (the final
        /// marker is `i == chunks.len()`); 0 = the shortest encoding.
        fn framed(&self, width: impl Fn(usize) -> usize) -> Vec<u8> {
            let prefix = |i: usize, value: u64| match width(i) {
                0 => canonical_varint(value).as_ref().to_vec(),
                w => varint_of_width(value, w),
            };
            let mut out = self.header.clone();
            for (i, chunk) in self.chunks.iter().enumerate() {
                out.extend_from_slice(&prefix(i, chunk.len() as u64));
                out.extend_from_slice(chunk);
            }
            out.extend_from_slice(&prefix(self.chunks.len(), 0));
            out.extend_from_slice(&self.last);
            out
        }

        fn minimal(&self) -> Vec<u8> {
            self.framed(|_| 0)
        }
    }

    fn open(keys: &KeyState, wire: &[u8]) -> Result<OpenedRequest> {
        open_chunked_request(wire, keys)
    }

    /// Chunks whose sealed lengths take 1-, 2- and 4-byte prefixes.
    const CHUNKS: [&[u8]; 3] = [&[1; 10], &[2; 100], &[3; 20_000]];

    /// The replay identity of a request is the SHA-256 of its bytes, and the same bytes again
    /// have the same identity.
    #[test]
    fn the_identity_of_a_request_is_the_hash_of_its_bytes() {
        let keys = keys();
        let sealed = seal(&keys, &CHUNKS, &[]);
        let wire = sealed.minimal();
        let opened = open(&keys, &wire).unwrap();
        assert_eq!(opened.plaintext, CHUNKS.concat());
        assert_eq!(opened.replay_id, <[u8; 32]>::from(Sha256::digest(&wire)));
        assert_eq!(open(&keys, &wire).unwrap().replay_id, opened.replay_id);
        // Only the final chunk (an empty request).
        let empty = seal(&keys, &[], &[]).minimal();
        assert_eq!(
            open(&keys, &empty).unwrap().replay_id,
            <[u8; 32]>::from(Sha256::digest(&empty))
        );
    }

    /// A final chunk that carries data: part of the plaintext and of the identity.
    #[test]
    fn a_non_empty_final_chunk_is_part_of_the_identity() {
        let keys = keys();
        for (chunks, last) in [(&CHUNKS[..], &[4u8; 300][..]), (&[][..], &[5u8; 70][..])] {
            let wire = seal(&keys, chunks, last).minimal();
            let opened = open(&keys, &wire).unwrap();
            assert_eq!(opened.plaintext, [chunks.concat(), last.to_vec()].concat());
            assert_eq!(opened.replay_id, <[u8; 32]>::from(Sha256::digest(&wire)));
        }
    }

    /// Another encapsulation of the same request (another `enc`) is another request.
    #[test]
    fn another_encapsulation_has_another_identity() {
        let keys = keys();
        let a = open(&keys, &seal(&keys, &CHUNKS, &[]).minimal()).unwrap();
        let b = open(&keys, &seal(&keys, &CHUNKS, &[]).minimal()).unwrap();
        assert_eq!(a.plaintext, b.plaintext);
        assert_ne!(a.replay_id, b.replay_id);
    }

    /// Non-shortest encodings of a chunk length or of the final marker are refused.
    #[test]
    fn non_minimal_length_prefixes_are_refused() {
        let keys = keys();
        let sealed = seal(&keys, &CHUNKS, &[]);
        let minimal_widths = [1usize, 2, 4, 1];
        for (at, &minimal) in minimal_widths.iter().enumerate() {
            for width in [2usize, 4, 8].into_iter().filter(|w| *w > minimal) {
                let wire = sealed.framed(|i| if i == at { width } else { 0 });
                let error = match open(&keys, &wire) {
                    Err(e) => format!("{e:#}"),
                    Ok(_) => panic!("prefix {at} at {width} bytes opened"),
                };
                assert!(
                    error.contains("Non-minimal varint"),
                    "{at}/{width}: {error}"
                );
            }
        }
        let empty = seal(&keys, &[], &[]);
        assert!(open(&keys, &empty.framed(|_| 2)).is_err());
        assert!(open(&keys, &sealed.minimal()).is_ok());
        assert!(open(&keys, &empty.minimal()).is_ok());
    }

    /// Malformed requests built from one valid request: none opens.
    fn malformed(wire: &[u8], first_chunk_len: usize) -> Vec<(&'static str, Vec<u8>)> {
        // hdr(7) || enc(32) || one-byte length of the first chunk || the first chunk || ...
        let at = HDR_LEN + hpke::N_ENC;
        let mut cases = Vec::new();
        let mut v = wire[..at].to_vec();
        v.push(0x40);
        cases.push(("truncated varint", v));
        cases.push((
            "truncated ciphertext",
            wire[..at + 1 + first_chunk_len - 1].to_vec(),
        ));
        cases.push((
            "missing final chunk",
            wire[..at + 1 + first_chunk_len].to_vec(),
        ));
        let mut v = wire.to_vec();
        v.push(0);
        cases.push(("appended bytes", v));
        let mut v = wire.to_vec();
        v[at + 1] ^= 1;
        cases.push(("tampered non-final chunk", v));
        let mut v = wire.to_vec();
        *v.last_mut().unwrap() ^= 1;
        cases.push(("tampered final chunk", v));
        for i in 0..HDR_LEN {
            let mut v = wire.to_vec();
            v[i] ^= 1;
            cases.push(("tampered hdr byte", v));
        }
        let mut v = wire.to_vec();
        v[HDR_LEN + hpke::N_ENC - 1] ^= 0x80;
        cases.push(("enc with bit 255 flipped", v));
        cases.push(("truncated header", wire[..at - 1].to_vec()));
        cases
    }

    #[test]
    fn malformed_requests_are_refused() {
        let keys = keys();
        let sealed = seal(&keys, &CHUNKS[..1], &[]);
        let wire = sealed.minimal();
        assert!(open(&keys, &wire).is_ok());
        for (what, bytes) in malformed(&wire, sealed.chunks[0].len()) {
            assert!(open(&keys, &bytes).is_err(), "{what} opened");
        }
    }
}
