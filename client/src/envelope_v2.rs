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

//! The version 2 key-configuration envelope: a binary document signed twice, with Ed25519 and
//! with SLH-DSA-SHA2-256s, served on its own path (`/ohttp-configs/signed/v2`) next to the
//! version 1 envelope, which it leaves unchanged.
//!
//! Layout (integers big-endian, every length explicit, no optional field; any trailing byte,
//! unknown version or out-of-range length refuses the envelope):
//!
//! | Field | Bytes |
//! |---|---|
//! | `magic` `ZOHTTPE2` | 8 |
//! | `version` = 2 | 1 |
//! | `network` | 1 + length (ASCII, 1 to 16 bytes) |
//! | `signing_generation` | 8 |
//! | `min_signing_generation` | 8 |
//! | `keyset_generation` | 8 |
//! | `policy_version` (1 or 2) | 2 |
//! | `pq_floor` (0 none, 1 `pq1`) | 1 |
//! | `not_before`, `not_after` | 8 + 8 |
//! | `configs` (`application/ohttp-keys`) | 4 + length (at most 16 KiB) |
//! | `weights` (the version 2 relay weights object: empty under policy 1, present under 2) | 4 + length |
//! | `sig_ed25519`: `alg` 0x01, `key_id`, signature | 1 + 32 + 64 |
//! | `sig_slh_dsa`: `alg` 0x02, `key_id`, signature | 1 + 32 + 29,792 |
//!
//! The transcript `T` is every byte from `magic` to the end of `weights`. The Ed25519 signature
//! (RFC 8032) is over `"zodl-ohttp-envelope-v2" || 0x00 || T`; the SLH-DSA-SHA2-256s signature
//! is FIPS 205 `slh_sign` (Algorithm 22, pure, not the pre-hash variant) of `T` under the context
//! `"zodl-ohttp-envelope-v2"`, signed deterministically, so that every origin publishes the same
//! bytes for an issuance slot. `key_id` is the SHA-256 of the signing public key.
//!
//! An envelope is accepted only through an [`EnvelopeV2Verifier`]: both signatures verify with
//! the configured key pair whose signing generation equals the envelope's own, and the
//! anti-rollback state machine ([`crate::AntiRollback`]) accepts its generations, floor,
//! configurations and validity start, persisted before the configurations are handed out
//! ([`AcceptedEnvelopeV2`]). Policy version 1 ([`ENVELOPE_V2_POLICY_VERSION`]) carries no relay
//! weights object (its length is 0; any other is refused). Policy version 2
//! ([`ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS`]) carries one (at least one byte; an empty one is
//! refused): the version 2 relay weights object (`docs/relay-weights.md`, "Version 2"), which
//! the envelope's signatures cover but which is checked on its own, by its own two signatures
//! and the relay weights state, when it is taken
//! (`OhttpConfig::take_relay_weights_v2_from_envelope_v2`, feature `unstable-relay-weights-v2`):
//! an object that does not
//! check out is ignored and never refuses the envelope or its configurations. Any other policy
//! version refuses the envelope.
//!
//! Unstable (feature `unstable-anti-rollback`), like the state machine it feeds.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use sha2::{Digest, Sha256};
use slh_dsa::Sha2_256s;

use std::sync::{Arc, Mutex};

use crate::rollback::{AntiRollback, EnvelopeCandidate, RollbackError};
use crate::signed::Network;
use crate::suite::PqFloor;
use crate::Error;

/// The first bytes of every version 2 envelope.
pub const ENVELOPE_V2_MAGIC: &[u8; 8] = b"ZOHTTPE2";
/// The envelope's version byte.
pub const ENVELOPE_V2_VERSION: u8 = 2;
/// The signatures' domain separator (Ed25519) and context string (SLH-DSA).
pub const ENVELOPE_V2_CONTEXT: &[u8] = b"zodl-ohttp-envelope-v2";
/// The `policy_version` of an envelope that carries no relay weights object.
pub const ENVELOPE_V2_POLICY_VERSION: u16 = 1;
/// The `policy_version` of an envelope that carries a version 2 relay weights object. The two
/// are the only ones this crate implements.
pub const ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS: u16 = 2;
/// The most bytes a version 2 envelope may have over HTTP, checked before it is parsed.
pub const MAX_ENVELOPE_V2_BYTES: usize = 96 * 1024;
/// The most bytes of `configs` in a version 2 envelope.
pub const MAX_ENVELOPE_V2_CONFIGS_BYTES: usize = 16 * 1024;
/// The most bytes of the relay weights object in a version 2 envelope: a 4096-byte payload and
/// its two signatures (Ed25519 and ML-DSA-87, each with its `alg` and `key_id`).
pub const MAX_ENVELOPE_V2_WEIGHTS_BYTES: usize = 4096 + (1 + 32 + 64) + (1 + 32 + 4627);
/// The longest validity a version 2 envelope may claim, and how far past now it may end.
pub const ENVELOPE_V2_MAX_VALIDITY_SECS: u64 = 86_400;
/// The clock skew allowed on each side of a version 2 envelope's validity window.
pub const ENVELOPE_V2_CLOCK_SKEW_SECS: u64 = crate::rollback::TIME_SKEW_SECS;
/// The `alg` id of the Ed25519 signature.
pub const SIG_ALG_ED25519: u8 = 0x01;
/// The `alg` id of the SLH-DSA-SHA2-256s signature (pure, deterministic, with the context).
pub const SIG_ALG_SLH_DSA_SHA2_256S: u8 = 0x02;
/// The length of an SLH-DSA-SHA2-256s signature (FIPS 205, Table 2).
pub const SLH_DSA_SHA2_256S_SIGNATURE_BYTES: usize = 29_792;
/// The length of an SLH-DSA-SHA2-256s public key (`PK.seed || PK.root`).
pub const SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES: usize = 64;
/// The name of the Ed25519 half of a configured key pair (`ed25519:<generation>:<hex>`).
pub const KEY_ALG_ED25519: &str = "ed25519";
/// The name of the SLH-DSA half of a configured key pair (`slh-dsa-sha2-256s:<generation>:<hex>`).
pub const KEY_ALG_SLH_DSA_SHA2_256S: &str = "slh-dsa-sha2-256s";
/// The most key pairs configured per network: the current one and its successor.
pub const MAX_ENVELOPE_V2_KEY_PAIRS: usize = 2;

/// The longest network name the envelope may carry.
const MAX_NETWORK_BYTES: usize = 16;
const ED25519_SIG_FIELD: usize = 1 + 32 + 64;
const SLH_DSA_SIG_FIELD: usize = 1 + 32 + SLH_DSA_SHA2_256S_SIGNATURE_BYTES;

/// The fields of a version 2 envelope's transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeV2Fields<'a> {
    /// `mainnet` or `testnet`.
    pub network: &'a str,
    /// The generation of the key pair that signs it.
    pub signing_generation: u64,
    /// The revocation floor: the lowest signing generation still accepted.
    pub min_signing_generation: u64,
    /// Raised at every change of the advertised keys.
    pub keyset_generation: u64,
    /// The rules' version ([`ENVELOPE_V2_POLICY_VERSION`] without a relay weights object,
    /// [`ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS`] with one).
    pub policy_version: u16,
    /// The signed post-quantum floor, as its level number ([`PqFloor::level`]).
    pub pq_floor: u8,
    /// Start of the validity, Unix seconds.
    pub not_before: u64,
    /// End of the validity, Unix seconds.
    pub not_after: u64,
    /// The `application/ohttp-keys` document.
    pub configs: &'a [u8],
    /// The relay weights object (empty under policy version 1).
    pub weights: &'a [u8],
}

impl EnvelopeV2Fields<'_> {
    /// The transcript `T` the two signatures cover. [`Error::KeyConfig`] when a field is out of
    /// range (network name, `configs` or `weights` too long).
    pub fn transcript(&self) -> Result<Vec<u8>, Error> {
        let refused = |why: &str| Error::KeyConfig(format!("v2 envelope: {why}"));
        let network = self.network.as_bytes();
        if network.is_empty() || network.len() > MAX_NETWORK_BYTES || !self.network.is_ascii() {
            return Err(refused("network name out of range"));
        }
        if self.configs.len() > MAX_ENVELOPE_V2_CONFIGS_BYTES {
            return Err(refused("configs too long"));
        }
        if self.weights.len() > MAX_ENVELOPE_V2_WEIGHTS_BYTES {
            return Err(refused("relay weights object too long"));
        }
        let mut t = Vec::with_capacity(
            8 + 1
                + 1
                + network.len()
                + 8 * 3
                + 2
                + 1
                + 16
                + 4
                + self.configs.len()
                + 4
                + self.weights.len(),
        );
        t.extend_from_slice(ENVELOPE_V2_MAGIC);
        t.push(ENVELOPE_V2_VERSION);
        t.push(network.len() as u8);
        t.extend_from_slice(network);
        t.extend_from_slice(&self.signing_generation.to_be_bytes());
        t.extend_from_slice(&self.min_signing_generation.to_be_bytes());
        t.extend_from_slice(&self.keyset_generation.to_be_bytes());
        t.extend_from_slice(&self.policy_version.to_be_bytes());
        t.push(self.pq_floor);
        t.extend_from_slice(&self.not_before.to_be_bytes());
        t.extend_from_slice(&self.not_after.to_be_bytes());
        t.extend_from_slice(&(self.configs.len() as u32).to_be_bytes());
        t.extend_from_slice(self.configs);
        t.extend_from_slice(&(self.weights.len() as u32).to_be_bytes());
        t.extend_from_slice(self.weights);
        Ok(t)
    }
}

/// The message the Ed25519 half signs: the domain separator, a zero byte, the transcript.
pub fn envelope_v2_ed25519_message(transcript: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(ENVELOPE_V2_CONTEXT.len() + 1 + transcript.len());
    message.extend_from_slice(ENVELOPE_V2_CONTEXT);
    message.push(0);
    message.extend_from_slice(transcript);
    message
}

/// One configured key pair of the version 2 envelope: both halves of one signing generation.
#[derive(Clone)]
struct KeyPair {
    generation: u64,
    ed25519: EdVerifyingKey,
    ed25519_id: [u8; 32],
    slh_dsa: slh_dsa::VerifyingKey<Sha2_256s>,
    slh_dsa_id: [u8; 32],
}

/// The envelope keys of one network from the application's configuration: the current key pair
/// and, optionally, its successor. Each pair is an Ed25519 key and an SLH-DSA-SHA2-256s key of
/// the same signing generation, written `ed25519:<generation>:<64 hex>` and
/// `slh-dsa-sha2-256s:<generation>:<128 hex>`; any other algorithm is refused.
///
/// Its `Debug` output shows the generations only.
#[derive(Clone)]
pub struct EnvelopeV2Keys {
    pairs: Vec<KeyPair>,
}

impl std::fmt::Debug for EnvelopeV2Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeV2Keys")
            .field("generations", &self.generations())
            .finish()
    }
}

/// A configured key `<alg>:<generation>:<hex>`, its algorithm checked; the generation and the
/// key bytes of `len` bytes.
fn parse_key(text: &str, alg: &str, len: usize) -> Result<(u64, Vec<u8>), Error> {
    let refused = |why: &str| Error::Setup {
        what: "v2 envelope key",
        rule: match why {
            "alg" => "must name its algorithm (ed25519, slh-dsa-sha2-256s) in its place",
            "generation" => "must carry a decimal signing generation",
            _ => "must be the key in hex of its algorithm's length",
        },
    };
    let mut parts = text.trim().splitn(3, ':');
    let (Some(a), Some(g), Some(hex_key)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(refused("alg"));
    };
    if a != alg {
        return Err(refused("alg"));
    }
    if g.is_empty() || g.len() > 20 || !g.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refused("generation"));
    }
    if g.len() > 1 && g.starts_with('0') {
        return Err(refused("generation"));
    }
    let generation: u64 = g.parse().map_err(|_| refused("generation"))?;
    if hex_key.len() != 2 * len {
        return Err(refused("key"));
    }
    let bytes = hex::decode(hex_key).map_err(|_| refused("key"))?;
    Ok((generation, bytes))
}

impl EnvelopeV2Keys {
    /// The key pairs `(ed25519, slh_dsa)`: one (the current pair) or two (current and
    /// successor). The two halves of a pair must carry the same generation, the pairs different
    /// generations, and no key may appear twice. [`Error::Setup`] otherwise (naming no value).
    pub fn new(pairs: &[(&str, &str)]) -> Result<Self, Error> {
        if pairs.is_empty() || pairs.len() > MAX_ENVELOPE_V2_KEY_PAIRS {
            return Err(Error::Setup {
                what: "v2 envelope keys",
                rule: "must be one key pair, or two (current and successor)",
            });
        }
        let mut parsed: Vec<KeyPair> = Vec::with_capacity(pairs.len());
        for (ed_text, slh_text) in pairs {
            let (ed_generation, ed_bytes) = parse_key(ed_text, KEY_ALG_ED25519, 32)?;
            let (slh_generation, slh_bytes) = parse_key(
                slh_text,
                KEY_ALG_SLH_DSA_SHA2_256S,
                SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES,
            )?;
            if ed_generation != slh_generation {
                return Err(Error::Setup {
                    what: "v2 envelope key pair",
                    rule: "must carry the same signing generation in both halves",
                });
            }
            let ed_array: [u8; 32] = ed_bytes.as_slice().try_into().expect("checked length");
            let ed25519 = EdVerifyingKey::from_bytes(&ed_array).map_err(|_| Error::Setup {
                what: "v2 envelope key",
                rule: "must be a valid Ed25519 public key",
            })?;
            if crate::signed::ed25519_key_defect(&ed25519).is_some() {
                return Err(Error::Setup {
                    what: "v2 envelope key",
                    rule: "must be a valid Ed25519 public key",
                });
            }
            let slh_dsa = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(slh_bytes.as_slice())
                .map_err(|_| Error::Setup {
                    what: "v2 envelope key",
                    rule: "must be a valid SLH-DSA-SHA2-256s public key",
                })?;
            let pair = KeyPair {
                generation: ed_generation,
                ed25519_id: Sha256::digest(ed_array).into(),
                ed25519,
                slh_dsa_id: Sha256::digest(&slh_bytes).into(),
                slh_dsa,
            };
            if parsed.iter().any(|p| p.generation == pair.generation) {
                return Err(Error::Setup {
                    what: "v2 envelope key pairs",
                    rule: "must carry different signing generations",
                });
            }
            if parsed
                .iter()
                .any(|p| p.ed25519_id == pair.ed25519_id || p.slh_dsa_id == pair.slh_dsa_id)
            {
                return Err(Error::Setup {
                    what: "v2 envelope key pairs",
                    rule: "must not share a key",
                });
            }
            parsed.push(pair);
        }
        Ok(Self { pairs: parsed })
    }

    /// The configured signing generations, in configuration order.
    pub fn generations(&self) -> Vec<u64> {
        self.pairs.iter().map(|p| p.generation).collect()
    }

    fn pair(&self, generation: u64) -> Option<&KeyPair> {
        self.pairs.iter().find(|p| p.generation == generation)
    }
}

/// A version 2 envelope whose signatures and validity checked out, not yet accepted by the
/// anti-rollback state (crate-private: only [`EnvelopeV2Verifier::accept`] hands out its
/// configurations, as an [`AcceptedEnvelopeV2`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenedEnvelopeV2 {
    signing_generation: u64,
    min_signing_generation: u64,
    keyset_generation: u64,
    policy_version: u16,
    pq_floor: u8,
    not_before: u64,
    not_after: u64,
    configs: Vec<u8>,
    weights: Vec<u8>,
    transcript_sha256: [u8; 32],
}

#[allow(dead_code)]
impl OpenedEnvelopeV2 {
    /// The generation of the key pair that signed it.
    pub fn signing_generation(&self) -> u64 {
        self.signing_generation
    }
    /// Its revocation floor.
    pub fn min_signing_generation(&self) -> u64 {
        self.min_signing_generation
    }
    /// Its key-set generation.
    pub fn keyset_generation(&self) -> u64 {
        self.keyset_generation
    }
    /// Its signed post-quantum floor, as signed (a level number).
    pub fn pq_floor_level(&self) -> u8 {
        self.pq_floor
    }
    /// Start of its validity, Unix seconds.
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    /// End of its validity, Unix seconds: fetch a new one from then on.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
    /// The `application/ohttp-keys` document, for [`crate::SuiteKeyConfig::select`].
    pub fn configs(&self) -> &[u8] {
        &self.configs
    }
    /// The relay weights object it carries (empty when none), signed but not read here.
    pub fn weights(&self) -> &[u8] {
        &self.weights
    }
    /// Its policy version.
    pub fn policy_version(&self) -> u16 {
        self.policy_version
    }
    /// The SHA-256 of its transcript (what an audit log of issued envelopes records).
    pub fn transcript_sha256(&self) -> [u8; 32] {
        self.transcript_sha256
    }
    /// The fields the anti-rollback state machine decides on.
    pub fn candidate(&self) -> EnvelopeCandidate<'_> {
        EnvelopeCandidate::new(
            self.signing_generation,
            self.min_signing_generation,
            self.keyset_generation,
            self.pq_floor,
            &self.configs,
        )
    }
}

/// A big-endian reader over the envelope that refuses to read past its end.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| Error::KeyConfig("v2 envelope: truncated".into()))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
}

/// The parts of a parsed (not yet verified) envelope.
struct Parsed<'a> {
    fields: EnvelopeV2Fields<'a>,
    transcript: &'a [u8],
    ed25519_alg: u8,
    ed25519_key_id: &'a [u8],
    ed25519_sig: &'a [u8],
    slh_dsa_alg: u8,
    slh_dsa_key_id: &'a [u8],
    slh_dsa_sig: &'a [u8],
}

fn parse(body: &[u8]) -> Result<Parsed<'_>, Error> {
    let refused = |why: &str| Error::KeyConfig(format!("v2 envelope: {why}"));
    if body.len() > MAX_ENVELOPE_V2_BYTES {
        return Err(Error::TooLarge {
            max: MAX_ENVELOPE_V2_BYTES,
        });
    }
    let mut r = Reader { bytes: body, at: 0 };
    if r.take(8)? != ENVELOPE_V2_MAGIC {
        return Err(refused("not a version 2 envelope"));
    }
    if r.u8()? != ENVELOPE_V2_VERSION {
        return Err(refused("unknown version"));
    }
    let network_len = r.u8()? as usize;
    if network_len == 0 || network_len > MAX_NETWORK_BYTES {
        return Err(refused("network name out of range"));
    }
    let network = std::str::from_utf8(r.take(network_len)?)
        .ok()
        .filter(|n| n.is_ascii())
        .ok_or_else(|| refused("network name not ASCII"))?;
    let signing_generation = r.u64()?;
    let min_signing_generation = r.u64()?;
    let keyset_generation = r.u64()?;
    let policy_version = r.u16()?;
    if policy_version != ENVELOPE_V2_POLICY_VERSION
        && policy_version != ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS
    {
        return Err(refused("unknown policy version"));
    }
    let pq_floor = r.u8()?;
    let not_before = r.u64()?;
    let not_after = r.u64()?;
    let configs_len = r.u32()? as usize;
    if configs_len > MAX_ENVELOPE_V2_CONFIGS_BYTES {
        return Err(refused("configs too long"));
    }
    let configs = r.take(configs_len)?;
    let weights_len = r.u32()? as usize;
    if weights_len > MAX_ENVELOPE_V2_WEIGHTS_BYTES {
        return Err(refused("relay weights object too long"));
    }
    let weights = r.take(weights_len)?;
    let transcript_end = r.at;
    if body.len() - transcript_end != ED25519_SIG_FIELD + SLH_DSA_SIG_FIELD {
        return Err(refused("signature fields of the wrong length"));
    }
    let ed25519_alg = r.u8()?;
    let ed25519_key_id = r.take(32)?;
    let ed25519_sig = r.take(64)?;
    let slh_dsa_alg = r.u8()?;
    let slh_dsa_key_id = r.take(32)?;
    let slh_dsa_sig = r.take(SLH_DSA_SHA2_256S_SIGNATURE_BYTES)?;
    debug_assert_eq!(r.at, body.len());
    Ok(Parsed {
        fields: EnvelopeV2Fields {
            network,
            signing_generation,
            min_signing_generation,
            keyset_generation,
            policy_version,
            pq_floor,
            not_before,
            not_after,
            configs,
            weights,
        },
        transcript: &body[..transcript_end],
        ed25519_alg,
        ed25519_key_id,
        ed25519_sig,
        slh_dsa_alg,
        slh_dsa_key_id,
        slh_dsa_sig,
    })
}

/// Why an envelope was refused, and whether that verdict is final for its bytes (layout,
/// signatures, a refusal by its own fields and the compiled floors alone) or may change (the
/// clock, the storage, which the application may reset, the budget): only final verdicts are
/// remembered.
struct Refused {
    error: Error,
    permanent: bool,
}

impl Refused {
    fn permanent(error: Error) -> Self {
        Self {
            error,
            permanent: true,
        }
    }
    fn transient(error: Error) -> Self {
        Self {
            error,
            permanent: false,
        }
    }
    /// The anti-rollback state's refusal `e` of `candidate`: final only when every state
    /// refuses it ([`AntiRollback::refuses_in_every_state`]); an older position, a revoked
    /// generation, another key set at the stored position or a signed floor depend on what is
    /// stored, and a reset storage judges them again.
    fn rollback(
        e: RollbackError,
        rollback: &AntiRollback,
        candidate: &EnvelopeCandidate<'_>,
    ) -> Self {
        let permanent = matches!(
            e,
            RollbackError::Rollback
                | RollbackError::Revoked
                | RollbackError::Equivocation
                | RollbackError::MinAboveSigning
                | RollbackError::UnknownFloor(_)
                | RollbackError::BelowFloor(_)
                | RollbackError::Malformed(_)
        ) && rollback.refuses_in_every_state(candidate);
        Self {
            error: Error::Rollback(e),
            permanent,
        }
    }
}

/// The validity window at `now` (Unix seconds): [`ENVELOPE_V2_CLOCK_SKEW_SECS`] of skew on each
/// side, at most [`ENVELOPE_V2_MAX_VALIDITY_SECS`] long.
fn check_validity(not_before: u64, not_after: u64, now: u64) -> Result<(), Refused> {
    if not_after <= not_before || not_after - not_before > ENVELOPE_V2_MAX_VALIDITY_SECS {
        return Err(Refused::permanent(Error::KeyConfig(
            "v2 envelope: validity window out of range".into(),
        )));
    }
    if not_before > now.saturating_add(ENVELOPE_V2_CLOCK_SKEW_SECS)
        || now >= not_after.saturating_add(ENVELOPE_V2_CLOCK_SKEW_SECS)
    {
        return Err(Refused::transient(Error::KeyConfig(
            "v2 envelope: not valid now".into(),
        )));
    }
    Ok(())
}

/// The version 2 envelope `body`, checked in order, the cheap checks first: its layout (a
/// policy version 1 envelope carries no relay weights object, a policy version 2 one carries
/// one; the object itself is not read here), `network`, the signature
/// algorithms and the configured key pair of its signing generation (exactly that generation,
/// no other pair is tried) with both key ids, its validity at `now`, the Ed25519 signature
/// (`verify_strict`), then `before_slh_dsa` with the transcript's fields (the read-only
/// anti-rollback verdict and the verification budget: an error to stop), then the
/// SLH-DSA-SHA2-256s signature.
fn open(
    body: &[u8],
    keys: &EnvelopeV2Keys,
    network: Network,
    now: u64,
    before_slh_dsa: impl FnOnce(&EnvelopeV2Fields<'_>) -> Result<(), Refused>,
) -> Result<OpenedEnvelopeV2, Refused> {
    let refused = |why: &str| Refused::permanent(Error::KeyConfig(format!("v2 envelope: {why}")));
    #[cfg(test)]
    tests::OPENS.with(|o| o.set(o.get() + 1));
    let p = parse(body).map_err(Refused::permanent)?;
    let f = p.fields;
    match (f.policy_version, f.weights.is_empty()) {
        (ENVELOPE_V2_POLICY_VERSION, false) => {
            return Err(refused("a relay weights object under policy version 1"))
        }
        (ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS, true) => {
            return Err(refused("no relay weights object under policy version 2"))
        }
        _ => {}
    }
    if f.network != network.as_str() {
        return Err(refused("for another network"));
    }
    if p.ed25519_alg != SIG_ALG_ED25519 || p.slh_dsa_alg != SIG_ALG_SLH_DSA_SHA2_256S {
        return Err(refused("signature algorithm not accepted"));
    }
    let pair = keys
        .pair(f.signing_generation)
        .ok_or_else(|| refused("no configured key pair of its signing generation"))?;
    if p.ed25519_key_id != pair.ed25519_id || p.slh_dsa_key_id != pair.slh_dsa_id {
        return Err(refused("key id does not match the configured key pair"));
    }
    check_validity(f.not_before, f.not_after, now)?;
    // The cheap half first; both are required.
    let ed_sig = EdSignature::from_slice(p.ed25519_sig).map_err(|_| refused("bad signature"))?;
    pair.ed25519
        .verify_strict(&envelope_v2_ed25519_message(p.transcript), &ed_sig)
        .map_err(|_| refused("bad signature"))?;
    before_slh_dsa(&f)?;
    #[cfg(test)]
    tests::OPENS_SLH.with(|o| o.set(o.get() + 1));
    let slh_sig = slh_dsa::Signature::<Sha2_256s>::try_from(p.slh_dsa_sig)
        .map_err(|_| refused("bad signature"))?;
    pair.slh_dsa
        .try_verify_with_context(p.transcript, ENVELOPE_V2_CONTEXT, &slh_sig)
        .map_err(|_| refused("bad signature"))?;
    Ok(OpenedEnvelopeV2 {
        signing_generation: f.signing_generation,
        min_signing_generation: f.min_signing_generation,
        keyset_generation: f.keyset_generation,
        policy_version: f.policy_version,
        pq_floor: f.pq_floor,
        not_before: f.not_before,
        not_after: f.not_after,
        configs: f.configs.to_vec(),
        weights: f.weights.to_vec(),
        transcript_sha256: Sha256::digest(p.transcript).into(),
    })
}

/// [`open`] with both signatures always verified (the tests).
#[cfg(test)]
pub(crate) fn open_envelope_v2(
    body: &[u8],
    keys: &EnvelopeV2Keys,
    network: Network,
    now: u64,
) -> Result<OpenedEnvelopeV2, Error> {
    open(body, keys, network, now, |_| Ok(())).map_err(|r| r.error)
}

/// Whether `body` opens under `keys` at `now`, both signatures verified. For benchmarks and
/// fuzzing only: it hands out nothing an application could use.
#[doc(hidden)]
pub fn bench_open_envelope_v2(
    body: &[u8],
    keys: &EnvelopeV2Keys,
    network: Network,
    now: u64,
) -> bool {
    open(body, keys, network, now, |_| Ok(())).is_ok()
}

/// A version 2 envelope that checked out and that the anti-rollback state accepted (and
/// persisted): the only form in which its configurations are handed out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedEnvelopeV2 {
    opened: OpenedEnvelopeV2,
    floor: PqFloor,
    position: (u64, u64),
}

impl AcceptedEnvelopeV2 {
    /// The `application/ohttp-keys` document, for [`crate::SuiteKeyConfig::select`] under
    /// [`AcceptedEnvelopeV2::floor`].
    pub fn configs(&self) -> &[u8] {
        &self.opened.configs
    }
    /// The effective post-quantum floor after it was accepted (compiled and signed).
    pub fn floor(&self) -> PqFloor {
        self.floor
    }
    /// Its `(signing_generation, keyset_generation)`.
    pub fn position(&self) -> (u64, u64) {
        self.position
    }
    /// Start of its validity, Unix seconds.
    pub fn not_before(&self) -> u64 {
        self.opened.not_before
    }
    /// End of its validity, Unix seconds: fetch a new one from then on.
    pub fn not_after(&self) -> u64 {
        self.opened.not_after
    }
    /// The SHA-256 of its transcript (what an audit of issued envelopes records).
    pub fn transcript_sha256(&self) -> [u8; 32] {
        self.opened.transcript_sha256
    }
    /// Its policy version ([`ENVELOPE_V2_POLICY_VERSION`] or
    /// [`ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS`]).
    pub fn policy_version(&self) -> u16 {
        self.opened.policy_version
    }
    /// The version 2 relay weights object it carries (policy version 2), `None` under policy
    /// version 1. Covered by the envelope's signatures but not checked by them: take it with
    /// `OhttpConfig::take_relay_weights_v2_from_envelope_v2` (feature `unstable-relay-weights-v2`),
    /// which checks it as any
    /// other object (its own signatures, network, relay list, validity now, rollback floor).
    pub fn relay_weights_object(&self) -> Option<&[u8]> {
        (!self.opened.weights.is_empty()).then_some(self.opened.weights.as_slice())
    }
}

/// How many SLH-DSA verifications of a version 2 envelope a verifier runs per window.
pub const ENVELOPE_V2_VERIFICATIONS_PER_WINDOW: usize = 6;
/// The window of [`ENVELOPE_V2_VERIFICATIONS_PER_WINDOW`].
pub const ENVELOPE_V2_VERIFICATION_WINDOW: Duration = Duration::from_secs(600);

/// The verification budget: at most [`ENVELOPE_V2_VERIFICATIONS_PER_WINDOW`] SLH-DSA
/// verifications per [`ENVELOPE_V2_VERIFICATION_WINDOW`] (only envelopes that passed every
/// cheaper check, Ed25519 and the read-only anti-rollback verdict included, are charged); the
/// last accepted envelope, already authenticated, is not parsed or verified again; envelopes
/// refused for good (bad layout or signature, a refusal by their own fields and the compiled
/// floors alone) are remembered (the newest [`MAX_REMEMBERED_REFUSALS`]) and not checked again.
/// Outcomes that may change (the clock, the budget, and every verdict that depends on the stored
/// state, which the application may reset) are never remembered; the state's verdict runs before
/// SLH-DSA, so they cost no SLH-DSA verification.
#[derive(Debug, Default)]
struct VerificationBudget {
    recent: VecDeque<Instant>,
    refused: VecDeque<[u8; 32]>,
    accepted: Option<([u8; 32], OpenedEnvelopeV2)>,
}

/// How many envelopes refused for good a verifier remembers.
const MAX_REMEMBERED_REFUSALS: usize = 64;

impl VerificationBudget {
    fn admit(&mut self, now: Instant) -> Result<(), Error> {
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= ENVELOPE_V2_VERIFICATION_WINDOW)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= ENVELOPE_V2_VERIFICATIONS_PER_WINDOW {
            return Err(Error::KeyConfig(
                "v2 envelope: verification budget used up for now".into(),
            ));
        }
        self.recent.push_back(now);
        Ok(())
    }

    fn refuse(&mut self, digest: [u8; 32]) {
        if !self.refused.contains(&digest) {
            if self.refused.len() >= MAX_REMEMBERED_REFUSALS {
                self.refused.pop_front();
            }
            self.refused.push_back(digest);
        }
    }
}

/// The verifier of a network's version 2 envelopes: the configured keys, the anti-rollback
/// state and the verification budget, shared by every source (the relays' HTTPS fetch and the
/// DNS parts), so that no source gets around the budget or the state.
pub struct EnvelopeV2Verifier {
    network: Network,
    keys: EnvelopeV2Keys,
    rollback: Arc<AntiRollback>,
    budget: Mutex<VerificationBudget>,
}

impl std::fmt::Debug for EnvelopeV2Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeV2Verifier")
            .field("network", &self.network)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl EnvelopeV2Verifier {
    /// The verifier of `network` under `keys` and the anti-rollback state `rollback`, which must
    /// be the state of `network` ([`Error::Setup`] otherwise).
    pub fn new(
        network: Network,
        keys: EnvelopeV2Keys,
        rollback: Arc<AntiRollback>,
    ) -> Result<Self, Error> {
        if rollback.network() != network {
            return Err(Error::Setup {
                what: "anti-rollback state",
                rule: "must be of the envelope's network",
            });
        }
        Ok(Self {
            network,
            keys,
            rollback,
            budget: Mutex::new(VerificationBudget::default()),
        })
    }

    /// The network.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The anti-rollback state.
    pub fn rollback(&self) -> &Arc<AntiRollback> {
        &self.rollback
    }

    fn budget(&self) -> std::sync::MutexGuard<'_, VerificationBudget> {
        self.budget.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The envelope `body` checked at `now` (Unix seconds) and accepted by the anti-rollback
    /// state, which is persisted before this returns; on any error it must not be used and the
    /// state is unchanged, except that a storage failure may leave the stored outcome uncertain
    /// (the state machine reads it back before deciding the next time).
    pub fn accept(&self, body: &[u8], now: u64) -> Result<AcceptedEnvelopeV2, Error> {
        self.accept_at(body, now, Instant::now())
    }

    pub(crate) fn accept_at(
        &self,
        body: &[u8],
        now: u64,
        instant: Instant,
    ) -> Result<AcceptedEnvelopeV2, Error> {
        if body.len() > MAX_ENVELOPE_V2_BYTES {
            return Err(Error::TooLarge {
                max: MAX_ENVELOPE_V2_BYTES,
            });
        }
        let digest: [u8; 32] = Sha256::digest(body).into();
        let cached = {
            let budget = self.budget();
            if budget.refused.contains(&digest) {
                return Err(Error::KeyConfig("v2 envelope: refused before".into()));
            }
            budget
                .accepted
                .as_ref()
                .filter(|(d, _)| *d == digest)
                .map(|(_, opened)| opened.clone())
        };
        let opened = match cached {
            // Already authenticated: only the time and the state are checked again.
            Some(opened) => {
                check_validity(opened.not_before, opened.not_after, now).map(|()| opened)
            }
            None => open(body, &self.keys, self.network, now, |f| {
                let candidate = EnvelopeCandidate::new(
                    f.signing_generation,
                    f.min_signing_generation,
                    f.keyset_generation,
                    f.pq_floor,
                    f.configs,
                )
                .at_time(f.not_before, now);
                self.rollback
                    .check_envelope(&candidate)
                    .map_err(|e| Refused::rollback(e, &self.rollback, &candidate))?;
                self.budget().admit(instant).map_err(Refused::transient)
            }),
        };
        // The storage is written without the budget's lock.
        let result = opened.and_then(|opened| {
            let candidate = opened.candidate().at_time(opened.not_before, now);
            let state = self
                .rollback
                .accept_envelope(&candidate)
                .map_err(|e| Refused::rollback(e, &self.rollback, &candidate))?;
            Ok(AcceptedEnvelopeV2 {
                floor: state.effective_floor(&self.rollback.compiled()),
                position: (opened.signing_generation, opened.keyset_generation),
                opened,
            })
        });
        let mut budget = self.budget();
        match result {
            Ok(accepted) => {
                budget.accepted = Some((digest, accepted.opened.clone()));
                Ok(accepted)
            }
            Err(refused) => {
                if refused.permanent {
                    budget.refuse(digest);
                    if budget.accepted.as_ref().is_some_and(|(d, _)| *d == digest) {
                        budget.accepted = None;
                    }
                }
                Err(refused.error)
            }
        }
    }
}

/// The URL of the version 2 envelope next to the version 1 envelope URL `signed_url`: its path
/// with one more segment, `v2` (`https://relay.example/ohttp-configs/signed?x=1` gives
/// `https://relay.example/ohttp-configs/signed/v2?x=1`). [`Error::Setup`] for a URL that has
/// no path segments.
pub fn envelope_v2_url(signed_url: &str) -> Result<String, Error> {
    let refused = || Error::Setup {
        what: "key-configuration URL",
        rule: "must be a URL with a path to which the version 2 segment is added",
    };
    let mut url = url::Url::parse(signed_url).map_err(|_| refused())?;
    url.path_segments_mut()
        .map_err(|_| refused())?
        .pop_if_empty()
        .push("v2");
    Ok(url.into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rollback::{CompiledFloors, MemoryRollbackStorage};

    thread_local! {
        /// How many envelopes this thread opened, and how many reached SLH-DSA.
        pub(crate) static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        pub(crate) static OPENS_SLH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A deterministic test signer: Ed25519 from `[seed; 32]`, SLH-DSA from the seeds
    /// `[seed + 1; 32]`, `[seed + 2; 32]`, `[seed + 3; 32]`.
    pub(crate) struct TestSigner {
        pub(crate) generation: u64,
        ed: ed25519_dalek::SigningKey,
        slh: slh_dsa::SigningKey<Sha2_256s>,
    }

    impl TestSigner {
        pub(crate) fn new(seed: u8, generation: u64) -> Self {
            let ed = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            let slh = slh_dsa::SigningKey::<Sha2_256s>::slh_keygen_internal(
                &[seed.wrapping_add(1); 32],
                &[seed.wrapping_add(2); 32],
                &[seed.wrapping_add(3); 32],
            );
            Self {
                generation,
                ed,
                slh,
            }
        }

        pub(crate) fn key_texts(&self) -> (String, String) {
            (
                format!(
                    "ed25519:{}:{}",
                    self.generation,
                    hex::encode(self.ed.verifying_key().as_bytes())
                ),
                format!(
                    "slh-dsa-sha2-256s:{}:{}",
                    self.generation,
                    hex::encode(self.slh.as_ref().to_bytes())
                ),
            )
        }

        pub(crate) fn sign(&self, fields: &EnvelopeV2Fields<'_>) -> Vec<u8> {
            use ed25519_dalek::Signer as _;
            let t = fields.transcript().unwrap();
            let mut out = t.clone();
            out.push(SIG_ALG_ED25519);
            out.extend_from_slice(&Sha256::digest(self.ed.verifying_key().as_bytes()));
            out.extend_from_slice(&self.ed.sign(&envelope_v2_ed25519_message(&t)).to_bytes());
            out.push(SIG_ALG_SLH_DSA_SHA2_256S);
            out.extend_from_slice(&Sha256::digest(self.slh.as_ref().to_bytes()));
            out.extend_from_slice(
                &self
                    .slh
                    .try_sign_with_context(&t, ENVELOPE_V2_CONTEXT, None)
                    .unwrap()
                    .to_bytes(),
            );
            out
        }
    }

    pub(crate) fn keys_of(signers: &[&TestSigner]) -> EnvelopeV2Keys {
        let texts: Vec<(String, String)> = signers.iter().map(|s| s.key_texts()).collect();
        let pairs: Vec<(&str, &str)> = texts
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        EnvelopeV2Keys::new(&pairs).unwrap()
    }

    const NOW: u64 = 1_700_000_000;

    fn fields<'a>(sg: u64, kg: u64, configs: &'a [u8]) -> EnvelopeV2Fields<'a> {
        EnvelopeV2Fields {
            network: "testnet",
            signing_generation: sg,
            min_signing_generation: 0,
            keyset_generation: kg,
            policy_version: ENVELOPE_V2_POLICY_VERSION,
            pq_floor: 0,
            not_before: NOW - 300,
            not_after: NOW + 21_300,
            configs,
            weights: &[],
        }
    }

    /// A configuration of `kem` under key id `id`, with its suite pair and a valid key.
    fn entry(id: u8, kem: u16) -> Vec<u8> {
        use hpke::{Kem, Serializable};
        let (public_key, kdf, aead) = match kem {
            0x0020 => (vec![id; 32], 1u16, 1u16),
            _ => {
                let (_, pk) = hpke::kem::MlKem1024P384::derive_keypair(&[id; 32]);
                (pk.to_bytes().to_vec(), 2, 2)
            }
        };
        let mut config = vec![id];
        config.extend_from_slice(&kem.to_be_bytes());
        config.extend(public_key);
        config.extend_from_slice(&4u16.to_be_bytes());
        config.extend_from_slice(&kdf.to_be_bytes());
        config.extend_from_slice(&aead.to_be_bytes());
        let mut doc = (config.len() as u16).to_be_bytes().to_vec();
        doc.extend(config);
        doc
    }

    /// Classic first, hybrid last, as the gateway lists them.
    pub(crate) fn hybrid_doc_with(classic_id: u8, hybrid_id: u8) -> Vec<u8> {
        [entry(classic_id, 0x0020), entry(hybrid_id, 0x0051)].concat()
    }

    fn hybrid_doc() -> Vec<u8> {
        hybrid_doc_with(1, 2)
    }

    fn rollback() -> AntiRollback {
        AntiRollback::new(
            Network::Testnet,
            CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(MemoryRollbackStorage::default()),
        )
    }

    #[test]
    fn a_signed_envelope_opens_and_every_mutation_is_refused() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let body = signer.sign(&fields(1, 1, &doc));
        assert_eq!(
            body.len(),
            60 + 4 + doc.len() + 4 + ED25519_SIG_FIELD + SLH_DSA_SIG_FIELD
        );
        let opened = open_envelope_v2(&body, &keys, Network::Testnet, NOW).unwrap();
        assert_eq!(opened.configs(), doc.as_slice());
        assert_eq!(opened.signing_generation(), 1);
        // Every byte of the transcript and of both signatures matters; sampled every 97 bytes
        // over the SLH-DSA signature (every byte of the rest).
        let transcript_len = body.len() - ED25519_SIG_FIELD - SLH_DSA_SIG_FIELD;
        let positions = (0..transcript_len + ED25519_SIG_FIELD)
            .chain((transcript_len + ED25519_SIG_FIELD..body.len()).step_by(97))
            .chain(std::iter::once(body.len() - 1));
        for i in positions {
            let mut bad = body.clone();
            bad[i] ^= 0x01;
            assert!(
                open_envelope_v2(&bad, &keys, Network::Testnet, NOW).is_err(),
                "byte {i} flipped still opens"
            );
        }
        // Truncations and appended bytes.
        for cut in [0, 1, 8, 9, 60, transcript_len, body.len() - 1] {
            assert!(open_envelope_v2(&body[..cut], &keys, Network::Testnet, NOW).is_err());
        }
        let mut longer = body.clone();
        longer.push(0);
        assert!(open_envelope_v2(&longer, &keys, Network::Testnet, NOW).is_err());
        // The other network, and a v1 JSON envelope on the v2 path.
        assert!(open_envelope_v2(&body, &keys, Network::Mainnet, NOW).is_err());
        assert!(open_envelope_v2(br#"{"v":1}"#, &keys, Network::Testnet, NOW).is_err());
    }

    #[test]
    fn both_signatures_are_required() {
        use ed25519_dalek::Signer as _;
        let signer = TestSigner::new(7, 1);
        let other = TestSigner::new(40, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let good = signer.sign(&fields(1, 1, &doc));
        let t_len = good.len() - ED25519_SIG_FIELD - SLH_DSA_SIG_FIELD;
        // A valid Ed25519 half with another SLH-DSA key's signature, and the reverse.
        let foreign = other.sign(&fields(1, 1, &doc));
        let mut mixed = good.clone();
        mixed[t_len + ED25519_SIG_FIELD + 33..]
            .copy_from_slice(&foreign[t_len + ED25519_SIG_FIELD + 33..]);
        assert!(open_envelope_v2(&mixed, &keys, Network::Testnet, NOW).is_err());
        let mut mixed = good.clone();
        mixed[t_len + 33..t_len + ED25519_SIG_FIELD]
            .copy_from_slice(&foreign[t_len + 33..t_len + ED25519_SIG_FIELD]);
        assert!(open_envelope_v2(&mixed, &keys, Network::Testnet, NOW).is_err());
        // An Ed25519 signature without the domain prefix.
        let t = fields(1, 1, &doc).transcript().unwrap();
        let mut bare = good.clone();
        bare[t_len + 33..t_len + ED25519_SIG_FIELD].copy_from_slice(&signer.ed.sign(&t).to_bytes());
        assert!(open_envelope_v2(&bare, &keys, Network::Testnet, NOW).is_err());
    }

    #[test]
    fn the_context_and_the_pure_variant_are_bound() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let good = signer.sign(&fields(1, 1, &doc));
        let t = fields(1, 1, &doc).transcript().unwrap();
        let slh_at = good.len() - SLH_DSA_SHA2_256S_SIGNATURE_BYTES;
        let replace = |sig: &[u8]| {
            let mut bad = good.clone();
            bad[slh_at..].copy_from_slice(sig);
            open_envelope_v2(&bad, &keys, Network::Testnet, NOW)
        };
        // Another context, the empty context, and HashSLH-DSA's message prefix (0x01).
        let wrong_ctx = signer
            .slh
            .try_sign_with_context(&t, b"zodl-ohttp-relay-weights-v2", None)
            .unwrap();
        assert!(replace(&wrong_ctx.to_bytes()).is_err());
        let empty_ctx = signer.slh.try_sign_with_context(&t, b"", None).unwrap();
        assert!(replace(&empty_ctx.to_bytes()).is_err());
        let ctx = ENVELOPE_V2_CONTEXT;
        let digest = sha2::Sha512::digest(&t);
        let oid_sha512: [u8; 11] = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        ];
        let prefix = [1u8, ctx.len() as u8];
        let prehash = signer.slh.slh_sign_internal(
            &[&prefix[..], ctx, &oid_sha512[..], digest.as_slice()],
            None,
        );
        assert!(replace(&prehash.to_bytes()).is_err());
        // A hedged signature is still a valid pure SLH-DSA signature (it only differs in bytes).
        let hedged = signer
            .slh
            .try_sign_with_context(&t, ctx, Some(&[9u8; 32]))
            .unwrap();
        assert_ne!(hedged.to_bytes().as_slice(), &good[slh_at..]);
        assert!(replace(&hedged.to_bytes()).is_ok());
    }

    #[test]
    fn the_key_pair_is_the_one_of_the_declared_generation() {
        let current = TestSigner::new(7, 4);
        let successor = TestSigner::new(30, 5);
        let keys = keys_of(&[&current, &successor]);
        let doc = hybrid_doc();
        assert!(open_envelope_v2(
            &current.sign(&fields(4, 1, &doc)),
            &keys,
            Network::Testnet,
            NOW
        )
        .is_ok());
        assert!(open_envelope_v2(
            &successor.sign(&fields(5, 1, &doc)),
            &keys,
            Network::Testnet,
            NOW
        )
        .is_ok());
        // Generation 4's pair declaring generation 5 (and the reverse), and a generation no
        // pair has.
        for body in [
            current.sign(&fields(5, 1, &doc)),
            successor.sign(&fields(4, 1, &doc)),
            current.sign(&fields(6, 1, &doc)),
        ] {
            assert!(open_envelope_v2(&body, &keys, Network::Testnet, NOW).is_err());
        }
    }

    #[test]
    fn the_configured_keys_are_checked() {
        let a = TestSigner::new(7, 1);
        let b = TestSigner::new(30, 2);
        let (ed_a, slh_a) = a.key_texts();
        let (ed_b, slh_b) = b.key_texts();
        assert!(EnvelopeV2Keys::new(&[]).is_err());
        assert!(EnvelopeV2Keys::new(&[(&ed_a, &slh_a), (&ed_b, &slh_b), (&ed_a, &slh_a)]).is_err());
        // Halves of different generations, the halves swapped, two pairs of one generation,
        // a key shared by two pairs.
        assert!(EnvelopeV2Keys::new(&[(&ed_a, &slh_b)]).is_err());
        assert!(EnvelopeV2Keys::new(&[(&slh_a, &ed_a)]).is_err());
        let ed_b1 = ed_b.replacen(":2:", ":1:", 1);
        let slh_b1 = slh_b.replacen(":2:", ":1:", 1);
        assert!(EnvelopeV2Keys::new(&[(&ed_a, &slh_a), (&ed_b1, &slh_b1)]).is_err());
        let ed_a2 = ed_a.replacen(":1:", ":2:", 1);
        assert!(EnvelopeV2Keys::new(&[(&ed_a, &slh_a), (&ed_a2, &slh_b)]).is_err());
        // Other algorithms and parameter sets, malformed generations and lengths.
        for bad in [
            slh_a.replacen("slh-dsa-sha2-256s", "slh-dsa-sha2-192s", 1),
            slh_a.replacen("slh-dsa-sha2-256s", "SLH-DSA-SHA2-256S", 1),
            slh_a.replacen(":1:", ":01:", 1),
            slh_a.replacen(":1:", ":+1:", 1),
            slh_a.replacen(":1:", "::", 1),
            slh_a.replacen(":1:", ":18446744073709551616:", 1),
            format!("{slh_a}00"),
            slh_a[..slh_a.len() - 2].to_string(),
        ] {
            assert!(EnvelopeV2Keys::new(&[(&ed_a, &bad)]).is_err(), "{bad}");
        }
        assert!(EnvelopeV2Keys::new(&[(&ed_a.replacen("ed25519", "ed448", 1), &slh_a)]).is_err());
        // u64::MAX is a valid generation.
        let ed_max = ed_a.replacen(":1:", &format!(":{}:", u64::MAX), 1);
        let slh_max = slh_a.replacen(":1:", &format!(":{}:", u64::MAX), 1);
        let keys = EnvelopeV2Keys::new(&[(&ed_max, &slh_max)]).unwrap();
        assert_eq!(keys.generations(), vec![u64::MAX]);
        assert!(!format!("{keys:?}").contains(&ed_a[10..20]));
    }

    #[test]
    fn the_validity_window_is_checked() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let base = fields(1, 1, &doc);
        let open = |f: EnvelopeV2Fields<'_>, now: u64| {
            open_envelope_v2(&signer.sign(&f), &keys, Network::Testnet, now)
        };
        assert!(open(base, base.not_before - 300).is_ok());
        assert!(open(base, base.not_before - 301).is_err());
        assert!(open(base, base.not_after + 299).is_ok());
        assert!(open(base, base.not_after + 300).is_err());
        let long = EnvelopeV2Fields {
            not_after: base.not_before + 86_401,
            ..base
        };
        assert!(open(long, NOW).is_err());
        let backwards = EnvelopeV2Fields {
            not_after: base.not_before,
            ..base
        };
        assert!(open(backwards, NOW).is_err());
        // The policy version and the network name are part of the layout: policy 2 needs an
        // object, and no version but 1 and 2 is known.
        for policy_version in [0, 2, 3, u16::MAX] {
            let policy = EnvelopeV2Fields {
                policy_version,
                ..base
            };
            assert!(open(policy, NOW).is_err(), "{policy_version}");
        }
    }

    #[test]
    fn the_limits_are_checked_before_any_signature() {
        let keys = keys_of(&[&TestSigner::new(7, 1)]);
        let huge = vec![0u8; MAX_ENVELOPE_V2_BYTES + 1];
        assert!(matches!(
            open_envelope_v2(&huge, &keys, Network::Testnet, NOW),
            Err(Error::TooLarge { .. })
        ));
        // A configs length over 16 KiB refuses the envelope before the signatures are read.
        let doc = vec![0u8; MAX_ENVELOPE_V2_CONFIGS_BYTES + 1];
        assert!(fields(1, 1, &doc).transcript().is_err());
        let mut t = fields(1, 1, &[]).transcript().unwrap();
        let at = t.len() - 8;
        t[at..at + 4].copy_from_slice(&((MAX_ENVELOPE_V2_CONFIGS_BYTES + 1) as u32).to_be_bytes());
        t.resize(t.len() + ED25519_SIG_FIELD + SLH_DSA_SIG_FIELD, 0);
        let Err(Error::KeyConfig(why)) = open_envelope_v2(&t, &keys, Network::Testnet, NOW) else {
            panic!("an oversized configs length was read");
        };
        assert!(why.contains("configs too long"), "{why}");
    }

    #[test]
    fn the_anti_rollback_state_decides_after_the_signatures() {
        let current = TestSigner::new(7, 1);
        let successor = TestSigner::new(30, 2);
        let keys = keys_of(&[&current, &successor]);
        let doc = hybrid_doc();
        let other_doc = hybrid_doc_with(1, 9);
        let verifier =
            EnvelopeV2Verifier::new(Network::Testnet, keys.clone(), Arc::new(rollback())).unwrap();
        let state = verifier.rollback().clone();
        // Each verification in a window of its own: this test is about the state, not the
        // budget.
        let windows = std::cell::Cell::new(0u32);
        let accept = |body: &[u8]| {
            windows.set(windows.get() + 1);
            verifier.accept_at(
                body,
                NOW,
                Instant::now() + ENVELOPE_V2_VERIFICATION_WINDOW * windows.get(),
            )
        };
        // Generation 1, key set 3.
        accept(&current.sign(&fields(1, 3, &doc))).unwrap();
        // An older key set, and another key set at the same position: refused.
        assert!(matches!(
            accept(&current.sign(&fields(1, 2, &doc))),
            Err(Error::Rollback(crate::RollbackError::Rollback))
        ));
        assert!(matches!(
            accept(&current.sign(&fields(1, 3, &other_doc))),
            Err(Error::Rollback(crate::RollbackError::Equivocation))
        ));
        // A classic-only document under the compiled floor pq1.
        let classic = entry(1, 0x0020);
        assert!(matches!(
            accept(&current.sign(&fields(1, 4, &classic))),
            Err(Error::Rollback(crate::RollbackError::BelowFloor(_)))
        ));
        // An unknown signed floor level.
        let unknown_floor = EnvelopeV2Fields {
            pq_floor: 7,
            ..fields(1, 4, &doc)
        };
        assert!(matches!(
            accept(&current.sign(&unknown_floor)),
            Err(Error::Rollback(crate::RollbackError::UnknownFloor(7)))
        ));
        // The successor revokes generation 1; generation 1 is refused from then on, whatever
        // its key set.
        let revoking = EnvelopeV2Fields {
            min_signing_generation: 2,
            ..fields(2, 0, &doc)
        };
        accept(&successor.sign(&revoking)).unwrap();
        assert!(matches!(
            accept(&current.sign(&fields(1, u64::MAX, &doc))),
            Err(Error::Rollback(crate::RollbackError::Revoked))
        ));
        // `min_signing_generation` above the signing generation.
        let above = EnvelopeV2Fields {
            min_signing_generation: 3,
            ..fields(2, 1, &doc)
        };
        assert!(matches!(
            accept(&successor.sign(&above)),
            Err(Error::Rollback(crate::RollbackError::MinAboveSigning))
        ));
        // A bad signature never reaches the state.
        let before = state.state().unwrap();
        let mut bad = successor.sign(&fields(2, 9, &doc));
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(accept(&bad).is_err());
        assert_eq!(state.state().unwrap(), before);
        // A state of the other network is refused.
        let mainnet = AntiRollback::new(
            Network::Mainnet,
            CompiledFloors::default(),
            Box::new(MemoryRollbackStorage::default()),
        );
        assert!(matches!(
            EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(mainnet)),
            Err(Error::Setup { .. })
        ));
    }

    #[test]
    fn only_envelopes_that_reach_slh_dsa_are_charged() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let verifier =
            EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(rollback())).unwrap();
        let t0 = Instant::now();
        // Junk, a wrong key id, an expired envelope and a bad Ed25519 half cost nothing.
        let good = signer.sign(&fields(1, 1, &doc));
        let t_len = good.len() - ED25519_SIG_FIELD - SLH_DSA_SIG_FIELD;
        let expired = signer.sign(&EnvelopeV2Fields {
            not_before: NOW - 90_000,
            not_after: NOW - 80_000,
            ..fields(1, 1, &doc)
        });
        for i in 0..50u8 {
            let mut bad_ed = good.clone();
            bad_ed[t_len + 40] ^= i | 1;
            let mut bad_id = good.clone();
            bad_id[t_len + 1] ^= i | 1;
            for body in [vec![i; 100], bad_ed, bad_id, expired.clone()] {
                assert!(verifier.accept_at(&body, NOW, t0).is_err());
            }
        }
        // The genuine envelope verifies once; its bytes are then neither parsed nor verified
        // again (only the time and the state are checked).
        let opens = OPENS.with(|o| o.get());
        verifier.accept_at(&good, NOW, t0).unwrap();
        for _ in 0..20 {
            verifier.accept_at(&good, NOW, t0).unwrap();
        }
        assert_eq!(OPENS.with(|o| o.get()), opens + 1);
        // ... and still fail on time.
        assert!(verifier.accept_at(&good, NOW + 90_000, t0).is_err());
        // A broken SLH-DSA half is charged; six of them use the window up.
        for i in 0..ENVELOPE_V2_VERIFICATIONS_PER_WINDOW - 1 {
            let mut bad = good.clone();
            let last = bad.len() - 1 - i;
            bad[last] ^= 1;
            assert!(verifier.accept_at(&bad, NOW, t0).is_err());
        }
        let mut fresh = signer.sign(&fields(1, 2, &doc));
        let Err(Error::KeyConfig(why)) = verifier.accept_at(&fresh, NOW, t0) else {
            panic!("the budget did not hold");
        };
        assert!(why.contains("budget"), "{why}");
        // The refusal for budget is no verdict: the same bytes pass once the window moved on.
        verifier
            .accept_at(&fresh, NOW, t0 + ENVELOPE_V2_VERIFICATION_WINDOW)
            .unwrap();
        // A bad signature is a final verdict: those bytes are not checked again.
        let last = fresh.len() - 1;
        fresh[last] ^= 1;
        let later = t0 + 2 * ENVELOPE_V2_VERIFICATION_WINDOW;
        let Err(Error::KeyConfig(why)) = verifier.accept_at(&fresh, NOW, later) else {
            panic!("a bad signature was accepted");
        };
        assert!(why.contains("bad signature"), "{why}");
        let Err(Error::KeyConfig(why)) = verifier.accept_at(&fresh, NOW, later) else {
            panic!("a refused envelope was checked again");
        };
        assert!(why.contains("refused before"), "{why}");
    }

    #[test]
    fn a_superseded_envelope_is_refused_before_slh_dsa() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let verifier =
            EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(rollback())).unwrap();
        let t0 = Instant::now();
        let slh = OPENS_SLH.with(|o| o.get());
        verifier
            .accept_at(&signer.sign(&fields(1, 5, &doc)), NOW, t0)
            .unwrap();
        // Older key sets from an origin not yet updated: refused by the state's verdict, which
        // runs before SLH-DSA, so they cost no verification, however often they come. The
        // verdict depends on the stored state, so it is not remembered: each is opened again.
        let opens = OPENS.with(|o| o.get());
        for kg in 0..5 {
            let old = signer.sign(&fields(1, kg, &doc));
            for _ in 0..10 {
                assert!(matches!(
                    verifier.accept_at(&old, NOW, t0),
                    Err(Error::Rollback(crate::RollbackError::Rollback))
                ));
            }
        }
        assert_eq!(OPENS.with(|o| o.get()), opens + 50);
        assert_eq!(
            OPENS_SLH.with(|o| o.get()),
            slh + 1,
            "only the accepted one reached SLH-DSA"
        );
        // The budget is untouched: five more distinct envelopes verify.
        for kg in 6..11 {
            verifier
                .accept_at(&signer.sign(&fields(1, kg, &doc)), NOW, t0)
                .unwrap();
        }
    }

    #[test]
    fn a_reset_storage_judges_refused_envelopes_again() {
        struct Shared(Arc<MemoryRollbackStorage>);
        impl crate::RollbackStorage for Shared {
            fn load(&self) -> Result<Option<Vec<u8>>, crate::StorageError> {
                self.0.load()
            }
            fn compare_and_swap(
                &self,
                v: u64,
                blob: &[u8],
            ) -> Result<crate::CasOutcome, crate::StorageError> {
                self.0.compare_and_swap(v, blob)
            }
            fn confirm(&self, v: u64) -> Result<crate::CasOutcome, crate::StorageError> {
                self.0.confirm(v)
            }
        }
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let storage = Arc::new(MemoryRollbackStorage::new());
        let rollback = AntiRollback::new(
            Network::Testnet,
            CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(Shared(storage.clone())),
        );
        let verifier = EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(rollback)).unwrap();
        let t0 = Instant::now();
        let six = signer.sign(&fields(1, 6, &doc));
        let five = signer.sign(&fields(1, 5, &doc));
        verifier.accept_at(&six, NOW, t0).unwrap();
        for _ in 0..3 {
            assert!(matches!(
                verifier.accept_at(&five, NOW, t0),
                Err(Error::Rollback(crate::RollbackError::Rollback))
            ));
        }
        // The application resets its storage: generation 5 is accepted again.
        storage.clear();
        assert_eq!(
            verifier.accept_at(&five, NOW, t0).unwrap().position(),
            (1, 5)
        );
        // A refusal by the envelope's own fields holds whatever the state: remembered.
        let revokes_itself = signer.sign(&EnvelopeV2Fields {
            min_signing_generation: 2,
            ..fields(1, 7, &doc)
        });
        assert!(matches!(
            verifier.accept_at(&revokes_itself, NOW, t0),
            Err(Error::Rollback(crate::RollbackError::MinAboveSigning))
        ));
        storage.clear();
        let Err(Error::KeyConfig(why)) = verifier.accept_at(&revokes_itself, NOW, t0) else {
            panic!("a final verdict was not remembered");
        };
        assert!(why.contains("refused before"), "{why}");
    }

    #[test]
    fn outcomes_that_may_change_are_not_remembered() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        // Not yet valid: refused now, accepted later.
        let verifier =
            EnvelopeV2Verifier::new(Network::Testnet, keys.clone(), Arc::new(rollback())).unwrap();
        let early = signer.sign(&EnvelopeV2Fields {
            not_before: NOW + 3_300,
            not_after: NOW + 24_900,
            ..fields(1, 1, &doc)
        });
        assert!(verifier.accept(&early, NOW).is_err());
        verifier.accept(&early, NOW + 3_600).unwrap();
        // A storage that fails once: refused, then accepted.
        struct Flaky(Mutex<u32>, MemoryRollbackStorage);
        impl crate::RollbackStorage for Flaky {
            fn load(&self) -> Result<Option<Vec<u8>>, crate::StorageError> {
                self.1.load()
            }
            fn compare_and_swap(
                &self,
                v: u64,
                blob: &[u8],
            ) -> Result<crate::CasOutcome, crate::StorageError> {
                let mut left = self.0.lock().unwrap();
                if *left > 0 {
                    *left -= 1;
                    return Err(crate::StorageError("full".into()));
                }
                self.1.compare_and_swap(v, blob)
            }
            fn confirm(&self, v: u64) -> Result<crate::CasOutcome, crate::StorageError> {
                self.1.confirm(v)
            }
        }
        let flaky = AntiRollback::new(
            Network::Testnet,
            CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(Flaky(Mutex::new(1), MemoryRollbackStorage::default())),
        );
        let verifier = EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(flaky)).unwrap();
        let body = signer.sign(&fields(1, 1, &doc));
        assert!(matches!(
            verifier.accept(&body, NOW),
            Err(Error::Rollback(crate::RollbackError::Storage(_)))
        ));
        verifier.accept(&body, NOW).unwrap();
    }

    #[test]
    fn a_relay_weights_object_is_refused_under_policy_version_1() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let body = signer.sign(&EnvelopeV2Fields {
            weights: &[1, 2, 3],
            ..fields(1, 1, &doc)
        });
        assert!(open_envelope_v2(&body, &keys, Network::Testnet, NOW).is_err());
    }

    #[test]
    fn policy_version_2_carries_a_relay_weights_object_and_policy_1_none() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let verifier =
            EnvelopeV2Verifier::new(Network::Testnet, keys.clone(), Arc::new(rollback())).unwrap();
        // Policy 1, no object: none handed out.
        let plain = signer.sign(&fields(1, 1, &doc));
        let accepted = verifier.accept(&plain, NOW).unwrap();
        assert_eq!(accepted.policy_version(), ENVELOPE_V2_POLICY_VERSION);
        assert_eq!(accepted.relay_weights_object(), None);
        // Policy 2: the object as signed, whatever it holds (it is checked when it is taken,
        // never here: an object that is no object still leaves the envelope valid).
        for object in [
            &b"not an object"[..],
            &[0u8; MAX_ENVELOPE_V2_WEIGHTS_BYTES][..],
        ] {
            let body = signer.sign(&EnvelopeV2Fields {
                policy_version: ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS,
                weights: object,
                ..fields(1, 1, &doc)
            });
            let accepted = verifier.accept(&body, NOW).unwrap();
            assert_eq!(
                accepted.policy_version(),
                ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS
            );
            assert_eq!(accepted.relay_weights_object(), Some(object));
            assert_eq!(accepted.configs(), doc.as_slice());
            assert_eq!(body.len(), plain.len() + object.len());
        }
        // Policy 2 without an object, an object one byte over the limit, an unknown policy:
        // refused.
        let empty = signer.sign(&EnvelopeV2Fields {
            policy_version: ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS,
            ..fields(1, 1, &doc)
        });
        assert!(open_envelope_v2(&empty, &keys, Network::Testnet, NOW).is_err());
        assert!(EnvelopeV2Fields {
            policy_version: ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS,
            weights: &[0u8; MAX_ENVELOPE_V2_WEIGHTS_BYTES + 1],
            ..fields(1, 1, &doc)
        }
        .transcript()
        .is_err());
        let unknown = signer.sign(&EnvelopeV2Fields {
            policy_version: 3,
            weights: b"x",
            ..fields(1, 1, &doc)
        });
        assert!(open_envelope_v2(&unknown, &keys, Network::Testnet, NOW).is_err());
        // The object is under both signatures: one changed byte of it refuses the envelope.
        let body = signer.sign(&EnvelopeV2Fields {
            policy_version: ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS,
            weights: b"object",
            ..fields(1, 1, &doc)
        });
        let at = body.len() - (1 + 32 + 64) - (1 + 32 + SLH_DSA_SHA2_256S_SIGNATURE_BYTES) - 1;
        let mut flipped = body.clone();
        flipped[at] ^= 1;
        assert!(open_envelope_v2(&flipped, &keys, Network::Testnet, NOW).is_err());
        assert!(open_envelope_v2(&body, &keys, Network::Testnet, NOW).is_ok());
    }

    #[test]
    fn a_clock_moved_back_does_not_revive_an_expired_envelope() {
        let signer = TestSigner::new(7, 1);
        let keys = keys_of(&[&signer]);
        let doc = hybrid_doc();
        let verifier =
            EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(rollback())).unwrap();
        // Slot N, then slot N+1 at the same position.
        let old = signer.sign(&fields(1, 1, &doc));
        verifier.accept(&old, NOW).unwrap();
        let newer = signer.sign(&EnvelopeV2Fields {
            not_before: NOW + 3_300,
            not_after: NOW + 24_900,
            ..fields(1, 1, &doc)
        });
        verifier.accept(&newer, NOW + 3_600).unwrap();
        // Slot N again while still valid (a lagging origin, a cache, DNS): accepted.
        verifier.accept(&old, NOW + 3_600).unwrap();
        // With the clock set back to where slot N was current: refused.
        assert!(matches!(
            verifier.accept(&old, NOW),
            Err(Error::Rollback(crate::RollbackError::ClockBehind))
        ));
    }

    #[test]
    fn a_higher_position_with_an_earlier_start_stays_acceptable() {
        let dir = std::env::temp_dir().join(format!("v2-floor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state");
        let make = || {
            let state = AntiRollback::new(
                Network::Testnet,
                CompiledFloors::new(PqFloor::Pq1, 0),
                Box::new(crate::FileRollbackStorage::new(&path)),
            );
            let signer = TestSigner::new(7, 1);
            EnvelopeV2Verifier::new(Network::Testnet, keys_of(&[&signer]), Arc::new(state)).unwrap()
        };
        let signer = TestSigner::new(7, 1);
        let doc = hybrid_doc();
        let doc2 = hybrid_doc_with(1, 3);
        // Origin A: key set 1 at slot N+1; origin B, already rolled over: key set 2 at slot N.
        let a = signer.sign(&EnvelopeV2Fields {
            not_before: NOW + 3_300,
            not_after: NOW + 24_900,
            ..fields(1, 1, &doc)
        });
        let b = signer.sign(&fields(1, 2, &doc2));
        let v = make();
        v.accept(&a, NOW + 3_600).unwrap();
        v.accept(&b, NOW + 3_600).unwrap();
        // The same envelope again (HTTPS, then DNS), and after a restart: still accepted.
        v.accept(&b, NOW + 3_600).unwrap();
        let restarted = make();
        restarted.accept(&b, NOW + 3_700).unwrap();
        // Origin A, not yet rolled over, is refused for good.
        assert!(matches!(
            restarted.accept(&a, NOW + 3_700),
            Err(Error::Rollback(crate::RollbackError::Rollback))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_url_is_next_to_the_v1_envelope() {
        assert_eq!(
            envelope_v2_url("https://relay.example/ohttp-configs/signed").unwrap(),
            "https://relay.example/ohttp-configs/signed/v2"
        );
        assert_eq!(
            envelope_v2_url("https://relay.example/ohttp-configs/signed/?a=1").unwrap(),
            "https://relay.example/ohttp-configs/signed/v2?a=1"
        );
        assert!(envelope_v2_url("mailto:x@example").is_err());
    }
}
