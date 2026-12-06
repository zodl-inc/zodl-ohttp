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

//! Version 2 relay weights objects: the shares of a network's relays, and which relays are
//! excluded, signed twice, with Ed25519 and with ML-DSA-87 (`docs/relay-weights.md`, "Version
//! 2"). Unstable (feature `unstable-relay-weights-v2`).
//!
//! Layout (integers big-endian, no optional field; any field out of range, any unknown value
//! and any trailing byte refuses the object):
//!
//! | Field | Bytes |
//! |---|---|
//! | `magic` `ZOHTTPW2` | 8 |
//! | `version` = 2 | 1 |
//! | `network` | 1 + length (ASCII `mainnet` or `testnet`) |
//! | `key_generation` | 8 |
//! | `seq` | 8 |
//! | `not_before`, `not_after` | 8 + 8 |
//! | `set` | 32 |
//! | `n` (1 to 16) | 1 |
//! | `weights` (each 0 to 100) | `n` |
//! | `exclude` (each `0x00`, or `0x01` = excluded) | `n` |
//! | `sig_ed25519`: `alg` 0x01, `key_id`, signature | 1 + 32 + 64 |
//! | `sig_ml_dsa_87`: `alg` 0x03, `key_id`, signature | 1 + 32 + 4,627 |
//!
//! The transcript is every byte from `magic` to the end of `exclude`; the object id is its
//! SHA-256. A relay excluded must have weight 0, and at least one relay a weight above 0 (so at
//! least one is not excluded). The Ed25519 signature (RFC 8032) is over
//! `"zodl-ohttp-relay-weights-v2" || 0x00 || transcript`; the ML-DSA-87 signature is pure
//! ML-DSA (FIPS 204 Algorithm 3, not HashML-DSA) of the transcript under the context string
//! `"zodl-ohttp-relay-weights-v2"`. Each `key_id` is the SHA-256 of the raw public key.
//!
//! The weights are relative: a relay's share is its weight over the total. A relay of weight 0
//! that is not excluded is never drawn but still takes requests when every relay above 0 is
//! out (a soft drain); an excluded relay takes no request at all, and when every relay not
//! excluded is out, the request fails.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature as MlSignature};
use sha2::{Digest, Sha256};

use crate::signed::Network;
use crate::weights::{RelayWeights, MAX_RELAY_WEIGHTS_VALIDITY_SECS};

/// The first bytes of every version 2 relay weights object.
pub const RELAY_WEIGHTS_V2_MAGIC: &[u8; 8] = b"ZOHTTPW2";
/// The object's version byte.
pub const RELAY_WEIGHTS_V2_VERSION: u8 = 2;
/// The signatures' domain separator (Ed25519) and context string (ML-DSA-87).
pub const RELAY_WEIGHTS_V2_CONTEXT: &[u8] = b"zodl-ohttp-relay-weights-v2";
/// The domain separator of the version 2 relay list fingerprint ([`relay_set_v2`]).
pub const RELAY_SET_V2_DOMAIN: &[u8] = b"zodl-ohttp-relay-set-v2";
/// The `alg` of the first signature: Ed25519.
pub const RELAY_WEIGHTS_V2_ALG_ED25519: u8 = 0x01;
/// The `alg` of the second signature: ML-DSA-87, pure, with the context string, signed from
/// its message representative `mu`. The only profile accepted.
pub const RELAY_WEIGHTS_V2_ALG_ML_DSA_87: u8 = 0x03;
/// An ML-DSA-87 public key, raw.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;
/// An ML-DSA-87 signature.
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;
/// The most relays an object names.
pub const MAX_RELAY_WEIGHTS_V2_RELAYS: usize = 16;
/// The clock skew allowed on each end of an object's validity, and for its `seq`.
pub const RELAY_WEIGHTS_V2_CLOCK_SKEW_SECS: u64 = 300;
/// The highest weight of one relay.
pub const MAX_RELAY_WEIGHT_V2: u8 = 100;
/// The value of `exclude` for a relay that is excluded (`0x00` for one that is not).
pub const RELAY_EXCLUDED: u8 = 0x01;
/// The longest an object can be: 16 relays and a network name of 16 bytes.
pub const MAX_RELAY_WEIGHTS_V2_BYTES: usize = 8
    + 1
    + 1
    + 16
    + 4 * 8
    + 32
    + 1
    + 2 * MAX_RELAY_WEIGHTS_V2_RELAYS
    + (1 + 32 + 64)
    + (1 + 32 + ML_DSA_87_SIGNATURE_BYTES);

/// The post-quantum half of a network's relay weights keys: the ML-DSA-87 public key and the
/// generation of the key pair it belongs to (the Ed25519 half is the relay weights key,
/// [`crate::OhttpConfig::with_relay_weights_key`]). Its `Debug` output shows no key.
#[derive(Clone)]
pub struct RelayWeightsPqKey {
    generation: u64,
    key: Box<ml_dsa::VerifyingKey<MlDsa87>>,
    /// SHA-256 of the raw key: the object's `key_id`.
    key_id: [u8; 32],
}

impl PartialEq for RelayWeightsPqKey {
    fn eq(&self, other: &Self) -> bool {
        // The key id is the SHA-256 of the raw key, so equal ids are equal keys.
        self.generation == other.generation && self.key_id == other.key_id
    }
}

impl Eq for RelayWeightsPqKey {}

impl std::fmt::Debug for RelayWeightsPqKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayWeightsPqKey")
            .field("generation", &self.generation)
            .field("key", &format_args!("<set>"))
            .finish()
    }
}

impl RelayWeightsPqKey {
    /// The key of generation `generation` (from 1) from `key_hex`: the raw ML-DSA-87 public key,
    /// 2,592 bytes as 5,184 hex digits (either case). The error names the rule broken.
    pub fn new(generation: u64, key_hex: &str) -> Result<Self, &'static str> {
        if generation == 0 {
            return Err("generation must be 1 or more");
        }
        if key_hex.len() != 2 * ML_DSA_87_PUBLIC_KEY_BYTES {
            return Err("must be 5184 hex digits (an ML-DSA-87 public key)");
        }
        let raw = hex::decode(key_hex).map_err(|_| "must be hex")?;
        let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(raw.as_slice())
            .map_err(|_| "must be 5184 hex digits (an ML-DSA-87 public key)")?;
        let key = Box::new(ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded));
        let mut key_id = [0u8; 32];
        key_id.copy_from_slice(&Sha256::digest(&raw));
        Ok(RelayWeightsPqKey {
            generation,
            key,
            key_id,
        })
    }

    /// The generation of the key pair.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The object's `key_id` for this key: SHA-256 of the raw key, 64 lower-case hex digits.
    pub fn key_id(&self) -> String {
        hex::encode(self.key_id)
    }

    pub(crate) fn key_id_bytes(&self) -> &[u8; 32] {
        &self.key_id
    }
}

/// The version 2 fingerprint of an ordered list of relay URLs: SHA-256 of
/// `"zodl-ohttp-relay-set-v2" || 0x00 || u8 count`, then for each relay, in list order, its
/// length as a big-endian `u16` and its bytes. The URLs as [`crate::OhttpConfig::relays`] keeps
/// them (canonical), which is how the signer lists them. `None` for a list the format cannot
/// name: none, or more than [`MAX_RELAY_WEIGHTS_V2_RELAYS`], or a URL that is empty or longer
/// than 65,535 bytes (nothing is truncated).
pub fn relay_set_v2<'a>(urls: impl IntoIterator<Item = &'a str>) -> Option<[u8; 32]> {
    let urls: Vec<&str> = urls.into_iter().collect();
    if urls.is_empty() || urls.len() > MAX_RELAY_WEIGHTS_V2_RELAYS {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(RELAY_SET_V2_DOMAIN);
    hasher.update([0u8]);
    hasher.update([u8::try_from(urls.len()).ok()?]);
    for url in urls {
        let len = u16::try_from(url.len()).ok().filter(|&l| l > 0)?;
        hasher.update(len.to_be_bytes());
        hasher.update(url.as_bytes());
    }
    Some(hasher.finalize().into())
}

/// Which time checks [`check_object`] makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Freshness {
    /// An object offered now (from an envelope): refused unless valid now (300 s of skew on
    /// both ends), or when `seq` is more than 300 s ahead.
    Offered,
    /// An object read back from storage or shipped in the application: no time check here;
    /// it applies only while it is valid ([`crate::RelayWeights::valid_at`]), and an expired
    /// one only raises the rollback floor.
    Stored,
}

/// What a version 2 object was refused for. Names no value of the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RelayWeightsV2Refused {
    /// The configuration has no relay weights key, or no post-quantum relay weights key.
    #[error("no relay weights keys configured for version 2")]
    NoKey,
    /// Longer than [`MAX_RELAY_WEIGHTS_V2_BYTES`].
    #[error("relay weights object too large")]
    Oversized,
    /// Not the layout: a wrong magic, a length out of range, truncated or with trailing bytes.
    #[error("relay weights object malformed")]
    Malformed,
    /// A version other than 2.
    #[error("relay weights object of an unknown version")]
    Version,
    /// Signed for another network.
    #[error("relay weights object for another network")]
    Network,
    /// Signed by a key pair of another generation than the one configured.
    #[error("relay weights object of another key generation")]
    Generation,
    /// `n` is not the number of relays configured.
    #[error("relay weights object for another number of relays")]
    Count,
    /// `set` is not the fingerprint of the configured relay list ([`relay_set_v2`]).
    #[error("relay weights object for another relay list")]
    Set,
    /// A weight over 100, or no weight above 0.
    #[error("relay weights out of bounds")]
    Bounds,
    /// An `exclude` value other than `0x00` or `0x01`, or an excluded relay with a weight
    /// above 0.
    #[error("relay exclusion malformed")]
    Exclusion,
    /// `not_before` not before `not_after`, or valid for more than 30 days.
    #[error("relay weights object valid for too long")]
    Validity,
    /// Not valid now: expired, or not valid yet (300 s of clock skew allowed on both ends).
    #[error("relay weights object expired or not yet valid")]
    Expired,
    /// `seq` more than 300 s ahead of the clock.
    #[error("relay weights object from the future")]
    SeqAhead,
    /// A signature `alg` other than `0x01` then `0x03`.
    #[error("relay weights object signed with an unknown algorithm")]
    Algorithm,
    /// A `key_id` that is not the configured key's.
    #[error("relay weights object signed by another key")]
    KeyId,
    /// A signature that does not check out (either of the two).
    #[error("relay weights object badly signed")]
    Signature,
    /// Not above the stored position: a lower `(key_generation, seq)`, or the same with
    /// another id (also after a restart: the position is persisted).
    #[error("relay weights object older than the one held")]
    Rollback,
    /// The process keeps the state of as many configurations as it can
    /// ([`crate::MAX_RELAY_WEIGHTS_V2_STATES`]): this one gets the application's shares.
    #[error("relay weights states of too many configurations")]
    StoreFull,
    /// The envelope carries no version 2 object: a version 1 envelope without the field
    /// `relay_weights_v2` (or not as standard base64 of at most [`MAX_RELAY_WEIGHTS_V2_BYTES`]),
    /// or a version 2 envelope of policy version 1.
    #[error("no relay weights object in the envelope")]
    Absent,
}

/// The name of the version 1 envelope's field that carries a version 2 object (standard
/// base64), outside the envelope's signature like `relay_weights`.
pub const RELAY_WEIGHTS_V2_FIELD: &str = "relay_weights_v2";

/// The version 2 object a version 1 envelope carries (field [`RELAY_WEIGHTS_V2_FIELD`]).
pub(crate) fn object_of_envelope(envelope: &[u8]) -> Result<Vec<u8>, RelayWeightsV2Refused> {
    use base64::Engine as _;
    #[derive(serde::Deserialize)]
    struct Carrier<'a> {
        #[serde(default, borrow)]
        relay_weights_v2: Option<std::borrow::Cow<'a, str>>,
    }
    let carrier: Carrier<'_> =
        serde_json::from_slice(envelope).map_err(|_| RelayWeightsV2Refused::Absent)?;
    let text = carrier
        .relay_weights_v2
        .ok_or(RelayWeightsV2Refused::Absent)?;
    // Base64 of the longest object, padded.
    if text.len() > MAX_RELAY_WEIGHTS_V2_BYTES.div_ceil(3) * 4 {
        return Err(RelayWeightsV2Refused::Oversized);
    }
    base64::engine::general_purpose::STANDARD
        .decode(text.as_bytes())
        .map_err(|_| RelayWeightsV2Refused::Absent)
}

/// Takes the version 2 object the checked envelope `envelope` carries for `config` (a
/// configuration with a post-quantum key), at `now`: `Ok` when it was taken or is the one held.
pub(crate) fn take_from_envelope_v2(
    config: &crate::OhttpConfig,
    envelope: &[u8],
    network: Network,
    now: u64,
) -> Result<RelayWeights, RelayWeightsV2Refused> {
    let object = object_of_envelope(envelope)?;
    let keys = config
        .relay_weights_v2_keys(network)
        .ok_or(RelayWeightsV2Refused::NoKey)?;
    crate::weights_v2_state::V2Store::global().take(
        &keys,
        &object,
        now,
        crate::weights_v2_state::Offer::Envelope,
    )
}

/// The fields of an object, as read.
struct Fields<'a> {
    network: &'a [u8],
    key_generation: u64,
    seq: u64,
    not_before: u64,
    not_after: u64,
    set: &'a [u8],
    weights: &'a [u8],
    exclude: &'a [u8],
    transcript: &'a [u8],
    ed_alg: u8,
    ed_key_id: &'a [u8],
    ed_sig: &'a [u8],
    ml_alg: u8,
    ml_key_id: &'a [u8],
    ml_sig: &'a [u8],
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RelayWeightsV2Refused> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(RelayWeightsV2Refused::Malformed)?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, RelayWeightsV2Refused> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, RelayWeightsV2Refused> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(b))
    }
}

fn read(object: &[u8]) -> Result<Fields<'_>, RelayWeightsV2Refused> {
    use RelayWeightsV2Refused as Refused;
    if object.len() > MAX_RELAY_WEIGHTS_V2_BYTES {
        return Err(Refused::Oversized);
    }
    let mut r = Reader {
        bytes: object,
        at: 0,
    };
    if r.take(8)? != RELAY_WEIGHTS_V2_MAGIC {
        return Err(Refused::Malformed);
    }
    if r.u8()? != RELAY_WEIGHTS_V2_VERSION {
        return Err(Refused::Version);
    }
    let network_len = usize::from(r.u8()?);
    if !(1..=16).contains(&network_len) {
        return Err(Refused::Malformed);
    }
    let network = r.take(network_len)?;
    let key_generation = r.u64()?;
    let seq = r.u64()?;
    let not_before = r.u64()?;
    let not_after = r.u64()?;
    let set = r.take(32)?;
    let n = usize::from(r.u8()?);
    if !(1..=MAX_RELAY_WEIGHTS_V2_RELAYS).contains(&n) {
        return Err(Refused::Malformed);
    }
    let weights = r.take(n)?;
    let exclude = r.take(n)?;
    let transcript = &object[..r.at];
    let ed_alg = r.u8()?;
    let ed_key_id = r.take(32)?;
    let ed_sig = r.take(64)?;
    let ml_alg = r.u8()?;
    let ml_key_id = r.take(32)?;
    let ml_sig = r.take(ML_DSA_87_SIGNATURE_BYTES)?;
    if r.at != object.len() {
        return Err(Refused::Malformed);
    }
    Ok(Fields {
        network,
        key_generation,
        seq,
        not_before,
        not_after,
        set,
        weights,
        exclude,
        transcript,
        ed_alg,
        ed_key_id,
        ed_sig,
        ml_alg,
        ml_key_id,
        ml_sig,
    })
}

/// Checks the version 2 object `object` for `network`, the relays `relay_urls` (canonical, in
/// list order), under the Ed25519 weights key `ed_key` and the post-quantum key `pq_key`, at
/// `now` (Unix seconds). The checks, in order: size and layout, version, network, key
/// generation, number of relays, relay list, weights, exclusions, validity (at most 30 days;
/// then the time checks of `freshness`), signature algorithms, key ids, then both signatures
/// (Ed25519 strictly, then ML-DSA-87).
pub(crate) fn check_object(
    object: &[u8],
    network: Network,
    ed_key: &VerifyingKey,
    pq_key: &RelayWeightsPqKey,
    relay_urls: &[&str],
    now: u64,
    freshness: Freshness,
) -> Result<RelayWeights, RelayWeightsV2Refused> {
    use RelayWeightsV2Refused as Refused;
    let f = read(object)?;
    if f.network != network.as_str().as_bytes() {
        return Err(Refused::Network);
    }
    if f.key_generation != pq_key.generation {
        return Err(Refused::Generation);
    }
    if f.weights.len() != relay_urls.len() {
        return Err(Refused::Count);
    }
    if Some(f.set)
        != relay_set_v2(relay_urls.iter().copied())
            .as_ref()
            .map(|s| &s[..])
    {
        return Err(Refused::Set);
    }
    if f.weights.iter().any(|&w| w > MAX_RELAY_WEIGHT_V2) {
        return Err(Refused::Bounds);
    }
    let mut excluded = Vec::with_capacity(f.exclude.len());
    for (&mark, &weight) in f.exclude.iter().zip(f.weights) {
        match mark {
            0x00 => excluded.push(false),
            RELAY_EXCLUDED if weight == 0 => excluded.push(true),
            _ => return Err(Refused::Exclusion),
        }
    }
    // At most 16 x 100: no overflow is reachable; the check stays.
    let total = f
        .weights
        .iter()
        .try_fold(0u16, |sum, &w| sum.checked_add(u16::from(w)))
        .ok_or(Refused::Bounds)?;
    if total == 0 {
        return Err(Refused::Bounds);
    }
    if f.not_before >= f.not_after || f.not_after - f.not_before > MAX_RELAY_WEIGHTS_VALIDITY_SECS {
        return Err(Refused::Validity);
    }
    if freshness == Freshness::Offered {
        if now
            < f.not_before
                .saturating_sub(RELAY_WEIGHTS_V2_CLOCK_SKEW_SECS)
            || now > f.not_after.saturating_add(RELAY_WEIGHTS_V2_CLOCK_SKEW_SECS)
        {
            return Err(Refused::Expired);
        }
        if f.seq > now.saturating_add(RELAY_WEIGHTS_V2_CLOCK_SKEW_SECS) {
            return Err(Refused::SeqAhead);
        }
    }
    if f.ed_alg != RELAY_WEIGHTS_V2_ALG_ED25519 || f.ml_alg != RELAY_WEIGHTS_V2_ALG_ML_DSA_87 {
        return Err(Refused::Algorithm);
    }
    if f.ed_key_id != Sha256::digest(ed_key.as_bytes()).as_slice()
        || f.ml_key_id != pq_key.key_id_bytes()
    {
        return Err(Refused::KeyId);
    }
    let ed_sig = EdSignature::from_slice(f.ed_sig).map_err(|_| Refused::Signature)?;
    let mut message = Vec::with_capacity(RELAY_WEIGHTS_V2_CONTEXT.len() + 1 + f.transcript.len());
    message.extend_from_slice(RELAY_WEIGHTS_V2_CONTEXT);
    message.push(0);
    message.extend_from_slice(f.transcript);
    ed_key
        .verify_strict(&message, &ed_sig)
        .map_err(|_| Refused::Signature)?;
    let ml_sig = MlSignature::<MlDsa87>::try_from(f.ml_sig).map_err(|_| Refused::Signature)?;
    if !pq_key
        .key
        .verify_with_context(f.transcript, RELAY_WEIGHTS_V2_CONTEXT, &ml_sig)
    {
        return Err(Refused::Signature);
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&Sha256::digest(f.transcript));
    Ok(RelayWeights::from_v2(
        f.seq,
        f.not_before,
        f.not_after,
        f.weights.to_vec(),
        excluded,
        f.key_generation,
        id,
        RELAY_WEIGHTS_V2_CLOCK_SKEW_SECS,
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::weights::RelayWeightsIgnored;
    use crate::{OhttpConfig, OhttpConfigParams, RelayWeightsStatus};
    use ed25519_dalek::{Signer as _, SigningKey};
    use ml_dsa::{ExpandedSigningKey, Seed};

    pub(crate) const A: &str = "https://relay-a.example/relay";
    pub(crate) const B: &str = "https://relay-b.example/gateway-path";
    pub(crate) const C: &str = "https://relay-c.example/relay";
    pub(crate) const NOW: u64 = 1_767_225_600;

    /// The ML-DSA-87 signing key of the test seed `[seed; 32]`.
    pub(crate) fn ml_key(seed: u8) -> ExpandedSigningKey<MlDsa87> {
        ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from([seed; 32]))
    }

    /// The raw public key of [`ml_key`], as hex.
    pub(crate) fn ml_pub_hex(seed: u8) -> String {
        hex::encode(ml_key(seed).verifying_key().encode())
    }

    /// A testnet configuration of `relays` with the Ed25519 weights key of seed `[ed; 32]` and
    /// the ML-DSA-87 key of seed `[ml; 32]`, generation `generation`.
    pub(crate) fn config_v2(relays: &str, ed: u8, ml: u8, generation: u64) -> OhttpConfig {
        crate::weights::tests::config_with(relays, ed)
            .with_relay_weights_pq_key(generation, &ml_pub_hex(ml))
            .unwrap()
    }

    /// The fields of an object, to sign and to tamper with.
    #[derive(Clone)]
    pub(crate) struct Object {
        pub(crate) magic: Vec<u8>,
        pub(crate) version: u8,
        pub(crate) network: Vec<u8>,
        pub(crate) key_generation: u64,
        pub(crate) seq: u64,
        pub(crate) not_before: u64,
        pub(crate) not_after: u64,
        pub(crate) set: Vec<u8>,
        pub(crate) n: u8,
        pub(crate) weights: Vec<u8>,
        pub(crate) exclude: Vec<u8>,
        pub(crate) ed_alg: u8,
        pub(crate) ml_alg: u8,
    }

    impl Object {
        /// An object for `config` (testnet, generation 1) with `weights` and `exclude`, signed at
        /// `seq`, valid a week from `seq - 300`.
        pub(crate) fn new(config: &OhttpConfig, seq: u64, weights: &[u8], exclude: &[u8]) -> Self {
            let urls: Vec<&str> = config.relays().iter().map(|r| r.url()).collect();
            Object {
                magic: RELAY_WEIGHTS_V2_MAGIC.to_vec(),
                version: 2,
                network: b"testnet".to_vec(),
                key_generation: 1,
                seq,
                not_before: seq - 300,
                not_after: seq - 300 + 7 * 86_400,
                set: relay_set_v2(urls).unwrap().to_vec(),
                n: weights.len() as u8,
                weights: weights.to_vec(),
                exclude: exclude.to_vec(),
                ed_alg: RELAY_WEIGHTS_V2_ALG_ED25519,
                ml_alg: RELAY_WEIGHTS_V2_ALG_ML_DSA_87,
            }
        }

        pub(crate) fn transcript(&self) -> Vec<u8> {
            let mut t = self.magic.clone();
            t.push(self.version);
            t.push(self.network.len() as u8);
            t.extend_from_slice(&self.network);
            for x in [
                self.key_generation,
                self.seq,
                self.not_before,
                self.not_after,
            ] {
                t.extend_from_slice(&x.to_be_bytes());
            }
            t.extend_from_slice(&self.set);
            t.push(self.n);
            t.extend_from_slice(&self.weights);
            t.extend_from_slice(&self.exclude);
            t
        }

        /// The object signed with the Ed25519 seed `[ed; 32]` and the ML-DSA-87 seed `[ml; 32]`.
        pub(crate) fn signed(&self, ed: u8, ml: u8) -> Vec<u8> {
            let t = self.transcript();
            let mut message = RELAY_WEIGHTS_V2_CONTEXT.to_vec();
            message.push(0);
            message.extend_from_slice(&t);
            let ed_key = SigningKey::from_bytes(&[ed; 32]);
            let ed_sig = ed_key.sign(&message).to_bytes();
            let ml = ml_key(ml);
            let ml_sig = ml
                .sign_deterministic(&t, RELAY_WEIGHTS_V2_CONTEXT)
                .unwrap()
                .encode();
            let mut out = t;
            out.push(self.ed_alg);
            out.extend_from_slice(&Sha256::digest(ed_key.verifying_key().as_bytes()));
            out.extend_from_slice(&ed_sig);
            out.push(self.ml_alg);
            out.extend_from_slice(&Sha256::digest(ml.verifying_key().encode()));
            out.extend_from_slice(&ml_sig);
            out
        }
    }

    fn check(
        config: &OhttpConfig,
        object: &[u8],
        now: u64,
    ) -> Result<RelayWeights, RelayWeightsV2Refused> {
        let urls: Vec<&str> = config.relays().iter().map(|r| r.url()).collect();
        check_object(
            object,
            Network::Testnet,
            config.relay_weights_key().unwrap(),
            config.relay_weights_pq_key().unwrap(),
            &urls,
            now,
            Freshness::Offered,
        )
    }

    fn two() -> OhttpConfig {
        config_v2(&format!("{A},{B}"), 9, 40, 1)
    }

    /// `docs/relay-weights-v2-test-vector.json`, as the crate ships it.
    const VECTOR: &str = include_str!("../testdata/relay-weights-v2-test-vector.json");

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        #[allow(dead_code)]
        description: String,
        network: String,
        key_generation: u64,
        relay_urls: Vec<String>,
        relay_set_input_hex: String,
        set: String,
        ed25519: VectorEd,
        mldsa87: VectorMl,
        blocks: Vec<VectorBlock>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VectorEd {
        seed_hex: String,
        public_key_hex: String,
        key_id: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VectorMl {
        seed_hex: String,
        public_key_hex: String,
        key_id: String,
        context: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VectorBlock {
        seq: u64,
        not_before: u64,
        not_after: u64,
        weights: Vec<u8>,
        exclude: Vec<bool>,
        transcript_hex: String,
        block_id: String,
        mu_hex: String,
        ed25519_signed_message_hex: String,
        ed25519_signature_hex: String,
        mldsa87_signature_hex: String,
        block_hex: String,
    }

    /// SHAKE256 with a 64-byte output.
    fn shake256(input: &[u8]) -> [u8; 64] {
        use pin_shake::{ExtendableOutput as _, Update as _, XofReader as _};
        let mut h = pin_shake::Shake256::default();
        h.update(input);
        let mut out = [0u8; 64];
        h.finalize_xof().read(&mut out);
        out
    }

    /// FIPS 204 Algorithm 2 line 10 and Algorithm 7 line 6, pure ML-DSA:
    /// `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || u8(len(ctx)) || ctx || message, 64)`.
    fn external_mu(pk: &[u8], ctx: &[u8], message: &[u8]) -> [u8; 64] {
        let tr = shake256(pk);
        shake256(&[&tr[..], &[0u8, ctx.len() as u8], ctx, message].concat())
    }

    #[test]
    fn the_test_vector_checks_out() {
        let v: Vector = serde_json::from_str(VECTOR).unwrap();
        let ed_seed: [u8; 32] = hex::decode(&v.ed25519.seed_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let ed = SigningKey::from_bytes(&ed_seed);
        assert_eq!(
            hex::encode(ed.verifying_key().as_bytes()),
            v.ed25519.public_key_hex
        );
        assert_eq!(
            hex::encode(Sha256::digest(ed.verifying_key().as_bytes())),
            v.ed25519.key_id
        );
        let ml_seed: [u8; 32] = hex::decode(&v.mldsa87.seed_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let ml = ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from(ml_seed));
        assert_eq!(
            hex::encode(ml.verifying_key().encode()),
            v.mldsa87.public_key_hex
        );
        assert_eq!(v.mldsa87.context.as_bytes(), RELAY_WEIGHTS_V2_CONTEXT);
        let pq = RelayWeightsPqKey::new(v.key_generation, &v.mldsa87.public_key_hex).unwrap();
        assert_eq!(pq.key_id(), v.mldsa87.key_id);
        let urls: Vec<&str> = v.relay_urls.iter().map(String::as_str).collect();
        assert_eq!(
            hex::encode(Sha256::digest(hex::decode(&v.relay_set_input_hex).unwrap())),
            v.set
        );
        assert_eq!(
            hex::encode(relay_set_v2(urls.iter().copied()).unwrap()),
            v.set
        );
        assert_eq!(v.network, "testnet");
        assert_eq!(v.blocks.len(), 2);
        for b in &v.blocks {
            let block = hex::decode(&b.block_hex).unwrap();
            let t = hex::decode(&b.transcript_hex).unwrap();
            assert_eq!(&block[..t.len()], t.as_slice());
            assert_eq!(hex::encode(Sha256::digest(&t)), b.block_id);
            // The signatures are this crate's deterministic ones (Ed25519 always is; ML-DSA-87
            // from the test seed, rnd = 0).
            let mut message = RELAY_WEIGHTS_V2_CONTEXT.to_vec();
            message.push(0);
            message.extend_from_slice(&t);
            assert_eq!(hex::encode(&message), b.ed25519_signed_message_hex);
            assert_eq!(
                hex::encode(ed.sign(&message).to_bytes()),
                b.ed25519_signature_hex
            );
            // mu as the signing service is given it (EXTERNAL_MU), computed here from its
            // definition: tr = SHAKE256(pk, 64); mu = SHAKE256(tr || 0x00 || u8(27) || ctx ||
            // transcript, 64). Signing from it gives the vector's signature, and the signature
            // verifies from it.
            let pk = hex::decode(&v.mldsa87.public_key_hex).unwrap();
            let mu = external_mu(&pk, RELAY_WEIGHTS_V2_CONTEXT, &t);
            assert_eq!(hex::encode(mu), b.mu_hex);
            let mu_array = pin_hybrid_array::Array::from(mu);
            assert_eq!(
                hex::encode(ml.sign_mu_deterministic(&mu_array).encode()),
                b.mldsa87_signature_hex
            );
            let sig = MlSignature::<MlDsa87>::try_from(
                hex::decode(&b.mldsa87_signature_hex).unwrap().as_slice(),
            )
            .unwrap();
            assert!(pq.key.verify_mu(&mu_array, &sig));
            // The wrong constructions give another mu: no context, no tr, the Ed25519 message,
            // a 32-byte output, hashing twice.
            for wrong in [
                external_mu(&pk, b"", &t),
                shake256(&[&[0u8, 27], RELAY_WEIGHTS_V2_CONTEXT, &t[..]].concat()),
                external_mu(&pk, RELAY_WEIGHTS_V2_CONTEXT, &message),
                {
                    let mut short = [0u8; 64];
                    short[..32].copy_from_slice(&mu[..32]);
                    short
                },
                shake256(&mu),
            ] {
                assert_ne!(wrong, mu);
                assert!(!pq
                    .key
                    .verify_mu(&pin_hybrid_array::Array::from(wrong), &sig));
            }
            assert_eq!(
                hex::encode(
                    ml.sign_deterministic(&t, RELAY_WEIGHTS_V2_CONTEXT)
                        .unwrap()
                        .encode()
                ),
                b.mldsa87_signature_hex
            );
            let checked = check_object(
                &block,
                Network::Testnet,
                &ed.verifying_key(),
                &pq,
                &urls,
                b.seq,
                Freshness::Offered,
            )
            .unwrap();
            assert_eq!(checked.id(), b.block_id);
            assert_eq!(
                checked.weights(),
                b.weights.iter().map(|&w| u32::from(w)).collect::<Vec<_>>()
            );
            assert_eq!(checked.excluded(), b.exclude);
            assert_eq!(
                (
                    checked.seq(),
                    checked.not_before(),
                    checked.not_after(),
                    checked.key_generation()
                ),
                (b.seq, b.not_before, b.not_after, v.key_generation)
            );
        }
    }

    #[test]
    fn a_good_object_checks_out_with_and_without_exclusions() {
        let config = config_v2(&format!("{A},{B},{C}"), 9, 40, 1);
        for (weights, exclude) in [
            ([50u8, 50, 0], [0u8, 0, 0]),
            ([100, 0, 0], [0, 1, 0]),
            ([0, 0, 7], [1, 1, 0]),
            ([3, 0, 1], [0, 0, 0]),
            ([100, 100, 100], [0, 0, 0]),
        ] {
            let object = Object::new(&config, NOW, &weights, &exclude).signed(9, 40);
            let checked = check(&config, &object, NOW).unwrap();
            assert_eq!(checked.weights(), weights.map(u32::from).to_vec());
            assert_eq!(checked.excluded(), exclude.map(|e| e == 1).to_vec());
            assert_eq!(checked.key_generation(), 1);
        }
    }

    #[test]
    fn a_malformed_exclusion_is_refused() {
        let config = config_v2(&format!("{A},{B},{C}"), 9, 40, 1);
        for (weights, exclude, why) in [
            // Values other than 0 and 1.
            ([50u8, 50, 0], [0u8, 0, 2], RelayWeightsV2Refused::Exclusion),
            ([50, 50, 0], [0, 0, 0xff], RelayWeightsV2Refused::Exclusion),
            ([50, 50, 0], [0x80, 0, 0], RelayWeightsV2Refused::Exclusion),
            // An excluded relay with a weight above 0.
            ([50, 50, 0], [0, 1, 0], RelayWeightsV2Refused::Exclusion),
            ([1, 0, 0], [1, 0, 0], RelayWeightsV2Refused::Exclusion),
            // Every relay excluded (so every weight 0), or none above 0.
            ([0, 0, 0], [1, 1, 1], RelayWeightsV2Refused::Bounds),
            ([0, 0, 0], [0, 1, 0], RelayWeightsV2Refused::Bounds),
            ([0, 0, 0], [0, 0, 0], RelayWeightsV2Refused::Bounds),
            ([101, 0, 0], [0, 1, 0], RelayWeightsV2Refused::Bounds),
        ] {
            let object = Object::new(&config, NOW, &weights, &exclude).signed(9, 40);
            assert_eq!(
                check(&config, &object, NOW),
                Err(why),
                "{weights:?} {exclude:?}"
            );
        }
        // One exclude byte short, or one too many: the layout no longer reads.
        let good = Object::new(&config, NOW, &[50, 50, 0], &[0, 0, 1]);
        for exclude in [vec![0u8, 0], vec![0, 0, 1, 0]] {
            let mut f = good.clone();
            f.exclude = exclude;
            assert_eq!(
                check(&config, &f.signed(9, 40), NOW),
                Err(RelayWeightsV2Refused::Malformed)
            );
        }
    }

    #[test]
    fn every_byte_of_the_transcript_and_the_signatures_is_covered() {
        let config = two();
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(9, 40);
        assert!(check(&config, &object, NOW).is_ok());
        // Every byte of the transcript, the algorithms and key ids flipped, and bytes spread
        // over both signatures: refused, whatever the reason.
        let t_len = Object::new(&config, NOW, &[100, 0], &[0, 1])
            .transcript()
            .len();
        let sig_bytes = (t_len + 33..object.len()).step_by(97);
        for i in (0..t_len + 33)
            .chain(t_len + 97..t_len + 130)
            .chain(sig_bytes)
        {
            let mut bad = object.clone();
            bad[i] ^= 0x01;
            assert!(check(&config, &bad, NOW).is_err(), "byte {i}");
        }
        // The exclusion of the second relay, cleared with the signatures kept: refused.
        let mut cleared = object.clone();
        cleared[t_len - 1] = 0;
        assert_eq!(
            check(&config, &cleared, NOW),
            Err(RelayWeightsV2Refused::Signature)
        );
    }

    #[test]
    fn the_layout_is_refused_whole() {
        let config = two();
        let good = Object::new(&config, NOW, &[70, 30], &[0, 0]);
        let object = good.signed(9, 40);
        let t_len = good.transcript().len();
        let mut cases: Vec<(Vec<u8>, RelayWeightsV2Refused)> = vec![
            (
                [object.as_slice(), &[0]].concat(),
                RelayWeightsV2Refused::Malformed,
            ),
            (
                object[..object.len() - 1].to_vec(),
                RelayWeightsV2Refused::Malformed,
            ),
            (object[..t_len].to_vec(), RelayWeightsV2Refused::Malformed),
            (Vec::new(), RelayWeightsV2Refused::Malformed),
            (
                vec![0; MAX_RELAY_WEIGHTS_V2_BYTES + 1],
                RelayWeightsV2Refused::Oversized,
            ),
        ];
        let mut f = good.clone();
        f.magic = b"ZOHTTPW1".to_vec();
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Malformed));
        let mut f = good.clone();
        f.version = 3;
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Version));
        let mut f = good.clone();
        f.network = Vec::new();
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Malformed));
        let mut f = good.clone();
        f.network = b"mainnet".to_vec();
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Network));
        let mut f = good.clone();
        f.n = 0;
        f.weights.clear();
        f.exclude.clear();
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Malformed));
        let mut f = good.clone();
        f.n = 17;
        f.weights = vec![5; 17];
        f.exclude = vec![0; 17];
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Malformed));
        let mut f = good.clone();
        f.n = 3;
        f.weights = vec![50, 50, 0];
        f.exclude = vec![0, 0, 1];
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Count));
        let mut f = good.clone();
        f.set[0] ^= 1;
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Set));
        let mut f = good.clone();
        f.key_generation = 2;
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Generation));
        let mut f = good.clone();
        f.ed_alg = 0x02;
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Algorithm));
        // 0x04 (the same key over a prefixed message) is reserved: refused.
        let mut f = good.clone();
        f.ml_alg = 0x04;
        cases.push((f.signed(9, 40), RelayWeightsV2Refused::Algorithm));
        // Signed by other keys: key ids that are not the configured ones.
        cases.push((good.signed(10, 40), RelayWeightsV2Refused::KeyId));
        cases.push((good.signed(9, 41), RelayWeightsV2Refused::KeyId));
        for (object, why) in cases {
            assert_eq!(check(&config, &object, NOW), Err(why));
        }
    }

    #[test]
    fn both_signatures_are_required() {
        let config = two();
        let good = Object::new(&config, NOW, &[70, 30], &[0, 0]);
        let object = good.signed(9, 40);
        let t_len = good.transcript().len();
        // The Ed25519 signature of another transcript, the key id kept.
        let other = Object::new(&config, NOW, &[60, 40], &[0, 0]).signed(9, 40);
        let mut ed_swapped = object.clone();
        ed_swapped[t_len + 33..t_len + 97].copy_from_slice(&other[t_len + 33..t_len + 97]);
        assert_eq!(
            check(&config, &ed_swapped, NOW),
            Err(RelayWeightsV2Refused::Signature)
        );
        let mut ml_swapped = object.clone();
        ml_swapped[t_len + 130..].copy_from_slice(&other[t_len + 130..]);
        assert_eq!(
            check(&config, &ml_swapped, NOW),
            Err(RelayWeightsV2Refused::Signature)
        );
        // ML-DSA-87 signed under the empty context, or over the prefixed message (`0x04`).
        let ml = ml_key(40);
        let t = good.transcript();
        for sig in [
            ml.sign_deterministic(&t, b"").unwrap().encode(),
            ml.sign_deterministic(&[RELAY_WEIGHTS_V2_CONTEXT, &[0], &t].concat(), b"")
                .unwrap()
                .encode(),
        ] {
            let mut bad = object.clone();
            bad[t_len + 130..].copy_from_slice(&sig);
            assert_eq!(
                check(&config, &bad, NOW),
                Err(RelayWeightsV2Refused::Signature)
            );
        }
        // The version 1 domain string for the Ed25519 half.
        let ed = SigningKey::from_bytes(&[9; 32]);
        let mut v1 = crate::RELAY_WEIGHTS_DOMAIN.to_vec();
        v1.push(0);
        v1.extend_from_slice(&t);
        let mut bad = object.clone();
        bad[t_len + 33..t_len + 97].copy_from_slice(&ed.sign(&v1).to_bytes());
        assert_eq!(
            check(&config, &bad, NOW),
            Err(RelayWeightsV2Refused::Signature)
        );
    }

    #[test]
    fn freshness_is_checked_with_300_s_of_skew() {
        let config = two();
        let f = Object::new(&config, NOW, &[70, 30], &[0, 0]);
        let object = f.signed(9, 40);
        let not_after = NOW - 300 + 7 * 86_400;
        // Valid until 300 s after not_after; then refused from an envelope.
        assert!(check(&config, &object, not_after + 300).is_ok());
        assert_eq!(
            check(&config, &object, not_after + 301),
            Err(RelayWeightsV2Refused::Expired)
        );
        // Not yet valid, or seq ahead: refused.
        assert!(check(&config, &object, NOW - 300).is_ok());
        assert_eq!(
            check(&config, &object, NOW - 301),
            Err(RelayWeightsV2Refused::SeqAhead)
        );
        let mut later = f.clone();
        later.not_before = NOW + 1_000;
        later.seq = NOW - 400;
        assert_eq!(
            check(&config, &later.signed(9, 40), NOW + 699),
            Err(RelayWeightsV2Refused::Expired)
        );
        assert!(check(&config, &later.signed(9, 40), NOW + 700).is_ok());
        let mut long = f.clone();
        long.not_after = long.not_before + MAX_RELAY_WEIGHTS_VALIDITY_SECS;
        assert!(check(&config, &long.signed(9, 40), NOW).is_ok());
        long.not_after += 1;
        assert_eq!(
            check(&config, &long.signed(9, 40), NOW),
            Err(RelayWeightsV2Refused::Validity)
        );
        let mut inverted = f.clone();
        inverted.not_after = inverted.not_before;
        assert_eq!(
            check(&config, &inverted.signed(9, 40), NOW),
            Err(RelayWeightsV2Refused::Validity)
        );
    }

    #[test]
    fn the_relay_set_names_no_list_it_cannot_encode() {
        assert!(relay_set_v2([]).is_none());
        let urls: Vec<String> = (0..17).map(|i| format!("https://r{i}.example")).collect();
        assert!(relay_set_v2(urls.iter().map(String::as_str)).is_none());
        assert!(relay_set_v2(urls[..16].iter().map(String::as_str)).is_some());
        assert!(relay_set_v2([""]).is_none());
        let long = format!("https://{}.example", "a".repeat(70_000));
        assert!(relay_set_v2([long.as_str()]).is_none());
        let max = "a".repeat(65_535);
        assert!(relay_set_v2([max.as_str()]).is_some());
    }

    #[test]
    fn an_object_in_the_envelope_field_is_read_as_base64() {
        use base64::Engine as _;
        let config = config_v2(&format!("{A},{B}"), 31, 71, 1);
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(31, 71);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&object);
        let envelope = format!(r#"{{"v":1,"relay_weights_v2":"{b64}"}}"#);
        assert_eq!(object_of_envelope(envelope.as_bytes()).unwrap(), object);
        // JSON escapes in the string are read.
        let escaped = envelope.replace('/', "\\/");
        assert_eq!(object_of_envelope(escaped.as_bytes()).unwrap(), object);
        for bad in [
            r#"{"v":1}"#.to_string(),
            r#"{"relay_weights_v2":null}"#.to_string(),
            r#"{"relay_weights_v2":"%%%"}"#.to_string(),
            r#"{"relay_weights_v2":1}"#.to_string(),
            format!(r#"{{"relay_weights_v2":"{b64}","relay_weights_v2":"{b64}"}}"#),
        ] {
            assert!(object_of_envelope(bad.as_bytes()).is_err(), "{bad}");
        }
        let huge = format!(r#"{{"relay_weights_v2":"{}"}}"#, "A".repeat(10_000));
        assert_eq!(
            object_of_envelope(huge.as_bytes()),
            Err(RelayWeightsV2Refused::Oversized)
        );
    }

    #[test]
    fn a_pq_key_is_checked() {
        let base = crate::weights::tests::config_with(&format!("{A},{B}"), 9);
        assert!(base
            .clone()
            .with_relay_weights_pq_key(0, &ml_pub_hex(40))
            .is_err());
        assert!(base
            .clone()
            .with_relay_weights_pq_key(1, &ml_pub_hex(40)[2..])
            .is_err());
        assert!(base
            .clone()
            .with_relay_weights_pq_key(1, &"zz".repeat(2592))
            .is_err());
        let upper = ml_pub_hex(40).to_ascii_uppercase();
        let config = base.clone().with_relay_weights_pq_key(1, &upper).unwrap();
        assert_eq!(config.relay_weights_pq_key().unwrap().generation(), 1);
        assert_eq!(
            config,
            base.clone()
                .with_relay_weights_pq_key(1, &ml_pub_hex(40))
                .unwrap()
        );
        assert!(!format!("{:?}", config.relay_weights_pq_key().unwrap())
            .contains(&ml_pub_hex(40)[..16]));
        // An empty value clears it.
        assert!(config
            .with_relay_weights_pq_key(1, "")
            .unwrap()
            .relay_weights_pq_key()
            .is_none());
    }

    /// A configuration of `relays` (seeds `ed`/`ml`, generation 1) with its state loaded from
    /// a fresh memory storage.
    pub(crate) fn loaded(relays: &str, ed: u8, ml: u8) -> OhttpConfig {
        let config = config_v2(relays, ed, ml, 1);
        config
            .load_relay_weights_v2(
                Network::Testnet,
                std::sync::Arc::new(crate::VolatileRelayWeightsStorage::new()),
            )
            .unwrap();
        config
    }

    #[test]
    fn objects_are_held_by_seq_and_each_generation_has_its_own_state() {
        let config = loaded(&format!("{A},{B}"), 32, 72);
        let take = |object: &[u8], now: u64| {
            config.take_relay_weights_v2_for(Network::Testnet, object, now)
        };
        let first = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(32, 72);
        take(&first, NOW).unwrap();
        take(&first, NOW).unwrap();
        let twin = Object::new(&config, NOW, &[0, 100], &[1, 0]).signed(32, 72);
        assert_eq!(take(&twin, NOW), Err(RelayWeightsV2Refused::Rollback));
        let older = Object::new(&config, NOW - 10, &[50, 50], &[0, 0]).signed(32, 72);
        assert_eq!(take(&older, NOW), Err(RelayWeightsV2Refused::Rollback));
        let RelayWeightsStatus::Block(held) = config.relay_weights_at(NOW) else {
            panic!("the object was not taken");
        };
        assert_eq!(held.excluded(), vec![false, true]);
        // Another key generation is another configuration (another release): a state of its
        // own (here from memory, without a load).
        let next = config_v2(&format!("{A},{B}"), 32, 73, 2);
        let mut f = Object::new(&next, NOW - 100, &[50, 50], &[0, 0]);
        f.key_generation = 2;
        next.take_relay_weights_v2_for(Network::Testnet, &f.signed(32, 73), NOW)
            .unwrap();
        let RelayWeightsStatus::Block(held) = next.relay_weights_at(NOW) else {
            panic!("the object was not taken");
        };
        assert_eq!(
            (held.key_generation(), held.excluded()),
            (2, vec![false, false])
        );
        // Expired: the app's shares again, every relay included.
        assert_eq!(
            config.relay_weights_at(NOW + 8 * 86_400),
            RelayWeightsStatus::AppDefaults
        );
        let after: Vec<bool> = config
            .weighted_relays_at(NOW + 8 * 86_400)
            .iter()
            .map(|r| r.excluded())
            .collect();
        assert_eq!(after, vec![false, false]);
    }

    #[test]
    fn with_a_pq_key_a_version_1_block_is_never_taken() {
        let config = loaded(&format!("{A},{B}"), 33, 74);
        let v1 = crate::weights::tests::Fields::new(&config, NOW, &[100, 0]).signed(33);
        let envelope = crate::weights::tests::envelope_with(
            &format!(",\"relay_weights\":{}", String::from_utf8_lossy(&v1)),
            NOW,
        );
        assert_eq!(
            crate::weights::take_from_envelope(
                &config,
                &envelope,
                Network::Testnet,
                NOW,
                crate::SignatureCheck::Strict
            ),
            Err(RelayWeightsIgnored::Superseded)
        );
        assert_eq!(
            config.relay_weights_at(NOW),
            RelayWeightsStatus::AppDefaults
        );
        // Nor a v1 block after a v2 object: the exclusion stays.
        config
            .take_relay_weights_v2_for(
                Network::Testnet,
                &Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(33, 74),
                NOW,
            )
            .unwrap();
        let newer = crate::weights::tests::Fields::new(&config, NOW + 10, &[50, 50]).signed(33);
        let envelope = crate::weights::tests::envelope_with(
            &format!(",\"relay_weights\":{}", String::from_utf8_lossy(&newer)),
            NOW + 10,
        );
        let networks = crate::OhttpNetworks::new(None, Some(config.clone())).unwrap();
        crate::verify_signed_config(
            &networks,
            &envelope,
            Network::Testnet,
            NOW + 10,
            &crate::SignedConfigPolicy::LIBRARY,
        )
        .unwrap();
        let RelayWeightsStatus::Block(held) = config.relay_weights_at(NOW + 10) else {
            panic!("the object held was dropped");
        };
        assert_eq!(held.excluded(), vec![false, true]);
        // The version 1 store holds nothing for it.
        assert_eq!(
            crate::weights::WeightsStore::global().active(
                config.relay_weights_key().unwrap(),
                &config.relay_set_bytes(),
                NOW
            ),
            None
        );
        // Without an Ed25519 weights key, nothing of version 2 is read, and no relay is used.
        let plain = OhttpConfig::new(OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: &format!("{A},{B}"),
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &crate::config::tests::key_hex(2),
        })
        .unwrap();
        // A post-quantum key needs the Ed25519 weights key first.
        assert!(matches!(
            plain.with_relay_weights_pq_key(1, &ml_pub_hex(74)),
            Err(crate::RelayWeightsKeyError::InvalidPq(_))
        ));
    }

    #[test]
    fn the_first_envelope_source_is_drawn_among_the_relays_above_zero() {
        let config = loaded(&format!("{A},{B},{C}"), 35, 76);
        let sources = || vec![("a", vec![0]), ("b", vec![1]), ("c", vec![2])];
        let firsts: Vec<&str> = (0..3)
            .map(|draw| config.order_key_sources(sources(), draw)[0].0)
            .collect();
        assert_eq!(firsts, vec!["a", "b", "c"]);
        // Rotated, the rest in order.
        let order: Vec<&str> = config
            .order_key_sources(sources(), 1)
            .into_iter()
            .map(|(u, _)| u)
            .collect();
        assert_eq!(order, vec!["b", "c", "a"]);
        // With an object: the excluded relay left out, weight 0 last and never first.
        let now = crate::weights::unix_now();
        config
            .take_relay_weights_v2_for(
                Network::Testnet,
                &Object::new(&config, now, &[60, 0, 0], &[0, 0, 1]).signed(35, 76),
                now,
            )
            .unwrap();
        for draw in 0..4 {
            let order: Vec<&str> = config
                .order_key_sources(sources(), draw)
                .into_iter()
                .map(|(u, _)| u)
                .collect();
            assert_eq!(order, vec!["a", "b"], "draw {draw}");
        }
    }

    #[test]
    fn an_own_io_source_is_checked_against_the_policy_now() {
        let config = loaded(&format!("{A},{B}"), 36, 77);
        let sources = config
            .signed_config_sources(crate::SignedConfigUrlRule::ReplaceRelaySuffix)
            .unwrap();
        assert_eq!(sources.len(), 2);
        assert!(sources.iter().all(|s| config.source_permitted(s)));
        assert_eq!(sources[1].relay_urls, vec![B.to_string()]);
        // An object taken between the list and the fetch: the second source is refused now.
        config
            .take_relay_weights_v2(
                Network::Testnet,
                &Object::new(&config, crate::weights::unix_now(), &[100, 0], &[0, 1])
                    .signed(36, 77),
            )
            .unwrap();
        assert!(config.source_permitted(&sources[0]));
        assert!(!config.source_permitted(&sources[1]));
        assert!(!config.relay_permitted(B));
        // A source shared by two relays is refused when either is excluded; one naming no
        // relay of this configuration is refused.
        let shared = crate::SignedConfigSource {
            url: "https://relay.example/ohttp-configs/signed".into(),
            relay_urls: vec![A.to_string(), B.to_string()],
        };
        assert!(!config.source_permitted(&shared));
        let foreign = crate::SignedConfigSource {
            url: "https://elsewhere.example/ohttp-configs/signed".into(),
            relay_urls: vec!["https://elsewhere.example/relay".to_string()],
        };
        assert!(!config.source_permitted(&foreign));
    }

    #[test]
    fn a_version_1_envelope_carries_the_object_in_its_field() {
        use base64::Engine as _;
        let config = loaded(&format!("{A},{B}"), 34, 75);
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(34, 75);
        let envelope = crate::weights::tests::envelope_with(
            &format!(
                ",\"relay_weights_v2\":\"{}\"",
                base64::engine::general_purpose::STANDARD.encode(&object)
            ),
            NOW,
        );
        let networks = crate::OhttpNetworks::new(None, Some(config.clone())).unwrap();
        crate::verify_signed_config(
            &networks,
            &envelope,
            Network::Testnet,
            NOW,
            &crate::SignedConfigPolicy::LIBRARY,
        )
        .unwrap();
        assert_eq!(config.excluded_relays_at(NOW), vec![false, true]);
        assert!(take_from_envelope_v2(&config, &envelope, Network::Testnet, NOW).is_ok());
        assert_eq!(
            take_from_envelope_v2(
                &config,
                &crate::weights::tests::envelope_with("", NOW),
                Network::Testnet,
                NOW
            ),
            Err(RelayWeightsV2Refused::Absent)
        );
    }
}
