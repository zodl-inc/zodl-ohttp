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

//! The gateway's signed key-configuration envelope (`/ohttp-configs/signed`).

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD as BASE64};
use base64::engine::DecodePaddingMode;
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer as _};
use sha2::{Digest, Sha256};

use crate::{Error, OhttpNetworks, MAX_KEY_CONFIG_BYTES};

/// The envelope's domain separator.
const DOMAIN: &[u8] = b"zodl-ohttp-configs-v1";
/// The longest validity an envelope may claim, and how far past now it may end: a day.
const MAX_VALIDITY_SECS: u64 = 86_400;
/// The clock skew the ZIP allows on each side of an envelope's validity window.
pub const CLOCK_SKEW_SECS: u64 = 60;
/// The most bytes of `configs`, decoded, that are ever read, whatever the policy says: a
/// document of 4096 configurations of the one suite is under 200 KiB.
const HARD_MAX_CONFIGS_BYTES: usize = 1 << 20;
/// An Ed25519 signature in base64, padded.
const MAX_SIG_BASE64_CHARS: usize = 88;
/// The envelope's fields; the last, the relay weights block, is optional and not covered by
/// `sig` (`crate::weights`).
const ENVELOPE_FIELDS: [&str; 8] = [
    "v",
    "network",
    "configs",
    "not_before",
    "not_after",
    "key_id",
    "sig",
    "relay_weights",
];

/// Base64 the way `java.util.Base64.getDecoder()` reads it: padding optional, stray trailing
/// bits allowed.
const LENIENT_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// The network a gateway serves, which picks the signing key an envelope is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// `mainnet`.
    Mainnet,
    /// `testnet`.
    Testnet,
}

impl Network {
    /// The name the envelope carries.
    pub const fn as_str(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
        }
    }

    /// The network named `name`, `mainnet` or `testnet`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mainnet" => Some(Network::Mainnet),
            "testnet" => Some(Network::Testnet),
            _ => None,
        }
    }
}

/// How a gateway host name picks its [`Network`]. The clients differ here, and the choice
/// decides which signing key an envelope is trusted under, so it is explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkRule {
    /// Exactly the configured mainnet gateway host ([`crate::OhttpConfig::gateway_host`]) is
    /// mainnet and exactly the configured testnet gateway host testnet; any other host, and
    /// every host of a network without a configuration, is refused. Every preset uses it (the
    /// network comes from the application's configuration, never the host name).
    KnownHosts,
    /// A host containing `-testnet` (after lower-casing) is testnet, every other host
    /// mainnet (what iOS did before the ZIP required the static network binding). Not used
    /// by any preset: the ZIP forbids inferring the network from the host name.
    ContainsDashTestnetElseMainnet,
    /// A host containing `testnet` (case-sensitively) is testnet, every other host mainnet
    /// (what Slipstream did before the static network binding). Not used by any preset.
    ContainsTestnetElseMainnet,
}

impl NetworkRule {
    /// The network of `gateway_host` under this rule; [`NetworkRule::KnownHosts`] looks it up
    /// in `networks`. The error does not repeat the host.
    pub fn network_for(
        self,
        networks: &OhttpNetworks,
        gateway_host: &str,
    ) -> Result<Network, Error> {
        match self {
            NetworkRule::KnownHosts => networks.network_of_host(gateway_host).ok_or_else(|| {
                Error::KeyConfig("no OHTTP network configured for this gateway host".into())
            }),
            NetworkRule::ContainsDashTestnetElseMainnet => {
                Ok(if gateway_host.to_lowercase().contains("-testnet") {
                    Network::Testnet
                } else {
                    Network::Mainnet
                })
            }
            NetworkRule::ContainsTestnetElseMainnet => Ok(if gateway_host.contains("testnet") {
                Network::Testnet
            } else {
                Network::Mainnet
            }),
        }
    }
}

/// What to do with envelope fields this crate does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownFields {
    /// Ignore them.
    Ignore,
    /// Refuse the envelope.
    Reject,
}

/// Which repeated top-level JSON keys refuse an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplicateKeys {
    /// A repeated envelope field (`serde`'s rule); a repeated unknown key is ignored.
    KnownFields,
    /// Any repeated top-level key.
    AnyTopLevel,
}

/// How strictly base64 is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base64Decoding {
    /// Canonical, padded standard base64.
    Strict,
    /// Padding optional and non-zero trailing bits tolerated, as `java.util.Base64` does.
    Lenient,
}

/// Which Ed25519 verification is run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureCheck {
    /// `verify_strict`: also refuses a weak (small-order) key or signature point.
    Strict,
    /// RFC 8032 verification, as `ed25519-dalek`'s `verify`, BouncyCastle and CryptoKit do. It
    /// relies on an honestly generated key, from any Ed25519 key generation (a library, a KMS, an
    /// HSM); for a small-order key it accepts forgeries. The crate refuses every other key before
    /// any signature is checked: the signer passed to [`verify_signed_config_with`],
    /// [`crate::open_signed_config`] and `Client::new`, the keys of [`crate::OhttpConfig`] (the
    /// relay weights checks take no key of their own, they use its relay weights key) and those of
    /// `EnvelopeV2Keys`.
    Standard,
}

/// Why `key` cannot be a signer or relay weights key, or `None`. An honestly generated key passes
/// every check, whatever generated it (this crate, another Ed25519 library, a KMS or an HSM: the
/// base point times a scalar is in the prime-order subgroup, encoded canonically); refused are a
/// small-order point (for which forgeries are easy under the standard check), a non-canonical
/// encoding of a point (bytes that are not the point's own encoding), and a point with a
/// small-order component (not in the prime-order subgroup). The text completes "the key ...".
pub(crate) fn ed25519_key_defect(key: &VerifyingKey) -> Option<&'static str> {
    // A key verified again (the configured signer of every envelope) is not checked again: the
    // last key that passed, on this thread, is kept. Only a key that passed is kept, so a
    // defective key is refused every time; the same bytes decode to the same point.
    if LAST_GOOD_KEY.with(|last| last.get() == Some(*key.as_bytes())) {
        return None;
    }
    let defect = key_defect_of(key);
    if defect.is_none() {
        LAST_GOOD_KEY.with(|last| last.set(Some(*key.as_bytes())));
    }
    defect
}

thread_local! {
    /// The last key [`ed25519_key_defect`] found no defect in, on this thread.
    static LAST_GOOD_KEY: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

/// [`ed25519_key_defect`] without the memory of the last good key.
fn key_defect_of(key: &VerifyingKey) -> Option<&'static str> {
    let point = key.to_edwards();
    if key.is_weak() {
        Some("is a weak (small-order) Ed25519 public key")
    } else if point.compress().as_bytes() != key.as_bytes() {
        Some("is a non-canonical encoding of an Ed25519 public key")
    } else if !point.is_torsion_free() {
        Some("is an Ed25519 public key with a small-order component")
    } else {
        None
    }
}

/// The rules [`verify_signed_config`] applies beyond the signature. Where the three wallet
/// clients differed when this was written, each has a preset ([`crate::ClientProfile`]). Every
/// preset differs from the native verifier it follows in one way: the signer is refused when no
/// Ed25519 key generation yields it (small order, a non-canonical encoding, a small-order
/// component), under every signature check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedConfigPolicy {
    /// Seconds of clock skew allowed on both ends of the validity window.
    pub skew_tolerance_secs: u64,
    /// Whether an envelope is still valid at exactly `not_after` plus the tolerance.
    pub not_after_inclusive: bool,
    /// The longest `not_after - not_before` accepted.
    pub max_validity_secs: u64,
    /// How far past now `not_after` may be, if that is checked.
    pub max_not_after_ahead_secs: Option<u64>,
    /// The most bytes the whole envelope (the JSON text) may have, checked before it is
    /// parsed; every preset uses [`crate::MAX_KEY_CONFIG_BYTES`].
    pub max_envelope_bytes: Option<usize>,
    /// The most bytes the decoded `application/ohttp-keys` document may have, if capped.
    pub max_configs_bytes: Option<usize>,
    /// Envelope fields beyond the eight known (the seven signed ones and `relay_weights`).
    /// Every preset ignores them, so that the gateway can add a field without a client release.
    pub unknown_fields: UnknownFields,
    /// Repeated keys.
    pub duplicate_keys: DuplicateKeys,
    /// Base64 reading, for `configs` and `sig`.
    pub base64: Base64Decoding,
    /// The signature check.
    pub signature: SignatureCheck,
}

impl SignedConfigPolicy {
    /// The rules of the ZIP's "Envelope validation", which every preset shares: 60 s of clock
    /// skew on each side (so `now` in `[not_before - 60, not_after + 60]`, both ends included),
    /// `not_after - not_before` at most 86400 s, `not_after` at most 86400 s ahead of now,
    /// decoded `configs` at most 4096 bytes, unknown fields ignored (`v` is 1), any repeated
    /// field name refused.
    const ZIP: SignedConfigPolicy = SignedConfigPolicy {
        skew_tolerance_secs: CLOCK_SKEW_SECS,
        not_after_inclusive: true,
        max_validity_secs: MAX_VALIDITY_SECS,
        max_not_after_ahead_secs: Some(MAX_VALIDITY_SECS),
        max_envelope_bytes: Some(MAX_KEY_CONFIG_BYTES),
        max_configs_bytes: Some(4096),
        unknown_fields: UnknownFields::Ignore,
        duplicate_keys: DuplicateKeys::AnyTopLevel,
        base64: Base64Decoding::Strict,
        signature: SignatureCheck::Strict,
    };
    /// This library's own rules (what [`open_signed_config`] applies): the ZIP's, with strict
    /// base64 and `verify_strict`. Its skew allowance is 60 s like every preset's, so that no
    /// caller can end up with none by accident.
    pub const LIBRARY: SignedConfigPolicy = SignedConfigPolicy::ZIP;
    /// The Android SDK (`OhttpSignedConfigVerifier`): the ZIP's rules, lenient base64 and the
    /// standard signature check (BouncyCastle).
    pub const ANDROID: SignedConfigPolicy = SignedConfigPolicy {
        base64: Base64Decoding::Lenient,
        signature: SignatureCheck::Standard,
        ..SignedConfigPolicy::ZIP
    };
    /// The Swift SDK (`OHTTPSignedConfigVerifier`): the ZIP's rules, canonical base64 (not
    /// verified against Foundation: the Swift SDK's migration adds a macOS unit test pinning
    /// it) and the standard signature check (CryptoKit).
    pub const IOS: SignedConfigPolicy = SignedConfigPolicy {
        signature: SignatureCheck::Standard,
        ..SignedConfigPolicy::ZIP
    };
    /// Slipstream (`verify_signed_config`): the ZIP's rules and the standard signature check.
    pub const SLIPSTREAM: SignedConfigPolicy = SignedConfigPolicy {
        signature: SignatureCheck::Standard,
        ..SignedConfigPolicy::ZIP
    };
}

/// The envelope, as the gateway serves it.
#[derive(Deserialize)]
struct Envelope {
    v: u8,
    network: String,
    /// The `application/ohttp-keys` document, base64.
    configs: String,
    not_before: u64,
    not_after: u64,
    /// The first four bytes of the signing key's SHA-256, hex.
    key_id: String,
    /// Ed25519 over `DOMAIN || 0 || network || 0 || u64be(not_before) || u64be(not_after)
    /// || configs`, base64.
    sig: String,
}

/// The key-configuration document of a checked envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedKeys {
    /// The `application/ohttp-keys` document, for [`crate::KeyConfig::select`].
    pub document: Vec<u8>,
    /// The end of the envelope's validity, in Unix seconds: fetch a new one from then on.
    pub not_after: u64,
}

/// The key configurations in the envelope `json`, once it is checked: version 1, signed for
/// `network` by `signer`, valid at `now` (Unix seconds), for a day at most and ending at most
/// a day from now. The rules are [`SignedConfigPolicy::LIBRARY`]. A `signer` that no honest key
/// generation yields (small order, a non-canonical encoding, a small-order component) is
/// refused with [`Error::KeyConfig`] before the envelope is read.
pub fn open_signed_config(
    json: &[u8],
    network: &str,
    signer: &VerifyingKey,
    now: u64,
) -> Result<SignedKeys, Error> {
    verify_signed_config_with(json, network, signer, now, &SignedConfigPolicy::LIBRARY)
}

/// The key configurations in the envelope `json`, once it is checked under `policy`: signed
/// for `network` by the signing key `networks` configures for it
/// ([`crate::OhttpConfig::signing_pubkey`]). [`Error::KeyConfig`] when OHTTP is off for
/// `network`.
///
/// When the network's configuration has a relay weights key
/// ([`crate::OhttpConfig::with_relay_weights_key`]) and the envelope checks out, the relay
/// weights block it carries (`relay_weights`) is checked too, under the same signature check
/// as the envelope, and taken if it is valid ([`crate::OhttpConfig::relay_weights`]). A block
/// that is absent or does not check out is ignored: it never makes this function fail.
pub fn verify_signed_config(
    networks: &OhttpNetworks,
    json: &[u8],
    network: Network,
    now: u64,
    policy: &SignedConfigPolicy,
) -> Result<SignedKeys, Error> {
    let config = networks.require(network)?;
    let keys =
        // The configured key was checked when the configuration was built (`OhttpConfig::new`).
        verify_signed_config_unchecked(json, network.as_str(), config.signing_pubkey(), now, policy)?;
    // The relay weights block the envelope may carry: taken when it checks out, else ignored.
    // Either way the key configuration stands.
    let _ = crate::weights::take_from_envelope(config, json, network, now, policy.signature);
    Ok(keys)
}

/// [`verify_signed_config`] against a `signer` of the caller's choosing, for tests that sign
/// with a key of their own. The `signer` is refused as [`open_signed_config`] refuses it, under
/// every policy.
pub fn verify_signed_config_with(
    json: &[u8],
    network: &str,
    signer: &VerifyingKey,
    now: u64,
    policy: &SignedConfigPolicy,
) -> Result<SignedKeys, Error> {
    // Under every policy: the standard check accepts forgeries for some such keys.
    if let Some(why) = ed25519_key_defect(signer) {
        return Err(Error::KeyConfig(format!("signer {why}")));
    }
    verify_signed_config_unchecked(json, network, signer, now, policy)
}

/// [`verify_signed_config_with`] for a `signer` already checked by [`ed25519_key_defect`] (the
/// key of an [`OhttpConfig`](crate::OhttpConfig), checked when it was built).
fn verify_signed_config_unchecked(
    json: &[u8],
    network: &str,
    signer: &VerifyingKey,
    now: u64,
    policy: &SignedConfigPolicy,
) -> Result<SignedKeys, Error> {
    let refused = |why: String| Error::KeyConfig(why);
    if policy
        .max_envelope_bytes
        .is_some_and(|max| json.len() > max)
    {
        return Err(refused(format!(
            "envelope of more than {} bytes",
            policy.max_envelope_bytes.unwrap_or_default()
        )));
    }
    if policy.unknown_fields == UnknownFields::Reject
        || policy.duplicate_keys == DuplicateKeys::AnyTopLevel
    {
        let keys = top_level_keys(json).map_err(|e| refused(not_an_envelope(&e)))?;
        for (i, key) in keys.iter().enumerate() {
            // The key is named only when it is one of the envelope's own fields: anything else
            // is text the relay chose.
            let named = ENVELOPE_FIELDS
                .iter()
                .find(|&&field| field == key.as_str())
                .copied();
            if policy.duplicate_keys == DuplicateKeys::AnyTopLevel && keys[..i].contains(key) {
                return Err(refused(match named {
                    Some(field) => format!("duplicate JSON key {field}"),
                    None => "duplicate JSON key".into(),
                }));
            }
            if policy.unknown_fields == UnknownFields::Reject && named.is_none() {
                return Err(refused("unknown envelope field".into()));
            }
        }
    }
    let envelope: Envelope =
        serde_json::from_slice(json).map_err(|e| refused(not_an_envelope(&e)))?;
    if envelope.v != 1 {
        return Err(refused(format!("envelope version {}", envelope.v)));
    }
    if envelope.network != network {
        // The envelope's network is the relay's text; only the expected one is named.
        return Err(refused(format!(
            "signed for another network, not {network}"
        )));
    }
    if envelope.not_before >= envelope.not_after {
        return Err(refused("not_before is not before not_after".into()));
    }
    let tolerance = policy.skew_tolerance_secs;
    let not_yet = now < envelope.not_before.saturating_sub(tolerance);
    let latest = envelope.not_after.saturating_add(tolerance);
    let over = if policy.not_after_inclusive {
        now > latest
    } else {
        now >= latest
    };
    if not_yet || over {
        return Err(refused("outside its validity window".into()));
    }
    if envelope.not_after - envelope.not_before > policy.max_validity_secs
        || policy
            .max_not_after_ahead_secs
            .is_some_and(|ahead| envelope.not_after > now.saturating_add(ahead))
    {
        return Err(refused("valid for longer than a day".into()));
    }
    // The key id is public (a label for the pinned key), so this comparison needs no constant
    // time; the signature below is checked by `ed25519-dalek`, which does its own.
    let key_id = hex::encode(&Sha256::digest(signer.as_bytes())[..4]);
    if envelope.key_id != key_id {
        // Neither key id is named: the pinned one would tell a log reader which deployment
        // the client is configured for, the envelope's is the relay's text.
        return Err(refused("signed by another key".into()));
    }
    let decode = |field: &str, text: &str| {
        match policy.base64 {
            Base64Decoding::Strict => BASE64.decode(text),
            Base64Decoding::Lenient => LENIENT_BASE64.decode(text),
        }
        .map_err(|e| refused(format!("{field}: {e}")))
    };
    // Bound the text before decoding it: no decoded buffer is allocated for an oversized field.
    let max_configs = policy
        .max_configs_bytes
        .unwrap_or(HARD_MAX_CONFIGS_BYTES)
        .min(HARD_MAX_CONFIGS_BYTES);
    if envelope.configs.len() > max_configs.div_ceil(3).saturating_mul(4) {
        return Err(refused(format!("configs of more than {max_configs} bytes")));
    }
    let document = decode("configs", &envelope.configs)?;
    if document.len() > max_configs {
        return Err(refused(format!(
            "configs of {} bytes, more than {max_configs}",
            document.len()
        )));
    }
    if envelope.sig.len() > MAX_SIG_BASE64_CHARS {
        return Err(refused("sig: too long".into()));
    }
    let sig = decode("sig", &envelope.sig)?;
    let sig = Signature::from_slice(&sig).map_err(|e| refused(format!("sig: {e}")))?;
    let mut message = DOMAIN.to_vec();
    message.push(0);
    message.extend_from_slice(envelope.network.as_bytes());
    message.push(0);
    message.extend_from_slice(&envelope.not_before.to_be_bytes());
    message.extend_from_slice(&envelope.not_after.to_be_bytes());
    message.extend_from_slice(&document);
    match policy.signature {
        SignatureCheck::Strict => signer.verify_strict(&message, &sig),
        SignatureCheck::Standard => signer.verify(&message, &sig),
    }
    .map_err(|_| refused("bad signature".into()))?;
    Ok(SignedKeys {
        document,
        not_after: envelope.not_after,
    })
}

/// Why `json` is not an envelope, without quoting it.
fn not_an_envelope(error: &serde_json::Error) -> String {
    format!("not a signed envelope: {}", json_error(error))
}

/// A JSON error as its kind and position only: serde's messages repeat the offending text
/// (`invalid type: string "..."`), which here is whatever a peer sent.
pub(crate) fn json_error(error: &serde_json::Error) -> String {
    let category = match error.classify() {
        serde_json::error::Category::Io => "I/O",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "end of input",
    };
    format!(
        "{category} error at line {} column {}",
        error.line(),
        error.column()
    )
}

/// The top-level keys of the JSON object `json`, repeats included.
pub(crate) fn top_level_keys(json: &[u8]) -> Result<Vec<String>, serde_json::Error> {
    struct Keys;
    impl<'de> Visitor<'de> for Keys {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Vec<String>, A::Error> {
            let mut keys = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                map.next_value::<IgnoredAny>()?;
                keys.push(key);
            }
            Ok(keys)
        }
    }
    let mut de = serde_json::Deserializer::from_slice(json);
    let keys = de.deserialize_map(Keys)?;
    de.end()?;
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What each base64 policy accepts, as fixed vectors: strict is canonical padded standard
    /// base64; lenient also takes missing padding and non-zero trailing bits. Neither takes
    /// white space, the URL-safe alphabet or excess padding.
    #[test]
    fn the_base64_policies_accept_exactly_their_inputs() {
        /// The text, then what the strict and the lenient policy decode it to.
        type Case<'a> = (&'a str, Option<&'a [u8]>, Option<&'a [u8]>);
        let cases: [Case; 10] = [
            ("aGk=", Some(b"hi"), Some(b"hi")),
            ("aGk", None, Some(b"hi")),
            ("aGl=", None, Some(b"hi")),
            ("aGl", None, Some(b"hi")),
            ("aGVsbG8=", Some(b"hello"), Some(b"hello")),
            ("", Some(b""), Some(b"")),
            ("aGk==", None, None),
            ("aG k=", None, None),
            ("aGk\n", None, None),
            ("_-8=", None, None),
        ];
        for (text, strict, lenient) in cases {
            assert_eq!(BASE64.decode(text).ok().as_deref(), strict, "{text:?}");
            assert_eq!(
                LENIENT_BASE64.decode(text).ok().as_deref(),
                lenient,
                "{text:?}"
            );
        }
    }

    /// The memory of the last good key never lets a defective key through, whatever came before
    /// it, and gives the same answer as the full check.
    #[test]
    fn the_last_good_key_memory_never_admits_a_defective_key() {
        let key = |hex: &str| {
            VerifyingKey::from_bytes(&hex::decode(hex).unwrap().try_into().unwrap()).unwrap()
        };
        let good = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key();
        let bad = [
            key("0100000000000000000000000000000000000000000000000000000000000000"),
            key("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            key("f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43"),
        ];
        for round in 0..3 {
            assert_eq!(ed25519_key_defect(&good), None, "{round}");
            assert_eq!(ed25519_key_defect(&good), None, "{round}");
            for b in &bad {
                // Right after a good key, twice, and right after itself.
                assert_eq!(ed25519_key_defect(b), key_defect_of(b));
                assert!(ed25519_key_defect(b).is_some());
                assert!(ed25519_key_defect(b).is_some());
                assert_eq!(ed25519_key_defect(&other), None);
                assert!(ed25519_key_defect(b).is_some());
            }
            // A refused key leaves the memory as it was: the good key is still taken.
            assert_eq!(
                LAST_GOOD_KEY.with(|last| last.get()),
                Some(*other.as_bytes())
            );
        }
    }

    /// `docs/signed-configs-test-vector.json`, as the crate ships it (`tests/workspace.rs` checks
    /// that the two are the same).
    const VECTOR: &str = include_str!("../testdata/signed-configs-test-vector.json");

    #[derive(Deserialize)]
    struct Vector {
        public_key_hex: String,
        key_id: String,
        network: String,
        configs_bytes_base64: String,
        not_before: u64,
        not_after: u64,
        signature_base64: String,
    }

    fn vector() -> Vector {
        serde_json::from_str(VECTOR).unwrap()
    }

    fn envelope(v: &Vector, network: &str, sig: &str) -> Vec<u8> {
        serde_json::json!({
            "v": 1,
            "network": network,
            "configs": v.configs_bytes_base64,
            "not_before": v.not_before,
            "not_after": v.not_after,
            "key_id": v.key_id,
            "sig": sig,
        })
        .to_string()
        .into_bytes()
    }

    fn signer(v: &Vector) -> VerifyingKey {
        let bytes: [u8; 32] = hex::decode(&v.public_key_hex).unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn the_test_vector_opens() {
        let v = vector();
        let keys = open_signed_config(
            &envelope(&v, &v.network, &v.signature_base64),
            &v.network,
            &signer(&v),
            v.not_before + 60,
        )
        .unwrap();
        assert_eq!(
            keys.document,
            BASE64.decode(&v.configs_bytes_base64).unwrap()
        );
        assert_eq!(keys.not_after, v.not_after);
    }

    #[test]
    fn an_envelope_is_refused_off_network_out_of_its_window_or_tampered() {
        let v = vector();
        let signer = signer(&v);
        let good = envelope(&v, &v.network, &v.signature_base64);
        let now = v.not_before + 60;
        let Err(Error::KeyConfig(_)) = open_signed_config(&good, "mainnet", &signer, now) else {
            panic!("an envelope opened for another network");
        };
        let Err(Error::KeyConfig(_)) =
            open_signed_config(&good, &v.network, &signer, v.not_after + 61)
        else {
            panic!("an expired envelope opened");
        };
        let Err(Error::KeyConfig(_)) =
            open_signed_config(&good, &v.network, &signer, v.not_before - 61)
        else {
            panic!("an envelope opened before its window");
        };
        let mut sig = BASE64.decode(&v.signature_base64).unwrap();
        sig[0] ^= 1;
        let tampered = envelope(&v, &v.network, &BASE64.encode(sig));
        let Err(Error::KeyConfig(_)) = open_signed_config(&tampered, &v.network, &signer, now)
        else {
            panic!("a tampered envelope opened");
        };
        let other = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let Err(Error::KeyConfig(_)) = open_signed_config(&good, &v.network, &other, now) else {
            panic!("an envelope opened under another key");
        };
    }

    #[test]
    fn known_hosts_take_the_network_from_the_configuration() {
        let networks = crate::config::tests::example();
        let rule = NetworkRule::KnownHosts;
        assert_eq!(
            rule.network_for(&networks, "ohttp-gateway.example")
                .unwrap(),
            Network::Mainnet
        );
        assert_eq!(
            rule.network_for(&networks, "ohttp-gateway-testnet.example")
                .unwrap(),
            Network::Testnet
        );
        for host in [
            "OHTTP-GATEWAY-TESTNET.example",
            "ohttp-gateway.example.evil.example",
            "testnet.example",
            "",
        ] {
            let Err(Error::KeyConfig(message)) = rule.network_for(&networks, host) else {
                panic!("{host} has a network");
            };
            assert!(host.is_empty() || !message.contains(host), "{message}");
        }
        let mainnet_only =
            OhttpNetworks::new(networks.get(Network::Mainnet).cloned(), None).unwrap();
        assert!(rule
            .network_for(&mainnet_only, "ohttp-gateway-testnet.example")
            .is_err());
        assert!(rule
            .network_for(&OhttpNetworks::default(), "ohttp-gateway.example")
            .is_err());
    }

    #[test]
    fn the_configured_key_verifies_and_an_unconfigured_network_refuses() {
        let v = vector();
        let good = envelope(&v, &v.network, &v.signature_base64);
        let now = v.not_before + 60;
        let network = Network::from_name(&v.network).unwrap();
        let config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: "https://relay-testnet.example/relay",
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &v.public_key_hex,
        })
        .unwrap();
        let networks = OhttpNetworks::new(None, Some(config)).unwrap();
        let keys =
            verify_signed_config(&networks, &good, network, now, &SignedConfigPolicy::LIBRARY)
                .unwrap();
        assert_eq!(keys.not_after, v.not_after);
        // Another configured key, or no configuration at all: refused.
        for networks in [crate::config::tests::example(), OhttpNetworks::default()] {
            let Err(Error::KeyConfig(_)) =
                verify_signed_config(&networks, &good, network, now, &SignedConfigPolicy::LIBRARY)
            else {
                panic!("an envelope opened under a key not configured for it");
            };
        }
    }

    /// The configured key skips the key check (it was checked when the configuration was built);
    /// the result is the same as through the checking entry, under every policy, for the vector
    /// and a tampered copy of it.
    #[test]
    fn the_configured_path_equals_the_checking_path() {
        let v = vector();
        let mut tampered = BASE64.decode(&v.signature_base64).unwrap();
        tampered[0] ^= 1;
        let network = Network::from_name(&v.network).unwrap();
        let config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: "https://relay-testnet.example/relay",
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &v.public_key_hex,
        })
        .unwrap();
        let networks = OhttpNetworks::new(None, Some(config)).unwrap();
        for json in [
            envelope(&v, &v.network, &v.signature_base64),
            envelope(&v, &v.network, &BASE64.encode(tampered.as_slice())),
        ] {
            for policy in [
                SignedConfigPolicy::LIBRARY,
                SignedConfigPolicy::ANDROID,
                SignedConfigPolicy::IOS,
                SignedConfigPolicy::SLIPSTREAM,
            ] {
                for now in [v.not_before + 60, 0, u64::MAX] {
                    let configured = verify_signed_config(&networks, &json, network, now, &policy);
                    let direct =
                        verify_signed_config_with(&json, &v.network, &signer(&v), now, &policy);
                    assert_eq!(configured.as_ref().ok(), direct.as_ref().ok());
                    assert_eq!(configured.is_ok(), direct.is_ok());
                }
            }
        }
    }
}
