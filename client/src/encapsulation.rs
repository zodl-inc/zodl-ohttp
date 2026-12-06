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

//! RFC 9458 §3 key configurations: which of the gateway's keys a request is sealed to, under
//! the rules each client applies to the `application/ohttp-keys` document. The sealing itself
//! is chunked OHTTP, in [`crate::chunked`].

use crate::suite::{PqFloor, Suite};
use crate::Error;
use std::fmt;

/// RFC 9180 identifiers of the classic suite.
pub(crate) const KEM_X25519: u16 = 0x0020;
pub(crate) const KDF_HKDF_SHA256: u16 = 0x0001;
pub(crate) const AEAD_AES_128_GCM: u16 = 0x0001;
/// AES-GCM's nonce length (`Nn`), both suites.
pub(crate) const N_N: usize = 12;
/// An X25519 public key (`Npk`) of the classic suite.
pub(crate) const N_PK: usize = 32;
/// AES-GCM's authentication tag (`Nt`).
pub(crate) const N_T: usize = 16;
/// The length of [`KeyConfig::to_bytes`].
pub const KEY_BYTES: usize = 1 + N_PK;
/// The most configurations of one `application/ohttp-keys` document that are looked at before
/// the document is refused: a gateway lists a handful, and each costs a parse.
pub(crate) const MAX_CONFIGS: usize = 4096;

/// One key configuration of a gateway, in the suite spoken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyConfig {
    key_id: u8,
    public_key: [u8; N_PK],
}

/// What to do with a configuration whose KEM is not X25519.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsupportedKem {
    /// Skip it unread and look at the next configuration (RFC 9458 §3.2 lets a gateway list
    /// several KEMs).
    Skip,
    /// Fail the whole document on the first such configuration.
    Reject,
}

/// How strictly one configuration's internal lengths are checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryLayout {
    /// The public key and the suite list must fill the configuration exactly, the suite list
    /// being a whole number of `(kdf_id, aead_id)` pairs.
    Strict,
    /// The public key and the suite list must lie within the configuration; bytes left after
    /// them, and a trailing partial suite pair, are ignored.
    Lenient,
}

/// The rules [`KeyConfig::select_with`] applies to a key-configuration document. Where the
/// three wallet clients differed when this was written, each has a preset
/// ([`crate::ClientProfile`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySelection {
    /// A configuration whose KEM is not X25519.
    pub unsupported_kem: UnsupportedKem,
    /// How a configuration's lengths are checked.
    pub entry_layout: EntryLayout,
    /// Whether to seal to the chosen key at selection time, failing the document if HPKE
    /// refuses the key, rather than failing every later request. Classic suite only: a hybrid
    /// key is never sealed to at selection. Its validation there is its encoding, under every
    /// preset (the FIPS 203 modulus check of its ML-KEM half, its P-384 point uncompressed, on
    /// the curve and not the identity), which is complete: the encapsulation cannot fail for a
    /// key that passes it. Every sealing parses the key again, so a configuration that was never
    /// selected (one restored with [`SuiteKeyConfig::from_bytes`]) whose key fails these checks
    /// is refused at its first sealing with the error selection gives, and nothing is sealed to
    /// it.
    pub validate_key: bool,
    /// The most configurations looked at (skipped ones included) before the document is
    /// refused. Every preset uses 4096.
    pub max_configs: usize,
}

impl KeySelection {
    /// This library's own rules: other KEMs skipped, exact lengths, the key validated.
    pub const LIBRARY: KeySelection = KeySelection {
        unsupported_kem: UnsupportedKem::Skip,
        entry_layout: EntryLayout::Strict,
        validate_key: true,
        max_configs: MAX_CONFIGS,
    };
    /// The Android SDK (`OhttpKeyConfig.parseSupported`): other KEMs skipped (the ZIP's
    /// "Mandatory cipher suite"; the Kotlin parser failed on them), lenient lengths, the key is
    /// first used when sealing.
    pub const ANDROID: KeySelection = KeySelection {
        unsupported_kem: UnsupportedKem::Skip,
        entry_layout: EntryLayout::Lenient,
        validate_key: false,
        max_configs: MAX_CONFIGS,
    };
    /// The Swift SDK (`OHTTPKeyConfig.parseSupported`): other KEMs skipped, lenient lengths.
    pub const IOS: KeySelection = KeySelection {
        unsupported_kem: UnsupportedKem::Skip,
        entry_layout: EntryLayout::Lenient,
        validate_key: false,
        max_configs: MAX_CONFIGS,
    };
    /// Slipstream (`KeyConfig::parse_supported`): same rules as iOS.
    pub const SLIPSTREAM: KeySelection = KeySelection {
        unsupported_kem: UnsupportedKem::Skip,
        entry_layout: EntryLayout::Lenient,
        validate_key: false,
        max_configs: MAX_CONFIGS,
    };
}

impl KeyConfig {
    /// [`KeyConfig::select_with`] under [`KeySelection::LIBRARY`].
    pub fn select(document: &[u8]) -> Result<Self, Error> {
        Self::select_with(document, &KeySelection::LIBRARY)
    }

    /// The first configuration of an `application/ohttp-keys` document (RFC 9458 §3.2: the
    /// gateway lists its preferred key first) that offers the suite spoken, under the rules
    /// `selection` gives. A malformed configuration before it fails the whole document.
    pub fn select_with(document: &[u8], selection: &KeySelection) -> Result<Self, Error> {
        let malformed = |what: &str| Error::KeyConfig(what.to_string());
        let mut rest = document;
        let mut seen = 0usize;
        while !rest.is_empty() {
            seen += 1;
            if seen > selection.max_configs {
                return Err(malformed("too many configurations"));
            }
            let (len, tail) = take_u16(rest).ok_or_else(|| malformed("truncated"))?;
            if tail.len() < len as usize {
                return Err(malformed("truncated"));
            }
            let (config, tail) = tail.split_at(len as usize);
            rest = tail;
            if let Some(config) = Self::parse(config, selection)? {
                if selection.validate_key {
                    // A key HPKE refuses would otherwise be kept and fail every request.
                    let Ok(_) = crate::chunked::encapsulate_chunked_request(&config, &[]) else {
                        return Err(malformed("the gateway's key is not a usable X25519 key"));
                    };
                }
                return Ok(config);
            }
        }
        Err(malformed(
            "no configuration offers X25519, HKDF-SHA256 and AES-128-GCM",
        ))
    }

    /// One configuration, `key_id(8) kem_id(16) public_key(Npk) symmetric_len(16)
    /// (kdf_id(16) aead_id(16))*`: `Ok(None)` if it offers another suite, an error if it is
    /// malformed. A KEM other than X25519 is skipped unread (its key length being its own)
    /// or refused, as `selection` says.
    fn parse(config: &[u8], selection: &KeySelection) -> Result<Option<Self>, Error> {
        let malformed = || Error::KeyConfig("malformed".to_string());
        let (&key_id, rest) = config.split_first().ok_or_else(malformed)?;
        let (kem, rest) = take_u16(rest).ok_or_else(malformed)?;
        if kem != KEM_X25519 {
            return match selection.unsupported_kem {
                UnsupportedKem::Skip => Ok(None),
                UnsupportedKem::Reject => {
                    Err(Error::KeyConfig(format!("unsupported KEM 0x{kem:04x}")))
                }
            };
        }
        let public_key: [u8; N_PK] = rest
            .get(..N_PK)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?;
        let (symmetric_len, rest) = take_u16(&rest[N_PK..]).ok_or_else(malformed)?;
        let symmetric_len = symmetric_len as usize;
        let suites = match selection.entry_layout {
            EntryLayout::Strict => {
                if rest.len() != symmetric_len || symmetric_len & 3 != 0 {
                    return Err(malformed());
                }
                rest
            }
            EntryLayout::Lenient => rest.get(..symmetric_len).ok_or_else(malformed)?,
        };
        let offered = suites.as_chunks::<4>().0.iter().any(|suite| {
            suite[..2] == KDF_HKDF_SHA256.to_be_bytes()
                && suite[2..] == AEAD_AES_128_GCM.to_be_bytes()
        });
        Ok(offered.then_some(KeyConfig { key_id, public_key }))
    }

    /// The configuration as 33 bytes, `key_id || public_key`: what a client keeps in its cache
    /// and hands to a foreign-function boundary. Public data, not a secret.
    pub fn to_bytes(&self) -> [u8; KEY_BYTES] {
        let mut bytes = [0; KEY_BYTES];
        bytes[0] = self.key_id;
        bytes[1..].copy_from_slice(&self.public_key);
        bytes
    }

    /// The configuration [`KeyConfig::to_bytes`] wrote; `None` for any other length. The
    /// key is not checked to be a valid X25519 key until it is sealed to (or selected under
    /// [`KeySelection::validate_key`]).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&key_id, public_key) = bytes.split_first()?;
        Some(KeyConfig {
            key_id,
            public_key: public_key.try_into().ok()?,
        })
    }

    /// The configuration's key id.
    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    /// The gateway's X25519 public key.
    pub fn public_key(&self) -> &[u8; N_PK] {
        &self.public_key
    }
}

/// The length of a hybrid (MLKEM1024-P384) public key: the ML-KEM-1024 encapsulation key
/// (1568 bytes) and the uncompressed P-384 point (97 bytes).
pub const HYBRID_PUBLIC_KEY_BYTES: usize = 1665;

/// The length of [`SuiteKeyConfig::to_bytes`] for a hybrid configuration: the KEM id, the key
/// id and the public key.
pub const HYBRID_KEY_BYTES: usize = 2 + 1 + HYBRID_PUBLIC_KEY_BYTES;

/// A gateway key configuration of the hybrid suite
/// ([`Suite::MlKem1024P384HkdfSha384Aes256Gcm`]): a key id and an MLKEM1024-P384 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridKeyConfig {
    key_id: u8,
    public_key: Box<[u8; HYBRID_PUBLIC_KEY_BYTES]>,
}

impl fmt::Debug for HybridKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyConfig")
            .field("key_id", &self.key_id)
            .field(
                "public_key",
                &format_args!("[{} bytes]", HYBRID_PUBLIC_KEY_BYTES),
            )
            .finish()
    }
}

impl HybridKeyConfig {
    /// The configuration's key id.
    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    /// The gateway's MLKEM1024-P384 public key.
    pub fn public_key(&self) -> &[u8; HYBRID_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    /// The public key as HPKE takes it, through the checks of the crate's key parser (the
    /// FIPS 203 modulus check of the ML-KEM encapsulation key, then the P-384 point
    /// uncompressed, on the curve and not the identity): the one parse of a hybrid key, at
    /// selection and at every sealing, so both refuse a key with the same [`Error::KeyConfig`].
    pub(crate) fn hpke_public_key(
        &self,
    ) -> Result<<hpke::kem::MlKem1024P384 as hpke::Kem>::PublicKey, Error> {
        use hpke::Deserializable;
        <hpke::kem::MlKem1024P384 as hpke::Kem>::PublicKey::from_bytes(&self.public_key[..])
            .map_err(|_| unusable_key())
    }
}

/// The error of a key HPKE refuses for its suite, at selection or at a sealing.
pub(crate) fn unusable_key() -> Error {
    Error::KeyConfig("the gateway's key is not usable for its suite".into())
}

/// A gateway key configuration of any suite this crate speaks, as
/// [`SuiteKeyConfig::select_with`] picks it out of a key document.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuiteKeyConfig {
    /// The classic suite ([`Suite::X25519HkdfSha256Aes128Gcm`]).
    X25519(KeyConfig),
    /// The hybrid suite ([`Suite::MlKem1024P384HkdfSha384Aes256Gcm`]).
    MlKem1024P384(HybridKeyConfig),
}

impl From<KeyConfig> for SuiteKeyConfig {
    fn from(config: KeyConfig) -> Self {
        SuiteKeyConfig::X25519(config)
    }
}

impl SuiteKeyConfig {
    /// [`SuiteKeyConfig::select_with`] under [`KeySelection::LIBRARY`].
    pub fn select(document: &[u8], floor: PqFloor) -> Result<Self, Error> {
        Self::select_with(document, &KeySelection::LIBRARY, floor)
    }

    /// The configuration of an `application/ohttp-keys` document to seal to: of the suites the
    /// document offers, the first in [`Suite::PREFERENCE`] (the hybrid suite before the classic
    /// one), whatever the configurations' order in the document; among configurations of that
    /// suite, the first listed. Never one below `floor`: a document without a configuration at
    /// or above it is refused with [`Error::KeyConfig`].
    ///
    /// A document that lists no hybrid configuration (no entry of KEM `0x0051`) is read by the
    /// classic rules, exactly as [`KeyConfig::select_with`] reads it: the first usable X25519
    /// entry is taken and nothing after it is looked at, so every document an earlier release
    /// accepted is accepted with the same key, and every one it refused is refused.
    ///
    /// A document that lists one is read whole before anything is chosen (the hybrid
    /// configuration comes last in the gateway's list). A hybrid entry anywhere counts, after
    /// [`KeySelection::max_configs`] entries too (the document is then refused as too long), and
    /// so does a truncated last entry whose visible bytes name the hybrid KEM (refused). An
    /// entry of the hybrid KEM must be exactly the gateway's (one 1665-byte key, one pair
    /// HKDF-SHA384 and AES-256-GCM) under every layout, else the document is refused. Every
    /// entry must be well formed under
    /// `selection` (and at most [`KeySelection::max_configs`] of them), one of another KEM
    /// refuses the document under [`UnsupportedKem::Reject`], and the public key of every entry
    /// of a suite this crate speaks is validated, whichever is chosen: a hybrid key's ML-KEM
    /// half must be canonical (every coefficient below q, FIPS 203 §7.2) and its P-384 half an
    /// uncompressed point on the curve (not the identity); an X25519 key must not be one HPKE
    /// refuses (the all-zero key). Any invalid entry refuses the whole document: the client never
    /// falls back to another configuration or suite because one was invalid. With
    /// [`KeySelection::validate_key`] a chosen classic key (of a document without a hybrid
    /// entry) is also sealed to once; a hybrid key is not: its encoding checks are its whole
    /// validation (the encapsulation, the cost of a sealing, cannot fail after them), and its
    /// first encapsulation is the first sealing's, which a pool of prepared contexts does off
    /// the request path.
    pub fn select_with(
        document: &[u8],
        selection: &KeySelection,
        floor: PqFloor,
    ) -> Result<Self, Error> {
        let below_floor = || {
            Error::KeyConfig(format!(
                "no configuration at or above the post-quantum floor {floor}"
            ))
        };
        if !lists_hybrid_entry(document)? {
            let classic = KeyConfig::select_with(document, selection)?;
            if !floor.admits(Suite::X25519HkdfSha256Aes128Gcm) {
                return Err(below_floor());
            }
            return Ok(SuiteKeyConfig::X25519(classic));
        }
        let offered = Self::scan(document, selection)?;
        let chosen = Suite::PREFERENCE
            .into_iter()
            .find_map(|suite| offered.iter().find(|c| c.suite() == suite))
            .cloned()
            .ok_or_else(|| {
                Error::KeyConfig("no configuration offers a suite this client speaks".into())
            })?;
        if !floor.admits(chosen.suite()) {
            return Err(below_floor());
        }
        // A document with a hybrid entry always yields its hybrid key (an entry of the hybrid
        // KEM that does not offer exactly its pair refuses the document), checked by `scan`:
        // nothing is sealed to it here (`KeySelection::validate_key`).
        Ok(chosen)
    }

    /// Every configuration of `document` of a suite this crate speaks, in the document's order,
    /// each entry checked under `selection` and each key validated
    /// ([`SuiteKeyConfig::validate`]): an error for the first malformed entry or invalid key.
    fn scan(document: &[u8], selection: &KeySelection) -> Result<Vec<SuiteKeyConfig>, Error> {
        let malformed = |what: &str| Error::KeyConfig(what.to_string());
        let mut rest = document;
        let mut seen = 0usize;
        let mut offered = Vec::new();
        while !rest.is_empty() {
            seen += 1;
            if seen > selection.max_configs {
                return Err(malformed("too many configurations"));
            }
            let (len, tail) = take_u16(rest).ok_or_else(|| malformed("truncated"))?;
            if tail.len() < len as usize {
                return Err(malformed("truncated"));
            }
            let (config, tail) = tail.split_at(len as usize);
            rest = tail;
            if let Some(config) = Self::parse(config, selection)? {
                config.validate()?;
                offered.push(config);
            }
        }
        Ok(offered)
    }

    /// Whether the public key can be sealed to under the configuration's suite, checked without
    /// sealing for the hybrid suite (the crate's key parser: the FIPS 203 modulus check of the
    /// ML-KEM encapsulation key, then the P-384 point uncompressed, on the curve and not the
    /// identity) and by one sealing for X25519 (which HPKE refuses for a low-order key).
    fn validate(&self) -> Result<(), Error> {
        match self {
            SuiteKeyConfig::X25519(c) => crate::chunked::encapsulate_chunked_request(c, &[])
                .map(|_| ())
                .map_err(|_| unusable_key()),
            SuiteKeyConfig::MlKem1024P384(c) => c.hpke_public_key().map(|_| ()),
        }
    }

    /// The strongest suite `document` offers under `selection` (`None` if it offers none this
    /// crate speaks), every entry checked and every key validated as
    /// [`SuiteKeyConfig::select_with`] does for a document with a hybrid entry; no key is
    /// sealed to for the hybrid suite.
    #[cfg_attr(not(feature = "unstable-anti-rollback"), allow(dead_code))]
    pub(crate) fn strongest_offered(
        document: &[u8],
        selection: &KeySelection,
    ) -> Result<Option<Suite>, Error> {
        let offered = Self::scan(document, selection)?;
        Ok(Suite::PREFERENCE
            .into_iter()
            .find(|suite| offered.iter().any(|c| c.suite() == *suite)))
    }

    /// One configuration: `Ok(None)` for another suite (skipped, or refused under
    /// [`UnsupportedKem::Reject`]), an error if malformed. The key is not validated here.
    fn parse(config: &[u8], selection: &KeySelection) -> Result<Option<Self>, Error> {
        let malformed = || Error::KeyConfig("malformed".to_string());
        let (&key_id, rest) = config.split_first().ok_or_else(malformed)?;
        let (kem, rest) = take_u16(rest).ok_or_else(malformed)?;
        let Some(suite) = Suite::PREFERENCE.into_iter().find(|s| s.kem_id() == kem) else {
            return match selection.unsupported_kem {
                UnsupportedKem::Skip => Ok(None),
                UnsupportedKem::Reject => {
                    Err(Error::KeyConfig(format!("unsupported KEM 0x{kem:04x}")))
                }
            };
        };
        let n_pk = suite.n_pk();
        if suite == Suite::MlKem1024P384HkdfSha384Aes256Gcm {
            // An entry that names the hybrid KEM is exactly what the gateway writes, under every
            // layout: the 1665-byte key and the one pair (HKDF-SHA384, AES-256-GCM). Anything
            // else refuses the document (never skipped, so it cannot turn into a classic choice).
            let exact = 1 + 2 + n_pk + 2 + 4;
            if config.len() != exact
                || config[3 + n_pk..] != [0, 4, 0, suite.kdf_id() as u8, 0, suite.aead_id() as u8]
            {
                return Err(Error::KeyConfig(
                    "a configuration of the hybrid KEM that is not exactly one 1665-byte key \
                     with HKDF-SHA384 and AES-256-GCM"
                        .into(),
                ));
            }
        }
        let public_key = rest.get(..n_pk).ok_or_else(malformed)?;
        let (symmetric_len, rest) = take_u16(&rest[n_pk..]).ok_or_else(malformed)?;
        let symmetric_len = symmetric_len as usize;
        let suites = match selection.entry_layout {
            EntryLayout::Strict => {
                if rest.len() != symmetric_len || symmetric_len & 3 != 0 {
                    return Err(malformed());
                }
                rest
            }
            EntryLayout::Lenient => rest.get(..symmetric_len).ok_or_else(malformed)?,
        };
        let offered = suites.as_chunks::<4>().0.iter().any(|pair| {
            pair[..2] == suite.kdf_id().to_be_bytes() && pair[2..] == suite.aead_id().to_be_bytes()
        });
        if !offered {
            return Ok(None);
        }
        Ok(Some(match suite {
            Suite::X25519HkdfSha256Aes128Gcm => SuiteKeyConfig::X25519(KeyConfig {
                key_id,
                public_key: public_key.try_into().map_err(|_| malformed())?,
            }),
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => {
                SuiteKeyConfig::MlKem1024P384(HybridKeyConfig {
                    key_id,
                    public_key: Box::new(public_key.try_into().map_err(|_| malformed())?),
                })
            }
        }))
    }

    /// The configuration's suite.
    pub fn suite(&self) -> Suite {
        match self {
            SuiteKeyConfig::X25519(_) => Suite::X25519HkdfSha256Aes128Gcm,
            SuiteKeyConfig::MlKem1024P384(_) => Suite::MlKem1024P384HkdfSha384Aes256Gcm,
        }
    }

    /// The configuration's key id.
    pub fn key_id(&self) -> u8 {
        match self {
            SuiteKeyConfig::X25519(c) => c.key_id(),
            SuiteKeyConfig::MlKem1024P384(c) => c.key_id(),
        }
    }

    /// The gateway's public key (32 or 1665 bytes).
    pub fn public_key(&self) -> &[u8] {
        match self {
            SuiteKeyConfig::X25519(c) => c.public_key(),
            SuiteKeyConfig::MlKem1024P384(c) => &c.public_key[..],
        }
    }

    /// The configuration as bytes, for a cache or a foreign-function boundary: a classic one as
    /// [`KeyConfig::to_bytes`] (33 bytes, unchanged), a hybrid one as `kem_id(16) || key_id ||
    /// public_key` ([`HYBRID_KEY_BYTES`]). Public data, not a secret.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            SuiteKeyConfig::X25519(c) => c.to_bytes().to_vec(),
            SuiteKeyConfig::MlKem1024P384(c) => {
                let mut bytes = Vec::with_capacity(HYBRID_KEY_BYTES);
                bytes.extend_from_slice(&0x0051u16.to_be_bytes());
                bytes.push(c.key_id);
                bytes.extend_from_slice(&c.public_key[..]);
                bytes
            }
        }
    }

    /// The configuration [`SuiteKeyConfig::to_bytes`] wrote; `None` for anything else. The key
    /// is not checked to be usable until it is sealed to.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            KEY_BYTES => KeyConfig::from_bytes(bytes).map(SuiteKeyConfig::X25519),
            HYBRID_KEY_BYTES if bytes[..2] == 0x0051u16.to_be_bytes() => {
                Some(SuiteKeyConfig::MlKem1024P384(HybridKeyConfig {
                    key_id: bytes[2],
                    public_key: Box::new(bytes[3..].try_into().ok()?),
                }))
            }
            _ => None,
        }
    }
}

/// Whether `document` lists an entry of the hybrid KEM (`0x0051`), judged by the outer framing
/// alone (each entry's length prefix and its KEM id) over the whole document, beyond
/// [`KeySelection::max_configs`] too. An entry the framing cannot delimit (the last one,
/// truncated) is looked at as far as it goes: if its visible bytes name the hybrid KEM, the
/// document is refused (a hybrid configuration cut short is never read as "no hybrid entry");
/// otherwise the walk stops there, answering no, and the classic rules decide the document as
/// they always did.
fn lists_hybrid_entry(document: &[u8]) -> Result<bool, Error> {
    let hybrid = Suite::MlKem1024P384HkdfSha384Aes256Gcm
        .kem_id()
        .to_be_bytes();
    let mut rest = document;
    while !rest.is_empty() {
        let Some((len, tail)) = take_u16(rest) else {
            return Ok(false);
        };
        match tail.split_at_checked(len as usize) {
            Some((config, tail)) => {
                if config.get(1..3) == Some(&hybrid[..]) {
                    return Ok(true);
                }
                rest = tail;
            }
            None if tail.get(1..3) == Some(&hybrid[..]) => {
                return Err(Error::KeyConfig(
                    "a truncated configuration of the hybrid KEM".into(),
                ));
            }
            None => return Ok(false),
        }
    }
    Ok(false)
}

fn take_u16(bytes: &[u8]) -> Option<(u16, &[u8])> {
    match bytes {
        [a, b, rest @ ..] => Some((u16::from_be_bytes([*a, *b]), rest)),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A document of one usable configuration, key id 4.
    pub(crate) fn usable_document() -> Vec<u8> {
        config_bytes(4, KEM_X25519, &[(1, 1)])
    }

    fn config_bytes(key_id: u8, kem: u16, suites: &[(u16, u16)]) -> Vec<u8> {
        let mut config = vec![key_id];
        config.extend_from_slice(&kem.to_be_bytes());
        config.extend_from_slice(&[key_id; N_PK]);
        config.extend_from_slice(&((suites.len() * 4) as u16).to_be_bytes());
        for (kdf, aead) in suites {
            config.extend_from_slice(&kdf.to_be_bytes());
            config.extend_from_slice(&aead.to_be_bytes());
        }
        let mut prefixed = (config.len() as u16).to_be_bytes().to_vec();
        prefixed.extend_from_slice(&config);
        prefixed
    }

    #[test]
    fn the_first_configuration_offering_the_suite_is_chosen() {
        // P-256, then X25519 with ChaCha20-Poly1305 only: both skipped.
        let mut document = config_bytes(1, 0x0010, &[(1, 1)]);
        document.extend(config_bytes(2, KEM_X25519, &[(1, 3)]));
        document.extend(config_bytes(3, KEM_X25519, &[(1, 3), (1, 1)]));
        document.extend(config_bytes(4, KEM_X25519, &[(1, 1)]));
        let config = KeyConfig::select(&document).unwrap();
        assert_eq!(
            config,
            KeyConfig {
                key_id: 3,
                public_key: [3; N_PK]
            }
        );
    }

    #[test]
    fn a_document_without_the_suite_or_truncated_is_refused() {
        let Err(Error::KeyConfig(_)) = KeyConfig::select(&config_bytes(2, KEM_X25519, &[(1, 3)]))
        else {
            panic!("a document without the suite gave a configuration");
        };
        let document = config_bytes(4, KEM_X25519, &[(1, 1)]);
        for cut in 1..document.len() {
            let Err(Error::KeyConfig(_)) = KeyConfig::select(&document[..cut]) else {
                panic!("a document cut at {cut} parsed");
            };
        }
        let Err(Error::KeyConfig(_)) = KeyConfig::select(&[]) else {
            panic!("an empty document gave a configuration");
        };
    }

    #[test]
    fn a_key_hpke_cannot_seal_to_is_refused() {
        let mut document = config_bytes(0, KEM_X25519, &[(1, 1)]); // all-zero key
        document.extend(usable_document());
        let Err(Error::KeyConfig(_)) = KeyConfig::select(&document) else {
            panic!("an all-zero key was selected");
        };
    }

    #[test]
    fn a_key_configuration_survives_its_byte_form() {
        let key = KeyConfig::select(&usable_document()).unwrap();
        let bytes = key.to_bytes();
        assert_eq!(bytes.len(), KEY_BYTES);
        assert_eq!(bytes[0], 4);
        assert_eq!(KeyConfig::from_bytes(&bytes), Some(key));
        assert_eq!(KeyConfig::from_bytes(&bytes[1..]), None);
        assert_eq!(KeyConfig::from_bytes(&[]), None);
        assert_eq!(KeyConfig::from_bytes(&[0; 34]), None);
    }

    #[test]
    fn a_selected_key_seals_a_chunked_request_with_its_key_id() {
        // The key id and the suite identifiers lead the sealed request; two sealings of the same
        // request differ (a fresh ephemeral key each time).
        let key = KeyConfig::select(&usable_document()).unwrap();
        let (sealed, _) = crate::chunked::encapsulate_chunked_request(&key, b"request").unwrap();
        assert_eq!(&sealed[..7], [4, 0, 0x20, 0, 1, 0, 1]);
        let (again, _) = crate::chunked::encapsulate_chunked_request(&key, b"request").unwrap();
        assert_ne!(sealed[7..], again[7..]);
    }

    /// Strict and lenient layouts, every shape of short entry: an error, never a read past the
    /// end (the Kotlin and Swift parsers read the key before checking the length).
    #[test]
    fn a_short_configuration_is_an_error_under_every_selection() {
        for selection in [
            KeySelection::LIBRARY,
            KeySelection::ANDROID,
            KeySelection::IOS,
            KeySelection::SLIPSTREAM,
        ] {
            // An entry that stops inside the public key, inside the suite length, and inside
            // the suite list, each behind a correct outer length.
            let full = {
                let mut config = vec![1u8, 0x00, 0x20];
                config.extend_from_slice(&[7; N_PK]);
                config.extend_from_slice(&[0, 4, 0, 1, 0, 1]);
                config
            };
            for cut in 0..full.len() {
                let mut document = (cut as u16).to_be_bytes().to_vec();
                document.extend_from_slice(&full[..cut]);
                let Err(Error::KeyConfig(_)) = KeyConfig::select_with(&document, &selection) else {
                    panic!("a configuration cut at {cut} selected under {selection:?}");
                };
            }
            // A suite length claiming more than the entry holds.
            let mut lying = full.clone();
            lying[3 + N_PK + 1] = 200;
            let mut document = (lying.len() as u16).to_be_bytes().to_vec();
            document.extend_from_slice(&lying);
            let Err(Error::KeyConfig(_)) = KeyConfig::select_with(&document, &selection) else {
                panic!("a lying suite length selected under {selection:?}");
            };
        }
    }

    /// A valid MLKEM1024-P384 public key, derived from `ikm`.
    fn hybrid_public_key(ikm: u8) -> Vec<u8> {
        use hpke::{Kem, Serializable};
        let (_, pk) = hpke::kem::MlKem1024P384::derive_keypair(&[ikm; 32]);
        pk.to_bytes().to_vec()
    }

    /// One hybrid entry with its length prefix: `key_id`, KEM 0x0051, `public_key`, suites.
    fn hybrid_entry(key_id: u8, public_key: &[u8], suites: &[(u16, u16)]) -> Vec<u8> {
        let mut config = vec![key_id];
        config.extend_from_slice(&0x0051u16.to_be_bytes());
        config.extend_from_slice(public_key);
        config.extend_from_slice(&((suites.len() * 4) as u16).to_be_bytes());
        for (kdf, aead) in suites {
            config.extend_from_slice(&kdf.to_be_bytes());
            config.extend_from_slice(&aead.to_be_bytes());
        }
        let mut prefixed = (config.len() as u16).to_be_bytes().to_vec();
        prefixed.extend_from_slice(&config);
        prefixed
    }

    pub(crate) const PRESETS: [KeySelection; 4] = [
        KeySelection::LIBRARY,
        KeySelection::ANDROID,
        KeySelection::IOS,
        KeySelection::SLIPSTREAM,
    ];

    /// Every way a hybrid public key can be invalid, each made from a valid key: the identity
    /// (SEC1 tag 0), the point (0, 0), a compressed tag, an off-curve point, and ML-KEM halves
    /// with a coefficient at or above q = 3329 (the first and the last of the 1024).
    pub(crate) fn invalid_hybrid_keys() -> Vec<(&'static str, Vec<u8>)> {
        let valid = hybrid_public_key(1);
        let point = 1568;
        let with = |name, f: &dyn Fn(&mut Vec<u8>)| {
            let mut key = valid.clone();
            f(&mut key);
            (name, key)
        };
        vec![
            with("identity", &|k| k[point..].fill(0)),
            with("point (0, 0)", &|k| {
                k[point..].fill(0);
                k[point] = 0x04;
            }),
            with("compressed tag", &|k| k[point] = 0x02),
            with("off the curve", &|k| k[point + 96] ^= 1),
            with("first coefficient q", &|k| {
                // Coefficients are 12-bit little-endian pairs: bytes 0 and the low half of 1.
                k[0] = (3329 & 0xff) as u8;
                k[1] = (k[1] & 0xf0) | ((3329 >> 8) as u8);
            }),
            with("first coefficient 4095", &|k| {
                k[0] = 0xff;
                k[1] |= 0x0f;
            }),
            with("last coefficient 4095", &|k| {
                // The high 12 bits of the last 3-byte group of the 1536-byte vector.
                k[1535] = 0xff;
                k[1534] |= 0xf0;
            }),
        ]
    }

    #[test]
    fn every_invalid_hybrid_key_refuses_the_document_without_a_fall_back() {
        let classic = usable_document();
        let valid = hybrid_entry(9, &hybrid_public_key(1), &[(2, 2)]);
        // The valid key is accepted in every order.
        for selection in PRESETS {
            for document in [
                [classic.clone(), valid.clone()].concat(),
                [valid.clone(), classic.clone()].concat(),
                valid.clone(),
            ] {
                let chosen =
                    SuiteKeyConfig::select_with(&document, &selection, PqFloor::None).unwrap();
                assert_eq!(chosen.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);
                assert_eq!(chosen.key_id(), 9);
            }
        }
        for (name, key) in invalid_hybrid_keys() {
            let invalid = hybrid_entry(8, &key, &[(2, 2)]);
            for selection in PRESETS {
                for document in [
                    // Classic first, the invalid hybrid entry last: never the classic key.
                    [classic.clone(), invalid.clone()].concat(),
                    [invalid.clone(), classic.clone()].concat(),
                    // A valid hybrid entry first, an invalid one later.
                    [classic.clone(), valid.clone(), invalid.clone()].concat(),
                    [invalid.clone(), valid.clone()].concat(),
                ] {
                    for floor in [PqFloor::None, PqFloor::Pq1] {
                        let Err(Error::KeyConfig(_)) =
                            SuiteKeyConfig::select_with(&document, &selection, floor)
                        else {
                            panic!("{name}: selected under {selection:?}, floor {floor}");
                        };
                    }
                }
            }
            assert!(SuiteKeyConfig::strongest_offered(&invalid, &KeySelection::LIBRARY).is_err());
        }
    }

    #[test]
    fn a_hybrid_entry_of_the_wrong_length_or_an_invalid_classic_key_refuses_the_document() {
        let classic = usable_document();
        let key = hybrid_public_key(1);
        let refused = |document: &[u8], selection: &KeySelection, what: &str| {
            for floor in [PqFloor::None, PqFloor::Pq1] {
                let chosen = SuiteKeyConfig::select_with(document, selection, floor);
                assert!(
                    matches!(chosen, Err(Error::KeyConfig(_))),
                    "{what}: {selection:?}, floor {floor}: {chosen:?}"
                );
            }
        };
        for selection in PRESETS {
            // Npk one byte short or long, behind a correct outer length: refused under every
            // layout, never skipped into the classic choice.
            for key in [&key[..1664], &[&key[..], &[0][..]].concat()[..]] {
                let document = [classic.clone(), hybrid_entry(9, key, &[(2, 2)])].concat();
                refused(&document, &selection, "wrong length");
            }
            // A hybrid entry that offers another KDF or AEAD only, or one more pair besides
            // (2, 2), or no pair: refused, never skipped.
            for suites in [
                &[(1, 1)][..],
                &[(2, 2), (1, 1)][..],
                &[(1, 1), (2, 2)][..],
                &[][..],
            ] {
                for document in [
                    [hybrid_entry(9, &key, suites), classic.clone()].concat(),
                    [classic.clone(), hybrid_entry(9, &key, suites)].concat(),
                ] {
                    refused(&document, &selection, &format!("suites {suites:?}"));
                }
            }
            // An all-zero X25519 key next to a hybrid entry refuses the document, even though
            // the hybrid key would be chosen.
            let zero = config_bytes(0, KEM_X25519, &[(1, 1)]);
            let document = [zero, hybrid_entry(9, &key, &[(2, 2)])].concat();
            refused(&document, &selection, "all-zero classic key");
            // A truncated last entry whose visible bytes name the hybrid KEM, after a usable
            // classic one: refused, not read as a document without a hybrid entry.
            let entry = hybrid_entry(9, &key, &[(2, 2)]);
            for cut in [5, 6, 100, entry.len() - 1] {
                let document = [classic.clone(), entry[..cut].to_vec()].concat();
                refused(&document, &selection, &format!("truncated at {cut}"));
            }
            // A well-framed hybrid entry beyond `max_configs` entries: the document is read
            // whole and refused as too long, not decided by the classic rules.
            let mut long = classic.clone();
            for _ in 0..selection.max_configs {
                long.extend(config_bytes(1, 0x0010, &[(1, 1)]));
            }
            long.extend(hybrid_entry(9, &key, &[(2, 2)]));
            refused(&long, &selection, "hybrid entry beyond max_configs");
        }
        // The exact entry is chosen.
        let document = [classic.clone(), hybrid_entry(9, &key, &[(2, 2)])].concat();
        let chosen = SuiteKeyConfig::select(&document, PqFloor::None).unwrap();
        assert_eq!(chosen.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);
    }

    /// Without a hybrid entry the classic rules decide, exactly as `KeyConfig::select_with`:
    /// whatever follows the first usable X25519 entry is not looked at, under every preset.
    #[test]
    fn a_document_without_a_hybrid_entry_is_read_as_before() {
        let usable = usable_document();
        let mut too_many = usable.clone();
        for _ in 0..5000 {
            too_many.extend(config_bytes(1, 0x0010, &[(1, 1)]));
        }
        let documents = [
            usable.clone(),
            // A truncated entry after the usable one.
            [usable.clone(), vec![0, 9, 1]].concat(),
            // A key HPKE would refuse after the usable one.
            [usable.clone(), config_bytes(0, KEM_X25519, &[(1, 1)])].concat(),
            // An entry of another KEM after the usable one, refused under `Reject` only if
            // reached.
            [usable.clone(), config_bytes(1, 0x0010, &[(1, 1)])].concat(),
            // More entries than the cap after the usable one.
            too_many,
            // Refused before, refused now.
            config_bytes(0, KEM_X25519, &[(1, 1)]),
            vec![0, 9, 1],
            Vec::new(),
        ];
        let reject = KeySelection {
            unsupported_kem: UnsupportedKem::Reject,
            ..KeySelection::LIBRARY
        };
        for selection in PRESETS.into_iter().chain([reject]) {
            for document in &documents {
                let before = KeyConfig::select_with(document, &selection);
                let now = SuiteKeyConfig::select_with(document, &selection, PqFloor::None);
                match (before, now) {
                    (Ok(b), Ok(n)) => assert_eq!(SuiteKeyConfig::X25519(b), n),
                    (Err(b), Err(n)) => assert_eq!(b.to_string(), n.to_string()),
                    (b, n) => panic!("{selection:?}: before {b:?}, now {n:?}"),
                }
                // The floor refuses what the classic rules would choose, and nothing else.
                if KeyConfig::select_with(document, &selection).is_ok() {
                    assert!(
                        SuiteKeyConfig::select_with(document, &selection, PqFloor::Pq1).is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn a_document_of_too_many_configurations_is_refused_before_it_is_parsed() {
        // Four thousand and ninety-six configurations of another KEM, all skippable, then a
        // usable one: refused under the cap of 4096, selected under a cap of 5000.
        let mut document = Vec::new();
        for _ in 0..4096 {
            document.extend(config_bytes(1, 0x0010, &[(1, 1)]));
        }
        document.extend(usable_document());
        let Err(Error::KeyConfig(_)) = KeyConfig::select(&document) else {
            panic!("a document of 4097 configurations selected");
        };
        let lax = KeySelection {
            max_configs: 5000,
            ..KeySelection::LIBRARY
        };
        assert!(KeyConfig::select_with(&document, &lax).is_ok());
        // Every preset carries the cap.
        for selection in [
            KeySelection::LIBRARY,
            KeySelection::ANDROID,
            KeySelection::IOS,
            KeySelection::SLIPSTREAM,
        ] {
            assert_eq!(selection.max_configs, 4096);
        }
        // Empty configurations consume two bytes each and are counted, not looped on.
        let empties = vec![0u8; 2 * 10_000];
        assert!(KeyConfig::select(&empties).is_err());
    }
}
