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

//! The HPKE suites this crate speaks, their preference order, and the post-quantum floor.
//!
//! - The classic suite: DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256 `0x0001`,
//!   AES-128-GCM `0x0001`.
//! - The hybrid suite: MLKEM1024-P384 `0x0051` (ML-KEM-1024 and P-384, the construction of
//!   draft-ietf-hpke-pq-04 with the combiner of draft-irtf-cfrg-concrete-hybrid-kems-03),
//!   HKDF-SHA384 `0x0002`, AES-256-GCM `0x0002`.
//!
//! A client chooses by a fixed preference order compiled into the crate ([`Suite::PREFERENCE`],
//! strongest first), never by a configuration's position in the gateway's list, and never
//! below its [`PqFloor`].

use std::fmt;

/// An HPKE suite (KEM, KDF and AEAD) this crate seals requests under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: the suite of every gateway
    /// release, and the only one of clients before the hybrid suite.
    X25519HkdfSha256Aes128Gcm,
    /// MLKEM1024-P384, HKDF-SHA384, AES-256-GCM: the post-quantum hybrid suite.
    MlKem1024P384HkdfSha384Aes256Gcm,
}

impl Suite {
    /// Every suite this crate speaks, strongest first: the order in which a client picks among
    /// the configurations a verified key document offers.
    pub const PREFERENCE: [Suite; 2] = [
        Suite::MlKem1024P384HkdfSha384Aes256Gcm,
        Suite::X25519HkdfSha256Aes128Gcm,
    ];

    /// The suite of a configuration's KEM, KDF and AEAD ids, if this crate speaks it.
    pub fn from_ids(kem_id: u16, kdf_id: u16, aead_id: u16) -> Option<Suite> {
        Self::PREFERENCE
            .into_iter()
            .find(|s| (s.kem_id(), s.kdf_id(), s.aead_id()) == (kem_id, kdf_id, aead_id))
    }

    /// The HPKE KEM id.
    pub const fn kem_id(self) -> u16 {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => 0x0020,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => 0x0051,
        }
    }

    /// The HPKE KDF id.
    pub const fn kdf_id(self) -> u16 {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => 0x0001,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => 0x0002,
        }
    }

    /// The HPKE AEAD id.
    pub const fn aead_id(self) -> u16 {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => 0x0001,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => 0x0002,
        }
    }

    /// The length of the KEM's encapsulated key (Nenc): 32 and 1665 bytes (for the hybrid
    /// suite the ML-KEM-1024 ciphertext, 1568 bytes, and the uncompressed P-384 point, 97).
    pub const fn n_enc(self) -> usize {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => 32,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => 1665,
        }
    }

    /// The length of the KEM's public key (Npk): 32 and 1665 bytes (for the hybrid suite the
    /// ML-KEM-1024 encapsulation key, 1568 bytes, and the uncompressed P-384 point, 97). Equal
    /// to [`Suite::n_enc`] for both suites today, but a separate value of the KEM: a key
    /// document is parsed with this one, a request framed with the other.
    pub const fn n_pk(self) -> usize {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => 32,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => 1665,
        }
    }

    /// The AEAD key length (Nk): 16 and 32 bytes.
    pub const fn n_k(self) -> usize {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => 16,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => 32,
        }
    }

    /// The AEAD nonce length (Nn): 12 bytes in both suites.
    pub const fn n_n(self) -> usize {
        12
    }

    /// `max(Nn, Nk)`: the length of a response's nonce and of the secret it is derived from
    /// (RFC 9458 §4.4, draft-ietf-ohai-chunked-ohttp-08 §6.2): 16 and 32 bytes.
    pub const fn response_nonce_len(self) -> usize {
        let (n, k) = (self.n_n(), self.n_k());
        if n > k {
            n
        } else {
            k
        }
    }

    /// The post-quantum level of the suite: [`PqFloor::None`] for the classic suite,
    /// [`PqFloor::Pq1`] for the ML-KEM hybrid.
    pub const fn pq_level(self) -> PqFloor {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => PqFloor::None,
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => PqFloor::Pq1,
        }
    }

    /// A short name of the suite's KEM (`x25519`, `mlkem1024p384`), as the gateway's `kem`
    /// metric label writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Suite::X25519HkdfSha256Aes128Gcm => "x25519",
            Suite::MlKem1024P384HkdfSha384Aes256Gcm => "mlkem1024p384",
        }
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The lowest post-quantum level a client accepts for a network: a verified key document
/// without a configuration at or above it is a failed source (no OHTTP for that fetch, never a
/// fall back to a weaker suite). Ordered: `None < Pq1`.
///
/// The value comes from the application's configuration compiled into its release
/// ([`crate::OhttpConfig::with_pq_floor`]), never from the network. The default is
/// [`PqFloor::None`], today's behaviour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PqFloor {
    /// Any suite this crate speaks, the classic one included.
    #[default]
    None,
    /// An ML-KEM hybrid suite (today [`Suite::MlKem1024P384HkdfSha384Aes256Gcm`]).
    Pq1,
}

impl PqFloor {
    /// The highest level this crate implements: a signed floor above it is refused (a signer
    /// cannot lock clients out with a level no suite of theirs meets).
    pub const MAX_IMPLEMENTED: PqFloor = PqFloor::Pq1;

    /// The level's number in a signed document and in the stored anti-rollback state:
    /// `0` for [`PqFloor::None`], `1` for [`PqFloor::Pq1`].
    pub const fn level(self) -> u8 {
        match self {
            PqFloor::None => 0,
            PqFloor::Pq1 => 1,
        }
    }

    /// The floor of a level number, if this crate implements it.
    pub const fn from_level(level: u8) -> Option<PqFloor> {
        match level {
            0 => Some(PqFloor::None),
            1 => Some(PqFloor::Pq1),
            _ => None,
        }
    }

    /// The floor's name in an application's configuration: `none` or `pq1`.
    pub const fn as_str(self) -> &'static str {
        match self {
            PqFloor::None => "none",
            PqFloor::Pq1 => "pq1",
        }
    }

    /// The floor named `name` (`none` or `pq1`, exactly), else `None`.
    pub fn from_name(name: &str) -> Option<PqFloor> {
        match name {
            "none" => Some(PqFloor::None),
            "pq1" => Some(PqFloor::Pq1),
            _ => None,
        }
    }

    /// Whether `suite` meets this floor.
    pub const fn admits(self, suite: Suite) -> bool {
        suite.pq_level().level() >= self.level()
    }
}

impl fmt::Display for PqFloor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suites_are_the_registered_ones() {
        let classic = Suite::X25519HkdfSha256Aes128Gcm;
        let hybrid = Suite::MlKem1024P384HkdfSha384Aes256Gcm;
        assert_eq!(
            (classic.kem_id(), classic.kdf_id(), classic.aead_id()),
            (0x0020, 0x0001, 0x0001)
        );
        assert_eq!(
            (hybrid.kem_id(), hybrid.kdf_id(), hybrid.aead_id()),
            (0x0051, 0x0002, 0x0002)
        );
        assert_eq!(
            (classic.n_enc(), classic.n_k(), classic.n_n()),
            (32, 16, 12)
        );
        assert_eq!((hybrid.n_enc(), hybrid.n_k(), hybrid.n_n()), (1665, 32, 12));
        // Npk and Nenc of the registered KEMs (RFC 9180 §7.1, draft-ietf-hpke-pq-04 §7).
        assert_eq!(classic.n_pk(), 32);
        assert_eq!(hybrid.n_pk(), 1568 + 97);
        assert_eq!(hybrid.n_enc(), 1568 + 97);
        assert_eq!(classic.response_nonce_len(), 16);
        assert_eq!(hybrid.response_nonce_len(), 32);
        assert_eq!(Suite::PREFERENCE[0], hybrid, "strongest first");
        assert_eq!(Suite::from_ids(0x0051, 2, 2), Some(hybrid));
        assert_eq!(Suite::from_ids(0x0020, 1, 1), Some(classic));
        for (kem, kdf, aead) in [
            (0x0051, 1, 1),
            (0x0020, 2, 2),
            (0x0051, 2, 1),
            (0x647a, 1, 3),
        ] {
            assert_eq!(Suite::from_ids(kem, kdf, aead), None);
        }
    }

    #[test]
    fn floors_are_ordered_and_named() {
        assert!(PqFloor::None < PqFloor::Pq1);
        assert_eq!(PqFloor::default(), PqFloor::None);
        for floor in [PqFloor::None, PqFloor::Pq1] {
            assert_eq!(PqFloor::from_level(floor.level()), Some(floor));
            assert_eq!(PqFloor::from_name(floor.as_str()), Some(floor));
        }
        assert_eq!(PqFloor::from_level(2), None);
        assert_eq!(PqFloor::from_level(u8::MAX), None);
        assert_eq!(PqFloor::from_name("PQ1"), None);
        assert_eq!(PqFloor::from_name(" pq1"), None);
        assert!(PqFloor::None.admits(Suite::X25519HkdfSha256Aes128Gcm));
        assert!(!PqFloor::Pq1.admits(Suite::X25519HkdfSha256Aes128Gcm));
        assert!(PqFloor::Pq1.admits(Suite::MlKem1024P384HkdfSha384Aes256Gcm));
    }
}
