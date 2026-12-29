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

// HPKE (Hybrid Public Key Encryption) — RFC 9180, as used by OHTTP (RFC 9458)
//
// Cipher suites, one per key:
// - classic: DHKEM(X25519, HKDF-SHA256) (0x0020), HKDF-SHA256 (0x0001), AES-128-GCM (0x0001)
// - hybrid:  MLKEM1024-P384 (0x0051), HKDF-SHA384 (0x0002), AES-256-GCM (0x0002)
//
// The hybrid KEM is the construction of draft-ietf-hpke-pq-04 with the combiner of
// draft-irtf-cfrg-concrete-hybrid-kems-03, as the `hpke` crate implements it
// (`docs/pq-pins.md`). Its keys are stored with the construction tag `HYBRID_KEY_TAG`, so a
// key is never read under another construction.

use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use hkdf::Hkdf;
use hpke::{
    aead::{AesGcm128, AesGcm256},
    kdf::{HkdfSha256, HkdfSha384},
    kem::{MlKem1024P384, X25519HkdfSha256},
    Deserializable, Kem, OpModeR, Serializable,
};
use rand::{rngs::SysRng, TryCryptoRng, TryRng as _};
use sha2::{Sha256, Sha384};
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

/// Opens one request chunk: `(ciphertext, aad) -> plaintext`.
pub(crate) type ChunkOpener = Box<dyn FnMut(&[u8], &[u8]) -> Result<Vec<u8>> + Send>;

type OhttpKem = X25519HkdfSha256;

/// The classic suite's KEM id (DHKEM(X25519, HKDF-SHA256)).
#[allow(dead_code)] // the library's API (tests, embedders); the binary names suites by `Suite`
pub const KEM_ID: u16 = 0x0020;
/// The classic suite's KDF id (HKDF-SHA256).
#[allow(dead_code)] // the library's API (tests, embedders); the binary names suites by `Suite`
pub const KDF_ID: u16 = 0x0001;
/// The classic suite's AEAD id (AES-128-GCM).
#[allow(dead_code)] // the library's API (tests, embedders); the binary names suites by `Suite`
pub const AEAD_ID: u16 = 0x0001;

/// AES-128-GCM key size (Nk) of the classic suite.
#[allow(dead_code)] // the library's API (tests, embedders); the binary names suites by `Suite`
pub const N_K: usize = 16;
/// AES-GCM nonce size (Nn), both suites.
pub const N_N: usize = 12;
/// X25519 encapsulated key size (Nenc) of the classic suite.
#[allow(dead_code)] // the library's API (tests, embedders); the binary names suites by `Suite`
pub const N_ENC: usize = 32;

/// The construction tag of a hybrid key entry, `<id>:mlkem1024-p384.hpkepq04:<hex seed>`:
/// MLKEM1024-P384 as draft-ietf-hpke-pq-04 registers it, a 32-byte seed. A tag the gateway
/// does not know is refused, never guessed.
pub const HYBRID_KEY_TAG: &str = "mlkem1024-p384.hpkepq04";

/// The suite of a key: the KEM, KDF and AEAD a request to that key must name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Suite {
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
    X25519,
    /// MLKEM1024-P384, HKDF-SHA384, AES-256-GCM.
    MlKem1024P384,
}

impl Suite {
    /// Every suite the gateway speaks.
    pub const ALL: [Suite; 2] = [Suite::X25519, Suite::MlKem1024P384];

    /// The suite named by a request header, if the gateway speaks it.
    pub fn from_ids(kem_id: u16, kdf_id: u16, aead_id: u16) -> Option<Suite> {
        Self::ALL
            .into_iter()
            .find(|s| (s.kem_id(), s.kdf_id(), s.aead_id()) == (kem_id, kdf_id, aead_id))
    }

    /// The HPKE KEM id.
    pub const fn kem_id(self) -> u16 {
        match self {
            Suite::X25519 => 0x0020,
            Suite::MlKem1024P384 => 0x0051,
        }
    }

    /// The HPKE KDF id.
    pub const fn kdf_id(self) -> u16 {
        match self {
            Suite::X25519 => 0x0001,
            Suite::MlKem1024P384 => 0x0002,
        }
    }

    /// The HPKE AEAD id.
    pub const fn aead_id(self) -> u16 {
        match self {
            Suite::X25519 => 0x0001,
            Suite::MlKem1024P384 => 0x0002,
        }
    }

    /// The length of an encapsulated key (Nenc).
    pub const fn n_enc(self) -> usize {
        match self {
            Suite::X25519 => 32,
            Suite::MlKem1024P384 => 1665,
        }
    }

    /// The length of a public key (Npk): equal to Nenc for both KEMs today, but a value of its
    /// own (a key document is written with this one, a request read with the other).
    pub const fn n_pk(self) -> usize {
        match self {
            Suite::X25519 => 32,
            Suite::MlKem1024P384 => 1665,
        }
    }

    /// The shortest Encapsulated Request of the suite: `hdr` (7), `enc` (Nenc) and an empty
    /// final chunk (its 1-byte length prefix and the 16-byte tag). Anything shorter is refused
    /// before any decapsulation.
    pub const fn min_request_len(self) -> usize {
        7 + self.n_enc() + 1 + 16
    }

    /// The AEAD key length (Nk).
    pub const fn n_k(self) -> usize {
        match self {
            Suite::X25519 => 16,
            Suite::MlKem1024P384 => 32,
        }
    }

    /// The AEAD nonce length (Nn).
    pub const fn n_n(self) -> usize {
        N_N
    }

    /// `max(Nn, Nk)`: the length of the response nonce and of the exported response secret
    /// (RFC 9458 §4.4, draft-ietf-ohai-chunked-ohttp-08 §6.2): 16 bytes classic, 32 hybrid.
    pub const fn response_nonce_len(self) -> usize {
        let (n, k) = (self.n_n(), self.n_k());
        if n > k {
            n
        } else {
            k
        }
    }

    /// The value of the `kem` metric label.
    pub const fn label(self) -> &'static str {
        match self {
            Suite::X25519 => "x25519",
            Suite::MlKem1024P384 => "mlkem1024p384",
        }
    }
}

/// A private key with its suite. Hybrid keys are kept as the crate's expanded key, which
/// zeroizes its seed and both halves on drop.
enum PrivateKey {
    X25519(<X25519HkdfSha256 as Kem>::PrivateKey),
    MlKem1024P384(Box<<MlKem1024P384 as Kem>::PrivateKey>),
}

struct SingleKey {
    key_id: u8,
    suite: Suite,
    private_key: PrivateKey,
    /// The serialized public key (Npk bytes).
    public_key: Vec<u8>,
    /// SHA-256 of the stored secret (the X25519 private key or the hybrid seed, as configured):
    /// the same secret under two key ids is refused by comparing these, without keeping a
    /// second copy of the secret. Only while the key state is built: wiped and dropped once the
    /// comparison is done (`from_parsed`), so no digest of a private key outlives the parse.
    secret_digest: Option<Zeroizing<[u8; 32]>>,
}

/// SHA-256 of a stored secret ([`SingleKey::secret_digest`]).
fn secret_digest(secret: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    use sha2::Digest;
    let mut digest = Zeroizing::new([0u8; 32]);
    let mut hash = Sha256::digest(secret);
    digest.copy_from_slice(&hash);
    zeroize::Zeroize::zeroize(hash.as_mut_slice());
    Some(digest)
}

impl SingleKey {
    /// `key_id(8) kem_id(16) public_key(Npk) symmetric_len(16) kdf_id(16) aead_id(16)` with
    /// its 2-byte length prefix (RFC 9458 §3.1).
    fn write_config(&self, doc: &mut Vec<u8>) {
        let mut key_config = Vec::with_capacity(9 + self.public_key.len());
        key_config.push(self.key_id);
        key_config.extend_from_slice(&self.suite.kem_id().to_be_bytes());
        key_config.extend_from_slice(&self.public_key);
        key_config.extend_from_slice(&4u16.to_be_bytes()); // one symmetric suite = 4 bytes
        key_config.extend_from_slice(&self.suite.kdf_id().to_be_bytes());
        key_config.extend_from_slice(&self.suite.aead_id().to_be_bytes());
        doc.extend_from_slice(&(key_config.len() as u16).to_be_bytes());
        doc.extend_from_slice(&key_config);
    }

    /// What the startup log shows of the public key: the key itself for an X25519 key (as
    /// before), the first 16 hex characters of its SHA-256 for a hybrid key (1665 bytes).
    fn shown_public_key(&self) -> String {
        match self.suite {
            Suite::X25519 => hex::encode(&self.public_key),
            Suite::MlKem1024P384 => format!("sha256:{}", public_key_fingerprint(&self.public_key)),
        }
    }
}

/// First 16 hex characters of SHA-256 of a public key: what `keygen` prints and the startup log
/// shows for a hybrid key.
pub fn public_key_fingerprint(public_key: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(&Sha256::digest(public_key)[..8])
}

/// A hybrid private key from its 32-byte seed, and its public key.
fn hybrid_key_from_seed(
    seed: &[u8],
) -> std::result::Result<(Box<<MlKem1024P384 as Kem>::PrivateKey>, Vec<u8>), ()> {
    if seed.len() != 32 {
        return Err(());
    }
    let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(seed).map_err(|_| ())?;
    let pk = MlKem1024P384::sk_to_pk(&sk).to_bytes().to_vec();
    Ok((Box::new(sk), pk))
}

/// The public key of the hybrid key stored as the 32-byte `seed` (what `keygen` prints the
/// fingerprint of). `None` for a seed of another length.
pub fn hybrid_public_key(seed: &[u8]) -> Option<Vec<u8>> {
    hybrid_key_from_seed(seed).ok().map(|(_, pk)| pk)
}

fn parse_key(key_id: u8, value: &str, var: &str) -> Result<SingleKey> {
    let value = value.trim();
    if let Some((tag, hex_seed)) = value.split_once(':') {
        if tag != HYBRID_KEY_TAG {
            anyhow::bail!(
                "Unknown key construction tag in {} for key_id {} (known: {})",
                var,
                key_id,
                HYBRID_KEY_TAG
            );
        }
        let seed = Zeroizing::new(
            hex::decode(hex_seed.trim())
                .map_err(|_| anyhow!("Invalid {} hex for key_id {}", var, key_id))?,
        );
        let (sk, pk) = hybrid_key_from_seed(&seed).map_err(|_| {
            anyhow!(
                "Invalid {} seed in {} for key_id {} (expected 32 bytes)",
                HYBRID_KEY_TAG,
                var,
                key_id
            )
        })?;
        return Ok(SingleKey {
            key_id,
            suite: Suite::MlKem1024P384,
            private_key: PrivateKey::MlKem1024P384(sk),
            public_key: pk,
            secret_digest: secret_digest(&seed),
        });
    }
    let key_bytes = Zeroizing::new(
        hex::decode(value).with_context(|| format!("Invalid {} hex for key_id {}", var, key_id))?,
    );
    let sk = <OhttpKem as Kem>::PrivateKey::from_bytes(&key_bytes).map_err(|_| {
        anyhow!(
            "Invalid X25519 private key in {} for key_id {} (expected 32 bytes)",
            var,
            key_id
        )
    })?;
    let pk = OhttpKem::sk_to_pk(&sk).to_bytes().to_vec();
    Ok(SingleKey {
        key_id,
        suite: Suite::X25519,
        private_key: PrivateKey::X25519(sk),
        public_key: pk,
        secret_digest: secret_digest(&key_bytes),
    })
}

/// Parses advertised keys in the `HPKE_KEYS` format, preferred first, and logs their public keys.
fn parse_advertised_keys<S: AsRef<str>>(keys: &[(u8, S)]) -> Result<Vec<SingleKey>> {
    let parsed_keys = keys
        .iter()
        .map(|(key_id, hex_key)| parse_key(*key_id, hex_key.as_ref(), "HPKE_KEYS"))
        .collect::<Result<Vec<_>>>()?;
    info!("Loaded {} HPKE keys from HPKE_KEYS", parsed_keys.len());
    for key in &parsed_keys {
        match key.suite {
            Suite::X25519 => info!("  Key ID {}: {}", key.key_id, key.shown_public_key()),
            suite => info!(
                "  Key ID {} ({}): {}",
                key.key_id,
                suite.label(),
                key.shown_public_key()
            ),
        }
    }
    Ok(parsed_keys)
}

/// Per-request state needed to seal the chunked response (draft-ietf-ohai-chunked-ohttp-08 §6.2).
/// The exported secret is cleared when the context is dropped.
pub struct ResponseContext {
    pub(crate) suite: Suite,
    pub(crate) enc: Vec<u8>,
    /// `Export("message/bhttp chunked response", max(Nn, Nk))`.
    pub(crate) secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ResponseContext {
    /// The suite only: the exported secret (with the public `enc` and nonce it gives the
    /// response keys) is never formatted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseContext")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// The AEAD key of a chunked response: AES-128-GCM (classic) or AES-256-GCM (hybrid). Wiped
/// when dropped; no comparison and no `Debug` of its bytes.
#[derive(Clone)]
pub enum ResponseKey {
    Aes128([u8; 16]),
    Aes256([u8; 32]),
}

impl std::fmt::Debug for ResponseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ResponseKey::Aes128(_) => "ResponseKey::Aes128(..)",
            ResponseKey::Aes256(_) => "ResponseKey::Aes256(..)",
        })
    }
}

impl Drop for ResponseKey {
    fn drop(&mut self) {
        match self {
            ResponseKey::Aes128(k) => k.zeroize(),
            ResponseKey::Aes256(k) => k.zeroize(),
        }
    }
}

impl KeyState {
    pub fn new(config: &Config) -> Result<Self> {
        let mut accept_only = crate::config::hpke_accept_only_keys_from_env()?;
        let state = Self::with_accept_only(config, &accept_only);
        // The private keys' text is wiped once parsed (the keys live on in `KeyState` only).
        for (_, key) in &mut accept_only {
            key.zeroize();
        }
        state
    }

    /// [`Self::new`] with `accept_only` as the HPKE_ACCEPT_ONLY_KEYS entries.
    pub fn with_accept_only(config: &Config, accept_only: &[(u8, String)]) -> Result<Self> {
        let keys = if !config.hpke_keys.is_empty() {
            // Multi-key mode (HPKE_KEYS takes precedence)
            parse_advertised_keys(&config.hpke_keys)?
        } else if let Some(hex_key) = &config.hpke_private_key {
            // Single-key mode (legacy compat)
            let key_bytes = Zeroizing::new(
                hex::decode(hex_key.trim()).context("Invalid HPKE_PRIVATE_KEY hex")?,
            );
            let sk = <OhttpKem as Kem>::PrivateKey::from_bytes(&key_bytes)
                .map_err(|_| anyhow!("Invalid X25519 private key (expected 32 bytes)"))?;
            let pk = OhttpKem::sk_to_pk(&sk);
            info!(
                "Loaded HPKE private key from HPKE_PRIVATE_KEY (key_id {})",
                config.hpke_key_id
            );
            info!("HPKE public key: {}", hex::encode(pk.to_bytes()));
            vec![SingleKey {
                key_id: config.hpke_key_id,
                suite: Suite::X25519,
                private_key: PrivateKey::X25519(sk),
                public_key: pk.to_bytes().to_vec(),
                secret_digest: secret_digest(&key_bytes),
            }]
        } else {
            // In OHTTP mode ephemeral keys are a misconfiguration: persistent keys are required
            if config.mode == "ohttp" {
                anyhow::bail!(
                    "HPKE_KEYS (or HPKE_PRIVATE_KEY) is required in OHTTP mode. \
                     Ephemeral keys force clients to re-fetch /ohttp-configs after every restart, \
                     breaking the production threat model. Generate a persistent key: openssl rand -hex 32"
                );
            }

            // Ephemeral mode (proxy mode only, for testing)
            let mut sk_bytes = Zeroizing::new([0u8; 32]);
            SysRng
                .try_fill_bytes(sk_bytes.as_mut())
                .map_err(|_| anyhow!("the operating system's random source failed"))?;
            let sk = <OhttpKem as Kem>::PrivateKey::from_bytes(sk_bytes.as_ref())
                .map_err(|_| anyhow!("Failed to derive X25519 private key"))?;
            let pk = OhttpKem::sk_to_pk(&sk);
            warn!("HPKE_PRIVATE_KEY not set — generated ephemeral keypair (testing only, clients must re-fetch /ohttp-configs after every restart)");
            info!(
                "HPKE public key (ephemeral): {}",
                hex::encode(pk.to_bytes())
            );
            vec![SingleKey {
                key_id: config.hpke_key_id,
                suite: Suite::X25519,
                private_key: PrivateKey::X25519(sk),
                public_key: pk.to_bytes().to_vec(),
                secret_digest: secret_digest(sk_bytes.as_ref()),
            }]
        };

        Self::from_parsed(keys, accept_only)
    }

    /// A key state for a caller that has the key lists at hand but no [`Config`], such as a test
    /// or a crate that embeds the gateway: `keys` are the advertised keys, preferred first, and
    /// `accept_only` the keys accepted for decapsulation but not advertised (the "accept" and
    /// "wait" steps of a key rotation), each as `(key_id, key)` in the formats of `HPKE_KEYS`
    /// and `HPKE_ACCEPT_ONLY_KEYS`: a hex X25519 private key, or `mlkem1024-p384.hpkepq04:`
    /// and the hex seed of a hybrid key.
    ///
    /// Reads no environment variable, and never generates a key: `keys` must hold at least one
    /// X25519 key and at most one hybrid key, and every key id must be distinct across both
    /// lists. [`Self::new`] and [`Self::with_accept_only`] check their keys the same way.
    pub fn from_keys(keys: &[(u8, String)], accept_only: &[(u8, String)]) -> Result<Self> {
        Self::from_parsed(parse_advertised_keys(keys)?, accept_only)
    }

    /// The checks every constructor shares: at least one advertised X25519 key (the key
    /// document of today's clients is never empty), at most one advertised hybrid key, the
    /// accept-only keys parsed, no key id twice, and no hybrid seed that is also another
    /// key's secret (under another id, advertised or accept-only, hybrid or X25519).
    fn from_parsed(keys: Vec<SingleKey>, accept_only: &[(u8, String)]) -> Result<Self> {
        if keys.is_empty() {
            anyhow::bail!("No HPKE keys configured (HPKE_KEYS or HPKE_PRIVATE_KEY required)");
        }
        if !keys.iter().any(|k| k.suite == Suite::X25519) {
            anyhow::bail!(
                "HPKE_KEYS advertises no X25519 key: the key document of clients without the \
                 hybrid suite would be empty"
            );
        }
        if keys
            .iter()
            .filter(|k| k.suite == Suite::MlKem1024P384)
            .count()
            > 1
        {
            anyhow::bail!(
                "HPKE_KEYS advertises more than one {} key: one hybrid key is advertised at a \
                 time (a rotation accepts the next one in HPKE_ACCEPT_ONLY_KEYS first)",
                HYBRID_KEY_TAG
            );
        }

        let accept_only = accept_only
            .iter()
            .map(|(key_id, hex_key)| parse_key(*key_id, hex_key, "HPKE_ACCEPT_ONLY_KEYS"))
            .collect::<Result<Vec<_>>>()?;
        for key in &accept_only {
            info!(
                "  Key ID {} (accepted, not advertised): {}",
                key.key_id,
                key.shown_public_key()
            );
        }

        // Check for duplicate key IDs, advertised and accept-only together: a request names its
        // key by id only.
        let mut seen_ids = std::collections::HashSet::new();
        for key in keys.iter().chain(&accept_only) {
            if !seen_ids.insert(key.key_id) {
                anyhow::bail!(
                    "Duplicate key_id {} in HPKE_KEYS / HPKE_ACCEPT_ONLY_KEYS",
                    key.key_id
                );
            }
        }

        // A hybrid seed is independent of every other key: one seed yields both halves of a
        // hybrid key, so a seed reused under another id (or equal to an X25519 private key)
        // would tie the keys together.
        let all: Vec<&SingleKey> = keys.iter().chain(&accept_only).collect();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                let hybrid = a.suite == Suite::MlKem1024P384 || b.suite == Suite::MlKem1024P384;
                if hybrid && a.secret_digest.is_some() && a.secret_digest == b.secret_digest {
                    anyhow::bail!(
                        "key_id {} and key_id {} hold the same secret: every {} seed must be \
                         a fresh one (keygen)",
                        a.key_id,
                        b.key_id,
                        HYBRID_KEY_TAG
                    );
                }
            }
        }

        // The digests are only for the comparison above.
        let (mut keys, mut accept_only) = (keys, accept_only);
        for key in keys.iter_mut().chain(accept_only.iter_mut()) {
            key.secret_digest = None;
        }
        Ok(Self { keys, accept_only })
    }

    /// The id of the preferred key of the document today's clients read
    /// ([`Self::public_config`]): the first advertised X25519 key (a hybrid key may be listed
    /// first in `HPKE_KEYS`, but is never in that document).
    #[allow(dead_code)] // Reserved for future logging/debugging use
    pub fn key_id(&self) -> u8 {
        self.keys
            .iter()
            .find(|k| k.suite == Suite::X25519)
            .unwrap_or(&self.keys[0])
            .key_id
    }

    /// `application/ohttp-keys` document (RFC 9458 §3.1) of the X25519 keys: every advertised
    /// X25519 key config (accept-only keys are not listed), length-prefixed, in the order of
    /// `HPKE_KEYS`. This is the document of `/ohttp-configs` and of the signed envelope that
    /// clients without the hybrid suite read, so it never carries a hybrid key: with or
    /// without one configured, it is byte for byte what it was before.
    ///
    /// Each key config (43 bytes for x25519/HKDF-SHA256/AES-128-GCM):
    /// ```text
    /// Length(16) || Key ID(8) || KEM ID(16) || Public Key(32 bytes)
    ///            || Symmetric Algorithms Length(16) || (KDF ID(16) || AEAD ID(16))*
    /// ```
    ///
    /// The first key is the preferred key (RFC 9458 §3.1: "The first entry... SHOULD be selected").
    pub fn public_config(&self) -> Vec<u8> {
        let mut doc = Vec::new();
        for key in self.keys.iter().filter(|k| k.suite == Suite::X25519) {
            key.write_config(&mut doc);
        }
        doc
    }

    /// The document of every advertised key: the X25519 key configs of [`Self::public_config`]
    /// first, then the hybrid one (1676 bytes with its length prefix). Clients choose by suite,
    /// never by position. For the next envelope version, which only clients that speak the
    /// hybrid suite request; nothing serves it yet.
    pub fn public_config_all(&self) -> Vec<u8> {
        let mut doc = self.public_config();
        for key in self.keys.iter().filter(|k| k.suite != Suite::X25519) {
            key.write_config(&mut doc);
        }
        doc
    }

    /// The advertised key ids in the order of `HPKE_KEYS` (a hybrid key may come first; the
    /// preferred key of today's clients is [`Self::key_id`]). For logs and error messages.
    pub fn key_ids(&self) -> Vec<u8> {
        self.keys.iter().map(|k| k.key_id).collect()
    }

    /// The ids of the keys accepted but not advertised (HPKE_ACCEPT_ONLY_KEYS).
    pub fn accept_only_key_ids(&self) -> Vec<u8> {
        self.accept_only.iter().map(|k| k.key_id).collect()
    }

    /// The suite of every key, advertised or accept-only, as `(key_id, suite)`.
    pub fn key_suites(&self) -> Vec<(u8, Suite)> {
        self.keys
            .iter()
            .chain(&self.accept_only)
            .map(|k| (k.key_id, k.suite))
            .collect()
    }

    /// Every key, advertised or accept-only, as `(key_id, suite, advertised, fingerprint)`, the
    /// fingerprint being [`public_key_fingerprint`] of its public key (`ohttp_hpke_key_info`).
    pub fn key_fingerprints(&self) -> Vec<(u8, Suite, bool, String)> {
        self.keys
            .iter()
            .map(|k| (k, true))
            .chain(self.accept_only.iter().map(|k| (k, false)))
            .map(|(k, advertised)| {
                (
                    k.key_id,
                    k.suite,
                    advertised,
                    public_key_fingerprint(&k.public_key),
                )
            })
            .collect()
    }

    /// First 16 hex characters of SHA-256 of [`Self::public_config`]: a quick check that origins
    /// advertise the same key document (logged at startup, `ohttp_key_config_info`).
    pub fn fingerprint(&self) -> String {
        use sha2::Digest;
        let digest = Sha256::digest(self.public_config());
        hex::encode(&digest[..8])
    }

    /// [`Self::fingerprint`] of [`Self::public_config_all`].
    pub fn fingerprint_all(&self) -> String {
        use sha2::Digest;
        let digest = Sha256::digest(self.public_config_all());
        hex::encode(&digest[..8])
    }

    /// The key a request names by `key_id`, advertised or accept-only.
    fn find(&self, key_id: u8) -> Result<&SingleKey> {
        self.keys
            .iter()
            .chain(&self.accept_only)
            .find(|k| k.key_id == key_id)
            .ok_or_else(|| {
                anyhow!(
                    "Unknown key_id {} (configured keys: {:?}, accept-only: {:?})",
                    key_id,
                    self.key_ids(),
                    self.accept_only_key_ids()
                )
            })
    }

    /// The suite of the key `key_id` names, after checking that the request header names that
    /// key's suite: called before any encapsulated key is read or decapsulated, so an unknown
    /// key or a suite mismatch costs nothing.
    pub(crate) fn suite_of(&self, key_id: u8, suite: Suite) -> Result<Suite> {
        let key = self.find(key_id)?;
        if key.suite != suite {
            anyhow::bail!(
                "HPKE suite kem=0x{:04x} kdf=0x{:04x} aead=0x{:04x} is not the suite of key_id {}",
                suite.kem_id(),
                suite.kdf_id(),
                suite.aead_id(),
                key_id
            );
        }
        Ok(key.suite)
    }

    /// Decapsulate chunked request header and return context for chunk decryption.
    /// This is a helper for ohttp_chunked to avoid exposing HPKE context types.
    ///
    /// `enc` must be exactly the Nenc of the key's suite; the header's suite must be the key's.
    pub(crate) fn setup_chunked_decapsulation(
        &self,
        key_id: u8,
        hdr: &[u8],
        enc: &[u8],
    ) -> Result<(ChunkOpener, Zeroizing<Vec<u8>>, Suite)> {
        let key = self.find(key_id)?;
        if enc.len() != key.suite.n_enc() {
            anyhow::bail!(
                "Encapsulated key of {} bytes for a key of the {} suite",
                enc.len(),
                key.suite.label()
            );
        }

        let mut info = Vec::with_capacity(36);
        info.extend_from_slice(b"message/bhttp chunked request");
        info.push(0x00);
        info.extend_from_slice(hdr);

        let export_len = key.suite.response_nonce_len();
        let (opener, secret) = match &key.private_key {
            PrivateKey::X25519(sk) => {
                setup::<AesGcm128, HkdfSha256, X25519HkdfSha256>(sk, enc, &info, export_len)?
            }
            PrivateKey::MlKem1024P384(sk) => {
                setup::<AesGcm256, HkdfSha384, MlKem1024P384>(sk, enc, &info, export_len)?
            }
        };
        Ok((opener, secret, key.suite))
    }
}

/// `SetupBaseR(enc, skR, info)` under the suite `(A, Kdf, K)`, the response secret exported
/// (`export_len` bytes), and an opener for the request chunks.
fn setup<A, Kdf, K>(
    sk: &K::PrivateKey,
    enc: &[u8],
    info: &[u8],
    export_len: usize,
) -> Result<(ChunkOpener, Zeroizing<Vec<u8>>)>
where
    A: hpke::aead::Aead + 'static,
    Kdf: hpke::kdf::Kdf + 'static,
    K: Kem + 'static,
    hpke::aead::AeadCtxR<A, Kdf, K>: Send,
{
    let encapped_key =
        K::EncappedKey::from_bytes(enc).map_err(|_| anyhow!("Invalid encapsulated key"))?;

    let mut ctx = hpke::setup_receiver::<A, Kdf, K>(&OpModeR::Base, sk, &encapped_key, info)
        .map_err(|e| anyhow!("HPKE setup_receiver failed: {:?}", e))?;

    // Export secret for response encryption
    let response_label = b"message/bhttp chunked response";
    let mut secret = Zeroizing::new(vec![0u8; export_len]);
    ctx.export(response_label, &mut secret[..])
        .map_err(|e| anyhow!("HPKE export failed: {:?}", e))?;

    // Return a closure that captures the context
    let open_fn = Box::new(move |ciphertext: &[u8], aad: &[u8]| {
        ctx.open(ciphertext, aad)
            .map_err(|e| anyhow!("HPKE open failed: {:?}", e))
    });

    Ok((open_fn, secret))
}

pub struct KeyState {
    /// The advertised keys. First key is the preferred key (advertised first in /ohttp-configs).
    keys: Vec<SingleKey>,
    /// HPKE_ACCEPT_ONLY_KEYS: accepted for decapsulation, never advertised (key rotation).
    accept_only: Vec<SingleKey>,
}

impl ResponseContext {
    /// The suite the request was sealed under (and the response is sealed under).
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Derive AEAD key and nonce for chunked response encryption (draft-ietf-ohai-chunked-ohttp-08 §6.2).
    ///
    /// ```text
    /// secret = context.Export("message/bhttp chunked response", max(Nn, Nk))
    /// salt = enc || response_nonce
    /// prk = Extract(salt, secret)
    /// aead_key = Expand(prk, "key", Nk)
    /// aead_nonce = Expand(prk, "nonce", Nn)
    /// ```
    ///
    /// With the suite's KDF: HKDF-SHA256 classic, HKDF-SHA384 hybrid. `response_nonce` must be
    /// `max(Nn, Nk)` bytes (16 classic, 32 hybrid).
    pub fn derive_response_keys(&self, response_nonce: &[u8]) -> Result<(ResponseKey, [u8; N_N])> {
        if response_nonce.len() != self.suite.response_nonce_len() {
            anyhow::bail!(
                "Response nonce of {} bytes for the {} suite",
                response_nonce.len(),
                self.suite.label()
            );
        }
        let mut salt = self.enc.clone();
        salt.extend_from_slice(response_nonce);
        let mut aead_nonce = [0u8; N_N];
        // Expanded into the returned key itself (wiped when dropped), never into a local array
        // that would be copied and left behind.
        let mut key = match self.suite {
            Suite::X25519 => ResponseKey::Aes128([0; 16]),
            Suite::MlKem1024P384 => ResponseKey::Aes256([0; 32]),
        };
        let expanded = match &mut key {
            ResponseKey::Aes128(k) => {
                let hkdf = Hkdf::<Sha256>::new(Some(&salt), &self.secret);
                hkdf.expand(b"key", k)
                    .and_then(|()| hkdf.expand(b"nonce", &mut aead_nonce))
            }
            ResponseKey::Aes256(k) => {
                let hkdf = Hkdf::<Sha384>::new(Some(&salt), &self.secret);
                hkdf.expand(b"key", k)
                    .and_then(|()| hkdf.expand(b"nonce", &mut aead_nonce))
            }
        };
        expanded.map_err(|_| anyhow!("HKDF expand failed"))?;
        Ok((key, aead_nonce))
    }

    /// [`Self::derive_response_keys`] for a request of the classic suite, the key as a
    /// fixed-size array wiped when dropped. An error for a hybrid request.
    #[allow(dead_code)] // the library's API (tests)
    pub fn derive_chunked_keys(
        &self,
        response_nonce: &[u8],
    ) -> Result<(Zeroizing<[u8; N_K]>, [u8; N_N])> {
        let (key, nonce) = self.derive_response_keys(response_nonce)?;
        match &key {
            ResponseKey::Aes128(key) => Ok((Zeroizing::new(*key), nonce)),
            ResponseKey::Aes256(_) => {
                Err(anyhow!("derive_chunked_keys: not a classic-suite request"))
            }
        }
    }
}

/// `zodl-ohttp-gateway keygen --kem mlkem1024-p384 --out <path>`: draw a fresh 32-byte seed
/// from the operating system, write it as hex to `<path>` (created, mode 0600, never
/// overwritten), print only the public key's fingerprint. The seed is never on a command line,
/// on stdout or in a log. `--existing <path>` (repeatable): files of keys in the `HPKE_KEYS`
/// format (X25519 private keys and hybrid seeds) the new seed must differ from; a file that
/// does not parse as such is an error, never skipped. Returns the process exit code, or `None`
/// when the arguments are not a `keygen` command.
pub fn keygen_command(args: &[String]) -> Option<i32> {
    if args.get(1).map(String::as_str) != Some("keygen") {
        return None;
    }
    let usage =
        "usage: zodl-ohttp-gateway keygen --kem mlkem1024-p384 --out <path> [--existing <path>]...";
    let mut kem = None;
    let mut out = None;
    let mut existing = Vec::new();
    let mut rest = args[2..].iter();
    while let Some(arg) = rest.next() {
        let value = rest.next();
        match (arg.as_str(), value) {
            ("--kem", Some(v)) => kem = Some(v.clone()),
            ("--out", Some(v)) => out = Some(v.clone()),
            ("--existing", Some(v)) => existing.push(v.clone()),
            _ => {
                eprintln!("{usage}");
                return Some(2);
            }
        }
    }
    let (Some(kem), Some(out)) = (kem, out) else {
        eprintln!("{usage}");
        return Some(2);
    };
    if kem != "mlkem1024-p384" {
        eprintln!("unknown --kem (known: mlkem1024-p384)\n{usage}");
        return Some(2);
    }
    let mut secrets = Vec::new();
    for path in &existing {
        match read_secret_file(std::path::Path::new(path)).and_then(|text| key_secrets_in(&text)) {
            Ok(found) => secrets.extend(found),
            Err(e) => {
                eprintln!("--existing {path}: {e}");
                return Some(1);
            }
        }
    }
    let mut rng = SysRng;
    match keygen_to_file(std::path::Path::new(&out), &secrets, &mut rng) {
        Ok(fingerprint) => {
            println!("{HYBRID_KEY_TAG} public key sha256:{fingerprint}");
            Some(0)
        }
        Err(e) => {
            eprintln!("keygen: {e}");
            Some(1)
        }
    }
}

/// A file of private keys, read into a zeroizing buffer sized once from the file's length (a
/// growing `String` would leave copies of the keys behind as it reallocates).
fn read_secret_file(path: &std::path::Path) -> Result<Zeroizing<String>> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).map_err(|e| anyhow!("cannot read the file: {}", e.kind()))?;
    let len = file
        .metadata()
        .map_err(|e| anyhow!("cannot read the file: {}", e.kind()))?
        .len();
    // Key files are a few hundred bytes; the cap keeps the read in one allocation.
    if len > 1 << 20 {
        anyhow::bail!("not a key file ({len} bytes)");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(len as usize + 1));
    file.by_ref()
        .take(len)
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow!("cannot read the file: {}", e.kind()))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| anyhow!("not a key file (not UTF-8)"))?;
    let mut owned = Zeroizing::new(String::with_capacity(text.len()));
    owned.push_str(text);
    Ok(owned)
}

/// The secrets of a key list in the `HPKE_KEYS` format (`id:key` entries separated by commas
/// or lines; a key is a hex X25519 private key or `mlkem1024-p384.hpkepq04:` and a hex seed):
/// every entry must parse, else an error that names its position, never its value.
fn key_secrets_in(text: &str) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let mut secrets = Vec::new();
    for (i, entry) in text.split([',', '\n']).map(str::trim).enumerate() {
        if entry.is_empty() {
            continue;
        }
        let malformed = || anyhow!("entry {i} is not an `id:key` entry of HPKE_KEYS");
        let (id, key) = entry.split_once(':').ok_or_else(malformed)?;
        id.trim().parse::<u8>().map_err(|_| malformed())?;
        let hex_key = match key.split_once(':') {
            Some((tag, seed)) if tag == HYBRID_KEY_TAG => seed,
            Some(_) => anyhow::bail!("entry {i}: unknown key construction tag"),
            None => key,
        };
        let secret = Zeroizing::new(hex::decode(hex_key.trim()).map_err(|_| malformed())?);
        if secret.len() != 32 {
            anyhow::bail!("entry {i}: not a 32-byte key");
        }
        secrets.push(secret);
    }
    Ok(secrets)
}

/// Draw a seed from `rng` that is none of `existing`, write `<hex seed>\n` to `out` (which must
/// not exist yet; mode 0600 on Unix) and return the fingerprint of its public key.
///
/// The file appears whole or not at all: the seed is written to a temporary file next to
/// `out`, synced, then linked to `out` (which fails if `out` exists, so nothing is ever
/// overwritten) and the directory synced. A random source that fails is an error.
fn keygen_to_file<R: TryCryptoRng>(
    out: &std::path::Path,
    existing: &[Zeroizing<Vec<u8>>],
    rng: &mut R,
) -> Result<String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(seed.as_mut())
        .map_err(|_| anyhow!("the random source failed"))?;
    if existing.iter().any(|s| s.as_slice() == seed.as_ref()) {
        anyhow::bail!("the new seed equals an existing key; the random source is broken");
    }
    let public_key = hybrid_public_key(seed.as_ref())
        .ok_or_else(|| anyhow!("the seed does not expand to a key"))?;
    // `<hex seed>\n`, built in a zeroizing buffer of its final size.
    let mut text = Zeroizing::new([0u8; 65]);
    hex::encode_to_slice(seed.as_ref(), &mut text[..64])
        .map_err(|_| anyhow!("the seed does not encode"))?;
    text[64] = b'\n';
    write_new_secret_file(out, &text[..])?;
    Ok(public_key_fingerprint(&public_key))
}

/// Write `text` to `out`, which must not exist yet (mode 0600 on Unix): to a temporary file next
/// to it, synced, then linked to `out` (which fails if `out` exists, so nothing is ever
/// overwritten) and the directory synced, so that the file appears whole or not at all.
pub(crate) fn write_new_secret_file(out: &std::path::Path, text: &[u8]) -> Result<()> {
    let mut tmp_name = out.as_os_str().to_owned();
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| anyhow!("cannot create the output file: {}", e.kind()))?;
    let written = std::io::Write::write_all(&mut file, text)
        .and_then(|_| file.sync_all())
        .map_err(|e| anyhow!("cannot write the output file: {}", e.kind()))
        .and_then(|()| {
            std::fs::hard_link(&tmp, out)
                .map_err(|e| anyhow!("cannot create the output file: {}", e.kind()))
        });
    drop(file);
    let _ = std::fs::remove_file(&tmp);
    written?;
    let dir = match out.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    };
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| anyhow!("cannot sync the output directory: {}", e.kind()))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        Config {
            port: 8080,
            lwd_addr: "".to_string(),
            mode: "ohttp".to_string(),
            relay_secrets: vec![],
            hpke_private_key: None,
            hpke_key_id: 1,
            hpke_keys: vec![],
            lwd_timeout_secs: 80,
            long_poll_max_initial_silence_secs: 25,
            long_poll_idle_secs: 3,
            sse_keepalive_secs: 20,
            redis_url: "".to_string(),
            redis_security_url: "".to_string(),
            backends: std::collections::HashMap::new(),
            backend_headers: std::collections::HashMap::new(),
            backends_policy: std::collections::HashMap::new(),
            backends_policy_default_allow: false,
            backends_require_pq: Default::default(),
            max_inflight_lwd: 128,
            max_inflight_lwd_heavy: 32,
            lwd_heavy_block_range: 100,
            redis_op_timeout_ms: 250,
            max_cache_get_concurrency: 64,
            max_large_response_concurrency: 2,
            large_response_threshold: 8 * 1024 * 1024,
            max_upstream_response_bytes: 64 * 1024 * 1024,
            max_inflight_upstream: 256,
            max_inflight_per_backend: 64,
            max_block_range: 1000,
            allow_unauthenticated_relay: false,
            proxy_allow_suffixes: vec![],
            network: "testnet".to_string(),
            log_outer_header_names: false,
            gateway_hosts: vec![],
            configs_signing_seed: None,
            relay_weights_file: None,
            chunk_size: 16384,
            chunk_flush_ms: 50,
            flexa_publishable_key: None,
            flexa_alias: None,
            near_alias: None,
            coinbase: Default::default(),
            dynamic_hosts: Default::default(),
            host_list: Default::default(),
            third_party_query_rules: Default::default(),
            relay_secret_on_key_config: crate::config::RelaySecretOnKeyConfig::Off,
            lwd_permit_wait_ms: 2000,
            lwd_permit_max_waiters: 0,
        }
    }

    /// A request whose first chunk declares a huge length must be refused, not allocated: a
    /// declared length such as `varint(2^62 - 1)` must not reach an allocation.
    #[tokio::test]
    async fn test_chunked_request_with_a_huge_declared_chunk_is_refused() {
        let mut config = test_config();
        config.hpke_keys = vec![(
            1,
            "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
        )];
        let state = KeyState::new(&config).unwrap();
        let doc = state.public_config();
        // key_id || kem 0x0020 || kdf 0x0001 || aead 0x0001 || enc (the gateway's own public key,
        // a valid X25519 point), then an 8-byte varint with the largest value.
        let mut body = vec![doc[2], 0x00, 0x20, 0x00, 0x01, 0x00, 0x01];
        body.extend_from_slice(&doc[5..37]);
        body.extend_from_slice(&[0xff; 8]);
        let result = crate::ohttp_chunked::open_chunked_request(&body, &state);
        assert!(result.is_err(), "a huge declared chunk must be refused");
    }

    /// The classic suite's wire format, pinned on the gateway's own dependency set: the key
    /// document of a fixed key (not a clamped X25519 scalar, so the document must not depend on
    /// how the HPKE library stores a private key), a request a client sealed from a fixed
    /// ephemeral seed, and the response sealed under a fixed response nonce. The same vector as
    /// `the_classic_suite_is_pinned_byte_for_byte` in `client/tests/chunked.rs`, which also
    /// produces the request with the client.
    #[tokio::test]
    async fn test_the_classic_suite_is_pinned_byte_for_byte() {
        const PRIVATE_KEY: &str =
            "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        const KEY_DOCUMENT: &str =
            "0029070020c306fb0ef2bf8b7f93bad98155fa37daec74db0c4cbeda6c6f1dba9d36558252000400010001";
        const FINGERPRINT: &str = "ea77bce22cfc5124";
        const REQUEST: &[u8] = b"a pinned request";
        const SEALED_REQUEST: &str =
            "07002000010001b1f1b840de7a3241b02748cf9b05b74dc8c5e8451298738817bd76aa8ebe8c2b20c4e09c205c53154d4e21b96a91859f91d8a96e30bab336a3e68910b3583692600052cfb69b49f2be5328eacb8caa4f64f7";
        const RESPONSE_NONCE: [u8; 16] = [0x5a; 16];
        const RESPONSE: &[u8] = b"a pinned response";
        const SEALED_RESPONSE: &str =
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a21a76c501c1b84716c86ef1dced64da2804a8b128b665edc79b5b8ae11bbb2b834be00e15aae0b81c012c9c18906b0c24770ff";

        let state = KeyState::from_keys(&[(7, PRIVATE_KEY.to_string())], &[]).unwrap();
        assert_eq!(hex::encode(state.public_config()), KEY_DOCUMENT);
        assert_eq!(state.fingerprint(), FINGERPRINT);

        let sealed = hex::decode(SEALED_REQUEST).unwrap();
        let crate::ohttp_chunked::OpenedRequest {
            plaintext: opened,
            response_ctx,
            ..
        } = crate::ohttp_chunked::open_chunked_request(&sealed, &state).unwrap();
        assert_eq!(opened, REQUEST);

        let mut sealer =
            crate::chunked_stream::ChunkSealer::new(&response_ctx, &RESPONSE_NONCE).unwrap();
        let mut response = RESPONSE_NONCE.to_vec();
        response.extend_from_slice(&sealer.seal(RESPONSE, false).unwrap());
        response.extend_from_slice(&sealer.seal(&[], true).unwrap());
        assert_eq!(hex::encode(&response), SEALED_RESPONSE);
    }

    /// A request in four chunks (three non-final ones and a non-empty final one, sequence
    /// numbers 0 to 3) and its four-chunk response, pinned on the gateway's own dependency set.
    /// The same vector as `a_multi_chunk_exchange_is_pinned_byte_for_byte` in
    /// `client/tests/chunked.rs`.
    #[tokio::test]
    async fn test_a_multi_chunk_exchange_is_pinned_byte_for_byte() {
        const PRIVATE_KEY: &str =
            "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        const SEALED_REQUEST: &str = "07002000010001693658254630f73ad8da78fb331bf976cd42f90e0e9c9e83f40c51072a6f741721705b035b2b98e15c532554b5b7982e767e16d53d19ee23c0c0c0125b22f5a5e7282276f14e72bf85f6af4f30db3aa94c042a0c38b562fc4d6c073f89f0dd95c90ddfa6c321b064142dc7374d8780162d0ea395278e2c5c1057fa5e07faae1441ad6369bc2b8a00482927e82fedc1d432792f4ffb43b196d0f695f662d8aaa0189e010412c72a0b721f7a";
        const REQUEST: &[u8] =
            b"the first chunk, the second chunk, the third chunk, and the final chunk";
        const RESPONSE_NONCE: [u8; 16] = [0x3c; 16];
        const RESPONSE_CHUNKS: [&[u8]; 4] = [
            b"the first response chunk, ",
            b"the second response chunk, ",
            b"the third response chunk, ",
            b"and the final response chunk",
        ];
        const SEALED_RESPONSE: &str = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c2a1c4b0c88a4c7ae8062d368bdcb498833cb91641ace3d9b52044ec9c3305204b386f11da668bc3445b1712ba05a754629f618514a85dc6255d7ae5c03927f88bf17cee9f60fa1a962b981e8baea6efd63d3f9e3c395532ac18ef61e0db6aebfb455aa7ca630ecd6cde33a8c6f89486bce034ef77c704fdc19380d754ec8e1f23f1b00fc17075b1148ac89999730c2cc2df259967292f0afbf08ff69ca7eba873e515bc4b124d8b78f42a7d91ca90d";

        let state = KeyState::from_keys(&[(7, PRIVATE_KEY.to_string())], &[]).unwrap();
        let sealed = hex::decode(SEALED_REQUEST).unwrap();
        let crate::ohttp_chunked::OpenedRequest {
            plaintext: opened,
            response_ctx,
            ..
        } = crate::ohttp_chunked::open_chunked_request(&sealed, &state).unwrap();
        assert_eq!(opened, REQUEST);

        let mut sealer =
            crate::chunked_stream::ChunkSealer::new(&response_ctx, &RESPONSE_NONCE).unwrap();
        let mut response = RESPONSE_NONCE.to_vec();
        let (last, rest) = RESPONSE_CHUNKS.split_last().unwrap();
        for chunk in rest {
            response.extend_from_slice(&sealer.seal(chunk, false).unwrap());
        }
        response.extend_from_slice(&sealer.seal(last, true).unwrap());
        assert_eq!(hex::encode(&response), SEALED_RESPONSE);
    }

    /// An empty request (the final chunk alone) and an empty response, pinned on the gateway's
    /// own dependency set: the vector of `an_empty_exchange_is_pinned_byte_for_byte` in
    /// `client/tests/chunked.rs`.
    #[tokio::test]
    async fn test_an_empty_exchange_is_pinned_byte_for_byte() {
        const PRIVATE_KEY: &str =
            "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        const SEALED_REQUEST: &str = "07002000010001b259f6ee92dcba0111850b13b3f6dccc827726f9b08235ab62922b6b3f3f2a1900a954c273e0ced3ece2be2a727c3a20c5";
        const RESPONSE_NONCE: [u8; 16] = [0x6d; 16];
        const SEALED_RESPONSE: &str =
            "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d00c9ee052d297dcafc39a23204263b714f";

        let state = KeyState::from_keys(&[(7, PRIVATE_KEY.to_string())], &[]).unwrap();
        let sealed = hex::decode(SEALED_REQUEST).unwrap();
        let crate::ohttp_chunked::OpenedRequest {
            plaintext: opened,
            response_ctx,
            ..
        } = crate::ohttp_chunked::open_chunked_request(&sealed, &state).unwrap();
        assert!(opened.is_empty());

        let mut sealer =
            crate::chunked_stream::ChunkSealer::new(&response_ctx, &RESPONSE_NONCE).unwrap();
        let mut response = RESPONSE_NONCE.to_vec();
        response.extend_from_slice(&sealer.seal(&[], true).unwrap());
        assert_eq!(hex::encode(&response), SEALED_RESPONSE);
    }

    /// Private keys: a wrong length or bad hex is refused with the same error, and keys that
    /// are not clamped X25519 scalars (all zero, all ones) give the same public key, so the
    /// same key document, whatever the HPKE library does with the private key bytes.
    #[test]
    fn test_private_keys_are_parsed_as_pinned() {
        let refused = |key: String| match KeyState::from_keys(&[(7, key)], &[]) {
            Err(e) => format!("{e:#}"),
            Ok(_) => panic!("accepted"),
        };
        let expected = "Invalid X25519 private key in HPKE_KEYS for key_id 7 (expected 32 bytes)";
        assert_eq!(refused("a1".repeat(31)), expected);
        assert_eq!(refused("a1".repeat(33)), expected);
        assert_eq!(
            refused("zz".repeat(32)),
            "Invalid HPKE_KEYS hex for key_id 7: Invalid character 'z' at position 0"
        );

        let document = |key: &str| {
            hex::encode(
                KeyState::from_keys(&[(7, key.repeat(32))], &[])
                    .unwrap()
                    .public_config(),
            )
        };
        assert_eq!(
            document("00"),
            "00290700202fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74000400010001"
        );
        assert_eq!(
            document("ff"),
            "0029070020847c0d2c375234f365e660955187a3735a0f7613d1609d3a6a4d8c53aeaa5a22000400010001"
        );
    }

    /// Malformed requests are refused with the same errors: another suite in the header, an
    /// unknown key id, a header cut short, an encapsulated key HPKE refuses (the all-zero
    /// point), and a flipped bit in a sealed chunk or in the final chunk's tag.
    #[tokio::test]
    async fn test_malformed_requests_are_refused_with_pinned_errors() {
        const PRIVATE_KEY: &str =
            "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        // The request of `test_the_classic_suite_is_pinned_byte_for_byte`.
        const SEALED_REQUEST: &str =
            "07002000010001b1f1b840de7a3241b02748cf9b05b74dc8c5e8451298738817bd76aa8ebe8c2b20c4e09c205c53154d4e21b96a91859f91d8a96e30bab336a3e68910b3583692600052cfb69b49f2be5328eacb8caa4f64f7";

        let state = KeyState::from_keys(&[(7, PRIVATE_KEY.to_string())], &[]).unwrap();
        let pinned = hex::decode(SEALED_REQUEST).unwrap();
        let refused = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut request = pinned.clone();
            change(&mut request);
            let state = &state;
            async move {
                match crate::ohttp_chunked::open_chunked_request(&request, state) {
                    Err(e) => format!("{e:#}"),
                    Ok(_) => panic!("opened"),
                }
            }
        };

        assert_eq!(
            refused(&|r| r[2] = 0x10).await,
            "Unsupported HPKE suite kem=0x0010 kdf=0x0001 aead=0x0001"
        );
        assert_eq!(
            refused(&|r| r[4] = 0x02).await,
            "Unsupported HPKE suite kem=0x0020 kdf=0x0002 aead=0x0001"
        );
        assert_eq!(
            refused(&|r| r[6] = 0x03).await,
            "Unsupported HPKE suite kem=0x0020 kdf=0x0001 aead=0x0003"
        );
        assert_eq!(
            refused(&|r| r[0] = 9).await,
            "Unknown key_id 9 (configured keys: [7], accept-only: [])"
        );
        assert_eq!(
            refused(&|r| r.truncate(20)).await,
            "Failed to read chunked request header: truncated: 39 bytes needed, 20 remain"
        );
        assert_eq!(
            refused(&|r| r[7..39].fill(0)).await,
            "HPKE setup_receiver failed: DecapError"
        );
        assert_eq!(
            refused(&|r| r[45] ^= 1).await,
            "HPKE open failed: OpenError"
        );
        assert_eq!(
            refused(&|r| *r.last_mut().unwrap() ^= 1).await,
            "HPKE open failed: OpenError"
        );
    }

    /// Key rotation: an accept-only key opens requests but is not in `/ohttp-configs`, so it can be
    /// accepted before it is advertised and after it stops being advertised.
    #[test]
    fn test_accept_only_keys_decapsulate_but_are_not_advertised() {
        let key1_hex = "0000000000000000000000000000000000000000000000000000000000000001";
        let key2_hex = "0000000000000000000000000000000000000000000000000000000000000002";
        let mut config = test_config();
        config.hpke_keys = vec![(1, key1_hex.to_string())];
        let only1 = KeyState::with_accept_only(&config, &[]).unwrap();
        let both = KeyState::with_accept_only(&config, &[(2, key2_hex.to_string())]).unwrap();
        assert_eq!(
            both.public_config(),
            only1.public_config(),
            "key 2 is not advertised"
        );
        assert_eq!(both.fingerprint(), only1.fingerprint());
        assert_eq!(both.key_ids(), vec![1]);
        assert_eq!(both.accept_only_key_ids(), vec![2]);

        config.hpke_keys = vec![(2, key2_hex.to_string())];
        let key2_doc = KeyState::with_accept_only(&config, &[])
            .unwrap()
            .public_config();
        let enc = &key2_doc[5..37];
        let hdr = [2u8, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01];
        assert!(both.setup_chunked_decapsulation(2, &hdr, enc).is_ok());
        assert!(only1.setup_chunked_decapsulation(2, &hdr, enc).is_err());
        assert!(both.setup_chunked_decapsulation(3, &hdr, enc).is_err());

        // One id names one key.
        config.hpke_keys = vec![(1, key1_hex.to_string())];
        assert!(KeyState::with_accept_only(&config, &[(1, key2_hex.to_string())]).is_err());
    }

    /// `from_keys` builds the same key state as a `Config` with the same keys, without a `Config`
    /// or the environment, and applies the same checks.
    #[test]
    fn test_from_keys_matches_the_config_constructor() {
        let key1_hex = "0000000000000000000000000000000000000000000000000000000000000001";
        let key2_hex = "0000000000000000000000000000000000000000000000000000000000000002";
        let key3_hex = "0000000000000000000000000000000000000000000000000000000000000003";
        let keys = vec![(1, key1_hex.to_string()), (2, key2_hex.to_string())];
        let accept_only = vec![(3, key3_hex.to_string())];
        let mut config = test_config();
        config.hpke_keys = keys.clone();
        let via_config = KeyState::with_accept_only(&config, &accept_only).unwrap();
        let direct = KeyState::from_keys(&keys, &accept_only).unwrap();
        assert_eq!(direct.public_config(), via_config.public_config());
        assert_eq!(direct.key_ids(), vec![1, 2], "preferred key first");
        assert_eq!(direct.accept_only_key_ids(), vec![3]);

        // At least one advertised key, never an ephemeral one.
        assert!(KeyState::from_keys(&[], &[]).is_err());
        assert!(KeyState::from_keys(&[], &accept_only).is_err());
        // One id names one key, across both lists.
        assert!(KeyState::from_keys(&keys, &[(2, key3_hex.to_string())]).is_err());
        assert!(KeyState::from_keys(&[(1, key1_hex.into()), (1, key2_hex.into())], &[]).is_err());
        // Malformed keys are refused.
        assert!(KeyState::from_keys(&[(1, "zz".into())], &[]).is_err());
        assert!(KeyState::from_keys(&[(1, "00".into())], &[]).is_err());
    }

    const HYBRID_SEED: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

    fn hybrid(seed: &str) -> String {
        format!("{HYBRID_KEY_TAG}:{seed}")
    }

    fn classic_and_hybrid() -> KeyState {
        KeyState::from_keys(&[(7, "a1".repeat(32)), (9, hybrid(HYBRID_SEED))], &[]).unwrap()
    }

    /// The client half of a hybrid request: `hdr || enc || chunk || final chunk` sealed to the
    /// hybrid configuration of `doc` (the last entry), and the response secret.
    fn seal_hybrid(doc: &[u8], request: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use hpke::OpModeS;
        let entry = &doc[doc.len() - 1676..];
        let key_id = entry[2];
        assert_eq!(&entry[3..5], &[0x00, 0x51]);
        let pk = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&entry[5..5 + 1665]).unwrap();
        let hdr = [key_id, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02];
        let mut info = b"message/bhttp chunked request".to_vec();
        info.push(0);
        info.extend_from_slice(&hdr);
        let (enc, mut ctx) =
            hpke::setup_sender::<AesGcm256, HkdfSha384, MlKem1024P384>(&OpModeS::Base, &pk, &info)
                .unwrap();
        let sealed = ctx.seal(request, b"").unwrap();
        let fin = ctx.seal(&[], b"final").unwrap();
        let mut out = hdr.to_vec();
        out.extend_from_slice(&enc.to_bytes());
        assert!(sealed.len() < 64);
        out.push(sealed.len() as u8);
        out.extend_from_slice(&sealed);
        out.push(0);
        out.extend_from_slice(&fin);
        let mut secret = vec![0u8; 32];
        ctx.export(b"message/bhttp chunked response", &mut secret)
            .unwrap();
        (out, enc.to_bytes().to_vec(), secret)
    }

    fn opened(state: &KeyState, request: Vec<u8>) -> Result<(Vec<u8>, ResponseContext)> {
        let opened = crate::ohttp_chunked::open_chunked_request(&request, state)?;
        Ok((opened.plaintext, opened.response_ctx))
    }

    /// The hybrid suite's wire format, pinned on the gateway's own dependency set: the vector
    /// of `the_hybrid_suite_is_pinned_byte_for_byte` in `client/tests/chunked.rs` (a request the
    /// client sealed from a fixed `ikmE`, the response under a fixed 32-byte nonce).
    #[tokio::test]
    async fn test_the_hybrid_suite_is_pinned_byte_for_byte() {
        const SEALED_REQUEST: &str = "090051000200029c05b4bd6c6b9d34ec92062e2046fc394cb3efff93f818a3d1326dead7de4bdcc9f5e0f9026c1a3d0130fe6b6a393e929cd72c7151bb64602322f5de4782a454e3dc84e02b97bd3a442f31e63a80cea631d72c49458e5e3cf88ab848262625587abf8c63c2f17e0482c760649280960614e65a81a66f076cb8538084e295646c52172793c6b7f805ea7fb0907a79b5a6dc312bd065f3ad556aa98678a72cd7d64e705f5b9a967d59a0a79551a49021d7d1eed1e05b6bb5da7a8e2d7e0de5061f29691dee369f4c904648fb9a563324a492b19bf757526bcefa745b99b8fc986c5ac9ec94f57eb4583cf9e68db2ff6d6ab05f65204f40963bcbb0aa65ef49adcafa7b004d12b470e9f02c495770c9e7321ea2af62f81ac52dd657ac10f6a667dbdff786036a46644f01f8adf8cb39f018286a807863148a1244e222ac31dd020a2c9b6fa0728881c971fcc43adc2cc2243f31924e583f9088ac7d010a69c4e69ff232beaf736f6dd61759cea23f26d183a1fccf82c2d3c104a9243b9415629857632342aa10a4dfbb5338844fdebdd66231eb1218ac296452b9d0a964fd0dcc7d609b5b0c0e9b134740aa886a1aeb742a87bbe836cd0b0eb6e9911e1d9d6755781e423233d1629560b4b4763de6fe7081858cb6127f202bebdaefc1e809fe530554a1a8421564ef9a0f13128ecf1d1ee60a104f4e7fb3910327dc9be8d3c9bf934aa5e6be6e92b2474378495826dee1894c3d9bcdbd5d7dd5d89e466f22edd1e05e9d7665013dbc0ef0a39b2484c56db0949429d922c7c389b19b335783c85cbe793e5b5e15b989ff677fdc3b6fbf7fdbf99e2d01e583494d31e3e664375c0d93b016c786e767b6f62b1c4ae4df381992de872c729886c096f525c9346fb701cd278ad7fba6b4bf18a47d1e2a3d83e9bb0a82a37094b1dea88b513fabbfc841c20699386ae77a7eacbd85b481e76b118a56bf8ae24d526c1a8c777727ca13a7a773ec61adb4128d5c05656608c41f4d1c9bde013ecafa87dfb72789af45f4733328fb4e4ee42baabaac527b2cf4e95dfc13252c098d4e47cc70e57841086294cd9541ae9fad84f86fb81ad5f63b360e2333a8a8a36fc66e66ddc93c8293ffa3eaa401575a9004d274abe2ca9e1c7a98c03558826eee86f52cfb855f9bd4d677e87d6739b5dee5cc34d99c69ab0705ba4489f6e1fb71af5d3a738f0fa5504784d14095fa108d41515d914571de65a21dc3832b181a3e3ec95b451aeea67d95b061cb8053028912ba006590109c8d21d4d2e54bef24837e0fba8136981126884ae1166ef8184191e0598e2b64fcca6b11935d1ce2321f6a977c4dda12f287b2a71095bec8a56fec27f326aa226b426053f09b0cf63780fb852e85a5115628feb33e3ea81a17cd81a999261af4106aaf8f242f669489a0597ac6a8a619f43371b88e7099eb64d6cd9fce1f4c904a0bde9803ee697a7de81105adec00fdfd91cec10219017f08b444a149f36eec093e21a351d92d249dddd3e125fa433dd8a1598e94e034c0858478164663b755225614c8d2b22732467609225a52981cbc431ce204c0acd5d93f89bd0ad4c3f410aa4ebd7e41213ec6bf629df4b28111c8e9ef3824b5fb1d6a30ec76cba8e08a52e7d24a81a37a3eabf915d387109167e33ebef6a331c3d45bb8b03d1b047f5185e85259b15f1955dcb499320f21de73c7aa0e04c57c4e746ff958da5df3b035e8911fab50187d6aa5aa1d82710651096d8e4a442a0d50c90ddcd5e49addf94dfc627bf567e09d07f47e07d71178e7bf4da174adc01d9b7d5ad170cde74061f20d6697eb0b5762f8a69ed9b76a1fbaa6aef98f31357717d73e0f6a7b969d17a9a7a646c302edab5f08d5551f4c8acf6231c18da02229913ada8d333139776d0b63881cd7992b2d91286fc1e7ce0c97fb0acb9b5a6a30cd30a8148cfd618d862c28b0193ec5b0fd61b2865736b90b02bac1807b19cd96db6a7ac31536a42845c19c27d4d0e62bf2518e531ab0cf7a4233e4a7b86b17bff267e63d184dc5a2769b96784ef677b4eb2ce40738f76991d521c32940a72d7f30b0583aeea8e6b9cf8ec808a32b814b1bddee1c41eab0d0d3850e78a34d7f83bc9792ff435259f781f5373febb6b42c33d9323d1e5b5bc76762e8aee3bab2f6985b735398a22a43a3cb58ad73cce0d1ae217f0a47e4db5490b7d3742ad52604cfcf18b830722dca0f7db298243f43d3be5bb1ce291622a44417647355a03e84d12f9de9074b76651e553d18988c1022520111ded31ee7ddc233d535b39c0f92bdce8af950a1fa30579255f9c07dc5bb5059a7e1224a870185622210fd0b339327e1db4b1f738c4ccd31d37f8c961a03f80f57f766d3752033edd9c0e5eb9ef39b8f6f4ac464d53900eff8fd4b836aaa33803f81cb553d235d";
        const SEALED_RESPONSE: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a289e2819e6e381558d58ed5384413a8cf30ceb118710c9990e6ace822dbef6baed35e639569901061d00f2f16cc33affd4bb0f2f8a33a6945fb7";
        let state = classic_and_hybrid();
        let (opened, ctx) = opened(&state, hex::decode(SEALED_REQUEST).unwrap()).unwrap();
        assert_eq!(opened, b"a pinned hybrid request");
        let nonce = [0x5a; 32];
        let mut sealer = crate::chunked_stream::ChunkSealer::new(&ctx, &nonce).unwrap();
        let mut response = nonce.to_vec();
        response.extend_from_slice(&sealer.seal(b"a pinned hybrid response", false).unwrap());
        response.extend_from_slice(&sealer.seal(&[], true).unwrap());
        assert_eq!(hex::encode(&response), SEALED_RESPONSE);
    }

    /// The known-answer vectors of the hybrid suite: the gateway's stored form of each key (the
    /// 32-byte seed) gives the published public key, so a crate upgrade that moved the
    /// construction under the same KEM id fails here.
    #[test]
    fn test_stored_hybrid_seeds_give_the_published_public_keys() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../client/tests/vectors/hpke-pq-mlkem1024-p384.json"
        ))
        .unwrap();
        let vectors = file["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 2);
        for v in vectors {
            let seed = v["skRm"].as_str().unwrap();
            let state =
                KeyState::from_keys(&[(1, "a1".repeat(32)), (2, hybrid(seed))], &[]).unwrap();
            let all = state.public_config_all();
            assert_eq!(
                hex::encode(&all[all.len() - 6 - 1665..all.len() - 6]),
                v["pkRm"].as_str().unwrap()
            );
            assert_eq!(
                hybrid_public_key(&hex::decode(seed).unwrap())
                    .map(hex::encode)
                    .as_deref(),
                v["pkRm"].as_str()
            );
        }
    }

    /// The document of today's clients never carries the hybrid key: with or without one it is
    /// byte for byte the classic document. The document of every key lists classic first.
    #[test]
    fn test_the_classic_document_is_unchanged_by_a_hybrid_key() {
        let classic = KeyState::from_keys(&[(7, "a1".repeat(32))], &[]).unwrap();
        let both = classic_and_hybrid();
        assert_eq!(both.public_config(), classic.public_config());
        assert_eq!(both.fingerprint(), classic.fingerprint());
        assert_eq!(classic.public_config_all(), classic.public_config());
        let all = both.public_config_all();
        assert_eq!(all.len(), 43 + 1676);
        assert_eq!(all[..43], classic.public_config()[..]);
        assert_eq!(&all[43..48], &[0x06, 0x8a, 9, 0x00, 0x51]);
        assert_eq!(&all[all.len() - 6..], &[0x00, 0x04, 0x00, 0x02, 0x00, 0x02]);
        assert_ne!(both.fingerprint_all(), both.fingerprint());
        // Listed as the hybrid key came: the hybrid entry is last even when configured first.
        let hybrid_first =
            KeyState::from_keys(&[(9, hybrid(HYBRID_SEED)), (7, "a1".repeat(32))], &[]).unwrap();
        assert_eq!(hybrid_first.public_config_all(), all);
        assert_eq!(hybrid_first.key_ids(), vec![9, 7]);
        // Accept-only hybrid keys are not listed at all.
        let accepted =
            KeyState::from_keys(&[(7, "a1".repeat(32))], &[(9, hybrid(HYBRID_SEED))]).unwrap();
        assert_eq!(accepted.public_config_all(), classic.public_config());
        assert_eq!(
            accepted.key_suites(),
            vec![(7, Suite::X25519), (9, Suite::MlKem1024P384)]
        );
        let prints = accepted.key_fingerprints();
        assert_eq!(prints.len(), 2);
        assert_eq!(
            (prints[1].0, prints[1].1, prints[1].2),
            (9, Suite::MlKem1024P384, false)
        );
        assert_eq!(
            prints[1].3,
            public_key_fingerprint(&hybrid_public_key(&[0xb2; 32]).unwrap())
        );
        assert_eq!(
            hybrid_first.key_id(),
            7,
            "the preferred key of the classic document"
        );
    }

    #[test]
    fn test_hybrid_keys_are_parsed_by_their_tag_only() {
        let refused = |keys: &[(u8, String)], accept: &[(u8, String)]| match KeyState::from_keys(
            keys, accept,
        ) {
            Err(e) => format!("{e:#}"),
            Ok(_) => panic!("accepted"),
        };
        let classic = (7, "a1".repeat(32));
        let e = refused(
            &[
                classic.clone(),
                (9, format!("mlkem768-x25519:{HYBRID_SEED}")),
            ],
            &[],
        );
        assert!(e.contains("Unknown key construction tag"), "{e}");
        assert!(!e.contains(HYBRID_SEED), "the key is never shown");
        let e = refused(
            &[
                classic.clone(),
                (9, format!("MLKEM1024-P384.HPKEPQ04:{HYBRID_SEED}")),
            ],
            &[],
        );
        assert!(e.contains("Unknown key construction tag"), "{e}");
        for seed in [
            "b2".repeat(31),
            "b2".repeat(33),
            "zz".repeat(32),
            String::new(),
        ] {
            let e = refused(&[classic.clone(), (9, hybrid(&seed))], &[]);
            assert!(e.contains("key_id 9"), "{e}");
            assert!(seed.is_empty() || !e.contains(&seed), "{e}");
        }
        // One hybrid key advertised at a time, and never without an X25519 key.
        let e = refused(
            &[
                classic.clone(),
                (8, hybrid(&"c3".repeat(32))),
                (9, hybrid(HYBRID_SEED)),
            ],
            &[],
        );
        assert!(e.contains("more than one"), "{e}");
        let e = refused(&[(9, hybrid(HYBRID_SEED))], &[]);
        assert!(e.contains("no X25519 key"), "{e}");
        // Several accept-only hybrid keys are fine (a rotation), ids distinct across lists.
        KeyState::from_keys(
            &[classic.clone(), (9, hybrid(HYBRID_SEED))],
            &[
                (8, hybrid(&"c3".repeat(32))),
                (10, hybrid(&"d4".repeat(32))),
            ],
        )
        .unwrap();
        let e = refused(
            &[classic.clone(), (9, hybrid(HYBRID_SEED))],
            &[(9, hybrid(&"c3".repeat(32)))],
        );
        assert!(e.contains("Duplicate key_id 9"), "{e}");
        // The key file format of HPKE_KEYS reaches the same parser.
        let keys = crate::config::parse_hpke_keys(
            "HPKE_KEYS",
            &format!("7:{},9:{}", "a1".repeat(32), hybrid(HYBRID_SEED)),
        )
        .unwrap();
        assert_eq!(keys[1], (9, hybrid(HYBRID_SEED)));
        assert_eq!(
            KeyState::from_keys(&keys, &[]).unwrap().public_config_all(),
            classic_and_hybrid().public_config_all()
        );
    }

    #[tokio::test]
    async fn test_a_hybrid_request_opens_and_its_response_keys_follow_the_suite() {
        let state = classic_and_hybrid();
        let (request, enc, secret) = seal_hybrid(&state.public_config_all(), b"hello hybrid");
        let (plaintext, ctx) = opened(&state, request).unwrap();
        assert_eq!(plaintext, b"hello hybrid");
        assert_eq!(ctx.suite(), Suite::MlKem1024P384);
        assert_eq!(ctx.enc, enc);
        assert_eq!(
            &ctx.secret[..],
            &secret[..],
            "max(Nn, Nk) = 32 bytes exported"
        );
        // §6.2 with HKDF-SHA384 and a 32-byte nonce.
        let nonce = [0x42u8; 32];
        let (key, base_nonce) = ctx.derive_response_keys(&nonce).unwrap();
        let mut salt = enc.clone();
        salt.extend_from_slice(&nonce);
        let hkdf = Hkdf::<Sha384>::new(Some(&salt), &secret);
        let mut want_key = [0u8; 32];
        hkdf.expand(b"key", &mut want_key).unwrap();
        let mut want_nonce = [0u8; 12];
        hkdf.expand(b"nonce", &mut want_nonce).unwrap();
        let ResponseKey::Aes256(key) = &key else {
            panic!("not an AES-256-GCM key");
        };
        assert_eq!(*key, want_key);
        assert_eq!(base_nonce, want_nonce);
        // Debug shows the suite, never the exported secret.
        let shown = format!("{ctx:?}");
        assert_eq!(shown, "ResponseContext { suite: MlKem1024P384, .. }");
        assert!(!shown.contains(&hex::encode(&secret)));
        assert_eq!(
            format!("{:?}", ResponseKey::Aes256(want_key)),
            "ResponseKey::Aes256(..)"
        );
        assert!(ctx.derive_response_keys(&[0x42; 16]).is_err());
        assert!(ctx.derive_chunked_keys(&nonce).is_err());
    }

    /// Malformed hybrid requests: refused before any decapsulation when the header names
    /// nothing the gateway holds, and by the KEM when the encapsulated key is invalid. Every one
    /// is the same outer 400 to the relay.
    #[tokio::test]
    async fn test_malformed_hybrid_requests_are_refused() {
        let state = classic_and_hybrid();
        let (pinned, _, _) = seal_hybrid(&state.public_config_all(), b"x");
        let refused = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut request = pinned.clone();
            change(&mut request);
            let state = &state;
            async move {
                match opened(state, request) {
                    Err(e) => format!("{e:#}"),
                    Ok(_) => panic!("opened"),
                }
            }
        };
        // The hybrid suite to the classic key, and the classic suite to the hybrid key.
        assert_eq!(
            refused(&|r| r[0] = 7).await,
            "HPKE suite kem=0x0051 kdf=0x0002 aead=0x0002 is not the suite of key_id 7"
        );
        assert_eq!(
            refused(&|r| r[1..7].copy_from_slice(&[0, 0x20, 0, 1, 0, 1])).await,
            "HPKE suite kem=0x0020 kdf=0x0001 aead=0x0001 is not the suite of key_id 9"
        );
        // The hybrid KEM with another KDF or AEAD is no suite the gateway speaks.
        assert_eq!(
            refused(&|r| r[4] = 0x01).await,
            "Unsupported HPKE suite kem=0x0051 kdf=0x0001 aead=0x0002"
        );
        assert_eq!(
            refused(&|r| r[0] = 3).await,
            "Unknown key_id 3 (configured keys: [7, 9], accept-only: [])"
        );
        // An encapsulated key cut short (the request ends inside it).
        assert_eq!(
            refused(&|r| r.truncate(7 + 1664)).await,
            "Failed to read chunked request header: truncated: 1672 bytes needed, 1671 remain"
        );
        // The P-384 point: compressed, off the curve, all zero.
        let point = 7 + 1568;
        assert_eq!(
            refused(&|r| r[point] = 0x02).await,
            "Invalid encapsulated key"
        );
        assert_eq!(
            refused(&|r| r[point + 96] ^= 1).await,
            "HPKE setup_receiver failed: DecapError"
        );
        // The same X and Y under the hybrid SEC1 tags (0x06, 0x07): another encoding of the same
        // point is refused, so an accepted request has one encoding of its `enc` (its replay
        // identity is the hash of its bytes).
        for tag in [0x06u8, 0x07] {
            let other = refused(&|r| r[point] = tag).await;
            assert!(
                other == "Invalid encapsulated key"
                    || other == "HPKE setup_receiver failed: DecapError",
                "tag {tag:#04x}: {other}"
            );
        }
        let zero = refused(&|r| r[point..point + 97].fill(0)).await;
        assert!(
            zero == "Invalid encapsulated key" || zero == "HPKE setup_receiver failed: DecapError",
            "{zero}"
        );
        // A modified ML-KEM ciphertext: implicit rejection gives an unrelated secret, so the
        // request chunk does not open.
        assert_eq!(
            refused(&|r| r[7 + 100] ^= 1).await,
            "HPKE open failed: OpenError"
        );
        assert_eq!(
            refused(&|r| r[7] ^= 0x80).await,
            "HPKE open failed: OpenError"
        );
        // A flipped bit in the sealed chunk or the final tag.
        assert_eq!(
            refused(&|r| r[7 + 1665 + 3] ^= 1).await,
            "HPKE open failed: OpenError"
        );
        assert_eq!(
            refused(&|r| *r.last_mut().unwrap() ^= 1).await,
            "HPKE open failed: OpenError"
        );
        // A classic-length encapsulated key in a hybrid request is cut short too.
        assert!(state
            .setup_chunked_decapsulation(9, &pinned[..7], &pinned[7..39])
            .is_err());
    }

    /// A sender's view of one request to `state`'s key of `suite`: the header and `enc`, and
    /// `pieces` sealed in order under the request context (each `(plaintext, aad)`), returned
    /// separately so a test can arrange them on the wire.
    fn sealed_pieces(
        state: &KeyState,
        suite: Suite,
        pieces: &[(&[u8], &[u8])],
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        use hpke::OpModeS;
        let doc = state.public_config_all();
        let (key_id, pk) = match suite {
            Suite::X25519 => (doc[2], doc[5..37].to_vec()),
            Suite::MlKem1024P384 => {
                let entry = &doc[doc.len() - 1676..];
                (entry[2], entry[5..5 + 1665].to_vec())
            }
        };
        let hdr = [
            key_id,
            0,
            suite.kem_id() as u8,
            0,
            suite.kdf_id() as u8,
            0,
            suite.aead_id() as u8,
        ];
        let mut info = b"message/bhttp chunked request".to_vec();
        info.push(0);
        info.extend_from_slice(&hdr);
        fn run<A: hpke::aead::Aead, K: hpke::kdf::Kdf, M: Kem>(
            pk: &[u8],
            info: &[u8],
            pieces: &[(&[u8], &[u8])],
        ) -> (Vec<u8>, Vec<Vec<u8>>) {
            let pk = M::PublicKey::from_bytes(pk).unwrap();
            let (enc, mut ctx) = hpke::setup_sender::<A, K, M>(&OpModeS::Base, &pk, info).unwrap();
            let sealed = pieces
                .iter()
                .map(|(pt, aad)| ctx.seal(pt, aad).unwrap())
                .collect();
            (enc.to_bytes().to_vec(), sealed)
        }
        let (enc, sealed) = match suite {
            Suite::X25519 => run::<AesGcm128, HkdfSha256, X25519HkdfSha256>(&pk, &info, pieces),
            Suite::MlKem1024P384 => run::<AesGcm256, HkdfSha384, MlKem1024P384>(&pk, &info, pieces),
        };
        let mut head = hdr.to_vec();
        head.extend_from_slice(&enc);
        (head, sealed)
    }

    /// `head`, then each `(sealed, final)` as a non-final chunk (`varint(len) || sealed`) or the
    /// final chunk (`varint(0) || sealed`).
    fn frame(head: &[u8], chunks: &[(&[u8], bool)]) -> Vec<u8> {
        let mut out = head.to_vec();
        for (sealed, last) in chunks {
            let mut prefix = bytes::BytesMut::new();
            crate::chunked_stream::write_varint(
                &mut prefix,
                if *last { 0 } else { sealed.len() as u64 },
            );
            out.extend_from_slice(&prefix);
            out.extend_from_slice(sealed);
        }
        out
    }

    /// The chunked request profile's negative cases, on authenticated chunks of both suites:
    /// reordered and duplicated chunks, a request cut before its final chunk, a chunk after the
    /// final one, an empty non-final chunk, the final chunk under the wrong AAD (and a non-final
    /// one under the final AAD). Each is refused, and nothing of the request is returned.
    #[tokio::test]
    async fn test_the_request_framing_negatives_in_both_suites() {
        let state = classic_and_hybrid();
        for suite in Suite::ALL {
            let (head, c) = sealed_pieces(
                &state,
                suite,
                &[
                    (b"one ", b""),
                    (b"two ", b""),
                    (b"three", b""),
                    (b"", b"final"),
                ],
            );
            // The intact request in four chunks opens.
            let intact = frame(
                &head,
                &[
                    (&c[0], false),
                    (&c[1], false),
                    (&c[2], false),
                    (&c[3], true),
                ],
            );
            let (plaintext, ctx) = opened(&state, intact.clone()).unwrap();
            assert_eq!(plaintext, b"one two three");
            assert_eq!(ctx.suite(), suite);
            let refused = |wire: Vec<u8>, what: &'static str| {
                let state = &state;
                async move {
                    match opened(state, wire) {
                        Err(e) => format!("{e:#}"),
                        Ok((p, _)) => panic!("{suite:?} {what}: opened to {p:?}"),
                    }
                }
            };
            let open_error = "HPKE open failed: OpenError";
            assert_eq!(
                refused(
                    frame(
                        &head,
                        &[
                            (&c[1], false),
                            (&c[0], false),
                            (&c[2], false),
                            (&c[3], true)
                        ]
                    ),
                    "reordered"
                )
                .await,
                open_error
            );
            assert_eq!(
                refused(
                    frame(
                        &head,
                        &[
                            (&c[0], false),
                            (&c[0], false),
                            (&c[2], false),
                            (&c[3], true)
                        ]
                    ),
                    "duplicated"
                )
                .await,
                open_error
            );
            // Cut before the final chunk: after a whole non-final chunk, and inside one.
            let cut = frame(&head, &[(&c[0], false), (&c[1], false), (&c[2], false)]);
            assert!(refused(cut.clone(), "no final chunk")
                .await
                .contains("Truncated varint"));
            assert!(refused(cut[..cut.len() - 5].to_vec(), "cut in a chunk")
                .await
                .contains("truncated:"));
            // A chunk after the final one: the final chunk runs to the end, so it no longer opens.
            let mut after = intact.clone();
            after.extend_from_slice(&frame(&[], &[(&c[2], false)]));
            assert_eq!(
                refused(after, "chunk after the final one").await,
                open_error
            );
            // A second final chunk.
            let (head2, d) = sealed_pieces(
                &state,
                suite,
                &[(b"x", b""), (b"", b"final"), (b"", b"final")],
            );
            assert_eq!(
                refused(
                    frame(&head2, &[(&d[0], false), (&d[1], true), (&d[2], true)]),
                    "two final chunks"
                )
                .await,
                open_error
            );
            // An empty non-final chunk (authenticated, then refused for being empty).
            let (head3, e) = sealed_pieces(&state, suite, &[(b"", b""), (b"", b"final")]);
            assert_eq!(
                refused(
                    frame(&head3, &[(&e[0], false), (&e[1], true)]),
                    "empty non-final chunk"
                )
                .await,
                "Non-final chunk must not be empty"
            );
            // The final chunk sealed without the final AAD, and a non-final one with it.
            let (head4, f) = sealed_pieces(&state, suite, &[(b"x", b""), (b"", b"")]);
            assert_eq!(
                refused(
                    frame(&head4, &[(&f[0], false), (&f[1], true)]),
                    "final chunk, empty AAD"
                )
                .await,
                open_error
            );
            let (head5, g) = sealed_pieces(&state, suite, &[(b"x", b"final"), (b"", b"final")]);
            assert_eq!(
                refused(
                    frame(&head5, &[(&g[0], false), (&g[1], true)]),
                    "non-final chunk, final AAD"
                )
                .await,
                open_error
            );
            // An empty request is the final chunk alone.
            let (head6, h) = sealed_pieces(&state, suite, &[(b"", b"final")]);
            let (empty, _) = opened(&state, frame(&head6, &[(&h[0], true)])).unwrap();
            assert!(empty.is_empty());
        }
    }

    /// A hybrid request's replay identity is the SHA-256 of its bytes (`hdr`, the 1665-byte
    /// `enc` and every chunk), as for a classic one (`ohttp_chunked`).
    #[test]
    fn test_the_replay_identity_of_a_hybrid_request_is_the_hash_of_its_bytes() {
        use sha2::Digest;
        let state = classic_and_hybrid();
        let (head, c) = sealed_pieces(
            &state,
            Suite::MlKem1024P384,
            &[(b"x", b""), (b"", b"final")],
        );
        let request = frame(&head, &[(&c[0], false), (&c[1], true)]);
        let opened = crate::ohttp_chunked::open_chunked_request(&request, &state).unwrap();
        let hash: [u8; 32] = Sha256::digest(&request).into();
        assert_eq!(opened.replay_id, hash);
        assert_eq!(opened.plaintext, b"x");
    }

    #[test]
    fn test_keygen_writes_a_fresh_seed_and_prints_only_its_fingerprint() {
        struct Fixed([u8; 32]);
        impl rand::TryRng for Fixed {
            type Error = std::convert::Infallible;
            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                unimplemented!()
            }
            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                unimplemented!()
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Self::Error> {
                dest.copy_from_slice(&self.0);
                Ok(())
            }
        }
        impl TryCryptoRng for Fixed {}
        let dir = std::env::temp_dir().join(format!("zodl-ohttp-keygen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("seed");
        let fingerprint = keygen_to_file(&out, &[], &mut Fixed([0xb2; 32])).unwrap();
        let written = std::fs::read_to_string(&out).unwrap();
        assert_eq!(written, format!("{HYBRID_SEED}\n"));
        let public_key = hybrid_public_key(&[0xb2; 32]).unwrap();
        assert_eq!(fingerprint, public_key_fingerprint(&public_key));
        assert_eq!(fingerprint.len(), 16);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Never overwrites, and never writes a seed already in use: neither another hybrid
        // seed nor an X25519 private key of the existing files.
        assert!(keygen_to_file(&out, &[], &mut Fixed([0xc3; 32])).is_err());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), written);
        let existing = key_secrets_in(&format!(
            "7:{},9:{}\n",
            "a1".repeat(32),
            hybrid(HYBRID_SEED)
        ))
        .unwrap();
        assert_eq!(existing.len(), 2);
        let other = dir.join("other");
        for reused in [[0xb2; 32], [0xa1; 32]] {
            let e = keygen_to_file(&other, &existing, &mut Fixed(reused)).unwrap_err();
            assert!(e.to_string().contains("equals an existing key"), "{e}");
            assert!(!other.exists());
        }
        // A malformed existing file is an error, never skipped; the message names no key.
        for bad in [
            format!("7:{}", "a1".repeat(31)),
            format!("x:{}", "a1".repeat(32)),
            format!("7:mlkem768-x25519:{HYBRID_SEED}"),
            "7".to_string(),
            format!("7:{},garbage", "a1".repeat(32)),
        ] {
            let e = key_secrets_in(&bad).unwrap_err().to_string();
            assert!(!e.contains("a1a1") && !e.contains(HYBRID_SEED), "{e}");
        }
        assert!(key_secrets_in("\n\n").unwrap().is_empty());
        // A failing random source writes nothing.
        #[derive(Debug)]
        struct NoEntropy;
        impl std::fmt::Display for NoEntropy {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("no entropy")
            }
        }
        impl std::error::Error for NoEntropy {}
        struct Broken;
        impl rand::TryRng for Broken {
            type Error = NoEntropy;
            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                Err(NoEntropy)
            }
            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                Err(NoEntropy)
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> std::result::Result<(), Self::Error> {
                Err(NoEntropy)
            }
        }
        impl TryCryptoRng for Broken {}
        let e = keygen_to_file(&other, &[], &mut Broken).unwrap_err();
        assert!(e.to_string().contains("random source failed"), "{e}");
        assert!(!other.exists());
        // No temporary file is left behind, after success or failure.
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // The written file is a key the gateway loads.
        let state =
            KeyState::from_keys(&[(7, "a1".repeat(32)), (9, hybrid(written.trim()))], &[]).unwrap();
        assert_eq!(
            state.public_config_all(),
            classic_and_hybrid().public_config_all()
        );
        // `--existing` files go through the same strict reader.
        let keys_file = dir.join("keys");
        std::fs::write(&keys_file, format!("9:{}\n", hybrid(HYBRID_SEED))).unwrap();
        let bad_file = dir.join("bad");
        std::fs::write(&bad_file, "9:not-a-key\n").unwrap();
        assert_eq!(
            read_secret_file(&keys_file).unwrap().as_str(),
            format!("9:{}\n", hybrid(HYBRID_SEED))
        );
        for (existing, code) in [(&keys_file, 0), (&bad_file, 1)] {
            let target = dir.join(format!("with-existing-{code}"));
            assert_eq!(
                keygen_command(&[
                    "gw".into(),
                    "keygen".into(),
                    "--kem".into(),
                    "mlkem1024-p384".into(),
                    "--out".into(),
                    target.to_string_lossy().into_owned(),
                    "--existing".into(),
                    existing.to_string_lossy().into_owned(),
                ]),
                Some(code)
            );
            assert_eq!(target.exists(), code == 0);
        }
        // The command line: anything but `keygen` is not this command.
        assert_eq!(
            keygen_command(&["gw".into(), "--check-config".into()]),
            None
        );
        assert_eq!(keygen_command(&["gw".into(), "keygen".into()]), Some(2));
        assert_eq!(
            keygen_command(&[
                "gw".into(),
                "keygen".into(),
                "--kem".into(),
                "x25519".into(),
                "--out".into(),
                "x".into()
            ]),
            Some(2)
        );
        let via_command = dir.join("via-command");
        assert_eq!(
            keygen_command(&[
                "gw".into(),
                "keygen".into(),
                "--kem".into(),
                "mlkem1024-p384".into(),
                "--out".into(),
                via_command.to_string_lossy().into_owned(),
            ]),
            Some(0)
        );
        assert_eq!(
            std::fs::read_to_string(&via_command).unwrap().trim().len(),
            64
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One hybrid seed under two key ids, or equal to an X25519 private key, is refused,
    /// advertised or accept-only; the message names the ids, never the secret.
    #[test]
    fn test_a_hybrid_seed_is_never_held_twice() {
        let classic = (7u8, "a1".repeat(32));
        let refused = |keys: &[(u8, String)], accept: &[(u8, String)]| match KeyState::from_keys(
            keys, accept,
        ) {
            Err(e) => format!("{e:#}"),
            Ok(_) => panic!("accepted"),
        };
        let e = refused(
            &[classic.clone(), (9, hybrid(HYBRID_SEED))],
            &[(10, hybrid(HYBRID_SEED))],
        );
        assert!(e.contains("key_id 9 and key_id 10"), "{e}");
        assert!(!e.contains(HYBRID_SEED), "{e}");
        let e = refused(
            std::slice::from_ref(&classic),
            &[
                (8, hybrid(&"c3".repeat(32))),
                (10, hybrid(&"c3".repeat(32))),
            ],
        );
        assert!(e.contains("same secret"), "{e}");
        // A seed equal to an X25519 private key.
        let e = refused(&[classic.clone(), (9, hybrid(&"a1".repeat(32)))], &[]);
        assert!(e.contains("key_id 7 and key_id 9"), "{e}");
        // Distinct seeds are fine.
        KeyState::from_keys(
            &[classic.clone(), (9, hybrid(HYBRID_SEED))],
            &[(10, hybrid(&"c3".repeat(32)))],
        )
        .unwrap();
    }

    #[test]
    fn test_fingerprint_follows_the_key_document() {
        let key1_hex = "0000000000000000000000000000000000000000000000000000000000000001";
        let key2_hex = "0000000000000000000000000000000000000000000000000000000000000002";
        let mk = |keys: Vec<(u8, String)>| {
            let mut config = test_config();
            config.hpke_keys = keys;
            KeyState::new(&config).unwrap()
        };
        let a = mk(vec![(0, key1_hex.to_string()), (1, key2_hex.to_string())]);
        let b = mk(vec![(0, key1_hex.to_string()), (1, key2_hex.to_string())]);
        assert_eq!(a.fingerprint().len(), 16);
        assert_eq!(
            a.fingerprint(),
            b.fingerprint(),
            "same keys, same fingerprint"
        );
        // Another key, another key id, or another order: a client would get a different document.
        assert_ne!(
            a.fingerprint(),
            mk(vec![(0, key1_hex.to_string())]).fingerprint()
        );
        assert_ne!(
            a.fingerprint(),
            mk(vec![(1, key1_hex.to_string()), (0, key2_hex.to_string())]).fingerprint()
        );
        assert_ne!(
            a.fingerprint(),
            mk(vec![(1, key2_hex.to_string()), (0, key1_hex.to_string())]).fingerprint()
        );
        {
            use sha2::Digest;
            assert_eq!(
                a.fingerprint(),
                hex::encode(&Sha256::digest(a.public_config())[..8])
            );
        }
    }

    #[test]
    fn test_multi_key_config() {
        let key1_hex = "0000000000000000000000000000000000000000000000000000000000000001";
        let key2_hex = "0000000000000000000000000000000000000000000000000000000000000002";

        let config = Config {
            port: 8080,
            lwd_addr: "".to_string(),
            mode: "ohttp".to_string(),
            relay_secrets: vec![],
            hpke_private_key: None,
            hpke_key_id: 1,
            hpke_keys: vec![(0, key1_hex.to_string()), (1, key2_hex.to_string())],
            lwd_timeout_secs: 80,
            long_poll_max_initial_silence_secs: 25,
            long_poll_idle_secs: 3,
            sse_keepalive_secs: 20,
            redis_url: "".to_string(),
            redis_security_url: "".to_string(),
            backends: std::collections::HashMap::new(),
            backend_headers: std::collections::HashMap::new(),
            backends_policy: std::collections::HashMap::new(),
            backends_policy_default_allow: false,
            backends_require_pq: Default::default(),
            max_inflight_lwd: 128,
            max_inflight_lwd_heavy: 32,
            lwd_heavy_block_range: 100,
            redis_op_timeout_ms: 250,
            max_cache_get_concurrency: 64,
            max_large_response_concurrency: 2,
            large_response_threshold: 8 * 1024 * 1024,
            max_upstream_response_bytes: 64 * 1024 * 1024,
            max_inflight_upstream: 256,
            max_inflight_per_backend: 64,
            max_block_range: 1000,
            allow_unauthenticated_relay: false,
            proxy_allow_suffixes: vec![],
            network: "testnet".to_string(),
            log_outer_header_names: false,
            gateway_hosts: vec![],
            configs_signing_seed: None,
            relay_weights_file: None,
            chunk_size: 16384,
            chunk_flush_ms: 50,
            flexa_publishable_key: None,
            flexa_alias: None,
            near_alias: None,
            coinbase: Default::default(),
            dynamic_hosts: Default::default(),
            host_list: Default::default(),
            third_party_query_rules: Default::default(),
            relay_secret_on_key_config: crate::config::RelaySecretOnKeyConfig::Off,
            lwd_permit_wait_ms: 2000,
            lwd_permit_max_waiters: 0,
        };

        let state = KeyState::new(&config).unwrap();
        assert_eq!(state.keys.len(), 2);
        assert_eq!(state.keys[0].key_id, 0);
        assert_eq!(state.keys[1].key_id, 1);
        assert_eq!(state.key_id(), 0); // First key is preferred

        // public_config should contain both keys (2 × 43 bytes = 86 bytes)
        let doc = state.public_config();
        assert_eq!(doc.len(), 2 * 43);

        // First key config length prefix (2 bytes)
        let len1 = u16::from_be_bytes([doc[0], doc[1]]);
        assert_eq!(len1, 41);
        // First key ID
        assert_eq!(doc[2], 0);

        // Second key config starts at byte 43
        let len2 = u16::from_be_bytes([doc[43], doc[44]]);
        assert_eq!(len2, 41);
        // Second key ID
        assert_eq!(doc[45], 1);
    }

    #[test]
    fn test_decapsulate_with_second_key() {
        // The chunked decapsulation looks the request's key id up in the whole ring, not just
        // the preferred key; an id outside the ring is the "Unknown key_id" error.
        let key1_hex = "a000000000000000000000000000000000000000000000000000000000000001";
        let key2_hex = "b000000000000000000000000000000000000000000000000000000000000002";

        let config = Config {
            port: 8080,
            lwd_addr: "".to_string(),
            mode: "ohttp".to_string(),
            relay_secrets: vec![],
            hpke_private_key: None,
            hpke_key_id: 1,
            hpke_keys: vec![(5, key1_hex.to_string()), (10, key2_hex.to_string())],
            lwd_timeout_secs: 80,
            long_poll_max_initial_silence_secs: 25,
            long_poll_idle_secs: 3,
            sse_keepalive_secs: 20,
            redis_url: "".to_string(),
            redis_security_url: "".to_string(),
            backends: std::collections::HashMap::new(),
            backend_headers: std::collections::HashMap::new(),
            backends_policy: std::collections::HashMap::new(),
            backends_policy_default_allow: false,
            backends_require_pq: Default::default(),
            max_inflight_lwd: 128,
            max_inflight_lwd_heavy: 32,
            lwd_heavy_block_range: 100,
            redis_op_timeout_ms: 250,
            max_cache_get_concurrency: 64,
            max_large_response_concurrency: 2,
            large_response_threshold: 8 * 1024 * 1024,
            max_upstream_response_bytes: 64 * 1024 * 1024,
            max_inflight_upstream: 256,
            max_inflight_per_backend: 64,
            max_block_range: 1000,
            allow_unauthenticated_relay: false,
            proxy_allow_suffixes: vec![],
            network: "testnet".to_string(),
            log_outer_header_names: false,
            gateway_hosts: vec![],
            configs_signing_seed: None,
            relay_weights_file: None,
            chunk_size: 16384,
            chunk_flush_ms: 50,
            flexa_publishable_key: None,
            flexa_alias: None,
            near_alias: None,
            coinbase: Default::default(),
            dynamic_hosts: Default::default(),
            host_list: Default::default(),
            third_party_query_rules: Default::default(),
            relay_secret_on_key_config: crate::config::RelaySecretOnKeyConfig::Off,
            lwd_permit_wait_ms: 2000,
            lwd_permit_max_waiters: 0,
        };

        let state = KeyState::new(&config).unwrap();

        let hdr = [10, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01]; // key_id=10, rest is KEM/KDF/AEAD
        let enc = vec![0u8; 32]; // Not a usable encapsulated key, but the key lookup happens first.
        if let Err(e) = state.setup_chunked_decapsulation(10, &hdr, &enc) {
            assert!(!e.to_string().contains("Unknown key_id"), "{e}");
        }
        let unknown = state
            .setup_chunked_decapsulation(99, &[99, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01], &enc)
            .err()
            .expect("an unknown key id is refused");
        assert!(unknown.to_string().contains("Unknown key_id"), "{unknown}");
    }
}

#[test]
fn test_duplicate_key_ids_rejected() {
    let key1_hex = "a000000000000000000000000000000000000000000000000000000000000001";
    let config = Config {
        port: 8080,
        lwd_addr: "".to_string(),
        mode: "ohttp".to_string(),
        relay_secrets: vec![],
        hpke_private_key: None,
        hpke_key_id: 1,
        hpke_keys: vec![(5, key1_hex.to_string()), (5, key1_hex.to_string())],
        lwd_timeout_secs: 80,
        long_poll_max_initial_silence_secs: 25,
        long_poll_idle_secs: 3,
        sse_keepalive_secs: 20,
        redis_url: "".to_string(),
        redis_security_url: "".to_string(),
        backends: std::collections::HashMap::new(),
        backend_headers: std::collections::HashMap::new(),
        backends_policy: std::collections::HashMap::new(),
        backends_policy_default_allow: false,
        backends_require_pq: Default::default(),
        max_inflight_lwd: 128,
        max_inflight_lwd_heavy: 32,
        lwd_heavy_block_range: 100,
        redis_op_timeout_ms: 250,
        max_cache_get_concurrency: 64,
        max_large_response_concurrency: 2,
        large_response_threshold: 8 * 1024 * 1024,
        max_upstream_response_bytes: 64 * 1024 * 1024,
        max_inflight_upstream: 256,
        max_inflight_per_backend: 64,
        max_block_range: 1000,
        allow_unauthenticated_relay: false,
        proxy_allow_suffixes: vec![],
        network: "testnet".to_string(),
        log_outer_header_names: false,
        gateway_hosts: vec![],
        configs_signing_seed: None,
        relay_weights_file: None,
        chunk_size: 16384,
        chunk_flush_ms: 50,
        flexa_publishable_key: None,
        flexa_alias: None,
        near_alias: None,
        coinbase: Default::default(),
        dynamic_hosts: Default::default(),
        host_list: Default::default(),
        third_party_query_rules: Default::default(),
        relay_secret_on_key_config: crate::config::RelaySecretOnKeyConfig::Off,
        lwd_permit_wait_ms: 2000,
        lwd_permit_max_waiters: 0,
    };

    let result = KeyState::new(&config);
    assert!(result.is_err());
    let err_msg = format!("{:?}", result.err().unwrap());
    assert!(err_msg.contains("Duplicate key_id"));
}
