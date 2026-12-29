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

//! The hybrid suite (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM) against the published
//! known-answer vectors in `tests/vectors/hpke-pq-mlkem1024-p384.json`: the reference vectors
//! of the hpke-pq drafts' repository at the commit the `hpke` crate's own tests use (which is
//! draft-ietf-hpke-pq-05 Appendix A.6), and draft-ietf-hpke-pq-04 Appendix A.6. Both are checked
//! against the drafts' texts themselves in `tests/draft_text.rs`.
//!
//! Each vector is checked on both sides: the key pair derived from `ikmR`, the stored seed's
//! public key, the encapsulation from `ikmE` (through this crate's own sealing too), the shared
//! secret, the key schedule (computed here independently of the `hpke` crate from the shared
//! secret: `key`, `base_nonce`, `exporter_secret`, every nonce, encryption and export), and the
//! decapsulation.
//!
//! As in the drafts, `info` and every `pt` are hex of ASCII hex text (the vectors' authors
//! encoded the strings twice): `info` decodes to the 40 characters `4f6465206f6e2061204772...`,
//! so a ciphertext is 16 bytes longer than twice the length of the sentence it carries.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zodl_ohttp_client::{
    encapsulate_chunked_request_for_with_rng, prepare_chunked_request_for_with_rng, PqFloor, Suite,
    SuiteKeyConfig,
};

const VECTORS: &str = include_str!("vectors/hpke-pq-mlkem1024-p384.json");

#[derive(serde::Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Vector {
    name: String,
    mode: u8,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    info: String,
    #[serde(rename = "ikmR")]
    ikm_r: String,
    #[serde(rename = "ikmE")]
    ikm_e: String,
    #[serde(rename = "skRm")]
    sk_rm: String,
    #[serde(rename = "pkRm")]
    pk_rm: String,
    enc: String,
    shared_secret: String,
    key: String,
    base_nonce: String,
    exporter_secret: String,
    encryptions: Vec<Encryption>,
    exports: Vec<Export>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Encryption {
    aad: String,
    pt: String,
    nonce: String,
    ct: String,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Export {
    exporter_context: String,
    #[serde(rename = "L")]
    len: usize,
    exported_value: String,
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn vectors() -> Vec<Vector> {
    let file: File = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(file.vectors.len(), 2);
    for v in &file.vectors {
        assert_eq!(
            (v.mode, v.kem_id, v.kdf_id, v.aead_id),
            (0, 0x0051, 0x0002, 0x0002),
            "{}",
            v.name
        );
    }
    file.vectors
}

/// An RNG that yields `bytes` in order, and then fails the test.
struct Fixed(Vec<u8>);

impl TryRng for Fixed {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!("hpke reads bytes")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!("hpke reads bytes")
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        assert!(dest.len() <= self.0.len(), "the fixed RNG ran dry");
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

/// The same bytes, passed through the RNG parameter of this crate's API.
struct FixedCore(Vec<u8>);

impl rand_core::TryRng for FixedCore {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!("the sender reads bytes")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!("the sender reads bytes")
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        assert!(dest.len() <= self.0.len(), "the fixed RNG ran dry");
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedCore {}

#[test]
fn the_key_pair_and_the_stored_seed_give_the_published_public_key() {
    for v in vectors() {
        let (sk, pk) = MlKem1024P384::derive_keypair(&h(&v.ikm_r));
        assert_eq!(hex::encode(sk.to_bytes()), v.sk_rm, "{}", v.name);
        assert_eq!(hex::encode(pk.to_bytes()), v.pk_rm, "{}", v.name);
        // What the gateway stores is the 32-byte seed: its public key is the published one.
        let stored = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&h(&v.sk_rm)).unwrap();
        assert_eq!(
            hex::encode(MlKem1024P384::sk_to_pk(&stored).to_bytes()),
            v.pk_rm,
            "{}",
            v.name
        );
    }
}

#[test]
fn the_sender_reproduces_every_vector() {
    for v in vectors() {
        let pk = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&h(&v.pk_rm)).unwrap();
        let mut rng = Fixed(h(&v.ikm_e));
        let (enc, mut ctx) = hpke::setup_sender_with_rng::<AesGcm256, HkdfSha384, MlKem1024P384>(
            &OpModeS::Base,
            &pk,
            &h(&v.info),
            &mut rng,
        )
        .unwrap();
        assert!(rng.0.is_empty(), "{}: the whole ikmE is used", v.name);
        assert_eq!(hex::encode(enc.to_bytes()), v.enc, "{}", v.name);
        for (i, e) in v.encryptions.iter().enumerate() {
            let ct = ctx.seal(&h(&e.pt), &h(&e.aad)).unwrap();
            assert_eq!(hex::encode(ct), e.ct, "{} encryption {i}", v.name);
        }
        for e in &v.exports {
            let mut out = vec![0u8; e.len];
            ctx.export(&h(&e.exporter_context), &mut out).unwrap();
            assert_eq!(hex::encode(out), e.exported_value, "{}", v.name);
        }
    }
}

#[test]
fn the_receiver_reproduces_every_vector() {
    for v in vectors() {
        let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&h(&v.sk_rm)).unwrap();
        let enc = <MlKem1024P384 as Kem>::EncappedKey::from_bytes(&h(&v.enc)).unwrap();
        let mut ctx = hpke::setup_receiver::<AesGcm256, HkdfSha384, MlKem1024P384>(
            &OpModeR::Base,
            &sk,
            &enc,
            &h(&v.info),
        )
        .unwrap();
        for (i, e) in v.encryptions.iter().enumerate() {
            let pt = ctx.open(&h(&e.ct), &h(&e.aad)).unwrap();
            assert_eq!(hex::encode(pt), e.pt, "{} encryption {i}", v.name);
        }
        for e in &v.exports {
            let mut out = vec![0u8; e.len];
            ctx.export(&h(&e.exporter_context), &mut out).unwrap();
            assert_eq!(hex::encode(out), e.exported_value, "{}", v.name);
        }
    }
}

/// This crate's own sealing of a chunked request draws `ikmE` exactly as the vectors do: the
/// encapsulated key in the request is the vector's `enc`, inline and prepared ahead.
#[test]
fn this_crate_encapsulates_as_the_vectors_do() {
    for v in vectors() {
        let pk = h(&v.pk_rm);
        let mut entry = vec![7u8];
        entry.extend_from_slice(&0x0051u16.to_be_bytes());
        entry.extend_from_slice(&pk);
        entry.extend_from_slice(&[0, 4, 0, 2, 0, 2]);
        let mut document = (entry.len() as u16).to_be_bytes().to_vec();
        document.extend_from_slice(&entry);
        let config = SuiteKeyConfig::select(&document, PqFloor::Pq1).unwrap();
        assert_eq!(config.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);
        let mut rng = FixedCore(h(&v.ikm_e));
        let (sealed, _) =
            encapsulate_chunked_request_for_with_rng(&config, b"request", &mut rng).unwrap();
        assert!(rng.0.is_empty(), "{}", v.name);
        assert_eq!(sealed[..7], [7, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);
        assert_eq!(hex::encode(&sealed[7..7 + 1665]), v.enc, "{}", v.name);

        // Prepared ahead of the request, from the same draws: the same bytes.
        let mut rng = FixedCore(h(&v.ikm_e));
        let prepared = prepare_chunked_request_for_with_rng(&config, &mut rng).unwrap();
        assert!(rng.0.is_empty(), "{}", v.name);
        assert_eq!(prepared.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);
        assert_eq!(prepared.key_id(), 7);
        let (prepared_sealed, _) = prepared.seal_unchecked(b"request").unwrap();
        assert_eq!(prepared_sealed, sealed, "{}", v.name);
    }
}

/// The -04 vector is one of its own: other inputs, other outputs.
#[test]
fn the_draft_04_vector_is_not_the_repository_vector() {
    let all = vectors();
    let by_name = |name: &str| {
        all.iter()
            .find(|v| v.name == name)
            .unwrap_or_else(|| panic!("no vector {name}"))
            .clone()
    };
    let repository = by_name("hpke-pq-6433c8f");
    let draft_04 = by_name("draft-ietf-hpke-pq-04-A.6");
    assert_ne!(draft_04.ikm_r, repository.ikm_r);
    assert_eq!(h(&draft_04.pk_rm).len(), 1665);
}

/// The shared secret of every vector, through the KEM alone: encapsulation from `ikmE` and
/// decapsulation with the stored seed both give it.
#[test]
fn the_kem_gives_the_published_shared_secret() {
    for v in vectors() {
        let pk = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&h(&v.pk_rm)).unwrap();
        let (ss, enc) = MlKem1024P384::encap_with_rng(&pk, None, &mut Fixed(h(&v.ikm_e))).unwrap();
        assert_eq!(hex::encode(enc.to_bytes()), v.enc, "{}", v.name);
        assert_eq!(hex::encode(ss.0), v.shared_secret, "{}", v.name);
        let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&h(&v.sk_rm)).unwrap();
        let ss = MlKem1024P384::decap(&sk, None, &enc).unwrap();
        assert_eq!(hex::encode(ss.0), v.shared_secret, "{}", v.name);
    }
}

/// RFC 9180 §5.1 (base mode) and §4 labelled HKDF over SHA-384, written here from the RFC
/// without the `hpke` crate: what the crate's key schedule must compute.
mod key_schedule {
    use hkdf::Hkdf;
    use sha2::Sha384;

    fn suite_id() -> Vec<u8> {
        [&b"HPKE"[..], &0x0051u16.to_be_bytes(), &[0, 2], &[0, 2]].concat()
    }

    pub fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
        let ikm = [&b"HPKE-v1"[..], &suite_id(), label, ikm].concat();
        Hkdf::<Sha384>::extract(Some(salt), &ikm).0.to_vec()
    }

    pub fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let info = [
            &(len as u16).to_be_bytes()[..],
            b"HPKE-v1",
            &suite_id(),
            label,
            info,
        ]
        .concat();
        let mut out = vec![0u8; len];
        Hkdf::<Sha384>::from_prk(prk)
            .unwrap()
            .expand(&info, &mut out)
            .unwrap();
        out
    }

    /// `(key, base_nonce, exporter_secret)` of base mode for `shared_secret` and `info`.
    pub fn base(shared_secret: &[u8], info: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(b"", b"info_hash", info);
        let context = [&[0u8][..], &psk_id_hash, &info_hash].concat();
        let secret = labeled_extract(shared_secret, b"secret", b"");
        (
            labeled_expand(&secret, b"key", &context, 32),
            labeled_expand(&secret, b"base_nonce", &context, 12),
            labeled_expand(&secret, b"exp", &context, 48),
        )
    }

    /// AES-256-GCM of `pt` under `key`, `nonce` and `aad`.
    pub fn seal(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                &aes_gcm::Nonce::try_from(nonce).unwrap(),
                Payload { msg: pt, aad },
            )
            .unwrap()
    }
}

#[test]
fn an_independent_key_schedule_gives_every_published_value() {
    for v in vectors() {
        let (key, base_nonce, exporter_secret) =
            key_schedule::base(&h(&v.shared_secret), &h(&v.info));
        assert_eq!(hex::encode(&key), v.key, "{}", v.name);
        assert_eq!(hex::encode(&base_nonce), v.base_nonce, "{}", v.name);
        assert_eq!(
            hex::encode(&exporter_secret),
            v.exporter_secret,
            "{}",
            v.name
        );
        for (seq, e) in v.encryptions.iter().enumerate() {
            let mut nonce = base_nonce.clone();
            for (n, s) in nonce[4..].iter_mut().zip((seq as u64).to_be_bytes()) {
                *n ^= s;
            }
            assert_eq!(hex::encode(&nonce), e.nonce, "{} nonce {seq}", v.name);
            let ct = key_schedule::seal(&key, &nonce, &h(&e.aad), &h(&e.pt));
            assert_eq!(hex::encode(ct), e.ct, "{} encryption {seq}", v.name);
        }
        for e in &v.exports {
            let exported = key_schedule::labeled_expand(
                &exporter_secret,
                b"sec",
                &h(&e.exporter_context),
                e.len,
            );
            assert_eq!(hex::encode(exported), e.exported_value, "{}", v.name);
        }
    }
}

/// This crate's sealing of a chunked request, recomputed without the `hpke` crate: from the
/// vector's shared secret (same `ikmE`, same key) and the request's own `info`
/// (`"message/bhttp chunked request" || 0 || hdr`), the independent key schedule gives the
/// sealed chunk and the sealed final chunk byte for byte.
#[test]
fn this_crate_seals_a_request_under_the_independent_key_schedule() {
    for v in vectors() {
        let mut entry = vec![7u8];
        entry.extend_from_slice(&0x0051u16.to_be_bytes());
        entry.extend_from_slice(&h(&v.pk_rm));
        entry.extend_from_slice(&[0, 4, 0, 2, 0, 2]);
        let mut document = (entry.len() as u16).to_be_bytes().to_vec();
        document.extend_from_slice(&entry);
        let config = SuiteKeyConfig::select(&document, PqFloor::Pq1).unwrap();
        let (sealed, _) = encapsulate_chunked_request_for_with_rng(
            &config,
            b"request",
            &mut FixedCore(h(&v.ikm_e)),
        )
        .unwrap();
        let hdr = &sealed[..7];
        let info = [&b"message/bhttp chunked request\0"[..], hdr].concat();
        let (key, base_nonce, _) = key_schedule::base(&h(&v.shared_secret), &info);
        let chunk = key_schedule::seal(&key, &base_nonce, b"", b"request");
        let mut final_nonce = base_nonce.clone();
        final_nonce[11] ^= 1;
        let final_chunk = key_schedule::seal(&key, &final_nonce, b"final", b"");
        let mut want = hdr.to_vec();
        want.extend_from_slice(&h(&v.enc));
        want.push(chunk.len() as u8);
        want.extend_from_slice(&chunk);
        want.push(0);
        want.extend_from_slice(&final_chunk);
        assert_eq!(hex::encode(&sealed), hex::encode(&want), "{}", v.name);
    }
}
