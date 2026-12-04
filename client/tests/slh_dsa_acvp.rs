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

//! The SLH-DSA-SHA2-256s known-answer tests of NIST's ACVP vectors
//! (`docs/vectors/slh-dsa-sha2-256s-acvp.json`, extracted by `scripts/extract-slh-dsa-acvp.py`;
//! provenance in `docs/pq-pins.md`), against the crate the client verifies with (`slh-dsa`) and a
//! second implementation (`fips205`): key generation from the three seeds, deterministic and
//! hedged pure signing with a context, and verification, valid and invalid signatures.

use fips205::slh_dsa_sha2_256s as f205;
use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
use serde_json::Value;
use slh_dsa::Sha2_256s;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/vectors/slh-dsa-sha2-256s-acvp.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes(test: &Value, field: &str) -> Vec<u8> {
    hex::decode(test[field].as_str().unwrap()).unwrap()
}

/// A random source that hands out a fixed value; `fips205` takes the hedged randomness from it.
struct Fixed(Vec<u8>);

impl rand_core_06::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.0[..dest.len()]);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core_06::CryptoRng for Fixed {}

#[test]
fn the_source_and_the_counts_are_the_pinned_ones() {
    use sha2::Digest as _;
    // The extract pinned in docs/pq-pins.md (scripts/check-slh-dsa-acvp.sh re-extracts it).
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/vectors/slh-dsa-sha2-256s-acvp.json"
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(std::fs::read(path).unwrap())),
        "0b13f16ca037e26d2f028aa2601a55447351c0ded9258eba3f753c4b24063ed0"
    );
    let v = vectors();
    assert_eq!(v["commit"], "c719d09ba78c58c8a2083f0967c23fafb2e088bc");
    assert_eq!(v["keyGen"].as_array().unwrap().len(), 10);
    assert_eq!(v["sigGen"].as_array().unwrap().len(), 9);
    assert_eq!(v["sigVer"].as_array().unwrap().len(), 14);
}

#[test]
fn key_generation_matches_the_nist_vectors() {
    for t in vectors()["keyGen"].as_array().unwrap() {
        let sk = slh_dsa::SigningKey::<Sha2_256s>::slh_keygen_internal(
            &bytes(t, "skSeed"),
            &bytes(t, "skPrf"),
            &bytes(t, "pkSeed"),
        );
        assert_eq!(
            sk.to_bytes().as_slice(),
            bytes(t, "sk"),
            "tcId {}",
            t["tcId"]
        );
        assert_eq!(
            sk.as_ref().to_bytes().as_slice(),
            bytes(t, "pk"),
            "tcId {}",
            t["tcId"]
        );
        // The second implementation from the same seeds.
        let seed = |f: &str| -> [u8; 32] { bytes(t, f).try_into().unwrap() };
        let (pk, sk) = <f205::KG as fips205::traits::KeyGen>::keygen_from_seed(
            &seed("skSeed"),
            &seed("skPrf"),
            &seed("pkSeed"),
        );
        assert_eq!(
            pk.into_bytes().as_slice(),
            bytes(t, "pk"),
            "fips205 tcId {}",
            t["tcId"]
        );
        assert_eq!(
            sk.into_bytes().as_slice(),
            bytes(t, "sk"),
            "fips205 tcId {}",
            t["tcId"]
        );
    }
}

#[test]
fn pure_signing_with_a_context_matches_the_nist_vectors() {
    let mut deterministic = 0;
    for t in vectors()["sigGen"].as_array().unwrap() {
        let id = &t["tcId"];
        let sk = slh_dsa::SigningKey::<Sha2_256s>::try_from(bytes(t, "sk").as_slice()).unwrap();
        let (message, context, expected) = (
            bytes(t, "message"),
            bytes(t, "context"),
            bytes(t, "signature"),
        );
        let randomness = (t["deterministic"] == false).then(|| bytes(t, "additionalRandomness"));
        let sig = sk
            .try_sign_with_context(&message, &context, randomness.as_deref())
            .unwrap();
        assert_eq!(sig.to_bytes().as_slice(), expected, "slh-dsa tcId {id}");
        // The second implementation signs the same bytes, and both verify them.
        let f_sk = f205::PrivateKey::try_from_bytes(bytes(t, "sk").try_into().unwrap()).unwrap();
        let mut rng = Fixed(randomness.clone().unwrap_or_default());
        let f_sig = f_sk
            .try_sign_with_rng(&mut rng, &message, &context, randomness.is_some())
            .unwrap();
        assert_eq!(f_sig.as_slice(), expected, "fips205 tcId {id}");
        let vk = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(bytes(t, "pk").as_slice()).unwrap();
        assert!(vk.try_verify_with_context(&message, &context, &sig).is_ok());
        let f_pk = f205::PublicKey::try_from_bytes(bytes(t, "pk").try_into().unwrap()).unwrap();
        assert!(f_pk.verify(&message, &f_sig, &context));
        if randomness.is_none() {
            deterministic += 1;
        }
    }
    assert_eq!(deterministic, 7);
}

#[test]
fn verification_matches_the_nist_vectors() {
    let mut valid = 0;
    for t in vectors()["sigVer"].as_array().unwrap() {
        let id = &t["tcId"];
        let expected = t["testPassed"].as_bool().unwrap();
        let (message, context, signature) = (
            bytes(t, "message"),
            bytes(t, "context"),
            bytes(t, "signature"),
        );
        let vk = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(bytes(t, "pk").as_slice()).unwrap();
        let ours = slh_dsa::Signature::<Sha2_256s>::try_from(signature.as_slice())
            .is_ok_and(|sig| vk.try_verify_with_context(&message, &context, &sig).is_ok());
        assert_eq!(ours, expected, "slh-dsa tcId {id}: {}", t["reason"]);
        let f_pk = f205::PublicKey::try_from_bytes(bytes(t, "pk").try_into().unwrap()).unwrap();
        let theirs = <[u8; f205::SIG_LEN]>::try_from(signature.as_slice())
            .is_ok_and(|sig| f_pk.verify(&message, &sig, &context));
        assert_eq!(theirs, expected, "fips205 tcId {id}: {}", t["reason"]);
        valid += usize::from(expected);
    }
    assert_eq!(valid, 2);
}
