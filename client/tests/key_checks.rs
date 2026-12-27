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

//! Every public entry point that takes a signer or relay weights key refuses a key that no
//! honest key generation yields: of small order, a non-canonical encoding, or with a
//! small-order component. Honestly generated keys (the base point, a key from a seed) pass.
//! The relay weights checks (version 1 and 2) take no key from a caller: they are internal and
//! use the configuration's key ([`OhttpConfig::with_relay_weights_key`], checked here).

use ed25519_dalek::SigningKey;
use zodl_ohttp_client::{
    open_signed_config, verify_signed_config_with, ConfigError, ConfigField, Error, OhttpConfig,
    OhttpConfigParams, RelayWeightsKeyError, SignedConfigPolicy, VerifyingKey,
};

const NOW: u64 = 1_800_000_000;

/// The identity point: of small order.
const SMALL_ORDER: &str = "0100000000000000000000000000000000000000000000000000000000000000";
/// y = p + 3 (the point with y = 3 written unreduced), which has a small-order component.
const NON_CANONICAL: &str = "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
/// The public key of ed25519-speccheck's case 2 (`tests/vectors/ed25519-speccheck.json`): a
/// canonical encoding of a point with a small-order component.
const MIXED_ORDER: &str = "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43";
/// The Ed25519 base point: of prime order, canonical.
const BASE_POINT: &str = "5866666666666666666666666666666666666666666666666666666666666666";

fn bad_keys() -> [(&'static str, &'static str); 3] {
    [
        (SMALL_ORDER, "weak (small-order)"),
        (NON_CANONICAL, "non-canonical"),
        (MIXED_ORDER, "small-order component"),
    ]
}

fn honest_keys() -> Vec<String> {
    vec![
        BASE_POINT.to_string(),
        hex::encode(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes()),
    ]
}

fn params(signing_pubkey: &str) -> OhttpConfigParams<'_> {
    OhttpConfigParams {
        gateway_host: "ohttp-gateway.example",
        relay_url: "https://relay.example/relay",
        keys_dns_name: "keys.ohttp-gateway.example",
        signing_pubkey,
    }
}

/// The key as the re-exported type: `None` when it is not a point at all.
fn decoded(key: &str) -> Option<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(key).unwrap().try_into().unwrap();
    VerifyingKey::from_bytes(&bytes).ok()
}

#[test]
fn the_test_keys_decode_as_points() {
    // Each bad key is a point, so that it is the new checks that refuse it below.
    for (key, _) in bad_keys() {
        assert!(decoded(key).is_some(), "{key}");
    }
}

#[test]
fn a_configuration_refuses_such_a_signing_key() {
    for (key, why) in bad_keys() {
        let error = OhttpConfig::new(params(key)).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Invalid { field: ConfigField::SigningPubkey, rule } if rule.contains(why)
            ),
            "{key}: {error:?}"
        );
    }
    for key in honest_keys() {
        OhttpConfig::new(params(&key)).unwrap();
    }
}

#[test]
fn a_configuration_refuses_such_a_relay_weights_key() {
    let signing = hex::encode(SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes());
    let config = OhttpConfig::new(params(&signing)).unwrap();
    for (key, why) in bad_keys() {
        let error = config.clone().with_relay_weights_key(key).unwrap_err();
        assert!(
            matches!(error, RelayWeightsKeyError::Invalid(rule) if rule.contains(why)),
            "{key}: {error:?}"
        );
    }
    for key in honest_keys() {
        config.clone().with_relay_weights_key(&key).unwrap();
    }
}

/// Whether `result` is the refusal of the signer for the reason `why`.
fn refused_signer<T>(result: Result<T, Error>, why: &str) -> bool {
    match result {
        Err(Error::KeyConfig(text)) => text.starts_with("signer ") && text.contains(why),
        _ => false,
    }
}

#[test]
fn opening_an_envelope_refuses_such_a_signer_under_every_policy() {
    // The envelope does not matter: the signer is refused before it is read.
    let json = br#"{"v":1}"#;
    for (key, why) in bad_keys() {
        let signer = decoded(key).unwrap();
        let refused = |result: Result<_, Error>| refused_signer(result, why);
        assert!(
            refused(open_signed_config(json, "testnet", &signer, NOW)),
            "{key}"
        );
        for policy in [
            SignedConfigPolicy::LIBRARY,
            SignedConfigPolicy::ANDROID,
            SignedConfigPolicy::IOS,
            SignedConfigPolicy::SLIPSTREAM,
        ] {
            assert!(
                refused(verify_signed_config_with(
                    json, "testnet", &signer, NOW, &policy
                )),
                "{key}: {policy:?}"
            );
        }
    }
    // An honest signer gets as far as the envelope itself.
    for key in honest_keys() {
        let signer = decoded(&key).unwrap();
        let result = open_signed_config(json, "testnet", &signer, NOW);
        assert!(
            matches!(&result, Err(Error::KeyConfig(text)) if !text.starts_with("signer ")),
            "{key}: {result:?}"
        );
    }
}

#[cfg(feature = "client")]
#[test]
fn a_client_refuses_such_a_signer() {
    use zodl_ohttp_client::{Client, KeyConfigSource, Network};
    let source = |signer| KeyConfigSource::Signed {
        url: "https://relay.example/ohttp-configs/signed".into(),
        network: Network::Testnet,
        signer,
    };
    for (key, why) in bad_keys() {
        let result = Client::new("https://relay.example/relay", source(decoded(key).unwrap()));
        assert!(
            matches!(
                &result,
                Err(Error::Setup { what: "key-configuration signer", rule }) if rule.contains(why)
            ),
            "{key}: {:?}",
            result.err()
        );
    }
    for key in honest_keys() {
        Client::new(
            "https://relay.example/relay",
            source(decoded(&key).unwrap()),
        )
        .unwrap();
    }
}

#[cfg(feature = "unstable-anti-rollback")]
#[test]
fn a_version_2_envelope_key_set_refuses_such_a_key() {
    use zodl_ohttp_client::EnvelopeV2Keys;
    let slh = format!("slh-dsa-sha2-256s:1:{}", "42".repeat(64));
    for (key, _) in bad_keys() {
        let ed = format!("ed25519:1:{key}");
        let result = EnvelopeV2Keys::new(&[(ed.as_str(), slh.as_str())]);
        assert!(
            matches!(
                &result,
                Err(Error::Setup {
                    what: "v2 envelope key",
                    rule: "must be a valid Ed25519 public key"
                })
            ),
            "{key}: {:?}",
            result.err()
        );
    }
    for key in honest_keys() {
        let ed = format!("ed25519:1:{key}");
        EnvelopeV2Keys::new(&[(ed.as_str(), slh.as_str())]).unwrap();
    }
}

/// The key policy the gateway applies too (`testdata/ed25519-key-policy.json`): each key is taken
/// as a signing key, or refused for its reason.
#[test]
fn the_shared_key_policy_vectors() {
    #[derive(serde::Deserialize)]
    struct File {
        keys: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        name: String,
        key: String,
        refused: Option<String>,
    }
    let file: File =
        serde_json::from_str(include_str!("../testdata/ed25519-key-policy.json")).unwrap();
    assert!(file.keys.len() >= 8);
    // The vectors' honest key is the seed's own.
    let seed_key = hex::encode(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes());
    assert!(file.keys.iter().any(|e| e.key == seed_key));
    for entry in &file.keys {
        let result = OhttpConfig::new(params(&entry.key));
        match entry.refused.as_deref() {
            None => assert!(result.is_ok(), "{}: {:?}", entry.name, result.err()),
            Some(reason) => {
                let error = result.unwrap_err();
                let ConfigError::Invalid {
                    field: ConfigField::SigningPubkey,
                    rule,
                } = error
                else {
                    panic!("{}: {error:?}", entry.name);
                };
                if reason == "not a point" {
                    assert!(decoded(&entry.key).is_none(), "{}", entry.name);
                } else {
                    assert!(rule.contains(reason), "{}: {rule}", entry.name);
                }
            }
        }
    }
}

/// A key set of an honest pair and a defective one is refused as a whole, in either order: no
/// partial set exists (the constructor returns no value at all).
#[cfg(feature = "unstable-anti-rollback")]
#[test]
fn a_version_2_envelope_key_set_with_one_defective_pair_is_refused_whole() {
    use zodl_ohttp_client::EnvelopeV2Keys;
    let honest_ed = format!("ed25519:1:{}", honest_keys()[1]);
    let honest_slh = format!("slh-dsa-sha2-256s:1:{}", "42".repeat(64));
    let other_slh = format!("slh-dsa-sha2-256s:2:{}", "43".repeat(64));
    // The two honest pairs together are a valid set: what follows is refused for the key alone.
    let honest_ed_2 = format!("ed25519:2:{BASE_POINT}");
    EnvelopeV2Keys::new(&[
        (honest_ed.as_str(), honest_slh.as_str()),
        (honest_ed_2.as_str(), other_slh.as_str()),
    ])
    .unwrap();
    for (key, _) in bad_keys() {
        let bad_ed = format!("ed25519:2:{key}");
        for pairs in [
            [(&honest_ed, &honest_slh), (&bad_ed, &other_slh)],
            [(&bad_ed, &other_slh), (&honest_ed, &honest_slh)],
        ] {
            let pairs: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(e, s)| (e.as_str(), s.as_str()))
                .collect();
            let result = EnvelopeV2Keys::new(&pairs);
            assert!(
                matches!(
                    &result,
                    Err(Error::Setup {
                        what: "v2 envelope key",
                        rule: "must be a valid Ed25519 public key"
                    })
                ),
                "{key}: {:?}",
                result.err()
            );
        }
    }
}
