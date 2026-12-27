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

//! The gateway's version 2 envelope against this crate's verifier: issued by the gateway's own
//! signer from its own key state, accepted by the client (both signatures, the anti-rollback
//! state persisted in a file), its SLH-DSA signature (made with `fips205`) verified and made again
//! byte for byte with `slh-dsa`, the client's implementation; through the DNS parts too; and a key-set change
//! rolled out over two origins with restarts of the origins and of the client. Prints the sizes
//! and the time of signing and verification (`--nocapture`).

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use fips205::slh_dsa_sha2_256s as f205;
use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
use sha2::{Digest, Sha256};
use zodl_ohttp_client::{
    bench_open_envelope_v2, envelope_v2_manifest_name, AntiRollback, CompiledFloors,
    EnvelopeV2Keys, EnvelopeV2Manifest, EnvelopeV2Verifier, Error, FileRollbackStorage, Network,
    PqFloor, RollbackError, Suite, SuiteKeyConfig, ENVELOPE_V2_CONTEXT,
    ENVELOPE_V2_DNS_MAX_PART_CHARS,
};
use zodl_ohttp_gateway::signing::{issuance_window, ISSUANCE_SLOT_SECS};
use zodl_ohttp_gateway::signing_v2::{EnvelopeV2Signer, Settings, PRESIGN_LEAD_SECS};

/// The gateway's configuration with only its HPKE keys set, as its own tests build it.
fn gateway_config(keys: Vec<(u8, String)>) -> zodl_ohttp_gateway::config::Config {
    zodl_ohttp_gateway::config::Config {
        port: 0,
        lwd_addr: String::new(),
        mode: "ohttp".to_string(),
        relay_secrets: vec![],
        hpke_private_key: None,
        hpke_key_id: keys[0].0,
        hpke_keys: keys,
        lwd_timeout_secs: 80,
        long_poll_max_initial_silence_secs: 25,
        long_poll_idle_secs: 3,
        sse_keepalive_secs: 20,
        redis_url: String::new(),
        redis_security_url: String::new(),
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
        relay_secret_on_key_config: zodl_ohttp_gateway::config::RelaySecretOnKeyConfig::Off,
        lwd_permit_wait_ms: 2000,
        lwd_permit_max_waiters: 0,
    }
}

/// The gateway's key state of the classic key `classic` and a hybrid key.
fn key_state_with(classic: &str) -> zodl_ohttp_gateway::hpke::KeyState {
    zodl_ohttp_gateway::hpke::KeyState::new(&gateway_config(vec![
        (1, classic.repeat(32)),
        (
            9,
            format!(
                "{}:{}",
                zodl_ohttp_gateway::hpke::HYBRID_KEY_TAG,
                "b2".repeat(32)
            ),
        ),
    ]))
    .unwrap()
}

fn key_state() -> zodl_ohttp_gateway::hpke::KeyState {
    key_state_with("5a")
}

const ED_SEED: [u8; 32] = [0x31; 32];
const SLH_SEEDS: [[u8; 32]; 3] = [[0x41; 32], [0x42; 32], [0x43; 32]];

fn keys_text(generation: u64) -> String {
    format!(
        "ed25519:{generation}:{}\nslh-dsa-sha2-256s:{generation}:{}\n",
        hex::encode(ED_SEED),
        hex::encode(SLH_SEEDS.concat())
    )
}

fn public_keys(generation: u64) -> [String; 2] {
    let ed = ed25519_dalek::SigningKey::from_bytes(&ED_SEED).verifying_key();
    let slh = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &SLH_SEEDS[0],
        &SLH_SEEDS[1],
        &SLH_SEEDS[2],
    );
    [
        format!("ed25519:{generation}:{}", hex::encode(ed.to_bytes())),
        format!(
            "slh-dsa-sha2-256s:{generation}:{}",
            hex::encode(slh.as_ref().to_bytes().as_slice())
        ),
    ]
}

/// The signer of generation `generation`, key set `keyset`, over the key state of the classic key
/// `classic`, with the issuance record `record`.
fn origin(
    generation: u64,
    keyset: u64,
    classic: &str,
    record: Option<&Path>,
) -> anyhow::Result<EnvelopeV2Signer> {
    let ks = key_state_with(classic);
    let public = public_keys(generation);
    let settings = Settings::new(
        &keys_text(generation),
        &[&public[0], &public[1]],
        keyset,
        0,
        "pq1",
        record,
    )?;
    EnvelopeV2Signer::new("testnet", &settings, ks.public_config_all(), true)
}

fn signer(generation: u64, keyset: u64) -> EnvelopeV2Signer {
    origin(generation, keyset, "5a", None).unwrap()
}

fn client_keys(generation: u64) -> EnvelopeV2Keys {
    let public = public_keys(generation);
    EnvelopeV2Keys::new(&[(&public[0], &public[1])]).unwrap()
}

/// A client's verifier of generation `generation`'s keys, its state in the file `path` (a new
/// verifier on the same file is the client after a restart).
fn verifier(path: &Path, generation: u64) -> EnvelopeV2Verifier {
    let rollback = AntiRollback::new(
        Network::Testnet,
        CompiledFloors::new(PqFloor::Pq1, 0),
        Box::new(FileRollbackStorage::new(path)),
    );
    EnvelopeV2Verifier::new(
        Network::Testnet,
        client_keys(generation),
        Arc::new(rollback),
    )
    .unwrap()
}

/// A time at which the envelope of the slot after `restart`'s is valid.
fn a_next_valid_at(restart: u64) -> u64 {
    restart + PRESIGN_LEAD_SECS
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn state_file(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("envelope-v2-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("state")
}

#[test]
fn the_gateway_envelope_is_accepted_and_checked_by_a_second_implementation() {
    let s = signer(1, 1);
    let t0 = Instant::now();
    let body = s.sign_at(now()).unwrap();
    let sign = t0.elapsed();
    let keys = client_keys(1);

    let t1 = Instant::now();
    assert!(bench_open_envelope_v2(
        &body,
        &keys,
        Network::Testnet,
        now()
    ));
    let verify = t1.elapsed();

    // The anti-rollback state in a file: accepted, persisted, the same envelope again too.
    let path = state_file("accept");
    let v = verifier(&path, 1);
    let accepted = v.accept(&body, now()).unwrap();
    assert_eq!(accepted.position(), (1, 1));
    assert_eq!(
        accepted.configs(),
        key_state().public_config_all().as_slice()
    );
    assert!(path.exists());
    v.accept(&body, now()).unwrap();
    let config = SuiteKeyConfig::select(accepted.configs(), accepted.floor()).unwrap();
    assert_eq!(config.suite(), Suite::MlKem1024P384HkdfSha384Aes256Gcm);

    // fips205 verifies the same signature, and signs the same bytes (deterministic).
    let slh_at = body.len() - 29_792;
    let transcript = &body[..slh_at - 33 - 97];
    let f_pk = f205::PublicKey::try_from_bytes(
        hex::decode(public_keys(1)[1].rsplit(':').next().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let sig: [u8; 29_792] = body[slh_at..].try_into().unwrap();
    assert!(f_pk.verify(transcript, &sig, ENVELOPE_V2_CONTEXT));
    assert!(!f_pk.verify(transcript, &sig, b""));
    let slh = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &SLH_SEEDS[0],
        &SLH_SEEDS[1],
        &SLH_SEEDS[2],
    );
    // The gateway signs with fips205; slh-dsa signs the same bytes deterministically, and
    // fips205 itself again too.
    let ours = slh
        .try_sign_with_context(transcript, ENVELOPE_V2_CONTEXT, None)
        .unwrap();
    assert_eq!(
        ours.to_bytes().as_slice(),
        sig.as_slice(),
        "slh-dsa signs the same bytes"
    );
    let f_sk =
        f205::PrivateKey::try_from_bytes(slh.to_bytes().as_slice().try_into().unwrap()).unwrap();
    let mut no_rng = NoRng;
    let f_sig = f_sk
        .try_sign_with_rng(&mut no_rng, transcript, ENVELOPE_V2_CONTEXT, false)
        .unwrap();
    assert_eq!(f_sig, sig, "fips205 signs the same bytes deterministically");

    let configs = key_state().public_config_all().len();
    let b64 = base64::engine::general_purpose::STANDARD
        .encode(&body)
        .len();
    println!(
        "v2 envelope: {} bytes over HTTP ({} bytes of configs), {} characters of base64 in DNS, {} parts; sign {:?}, verify {:?}",
        body.len(),
        configs,
        b64,
        b64.div_ceil(ENVELOPE_V2_DNS_MAX_PART_CHARS),
        sign,
        verify
    );
}

/// The time the committed envelope (`testdata/envelope-v2-committed.b64`) was issued at.
const COMMITTED_AT: u64 = 1_800_000_000;

/// The committed envelope's length and SHA-256 (of the decoded bytes), so that any rewrite of
/// the file fails this test.
const COMMITTED_LEN: usize = 31_709;
const COMMITTED_SHA256: &str = "c125a74bd753f413195593a01cff1f5735467109cf957a645b174c3606e7bfab";

/// A version 2 envelope as the gateway issued it with ed25519-dalek 2.2.0, committed in
/// `testdata/envelope-v2-committed.b64` (base64): the client accepts the committed bytes, and the
/// signer of this revision issues the same bytes from the same keys and time (both signatures
/// are deterministic). The file was written, on a revision with ed25519-dalek 2.2.0, by this
/// test's own issuance:
///
/// ```text
/// let issued = signer(1, 1).sign_at(COMMITTED_AT).unwrap();
/// let text = base64::engine::general_purpose::STANDARD.encode(&issued);
/// std::fs::write(path, format!("{text}\n")).unwrap();
/// ```
#[test]
fn the_committed_envelope_opens_and_is_issued_again_byte_for_byte() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/envelope-v2-committed.b64"
    );
    let issued = signer(1, 1).sign_at(COMMITTED_AT).unwrap();
    let committed = base64::engine::general_purpose::STANDARD
        .decode(std::fs::read_to_string(path).unwrap().trim())
        .unwrap();
    assert_eq!(committed.len(), COMMITTED_LEN);
    assert_eq!(hex::encode(Sha256::digest(&committed)), COMMITTED_SHA256);
    assert!(bench_open_envelope_v2(
        &committed,
        &client_keys(1),
        Network::Testnet,
        COMMITTED_AT
    ));
    let accepted = verifier(&state_file("committed"), 1)
        .accept(&committed, COMMITTED_AT)
        .unwrap();
    assert_eq!(accepted.position(), (1, 1));
    assert_eq!(
        accepted.configs(),
        key_state().public_config_all().as_slice()
    );
    assert!(
        issued == committed,
        "the signer issues other bytes than the committed envelope"
    );
}

/// fips205 draws nothing for a deterministic signature.
struct NoRng;
impl rand_core_06::RngCore for NoRng {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core_06::Error> {
        unreachable!()
    }
}
impl rand_core_06::CryptoRng for NoRng {}

#[test]
fn two_origins_issue_the_same_bytes_and_an_older_key_set_is_refused() {
    let t = now();
    let slot = t - t % ISSUANCE_SLOT_SECS;
    let a = signer(1, 4);
    let b = signer(1, 4);
    let ea = a.issue_at(slot + 1).unwrap();
    let eb = b.issue_at(slot + 2000).unwrap();
    assert_eq!(ea, eb);
    let (nb, na) = issuance_window(slot);
    assert_eq!(nb, slot - 300);
    assert_eq!(na, slot + 21_300);

    // A client that saw key set 4 refuses key set 3 of the same generation (an older envelope
    // replayed), also after a restart.
    let path = state_file("older");
    verifier(&path, 1).accept(&ea, now()).unwrap();
    let older = signer(1, 3).sign_at(now()).unwrap();
    assert!(matches!(
        verifier(&path, 1).accept(&older, now()),
        Err(Error::Rollback(RollbackError::Rollback))
    ));
}

/// A key-set change rolled out over two origins, as the rollout order of CONFIG.md has it: an
/// origin restarted with other keys under the same key-set generation does not start (its
/// issuance record); with the generation raised it does, and a client that takes the new key
/// set refuses the origin that still serves the old one until that origin is updated too, after
/// which both serve the same bytes; a restarted client keeps its position. At no point is the
/// client without a source at or above the position it stored.
#[test]
fn a_key_set_change_across_two_origins_never_strands_a_client() {
    let dir = state_file("rollout");
    let dir = dir.parent().unwrap();
    let (record_a, record_b, client) = (dir.join("a"), dir.join("b"), dir.join("client"));
    let t = now();
    let slot = t - t % ISSUANCE_SLOT_SECS;
    // The restart falls on the presigning time of the next slot.
    let restart = slot + ISSUANCE_SLOT_SECS - PRESIGN_LEAD_SECS;
    let a = origin(1, 1, "5a", Some(&record_a)).unwrap();
    let b = origin(1, 1, "5a", Some(&record_b)).unwrap();
    let a_old = a.issue_at(restart).unwrap();
    let a_next = a.issue_at(restart + PRESIGN_LEAD_SECS).unwrap();
    assert_eq!(b.issue_at(restart).unwrap(), a_old);
    verifier(&client, 1).accept(&a_old, t).unwrap();

    // Origin A restarts with a new classic key but the same key-set generation: refused.
    let e = origin(1, 1, "6b", Some(&record_a)).err().unwrap();
    assert!(format!("{e:#}").contains("raise"), "{e:#}");
    // With the generation raised it starts and issues the new key set.
    let a2 = origin(1, 2, "6b", Some(&record_a)).unwrap();
    let a2_env = a2.issue_at(t).unwrap();
    assert_eq!(
        verifier(&client, 1).accept(&a2_env, t).unwrap().position(),
        (1, 2)
    );
    // Origin B still serves key set 1 (also its pre-signed next slot): refused by the client,
    // which keeps (1, 2) and has origin A for it.
    let b_old = b.issue_at(t).unwrap();
    assert!(matches!(
        verifier(&client, 1).accept(&b_old, t),
        Err(Error::Rollback(RollbackError::Rollback))
    ));
    assert!(matches!(
        verifier(&client, 1).accept(&a_next, a_next_valid_at(restart)),
        Err(Error::Rollback(RollbackError::Rollback))
    ));
    assert!(verifier(&client, 1).accept(&a2_env, t).is_ok());
    // Origin B is updated the same way: the same bytes as origin A.
    let b2 = origin(1, 2, "6b", Some(&record_b)).unwrap();
    assert_eq!(b2.issue_at(t).unwrap(), a2_env);
    // The client restarts: both origins serve its position, the old key set stays refused.
    let restarted = verifier(&client, 1);
    restarted.accept(&b2.issue_at(t).unwrap(), t).unwrap();
    assert!(restarted.accept(&b_old, t).is_err());
    // Rolling an origin back to the old key set under its old generation is refused at startup.
    assert!(origin(1, 1, "5a", Some(&record_a)).is_err());
}

#[test]
fn the_dns_parts_carry_the_gateway_envelope() {
    let body = signer(1, 1).sign_at(now()).unwrap();
    let text = base64::engine::general_purpose::STANDARD.encode(&body);
    let chunks: Vec<&str> = text
        .as_bytes()
        .chunks(ENVELOPE_V2_DNS_MAX_PART_CHARS)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let n = chunks.len();
    let g = hex::encode(Sha256::digest(text.as_bytes()));
    let name = "testnet.ohttp-keys.example";
    let answer = |record: &str, value: &str| {
        let data: Vec<String> = value
            .as_bytes()
            .chunks(255)
            .map(|c| format!("\"{}\"", std::str::from_utf8(c).unwrap()))
            .collect();
        serde_json::json!({"Status": 0, "Answer": [{"name": record, "type": 16, "data": data.join(" ")}]})
            .to_string()
            .into_bytes()
    };
    let manifest = EnvelopeV2Manifest::from_doh_json(
        &answer(
            &envelope_v2_manifest_name(name),
            &format!("v=2;g={g};n={n};l={}", text.len()),
        ),
        name,
    )
    .unwrap();
    let bodies: Vec<Vec<u8>> = manifest
        .part_names()
        .iter()
        .enumerate()
        .map(|(i, record)| answer(record, &format!("{i}/{n}:{}", chunks[i])))
        .collect();
    let refs: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
    let assembled = manifest.assemble_from_doh_json(&refs).unwrap();
    assert_eq!(assembled, body);
    verifier(&state_file("dns"), 1)
        .accept(&assembled, now())
        .unwrap();
    println!(
        "v2 envelope in DNS: {} characters, 1 manifest + {n} parts",
        text.len()
    );
}

/// The gateway carries the client library's published relay weights object (`[100, 0]`, the
/// second relay excluded) in its version 2 envelope from its object file; the client accepts
/// the envelope from the DNS parts and from the relay path alike and takes the object from it
/// through the relay weights state; without an object file the envelope is the policy 1 one,
/// exactly the object's bytes shorter. Prints the sizes.
#[cfg(feature = "unstable-relay-weights-v2")]
#[tokio::test]
async fn the_gateway_envelope_carries_the_relay_weights_object_the_client_takes() {
    use zodl_ohttp_client::{
        OhttpConfig, OhttpConfigParams, RelayWeightsV2Refused, ENVELOPE_V2_POLICY_VERSION,
        ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS,
    };
    use zodl_ohttp_gateway::relay_weights::RelayWeightsFile;
    use zodl_ohttp_gateway::relay_weights_v2::ObjectV2;

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/relay-weights-v2-test-vector.json"
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let object = hex::decode(v["blocks"][1]["block_hex"].as_str().unwrap()).unwrap();
    let relays: Vec<&str> = v["relay_urls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u.as_str().unwrap())
        .collect();
    // The envelope (version 1) signing key must differ from the relay weights key.
    let v1_key = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]).verifying_key();
    let config = OhttpConfig::new(OhttpConfigParams {
        gateway_host: "ohttp-gateway-testnet.example",
        relay_url: &relays.join(","),
        keys_dns_name: "testnet.ohttp-keys.example",
        signing_pubkey: &hex::encode(v1_key.to_bytes()),
    })
    .unwrap()
    .with_relay_weights_key(v["ed25519"]["public_key_hex"].as_str().unwrap())
    .unwrap()
    .with_relay_weights_pq_key(1, v["mldsa87"]["public_key_hex"].as_str().unwrap())
    .unwrap();
    // Within the object's validity (1,699,999,700 to 1,702,591,700).
    let at = 1_700_000_000;
    let dir = state_file("weights").parent().unwrap().to_path_buf();
    let file_path = dir.join("relay-weights-v2.bin");
    std::fs::write(&file_path, &object).unwrap();
    let file = RelayWeightsFile::<ObjectV2>::of_kind(&file_path, "testnet")
        .start()
        .await;
    let plain = signer(1, 1).sign_at(at).unwrap();
    let body = signer(1, 1)
        .with_relay_weights(file.clone())
        .issue_at(at)
        .unwrap();
    assert_eq!(body.len(), plain.len() + object.len());

    // Through the DNS parts: assembled from a manifest and its parts, byte for byte the
    // envelope, accepted by a fresh verifier, and its object taken: the exclusion is in force.
    let text = base64::engine::general_purpose::STANDARD.encode(&body);
    let chunks: Vec<&str> = text
        .as_bytes()
        .chunks(ENVELOPE_V2_DNS_MAX_PART_CHARS)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let n = chunks.len();
    let g = hex::encode(Sha256::digest(text.as_bytes()));
    let name = "testnet.ohttp-keys.example";
    let answer = |record: &str, value: &str| {
        let data: Vec<String> = value
            .as_bytes()
            .chunks(255)
            .map(|c| format!("\"{}\"", std::str::from_utf8(c).unwrap()))
            .collect();
        serde_json::json!({"Status": 0, "Answer": [{"name": record, "type": 16, "data": data.join(" ")}]})
            .to_string()
            .into_bytes()
    };
    let manifest = EnvelopeV2Manifest::from_doh_json(
        &answer(
            &envelope_v2_manifest_name(name),
            &format!("v=2;g={g};n={n};l={}", text.len()),
        ),
        name,
    )
    .unwrap();
    let bodies: Vec<Vec<u8>> = manifest
        .part_names()
        .iter()
        .enumerate()
        .map(|(i, record)| answer(record, &format!("{i}/{n}:{}", chunks[i])))
        .collect();
    let refs: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
    let assembled = manifest.assemble_from_doh_json(&refs).unwrap();
    assert_eq!(assembled, body.as_ref());
    let from_dns = verifier(&dir.join("state-dns"), 1)
        .accept(&assembled, at)
        .unwrap();
    assert_eq!(
        from_dns.policy_version(),
        ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS
    );
    assert_eq!(from_dns.relay_weights_object(), Some(object.as_slice()));
    assert_eq!(config.excluded_relays_at(at), vec![false, false]);
    config
        .take_relay_weights_v2_from_envelope_v2_for(Network::Testnet, &from_dns, at)
        .unwrap();
    assert_eq!(config.excluded_relays_at(at), vec![false, true]);

    // From the relay path: the same object, held already (taken again: no change).
    let accepted = verifier(&dir.join("state"), 1).accept(&body, at).unwrap();
    assert_eq!(accepted.relay_weights_object(), Some(object.as_slice()));
    config
        .take_relay_weights_v2_from_envelope_v2_for(Network::Testnet, &accepted, at)
        .unwrap();
    assert_eq!(config.excluded_relays_at(at), vec![false, true]);

    // The envelope without an object (no file): policy 1, and nothing to take.
    let plain_accepted = verifier(&dir.join("state-plain"), 1)
        .accept(&plain, at)
        .unwrap();
    assert_eq!(plain_accepted.policy_version(), ENVELOPE_V2_POLICY_VERSION);
    assert_eq!(
        config.take_relay_weights_v2_from_envelope_v2_for(Network::Testnet, &plain_accepted, at),
        Err(RelayWeightsV2Refused::Absent)
    );
    let plain_parts = base64::engine::general_purpose::STANDARD
        .encode(&plain)
        .len()
        .div_ceil(ENVELOPE_V2_DNS_MAX_PART_CHARS);
    assert!(n <= 24);
    // The gateway's bound on the object is the client's, within the envelope's; an envelope
    // with the longest object (16 relays, a 16-byte network name) still fits the DNS parts.
    assert_eq!(
        zodl_ohttp_gateway::relay_weights_v2::MAX_OBJECT_BYTES,
        zodl_ohttp_client::MAX_RELAY_WEIGHTS_V2_BYTES
    );
    const {
        assert!(
            zodl_ohttp_client::MAX_RELAY_WEIGHTS_V2_BYTES
                <= zodl_ohttp_client::MAX_ENVELOPE_V2_WEIGHTS_BYTES
        )
    };
    let longest = plain.len() + 16 - 7 + zodl_ohttp_client::MAX_RELAY_WEIGHTS_V2_BYTES;
    assert!((longest.div_ceil(3) * 4).div_ceil(ENVELOPE_V2_DNS_MAX_PART_CHARS) <= 24);
    println!(
        "v2 envelope: {} bytes with the relay weights object ({} without), in DNS {} characters, 1 manifest + {n} parts ({plain_parts} without)",
        body.len(),
        plain.len(),
        text.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
