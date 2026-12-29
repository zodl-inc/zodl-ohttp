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

//! Fixtures shared by the fuzz targets and the corpus generator (`examples/gen_corpus.rs`):
//! one gateway configuration and key, a deterministic random source, and the request
//! pipeline the gateway runs on an opened inner request.

use std::sync::OnceLock;

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::Rng as _;
use sha2::{Digest, Sha256};
use zodl_ohttp_client::{ChunkedResponseOpener, KeyConfig, PqFloor, SuiteKeyConfig};
use zodl_ohttp_gateway::{
    block_cache::{BlockRangeRequest, GET_BLOCK_RANGE_PATH},
    chunked_stream::ChunkSealer,
    config::Config,
    enforcement, freshness, health,
    hpke::{KeyState, ResponseContext},
    lwd, ohttp, origin, padding,
    proxy::{self, BackendTarget},
    rpc_cache,
    subtree_cache::SubtreeRootsRequest,
};

pub const KEY_ID: u8 = 7;
pub const PRIVATE_KEY_HEX: &str =
    "00000000000000000000000000000000000000000000000000000000000000a7";
pub const GATEWAY_HOST: &str = "gateway.example";
pub const LWD_ADDR: &str = "lwd:9067";
/// An alias with a policy, one with a wildcard policy, one without (denied by default).
pub const ALIASES: [&str; 3] = ["api1.example.com", "near.example", "vote.example"];
pub const MAX_BLOCK_RANGE: u32 = 1000;
/// The gateway clock the targets judge freshness against.
pub const NOW: i64 = 1_760_000_000;
/// The signed-configs test vector (docs/signed-configs-test-vector.json).
pub const VECTOR_SEED: [u8; 32] = [0x22; 32];
pub const VECTOR_NOW: u64 = 1_700_000_100;
/// The response nonce the targets seal responses with.
pub const RESPONSE_NONCE: [u8; 16] = [0x42; 16];

const ENV: [(&str, &str); 6] = [
    ("GATEWAY_HOSTS", "gateway.example,gateway-testnet.example"),
    ("LWD_ADDR", LWD_ADDR),
    ("ALLOW_UNAUTHENTICATED_RELAY", "true"),
    (
        "BACKENDS",
        "api1.example.com=https://prices-upstream.example,\
         near.example=https://swap-upstream.example,\
         vote.example=http://vote-upstream.example:8080/base",
    ),
    (
        "BACKENDS_POLICY",
        "api1.example.com=GET /v1/cryptocurrency/quotes/latest,GET /v2/*;\
         near.example=* /*;\
         gateway.example=POST /cash.z.wallet.sdk.rpc.CompactTxStreamer/*",
    ),
    ("MAX_BLOCK_RANGE", "1000"),
];

/// The gateway's configuration, read by its own parsers from these variables (as from the
/// values its configuration files render).
pub fn config() -> &'static Config {
    static CONFIG: OnceLock<Config> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let keys = format!("{KEY_ID}:{PRIVATE_KEY_HEX}");
        let vars = ENV
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .chain([("HPKE_KEYS".to_string(), keys)]);
        zodl_ohttp_gateway::config_source::with_vars(vars, Config::from_env)
            .expect("the fuzz gateway configuration parses")
    })
}

pub fn key_state() -> &'static KeyState {
    static KEYS: OnceLock<KeyState> = OnceLock::new();
    KEYS.get_or_init(|| KeyState::with_accept_only(config(), &[]).expect("the fuzz HPKE key"))
}

pub fn key_config() -> KeyConfig {
    KeyConfig::select(&key_state().public_config()).expect("the gateway's own key configuration")
}

/// xorshift64*, so that sealed seeds and crash inputs reproduce.
pub struct FixedRng(pub u64);

impl rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_u64() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        Ok(self.0.wrapping_mul(0x2545_f491_4f6c_dd1d))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng {}

/// `plaintext` sealed to the gateway's key as a chunked request, deterministically.
pub fn seal_request(plaintext: &[u8]) -> (Vec<u8>, ChunkedResponseOpener) {
    zodl_ohttp_client::encapsulate_chunked_request_with_rng(
        &key_config(),
        plaintext,
        &mut FixedRng(0x9e37_79b9_7f4a_7c15),
    )
    .expect("sealing to the gateway's key")
}

/// The hybrid (MLKEM1024-P384) key the fuzz gateway also holds, its id and 32-byte seed.
pub const HYBRID_KEY_ID: u8 = 9;
pub const HYBRID_SEED_HEX: &str =
    "00000000000000000000000000000000000000000000000000000000000000b9";

/// A gateway key state with the classic key and the hybrid one.
pub fn hybrid_key_state() -> &'static KeyState {
    static KEYS: OnceLock<KeyState> = OnceLock::new();
    KEYS.get_or_init(|| {
        KeyState::from_keys(
            &[
                (KEY_ID, PRIVATE_KEY_HEX.to_string()),
                (
                    HYBRID_KEY_ID,
                    format!("mlkem1024-p384.hpkepq04:{HYBRID_SEED_HEX}"),
                ),
            ],
            &[],
        )
        .expect("the fuzz hybrid key")
    })
}

/// The client's configuration of the hybrid key.
pub fn hybrid_key_config() -> &'static SuiteKeyConfig {
    static CONFIG: OnceLock<SuiteKeyConfig> = OnceLock::new();
    CONFIG.get_or_init(|| {
        SuiteKeyConfig::select(&hybrid_key_state().public_config_all(), PqFloor::Pq1)
            .expect("the gateway's own hybrid key configuration")
    })
}

/// `plaintext` sealed to the hybrid key, deterministically.
pub fn seal_hybrid_request(plaintext: &[u8]) -> (Vec<u8>, ChunkedResponseOpener) {
    zodl_ohttp_client::encapsulate_chunked_request_for_with_rng(
        hybrid_key_config(),
        plaintext,
        &mut FixedRng(0x9e37_79b9_7f4a_7c15),
    )
    .expect("sealing to the gateway's hybrid key")
}

/// [`decapsulate`] by the gateway that holds both keys.
pub fn decapsulate_hybrid(sealed: &[u8]) -> anyhow::Result<(Vec<u8>, ResponseContext)> {
    let opened =
        zodl_ohttp_gateway::ohttp_chunked::open_chunked_request(sealed, hybrid_key_state())?;
    assert_eq!(
        opened.replay_id,
        <[u8; 32]>::from(sha2::Sha256::digest(sealed)),
        "the replay identity of an accepted request is the SHA-256 of its bytes"
    );
    Ok((opened.plaintext, opened.response_ctx))
}

pub fn block_on<F: std::future::Future>(future: F) -> F::Output {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("a tokio runtime")
        })
        .block_on(future)
}

/// A deterministic random source for `hpke` (xorshift64), so that sealed seeds reproduce.
struct SeedRng(u64);

impl hpke::rand_core::TryRng for SeedRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for SeedRng {}

/// `chunks` (non-final, each with the shortest length prefix) and `last` (the final chunk)
/// sealed to the gateway's key as one chunked request, deterministically.
pub fn seal_chunks(chunks: &[&[u8]], last: &[u8]) -> Vec<u8> {
    use hpke::{
        aead::AesGcm128, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
        Serializable,
    };
    let config = key_state().public_config();
    let mut out = vec![config[2], 0x00, 0x20, 0x00, 0x01, 0x00, 0x01];
    let mut info = b"message/bhttp chunked request".to_vec();
    info.push(0);
    info.extend_from_slice(&out);
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&config[5..37])
        .expect("the gateway's public key");
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        &info,
        &mut SeedRng(0x2545_f491_4f6c_dd1d),
    )
    .expect("sealing to the gateway's key");
    out.extend_from_slice(&enc.to_bytes());
    for chunk in chunks {
        let sealed = ctx.seal(chunk, b"").expect("sealing a chunk");
        let len = sealed.len() as u64;
        match len {
            0..=0x3f => out.push(len as u8),
            0x40..=0x3fff => out.extend_from_slice(&(len as u16 | 0x4000).to_be_bytes()),
            _ => out.extend_from_slice(&(len as u32 | 0x8000_0000).to_be_bytes()),
        }
        out.extend_from_slice(&sealed);
    }
    out.push(0);
    out.extend_from_slice(&ctx.seal(last, b"final").expect("sealing the final chunk"));
    out
}

/// The gateway's decapsulation of `sealed`; every request it accepts has the SHA-256 of its
/// bytes as replay identity.
pub fn decapsulate(sealed: &[u8]) -> anyhow::Result<(Vec<u8>, ResponseContext)> {
    let opened = zodl_ohttp_gateway::ohttp_chunked::open_chunked_request(sealed, key_state())?;
    assert_eq!(
        opened.replay_id,
        <[u8; 32]>::from(sha2::Sha256::digest(sealed)),
        "the replay identity of an accepted request is the SHA-256 of its bytes"
    );
    Ok((opened.plaintext, opened.response_ctx))
}

/// One fixed exchange: the gateway's response context and the client's opener for it.
pub fn exchange() -> &'static (ResponseContext, ChunkedResponseOpener) {
    static EXCHANGE: OnceLock<(ResponseContext, ChunkedResponseOpener)> = OnceLock::new();
    EXCHANGE.get_or_init(|| {
        let plaintext = b"\x00\x04POST\x05https\x0fgateway.example\x01/\x00\x00\x00";
        let (sealed, opener) = seal_request(plaintext);
        let (opened, ctx) = decapsulate(&sealed).expect("the gateway opens its own request");
        assert_eq!(opened, plaintext);
        (ctx, opener)
    })
}

/// `RESPONSE_NONCE || chunks...` sealed under the fixed exchange: every part but the last a
/// non-final chunk (empty ones skipped), the last the final chunk.
pub fn seal_response(parts: &[&[u8]]) -> Vec<u8> {
    let mut sealer = ChunkSealer::new(&exchange().0, &RESPONSE_NONCE).expect("chunk sealer");
    let mut out = RESPONSE_NONCE.to_vec();
    let (last, rest): (&[u8], &[&[u8]]) = match parts.split_last() {
        Some((last, rest)) => (last, rest),
        None => (&[], &[]),
    };
    for part in rest.iter().filter(|p| !p.is_empty()) {
        out.extend_from_slice(&sealer.seal(part, false).expect("non-final chunk"));
    }
    out.extend_from_slice(&sealer.seal(last, true).expect("final chunk"));
    out
}

/// A signed key-configuration envelope as the gateway serves it, signed with the test
/// vector's key whatever its fields say.
pub fn signed_envelope(network: &str, not_before: u64, not_after: u64, configs: &[u8]) -> Vec<u8> {
    let key = SigningKey::from_bytes(&VECTOR_SEED);
    let mut message = b"zodl-ohttp-configs-v1".to_vec();
    message.push(0);
    message.extend_from_slice(network.as_bytes());
    message.push(0);
    message.extend_from_slice(&not_before.to_be_bytes());
    message.extend_from_slice(&not_after.to_be_bytes());
    message.extend_from_slice(configs);
    let b64 = base64::engine::general_purpose::STANDARD;
    let key_id = hex::encode(&Sha256::digest(key.verifying_key().as_bytes())[..4]);
    serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "network": network,
        "configs": b64.encode(configs),
        "not_before": not_before,
        "not_after": not_after,
        "key_id": key_id,
        "sig": b64.encode(key.sign(&message).to_bytes()),
    }))
    .expect("an envelope")
}

/// What the gateway does with an opened inner request before anything goes upstream
/// (main.rs `handle_ohttp`), with the invariants that keep a request on its upstream.
pub fn inner_request(plaintext: &[u8]) {
    let Ok(request) = ohttp::parse_inner_request(plaintext) else {
        return;
    };
    let config = config();

    let target = proxy::resolve_backend(config, &request);
    if let BackendTarget::Upstream { uri, label, .. } = &target {
        let uri: http::Uri = uri.parse().expect("a resolved upstream URI parses");
        let expected = if label == "lwd" {
            LWD_ADDR.to_string()
        } else {
            let base: http::Uri = config.backends[label]
                .parse()
                .expect("a configured backend");
            base.authority().expect("backend authority").to_string()
        };
        assert_eq!(
            uri.authority().map(|a| a.as_str()),
            Some(expected.as_str()),
            "the inner request left its upstream"
        );
        assert_eq!(
            uri.path_and_query().map(|p| p.as_str()),
            Some(request.path.as_str()),
            "the path is not exactly the request's"
        );
    }
    let _ = proxy::policy_denies(config, &request);
    let _ = proxy::gateway_host_policy_denies(config, &request);
    let _ = freshness::check(&request.headers, NOW, freshness::DEFAULT_WINDOW_SECS);

    for (name, value) in lwd::client_grpc_headers(&request.headers) {
        http::HeaderName::from_bytes(name.as_bytes()).expect("a forwarded header name");
        http::HeaderValue::from_str(&value).expect("a forwarded header value");
    }
    if let Ok(uri) = lwd::lwd_uri(LWD_ADDR, &request.path) {
        assert_eq!(uri.authority().map(|a| a.as_str()), Some(LWD_ADDR));
    }

    let range_ok =
        enforcement::check_block_range(&request.path, &request.body, MAX_BLOCK_RANGE).is_ok();
    if let Some(range) = BlockRangeRequest::parse(&request.body) {
        if request.path == GET_BLOCK_RANGE_PATH {
            assert!(range_ok || range.start.abs_diff(range.end) >= u64::from(MAX_BLOCK_RANGE));
            if range_ok {
                assert!(range.start.abs_diff(range.end) < u64::from(MAX_BLOCK_RANGE));
                let _ = range.heights();
            }
        }
        let _ = range.pool_key();
    }
    let _ = SubtreeRootsRequest::parse(&request.body);
    let content_type = request
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let _ = rpc_cache::policy(
        "fuzz:",
        &request.method,
        content_type,
        &request.path,
        &request.body,
        Some(&[1u8, 2, 3][..]),
    );
    let _ = health::normalize_rpc_name(&request.path, &request.method);
    let _ = health::normalize_method(&request.method);
    let _ = health::normalize_backend(&request.authority, &config.gateway_hosts, &config.backends);
    for mode in [
        padding::Mode::On,
        padding::Mode::Sensitive,
        padding::Mode::Off,
    ] {
        let _ = mode.pads(Some(&request.path));
    }
    static ROUTES: OnceLock<origin::ReadRoutes> = OnceLock::new();
    let _ = ROUTES
        .get_or_init(origin::ReadRoutes::default_list)
        .classify(
            target.is_lwd(),
            &request.authority,
            &request.method,
            &request.path,
        );
}

/// The gateway clock the version 2 envelope target judges validity against.
pub const ENVELOPE_V2_NOW: u64 = 1_700_000_000;

/// The version 2 envelope's key pair of the fuzz targets (generation 1): its entries and public
/// keys.
fn envelope_v2_pair() -> (String, [String; 2]) {
    let ed = SigningKey::from_bytes(&[0x31; 32]).verifying_key();
    let slh = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[0x41; 32],
        &[0x42; 32],
        &[0x43; 32],
    );
    (
        format!(
            "ed25519:1:{}\nslh-dsa-sha2-256s:1:{}{}{}",
            "31".repeat(32),
            "41".repeat(32),
            "42".repeat(32),
            "43".repeat(32)
        ),
        [
            format!("ed25519:1:{}", hex::encode(ed.to_bytes())),
            format!(
                "slh-dsa-sha2-256s:1:{}",
                hex::encode(slh.as_ref().to_bytes().as_slice())
            ),
        ],
    )
}

/// The client's keys of [`envelope_v2_pair`].
pub fn envelope_v2_keys() -> &'static zodl_ohttp_client::EnvelopeV2Keys {
    static KEYS: OnceLock<zodl_ohttp_client::EnvelopeV2Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let (_, public) = envelope_v2_pair();
        zodl_ohttp_client::EnvelopeV2Keys::new(&[(&public[0], &public[1])]).unwrap()
    })
}

/// A valid version 2 envelope of the hybrid key state at [`ENVELOPE_V2_NOW`], signed by the
/// gateway's signer (for the seed corpus).
pub fn envelope_v2() -> Vec<u8> {
    let (keys, public) = envelope_v2_pair();
    let settings = zodl_ohttp_gateway::signing_v2::Settings::new(
        &keys,
        &[&public[0], &public[1]],
        1,
        0,
        "pq1",
        None,
    )
    .unwrap();
    let ks = hybrid_key_state();
    zodl_ohttp_gateway::signing_v2::EnvelopeV2Signer::new(
        "testnet",
        &settings,
        ks.public_config_all(),
        true,
    )
    .unwrap()
    .sign_at(ENVELOPE_V2_NOW)
    .unwrap()
}

/// [`envelope_v2`] carrying the client library's published relay weights object `[50, 50]`
/// (policy version 2; for the seed corpus).
pub fn envelope_v2_with_relay_weights() -> Vec<u8> {
    let (keys, public) = envelope_v2_pair();
    let settings = zodl_ohttp_gateway::signing_v2::Settings::new(
        &keys,
        &[&public[0], &public[1]],
        1,
        0,
        "pq1",
        None,
    )
    .unwrap();
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../docs/relay-weights-v2-test-vector.json")).unwrap();
    let object = hex::decode(vector["blocks"][0]["block_hex"].as_str().unwrap()).unwrap();
    let ks = hybrid_key_state();
    zodl_ohttp_gateway::signing_v2::EnvelopeV2Signer::new(
        "testnet",
        &settings,
        ks.public_config_all(),
        true,
    )
    .unwrap()
    .sign_at_with(ENVELOPE_V2_NOW, &object)
    .unwrap()
}
