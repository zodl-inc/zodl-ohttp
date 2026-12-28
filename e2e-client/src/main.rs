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

// One chunked OHTTP exchange (RFC 9458 + draft-ietf-ohai-chunked-ohttp-08) for end-to-end
// checks: key config -> BHTTP -> HPKE encapsulation -> relay -> decapsulate, printing every step. The encapsulation is `zodl-ohttp-client`'s; the outer
// request is sent here, so the relay hardening knobs below can alter it.
use anyhow::{bail, Result};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zodl_ohttp_client::{
    canonical_relay_url, decode_bhttp_response, doh_query_url, encapsulate_chunked_request,
    encapsulate_chunked_request_for, encode_request, encode_request_for_suite,
    envelope_from_doh_json, open_signed_config, relay_status_answered, relay_status_fails_over,
    rollback_blob_version, signed_config_url, verify_signed_config, AntiRollback, CasOutcome,
    CompiledFloors, ConfigError, DecodeOptions, EnvelopeV2Keys, EnvelopeV2Verifier, KeyConfig,
    Network, OhttpConfig, OhttpConfigParams, OhttpNetworks, OuterHeaders, PqFloor, RelaySelector,
    RelayWeightsStatus, Request, RollbackError, RollbackStorage, SignedConfigPolicy,
    SignedConfigUrlRule, StorageError, SuiteKeyConfig, VerifyingKey, CONTENT_TYPE_CHUNKED_RES,
    DOH_RESOLVERS,
};

/// The optional relay weights key of a network: `OHTTP_E2E_RELAY_WEIGHTS_PUBKEY_<NET>`.
const WEIGHTS_VAR: &str = "OHTTP_E2E_RELAY_WEIGHTS_PUBKEY";

/// The runtime OHTTP configuration of each network, from the environment: the four variables
/// `OHTTP_E2E_GATEWAY_HOST_<NET>`, `OHTTP_E2E_RELAY_URL_<NET>`, `OHTTP_E2E_KEYS_DNS_NAME_<NET>`
/// and `OHTTP_E2E_SIGNING_PUBKEY_<NET>`, `<NET>` being `MAINNET` or `TESTNET`.
const CONFIG_VARS: [&str; 4] = [
    "OHTTP_E2E_GATEWAY_HOST",
    "OHTTP_E2E_RELAY_URL",
    "OHTTP_E2E_KEYS_DNS_NAME",
    "OHTTP_E2E_SIGNING_PUBKEY",
];

/// The OHTTP configuration of both networks, read through `var` (`std::env::var`, or a map in
/// tests) as [`setting`]s. A network is configured with all four of its variables or none (an
/// empty variable counts as unset); none leaves it off. A value that is not Unicode is an error,
/// as for the other settings. Errors name variables and rules, never values.
fn networks_from(
    var: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<OhttpNetworks> {
    let network = |network: Network| -> Result<Option<OhttpConfig>> {
        let names =
            CONFIG_VARS.map(|prefix| format!("{prefix}_{}", network.as_str().to_ascii_uppercase()));
        let mut values: [Option<String>; 4] = Default::default();
        for (value, name) in values.iter_mut().zip(&names) {
            *value = setting(name, var(name))?;
        }
        if values.iter().all(Option::is_none) {
            return Ok(None);
        }
        let missing: Vec<&str> = names
            .iter()
            .zip(&values)
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.as_str())
            .collect();
        if !missing.is_empty() {
            bail!(
                "{} OHTTP configuration is incomplete: set all four variables or none; missing {}",
                network.as_str(),
                missing.join(", ")
            );
        }
        let [host, relay, dns, key] = values.map(Option::unwrap_or_default);
        let config = OhttpConfig::new(OhttpConfigParams {
            gateway_host: &host,
            relay_url: &relay,
            keys_dns_name: &dns,
            signing_pubkey: &key,
        })
        .map_err(|e| anyhow::anyhow!("{}: {e}", network.as_str()))?;
        // The relay weights key is optional: without it no relay weights block is read.
        let weights = format!("{WEIGHTS_VAR}_{}", network.as_str().to_ascii_uppercase());
        match setting(&weights, var(&weights))? {
            Some(key) => config
                .with_relay_weights_key(&key)
                .map(Some)
                .map_err(|e| anyhow::anyhow!("{}: {e}", network.as_str())),
            None => Ok(Some(config)),
        }
    };
    Ok(OhttpNetworks::new(
        network(Network::Mainnet)?,
        network(Network::Testnet)?,
    )?)
}

/// The public keys of a network's version 2 envelope: `OHTTP_E2E_ENVELOPE_V2_KEYS_<NET>`.
const V2_KEYS_VAR: &str = "OHTTP_E2E_ENVELOPE_V2_KEYS";

/// The name of the version 2 envelope keys variable of `network`.
fn v2_keys_var(network: Network) -> String {
    format!("{V2_KEYS_VAR}_{}", network.as_str().to_ascii_uppercase())
}

/// The key pairs of a version 2 envelope from `value`, the variable `name`: the entries
/// `ed25519:<generation>:<hex>` and `slh-dsa-sha2-256s:<generation>:<hex>`, separated by
/// blanks, commas or new lines (the form the gateway's public key list uses), both keys of each
/// signing generation: one generation (the current pair) or two (current and successor),
/// checked as [`EnvelopeV2Keys::new`] checks them. Errors name the variable and the rule, never
/// a value.
fn envelope_v2_keys(name: &str, value: &str) -> Result<EnvelopeV2Keys> {
    // (generation, ed25519 entry, slh-dsa entry), in the order the generations first appear.
    let mut pairs: Vec<(u64, Option<&str>, Option<&str>)> = Vec::new();
    for entry in value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|e| !e.is_empty())
    {
        let mut parts = entry.splitn(3, ':');
        let (Some(alg), Some(generation), Some(_)) = (parts.next(), parts.next(), parts.next())
        else {
            bail!("{name}: each entry must be <algorithm>:<generation>:<hex key>");
        };
        // Grouped by the generation's value: the form of each entry (decimal digits, no
        // leading zero) is checked by `EnvelopeV2Keys::new` below.
        let Some(generation) = generation
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| generation.parse::<u64>().ok())
            .flatten()
        else {
            bail!("{name}: each entry must carry a decimal signing generation");
        };
        let at = match pairs.iter().position(|(g, _, _)| *g == generation) {
            Some(at) => at,
            None => {
                pairs.push((generation, None, None));
                pairs.len() - 1
            }
        };
        let slot = match alg {
            "ed25519" => &mut pairs[at].1,
            "slh-dsa-sha2-256s" => &mut pairs[at].2,
            _ => {
                bail!("{name}: an entry names an algorithm other than ed25519 or slh-dsa-sha2-256s")
            }
        };
        if slot.replace(entry).is_some() {
            bail!("{name}: a signing generation lists the key of one algorithm twice");
        }
    }
    let mut both = Vec::with_capacity(pairs.len());
    for (_, ed25519, slh_dsa) in pairs {
        let (Some(ed25519), Some(slh_dsa)) = (ed25519, slh_dsa) else {
            bail!("{name}: each signing generation needs both of its keys (ed25519 and slh-dsa-sha2-256s)");
        };
        both.push((ed25519, slh_dsa));
    }
    EnvelopeV2Keys::new(&both).map_err(|e| anyhow::anyhow!("{name}: {e}"))
}

/// The post-quantum floor of a run, from the setting `OHTTP_E2E_PQ_FLOOR`: none when unset, else
/// `none` or `pq1`; any other value is an error naming the variable, never the value.
fn pq_floor_setting(value: Option<&str>) -> Result<PqFloor> {
    match value {
        None => Ok(PqFloor::None),
        Some(name) => PqFloor::from_name(name)
            .ok_or_else(|| anyhow::anyhow!("OHTTP_E2E_PQ_FLOOR must be none or pq1")),
    }
}

/// The anti-rollback state of a run without `OHTTP_E2E_ROLLBACK_STATE`: in memory, so every
/// such run starts as a first use (it accepts any envelope its keys verify, at its floor).
#[derive(Default)]
struct MemoryState(Mutex<Option<Vec<u8>>>);

impl MemoryState {
    fn version(&self) -> u64 {
        let stored = self.0.lock().unwrap_or_else(|e| e.into_inner());
        stored.as_deref().map_or(0, rollback_blob_version)
    }
}

impl RollbackStorage for MemoryState {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    fn compare_and_swap(
        &self,
        expected_version: u64,
        blob: &[u8],
    ) -> Result<CasOutcome, StorageError> {
        let mut stored = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if stored.as_deref().map_or(0, rollback_blob_version) != expected_version {
            return Ok(CasOutcome::Conflict);
        }
        *stored = Some(blob.to_vec());
        Ok(CasOutcome::Written)
    }

    fn confirm(&self, expected_version: u64) -> Result<CasOutcome, StorageError> {
        Ok(if self.version() == expected_version {
            CasOutcome::Written
        } else {
            CasOutcome::Conflict
        })
    }
}

/// The configuration to seal to out of the version 2 envelope `body` of `network`, verified
/// with `keys` and accepted by the anti-rollback state (the file `state`, or a fresh one in
/// memory) at `now`; with it the envelope's `not_after` and the effective floor of the run (the
/// higher of `floor` and the one the state holds after the envelope, its signed floor included):
/// the configuration is the strongest suite the envelope offers at that floor. An envelope below
/// `floor` is refused by the state before anything is written to it. A failure of the state
/// file itself names `OHTTP_E2E_ROLLBACK_STATE` (never the path).
fn open_envelope_v2(
    body: &[u8],
    network: Network,
    keys: EnvelopeV2Keys,
    floor: PqFloor,
    state: Option<&str>,
    now: u64,
) -> Result<(SuiteKeyConfig, u64, PqFloor)> {
    let storage: Box<dyn RollbackStorage> = match state {
        Some(path) => Box::new(zodl_ohttp_client::FileRollbackStorage::new(path)),
        None => Box::<MemoryState>::default(),
    };
    let rollback = AntiRollback::new(network, CompiledFloors::new(floor, 0), storage);
    let verifier = EnvelopeV2Verifier::new(network, keys, Arc::new(rollback))?;
    let accepted = verifier.accept(body, now).map_err(|e| match e {
        zodl_ohttp_client::Error::Rollback(
            RollbackError::Storage(_)
            | RollbackError::UnreadableState
            | RollbackError::Contended
            | RollbackError::OtherNetwork,
        ) if state.is_some() => anyhow::anyhow!("OHTTP_E2E_ROLLBACK_STATE: {e}"),
        e => e.into(),
    })?;
    let effective = floor.max(accepted.floor());
    let config = SuiteKeyConfig::select(accepted.configs(), effective)?;
    Ok((config, accepted.not_after(), effective))
}

/// The `key selected` line of the version 1 sources, which only ever give the classic suite:
/// unchanged since before the version 2 source.
const CLASSIC_KEY_SELECTED: &str = "    key selected: kem=0x0020 kdf=0x0001 aead=0x0001";

/// The `key selected` line of the version 2 source, which names the suite a run seals under: its
/// ids and name, never the key id (which would tell which of the gateway's keys the run used).
fn key_selected_line(config: &SuiteKeyConfig) -> String {
    let suite = config.suite();
    format!(
        "    key selected: kem=0x{:04x} kdf=0x{:04x} aead=0x{:04x} suite={}",
        suite.kem_id(),
        suite.kdf_id(),
        suite.aead_id(),
        suite.name()
    )
}

/// The names of the eight per-network variables (`OHTTP_E2E_*_<NET>`).
fn config_var_names() -> Vec<String> {
    [Network::Mainnet, Network::Testnet]
        .into_iter()
        .flat_map(|network| {
            CONFIG_VARS.map(|prefix| format!("{prefix}_{}", network.as_str().to_ascii_uppercase()))
        })
        .collect()
}

/// The check every run makes of the per-network variables before anything is sent, whatever
/// the key-configuration source: one that is not Unicode is an error naming it ([`setting`]).
/// Nothing else is checked here: whether a network's configuration is complete and valid
/// matters only to a run that uses it ([`networks_from`]).
fn config_vars_are_unicode(var: impl Fn(&str) -> Result<String, std::env::VarError>) -> Result<()> {
    for name in config_var_names() {
        setting(&name, var(&name))?;
    }
    for network in [Network::Mainnet, Network::Testnet] {
        let name = v2_keys_var(network);
        setting(&name, var(&name))?;
    }
    Ok(())
}

/// [`networks_from`] the process environment.
fn networks() -> Result<OhttpNetworks> {
    networks_from(|name| std::env::var(name))
}

/// The network named `name`.
fn network_named(name: &str) -> Result<Network> {
    Network::from_name(name).ok_or_else(|| anyhow::anyhow!("network must be mainnet or testnet"))
}

/// The signing key configured for `network`.
fn signer(networks: &OhttpNetworks, network: Network) -> Result<VerifyingKey> {
    match networks.get(network) {
        Some(config) => Ok(*config.signing_pubkey()),
        None => bail!(
            "no OHTTP configuration for {0}: set the OHTTP_E2E_*_{1} variables",
            network.as_str(),
            network.as_str().to_ascii_uppercase()
        ),
    }
}

/// A setting read from the environment, `value` being what `std::env::var(name)` gave: not
/// present or empty is unset (`None`); a value that is not Unicode is an error naming the
/// variable, never the value (it is not silently read as unset).
fn setting(name: &str, value: Result<String, std::env::VarError>) -> Result<Option<String>> {
    match value {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} is not valid Unicode"),
    }
}

/// A setting whose empty value is a value, `value` being what `std::env::var(name)` gave: not
/// present is unset (`None`), empty is `Some("")`; a value that is not Unicode is an error
/// naming the variable, never the value, as for [`setting`].
fn raw_setting(name: &str, value: Result<String, std::env::VarError>) -> Result<Option<String>> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} is not valid Unicode"),
    }
}

/// [`setting`] of the process environment.
fn env_setting(name: &str) -> Result<Option<String>> {
    setting(name, std::env::var(name))
}

/// The network of a run, from the setting `NETWORK`: mainnet when unset, else the network it
/// names; any other value is an error, which does not repeat it.
fn network_setting(value: Option<&str>) -> Result<Network> {
    match value {
        None => Ok(Network::Mainnet),
        Some(name) => {
            network_named(name).map_err(|_| anyhow::anyhow!("NETWORK must be mainnet or testnet"))
        }
    }
}

/// Whether the switch `name` is on: `1` is, unset is not, any other value is an error naming
/// `name` (never the value).
fn switch_setting(name: &str, value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => bail!("{name} must be 1 or unset"),
    }
}

/// Whether the setting `OHTTP_E2E_PLAIN_HTTP_RELAY` opts in to `http://` relay URLs
/// ([`switch_setting`]).
fn plain_http_setting(value: Option<&str>) -> Result<bool> {
    switch_setting("OHTTP_E2E_PLAIN_HTTP_RELAY", value)
}

/// Whether the setting `OHTTP_E2E_DUMP_HEADERS` asks for the number of outer response headers
/// ([`switch_setting`]: `0`, like any value but `1`, is an error, not off).
fn dump_headers_setting(value: Option<&str>) -> Result<bool> {
    switch_setting("OHTTP_E2E_DUMP_HEADERS", value)
}

/// The pause between the sends of `OHTTP_E2E_REPLAY_URLS`, in milliseconds, from the setting
/// `OHTTP_E2E_REPLAY_GAP_MS`: 0 when unset, else the number it gives in decimal digits; any
/// other value is an error naming the variable, never the value.
fn replay_gap_setting(value: Option<&str>) -> Result<u64> {
    let Some(value) = value else { return Ok(0) };
    let digits = value.bytes().all(|b| b.is_ascii_digit());
    match value.parse::<u64>() {
        Ok(gap) if digits => Ok(gap),
        _ => bail!("OHTTP_E2E_REPLAY_GAP_MS must be a number of milliseconds (digits) or unset"),
    }
}

/// Where the key configuration of a run comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeySource {
    /// The signed envelope (`application/json`), verified against the network's signing key.
    Signed,
    /// The unsigned `application/ohttp-keys` document, trusted as served.
    Plain,
    /// The version 2 envelope (`/ohttp-configs/signed/v2`, binary, signed with Ed25519 and
    /// SLH-DSA-SHA2-256s), verified against `OHTTP_E2E_ENVELOPE_V2_KEYS_<NET>` and the
    /// anti-rollback state; the only source that offers the hybrid suite.
    SignedV2,
}

/// The key-configuration source: the setting `OHTTP_E2E_KEY_CONFIG_SOURCE` (`signed`, `signed-v2`
/// or `plain`) when it is set; otherwise, for compatibility with older invocations, the guess this
/// tool used to make: signed when the config URL contains `/signed`. The flag `guessed` is true for
/// the guess ([`verified_as_signed`] then looks at the answer too). The guess is deprecated
/// ([`GUESS_DEPRECATED`]): a later version will require the setting.
fn key_source(explicit: Option<&str>, config_url: &str) -> Result<(KeySource, bool)> {
    match explicit {
        Some("signed") => Ok((KeySource::Signed, false)),
        Some("plain") => Ok((KeySource::Plain, false)),
        Some("signed-v2") => Ok((KeySource::SignedV2, false)),
        Some(_) => bail!("OHTTP_E2E_KEY_CONFIG_SOURCE must be signed, signed-v2 or plain"),
        None if config_url.contains("/signed") => Ok((KeySource::Signed, true)),
        None => Ok((KeySource::Plain, true)),
    }
}

/// The warning, on standard error, of a run whose key-configuration source is guessed.
const GUESS_DEPRECATED: &str = "warning: guessing the key-configuration source from the URL and \
     the answer's Content-Type is deprecated and will be removed in a later version; set \
     OHTTP_E2E_KEY_CONFIG_SOURCE=signed or OHTTP_E2E_KEY_CONFIG_SOURCE=plain";

/// Whether the fetched key configuration is verified as a signed envelope: a signed source
/// always, whatever the answer's `Content-Type`; a guessed source also when the answer is
/// labelled `application/json` (the old guess); an explicit `plain` never.
fn verified_as_signed(source: KeySource, guessed: bool, content_type: &str) -> bool {
    source == KeySource::Signed || (guessed && content_type.contains("application/json"))
}

/// The relay URL `value` in its canonical form (`OhttpConfig::relay_url`), as a wallet posts to
/// it; a URL the configuration rules refuse is an error naming `what` and the rule, never the
/// value. With `plain_http` (`OHTTP_E2E_PLAIN_HTTP_RELAY=1`, for a relay or an origin checked
/// over plain HTTP inside a test network) an `http://` URL is accepted too, under the same rules
/// but the scheme, and canonical the same way (no `:80` instead of no `:443`). Without it an
/// `http://` URL is refused with an error that names the variable. The scheme is read as
/// written, as the configuration rules read `https://`: in lower case only, so `HTTP://` is
/// refused (with or without the opt-in) like `HTTPS://`.
fn relay_url_arg(what: &str, value: &str, plain_http: bool) -> Result<String> {
    let refused = |e: ConfigError| anyhow::anyhow!("{what}: {e}");
    let scheme_is = |scheme: &str| {
        value
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    };
    if (scheme_is("http://") || scheme_is("https://"))
        && !(value.starts_with("http://") || value.starts_with("https://"))
    {
        bail!("{what}: the scheme must be written in lower case (http:// or https://)");
    }
    let Some(rest) = value.strip_prefix("http://") else {
        return canonical_relay_url(value).map_err(refused);
    };
    if !plain_http {
        bail!("{what}: an http:// URL needs OHTTP_E2E_PLAIN_HTTP_RELAY=1");
    }
    let canonical = canonical_relay_url(&format!("https://{rest}")).map_err(refused)?;
    // The https:// form drops a `:443`, which is not the default port of http://.
    let port_443 = url::Url::parse(value).ok().and_then(|url| url.port()) == Some(443);
    let after = &canonical["https://".len()..];
    let (authority, path) = after.split_at(after.find('/').unwrap_or(after.len()));
    let authority = if port_443 {
        format!("{authority}:443")
    } else {
        authority
            .strip_suffix(":80")
            .unwrap_or(authority)
            .to_string()
    };
    Ok(format!("http://{authority}{path}"))
}

/// `OHTTP_E2E_REPLAY_URLS` (comma-separated, blanks around and empty entries ignored), each URL
/// checked and canonical as [`relay_url_arg`] makes it; every entry is checked before anything
/// is sent, and the first one refused fails the run, named by its position in the value as
/// written (from 0, empty entries counted: in `a,,b` the entry `b` is entry 2). The run's
/// output (`[XREPLAY i]`, the trace suffix `-r{i}`) numbers the sends instead, in the order
/// sent: there `b` is 1. A value without
/// any URL (only commas and blanks) is an error too: the run would send nothing and succeed.
fn replay_urls(value: &str, plain_http: bool) -> Result<Vec<String>> {
    let urls: Vec<String> = value
        .split(',')
        .map(str::trim)
        .enumerate()
        .filter(|(_, url)| !url.is_empty())
        .map(|(i, url)| relay_url_arg(&format!("OHTTP_E2E_REPLAY_URLS entry {i}"), url, plain_http))
        .collect::<Result<_>>()?;
    if urls.is_empty() {
        bail!("OHTTP_E2E_REPLAY_URLS names no URL");
    }
    Ok(urls)
}

/// The headers of a DNS-over-HTTPS query: those of the library's signed key-configuration fetch
/// (`Accept-Encoding`, `Accept-Language`, `User-Agent`, all fixed), with `Accept` asking for
/// `application/dns-json`.
fn doh_headers(headers: &OuterHeaders) -> Vec<(&'static str, String)> {
    let mut list: Vec<(&'static str, String)> = headers
        .key_fetch_signed(None)
        .into_iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("accept"))
        .collect();
    list.insert(0, ("Accept", "application/dns-json".to_string()));
    list
}

fn usage() -> ! {
    eprintln!("usage: ohttp-e2e <config_url> <relay_url> <authority> <method> <path> [trace_id] [grpc|http] [body_hex]");
    eprintln!("       ohttp-e2e --key-config-source dns <network>");
    eprintln!("       ohttp-e2e --split <network> <count> <authority> <path>");
    eprintln!(
        "  <relay_url>: an https:// relay URL the configuration rules accept (others are refused)"
    );
    eprintln!("  env: OHTTP_E2E_PLAIN_HTTP_RELAY=1: accept http:// relay and replay URLs too");
    eprintln!(
        "  env: OHTTP_E2E_KEY_CONFIG_SOURCE=signed|signed-v2|plain: the key configuration at <config_url>;"
    );
    eprintln!("       signed-v2: the version 2 envelope (OHTTP_E2E_ENVELOPE_V2_KEYS_<NET>), the hybrid suite");
    eprintln!(
        "       unset: signed if <config_url> contains /signed or the answer is application/json"
    );
    eprintln!("       (deprecated: the guess will be removed; set the variable)");
    eprintln!(
        "  env: OHTTP_E2E_PQ_FLOOR=none|pq1, OHTTP_E2E_ROLLBACK_STATE=<file>: signed-v2 only"
    );
    eprintln!("  env: NETWORK=mainnet|testnet (for signed config verification, default mainnet)");
    eprintln!("  env: OHTTP_E2E_DUMP_HEADERS=1: print the number of outer response headers");
    eprintln!("  env: OHTTP_E2E_REPLAY=1, OHTTP_E2E_EXPECT_OK=1: 1 or unset/empty only");
    eprintln!("  env: OHTTP_E2E_REPLAY_GAP_MS=<digits>: pause between OHTTP_E2E_REPLAY_URLS sends");
    eprintln!("  an exchange run reads these before anything is sent. The DNS and split modes");
    eprintln!("  read the four network variables below and OHTTP_E2E_RELAY_WEIGHTS_PUBKEY_<NET>");
    eprintln!("  (split also OHTTP_E2E_SPLIT_KEYS); of the others they only look, as raw values,");
    eprintln!("  at OHTTP_E2E_PQ_FLOOR and OHTTP_E2E_ROLLBACK_STATE (refused when set) and");
    eprintln!("  OHTTP_E2E_KEY_CONFIG_SOURCE (refused when signed-v2).");
    eprintln!("  Empty counts as unset for");
    eprintln!("  OHTTP_E2E_KEY_CONFIG_SOURCE, NETWORK, OHTTP_E2E_PLAIN_HTTP_RELAY,");
    eprintln!("  OHTTP_E2E_DUMP_HEADERS, OHTTP_E2E_REPLAY, OHTTP_E2E_EXPECT_OK,");
    eprintln!("  OHTTP_E2E_REPLAY_GAP_MS, OHTTP_E2E_REPLAY_URLS, OHTTP_E2E_PQ_FLOOR,");
    eprintln!(
        "  OHTTP_E2E_ROLLBACK_STATE, OHTTP_E2E_EXTRA_HEADERS and OHTTP_E2E_*_<NET>. A refused"
    );
    eprintln!("  value of the first ten fails the run (OHTTP_E2E_PQ_FLOOR or");
    eprintln!("  OHTTP_E2E_ROLLBACK_STATE set without signed-v2 included, and with signed-v2 a");
    eprintln!(
        "  missing or invalid OHTTP_E2E_ENVELOPE_V2_KEYS_<NET>), as does a non-Unicode value"
    );
    eprintln!("  of any of them or of OHTTP_E2E_REQUEST_ID (sent, even when empty, only without");
    eprintln!("  the replay settings).");
    eprintln!("  OHTTP_E2E_EXTRA_HEADERS, OHTTP_E2E_REQUEST_ID and OHTTP_E2E_*_<NET> (unless");
    eprintln!("  used) are checked for Unicode only: an extra header entry without ':' is");
    eprintln!("  ignored, a header HTTP refuses fails at the send");
    eprintln!("  env: OHTTP_E2E_{{GATEWAY_HOST,RELAY_URL,KEYS_DNS_NAME,SIGNING_PUBKEY}}_{{MAINNET,TESTNET}}:");
    eprintln!("       the OHTTP configuration of each network, needed for signed configs and DNS");
    eprintln!("  --key-config-source dns: fetch and verify envelope from DNS-over-HTTPS");
    eprintln!(
        "  --split: <count> gRPC POSTs of an empty message to <authority><path>, each through"
    );
    eprintln!("       the relay the library chooses (OHTTP_E2E_RELAY_URL_<NET> may list relays);");
    eprintln!("       prints the relay weights in force and the count per relay position");
    eprintln!("  env: OHTTP_E2E_RELAY_WEIGHTS_PUBKEY_<NET>: the relay weights key (optional)");
    eprintln!("  env: OHTTP_E2E_SPLIT_KEYS=dns: --split reads the envelope from DNS, not a relay");
    std::process::exit(2)
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();

    // The version 2 settings belong to an exchange run with the version 2 source: the DNS and
    // split modes seal (or verify) only under version 1, so a floor set for them is refused
    // rather than silently not kept.
    // Read as raw values: these modes never read the variables otherwise, so a value that is
    // not Unicode does not fail them now either; only a set (non-empty) floor or state file and
    // the exact value `signed-v2` are refused.
    if (a.len() == 4 && a[1] == "--key-config-source" && a[2] == "dns")
        || (a.len() == 6 && a[1] == "--split")
    {
        for name in ["OHTTP_E2E_PQ_FLOOR", "OHTTP_E2E_ROLLBACK_STATE"] {
            if std::env::var_os(name).is_some_and(|value| !value.is_empty()) {
                bail!("{name} is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2");
            }
        }
        if std::env::var_os("OHTTP_E2E_KEY_CONFIG_SOURCE").as_deref()
            == Some(std::ffi::OsStr::new("signed-v2"))
        {
            bail!(
                "OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2 is read only by an exchange run, not by \
                 --key-config-source dns or --split"
            );
        }
    }
    // DNS key config test mode
    if a.len() == 4 && a[1] == "--key-config-source" && a[2] == "dns" {
        return dns_key_config_test(&a[3]);
    }
    if a.len() == 6 && a[1] == "--split" {
        return split_test(&a[2], &a[3], &a[4], &a[5]);
    }

    if a.len() < 6 {
        usage()
    }
    let (config_url, relay_arg, authority, method, path) = (&a[1], &a[2], &a[3], &a[4], &a[5]);
    // The settings below are read before anything is sent, each checked as its reader says
    // (an empty variable is unset, a refused or non-Unicode value fails the run). This is the
    // exchange run only: the DNS and split modes read none of them but the per-network
    // variables, and refuse the version 2 settings (above).
    // The opt-in to http:// relay and replay URLs.
    let plain_http = plain_http_setting(env_setting("OHTTP_E2E_PLAIN_HTTP_RELAY")?.as_deref())?;
    // Posted to as a wallet would: the relay URL in its canonical form (`OhttpConfig::relay_url`).
    // A URL the configuration rules refuse fails the run.
    let relay_url = &relay_url_arg("relay URL", relay_arg, plain_http)?;
    let replay = match env_setting("OHTTP_E2E_REPLAY_URLS")? {
        Some(urls) => Some(replay_urls(&urls, plain_http)?),
        None => None,
    };
    let (source, guessed) = key_source(
        env_setting("OHTTP_E2E_KEY_CONFIG_SOURCE")?.as_deref(),
        config_url,
    )?;
    let network = network_setting(env_setting("NETWORK")?.as_deref())?;
    let dump_headers = dump_headers_setting(env_setting("OHTTP_E2E_DUMP_HEADERS")?.as_deref())?;
    let replay_twice = switch_setting(
        "OHTTP_E2E_REPLAY",
        env_setting("OHTTP_E2E_REPLAY")?.as_deref(),
    )?;
    let expect_ok = switch_setting(
        "OHTTP_E2E_EXPECT_OK",
        env_setting("OHTTP_E2E_EXPECT_OK")?.as_deref(),
    )?;
    let replay_gap = replay_gap_setting(env_setting("OHTTP_E2E_REPLAY_GAP_MS")?.as_deref())?;
    // The version 2 envelope's settings: its keys, the floor and the anti-rollback state file.
    // Only a run with the version 2 source reads them; set for another run, they are an error
    // rather than silently ignored (a floor the run could not keep).
    let pq_floor_value = env_setting("OHTTP_E2E_PQ_FLOOR")?;
    // Parsed only for the version 2 source; any value set for another source is refused below
    // as a setting that source does not read.
    let pq_floor = if source == KeySource::SignedV2 {
        pq_floor_setting(pq_floor_value.as_deref())?
    } else {
        PqFloor::None
    };
    let rollback_state = env_setting("OHTTP_E2E_ROLLBACK_STATE")?;
    let v2_keys = if source == KeySource::SignedV2 {
        // The state file's directory must exist (the file is created on the first write): checked
        // here, before anything is sent, rather than after the key configuration was fetched.
        if let Some(path) = &rollback_state {
            let dir = match std::path::Path::new(path).parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => std::path::Path::new("."),
            };
            if !dir.is_dir() {
                bail!("OHTTP_E2E_ROLLBACK_STATE: the directory of the state file does not exist");
            }
            // A file: no trailing separator, and, when it exists, a regular file (never a
            // directory, a FIFO or a device, which a read would block on or fail).
            // A last component `.` names a directory too (and `Path::parent` would skip it).
            let names_dir =
                path.ends_with(std::path::is_separator) || path == "." || path.ends_with("/.");
            let path = std::path::Path::new(path);
            // Only a file that does not exist yet is fine besides a regular file: any other
            // failure to look at it (a component that is a file, no permission) is refused here.
            let not_a_file = match std::fs::metadata(path) {
                Ok(meta) => !meta.is_file(),
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            };
            if names_dir || path.file_name().is_none() || not_a_file {
                bail!("OHTTP_E2E_ROLLBACK_STATE: must name a regular file, not a directory");
            }
        }
        let name = v2_keys_var(network);
        match env_setting(&name)? {
            Some(value) => Some(envelope_v2_keys(&name, &value)?),
            None => bail!("{name} is needed with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2"),
        }
    } else {
        if pq_floor_value.is_some() {
            bail!("OHTTP_E2E_PQ_FLOOR is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2");
        }
        if rollback_state.is_some() {
            bail!(
                "OHTTP_E2E_ROLLBACK_STATE is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2"
            );
        }
        None
    };
    // These two are checked for Unicode only. An extra-headers entry without a `:` is ignored;
    // a name or value HTTP does not allow is refused when a request carrying it is built, not
    // here: for the extra headers that is the key-configuration request, before anything is
    // sent. The request id goes, as given (an empty value as an empty X-Request-Id), only on
    // the relay request of a run without the replay settings; with OHTTP_E2E_REPLAY=1 or
    // OHTTP_E2E_REPLAY_URLS it is neither sent nor refused.
    let request_id = raw_setting(
        "OHTTP_E2E_REQUEST_ID",
        std::env::var("OHTTP_E2E_REQUEST_ID"),
    )?;
    let extra = extra_headers(env_setting("OHTTP_E2E_EXTRA_HEADERS")?.as_deref());
    // Their contents are checked only by a run that uses them (a signed source, below).
    config_vars_are_unicode(|name| std::env::var(name))?;
    // After the checks above (not the arguments, read below): an exchange run that fails on
    // one of them does not warn about the guess.
    if guessed {
        eprintln!("{GUESS_DEPRECATED}");
        // The version 2 envelope is never guessed: point at its source (standard error only;
        // the guessed run is otherwise as before).
        if url::Url::parse(config_url)
            .is_ok_and(|url| url.path().trim_end_matches('/').ends_with("/signed/v2"))
        {
            eprintln!(
                "note: the version 2 envelope is read with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2"
            );
        }
        println!(
            "    key configuration source guessed: OHTTP_E2E_KEY_CONFIG_SOURCE is not set \
             (signed|plain)"
        );
    }
    // The exact header sets of `zodl-ohttp-client`, as every wallet preset sends them.
    let headers = OuterHeaders::LIBRARY;
    let trace_id = a.get(6).cloned().unwrap_or_default();
    let trace = (!trace_id.is_empty()).then_some(trace_id.as_str());
    let kind = a.get(7).cloned().unwrap_or_else(|| "grpc".into());
    let body: Vec<u8> = match a.get(8) {
        Some(h) => hex::decode(h)?,
        None => {
            if kind == "grpc" {
                vec![0, 0, 0, 0, 0]
            } else {
                vec![]
            }
        }
    };

    let http = http_client(60)?;

    // 1. key config (application/ohttp-keys, length-prefixed OR signed JSON OR the binary
    // version 2 envelope)
    let t = Instant::now();
    // OHTTP_E2E_EXTRA_HEADERS go on this GET too: an origin checked directly (no relay in front)
    // with RELAY_SECRET_ON_KEY_CONFIG=require wants X-Relay-Secret on the key configuration.
    let mut kb = http.get(config_url);
    let fetch_headers = match source {
        KeySource::Signed => headers.key_fetch_signed(None),
        KeySource::Plain => headers.key_fetch_plain(None),
        KeySource::SignedV2 => headers.key_fetch_envelope_v2(None),
    };
    for (k, v) in fetch_headers {
        kb = kb.header(k, v)
    }
    for (k, v) in &extra {
        kb = kb.header(k, v)
    }
    let resp = net(not_redirected(net(kb.send())?)?.error_for_status())?;
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let kc_raw = net(resp.bytes())?;

    let config: SuiteKeyConfig = if source == KeySource::SignedV2 {
        let Some(keys) = v2_keys else {
            bail!("the version 2 source has no keys");
        };
        println!(
            "[1] v2 envelope {} bytes in {:?} (network={})",
            kc_raw.len(),
            t.elapsed(),
            network.as_str()
        );
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let (config, not_after, floor) = open_envelope_v2(
            &kc_raw,
            network,
            keys,
            pq_floor,
            rollback_state.as_deref(),
            now,
        )?;
        println!(
            "envelope-v2: OK not_after={not_after} effective_floor={} state={}",
            floor.as_str(),
            if rollback_state.is_some() {
                "file"
            } else {
                "memory"
            }
        );
        config
    } else if verified_as_signed(source, guessed, &content_type) {
        println!(
            "[1] signed config {} bytes in {:?} (network={})",
            kc_raw.len(),
            t.elapsed(),
            network.as_str()
        );
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let signer = signer(&networks()?, network)?;
        let keys = open_signed_config(&kc_raw, network.as_str(), &signer, now)?;
        println!("signed-configs: OK not_after={}", keys.not_after);
        KeyConfig::select(&keys.document)?.into()
    } else {
        println!("[1] key config {} bytes in {:?}", kc_raw.len(), t.elapsed());
        KeyConfig::select(&kc_raw)?.into()
    };
    // The suite only: the key id would tell which of the gateway's keys this run used. The
    // version 1 sources only ever give the classic suite and keep their line as it was.
    if source == KeySource::SignedV2 {
        println!("{}", key_selected_line(&config));
    } else {
        println!("{CLASSIC_KEY_SELECTED}");
    }

    // 2. BHTTP known-length request
    let mut request = Request::new(method.as_str(), authority.as_str(), path.as_str());
    if kind == "grpc" {
        request = request
            .header("content-type", "application/grpc")
            .header("te", "trailers");
    } else {
        request = request.header("accept", "application/json");
        if !body.is_empty() {
            request = request.header("content-type", "application/json");
        }
    }
    // A run with a trace id (any non-empty one) is a synthetic check: it also marks itself inside
    // the encapsulated request (`x-ohttp-synthetic: 1`), which reaches the gateway whatever the
    // relay passes on of the outer headers. One bit; the gateway removes it before any backend
    // sees the request. Unlike the rest of the header set it is not what a wallet sends: the
    // request is about 20 bytes longer.
    if trace.is_some() {
        request = request.header("x-ohttp-synthetic", "1");
    }
    let request = request.body(body.clone());

    // 3. HPKE seal as a chunked request (draft-ietf-ohai-chunked-ohttp-08 §6.1). The classic
    // suite as before; the hybrid one padded for its suite, as a wallet seals it, so that the
    // sealed request is as long as a classic one of the same size class.
    let (plain, (req, opener)) = match &config {
        SuiteKeyConfig::X25519(classic) => {
            let plain = encode_request(&request)?;
            let sealed = encapsulate_chunked_request(classic, &plain)?;
            (plain, sealed)
        }
        other => {
            let plain = encode_request_for_suite(&request, other.suite())?;
            let sealed = encapsulate_chunked_request_for(other, &plain)?;
            (plain, sealed)
        }
    };
    println!(
        "[2] inner request ({} B bhttp, {} B body) -> {} B ohttp-chunked-req",
        plain.len(),
        body.len(),
        req.len()
    );

    // 4. POST to relay
    let t = Instant::now();
    let post = |url: &str, trace: Option<&str>| {
        let mut rb = http.post(url).body(req.clone());
        for (k, v) in headers.relay_post(trace) {
            rb = rb.header(k, v)
        }
        rb
    };
    let mut rb = post(relay_url, trace);
    // Optional: send a client-chosen X-Request-Id to check that the relay replaces it (it MUST).
    if let Some(rid) = &request_id {
        rb = rb.header("X-Request-Id", rid)
    }
    // Optional arbitrary outer headers for relay hardening tests: "Name: value|Name2: value2".
    for (k, v) in &extra {
        rb = rb.header(k, v)
    }

    // Cross-origin replay test: OHTTP_E2E_REPLAY_URLS="urlA,urlB[,urlC...]" sends the SAME sealed
    // bytes to each URL in order (same extra headers), printing the outer status and latency of
    // each. OHTTP_E2E_REPLAY_GAP_MS (default 0) sleeps between sends. The first send is expected 200,
    // every later one 409 when the origins share replay state.
    // Each URL is canonicalized and checked like the relay URL, before the first send.
    if let Some(urls) = replay {
        let gap = replay_gap;
        for (i, url) in urls.iter().enumerate() {
            if i > 0 && gap > 0 {
                std::thread::sleep(std::time::Duration::from_millis(gap));
            }
            let replay_trace = trace.map(|t| format!("{t}-r{i}"));
            let mut r = post(url.as_str(), replay_trace.as_deref());
            for (k, v) in &extra {
                r = r.header(k, v)
            }
            let t = Instant::now();
            let resp = net(r.send())?;
            let status = resp.status();
            let body = net(resp.bytes())?;
            println!(
                "[XREPLAY {i}] -> HTTP {} in {:?} ({} B)",
                status,
                t.elapsed(),
                body.len()
            );
        }
        return Ok(());
    }

    // Replay test: send the same request twice if OHTTP_E2E_REPLAY=1
    if replay_twice {
        println!("[REPLAY TEST] Sending request twice to test replay protection");
        let resp1 = net(post(relay_url, trace).send())?;
        println!("[REPLAY 1] HTTP {}", resp1.status());
        std::thread::sleep(std::time::Duration::from_millis(100));
        let resp2 = net(post(relay_url, trace).send())?;
        let status2 = resp2.status();
        println!("[REPLAY 2] HTTP {}", status2);
        if status2.as_u16() == 409 {
            println!("[REPLAY TEST] PASS: Second request rejected with 409");
        } else {
            bail!("REPLAY TEST FAILED: Expected 409, got {}", status2);
        }
        return Ok(());
    }

    let resp = net(rb.send())?;
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let rbody = net(resp.bytes())?;
    let sealed_answer = hdrs
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains(CONTENT_TYPE_CHUNKED_RES));
    // Kinds and counts only: neither the relay's request id nor any header value.
    println!(
        "[3] relay -> HTTP {} in {:?}, {} B, {}, x-request-id {}",
        status,
        t.elapsed(),
        rbody.len(),
        if sealed_answer {
            "a sealed response"
        } else {
            "not a sealed response"
        },
        if hdrs.contains_key("x-request-id") {
            "present"
        } else {
            "absent"
        }
    );
    if dump_headers {
        println!("    {} response headers", hdrs.len());
    }
    if !status.is_success() {
        bail!("relay returned {status}")
    }
    if !sealed_answer {
        bail!("the relay's answer is not labelled {CONTENT_TYPE_CHUNKED_RES}")
    }

    // 5. Open the chunked response (§6.2) and parse the indeterminate-length BHTTP inner response
    let t = Instant::now();
    let plaintext = opener.open(&rbody)?;
    // The codec reading (not decode_response): it keeps the trailer section, where a streamed
    // gRPC response carries grpc-status.
    let inner = decode_bhttp_response(&plaintext, &DecodeOptions::HTTP_STATUS)?;
    println!(
        "[4] inner response status={} ({} B plain incl. padding, {} B body) in {:?}",
        inner.status,
        plaintext.len(),
        inner.body.len(),
        t.elapsed()
    );
    for (name, value) in inner.headers_utf8_lossy() {
        println!("    {name}: {value}");
    }
    for (name, value) in inner.trailers_latin1() {
        println!("    (trailer) {name}: {value}");
    }
    if !inner.body.is_empty() {
        if let Ok(s) = std::str::from_utf8(&inner.body) {
            println!("\n{s}");
        } else {
            println!("hex: {}", hex::encode(&inner.body));
        }
    }
    // OHTTP_E2E_EXPECT_OK=1 (periodic checks): fail unless the inner response is a success,
    // i.e. inner 200 and, for gRPC, grpc-status 0.
    if expect_ok {
        if inner.status != 200 {
            bail!("inner status {}", inner.status)
        }
        if let Some(gs) = inner.field("grpc-status") {
            if gs != b"0" {
                bail!("grpc-status {}", String::from_utf8_lossy(gs))
            }
        } else if kind == "grpc" {
            bail!("no grpc-status in the inner response")
        }
    }
    Ok(())
}

fn dns_key_config_test(network_str: &str) -> Result<()> {
    let network = network_named(network_str)?;
    let networks = networks()?;

    let http = http_client(30)?;

    println!("DNS key config test for {}", network.as_str());
    // Fails without a configuration for the network.
    signer(&networks, network)?;
    // The query URL names the network's keys DNS name, so neither it nor a transport error
    // that would repeat it is printed: a resolver is named by its host, a failure by its kind.
    println!("Resolvers: {}", DOH_RESOLVERS.len());

    for (i, resolver) in DOH_RESOLVERS.iter().enumerate() {
        println!("\n[{}] Trying resolver {}", i + 1, resolver_label(resolver));
        let Some(url) = doh_query_url(&networks, resolver, network) else {
            bail!("no key-configuration DNS name for {}", network.as_str());
        };

        let t = Instant::now();
        let mut query = http.get(&url);
        for (k, v) in doh_headers(&OuterHeaders::LIBRARY) {
            query = query.header(k, v)
        }
        let resp = match query.send() {
            Ok(r) => r,
            Err(e) => {
                println!("    ERROR: {}", transport_failure(&e));
                continue;
            }
        };

        if resp.status().is_redirection() {
            println!("    ERROR: redirected");
            continue;
        }
        if !resp.status().is_success() {
            println!("    ERROR: HTTP {}", resp.status());
            continue;
        }

        let body = match resp.bytes() {
            Ok(b) => b,
            Err(e) => {
                println!("    ERROR reading response body: {}", transport_failure(&e));
                continue;
            }
        };
        println!("    Response: {} bytes in {:?}", body.len(), t.elapsed());

        match envelope_from_doh_json(&networks, &body, network) {
            Ok(envelope) => {
                println!("    Envelope: {} bytes", envelope.len());

                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                match verify_signed_config(
                    &networks,
                    &envelope,
                    network,
                    now,
                    &SignedConfigPolicy::LIBRARY,
                ) {
                    Ok(keys) => {
                        println!("    Signature: OK");
                        println!("    not_after: {}", keys.not_after);
                        if let Some(config) = networks.get(network) {
                            print_relay_weights(config);
                        }

                        match KeyConfig::select(&keys.document) {
                            Ok(_) => {
                                println!("    key selected");
                                println!("    SUCCESS");
                                return Ok(());
                            }
                            Err(e) => {
                                println!("    ERROR selecting key: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        println!("    ERROR verifying signature: {}", e);
                    }
                }
            }
            Err(e) => {
                println!("    ERROR parsing DoH response: {}", e);
            }
        }
    }

    bail!("All DNS resolvers failed")
}

/// The relay weights in force for `config`: the block's id, `seq`, weights and end, or the
/// application's defaults.
fn print_relay_weights(config: &OhttpConfig) {
    match config.relay_weights() {
        RelayWeightsStatus::Block(block) => println!(
            "    relay weights: block {} seq {} weights {:?} not_after {}",
            block.id(),
            block.seq(),
            block.weights(),
            block.not_after()
        ),
        _ => println!("    relay weights: app defaults"),
    }
}

/// The signed envelope of `config`'s gateway, through its relays in list order (the first that
/// answers it).
fn envelope_through_relays(
    http: &reqwest::blocking::Client,
    config: &OhttpConfig,
) -> Result<Vec<u8>> {
    for (i, relay) in config.relays().iter().enumerate() {
        let url = signed_config_url(relay.url(), SignedConfigUrlRule::ReplaceRelaySuffix)?;
        let mut get = http.get(&url);
        for (k, v) in OuterHeaders::LIBRARY.key_fetch_signed(None) {
            get = get.header(k, v)
        }
        match get.send() {
            Ok(resp) if resp.status().is_success() => return Ok(net(resp.bytes())?.to_vec()),
            Ok(resp) => println!("    relay[{i}] envelope: HTTP {}", resp.status()),
            Err(e) => println!("    relay[{i}] envelope: {}", transport_failure(&e)),
        }
    }
    bail!("no relay served the signed key configuration")
}

/// The signed envelope of `network` from the first DNS-over-HTTPS resolver that gives one.
fn envelope_from_dns(
    http: &reqwest::blocking::Client,
    networks: &OhttpNetworks,
    network: Network,
) -> Result<Vec<u8>> {
    for resolver in DOH_RESOLVERS {
        let Some(url) = doh_query_url(networks, resolver, network) else {
            bail!("no key-configuration DNS name for {}", network.as_str());
        };
        let mut query = http.get(&url);
        for (k, v) in doh_headers(&OuterHeaders::LIBRARY) {
            query = query.header(k, v)
        }
        let Ok(resp) = query.send() else { continue };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.bytes() else { continue };
        if let Ok(envelope) = envelope_from_doh_json(networks, &body, network) {
            println!("    envelope from DNS ({})", resolver_label(resolver));
            return Ok(envelope);
        }
    }
    bail!("no resolver gave the signed key configuration")
}

/// `--split <network> <count> <authority> <path>`: `count` gRPC POSTs of an empty message, each
/// through the relay the library chooses (with the shares of a relay weights block when the
/// envelope carries a valid one and a key is configured), the outcome reported back to the
/// selector as a wallet does. Prints the relay weights in force and, per relay position (never
/// a URL), the requests answered with a sealed 200 and the others.
fn split_test(network: &str, count: &str, authority: &str, path: &str) -> Result<()> {
    let network = network_named(network)?;
    let count: usize = count
        .parse()
        .map_err(|_| anyhow::anyhow!("count must be a number"))?;
    let networks = networks()?;
    let Some(config) = networks.get(network) else {
        bail!("no OHTTP configuration for {}", network.as_str());
    };
    let http = http_client(60)?;
    let from_dns = env_setting("OHTTP_E2E_SPLIT_KEYS")?.as_deref() == Some("dns");
    let envelope = if from_dns {
        envelope_from_dns(&http, &networks, network)?
    } else {
        envelope_through_relays(&http, config)?
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let keys = verify_signed_config(
        &networks,
        &envelope,
        network,
        now,
        &SignedConfigPolicy::LIBRARY,
    )?;
    println!(
        "split: {} relays, envelope OK (not_after {})",
        config.relays().len(),
        keys.not_after
    );
    print_relay_weights(config);
    let key = KeyConfig::select(&keys.document)?;
    let request = Request::new("POST", authority, path)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(vec![0; 5]);
    let selector = RelaySelector::global();
    // (answered with a sealed 200, other outcomes) per relay position.
    let mut counts = vec![(0usize, 0usize); config.relays().len()];
    for _ in 0..count {
        let Some((url, probe)) = config.choose_relay_where(|_| true) else {
            bail!("no relay can take the request");
        };
        let index = config
            .relays()
            .iter()
            .position(|relay| relay.url() == url)
            .unwrap_or_default();
        let (sealed, opener) = encapsulate_chunked_request(&key, &encode_request(&request)?)?;
        let mut post = http.post(url).body(sealed);
        for (k, v) in OuterHeaders::LIBRARY.relay_post(None) {
            post = post.header(k, v)
        }
        let sent_at = Instant::now();
        let answered = match post.send() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let sealed_answer = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains(CONTENT_TYPE_CHUNKED_RES));
                let opened = status == 200
                    && sealed_answer
                    && resp.bytes().is_ok_and(|body| opener.open(&body).is_ok());
                if opened {
                    selector.note_success_of_probe(url, sent_at, probe);
                } else if relay_status_fails_over(status) || status == 200 {
                    selector.note_failure_of_probe(url, sent_at, probe);
                } else if relay_status_answered(status) {
                    selector.note_answered_of(url, probe);
                }
                opened
            }
            Err(_) => {
                selector.note_failure_of_probe(url, sent_at, probe);
                false
            }
        };
        if answered {
            counts[index].0 += 1;
        } else {
            counts[index].1 += 1;
        }
    }
    for (i, (ok, failed)) in counts.iter().enumerate() {
        println!("split: relay[{i}] {ok} answered, {failed} other");
    }
    Ok(())
}

/// A resolver as printed: the host of its URL only (`https://dns.example:8443/dns-query` is
/// `dns.example`), as the URL parser reads it.
fn resolver_label(resolver: &str) -> String {
    url::Url::parse(resolver)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "(unparsable resolver URL)".to_string())
}

/// What kind of transport failure `error` is, without its URL (which would name the relay, the
/// key-configuration host or the keys DNS name), host, address, port or message.
fn transport_failure(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "timed out".into()
    } else if error.is_connect() {
        "could not connect".into()
    } else if let Some(status) = error.status() {
        format!("status {}", status.as_u16())
    } else if error.is_body() || error.is_decode() {
        "the response body broke off".into()
    } else if error.is_redirect() {
        "redirected".into()
    } else {
        "request failed".into()
    }
}

/// The HTTP stack of every exchange: as a wallet's, it follows no redirect (a 3xx is an answer,
/// and a failure of the run), and its TLS is a wallet `Client`'s (`relay_tls_config`: TLS 1.3,
/// X25519MLKEM768 only). Unlike a wallet's it speaks plain HTTP too, for an origin checked
/// directly.
fn http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .use_preconfigured_tls(zodl_ohttp_client::relay_tls_config()?)
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// `response`, unless it is a redirect: a wallet follows none, so the run fails, naming the
/// kind only (never the `Location`).
fn not_redirected(response: reqwest::blocking::Response) -> Result<reqwest::blocking::Response> {
    if response.status().is_redirection() {
        bail!("transport: redirected")
    }
    Ok(response)
}

/// `result` with a transport error reduced to its kind ([`transport_failure`]), so that no URL
/// reaches the output through `?`.
fn net<T>(result: reqwest::Result<T>) -> Result<T> {
    result.map_err(|e| anyhow::anyhow!("transport: {}", transport_failure(&e)))
}

/// The setting `OHTTP_E2E_EXTRA_HEADERS="Name: value|Name2: value2"` as (name, value) pairs;
/// unset is none. An entry without a `:` is ignored, and neither names nor values are checked
/// here: one HTTP does not allow fails the run when the request is built.
fn extra_headers(value: Option<&str>) -> Vec<(String, String)> {
    value
        .unwrap_or_default()
        .split('|')
        .filter_map(|kv| kv.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Valid example signing keys: the Ed25519 base point (`1`) and its double (`2`).
    fn key_hex(which: u8) -> String {
        match which {
            1 => "5866666666666666666666666666666666666666666666666666666666666666".into(),
            _ => "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022".into(),
        }
    }

    fn env(pairs: &[(&str, String)]) -> impl Fn(&str) -> Result<String, std::env::VarError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.clone()))
            .collect();
        move |name| map.get(name).cloned().ok_or(std::env::VarError::NotPresent)
    }

    fn testnet() -> Vec<(&'static str, String)> {
        vec![
            (
                "OHTTP_E2E_GATEWAY_HOST_TESTNET",
                "ohttp-gateway-testnet.example".into(),
            ),
            (
                "OHTTP_E2E_RELAY_URL_TESTNET",
                "https://relay-testnet.example/relay".into(),
            ),
            (
                "OHTTP_E2E_KEYS_DNS_NAME_TESTNET",
                "testnet.ohttp-keys.example".into(),
            ),
            ("OHTTP_E2E_SIGNING_PUBKEY_TESTNET", key_hex(1)),
        ]
    }

    #[test]
    fn a_resolver_is_printed_as_its_host_only() {
        assert_eq!(
            resolver_label("https://dns.example/dns-query?x=1"),
            "dns.example"
        );
        assert_eq!(resolver_label("https://dns.example:8443"), "dns.example");
        assert_eq!(
            resolver_label("https://user:pw@dns.example/resolve"),
            "dns.example"
        );
        assert_eq!(
            resolver_label("dns.example/resolve"),
            "(unparsable resolver URL)"
        );
        for resolver in DOH_RESOLVERS {
            let label = resolver_label(resolver);
            assert!(
                !label.is_empty() && !label.contains(['/', ':', '?']),
                "{label}"
            );
        }
    }

    #[test]
    fn a_transport_failure_is_printed_without_its_url() {
        let http = http_client(5).unwrap();
        // Port 0, which no server listens on (a connection to it is refused, and no other test
        // can take it), and a query naming a DNS name.
        let error = http
            .get("http://127.0.0.1:0/q?name=keys.example&type=TXT")
            .send()
            .unwrap_err();
        let shown = transport_failure(&error);
        assert_eq!(shown, "could not connect");
        let through_question_mark = net(Err::<(), _>(error)).unwrap_err().to_string();
        assert_eq!(through_question_mark, "transport: could not connect");
        for part in ["keys.example", "127.0.0.1", "/q"] {
            assert!(!through_question_mark.contains(part));
        }
    }

    /// A redirect is not followed and fails the fetch, naming neither status nor `Location`.
    #[test]
    fn a_redirect_is_refused_not_followed() {
        use std::io::{Read, Write};
        let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let location = format!("http://{}/elsewhere", target.local_addr().unwrap());
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/ohttp-configs/signed",
            server.local_addr().unwrap()
        );
        let answer = format!(
            "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            stream.write_all(answer.as_bytes()).unwrap();
        });
        let response = net(http_client(5).unwrap().get(&url).send()).unwrap();
        handle.join().unwrap();
        let error = not_redirected(response).unwrap_err().to_string();
        assert_eq!(error, "transport: redirected");
        assert!(!error.contains("elsewhere") && !error.contains("127.0.0.1"));
        // The redirect's target was never contacted.
        assert!(target.accept().is_err());
    }

    #[test]
    fn the_key_source_is_explicit_or_guessed_as_documented() {
        let signed_url = "https://keys.example/ohttp-configs/signed";
        let plain_url = "https://keys.example/ohttp-configs";
        assert_eq!(
            key_source(Some("plain"), signed_url).unwrap(),
            (KeySource::Plain, false)
        );
        assert_eq!(
            key_source(Some("signed"), plain_url).unwrap(),
            (KeySource::Signed, false)
        );
        assert_eq!(
            key_source(None, signed_url).unwrap(),
            (KeySource::Signed, true)
        );
        assert_eq!(
            key_source(None, plain_url).unwrap(),
            (KeySource::Plain, true)
        );
        assert_eq!(
            key_source(Some("signed-v2"), plain_url).unwrap(),
            (KeySource::SignedV2, false)
        );
        // Never guessed: a version 2 URL without the setting is read as version 1.
        assert_eq!(
            key_source(None, "https://keys.example/ohttp-configs/signed/v2").unwrap(),
            (KeySource::Signed, true)
        );
        for invalid in ["Signed", "dns", " signed", "v2", "signed_v2"] {
            let error = key_source(Some(invalid), signed_url)
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                "OHTTP_E2E_KEY_CONFIG_SOURCE must be signed, signed-v2 or plain"
            );
        }
    }

    /// An Ed25519 public key and an SLH-DSA-SHA2-256s one of signing generation `g`, as the
    /// variable lists them: the Ed25519 key of the seed `[g; 32]`, and 64 bytes (an SLH-DSA
    /// public key is any 64 bytes).
    fn v2_entries(g: u8) -> [String; 2] {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[g; 32])
            .verifying_key()
            .to_bytes();
        [
            format!("ed25519:{g}:{}", hex::encode(ed)),
            format!("slh-dsa-sha2-256s:{g}:{}", hex::encode([g; 64])),
        ]
    }

    #[test]
    fn the_v2_keys_are_pairs_of_one_generation_and_errors_name_no_value() {
        let name = "OHTTP_E2E_ENVELOPE_V2_KEYS_TESTNET";
        let [ed1, slh1] = v2_entries(1);
        let [ed2, slh2] = v2_entries(2);
        // One pair or two, in any order and with any of the separators.
        for value in [
            format!("{ed1}\n{slh1}\n"),
            format!("{slh1}, {ed1}"),
            format!("{ed1} {slh1}\n{slh2},{ed2}"),
        ] {
            let keys = envelope_v2_keys(name, &value).unwrap();
            assert!(!format!("{keys:?}").contains(&slh1[20..]));
        }
        for (value, rule) in [
            (
                ed1.clone(),
                "each signing generation needs both of its keys",
            ),
            (
                format!("{ed1} {slh2}"),
                "each signing generation needs both of its keys",
            ),
            (
                format!("{ed1} {ed1} {slh1}"),
                "lists the key of one algorithm twice",
            ),
            (
                format!(
                    "{ed1} {}",
                    slh1.replacen("slh-dsa-sha2-256s", "ml-dsa-87", 1)
                ),
                "an algorithm other than ed25519 or slh-dsa-sha2-256s",
            ),
            (
                format!("{ed1} slh-dsa-sha2-256s"),
                "each entry must be <algorithm>:<generation>:<hex key>",
            ),
            (String::new(), "must be one key pair, or two"),
            // Grouped by value: `01` is generation 1 (and then refused for its form).
            (
                format!("{ed1} {}", slh1.replacen(":1:", ":01:", 1)),
                "must carry a decimal signing generation",
            ),
            (
                format!("{} {slh1}", ed1.replacen(":1:", ":x:", 1)),
                "each entry must carry a decimal signing generation",
            ),
            (
                format!(
                    "{ed1} {slh1} {ed2} {slh2} {} {}",
                    v2_entries(3)[0],
                    v2_entries(3)[1]
                ),
                "must be one key pair, or two",
            ),
        ] {
            let error = format!("{:#}", envelope_v2_keys(name, &value).unwrap_err());
            assert!(error.starts_with(&format!("{name}: ")), "{error}");
            assert!(error.contains(rule), "{value}: {error}");
            assert!(!error.contains(&ed1[12..]), "{error}");
            assert!(!error.contains(&slh1[22..]), "{error}");
        }
    }

    #[test]
    fn the_pq_floor_is_none_or_pq1() {
        assert_eq!(pq_floor_setting(None).unwrap(), PqFloor::None);
        assert_eq!(pq_floor_setting(Some("none")).unwrap(), PqFloor::None);
        assert_eq!(pq_floor_setting(Some("pq1")).unwrap(), PqFloor::Pq1);
        for invalid in ["PQ1", "pq2", "1", " pq1"] {
            let error = pq_floor_setting(Some(invalid)).unwrap_err().to_string();
            assert_eq!(error, "OHTTP_E2E_PQ_FLOOR must be none or pq1");
        }
    }

    /// The version 2 source's line names the suite's ids and name, never the key id; the
    /// version 1 sources keep the line this tool always printed.
    #[test]
    fn the_key_selected_line_names_the_suite_only() {
        assert_eq!(
            CLASSIC_KEY_SELECTED,
            "    key selected: kem=0x0020 kdf=0x0001 aead=0x0001"
        );
        let mut document = vec![0u8, 41, 4];
        document.extend_from_slice(&0x0020u16.to_be_bytes());
        let mut public_key = [0u8; 32];
        public_key[0] = 9;
        document.extend_from_slice(&public_key);
        document.extend_from_slice(&4u16.to_be_bytes());
        document.extend_from_slice(&[0, 1, 0, 1]);
        let config: SuiteKeyConfig = KeyConfig::select(&document).unwrap().into();
        let line = key_selected_line(&config);
        assert_eq!(
            line,
            "    key selected: kem=0x0020 kdf=0x0001 aead=0x0001 suite=x25519"
        );
        assert!(!line.contains("=4"), "no key id: {line}");
    }

    #[test]
    fn a_setting_is_unset_when_absent_or_empty_and_refused_when_not_unicode() {
        use std::env::VarError;
        assert_eq!(setting("NETWORK", Err(VarError::NotPresent)).unwrap(), None);
        assert_eq!(setting("NETWORK", Ok(String::new())).unwrap(), None);
        assert_eq!(
            setting("NETWORK", Ok("testnet".into())).unwrap().as_deref(),
            Some("testnet")
        );
        for name in [
            "NETWORK",
            "OHTTP_E2E_KEY_CONFIG_SOURCE",
            "OHTTP_E2E_PLAIN_HTTP_RELAY",
            "OHTTP_E2E_REPLAY_URLS",
        ] {
            let error = setting(name, Err(VarError::NotUnicode("not-shown".into())))
                .unwrap_err()
                .to_string();
            assert_eq!(error, format!("{name} is not valid Unicode"));
        }
    }

    /// `NETWORK` and the key source through [`setting`], as `main` reads them.
    #[test]
    fn the_network_and_the_key_source_follow_their_settings() {
        use std::env::VarError;
        let url = "https://keys.example/ohttp-configs/signed";
        let network = |value: Result<String, VarError>| -> Result<Network> {
            network_setting(setting("NETWORK", value)?.as_deref())
        };
        let source = |value: Result<String, VarError>| -> Result<(KeySource, bool)> {
            key_source(
                setting("OHTTP_E2E_KEY_CONFIG_SOURCE", value)?.as_deref(),
                url,
            )
        };
        // Unset and empty: the default network, the guessed source.
        for unset in [Err(VarError::NotPresent), Ok(String::new())] {
            assert_eq!(network(unset.clone()).unwrap(), Network::Mainnet);
            assert_eq!(source(unset).unwrap(), (KeySource::Signed, true));
        }
        // Valid.
        assert_eq!(network(Ok("mainnet".into())).unwrap(), Network::Mainnet);
        assert_eq!(network(Ok("testnet".into())).unwrap(), Network::Testnet);
        assert_eq!(
            source(Ok("plain".into())).unwrap(),
            (KeySource::Plain, false)
        );
        assert_eq!(
            source(Ok("signed".into())).unwrap(),
            (KeySource::Signed, false)
        );
        // Invalid: an error without the value.
        let error = network(Ok("regtest-not-shown".into()))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "NETWORK must be mainnet or testnet");
        let error = source(Ok("not-shown".into())).unwrap_err().to_string();
        assert_eq!(
            error,
            "OHTTP_E2E_KEY_CONFIG_SOURCE must be signed, signed-v2 or plain"
        );
        // Not Unicode: an error, not the default.
        let error = network(Err(VarError::NotUnicode("not-shown".into())))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "NETWORK is not valid Unicode");
        let error = source(Err(VarError::NotUnicode("not-shown".into())))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "OHTTP_E2E_KEY_CONFIG_SOURCE is not valid Unicode");
    }

    #[test]
    fn plain_http_is_opted_in_with_1_only() {
        assert!(!plain_http_setting(None).unwrap());
        assert!(plain_http_setting(Some("1")).unwrap());
        for invalid in ["0", "true", "yes"] {
            let error = plain_http_setting(Some(invalid)).unwrap_err().to_string();
            assert_eq!(error, "OHTTP_E2E_PLAIN_HTTP_RELAY must be 1 or unset");
        }
    }

    /// `OHTTP_E2E_DUMP_HEADERS` through [`setting`], as `main` reads it: on with `1` only.
    #[test]
    fn header_counts_are_dumped_with_1_only() {
        use std::env::VarError;
        let dump = |value: Result<String, VarError>| -> Result<bool> {
            dump_headers_setting(setting("OHTTP_E2E_DUMP_HEADERS", value)?.as_deref())
        };
        assert!(!dump(Err(VarError::NotPresent)).unwrap());
        assert!(!dump(Ok(String::new())).unwrap());
        assert!(dump(Ok("1".into())).unwrap());
        for invalid in ["0", "true", " 1", "yes-not-shown"] {
            let error = dump(Ok(invalid.into())).unwrap_err().to_string();
            assert_eq!(error, "OHTTP_E2E_DUMP_HEADERS must be 1 or unset");
        }
        let error = dump(Err(VarError::NotUnicode("not-shown".into())))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "OHTTP_E2E_DUMP_HEADERS is not valid Unicode");
    }

    /// `OHTTP_E2E_REPLAY` and `OHTTP_E2E_EXPECT_OK` through [`setting`], as `main` reads them.
    #[test]
    fn replay_and_expect_ok_are_on_with_1_only() {
        use std::env::VarError;
        for name in ["OHTTP_E2E_REPLAY", "OHTTP_E2E_EXPECT_OK"] {
            let on = |value: Result<String, VarError>| -> Result<bool> {
                switch_setting(name, setting(name, value)?.as_deref())
            };
            assert!(!on(Err(VarError::NotPresent)).unwrap());
            assert!(!on(Ok(String::new())).unwrap());
            assert!(on(Ok("1".into())).unwrap());
            for invalid in ["0", "true", "yes-not-shown"] {
                let error = on(Ok(invalid.into())).unwrap_err().to_string();
                assert_eq!(error, format!("{name} must be 1 or unset"));
            }
            let error = on(Err(VarError::NotUnicode("not-shown".into())))
                .unwrap_err()
                .to_string();
            assert_eq!(error, format!("{name} is not valid Unicode"));
        }
    }

    /// `OHTTP_E2E_REPLAY_GAP_MS` through [`setting`], as `main` reads it.
    #[test]
    fn the_replay_gap_is_a_number_of_milliseconds_or_unset() {
        use std::env::VarError;
        let gap = |value: Result<String, VarError>| -> Result<u64> {
            replay_gap_setting(setting("OHTTP_E2E_REPLAY_GAP_MS", value)?.as_deref())
        };
        assert_eq!(gap(Err(VarError::NotPresent)).unwrap(), 0);
        assert_eq!(gap(Ok(String::new())).unwrap(), 0);
        assert_eq!(gap(Ok("0".into())).unwrap(), 0);
        assert_eq!(gap(Ok("250".into())).unwrap(), 250);
        for invalid in ["-1", "+5", "1.5", "10ms", " 10", "99999999999999999999999"] {
            let error = gap(Ok(invalid.into())).unwrap_err().to_string();
            assert_eq!(
                error, "OHTTP_E2E_REPLAY_GAP_MS must be a number of milliseconds (digits) or unset",
                "{invalid}"
            );
        }
        let error = gap(Err(VarError::NotUnicode("not-shown".into())))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "OHTTP_E2E_REPLAY_GAP_MS is not valid Unicode");
    }

    #[test]
    fn the_request_id_and_extra_headers_are_refused_when_not_unicode() {
        use std::env::VarError;
        let rid = |value| raw_setting("OHTTP_E2E_REQUEST_ID", value);
        assert_eq!(rid(Err(VarError::NotPresent)).unwrap(), None);
        // An empty request id is still sent, as before.
        assert_eq!(rid(Ok(String::new())).unwrap().as_deref(), Some(""));
        assert_eq!(rid(Ok("abc".into())).unwrap().as_deref(), Some("abc"));
        let error = rid(Err(VarError::NotUnicode("not-shown".into())))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "OHTTP_E2E_REQUEST_ID is not valid Unicode");
        let error = setting(
            "OHTTP_E2E_EXTRA_HEADERS",
            Err(VarError::NotUnicode("not-shown".into())),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(error, "OHTTP_E2E_EXTRA_HEADERS is not valid Unicode");
        assert!(extra_headers(None).is_empty());
        assert_eq!(
            extra_headers(Some("A: 1| B :2|junk")),
            [
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "2".to_string())
            ]
        );
    }

    #[test]
    fn the_guess_warning_names_the_setting_and_its_removal() {
        assert!(GUESS_DEPRECATED.contains("deprecated"));
        assert!(GUESS_DEPRECATED.contains("OHTTP_E2E_KEY_CONFIG_SOURCE=signed"));
        assert!(GUESS_DEPRECATED.contains("OHTTP_E2E_KEY_CONFIG_SOURCE=plain"));
        assert!(!GUESS_DEPRECATED.contains("  "), "{GUESS_DEPRECATED}");
    }

    #[test]
    fn only_a_signed_or_guessed_json_answer_is_verified_as_signed() {
        let (json, keys) = ("application/json; charset=utf-8", "application/ohttp-keys");
        // Explicit plain: never, whatever the answer is labelled.
        assert!(!verified_as_signed(KeySource::Plain, false, json));
        assert!(!verified_as_signed(KeySource::Plain, false, keys));
        // Explicit signed: always.
        for content_type in [json, keys, "", "text/html"] {
            assert!(verified_as_signed(KeySource::Signed, false, content_type));
            assert!(verified_as_signed(KeySource::Signed, true, content_type));
        }
        // Guessed plain: by the answer's label.
        assert!(verified_as_signed(KeySource::Plain, true, json));
        assert!(!verified_as_signed(KeySource::Plain, true, keys));
        assert!(!verified_as_signed(KeySource::Plain, true, ""));
    }

    #[test]
    fn relay_urls_are_canonical_or_refused_without_their_value() {
        assert_eq!(
            relay_url_arg("relay URL", "https://Relay.Example:443/relay/", false).unwrap(),
            "https://relay.example/relay"
        );
        let error = relay_url_arg("relay URL", "ftp://relay.example/relay", false)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "relay URL: OHTTP configuration: relay_url must be an https:// URL"
        );
        // Plain HTTP without the opt-in: the error says how to proceed, without the URL.
        let error = relay_url_arg("relay URL", "http://relay.example/relay", false)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "relay URL: an http:// URL needs OHTTP_E2E_PLAIN_HTTP_RELAY=1"
        );
        assert_eq!(
            replay_urls(
                " https://A.example/relay/ ,, https://b.example:443/x/../relay",
                false,
            )
            .unwrap(),
            ["https://a.example/relay", "https://b.example/relay"]
        );
        // Naming no URL: an error, not a run that sends nothing. (`main` reads an empty
        // variable as unset and never passes "" here; the function refuses it all the same.)
        for empty in ["", ",", " , ", ",,"] {
            let error = replay_urls(empty, false).unwrap_err().to_string();
            assert_eq!(error, "OHTTP_E2E_REPLAY_URLS names no URL");
        }
        let error = replay_urls("https://a.example/relay,https://b.example/r?x=1", false)
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("OHTTP_E2E_REPLAY_URLS entry 1: "),
            "{error}"
        );
        assert!(!error.contains("b.example"), "{error}");
        let error = replay_urls("https://a.example/relay,http://b.example/relay", false)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "OHTTP_E2E_REPLAY_URLS entry 1: an http:// URL needs OHTTP_E2E_PLAIN_HTTP_RELAY=1"
        );
        // Entries are numbered by their position as written, empty ones counted.
        for (value, position) in [
            ("https://a.example/relay,,http://b.example/relay", 2),
            (" , https://a.example/relay , ,http://b.example/relay", 3),
            (",http://b.example/relay", 1),
        ] {
            let error = replay_urls(value, false).unwrap_err().to_string();
            assert_eq!(
                error,
                format!(
                    "OHTTP_E2E_REPLAY_URLS entry {position}: an http:// URL needs \
                     OHTTP_E2E_PLAIN_HTTP_RELAY=1"
                ),
                "{value}"
            );
        }
    }

    /// The scheme in lower case only, `http://` as `https://`: an upper-case scheme is refused
    /// with or without the opt-in, without the URL.
    #[test]
    fn an_upper_case_scheme_is_refused_like_https() {
        for value in [
            "HTTP://sim.example/relay",
            "Http://sim.example/relay",
            "HTTPS://relay.example/relay",
            "hTtPs://relay.example/relay",
        ] {
            for plain_http in [false, true] {
                let error = relay_url_arg("relay URL", value, plain_http)
                    .unwrap_err()
                    .to_string();
                assert_eq!(
                    error,
                    "relay URL: the scheme must be written in lower case (http:// or https://)",
                    "{value} {plain_http}"
                );
            }
        }
        let error = replay_urls("https://a.example/relay,HTTP://sim.example/relay", true)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "OHTTP_E2E_REPLAY_URLS entry 1: the scheme must be written in lower case \
             (http:// or https://)"
        );
        // A short or non-ASCII value is not mistaken for one.
        for value in ["HTTP", "httpé://x", ""] {
            let error = relay_url_arg("relay URL", value, true)
                .unwrap_err()
                .to_string();
            assert!(!error.contains("lower case"), "{error}");
        }
    }

    #[test]
    fn a_plain_http_relay_url_needs_the_opt_in_and_the_same_rules() {
        for (given, canonical) in [
            ("http://Sim.Example/a/../relay/", "http://sim.example/relay"),
            ("http://sim.example:80/relay", "http://sim.example/relay"),
            (
                "http://sim.example:443/relay",
                "http://sim.example:443/relay",
            ),
            ("http://sim.example:8080", "http://sim.example:8080"),
            ("http://sim.example:443", "http://sim.example:443"),
            ("http://sim.example:443/", "http://sim.example:443"),
            ("http://[::1]:80/relay", "http://[::1]/relay"),
            ("http://[::1]:443", "http://[::1]:443"),
            ("http://[::1]:8080/relay", "http://[::1]:8080/relay"),
            (
                "https://relay.example:443/relay",
                "https://relay.example/relay",
            ),
        ] {
            assert_eq!(relay_url_arg("relay URL", given, true).unwrap(), canonical);
        }
        for refused in [
            "http://sim.example/relay?x=1",
            "http://user@sim.example/relay",
            "http://sim.example//relay",
            "ftp://sim.example/relay",
        ] {
            let error = relay_url_arg("relay URL", refused, true)
                .unwrap_err()
                .to_string();
            assert!(!error.contains("sim.example"), "{error}");
        }
        assert_eq!(
            replay_urls("http://Sim.Example/relay", true).unwrap(),
            ["http://sim.example/relay"]
        );
    }

    #[test]
    fn a_doh_query_sends_the_library_fetch_headers() {
        let headers = OuterHeaders::LIBRARY;
        let doh = doh_headers(&headers);
        assert_eq!(doh[0], ("Accept", "application/dns-json".to_string()));
        let mut expected: Vec<_> = headers
            .key_fetch_signed(None)
            .into_iter()
            .filter(|(name, _)| *name != "Accept")
            .collect();
        expected.insert(0, ("Accept", "application/dns-json".to_string()));
        assert_eq!(doh, expected);
        let names: Vec<&str> = doh.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            ["Accept", "Accept-Encoding", "Accept-Language", "User-Agent"]
        );
    }

    #[test]
    fn no_variables_means_ohttp_off() {
        let networks = networks_from(env(&[])).unwrap();
        assert_eq!(networks, OhttpNetworks::default());
        assert!(signer(&networks, Network::Mainnet).is_err());
    }

    #[test]
    fn one_complete_network_is_configured() {
        let networks = networks_from(env(&testnet())).unwrap();
        let config = networks.get(Network::Testnet).unwrap();
        assert_eq!(config.gateway_host(), "ohttp-gateway-testnet.example");
        assert_eq!(
            networks.relay_for("ohttp-gateway-testnet.example"),
            Some("https://relay-testnet.example/relay")
        );
        assert!(networks.get(Network::Mainnet).is_none());
        assert!(signer(&networks, Network::Testnet).is_ok());
    }

    #[test]
    fn the_relay_weights_key_is_optional_and_checked() {
        let networks = networks_from(env(&testnet())).unwrap();
        assert!(networks
            .get(Network::Testnet)
            .unwrap()
            .relay_weights_key()
            .is_none());
        let mut with_key = testnet();
        with_key.push(("OHTTP_E2E_RELAY_WEIGHTS_PUBKEY_TESTNET", key_hex(3)));
        let networks = networks_from(env(&with_key)).unwrap();
        assert!(networks
            .get(Network::Testnet)
            .unwrap()
            .relay_weights_key()
            .is_some());
        // Malformed, or the signing key itself: refused, naming the field only.
        for bad in ["zz".to_string(), key_hex(1)] {
            let mut refused = testnet();
            refused.push(("OHTTP_E2E_RELAY_WEIGHTS_PUBKEY_TESTNET", bad.clone()));
            let error = networks_from(env(&refused)).unwrap_err().to_string();
            assert!(error.contains("relay_weights_pubkey"), "{error}");
            assert!(!error.contains(&bad), "{error}");
        }
    }

    #[test]
    fn a_partial_or_invalid_network_is_an_error_without_values() {
        let mut partial = testnet();
        partial.remove(1);
        let error = networks_from(env(&partial)).unwrap_err().to_string();
        assert!(
            error.contains("missing OHTTP_E2E_RELAY_URL_TESTNET"),
            "{error}"
        );
        assert!(!error.contains("example"), "{error}");

        // A value that is not Unicode is an error naming the variable, not an unset variable.
        for (i, name) in testnet().iter().map(|(name, _)| *name).enumerate() {
            let set = env(&testnet());
            let var = |asked: &str| -> Result<String, std::env::VarError> {
                if asked == name {
                    Err(std::env::VarError::NotUnicode("not-shown".into()))
                } else {
                    set(asked)
                }
            };
            let error = networks_from(var).unwrap_err().to_string();
            assert_eq!(error, format!("{name} is not valid Unicode"), "{i}");
        }
        // The preflight of every run refuses it too, and checks nothing else: an incomplete
        // or invalid configuration passes it.
        let v2_names = [v2_keys_var(Network::Mainnet), v2_keys_var(Network::Testnet)];
        assert_eq!(
            v2_names,
            [
                "OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET",
                "OHTTP_E2E_ENVELOPE_V2_KEYS_TESTNET"
            ]
        );
        for name in config_var_names().into_iter().chain(v2_names) {
            let var = |asked: &str| -> Result<String, std::env::VarError> {
                if asked == name {
                    Err(std::env::VarError::NotUnicode("not-shown".into()))
                } else {
                    Err(std::env::VarError::NotPresent)
                }
            };
            let error = config_vars_are_unicode(var).unwrap_err().to_string();
            assert_eq!(error, format!("{name} is not valid Unicode"));
        }
        assert_eq!(config_var_names().len(), 8);
        let mut incomplete = testnet();
        incomplete.remove(1);
        incomplete[0].1 = "Not A Host".into();
        assert!(config_vars_are_unicode(env(&incomplete)).is_ok());
        // An empty variable is unset: all four empty is no configuration.
        let empty: Vec<(&str, String)> = testnet()
            .into_iter()
            .map(|(name, _)| (name, String::new()))
            .collect();
        assert_eq!(
            networks_from(env(&empty)).unwrap(),
            OhttpNetworks::default()
        );

        let mut invalid = testnet();
        invalid[1].1 = "http://relay-testnet.example/relay".into();
        let error = networks_from(env(&invalid)).unwrap_err().to_string();
        assert_eq!(
            error,
            "testnet: OHTTP configuration: relay_url must be an https:// URL"
        );

        // Mainnet with testnet's signing key.
        let mut shared = testnet();
        shared.extend([
            (
                "OHTTP_E2E_GATEWAY_HOST_MAINNET",
                "ohttp-gateway.example".into(),
            ),
            (
                "OHTTP_E2E_RELAY_URL_MAINNET",
                "https://relay-mainnet.example/relay".into(),
            ),
            (
                "OHTTP_E2E_KEYS_DNS_NAME_MAINNET",
                "mainnet.ohttp-keys.example".into(),
            ),
            ("OHTTP_E2E_SIGNING_PUBKEY_MAINNET", key_hex(1)),
        ]);
        let error = networks_from(env(&shared)).unwrap_err().to_string();
        assert!(error.contains("signing_pubkey"), "{error}");
        shared.last_mut().unwrap().1 = key_hex(2);
        let networks = networks_from(env(&shared)).unwrap();
        assert_eq!(
            networks.network_of_host("ohttp-gateway.example"),
            Some(Network::Mainnet)
        );
    }
}
