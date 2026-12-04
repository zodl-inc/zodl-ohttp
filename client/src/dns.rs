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

//! DNS-over-HTTPS as a last-resort source for the signed Key Configuration.
//!
//! The TXT record name of a network is [`crate::OhttpConfig::keys_dns_name`]. For a network
//! without a configuration the DNS source is off: [`doh_query_url`] returns `None` and
//! [`envelope_from_doh_json`] refuses every response.

use crate::signed::Network;
use crate::{Error, OhttpNetworks, MAX_KEY_CONFIG_BYTES};
use base64::Engine as _;

/// Public DNS-over-HTTPS resolvers (JSON API), tried in order.
pub const DOH_RESOLVERS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
];

/// The DoH query URL for `resolver` and the TXT record of `network`'s keys DNS name (JSON API);
/// `None` when OHTTP is off for `network`.
pub fn doh_query_url(networks: &OhttpNetworks, resolver: &str, network: Network) -> Option<String> {
    networks
        .get(network)
        .map(|config| doh_query_url_for(resolver, config.keys_dns_name()))
}

/// The DoH query URL for `resolver` and the TXT record `name`.
fn doh_query_url_for(resolver: &str, name: &str) -> String {
    if resolver.contains("dns.google") {
        format!(
            "{}?name={}&type=TXT&edns_client_subnet=0.0.0.0/0",
            resolver, name
        )
    } else {
        format!("{}?name={}&type=TXT", resolver, name)
    }
}

/// The signed Key Configuration envelope from a DoH JSON response `body` for `network`. The
/// response must have `Status` 0, one or more TXT answers for the queried name (`type` 16), whose
/// presentation-format `data` fields (one or more quoted strings, `\"` / `\\` / `\DDD` escapes)
/// are concatenated and base64-decoded. Enforces the 64 KiB envelope limit. Errors on 0 or >1
/// distinct TXT values, and always when OHTTP is off for `network`.
///
/// This is the version 1 envelope. A client that reads the version 2 envelope must not use it:
/// its DNS source is the version 2 manifest and parts (`EnvelopeV2Manifest`, feature
/// `unstable-anti-rollback`), handed to `Client::accept_envelope_v2_from_dns`.
pub fn envelope_from_doh_json(
    networks: &OhttpNetworks,
    body: &[u8],
    network: Network,
) -> Result<Vec<u8>, Error> {
    let name = networks.require(network)?.keys_dns_name();
    envelope_from_doh_json_for(body, name)
}

/// [`envelope_from_doh_json`] for the TXT record `expected_name`.
fn envelope_from_doh_json_for(body: &[u8], expected_name: &str) -> Result<Vec<u8>, Error> {
    let txt = txt_value_from_doh_json(body, expected_name, None)?;
    envelope_from_txt(&txt)
}

/// Bounds on a DoH response, checked before it is parsed or its TXT data decoded: the body's
/// length, the number of answers, and the characters of the TXT value.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "unstable-anti-rollback"), allow(dead_code))]
struct DohLimits {
    body_bytes: usize,
    answers: usize,
    txt_chars: usize,
}

/// The one TXT value of the record `expected_name` in the DoH JSON response `body` (its strings
/// concatenated): `Status` 0, at least one TXT answer of that name, all of them the same value.
/// With `limits`, a response or a value beyond them is refused before it is parsed.
fn txt_value_from_doh_json(
    body: &[u8],
    expected_name: &str,
    limits: Option<DohLimits>,
) -> Result<String, Error> {
    let refused = |why: String| Error::KeyConfig(format!("DoH response: {why}"));
    if let Some(limits) = limits {
        if body.len() > limits.body_bytes {
            return Err(refused(format!("longer than {} bytes", limits.body_bytes)));
        }
    }

    let response: DohResponse = serde_json::from_slice(body).map_err(|e| {
        refused(format!(
            "not a DoH JSON response: {}",
            crate::signed::json_error(&e)
        ))
    })?;

    if response.status != 0 {
        return Err(refused(format!("Status {}, not 0", response.status)));
    }

    let answers = response
        .answer
        .as_ref()
        .ok_or_else(|| refused("no Answer section".into()))?;

    if answers.is_empty() {
        return Err(refused("no TXT answers".into()));
    }
    if let Some(limits) = limits {
        if answers.len() > limits.answers {
            return Err(refused(format!("more than {} answers", limits.answers)));
        }
    }

    let mut txt_values = Vec::new();

    for answer in answers {
        if answer.typ != 16 {
            continue;
        }

        let name_matches = answer.name == expected_name
            || (answer.name.ends_with('.') && answer.name.trim_end_matches('.') == expected_name);

        if !name_matches {
            continue;
        }

        // Every TXT character takes at most 4 characters of presentation (`\DDD`), plus quotes
        // and spaces per 255-character string.
        if let Some(limits) = limits {
            if answer.data.len() > limits.txt_chars.saturating_mul(4).saturating_add(1024) {
                return Err(refused("TXT data too long".into()));
            }
        }
        let txt =
            parse_txt_presentation(&answer.data).map_err(|e| refused(format!("TXT data: {e}")))?;
        if let Some(limits) = limits {
            if txt.len() > limits.txt_chars {
                return Err(refused(format!(
                    "a TXT value longer than {} characters",
                    limits.txt_chars
                )));
            }
        }
        txt_values.push(txt);
    }

    if txt_values.is_empty() {
        return Err(refused("no TXT answers of type 16".into()));
    }

    let distinct: std::collections::HashSet<_> = txt_values.iter().collect();
    if distinct.len() > 1 {
        return Err(refused(format!(
            "{} distinct TXT values, expected 1",
            distinct.len()
        )));
    }

    Ok(txt_values.swap_remove(0))
}

/// The envelope in the base64 TXT value `concatenated` of the old-name record.
fn envelope_from_txt(concatenated: &str) -> Result<Vec<u8>, Error> {
    let refused = |why: String| Error::KeyConfig(format!("DoH response: {why}"));
    if concatenated.len() > MAX_KEY_CONFIG_BYTES.div_ceil(3).saturating_mul(4) {
        return Err(refused(format!(
            "base64 text longer than {} bytes",
            MAX_KEY_CONFIG_BYTES.div_ceil(3).saturating_mul(4)
        )));
    }

    let envelope = base64::engine::general_purpose::STANDARD
        .decode(concatenated)
        .map_err(|e| refused(format!("base64: {e}")))?;

    if envelope.is_empty() {
        return Err(refused("empty envelope after base64 decode".into()));
    }

    if envelope.len() > MAX_KEY_CONFIG_BYTES {
        return Err(refused(format!(
            "envelope of {} bytes, more than {MAX_KEY_CONFIG_BYTES}",
            envelope.len()
        )));
    }

    Ok(envelope)
}

/// Parse a TXT record's presentation format: one or more double-quoted strings separated by spaces,
/// with `\"`, `\\`, and `\DDD` (decimal) escapes, all concatenated. Google's JSON API may also return
/// unquoted text when it's a single string.
fn parse_txt_presentation(data: &str) -> Result<String, String> {
    let trimmed = data.trim();

    // Google DNS may return unquoted text for single-string TXT records
    if !trimmed.starts_with('"') {
        return Ok(trimmed.to_string());
    }

    let mut result = String::new();
    let mut chars = data.chars().peekable();
    let mut in_string = false;

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' if !in_string => continue,
            '"' if !in_string => {
                in_string = true;
            }
            '"' if in_string => {
                in_string = false;
            }
            '\\' if in_string => match chars.next() {
                Some('"') => result.push('"'),
                Some('\\') => result.push('\\'),
                Some(d1 @ '0'..='9') => {
                    let d2 = chars.next().ok_or("incomplete \\DDD escape")?;
                    let d3 = chars.next().ok_or("incomplete \\DDD escape")?;
                    if !d2.is_ascii_digit() || !d3.is_ascii_digit() {
                        return Err("invalid \\DDD escape".into());
                    }
                    let byte: u8 = format!("{d1}{d2}{d3}")
                        .parse()
                        .map_err(|_| "invalid decimal escape (over 255)")?;
                    result.push(byte as char);
                }
                Some(_) => return Err("invalid escape".into()),
                None => return Err("trailing backslash".into()),
            },
            _ if in_string => result.push(c),
            _ => return Err("unexpected character outside quoted string".into()),
        }
    }

    if in_string {
        return Err("unterminated quoted string".into());
    }

    Ok(result)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DohResponse {
    status: i32,
    answer: Option<Vec<DohAnswer>>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
struct DohAnswer {
    name: String,
    #[serde(rename = "type")]
    typ: u16,
    data: String,
}

/// The most parts a version 2 envelope's DNS generation may have.
#[cfg(feature = "unstable-anti-rollback")]
pub const ENVELOPE_V2_DNS_MAX_PARTS: usize = 24;
/// The most characters of the envelope's base64 one part may carry.
#[cfg(feature = "unstable-anti-rollback")]
pub const ENVELOPE_V2_DNS_MAX_PART_CHARS: usize = 3_900;
/// The most characters of base64 a generation may carry in all.
#[cfg(feature = "unstable-anti-rollback")]
pub const ENVELOPE_V2_DNS_MAX_CHARS: usize =
    ENVELOPE_V2_DNS_MAX_PARTS * ENVELOPE_V2_DNS_MAX_PART_CHARS;
/// The most characters of the manifest record.
#[cfg(feature = "unstable-anti-rollback")]
pub const ENVELOPE_V2_DNS_MAX_MANIFEST_CHARS: usize = 255;

/// The bounds of the DoH answer for the manifest.
#[cfg(feature = "unstable-anti-rollback")]
const MANIFEST_DOH_LIMITS: DohLimits = DohLimits {
    body_bytes: 4 * 1024,
    answers: 8,
    txt_chars: ENVELOPE_V2_DNS_MAX_MANIFEST_CHARS,
};
/// The bounds of the DoH answer for a part (`<i>/<n>:` and the chunk).
#[cfg(feature = "unstable-anti-rollback")]
const PART_DOH_LIMITS: DohLimits = DohLimits {
    body_bytes: 24 * 1024,
    answers: 8,
    txt_chars: ENVELOPE_V2_DNS_MAX_PART_CHARS + 8,
};

/// The TXT name of the version 2 manifest of the keys DNS name `keys_dns_name`
/// ([`crate::OhttpConfig::keys_dns_name`]): `pq.<keys_dns_name>`. The record under the keys DNS
/// name itself keeps the version 1 envelope.
#[cfg(feature = "unstable-anti-rollback")]
pub fn envelope_v2_manifest_name(keys_dns_name: &str) -> String {
    format!("pq.{keys_dns_name}")
}

/// The manifest of a generation of the version 2 envelope in DNS, the last-resort source.
///
/// The envelope (its bytes as standard base64) is published as `n` immutable parts, TXT
/// `p<i>.<g32>.<keys DNS name>` = `"<i>/<n>:<chunk>"` for `i` from 0 to `n - 1`, each chunk at
/// most [`ENVELOPE_V2_DNS_MAX_PART_CHARS`] characters, and then a manifest, TXT
/// `pq.<keys DNS name>` = `"v=2;g=<64 hex>;n=<n>;l=<total characters>"`, where `g` is the SHA-256
/// of the whole base64 text and `<g32>` its first 32 hex digits. A client reads the manifest,
/// fetches exactly the `n` parts it names ([`EnvelopeV2Manifest::part_names`]), and assembles
/// them ([`EnvelopeV2Manifest::assemble_from_doh_json`]): every index once and no other, the
/// chunks concatenating to exactly `l` characters whose SHA-256 is `g`. `g` gives integrity
/// across the parts and nothing more: the envelope's signatures are what authenticates it.
#[cfg(feature = "unstable-anti-rollback")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeV2Manifest {
    generation: [u8; 32],
    parts: usize,
    length: usize,
    keys_dns_name: String,
}

#[cfg(feature = "unstable-anti-rollback")]
impl EnvelopeV2Manifest {
    /// The manifest in the DoH JSON response `body` to the query of
    /// [`envelope_v2_manifest_name`]`(keys_dns_name)`.
    pub fn from_doh_json(body: &[u8], keys_dns_name: &str) -> Result<Self, Error> {
        let txt = txt_value_from_doh_json(
            body,
            &envelope_v2_manifest_name(keys_dns_name),
            Some(MANIFEST_DOH_LIMITS),
        )?;
        Self::parse(&txt, keys_dns_name)
    }

    /// The manifest of the TXT value `txt` (`v=2;g=<64 hex>;n=<n>;l=<l>`, exactly; lower-case
    /// hex, decimal numbers without leading zeros), for the keys DNS name `keys_dns_name`.
    pub fn parse(txt: &str, keys_dns_name: &str) -> Result<Self, Error> {
        let refused = |why: &str| Error::KeyConfig(format!("v2 DNS manifest: {why}"));
        if txt.len() > ENVELOPE_V2_DNS_MAX_MANIFEST_CHARS {
            return Err(refused("too long"));
        }
        let mut fields = txt.split(';');
        let (Some("v=2"), Some(g), Some(n), Some(l), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(refused("not a version 2 manifest"));
        };
        let g = g.strip_prefix("g=").ok_or_else(|| refused("no g"))?;
        if g.len() != 64 || !g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(refused("g is not 64 lower-case hex digits"));
        }
        let mut generation = [0u8; 32];
        hex::decode_to_slice(g, &mut generation).map_err(|_| refused("g"))?;
        let number = |text: Option<&str>, what: &str| -> Result<usize, Error> {
            let digits = text.ok_or_else(|| refused(what))?;
            if digits.is_empty()
                || digits.len() > 6
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(refused(what));
            }
            digits.parse().map_err(|_| refused(what))
        };
        let parts = number(n.strip_prefix("n="), "n")?;
        let length = number(l.strip_prefix("l="), "l")?;
        if parts == 0 || parts > ENVELOPE_V2_DNS_MAX_PARTS {
            return Err(refused("n out of range"));
        }
        if length > ENVELOPE_V2_DNS_MAX_CHARS
            || length > parts * ENVELOPE_V2_DNS_MAX_PART_CHARS
            || length < parts
        {
            return Err(refused("l out of range"));
        }
        Ok(Self {
            generation,
            parts,
            length,
            keys_dns_name: keys_dns_name.to_owned(),
        })
    }

    /// The number of parts.
    pub fn parts(&self) -> usize {
        self.parts
    }

    /// The total characters of base64.
    pub fn length(&self) -> usize {
        self.length
    }

    /// The TXT names of the parts, in index order: `p<i>.<g32>.<keys DNS name>`.
    pub fn part_names(&self) -> Vec<String> {
        let g32 = hex::encode(&self.generation[..16]);
        (0..self.parts)
            .map(|i| format!("p{i}.{g32}.{}", self.keys_dns_name))
            .collect()
    }

    /// The envelope (its bytes, for [`crate::accept_envelope_v2`]) from the DoH JSON responses
    /// to the queries of [`EnvelopeV2Manifest::part_names`], in that order.
    pub fn assemble_from_doh_json(&self, bodies: &[&[u8]]) -> Result<Vec<u8>, Error> {
        if bodies.len() != self.parts {
            return Err(Error::KeyConfig(
                "v2 DNS parts: not one answer per part".into(),
            ));
        }
        let names = self.part_names();
        let mut values = Vec::with_capacity(self.parts);
        for (body, name) in bodies.iter().zip(&names) {
            values.push(txt_value_from_doh_json(body, name, Some(PART_DOH_LIMITS))?);
        }
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        self.assemble(&values)
    }

    /// The envelope from the TXT values of the parts, in index order: each must be
    /// `"<i>/<n>:<chunk>"` with its own index and this manifest's `n`, each chunk at most
    /// [`ENVELOPE_V2_DNS_MAX_PART_CHARS`] characters, all of them exactly `l` characters whose
    /// SHA-256 is `g`, then standard base64 of at most [`crate::MAX_ENVELOPE_V2_BYTES`] bytes.
    pub fn assemble(&self, values: &[&str]) -> Result<Vec<u8>, Error> {
        use sha2::{Digest, Sha256};
        let refused = |why: String| Error::KeyConfig(format!("v2 DNS parts: {why}"));
        if values.len() != self.parts {
            return Err(refused(format!(
                "{} parts, expected {}",
                values.len(),
                self.parts
            )));
        }
        let mut text = String::with_capacity(self.length);
        for (i, value) in values.iter().enumerate() {
            let prefix = format!("{i}/{}:", self.parts);
            let chunk = value
                .strip_prefix(prefix.as_str())
                .ok_or_else(|| refused(format!("part {i} is not part {i} of {}", self.parts)))?;
            if chunk.is_empty() || chunk.len() > ENVELOPE_V2_DNS_MAX_PART_CHARS {
                return Err(refused(format!("part {i} of the wrong length")));
            }
            if text.len() + chunk.len() > self.length {
                return Err(refused("longer than the manifest says".into()));
            }
            text.push_str(chunk);
        }
        if text.len() != self.length {
            return Err(refused("shorter than the manifest says".into()));
        }
        if <[u8; 32]>::from(Sha256::digest(text.as_bytes())) != self.generation {
            return Err(refused("not the generation the manifest names".into()));
        }
        let envelope = base64::engine::general_purpose::STANDARD
            .decode(&text)
            .map_err(|e| refused(format!("base64: {e}")))?;
        if envelope.len() > crate::MAX_ENVELOPE_V2_BYTES {
            return Err(Error::TooLarge {
                max: crate::MAX_ENVELOPE_V2_BYTES,
            });
        }
        Ok(envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example DNS names of the tests (RFC 2606).
    const MAINNET_NAME: &str = "mainnet.ohttp-keys.example";
    const TESTNET_NAME: &str = "testnet.ohttp-keys.example";

    #[test]
    fn the_dns_source_follows_the_configuration() {
        let networks = crate::config::tests::example();
        assert_eq!(
            doh_query_url(&networks, DOH_RESOLVERS[0], Network::Mainnet),
            Some(doh_query_url_for(DOH_RESOLVERS[0], MAINNET_NAME))
        );
        let json = format!(
            r#"{{"Status":0,"Answer":[{{"name":"{TESTNET_NAME}","type":16,"data":"aGVsbG8gd29ybGQ="}}]}}"#
        );
        assert_eq!(
            envelope_from_doh_json(&networks, json.as_bytes(), Network::Testnet).unwrap(),
            b"hello world"
        );
        // The mainnet name does not answer for the testnet record.
        assert!(envelope_from_doh_json(&networks, json.as_bytes(), Network::Mainnet).is_err());
        // No configuration: the DNS source is off and refuses every response.
        let off = OhttpNetworks::default();
        for network in [Network::Mainnet, Network::Testnet] {
            assert_eq!(doh_query_url(&off, DOH_RESOLVERS[0], network), None);
            assert!(envelope_from_doh_json(&off, json.as_bytes(), network).is_err());
        }
    }

    #[test]
    fn doh_urls_are_correct() {
        assert_eq!(
            doh_query_url_for(DOH_RESOLVERS[0], MAINNET_NAME),
            "https://cloudflare-dns.com/dns-query?name=mainnet.ohttp-keys.example&type=TXT"
        );
        assert_eq!(
            doh_query_url_for(DOH_RESOLVERS[1], TESTNET_NAME),
            "https://dns.google/resolve?name=testnet.ohttp-keys.example&type=TXT&edns_client_subnet=0.0.0.0/0"
        );
    }

    #[test]
    fn unquoted_txt_is_parsed() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "aGVsbG8gd29ybGQ="
            }]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn single_string_txt_record_is_parsed() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "\"aGVsbG8gd29ybGQ=\""
            }]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn split_strings_are_concatenated() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "\"aGVsbG8g\" \"d29ybGQ=\""
            }]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn escapes_are_handled() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "\"aGVs\" \"bG8g\" \"d29y\" \"bGQ=\""
            }]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn multiple_answers_with_same_value_are_accepted() {
        let json = r#"{
            "Status": 0,
            "Answer": [
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 16,
                    "data": "\"aGVsbG8gd29ybGQ=\""
                },
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 16,
                    "data": "\"aGVsbG8gd29ybGQ=\""
                }
            ]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn wrong_type_is_ignored() {
        let json = r#"{
            "Status": 0,
            "Answer": [
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 1,
                    "data": "1.2.3.4"
                },
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 16,
                    "data": "\"aGVsbG8gd29ybGQ=\""
                }
            ]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn status_not_zero_is_refused() {
        let json = r#"{
            "Status": 3,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "\"aGVsbG8gd29ybGQ=\""
            }]
        }"#;
        let Err(Error::KeyConfig(msg)) = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME)
        else {
            panic!("expected KeyConfig error");
        };
        assert!(msg.contains("Status 3"));
    }

    #[test]
    fn bad_base64_is_refused() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "\"not-base64!!!\""
            }]
        }"#;
        let Err(Error::KeyConfig(msg)) = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME)
        else {
            panic!("expected KeyConfig error");
        };
        assert!(msg.contains("base64"));
    }

    #[test]
    fn oversize_envelope_is_refused() {
        let huge_base64 = "AAAA".repeat(MAX_KEY_CONFIG_BYTES / 3 + 1);
        let json = format!(
            r#"{{
            "Status": 0,
            "Answer": [{{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "{}"
            }}]
        }}"#,
            huge_base64
        );
        let Err(Error::KeyConfig(msg)) = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME)
        else {
            panic!("expected KeyConfig error");
        };
        assert!(msg.contains("more than"));
    }

    #[test]
    fn wrong_network_name_is_refused() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "testnet.ohttp-keys.example",
                "type": 16,
                "data": "\"aGVsbG8gd29ybGQ=\""
            }]
        }"#;
        let Err(Error::KeyConfig(msg)) = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME)
        else {
            panic!("expected KeyConfig error");
        };
        assert!(msg.contains("no TXT answers"));
    }

    #[test]
    fn multiple_distinct_txt_values_are_refused() {
        let json = r#"{
            "Status": 0,
            "Answer": [
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 16,
                    "data": "\"aGVsbG8=\""
                },
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 16,
                    "data": "\"d29ybGQ=\""
                }
            ]
        }"#;
        let Err(Error::KeyConfig(msg)) = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME)
        else {
            panic!("expected KeyConfig error");
        };
        assert!(msg.contains("distinct"));
    }

    #[test]
    fn decimal_escapes_are_handled() {
        // DNS TXT uses decimal \DDD escapes (RFC 1035).
        // Test by encoding valid base64 characters using decimal notation:
        // \097 = 'a', \071 = 'G', \086 = 'V', \115 = 's'. The backslashes are JSON-escaped (`\\`),
        // as a resolver sends them.
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example",
                "type": 16,
                "data": "\"\\097\\071\\086\\115bG8gd29ybGQ=\""
            }]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        // "aGVsbG8gd29ybGQ=" base64-decodes to "hello world"
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn unrelated_txt_records_are_filtered() {
        let json = r#"{
            "Status": 0,
            "Answer": [
                {
                    "name": "evil.example.com",
                    "type": 16,
                    "data": "\"evildata\""
                },
                {
                    "name": "mainnet.ohttp-keys.example",
                    "type": 16,
                    "data": "\"aGVsbG8gd29ybGQ=\""
                }
            ]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    #[test]
    fn trailing_dot_in_name_is_accepted() {
        let json = r#"{
            "Status": 0,
            "Answer": [{
                "name": "mainnet.ohttp-keys.example.",
                "type": 16,
                "data": "\"aGVsbG8gd29ybGQ=\""
            }]
        }"#;
        let envelope = envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).unwrap();
        assert_eq!(envelope, b"hello world");
    }

    /// A signed envelope (the test vector of `docs/signed-configs-test-vector.json`) as DoH
    /// resolvers answer it: split into quoted strings of at most 255 characters, the way one
    /// resolver presents a long TXT record, and as one unquoted string, the way another does.
    #[test]
    fn a_signed_envelope_round_trips_through_both_answer_styles() {
        use base64::Engine as _;
        #[derive(serde::Deserialize)]
        struct Vector {
            public_key_hex: String,
            key_id: String,
            network: String,
            configs_bytes_base64: String,
            not_before: u64,
            not_after: u64,
            signature_base64: String,
        }
        let v: Vector =
            serde_json::from_str(include_str!("../testdata/signed-configs-test-vector.json"))
                .unwrap();
        let envelope = serde_json::json!({
            "v": 1,
            "network": v.network,
            "configs": v.configs_bytes_base64,
            "not_before": v.not_before,
            "not_after": v.not_after,
            "key_id": v.key_id,
            "sig": v.signature_base64,
        })
        .to_string();
        let text = base64::engine::general_purpose::STANDARD.encode(&envelope);
        assert!(text.len() > 255, "the record needs more than one string");
        let quoted = text
            .as_bytes()
            .chunks(255)
            .map(|chunk| format!("\\\"{}\\\"", std::str::from_utf8(chunk).unwrap()))
            .collect::<Vec<_>>()
            .join(" ");
        let signer: [u8; 32] = hex::decode(v.public_key_hex.as_str())
            .unwrap()
            .try_into()
            .unwrap();
        let signer = ed25519_dalek::VerifyingKey::from_bytes(&signer).unwrap();
        for (name, data) in [
            (TESTNET_NAME.to_string(), quoted),
            (format!("{TESTNET_NAME}."), text),
        ] {
            let json = format!(
                r#"{{
  "Status": 0,
  "TC": false,
  "RD": true,
  "RA": true,
  "AD": false,
  "CD": false,
  "Question": [{{ "name": "{name}", "type": 16 }}],
  "Answer": [{{ "name": "{name}", "type": 16, "TTL": 300, "data": "{data}" }}]
}}"#
            );
            let opened = envelope_from_doh_json_for(json.as_bytes(), TESTNET_NAME).unwrap();
            assert_eq!(opened, envelope.as_bytes(), "{name}");
            let keys =
                crate::open_signed_config(&opened, &v.network, &signer, v.not_before + 60).unwrap();
            assert_eq!(keys.not_after, v.not_after);
            // The record of the other network is not this one.
            assert!(envelope_from_doh_json_for(json.as_bytes(), MAINNET_NAME).is_err());
        }
    }

    #[test]
    fn a_refusal_does_not_quote_the_resolver() {
        for body in [
            r#"{"Status":"RELAY-TEXT\n"}"#.to_string(),
            r#"{"RELAY-TEXT"#.to_string(),
            format!(
                r#"{{"Status":0,"Answer":[{{"name":"{MAINNET_NAME}","type":16,"data":"\"a\\RELAY-TEXT\""}}]}}"#
            ),
            format!(
                r#"{{"Status":0,"Answer":[{{"name":"{MAINNET_NAME}","type":16,"data":"\"a\" RELAY-TEXT"}}]}}"#
            ),
        ] {
            let Err(Error::KeyConfig(msg)) =
                envelope_from_doh_json_for(body.as_bytes(), MAINNET_NAME)
            else {
                panic!("{body} was accepted");
            };
            assert!(!msg.contains("RELAY") && !msg.contains('\n'), "{msg}");
        }
    }

    /// A publisher of the tests: the manifest and the part values of `envelope`, split into
    /// chunks of `chunk` characters.
    #[cfg(feature = "unstable-anti-rollback")]
    fn publish(envelope: &[u8], chunk: usize) -> (String, Vec<String>) {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        let text = base64::engine::general_purpose::STANDARD.encode(envelope);
        let g = hex::encode(Sha256::digest(text.as_bytes()));
        let chunks: Vec<&str> = text
            .as_bytes()
            .chunks(chunk)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let n = chunks.len();
        let manifest = format!("v=2;g={g};n={n};l={}", text.len());
        let parts = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{i}/{n}:{c}"))
            .collect();
        (manifest, parts)
    }

    /// A DoH JSON answer for `name` whose TXT value is `value`, in strings of 255 characters.
    #[cfg(feature = "unstable-anti-rollback")]
    fn doh_answer(name: &str, value: &str) -> Vec<u8> {
        let data: Vec<String> = value
            .as_bytes()
            .chunks(255)
            .map(|c| format!("\"{}\"", std::str::from_utf8(c).unwrap()))
            .collect();
        serde_json::json!({
            "Status": 0,
            "Answer": [{"name": format!("{name}."), "type": 16, "data": data.join(" ")}],
        })
        .to_string()
        .into_bytes()
    }

    #[cfg(feature = "unstable-anti-rollback")]
    #[test]
    fn a_v2_envelope_is_assembled_from_its_parts() {
        let envelope: Vec<u8> = (0..36_500u32).map(|i| (i % 251) as u8).collect();
        let (manifest_txt, parts) = publish(&envelope, ENVELOPE_V2_DNS_MAX_PART_CHARS);
        assert_eq!(parts.len(), 13);
        let manifest = EnvelopeV2Manifest::from_doh_json(
            &doh_answer(&envelope_v2_manifest_name(TESTNET_NAME), &manifest_txt),
            TESTNET_NAME,
        )
        .unwrap();
        assert_eq!(manifest.parts(), 13);
        let names = manifest.part_names();
        assert!(names[0].starts_with("p0.") && names[0].ends_with(&format!(".{TESTNET_NAME}")));
        assert_eq!(names[12].split('.').nth(1).unwrap().len(), 32);
        let bodies: Vec<Vec<u8>> = names
            .iter()
            .zip(&parts)
            .map(|(name, value)| doh_answer(name, value))
            .collect();
        let refs: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
        assert_eq!(manifest.assemble_from_doh_json(&refs).unwrap(), envelope);
        // An answer for another name (the parts swapped), a part missing, one too many.
        let mut swapped = refs.clone();
        swapped.swap(0, 1);
        assert!(manifest.assemble_from_doh_json(&swapped).is_err());
        assert!(manifest.assemble_from_doh_json(&refs[..12]).is_err());
        let mut extra = refs.clone();
        extra.push(refs[0]);
        assert!(manifest.assemble_from_doh_json(&extra).is_err());
        // A part of another generation under the right name and index.
        let mut other = envelope.clone();
        other[0] ^= 1;
        let (_, other_parts) = publish(&other, ENVELOPE_V2_DNS_MAX_PART_CHARS);
        assert_ne!(other_parts[0], parts[0]);
        let mut values: Vec<&str> = parts.iter().map(String::as_str).collect();
        values[0] = other_parts[0].as_str();
        assert!(manifest.assemble(&values).is_err());
        // A part naming another index or another count; an empty or overlong chunk.
        let mut values: Vec<String> = parts.clone();
        values[2] = values[2].replacen("2/13:", "3/13:", 1);
        let v: Vec<&str> = values.iter().map(String::as_str).collect();
        assert!(manifest.assemble(&v).is_err());
        let mut values: Vec<String> = parts.clone();
        values[2] = values[2].replacen("2/13:", "2/14:", 1);
        let v: Vec<&str> = values.iter().map(String::as_str).collect();
        assert!(manifest.assemble(&v).is_err());
        let mut values: Vec<String> = parts.clone();
        values[12] = "12/13:".into();
        let v: Vec<&str> = values.iter().map(String::as_str).collect();
        assert!(manifest.assemble(&v).is_err());
        let mut values: Vec<String> = parts.clone();
        values[12].push('A');
        let v: Vec<&str> = values.iter().map(String::as_str).collect();
        assert!(manifest.assemble(&v).is_err());
    }

    #[cfg(feature = "unstable-anti-rollback")]
    #[test]
    fn v2_doh_answers_are_bounded_before_they_are_parsed() {
        let g = "ab".repeat(32);
        let name = envelope_v2_manifest_name(TESTNET_NAME);
        let good = doh_answer(&name, &format!("v=2;g={g};n=13;l=48668"));
        assert!(EnvelopeV2Manifest::from_doh_json(&good, TESTNET_NAME).is_ok());
        // A body over the limit (padded with white space JSON accepts), too many answers, a
        // TXT value over the manifest's 255 characters.
        let mut padded = good.clone();
        padded.extend(std::iter::repeat_n(b' ', 5000));
        assert!(EnvelopeV2Manifest::from_doh_json(&padded, TESTNET_NAME).is_err());
        let answer = serde_json::json!({"name": name, "type": 16, "data": format!("\"v=2;g={g};n=13;l=48668\"")});
        let many = serde_json::json!({"Status": 0, "Answer": vec![answer; 9]}).to_string();
        assert!(EnvelopeV2Manifest::from_doh_json(many.as_bytes(), TESTNET_NAME).is_err());
        let long = doh_answer(&name, &"a".repeat(300));
        let Err(Error::KeyConfig(why)) = EnvelopeV2Manifest::from_doh_json(&long, TESTNET_NAME)
        else {
            panic!("an overlong TXT value was read");
        };
        assert!(why.contains("longer than"), "{why}");
        // A part answer over its limit.
        let (manifest, parts) = publish(&[7u8; 2000], ENVELOPE_V2_DNS_MAX_PART_CHARS);
        let m = EnvelopeV2Manifest::parse(&manifest, TESTNET_NAME).unwrap();
        let names = m.part_names();
        let mut big = doh_answer(&names[0], &parts[0]);
        big.extend(std::iter::repeat_n(b' ', 30_000));
        assert!(m.assemble_from_doh_json(&[&big]).is_err());
        assert!(m
            .assemble_from_doh_json(&[&doh_answer(&names[0], &parts[0])])
            .is_ok());
    }

    #[cfg(feature = "unstable-anti-rollback")]
    #[test]
    fn a_v2_manifest_is_read_strictly() {
        let g = "ab".repeat(32);
        let good = format!("v=2;g={g};n=13;l=48668");
        assert!(EnvelopeV2Manifest::parse(&good, TESTNET_NAME).is_ok());
        for bad in [
            format!("v=1;g={g};n=13;l=48668"),
            format!("v=2;g={};n=13;l=48668", g.to_uppercase()),
            format!("v=2;g={};n=13;l=48668", &g[..62]),
            format!("v=2;g={g};n=013;l=48668"),
            format!("v=2;g={g};n=0;l=0"),
            format!("v=2;g={g};n=25;l=48668"),
            format!("v=2;g={g};n=13;l=93601"),
            format!("v=2;g={g};n=2;l=7801"),
            format!("v=2;g={g};n=13;l=12"),
            format!("v=2;g={g};n=13;l=48668;x=1"),
            format!("v=2;n=13;g={g};l=48668"),
            format!("v=2;g={g};n=+13;l=48668"),
            format!("v=2;g={g};n=13;l=48668 "),
            String::new(),
        ] {
            assert!(
                EnvelopeV2Manifest::parse(&bad, TESTNET_NAME).is_err(),
                "{bad}"
            );
        }
    }
}
