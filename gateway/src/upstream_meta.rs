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

//! What of an upstream's response metadata reaches the Client.
//!
//! Only the fields a gRPC client needs cross the gateway, by exact name: in the response head
//! [`RETURNED_HEADERS`], in the trailers [`RETURNED_TRAILERS`]. Anything else an upstream sends
//! (`server`, `date`, custom `x-*` or `grpc-*` fields, custom trailers) is dropped where the
//! answer comes in, so no cache stores it either.
//!
//! The text of an upstream's `grpc-message` is the upstream's own (it can name addresses,
//! paths or versions of the backend): for a status other than 0 it is replaced by fixed text.
//! Wallets tell an unknown transaction from a failure by phrases of the message (lightwalletd
//! answers an unknown txid with UNKNOWN or INTERNAL and the node's text): the phrases of
//! [`CLIENT_PHRASES`] it contains are kept, and nothing else of it ([`client_phrases`]), so
//! every such client decides as it did on the backend's own text; a message with none of them
//! gets the text of its status code ([`generic_message`]). For status 0 a non-empty one is
//! dropped, and so is a `grpc-message` without a `grpc-status` in the same section. When the
//! escapes of a message do not decode to valid UTF-8 (a strict client then reads the status as
//! UNKNOWN with a text of its own), the fixed marker [`UNDECODABLE`] is appended to what is
//! returned, or returned alone with status 0, so such a client fails as before; no other `%` is
//! returned. `grpc-status-details-bin`
//! repeats the upstream's message (and may carry arbitrary details), so an upstream's value is
//! dropped with it; the client then reads the status from `grpc-status` and `grpc-message`. A
//! `grpc-status` of one or two digits is returned as it is (one that is not a canonical code,
//! with a leading zero or above 16, is read as UNKNOWN for these rules), any other value
//! becomes 2 (UNKNOWN). The original message is
//! logged at debug level only, percent-decoded, with long tokens (transaction ids, hashes,
//! addresses) redacted.

use tracing::debug;

/// The response header names returned to the Client (exact, case-insensitive).
pub const RETURNED_HEADERS: [&str; 6] = [
    "content-type",
    "grpc-encoding",
    "grpc-accept-encoding",
    "grpc-status",
    "grpc-message",
    "grpc-status-details-bin",
];

/// The trailer names returned to the Client (exact, case-insensitive).
pub const RETURNED_TRAILERS: [&str; 3] = ["grpc-status", "grpc-message", "grpc-status-details-bin"];

/// Whether an upstream response header `name` is returned to the Client.
pub fn is_returned_header(name: &str) -> bool {
    RETURNED_HEADERS
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
}

/// Whether an upstream trailer `name` is returned to the Client.
pub fn is_returned_trailer(name: &str) -> bool {
    RETURNED_TRAILERS
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
}

/// The fields of an upstream response head that are returned to the Client, scrubbed.
pub fn head_fields(map: &hyper::HeaderMap) -> Vec<(String, String)> {
    scrub(collect(map, is_returned_header))
}

/// The fields of an upstream trailer section that are returned to the Client, scrubbed.
pub fn trailer_fields(map: &hyper::HeaderMap) -> Vec<(String, String)> {
    scrub(collect(map, is_returned_trailer))
}

/// A stored answer's fields (head and trailers in one list, as the caches store them) as the
/// Client may receive them: [`RETURNED_HEADERS`] only, scrubbed. For answers stored before these
/// rules (the caches store only successes, so no gateway-made message is among them); applying
/// it again changes nothing.
pub fn returned_fields(fields: Vec<(String, String)>) -> Vec<(String, String)> {
    scrub(
        fields
            .into_iter()
            .filter(|(name, _)| is_returned_header(name))
            .collect(),
    )
}

fn collect(map: &hyper::HeaderMap, keep: fn(&str) -> bool) -> Vec<(String, String)> {
    map.iter()
        .filter(|(name, _)| keep(name.as_str()))
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

/// `value` as a `grpc-status` on the wire: a number of one or two digits as it is (`05` stays
/// `05`, read by each client as before), anything else 2 (surrounding spaces included: a
/// client that accepts only canonical codes reads `" 0"` as UNKNOWN, not as a success).
fn normalized_status(value: &str) -> &str {
    if (1..=2).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) {
        value
    } else {
        "2"
    }
}

/// The code a wire status `value` (after [`normalized_status`]) stands for in the message
/// rules: a canonical code (0-16) as it is, anything else (a leading zero, above 16) UNKNOWN
/// (2), as a gRPC client that only accepts canonical codes reads it. The gateway thus never
/// treats `00` as a success (its message is replaced, not dropped); clients read the wire
/// value as before.
fn rule_code(value: &str) -> &str {
    if value.len() == 1 || matches!(value, "10" | "11" | "12" | "13" | "14" | "15" | "16") {
        value
    } else {
        "2"
    }
}

/// The phrases of a backend's `grpc-message` that wallets match (as substrings, some ignoring
/// case) to tell an unknown transaction from a failure; a message keeps the ones it contains.
/// The first contains the second: a short phrase is not repeated when a kept part already has
/// it in the same spelling.
pub const CLIENT_PHRASES: [&str; 4] = [
    "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
    "No such mempool or blockchain transaction",
    "No such mempool or main chain transaction",
    "Transaction not found",
];

/// Phrases wallets match (lowercased) only on UNKNOWN (2) and INTERNAL (13) answers; kept for
/// those codes when no phrase of [`CLIENT_PHRASES`] kept already contains them.
pub const CLIENT_WORDS: [&str; 2] = ["not found", "no such transaction"];

/// The client-matched phrases of a backend's `grpc-message` for the status `code`, joined by
/// `"; "`, or None when it has none. `message` is percent-decoded first (gRPC percent-encodes
/// the field; some encoders encode spaces too). A phrase is returned as written here when the
/// message has it in that case, else in lowercase, so a case-sensitive match decides as
/// before; only these fixed strings are returned, nothing else of the message.
pub fn client_phrases(code: &str, message: &str) -> Option<String> {
    let decoded = percent_decoded(message);
    let mut kept: Vec<String> = Vec::new();
    for phrase in CLIENT_PHRASES {
        // Skipped only when a kept part already has it in the same spelling.
        if let Some(found) = occurrence(&decoded, phrase) {
            if !kept.iter().any(|k| k.contains(found.as_str())) {
                kept.push(found);
            }
        }
    }
    if matches!(code, "2" | "13") {
        // Matched as the client that reads them does: Rust `to_lowercase`.
        let lower = decoded.to_lowercase();
        for word in CLIENT_WORDS {
            if kept.iter().any(|k| k.to_ascii_lowercase().contains(word)) {
                continue;
            }
            if lower.contains(word) {
                kept.push(word.to_string());
            }
        }
    }
    (!kept.is_empty()).then(|| kept.join("; "))
}

/// `phrase` when `text` contains it exactly, else its lowercase form when `text` contains it
/// ignoring case as the JVM does for an ASCII phrase ([`folded`]); a case-sensitive match then
/// fails as it did on `text`.
fn occurrence(text: &str, phrase: &str) -> Option<String> {
    if text.contains(phrase) {
        return Some(phrase.to_string());
    }
    let lower = phrase.to_ascii_lowercase();
    folded(text).contains(&lower).then_some(lower)
}

/// `text` folded as a case-insensitive match on the JVM folds it onto ASCII letters: ASCII
/// lowercased, and the four other characters whose case forms are ASCII letters (`İ`, `ı`,
/// `ſ`, the Kelvin sign) as `i`, `i`, `s`, `k`.
fn folded(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{130}' | '\u{131}' => 'i',
            '\u{17f}' => 's',
            '\u{212a}' => 'k',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// `value` with its `%XX` escapes decoded (invalid UTF-8 replaced); other bytes as they are.
fn percent_decoded(value: &str) -> String {
    decoded_utf8(value).0
}

/// A `grpc-message` whose `%XX` escapes do not decode to valid UTF-8 (a malformed escape such
/// as `%ZZ` stays literal): a client that decodes it strictly reads the status as UNKNOWN with
/// a text of its own, so the returned message ends with [`UNDECODABLE`] for such a client to
/// fail the same way.
pub const UNDECODABLE: &str = "%FF";

/// [`percent_decoded`], and whether the decoded bytes are valid UTF-8.
fn decoded_utf8(value: &str) -> (String, bool) {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match (
            bytes[i],
            bytes.get(i + 1).copied(),
            bytes.get(i + 2).copied(),
        ) {
            (b'%', Some(h), Some(l)) if hex(h).is_some() && hex(l).is_some() => {
                out.push((hex(h).unwrap() * 16 + hex(l).unwrap()) as u8);
                i += 3;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    match String::from_utf8(out) {
        Ok(text) => (text, true),
        Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), false),
    }
}

/// The fixed text the Client gets as `grpc-message` for the non-zero status `code`.
pub fn generic_message(code: &str) -> &'static str {
    match code {
        "1" => "cancelled",
        "2" => "unknown",
        "3" => "invalid argument",
        "4" => "deadline exceeded",
        "5" => "not found",
        "6" => "already exists",
        "7" => "permission denied",
        "8" => "resource exhausted",
        "9" => "failed precondition",
        "10" => "aborted",
        "11" => "out of range",
        "12" => "unimplemented",
        "13" => "internal",
        "14" => "unavailable",
        "15" => "data loss",
        "16" => "unauthenticated",
        // A default only: `scrub` passes canonical codes (`rule_code`).
        _ => "error",
    }
}

/// Apply the `grpc-status` / `grpc-message` / `grpc-status-details-bin` rules of this module to
/// one field section; other fields are kept as they are, in order.
fn scrub(fields: Vec<(String, String)>) -> Vec<(String, String)> {
    let status = fields
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("grpc-status"))
        .map(|(_, value)| rule_code(normalized_status(value)).to_string());
    let mut out = Vec::with_capacity(fields.len());
    for (name, value) in fields {
        if name.eq_ignore_ascii_case("grpc-status") {
            let normalized = normalized_status(&value).to_string();
            out.push((name, normalized));
        } else if name.eq_ignore_ascii_case("grpc-message") {
            match status.as_deref() {
                Some("0") => {
                    if value.is_empty() || value == UNDECODABLE {
                        out.push((name, value));
                    } else {
                        log_dropped("0", &value);
                        if !decoded_utf8(&value).1 {
                            out.push((name, UNDECODABLE.to_string()));
                        }
                    }
                }
                Some(code) => {
                    let mut generic = client_phrases(code, &value)
                        .unwrap_or_else(|| generic_message(code).to_string());
                    if !decoded_utf8(&value).1 {
                        generic.push_str(UNDECODABLE);
                    }
                    if value != generic {
                        log_dropped(code, &value);
                    }
                    out.push((name, generic));
                }
                None => log_dropped("-", &value),
            }
        } else if name.eq_ignore_ascii_case("grpc-status-details-bin") {
            debug!(
                grpc_status = status.as_deref().unwrap_or("-"),
                bytes = value.len(),
                "upstream grpc-status-details-bin not returned"
            );
        } else {
            out.push((name, value));
        }
    }
    out
}

fn log_dropped(code: &str, message: &str) {
    debug!(
        grpc_status = code,
        upstream_message = ?logged_message(message),
        "upstream grpc-message replaced"
    );
}

/// A backend's `grpc-message` as the debug log shows it: percent-decoded, then [`redacted`].
fn logged_message(message: &str) -> String {
    redacted(&percent_decoded(message))
}

/// `message` (percent-decoded by the caller) for a log line: control characters as spaces,
/// every run of 20 or more ASCII letters and digits (transaction ids, block hashes, addresses,
/// keys) replaced by `<redacted>`, cut at 256 characters.
pub(crate) fn redacted(message: &str) -> String {
    const LONG: usize = 20;
    const MAX: usize = 256;
    let mut out = String::new();
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= LONG {
            out.push_str("<redacted>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in message.chars() {
        // A decoded message may hold line breaks or other control characters.
        let c = if c.is_control() { ' ' } else { c };
        if c.is_ascii_alphanumeric() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    if out.chars().count() > MAX {
        out = out.chars().take(MAX).collect::<String>() + "...";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    fn map(pairs: &[(&str, &str)]) -> hyper::HeaderMap {
        let mut m = hyper::HeaderMap::new();
        for (n, v) in pairs {
            m.append(
                hyper::header::HeaderName::from_bytes(n.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        m
    }

    #[test]
    fn the_head_allowlist_is_exact() {
        for name in RETURNED_HEADERS {
            assert!(is_returned_header(name), "{name}");
            assert!(is_returned_header(&name.to_ascii_uppercase()), "{name}");
        }
        for name in [
            "date",
            "server",
            "x-foo",
            "grpc-x-custom",
            "grpc-",
            "grpc-status-x",
            "grpc-messages",
            "content-type-x",
            "content-length",
            "set-cookie",
            "via",
            "x-upstream-service-time",
            "grpc-request-id",
            "grpc-timeout",
        ] {
            assert!(!is_returned_header(name), "{name}");
        }
    }

    #[test]
    fn the_trailer_allowlist_is_exact() {
        for name in RETURNED_TRAILERS {
            assert!(is_returned_trailer(name), "{name}");
        }
        for name in [
            "content-type",
            "grpc-encoding",
            "grpc-accept-encoding",
            "grpc-x-custom",
            "x-backend-trailer",
            "date",
            "server",
        ] {
            assert!(!is_returned_trailer(name), "{name}");
        }
    }

    #[test]
    fn head_fields_keep_only_the_allowlist() {
        let head = map(&[
            ("content-type", "application/grpc"),
            ("server", "backend/1.2.3"),
            ("x-foo", "bar"),
            ("grpc-x-custom", "secret"),
            ("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("grpc-encoding", "identity"),
            ("grpc-accept-encoding", "identity,gzip"),
        ]);
        assert_eq!(
            head_fields(&head),
            fields(&[
                ("content-type", "application/grpc"),
                ("grpc-encoding", "identity"),
                ("grpc-accept-encoding", "identity,gzip"),
            ])
        );
    }

    #[test]
    fn trailer_fields_replace_the_upstream_message() {
        let trailers = map(&[
            ("grpc-status", "14"),
            (
                "grpc-message",
                "dial tcp 10.9.8.7:9067: /srv/backend/db: refused",
            ),
            ("grpc-status-details-bin", "CAESBWhlbGxv"),
            ("x-backend-trailer", "node-7"),
            ("grpc-x-trace", "abc"),
        ]);
        assert_eq!(
            trailer_fields(&trailers),
            fields(&[("grpc-status", "14"), ("grpc-message", "unavailable")])
        );
    }

    #[test]
    fn a_success_keeps_its_status_and_no_upstream_text() {
        assert_eq!(
            scrub(fields(&[("grpc-status", "0"), ("grpc-message", "")])),
            fields(&[("grpc-status", "0"), ("grpc-message", "")])
        );
        assert_eq!(
            scrub(fields(&[
                ("grpc-status", "0"),
                ("grpc-message", "served by node-3")
            ])),
            fields(&[("grpc-status", "0")])
        );
        // An undecodable one keeps only the fixed marker: a strict decoder fails as before.
        let undecodable = scrub(fields(&[
            ("grpc-status", "0"),
            ("grpc-message", "node-7 %FF"),
        ]));
        assert_eq!(
            undecodable,
            fields(&[("grpc-status", "0"), ("grpc-message", UNDECODABLE)])
        );
        assert_eq!(scrub(undecodable.clone()), undecodable);
    }

    #[test]
    fn a_message_without_a_status_is_dropped_and_a_bad_status_is_unknown() {
        assert_eq!(
            scrub(fields(&[
                ("content-type", "application/grpc"),
                ("grpc-message", "x")
            ])),
            fields(&[("content-type", "application/grpc")])
        );
        assert_eq!(
            scrub(fields(&[
                ("grpc-status", "10.0.0.1"),
                ("grpc-message", "boom")
            ])),
            fields(&[("grpc-status", "2"), ("grpc-message", "unknown")])
        );
        assert_eq!(
            scrub(fields(&[("grpc-status", "99"), ("grpc-message", "boom")])),
            fields(&[("grpc-status", "99"), ("grpc-message", "unknown")])
        );
        assert_eq!(
            scrub(fields(&[
                ("grpc-status", "99"),
                ("grpc-message", "tx not found")
            ])),
            fields(&[("grpc-status", "99"), ("grpc-message", "not found")])
        );
        // Spaces around the value are not a canonical code either.
        assert_eq!(
            scrub(fields(&[("grpc-status", " 0"), ("grpc-message", "boom")])),
            fields(&[("grpc-status", "2"), ("grpc-message", "unknown")])
        );
        assert_eq!(
            scrub(fields(&[("grpc-status", "0 ")])),
            fields(&[("grpc-status", "2")])
        );
        assert_eq!(
            scrub(fields(&[
                ("grpc-status", " 5"),
                ("grpc-message", "tx not found")
            ])),
            fields(&[("grpc-status", "2"), ("grpc-message", "not found")])
        );
        // A leading zero stays on the wire and the value is read as UNKNOWN for the message.
        assert_eq!(
            scrub(fields(&[("grpc-status", "00"), ("grpc-message", "boom")])),
            fields(&[("grpc-status", "00"), ("grpc-message", "unknown")])
        );
        assert_eq!(
            scrub(fields(&[("grpc-status", "05"), ("grpc-message", "boom")])),
            fields(&[("grpc-status", "05"), ("grpc-message", "unknown")])
        );
        assert_eq!(
            scrub(fields(&[
                ("grpc-status", "05"),
                ("grpc-message", "tx not found")
            ])),
            fields(&[("grpc-status", "05"), ("grpc-message", "not found")])
        );
    }

    #[test]
    fn every_code_has_a_fixed_text_and_scrubbing_twice_changes_nothing() {
        for code in 1..=16 {
            let code = code.to_string();
            let text = generic_message(&code);
            assert_ne!(text, "error", "{code}");
            assert!(text.bytes().all(|b| b.is_ascii_lowercase() || b == b' '));
            let once = scrub(fields(&[
                ("grpc-status", &code),
                ("grpc-message", "/a/b 10.1.1.1"),
            ]));
            assert_eq!(
                once,
                fields(&[("grpc-status", &code), ("grpc-message", text)])
            );
            assert_eq!(scrub(once.clone()), once);
        }
    }

    #[test]
    fn returned_fields_filter_a_stored_answer() {
        let stored = fields(&[
            ("content-type", "application/grpc"),
            ("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("grpc-x-custom", "secret"),
            ("grpc-status", "0"),
            ("x-backend-trailer", "node-7"),
        ]);
        let returned = returned_fields(stored);
        assert_eq!(
            returned,
            fields(&[("content-type", "application/grpc"), ("grpc-status", "0")])
        );
        assert_eq!(returned_fields(returned.clone()), returned);
    }

    /// The wallets' unknown-transaction matchers on (code, grpc-message), transcribed: the
    /// Swift SDK's gRPC and OHTTP services, the Android SDK, slipstream.
    fn client_verdicts(code: &str, wire: &str) -> [bool; 4] {
        // The Swift and Android stacks decode the field leniently; tonic (slipstream) strictly,
        // and an undecodable one is UNKNOWN with tonic's own text.
        let (decoded, valid) = decoded_utf8(wire);
        let message = decoded.as_str();
        let swift_grpc = code == "5"
            || message.contains("Transaction not found")
            || message.contains("No such mempool or main chain transaction")
            || message.contains(
                "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
            );
        let swift_ohttp = code == "5"
            || message.contains("Transaction not found")
            || message.contains("No such mempool or main chain transaction")
            || message.contains("No such mempool or blockchain transaction");
        // Kotlin `contains(.., ignoreCase = true)`: per character, equal after the single-char
        // upper- then lowercase mapping (`uppercaseChar().lowercaseChar()`; the first char of
        // Rust's full mapping stands in for the single-char one).
        // `Character.toUpperCase` is a single-char mapping: a char whose uppercase is several
        // chars (ß, ﬆ, ǰ) maps to itself; İ lowercases to i.
        let upper = |c: char| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        };
        let fold = |c: char| upper(c).to_lowercase().next().unwrap_or(c);
        let kotlin_contains = |text: &str, needle: &str| {
            let t: Vec<char> = text.chars().map(fold).collect();
            let n: Vec<char> = needle.chars().map(fold).collect();
            !n.is_empty() && t.windows(n.len()).any(|w| w == n.as_slice())
        };
        let android = code == "5"
            || kotlin_contains(message, "Transaction not found")
            || kotlin_contains(
                message,
                "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
            )
            || kotlin_contains(message, "No such mempool or main chain transaction");
        let m = message.to_lowercase();
        let slipstream = valid
            && (code == "5"
                || ((code == "2" || code == "13")
                    && (m.contains("not found") || m.contains("no such transaction"))));
        [swift_grpc, swift_ohttp, android, slipstream]
    }

    /// Every wallet decides on the returned text as it did on the backend's own (the clients
    /// see the message percent-decoded), and the returned text is only client-matched phrases
    /// or the code's fixed text (plus the fixed marker for an undecodable message).
    #[test]
    fn wallets_decide_on_the_returned_text_as_on_the_backends() {
        let txid = "7f".repeat(32);
        let messages = [
            "-5: No such mempool or blockchain transaction. Use gettransaction for wallet transactions.".to_string(),
            "No such mempool or blockchain transaction (node-7)".to_string(),
            "No such mempool or main chain transaction at 10.20.30.40".to_string(),
            format!("Transaction not found: {txid} (node-7)"),
            format!("transaction {txid} not found in /var/lib/node"),
            "rpc error: no such transaction at 10.20.30.40".to_string(),
            "-5: Not found".to_string(),
            "TRANSACTION NOT FOUND".to_string(),
            "Transaction%20not%20found%3A%2010.20.30.40".to_string(),
            "No%20such%20mempool%20or%20main%20chain%20transaction".to_string(),
            "No such mempool transaction. Use -txindex to enable blockchain transaction queries. Use gettransaction for wallet transactions.".to_string(),
            "GetTransaction: getrawtransaction failed: -32601: Method not found".to_string(),
            "GetTaddressTxids: address index not found".to_string(),
            "transaction index not found".to_string(),
            "dial tcp 10.20.30.40:9067: connection refused".to_string(),
            "upstream 10.1.2.3 transaction pool down".to_string(),
            "No such mempool or blockchain transaction. use gettransaction for wallet transactions.".to_string(),
            "No such mempool or blockchain transaction; no such mempool or blockchain transaction. use gettransaction for wallet transactions.".to_string(),
            "Transaction not found: No such mempool or main chain transaction (node-7)".to_string(),
            "no such transaction: txid not found at 10.20.30.40".to_string(),
            "No%20such%20mempool%20or%20blockchain%20transaction.%20Use%20gettransaction%20for%20wallet%20transactions.".to_string(),
            format!("txid {txid} not found"),
            "block 3000000 not found on node-7".to_string(),
            "getrawtransaction failed: connection refused".to_string(),
            "Transact%C4%B1on not found".to_string(),
            "TRANSACT%C4%B0ON NOT FOUND".to_string(),
            "No %C5%BFuch mempool or main chain transaction".to_string(),
            "No such mempool or bloc%E2%84%AAchain transaction. Use gettransaction for wallet transactions.".to_string(),
            "no %C5%BFuch transaction".to_string(),
            "no such transact%C4%B1on".to_string(),
            "NO SUCH TRANSACT%C4%B0ON".to_string(),
            "No %C3%9Fuch mempool or main chain transaction".to_string(),
            "tx not found %FF".to_string(),
            "Transaction not found %FF".to_string(),
            "%FF".to_string(),
            "Transaction not found %C3".to_string(),
            "tx not found %ZZ".to_string(),
            "%E2%9C%93 not found".to_string(),
        ];
        for code in ["2", "13", "5", "14", "3", "05", "00", "17", "99"] {
            for message in &messages {
                let out = scrub(fields(&[("grpc-status", code), ("grpc-message", message)]));
                assert_eq!(out[0], ("grpc-status".to_string(), code.to_string()));
                let returned = &out[1].1;
                // A code with a leading zero: canonical-code clients read it as UNKNOWN.
                let read_as = rule_code(code);
                assert_eq!(
                    client_verdicts(read_as, returned),
                    client_verdicts(read_as, message),
                    "{code} {message} -> {returned}"
                );
                // Nothing of the backend's text but client-matched phrases (and the marker).
                let unmarked = returned.strip_suffix(UNDECODABLE).unwrap_or(returned);
                let rest = unmarked
                    .split("; ")
                    .filter(|part| {
                        !CLIENT_PHRASES
                            .iter()
                            .chain(CLIENT_WORDS.iter())
                            .any(|p| part.eq_ignore_ascii_case(p))
                    })
                    .collect::<Vec<_>>();
                assert!(
                    rest.is_empty() || rest == [generic_message(read_as)],
                    "{code} {message} -> {returned}"
                );
                for leak in ["10.20.30.40", "node-7", "/var/lib", txid.as_str(), "%"] {
                    assert!(!unmarked.contains(leak), "{code} {message} -> {returned}");
                }
                // Scrubbing again changes nothing.
                assert_eq!(scrub(out.clone()), out);
            }
        }
        // The usual answers, exactly.
        let returned = |code: &str, message: &str| {
            scrub(fields(&[("grpc-status", code), ("grpc-message", message)]))[1]
                .1
                .clone()
        };
        assert_eq!(returned("2", &messages[0]), CLIENT_PHRASES[0]);
        assert_eq!(returned("13", &messages[2]), CLIENT_PHRASES[2]);
        assert_eq!(returned("2", &messages[3]), "Transaction not found");
        assert_eq!(returned("13", &messages[4]), "not found");
        assert_eq!(returned("14", &messages[4]), "unavailable");
        assert_eq!(returned("2", &messages[8]), "Transaction not found");
        assert_eq!(returned("13", &messages[10]), "internal");
        assert_eq!(returned("2", &messages[14]), "unknown");
        let sentence = CLIENT_PHRASES[0];
        let lower = sentence.to_ascii_lowercase();
        let both = format!("{lower}; {}", CLIENT_PHRASES[1]);
        assert_eq!(returned("2", &messages[16]), both);
        assert_eq!(returned("13", &messages[17]), both);
        assert_eq!(
            returned("2", &messages[18]),
            "No such mempool or main chain transaction; Transaction not found"
        );
        assert_eq!(
            returned("13", &messages[19]),
            "not found; no such transaction"
        );
        assert_eq!(returned("2", &messages[20]), sentence);
        assert_eq!(returned("2", &messages[21]), "not found");
        assert_eq!(returned("2", &messages[22]), "not found");
        assert_eq!(returned("2", &messages[23]), "unknown");
        assert_eq!(returned("14", &messages[24]), "transaction not found");
        assert_eq!(returned("14", &messages[25]), "transaction not found");
        assert_eq!(
            returned("14", &messages[26]),
            "no such mempool or main chain transaction"
        );
        assert_eq!(returned("14", &messages[27]), lower);
        for message in &messages[28..=30] {
            assert_eq!(returned("2", message), "unknown", "{message}");
            assert_eq!(returned("13", message), "internal", "{message}");
        }
        assert_eq!(returned("2", &messages[31]), "unknown");
        assert_eq!(returned("14", &messages[31]), "unavailable");
        // Escapes that do not decode to UTF-8: the fixed marker, so a strict decoder still
        // fails; a malformed escape or valid UTF-8 gets none.
        assert_eq!(returned("2", &messages[32]), "not found%FF");
        assert_eq!(returned("13", &messages[32]), "not found%FF");
        assert_eq!(returned("2", &messages[33]), "Transaction not found%FF");
        assert_eq!(returned("5", &messages[34]), "not found%FF");
        assert_eq!(returned("5", &messages[35]), "Transaction not found%FF");
        assert_eq!(returned("2", &messages[36]), "not found");
        assert_eq!(returned("2", &messages[37]), "not found");
        assert_eq!(returned("99", &messages[21]), "not found");
    }

    #[test]
    fn the_logged_message_has_no_long_tokens() {
        let txid = "ab".repeat(32);
        let logged = redacted(&format!("transaction {txid} rejected at 10.1.2.3"));
        assert_eq!(logged, "transaction <redacted> rejected at 10.1.2.3");
        assert!(redacted(&"x ".repeat(300)).ends_with("..."));
        assert_eq!(redacted("short words only"), "short words only");
        // The log sees the message decoded: an encoded txid or address is redacted too.
        let encoded_txid = "%61%62".repeat(32);
        assert_eq!(
            logged_message(&format!("transaction {encoded_txid}")),
            "transaction <redacted>"
        );
        let encoded_address = "t1%61bcdefghijklmnopqrstuvwxyz0123";
        assert_eq!(
            logged_message(&format!("address {encoded_address} unknown")),
            "address <redacted> unknown"
        );
        assert_eq!(logged_message("a%0Ab"), "a b");
    }
}
