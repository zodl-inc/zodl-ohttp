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

//! The Appendix A.6 vectors of draft-ietf-hpke-pq-04 and -05 (MLKEM1024-P384, HKDF-SHA384,
//! AES-256-GCM), read from the drafts' texts themselves, not from a transcription: each text is
//! checked against its SHA-256 in `docs/pq-pins.md`, its A.6 section parsed, and every field
//! compared with `tests/vectors/hpke-pq-mlkem1024-p384.json`: the -05 vector must be the
//! repository's vector (`hpke-pq-6433c8f`, the one the `hpke` crate's own tests use), the -04
//! vector the file's `draft-ietf-hpke-pq-04-A.6`.
//!
//! The texts are not in the repository: `HPKE_PQ_DRAFTS` names a directory holding
//! `draft-ietf-hpke-pq-04.txt` and `draft-ietf-hpke-pq-05.txt` (`scripts/fetch-pq-drafts.sh`
//! downloads and checks them; CI runs it). Without it the test fails when `CI` is set, and is
//! skipped otherwise.

use std::collections::BTreeMap;

const PINS: &str = include_str!("../../docs/pq-pins.md");
const VECTORS: &str = include_str!("vectors/hpke-pq-mlkem1024-p384.json");

/// The SHA-256 of `document` in the "Documents" table of `docs/pq-pins.md`.
fn pinned_digest(document: &str) -> String {
    PINS.lines()
        .find_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            (cells.len() >= 3 && cells[1] == document)
                .then(|| cells[2].trim_matches('`').to_string())
        })
        .unwrap_or_else(|| panic!("no digest of {document} in docs/pq-pins.md"))
}

/// The text of `document`, checked against its pinned digest; `None` when no directory is given
/// outside CI.
fn draft_text(document: &str) -> Option<String> {
    use sha2::Digest;
    let Ok(dir) = std::env::var("HPKE_PQ_DRAFTS") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "HPKE_PQ_DRAFTS is not set: CI must check the drafts' texts (scripts/fetch-pq-drafts.sh)"
        );
        eprintln!("HPKE_PQ_DRAFTS not set: the drafts' texts are not checked");
        return None;
    };
    let path = std::path::Path::new(&dir).join(format!("{document}.txt"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&bytes)),
        pinned_digest(document),
        "{}: not the text pinned in docs/pq-pins.md",
        path.display()
    );
    Some(String::from_utf8(bytes).expect("an ASCII text"))
}

/// The `name: value` fields of the A.6 section of a draft's text, in order, each value with its
/// continuation lines joined. Page footers and headers and the subsection titles are skipped;
/// any other line is an error, so a change of the layout cannot drop a field silently.
fn appendix_a6(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| *l == "A.6.  MLKEM1024-P384, HKDF-SHA384, AES-256-GCM")
        .expect("the A.6 section");
    let end = (start + 1..lines.len())
        .find(|&i| lines[i].starts_with("A.7. "))
        .expect("the end of A.6");
    let mut fields: Vec<(String, String)> = Vec::new();
    for raw in &lines[start + 1..end] {
        let line = raw.replace('\u{c}', "");
        let trimmed = line.trim();
        if trimmed.is_empty()
            || line.starts_with("Internet-Draft")
            || (trimmed.contains("[Page ") && trimmed.ends_with(']'))
            || line.starts_with("A.6.")
        {
            continue;
        }
        assert!(line.starts_with(' '), "unexpected line in A.6: {line:?}");
        if let Some((name, value)) = trimmed.split_once(':') {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_alphabetic() || c == '_' || c == ' '),
                "unexpected field in A.6: {line:?}"
            );
            fields.push((name.to_string(), value.trim().to_string()));
        } else {
            assert!(
                trimmed.chars().all(|c| c.is_ascii_hexdigit()),
                "unexpected line in A.6: {line:?}"
            );
            fields
                .last_mut()
                .expect("a field before its continuation")
                .1 += trimmed;
        }
    }
    fields
}

/// The vector of the file named `name`, as the draft's text lays it out: the setup fields, then
/// per encryption `sequence number`, `pt`, `aad`, `nonce`, `ct`, then per export
/// `exporter_context`, `L`, `exported_value`.
fn file_vector_fields(name: &str) -> Vec<(String, String)> {
    let file: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let v = file["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"));
    let s = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let mut fields = Vec::new();
    for key in [
        "mode",
        "kem_id",
        "kdf_id",
        "aead_id",
        "info",
        "ikmE",
        "ikmR",
        "pkRm",
        "skRm",
        "enc",
        "shared_secret",
        "key",
        "base_nonce",
        "exporter_secret",
    ] {
        fields.push((key.to_string(), s(&v[key])));
    }
    for (i, e) in v["encryptions"].as_array().unwrap().iter().enumerate() {
        fields.push(("sequence number".to_string(), i.to_string()));
        for key in ["pt", "aad", "nonce", "ct"] {
            fields.push((key.to_string(), s(&e[key])));
        }
    }
    for e in v["exports"].as_array().unwrap() {
        for key in ["exporter_context", "L", "exported_value"] {
            fields.push((key.to_string(), s(&e[key])));
        }
    }
    fields
}

/// Every field of A.6 equals the file's vector, in order and number.
fn assert_same(document: &str, vector: &str) {
    let Some(text) = draft_text(document) else {
        return;
    };
    let from_text = appendix_a6(&text);
    let from_file = file_vector_fields(vector);
    // 14 setup fields, ten encryptions of five, five exports of three.
    assert_eq!(from_text.len(), 14 + 10 * 5 + 5 * 3, "{document}");
    let first_difference = from_text
        .iter()
        .zip(&from_file)
        .find(|(a, b)| a != b)
        .map(|(a, b)| format!("{} (text) vs {} (file)", a.0, b.0));
    assert_eq!(first_difference, None, "{document}");
    assert_eq!(from_text, from_file, "{document}");
    let names: BTreeMap<&str, usize> = from_text.iter().fold(BTreeMap::new(), |mut m, (k, _)| {
        *m.entry(k.as_str()).or_default() += 1;
        m
    });
    assert_eq!(names["ct"], 10);
    assert_eq!(names["exported_value"], 5);
}

/// draft-ietf-hpke-pq-05 Appendix A.6 is the repository's vector at the pinned commit, in every
/// field.
#[test]
fn the_draft_05_text_gives_the_repository_vector() {
    assert_same("draft-ietf-hpke-pq-05", "hpke-pq-6433c8f");
}

/// draft-ietf-hpke-pq-04 Appendix A.6 is the file's -04 vector, in every field (a vector of its
/// own: other inputs, other outputs).
#[test]
fn the_draft_04_text_gives_the_file_vector() {
    assert_same("draft-ietf-hpke-pq-04", "draft-ietf-hpke-pq-04-A.6");
}
