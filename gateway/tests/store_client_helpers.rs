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

//! Every store client and connection is made through `store_conn` (`client`, `manager`, `open`,
//! `async_config`), and every pipeline runs through `store_conn::query_pipe`: redis-rs' own
//! constructors and default configurations give a connection its defaults (a 500 ms response
//! timeout, a 1 s connect timeout, no TCP keepalive), and a pipeline run directly reports its
//! errors and an empty pipeline differently. Every Rust file that names redis in the gateway
//! crate, and in the other crates of the repository around it, is read, with comments and the
//! contents of string and character literals blanked out first. A name-based check (no type
//! information, and no clippy lint covers these constructors): it is a backstop, not a proof. It does
//! not see a redis-rs constructor reached through a `use` alias or a re-export under another
//! name, a pipeline returned by a helper or kept in a struct field and run there, or one bound
//! to a name only through a pattern it does not parse; review is still what keeps those out.

use std::path::{Path, PathBuf};

/// redis-rs constructors and configurations that apply its defaults.
const DIRECT: &[&str] = &[
    // Also as function values (`.map(Client::open)`).
    "Client::open",
    "Client::build_with_tls",
    "ConnectionManager::new",
    "ConnectionManagerConfig::new(",
    "ConnectionManagerConfig::default(",
    "AsyncConnectionConfig::new(",
    "AsyncConnectionConfig::default(",
    "MultiplexedConnection::new",
    ".get_connection_manager",
    ".get_multiplexed_async_connection(",
    ".get_multiplexed_tokio_connection",
    ".get_multiplexed_async_connection_with_config(&Default",
    ".get_multiplexed_async_connection_with_config(&redis::AsyncConnectionConfig",
    ".get_async_pubsub(",
    ".get_async_monitor(",
    ".get_connection(",
    ".get_connection_with_timeout(",
    "ClusterClient",
    "SentinelClient",
];

/// The functions that wrap them: (file, function).
const WRAPPERS: &[(&str, &str)] = &[
    ("store_conn.rs", "client"),
    ("store_conn.rs", "async_config"),
    ("store_conn.rs", "manager_config"),
    ("store_conn.rs", "manager"),
    ("store_conn.rs", "manager_with"),
    ("store_conn.rs", "open"),
    ("store_conn.rs", "open_within"),
    ("store_conn.rs", "query_pipe"),
    ("store_conn.rs", "query_set_then_wait"),
    // A short connect timeout of the test's own (`manager` takes the default one).
    (
        "store_conn.rs",
        "a_manager_reconnect_to_a_silent_store_is_bounded",
    ),
    ("store_conn.rs", "checked_info"),
    // A test's own trust anchor (redis-rs takes one only through `Client::build_with_tls`).
    ("store_conn.rs", "client_trusting"),
    // The roles restored at the end of the failover test: a blocking connection in `Drop`,
    // with its own connect, read and write timeouts.
    ("store_failover.rs", "drop"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        // Never through a symbolic link (no cycle, nothing outside the crate).
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            if !name.starts_with("target") && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if kind.is_file() && name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// `src` with comments and the contents of string and character literals replaced by spaces
/// (line breaks kept, so line numbers stay).
fn code_only(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < b.len() && b[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < b.len() {
                if b[i] == '/' && b.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(b[i]));
                    i += 1;
                }
            }
        } else if c == 'r'
            && (next == Some('"') || next == Some('#'))
            && (i == 0 || !(b[i - 1].is_alphanumeric() || b[i - 1] == '_'))
        {
            // A raw string: r"..." or r#"..."#.
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if b.get(j) != Some(&'"') {
                out.push(c);
                i += 1;
                continue;
            }
            for _ in i..=j {
                out.push(' ');
            }
            i = j + 1;
            while i < b.len() {
                if b[i] == '"' && (1..=hashes).all(|k| b.get(i + k) == Some(&'#')) {
                    for _ in 0..=hashes {
                        out.push(' ');
                    }
                    i += hashes + 1;
                    break;
                }
                out.push(blank(b[i]));
                i += 1;
            }
        } else if c == '"' {
            out.push(' ');
            i += 1;
            while i < b.len() && b[i] != '"' {
                if b[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < b.len() {
                    out.push(blank(b[i]));
                    i += 1;
                }
            }
            out.push(' ');
            i += 1;
        } else if c == '\'' && (b.get(i + 2) == Some(&'\'') || next == Some('\\')) {
            // A character literal (not a lifetime).
            out.push(' ');
            i += 1;
            while i < b.len() && b[i] != '\'' {
                if b[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < b.len() {
                    out.push(' ');
                    i += 1;
                }
            }
            out.push(' ');
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The function a line belongs to: the name in the nearest `fn` header at or above it.
fn enclosing_fn(lines: &[&str], at: usize) -> Option<String> {
    lines[..=at].iter().rev().find_map(|l| {
        let rest = l.trim_start();
        let rest = rest
            .strip_prefix("pub(crate) ")
            .or(rest.strip_prefix("pub "))
            .unwrap_or(rest);
        let rest = rest.strip_prefix("async ").unwrap_or(rest);
        let name = rest.strip_prefix("fn ")?;
        Some(
            name.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()?
                .to_string(),
        )
    })
}

#[test]
fn the_guard_reads_code_only() {
    let code = code_only(
        "let u = \"redis://h\"; Client::open(u); // Client::open(x)\n'\"'; r#\"Client::open(\"#;",
    );
    assert_eq!(code.matches("Client::open(").count(), 1, "{code}");
    assert!(code.contains("let u ="));
}

/// The Rust files of this crate, and of the other crates of the repository around it (when it
/// is there).
fn repository_rust_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(root, &mut files);
    if let Some(repo) = root
        .parent()
        .filter(|r| r.join("rust-toolchain.toml").is_file())
    {
        for dir in [
            "client",
            "fuzz",
            "e2e-client",
            "integrations",
            "relay-simulator",
        ] {
            if repo.join(dir).join("Cargo.toml").is_file() {
                rust_files(&repo.join(dir), &mut files);
            }
        }
    }
    assert!(files.iter().any(|f| f.ends_with("src/store_conn.rs")));
    files
}

#[test]
fn store_connections_are_made_through_store_conn() {
    let files = repository_rust_files();
    let this = Path::new(file!()).file_name().unwrap();
    let mut found = Vec::new();
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.file_name() == Some(this) {
            continue;
        }
        let code = code_only(&std::fs::read_to_string(&path).unwrap());
        if !code.contains("redis") {
            continue;
        }
        let lines: Vec<&str> = code.lines().collect();
        let allowed = |at: usize| {
            enclosing_fn(&lines, at)
                .is_some_and(|f| WRAPPERS.contains(&(name.as_str(), f.as_str())))
        };
        for (n, line) in lines.iter().enumerate() {
            for pattern in DIRECT {
                if line.contains(pattern) && !allowed(n) {
                    found.push(format!("{}:{}: {pattern}", path.display(), n + 1));
                }
            }
        }
        // A pipeline run directly: a statement that builds or names a pipeline and runs it. The
        // names bound to a pipeline (`let p = redis::pipe()`, `p: redis::Pipeline`) are
        // collected first.
        let mut names: Vec<String> = vec!["pipe".to_string()];
        for (i, _) in code
            .match_indices("pipe()")
            .chain(code.match_indices("Pipeline"))
        {
            let before = &code[..i];
            let statement = &before[before.rfind([';', '{', '}', '(', ',']).map_or(0, |k| k + 1)..];
            let lhs = statement
                .trim_start()
                .trim_start_matches("let ")
                .trim_start_matches("mut ")
                .trim_start_matches('&')
                .trim_start_matches("mut ");
            let bound: String = lhs
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !bound.is_empty() && bound != "redis" && !names.contains(&bound) {
                names.push(bound);
            }
        }
        let mut start = 0;
        for (n, _) in code.match_indices([';', '{', '}']) {
            let statement = &code[start..n];
            let first_line = code[..start].matches('\n').count();
            start = n + 1;
            let runs = statement.contains(".query_async") || statement.contains(".exec_async");
            let pipeline = statement.contains("pipe()")
                || statement.contains("Pipeline")
                || statement
                    .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
                    .any(|t| {
                        names.iter().any(|n| {
                            t.starts_with(&format!("{n}.")) || t.contains(&format!(".{n}."))
                        })
                    });
            let line = first_line
                + statement
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .filter(|c| *c == '\n')
                    .count();
            if runs && pipeline && !allowed(line.min(lines.len() - 1)) {
                found.push(format!(
                    "{}:{}: pipeline run without query_pipe",
                    path.display(),
                    line + 1
                ));
            }
        }
    }
    assert!(
        found.is_empty(),
        "use the store_conn helpers:\n{}",
        found.join("\n")
    );
}
