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

//! A dependency that must not come back: `protobuf`, which prometheus pulls in only with its
//! `protobuf` feature (its default). The gateway and the relay simulator use prometheus without
//! default features (text exposition only). A lock file lists every crate a build of its
//! workspace can compile, so a crate that turned the feature back on (through feature
//! unification) would add `protobuf` to it; this test fails then.
//!
//! Every lock file of the repository is checked, also those of crates that do not depend on
//! prometheus today (e2e-client, integrations): a later dependency on the gateway or on
//! prometheus there must not bring it back either. The lock files and the crates (directories
//! with a `Cargo.toml`) found anywhere under the repository root (a walk of the file system that
//! skips the build directories `target` and `target-*`, no git) must be exactly those of
//! [`CRATES`] under `CI`: a new one fails the test there until it is added. Elsewhere the others
//! are printed and their lock files checked for protobuf as well. The repository root is the
//! directory above this crate that holds `rust-toolchain.toml` and every crate's `Cargo.toml`.
//! Without the repository around the crate (a copy of `gateway/` alone) the test says so and
//! checks nothing, except under `CI`, where the repository must be there.

use std::path::{Path, PathBuf};

/// The crates of the repository with a lock file of their own.
const CRATES: [&str; 6] = [
    "gateway",
    "relay-simulator",
    "client",
    "fuzz",
    "e2e-client",
    "integrations",
];

/// The repository root: the parent of this crate's directory, if it holds the repository.
fn repository_root() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .to_path_buf();
    let complete = root.join("rust-toolchain.toml").is_file()
        && CRATES
            .iter()
            .all(|dir| root.join(dir).join("Cargo.toml").is_file());
    complete.then_some(root)
}

/// Under `CI` (where the whole checkout is there and every deviation must fail).
fn in_ci() -> bool {
    std::env::var_os("CI").is_some()
}

/// A problem of the walk: fails under `CI`, is printed (and the entry skipped) elsewhere.
fn walk_problem(what: String) {
    assert!(!in_ci(), "{what}");
    eprintln!("dependency guard: {what} (skipped)");
}

/// The directories (relative to `root`, sorted; "" for the root itself) of the files named
/// `name` anywhere under `root`; build directories (`target`, `target-*`) are skipped.
fn found_dirs(root: &Path, name: &str) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, name: &str, out: &mut Vec<String>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => return walk_problem(format!("{}: not readable: {e}", dir.display())),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    walk_problem(format!("{}: an entry not readable: {e}", dir.display()));
                    continue;
                }
            };
            let path = entry.path();
            let file_name = entry.file_name();
            let file_name = file_name.to_string_lossy();
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(e) => {
                    walk_problem(format!("{}: no file type: {e}", path.display()));
                    continue;
                }
            };
            if kind.is_dir() {
                if file_name != "target" && !file_name.starts_with("target-") {
                    walk(root, &path, name, out);
                }
            } else if file_name == name {
                let relative = dir.strip_prefix(root).unwrap_or(dir);
                out.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, name, &mut out);
    out.sort();
    out
}

/// The names of the packages a lock file lists.
fn packages(lock: &str) -> Vec<&str> {
    lock.lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect()
}

#[test]
fn no_lock_file_has_protobuf() {
    let Some(root) = repository_root() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "the repository is not around the gateway crate (CI needs the whole checkout)"
        );
        eprintln!("skipped: the repository is not around the gateway crate");
        return;
    };
    // Every lock file and every crate, at any depth: exactly those of CRATES under CI;
    // elsewhere (a working copy may hold other crates) the others are printed, and their lock
    // files checked for protobuf too.
    let mut known: Vec<String> = CRATES.iter().map(|dir| dir.to_string()).collect();
    known.sort();
    let mut other_locks = Vec::new();
    for file in ["Cargo.lock", "Cargo.toml"] {
        let found = found_dirs(&root, file);
        if in_ci() {
            assert_eq!(
                found, known,
                "the directories with a {file} are not those of CRATES"
            );
        } else {
            for dir in found.iter().filter(|d| !known.contains(d)) {
                eprintln!("dependency guard: a {file} outside CRATES: {dir:?}");
                if file == "Cargo.lock" {
                    other_locks.push(dir.clone());
                }
            }
        }
    }
    for dir in &other_locks {
        let path = root.join(dir).join("Cargo.lock");
        let lock =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !packages(&lock).contains(&"protobuf"),
            "{}: lists protobuf",
            path.display()
        );
    }
    for dir in CRATES {
        let path = root.join(dir).join("Cargo.lock");
        let lock =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let names = packages(&lock);
        assert!(
            names.contains(&dir_package(dir)),
            "{}: not the lock file of {dir}",
            path.display()
        );
        assert!(
            !names.contains(&"protobuf"),
            "{}: lists protobuf (prometheus's `protobuf` feature is on again)",
            path.display()
        );
    }
}

/// The package name of the crate in `dir` (as its lock file lists it).
fn dir_package(dir: &str) -> &'static str {
    match dir {
        "gateway" => "zodl-ohttp-gateway",
        "relay-simulator" => "ohttp-relay-simulator",
        "client" => "zodl-ohttp-client",
        "fuzz" => "ohttp-fuzz",
        "e2e-client" => "ohttp-e2e",
        "integrations" => "zodl-ohttp-integrations",
        _ => unreachable!("{dir}"),
    }
}
