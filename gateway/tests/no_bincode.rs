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

//! A dependency that must not come back: bincode 1 (unmaintained), which encoded the stored
//! responses before `ohttp::InnerResponse::encode`/`decode`. A lock file lists every crate a
//! build of its workspace can compile, so bincode coming back through any dependency fails this
//! test.
//!
//! Every lock file of the repository is checked, also those of crates that do not build the
//! gateway today, as `dependency_guard.rs` does for protobuf. The lock files are found from the
//! repository root (the directory above this crate that holds `rust-toolchain.toml` and every
//! crate's `Cargo.toml`); each must be the lock file of its crate. Without the repository around
//! the crate (a copy of `gateway/` alone) the test says so and checks nothing, except under
//! `CI`, where the repository must be there.

use std::path::{Path, PathBuf};

/// The crates of the repository with a lock file of their own, and their package names.
const CRATES: [(&str, &str); 6] = [
    ("gateway", "zodl-ohttp-gateway"),
    ("relay-simulator", "ohttp-relay-simulator"),
    ("client", "zodl-ohttp-client"),
    ("fuzz", "ohttp-fuzz"),
    ("e2e-client", "ohttp-e2e"),
    ("integrations", "zodl-ohttp-integrations"),
];

/// The repository root: the parent of this crate's directory, if it holds the repository.
fn repository_root() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .to_path_buf();
    let complete = root.join("rust-toolchain.toml").is_file()
        && CRATES
            .iter()
            .all(|(dir, _)| root.join(dir).join("Cargo.toml").is_file());
    complete.then_some(root)
}

/// The names of the packages a lock file lists.
fn packages(lock: &str) -> Vec<&str> {
    lock.lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect()
}

#[test]
fn no_lock_file_of_the_repository_has_bincode() {
    let Some(root) = repository_root() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "the repository is not around the gateway crate (CI needs the whole checkout)"
        );
        eprintln!("skipped: the repository is not around the gateway crate");
        return;
    };
    for (dir, package) in CRATES {
        let path = root.join(dir).join("Cargo.lock");
        let lock =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let names = packages(&lock);
        assert!(
            names.contains(&package),
            "{}: not the lock file of {dir}",
            path.display()
        );
        assert!(
            !names.contains(&"bincode"),
            "{}: lists bincode",
            path.display()
        );
    }
}
