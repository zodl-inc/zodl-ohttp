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

//! A gateway whose environment sets the variable of a secret setting (keys, the signing seed,
//! relay and forwarding secrets, the Flexa key) does not run, in any mode but `--help` and
//! `keygen`: the error names the variable, never its value, and comes before anything else is
//! read (here before the missing configuration file). Each run is a child process with an
//! environment the test supplies: the test runner's own environment is never changed.

use std::process::Command;

const SECRET_VALUE: &str = "1:5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7";

/// The variables of the secret settings.
const SECRETS: [&str; 12] = [
    "HPKE_KEYS",
    "HPKE_PRIVATE_KEY",
    "HPKE_ACCEPT_ONLY_KEYS",
    "RELAY_SECRET",
    "RELAY_SECRETS",
    "CONFIGS_SIGNING_SEED_HEX",
    "FLEXA_PUBLISHABLE_KEY",
    "REPLAY_WRITE_FORWARD_SECRET",
    "WRITE_FORWARD_SECRETS",
    "CONFIGS_SIGNING_V2_KEYS",
    "REPLAY_WRITE_FORWARD_TLS_KEY",
    "WRITE_FORWARD_TLS_KEY",
];

const MISSING: &str = "/nonexistent/ohttp-key-environment-test.toml";

fn gateway(env: &[(&str, &str)], args: &[&str]) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zodl-ohttp-gateway"));
    cmd.env_clear().args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("the gateway binary runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn modes() -> Vec<Vec<&'static str>> {
    vec![
        vec!["--config", MISSING],
        vec!["backfill"],
        vec!["--config", MISSING, "--check-config"],
        vec!["--config", MISSING, "--check-config", "--strict"],
        vec!["--config", MISSING, "--print-effective-config"],
        vec!["--export-config"],
    ]
}

#[test]
fn a_secret_in_the_environment_refuses_every_mode_without_showing_it() {
    // The control: without a secret, or with an empty or blank one (unset, as every variable),
    // the start fails on the missing file, and names it.
    for env in [&[][..], &[("HPKE_KEYS", "")], &[("RELAY_SECRET", "  ")]] {
        let (ok, text) = gateway(env, &["--config", MISSING]);
        assert!(!ok, "{env:?}: started");
        assert!(!text.contains("secret files only"), "{env:?}: {text}");
        assert!(
            text.contains("ohttp-key-environment-test"),
            "{env:?}: the control fails on the file: {text}"
        );
    }
    for key in SECRETS {
        for args in modes() {
            let (ok, text) = gateway(&[(key, SECRET_VALUE)], &args);
            assert!(!ok, "{key} {args:?}: ran");
            assert!(text.contains(key), "{key} {args:?}: {text}");
            assert!(text.contains("secret files only"), "{key} {args:?}: {text}");
            assert!(
                !text.contains("5ec7e7"),
                "{key} {args:?}: the value is shown"
            );
            assert!(
                !text.contains("ohttp-key-environment-test"),
                "{key} {args:?}: refused only after the configuration was read: {text}"
            );
        }
    }
    // Several at once are all named.
    let (ok, text) = gateway(
        &[("HPKE_KEYS", SECRET_VALUE), ("RELAY_SECRET", SECRET_VALUE)],
        &["--config", MISSING],
    );
    assert!(!ok && text.contains("HPKE_KEYS,RELAY_SECRET"), "{text}");
}

/// Only `--help` and `keygen` run with a secret in the environment, and show none.
#[test]
fn only_help_and_keygen_run_with_a_secret_set() {
    let env = [("HPKE_KEYS", SECRET_VALUE)];
    let (ok, text) = gateway(&env, &["--help"]);
    assert!(ok && !text.contains("secret files only"), "{text}");
    let dir = std::env::temp_dir().join(format!("ohttp-key-env-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("hybrid.key");
    let (ok, text) = gateway(
        &env,
        &[
            "keygen",
            "--kem",
            "mlkem1024-p384",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    assert!(ok, "{text}");
    assert!(
        !text.contains("secret files only") && !text.contains("5ec7e7"),
        "{text}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--export-config` still exports the policy and the other settings of an environment, and
/// writes no secret value: a header value becomes a reference to a variable, an empty secret
/// variable is left out.
#[test]
fn the_export_writes_no_secret() {
    let env = [
        ("GATEWAY_HOSTS", "gateway.example"),
        ("BACKENDS", "a.example=https://a-api.example"),
        ("BACKEND_HEADERS", "a.example=X-Key:header-sekrit-value"),
        ("RUST_LOG", "info"),
        ("HPKE_KEYS", ""),
    ];
    let (ok, text) = gateway(&env, &["--export-config"]);
    assert!(!text.contains("secret files only"), "{text}");
    if ok {
        assert!(text.contains("gateway.example"), "{text}");
    }
    assert!(!text.contains("header-sekrit-value"), "{text}");
    assert!(!text.contains("hpke_keys"), "{text}");
}
