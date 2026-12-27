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

//! The `/metrics` exposition, byte for byte, against committed expected texts: the gateway's
//! registry after a fixed set of updates, and a registry of its own with every metric type,
//! label values that need escaping, NaN and both infinities. A change of the encoder (a
//! prometheus release, its `protobuf` feature turned back on, another model behind the text
//! encoder) that changes the bytes fails here. A test binary of its own: the gateway's
//! registry is global, and no other test may update it meanwhile.
//!
//! The expected texts were written by prometheus 0.13 (the protobuf model). To rewrite them
//! after an intended change of the exposition, run with `METRICS_GOLDEN_WRITE=1` (refused
//! under `CI`) and review the diff.

use std::path::Path;
use std::time::Duration;

use prometheus::{
    Counter, Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder,
};
use zodl_ohttp_gateway::health;

/// The network label of every update below: only its series are compared.
const NETWORK: &str = "golden";

fn encode(registry: &Registry) -> String {
    let encoder = TextEncoder::new();
    assert_eq!(encoder.format_type(), "text/plain; version=0.0.4");
    let mut buffer = Vec::new();
    encoder.encode(&registry.gather(), &mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}

/// The families of `text` with a series of `network` or a series without labels (a histogram's
/// bucket lines, whose only label is `le`, count as without labels): their `# HELP` and
/// `# TYPE` lines and those series, in the encoder's order. In this test binary only
/// `health::init_metrics` and the updates below set them.
///
/// The order is deterministic, so the texts are compared byte for byte without reordering:
/// `Registry::gather` sorts the families by name and, within a family, the series by their
/// label values, whatever order the series of a vec were created in (prometheus 0.13.4 and
/// 0.14.0, `src/registry.rs`: the families in a `BTreeMap` by name, line 120; the series
/// sorted at lines 151-182; the same code in both).
fn series_of(text: &str, network: &str) -> String {
    let label = format!("network=\"{network}\"");
    let mut out = String::new();
    let mut header = String::new();
    let mut kept = false;
    for line in text.lines() {
        if line.starts_with("# HELP ") {
            header = format!("{line}\n");
            kept = false;
        } else if line.starts_with("# TYPE ") {
            header.push_str(line);
            header.push('\n');
        } else if line.contains(&label) || !line.contains('{') || only_le(line) {
            if !kept {
                out.push_str(&header);
                kept = true;
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Whether the series `line` has the label `le` and no other: `<name>_bucket{le="<bound>"} <n>`.
fn only_le(line: &str) -> bool {
    let Some((_, rest)) = line.split_once("_bucket{le=\"") else {
        return false;
    };
    rest.split_once("\"}")
        .is_some_and(|(bound, _)| !bound.contains('"') && !bound.contains(','))
}

fn check(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/metrics")
        .join(name);
    if std::env::var_os("METRICS_GOLDEN_WRITE").is_some() {
        assert!(
            std::env::var_os("CI").is_none(),
            "METRICS_GOLDEN_WRITE under CI: the expected texts are compared there, never written"
        );
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap();
    assert!(!expected.is_empty(), "{}: empty", path.display());
    assert_eq!(actual, expected, "{} differs", path.display());
}

#[test]
fn the_gateway_registry_exposition_is_unchanged() {
    health::init_metrics();
    health::record_request_detailed(
        "ok", "direct", NETWORK, "direct", "POST", 200, "0", "lwd", "read", "relay-a",
    );
    for (i, d) in [0.001, 0.02, 0.3, 4.0, 12.0].iter().enumerate() {
        health::record_duration(NETWORK, "direct", "lwd", "GetLatestBlock", *d);
        health::observe_body_read(
            NETWORK,
            "relay-a",
            Duration::from_millis(3 * (i as u64 + 1)),
        );
    }
    health::record_upstream_error(NETWORK, "lwd", "timeout");
    health::record_relay_request(NETWORK, "relay \"quoted\" \\ back\nslash", "edge-1");
    health::record_origin_info(NETWORK, "origin-\u{e9}-1");
    health::record_cache_tip_height(NETWORK, 3_700_123);
    health::record_cache_request(NETWORK, "GetBlock", "hit");
    health::record_lwd_permit_wait(NETWORK, "read", 0.25);
    health::record_replay_peer_connected(NETWORK, 2, true);
    health::observe_replay_replication_lag(NETWORK, 2, 0.0425);
    health::record_write_forward(NETWORK, "answered");
    health::record_send_tx_result(NETWORK, "relay-a", "x25519", "accepted");
    health::record_key_config_info(NETWORK, "ab12cd", Some("key-1"));
    health::record_lwd_reachable(NETWORK, false);
    let text = series_of(&encode(&health::REGISTRY), NETWORK);
    assert!(text.lines().count() > 20, "{text}");
    check("gateway.txt", &text);
}

#[test]
fn every_metric_type_exposes_as_before() {
    let r = Registry::new();
    let c = IntCounter::new("t_int_counter_total", "help with \\ backslash\nand newline").unwrap();
    let cv = IntCounterVec::new(Opts::new("t_int_counter_vec_total", "vec"), &["a", "b"]).unwrap();
    let g = IntGauge::new("t_int_gauge", "g").unwrap();
    let gv = IntGaugeVec::new(Opts::new("t_int_gauge_vec", "gv"), &["x"]).unwrap();
    let fg = Gauge::new("t_float_gauge", "fg").unwrap();
    let fgv = GaugeVec::new(
        Opts::new("t_float_gauge_vec", "fgv").const_label("k", "v\"q"),
        &["x"],
    )
    .unwrap();
    let fc = Counter::new("t_float_counter_total", "fc").unwrap();
    let h = Histogram::with_opts(HistogramOpts::new("t_hist_seconds", "h")).unwrap();
    let hv = HistogramVec::new(
        HistogramOpts::new("t_hist_vec_seconds", "hv").buckets(vec![0.005, 0.1, 1.0, 2.5, 10.0]),
        &["net", "rpc"],
    )
    .unwrap();
    r.register(Box::new(c.clone())).unwrap();
    r.register(Box::new(cv.clone())).unwrap();
    r.register(Box::new(g.clone())).unwrap();
    r.register(Box::new(gv.clone())).unwrap();
    r.register(Box::new(fg.clone())).unwrap();
    r.register(Box::new(fgv.clone())).unwrap();
    r.register(Box::new(fc.clone())).unwrap();
    r.register(Box::new(h.clone())).unwrap();
    r.register(Box::new(hv.clone())).unwrap();
    c.inc_by(7);
    cv.with_label_values(&["z", "quote\"back\\slash\nnl"]).inc();
    cv.with_label_values(&["a", "b"]).inc_by(3);
    g.set(-42);
    gv.with_label_values(&["\u{e9}t\u{e9}"]).set(i64::MAX);
    fg.set(f64::NAN);
    fgv.with_label_values(&["inf"]).set(f64::INFINITY);
    fgv.with_label_values(&["ninf"]).set(f64::NEG_INFINITY);
    fgv.with_label_values(&["small"]).set(1e-9);
    fgv.with_label_values(&["big"]).set(1.5e300);
    fc.inc_by(0.1 + 0.2);
    for v in [0.0, 0.004, 0.1, 0.7, 3.0, 50.0] {
        h.observe(v);
        hv.with_label_values(&["mainnet", "GetBlock"]).observe(v);
    }
    hv.with_label_values(&["testnet", "Send"]).observe(1.0);
    check("types.txt", &encode(&r));
}
