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

// Health checks and metrics

use prometheus::Histogram;
use prometheus::{HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry};

/// Buckets of `ohttp_request_duration_seconds` and `ohttp_upstream_request_duration_seconds`.
/// Fine enough between 25 ms and 1.5 s that a quantile of a call crossing a long network path
/// (one or a few round trips of 50 to 300 ms) is not an interpolation across a 0.5 s wide bucket.
/// The old bounds (0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5) are all kept, so a query over a range
/// that spans an upgrade still finds every `le` it had before.
const DURATION_BUCKETS: [f64; 16] = [
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.15, 0.25, 0.35, 0.5, 0.75, 1.0, 1.5, 2.5, 5.0, 10.0,
];

/// Buckets of `ohttp_request_body_read_duration_seconds`: from a body that was already buffered
/// in front of the gateway (well under a millisecond) to one that trickles in up to the 30 s
/// body read deadline.
const BODY_READ_BUCKETS: [f64; 17] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5, 5.0,
    10.0, 30.0,
];

// A block of its own: the main one below is at the macro recursion limit.
lazy_static::lazy_static! {
    /// The same observations as `ohttp_request_duration_seconds`, for requests that carried a
    /// valid client trace id only (synthetic checks and test tools; release clients send none).
    static ref OHTTP_TRACED_REQUEST_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new(
            "ohttp_traced_request_duration_seconds",
            "OHTTP request duration in seconds, synthetic requests only (an outer client trace id or the inner synthetic marker; deprecated: the same observations are ohttp_request_duration_seconds{traffic=\"synthetic\"}); the labels of ohttp_request_duration_seconds without traffic (kem: the HPKE suite of the request's key, x25519 or mlkem1024p384)"
        )
        .buckets(DURATION_BUCKETS.to_vec()),
        &["network", "hop", "backend", "rpc", "kem"]
    )
    .unwrap();

    /// `ohttp_request_body_read_duration_seconds`: see `observe_body_read`.
    static ref OHTTP_REQUEST_BODY_READ_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new(
            "ohttp_request_body_read_duration_seconds",
            "Time from the start of the handling of an Encapsulated Request until its body was read in full, in seconds, by the relay that sent it (relay, as in ohttp_requests_total) and the suite of its key (kem: x25519, mlkem1024p384; - for a request that was not decapsulated) and traffic (synthetic or user, as in ohttp_requests_total). It holds the checks before the read and the transfer of the body to the gateway; a relay that streams the request body as it arrives from the client adds the client's upload time. Requests whose body was not read in full (refused before, too large, unreadable, over the body budget) are not observed"
        )
        .buckets(BODY_READ_BUCKETS.to_vec()),
        &["network", "relay", "kem", "traffic"]
    )
    .unwrap();

    /// The observations of `ohttp_request_duration_seconds`, each less the time its request's
    /// body took to arrive (`ohttp_request_body_read_duration_seconds`).
    static ref OHTTP_REQUEST_PROCESSING_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new(
            "ohttp_request_processing_duration_seconds",
            "OHTTP request duration in seconds from the moment the request's body was read in full until the duration is recorded (upstream and forwarding time included): each observation of ohttp_request_duration_seconds less its request's body read, with the same labels and buckets (kem: the HPKE suite of the request's key, x25519 or mlkem1024p384; traffic: synthetic or user, as in ohttp_requests_total)"
        )
        .buckets(DURATION_BUCKETS.to_vec()),
        &["network", "hop", "backend", "rpc", "kem", "traffic"]
    )
    .unwrap();

    /// `ohttp_write_stage_duration_seconds`: see `observe_write_stage`.
    static ref OHTTP_WRITE_STAGE_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new(
            "ohttp_write_stage_duration_seconds",
            "Time of one stage of a WRITE (a request not on REPLAY_READ_ROUTES) in seconds. stage: local (the local store's SET NX), hub (the hub's SET NX and replica wait of a read origin), standby (the standby store's SET NX of a read origin), replica_wait (the local replica wait), upstream_lwd (the light client server call), upstream_third_party (a third-party upstream call until its response head), forward (a WRITE a read origin forwarded, until the answer's head). backend, rpc: for stage forward the forwarded request's labels in ohttp_request_duration_seconds (backend: lwd, a BACKENDS alias, dynamic:<source> or other; rpc: a known light client server method name, the first configured rule that matches a third-party request (a BACKENDS_POLICY entry or a dynamic host source's list route), or other); empty (absent) for every other stage; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"
        )
        .buckets(WRITE_STAGE_BUCKETS.to_vec()),
        &["network", "stage", "result", "backend", "rpc", "kem"]
    )
    .unwrap();
}

// A block of its own, like the one above.
lazy_static::lazy_static! {
    /// `ohttp_write_forward_total`: see `record_write_forward`.
    static ref OHTTP_WRITE_FORWARD_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_write_forward_total",
            "WRITEs a read origin forwarded to the gateway at the hub store (REPLAY_WRITE_FORWARD_URL), by result: answered (streamed back), replay (the hub store held the nonce), connect / unsent / declined / declined_once / skipped (not run there: decided here as without forwarding; unsent = given up before the HTTP client asked for its body (waiting for its connection), so none of it was sent; skipped = within the backoff after a lasting reason, an unclear answer or three one-off declines in a row), timeout / transport / unclear (failed closed: sent without an answer, or its store gave no verdict after the nonce may have been stored); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"
        ),
        &["network", "result", "kem"]
    )
    .unwrap();
}

// A block of its own, like the ones above.
lazy_static::lazy_static! {
    /// `ohttp_final_tx_hints_total`: see `record_final_tx_hints`.
    static ref OHTTP_FINAL_TX_HINTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_final_tx_hints_total",
            "Final transactions a read origin's read-only permanent tier could not take, named to the gateway at the hub over the WRITE forwarding link (final_tx_hints.rs), one per transaction. side=origin: queued, repeat (named recently, not queued), dropped (queue full), sent (taken by the hub), refused (any other answer), failed (no answer in time, no connection), skipped (within the backoff after a batch not taken). side=hub: queued, repeat (filled recently), dropped (queue full), refused (a hint request without TLS or the forwarding secret), and the result of each fill: stored, present (an entry was there and is served), kept (an entry is there that is not served: block and index disagree, or a store did not answer), not_final, unconfirmed, undecided (the transparent listing gave no verdict), full, read_only, no_tier, no_tip, not_stored (a mempool transaction or no chain position), fetch_failed (no answer, or an error answer), error"
        ),
        &["network", "side", "result"]
    )
    .unwrap();

    /// `ohttp_permanent_tx_listing_total`: see `record_permanent_tx_listing`.
    static ref OHTTP_PERMANENT_TX_LISTING_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_permanent_tx_listing_total",
            "Final transactions the permanent tier's unfiltered block leaves out, checked against the transparent listing of that block (rpc_cache::TxListings), by result: listed (the listing lists the txid), not_listed, other_block (the listing is of another block at that height: not kept), busy (no fetch permit free), failed (no answer in time, an error, not one block)"
        ),
        &["network", "result"]
    )
    .unwrap();
}

// A block of its own, like the ones above.
lazy_static::lazy_static! {
    /// `ohttp_write_forward_connections_total`: see `record_write_forward_connection`.
    static ref OHTTP_WRITE_FORWARD_CONNECTIONS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_write_forward_connections_total",
            "Connections to the forwarded-WRITE listener with WRITE_FORWARD_TLS optional or required, by mode, client_cert (verified, missing, invalid: a TLS connection's client certificate; plaintext: cleartext HTTP/2; failed: a TLS handshake that failed otherwise or did not complete in time; none: not a byte before the close or the deadline, a port probe), group (the TLS key exchange group, - without one) and result (accepted, refused: closed, declined: served with a lasting decline on every request)"
        ),
        &["network", "mode", "client_cert", "group", "result"]
    )
    .unwrap();

    /// `ohttp_write_forward_client_connections_total`: see
    /// `record_write_forward_client_connection`.
    static ref OHTTP_WRITE_FORWARD_CLIENT_CONNECTIONS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_write_forward_client_connections_total",
            "Connections a read origin's forwarding client opened or tried to open, by transport (plain, tls), result (ok; tcp_failed; handshake_failed: the TLS handshake failed here, e.g. the receiving gateway's certificate; refused: the receiving gateway did not accept the TLS connection, e.g. this origin's certificate; timeout: no TLS handshake or server preface within the connect timeout, a TCP connect that does not finish in it is tcp_failed) and group (the TLS key exchange group, - without one). Every result but ok is a connect failure: the WRITE is decided at the read origin"
        ),
        &["network", "transport", "result", "group"]
    )
    .unwrap();
}

/// One connection to the forwarded-WRITE listener in TLS mode (`forward_tls::ForwardTlsServer`).
/// Every label comes from a fixed set.
pub fn record_write_forward_connection(
    network: &str,
    mode: &str,
    client_cert: &str,
    group: &str,
    result: &str,
) {
    OHTTP_WRITE_FORWARD_CONNECTIONS_TOTAL
        .with_label_values(&[network, mode, client_cert, group, result])
        .inc();
}

/// Connections to the forwarded-WRITE listener with these labels so far (tests).
#[cfg(test)]
pub fn write_forward_connections(network: &str, client_cert: &str, result: &str) -> u64 {
    use prometheus::core::Collector;
    OHTTP_WRITE_FORWARD_CONNECTIONS_TOTAL
        .collect()
        .iter()
        .flat_map(|f| f.get_metric().iter())
        .filter(|m| {
            let has = |n: &str, v: &str| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == n && l.value() == v)
            };
            has("network", network) && has("client_cert", client_cert) && has("result", result)
        })
        .map(|m| m.get_counter().get_value() as u64)
        .sum()
}

/// One connection attempt of a read origin's forwarding client (`forward_tls::ForwardConnector`).
/// Every label comes from a fixed set.
pub fn record_write_forward_client_connection(
    network: &str,
    transport: &str,
    result: &str,
    group: &str,
) {
    OHTTP_WRITE_FORWARD_CLIENT_CONNECTIONS_TOTAL
        .with_label_values(&[network, transport, result, group])
        .inc();
}

/// Connection attempts of a forwarding client with these labels so far (tests).
#[cfg(test)]
pub fn write_forward_client_connections(network: &str, transport: &str, result: &str) -> u64 {
    use prometheus::core::Collector;
    OHTTP_WRITE_FORWARD_CLIENT_CONNECTIONS_TOTAL
        .collect()
        .iter()
        .flat_map(|f| f.get_metric().iter())
        .filter(|m| {
            let has = |n: &str, v: &str| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == n && l.value() == v)
            };
            has("network", network) && has("transport", transport) && has("result", result)
        })
        .map(|m| m.get_counter().get_value() as u64)
        .sum()
}

/// One forwarded WRITE's `result` (`write_forward::Forwarded::label`).
pub fn record_write_forward(network: &str, result: &str) {
    OHTTP_WRITE_FORWARD_TOTAL
        .with_label_values(&[network, result, request_kem()])
        .inc();
}

/// Forwarded WRITEs of one result so far, every suite (tests).
#[cfg(test)]
pub fn write_forwards(network: &str, result: &str) -> u64 {
    counter_sum(
        &OHTTP_WRITE_FORWARD_TOTAL,
        &[("network", network), ("result", result)],
    )
}

/// The sum of the series of `counter` whose labels include all of `labels` (tests).
#[cfg(test)]
pub fn counter_sum(counter: &IntCounterVec, labels: &[(&str, &str)]) -> u64 {
    use prometheus::core::Collector;
    counter
        .collect()
        .into_iter()
        .flat_map(|f| f.get_metric().to_vec())
        .filter(|m| {
            labels
                .iter()
                .all(|(n, v)| label_value(m, n).as_deref() == Some(*v))
        })
        .map(|m| m.get_counter().get_value() as u64)
        .sum()
}

// A block of its own, like the ones above.
lazy_static::lazy_static! {
    /// `ohttp_send_tx_results_total`: see `record_send_tx_result`.
    static ref OHTTP_SEND_TX_RESULTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_send_tx_results_total",
            "SendTransaction calls by the outcome of lightwalletd's SendResponse (send_outcome.rs): accepted (errorCode 0), duplicate (already in the node's mempool or queued), mined (already in the chain), expired, double_spend (an input or note already spent), fee, invalid (other validation failures), malformed (not a transaction), unavailable (the node could not take transactions), cancelled (verification cancelled), other (an unknown error), no_answer (no SendResponse: a gRPC error, a failed call or stream). relay: the relay that sent the request; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"
        ),
        &["network", "relay", "kem", "result"]
    )
    .unwrap();
}

/// One `SendTransaction` came to `result` (`send_outcome::SendOutcome::label`). `kem`: the suite
/// of the request's key (the `kem` label of `ohttp_requests_total`).
pub fn record_send_tx_result(network: &str, relay: &str, kem: &'static str, result: &str) {
    let kem = kem_label(kem);
    OHTTP_SEND_TX_RESULTS_TOTAL
        .with_label_values(&[network, relay, kem, result])
        .inc();
}

/// `SendTransaction` outcomes of one network, relay and result so far, every suite (tests).
#[cfg(test)]
pub fn send_tx_results(network: &str, relay: &str, result: &str) -> u64 {
    counter_sum(
        &OHTTP_SEND_TX_RESULTS_TOTAL,
        &[("network", network), ("relay", relay), ("result", result)],
    )
}

/// `SendTransaction` outcomes of one label set so far (tests).
#[cfg(test)]
pub fn send_tx_results_of_kem(network: &str, relay: &str, kem: &str, result: &str) -> u64 {
    counter_sum(
        &OHTTP_SEND_TX_RESULTS_TOTAL,
        &[
            ("network", network),
            ("relay", relay),
            ("kem", kem),
            ("result", result),
        ],
    )
}

lazy_static::lazy_static! {
    /// `ohttp_replay_hub_check_total`: see `record_hub_check_path`.
    static ref OHTTP_REPLAY_HUB_CHECK_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_replay_hub_check_total",
            "WRITE nonce checks at a hub peer with a replica acknowledgement, by path: pipelined (SET NX and WAIT in one round trip on an idle WAIT connection) or main (SET NX on the main connection, then the acknowledgement: no idle WAIT connection, or a pool of one); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"
        ),
        &["network", "path", "kem"]
    )
    .unwrap();
}

/// One hub nonce check went `path` (`pipelined` | `main`).
pub fn record_hub_check_path(network: &str, path: &str) {
    OHTTP_REPLAY_HUB_CHECK_TOTAL
        .with_label_values(&[network, path, request_kem()])
        .inc();
}

/// Buckets of `ohttp_decapsulate_duration_seconds`: from tens of microseconds (X25519) to tens
/// of milliseconds (a large request, or a saturated host).
const DECAPSULATE_BUCKETS: [f64; 16] = [
    0.000_025, 0.000_05, 0.000_1, 0.000_2, 0.000_3, 0.000_5, 0.000_75, 0.001, 0.001_5, 0.002,
    0.003, 0.005, 0.01, 0.025, 0.05, 0.1,
];

/// Buckets of `ohttp_write_stage_duration_seconds`: from a store on the same host (well under a
/// millisecond) to a long round trip between origins and a slow upstream, with bounds every
/// 25 to 50 ms between 25 ms and 300 ms (then 400 ms), where one round trip between distant
/// origins falls.
const WRITE_STAGE_BUCKETS: [f64; 22] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.25,
    0.3, 0.4, 0.5, 0.75, 1.0, 2.5, 5.0, 10.0,
];

/// One stage of a WRITE took `elapsed` (`ohttp_write_stage_duration_seconds`). `stage` and
/// `result` come from fixed lists of the call sites (no request identifiers):
///
/// - `local`: `new` | `unavailable` (the local store gave no verdict);
/// - `hub`: `acknowledged` | `short` (taken, the replicas did not acknowledge) | `failed`
///   (taken, the acknowledgement failed otherwise) | `fresh` (taken, no acknowledgement asked)
///   | `replay` | `unavailable`;
/// - `standby`: `fresh` | `replay` | `unavailable`;
/// - `replica_wait`: `acknowledged` | `failed`;
/// - `upstream_lwd`, `upstream_third_party`: `ok` | `error`.
///
/// `backend` and `rpc` are empty for these stages (`backend="",rpc=""` in the exposition): an
/// empty label is no label once Prometheus stores the series, so those two add nothing to their
/// stored identity (`kem`, as on every stage, does). The forward stage is not one of them: it is
/// observed with [`observe_forward_stage`], with its labels.
pub fn observe_write_stage(
    network: &str,
    stage: WriteStage,
    result: &str,
    elapsed: std::time::Duration,
) {
    OHTTP_WRITE_STAGE_DURATION_SECONDS
        .with_label_values(&[network, stage.label(), result, "", "", request_kem()])
        .observe(elapsed.as_secs_f64());
}

/// The stages of `ohttp_write_stage_duration_seconds` observed with [`observe_write_stage`]
/// (every stage but `forward`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteStage {
    Local,
    Hub,
    Standby,
    ReplicaWait,
    UpstreamLwd,
    UpstreamThirdParty,
}

impl WriteStage {
    /// The `stage` label.
    pub fn label(self) -> &'static str {
        match self {
            WriteStage::Local => "local",
            WriteStage::Hub => "hub",
            WriteStage::Standby => "standby",
            WriteStage::ReplicaWait => "replica_wait",
            WriteStage::UpstreamLwd => "upstream_lwd",
            WriteStage::UpstreamThirdParty => "upstream_third_party",
        }
    }
}

/// A forwarded WRITE took `elapsed` until the head of the answer
/// (`ohttp_write_stage_duration_seconds{stage="forward"}`; `result`: `answered` | `replay` |
/// `declined` | `failed`). `backend` and `rpc` are computed by
/// the same functions as the labels of `ohttp_request_duration_seconds`, so both stay bounded
/// by the same rules: `backend` is `lwd`, a configured `BACKENDS` alias (its key, which
/// `BACKENDS` parsing lowercases, looked up without the request's port, so a key configured
/// with a port is never the label), `dynamic:<source>` for a host of a dynamic host source (the
/// source's configured name) or `other` ([`normalize_backend`],
/// `crate::proxy::RouteContext::backend_label`); `rpc` a known light client server method name
/// ([`normalize_rpc_name`]; also for an unknown authority, or an alias named with a port it is
/// not configured with), the method and path pattern of the first configured rule that matches a
/// third-party request (a `BACKENDS_POLICY` entry for the authority as configured, or a route of
/// the dynamic host source's lists: `crate::proxy::rpc_label_in`), or `other`. Never a
/// request's own method, path or query. Every outcome is observed with them, declines and
/// failures included.
pub fn observe_forward_stage(
    network: &str,
    result: &str,
    backend: &str,
    rpc: &str,
    elapsed: std::time::Duration,
) {
    OHTTP_WRITE_STAGE_DURATION_SECONDS
        .with_label_values(&[network, "forward", result, backend, rpc, request_kem()])
        .observe(elapsed.as_secs_f64());
}

/// The number of observations of one WRITE stage, any `backend` and `rpc` (tests).
#[cfg(test)]
pub fn write_stage_count(network: &str, stage: &str, result: &str) -> u64 {
    write_stage_samples(&[("network", network), ("stage", stage), ("result", result)])
}

/// The number of observations of `ohttp_write_stage_duration_seconds` whose labels include
/// all of `labels` (tests).
#[cfg(test)]
pub fn write_stage_samples(labels: &[(&str, &str)]) -> u64 {
    write_stage_series(labels)
        .iter()
        .map(|m| m.get_histogram().get_sample_count())
        .sum()
}

/// The series of `ohttp_write_stage_duration_seconds` whose labels include all of `labels`,
/// read from the histogram itself (registered or not; tests).
#[cfg(test)]
pub fn write_stage_series(labels: &[(&str, &str)]) -> Vec<prometheus::proto::Metric> {
    use prometheus::core::Collector;
    OHTTP_WRITE_STAGE_DURATION_SECONDS
        .collect()
        .into_iter()
        .flat_map(|f| f.get_metric().to_vec())
        .filter(|m| {
            labels.iter().all(|(n, v)| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == *n && l.value() == *v)
            })
        })
        .collect()
}

/// The value of label `name` of `metric`, `None` without that label (tests).
#[cfg(test)]
pub fn label_value(metric: &prometheus::proto::Metric, name: &str) -> Option<String> {
    metric
        .get_label()
        .iter()
        .find(|l| l.name() == name)
        .map(|l| l.value().to_string())
}

lazy_static::lazy_static! {
    pub static ref REGISTRY: Registry = Registry::new();

    static ref OHTTP_REQUESTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_requests_total", "Total OHTTP requests by status and labels; relay = the RELAY_SECRETS entry that authenticated the request (for a forwarded WRITE the WRITE_FORWARD_SECRETS entry), - when relay authentication is off or the request was refused before it; kem = the HPKE suite of the request's key (x25519, mlkem1024p384), - before the request was decapsulated; traffic = synthetic for a request whose outer request carried a valid client trace id (synthetic checks, test tools, debug builds) or whose decapsulated request carried exactly one inner field x-ohttp-synthetic: 1 (synthetic checks; counted from the BHTTP parse on); a forwarded WRITE also when marked so by the read origin; else user"),
        &["status", "mode", "network", "hop", "method", "http_status", "grpc_status", "backend", "route_class", "relay", "kem", "traffic"]
    )
    .unwrap();

    static ref OHTTP_REQUEST_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_request_duration_seconds", "OHTTP request duration in seconds; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - only when recorded outside the handling of a request, never for an answered OHTTP request; traffic: synthetic or user, as in ohttp_requests_total")
            .buckets(DURATION_BUCKETS.to_vec()),
        &["network", "hop", "backend", "rpc", "kem", "traffic"]
    )
    .unwrap();

    static ref OHTTP_REQUESTS_IN_FLIGHT: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_requests_in_flight", "Current OHTTP requests in flight by network"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_UPSTREAM_ERRORS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_upstream_errors_total", "Total upstream errors by network and backend; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request, or before it (error_type decrypt)"),
        &["network", "backend", "error_type", "kem"]
    )
    .unwrap();

    static ref OHTTP_UPSTREAM_REQUESTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_upstream_requests_total", "Total upstream requests by RPC method; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "backend", "rpc", "http_status", "grpc_status", "kem"]
    )
    .unwrap();

    static ref OHTTP_UPSTREAM_REQUEST_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_upstream_request_duration_seconds", "Upstream request duration in seconds; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)")
            .buckets(DURATION_BUCKETS.to_vec()),
        &["network", "backend", "rpc", "kem"]
    )
    .unwrap();

    static ref OHTTP_RELAY_REQUESTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_relay_requests_total",
            "Authenticated requests to /gateway by relay (the RELAY_SECRETS entry that matched; - when relay authentication is off) and edge location (the relay edge location from the edge's request-id header; - without one)"
        ),
        &["network", "relay", "edge"]
    )
    .unwrap();

    static ref OHTTP_RELAY_REQUEST_ID_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_relay_request_id_total", "Relay-supplied correlation id per request: present, missing or invalid"),
        &["network", "state"]
    )
    .unwrap();

    static ref OHTTP_DECRYPT_ERRORS: IntCounter = IntCounter::new(
        "ohttp_decrypt_errors_total",
        "Total HPKE decryption errors"
    )
    .unwrap();

    static ref OHTTP_LWD_ERRORS: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_lwd_errors_total",
            "Total lightwalletd forwarding errors; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"
        ),
        &["kem"]
    )
    .unwrap();

    static ref OHTTP_LWD_CONNECT_RETRIES: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_lwd_connect_retries_total",
            "lightwalletd requests sent a second time because the first connection attempt failed; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"
        ),
        &["kem"]
    )
    .unwrap();

    // A response chunk that could not be sealed (`record_encrypt_error`); the chunked encoder
    // also ends the stream with an error.
    static ref OHTTP_ENCRYPT_ERRORS: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "ohttp_encrypt_errors_total",
            "Response chunks that could not be sealed (should stay 0); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"
        ),
        &["kem"]
    )
    .unwrap();

    static ref OHTTP_LWD_SHED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_shed_total", "lightwalletd calls refused with UNAVAILABLE because their class is at its cap (class=heavy: MAX_INFLIGHT_LWD_HEAVY); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "class", "kem"]
    )
    .unwrap();

    static ref OHTTP_LWD_PERMIT_WAITED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_permit_waited_total", "lightwalletd calls that waited for a permit before proceeding; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "class", "kem"]
    )
    .unwrap();

    static ref OHTTP_LWD_PERMIT_WAIT_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_lwd_permit_wait_seconds", "Time lightwalletd calls spent waiting for a permit; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)")
            .buckets(vec![0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0]),
        &["network", "class", "kem"]
    )
    .unwrap();
    static ref OHTTP_POLICY_DENIED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_policy_denied_total", "Policy-denied requests by alias; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["alias", "kem"]
    )
    .unwrap();
    static ref OHTTP_CACHE_REQUESTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_cache_requests_total", "Total cache requests by result; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "rpc", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_CACHE_TIP_HEIGHT: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_cache_tip_height", "Current tip height known to the cache"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_REJECTED: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_rejected_total", "Total requests rejected as replays; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "kem"]
    )
    .unwrap();

    // Dependency health gauges for readiness checks
    static ref OHTTP_REDIS_CONNECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_redis_connected", "Overall Redis connection status (cache AND security, 1=both connected, 0=either disconnected) per network"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_CACHE_REDIS_CONNECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_cache_redis_connected", "Cache Redis connection status (1=connected, 0=disconnected) per network"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_LWD_REACHABLE: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_lwd_reachable", "LWD reachability status (1=reachable, 0=unreachable) per network"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_REDIS_OP_TIMEOUT_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_redis_op_timeout_total", "Total Redis operation timeouts by network and operation; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "operation", "kem"]
    )
    .unwrap();

    static ref OHTTP_RESPONSE_TRUNCATED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_response_truncated_total", "Total upstream responses truncated at gateway size cap; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "kem"]
    )
    .unwrap();

    // Chunked streaming and the per-block cache.
    static ref OHTTP_CHUNKS_SENT_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chunks_sent_total", "Sealed response chunks sent, by kind (full, flush = short chunk after a stall, final); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "kind", "kem"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_CACHE_HITS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_hits_total", "GetBlockRange blocks served from the per-block cache; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_CACHE_MISSES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_misses_total", "GetBlockRange blocks not found in the per-block cache; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_UPSTREAM_BLOCKS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_upstream_blocks_total", "Blocks fetched from lightwalletd for GetBlockRange (after singleflight); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_SINGLEFLIGHT_JOINS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_singleflight_joins_total", "Upstream calls that joined an identical call already in flight, by RPC; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "rpc", "kem"]
    )
    .unwrap();

    static ref OHTTP_UPSTREAM_CALLS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_upstream_calls_total", "Calls actually sent to lightwalletd (after caches and singleflight), by RPC; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "rpc", "kem"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_CACHE_STALE_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_stale_total", "Cached blocks whose hash no longer matched the chain index (dropped, refetched; with FINAL_REPAIR final ones are kept, not served, and reported); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_CACHE_UNVALIDATED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_unvalidated_total", "Cached blocks inside the index window with no index entry (not served); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_LOCAL_CACHE_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_local_cache_total", "Per-process in-memory LRU lookups by result (hit, miss, oversized = value over the admission cap, not inserted); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_PERMANENT_STORE_CONNECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_permanent_store_connected", "Permanent block tier PING status (1=connected, 0=down) per network"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_PERMANENT_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_permanent_total", "Permanent block tier (final blocks) events: hit/miss = lookups of eligible heights, stored = written on fetch, promoted = moved from the cache Redis once final, backfilled = written by the backfill job"),
        &["network", "result"]
    )
    .unwrap();

    static ref OHTTP_CHAIN_LEADER: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_chain_leader", "1 when this gateway instance holds the chain follower leader lock"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_CHAIN_REORGS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chain_reorgs_total", "Reorgs detected by the chain follower"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_CHAIN_REORG_DEPTH: Histogram = Histogram::with_opts(
        prometheus::HistogramOpts::new("ohttp_chain_reorg_depth", "Fork depth (blocks invalidated) per reorg")
            .buckets(vec![1.0, 2.0, 3.0, 5.0, 10.0, 20.0, 50.0, 100.0])
    )
    .unwrap();

    static ref OHTTP_MEMPOOL_SUBSCRIBERS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_mempool_subscribers", "Clients currently subscribed to the mempool fan-out"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_MEMPOOL_UPSTREAM_STREAMS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_mempool_upstream_streams_total", "Upstream GetMempoolStream sessions ended, by reason"),
        &["network", "reason"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_CACHE_CONTINUITY_MISMATCH_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_continuity_mismatch_total", "Cached blocks dropped because prevHash/hash did not chain to their neighbour; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    // Multi-origin: which origin this is, what key material it publishes, and the replay peers.
    static ref OHTTP_ORIGIN_INFO: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_origin_info", "Always 1; origin = ORIGIN_ID of this gateway (\"-\" when unset)"),
        &["network", "origin"]
    )
    .unwrap();

    static ref OHTTP_KEY_CONFIG_INFO: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_key_config_info", "Always 1; fingerprint = first 16 hex of SHA-256 of the /ohttp-configs document, signing_key_id = key_id of the /ohttp-configs/signed signer (\"-\" when unsigned). Compare across origins."),
        &["network", "fingerprint", "signing_key_id"]
    )
    .unwrap();

    static ref OHTTP_SECURITY_REDIS_CONNECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_security_redis_connected", "Security Redis (replay nonces) PING status (1=connected, 0=down or not configured) per network"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_PEERS_CONFIGURED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_peers_configured", "Number of REPLAY_PEER_URLS (other origins' security Redis) this gateway writes nonces to"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_PEER_CONNECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_peer_connected", "Replay peer (another origin's security Redis) PING status (1=connected, 0=down) per peer index"),
        &["network", "peer"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_PEER_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_peer_total", "Replay nonce writes to peer origins by outcome: fresh (stored), replay (nonce already there: cross-origin replay refused), replay_async (already there when replicated asynchronously: served by both origins inside the replication window), error, timeout, disconnected; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (the async replication of nonces: always -)"),
        &["network", "peer", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_MODE_EFFECTIVE: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_mode_effective", "1 for the replay peer mode in effect: sync, async-reads, async-reads-strict (replication degraded: READs synchronous), failover"),
        &["network", "mode"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_MODE_SWITCHES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_mode_switches_total", "Effective replay mode switches: to=strict (reason: startup, lag, overflow, peer_down) or to=relaxed"),
        &["network", "to", "reason"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_REPLICATION_LAG_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_replay_replication_lag_seconds", "Asynchronous replay nonce replication lag (enqueue to peer ack; idle probes count too) per peer index")
            .buckets(vec![0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3, 0.5, 0.75, 1.0, 2.0, 5.0]),
        &["network", "peer"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_ASYNC_QUEUE_DEPTH: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_async_queue_depth", "Replay nonces waiting for asynchronous replication per peer index (queue + retry backlog)"),
        &["network", "peer"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_ASYNC_DROPPED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_async_dropped_total", "Replay nonces not replicated to a peer: overflow (queue full; degrades to strict) or expired (older than the nonce TTL while retrying)"),
        &["network", "peer", "reason"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_REPLICATION_HEALTHY: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_replication_healthy", "1 when the peer acknowledged asynchronous replication since its last failure, per peer index"),
        &["network", "peer"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_PEER_CONSECUTIVE_FAILURES: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_peer_consecutive_failures", "Consecutive failures since the last success for each replay peer, per peer index"),
        &["network", "peer"]
    )
    .unwrap();

    static ref OHTTP_FRESHNESS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_freshness_total", "Inner requests by freshness verdict (REPLAY_FRESHNESS): fresh, missing, malformed or stale; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_WRITE_WAIT_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_write_wait_total", "WRITE replay nonces checked for replica acknowledgement (REPLAY_WRITE_WAIT_REPLICAS): result ok or failed (answered with an encrypted UNAVAILABLE); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_LOCAL_AOF_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_local_aof_total", "WRITE replay nonces held only by the local store, checked for an AOF fsync (REPLAY_LOCAL_WAITAOF_MS): result ok or failed (answered with an encrypted UNAVAILABLE); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_LOCAL_AOF_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_replay_local_aof_seconds", "Time to get a WRITE replay nonce fsynced to the local security Redis AOF; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request")
            .buckets(vec![0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_WRITE_WAIT_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_replay_write_wait_seconds", "Time to get a WRITE replay nonce acknowledged by the security Redis replicas; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request")
            .buckets(vec![0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25]),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_CLASS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_class_total", "Inner requests by replay-protection class (REPLAY_READ_ROUTES): read or write; only counted when replay peers are configured; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "class", "kem"]
    )
    .unwrap();


    static ref OHTTP_THIRD_PARTY_CACHE_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_third_party_cache_total", "Third-party answer cache lookups (THIRD_PARTY_CACHE_ROUTES) by authority and result (hit, miss); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "authority", "result", "kem"]
    )
    .unwrap();

    static ref OHTTP_THIRD_PARTY_LIMITED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_third_party_limited_total", "Third-party upstream calls refused by the per-backend cap (THIRD_PARTY_RATE_LIMITS, inner 429); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "authority", "kem"]
    )
    .unwrap();
}

// The repair of stored final entries (final_repair.rs): a block of their own.
lazy_static::lazy_static! {
    static ref OHTTP_BLOCK_CACHE_STALE_FINAL_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_stale_final_total", "Stored final entries the repair found naming a block off the indexed chain, by tier (permanent, cache, index, pinned) and action (removed; kept on a store that takes no writes; unconfirmed when the second answers differed or fewer lightwalletd instances than FINAL_REPAIR_MIN_BACKENDS)"),
        &["network", "tier", "action"]
    )
    .unwrap();

    static ref OHTTP_FINAL_REPAIR_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_final_repair_total", "Walks of the repair of stored final entries, by trigger (reorg, mismatch, audit) and result (started, done, bounded, too_deep, unanchored, unconfirmed, blocked_disagreement, insufficient_backends, store_error, lost_lock, aborted, restarted)"),
        &["network", "trigger", "result"]
    )
    .unwrap();

    static ref OHTTP_CHAIN_DEEP_REORGS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chain_deep_reorgs_total", "Reorgs of the index deeper than the finality depth, or of unknown depth: no fork point found within the walk-back, or the walk-back stopped at a missing index entry, except the retry of a reorg whose invalidation or block write failed, or of a reorg to a lower tip whose tip write failed (a chain switch: stored final entries may belong to the old chain)"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_BLOCK_CACHE_FINAL_SUSPECTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_block_cache_final_suspects_total", "Stored final entries found not chaining to their neighbour, or (cache tier) not named by the index: one per block range, or per entry in a lookup (reported to the repair at most every 10 s per process); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();

    static ref OHTTP_LOCAL_CACHE_FLUSHES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_local_cache_flushes_total", "In-memory LRU cleared after a repair batch started to change stored entries (or, after a failed read, on the first successful read of the repair generation), or when the first clean walk after entries were kept on a store that takes no writes publishes a generation ({chain}final_kept) (a marker naming every pool, after more than seven filters were kept, is not released: every covering clean walk clears the LRUs until it expires, a day after the last kept batch)"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_CHAIN_REORG_UNLINKED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chain_reorg_unlinked_total", "Reorgs of the chain follower stopped before anything was invalidated: the walk-back did not answer the tip claim's block at its height, or the refetched blocks did not link to the indexed fork block (at a missing index entry: the parent the new block named) or had not the block this tick's answer named (answers of two chains, e.g. instances a block apart behind one address); retried on the next tick"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_FINAL_REPAIR_INSTANCES: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_final_repair_instances", "Distinct lightwalletd instances the repair counted at its last check (resolved addresses, deduplicated, the larger per IP family; -1: unknown)"),
        &["network"]
    )
    .unwrap();

    static ref OHTTP_FINAL_REPAIR_INSTANCE_DISAGREED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_final_repair_instance_disagreed", "1 while the lightwalletd instance at this address answered other blocks than the indexed chain at the last confirmation that asked it (blocks the repair: result blocked_disagreement), else 0"),
        &["network", "address"]
    )
    .unwrap();

    static ref OHTTP_FINAL_REPAIR_INSTANCE_UNANSWERED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_final_repair_instance_unanswered", "1 while the lightwalletd instance at this address gave no complete answer at the last confirmation that asked it (result unconfirmed), else 0"),
        &["network", "address"]
    )
    .unwrap();
}

// The suite metrics (a block of their own: one block of every metric reaches the macro's
// recursion limit).
lazy_static::lazy_static! {
    /// `ohttp_response_class_spill_total`: see `record_response_class_spill`.
    static ref OHTTP_RESPONSE_CLASS_SPILL_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_response_class_spill_total", "Padded responses that took one more chunk than the classic suite would have: the rest after the last full chunk fitted a classic final chunk but not this suite's (whose response nonce is longer). kem = the suite"),
        &["network", "kem"]
    )
    .unwrap();

    /// `ohttp_response_wire_budget_exceeded_total`: see `record_response_wire_budget_exceeded`.
    static ref OHTTP_RESPONSE_WIRE_BUDGET_EXCEEDED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_response_wire_budget_exceeded_total", "Chunked responses ended without a final chunk because their next chunk would have taken the sealed response over the largest one a client reads (chunked_stream.rs); kem = the suite"),
        &["network", "kem"]
    )
    .unwrap();

    /// `ohttp_admission_rejected_total`: see `record_admission_rejected`.
    static ref OHTTP_ADMISSION_REJECTED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_admission_rejected_total", "Encapsulated Requests refused with the outer 503 before decapsulation (admission.rs): reason = decapsulate_queue_full (every decapsulation slot busy and the wait queue full), decapsulate_queue_timeout (no slot within the wait), body_budget (the request body would take the in-flight body bytes over their budget)"),
        &["network", "reason"]
    )
    .unwrap();

    /// `ohttp_hpke_key_info`: see `record_hpke_key_info`.
    static ref OHTTP_HPKE_KEY_INFO: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_hpke_key_info", "Always 1, one series per HPKE key the gateway holds: key_id, kem (x25519, mlkem1024p384), state (advertised, accept_only), fingerprint = first 16 hex of SHA-256 of the key's public key. Compare across origins, and see a hybrid key before it is advertised."),
        &["network", "key_id", "kem", "state", "fingerprint"]
    )
    .unwrap();

    /// `ohttp_decapsulate_waiting`: see `set_decapsulate_waiting`.
    static ref OHTTP_DECAPSULATE_WAITING: IntGaugeVec = IntGaugeVec::new(
        Opts::new(
            "ohttp_decapsulate_waiting",
            "Encapsulated Requests waiting for a decapsulation slot of their suite now (admission.rs)"
        ),
        &["kem"]
    )
    .unwrap();

    /// `ohttp_inflight_request_body_bytes`: see `set_inflight_body_bytes`.
    static ref OHTTP_INFLIGHT_REQUEST_BODY_BYTES: IntGauge = IntGauge::new(
        "ohttp_inflight_request_body_bytes",
        "Bytes of Encapsulated Request bodies held in memory now, in 1 KiB steps, against the per-process budget (admission.rs)"
    )
    .unwrap();

    /// `ohttp_decapsulate_duration_seconds`: see `observe_decapsulate`.
    static ref OHTTP_DECAPSULATE_DURATION_SECONDS: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("ohttp_decapsulate_duration_seconds", "Time to decapsulate and open one Encapsulated Request (key schedule and every request chunk), in seconds, by the relay that sent it (relay, as in ohttp_requests_total), the suite of its key (kem) and result (ok, error). Requests refused before decapsulation (an unknown suite or key id) are not observed")
            .buckets(DECAPSULATE_BUCKETS.to_vec()),
        &["network", "relay", "kem", "result"]
    )
    .unwrap();
}

// A second block: one more static in the first exceeds the macro recursion limit.
lazy_static::lazy_static! {
    static ref OHTTP_RELAY_WEIGHTS_REFRESH_FAILURES: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_relay_weights_refresh_failures_total", "Refreshes of the relay weights block file that kept the previous state, by reason (unreadable: an I/O error or a failed read task, timeout: a read over 2 s, stalled: an earlier read still running), per network."),
        &["network", "reason"]
    )
    .unwrap();
    static ref OHTTP_RELAY_WEIGHTS_NOT_AFTER: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_relay_weights_block_not_after_seconds", "The not_after (Unix seconds) the served relay weights block names, as read from it without checking it; 0 when no block is served."),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_RELAY_WEIGHTS_BLOCK: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_relay_weights_block", "1 for the state of the relay weights block file as last read (state = served: one JSON object, not checked further, the gateway holds no key to check it; absent; invalid: present but not served), 0 for the others, per network. Only with relay_weights_file set."),
        &["network", "state"]
    )
    .unwrap();

    static ref OHTTP_DYNAMIC_HOSTS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts", "Third-party hosts served from a dynamic host source (DYNAMIC_HOST_SOURCES)"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_SHADOWED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts_shadowed", "Hosts a dynamic host source lists that the static configuration (BACKENDS aliases and targets, GATEWAY_HOSTS, LWD_ADDR) or an earlier source keeps"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_HELD: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts_held", "New hosts of a source's current document not admitted yet (max_new_hosts_per_refresh)"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_REJECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts_rejected", "Entries of a source's last accepted document refused by validation"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_REFRESH_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_dynamic_hosts_refresh_total", "Refreshes of a dynamic host source by result: ok, unchanged, partial, fetch_error, too_large, parse_error, invalid, empty, signature"),
        &["network", "source", "result"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_LAST_SUCCESS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts_last_success_timestamp_seconds", "Unix time of the last refresh of a dynamic host source whose document was accepted (ok, unchanged, partial)"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOST_PQ: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_host_pq", "Post-quantum probe result of a served dynamic host: 1 a request-like handshake with a verified certificate agreed on a hybrid (ML-KEM) group, 0 it agreed on a classical group or TLS 1.2, -1 unknown. At most 256 series per process (hosts beyond are only in ohttp_dynamic_hosts_pq); a series is removed when its host is no longer served"),
        &["network", "source", "host"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_PQ: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts_pq", "Served dynamic hosts of a source by post-quantum probe result: state pq, classic, unknown"),
        &["network", "source", "state"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOSTS_PQ_UNKNOWN_STALE: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_dynamic_hosts_pq_unknown_stale", "Served dynamic hosts of a source whose post-quantum probes have learned nothing for 24 hours or more (alert when above 0: probes keep failing, as dropped probes would make them)"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_DYNAMIC_HOST_PQ_PROBES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_dynamic_host_pq_probes_total", "Post-quantum probes of dynamic hosts by result: pq, classic (both from handshakes with a verified certificate), unknown (nothing authenticated learned: the result before it stays), unsupported (this build's TLS library has no hybrid group), dropped (the host's list changed or it left while probed: not recorded), not_run (no resolver slot in time: not run, nothing charged)"),
        &["network", "source", "result"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_STANDBY_CONNECTED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_standby_connected", "Standby store (REPLAY_STANDBY_URLS) PING, per peer label; kept apart from ohttp_replay_peer_connected, which means the peers"),
        &["network", "peer"]
    )
    .unwrap();

    static ref OHTTP_REPLAY_STANDBY_STORES_CONFIGURED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_standby_stores_configured", "Number of REPLAY_STANDBY_URLS (standby origins' security Redis) this gateway replicates WRITE nonces to; their peer labels follow the REPLAY_PEER_URLS ones"),
        &["network"]
    )
    .unwrap();
}

// A third block: THIRD_PARTY_QUERY_VALUE_SOURCES.
lazy_static::lazy_static! {
    static ref OHTTP_QUERY_VALUE_SOURCE_REFRESH_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_query_value_source_refresh_total", "Refreshes of a query value source (THIRD_PARTY_QUERY_VALUE_SOURCES) by result: ok, transport, status, oversize, json, pointer, empty, too_many, too_few; after any but ok the current list stays"),
        &["network", "source", "result"]
    )
    .unwrap();
    static ref OHTTP_QUERY_VALUE_SOURCE_VALUES: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_query_value_source_values", "Values in the current list of a query value source (the fallback before the first accepted refresh; 0 = {from:} admits nothing)"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_QUERY_VALUE_SOURCE_LAST_SUCCESS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_query_value_source_last_success_timestamp_seconds", "Unix time of the last accepted refresh of a query value source; 0 until the first accepted fetch"),
        &["network", "source"]
    )
    .unwrap();
    static ref OHTTP_QUERY_VALUE_SOURCE_SKIPPED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_query_value_source_skipped_total", "Items a query value source's pointer selected that were skipped (missing, not a string, or not a valid value)"),
        &["network", "source"]
    )
    .unwrap();
}

// The version 2 key-configuration envelope (signing_v2.rs).
lazy_static::lazy_static! {
    static ref OHTTP_ENVELOPE_V2_ISSUE_FAILURES: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_envelope_v2_issue_failures_total", "Version 2 envelopes not issued, by reason (sign: signing failed; verify: the signed envelope did not check out before publishing, it was discarded; record: the issuance record refused the configuration (a newer record stops issuing) or could not be read, written or synced, or its lock failed; record_lock: another process held the record's lock for over 30 s; clock: the clock is before 1970; task: the signing task failed), per network. Never served."),
        &["network", "reason"]
    )
    .unwrap();
    static ref OHTTP_ENVELOPE_V2_NEWEST_AGE: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_envelope_v2_newest_age_seconds", "Seconds since the start of the slot of the version 2 envelope served now (below 3600 while issuance keeps up; it grows when it stalls; the largest value when none is served), per network; updated every minute."),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_ENVELOPE_V2_CURRENT_SLOT_ISSUED: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_envelope_v2_current_slot_issued", "1 when the current one-hour slot has its own version 2 envelope, 0 when an older one (or none) is served, per network; updated every minute."),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_ENVELOPE_V2_INFO: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_envelope_v2_info", "1 for the version 2 envelope's signing generation, key-set generation and the first 16 hex digits of the SHA-256 of the key configurations it lists (the same on every origin of a network), per network."),
        &["network", "signing_generation", "keyset_generation", "configs_sha256"]
    )
    .unwrap();
}

// The version 2 relay weights object (relay_weights_v2.rs) and the envelope that carries it.
lazy_static::lazy_static! {
    static ref OHTTP_RELAY_WEIGHTS_V2_REFRESH_FAILURES: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_relay_weights_v2_refresh_failures_total", "Refreshes of the version 2 relay weights object file that kept the previous state, by reason (unreadable: an I/O error or a failed read task, timeout: a read over 2 s, stalled: an earlier read still running), per network."),
        &["network", "reason"]
    )
    .unwrap();
    static ref OHTTP_RELAY_WEIGHTS_V2_OBJECT: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_relay_weights_v2_object", "1 for the state of the version 2 relay weights object file as last read (state = served: read, its layout reads and names this network, its signatures are left to the clients; it is carried in the envelope of a slot only while its validity overlaps the slot's; absent; invalid: present but not served), 0 for the others, per network. Only with configs_v2_relay_weights_file set."),
        &["network", "state"]
    )
    .unwrap();
    static ref OHTTP_RELAY_WEIGHTS_V2_NOT_AFTER: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_relay_weights_v2_object_not_after_seconds", "The not_after (Unix seconds) of the version 2 relay weights object file as last read, not checked against the clock; 0 when none is read."),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_ENVELOPE_V2_RELAY_WEIGHTS_SEQ: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_envelope_v2_relay_weights_seq", "The seq of the version 2 relay weights object in the version 2 envelope served now (policy version 2); 0 when it carries none (policy version 1, or no envelope served), per network; updated every minute."),
        &["network"]
    )
    .unwrap();
}

// The configuration in force (the files).
lazy_static::lazy_static! {
    static ref OHTTP_CONFIG_INFO: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_config_info", "The configuration in force, 1 on every serving process: its source (always file: the configuration files) and digest (the first 16 hex digits of the SHA-256 of the canonical behaviour form of the policy; not of the JSON --print-effective-config prints); tuning_digest: the same for the tuning settings in force (no deployment setting, no secret)"),
        &["source", "digest", "tuning_digest"]
    )
    .unwrap();
}

// Providers of the integrations crate that answer some requests themselves (kind coinbase).
lazy_static::lazy_static! {
    static ref OHTTP_INTEGRATION_DENIED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_integration_denied_total", "Requests to an integration answered without an upstream call because they were refused, by integration (the configuration file's table label) and reason (policy, disabled, invalid_request, invalid_address, stale_timestamp, invalid_signature, unexpected_body, sell_unavailable, rate_limited, clock_unavailable); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["integration", "reason", "kem"]
    )
    .unwrap();
    static ref OHTTP_INTEGRATION_SIGN_FAILURES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_integration_sign_failures_total", "Upstream calls of an integration not made because no credential could be signed (no usable key), answered 503; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["integration", "kem"]
    )
    .unwrap();
}

pub fn init_metrics() {
    for gauge in [
        &*OHTTP_DYNAMIC_HOSTS,
        &*OHTTP_DYNAMIC_HOSTS_SHADOWED,
        &*OHTTP_DYNAMIC_HOSTS_HELD,
        &*OHTTP_DYNAMIC_HOSTS_REJECTED,
        &*OHTTP_DYNAMIC_HOSTS_LAST_SUCCESS,
        &*OHTTP_DYNAMIC_HOST_PQ,
        &*OHTTP_DYNAMIC_HOSTS_PQ,
        &*OHTTP_DYNAMIC_HOSTS_PQ_UNKNOWN_STALE,
    ] {
        REGISTRY.register(Box::new(gauge.clone())).ok();
    }
    REGISTRY
        .register(Box::new(OHTTP_DYNAMIC_HOSTS_REFRESH_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_DYNAMIC_HOST_PQ_PROBES_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_QUERY_VALUE_SOURCE_REFRESH_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_QUERY_VALUE_SOURCE_VALUES.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_QUERY_VALUE_SOURCE_LAST_SUCCESS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_QUERY_VALUE_SOURCE_SKIPPED_TOTAL.clone()))
        .ok();
    REGISTRY.register(Box::new(OHTTP_CONFIG_INFO.clone())).ok();
    REGISTRY
        .register(Box::new(OHTTP_ENVELOPE_V2_ISSUE_FAILURES.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_ENVELOPE_V2_NEWEST_AGE.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_ENVELOPE_V2_CURRENT_SLOT_ISSUED.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_ENVELOPE_V2_INFO.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_INTEGRATION_DENIED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_INTEGRATION_SIGN_FAILURES_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REQUESTS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RESPONSE_CLASS_SPILL_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_DECAPSULATE_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_ADMISSION_REJECTED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RESPONSE_WIRE_BUDGET_EXCEEDED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_DECAPSULATE_WAITING.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_HPKE_KEY_INFO.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_INFLIGHT_REQUEST_BODY_BYTES.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REQUEST_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_TRACED_REQUEST_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REQUEST_PROCESSING_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REQUEST_BODY_READ_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_WRITE_STAGE_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_HUB_CHECK_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_SEND_TX_RESULTS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_WRITE_FORWARD_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_WRITE_FORWARD_CONNECTIONS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(
            OHTTP_WRITE_FORWARD_CLIENT_CONNECTIONS_TOTAL.clone(),
        ))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RELAY_WEIGHTS_REFRESH_FAILURES.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RELAY_WEIGHTS_V2_REFRESH_FAILURES.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REQUESTS_IN_FLIGHT.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_UPSTREAM_ERRORS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_UPSTREAM_REQUESTS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_UPSTREAM_REQUEST_DURATION_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_DECRYPT_ERRORS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RELAY_REQUEST_ID_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RELAY_REQUESTS_TOTAL.clone()))
        .ok();
    REGISTRY.register(Box::new(OHTTP_LWD_ERRORS.clone())).ok();
    REGISTRY
        .register(Box::new(OHTTP_LWD_CONNECT_RETRIES.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_ENCRYPT_ERRORS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_POLICY_DENIED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_LWD_SHED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_LWD_PERMIT_WAITED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_LWD_PERMIT_WAIT_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_CHUNKS_SENT_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_BLOCK_CACHE_HITS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_BLOCK_CACHE_MISSES_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_UPSTREAM_BLOCKS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_SINGLEFLIGHT_JOINS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(
            OHTTP_BLOCK_CACHE_CONTINUITY_MISMATCH_TOTAL.clone(),
        ))
        .ok();
    for c in [
        &*OHTTP_UPSTREAM_CALLS_TOTAL,
        &*OHTTP_BLOCK_CACHE_STALE_TOTAL,
        &*OHTTP_BLOCK_CACHE_STALE_FINAL_TOTAL,
        &*OHTTP_FINAL_REPAIR_TOTAL,
        &*OHTTP_CHAIN_DEEP_REORGS_TOTAL,
        &*OHTTP_BLOCK_CACHE_FINAL_SUSPECTS_TOTAL,
        &*OHTTP_LOCAL_CACHE_FLUSHES_TOTAL,
        &*OHTTP_CHAIN_REORG_UNLINKED_TOTAL,
        &*OHTTP_BLOCK_CACHE_UNVALIDATED_TOTAL,
        &*OHTTP_LOCAL_CACHE_TOTAL,
        &*OHTTP_BLOCK_PERMANENT_TOTAL,
        &*OHTTP_CHAIN_REORGS_TOTAL,
        &*OHTTP_STORE_RECONNECT_TOTAL,
        &*OHTTP_STORE_NO_TLS_PROVIDER_TOTAL,
        &*OHTTP_REPLAY_WRITE_FALLBACK_TOTAL,
        &*OHTTP_REPLAY_WRITE_BACK_TOTAL,
        &*OHTTP_REPLAY_READ_FALLBACK_TOTAL,
        &*OHTTP_CHAIN_STALE_LEADER_TOTAL,
        &*OHTTP_PERMANENT_WRITES_SKIPPED_TOTAL,
        &*OHTTP_LWD_TIMEOUTS_TOTAL,
        &*OHTTP_LWD_POOL_RESETS_TOTAL,
        &*OHTTP_LWD_READ_RETRIES_TOTAL,
        &*OHTTP_REPLAY_WAIT_SATURATED_TOTAL,
        &*OHTTP_EPOCH_BUMP_SEEN_AT_PEER_TOTAL,
        &*OHTTP_LWD_HEDGES_TOTAL,
        &*OHTTP_LWD_UTXO_SPLIT_TOTAL,
        &*OHTTP_LWD_TIP_PICKS_TOTAL,
        &*OHTTP_LWD_TIP_POLLS_TOTAL,
        &*OHTTP_LWD_TIP_LEARNED_TOTAL,
        &*OHTTP_LWD_MEMPOOL_NO_HEAD_TOTAL,
        &*OHTTP_CACHE_TIP_MISMATCH_TOTAL,
        &*OHTTP_LWD_UNSENT_RETRIES_TOTAL,
        &*OHTTP_CHAIN_TIP_AT_REWRITES_TOTAL,
        &*OHTTP_CHAIN_TIP_STAMP_LOST_TOTAL,
    ] {
        REGISTRY.register(Box::new(c.clone())).ok();
    }
    for g in [
        &*OHTTP_REPLAY_UNAVAILABLE_FALLBACK,
        &*OHTTP_REPLAY_FALLBACK_CHECK,
        &*OHTTP_REPLAY_SERVING_VIA_FALLBACK,
        &*OHTTP_REPLAY_LOCAL_FALLBACK,
        &*OHTTP_CHAIN_TIP_AGE_SECONDS,
        &*OHTTP_CHAIN_TIP_TIME_AHEAD_SECONDS,
        &*OHTTP_LWD_BACKEND_TIP_LAG_BLOCKS,
        &*OHTTP_PERMANENT_STORE_REPLICA,
        &*OHTTP_FINAL_REPAIR_INSTANCES,
        &*OHTTP_FINAL_REPAIR_INSTANCE_DISAGREED,
        &*OHTTP_FINAL_REPAIR_INSTANCE_UNANSWERED,
    ] {
        REGISTRY.register(Box::new(g.clone())).ok();
    }
    REGISTRY
        .register(Box::new(OHTTP_HEALTHZ_LWD_ERROR_RATIO.clone()))
        .ok();
    for g in [
        &*OHTTP_PERMANENT_STORE_CONNECTED,
        &*OHTTP_ORIGIN_INFO,
        &*OHTTP_KEY_CONFIG_INFO,
        &*OHTTP_RELAY_WEIGHTS_BLOCK,
        &*OHTTP_RELAY_WEIGHTS_NOT_AFTER,
        &*OHTTP_RELAY_WEIGHTS_V2_OBJECT,
        &*OHTTP_RELAY_WEIGHTS_V2_NOT_AFTER,
        &*OHTTP_ENVELOPE_V2_RELAY_WEIGHTS_SEQ,
        &*OHTTP_SECURITY_REDIS_CONNECTED,
        &*OHTTP_REPLAY_PEERS_CONFIGURED,
        &*OHTTP_REPLAY_STANDBY_STORES_CONFIGURED,
        &*OHTTP_REPLAY_STANDBY_CONNECTED,
        &*OHTTP_REPLAY_PEER_CONNECTED,
        &*OHTTP_REPLAY_WRITE_BACK_PENDING,
        &*OHTTP_REPLAY_FALLBACK_WRITES_FAILING,
        &*OHTTP_REPLAY_STORES_PENDING,
    ] {
        REGISTRY.register(Box::new(g.clone())).ok();
    }
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_PEER_TOTAL.clone()))
        .ok();
    for c in [
        &*OHTTP_REPLAY_MODE_SWITCHES_TOTAL,
        &*OHTTP_REPLAY_ASYNC_DROPPED_TOTAL,
        &*OHTTP_REPLAY_CLASS_TOTAL,
    ] {
        REGISTRY.register(Box::new(c.clone())).ok();
    }
    for g in [
        &*OHTTP_REPLAY_MODE_EFFECTIVE,
        &*OHTTP_REPLAY_ASYNC_QUEUE_DEPTH,
        &*OHTTP_REPLAY_REPLICATION_HEALTHY,
        &*OHTTP_REPLAY_PEER_CONSECUTIVE_FAILURES,
    ] {
        REGISTRY.register(Box::new(g.clone())).ok();
    }
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_REPLICATION_LAG_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_MEMPOOL_UPSTREAM_STREAMS_TOTAL.clone()))
        .ok();
    REGISTRY.register(Box::new(OHTTP_CHAIN_LEADER.clone())).ok();
    REGISTRY
        .register(Box::new(OHTTP_MEMPOOL_SUBSCRIBERS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_CHAIN_REORG_DEPTH.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_RESPONSE_TRUNCATED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_CACHE_REQUESTS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_FINAL_TX_HINTS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_PERMANENT_TX_LISTING_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_CACHE_TIP_HEIGHT.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_THIRD_PARTY_CACHE_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_THIRD_PARTY_LIMITED_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_REJECTED.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_WRITE_WAIT_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_FRESHNESS_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_WRITE_WAIT_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_LOCAL_AOF_TOTAL.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REPLAY_LOCAL_AOF_SECONDS.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REDIS_CONNECTED.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_CACHE_REDIS_CONNECTED.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_LWD_REACHABLE.clone()))
        .ok();
    REGISTRY
        .register(Box::new(OHTTP_REDIS_OP_TIMEOUT_TOTAL.clone()))
        .ok();
    // These three had no labels and were exported as 0 from the start; their series per suite
    // are too, so a query that selected them before still finds them.
    for counter in [
        &*OHTTP_LWD_ERRORS,
        &*OHTTP_LWD_CONNECT_RETRIES,
        &*OHTTP_ENCRYPT_ERRORS,
    ] {
        for kem in ["x25519", "mlkem1024p384", "-"] {
            counter.with_label_values(&[kem]);
        }
    }
}

/// Normalize HTTP method to bounded set for metrics.
/// Maps to: GET, POST, PUT, DELETE, HEAD, OPTIONS, or "other".
pub fn normalize_method(method: &str) -> &'static str {
    match method.to_ascii_uppercase().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "other",
    }
}

/// Normalize backend label to bounded set for metrics.
/// Uses GATEWAY_HOSTS config to map authority to:
/// - "lwd" if authority is empty or matches gateway_hosts
/// - The authority itself if it's a known alias (in backends map)
/// - "other" for unknown authorities
///
/// NEVER use raw path or query string in labels.
pub fn normalize_backend(
    authority: &str,
    gateway_hosts: &[String],
    backends: &std::collections::HashMap<String, String>,
) -> String {
    if authority.is_empty() {
        return "lwd".to_string();
    }

    // Normalize authority: lowercase, strip port
    let authority_lower = authority
        .to_ascii_lowercase()
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();

    // Check if it's a gateway host (own LWD)
    if gateway_hosts.iter().any(|h| h == &authority_lower) {
        return "lwd".to_string();
    }

    // Check if it's a known alias
    if backends.contains_key(&authority_lower) {
        return authority_lower;
    }

    // Unknown authority
    "other".to_string()
}

// Legacy API for backward compatibility
pub fn record_request(status: &str, mode: &str) {
    OHTTP_REQUESTS_TOTAL
        .with_label_values(&[
            status,
            mode,
            "unknown",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            request_traffic(),
        ])
        .inc();
}

// New API with full observability
tokio::task_local! {
    /// Set while a receiving gateway handles a WRITE a read origin forwarded (write_forward.rs).
    static FORWARDED: ();
}

/// Run `f`, the handling of a forwarded WRITE, so that its request metrics are told apart:
/// `ohttp_requests_total` counts it with `mode="forwarded"`, and it observes no
/// `ohttp_request_duration_seconds` (the read origin that the client reached counts the request
/// and observes the duration the client saw; counting both would count it twice). It covers the
/// handler future only, where every request counter and duration is recorded, not tasks it
/// spawns or the stream of its answer.
pub async fn as_forwarded<F: std::future::Future>(f: F) -> F::Output {
    FORWARDED.scope((), f).await
}

fn forwarded() -> bool {
    FORWARDED.try_with(|_| ()).is_ok()
}

/// The per-request labels of the request being handled: the suite of its key once it is
/// decapsulated (`kem`, [`set_request_kem`]) and whether it is synthetic traffic (`traffic`,
/// [`set_request_synthetic`]).
#[derive(Clone, Copy)]
struct RequestLabels {
    kem: &'static str,
    synthetic: bool,
}

const NO_REQUEST_LABELS: RequestLabels = RequestLabels {
    kem: "-",
    synthetic: false,
};

tokio::task_local! {
    /// The labels of the request being handled (`RequestLabels`).
    static REQUEST_KEM: std::cell::Cell<RequestLabels>;
}

/// Run `f`, the handling of one Encapsulated Request, so that the metrics it records carry the
/// `kem` label (`-` until [`set_request_kem`] names the suite) and the `traffic` label (`user`
/// unless [`set_request_synthetic`] was called). It covers the handler future, also while it is
/// dropped (tokio drops a scoped future inside its scope). The response body, polled after the
/// handler, carries both with [`carry_request_kem`]. Work the handler hands to a task of its own
/// (`tokio::spawn`) is not covered: what that task records carries `-` and `user`.
pub async fn with_request_kem<F: std::future::Future>(f: F) -> F::Output {
    REQUEST_KEM
        .scope(std::cell::Cell::new(NO_REQUEST_LABELS), f)
        .await
}

/// The request being handled was decapsulated under the suite `kem` (its metric label).
pub fn set_request_kem(kem: &'static str) {
    let kem = kem_label(kem);
    let _ = REQUEST_KEM.try_with(|cell| cell.set(RequestLabels { kem, ..cell.get() }));
}

/// The request being handled is synthetic traffic: its outer request carried a valid client
/// trace id (`X-Client-Trace-Id`), which synthetic checks, test tools and debug builds send and
/// release clients do not, or its decapsulated request carried exactly one synthetic marker
/// field (`crate::ohttp::SYNTHETIC_HEADER`, `1`); a forwarded WRITE also when the read origin
/// marked it. Its request metrics carry `traffic="synthetic"` from then on.
pub fn set_request_synthetic() {
    let _ = REQUEST_KEM.try_with(|cell| {
        cell.set(RequestLabels {
            synthetic: true,
            ..cell.get()
        })
    });
}

/// Whether the request being handled is synthetic traffic ([`set_request_synthetic`]); false
/// outside a request.
fn request_synthetic() -> bool {
    REQUEST_KEM
        .try_with(|cell| cell.get().synthetic)
        .unwrap_or(false)
}

/// The `traffic` label of the request being handled: `synthetic` once
/// [`set_request_synthetic`] was called for it, else `user` (also outside a request). Two
/// values only.
pub fn request_traffic() -> &'static str {
    if request_synthetic() {
        "synthetic"
    } else {
        "user"
    }
}

/// Run `f` with the labels of a request that is not decapsulated (`kem` `-`) and the traffic
/// class given by `synthetic` (`synthetic` or `user`): what a receiving gateway records about a
/// forwarded WRITE before it handles it (a decline) carries the class the WRITE would have once
/// handled.
pub fn with_request_traffic<R>(synthetic: bool, f: impl FnOnce() -> R) -> R {
    REQUEST_KEM.sync_scope(
        std::cell::Cell::new(RequestLabels {
            kem: "-",
            synthetic,
        }),
        f,
    )
}

/// `kem` as a label value: one of the gateway's suites, anything else `-`, so the label holds
/// three values at most whatever a caller passes.
fn kem_label(kem: &'static str) -> &'static str {
    match kem {
        "x25519" | "mlkem1024p384" => kem,
        _ => "-",
    }
}

/// The suite of the request being handled (`x25519`, `mlkem1024p384`), `-` before it is
/// decapsulated or outside a request: the `kem` label of its metrics and its log lines.
pub fn request_kem() -> &'static str {
    REQUEST_KEM.try_with(|cell| cell.get().kem).unwrap_or("-")
}

tokio::task_local! {
    /// How long the body of the request being handled took to arrive, counted from the start of
    /// its handling, once it was read in full (`set_request_body_read`).
    static REQUEST_BODY_READ: std::cell::Cell<Option<std::time::Duration>>;
}

/// Run `f`, the handling of one Encapsulated Request, so that its request durations are also
/// observed without the time its body took to arrive
/// (`ohttp_request_processing_duration_seconds`, see [`record_duration`]). Like
/// [`with_request_kem`] it covers the handler future only.
pub async fn with_request_body_read<F: std::future::Future>(f: F) -> F::Output {
    REQUEST_BODY_READ.scope(std::cell::Cell::new(None), f).await
}

/// The body of the request being handled was read in full `elapsed` after its handling started.
pub fn set_request_body_read(elapsed: std::time::Duration) {
    let _ = REQUEST_BODY_READ.try_with(|cell| cell.set(Some(elapsed)));
}

/// The body of an Encapsulated Request sent by `relay` was read in full `elapsed` after its
/// handling started (`ohttp_request_body_read_duration_seconds`). `relay`: the `relay` label of
/// `ohttp_requests_total` for the same request (a configured `RELAY_SECRETS` or
/// `WRITE_FORWARD_SECRETS` name, `-` when relay authentication is off), so the label stays as
/// bounded as there; `kem`: the suite of the request being handled when this is called. Like
/// `ohttp_decapsulate_duration_seconds`, a forwarded WRITE is observed at the read origin (under
/// the relay that sent it) and, when the receiving gateway read its body in full, there too (under
/// the forwarding secret's name).
pub fn observe_body_read(network: &str, relay: &str, elapsed: std::time::Duration) {
    OHTTP_REQUEST_BODY_READ_DURATION_SECONDS
        .with_label_values(&[network, relay, request_kem(), request_traffic()])
        .observe(elapsed.as_secs_f64());
}

/// `stream` with the `kem` and `traffic` labels of the request being handled carried into it:
/// the response body is polled after the handler has returned (outside [`with_request_kem`]),
/// so every metric recorded while it streams, or while it is dropped (a client that went away),
/// would otherwise carry `-` and `user`. The labels are taken when this is called, after
/// decapsulation: the stream itself does not name them.
pub fn carry_request_kem<S>(stream: S) -> impl futures_util::Stream<Item = S::Item> + Send
where
    S: futures_util::Stream + Send + 'static,
    S::Item: Send,
{
    CarryKem {
        labels: REQUEST_KEM
            .try_with(|cell| cell.get())
            .unwrap_or(NO_REQUEST_LABELS),
        inner: Some(Box::pin(stream)),
    }
}

/// See [`carry_request_kem`]: every poll of `inner`, and its drop, run with the request's labels
/// set.
struct CarryKem<S> {
    labels: RequestLabels,
    inner: Option<std::pin::Pin<Box<S>>>,
}

impl<S: futures_util::Stream> futures_util::Stream for CarryKem<S> {
    type Item = S::Item;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<S::Item>> {
        // Unpin: the stream itself is boxed.
        let this = self.get_mut();
        let labels = this.labels;
        let Some(inner) = this.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        let next = REQUEST_KEM.sync_scope(std::cell::Cell::new(labels), || {
            inner.as_mut().poll_next(cx)
        });
        if let std::task::Poll::Ready(None) = next {
            // Ended: dropped now, inside the scope, and never polled again.
            if let Some(inner) = this.inner.take() {
                REQUEST_KEM.sync_scope(std::cell::Cell::new(labels), move || drop(inner));
            }
        }
        next
    }
}

impl<S> Drop for CarryKem<S> {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            REQUEST_KEM.sync_scope(std::cell::Cell::new(self.labels), move || drop(inner));
        }
    }
}

/// An Encapsulated Request was refused before decapsulation (`ohttp_admission_rejected_total`).
pub fn record_admission_rejected(network: &str, reason: &str) {
    OHTTP_ADMISSION_REJECTED_TOTAL
        .with_label_values(&[network, reason])
        .inc();
}

/// `n` requests of the suite `kem` wait for a decapsulation slot (`ohttp_decapsulate_waiting`).
pub fn set_decapsulate_waiting(kem: &str, n: usize) {
    OHTTP_DECAPSULATE_WAITING
        .with_label_values(&[kem])
        .set(i64::try_from(n).unwrap_or(i64::MAX));
}

/// `bytes` of request bodies are held now (`ohttp_inflight_request_body_bytes`).
pub fn set_inflight_body_bytes(bytes: usize) {
    OHTTP_INFLIGHT_REQUEST_BODY_BYTES.set(i64::try_from(bytes).unwrap_or(i64::MAX));
}

/// A padded response took one more chunk than the classic suite would have
/// (`ohttp_response_class_spill_total`).
pub fn record_response_class_spill(network: &str, kem: &str) {
    OHTTP_RESPONSE_CLASS_SPILL_TOTAL
        .with_label_values(&[network, kem])
        .inc();
}

/// A chunked response was ended before a chunk that would have taken it over the wire budget
/// (`ohttp_response_wire_budget_exceeded_total`).
pub fn record_response_wire_budget_exceeded(network: &str, kem: &str) {
    OHTTP_RESPONSE_WIRE_BUDGET_EXCEEDED_TOTAL
        .with_label_values(&[network, kem])
        .inc();
}

/// One decapsulation took `elapsed` (`ohttp_decapsulate_duration_seconds`). `relay`: the
/// `relay` label of `ohttp_requests_total` for the same request (a configured `RELAY_SECRETS`
/// or `WRITE_FORWARD_SECRETS` name, `-` when relay authentication is off), so the label stays
/// bounded and the two metrics can be read side by side.
pub fn observe_decapsulate(
    network: &str,
    relay: &str,
    kem: &str,
    ok: bool,
    elapsed: std::time::Duration,
) {
    OHTTP_DECAPSULATE_DURATION_SECONDS
        .with_label_values(&[network, relay, kem, if ok { "ok" } else { "error" }])
        .observe(elapsed.as_secs_f64());
}

/// A request refused as a replay in its outer answer (`ohttp_replay_rejected_total`). Not while a
/// receiving gateway handles a forwarded WRITE: the read origin turns that outer 409 into its
/// own answer and counts the refusal.
pub fn record_replay_rejected(network: &str) {
    if !forwarded() {
        OHTTP_REPLAY_REJECTED
            .with_label_values(&[network, request_kem()])
            .inc();
    }
}

/// A request refused as a replay in its sealed (inner) answer: counted by the gateway that
/// decided it, also a receiving gateway for a forwarded WRITE, whose answer the read origin
/// streams back without looking into it.
pub fn record_replay_rejected_sealed(network: &str) {
    OHTTP_REPLAY_REJECTED
        .with_label_values(&[network, request_kem()])
        .inc();
}

/// Count a request in `ohttp_requests_total`. `relay`: the name of the `RELAY_SECRETS` entry that
/// authenticated it (the `relay` label of `ohttp_relay_requests_total`; for a forwarded WRITE the
/// `WRITE_FORWARD_SECRETS` entry), `-` when relay authentication is off or the request was
/// refused before it. Only configured names: the label stays bounded.
#[allow(clippy::too_many_arguments)]
pub fn record_request_detailed(
    status: &str,
    mode: &str,
    network: &str,
    hop: &str,
    method: &str,
    http_status: u16,
    grpc_status: &str,
    backend: &str,
    route_class: &str,
    relay: &str,
) {
    let mode = if forwarded() { "forwarded" } else { mode };
    OHTTP_REQUESTS_TOTAL
        .with_label_values(&[
            status,
            mode,
            network,
            hop,
            method,
            &http_status.to_string(),
            grpc_status,
            backend,
            route_class,
            relay,
            request_kem(),
            request_traffic(),
        ])
        .inc();
}

/// Observes a request duration, labelled with the suite of the request's key (`kem`, as in
/// `ohttp_requests_total`) and its traffic class (`traffic`, [`request_traffic`]). A synthetic
/// request's duration also goes into `ohttp_traced_request_duration_seconds` (deprecated; the
/// same observations as `traffic="synthetic"`, kept without the label). `duration_secs` counts
/// from the start of the request's handling; once its body was read in full
/// ([`set_request_body_read`]), the duration less that body read also goes into
/// `ohttp_request_processing_duration_seconds` (never below 0).
pub fn record_duration(network: &str, hop: &str, backend: &str, rpc: &str, duration_secs: f64) {
    if forwarded() {
        return;
    }
    let kem = request_kem();
    let synthetic = request_synthetic();
    let labels = [network, hop, backend, rpc, kem, request_traffic()];
    OHTTP_REQUEST_DURATION_SECONDS
        .with_label_values(&labels)
        .observe(duration_secs);
    // `duration_secs` counts from the start of the request's handling, as the body read does.
    if let Some(body_read) = REQUEST_BODY_READ.try_with(|cell| cell.get()).ok().flatten() {
        OHTTP_REQUEST_PROCESSING_DURATION_SECONDS
            .with_label_values(&labels)
            .observe((duration_secs - body_read.as_secs_f64()).max(0.0));
    }
    if synthetic {
        // The deprecated copy keeps its own labels, without `traffic`.
        OHTTP_TRACED_REQUEST_DURATION_SECONDS
            .with_label_values(&[network, hop, backend, rpc, kem])
            .observe(duration_secs);
    }
}

pub fn record_in_flight_inc(network: &str) {
    OHTTP_REQUESTS_IN_FLIGHT.with_label_values(&[network]).inc();
}

pub fn record_in_flight_dec(network: &str) {
    OHTTP_REQUESTS_IN_FLIGHT.with_label_values(&[network]).dec();
}

pub fn record_upstream_error(network: &str, backend: &str, error_type: &str) {
    OHTTP_UPSTREAM_ERRORS_TOTAL
        .with_label_values(&[network, backend, error_type, request_kem()])
        .inc();
}

/// Count an authenticated `/gateway` request by relay (the name of the `RELAY_SECRETS` entry that
/// matched, `-` with relay authentication off) and edge location (`CF-Ray` data centre, or `-`).
pub fn record_relay_request(network: &str, relay: &str, edge: &str) {
    OHTTP_RELAY_REQUESTS_TOTAL
        .with_label_values(&[network, relay, edge])
        .inc();
}

/// Count whether the relay sent a usable correlation id (`present` | `missing` | `invalid`).
pub fn record_relay_request_id(network: &str, state: &str) {
    OHTTP_RELAY_REQUEST_ID_TOTAL
        .with_label_values(&[network, state])
        .inc();
}

pub fn record_decrypt_error() {
    OHTTP_DECRYPT_ERRORS.inc();
}

/// A response chunk could not be sealed (`ohttp_encrypt_errors_total`; should stay 0).
pub fn record_encrypt_error() {
    OHTTP_ENCRYPT_ERRORS
        .with_label_values(&[request_kem()])
        .inc();
}

pub fn record_lwd_error() {
    OHTTP_LWD_ERRORS.with_label_values(&[request_kem()]).inc();
}

pub fn record_lwd_connect_retry() {
    OHTTP_LWD_CONNECT_RETRIES
        .with_label_values(&[request_kem()])
        .inc();
}

/// Normalize RPC name for metrics (bounded label set to prevent cardinality explosion).
/// For LWD (gRPC) paths: only known CompactTxStreamer method names, else "other".
/// For HTTP backends: "other" (the backend is the separate `backend` label), never the raw path;
/// third-party requests (a `BACKENDS` alias as configured, a dynamic host) are labelled by the
/// configured rule that matches them instead (`proxy::rpc_label`). Any other authority with a
/// light client server path gets that path's method name too.
pub fn normalize_rpc_name(path: &str, _method: &str) -> String {
    // LWD gRPC paths
    if path.contains("/cash.z.wallet.sdk.rpc.CompactTxStreamer/") || path.starts_with("/cash.z.") {
        let method_name = path.rsplit('/').next().unwrap_or("");
        match method_name {
            "GetLatestBlock"
            | "GetBlock"
            | "GetBlockNullifiers"
            | "GetBlockRange"
            | "GetBlockRangeNullifiers"
            | "GetTransaction"
            | "SendTransaction"
            | "GetTaddressTxids"
            | "GetTaddressTransactions"
            | "GetTaddressBalance"
            | "GetTaddressBalanceStream"
            | "GetMempoolTx"
            | "GetMempoolStream"
            | "GetTreeState"
            | "GetLatestTreeState"
            | "GetSubtreeRoots"
            | "GetAddressUtxos"
            | "GetAddressUtxosStream"
            | "GetLightdInfo"
            | "Ping" => method_name.to_string(),
            _ => "other".to_string(),
        }
    } else {
        // HTTP backend paths: "other" (backend identity is recorded in the `backend` dimension)
        // Do NOT include the path itself to keep labels bounded
        "other".to_string()
    }
}

pub fn record_upstream_request(
    network: &str,
    backend: &str,
    rpc: &str,
    http_status: u16,
    grpc_status: &str,
    duration_secs: f64,
) {
    let kem = request_kem();
    OHTTP_UPSTREAM_REQUESTS_TOTAL
        .with_label_values(&[
            network,
            backend,
            rpc,
            &http_status.to_string(),
            grpc_status,
            kem,
        ])
        .inc();

    OHTTP_UPSTREAM_REQUEST_DURATION_SECONDS
        .with_label_values(&[network, backend, rpc, kem])
        .observe(duration_secs);
}

pub fn record_cache_request(network: &str, rpc: &str, result: &str) {
    OHTTP_CACHE_REQUESTS_TOTAL
        .with_label_values(&[network, rpc, result, request_kem()])
        .inc();
}

/// `n` final transactions of one `side` (`origin`, `hub`) and `result` (`final_tx_hints`).
pub fn record_final_tx_hints(network: &str, side: &str, result: &str, n: u64) {
    OHTTP_FINAL_TX_HINTS_TOTAL
        .with_label_values(&[network, side, result])
        .inc_by(n);
}

/// One check of a transaction against a transparent listing (`rpc_cache::TxListings`).
pub fn record_permanent_tx_listing(network: &str, result: &str) {
    OHTTP_PERMANENT_TX_LISTING_TOTAL
        .with_label_values(&[network, result])
        .inc();
}

pub fn record_cache_tip_height(network: &str, height: u64) {
    OHTTP_CACHE_TIP_HEIGHT
        .with_label_values(&[network])
        .set(height as i64);
}

pub fn record_lwd_shed(network: &str, class: &str) {
    OHTTP_LWD_SHED_TOTAL
        .with_label_values(&[network, class, request_kem()])
        .inc();
}

pub fn record_lwd_permit_wait(network: &str, class: &str, wait_seconds: f64) {
    let kem = request_kem();
    OHTTP_LWD_PERMIT_WAITED_TOTAL
        .with_label_values(&[network, class, kem])
        .inc();
    OHTTP_LWD_PERMIT_WAIT_SECONDS
        .with_label_values(&[network, class, kem])
        .observe(wait_seconds);
}

pub fn record_policy_denied(alias: &str) {
    OHTTP_POLICY_DENIED_TOTAL
        .with_label_values(&[alias, request_kem()])
        .inc();
}

/// A request to `integration` refused without an upstream call (bounded `reason`).
pub fn record_integration_denied(integration: &str, reason: &str) {
    OHTTP_INTEGRATION_DENIED_TOTAL
        .with_label_values(&[integration, reason, request_kem()])
        .inc();
}

/// An upstream call of `integration` not made: no credential could be signed.
pub fn record_integration_sign_failure(integration: &str) {
    OHTTP_INTEGRATION_SIGN_FAILURES_TOTAL
        .with_label_values(&[integration, request_kem()])
        .inc();
}

pub fn record_redis_connected(network: &str, connected: bool) {
    OHTTP_REDIS_CONNECTED
        .with_label_values(&[network])
        .set(if connected { 1 } else { 0 });
}

pub fn record_cache_redis_connected(network: &str, connected: bool) {
    OHTTP_CACHE_REDIS_CONNECTED
        .with_label_values(&[network])
        .set(if connected { 1 } else { 0 });
}

pub fn record_lwd_reachable(network: &str, reachable: bool) {
    OHTTP_LWD_REACHABLE
        .with_label_values(&[network])
        .set(if reachable { 1 } else { 0 });
    let mut since = LWD_UNREACHABLE_SINCE.lock();
    if reachable {
        since.remove(network);
    } else {
        since
            .entry(network.to_string())
            .or_insert_with(std::time::Instant::now);
    }
}

/// How long lightwalletd may be unreachable before `/health/ready` answers 503 (ZIP "Health
/// endpoints").
pub const LWD_READY_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

static LWD_UNREACHABLE_SINCE: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, std::time::Instant>>,
> = std::sync::LazyLock::new(Default::default);

/// Readiness: lightwalletd answered the last check, or has been failing for less than
/// [`LWD_READY_GRACE`]. Before the first check it is not ready.
pub fn is_lwd_ready(network: &str) -> bool {
    let since = LWD_UNREACHABLE_SINCE.lock().get(network).copied();
    lwd_ready(is_lwd_healthy(network), since, std::time::Instant::now())
}

fn lwd_ready(
    reachable: bool,
    unreachable_since: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    reachable || unreachable_since.is_some_and(|t| now.duration_since(t) < LWD_READY_GRACE)
}

/// Whether lightwalletd was reachable at its last reported probe (`ohttp_lwd_reachable`).
pub fn is_lwd_healthy(network: &str) -> bool {
    OHTTP_LWD_REACHABLE.with_label_values(&[network]).get() == 1
}

pub fn record_security_redis_connected(network: &str, connected: bool) {
    OHTTP_SECURITY_REDIS_CONNECTED
        .with_label_values(&[network])
        .set(if connected { 1 } else { 0 });
}

/// Whether the last security Redis PING succeeded. Without it every OHTTP request is refused
/// (replay protection fails closed), so a load balancer must not send traffic here.
pub fn is_security_redis_connected(network: &str) -> bool {
    OHTTP_SECURITY_REDIS_CONNECTED
        .with_label_values(&[network])
        .get()
        == 1
}

/// `ohttp_origin_info{origin}` = 1. `origin` is ORIGIN_ID, or "-" for a single-origin deployment.
pub fn record_origin_info(network: &str, origin_id: &str) {
    let origin = if origin_id.is_empty() { "-" } else { origin_id };
    OHTTP_ORIGIN_INFO
        .with_label_values(&[network, origin])
        .set(1);
}

/// `ohttp_key_config_info{fingerprint, signing_key_id}` = 1, so that operators can compare the
/// key material two origins publish with one PromQL query.
pub fn record_key_config_info(network: &str, fingerprint: &str, signing_key_id: Option<&str>) {
    OHTTP_KEY_CONFIG_INFO
        .with_label_values(&[network, fingerprint, signing_key_id.unwrap_or("-")])
        .set(1);
}

/// `ohttp_hpke_key_info{key_id, kem, state, fingerprint}` = 1 for one key.
pub fn record_hpke_key_info(
    network: &str,
    key_id: u8,
    kem: &str,
    advertised: bool,
    fingerprint: &str,
) {
    OHTTP_HPKE_KEY_INFO
        .with_label_values(&[
            network,
            &key_id.to_string(),
            kem,
            if advertised {
                "advertised"
            } else {
                "accept_only"
            },
            fingerprint,
        ])
        .set(1);
}

/// The refresh failure series of `network` at 0, so that the first failure is an increase.
pub fn init_relay_weights_refresh_failures(network: &str) {
    for reason in ["unreadable", "timeout", "stalled"] {
        OHTTP_RELAY_WEIGHTS_REFRESH_FAILURES
            .with_label_values(&[network, reason])
            .inc_by(0);
    }
}

/// The refresh failures of `network` counted for `reason` (for tests).
#[cfg(test)]
pub fn relay_weights_refresh_failures(network: &str, reason: &str) -> u64 {
    OHTTP_RELAY_WEIGHTS_REFRESH_FAILURES
        .with_label_values(&[network, reason])
        .get()
}

/// A refresh of the relay weights block file of `network` that kept the previous state.
pub fn record_relay_weights_refresh_failure(network: &str, reason: &str) {
    OHTTP_RELAY_WEIGHTS_REFRESH_FAILURES
        .with_label_values(&[network, reason])
        .inc();
}

/// The `not_after` the served relay weights block of `network` names (0: none served).
pub fn record_relay_weights_not_after(network: &str, not_after: u64) {
    OHTTP_RELAY_WEIGHTS_NOT_AFTER
        .with_label_values(&[network])
        .set(i64::try_from(not_after).unwrap_or(i64::MAX));
}

/// The state of the relay weights block file of `network`: `served`, `absent` or `invalid`.
pub fn record_relay_weights(network: &str, state: &str) {
    for each in ["served", "absent", "invalid"] {
        OHTTP_RELAY_WEIGHTS_BLOCK
            .with_label_values(&[network, each])
            .set(i64::from(each == state));
    }
}

/// The refresh failure series of `network`'s version 2 object file at 0.
pub fn init_relay_weights_v2_refresh_failures(network: &str) {
    for reason in ["unreadable", "timeout", "stalled"] {
        OHTTP_RELAY_WEIGHTS_V2_REFRESH_FAILURES
            .with_label_values(&[network, reason])
            .inc_by(0);
    }
}

/// A refresh of `network`'s version 2 object file that kept the previous state.
pub fn record_relay_weights_v2_refresh_failure(network: &str, reason: &str) {
    OHTTP_RELAY_WEIGHTS_V2_REFRESH_FAILURES
        .with_label_values(&[network, reason])
        .inc();
}

/// The state of `network`'s version 2 object file (`served`, `absent` or `invalid`) and the
/// `not_after` of the object read (0: none).
pub fn record_relay_weights_v2(network: &str, state: &str, not_after: u64) {
    for each in ["served", "absent", "invalid"] {
        OHTTP_RELAY_WEIGHTS_V2_OBJECT
            .with_label_values(&[network, each])
            .set(i64::from(each == state));
    }
    OHTTP_RELAY_WEIGHTS_V2_NOT_AFTER
        .with_label_values(&[network])
        .set(i64::try_from(not_after).unwrap_or(i64::MAX));
}

/// The `seq` of the object in `network`'s version 2 envelope served now (0: none).
pub fn set_envelope_v2_relay_weights_seq(network: &str, seq: u64) {
    OHTTP_ENVELOPE_V2_RELAY_WEIGHTS_SEQ
        .with_label_values(&[network])
        .set(i64::try_from(seq).unwrap_or(i64::MAX));
}

pub fn record_replay_peers_configured(network: &str, n: usize) {
    OHTTP_REPLAY_PEERS_CONFIGURED
        .with_label_values(&[network])
        .set(n as i64);
}

pub fn record_replay_standby_stores_configured(network: &str, n: usize) {
    OHTTP_REPLAY_STANDBY_STORES_CONFIGURED
        .with_label_values(&[network])
        .set(n as i64);
}

pub fn record_replay_standby_connected(network: &str, peer: usize, connected: bool) {
    OHTTP_REPLAY_STANDBY_CONNECTED
        .with_label_values(&[network, &peer.to_string()])
        .set(if connected { 1 } else { 0 });
}

pub fn record_replay_peer_connected(network: &str, peer: usize, connected: bool) {
    OHTTP_REPLAY_PEER_CONNECTED
        .with_label_values(&[network, &peer.to_string()])
        .set(if connected { 1 } else { 0 });
}

/// `peer` is the position in REPLAY_PEER_URLS (URLs carry credentials, so they are never a
/// label); `result`: fresh | replay | replay_async | error | timeout | disconnected.
pub fn record_replay_peer(network: &str, peer: usize, result: &str) {
    OHTTP_REPLAY_PEER_TOTAL
        .with_label_values(&[network, &peer.to_string(), result, request_kem()])
        .inc();
}

pub const REPLAY_MODE_LABELS: &[&str] = &["sync", "async-reads", "async-reads-strict", "failover"];

/// `ohttp_replay_mode_effective{mode}`: 1 for `label`, 0 for every other mode label.
pub fn record_replay_mode_effective(network: &str, label: &str) {
    for m in REPLAY_MODE_LABELS {
        OHTTP_REPLAY_MODE_EFFECTIVE
            .with_label_values(&[network, m])
            .set(if *m == label { 1 } else { 0 });
    }
}

pub fn record_replay_mode_switch(network: &str, to: &str, reason: &str) {
    OHTTP_REPLAY_MODE_SWITCHES_TOTAL
        .with_label_values(&[network, to, reason])
        .inc();
}

pub fn observe_replay_replication_lag(network: &str, peer: usize, secs: f64) {
    OHTTP_REPLAY_REPLICATION_LAG_SECONDS
        .with_label_values(&[network, &peer.to_string()])
        .observe(secs);
}

pub fn record_replay_async_queue_depth(network: &str, peer: usize, depth: usize) {
    OHTTP_REPLAY_ASYNC_QUEUE_DEPTH
        .with_label_values(&[network, &peer.to_string()])
        .set(depth as i64);
}

/// `reason`: overflow | expired.
pub fn record_replay_async_dropped(network: &str, peer: usize, reason: &str) {
    OHTTP_REPLAY_ASYNC_DROPPED_TOTAL
        .with_label_values(&[network, &peer.to_string(), reason])
        .inc();
}

/// Current value of `ohttp_cache_requests_total` for one network, rpc and result, every suite
/// (tests).
#[cfg(test)]
pub(crate) fn cache_request_count(network: &str, rpc: &str, result: &str) -> u64 {
    counter_sum(
        &OHTTP_CACHE_REQUESTS_TOTAL,
        &[("network", network), ("rpc", rpc), ("result", result)],
    )
}

/// Current value of `ohttp_final_tx_hints_total` for one series (tests).
#[cfg(test)]
pub(crate) fn final_tx_hints_count(network: &str, side: &str, result: &str) -> u64 {
    OHTTP_FINAL_TX_HINTS_TOTAL
        .with_label_values(&[network, side, result])
        .get()
}

/// Current value of `ohttp_permanent_tx_listing_total` for one series (tests).
#[cfg(test)]
pub(crate) fn permanent_tx_listing_count(network: &str, result: &str) -> u64 {
    OHTTP_PERMANENT_TX_LISTING_TOTAL
        .with_label_values(&[network, result])
        .get()
}

/// Current value of `ohttp_replay_async_dropped_total` for one series (tests).
#[cfg(test)]
pub(crate) fn replay_async_dropped_count(network: &str, peer: usize, reason: &str) -> u64 {
    OHTTP_REPLAY_ASYNC_DROPPED_TOTAL
        .with_label_values(&[network, &peer.to_string(), reason])
        .get()
}

pub fn record_replay_replication_healthy(network: &str, peer: usize, healthy: bool) {
    OHTTP_REPLAY_REPLICATION_HEALTHY
        .with_label_values(&[network, &peer.to_string()])
        .set(if healthy { 1 } else { 0 });
}

pub fn record_replay_peer_consecutive_failures(network: &str, peer: usize, count: usize) {
    OHTTP_REPLAY_PEER_CONSECUTIVE_FAILURES
        .with_label_values(&[network, &peer.to_string()])
        .set(count as i64);
}

/// `result`: fresh | missing | malformed | stale.
pub fn record_freshness(network: &str, result: &str) {
    OHTTP_FRESHNESS_TOTAL
        .with_label_values(&[network, result, request_kem()])
        .inc();
}

pub fn observe_replay_local_aof(network: &str, ok: bool, elapsed: std::time::Duration) {
    let kem = request_kem();
    OHTTP_REPLAY_LOCAL_AOF_TOTAL
        .with_label_values(&[network, if ok { "ok" } else { "failed" }, kem])
        .inc();
    OHTTP_REPLAY_LOCAL_AOF_SECONDS
        .with_label_values(&[network, kem])
        .observe(elapsed.as_secs_f64());
}

pub fn observe_replay_write_wait(network: &str, ok: bool, elapsed: std::time::Duration) {
    let kem = request_kem();
    OHTTP_REPLAY_WRITE_WAIT_TOTAL
        .with_label_values(&[network, if ok { "ok" } else { "failed" }, kem])
        .inc();
    OHTTP_REPLAY_WRITE_WAIT_SECONDS
        .with_label_values(&[network, kem])
        .observe(elapsed.as_secs_f64());
}

/// `class`: read | write.
pub fn record_replay_class(network: &str, class: &str) {
    OHTTP_REPLAY_CLASS_TOTAL
        .with_label_values(&[network, class, request_kem()])
        .inc();
}

/// The verdict of the public `/healthz` route for a load-balancer monitor: 200 only while this
/// origin can actually answer OHTTP requests, which needs replay protection (else every request
/// is a 503) and lightwalletd (else every uncached RPC is a 502). Replay protection is the
/// security Redis, or, while that does not answer, the peer stores that decide in its place
/// (`via_fallback`, `ohttp_replay_serving_via_fallback`). Pure so that it is testable.
pub fn healthz_ok(
    security_redis_ok: bool,
    via_fallback: bool,
    lwd_ok: bool,
    lwd_errors_ok: bool,
) -> bool {
    (security_redis_ok || via_fallback) && lwd_ok && lwd_errors_ok
}

/// When the outcome of recent lightwalletd calls fails `/healthz` (`HEALTHZ_LWD_ERROR_RATIO`,
/// `HEALTHZ_LWD_ERROR_WINDOW_SECS`, `HEALTHZ_LWD_MIN_ERRORS`): over the last `window`, at least
/// `min_errors` calls failed and failed calls are at least `ratio` of all calls. A call failed
/// when it got no response head after its retry (connect error, transport error, deadline);
/// gRPC errors that lightwalletd answers do not count.
///
/// `ohttp_lwd_reachable` only follows the chain follower's probe, so a lightwalletd that answers
/// some connections and not others (one of several instances unreachable from here) kept
/// `/healthz` up while a share of the calls failed; this sends a load balancer to another origin
/// in that case. `ratio` 0 turns it off.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LwdErrorPolicy {
    pub ratio: f64,
    pub window: std::time::Duration,
    pub min_errors: u64,
}

pub const DEFAULT_HEALTHZ_LWD_ERROR_RATIO: f64 = 0.2;
pub const DEFAULT_HEALTHZ_LWD_ERROR_WINDOW_SECS: u64 = 30;
pub const DEFAULT_HEALTHZ_LWD_MIN_ERRORS: u64 = 5;

impl Default for LwdErrorPolicy {
    fn default() -> Self {
        Self {
            ratio: DEFAULT_HEALTHZ_LWD_ERROR_RATIO,
            window: std::time::Duration::from_secs(DEFAULT_HEALTHZ_LWD_ERROR_WINDOW_SECS),
            min_errors: DEFAULT_HEALTHZ_LWD_MIN_ERRORS,
        }
    }
}

impl LwdErrorPolicy {
    pub fn parse(
        ratio: Option<&str>,
        window_secs: Option<&str>,
        min_errors: Option<&str>,
    ) -> anyhow::Result<Self> {
        fn set(v: Option<&str>) -> Option<&str> {
            v.map(str::trim).filter(|v| !v.is_empty())
        }
        let ratio = match set(ratio) {
            None => DEFAULT_HEALTHZ_LWD_ERROR_RATIO,
            Some(v) => match v.parse::<f64>() {
                Ok(r) if (0.0..=1.0).contains(&r) => r,
                _ => anyhow::bail!("HEALTHZ_LWD_ERROR_RATIO must be between 0 and 1, got '{v}'"),
            },
        };
        let window = match set(window_secs) {
            None => DEFAULT_HEALTHZ_LWD_ERROR_WINDOW_SECS,
            Some(v) => match v.parse::<u64>() {
                Ok(n) if (1..=600).contains(&n) => n,
                _ => anyhow::bail!(
                    "HEALTHZ_LWD_ERROR_WINDOW_SECS must be an integer from 1 to 600, got '{v}'"
                ),
            },
        };
        let min_errors = match set(min_errors) {
            None => DEFAULT_HEALTHZ_LWD_MIN_ERRORS,
            Some(v) => match v.parse::<u64>() {
                Ok(n) if n > 0 => n,
                _ => anyhow::bail!("HEALTHZ_LWD_MIN_ERRORS must be a positive integer, got '{v}'"),
            },
        };
        Ok(Self {
            ratio,
            window: std::time::Duration::from_secs(window),
            min_errors,
        })
    }

    pub fn from_env() -> anyhow::Result<Self> {
        Self::parse(
            crate::config_source::var("HEALTHZ_LWD_ERROR_RATIO")
                .ok()
                .as_deref(),
            crate::config_source::var("HEALTHZ_LWD_ERROR_WINDOW_SECS")
                .ok()
                .as_deref(),
            crate::config_source::var("HEALTHZ_LWD_MIN_ERRORS")
                .ok()
                .as_deref(),
        )
    }

    /// The verdict for `ok` and `failed` calls in the window (pure, for tests).
    pub fn healthy(&self, ok: u64, failed: u64) -> bool {
        if self.ratio <= 0.0 || failed < self.min_errors {
            return true;
        }
        (failed as f64) / ((ok + failed) as f64) < self.ratio
    }
}

static LWD_ERROR_POLICY: std::sync::OnceLock<LwdErrorPolicy> = std::sync::OnceLock::new();

/// Set once at startup (main); later calls are ignored (the defaults apply without it).
pub fn init_lwd_error_policy(p: LwdErrorPolicy) {
    let _ = LWD_ERROR_POLICY.set(p);
}

fn lwd_error_policy() -> LwdErrorPolicy {
    LWD_ERROR_POLICY.get().copied().unwrap_or_default()
}

/// Per-second counts of lightwalletd call outcomes, the last 600 s at most.
#[derive(Default)]
pub struct CallWindow {
    /// (second, ok, failed), oldest first.
    buckets: std::collections::VecDeque<(u64, u64, u64)>,
}

impl CallWindow {
    pub fn record(&mut self, now_sec: u64, ok: bool) {
        match self.buckets.back_mut() {
            Some((sec, o, f)) if *sec == now_sec => {
                if ok {
                    *o += 1
                } else {
                    *f += 1
                }
            }
            _ => self
                .buckets
                .push_back((now_sec, u64::from(ok), u64::from(!ok))),
        }
        while self
            .buckets
            .front()
            .is_some_and(|(sec, _, _)| now_sec.saturating_sub(*sec) >= 600)
        {
            self.buckets.pop_front();
        }
    }

    /// (ok, failed) over the `window_secs` seconds up to `now_sec`.
    pub fn totals(&self, now_sec: u64, window_secs: u64) -> (u64, u64) {
        self.buckets
            .iter()
            .filter(|(sec, _, _)| now_sec.saturating_sub(*sec) < window_secs)
            .fold((0, 0), |(o, f), (_, bo, bf)| (o + bo, f + bf))
    }
}

static LWD_CALLS: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, CallWindow>>,
> = std::sync::LazyLock::new(Default::default);
static LWD_CALLS_EPOCH: std::sync::LazyLock<std::time::Instant> =
    std::sync::LazyLock::new(std::time::Instant::now);

fn lwd_calls_now() -> u64 {
    LWD_CALLS_EPOCH.elapsed().as_secs()
}

/// The outcome of one call to the own lightwalletd, after its retry (lwd_endpoints::request).
pub fn record_lwd_call(network: &str, ok: bool) {
    let now = lwd_calls_now();
    LWD_CALLS
        .lock()
        .entry(network.to_string())
        .or_default()
        .record(now, ok);
}

/// Whether recent lightwalletd calls allow `/healthz` to be healthy ([`LwdErrorPolicy`]);
/// sets `ohttp_healthz_lwd_error_ratio`.
pub fn lwd_errors_ok(network: &str) -> bool {
    let policy = lwd_error_policy();
    let (ok, failed) = LWD_CALLS.lock().get(network).map_or((0, 0), |w| {
        w.totals(lwd_calls_now(), policy.window.as_secs())
    });
    let ratio = if failed < policy.min_errors {
        -1.0
    } else {
        failed as f64 / (ok + failed) as f64
    };
    OHTTP_HEALTHZ_LWD_ERROR_RATIO
        .with_label_values(&[network])
        .set(ratio);
    policy.healthy(ok, failed)
}

/// `reason`: error (`timeout` is no longer produced).
pub fn record_lwd_read_retry(network: &str, reason: &str) {
    OHTTP_LWD_READ_RETRIES_TOTAL
        .with_label_values(&[network, reason, request_kem()])
        .inc();
}

lazy_static::lazy_static! {
    // Its own block: the main one is at the macro recursion limit.
    static ref OHTTP_STORE_RECONNECT_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_store_reconnect_total", "Store connection failover signals and replacements, by store and reason: READONLY, MOVED, UNBLOCKED, LOADING, MASTERDOWN, ERR (WAIT refused on a replica), role (ROLE is not master), timeout, error (broken connection), short_ack (write-back: no replica acknowledgement for ~10 s); replaced = a new connection is in use"),
        &["network", "store", "reason"]
    )
    .unwrap();
    static ref OHTTP_STORE_NO_TLS_PROVIDER_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_store_no_tls_provider_total", "rediss:// stores that cannot be reached because the process has no default TLS provider (a fault of the process, never of the store), by store: replay_peer / replay_standby once per such URL when the peers are built, cache once per connection attempt"),
        &["network", "store"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_WRITE_FALLBACK_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_write_fallback_total", "WRITE replay nonces decided at a second store (write_fallback.rs). path: short_ack (the local replica acknowledgement was short, e.g. a resync after a failover of the local store), local_unavailable (the local store gave no verdict, REPLAY_UNAVAILABLE_FALLBACK), hub_short_ack / hub_unavailable (the same for the hub of an async-reads origin), window / hub_window (the check of every WRITE at the fallback store, inside the window after startup or a disruption), check / hub_check (the same check outside the window), peer_tolerated (a peer that gave no verdict was tolerated: REPLAY_PEER_FAIL_CLOSED=0 in sync mode, REPLAY_PEER_FAIL_CLOSED_WRITES=0). result: accepted (the WRITE runs), replay (a store held the nonce: refused), unavailable (a store did not answer: the fallbacks fail closed, the checks keep the first verdict of a route on REPLAY_ONE_SIDED_WRITE_ROUTES), unacknowledged (the store's own replicas did not confirm: fail-closed), overflow (write-back queue full: fail-closed), one_sided_refused (only one store took the nonce and the route is not on REPLAY_ONE_SIDED_WRITE_ROUTES: fail-closed); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "path", "result", "kem"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_WRITE_BACK_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_write_back_total", "Nonces of WRITEs admitted through the peer stores, rewritten to the local security store: written (acknowledged by its replicas) or expired (TTL over before that)"),
        &["network", "result"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_WRITE_BACK_PENDING: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_write_back_pending", "Nonces of WRITEs admitted through the peer stores still waiting for the local replicas"),
        &["network"]
    )
    .unwrap();
}

lazy_static::lazy_static! {
    static ref OHTTP_REPLAY_READ_FALLBACK_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_read_fallback_total", "READ replay nonces decided at the peer stores because the local store gave no verdict (REPLAY_UNAVAILABLE_FALLBACK). result: accepted | replay | unavailable (fail-closed); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "result", "kem"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_UNAVAILABLE_FALLBACK: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_unavailable_fallback", "1 when REPLAY_UNAVAILABLE_FALLBACK is in effect on this gateway; target: local (the local store's verdict), standby (the hub's verdict, confirmed at the standby stores) or local_replicas (the hub's verdict, confirmed by the local replicas)"),
        &["network", "target"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_FALLBACK_CHECK: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_fallback_check", "1 when every WRITE this gateway admits is also checked at a fallback store synchronously (write_fallback.rs); REPLAY_UNAVAILABLE_FALLBACK is safe only while every gateway of the network with peers reports 1"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_SERVING_VIA_FALLBACK: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_serving_via_fallback", "1 while the security Redis does not answer and this gateway keeps serving (and /healthz healthy) because its requests are decided at the peer stores (REPLAY_UNAVAILABLE_FALLBACK, every peer answering)"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_LOCAL_FALLBACK: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_local_fallback", "1 when a request the security Redis gives no verdict on is decided at the peer stores instead of failing closed (REPLAY_UNAVAILABLE_FALLBACK; failover mode, or async-reads whose own store is the fallback store)"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_CHAIN_TIP_AGE_SECONDS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_chain_tip_age_seconds", "Seconds since the chain follower's leader last moved the stored tip, as this process sees it (-1 = unknown); on a follower at least as long as it has read the same stored record"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_CHAIN_TIP_TIME_AHEAD_SECONDS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_chain_tip_time_ahead_seconds", "Seconds the stored tip_at was ahead of this process's clock at its last read as a chain follower or at a takeover (0 = not ahead, or no tip_at): a discrepancy between the stored time and this clock (a writer clock ahead, this clock behind, or a clock step)"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_CHAIN_STALE_LEADER_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chain_stale_leader_total", "Times this process found the stored tip older than CHAIN_TIP_STALE_SECS while its own lightwalletd was ahead. action: local_tip (served its own lightwalletd's tip), takeover (took the leader lock)"),
        &["network", "action"]
    )
    .unwrap();
    static ref OHTTP_PERMANENT_STORE_REPLICA: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_permanent_store_replica", "1 while the permanent tier store is a read-only replica: its writes are skipped"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_PERMANENT_WRITES_SKIPPED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_permanent_writes_skipped_total", "Permanent tier writes not sent because the store is a read-only replica"),
        &["network", "op"]
    )
    .unwrap();
    static ref OHTTP_LWD_TIMEOUTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_timeouts_total", "lightwalletd call attempts ended by a per-class deadline (a read retried on another attempt counts each attempt). class: unary | stream | send (SendTransaction); phase: head (no response head in time), body (the call's overall deadline), gap (stream: no frame in time); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "class", "phase", "kem"]
    )
    .unwrap();
    static ref OHTTP_LWD_READ_RETRIES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_read_retries_total", "Idempotent lightwalletd calls sent a second time (to another instance when LWD_ENDPOINTS has one) because the first attempt failed before its response head. reason: error (transport error); timeout is no longer produced (reads without a head in time are hedged, see ohttp_lwd_hedges_total); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "reason", "kem"]
    )
    .unwrap();
    static ref OHTTP_HEALTHZ_LWD_ERROR_RATIO: prometheus::GaugeVec = prometheus::GaugeVec::new(
        Opts::new("ohttp_healthz_lwd_error_ratio", "Share of calls to lightwalletd that failed (no answer after the retry) in the /healthz error window, at the last /healthz; -1 below HEALTHZ_LWD_MIN_ERRORS failures"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_LWD_POOL_RESETS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_pool_resets_total", "Times the pooled lightwalletd client (LWD_CONNECTION_POOL=1) was replaced after a call ran into its deadline, so that new calls open new connections; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();
}

/// `result`: accepted | replay | unavailable.
pub fn record_replay_read_fallback(network: &str, result: &str) {
    OHTTP_REPLAY_READ_FALLBACK_TOTAL
        .with_label_values(&[network, result, request_kem()])
        .inc();
}

/// The unavailable fallback's target on this gateway (None = off).
pub fn record_replay_unavailable_fallback(network: &str, target: Option<&str>) {
    for t in ["local", "standby", "local_replicas"] {
        OHTTP_REPLAY_UNAVAILABLE_FALLBACK
            .with_label_values(&[network, t])
            .set(i64::from(target == Some(t)));
    }
}

pub fn record_replay_local_fallback(network: &str, on: bool) {
    OHTTP_REPLAY_LOCAL_FALLBACK
        .with_label_values(&[network])
        .set(i64::from(on));
}

pub fn record_replay_serving_via_fallback(network: &str, on: bool) {
    OHTTP_REPLAY_SERVING_VIA_FALLBACK
        .with_label_values(&[network])
        .set(i64::from(on));
}

/// Whether the last housekeeping round found the security Redis unreachable and the peer
/// stores able to decide this gateway's requests (`ResponseCache::serves_without_local_store`).
pub fn is_replay_serving_via_fallback(network: &str) -> bool {
    OHTTP_REPLAY_SERVING_VIA_FALLBACK
        .with_label_values(&[network])
        .get()
        == 1
}

pub fn record_replay_fallback_check(network: &str, on: bool) {
    OHTTP_REPLAY_FALLBACK_CHECK
        .with_label_values(&[network])
        .set(i64::from(on));
}

/// `age`: None = no advance time stored (an older leader, or no tip yet).
pub fn record_chain_tip_age(network: &str, age: Option<std::time::Duration>) {
    OHTTP_CHAIN_TIP_AGE_SECONDS
        .with_label_values(&[network])
        .set(age.map_or(-1, |a| a.as_secs() as i64));
}

/// How far the stored `tip_at` was ahead of this process's clock at its last read as a
/// follower or at a takeover (zero when it was not, or without a `tip_at`).
pub fn record_chain_tip_time_ahead(network: &str, ahead: std::time::Duration) {
    OHTTP_CHAIN_TIP_TIME_AHEAD_SECONDS
        .with_label_values(&[network])
        .set(ahead.as_secs() as i64);
}

#[cfg(test)]
pub(crate) fn chain_tip_time_ahead(network: &str) -> i64 {
    OHTTP_CHAIN_TIP_TIME_AHEAD_SECONDS
        .with_label_values(&[network])
        .get()
}

/// `action`: local_tip | takeover.
pub fn record_chain_stale_leader(network: &str, action: &str) {
    OHTTP_CHAIN_STALE_LEADER_TOTAL
        .with_label_values(&[network, action])
        .inc();
}

pub fn record_permanent_replica(network: &str, replica: bool) {
    OHTTP_PERMANENT_STORE_REPLICA
        .with_label_values(&[network])
        .set(i64::from(replica));
}

/// `op`: set | mset | del.
pub fn record_permanent_write_skipped(network: &str, op: &str) {
    OHTTP_PERMANENT_WRITES_SKIPPED_TOTAL
        .with_label_values(&[network, op])
        .inc();
}

/// `class`: unary | stream | send; `phase`: head | body | gap.
pub fn record_lwd_timeout(network: &str, class: &str, phase: &str) {
    OHTTP_LWD_TIMEOUTS_TOTAL
        .with_label_values(&[network, class, phase, request_kem()])
        .inc();
}

lazy_static::lazy_static! {
    static ref OHTTP_LWD_UTXO_SPLIT_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_utxo_split_total", "GetAddressUtxos and GetAddressUtxosStream reads of more distinct addresses than lwd_utxo_split_addresses (utxo_split), by outcome: split (answered from chunks run at once), chunk_error (a chunk failed: the request failed with the first failed chunk's answer), and sent unsplit: chunk_unanswered (an instance did not answer a chunk, a transport error, or the lightwalletd concurrency limit refused one), unsplit_max_entries (maxEntries other than 0), unsplit_addresses (more addresses than 64 chunks), unsplit_body (a body that does not encode back to the same bytes), no_permit (fewer than two chunk permits free), tip_unknown (no chosen instance answered its tip), tip_moved (an instance answered another tip after the chunks, or none, or an output is above it), unmergeable (outputs of different transactions at one height in different chunks, or an answer the merge cannot read), oversize (the chunk answers went over 8 MiB, or a unary answer over 10000 outputs); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "rpc", "outcome", "kem"]
    )
    .unwrap();
}

lazy_static::lazy_static! {
    static ref OHTTP_LWD_HEDGES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_hedges_total", "Hedged lightwalletd reads (lwd_endpoints): event started (a read without a head after LWD_HEDGE_DELAY_MS was sent to another instance as well), won (the hedge's head came first), no_permit (no hedge: LWD_HEDGE_MAX_INFLIGHT hedges in flight), rate_limited (no hedge: six or more hedges in the last minute already, and one more would exceed one in ten of its hedgeable reads), loser_skipped (an instance lost its second or a later hedge in a row and is skipped for a while), loser_detached (the attempt that lost the race runs to its end in a task of its own, its answer discarded), loser_cancelled (the attempt that lost the race was cancelled: as many detached ones as LWD_HEDGE_MAX_INFLIGHT were running), loser_expired (a detached one was cut by its head deadline or by the bound on reading its body), below_ignored (the hedge of a read of a height only the first attempt's instance is known to have, sent to an instance within LWD_TIP_READ_SLACK_BLOCKS below it, answered an error head while the first attempt still ran: ignored, the call waits for the first attempt); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh; loser_expired, recorded by the detached losing attempt, is always -)"),
        &["network", "event", "kem"]
    )
    .unwrap();
}

lazy_static::lazy_static! {
    static ref OHTTP_LWD_TIP_PICKS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_tip_picks_total", "Instances of LWD_ENDPOINTS chosen by their known tips (LWD_TIP_AWARE). attempt: first, hedge, retry. choice: at_height (among the instances known to have the height the read names; for GetLightdInfo and GetLatestTreeState, the chain follower's tip height, else above it), highest (among those with the highest known tip: a read of the tip, also to those at most LWD_TIP_READ_SLACK_BLOCKS below it, the hedge or retry of a read that names no height, a read of a height none of the instances it can go to is known to have, or the hedge of a read of one answer of a height only the first attempt's instance is known to have, to one at most LWD_TIP_READ_SLACK_BLOCKS below that height), none_at_height (attempt hedge only: not hedged, the first attempt is at an instance known to have the height, whose latest poll did not fail, and no other one is known to have it or, for a read of one answer, to be within LWD_TIP_READ_SLACK_BLOCKS below it). Choices the tips did not take part in (no known tip, the first attempt of a read that needs no height, a single candidate, every candidate qualifies) are not counted; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "attempt", "choice", "kem"]
    )
    .unwrap();
    static ref OHTTP_LWD_TIP_POLLS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_tip_polls_total", "GetLatestBlock tip polls of the LWD_ENDPOINTS instances (LWD_TIP_POLL_MS), per address and round. result: ok (the instance's tip was recorded), failed (no answer in time, an error, or an answer without a height: the instance keeps its last known tip until that is older than three poll intervals, at least 5 s, and then has no known tip)"),
        &["network", "result"]
    )
    .unwrap();
    static ref OHTTP_LWD_TIP_LEARNED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_tip_learned_total", "Answers of an LWD_ENDPOINTS instance (LWD_TIP_AWARE) that raised its known tip between tip polls: a GetLatestBlock answer or a block of GetBlock or GetBlockRange (the chain follower's fetches included) at a height above the tip its last poll, not yet aged out, found; counted when the answer has been read; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (the chain follower's fetches, a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();
    static ref OHTTP_LWD_BACKEND_TIP_LAG_BLOCKS: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_lwd_backend_tip_lag_blocks", "Blocks each LWD_ENDPOINTS instance's known tip is behind the highest known tip, after the last tip poll; -1 while its tip is not known (no answer yet, or none for three poll intervals, at least 5 s). position: the instance's index in the sorted list of resolved addresses (never the address itself). Not set while the name resolves to a single address"),
        &["network", "position"]
    )
    .unwrap();
}

/// `attempt`: first | hedge | retry; `choice`: at_height | highest | none_at_height.
pub fn record_lwd_tip_pick(network: &str, attempt: &str, choice: &str) {
    OHTTP_LWD_TIP_PICKS_TOTAL
        .with_label_values(&[network, attempt, choice, request_kem()])
        .inc();
}

#[cfg(test)]
pub fn lwd_tip_picks(network: &str, attempt: &str, choice: &str) -> u64 {
    counter_sum(
        &OHTTP_LWD_TIP_PICKS_TOTAL,
        &[
            ("network", network),
            ("attempt", attempt),
            ("choice", choice),
        ],
    )
}

/// An answer raised an instance's known tip (`lwd_endpoints::TipWitness`).
pub fn record_lwd_tip_learned(network: &str) {
    OHTTP_LWD_TIP_LEARNED_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

#[cfg(test)]
pub fn lwd_tip_learned(network: &str) -> u64 {
    counter_sum(&OHTTP_LWD_TIP_LEARNED_TOTAL, &[("network", network)])
}

/// `result`: ok | failed.
pub fn record_lwd_tip_poll(network: &str, result: &str) {
    OHTTP_LWD_TIP_POLLS_TOTAL
        .with_label_values(&[network, result])
        .inc();
}

#[cfg(test)]
pub fn lwd_tip_polls(network: &str, result: &str) -> u64 {
    OHTTP_LWD_TIP_POLLS_TOTAL
        .with_label_values(&[network, result])
        .get()
}

/// The lag of each instance, by position (`-1`: unknown), set in place; positions beyond `lags`
/// of an earlier, longer list are removed.
pub fn set_lwd_backend_tip_lag(network: &str, lags: &[i64]) {
    let mut positions = LWD_TIP_LAG_POSITIONS.lock();
    for (position, lag) in lags.iter().enumerate() {
        OHTTP_LWD_BACKEND_TIP_LAG_BLOCKS
            .with_label_values(&[network, &position.to_string()])
            .set(*lag);
    }
    let before = positions
        .insert(network.to_string(), lags.len())
        .unwrap_or(0);
    for position in lags.len()..before {
        let _ =
            OHTTP_LWD_BACKEND_TIP_LAG_BLOCKS.remove_label_values(&[network, &position.to_string()]);
    }
}

/// The number of positions set per network in `ohttp_lwd_backend_tip_lag_blocks`.
static LWD_TIP_LAG_POSITIONS: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, usize>>,
> = std::sync::LazyLock::new(Default::default);

/// Remove every position of `network` from `ohttp_lwd_backend_tip_lag_blocks`.
pub fn clear_lwd_backend_tip_lag(network: &str) {
    set_lwd_backend_tip_lag(network, &[]);
}

#[cfg(test)]
pub fn lwd_backend_tip_lag(network: &str, position: usize) -> Option<i64> {
    use prometheus::core::Collector;
    OHTTP_LWD_BACKEND_TIP_LAG_BLOCKS
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .find(|m| {
            let labels = m.get_label();
            labels
                .iter()
                .any(|l| l.name() == "network" && l.value() == network)
                && labels
                    .iter()
                    .any(|l| l.name() == "position" && l.value() == position.to_string())
        })
        .map(|m| m.get_gauge().get_value() as i64)
}

lazy_static::lazy_static! {
    static ref OHTTP_LWD_UNSENT_RETRIES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_unsent_retries_total", "Calls sent a second time, on a new connection, because the first connection ended before the request was written to it (the HTTP client returned the request unsent). call: send (SendTransaction), other (any other call that has no read retry). Reads of the gateway's own lightwalletd retried for the same reason count in ohttp_lwd_read_retries_total; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "call", "kem"]
    )
    .unwrap();
    static ref OHTTP_CHAIN_TIP_AT_REWRITES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chain_tip_at_rewrites_total", "Times this process, as chain leader, replaced a stored tip_at that was ahead of its clock by the tip's time on its clock, with a confirmation (a tip it took over, or its own after its clock stepped back)"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_CHAIN_TIP_STAMP_LOST_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_chain_tip_stamp_lost_total", "Stored tip records whose tip_stamp key was gone on a read while the tip and tip_at it had vouched for were still stored (counted when the loss is first read, again if the stamp came back and was lost again): the earlier verdict is kept"),
        &["network"]
    )
    .unwrap();
}

/// `call`: send | other.
pub fn record_lwd_unsent_retry(network: &str, call: &str) {
    OHTTP_LWD_UNSENT_RETRIES_TOTAL
        .with_label_values(&[network, call, request_kem()])
        .inc();
}

#[cfg(test)]
pub fn lwd_unsent_retries(network: &str, call: &str) -> u64 {
    counter_sum(
        &OHTTP_LWD_UNSENT_RETRIES_TOTAL,
        &[("network", network), ("call", call)],
    )
}

pub fn record_chain_tip_at_rewrite(network: &str) {
    OHTTP_CHAIN_TIP_AT_REWRITES_TOTAL
        .with_label_values(&[network])
        .inc();
}

#[cfg(test)]
pub(crate) fn chain_tip_at_rewrites(network: &str) -> u64 {
    OHTTP_CHAIN_TIP_AT_REWRITES_TOTAL
        .with_label_values(&[network])
        .get()
}

pub fn record_chain_tip_stamp_lost(network: &str) {
    OHTTP_CHAIN_TIP_STAMP_LOST_TOTAL
        .with_label_values(&[network])
        .inc();
}

#[cfg(test)]
pub(crate) fn chain_tip_stamp_lost(network: &str) -> u64 {
    OHTTP_CHAIN_TIP_STAMP_LOST_TOTAL
        .with_label_values(&[network])
        .get()
}

lazy_static::lazy_static! {
    static ref OHTTP_LWD_MEMPOOL_NO_HEAD_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_lwd_mempool_no_head_total", "GetMempoolStream calls to lightwalletd that got no response head within their deadline and were ended cleanly (an empty mempool, or an instance that does not answer); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "kem"]
    )
    .unwrap();
}

lazy_static::lazy_static! {
    static ref OHTTP_CACHE_TIP_MISMATCH_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_cache_tip_mismatch_total", "Tip-scoped answers not at the tip of their key: phase store (a GetLightdInfo or GetLatestTreeState answer that names another position: not cached), store_behind (an answer without a chain position from an instance whose known tip is below the tip of its key: not cached; for GetSubtreeRoots also an end of the per-entry list not remembered), lookup (a stored entry deleted and fetched again; the request counts as a miss in ohttp_cache_requests_total); kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request (a cache fill, which runs detached even for one request, a background prefetch or refresh)"),
        &["network", "rpc", "phase", "kem"]
    )
    .unwrap();
}

/// `phase`: store | store_behind | lookup.
pub fn record_cache_tip_mismatch(network: &str, rpc: &str, phase: &str) {
    OHTTP_CACHE_TIP_MISMATCH_TOTAL
        .with_label_values(&[network, rpc, phase, request_kem()])
        .inc();
}

#[cfg(test)]
pub fn cache_tip_mismatches(network: &str, rpc: &str, phase: &str) -> u64 {
    counter_sum(
        &OHTTP_CACHE_TIP_MISMATCH_TOTAL,
        &[("network", network), ("rpc", rpc), ("phase", phase)],
    )
}

pub fn record_lwd_mempool_no_head(network: &str) {
    OHTTP_LWD_MEMPOOL_NO_HEAD_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

#[cfg(test)]
pub fn lwd_mempool_no_head(network: &str) -> u64 {
    counter_sum(&OHTTP_LWD_MEMPOOL_NO_HEAD_TOTAL, &[("network", network)])
}

/// `event`: started | won | no_permit | rate_limited | loser_skipped | loser_detached |
/// loser_cancelled | loser_expired.
pub fn record_lwd_hedge(network: &str, event: &str) {
    OHTTP_LWD_HEDGES_TOTAL
        .with_label_values(&[network, event, request_kem()])
        .inc();
}

#[cfg(test)]
pub fn lwd_timeouts(network: &str, class: &str, phase: &str) -> u64 {
    counter_sum(
        &OHTTP_LWD_TIMEOUTS_TOTAL,
        &[("network", network), ("class", class), ("phase", phase)],
    )
}

/// (ok, failed) calls to the own lightwalletd recorded for `network` in the last minute.
#[cfg(test)]
pub fn lwd_call_totals(network: &str) -> (u64, u64) {
    LWD_CALLS
        .lock()
        .get(network)
        .map_or((0, 0), |w| w.totals(lwd_calls_now(), 60))
}

#[cfg(test)]
pub fn lwd_hedges(network: &str, event: &str) -> u64 {
    counter_sum(
        &OHTTP_LWD_HEDGES_TOTAL,
        &[("network", network), ("event", event)],
    )
}

pub fn record_lwd_pool_reset(network: &str) {
    OHTTP_LWD_POOL_RESETS_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

/// `path`: short_ack | local_unavailable | hub_short_ack | hub_unavailable | window | check |
/// hub_window | hub_check | peer_tolerated; `result`: accepted | replay | unavailable |
/// unacknowledged | overflow | one_sided_refused.
pub fn record_replay_write_fallback(network: &str, path: &str, result: &str) {
    OHTTP_REPLAY_WRITE_FALLBACK_TOTAL
        .with_label_values(&[network, path, result, request_kem()])
        .inc();
}

/// `result`: written | expired.
pub fn record_replay_write_back(network: &str, result: &str, n: u64) {
    OHTTP_REPLAY_WRITE_BACK_TOTAL
        .with_label_values(&[network, result])
        .inc_by(n);
}

pub fn record_replay_write_back_pending(network: &str, n: usize) {
    OHTTP_REPLAY_WRITE_BACK_PENDING
        .with_label_values(&[network])
        .set(n as i64);
}

/// A `rediss://` store that cannot be reached because the process has no default TLS provider
/// (`store_conn::is_no_tls_provider`). `store`: replay_peer | replay_standby (once per such URL
/// when the peers are built) | cache (once per connection attempt).
pub fn record_store_no_tls_provider(network: &str, store: &str) {
    OHTTP_STORE_NO_TLS_PROVIDER_TOTAL
        .with_label_values(&[network, store])
        .inc();
}

/// `store`: security | write_wait | write_back | local_aof | pinned | permanent (no URLs: they carry
/// credentials).
pub fn record_store_reconnect(network: &str, store: &str, reason: &str) {
    OHTTP_STORE_RECONNECT_TOTAL
        .with_label_values(&[network, store, reason])
        .inc();
}

pub fn record_cache_redis_timeout(network: &str, operation: &str) {
    OHTTP_REDIS_OP_TIMEOUT_TOTAL
        .with_label_values(&[network, operation, request_kem()])
        .inc();
}

pub fn record_response_truncated(network: &str) {
    OHTTP_RESPONSE_TRUNCATED_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

pub fn record_chunk_sent(network: &str, kind: &str) {
    OHTTP_CHUNKS_SENT_TOTAL
        .with_label_values(&[network, kind, request_kem()])
        .inc();
}

pub fn record_block_cache_hits(network: &str, n: u64) {
    OHTTP_BLOCK_CACHE_HITS_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc_by(n);
}

pub fn record_block_cache_misses(network: &str, n: u64) {
    OHTTP_BLOCK_CACHE_MISSES_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc_by(n);
}

pub fn record_upstream_blocks(network: &str, n: u64) {
    OHTTP_UPSTREAM_BLOCKS_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc_by(n);
}

pub fn record_singleflight_join(network: &str, rpc: &str) {
    OHTTP_SINGLEFLIGHT_JOINS_TOTAL
        .with_label_values(&[network, rpc, request_kem()])
        .inc();
}

pub fn record_upstream_call(network: &str, rpc: &str) {
    OHTTP_UPSTREAM_CALLS_TOTAL
        .with_label_values(&[network, rpc, request_kem()])
        .inc();
}

/// `n` calls sent to lightwalletd for `rpc` besides the one already counted (the chunks of a
/// split read, `utxo_split`, and its tip checks).
pub fn record_upstream_calls(network: &str, rpc: &str, n: usize) {
    if n > 0 {
        OHTTP_UPSTREAM_CALLS_TOTAL
            .with_label_values(&[network, rpc, request_kem()])
            .inc_by(n as u64);
    }
}

/// A many-address UTXO read and what the split did with it (`ohttp_lwd_utxo_split_total`).
pub fn record_lwd_utxo_split(network: &str, rpc: &str, outcome: &str) {
    OHTTP_LWD_UTXO_SPLIT_TOTAL
        .with_label_values(&[network, rpc, outcome, request_kem()])
        .inc();
}

/// For tests: `ohttp_lwd_utxo_split_total` of one outcome.
#[cfg(test)]
pub fn lwd_utxo_split_count(network: &str, rpc: &str, outcome: &str) -> u64 {
    counter_sum(
        &OHTTP_LWD_UTXO_SPLIT_TOTAL,
        &[("network", network), ("rpc", rpc), ("outcome", outcome)],
    )
}

pub fn record_block_cache_stale(network: &str) {
    OHTTP_BLOCK_CACHE_STALE_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

pub fn record_block_cache_unvalidated(network: &str) {
    OHTTP_BLOCK_CACHE_UNVALIDATED_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

pub fn record_local_cache(network: &str, hit: bool) {
    OHTTP_LOCAL_CACHE_TOTAL
        .with_label_values(&[network, if hit { "hit" } else { "miss" }, request_kem()])
        .inc();
}

pub fn record_local_cache_oversized(network: &str) {
    OHTTP_LOCAL_CACHE_TOTAL
        .with_label_values(&[network, "oversized", request_kem()])
        .inc();
}

pub fn record_permanent_connected(network: &str, connected: bool) {
    OHTTP_PERMANENT_STORE_CONNECTED
        .with_label_values(&[network])
        .set(if connected { 1 } else { 0 });
}

/// `result`: hit | miss | stored | promoted | backfilled.
pub fn record_block_permanent(network: &str, result: &str, n: u64) {
    OHTTP_BLOCK_PERMANENT_TOTAL
        .with_label_values(&[network, result])
        .inc_by(n);
}

pub fn record_chain_leader(network: &str, leader: bool) {
    OHTTP_CHAIN_LEADER
        .with_label_values(&[network])
        .set(if leader { 1 } else { 0 });
}

pub fn record_chain_reorg_unlinked(network: &str) {
    OHTTP_CHAIN_REORG_UNLINKED_TOTAL
        .with_label_values(&[network])
        .inc();
}

/// The value of `ohttp_chain_reorg_unlinked_total` (tests).
#[cfg(test)]
pub fn chain_reorg_unlinked_count(network: &str) -> u64 {
    OHTTP_CHAIN_REORG_UNLINKED_TOTAL
        .with_label_values(&[network])
        .get()
}

pub fn record_chain_reorg(network: &str, depth: u64) {
    OHTTP_CHAIN_REORGS_TOTAL.with_label_values(&[network]).inc();
    OHTTP_CHAIN_REORG_DEPTH.observe(depth as f64);
}

pub fn record_mempool_subscribers(network: &str, delta: i64) {
    OHTTP_MEMPOOL_SUBSCRIBERS
        .with_label_values(&[network])
        .add(delta);
}

pub fn record_mempool_upstream_ended(network: &str, reason: &str) {
    OHTTP_MEMPOOL_UPSTREAM_STREAMS_TOTAL
        .with_label_values(&[network, reason])
        .inc();
}

pub fn record_block_cache_continuity_mismatch(network: &str) {
    OHTTP_BLOCK_CACHE_CONTINUITY_MISMATCH_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

/// `tier`: permanent | cache | index | pinned; `action`: removed | kept | unconfirmed.
pub fn record_stale_final(network: &str, tier: &str, action: &str, n: u64) {
    if n > 0 {
        OHTTP_BLOCK_CACHE_STALE_FINAL_TOTAL
            .with_label_values(&[network, tier, action])
            .inc_by(n);
    }
}

/// The value of `ohttp_block_cache_stale_final_total` (tests).
#[cfg(test)]
pub fn stale_final_count(network: &str, tier: &str, action: &str) -> u64 {
    OHTTP_BLOCK_CACHE_STALE_FINAL_TOTAL
        .with_label_values(&[network, tier, action])
        .get()
}

/// The value of `ohttp_chain_deep_reorgs_total` (tests).
#[cfg(test)]
pub fn deep_reorg_count(network: &str) -> u64 {
    OHTTP_CHAIN_DEEP_REORGS_TOTAL
        .with_label_values(&[network])
        .get()
}

/// The value of `ohttp_redis_op_timeout_total` (tests).
#[cfg(test)]
pub fn redis_op_timeout_count(network: &str, operation: &str) -> u64 {
    counter_sum(
        &OHTTP_REDIS_OP_TIMEOUT_TOTAL,
        &[("network", network), ("operation", operation)],
    )
}

/// The value of `ohttp_final_repair_total` (tests).
#[cfg(test)]
pub fn final_repair_count(network: &str, trigger: &str, result: &str) -> u64 {
    OHTTP_FINAL_REPAIR_TOTAL
        .with_label_values(&[network, trigger, result])
        .get()
}

pub fn record_final_repair(network: &str, trigger: &str, result: &str) {
    OHTTP_FINAL_REPAIR_TOTAL
        .with_label_values(&[network, trigger, result])
        .inc();
}

/// The instance count of the repair's last check (None: unknown).
pub fn set_final_repair_instances(network: &str, instances: Option<usize>) {
    OHTTP_FINAL_REPAIR_INSTANCES
        .with_label_values(&[network])
        .set(instances.map_or(-1, |n| n as i64));
}

/// How the instance at `address` answered the last confirmation that asked it.
pub fn set_final_repair_instance(network: &str, address: &str, disagreed: bool, unanswered: bool) {
    OHTTP_FINAL_REPAIR_INSTANCE_DISAGREED
        .with_label_values(&[network, address])
        .set(disagreed as i64);
    OHTTP_FINAL_REPAIR_INSTANCE_UNANSWERED
        .with_label_values(&[network, address])
        .set(unanswered as i64);
}

/// An address no longer asked: its gauges go.
pub fn remove_final_repair_instance(network: &str, address: &str) {
    let _ = OHTTP_FINAL_REPAIR_INSTANCE_DISAGREED.remove_label_values(&[network, address]);
    let _ = OHTTP_FINAL_REPAIR_INSTANCE_UNANSWERED.remove_label_values(&[network, address]);
}

/// The disagreement gauge of `address` (tests).
#[cfg(test)]
pub fn final_repair_instance_disagreed(network: &str, address: &str) -> i64 {
    OHTTP_FINAL_REPAIR_INSTANCE_DISAGREED
        .with_label_values(&[network, address])
        .get()
}

pub fn record_deep_reorg(network: &str) {
    OHTTP_CHAIN_DEEP_REORGS_TOTAL
        .with_label_values(&[network])
        .inc();
}

pub fn record_final_suspect(network: &str) {
    OHTTP_BLOCK_CACHE_FINAL_SUSPECTS_TOTAL
        .with_label_values(&[network, request_kem()])
        .inc();
}

/// The value of `ohttp_local_cache_flushes_total` (tests).
#[cfg(test)]
pub fn local_cache_flush_count(network: &str) -> u64 {
    OHTTP_LOCAL_CACHE_FLUSHES_TOTAL
        .with_label_values(&[network])
        .get()
}

/// The value of `ohttp_chain_reorgs_total` (tests).
#[cfg(test)]
pub fn chain_reorg_count(network: &str) -> u64 {
    OHTTP_CHAIN_REORGS_TOTAL.with_label_values(&[network]).get()
}

/// Whether the per-instance gauges carry `address` (tests).
#[cfg(test)]
pub fn final_repair_instance_labelled(network: &str, address: &str) -> bool {
    use prometheus::core::Collector;
    OHTTP_FINAL_REPAIR_INSTANCE_DISAGREED
        .collect()
        .iter()
        .flat_map(|f| f.get_metric().iter())
        .any(|m| {
            let labels = m.get_label();
            labels
                .iter()
                .any(|l| l.name() == "network" && l.value() == network)
                && labels
                    .iter()
                    .any(|l| l.name() == "address" && l.value() == address)
        })
}

/// The unanswered gauge of `address` (tests).
#[cfg(test)]
pub fn final_repair_instance_unanswered(network: &str, address: &str) -> i64 {
    OHTTP_FINAL_REPAIR_INSTANCE_UNANSWERED
        .with_label_values(&[network, address])
        .get()
}

pub fn record_local_cache_flush(network: &str) {
    OHTTP_LOCAL_CACHE_FLUSHES_TOTAL
        .with_label_values(&[network])
        .inc();
}

pub fn record_third_party_cache(network: &str, authority: &str, result: &str) {
    OHTTP_THIRD_PARTY_CACHE_TOTAL
        .with_label_values(&[network, authority, result, request_kem()])
        .inc();
}

/// Hosts a dynamic host source serves, and hosts it lists that something else serves.
pub fn record_dynamic_hosts(network: &str, source: &str, served: usize, shadowed: usize) {
    OHTTP_DYNAMIC_HOSTS
        .with_label_values(&[network, source])
        .set(served as i64);
    OHTTP_DYNAMIC_HOSTS_SHADOWED
        .with_label_values(&[network, source])
        .set(shadowed as i64);
}

/// Of a source's last accepted document: new hosts held back, entries refused.
pub fn record_dynamic_hosts_document(network: &str, source: &str, held: usize, rejected: usize) {
    OHTTP_DYNAMIC_HOSTS_HELD
        .with_label_values(&[network, source])
        .set(held as i64);
    OHTTP_DYNAMIC_HOSTS_REJECTED
        .with_label_values(&[network, source])
        .set(rejected as i64);
}

/// One refresh of a dynamic host source (`dynamic_hosts::RefreshResult::as_str`).
pub fn record_dynamic_hosts_refresh(network: &str, source: &str, result: &str) {
    OHTTP_DYNAMIC_HOSTS_REFRESH_TOTAL
        .with_label_values(&[network, source, result])
        .inc();
}

/// A source's document was accepted now.
pub fn record_dynamic_hosts_success(network: &str, source: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    OHTTP_DYNAMIC_HOSTS_LAST_SUCCESS
        .with_label_values(&[network, source])
        .set(now);
}

/// The post-quantum probe result of a served dynamic host (`None`: unknown, -1).
pub fn record_dynamic_host_pq(network: &str, source: &str, host: &str, pq: Option<bool>) {
    OHTTP_DYNAMIC_HOST_PQ
        .with_label_values(&[network, source, host])
        .set(pq.map_or(-1, i64::from));
}

/// A source's served hosts by post-quantum probe result.
pub fn record_dynamic_hosts_pq(
    network: &str,
    source: &str,
    pq: i64,
    classic: i64,
    unknown: i64,
    unknown_stale: i64,
) {
    for (state, n) in [("pq", pq), ("classic", classic), ("unknown", unknown)] {
        OHTTP_DYNAMIC_HOSTS_PQ
            .with_label_values(&[network, source, state])
            .set(n);
    }
    OHTTP_DYNAMIC_HOSTS_PQ_UNKNOWN_STALE
        .with_label_values(&[network, source])
        .set(unknown_stale);
}

#[cfg(test)]
pub fn dynamic_hosts_pq_unknown_stale(network: &str, source: &str) -> i64 {
    OHTTP_DYNAMIC_HOSTS_PQ_UNKNOWN_STALE
        .with_label_values(&[network, source])
        .get()
}

#[cfg(test)]
pub fn dynamic_hosts_pq(network: &str, source: &str, state: &str) -> i64 {
    OHTTP_DYNAMIC_HOSTS_PQ
        .with_label_values(&[network, source, state])
        .get()
}

/// A host is no longer served (by `source`): its series goes.
pub fn remove_dynamic_host_pq(network: &str, source: &str, host: &str) {
    let _ = OHTTP_DYNAMIC_HOST_PQ.remove_label_values(&[network, source, host]);
}

/// One post-quantum probe of a dynamic host (`pq_tls::ProbeOutcome::as_str`).
pub fn record_dynamic_host_pq_probe(network: &str, source: &str, result: &str) {
    OHTTP_DYNAMIC_HOST_PQ_PROBES_TOTAL
        .with_label_values(&[network, source, result])
        .inc();
}

/// The `ohttp_dynamic_host_pq` series of `source` in `network`: (host, value), sorted.
#[cfg(test)]
pub fn dynamic_host_pq_series(network: &str, source: &str) -> Vec<(String, i64)> {
    use prometheus::core::Collector;
    let mut out = Vec::new();
    for family in OHTTP_DYNAMIC_HOST_PQ.collect() {
        for metric in family.get_metric() {
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|l| l.name() == name)
                    .map(|l| l.value().to_string())
                    .unwrap_or_default()
            };
            if label("network") == network && label("source") == source {
                out.push((label("host"), metric.get_gauge().get_value() as i64));
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
pub fn dynamic_host_pq_probes(network: &str, source: &str, result: &str) -> u64 {
    OHTTP_DYNAMIC_HOST_PQ_PROBES_TOTAL
        .with_label_values(&[network, source, result])
        .get()
}

#[cfg(test)]
pub fn dynamic_hosts_refreshes(network: &str, source: &str, result: &str) -> u64 {
    OHTTP_DYNAMIC_HOSTS_REFRESH_TOTAL
        .with_label_values(&[network, source, result])
        .get()
}

#[cfg(test)]
pub fn dynamic_hosts_gauges(network: &str, source: &str) -> (i64, i64, i64, i64) {
    (
        OHTTP_DYNAMIC_HOSTS
            .with_label_values(&[network, source])
            .get(),
        OHTTP_DYNAMIC_HOSTS_SHADOWED
            .with_label_values(&[network, source])
            .get(),
        OHTTP_DYNAMIC_HOSTS_HELD
            .with_label_values(&[network, source])
            .get(),
        OHTTP_DYNAMIC_HOSTS_REJECTED
            .with_label_values(&[network, source])
            .get(),
    )
}

/// One refresh of query value source `source` ended with `result`.
pub fn record_query_value_source_refresh(network: &str, source: &str, result: &str) {
    OHTTP_QUERY_VALUE_SOURCE_REFRESH_TOTAL
        .with_label_values(&[network, source, result])
        .inc();
}

/// The current list of query value source `source` has `values` values.
pub fn set_query_value_source_values(network: &str, source: &str, values: usize) {
    OHTTP_QUERY_VALUE_SOURCE_VALUES
        .with_label_values(&[network, source])
        .set(values as i64);
}

/// A query value source's task starts: its current list size, and no success yet (0), so a
/// source that never succeeds is visible.
pub fn init_query_value_source(network: &str, source: &str, values: usize) {
    set_query_value_source_values(network, source, values);
    OHTTP_QUERY_VALUE_SOURCE_LAST_SUCCESS
        .with_label_values(&[network, source])
        .set(0);
}

/// A refresh of query value source `source` was accepted now.
pub fn record_query_value_source_success(network: &str, source: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    OHTTP_QUERY_VALUE_SOURCE_LAST_SUCCESS
        .with_label_values(&[network, source])
        .set(now);
}

/// A version 2 envelope of `network` was not issued, for `reason` (`sign`, `verify`, `task`).
pub fn inc_envelope_v2_issue_failure(network: &str, reason: &str) {
    OHTTP_ENVELOPE_V2_ISSUE_FAILURES
        .with_label_values(&[network, reason])
        .inc();
}

/// Seconds since the slot start of `network`'s newest issued version 2 envelope.
pub fn set_envelope_v2_newest_age(network: &str, seconds: i64) {
    OHTTP_ENVELOPE_V2_NEWEST_AGE
        .with_label_values(&[network])
        .set(seconds);
}

/// Whether the current slot of `network` has its version 2 envelope.
pub fn set_envelope_v2_current_slot_issued(network: &str, issued: bool) {
    OHTTP_ENVELOPE_V2_CURRENT_SLOT_ISSUED
        .with_label_values(&[network])
        .set(i64::from(issued));
}

/// The version 2 envelope's generations and configurations digest of `network`.
pub fn set_envelope_v2_info(network: &str, signing: u64, keyset: u64, configs_sha256: &str) {
    OHTTP_ENVELOPE_V2_INFO.reset();
    OHTTP_ENVELOPE_V2_INFO
        .with_label_values(&[
            network,
            &signing.to_string(),
            &keyset.to_string(),
            configs_sha256,
        ])
        .set(1);
}

/// The configuration in force: `source` (`file`), the digest of its policy and the digest of
/// its tuning settings.
pub fn set_config_info(source: &str, digest: &str, tuning_digest: &str) {
    OHTTP_CONFIG_INFO.reset();
    OHTTP_CONFIG_INFO
        .with_label_values(&[source, digest, tuning_digest])
        .set(1);
}

/// `skipped` selected items of query value source `source` were not valid values.
pub fn add_query_value_source_skipped(network: &str, source: &str, skipped: u64) {
    OHTTP_QUERY_VALUE_SOURCE_SKIPPED_TOTAL
        .with_label_values(&[network, source])
        .inc_by(skipped);
}

pub fn record_third_party_limited(network: &str, authority: &str) {
    OHTTP_THIRD_PARTY_LIMITED_TOTAL
        .with_label_values(&[network, authority, request_kem()])
        .inc();
}

#[cfg(test)]
mod tests {
    /// The `kem` label of a request reaches counters recorded while its response streams,
    /// after the handler has returned; outside a request it is `-`.
    #[tokio::test]
    async fn the_kem_label_reaches_the_response_stream() {
        use futures_util::StreamExt;
        super::init_metrics();
        let net = "kem-stream-test";
        let record = || {
            super::record_request_detailed(
                "ok", "ohttp", net, "ohttp", "POST", 200, "0", "-", "lwd", "-",
            )
        };
        let stream = super::with_request_kem(async {
            super::set_request_kem("mlkem1024p384");
            super::carry_request_kem(futures_util::stream::iter(0..3).map(move |i| {
                record();
                i
            }))
        })
        .await;
        // The handler's scope has ended; the stream is polled now.
        assert_eq!(stream.collect::<Vec<_>>().await, vec![0, 1, 2]);
        record();
        let count = |kem: &str| {
            super::OHTTP_REQUESTS_TOTAL
                .with_label_values(&[
                    "ok", "ohttp", net, "ohttp", "POST", "200", "0", "-", "lwd", "-", kem, "user",
                ])
                .get()
        };
        assert_eq!(count("mlkem1024p384"), 3);
        assert_eq!(count("-"), 1);
    }

    /// A handler dropped before it finished (a client that went away) records what its drop
    /// records under the request's suite: tokio drops a scoped future inside its scope.
    #[tokio::test]
    async fn the_kem_label_reaches_the_drop_of_the_handler() {
        use futures_util::FutureExt;
        super::init_metrics();
        let net = "kem-handler-drop-test";
        struct OnDrop(&'static str);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                super::record_cache_request(self.0, "GetLightdInfo", "hit");
            }
        }
        let mut handler = Box::pin(super::with_request_kem(async {
            super::set_request_kem("mlkem1024p384");
            let _guard = OnDrop(net);
            std::future::pending::<()>().await;
        }));
        assert!((&mut handler).now_or_never().is_none());
        drop(handler);
        let count = |kem: &str| {
            super::counter_sum(
                &super::OHTTP_CACHE_REQUESTS_TOTAL,
                &[("network", net), ("kem", kem)],
            )
        };
        assert_eq!(count("mlkem1024p384"), 1);
        assert_eq!(count("-"), 0);
    }

    /// The three counters that had no labels: every suite's series is exported from the start
    /// (created by `init_metrics`), and a count goes to the request's suite.
    #[tokio::test]
    async fn the_formerly_unlabelled_counters_exist_per_suite() {
        super::init_metrics();
        let names = [
            "ohttp_lwd_errors_total",
            "ohttp_lwd_connect_retries_total",
            "ohttp_encrypt_errors_total",
        ];
        let value = |name: &str, kem: &str| -> Option<f64> {
            super::REGISTRY
                .gather()
                .iter()
                .find(|f| f.name() == name)
                .and_then(|f| {
                    f.get_metric()
                        .iter()
                        .find(|m| super::label_value(m, "kem").as_deref() == Some(kem))
                        .map(|m| m.get_counter().get_value())
                })
        };
        for name in names {
            for kem in ["x25519", "mlkem1024p384", "-"] {
                assert!(value(name, kem).is_some(), "{name} {kem}");
            }
        }
        // Shared by every test: compare before and after.
        let before: Vec<f64> = names
            .iter()
            .map(|n| value(n, "mlkem1024p384").unwrap())
            .collect();
        super::with_request_kem(async {
            super::set_request_kem("mlkem1024p384");
            super::record_lwd_error();
            super::record_lwd_connect_retry();
            super::record_encrypt_error();
        })
        .await;
        for (name, before) in names.iter().zip(before) {
            assert!(
                value(name, "mlkem1024p384").unwrap() >= before + 1.0,
                "{name}"
            );
        }
    }

    /// Only the gateway's suites become label values; anything else is `-`, also when passed to
    /// `record_send_tx_result` directly.
    #[tokio::test]
    async fn an_unknown_suite_is_labelled_dash() {
        super::init_metrics();
        let kem = super::with_request_kem(async {
            super::set_request_kem("x448");
            super::request_kem()
        })
        .await;
        assert_eq!(kem, "-");
        let net = "kem-unknown-test";
        super::record_send_tx_result(net, "relay-x", "x448", "accepted");
        assert_eq!(
            super::send_tx_results_of_kem(net, "relay-x", "-", "accepted"),
            1
        );
        assert_eq!(super::send_tx_results(net, "relay-x", "accepted"), 1);
    }

    /// A carried stream that has ended answers `None` again without polling the inner stream.
    #[tokio::test]
    async fn a_carried_stream_is_fused_once_it_ends() {
        use futures_util::StreamExt;
        // One item, then the end; polled after its end, it panics.
        let mut polls = 0;
        let inner = futures_util::stream::poll_fn(move |_| {
            polls += 1;
            match polls {
                1 => std::task::Poll::Ready(Some(1)),
                2 => std::task::Poll::Ready(None),
                _ => panic!("polled after its end"),
            }
        });
        let mut stream = Box::pin(super::carry_request_kem(inner));
        assert_eq!(stream.next().await, Some(1));
        assert_eq!(stream.next().await, None);
        assert_eq!(stream.next().await, None);
    }

    /// A response body dropped unpolled, after the handler has returned (a client that went
    /// away), records what its drop records under the request's suite.
    #[tokio::test]
    async fn the_kem_label_reaches_the_drop_of_the_response_stream() {
        super::init_metrics();
        let net = "kem-stream-drop-test";
        struct OnDrop(&'static str);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                super::record_cache_request(self.0, "GetLightdInfo", "hit");
            }
        }
        let stream = super::with_request_kem(async {
            super::set_request_kem("mlkem1024p384");
            let guard = OnDrop(net);
            super::carry_request_kem(async_stream::stream! {
                let _guard = guard;
                yield 0;
            })
        })
        .await;
        drop(stream);
        let count = |kem: &str| {
            super::counter_sum(
                &super::OHTTP_CACHE_REQUESTS_TOTAL,
                &[("network", net), ("kem", kem)],
            )
        };
        assert_eq!(count("mlkem1024p384"), 1);
        assert_eq!(count("-"), 0);
        // Polled once (an item sent, the body not ended), then dropped: the same.
        let mut stream = Box::pin(
            super::with_request_kem(async {
                super::set_request_kem("x25519");
                let guard = OnDrop(net);
                super::carry_request_kem(async_stream::stream! {
                    let _guard = guard;
                    yield 0;
                    yield 1;
                })
            })
            .await,
        );
        {
            use futures_util::StreamExt;
            assert_eq!(stream.next().await, Some(0));
        }
        drop(stream);
        assert_eq!(count("x25519"), 1);
        assert_eq!(count("-"), 0);
    }

    #[test]
    fn write_stages_are_counted_by_stage_and_result() {
        init_metrics();
        let net = "write-stage-test";
        observe_write_stage(
            net,
            WriteStage::Hub,
            "acknowledged",
            std::time::Duration::from_millis(120),
        );
        observe_write_stage(
            net,
            WriteStage::Hub,
            "acknowledged",
            std::time::Duration::from_millis(80),
        );
        observe_write_stage(
            net,
            WriteStage::Standby,
            "fresh",
            std::time::Duration::from_millis(3),
        );
        assert_eq!(write_stage_count(net, "hub", "acknowledged"), 2);
        assert_eq!(write_stage_count(net, "standby", "fresh"), 1);
        assert_eq!(write_stage_count(net, "hub", "replay"), 0);
        assert!(WRITE_STAGE_BUCKETS.windows(2).all(|w| w[0] < w[1]));
        let family = REGISTRY
            .gather()
            .into_iter()
            .find(|f| f.name() == "ohttp_write_stage_duration_seconds")
            .expect("registered");
        let mut labels: Vec<String> = family.get_metric()[0]
            .get_label()
            .iter()
            .map(|l| l.name().to_string())
            .collect();
        labels.sort();
        assert_eq!(
            labels,
            ["backend", "kem", "network", "result", "rpc", "stage"]
        );
        // The stages other than `forward` carry no backend or operation (empty labels).
        assert_eq!(
            write_stage_samples(&[
                ("network", net),
                ("stage", "hub"),
                ("backend", ""),
                ("rpc", "")
            ]),
            2
        );
        observe_forward_stage(
            net,
            "answered",
            "lwd",
            "SendTransaction",
            std::time::Duration::from_millis(90),
        );
        observe_forward_stage(
            net,
            "answered",
            "api.example.com",
            "POST /v0/quote",
            std::time::Duration::from_secs(3),
        );
        assert_eq!(write_stage_count(net, "forward", "answered"), 2);
        assert_eq!(
            write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("backend", "lwd"),
                ("rpc", "SendTransaction")
            ]),
            1
        );
        assert_eq!(
            write_stage_samples(&[
                ("network", net),
                ("stage", "forward"),
                ("backend", "api.example.com"),
                ("rpc", "POST /v0/quote")
            ]),
            1
        );
    }

    #[test]
    fn readiness_waits_60_seconds_of_lwd_failures() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        assert!(super::lwd_ready(true, None, t0));
        assert!(
            !super::lwd_ready(false, None, t0),
            "never reached: not ready"
        );
        assert!(super::lwd_ready(
            false,
            Some(t0),
            t0 + Duration::from_secs(59)
        ));
        assert!(!super::lwd_ready(
            false,
            Some(t0),
            t0 + Duration::from_secs(60)
        ));

        let net = "readiness-test";
        super::record_lwd_reachable(net, true);
        super::record_lwd_reachable(net, false);
        assert!(
            super::is_lwd_ready(net),
            "one failed check is not an outage"
        );
        super::record_lwd_reachable(net, false);
        assert!(
            super::is_lwd_ready(net),
            "the outage starts at the first failure"
        );
        super::record_lwd_reachable(net, true);
        assert!(super::is_lwd_ready(net));
    }

    use super::*;

    #[test]
    fn test_normalize_rpc_name_grpc_known() {
        assert_eq!(
            normalize_rpc_name(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange",
                "POST"
            ),
            "GetBlockRange"
        );
        assert_eq!(
            normalize_rpc_name(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
                "POST"
            ),
            "GetLatestBlock"
        );
        assert_eq!(
            normalize_rpc_name(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState",
                "POST"
            ),
            "GetTreeState"
        );
        assert_eq!(
            normalize_rpc_name(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction",
                "POST"
            ),
            "SendTransaction"
        );
        assert_eq!(
            normalize_rpc_name(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions",
                "POST"
            ),
            "GetTaddressTransactions"
        );
    }

    #[test]
    fn test_normalize_rpc_name_grpc_unknown() {
        // Unknown method → "other"
        assert_eq!(
            normalize_rpc_name(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/UnknownMethod",
                "POST"
            ),
            "other"
        );
        assert_eq!(
            normalize_rpc_name("/cash.z.wallet.sdk.rpc.CompactTxStreamer/", "POST"),
            "other"
        );
    }

    #[test]
    fn test_normalize_rpc_name_http() {
        // HTTP paths → "other" (backend dimension has the actual backend label)
        assert_eq!(normalize_rpc_name("/v0/blocks/123", "GET"), "other");
        assert_eq!(normalize_rpc_name("/v1/transactions", "POST"), "other");
        assert_eq!(normalize_rpc_name("/any/path/here", "GET"), "other");
    }

    #[test]
    fn test_normalize_rpc_name_bounded_set() {
        // Verify that 1000 unique paths produce a small bounded set of labels
        let mut labels = std::collections::HashSet::new();

        // Add all known LWD methods
        let known_methods = vec![
            "GetLatestBlock",
            "GetBlock",
            "GetBlockNullifiers",
            "GetBlockRange",
            "GetBlockRangeNullifiers",
            "GetTransaction",
            "SendTransaction",
            "GetTaddressTxids",
            "GetTaddressTransactions",
            "GetTaddressBalance",
            "GetTaddressBalanceStream",
            "GetMempoolTx",
            "GetMempoolStream",
            "GetTreeState",
            "GetLatestTreeState",
            "GetSubtreeRoots",
            "GetAddressUtxos",
            "GetAddressUtxosStream",
            "GetLightdInfo",
            "Ping",
        ];

        for method in &known_methods {
            let path = format!("/cash.z.wallet.sdk.rpc.CompactTxStreamer/{}", method);
            labels.insert(normalize_rpc_name(&path, "POST"));
        }

        // Add 1000 unknown paths (all should map to "other")
        for i in 0..1000 {
            let path = format!("/some/random/path/{}", i);
            labels.insert(normalize_rpc_name(&path, "GET"));
        }

        // Should have: 20 known methods + 1 "other" = 21 labels max
        assert!(labels.len() <= 25, "Label count: {}", labels.len());
        assert!(labels.contains("GetLatestBlock"));
        assert!(labels.contains("other"));
    }

    // Regression tests: bounded metric labels
    #[test]
    fn test_normalize_method_bounded() {
        // Standard methods
        assert_eq!(normalize_method("GET"), "GET");
        assert_eq!(normalize_method("POST"), "POST");
        assert_eq!(normalize_method("PUT"), "PUT");
        assert_eq!(normalize_method("DELETE"), "DELETE");
        assert_eq!(normalize_method("HEAD"), "HEAD");
        assert_eq!(normalize_method("OPTIONS"), "OPTIONS");

        // Case insensitive
        assert_eq!(normalize_method("get"), "GET");
        assert_eq!(normalize_method("Post"), "POST");

        // Unknown methods map to "other"
        assert_eq!(normalize_method("CUSTOM"), "other");
        assert_eq!(normalize_method("TRACE"), "other");
        assert_eq!(normalize_method("CONNECT"), "other");
        assert_eq!(normalize_method("/some/path"), "other");
    }

    #[test]
    fn test_normalize_method_cardinality() {
        // Verify 1000 unique methods produce bounded set
        let mut labels = std::collections::HashSet::new();

        // Add standard methods
        for method in &["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"] {
            labels.insert(normalize_method(method));
        }

        // Add 1000 random methods (all should map to "other")
        for i in 0..1000 {
            labels.insert(normalize_method(&format!("METHOD{}", i)));
        }

        // Should have at most 7 labels: 6 standard + "other"
        assert!(labels.len() <= 7, "Label count: {}", labels.len());
    }

    #[test]
    fn test_normalize_backend_empty_authority() {
        let gateway_hosts = vec![];
        let backends = std::collections::HashMap::new();
        assert_eq!(normalize_backend("", &gateway_hosts, &backends), "lwd");
    }

    #[test]
    fn test_normalize_backend_gateway_host() {
        let gateway_hosts = vec!["ohttp-gateway.example".to_string()];
        let backends = std::collections::HashMap::new();

        // Exact match
        assert_eq!(
            normalize_backend("ohttp-gateway.example", &gateway_hosts, &backends),
            "lwd"
        );

        // Case insensitive
        assert_eq!(
            normalize_backend("OHTTP-GATEWAY.EXAMPLE", &gateway_hosts, &backends),
            "lwd"
        );

        // With port
        assert_eq!(
            normalize_backend("ohttp-gateway.example:443", &gateway_hosts, &backends),
            "lwd"
        );
    }

    #[test]
    fn test_normalize_backend_known_alias() {
        let gateway_hosts = vec!["ohttp-gateway.example".to_string()];
        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "api1.example.com".to_string(),
            "https://prices-upstream.example".to_string(),
        );
        backends.insert(
            "api2.example.com".to_string(),
            "https://1click.backend-api.example".to_string(),
        );

        assert_eq!(
            normalize_backend("api1.example.com", &gateway_hosts, &backends),
            "api1.example.com"
        );
        assert_eq!(
            normalize_backend("api2.example.com", &gateway_hosts, &backends),
            "api2.example.com"
        );

        // Case insensitive
        assert_eq!(
            normalize_backend("API1.EXAMPLE.COM", &gateway_hosts, &backends),
            "api1.example.com"
        );

        // With port
        assert_eq!(
            normalize_backend("api1.example.com:443", &gateway_hosts, &backends),
            "api1.example.com"
        );
    }

    #[test]
    fn test_normalize_backend_unknown_authority() {
        let gateway_hosts = vec!["ohttp-gateway.example".to_string()];
        let backends = std::collections::HashMap::new();

        // Unknown authority maps to "other"
        assert_eq!(
            normalize_backend("random.example.com", &gateway_hosts, &backends),
            "other"
        );
        assert_eq!(
            normalize_backend("malicious.attacker.example", &gateway_hosts, &backends),
            "other"
        );

        // Attackers trying to create unbounded labels
        for i in 0..1000 {
            assert_eq!(
                normalize_backend(&format!("r{}.x", i), &gateway_hosts, &backends),
                "other"
            );
        }
    }

    /// (count, sum) of the histogram `name` over the series whose `network` is `net`, and
    /// whose label `label` (when given) has the value.
    fn histogram_of(name: &str, net: &str, label: Option<(&str, &str)>) -> (u64, f64) {
        REGISTRY
            .gather()
            .iter()
            .filter(|f| f.name() == name)
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| label_value(m, "network").as_deref() == Some(net))
            .filter(|m| label.is_none_or(|(k, v)| label_value(m, k).as_deref() == Some(v)))
            .fold((0, 0.0), |(c, s), m| {
                let h = m.get_histogram();
                (c + h.get_sample_count(), s + h.get_sample_sum())
            })
    }

    /// A request duration is also observed less its request's body read, once the body was read
    /// in full inside the handling of a request: not before, not outside one, never below 0, and
    /// not for a forwarded WRITE (which observes no request duration at all).
    #[tokio::test]
    async fn the_processing_duration_is_the_duration_less_the_body_read() {
        init_metrics();
        let net = "testnet-processing-duration";
        with_request_body_read(async {
            record_duration(net, "ohttp", "lwd", "GetLatestBlock", 0.4);
            set_request_body_read(std::time::Duration::from_millis(150));
            record_duration(net, "ohttp", "lwd", "GetLatestBlock", 0.2);
            record_duration(net, "ohttp", "lwd", "GetLatestBlock", 0.1);
            as_forwarded(async {
                record_duration(net, "ohttp", "lwd", "GetLatestBlock", 0.2);
            })
            .await;
        })
        .await;
        record_duration(net, "ohttp", "lwd", "GetLatestBlock", 0.3);
        set_request_body_read(std::time::Duration::from_millis(100));
        record_duration(net, "ohttp", "lwd", "GetLatestBlock", 0.3);

        let (count, sum) = histogram_of("ohttp_request_duration_seconds", net, None);
        assert_eq!(count, 5);
        assert!((sum - 1.3).abs() < 1e-9, "{sum}");
        // 0.2 - 0.15, and 0.1 - 0.15 counted as 0.
        let (count, sum) = histogram_of("ohttp_request_processing_duration_seconds", net, None);
        assert_eq!(count, 2);
        assert!((sum - 0.05).abs() < 1e-9, "{sum}");
        // The same labels as the request duration.
        assert_eq!(
            histogram_of(
                "ohttp_request_processing_duration_seconds",
                net,
                Some(("rpc", "GetLatestBlock"))
            )
            .0,
            2
        );
    }

    /// A body read is observed by relay under the suite of the request being handled when it is
    /// observed: `-` before decapsulation and outside a request.
    #[tokio::test]
    async fn a_body_read_is_observed_by_relay_and_suite() {
        init_metrics();
        let net = "testnet-body-read";
        let read = std::time::Duration::from_millis(40);
        observe_body_read(net, "relay-a", read);
        with_request_kem(async {
            observe_body_read(net, "relay-a", read);
            set_request_kem("mlkem1024p384");
            observe_body_read(net, "relay-b", read);
        })
        .await;
        let name = "ohttp_request_body_read_duration_seconds";
        assert_eq!(histogram_of(name, net, None).0, 3);
        assert_eq!(histogram_of(name, net, Some(("kem", "-"))).0, 2);
        assert_eq!(histogram_of(name, net, Some(("relay", "relay-a"))).0, 2);
        let (count, sum) = histogram_of(name, net, Some(("kem", "mlkem1024p384")));
        assert_eq!(count, 1);
        assert!((sum - 0.04).abs() < 1e-9, "{sum}");
        assert_eq!(
            histogram_of(name, net, Some(("relay", "relay-b"))).0,
            1,
            "the suite's observation is the second relay's"
        );
    }

    #[test]
    fn test_record_duration_with_rpc_label() {
        init_metrics();
        // Record durations with different RPC methods
        record_duration("testnet", "ohttp", "lwd", "GetLatestBlock", 0.15);
        record_duration("testnet", "ohttp", "lwd", "SendTransaction", 0.25);
        record_duration("testnet", "ohttp", "lwd", "GetBlockRange", 0.10);
        record_duration("testnet", "ohttp", "lwd", "other", 0.05);

        let families = REGISTRY.gather();
        let histogram = families
            .iter()
            .find(|f| f.name() == "ohttp_request_duration_seconds")
            .expect("histogram not registered");

        let metrics: Vec<_> = histogram
            .get_metric()
            .iter()
            .filter(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "network" && l.value() == "testnet")
            })
            .collect();

        // Verify we have series for each RPC method
        let rpc_values: std::collections::HashSet<_> = metrics
            .iter()
            .filter_map(|m| {
                m.get_label()
                    .iter()
                    .find(|l| l.name() == "rpc")
                    .map(|l| l.value())
            })
            .collect();

        assert!(rpc_values.contains("GetLatestBlock"));
        assert!(rpc_values.contains("SendTransaction"));
        assert!(rpc_values.contains("GetBlockRange"));
        assert!(rpc_values.contains("other"));

        // Verify counts match observations
        for m in &metrics {
            let rpc = m
                .get_label()
                .iter()
                .find(|l| l.name() == "rpc")
                .map(|l| l.value())
                .unwrap();
            let count = m.get_histogram().get_sample_count();
            assert_eq!(count, 1, "Expected 1 sample for rpc={}", rpc);
        }
    }

    #[test]
    fn duration_histograms_use_the_fine_buckets_and_keep_the_old_bounds() {
        init_metrics();
        // A network label of its own: the registry is shared with the other tests.
        record_duration("buckets-test", "ohttp", "lwd", "SendTransaction", 0.4);
        OHTTP_UPSTREAM_REQUEST_DURATION_SECONDS
            .with_label_values(&["buckets-test", "lwd", "SendTransaction", "-"])
            .observe(0.4);

        let families = REGISTRY.gather();
        for name in [
            "ohttp_request_duration_seconds",
            "ohttp_upstream_request_duration_seconds",
        ] {
            let family = families
                .iter()
                .find(|f| f.name() == name)
                .unwrap_or_else(|| panic!("{name} not registered"));
            let bounds: Vec<f64> = family.get_metric()[0]
                .get_histogram()
                .get_bucket()
                .iter()
                .map(|b| b.upper_bound())
                .collect();
            assert_eq!(bounds, DURATION_BUCKETS.to_vec(), "{name}");
            for old in [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0] {
                assert!(bounds.contains(&old), "{name} lost the bound {old}");
            }
        }
        assert!(DURATION_BUCKETS.windows(2).all(|w| w[0] < w[1]));

        // 0.4 s falls between 0.35 and 0.5, not into a 0.25..0.5 bucket.
        let family = families
            .iter()
            .find(|f| f.name() == "ohttp_request_duration_seconds")
            .unwrap();
        let m = family
            .get_metric()
            .iter()
            .find(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "rpc" && l.value() == "SendTransaction")
                    && m.get_label()
                        .iter()
                        .any(|l| l.name() == "network" && l.value() == "buckets-test")
            })
            .unwrap();
        let at = |le: f64| {
            m.get_histogram()
                .get_bucket()
                .iter()
                .find(|b| b.upper_bound() == le)
                .unwrap()
                .cumulative_count()
        };
        assert!(at(0.5) > at(0.35));
    }

    #[tokio::test]
    async fn traced_durations_go_into_both_histograms_untraced_only_into_the_main_one() {
        init_metrics();
        // Network labels of their own: the registry is shared with the other tests.
        with_request_kem(async {
            set_request_synthetic();
            record_duration("traced", "ohttp", "lwd", "GetLatestBlock", 0.2);
        })
        .await;
        with_request_kem(async {
            record_duration("untraced", "ohttp", "lwd", "GetLatestBlock", 0.2);
        })
        .await;

        let families = REGISTRY.gather();
        let series = |name: &str, network: &str| {
            families
                .iter()
                .find(|f| f.name() == name)
                .unwrap_or_else(|| panic!("{name} not registered"))
                .get_metric()
                .iter()
                .find(|m| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == "network" && l.value() == network)
                })
                .map(|m| {
                    let labels: Vec<(String, String)> = m
                        .get_label()
                        .iter()
                        .map(|l| (l.name().to_string(), l.value().to_string()))
                        .collect();
                    let buckets: Vec<(f64, u64)> = m
                        .get_histogram()
                        .get_bucket()
                        .iter()
                        .map(|b| (b.upper_bound(), b.cumulative_count()))
                        .collect();
                    (labels, buckets, m.get_histogram().get_sample_count())
                })
        };

        let mut main = series("ohttp_request_duration_seconds", "traced").unwrap();
        let traced = series("ohttp_traced_request_duration_seconds", "traced").unwrap();
        // The main histogram has `traffic` in addition, `synthetic` for a traced request.
        let at = main.0.iter().position(|(k, _)| k == "traffic").unwrap();
        assert_eq!(main.0.remove(at).1, "synthetic");
        assert_eq!(main, traced, "same labels, buckets and counts");
        assert_eq!(traced.2, 1);
        let bounds: Vec<f64> = traced.1.iter().map(|b| b.0).collect();
        assert_eq!(bounds, DURATION_BUCKETS.to_vec());

        assert_eq!(
            series("ohttp_request_duration_seconds", "untraced")
                .unwrap()
                .2,
            1
        );
        assert!(series("ohttp_traced_request_duration_seconds", "untraced").is_none());
    }

    /// Every per-request counter and histogram recorded while a request is handled carries the
    /// suite of its key; recorded outside a request (a background task), `-`.
    #[tokio::test]
    async fn per_request_metrics_carry_the_kem_label() {
        init_metrics();
        let net = "per-request-kem-test";
        let record = || {
            record_upstream_request(net, "lwd", "GetLightdInfo", 200, "0", 0.01);
            record_upstream_error(net, "lwd", "request_failed");
            record_cache_request(net, "GetLightdInfo", "hit");
            record_third_party_cache(net, "kem.example", "hit");
            record_third_party_limited(net, "kem.example");
            record_policy_denied("kem-alias.example");
            record_integration_denied("kem-integration", "policy");
            record_integration_sign_failure("kem-integration");
            record_write_forward(net, "answered");
            observe_write_stage(
                net,
                WriteStage::Local,
                "new",
                std::time::Duration::from_millis(1),
            );
            observe_forward_stage(
                net,
                "answered",
                "lwd",
                "SendTransaction",
                std::time::Duration::from_millis(1),
            );
            record_lwd_shed(net, "heavy");
            record_lwd_permit_wait(net, "general", 0.01);
            record_replay_rejected_sealed(net);
            record_freshness(net, "fresh");
            record_replay_class(net, "write");
            record_response_truncated(net);
            record_chunk_sent(net, "full");
            record_send_tx_result(net, "relay-a", request_kem(), "accepted");
            record_duration(net, "ohttp", "lwd", "SendTransaction", 0.01);
            record_hub_check_path(net, "main");
            observe_replay_write_wait(net, true, std::time::Duration::from_millis(1));
            observe_replay_local_aof(net, true, std::time::Duration::from_millis(1));
            record_singleflight_join(net, "GetLightdInfo");
            record_local_cache(net, true);
            record_cache_tip_mismatch(net, "GetLightdInfo", "lookup");
            record_replay_peer(net, 0, "fresh");
            record_replay_write_fallback(net, "hub_check", "accepted");
            record_replay_read_fallback(net, "accepted");
            record_replay_wait_saturated(net, "local");
            record_cache_redis_timeout(net, "get");
            record_lwd_timeout(net, "unary", "head");
            record_lwd_unsent_retry(net, "send");
            record_lwd_read_retry(net, "error");
            record_lwd_hedge(net, "started");
            record_lwd_utxo_split(net, "GetAddressUtxos", "split");
            record_upstream_call(net, "GetLightdInfo");
            record_block_cache_hits(net, 1);
            record_block_cache_misses(net, 1);
            record_upstream_blocks(net, 1);
            record_lwd_tip_pick(net, "first", "at_height");
            record_lwd_mempool_no_head(net);
            record_lwd_pool_reset(net);
            record_block_cache_stale(net);
            record_block_cache_unvalidated(net);
            record_block_cache_continuity_mismatch(net);
            record_lwd_tip_learned(net);
            record_final_suspect(net);
        };
        for kem in ["x25519", "mlkem1024p384"] {
            with_request_kem(async {
                set_request_kem(kem);
                record();
            })
            .await;
        }
        record();
        // (name, labels identifying this test's series)
        let cases: [(&str, (&str, &str)); 51] = [
            ("ohttp_upstream_requests_total", ("network", net)),
            ("ohttp_upstream_request_duration_seconds", ("network", net)),
            ("ohttp_upstream_errors_total", ("network", net)),
            ("ohttp_cache_requests_total", ("network", net)),
            ("ohttp_third_party_cache_total", ("network", net)),
            ("ohttp_third_party_limited_total", ("network", net)),
            ("ohttp_policy_denied_total", ("alias", "kem-alias.example")),
            (
                "ohttp_integration_denied_total",
                ("integration", "kem-integration"),
            ),
            (
                "ohttp_integration_sign_failures_total",
                ("integration", "kem-integration"),
            ),
            ("ohttp_write_forward_total", ("network", net)),
            ("ohttp_write_stage_duration_seconds", ("network", net)),
            ("ohttp_lwd_shed_total", ("network", net)),
            ("ohttp_lwd_permit_waited_total", ("network", net)),
            ("ohttp_lwd_permit_wait_seconds", ("network", net)),
            ("ohttp_replay_rejected_total", ("network", net)),
            ("ohttp_freshness_total", ("network", net)),
            ("ohttp_replay_class_total", ("network", net)),
            ("ohttp_response_truncated_total", ("network", net)),
            ("ohttp_chunks_sent_total", ("network", net)),
            ("ohttp_replay_hub_check_total", ("network", net)),
            ("ohttp_replay_write_wait_total", ("network", net)),
            ("ohttp_replay_write_wait_seconds", ("network", net)),
            ("ohttp_replay_local_aof_total", ("network", net)),
            ("ohttp_replay_local_aof_seconds", ("network", net)),
            ("ohttp_singleflight_joins_total", ("network", net)),
            ("ohttp_local_cache_total", ("network", net)),
            ("ohttp_cache_tip_mismatch_total", ("network", net)),
            ("ohttp_send_tx_results_total", ("network", net)),
            ("ohttp_request_duration_seconds", ("network", net)),
            ("ohttp_replay_peer_total", ("network", net)),
            ("ohttp_replay_write_fallback_total", ("network", net)),
            ("ohttp_replay_read_fallback_total", ("network", net)),
            ("ohttp_replay_wait_saturated_total", ("network", net)),
            ("ohttp_redis_op_timeout_total", ("network", net)),
            ("ohttp_lwd_timeouts_total", ("network", net)),
            ("ohttp_lwd_unsent_retries_total", ("network", net)),
            ("ohttp_lwd_read_retries_total", ("network", net)),
            ("ohttp_lwd_hedges_total", ("network", net)),
            ("ohttp_lwd_utxo_split_total", ("network", net)),
            ("ohttp_upstream_calls_total", ("network", net)),
            ("ohttp_block_cache_hits_total", ("network", net)),
            ("ohttp_block_cache_misses_total", ("network", net)),
            ("ohttp_upstream_blocks_total", ("network", net)),
            ("ohttp_lwd_tip_picks_total", ("network", net)),
            ("ohttp_lwd_mempool_no_head_total", ("network", net)),
            ("ohttp_lwd_pool_resets_total", ("network", net)),
            ("ohttp_block_cache_stale_total", ("network", net)),
            ("ohttp_block_cache_unvalidated_total", ("network", net)),
            (
                "ohttp_block_cache_continuity_mismatch_total",
                ("network", net),
            ),
            ("ohttp_lwd_tip_learned_total", ("network", net)),
            ("ohttp_block_cache_final_suspects_total", ("network", net)),
        ];
        let families = REGISTRY.gather();
        for (name, (label, value)) in cases {
            let family = families
                .iter()
                .find(|f| f.name() == name)
                .unwrap_or_else(|| panic!("{name} not registered"));
            let histogram = family.get_field_type() == prometheus::proto::MetricType::HISTOGRAM;
            let count = |kem: &str| -> u64 {
                family
                    .get_metric()
                    .iter()
                    .filter(|m| {
                        label_value(m, label).as_deref() == Some(value)
                            && label_value(m, "kem").as_deref() == Some(kem)
                    })
                    .map(|m| {
                        if histogram {
                            m.get_histogram().get_sample_count()
                        } else {
                            m.get_counter().get_value() as u64
                        }
                    })
                    .sum()
            };
            // The write stage histogram: two observations (local, forward) per request.
            let per = if name == "ohttp_write_stage_duration_seconds" {
                2
            } else {
                1
            };
            for kem in ["x25519", "mlkem1024p384", "-"] {
                assert_eq!(count(kem), per, "{name} {kem}");
            }
            // Bounded: these three values and nothing else.
            assert_eq!(
                family
                    .get_metric()
                    .iter()
                    .filter(|m| label_value(m, label).as_deref() == Some(value))
                    .filter_map(|m| label_value(m, "kem"))
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                3,
                "{name}"
            );
            assert!(
                family
                    .get_metric()
                    .iter()
                    .filter(|m| label_value(m, label).as_deref() == Some(value))
                    .all(|m| matches!(
                        label_value(m, "kem").as_deref(),
                        Some("x25519" | "mlkem1024p384" | "-")
                    )),
                "{name}"
            );
        }
    }

    /// The traffic class of a request: `user` unless it was marked synthetic, also outside a
    /// request, and carried with the suite into a response stream polled after the handler.
    #[tokio::test]
    async fn the_traffic_class_is_carried_like_the_suite() {
        use futures_util::StreamExt;
        init_metrics();
        let net = "traffic-carry-test";
        let record = || {
            record_request_detailed(
                "ok", "ohttp", net, "ohttp", "POST", 200, "0", "-", "lwd", "-",
            )
        };
        assert_eq!(request_traffic(), "user");
        let stream = with_request_kem(async {
            assert_eq!(request_traffic(), "user");
            set_request_kem("x25519");
            set_request_synthetic();
            assert_eq!((request_kem(), request_traffic()), ("x25519", "synthetic"));
            record();
            carry_request_kem(futures_util::stream::iter([0]).map(move |i| {
                record();
                i
            }))
        })
        .await;
        assert_eq!(request_traffic(), "user");
        assert_eq!(stream.collect::<Vec<_>>().await, vec![0]);
        record();
        let count = |kem: &str, traffic: &str| {
            OHTTP_REQUESTS_TOTAL
                .with_label_values(&[
                    "ok", "ohttp", net, "ohttp", "POST", "200", "0", "-", "lwd", "-", kem, traffic,
                ])
                .get()
        };
        assert_eq!(count("x25519", "synthetic"), 2);
        assert_eq!(count("-", "user"), 1);
        assert_eq!(count("x25519", "user") + count("-", "synthetic"), 0);
    }

    /// A request duration carries the suite of the request's key, in both histograms; outside a
    /// request (or before decapsulation) it is `-`.
    #[tokio::test]
    async fn request_durations_carry_the_kem_label() {
        init_metrics();
        let net = "duration-kem-test";
        for kem in ["x25519", "mlkem1024p384"] {
            with_request_kem(async {
                set_request_kem(kem);
                set_request_synthetic();
                record_duration(net, "ohttp", "lwd", "SendTransaction", 0.2);
            })
            .await;
        }
        record_duration(net, "ohttp", "lwd", "SendTransaction", 0.2);
        let families = REGISTRY.gather();
        for (name, expected) in [
            (
                "ohttp_request_duration_seconds",
                vec!["-", "mlkem1024p384", "x25519"],
            ),
            (
                "ohttp_traced_request_duration_seconds",
                vec!["mlkem1024p384", "x25519"],
            ),
        ] {
            let mut kems: Vec<String> = families
                .iter()
                .find(|f| f.name() == name)
                .unwrap_or_else(|| panic!("{name} not registered"))
                .get_metric()
                .iter()
                .filter(|m| label_value(m, "network").as_deref() == Some(net))
                .inspect(|m| {
                    assert_eq!(label_value(m, "rpc").as_deref(), Some("SendTransaction"));
                    assert_eq!(m.get_histogram().get_sample_count(), 1, "{name}");
                })
                .filter_map(|m| label_value(m, "kem"))
                .collect();
            kems.sort();
            assert_eq!(kems, expected, "{name}");
        }
    }

    #[test]
    fn test_normalize_backend_cardinality() {
        let gateway_hosts = vec!["ohttp-gateway.example".to_string()];
        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "api1.example.com".to_string(),
            "https://prices-upstream.example".to_string(),
        );
        backends.insert(
            "api2.example.com".to_string(),
            "https://1click.backend-api.example".to_string(),
        );

        let mut labels = std::collections::HashSet::new();

        // LWD variants
        labels.insert(normalize_backend("", &gateway_hosts, &backends));
        labels.insert(normalize_backend(
            "ohttp-gateway.example",
            &gateway_hosts,
            &backends,
        ));
        labels.insert(normalize_backend(
            "ohttp-gateway.example:443",
            &gateway_hosts,
            &backends,
        ));

        // Known aliases
        labels.insert(normalize_backend(
            "api1.example.com",
            &gateway_hosts,
            &backends,
        ));
        labels.insert(normalize_backend(
            "api2.example.com",
            &gateway_hosts,
            &backends,
        ));

        // 10000 unknown authorities (all map to "other")
        for i in 0..10000 {
            labels.insert(normalize_backend(
                &format!("attacker{}.evil.example", i),
                &gateway_hosts,
                &backends,
            ));
        }

        // Should have at most: "lwd" + 2 aliases + "other" = 4 labels
        assert!(labels.len() <= 4, "Label count: {}", labels.len());
        assert!(labels.contains("lwd"));
        assert!(labels.contains("api1.example.com"));
        assert!(labels.contains("api2.example.com"));
        assert!(labels.contains("other"));
    }
}

#[cfg(test)]
mod multi_origin_tests {
    use super::*;

    #[test]
    fn healthz_needs_replay_store_and_lightwalletd() {
        assert!(healthz_ok(true, false, true, true));
        assert!(
            !healthz_ok(false, false, true, true),
            "no replay store: every request is a 503"
        );
        assert!(
            !healthz_ok(true, false, false, true),
            "no lightwalletd: every uncached RPC is a 502"
        );
        assert!(!healthz_ok(false, false, false, true));
        assert!(
            healthz_ok(false, true, true, true),
            "replay store down, peer stores decide: still serving"
        );
        assert!(
            !healthz_ok(false, true, false, true),
            "the fallback does not replace lightwalletd"
        );
        assert!(
            !healthz_ok(false, true, true, false),
            "too many failed lightwalletd calls fail it also while the fallback works"
        );
        assert!(!healthz_ok(true, false, true, false));
    }

    #[test]
    fn lwd_error_policy_parse_and_verdict() {
        let d = LwdErrorPolicy::parse(None, None, None).unwrap();
        assert_eq!(d, LwdErrorPolicy::default());
        let p = LwdErrorPolicy::parse(Some("0.5"), Some("10"), Some("3")).unwrap();
        assert_eq!(p.window, std::time::Duration::from_secs(10));
        assert_eq!(p.min_errors, 3);
        assert!(LwdErrorPolicy::parse(Some("1.5"), None, None).is_err());
        assert!(LwdErrorPolicy::parse(Some("x"), None, None).is_err());
        assert!(LwdErrorPolicy::parse(None, Some("0"), None).is_err());
        assert!(LwdErrorPolicy::parse(None, Some("601"), None).is_err());
        assert!(LwdErrorPolicy::parse(None, None, Some("0")).is_err());

        // Default: 20 % of the calls, at least 5 failures.
        assert!(d.healthy(0, 0));
        assert!(d.healthy(0, 4), "below the minimum number of failures");
        assert!(!d.healthy(0, 5));
        assert!(!d.healthy(20, 5), "5 of 25 = 20 %");
        assert!(d.healthy(21, 5));
        // Ratio 0: off.
        let off = LwdErrorPolicy::parse(Some("0"), None, None).unwrap();
        assert!(off.healthy(0, 1000));
    }

    #[test]
    fn call_window_counts_only_the_window() {
        let mut w = CallWindow::default();
        for sec in 0..10 {
            w.record(sec, true);
            w.record(sec, sec % 2 == 0);
        }
        assert_eq!(w.totals(9, 30), (15, 5));
        assert_eq!(w.totals(9, 2), (3, 1), "seconds 8 and 9");
        assert_eq!(w.totals(100, 30), (0, 0), "all older than the window");
        // Old buckets are dropped after 600 s.
        w.record(700, false);
        assert_eq!(w.totals(700, 600), (0, 1));
    }

    #[test]
    fn failed_calls_fail_healthz_until_they_age_out() {
        let net = "test-lwd-errors";
        assert!(lwd_errors_ok(net));
        for _ in 0..5 {
            record_lwd_call(net, false);
        }
        record_lwd_call(net, true);
        assert!(!lwd_errors_ok(net), "5 of 6 calls failed");
        for _ in 0..30 {
            record_lwd_call(net, true);
        }
        assert!(lwd_errors_ok(net), "5 of 36 is below 20 %");
    }

    #[test]
    fn security_redis_gauge_drives_healthz() {
        let net = "healthz-gauge-test";
        assert!(
            !is_security_redis_connected(net),
            "unset gauge reads as down"
        );
        record_security_redis_connected(net, true);
        assert!(is_security_redis_connected(net));
        record_security_redis_connected(net, false);
        assert!(!is_security_redis_connected(net));
    }

    #[test]
    fn requests_carry_the_relay_that_authenticated_them() {
        init_metrics();
        let net = "relay-label-test";
        record_request_detailed(
            "success", "ohttp", net, "ohttp", "POST", 200, "0", "lwd", "lwd", "edge-a",
        );
        record_request_detailed(
            "unauthorized",
            "ohttp",
            net,
            "ohttp",
            "-",
            401,
            "-",
            "-",
            "other",
            "-",
        );
        let family = REGISTRY
            .gather()
            .into_iter()
            .find(|f| f.name() == "ohttp_requests_total")
            .expect("ohttp_requests_total registered");
        let series: Vec<(String, String)> = family
            .get_metric()
            .iter()
            .filter(|m| m.get_label().iter().any(|l| l.value() == net))
            .map(|m| {
                let label = |name: &str| {
                    m.get_label()
                        .iter()
                        .find(|l| l.name() == name)
                        .map(|l| l.value().to_string())
                        .unwrap_or_else(|| panic!("no {name} label"))
                };
                (label("status"), label("relay"))
            })
            .collect();
        assert_eq!(series.len(), 2, "{series:?}");
        assert!(series.contains(&("success".into(), "edge-a".into())));
        assert!(series.contains(&("unauthorized".into(), "-".into())));
        // Every series has the label, the legacy counter too.
        record_request("rejected_plain", "ohttp");
        for m in REGISTRY
            .gather()
            .into_iter()
            .filter(|f| f.name() == "ohttp_requests_total")
            .flat_map(|f| f.get_metric().to_vec())
        {
            assert!(m.get_label().iter().any(|l| l.name() == "relay"));
        }
    }

    #[test]
    fn origin_and_key_config_info_labels() {
        init_metrics();
        record_origin_info("info-test", "");
        record_origin_info("info-test", "origin-b");
        record_key_config_info("info-test", "0123456789abcdef", None);
        record_key_config_info("info-test", "0123456789abcdef", Some("ba8a2dbd"));
        record_replay_peers_configured("info-test", 2);
        record_replay_peer("info-test", 1, "replay");
        record_replay_peer_connected("info-test", 1, true);
        let families = REGISTRY.gather();
        let find = |name: &str| {
            families
                .iter()
                .find(|f| f.name() == name)
                .unwrap_or_else(|| panic!("{name} not registered"))
                .get_metric()
                .iter()
                .filter(|m| m.get_label().iter().any(|l| l.value() == "info-test"))
                .map(|m| {
                    let mut labels: Vec<(String, String)> = m
                        .get_label()
                        .iter()
                        .map(|l| (l.name().to_string(), l.value().to_string()))
                        .collect();
                    labels.sort();
                    (
                        labels,
                        m.get_gauge().get_value() as i64 + m.get_counter().get_value() as i64,
                    )
                })
                .collect::<Vec<_>>()
        };
        let origins = find("ohttp_origin_info");
        assert!(origins
            .iter()
            .any(|(l, v)| *v == 1 && l.contains(&("origin".to_string(), "-".to_string()))));
        assert!(origins
            .iter()
            .any(|(l, v)| *v == 1 && l.contains(&("origin".to_string(), "origin-b".to_string()))));
        let keys = find("ohttp_key_config_info");
        assert!(keys
            .iter()
            .any(|(l, _)| l.contains(&("signing_key_id".to_string(), "-".to_string()))));
        assert!(keys.iter().any(|(l, _)| l
            .contains(&("signing_key_id".to_string(), "ba8a2dbd".to_string()))
            && l.contains(&("fingerprint".to_string(), "0123456789abcdef".to_string()))));
        assert_eq!(find("ohttp_replay_peers_configured")[0].1, 2);
        let peer = find("ohttp_replay_peer_total");
        assert!(peer.iter().any(|(l, v)| *v == 1
            && l.contains(&("peer".to_string(), "1".to_string()))
            && l.contains(&("result".to_string(), "replay".to_string()))));
        assert_eq!(find("ohttp_replay_peer_connected")[0].1, 1);

        // Replication mode metrics.
        record_replay_mode_effective("info-test", "async-reads-strict");
        record_replay_mode_switch("info-test", "strict", "lag");
        observe_replay_replication_lag("info-test", 0, 0.061);
        record_replay_async_queue_depth("info-test", 0, 7);
        record_replay_async_dropped("info-test", 0, "overflow");
        record_replay_replication_healthy("info-test", 0, true);
        record_replay_class("info-test", "read");
        let families = REGISTRY.gather();
        let find = |name: &str| {
            families
                .iter()
                .find(|f| f.name() == name)
                .unwrap_or_else(|| panic!("{name} not registered"))
                .get_metric()
                .iter()
                .filter(|m| m.get_label().iter().any(|l| l.value() == "info-test"))
                .map(|m| {
                    let labels: Vec<(String, String)> = m
                        .get_label()
                        .iter()
                        .map(|l| (l.name().to_string(), l.value().to_string()))
                        .collect();
                    (
                        labels,
                        m.get_gauge().get_value() as i64
                            + m.get_counter().get_value() as i64
                            + m.get_histogram().get_sample_count() as i64,
                    )
                })
                .collect::<Vec<_>>()
        };
        let modes = find("ohttp_replay_mode_effective");
        assert_eq!(
            modes.len(),
            REPLAY_MODE_LABELS.len(),
            "one series per mode label"
        );
        for (labels, v) in &modes {
            let mode = &labels.iter().find(|(k, _)| k == "mode").unwrap().1;
            assert_eq!(*v == 1, mode == "async-reads-strict", "{mode}");
        }
        assert!(find("ohttp_replay_mode_switches_total")
            .iter()
            .any(|(l, v)| *v == 1
                && l.contains(&("to".to_string(), "strict".to_string()))
                && l.contains(&("reason".to_string(), "lag".to_string()))));
        assert_eq!(find("ohttp_replay_replication_lag_seconds")[0].1, 1);
        assert_eq!(find("ohttp_replay_async_queue_depth")[0].1, 7);
        assert!(find("ohttp_replay_async_dropped_total")
            .iter()
            .any(|(l, v)| *v == 1 && l.contains(&("reason".to_string(), "overflow".to_string()))));
        assert_eq!(find("ohttp_replay_replication_healthy")[0].1, 1);
        assert!(find("ohttp_replay_class_total")
            .iter()
            .any(|(l, v)| *v == 1 && l.contains(&("class".to_string(), "read".to_string()))));
    }
}

lazy_static::lazy_static! {
    static ref OHTTP_REPLAY_STORES_PENDING: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_stores_pending", "1 while the gateway waits at startup for its replay peers and standby stores to connect (REPLAY_STARTUP_STORES_WAIT_SECS): /healthz answers 503 meanwhile"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_FALLBACK_WRITES_FAILING: IntGaugeVec = IntGaugeVec::new(
        Opts::new("ohttp_replay_fallback_writes_failing", "1 while the last REPLAY_FALLBACK_HEALTH_FAILURES WRITEs decided at the peer stores for an unreachable local store all failed closed (unacknowledged, unavailable or overflow), the last within REPLAY_FALLBACK_HEALTH_WINDOW_SECS: /healthz then no longer stays healthy through the fallback"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_EPOCH_BUMP_SEEN_AT_PEER_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_epoch_bump_seen_at_peer_total", "Times the shared cache epoch of a replay peer changed while the security store gave no answer: the epoch here moved to a fresh value (cache entries of the old epoch no longer served)"),
        &["network"]
    )
    .unwrap();
    static ref OHTTP_REPLAY_WAIT_SATURATED_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("ohttp_replay_wait_saturated_total", "WRITE replay nonces whose replica wait found every dedicated WAIT connection of the store busy for the whole wait budget (REPLAY_WAIT_CONNS): decided as a short acknowledgement after a SET XX found the nonce. store: local | peer; kem: the HPKE suite of the request's key (x25519, mlkem1024p384), as in ohttp_requests_total; - outside the handling of a decapsulated request"),
        &["network", "store", "kem"]
    )
    .unwrap();
}

/// `store`: local | peer.
pub fn record_replay_wait_saturated(network: &str, store: &str) {
    OHTTP_REPLAY_WAIT_SATURATED_TOTAL
        .with_label_values(&[network, store, request_kem()])
        .inc();
}
/// How often one kind of store warning (`warn_due`) is logged per network and process.
pub const STORE_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

lazy_static::lazy_static! {
    static ref STORE_WARN_LAST: parking_lot::Mutex<std::collections::HashMap<(String, &'static str), std::time::Instant>> =
        parking_lot::Mutex::new(std::collections::HashMap::new());
}

/// Whether a warning of `kind` for `network` is due: true for the first one and then at most
/// once per `STORE_WARN_EVERY`, so a store outage logs one line per minute and kind instead of one
/// per request (the outcomes are counted in metrics either way).
pub fn warn_due(network: &str, kind: &'static str) -> bool {
    let now = std::time::Instant::now();
    let mut last = STORE_WARN_LAST.lock();
    match last.get(&(network.to_string(), kind)) {
        Some(t) if now.duration_since(*t) < STORE_WARN_EVERY => false,
        _ => {
            last.insert((network.to_string(), kind), now);
            true
        }
    }
}

pub fn record_replay_fallback_writes_failing(network: &str, failing: bool) {
    OHTTP_REPLAY_FALLBACK_WRITES_FAILING
        .with_label_values(&[network])
        .set(i64::from(failing));
}
pub fn record_replay_stores_pending(network: &str, pending: bool) {
    OHTTP_REPLAY_STORES_PENDING
        .with_label_values(&[network])
        .set(i64::from(pending));
}

/// False while the startup gate waits for the replay stores (`ohttp_replay_stores_pending`).
pub fn is_replay_stores_ready(network: &str) -> bool {
    OHTTP_REPLAY_STORES_PENDING
        .with_label_values(&[network])
        .get()
        == 0
}

pub fn record_epoch_bump_seen_at_peer(network: &str) {
    OHTTP_EPOCH_BUMP_SEEN_AT_PEER_TOTAL
        .with_label_values(&[network])
        .inc();
}
