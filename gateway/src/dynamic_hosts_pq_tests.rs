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

//! Tests of the post-quantum probe of dynamic hosts: what is probed and when, what a result
//! changes, the generations, the limits, the metrics, the address rule, and real probes
//! against local TLS servers.

use super::*;
use crate::pq_tls::tests::{hybrid_tests_run, spawn_server, test_probe_tls, Server};
use std::sync::atomic::{AtomicUsize, Ordering};

type Answers = Arc<Mutex<HashMap<String, ProbeOutcome>>>;

/// A prober that answers from `answers` (unlisted: unknown) and counts its calls.
fn fixed_prober(answers: &Answers, calls: &Arc<AtomicUsize>) -> Prober {
    let answers = answers.clone();
    let calls = calls.clone();
    prober(move |target: HostTarget| {
        let answer = answers
            .lock()
            .get(&target.authority)
            .copied()
            .unwrap_or(ProbeOutcome::Unknown);
        calls.fetch_add(1, Ordering::SeqCst);
        async move { answer }
    })
}

fn answers(pairs: &[(&str, ProbeOutcome)]) -> Answers {
    Arc::new(Mutex::new(
        pairs.iter().map(|(h, o)| (h.to_string(), *o)).collect(),
    ))
}

fn set(answers: &Answers, host: &str, outcome: ProbeOutcome) {
    answers.lock().insert(host.to_string(), outcome);
}

/// Source `name` serving a.example.org, b.example.org and c.example.org.
fn three_hosts(name: &str) -> DynamicHosts {
    DynamicHosts::for_tests(
        name,
        "GET /*",
        &[
            "https://a.example.org",
            "https://b.example.org",
            "https://c.example.org",
        ],
        Reserved::default(),
    )
}

fn load(hosts: &DynamicHosts, urls: &[&str]) {
    let document = serde_json::json!({ "hosts": urls });
    assert!(hosts
        .load_document(0, document.to_string().as_bytes())
        .is_success());
}

fn pq_flags(hosts: &DynamicHosts) -> Vec<(String, Option<bool>)> {
    hosts
        .served_with_pq()
        .into_iter()
        .map(|(h, _, pq)| (h, pq))
        .collect()
}

/// Past the longest renewal (TTL + 10 % jitter).
const PAST_TTL: Duration = Duration::from_secs(PQ_PROBE_TTL.as_secs() * 11 / 10 + 1);

#[tokio::test]
async fn every_served_host_is_probed_once_and_its_result_recorded() {
    let hosts = three_hosts("pq_basic");
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers(&[
        ("a.example.org", ProbeOutcome::Pq),
        ("b.example.org", ProbeOutcome::Classic),
        ("c.example.org", ProbeOutcome::Unknown),
    ]);
    hosts.set_prober(fixed_prober(&answers, &calls));
    // Nothing learned yet: unknown.
    assert!(pq_flags(&hosts).iter().all(|(_, pq)| pq.is_none()));

    assert_eq!(hosts.probe_pq_due().await, 3);
    assert_eq!(
        pq_flags(&hosts),
        vec![
            ("a.example.org".to_string(), Some(true)),
            ("b.example.org".to_string(), Some(false)),
            ("c.example.org".to_string(), None),
        ]
    );
    assert_eq!(hosts.pq_of("unknown.example.org"), None);
    // The metrics: one series per host (1, 0, -1), and the counts per state.
    assert_eq!(
        crate::health::dynamic_host_pq_series("testnet", "pq_basic"),
        vec![
            ("a.example.org".to_string(), 1),
            ("b.example.org".to_string(), 0),
            ("c.example.org".to_string(), -1),
        ]
    );
    for state in ["pq", "classic", "unknown"] {
        assert_eq!(
            crate::health::dynamic_hosts_pq("testnet", "pq_basic", state),
            1,
            "{state}"
        );
    }
    for (result, n) in [
        ("pq", 1),
        ("classic", 1),
        ("unknown", 1),
        ("unsupported", 0),
    ] {
        assert_eq!(
            crate::health::dynamic_host_pq_probes("testnet", "pq_basic", result),
            n,
            "{result}"
        );
    }
    // Fresh results are not probed again.
    assert_eq!(hosts.probe_pq_due().await, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn results_are_renewed_and_unknown_keeps_the_last_learned_value_for_a_while() {
    let hosts = three_hosts("pq_renew");
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers(&[
        ("a.example.org", ProbeOutcome::Pq),
        ("b.example.org", ProbeOutcome::Classic),
    ]);
    hosts.set_prober(fixed_prober(&answers, &calls));
    hosts.probe_pq_due().await;

    // An unknown result is retried after the minimum interval, not after the TTL.
    hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL - Duration::from_secs(1));
    assert_eq!(hosts.probe_pq_due().await, 0);
    hosts.age_pq_results(Duration::from_secs(2));
    assert_eq!(hosts.probe_pq_due().await, 1, "c only");

    // After the TTL every host again. a learns nothing (its value stays), b is now PQ.
    set(&answers, "a.example.org", ProbeOutcome::Unknown);
    set(&answers, "b.example.org", ProbeOutcome::Pq);
    hosts.age_pq_results(PAST_TTL);
    assert_eq!(hosts.probe_pq_due().await, 3);
    assert_eq!(hosts.pq_of("a.example.org"), Some(true));
    assert_eq!(hosts.pq_of("b.example.org"), Some(true));
    assert_eq!(hosts.pq_of("c.example.org"), None);
    // A build without the hybrid groups learns nothing either.
    set(&answers, "b.example.org", ProbeOutcome::Unsupported);
    // A value no probe can renew is forgotten after PQ_RESULT_MAX_AGE.
    // (Retries back off to one an hour: the value goes at the first probe after that age.)
    let mut waited = Duration::ZERO;
    while waited < PQ_RESULT_MAX_AGE {
        hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL);
        waited += PQ_PROBE_MIN_INTERVAL;
        hosts.probe_pq_due().await;
        if waited < PQ_RESULT_MAX_AGE - PQ_PROBE_TTL * 3 {
            assert_eq!(
                hosts.pq_of("a.example.org"),
                Some(true),
                "kept at {waited:?}"
            );
        }
    }
    hosts.age_pq_results(PAST_TTL);
    hosts.probe_pq_due().await;
    assert_eq!(hosts.pq_of("a.example.org"), None);
    assert_eq!(hosts.pq_of("b.example.org"), None);
    assert!(crate::health::dynamic_host_pq_probes("testnet", "pq_renew", "unsupported") > 0);
    // Hosts unknown for a day or more are counted for an alert.
    assert_eq!(
        crate::health::dynamic_hosts_pq_unknown_stale("testnet", "pq_renew"),
        3
    );
    // A refusal is learned: a server that stopped agreeing on a hybrid group is not PQ.
    set(&answers, "a.example.org", ProbeOutcome::Classic);
    hosts.age_pq_results(PAST_TTL);
    hosts.probe_pq_due().await;
    assert_eq!(hosts.pq_of("a.example.org"), Some(false));
}

#[tokio::test]
async fn a_list_change_probes_the_list_again_no_sooner_than_the_minimum_interval() {
    let hosts = three_hosts("pq_change");
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers(&[
        ("a.example.org", ProbeOutcome::Pq),
        ("c.example.org", ProbeOutcome::Pq),
        ("d.example.org", ProbeOutcome::Pq),
    ]);
    hosts.set_prober(fixed_prober(&answers, &calls));
    hosts.probe_pq_due().await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // c leaves, d arrives: d at once; a and b again, but not within the minimum interval.
    load(
        &hosts,
        &[
            "https://a.example.org",
            "https://b.example.org",
            "https://d.example.org",
        ],
    );
    assert_eq!(hosts.probe_pq_due().await, 1, "d only");
    assert_eq!(hosts.pq_of("d.example.org"), Some(true));
    // c is forgotten, its series gone.
    assert_eq!(hosts.pq_of("c.example.org"), None);
    let series = crate::health::dynamic_host_pq_series("testnet", "pq_change");
    assert_eq!(
        series.iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>(),
        ["a.example.org", "b.example.org", "d.example.org"]
    );
    // The asked-for probes are delayed, not dropped.
    hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL);
    assert_eq!(hosts.probe_pq_due().await, 2, "a and b");
    assert_eq!(calls.load(Ordering::SeqCst), 6);

    // The same hosts in another order: not a list change, nothing is due.
    load(
        &hosts,
        &[
            "https://d.example.org",
            "https://a.example.org",
            "https://b.example.org",
        ],
    );
    assert_eq!(hosts.probe_pq_due().await, 0);
}

#[tokio::test]
async fn a_result_of_an_older_generation_is_dropped_and_the_new_probe_still_runs() {
    let hosts = three_hosts("pq_generation");
    let gate = Arc::new(tokio::sync::Notify::new());
    let answer = Arc::new(Mutex::new(ProbeOutcome::Classic));
    let calls = Arc::new(AtomicUsize::new(0));
    let (gate_p, answer_p, calls_p) = (gate.clone(), answer.clone(), calls.clone());
    hosts.set_prober(prober(move |_target: HostTarget| {
        let gate = gate_p.clone();
        let answer = *answer_p.lock();
        let first_run = calls_p.fetch_add(1, Ordering::SeqCst) < 3;
        async move {
            if first_run {
                gate.notified().await;
            }
            answer
        }
    }));
    let probing = {
        let hosts = hosts.clone();
        tokio::spawn(async move { hosts.probe_pq_due().await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    // While the three probes run: b leaves, d arrives (a list change: a new generation for a),
    // then the probes answer "classic".
    load(&hosts, &["https://a.example.org", "https://d.example.org"]);
    gate.notify_waiters();
    probing.await.unwrap();
    // Dropped: a's result was for the old generation, b and c are gone.
    assert_eq!(hosts.pq_of("a.example.org"), None);
    assert_eq!(hosts.pq_of("b.example.org"), None);
    // The probe the change asked for runs (d at once, a after the minimum interval).
    *answer.lock() = ProbeOutcome::Pq;
    assert_eq!(hosts.probe_pq_due().await, 1);
    assert_eq!(hosts.pq_of("d.example.org"), Some(true));
    hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL);
    assert_eq!(hosts.probe_pq_due().await, 1);
    assert_eq!(hosts.pq_of("a.example.org"), Some(true));

    // A host removed and listed again is a new entry: an old result does not reach it.
    let hosts = three_hosts("pq_generation_readd");
    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_p = gate.clone();
    hosts.set_prober(prober(move |_target: HostTarget| {
        let gate = gate_p.clone();
        async move {
            gate.notified().await;
            ProbeOutcome::Pq
        }
    }));
    let probing = {
        let hosts = hosts.clone();
        tokio::spawn(async move { hosts.probe_pq_due().await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    load(&hosts, &["https://b.example.org"]);
    load(
        &hosts,
        &[
            "https://a.example.org",
            "https://b.example.org",
            "https://c.example.org",
        ],
    );
    gate.notify_waiters();
    probing.await.unwrap();
    assert_eq!(hosts.pq_of("a.example.org"), None);
    assert_eq!(hosts.pq_of("c.example.org"), None);
}

#[tokio::test]
async fn probes_are_bounded_at_once_per_run_and_per_hour() {
    let urls: Vec<String> = (0..20)
        .map(|i| format!("https://h{i}.example.org"))
        .collect();
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    let hosts = DynamicHosts::for_tests("pq_bound", "GET /*", &urls, Reserved::default());
    let inflight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (inflight_p, peak_p) = (inflight.clone(), peak.clone());
    hosts.set_prober(prober(move |_target: HostTarget| {
        let (inflight, peak) = (inflight_p.clone(), peak_p.clone());
        async move {
            let now = inflight.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            inflight.fetch_sub(1, Ordering::SeqCst);
            ProbeOutcome::Unknown
        }
    }));
    assert_eq!(hosts.probe_pq_due().await, 20);
    let peak = peak.load(Ordering::SeqCst);
    assert!(peak <= PQ_PROBE_CONCURRENCY && peak > 1, "peak {peak}");

    // A run takes at most its share, an hour at most its budget; the rest stays due.
    hosts.set_pq_limits(6, 10, PQ_MAX_HOST_SERIES);
    hosts.age_pq_results(Duration::from_secs(3600));
    assert_eq!(hosts.probe_pq_due().await, 6);
    assert_eq!(hosts.probe_pq_due().await, 4, "the hour's budget");
    assert_eq!(hosts.probe_pq_due().await, 0);
    hosts.age_pq_results(Duration::from_secs(3600));
    assert_eq!(hosts.probe_pq_due().await, 6, "a new hour");
}

#[tokio::test]
async fn new_hosts_come_before_retries_and_unknown_retries_back_off() {
    let hosts = three_hosts("pq_priority");
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers(&[("d.example.org", ProbeOutcome::Pq)]);
    hosts.set_prober(fixed_prober(&answers, &calls));
    hosts.probe_pq_due().await; // a, b, c: unknown
    load(
        &hosts,
        &[
            "https://a.example.org",
            "https://b.example.org",
            "https://c.example.org",
            "https://d.example.org",
        ],
    );
    hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL);
    // One probe per run: the new host first, then the retries.
    hosts.set_pq_limits(1, PQ_PROBES_PER_HOUR, PQ_MAX_HOST_SERIES);
    assert_eq!(hosts.probe_pq_due().await, 1);
    assert_eq!(hosts.pq_of("d.example.org"), Some(true));
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, PQ_PROBES_PER_HOUR, PQ_MAX_HOST_SERIES);
    assert_eq!(hosts.probe_pq_due().await, 3);
    // a, b, c have failed twice: the next retry waits twice the minimum interval.
    hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL);
    assert_eq!(hosts.probe_pq_due().await, 0);
    hosts.age_pq_results(PQ_PROBE_MIN_INTERVAL);
    assert_eq!(hosts.probe_pq_due().await, 3);
}

#[tokio::test]
async fn the_host_series_are_capped() {
    let urls: Vec<String> = (0..5)
        .map(|i| format!("https://h{i}.example.org"))
        .collect();
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    let hosts = DynamicHosts::for_tests("pq_series", "GET /*", &urls, Reserved::default());
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, PQ_PROBES_PER_HOUR, 3);
    hosts.set_prober(prober(|_target: HostTarget| async { ProbeOutcome::Pq }));
    hosts.probe_pq_due().await;
    assert_eq!(
        crate::health::dynamic_host_pq_series("testnet", "pq_series").len(),
        3
    );
    // Every host is still counted and published.
    assert_eq!(
        crate::health::dynamic_hosts_pq("testnet", "pq_series", "pq"),
        5
    );
    assert!(pq_flags(&hosts).iter().all(|(_, pq)| *pq == Some(true)));
    // A host that leaves frees its series for another.
    load(&hosts, &urls[1..]);
    assert_eq!(
        crate::health::dynamic_host_pq_series("testnet", "pq_series").len(),
        2
    );
    assert_eq!(
        crate::health::dynamic_hosts_pq("testnet", "pq_series", "pq"),
        4
    );
}

#[tokio::test(start_paused = true)]
async fn a_probe_that_hangs_ends_at_the_timeout() {
    let hosts = three_hosts("pq_hang");
    hosts.set_prober(prober(|_target: HostTarget| async {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        ProbeOutcome::Pq
    }));
    let started = tokio::time::Instant::now();
    assert_eq!(hosts.probe_pq_due().await, 3);
    assert!(started.elapsed() <= PQ_PROBE_TIMEOUT + Duration::from_secs(1));
    assert_eq!(hosts.pq_of("a.example.org"), None);
    assert_eq!(
        crate::health::dynamic_host_pq_probes("testnet", "pq_hang", "unknown"),
        3
    );
}

#[tokio::test]
async fn the_startup_probe_waits_a_while_and_cancels_nothing() {
    let urls: Vec<String> = (0..20)
        .map(|i| format!("https://h{i}.example.org"))
        .collect();
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    let hosts = DynamicHosts::for_tests("pq_startup", "GET /*", &urls, Reserved::default());
    let gate = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (gate_p, calls_p) = (gate.clone(), calls.clone());
    hosts.set_prober(prober(move |_target: HostTarget| {
        let (gate, calls) = (gate_p.clone(), calls_p.clone());
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            // The first wave blocks until released (within each probe's own timeout).
            tokio::time::timeout(Duration::from_secs(3), gate.notified())
                .await
                .ok();
            ProbeOutcome::Pq
        }
    }));
    // Start-up waits for the first wave, at most the probe timeout.
    let started = tokio::time::Instant::now();
    hosts.probe_pq_at_startup().await;
    assert!(started.elapsed() <= PQ_PROBE_TIMEOUT + Duration::from_secs(1));
    // The run went on in the background: every host is probed, none skipped because the wait
    // ended.
    gate.notify_waiters();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while (0..20).any(|i| hosts.pq_of(&format!("h{i}.example.org")) != Some(true)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "not every host was probed"
        );
        gate.notify_waiters();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 20);
}

#[tokio::test]
async fn a_build_without_the_hybrid_groups_probes_nothing() {
    let hosts = three_hosts("pq_incapable");
    let calls = Arc::new(AtomicUsize::new(0));
    hosts.set_prober(fixed_prober(&answers(&[]), &calls));
    hosts.set_pq_capable(|| false);
    assert_eq!(hosts.probe_pq_due().await, 0);
    hosts.probe_pq_at_startup().await;
    hosts.spawn_pq_probe_task();
    hosts.age_pq_results(Duration::from_secs(2 * 24 * 3600));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(pq_flags(&hosts).iter().all(|(_, pq)| pq.is_none()));
    // No alert either.
    assert_eq!(
        crate::health::dynamic_hosts_pq_unknown_stale("testnet", "pq_incapable"),
        0
    );
}

#[tokio::test]
async fn a_learned_value_expires_when_read_even_without_a_probe() {
    let hosts = three_hosts("pq_expiry");
    hosts.set_prober(prober(|_target: HostTarget| async { ProbeOutcome::Pq }));
    hosts.probe_pq_due().await;
    assert_eq!(hosts.pq_of("a.example.org"), Some(true));
    // No probe runs (starved, failing, dropped): the value still goes after its age.
    hosts.age_pq_results(PQ_RESULT_MAX_AGE - Duration::from_secs(1));
    assert_eq!(hosts.pq_of("a.example.org"), Some(true));
    hosts.age_pq_results(Duration::from_secs(1));
    assert_eq!(hosts.pq_of("a.example.org"), None);
    assert!(pq_flags(&hosts).iter().all(|(_, pq)| pq.is_none()));
}

#[tokio::test]
async fn each_source_gets_its_share_of_the_hour() {
    let config = serde_json::json!([
        { "name": "pq_share_a", "url": "https://a.example.com/d.json",
          "lists": [{ "pointer": "/hosts", "routes": "GET /*" }] },
        { "name": "pq_share_b", "url": "https://b.example.com/d.json",
          "lists": [{ "pointer": "/hosts", "routes": "GET /*" }] },
    ]);
    let hosts = DynamicHosts::parse(
        &config.to_string(),
        Reserved::default(),
        Settings::for_tests(),
    )
    .unwrap();
    let a: Vec<String> = (0..8)
        .map(|i| format!("https://a{i}.example.org"))
        .collect();
    let b = ["https://b0.example.org", "https://b1.example.org"];
    let doc = |urls: Vec<&str>| serde_json::json!({ "hosts": urls }).to_string();
    assert!(hosts
        .load_document(0, doc(a.iter().map(String::as_str).collect()).as_bytes())
        .is_success());
    assert!(hosts
        .load_document(1, doc(b.to_vec()).as_bytes())
        .is_success());
    let calls = Arc::new(AtomicUsize::new(0));
    hosts.set_prober(fixed_prober(&answers(&[]), &calls));
    // Each source has its share of the hour reserved, first probes included: with 4 an hour,
    // a's eight new hosts take 2, b's two take theirs.
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, 4, PQ_MAX_HOST_SERIES);
    assert_eq!(hosts.probe_pq_due().await, 4);
    assert_eq!(
        crate::health::dynamic_host_pq_probes("testnet", "pq_share_b", "unknown"),
        2
    );
    // A new hour of 10: each source's retries get 5 at most, so b's are never crowded out.
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, 10, PQ_MAX_HOST_SERIES);
    hosts.age_pq_results(Duration::from_secs(3600));
    let before = calls.load(Ordering::SeqCst);
    assert_eq!(hosts.probe_pq_due().await, 7, "a: 5, b: 2");
    assert_eq!(calls.load(Ordering::SeqCst) - before, 7);
    assert_eq!(
        crate::health::dynamic_host_pq_probes("testnet", "pq_share_b", "unknown"),
        4
    );
}

#[tokio::test]
async fn the_probe_task_follows_list_changes() {
    let hosts = three_hosts("pq_task");
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers(&[("e.example.org", ProbeOutcome::Pq)]);
    hosts.set_prober(fixed_prober(&answers, &calls));
    hosts.spawn_pq_probe_task();
    // The first load woke it: the hosts are probed without waiting for the tick.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while calls.load(Ordering::SeqCst) < 3 {
        assert!(tokio::time::Instant::now() < deadline, "not probed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    load(&hosts, &["https://a.example.org", "https://e.example.org"]);
    while hosts.pq_of("e.example.org") != Some(true) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "new host not probed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn probes_and_requests_resolve_through_one_rule() {
    // The rule: no non-public address, whatever the name resolves to or the literal says.
    for (host, port) in [
        ("127.0.0.1", 443),
        ("10.0.0.1", 443),
        ("169.254.169.254", 80),
        ("localhost", 443),
        ("::1", 443),
        ("[::1]", 443),
        ("::ffff:127.0.0.1", 443),
    ] {
        assert!(
            resolve_connectable(host, port)
                .await
                .unwrap_or_default()
                .is_empty(),
            "{host}"
        );
    }
    // A public literal passes, with its port.
    assert_eq!(
        resolve_connectable("8.8.8.8", 8443).await.unwrap(),
        vec!["8.8.8.8:8443".parse::<SocketAddr>().unwrap()]
    );
    // The deny blocks are applied by the same filter (IPv4, mapped IPv6, IPv6).
    let deny = parse_deny_cidrs("198.51.100.0/24,2a00:1450::/32").unwrap();
    for ip in ["198.51.100.7", "::ffff:198.51.100.7", "2a00:1450::1"] {
        assert!(!allowed_ip(ip.parse().unwrap(), &deny), "{ip}");
    }
    assert!(allowed_ip("8.8.8.8".parse().unwrap(), &deny));
    // The requests' resolver uses it: a name without a public address does not resolve.
    use tower::Service;
    let name: Name = "localhost".parse().unwrap();
    assert!(PublicResolver.call(name).await.is_err());
    // And a probe of a listed host that only has such addresses reaches nothing.
    let addr = if hybrid_tests_run() {
        Some(spawn_server(Server::Hybrid))
    } else {
        None
    };
    let port = addr.map_or(443, |a| a.port());
    for authority in [format!("127.0.0.1:{port}"), format!("localhost:{port}")] {
        let target = HostTarget {
            base_url: format!("https://{authority}"),
            authority,
        };
        // (A build without the hybrid groups stops before any resolution.)
        let expected = if crate::pq_tls::hybrid_groups_supported() {
            ProbeOutcome::Unknown
        } else {
            ProbeOutcome::Unsupported
        };
        let request = ProbeRequest {
            target,
            source: "pq_rule".to_string(),
            sources: 1,
            deadline: tokio::time::Instant::now() + PQ_PROBE_TIMEOUT,
        };
        assert_eq!(probe_target(&request).await, expected);
    }
    // The probe's own (bounded) resolution applies the same rule.
    let soon = || tokio::time::Instant::now() + PQ_PROBE_TIMEOUT;
    for host in ["localhost", "127.0.0.1", "10.0.0.1", "::1"] {
        assert_eq!(
            resolve_connectable_for_probe(host, 443, "pq_rule", 1, soon()).await,
            Some(Vec::new()),
            "{host}"
        );
    }
    assert_eq!(
        resolve_connectable_for_probe("8.8.8.8", 443, "pq_rule", 1, soon()).await,
        Some(vec!["8.8.8.8:443".parse::<SocketAddr>().unwrap()])
    );
}

#[tokio::test]
async fn the_resolver_slots_are_shared_fairly_between_sources() {
    // Two sources: each may hold half of the slots. One whose slots are all taken does not
    // get to resolve (and the probe does not run), the other still does.
    let busy = source_resolver_slots("pq_dns_busy", 2);
    let held: Vec<_> = (0..PQ_RESOLUTIONS_AT_ONCE / 2)
        .map(|_| busy.clone().try_acquire_owned().unwrap())
        .collect();
    assert!(busy.clone().try_acquire_owned().is_err());
    let soon = tokio::time::Instant::now() + Duration::from_millis(200);
    assert_eq!(
        resolve_connectable_for_probe("localhost", 443, "pq_dns_busy", 2, soon).await,
        None
    );
    assert_eq!(
        resolve_connectable_for_probe("localhost", 443, "pq_dns_free", 2, soon).await,
        Some(Vec::new())
    );
    drop(held);
}

#[tokio::test]
async fn a_probe_that_did_not_run_costs_nothing() {
    let hosts = three_hosts("pq_not_run");
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers(&[
        ("a.example.org", ProbeOutcome::NotRun),
        ("b.example.org", ProbeOutcome::NotRun),
        ("c.example.org", ProbeOutcome::NotRun),
    ]);
    hosts.set_prober(fixed_prober(&answers, &calls));
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, 3, PQ_MAX_HOST_SERIES);
    // Not run: not counted as probed, the hour's budget untouched, due again at once.
    assert_eq!(hosts.probe_pq_due().await, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        crate::health::dynamic_host_pq_probes("testnet", "pq_not_run", "not_run"),
        3
    );
    set(&answers, "a.example.org", ProbeOutcome::Pq);
    set(&answers, "b.example.org", ProbeOutcome::Pq);
    set(&answers, "c.example.org", ProbeOutcome::Pq);
    assert_eq!(
        hosts.probe_pq_due().await,
        3,
        "the whole budget is still there"
    );
    assert!(pq_flags(&hosts).iter().all(|(_, pq)| *pq == Some(true)));
}

#[tokio::test]
async fn real_probes_tell_hybrid_servers_from_the_others() {
    if !hybrid_tests_run() {
        return;
    }
    let servers: HashMap<String, SocketAddr> = [
        ("a.example.org", Server::Hybrid),
        ("b.example.org", Server::ClassicOnly),
        ("c.example.org", Server::Tls12Only),
    ]
    .into_iter()
    .map(|(host, kind)| (host.to_string(), spawn_server(kind)))
    .collect();
    let servers = Arc::new(servers);
    let hosts = three_hosts("pq_real");
    hosts.set_prober(prober(move |target: HostTarget| {
        let servers = servers.clone();
        async move {
            let addr = servers[&target.authority];
            // The local servers' certificate names `localhost`.
            crate::pq_tls::probe_addrs(test_probe_tls(), "localhost", &[addr], PQ_PROBE_TIMEOUT)
                .await
        }
    }));
    hosts.probe_pq_due().await;
    assert_eq!(hosts.pq_of("a.example.org"), Some(true));
    assert_eq!(hosts.pq_of("b.example.org"), Some(false));
    assert_eq!(hosts.pq_of("c.example.org"), Some(false));
}

#[tokio::test]
async fn the_metrics_age_while_no_probe_can_run() {
    let hosts = three_hosts("pq_metrics_age");
    let answers = answers(&[
        ("a.example.org", ProbeOutcome::Pq),
        ("b.example.org", ProbeOutcome::Classic),
        ("c.example.org", ProbeOutcome::Pq),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    hosts.set_prober(fixed_prober(&answers, &calls));
    hosts.probe_pq_due().await;
    let series = || crate::health::dynamic_host_pq_series("testnet", "pq_metrics_age");
    let state = |s: &str| crate::health::dynamic_hosts_pq("testnet", "pq_metrics_age", s);
    let stale = || crate::health::dynamic_hosts_pq_unknown_stale("testnet", "pq_metrics_age");
    assert_eq!(
        series(),
        vec![
            ("a.example.org".to_string(), 1),
            ("b.example.org".to_string(), 0),
            ("c.example.org".to_string(), 1),
        ]
    );
    // From now on no probe can run (no resolver slot): nothing is ever recorded.
    for host in ["a.example.org", "b.example.org", "c.example.org"] {
        set(&answers, host, ProbeOutcome::NotRun);
    }
    hosts.age_pq_results(PAST_TTL);
    hosts.probe_pq_due().await;
    assert_eq!(stale(), 0);
    // A day of runs that could not probe: counted for the alert, values still published.
    hosts.age_pq_results(PQ_UNKNOWN_ALERT_AFTER);
    hosts.probe_pq_due().await;
    assert_eq!(stale(), 3);
    assert_eq!((state("pq"), state("classic"), state("unknown")), (2, 1, 0));
    assert_eq!(series()[0].1, 1);
    // Past the 7 days: the gauges follow the clock although no result was ever recorded.
    hosts.age_pq_results(PQ_RESULT_MAX_AGE);
    hosts.probe_pq_due().await;
    assert_eq!((state("pq"), state("classic"), state("unknown")), (0, 0, 3));
    assert!(series().iter().all(|(_, v)| *v == -1), "{:?}", series());
    assert_eq!(stale(), 3);
    assert!(crate::health::dynamic_host_pq_probes("testnet", "pq_metrics_age", "not_run") >= 6);
    // A run with nothing due refreshes them too.
    hosts.age_pq_results(Duration::from_secs(1));
    hosts.probe_pq_due().await;
    assert_eq!(state("unknown"), 3);
}

#[tokio::test]
async fn an_expired_value_alone_counts_toward_the_alert_a_day_after_it_expired() {
    let hosts = three_hosts("pq_metrics_expiry");
    hosts.set_prober(prober(|_target: HostTarget| async { ProbeOutcome::Pq }));
    hosts.probe_pq_due().await;
    // The prober is gone (nothing due runs: every host is held for its next renewal, which a
    // budget of 0 never allows).
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, 0, PQ_MAX_HOST_SERIES);
    let stale = || crate::health::dynamic_hosts_pq_unknown_stale("testnet", "pq_metrics_expiry");
    hosts.age_pq_results(PQ_RESULT_MAX_AGE);
    hosts.probe_pq_due().await;
    assert_eq!(
        crate::health::dynamic_hosts_pq("testnet", "pq_metrics_expiry", "unknown"),
        3
    );
    assert_eq!(stale(), 0, "expired just now");
    hosts.age_pq_results(PQ_UNKNOWN_ALERT_AFTER);
    hosts.probe_pq_due().await;
    assert_eq!(stale(), 3);
    // Probing resumes and learns nothing, or cannot run: the host keeps counting from the
    // expiry (more than a day ago), not from these probes.
    hosts.set_pq_limits(PQ_PROBES_PER_RUN, PQ_PROBES_PER_HOUR, PQ_MAX_HOST_SERIES);
    for outcome in [ProbeOutcome::NotRun, ProbeOutcome::Unknown] {
        hosts.set_prober(prober(move |_target: HostTarget| async move { outcome }));
        hosts.age_pq_results(PQ_PROBE_TTL);
        hosts.probe_pq_due().await;
        assert_eq!(stale(), 3, "{outcome:?}");
    }
    assert!(crate::health::dynamic_host_pq_probes("testnet", "pq_metrics_expiry", "not_run") >= 3);
    assert!(crate::health::dynamic_host_pq_probes("testnet", "pq_metrics_expiry", "unknown") >= 3);
}
