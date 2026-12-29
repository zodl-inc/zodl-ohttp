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

//! The split against a model of the backends (the two of the module doc): its outputs are ordered by height, transaction
//! position and output index, each distinct address answered once, `startHeight` applied per
//! output and `maxEntries` cut after that many outputs, as both backends do for the requests
//! the split sends (with `maxEntries` 0).

use super::*;
use parking_lot::Mutex;
use rand::{RngExt, SeedableRng};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Clone, PartialEq, prost::Message)]
struct Reply {
    #[prost(bytes, tag = "1")]
    txid: Vec<u8>,
    #[prost(int32, tag = "2")]
    index: i32,
    #[prost(bytes, tag = "3")]
    script: Vec<u8>,
    #[prost(int64, tag = "4")]
    value_zat: i64,
    #[prost(uint64, tag = "5")]
    height: u64,
    #[prost(string, tag = "6")]
    address: String,
}

#[derive(Clone, Debug)]
struct Utxo {
    address: String,
    txid: [u8; 32],
    index: i32,
    height: u64,
    tx_index: u32,
}

impl Utxo {
    fn reply(&self) -> Vec<u8> {
        Reply {
            txid: self.txid.to_vec(),
            index: self.index,
            // An address named `big…` is paid with a large script (the bound on chunk answers).
            script: if self.address.starts_with("big") {
                vec![0x51; 400_000]
            } else {
                vec![0x76, 0xa9, 0x14, self.index as u8]
            },
            value_zat: 1000 + i64::from(self.index),
            height: self.height,
            address: self.address.clone(),
        }
        .encode_to_vec()
    }
}

fn txid(n: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[..8].copy_from_slice(&n.to_le_bytes());
    t
}

fn body_of(addresses: &[String], start_height: u64, max_entries: u32) -> Vec<u8> {
    grpc_frame(
        &UtxosArg {
            addresses: addresses.to_vec(),
            start_height,
            max_entries,
        }
        .encode_to_vec(),
    )
}

/// The backend's answer body to `body` over `utxos`.
fn answer(utxos: &[Utxo], kind: Kind, body: &[u8]) -> Vec<u8> {
    let arg = UtxosArg::decode(crate::rpc_cache::grpc_message(body).unwrap()).unwrap();
    let wanted: std::collections::HashSet<&str> =
        arg.addresses.iter().map(String::as_str).collect();
    let mut hits: Vec<&Utxo> = utxos
        .iter()
        .filter(|u| wanted.contains(u.address.as_str()) && u.height >= arg.start_height)
        .collect();
    hits.sort_by_key(|u| (u.height, u.tx_index, u.index));
    if arg.max_entries > 0 {
        hits.truncate(arg.max_entries as usize);
    }
    match kind {
        Kind::Stream => hits.iter().flat_map(|u| grpc_frame(&u.reply())).collect(),
        Kind::Unary => {
            let mut list = Vec::new();
            for u in hits {
                let r = u.reply();
                prost::encoding::encode_key(
                    1,
                    prost::encoding::WireType::LengthDelimited,
                    &mut list,
                );
                prost::encoding::encode_varint(r.len() as u64, &mut list);
                list.extend_from_slice(&r);
            }
            grpc_frame(&list)
        }
    }
}

fn path_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Unary => GET_ADDRESS_UTXOS_PATH,
        Kind::Stream => GET_ADDRESS_UTXOS_STREAM_PATH,
    }
}

fn ok_response(data: Vec<u8>) -> RpcResponse {
    let mut frames = Vec::new();
    if !data.is_empty() {
        frames.push(Ok(UpFrame::Data(Bytes::from(data))));
    }
    frames.push(Ok(UpFrame::Trailers(vec![(
        "grpc-status".to_string(),
        "0".to_string(),
    )])));
    RpcResponse {
        status: 200,
        headers: vec![("content-type".to_string(), "application/grpc".to_string())],
        body: futures_util::stream::iter(frames).boxed(),
        backend_tip: None,
    }
}

/// One instance of the model: its tip and outputs.
#[derive(Clone)]
struct Instance {
    tip: (u64, Vec<u8>),
    utxos: Vec<Utxo>,
}

/// What happens at the `n`th UTXO call (0-based) of the mock, before it is answered.
type Hook = Box<dyn Fn(usize, &mut HashMap<SocketAddr, Instance>) + Send + Sync>;

#[derive(Default)]
struct Mock {
    instances: Mutex<HashMap<SocketAddr, Instance>>,
    /// Instances whose `GetLatestBlock` fails.
    tip_fails: Mutex<Vec<SocketAddr>>,
    /// (instance, path, addresses) of every call.
    calls: Mutex<Vec<(SocketAddr, String, Vec<String>)>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    delay: Mutex<Duration>,
    hook: Mutex<Option<Hook>>,
    utxo_calls: AtomicUsize,
    /// An answer without outputs is Trailers-Only (`grpc-status: 0` in the head, no body).
    trailers_only_empty: AtomicBool,
}

fn addr(n: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9000 + n))
}

impl Mock {
    fn new(instances: &[(SocketAddr, Instance)]) -> Arc<Self> {
        let m = Self::default();
        *m.instances.lock() = instances.iter().cloned().collect();
        Arc::new(m)
    }

    fn same(utxos: Vec<Utxo>, n: u16) -> Arc<Self> {
        let inst = Instance {
            tip: (1000, vec![7; 32]),
            utxos,
        };
        let list: Vec<_> = (0..n).map(|i| (addr(i), inst.clone())).collect();
        Self::new(&list)
    }

    fn utxo_calls(&self) -> Vec<(SocketAddr, Vec<String>)> {
        self.calls
            .lock()
            .iter()
            .filter(|(_, p, _)| p != crate::lwd_endpoints::GET_LATEST_BLOCK_PATH)
            .map(|(a, _, ad)| (*a, ad.clone()))
            .collect()
    }
}

struct MockBackend(Arc<Mock>);

impl SplitBackend for MockBackend {
    fn instances(
        &self,
        _path: &str,
        _body: &[u8],
        n: usize,
    ) -> BoxFuture<'static, Vec<SocketAddr>> {
        let mut addrs: Vec<SocketAddr> = self.0.instances.lock().keys().copied().collect();
        addrs.sort();
        addrs.truncate(n);
        Box::pin(async move { addrs })
    }

    fn call_at(
        &self,
        at: SocketAddr,
        path: String,
        body: Vec<u8>,
        _request_id: Option<uuid::Uuid>,
        _headers: Vec<(String, String)>,
        _end: Instant,
    ) -> BoxFuture<'static, Result<RpcResponse>> {
        let m = self.0.clone();
        Box::pin(async move {
            if path == crate::lwd_endpoints::GET_LATEST_BLOCK_PATH {
                m.calls.lock().push((at, path, Vec::new()));
                if m.tip_fails.lock().contains(&at) {
                    return Err(anyhow!("HTTP: connection refused"));
                }
                let (h, hash) = m.instances.lock()[&at].tip.clone();
                return Ok(ok_response(grpc_frame(
                    &BlockId { height: h, hash }.encode_to_vec(),
                )));
            }
            let arg = UtxosArg::decode(crate::rpc_cache::grpc_message(&body).unwrap()).unwrap();
            m.calls
                .lock()
                .push((at, path.clone(), arg.addresses.clone()));
            let n = m.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            m.max_in_flight.fetch_max(n, Ordering::SeqCst);
            // An address `…-dNN` makes its chunk take NN ms.
            let delay = arg
                .addresses
                .iter()
                .find_map(|a| a.rsplit_once("-d").and_then(|(_, ms)| ms.parse().ok()))
                .map_or(*m.delay.lock(), Duration::from_millis);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let call = m.utxo_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = m.hook.lock().as_ref() {
                hook(call, &mut m.instances.lock());
            }
            m.in_flight.fetch_sub(1, Ordering::SeqCst);
            if arg.addresses.iter().any(|a| a.starts_with("late")) {
                // No head within the call's deadline.
                return Err(crate::lwd_endpoints::RequestError::Timeout.into());
            }
            if arg.addresses.iter().any(|a| a.starts_with("busy")) {
                // What `LwdSources::stream` answers for these reads, which are heavy.
                return Err(anyhow!(crate::lwd::BUSY_HEAVY));
            }
            if let Some(a) = arg.addresses.iter().find(|a| a.starts_with("bad")) {
                // A trailers-only error answer, the status named by the address.
                let code = a
                    .trim_start_matches("bad")
                    .split('-')
                    .next()
                    .unwrap()
                    .to_string();
                return Ok(RpcResponse {
                    status: 200,
                    headers: vec![
                        ("content-type".to_string(), "application/grpc".to_string()),
                        ("grpc-status".to_string(), code),
                        ("grpc-message".to_string(), "invalid".to_string()),
                    ],
                    body: futures_util::stream::empty().boxed(),
                    backend_tip: None,
                });
            }
            let utxos = m.instances.lock()[&at].utxos.clone();
            let kind = if path == GET_ADDRESS_UTXOS_PATH {
                Kind::Unary
            } else {
                Kind::Stream
            };
            let data = answer(&utxos, kind, &body);
            if kind == Kind::Stream
                && data.is_empty()
                && m.trailers_only_empty.load(Ordering::SeqCst)
            {
                return Ok(RpcResponse {
                    status: 200,
                    headers: vec![
                        ("content-type".to_string(), "application/grpc".to_string()),
                        ("grpc-status".to_string(), "0".to_string()),
                    ],
                    body: futures_util::stream::empty().boxed(),
                    backend_tip: None,
                });
            }
            Ok(ok_response(data))
        })
    }
}

fn settings(request: usize, max: usize) -> SplitSettings {
    SplitSettings {
        addresses: 16,
        request_inflight: request,
        max_inflight: max,
    }
}

struct Got {
    status: u16,
    headers: Vec<(String, String)>,
    data: Vec<u8>,
    trailers: Vec<(String, String)>,
    error: Option<String>,
    backend_tip: Option<u64>,
}

async fn read(resp: RpcResponse) -> Got {
    let mut got = Got {
        status: resp.status,
        headers: resp.headers,
        data: Vec::new(),
        trailers: Vec::new(),
        error: None,
        backend_tip: resp.backend_tip,
    };
    let mut body = resp.body;
    while let Some(f) = body.next().await {
        match f {
            Ok(UpFrame::Data(d)) => got.data.extend_from_slice(&d),
            Ok(UpFrame::Trailers(t)) => got.trailers.extend(t),
            Err(e) => got.error = Some(e.to_string()),
        }
    }
    got
}

/// The split's answer to `body` (None: it sent the request unsplit).
async fn split(
    splitter: &Splitter,
    mock: &Arc<Mock>,
    kind: Kind,
    body: &[u8],
) -> Option<Result<Got>> {
    let plan = splitter.plan(path_of(kind), body)?;
    match splitter
        .run(
            Arc::new(MockBackend(mock.clone())),
            plan,
            path_of(kind),
            None,
            &[],
            Instant::now() + Duration::from_secs(30),
        )
        .await
    {
        Split::Answer(Ok(r)) => Some(Ok(read(r).await)),
        Split::Answer(Err(e)) => Some(Err(e)),
        Split::Unsplit => None,
    }
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i:03}")).collect()
}

/// `per` outputs for each of `addresses`, each in a transaction of its own, at heights from
/// 100 on (distinct heights per address, so the merge never meets two transactions at one
/// height).
fn spread(addresses: &[String], per: usize) -> Vec<Utxo> {
    let mut out = Vec::new();
    for (a, address) in addresses.iter().enumerate() {
        for k in 0..per {
            let n = (a * per + k) as u64;
            out.push(Utxo {
                address: address.clone(),
                txid: txid(n),
                index: k as i32,
                height: 100 + n,
                tx_index: 1,
            });
        }
    }
    out
}

#[test]
fn only_many_distinct_addresses_with_max_entries_zero_are_split() {
    let a = names("t", 200);
    let quiet = |p: &str, b: &[u8]| plan(p, b, 16).err();
    // At most 16 distinct addresses, other RPCs, the split off, bodies that are not one message.
    assert_eq!(
        quiet(GET_ADDRESS_UTXOS_PATH, &body_of(&a[..16], 0, 0)),
        Some(Unsplit::Quiet)
    );
    let mut repeated = a[..16].to_vec();
    repeated.extend_from_slice(&a[..8]);
    assert_eq!(
        quiet(GET_ADDRESS_UTXOS_PATH, &body_of(&repeated, 0, 0)),
        Some(Unsplit::Quiet)
    );
    assert_eq!(
        quiet(
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalance",
            &body_of(&a, 0, 0)
        ),
        Some(Unsplit::Quiet)
    );
    assert_eq!(
        plan(GET_ADDRESS_UTXOS_PATH, &body_of(&a, 0, 0), 0).err(),
        Some(Unsplit::Quiet)
    );
    let mut two = body_of(&a, 0, 0);
    two.extend_from_slice(&body_of(&a, 0, 0));
    assert_eq!(quiet(GET_ADDRESS_UTXOS_PATH, &two), Some(Unsplit::Quiet));
    // Counted: maxEntries, too many addresses, a body that does not encode back the same.
    assert_eq!(
        quiet(GET_ADDRESS_UTXOS_STREAM_PATH, &body_of(&a, 0, 5)),
        Some(Unsplit::Counted("unsplit_max_entries"))
    );
    let many = names("m", 16 * MAX_CHUNKS + 1);
    assert_eq!(
        quiet(GET_ADDRESS_UTXOS_PATH, &body_of(&many, 0, 0)),
        Some(Unsplit::Counted("unsplit_addresses"))
    );
    assert!(plan(
        GET_ADDRESS_UTXOS_PATH,
        &body_of(&many[..16 * MAX_CHUNKS], 0, 0),
        16
    )
    .is_ok());
    let mut odd = UtxosArg {
        addresses: a[..20].to_vec(),
        start_height: 0,
        max_entries: 0,
    }
    .encode_to_vec();
    odd.extend_from_slice(&[0x18, 0x00]); // maxEntries 0, encoded although it is the default
    assert_eq!(
        quiet(GET_ADDRESS_UTXOS_PATH, &grpc_frame(&odd)),
        Some(Unsplit::Counted("unsplit_body"))
    );

    // 17 distinct addresses: chunks of 9 and 8, in request order, repeats dropped where they
    // repeat, startHeight kept, maxEntries 0.
    let mut req = a[..17].to_vec();
    req.insert(3, a[10].clone());
    req.push(a[0].clone());
    let p = plan(GET_ADDRESS_UTXOS_STREAM_PATH, &body_of(&req, 1234, 0), 16).unwrap();
    assert_eq!(p.kind, Kind::Stream);
    let chunks: Vec<UtxosArg> = p
        .chunks
        .iter()
        .map(|c| UtxosArg::decode(crate::rpc_cache::grpc_message(c).unwrap()).unwrap())
        .collect();
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].addresses.len(), 9);
    assert_eq!(chunks[1].addresses.len(), 8);
    let all: Vec<String> = chunks.iter().flat_map(|c| c.addresses.clone()).collect();
    let mut expected = vec![a[0].clone(), a[1].clone(), a[2].clone(), a[10].clone()];
    expected.extend((3..17).filter(|&i| i != 10).map(|i| a[i].clone()));
    assert_eq!(all, expected);
    assert!(chunks
        .iter()
        .all(|c| c.start_height == 1234 && c.max_entries == 0));
    // 256 addresses: 16 chunks of 16.
    let p = plan(GET_ADDRESS_UTXOS_PATH, &body_of(&names("u", 256), 0, 0), 16).unwrap();
    assert_eq!(p.chunks.len(), 16);
}

fn row(height: u64, tx: u64, index: i32) -> Row {
    let u = Utxo {
        address: "t".to_string(),
        txid: txid(tx),
        index,
        height,
        tx_index: 0,
    };
    decode_row(Bytes::from(u.reply())).unwrap()
}

fn key(r: &Row) -> (u64, Vec<u8>, i32) {
    (r.height, r.txid.clone(), r.index)
}

#[test]
fn the_merge_orders_by_height_then_one_transaction_by_output_index() {
    let a = vec![row(5, 1, 0), row(7, 2, 3), row(7, 2, 1), row(9, 4, 0)];
    let b = vec![row(6, 3, 0), row(7, 2, 2), row(7, 2, 0), row(10, 5, 0)];
    let c = vec![row(9, 4, 2)];
    let chunks = [a, b, c];
    let merged = merge(&chunks).unwrap();
    let got: Vec<_> = merged.iter().map(|r| key(r)).collect();
    let want = vec![
        (5, txid(1).to_vec(), 0),
        (6, txid(3).to_vec(), 0),
        (7, txid(2).to_vec(), 0),
        (7, txid(2).to_vec(), 1),
        (7, txid(2).to_vec(), 2),
        (7, txid(2).to_vec(), 3),
        (9, txid(4).to_vec(), 0),
        (9, txid(4).to_vec(), 2),
        (10, txid(5).to_vec(), 0),
    ];
    assert_eq!(got, want);
    // One chunk alone at a height keeps its own order there, whatever the transactions.
    let a = vec![row(5, 9, 1), row(5, 1, 0)];
    let b = vec![row(6, 3, 0)];
    let chunks = [a, b];
    let got: Vec<_> = merge(&chunks).unwrap().iter().map(|r| key(r)).collect();
    assert_eq!(
        got,
        vec![
            (5, txid(9).to_vec(), 1),
            (5, txid(1).to_vec(), 0),
            (6, txid(3).to_vec(), 0)
        ]
    );
}

#[test]
fn the_merge_refuses_what_it_cannot_order() {
    // Two transactions at one height in two chunks: their order in the block is not known.
    assert_eq!(
        merge(&[vec![row(5, 1, 0)], vec![row(5, 2, 0)]]).err(),
        Some(Unmergeable::Order)
    );
    assert_eq!(
        merge(&[vec![row(5, 1, 0), row(5, 2, 0)], vec![row(5, 1, 1)]]).err(),
        Some(Unmergeable::Order)
    );
    // A chunk out of height order, one output twice.
    assert_eq!(
        merge(&[vec![row(6, 1, 0), row(5, 2, 0)]]).err(),
        Some(Unmergeable::Order)
    );
    assert_eq!(
        merge(&[vec![row(5, 1, 0)], vec![row(5, 1, 0)]]).err(),
        Some(Unmergeable::Order)
    );
    // A unary list with another field, a compressed or cut frame.
    let mut list = vec![0x12, 0x00];
    assert_eq!(
        rows(Kind::Unary, &Bytes::from(grpc_frame(&list))).err(),
        Some(Unmergeable::Malformed)
    );
    list.clear();
    let mut compressed = grpc_frame(&row(5, 1, 0).bytes);
    compressed[0] = 1;
    assert_eq!(
        rows(Kind::Stream, &Bytes::from(compressed)).err(),
        Some(Unmergeable::Malformed)
    );
    let mut cut = grpc_frame(&row(5, 1, 0).bytes);
    cut.pop();
    assert_eq!(
        rows(Kind::Stream, &Bytes::from(cut)).err(),
        Some(Unmergeable::Malformed)
    );
    assert_eq!(
        rows(Kind::Unary, &Bytes::new()).err(),
        Some(Unmergeable::Malformed)
    );
}

/// Random outputs of `addresses`: some blocks pay one transaction to several of them (one
/// transaction, several outputs), some pay several transactions at one height.
fn random_utxos(
    rng: &mut rand::rngs::StdRng,
    addresses: &[String],
    blocks: u64,
    several_txs: f64,
) -> Vec<Utxo> {
    let mut out = Vec::new();
    let mut tx = 0u64;
    for height in 1..=blocks {
        if rng.random_bool(0.5) {
            continue;
        }
        let txs = if rng.random_bool(several_txs) {
            rng.random_range(2..4)
        } else {
            1
        };
        for tx_index in 0..txs {
            tx += 1;
            let outputs = rng.random_range(1..4);
            for index in 0..outputs {
                out.push(Utxo {
                    address: addresses[rng.random_range(0..addresses.len())].clone(),
                    txid: txid(tx),
                    index,
                    height,
                    tx_index: tx_index + 1,
                });
            }
        }
    }
    out
}

/// Whether the outputs `utxos` of the chunks of `body` meet at one height in different
/// transactions of different chunks (then the split must decline).
fn ambiguous(utxos: &[Utxo], plan: &Plan, start_height: u64) -> bool {
    let chunk_of: HashMap<String, usize> = plan
        .chunks
        .iter()
        .enumerate()
        .flat_map(|(i, c)| {
            UtxosArg::decode(crate::rpc_cache::grpc_message(c).unwrap())
                .unwrap()
                .addresses
                .into_iter()
                .map(move |a| (a, i))
        })
        .collect();
    let mut per_height: HashMap<u64, Vec<(usize, [u8; 32])>> = HashMap::new();
    for u in utxos.iter().filter(|u| u.height >= start_height) {
        if let Some(&c) = chunk_of.get(&u.address) {
            per_height.entry(u.height).or_default().push((c, u.txid));
        }
    }
    per_height.values().any(|v| {
        let chunks: std::collections::HashSet<_> = v.iter().map(|(c, _)| c).collect();
        let txs: std::collections::HashSet<_> = v.iter().map(|(_, t)| t).collect();
        chunks.len() > 1 && txs.len() > 1
    })
}

#[tokio::test]
async fn a_split_answer_is_the_unsplit_answer_on_random_inputs() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed_0001);
    let (mut split_count, mut declined) = (0, 0);
    for round in 0..300 {
        let kind = if round % 2 == 0 {
            Kind::Stream
        } else {
            Kind::Unary
        };
        let n = rng.random_range(17..120);
        let wallet = names(&format!("w{round}-"), n);
        let others = names(&format!("o{round}-"), 8);
        let mut everyone = wallet.clone();
        everyone.extend(others);
        let blocks = rng.random_range(1..80);
        // Half of the rounds pay one transaction per block, the others sometimes several.
        let several = if round % 4 < 2 { 0.0 } else { 0.1 };
        let utxos = random_utxos(&mut rng, &everyone, blocks, several);
        // Some requests repeat addresses, some ask from a height on.
        let mut req = wallet.clone();
        if rng.random_bool(0.3) {
            for _ in 0..rng.random_range(1..10) {
                let i = rng.random_range(0..wallet.len());
                req.insert(rng.random_range(0..req.len()), wallet[i].clone());
            }
        }
        let start = if rng.random_bool(0.3) {
            rng.random_range(0..40)
        } else {
            0
        };
        let body = body_of(&req, start, 0);
        let mock = Mock::same(utxos.clone(), rng.random_range(1..4));
        let splitter = Splitter::new(settings(rng.random_range(2..6), 16), "test");
        let p = plan(path_of(kind), &body, 16).unwrap();
        let expect_declined = ambiguous(&utxos, &p, start);
        match split(&splitter, &mock, kind, &body).await {
            Some(Ok(got)) => {
                assert!(
                    !expect_declined,
                    "round {round}: merged what it cannot order"
                );
                assert_eq!(got.status, 200);
                assert_eq!(got.data, answer(&utxos, kind, &body), "round {round}");
                assert_eq!(
                    got.trailers,
                    vec![("grpc-status".to_string(), "0".to_string())]
                );
                assert_eq!(got.backend_tip, Some(1000));
                split_count += 1;
            }
            Some(Err(e)) => panic!("round {round}: {e}"),
            None => {
                assert!(
                    expect_declined,
                    "round {round}: declined a mergeable answer"
                );
                declined += 1;
            }
        }
        // No chunk asks for more than 16 addresses, every distinct address is asked once.
        let calls = mock.utxo_calls();
        assert!(calls.iter().all(|(_, a)| a.len() <= 16));
        let asked: Vec<String> = calls.iter().flat_map(|(_, a)| a.clone()).collect();
        let mut sorted = asked.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), asked.len(), "an address asked twice");
        assert_eq!(asked.len(), wallet.len());
    }
    assert!(
        split_count >= 150,
        "split {split_count}, declined {declined}"
    );
    assert!(declined > 0, "the random inputs never met at one height");
}

#[tokio::test]
async fn start_height_goes_to_every_chunk_and_the_answer_starts_there() {
    let wallet = names("s", 40);
    let utxos = spread(&wallet, 3);
    let mock = Mock::same(utxos.clone(), 2);
    let splitter = Splitter::new(settings(4, 16), "test");
    for kind in [Kind::Stream, Kind::Unary] {
        for start in [0, 101, 150, 219, 220, 1000] {
            let body = body_of(&wallet, start, 0);
            let got = split(&splitter, &mock, kind, &body).await.unwrap().unwrap();
            assert_eq!(
                got.data,
                answer(&utxos, kind, &body),
                "{kind:?} from {start}"
            );
            let rows = rows(kind, &Bytes::from(got.data)).unwrap();
            assert!(rows.iter().all(|r| r.height >= start));
            assert_eq!(
                rows.len(),
                utxos.iter().filter(|u| u.height >= start).count()
            );
        }
    }
}

#[tokio::test]
async fn an_empty_answer_is_the_backends_empty_answer() {
    let wallet = names("e", 64);
    let mock = Mock::same(spread(&names("other", 4), 2), 2);
    let splitter = Splitter::new(settings(4, 16), "test");
    let stream = split(&splitter, &mock, Kind::Stream, &body_of(&wallet, 0, 0))
        .await
        .unwrap()
        .unwrap();
    assert!(stream.data.is_empty(), "no message");
    assert_eq!(
        stream.trailers,
        vec![("grpc-status".to_string(), "0".to_string())]
    );
    let unary = split(&splitter, &mock, Kind::Unary, &body_of(&wallet, 0, 0))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unary.data, vec![0, 0, 0, 0, 0], "one empty list");
    assert_eq!(
        unary.data,
        answer(&[], Kind::Unary, &body_of(&wallet, 0, 0))
    );
    assert_eq!(
        unary.headers,
        vec![("content-type".to_string(), "application/grpc".to_string())]
    );
}

#[tokio::test]
async fn a_failed_chunk_fails_the_request_with_the_first_failure_in_request_order() {
    let splitter = Splitter::new(settings(2, 16), "test");
    // 64 addresses: chunks 0..4 of 16. Chunk 1 is refused with status 3, chunk 2 with 5.
    let mut wallet = names("f", 64);
    wallet[20] = "bad3-x".to_string();
    wallet[40] = "bad5-y".to_string();
    let mock = Mock::same(spread(&wallet, 1), 1);
    *mock.delay.lock() = Duration::from_millis(5);
    for kind in [Kind::Stream, Kind::Unary] {
        let got = split(&splitter, &mock, kind, &body_of(&wallet, 0, 0))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.status, 200);
        assert!(got.data.is_empty(), "no message of a failed request");
        assert!(got
            .headers
            .iter()
            .any(|(k, v)| k == "grpc-status" && v == "3"));
    }
    // No chunk is started after a failure: the last chunk (48..64) is never asked.
    assert!(mock
        .utxo_calls()
        .iter()
        .all(|(_, a)| !a.contains(&"f063".to_string())));

    // The later chunk fails first: the earlier one's failure, in request order, still wins.
    let mut wallet = names("o", 32);
    wallet[3] = "bad3-d80".to_string();
    wallet[20] = "bad5-d1".to_string();
    let mock = Mock::same(Vec::new(), 2);
    let got = split(&splitter, &mock, Kind::Stream, &body_of(&wallet, 0, 0))
        .await
        .unwrap()
        .unwrap();
    assert!(got
        .headers
        .iter()
        .any(|(k, v)| k == "grpc-status" && v == "3"));
    assert_eq!(mock.utxo_calls().len(), 2, "both were in flight");

    // A chunk without a head within its deadline fails the request as the one call would.
    let mut wallet = names("g", 40);
    wallet[30] = "late-1".to_string();
    let mock = Mock::same(Vec::new(), 2);
    let err = split(&splitter, &mock, Kind::Stream, &body_of(&wallet, 0, 0))
        .await
        .unwrap()
        .err()
        .unwrap();
    assert!(err.to_string().contains("deadline"), "{err}");
    // One the concurrency limit refused has the request sent unsplit: the one call needs one
    // permit, not several.
    let network = "split-busy";
    let splitter_busy = Splitter::new(settings(2, 16), network);
    let before =
        crate::health::lwd_utxo_split_count(network, "GetAddressUtxos", "chunk_unanswered");
    wallet[30] = "busy-1".to_string();
    assert!(
        split(&splitter_busy, &mock, Kind::Unary, &body_of(&wallet, 0, 0))
            .await
            .is_none()
    );
    assert_eq!(
        crate::health::lwd_utxo_split_count(network, "GetAddressUtxos", "chunk_unanswered"),
        before + 1
    );

    // A stream whose body breaks after its head: the request's stream breaks too.
    struct Broken(Arc<Mock>);
    impl SplitBackend for Broken {
        fn instances(&self, p: &str, b: &[u8], n: usize) -> BoxFuture<'static, Vec<SocketAddr>> {
            MockBackend(self.0.clone()).instances(p, b, n)
        }
        fn call_at(
            &self,
            at: SocketAddr,
            path: String,
            body: Vec<u8>,
            id: Option<uuid::Uuid>,
            h: Vec<(String, String)>,
            end: Instant,
        ) -> BoxFuture<'static, Result<RpcResponse>> {
            let inner =
                MockBackend(self.0.clone()).call_at(at, path.clone(), body.clone(), id, h, end);
            Box::pin(async move {
                let mut r = inner.await?;
                if path == GET_ADDRESS_UTXOS_STREAM_PATH
                    && String::from_utf8_lossy(&body).contains("h010")
                {
                    r.body = futures_util::stream::iter(vec![
                        Ok(UpFrame::Data(Bytes::from_static(&[0, 0, 0, 0, 1]))),
                        Err(anyhow!("frame timeout")),
                    ])
                    .boxed();
                }
                Ok(r)
            })
        }
    }
    let wallet = names("h", 40);
    let mock = Mock::same(spread(&wallet, 1), 2);
    let plan = splitter
        .plan(GET_ADDRESS_UTXOS_STREAM_PATH, &body_of(&wallet, 0, 0))
        .unwrap();
    let Split::Answer(Ok(resp)) = splitter
        .run(
            Arc::new(Broken(mock)),
            plan,
            GET_ADDRESS_UTXOS_STREAM_PATH,
            None,
            &[],
            Instant::now() + Duration::from_secs(30),
        )
        .await
    else {
        panic!("a failed answer");
    };
    let got = read(resp).await;
    assert!(got.data.is_empty());
    assert_eq!(got.error.as_deref(), Some("frame timeout"));
}

#[tokio::test]
async fn chunks_in_flight_stay_within_the_request_and_process_bounds() {
    let wallet = names("c", 160); // 10 chunks
    let utxos = spread(&wallet, 1);
    let mock = Mock::same(utxos.clone(), 3);
    *mock.delay.lock() = Duration::from_millis(20);
    let splitter = Splitter::new(settings(3, 16), "test");
    let body = body_of(&wallet, 0, 0);
    let got = split(&splitter, &mock, Kind::Stream, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.data, answer(&utxos, Kind::Stream, &body));
    assert_eq!(mock.max_in_flight.load(Ordering::SeqCst), 3, "per request");
    // The chunks went to the three instances, one after another.
    let calls = mock.utxo_calls();
    for i in 0..3u16 {
        assert!(calls.iter().filter(|(a, _)| *a == addr(i)).count() >= 3);
    }

    // Three requests at once under a process bound of 5: the first takes 3 permits, the
    // second the 2 left, the third finds none free and is sent unsplit; never more than 5
    // chunks in flight.
    let mock = Mock::same(utxos.clone(), 3);
    *mock.delay.lock() = Duration::from_millis(20);
    let splitter = Arc::new(Splitter::new(settings(3, 5), "test"));
    let run = |s: Arc<Splitter>, m: Arc<Mock>| {
        let body = body.clone();
        async move {
            split(&s, &m, Kind::Unary, &body)
                .await
                .map(|r| r.unwrap().data)
        }
    };
    let (a, b, c) = tokio::join!(
        run(splitter.clone(), mock.clone()),
        run(splitter.clone(), mock.clone()),
        run(splitter.clone(), mock.clone())
    );
    assert_eq!(mock.max_in_flight.load(Ordering::SeqCst), 5, "per process");
    let unsplit = [&a, &b, &c].iter().filter(|r| r.is_none()).count();
    assert_eq!(
        unsplit, 1,
        "3 + 2 permits split, the third request is sent unsplit"
    );
    assert_eq!(splitter.free_permits(), 5, "every permit came back");
    for r in [a, b, c].into_iter().flatten() {
        assert_eq!(r, answer(&utxos, Kind::Unary, &body));
    }
    // The permits come back: alone, a request gets its three again.
    mock.max_in_flight.store(0, Ordering::SeqCst);
    assert!(run(splitter.clone(), mock.clone()).await.is_some());
    assert_eq!(mock.max_in_flight.load(Ordering::SeqCst), 3);
    let one = Arc::new(Splitter::new(
        SplitSettings {
            addresses: 16,
            request_inflight: 4,
            max_inflight: 1,
        },
        "test",
    ));
    assert!(
        run(one, mock.clone()).await.is_none(),
        "one permit: unsplit"
    );
}

#[tokio::test]
async fn every_chunk_is_answered_at_one_tip_or_the_request_is_sent_unsplit() {
    let wallet = names("p", 64);
    let utxos = spread(&wallet, 2);
    let network = "split-tips";
    let splitter = Splitter::new(settings(4, 16), network);
    let body = body_of(&wallet, 0, 0);
    let count =
        |rpc: &str, outcome: &str| crate::health::lwd_utxo_split_count(network, rpc, outcome);
    let moved = count("GetAddressUtxosStream", "tip_moved");

    // A block comes during the chunks: one instance moves to it (its outputs unchanged). The
    // answers cannot be told apart by their outputs: unsplit.
    let mock = Mock::same(utxos.clone(), 2);
    *mock.hook.lock() = Some(Box::new(|call, instances| {
        if call == 1 {
            let i = instances.get_mut(&addr(1)).unwrap();
            i.tip = (1001, vec![8; 32]);
        }
    }));
    assert!(split(&splitter, &mock, Kind::Stream, &body).await.is_none());
    assert_eq!(count("GetAddressUtxosStream", "tip_moved"), moved + 1);
    let moved_unary = count("GetAddressUtxos", "tip_moved");

    // A reorg at the same height (another hash) during the chunks: unsplit as well.
    let mock = Mock::same(utxos.clone(), 2);
    *mock.hook.lock() = Some(Box::new(|call, instances| {
        if call == 2 {
            instances.get_mut(&addr(0)).unwrap().tip = (1000, vec![9; 32]);
        }
    }));
    assert!(split(&splitter, &mock, Kind::Unary, &body).await.is_none());
    assert_eq!(count("GetAddressUtxos", "tip_moved"), moved_unary + 1);

    // An output above the tip the instance named: unsplit.
    let mut above = utxos.clone();
    above.push(Utxo {
        address: wallet[5].clone(),
        txid: txid(99_999),
        index: 0,
        height: 1001,
        tx_index: 1,
    });
    let mock = Mock::same(above, 2);
    assert!(split(&splitter, &mock, Kind::Stream, &body).await.is_none());
    assert_eq!(count("GetAddressUtxosStream", "tip_moved"), moved + 2);

    // Instances at different tips before the chunks: only those at the highest tip (height
    // and hash) take chunks.
    let at = |h: u64, hash: u8| Instance {
        tip: (h, vec![hash; 32]),
        utxos: utxos.clone(),
    };
    let mock = Mock::new(&[
        (addr(0), at(999, 7)),
        (addr(1), at(1000, 7)),
        (addr(2), at(1000, 7)),
        (addr(3), at(1000, 6)),
    ]);
    let got = split(&splitter, &mock, Kind::Stream, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.data, answer(&utxos, Kind::Stream, &body));
    assert_eq!(got.backend_tip, Some(1000));
    let used: std::collections::HashSet<SocketAddr> =
        mock.utxo_calls().iter().map(|(a, _)| *a).collect();
    // addr(0) is behind; addr(3) names another block at 1000, which two others outvote.
    assert_eq!(used, [addr(1), addr(2)].into());

    // No instance answers its tip: unsplit, no chunk sent.
    let unknown = count("GetAddressUtxosStream", "tip_unknown");
    let mock = Mock::same(utxos.clone(), 2);
    *mock.tip_fails.lock() = vec![addr(0), addr(1)];
    assert!(split(&splitter, &mock, Kind::Stream, &body).await.is_none());
    assert!(mock.utxo_calls().is_empty());
    assert_eq!(count("GetAddressUtxosStream", "tip_unknown"), unknown + 1);
    // One of two answers: the chunks go to that one only.
    let mock = Mock::same(utxos.clone(), 2);
    *mock.tip_fails.lock() = vec![addr(0)];
    let got = split(&splitter, &mock, Kind::Unary, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.data, answer(&utxos, Kind::Unary, &body));
    assert!(mock.utxo_calls().iter().all(|(a, _)| *a == addr(1)));
    // No instance to send chunks to (no LWD_ENDPOINTS): unsplit, nothing counted, no permit
    // taken.
    let outcomes =
        ["no_permit", "tip_unknown", "tip_moved", "split"].map(|o| count("GetAddressUtxos", o));
    let mock = Mock::new(&[]);
    assert!(split(&splitter, &mock, Kind::Unary, &body).await.is_none());
    assert_eq!(
        ["no_permit", "tip_unknown", "tip_moved", "split"].map(|o| count("GetAddressUtxos", o)),
        outcomes
    );
    assert_eq!(splitter.free_permits(), 16);
}

#[tokio::test]
async fn chunk_answers_over_the_byte_bound_have_the_request_sent_unsplit() {
    let network = "split-bytes";
    // 64 addresses, each paid with a 400 kB script: about 6.4 MB per chunk of 16.
    let wallet = names("big", 64);
    let mock = Mock::same(spread(&wallet, 1), 2);
    let splitter = Splitter::new(settings(2, 16), network);
    let before = crate::health::lwd_utxo_split_count(network, "GetAddressUtxosStream", "oversize");
    assert!(
        split(&splitter, &mock, Kind::Stream, &body_of(&wallet, 0, 0))
            .await
            .is_none()
    );
    assert_eq!(
        crate::health::lwd_utxo_split_count(network, "GetAddressUtxosStream", "oversize"),
        before + 1
    );
    assert!(
        mock.utxo_calls().len() < 4,
        "chunks after the bound are not started"
    );
}

#[tokio::test]
async fn trailers_only_chunks_merge_into_one_answer() {
    let wallet = names("q", 48);
    // Only the second chunk has outputs; the others answer Trailers-Only.
    let utxos = spread(&wallet[16..32], 2);
    let mock = Mock::same(utxos.clone(), 2);
    mock.trailers_only_empty.store(true, Ordering::SeqCst);
    let splitter = Splitter::new(settings(4, 16), "test");
    let body = body_of(&wallet, 0, 0);
    let got = split(&splitter, &mock, Kind::Stream, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.data, answer(&utxos, Kind::Stream, &body));
    assert!(
        got.headers.iter().all(|(k, _)| !k.starts_with("grpc-")),
        "{:?}",
        got.headers
    );
    assert_eq!(
        got.trailers,
        vec![("grpc-status".to_string(), "0".to_string())]
    );
    // Every chunk Trailers-Only: an empty answer, status 0.
    let none = names("n", 48);
    let got = split(&splitter, &mock, Kind::Stream, &body_of(&none, 0, 0))
        .await
        .unwrap()
        .unwrap();
    assert!(got.data.is_empty());
    let status = got
        .trailers
        .iter()
        .chain(&got.headers)
        .find(|(k, _)| k == "grpc-status")
        .map(|(_, v)| v.as_str());
    assert_eq!(status, Some("0"));
}

#[tokio::test]
async fn a_chunk_not_started_by_the_deadline_is_not_sent() {
    // 4 chunks, 2 at once, 1 s each, a deadline of 500 ms: the last two are not sent.
    let wallet = names("t", 64);
    let mock = Mock::same(spread(&wallet, 1), 2);
    *mock.delay.lock() = Duration::from_secs(1);
    let splitter = Splitter::new(settings(2, 16), "test");
    let plan = splitter
        .plan(GET_ADDRESS_UTXOS_PATH, &body_of(&wallet, 0, 0))
        .unwrap();
    let split = splitter
        .run(
            Arc::new(MockBackend(mock.clone())),
            plan,
            GET_ADDRESS_UTXOS_PATH,
            None,
            &[],
            Instant::now() + Duration::from_millis(500),
        )
        .await;
    let Split::Answer(Err(e)) = split else {
        panic!("the request fails with the deadline");
    };
    assert!(e.to_string().contains("deadline"), "{e}");
    assert_eq!(mock.utxo_calls().len(), 2);
    // No time left at all: no chunk is sent.
    let mock = Mock::same(Vec::new(), 2);
    let plan = splitter
        .plan(GET_ADDRESS_UTXOS_PATH, &body_of(&wallet, 0, 0))
        .unwrap();
    let split = splitter
        .run(
            Arc::new(MockBackend(mock.clone())),
            plan,
            GET_ADDRESS_UTXOS_PATH,
            None,
            &[],
            Instant::now(),
        )
        .await;
    assert!(!matches!(split, Split::Answer(Ok(_))));
    assert!(mock.utxo_calls().is_empty());
}

#[tokio::test]
async fn a_dropped_split_gives_its_permits_back() {
    let wallet = names("z", 64);
    let mock = Mock::same(spread(&wallet, 1), 2);
    *mock.delay.lock() = Duration::from_secs(30);
    let splitter = Arc::new(Splitter::new(settings(4, 16), "test"));
    let task = {
        let (s, m) = (splitter.clone(), mock.clone());
        let body = body_of(&wallet, 0, 0);
        tokio::spawn(async move { split(&s, &m, Kind::Stream, &body).await.is_some() })
    };
    for _ in 0..200 {
        if mock.in_flight.load(Ordering::SeqCst) == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        splitter.free_permits(),
        12,
        "4 chunks in flight hold 4 permits"
    );
    task.abort();
    let _ = task.await;
    assert_eq!(splitter.free_permits(), 16);
}

#[tokio::test]
async fn answers_over_the_bounds_are_sent_unsplit() {
    // More than UNARY_MAX_ROWS outputs in a unary answer.
    let wallet = names("b", 32);
    let mut utxos = Vec::new();
    for (i, a) in wallet.iter().enumerate() {
        for k in 0..(UNARY_MAX_ROWS / 32 + 1) {
            utxos.push(Utxo {
                address: a.clone(),
                txid: txid((i * 100_000 + k) as u64),
                index: 0,
                height: (i * 100_000 + k) as u64 + 1,
                tx_index: 1,
            });
        }
    }
    let inst = Instance {
        tip: (u64::MAX, vec![7; 32]),
        utxos,
    };
    let big = Mock::new(&[(addr(0), inst.clone()), (addr(1), inst)]);
    let splitter = Splitter::new(settings(4, 16), "test");
    let body = body_of(&wallet, 0, 0);
    assert!(split(&splitter, &big, Kind::Unary, &body).await.is_none());
    // The stream has no such cap.
    assert!(split(&splitter, &big, Kind::Stream, &body).await.is_some());
}

/// A lightwalletd instance (h2c) that answers `GetLatestBlock` and the UTXO reads from
/// `utxos`, recording the addresses of each UTXO read.
async fn model_lwd(utxos: Arc<Vec<Utxo>>, seen: Arc<Mutex<Vec<Vec<String>>>>) -> SocketAddr {
    model_lwd_mode(utxos, seen, Mode::Answers).await
}

/// How a [`model_lwd_mode`] instance misbehaves.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Answers,
    /// Every UTXO read is reset instead of answered (a transport error at the caller).
    ResetsReads,
    /// `GetLatestBlock` is never answered.
    TipHangs,
}

/// [`model_lwd`], misbehaving as `mode` says.
async fn model_lwd_mode(
    utxos: Arc<Vec<Utxo>>,
    seen: Arc<Mutex<Vec<Vec<String>>>>,
    mode: Mode,
) -> SocketAddr {
    use hyper::body::Frame;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (utxos, seen) = (utxos.clone(), seen.clone());
            let service =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (utxos, seen) = (utxos.clone(), seen.clone());
                    async move {
                        use http_body_util::BodyExt;
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        let data = if path == crate::lwd_endpoints::GET_LATEST_BLOCK_PATH {
                            if mode == Mode::TipHangs {
                                tokio::time::sleep(Duration::from_secs(60)).await;
                            }
                            grpc_frame(
                                &BlockId {
                                    height: 1000,
                                    hash: vec![7; 32],
                                }
                                .encode_to_vec(),
                            )
                        } else if mode == Mode::ResetsReads {
                            return Err(std::io::Error::other("reset"));
                        } else {
                            let arg =
                                UtxosArg::decode(crate::rpc_cache::grpc_message(&body).unwrap())
                                    .unwrap();
                            seen.lock().push(arg.addresses);
                            let kind = if path == GET_ADDRESS_UTXOS_PATH {
                                Kind::Unary
                            } else {
                                Kind::Stream
                            };
                            answer(&utxos, kind, &body)
                        };
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let frames = futures_util::stream::iter(vec![
                            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(data))),
                            Ok(Frame::trailers(trailers)),
                        ]);
                        Ok::<_, std::io::Error>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(http_body_util::StreamBody::new(frames))
                                .unwrap(),
                        )
                    }
                });
            tokio::spawn(async move {
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
            });
        }
    });
    at
}

/// The whole path: `LwdSources` as the request path calls it, two lightwalletd instances on
/// the wire. With the split on, no instance is asked more than 16 addresses at once and the
/// answer is the one a single read gets; with it off (as before), one read asks all of them.
#[tokio::test]
async fn the_request_path_splits_a_many_address_read_into_reads_of_16() {
    use crate::singleflight::RpcSource;
    let wallet = names("r", 40);
    let utxos = Arc::new(spread(&wallet, 2));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let a = model_lwd(utxos.clone(), seen.clone()).await;
    let b = model_lwd(utxos.clone(), seen.clone()).await;
    let config = crate::config::Config {
        lwd_addr: a.to_string(),
        lwd_timeout_secs: 10,
        ..crate::config::test_config()
    };
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let on = crate::lwd::LwdSources::new(config.clone(), sem.clone())
        .with_utxo_split(SplitSettings::default())
        .with_split_instances(vec![a, b]);
    for kind in [Kind::Stream, Kind::Unary] {
        seen.lock().clear();
        let body = body_of(&wallet, 0, 0);
        let resp = on
            .call_with_headers(path_of(kind).to_string(), body.clone(), None, Vec::new())
            .await
            .unwrap();
        let got = read(resp).await;
        assert_eq!(got.data, answer(&utxos, kind, &body), "{kind:?}");
        assert_eq!(
            got.trailers,
            vec![("grpc-status".to_string(), "0".to_string())]
        );
        let calls = seen.lock().clone();
        assert_eq!(calls.len(), 3, "{kind:?}: 40 addresses in 3 reads");
        assert!(calls.iter().all(|c| c.len() <= 16), "{kind:?}: {calls:?}");
    }
    // Off: one read of every address.
    let off = crate::lwd::LwdSources::new(config, sem)
        .with_utxo_split(SplitSettings {
            addresses: 0,
            ..SplitSettings::default()
        })
        .with_split_instances(vec![a, b]);
    seen.lock().clear();
    let body = body_of(&wallet, 0, 0);
    let resp = off
        .call_with_headers(
            GET_ADDRESS_UTXOS_STREAM_PATH.to_string(),
            body.clone(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(read(resp).await.data, answer(&utxos, Kind::Stream, &body));
    assert_eq!(
        seen.lock().iter().map(Vec::len).collect::<Vec<_>>(),
        vec![40]
    );
}

/// An instance that answers its tip but not the chunk (a transport error): the request is
/// sent unsplit (here to `LWD_ADDR`, there being no instance list in tests) and gets the
/// answer of the one read.
#[tokio::test]
async fn a_chunk_its_instance_does_not_answer_has_the_request_sent_unsplit() {
    use crate::singleflight::RpcSource;
    let wallet = names("x", 40);
    let utxos = Arc::new(spread(&wallet, 1));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let good = model_lwd(utxos.clone(), seen.clone()).await;
    let resets = model_lwd_mode(
        utxos.clone(),
        Arc::new(Mutex::new(Vec::new())),
        Mode::ResetsReads,
    )
    .await;
    let config = crate::config::Config {
        lwd_addr: good.to_string(),
        lwd_timeout_secs: 10,
        ..crate::config::test_config()
    };
    let network = config.network.clone();
    let before =
        crate::health::lwd_utxo_split_count(&network, "GetAddressUtxosStream", "chunk_unanswered");
    let sources = crate::lwd::LwdSources::new(config, Arc::new(tokio::sync::Semaphore::new(64)))
        .with_utxo_split(SplitSettings::default())
        .with_split_instances(vec![good, resets]);
    let body = body_of(&wallet, 0, 0);
    let resp = sources
        .call_with_headers(
            GET_ADDRESS_UTXOS_STREAM_PATH.to_string(),
            body.clone(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(read(resp).await.data, answer(&utxos, Kind::Stream, &body));
    assert_eq!(
        crate::health::lwd_utxo_split_count(&network, "GetAddressUtxosStream", "chunk_unanswered"),
        before + 1
    );
    // The answer came from one read of all 40 addresses.
    assert!(seen.lock().iter().any(|c| c.len() == 40));
}

#[test]
fn a_refusal_of_the_concurrency_limit_leaves_the_request_to_be_sent_as_it_is() {
    assert!(unanswered(&anyhow!(crate::lwd::BUSY)));
    assert!(unanswered(&anyhow!(crate::lwd::BUSY_HEAVY)));
    let deadline = anyhow::Error::from(crate::lwd_endpoints::RequestError::Timeout);
    assert!(!unanswered(&deadline), "the deadline is a failure");
    assert!(
        !unanswered(&anyhow!("HTTP: connection reset")),
        "not a typed transport error"
    );
}

#[tokio::test]
async fn a_request_asks_as_many_tips_as_it_holds_chunk_permits() {
    // 4 chunks, 3 instances, but only 2 chunk permits in the process: 2 tip checks before the
    // chunks and 2 after, never 3.
    let wallet = names("k", 64);
    let utxos = spread(&wallet, 1);
    let mock = Mock::same(utxos.clone(), 3);
    let splitter = Splitter::new(settings(4, 2), "test");
    let body = body_of(&wallet, 0, 0);
    let got = split(&splitter, &mock, Kind::Stream, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.data, answer(&utxos, Kind::Stream, &body));
    let tips: Vec<SocketAddr> = mock
        .calls
        .lock()
        .iter()
        .filter(|(_, p, _)| p == crate::lwd_endpoints::GET_LATEST_BLOCK_PATH)
        .map(|(a, _, _)| *a)
        .collect();
    assert_eq!(tips.len(), 4, "{tips:?}");
    let used: std::collections::HashSet<_> = tips.iter().collect();
    assert_eq!(used.len(), 2);
}

/// The request path when the instances do not answer their tip within the call's deadline:
/// nothing is left for the request sent as it is, which fails with the deadline; no UTXO read
/// reaches an instance.
#[tokio::test]
async fn a_split_that_used_up_the_deadline_sends_nothing_more() {
    use crate::singleflight::RpcSource;
    let wallet = names("y", 40);
    let utxos = Arc::new(spread(&wallet, 1));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let a = model_lwd_mode(utxos.clone(), seen.clone(), Mode::TipHangs).await;
    let b = model_lwd_mode(utxos.clone(), seen.clone(), Mode::TipHangs).await;
    let config = crate::config::Config {
        lwd_addr: a.to_string(),
        lwd_timeout_secs: 1,
        ..crate::config::test_config()
    };
    let sources = crate::lwd::LwdSources::new(config, Arc::new(tokio::sync::Semaphore::new(64)))
        .with_utxo_split(SplitSettings::default())
        .with_split_instances(vec![a, b]);
    let started = Instant::now();
    let result = sources
        .call_with_headers(
            GET_ADDRESS_UTXOS_PATH.to_string(),
            body_of(&wallet, 0, 0),
            None,
            Vec::new(),
        )
        .await;
    let err = result.err().expect("the deadline");
    assert!(err.to_string().contains("deadline"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(seen.lock().is_empty(), "no UTXO read was sent");
}
