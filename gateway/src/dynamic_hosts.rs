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

//! Dynamic third-party hosts (`DYNAMIC_HOST_SOURCES`).
//!
//! Problem: `BACKENDS` is a static map. A service whose operators publish their server list in a
//! JSON document can add a server at any time; wallets pick it, the gateway answers `403 unknown
//! authority` until it is redeployed with a longer map.
//!
//! A *source* is the URL of such a document plus, per list in it, a JSON pointer to an array of
//! URLs and the routes the listed hosts get. Each source is fetched periodically; the hosts it
//! lists are served like a `BACKENDS` alias whose target is the host itself (`:authority`
//! `vote.example.org` is forwarded to `https://vote.example.org<path>`), restricted to the
//! list's routes.
//!
//! Rules (the gateway must not become an open proxy when a source is wrong or compromised):
//!
//! - **Static wins.** A listed host that is a `BACKENDS` alias or a `GATEWAY_HOSTS` name is never
//!   served from a source; `proxy::resolve_backend` consults the static map first.
//! - A listed URL must be `https://host[:port]` and nothing else: no userinfo, path, query or
//!   fragment; the host is a DNS name (two labels or more, alphabetic last label, no special-use
//!   suffix) or a public dotted-quad IPv4 address; the port is 443 unless the source allows
//!   another. Entries that fail are skipped and counted.
//! - Connections to dynamic hosts resolve through [`PublicResolver`], which hands the connector
//!   only public addresses: a name that resolves to a private, loopback, link-local or otherwise
//!   non-public address is not connected to, whatever it resolved to when it was listed.
//! - Bounded: document size, fetch time, hosts per source, new hosts per refresh.
//! - **Last-known-good.** A failed fetch, an oversized, unparsable, invalid, unsigned (when a
//!   signature is configured) or empty document changes nothing: the hosts of the last accepted
//!   document stay.
//! - The served set is one immutable snapshot behind an atomic pointer; a refresh swaps it.
//!
//! Such documents are usually not signed as a whole (some sign other entries of theirs, not the
//! server list), so a signature is optional: `signature_url` + `signature_keys` verify a
//! detached Ed25519 signature over the document's bytes when the publisher (or a mirror the
//! operator runs) provides one. Without it the controls above bound what a compromised source
//! can add.
//!
//! Each process refreshes on its own; nothing is shared between replicas or kept across restarts.
//!
//! **Post-quantum support.** Every served host is probed for a hybrid (ML-KEM) TLS key exchange
//! ([`crate::pq_tls::probe_addrs`]: one handshake configured as its request connections are, the
//! certificate verified for the host as they verify it), at the addresses [`resolve_connectable`]
//! gives, which is also how its requests' connector resolves ([`PublicResolver`]); the first
//! address that accepts TCP is the one judged. The result is tri-state: `true` (that handshake
//! agreed on a hybrid group), `false` (it agreed on a classical group, or on TLS 1.2 with a
//! server without TLS 1.3), unknown (anything else; the last learned value stays, for at most
//! [`PQ_RESULT_MAX_AGE`]; hosts unknown for [`PQ_UNKNOWN_ALERT_AFTER`] are counted for an
//! alert). It says what a request connection to the host agreed on when probed; a server may
//! answer differently later or from another of its addresses.
//!
//! When: a host is probed when it is first served, again when its list gained or lost a host
//! (but never sooner than [`PQ_PROBE_MIN_INTERVAL`] after its last probe), after an unknown
//! result after [`PQ_PROBE_MIN_INTERVAL`] doubling with each further unknown one up to
//! [`PQ_PROBE_TTL`], and otherwise when its result is about [`PQ_PROBE_TTL`] old (+-10 %). At
//! most [`PQ_PROBE_CONCURRENCY`] probes at once, each within [`PQ_PROBE_TIMEOUT`], at most
//! [`PQ_PROBES_PER_RUN`] per run and [`PQ_PROBES_PER_HOUR`] per hour per process, each source's
//! equal share of the hour reserved: within a source new hosts first, then renewals, then
//! retries, the sources in turn; what does not fit stays due. Resolutions are shared between
//! sources the same way. A
//! probe is tied to the generation of its host's entry: a result that comes back after the
//! host's list changed, after it left or moved to another source, is dropped, and the probe the
//! change asked for still runs.
//!
//! The result orders the published host list (PQ first) and is published with each host
//! (`host_list.rs`; unknown is not published). It never decides whether a host is served or
//! how it is connected to.

use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwap;
use axum::body::Bytes;
use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper_tls::HttpsConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use parking_lot::Mutex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use tracing::{info, warn};

use crate::pq_tls::ProbeOutcome;
use crate::third_party_cache::RateWindow;

/// A route rule, `(METHOD, path pattern)`, in the `BACKENDS_POLICY` grammar.
pub type Rule = (String, String);

/// Sources per gateway.
pub const MAX_SOURCES: usize = 8;
/// Lists per source.
const MAX_LISTS: usize = 8;
/// Hosts per source: default and ceiling of `max_hosts`.
const DEFAULT_MAX_HOSTS: usize = 64;
const MAX_HOSTS_CEILING: usize = 256;
/// New hosts admitted per refresh: default of `max_new_hosts_per_refresh`.
const DEFAULT_MAX_NEW_HOSTS: usize = 8;
/// `refresh_secs`: default and bounds.
const DEFAULT_REFRESH_SECS: u64 = 60;
const MIN_REFRESH_SECS: u64 = 30;
const MAX_REFRESH_SECS: u64 = 86_400;
/// After a failed refresh the next attempt comes after at most this long.
const RETRY_SECS: u64 = 60;
/// `DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES`: default and bounds.
const DEFAULT_MAX_DOCUMENT_BYTES: usize = 256 * 1024;
const MIN_MAX_DOCUMENT_BYTES: usize = 1024;
const MAX_MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
/// `DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS`: default and bounds.
const DEFAULT_FETCH_TIMEOUT_SECS: u64 = 10;
const MAX_FETCH_TIMEOUT_SECS: u64 = 60;
/// A detached signature document: 64 raw bytes or their base64 text.
const MAX_SIGNATURE_BYTES: usize = 1024;
/// A listed URL longer than this is refused.
const MAX_URL_LEN: usize = 512;
/// Host names named in one refresh log line.
const MAX_LOGGED_HOSTS: usize = 16;
/// A host's post-quantum probe result is renewed once it is this old (+-10 %).
pub const PQ_PROBE_TTL: Duration = Duration::from_secs(3600);
/// The shortest time between two probes of one host (a list change waits for it; an unknown
/// result is retried after it).
pub const PQ_PROBE_MIN_INTERVAL: Duration = Duration::from_secs(600);
/// A learned result that probes cannot renew (unknown results) is forgotten after this long.
pub const PQ_RESULT_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// A host unknown for longer than this is counted in `ohttp_dynamic_hosts_pq_unknown_stale`
/// (an alert: probes of it keep failing, which an on-path party dropping them would cause).
pub const PQ_UNKNOWN_ALERT_AFTER: Duration = Duration::from_secs(24 * 3600);
/// One probe in total: resolution, TCP and the TLS handshakes.
pub const PQ_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Probes in flight at once.
pub const PQ_PROBE_CONCURRENCY: usize = 8;
/// Probes one run starts at most (the rest stay due for the next).
pub const PQ_PROBES_PER_RUN: usize = 64;
/// Probes per process per hour at most, all sources together.
pub const PQ_PROBES_PER_HOUR: usize = 512;
/// `ohttp_dynamic_host_pq` series per process at most: the first hosts whose probe ends get
/// one, a series is freed when its host leaves (hosts beyond it are only counted in
/// `ohttp_dynamic_hosts_pq`).
pub const PQ_MAX_HOST_SERIES: usize = 256;
/// How often the probe task looks for results that are due (besides when a list changes).
const PQ_PROBE_TICK: Duration = Duration::from_secs(60);

/// Last labels that never name a public host.
const SPECIAL_USE_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "arpa",
    "test",
    "invalid",
    "onion",
    "lan",
    "home",
    "corp",
];

/// Whether `ip` is an address a dynamic host may be reached at: globally routable unicast.
///
/// Refused: unspecified, loopback, RFC 1918, shared address space (100.64/10), link-local
/// (169.254/16, which holds the instance metadata address), protocol assignments (192.0.0/24),
/// documentation, 6to4 relay anycast, benchmarking, multicast, reserved and broadcast; for IPv6
/// everything outside `2000::/3` (loopback, unique local, link-local, site-local, multicast,
/// IPv4-compatible), the IETF protocol assignments `2001::/23` (Teredo among them),
/// documentation (`2001:db8::/32`, `3fff::/20`) and 6to4 (`2002::/16`). An IPv4-mapped or NAT64
/// (`64:ff9b::/96`) address is judged by the IPv4 address it carries.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => is_public_v4(a),
        IpAddr::V6(a) => is_public_v6(a),
    }
}

fn is_public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224)
}

fn is_public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let embedded_v4 = || {
        Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        )
    };
    // IPv4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::/96): the IPv4 address decides.
    if s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff {
        return is_public_v4(embedded_v4());
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return is_public_v4(embedded_v4());
    }
    // Global unicast only.
    if s[0] & 0xe000 != 0x2000 {
        return false;
    }
    !((s[0] == 0x2001 && s[1] < 0x0200)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || s[0] == 0x2002
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0))
}

/// The resolver of the HTTPS client used for dynamic hosts: the system resolver, with every
/// non-public address removed. A name without a public address does not resolve (the request
/// fails before any connection). The connector connects to exactly the addresses returned
/// here, so the check and the connection use one resolution (no rebinding window). The
/// connector does not call a resolver for an address literal: those are checked by
/// [`parse_host_url`] when listed and by `proxy::resolve_backend_in` for every request.
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicResolver;

impl tower::Service<Name> for PublicResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = std::io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let host = name.as_str().to_string();
        Box::pin(async move {
            // Port 0: the connector sets the URI's port on each address.
            let public = resolve_connectable(&host, 0).await?;
            if public.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "dynamic host has no public address",
                ));
            }
            Ok(public.into_iter())
        })
    }
}

/// The addresses a dynamic host `host` may be connected to on `port`, in resolution order: an
/// IPv4 literal if [`is_connectable`], else the addresses the system resolver gives that are
/// [`is_connectable`] (IPv4 and IPv6, the IPv4-mapped and NAT64 forms judged by the IPv4
/// address, `DYNAMIC_HOSTS_DENY_CIDRS` applied). The one rule of both the requests' resolver
/// ([`PublicResolver`]) and the post-quantum probe. A listed host is never an IPv6 literal
/// ([`parse_host_url`]); one is refused here too.
pub async fn resolve_connectable(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Some(literal) = connectable_literal(host, port) {
        return Ok(literal);
    }
    let resolved = tokio::net::lookup_host((host, port)).await?;
    Ok(public_addresses(resolved))
}

/// For an address literal (or an IPv6 one, never listed): the addresses it may be connected
/// to (the literal if [`is_connectable`], else none). `None` for a name, which needs resolving.
fn connectable_literal(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let ip = IpAddr::V4(ip);
        return Some(if is_connectable(ip) {
            vec![SocketAddr::new(ip, port)]
        } else {
            Vec::new()
        });
    }
    (host.contains(':') || host.starts_with('[')).then(Vec::new)
}

/// System resolutions of probes at once (each on a blocking thread, which a timed-out probe
/// does not stop: its slots are held until the resolution itself returns, so slow resolutions
/// cannot pile up).
const PQ_RESOLUTIONS_AT_ONCE: usize = PQ_PROBE_CONCURRENCY;

/// The resolver slots of one source: an equal share of [`PQ_RESOLUTIONS_AT_ONCE`] among
/// `sources` (at least one), so slow resolutions of one source cannot hold every slot.
fn source_resolver_slots(source: &str, sources: usize) -> Arc<Semaphore> {
    static SLOTS: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
    let share = (PQ_RESOLUTIONS_AT_ONCE / sources.max(1)).max(1);
    SLOTS
        .get_or_init(Default::default)
        .lock()
        .entry(source.to_string())
        .or_insert_with(|| Arc::new(Semaphore::new(share)))
        .clone()
}

/// [`resolve_connectable`] for the probe of a host of `source` (one of `sources`): the same
/// rule ([`connectable_literal`], [`public_addresses`]), the system resolver bounded to
/// [`PQ_RESOLUTIONS_AT_ONCE`] at once and to the source's share of that. `None` when no slot
/// was free before `deadline`: the probe did not get to run.
async fn resolve_connectable_for_probe(
    host: &str,
    port: u16,
    source: &str,
    sources: usize,
    deadline: tokio::time::Instant,
) -> Option<Vec<SocketAddr>> {
    if let Some(literal) = connectable_literal(host, port) {
        return Some(literal);
    }
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let all = PERMITS
        .get_or_init(|| Arc::new(Semaphore::new(PQ_RESOLUTIONS_AT_ONCE)))
        .clone();
    let own = source_resolver_slots(source, sources);
    let own = tokio::time::timeout_at(deadline, own.acquire_owned())
        .await
        .ok()?
        .ok()?;
    let any = tokio::time::timeout_at(deadline, all.acquire_owned())
        .await
        .ok()?
        .ok()?;
    let host = host.to_string();
    let resolved = tokio::task::spawn_blocking(move || {
        let _slots = (own, any);
        std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
            .map(|addrs| addrs.collect::<Vec<_>>())
    })
    .await;
    Some(match resolved {
        Ok(Ok(addrs)) => public_addresses(addrs.into_iter()),
        _ => Vec::new(),
    })
}

/// The public addresses among `resolved` that no `DYNAMIC_HOSTS_DENY_CIDRS` block holds, in
/// order.
fn public_addresses(resolved: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    resolved.filter(|a| is_connectable(a.ip())).collect()
}

/// An address block (`DYNAMIC_HOSTS_DENY_CIDRS`): `198.51.100.0/24`, `2001:db8::/32`, or a
/// single address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    /// The block's first address (an IPv4 block as its IPv4-mapped form) and its mask.
    network: u128,
    mask: u128,
    v4: bool,
}

impl Cidr {
    /// Parse `address[/prefix]`. The prefix defaults to the whole address.
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let (address, prefix) = match raw.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (raw, None),
        };
        let address: IpAddr = address.parse().map_err(|_| {
            anyhow!("Invalid DYNAMIC_HOSTS_DENY_CIDRS entry '{raw}': not an address")
        })?;
        let (bits, max) = match address {
            IpAddr::V4(a) => (u128::from(a.to_ipv6_mapped()), 32u32),
            IpAddr::V6(a) => (u128::from(a), 128u32),
        };
        let prefix = match prefix {
            None => max,
            Some(p) => p.parse::<u32>().ok().filter(|p| *p <= max).ok_or_else(|| {
                anyhow!("Invalid DYNAMIC_HOSTS_DENY_CIDRS entry '{raw}': prefix must be 0..={max}")
            })?,
        };
        // An IPv4 block lives in the low 32 bits of the mapped form. A block written in the
        // IPv4-mapped IPv6 form (`::ffff:a.b.c.d/120`) is that IPv4 block.
        let length = if address.is_ipv4() {
            prefix + 96
        } else {
            prefix
        };
        let v4 = address.is_ipv4() || (length >= 96 && bits >> 32 == 0xffff);
        let mask = if length == 0 {
            0
        } else {
            u128::MAX << (128 - length)
        };
        Ok(Self {
            network: bits & mask,
            mask,
            v4,
        })
    }

    /// Whether the block holds `ip`. An IPv4 block also holds the IPv4-mapped and NAT64
    /// (`64:ff9b::/96`) forms of its addresses.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let bits = match ip {
            IpAddr::V4(a) => {
                if !self.v4 {
                    return false;
                }
                u128::from(a.to_ipv6_mapped())
            }
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                if self.v4 {
                    let s = a.segments();
                    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0];
                    let mapped = s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff;
                    if !(nat64 || mapped) {
                        return false;
                    }
                    // The carried IPv4 address, in mapped form.
                    0xffff_0000_0000 | (bits & 0xffff_ffff)
                } else {
                    bits
                }
            }
        };
        bits & self.mask == self.network
    }
}

/// Parse `DYNAMIC_HOSTS_DENY_CIDRS` (comma-separated blocks).
pub fn parse_deny_cidrs(raw: &str) -> Result<Vec<Cidr>> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(Cidr::parse)
        .collect()
}

/// `DYNAMIC_HOSTS_DENY_CIDRS` of this process: set once, when the configuration is read.
static DENY_CIDRS: OnceLock<Vec<Cidr>> = OnceLock::new();

/// Whether a dynamic host may be reached at `ip`: a public address ([`is_public_ip`]) outside
/// the blocks of `DYNAMIC_HOSTS_DENY_CIDRS` (the operator's own public ranges, for example).
pub fn is_connectable(ip: IpAddr) -> bool {
    allowed_ip(ip, DENY_CIDRS.get().map(Vec::as_slice).unwrap_or(&[]))
}

fn allowed_ip(ip: IpAddr, deny: &[Cidr]) -> bool {
    is_public_ip(ip) && !deny.iter().any(|block| block.contains(ip))
}

/// A host a listed URL names: what a wallet puts in `:authority` and where it is forwarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostTarget {
    /// `host`, or `host:port` for a port other than 443 (lowercase).
    pub authority: String,
    /// `https://host[:port]`.
    pub base_url: String,
}

/// The lookup key of an inner `:authority` (already lowercase): an explicit `:443` is dropped.
pub fn authority_key(authority_lower: &str) -> &str {
    authority_lower
        .strip_suffix(":443")
        .unwrap_or(authority_lower)
}

/// Validate one listed URL. `Err` carries the reason (fixed text, safe to log).
///
/// `allow_ports`: ports accepted besides 443. `suffixes`: when not empty, the host must equal
/// one of them or end with `.` + one of them (entries are stored without a leading dot).
pub fn parse_host_url(
    raw: &str,
    allow_ports: &[u16],
    suffixes: &[String],
) -> std::result::Result<HostTarget, &'static str> {
    if raw.len() > MAX_URL_LEN {
        return Err("url too long");
    }
    if !raw.is_ascii() {
        return Err("non-ASCII url");
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("whitespace or control character in url");
    }
    const SCHEME: &str = "https://";
    if raw.len() < SCHEME.len() || !raw[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) {
        return Err("scheme is not https");
    }
    let rest = &raw[SCHEME.len()..];
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if !(tail.is_empty() || tail == "/") {
        return Err("path, query or fragment not allowed");
    }
    if authority.contains('@') {
        return Err("userinfo not allowed");
    }
    if authority.contains('[') || authority.contains(']') {
        return Err("IPv6 literal not allowed");
    }
    let authority = authority.to_ascii_lowercase();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port");
            }
            match port.parse::<u16>() {
                Ok(p) if p != 0 => (host, p),
                _ => return Err("invalid port"),
            }
        }
        None => (authority.as_str(), 443),
    };
    if port != 443 && !allow_ports.contains(&port) {
        return Err("port not allowed");
    }
    if host.is_empty() || host.len() > 253 {
        return Err("invalid host length");
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err("invalid character in host");
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err("invalid DNS label");
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if !is_public_v4(ip) {
            return Err("address is not public");
        }
        if !is_connectable(IpAddr::V4(ip)) {
            return Err("address is in a denied block");
        }
    } else {
        if labels.len() < 2 {
            return Err("single-label host");
        }
        let last = labels[labels.len() - 1];
        // An all-letter (or punycode) last label: `127.1`, `0x7f.1` and `2130706433` are not names.
        if !(last.bytes().all(|b| b.is_ascii_lowercase()) || last.starts_with("xn--")) {
            return Err("host is not a DNS name");
        }
        if SPECIAL_USE_SUFFIXES.contains(&last) {
            return Err("special-use host name");
        }
    }
    if !suffixes.is_empty()
        && !suffixes.iter().any(|s| {
            host == s
                || host
                    .strip_suffix(s.as_str())
                    .is_some_and(|p| p.ends_with('.'))
        })
    {
        return Err("host not under an allowed suffix");
    }
    let authority = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    Ok(HostTarget {
        base_url: format!("https://{authority}"),
        authority,
    })
}

/// Parse a rule list in the `BACKENDS_POLICY` grammar (`METHOD /path,METHOD /prefix/*`).
pub fn parse_rules(name: &str, spec: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for rule in spec.split(',') {
        let rule = rule.trim();
        if rule.is_empty() {
            continue;
        }
        let Some((method, path)) = rule.split_once(' ') else {
            bail!("Malformed {name}: '{rule}' must be 'METHOD /path'");
        };
        let method = method.trim().to_ascii_uppercase();
        let path = path.trim();
        if !zodl_ohttp_integrations::core::route::is_policy_method(&method) {
            bail!("Invalid {name} method '{method}' in '{rule}': must be GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH/*");
        }
        if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            bail!(
                "Invalid {name} path '{path}' in '{rule}': must start with / and be visible ASCII"
            );
        }
        rules.push((method, path.to_string()));
    }
    Ok(rules)
}

/// One list of a source: where the URLs are and what the hosts may do.
#[derive(Clone, Debug)]
struct ListConfig {
    /// RFC 6901 pointer to an array.
    pointer: String,
    /// Field of each array element that holds the URL; `None`: the element is the URL.
    url_field: Option<String>,
    routes: Vec<Rule>,
    read_routes: Vec<Rule>,
}

/// One configured source.
struct SourceConfig {
    name: String,
    /// `dynamic:<name>`: the `backend` metric label of every host of this source.
    label: String,
    url: String,
    refresh: Duration,
    lists: Vec<ListConfig>,
    host_suffixes: Vec<String>,
    allow_ports: Vec<u16>,
    max_hosts: usize,
    max_new_hosts: usize,
    rate_limit: Option<(u64, Duration)>,
    signature: Option<SignatureConfig>,
}

struct SignatureConfig {
    url: String,
    keys: Vec<ed25519_dalek::VerifyingKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    name: String,
    url: String,
    refresh_secs: Option<u64>,
    lists: Vec<RawList>,
    #[serde(default)]
    host_suffixes: Vec<String>,
    #[serde(default)]
    allow_ports: Vec<u16>,
    max_hosts: Option<usize>,
    max_new_hosts_per_refresh: Option<usize>,
    rate_limit: Option<String>,
    signature_url: Option<String>,
    #[serde(default)]
    signature_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    pointer: String,
    url_field: Option<String>,
    routes: String,
    read_routes: Option<String>,
}

/// A host of a source's accepted document.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostSpec {
    target: HostTarget,
    /// One per list that names the host, in configuration order.
    grants: Vec<Grant>,
}

/// What one list gives a host it names: the list's `routes` and `read_routes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The operations the list allows.
    pub routes: Vec<Rule>,
    /// Of those, the ones the list declares free of side effects.
    pub read_routes: Vec<Rule>,
}

fn rule_matches(rules: &[Rule], method: &str, path: &str) -> bool {
    zodl_ohttp_integrations::core::route::matching_rule(rules, method, path).is_some()
}

/// What a source last accepted.
#[derive(Default)]
struct SourceState {
    /// Hosts of the last accepted document, in document order (last-known-good).
    hosts: Vec<HostSpec>,
    /// SHA-256 of the last accepted document, when all of its hosts were admitted.
    document_hash: Option<[u8; 32]>,
    /// A document was accepted since the process started.
    loaded: bool,
    /// The source's document was read since the process started: accepted, or fetched and
    /// verified but without a valid host (`empty`). Its hosts, if any, are known.
    read: bool,
    /// The limiter state of every host in `hosts`, served or shadowed: it belongs to the
    /// (source, host) pair for as long as the source lists the host.
    limits: HashMap<String, HostLimits>,
}

/// In-flight permits and the rate window of one host of one source.
#[derive(Clone)]
struct HostLimits {
    semaphore: Arc<Semaphore>,
    rate: Option<Arc<Mutex<RateWindow>>>,
}

/// A host served from a source. Immutable; the limiter state (`semaphore`, the rate window) is
/// shared with the entries that replace this one while the same source keeps listing the host
/// (also while an earlier source or the static configuration shadows it), so a refresh that
/// changes its routes or its owner does not hand it fresh permits or a fresh window.
pub struct DynamicHost {
    /// The lookup key: `host` or `host:port`.
    pub authority: String,
    /// `https://host[:port]`.
    pub base_url: String,
    /// The source's name.
    pub source: String,
    /// `dynamic:<source>`: the bounded `backend` metric label.
    pub label: String,
    /// The operations forwarded to this host: the routes of every list that names it.
    pub routes: Vec<Rule>,
    /// Per list that names the host, its routes and READ routes (replay class).
    pub grants: Vec<Grant>,
    /// In-flight upstream calls to this host (`MAX_INFLIGHT_PER_BACKEND`).
    pub semaphore: Arc<Semaphore>,
    rate: Option<Arc<Mutex<RateWindow>>>,
}

impl DynamicHost {
    /// Count one upstream call against the source's per-host `rate_limit`:
    /// `Err(retry_after_secs)` when the window is spent.
    pub fn check_rate(&self) -> std::result::Result<(), u64> {
        match &self.rate {
            Some(window) => window.lock().check_and_increment(),
            None => Ok(()),
        }
    }

    /// Whether `method path` is a READ for the replay check: at least one list allows the
    /// operation, and every list that allows it also declares it a READ. A list's `read_routes`
    /// therefore never reach beyond that list's `routes`, and where two lists that name the
    /// host disagree the operation is a WRITE (fail-safe).
    pub fn is_read_route(&self, method: &str, path: &str) -> bool {
        let mut allowed = false;
        for grant in &self.grants {
            if rule_matches(&grant.routes, method, path) {
                if !rule_matches(&grant.read_routes, method, path) {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }
}

impl std::fmt::Debug for DynamicHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicHost")
            .field("authority", &self.authority)
            .field("source", &self.source)
            .field("routes", &self.routes)
            .field("grants", &self.grants)
            .finish()
    }
}

/// The served set: every dynamic host by authority.
#[derive(Default)]
struct Snapshot {
    hosts: HashMap<String, Arc<DynamicHost>>,
}

/// The outcome of one refresh of one source (`result` label of
/// `ohttp_dynamic_hosts_refresh_total`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshResult {
    /// A new document was accepted and all of its hosts are served.
    Ok,
    /// The document is the one already served.
    Unchanged,
    /// Accepted, with new hosts held back by `max_new_hosts_per_refresh`.
    Partial,
    /// The document (or its signature) could not be fetched: transport, timeout, status.
    FetchError,
    /// The document is larger than `DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES`.
    TooLarge,
    /// Not JSON.
    ParseError,
    /// A list is missing or not an array, or the document lists more hosts than `max_hosts`.
    Invalid,
    /// No listed URL passed validation.
    Empty,
    /// The detached signature is missing, malformed or does not verify.
    Signature,
}

impl RefreshResult {
    pub fn as_str(self) -> &'static str {
        match self {
            RefreshResult::Ok => "ok",
            RefreshResult::Unchanged => "unchanged",
            RefreshResult::Partial => "partial",
            RefreshResult::FetchError => "fetch_error",
            RefreshResult::TooLarge => "too_large",
            RefreshResult::ParseError => "parse_error",
            RefreshResult::Invalid => "invalid",
            RefreshResult::Empty => "empty",
            RefreshResult::Signature => "signature",
        }
    }

    /// The source's hosts are those of its current document.
    pub fn is_success(self) -> bool {
        matches!(
            self,
            RefreshResult::Ok | RefreshResult::Unchanged | RefreshResult::Partial
        )
    }
}

/// What the static configuration reserves: a dynamic host never takes one of these names.
#[derive(Clone, Debug, Default)]
pub struct Reserved {
    /// `BACKENDS` aliases (lowercase, as configured).
    pub aliases: HashSet<String>,
    /// `GATEWAY_HOSTS` (lowercase, without port).
    pub gateway_hosts: HashSet<String>,
    /// Hosts (lowercase, without port) the static configuration already forwards to under
    /// another name: the targets of the `BACKENDS` aliases and the lightwalletd host. Served
    /// from a source they would be reachable around the alias' own policy, cache and limits.
    pub targets: HashSet<String>,
}

/// The hosts (lowercase, without port) of the `BACKENDS` targets and of `LWD_ADDR`, for
/// [`Reserved::targets`].
pub fn static_target_hosts<'a>(
    backend_targets: impl Iterator<Item = &'a String>,
    lwd_addr: &str,
) -> HashSet<String> {
    let host_of = |target: &str| -> Option<String> {
        let rest = target.split_once("://").map_or(target, |(_, rest)| rest);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
        let host = if authority.starts_with('[') {
            authority
                .split(']')
                .next()
                .unwrap_or("")
                .trim_start_matches('[')
        } else {
            authority.split(':').next().unwrap_or("")
        };
        // `host.` and `host` are one name.
        let host = host.trim_end_matches('.');
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    };
    backend_targets
        .filter_map(|target| host_of(target))
        .chain(host_of(lwd_addr))
        .collect()
}

impl Reserved {
    fn contains(&self, target: &HostTarget) -> bool {
        let host = target
            .authority
            .split(':')
            .next()
            .unwrap_or(&target.authority);
        self.aliases.contains(&target.authority)
            || self.aliases.contains(&format!("{}:443", target.authority))
            || self.gateway_hosts.contains(host)
            || self.targets.contains(host)
            || target.authority == "lwd"
    }
}

/// Process-wide settings of the feature.
#[derive(Clone, Debug)]
pub struct Settings {
    /// `NETWORK`, the metric label.
    pub network: String,
    /// `MAX_INFLIGHT_PER_BACKEND`: in-flight calls per dynamic host.
    pub max_inflight_per_host: usize,
    /// `DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES`.
    pub max_document_bytes: usize,
    /// `DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS`: one refresh in total (document and signature).
    pub fetch_timeout: Duration,
    /// Accept `http://` source URLs. Only the unit tests (a local plain-HTTP source) set it.
    insecure_source_urls: bool,
}

impl Settings {
    pub fn new(network: &str, max_inflight_per_host: usize) -> Self {
        Self {
            network: network.to_string(),
            max_inflight_per_host: max_inflight_per_host.max(1),
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            fetch_timeout: Duration::from_secs(DEFAULT_FETCH_TIMEOUT_SECS),
            insecure_source_urls: false,
        }
    }

    /// `DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES` and `DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS` from the
    /// environment; a value that is not a number in range is a startup error.
    fn from_env(network: &str, max_inflight_per_host: usize) -> Result<Self> {
        let mut settings = Self::new(network, max_inflight_per_host);
        if let Some(raw) = env_value("DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES") {
            settings.max_document_bytes = raw
                .parse::<usize>()
                .ok()
                .filter(|v| (MIN_MAX_DOCUMENT_BYTES..=MAX_MAX_DOCUMENT_BYTES).contains(v))
                .ok_or_else(|| {
                    anyhow!(
                        "Invalid DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES '{raw}': must be {MIN_MAX_DOCUMENT_BYTES}..={MAX_MAX_DOCUMENT_BYTES}"
                    )
                })?;
        }
        if let Some(raw) = env_value("DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS") {
            let secs = raw
                .parse::<u64>()
                .ok()
                .filter(|v| (1..=MAX_FETCH_TIMEOUT_SECS).contains(v))
                .ok_or_else(|| {
                    anyhow!(
                        "Invalid DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS '{raw}': must be 1..={MAX_FETCH_TIMEOUT_SECS}"
                    )
                })?;
            settings.fetch_timeout = Duration::from_secs(secs);
        }
        Ok(settings)
    }

    #[cfg(test)]
    fn for_tests() -> Self {
        let mut settings = Self::new("testnet", 4);
        settings.insecure_source_urls = true;
        settings.fetch_timeout = Duration::from_secs(5);
        settings
    }
}

fn env_value(var: &str) -> Option<String> {
    crate::config_source::var(var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// One probe to run: the host, its source (of how many), and when it must be done.
pub struct ProbeRequest {
    pub target: HostTarget,
    pub source: String,
    pub sources: usize,
    pub deadline: tokio::time::Instant,
}

/// What probes a listed host for a hybrid key exchange: [`probe_target`]; the tests use their
/// own.
pub type Prober =
    Arc<dyn Fn(ProbeRequest) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send>> + Send + Sync>;

/// A [`Prober`] from an async function of the target (the tests').
#[allow(dead_code, reason = "library API, unused by the binary")]
pub fn prober<F, Fut>(probe: F) -> Prober
where
    F: Fn(HostTarget) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ProbeOutcome> + Send + 'static,
{
    Arc::new(
        move |request: ProbeRequest| -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send>> {
            Box::pin(probe(request.target))
        },
    )
}

fn real_prober() -> Prober {
    Arc::new(
        |request: ProbeRequest| -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send>> {
            Box::pin(async move { probe_target(&request).await })
        },
    )
}

/// Probe a listed host at the addresses its requests could use ([`resolve_connectable`]), all
/// of it by the request's deadline: what the resolution leaves is shared among the addresses.
/// No such address: [`ProbeOutcome::Unknown`]; no resolver slot in time:
/// [`ProbeOutcome::NotRun`].
async fn probe_target(request: &ProbeRequest) -> ProbeOutcome {
    let target = &request.target;
    let (host, port) = match target.authority.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            Ok(port) => (host, port),
            Err(_) => return ProbeOutcome::Unknown,
        },
        None => (target.authority.as_str(), 443),
    };
    // Checked first: a build without the hybrid groups does no network work at all (and its
    // probe task never runs; this is the last line).
    let Some(tls) = crate::pq_tls::ProbeTls::system() else {
        return ProbeOutcome::Unsupported;
    };
    let Some(addrs) = resolve_connectable_for_probe(
        host,
        port,
        &request.source,
        request.sources,
        request.deadline,
    )
    .await
    else {
        return ProbeOutcome::NotRun;
    };
    if addrs.is_empty() {
        return ProbeOutcome::Unknown;
    }
    let left = request
        .deadline
        .saturating_duration_since(tokio::time::Instant::now());
    crate::pq_tls::probe_addrs(tls, host, &addrs, left).await
}

/// The post-quantum probe state of one served host.
struct PqEntry {
    /// The source that serves it (the metric label).
    source: String,
    /// Changes whenever a probe of the host is asked for anew (its list changed); a result is
    /// kept only for the generation it was started for.
    generation: u64,
    /// The last learned result: `Some(true)` / `Some(false)`; `None`: unknown.
    pq: Option<bool>,
    /// When `pq` was learned (renewed by every probe that learns something).
    learned_at: Option<Instant>,
    /// When the host is due for a probe.
    due_at: Instant,
    /// When its last probe was started.
    last_probe: Option<Instant>,
    /// Since when its probes learn nothing (its first entry, or the first unknown probe after a
    /// learned one); `None` while probes learn something.
    unknown_since: Option<Instant>,
    /// Unknown probes in a row: the retry waits double from [`PQ_PROBE_MIN_INTERVAL`] up to
    /// [`PQ_PROBE_TTL`].
    unknown_streak: u32,
    /// It has an `ohttp_dynamic_host_pq` series.
    exported: bool,
}

impl PqEntry {
    /// Since when nothing has been learned about the host, if so at `now`: the first probe
    /// since the last learned result that learned nothing or could not run (or the entry's
    /// creation), or else, once the learned value has expired, its expiry.
    fn nothing_learned_since(&self, now: Instant) -> Option<Instant> {
        let expired = self.expired_at(now);
        match (self.unknown_since, expired) {
            (Some(since), Some(expiry)) => Some(since.min(expiry)),
            (since, expiry) => since.or(expiry),
        }
    }

    /// When the learned value expired, if it has at `now`.
    fn expired_at(&self, now: Instant) -> Option<Instant> {
        self.learned_at
            .map(|at| at + PQ_RESULT_MAX_AGE)
            .filter(|_| self.result_at(now).is_none())
    }

    /// A probe at `now` learned nothing (or could not run): `unknown_since` becomes the earliest
    /// of what it was, the learned value's expiry (if it has expired) and `now`. It never moves
    /// forward, so the unknown-for-a-day count keeps counting a host from when nothing was
    /// learned any more.
    fn note_nothing_learned(&mut self, now: Instant) {
        let start = self.expired_at(now).map_or(now, |expiry| expiry.min(now));
        self.unknown_since = Some(self.unknown_since.map_or(start, |since| since.min(start)));
    }

    /// The result as published at `now`: the last learned value while it is younger than
    /// [`PQ_RESULT_MAX_AGE`], else unknown.
    fn result_at(&self, now: Instant) -> Option<bool> {
        self.pq.filter(|_| {
            self.learned_at
                .is_some_and(|at| now.saturating_duration_since(at) < PQ_RESULT_MAX_AGE)
        })
    }
}

/// The probe limits ([`PQ_PROBES_PER_RUN`], [`PQ_PROBES_PER_HOUR`], [`PQ_MAX_HOST_SERIES`]);
/// the tests lower them.
#[derive(Clone, Copy, Debug)]
struct PqLimits {
    per_run: usize,
    per_hour: usize,
    host_series: usize,
}

impl Default for PqLimits {
    fn default() -> Self {
        Self {
            per_run: PQ_PROBES_PER_RUN,
            per_hour: PQ_PROBES_PER_HOUR,
            host_series: PQ_MAX_HOST_SERIES,
        }
    }
}

/// The post-quantum probe state of all served hosts.
#[derive(Default)]
struct PqState {
    /// Per served host (authority).
    entries: HashMap<String, PqEntry>,
    next_generation: u64,
    /// The hour's budget: when the window began, and the probes started in it per source
    /// (renewals and retries; first probes of new hosts counted apart).
    window: Option<(Instant, HashMap<String, usize>, usize)>,
    exported: usize,
    limits: PqLimits,
}

impl PqState {
    fn generation(&mut self) -> u64 {
        self.next_generation += 1;
        self.next_generation
    }
}

/// One probe chosen to run: the host and the generation of its entry when it was chosen.
struct PqTicket {
    host: Arc<DynamicHost>,
    generation: u64,
}

/// What [`DynamicHosts::start_probe`] changed, to undo it for a probe that did not run.
struct Started {
    window_since: Instant,
    last_probe: Option<Instant>,
    due_at: Instant,
}

/// Why [`DynamicHosts::start_probe`] did not start a chosen probe.
enum NotStarted {
    /// The host's entry changed meanwhile (left, moved, a new generation): nothing to do.
    Stale,
    /// The hour's budget is spent (for its source): it stays due.
    Budget,
}

struct Inner {
    settings: Settings,
    reserved: Reserved,
    sources: Vec<SourceConfig>,
    /// Per source, what it last accepted. Held only for the swap, never across an await.
    state: Mutex<Vec<SourceState>>,
    snapshot: ArcSwap<Snapshot>,
    /// The post-quantum probe state. Never held across an await; taken after `state` when both
    /// are (a swap of the served set and its probe bookkeeping are one step).
    pq: Mutex<PqState>,
    prober: Mutex<Prober>,
    /// Whether probes can learn anything here: the TLS library has the hybrid groups (the tests'
    /// probers always can). When not, no probe is ever scheduled.
    pq_capable: Mutex<fn() -> bool>,
    /// Wakes the probe task: a list changed.
    probe_wake: Notify,
    /// One probe run at a time.
    probe_run: tokio::sync::Mutex<()>,
    /// Added to the clock of the probe results (tests of the renewal).
    #[cfg(test)]
    pq_clock_skew: Mutex<Duration>,
}

/// The dynamic hosts of a gateway: a cheap handle (clones share one set).
/// `Default`: no source, no host, nothing is ever fetched.
#[derive(Clone)]
pub struct DynamicHosts {
    inner: Arc<Inner>,
}

impl Default for DynamicHosts {
    fn default() -> Self {
        Self::build(Vec::new(), Reserved::default(), Settings::new("", 1))
    }
}

impl std::fmt::Debug for DynamicHosts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicHosts")
            .field("sources", &self.source_names())
            .field("hosts", &self.len())
            .finish()
    }
}

impl DynamicHosts {
    /// `DYNAMIC_HOST_SOURCES` (and the two global bounds) from the environment. Unset or empty:
    /// the feature is off.
    pub fn from_env(
        reserved: Reserved,
        network: &str,
        max_inflight_per_host: usize,
    ) -> Result<Self> {
        let settings = Settings::from_env(network, max_inflight_per_host)?;
        if let Some(raw) = env_value("DYNAMIC_HOSTS_DENY_CIDRS") {
            // Read once per process; the resolver of the dynamic hosts' client consults it.
            let blocks = parse_deny_cidrs(&raw)?;
            // A validation of a configuration file (--check-config, the export's check) only
            // parses the list: the process's own startup puts its list in force.
            if crate::config_source::in_scope() {
                return match env_value("DYNAMIC_HOST_SOURCES") {
                    Some(raw) => Self::parse(&raw, reserved, settings),
                    None => Ok(Self::build(Vec::new(), reserved, settings)),
                };
            }
            let in_force = DENY_CIDRS.get_or_init(|| blocks.clone());
            let same = blocks.iter().all(|b| in_force.contains(b))
                && in_force.iter().all(|b| blocks.contains(b));
            if !same {
                warn!("DYNAMIC_HOSTS_DENY_CIDRS was read before with another value; the first one stays in force");
            }
        }
        match env_value("DYNAMIC_HOST_SOURCES") {
            Some(raw) => Self::parse(&raw, reserved, settings),
            None => Ok(Self::build(Vec::new(), reserved, settings)),
        }
    }

    /// Parse a `DYNAMIC_HOST_SOURCES` document (a JSON array of sources).
    pub fn parse(raw: &str, reserved: Reserved, settings: Settings) -> Result<Self> {
        let raw_sources: Vec<RawSource> = serde_json::from_str(raw).map_err(|e| {
            anyhow!("Malformed DYNAMIC_HOST_SOURCES (a JSON array of sources): {e}")
        })?;
        if raw_sources.len() > MAX_SOURCES {
            bail!("Invalid DYNAMIC_HOST_SOURCES: at most {MAX_SOURCES} sources");
        }
        let mut sources = Vec::with_capacity(raw_sources.len());
        let mut names = HashSet::new();
        for raw in raw_sources {
            let source = parse_source(raw, settings.insecure_source_urls)?;
            if source.host_suffixes.is_empty() && source.signature.is_none() {
                warn!(
                    source = %source.name,
                    "Dynamic host source without host_suffixes and without a signature: whoever controls its document decides which public hosts are forwarded to (bounded by max_hosts and the routes)"
                );
            }
            if !names.insert(source.name.clone()) {
                bail!(
                    "Invalid DYNAMIC_HOST_SOURCES: source name '{}' is used twice",
                    source.name
                );
            }
            sources.push(source);
        }
        Ok(Self::build(sources, reserved, settings))
    }

    fn build(sources: Vec<SourceConfig>, reserved: Reserved, settings: Settings) -> Self {
        let state = sources.iter().map(|_| SourceState::default()).collect();
        Self {
            inner: Arc::new(Inner {
                settings,
                reserved,
                sources,
                state: Mutex::new(state),
                snapshot: ArcSwap::from_pointee(Snapshot::default()),
                pq: Mutex::new(PqState::default()),
                prober: Mutex::new(real_prober()),
                pq_capable: Mutex::new(crate::pq_tls::hybrid_groups_supported),
                probe_wake: Notify::new(),
                probe_run: tokio::sync::Mutex::new(()),
                #[cfg(test)]
                pq_clock_skew: Mutex::new(Duration::ZERO),
            }),
        }
    }

    /// Whether any source is configured.
    pub fn enabled(&self) -> bool {
        !self.inner.sources.is_empty()
    }

    /// The configured source names, in order.
    pub fn source_names(&self) -> Vec<&str> {
        self.inner.sources.iter().map(|s| s.name.as_str()).collect()
    }

    /// Hosts currently served.
    pub fn len(&self) -> usize {
        self.inner.snapshot.load().hosts.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The dynamic host an inner `:authority` (lowercase) names, from the current snapshot.
    /// The caller keeps the returned entry for the whole request: target, routes, limits and
    /// labels then come from one snapshot even when a refresh swaps the set meanwhile.
    pub fn lookup(&self, authority_lower: &str) -> Option<Arc<DynamicHost>> {
        let snapshot = self.inner.snapshot.load();
        if snapshot.hosts.is_empty() {
            return None;
        }
        snapshot.hosts.get(authority_key(authority_lower)).cloned()
    }

    /// Whether the document of every configured source has been read since the process
    /// started (accepted, or read and found without a valid host). Until then the served set
    /// may lack hosts that other replicas serve. A source that cannot be fetched, parsed or
    /// verified since the start keeps this false.
    pub fn all_loaded(&self) -> bool {
        self.inner.state.lock().iter().all(|s| s.read)
    }

    /// Note the outcome of a refresh for [`DynamicHosts::all_loaded`].
    fn note_read(&self, index: usize, result: RefreshResult) {
        if result.is_success() || result == RefreshResult::Empty {
            self.inner.state.lock()[index].read = true;
        }
    }

    /// Every served host with its routes, sorted by authority (the published host list).
    pub fn served(&self) -> Vec<(String, Vec<Rule>)> {
        let snapshot = self.inner.snapshot.load();
        let mut hosts: Vec<(String, Vec<Rule>)> = snapshot
            .hosts
            .values()
            .map(|h| (h.authority.clone(), h.routes.clone()))
            .collect();
        hosts.sort();
        hosts
    }

    /// Every served host with its routes and its post-quantum result (`None`: unknown, also a
    /// learned value older than [`PQ_RESULT_MAX_AGE`]), sorted by authority.
    pub fn served_with_pq(&self) -> Vec<(String, Vec<Rule>, Option<bool>)> {
        let served = self.served();
        let now = self.pq_now();
        let pq = self.inner.pq.lock();
        served
            .into_iter()
            .map(|(authority, routes)| {
                let result = pq.entries.get(&authority).and_then(|e| e.result_at(now));
                (authority, routes, result)
            })
            .collect()
    }

    /// The post-quantum result of the served host `authority` (`None`: unknown or not served).
    #[cfg(test)]
    pub(crate) fn pq_of(&self, authority: &str) -> Option<bool> {
        let now = self.pq_now();
        self.inner
            .pq
            .lock()
            .entries
            .get(authority)
            .and_then(|e| e.result_at(now))
    }

    /// Whether probes can learn anything in this process (see `pq_capable`).
    fn pq_capable(&self) -> bool {
        (*self.inner.pq_capable.lock())()
    }

    /// Run the probes that are due (see the module documentation): chosen by
    /// [`take_due_probes`](Self::take_due_probes), each started (and counted against the
    /// hour's budget) only when it gets one of the [`PQ_PROBE_CONCURRENCY`] permits, each
    /// within [`PQ_PROBE_TIMEOUT`]. Returns how many were started. One run at a time; nothing
    /// in a build that cannot learn anything.
    pub async fn probe_pq_due(&self) -> usize {
        if !self.pq_capable() {
            return 0;
        }
        let _run = self.inner.probe_run.lock().await;
        let started = self.run_due_probes().await;
        // Every run, whatever ran: the metrics follow the clock (expiry, unknown for a day)
        // also while no probe can run or record anything.
        self.refresh_pq_metrics();
        started
    }

    /// The probes of one run (see [`probe_pq_due`](Self::probe_pq_due)).
    async fn run_due_probes(&self) -> usize {
        let tickets = self.take_due_probes();
        if tickets.is_empty() {
            return 0;
        }
        let prober = self.inner.prober.lock().clone();
        let permits = Semaphore::new(PQ_PROBE_CONCURRENCY);
        let started = std::sync::atomic::AtomicUsize::new(0);
        let probes = tickets.iter().map(|ticket| {
            let prober = prober.clone();
            let (permits, started) = (&permits, &started);
            async move {
                let Ok(_permit) = permits.acquire().await else {
                    return;
                };
                let start = match self.start_probe(ticket) {
                    Ok(start) => start,
                    Err(NotStarted::Stale) | Err(NotStarted::Budget) => return,
                };
                let request = ProbeRequest {
                    target: HostTarget {
                        authority: ticket.host.authority.clone(),
                        base_url: ticket.host.base_url.clone(),
                    },
                    source: ticket.host.source.clone(),
                    sources: self.inner.sources.len(),
                    deadline: tokio::time::Instant::now() + PQ_PROBE_TIMEOUT,
                };
                let outcome = tokio::time::timeout(PQ_PROBE_TIMEOUT, prober(request))
                    .await
                    .unwrap_or(ProbeOutcome::Unknown);
                if outcome == ProbeOutcome::NotRun {
                    self.undo_start(ticket, start);
                    return;
                }
                started.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.record_pq(ticket, outcome);
            }
        });
        futures_util::future::join_all(probes).await;
        started.into_inner()
    }

    /// The probes to run now, at most [`PQ_PROBES_PER_RUN`]: the served hosts that are due (a
    /// new host gets an entry, due now). New hosts first, then renewals, then retries, the
    /// longest due first; the sources in turn. Nothing is marked or counted here
    /// ([`start_probe`](Self::start_probe) does when a probe really starts).
    fn take_due_probes(&self) -> Vec<PqTicket> {
        let now = self.pq_now();
        let mut pq = self.inner.pq.lock();
        // Read under the lock, as every swap of the served set writes it under the lock.
        let snapshot = self.inner.snapshot.load_full();
        for (authority, host) in &snapshot.hosts {
            if !pq.entries.contains_key(authority) {
                let generation = pq.generation();
                pq.entries.insert(
                    authority.clone(),
                    PqEntry {
                        source: host.source.clone(),
                        generation,
                        pq: None,
                        learned_at: None,
                        due_at: now,
                        last_probe: None,
                        unknown_since: Some(now),
                        unknown_streak: 0,
                        exported: false,
                    },
                );
            }
        }
        let mut due: Vec<(u8, Instant, Arc<DynamicHost>)> = snapshot
            .hosts
            .iter()
            .filter_map(|(authority, host)| {
                let entry = pq.entries.get(authority)?;
                let rank = match (entry.last_probe, entry.pq) {
                    (None, _) => 0,
                    (Some(_), Some(_)) => 1,
                    (Some(_), None) => 2,
                };
                (entry.source == host.source && entry.due_at <= now)
                    .then(|| (rank, entry.due_at, host.clone()))
            })
            .collect();
        due.sort_by(|a, b| {
            (a.0, a.1)
                .cmp(&(b.0, b.1))
                .then_with(|| a.2.authority.cmp(&b.2.authority))
        });
        // The sources in turn, each in its own priority order.
        let mut queues: Vec<(String, std::collections::VecDeque<Arc<DynamicHost>>)> = Vec::new();
        for (_, _, host) in due {
            match queues.iter_mut().find(|(source, _)| *source == host.source) {
                Some((_, queue)) => queue.push_back(host),
                None => queues.push((host.source.clone(), [host].into())),
            }
        }
        let take = pq.limits.per_run;
        let mut tickets = Vec::with_capacity(take);
        while tickets.len() < take && queues.iter().any(|(_, q)| !q.is_empty()) {
            for (_, queue) in queues.iter_mut() {
                if tickets.len() == take {
                    break;
                }
                if let Some(host) = queue.pop_front() {
                    let generation = pq.entries[&host.authority].generation;
                    tickets.push(PqTicket { host, generation });
                }
            }
        }
        tickets
    }

    /// Start a chosen probe: still the same entry (same source, same generation), and within
    /// the hour's budget, [`PQ_PROBES_PER_HOUR`] per process, each source having an equal share
    /// of it reserved (first probes included; within a source new hosts come first), so a source
    /// that keeps changing its list cannot use up the budget of the others. Marks the probe as
    /// started (not due again for [`PQ_PROBE_MIN_INTERVAL`] unless its result says otherwise).
    fn start_probe(&self, ticket: &PqTicket) -> std::result::Result<Started, NotStarted> {
        let now = self.pq_now();
        let host = &ticket.host;
        let mut pq = self.inner.pq.lock();
        let snapshot = self.inner.snapshot.load();
        let current = snapshot
            .hosts
            .get(&host.authority)
            .is_some_and(|served| served.source == host.source);
        match pq.entries.get(&host.authority) {
            Some(entry)
                if current
                    && entry.generation == ticket.generation
                    && entry.source == host.source => {}
            _ => return Err(NotStarted::Stale),
        }
        let per_hour = pq.limits.per_hour;
        let sources = self.inner.sources.len().max(1);
        if !pq.window.as_ref().is_some_and(|(since, _, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(3600)
        }) {
            pq.window = Some((now, HashMap::new(), 0));
        }
        let Some((window_since, per_source, total)) = pq.window.as_mut() else {
            return Err(NotStarted::Budget);
        };
        let window_since = *window_since;
        let used = per_source.get(&host.source).copied().unwrap_or(0);
        if *total >= per_hour || used >= per_hour.div_ceil(sources) {
            return Err(NotStarted::Budget);
        }
        *total += 1;
        *per_source.entry(host.source.clone()).or_default() += 1;
        let entry = pq
            .entries
            .get_mut(&host.authority)
            .ok_or(NotStarted::Stale)?;
        let started = Started {
            window_since,
            last_probe: entry.last_probe,
            due_at: entry.due_at,
        };
        entry.last_probe = Some(now);
        entry.due_at = now + PQ_PROBE_MIN_INTERVAL;
        Ok(started)
    }

    /// Undo [`start_probe`](Self::start_probe) for a probe that did not run
    /// ([`ProbeOutcome::NotRun`]): its budget back (in the same hour), its host due as before.
    fn undo_start(&self, ticket: &PqTicket, started: Started) {
        let mut pq = self.inner.pq.lock();
        if let Some((since, per_source, total)) = pq.window.as_mut() {
            if *since == started.window_since {
                *total = total.saturating_sub(1);
                if let Some(used) = per_source.get_mut(&ticket.host.source) {
                    *used = used.saturating_sub(1);
                }
            }
        }
        let now = self.pq_now();
        if let Some(entry) = pq
            .entries
            .get_mut(&ticket.host.authority)
            .filter(|e| e.generation == ticket.generation)
        {
            entry.last_probe = started.last_probe;
            entry.due_at = started.due_at;
            // Nothing was learned: probes that cannot run count toward the unknown alert as
            // probes that learn nothing do (no budget, no backoff).
            entry.note_nothing_learned(now);
        }
        drop(pq);
        crate::health::record_dynamic_host_pq_probe(
            &self.inner.settings.network,
            &ticket.host.source,
            "not_run",
        );
    }

    /// The probe before the gateway serves: what is due, waited for at most
    /// [`PQ_PROBE_TIMEOUT`]. The run is not cancelled then: it goes on in the background, and
    /// its results are recorded when they come.
    pub async fn probe_pq_at_startup(&self) {
        if !self.pq_capable() {
            return;
        }
        let hosts = self.clone();
        let run = tokio::spawn(async move { hosts.probe_pq_due().await });
        let _ = tokio::time::timeout(PQ_PROBE_TIMEOUT, run).await;
    }

    /// Start the probe task: it probes what is due when a list changes and otherwise every
    /// [`PQ_PROBE_TICK`]. A run that panics is logged and the task goes on. In a build without
    /// the hybrid groups there is no task: one line says so, and no probe, resolution or
    /// connection is ever made.
    pub fn spawn_pq_probe_task(&self) {
        if !self.pq_capable() {
            info!(
                network = %self.inner.settings.network,
                "Dynamic hosts: this build's TLS library has no hybrid key exchange group; no post-quantum probe runs and no host gets a pq value"
            );
            for source in &self.inner.sources {
                crate::health::record_dynamic_hosts_pq(
                    &self.inner.settings.network,
                    &source.name,
                    0,
                    0,
                    0,
                    0,
                );
            }
            return;
        }
        let hosts = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = hosts.inner.probe_wake.notified() => {}
                    _ = tokio::time::sleep(PQ_PROBE_TICK) => {}
                }
                let run = hosts.clone();
                if tokio::spawn(async move { run.probe_pq_due().await })
                    .await
                    .is_err()
                {
                    warn!("Dynamic hosts: a post-quantum probe run failed; the next one follows");
                }
            }
        });
    }

    /// Store the outcome of a started probe. Dropped (counted as `result="dropped"`) unless the
    /// host is still served by the same source and its entry is of the probe's generation (a
    /// list change since then asked for a probe of its own, which stays due). An outcome that
    /// learned nothing keeps the last learned value, for at most [`PQ_RESULT_MAX_AGE`]. A change
    /// is logged.
    fn record_pq(&self, ticket: &PqTicket, outcome: ProbeOutcome) {
        let network = &self.inner.settings.network;
        let host = &ticket.host;
        let now = self.pq_now();
        let mut pq = self.inner.pq.lock();
        // Read under the lock: a swap of the served set takes it too, so the set and the
        // generations seen here are one state.
        let snapshot = self.inner.snapshot.load();
        let current = snapshot
            .hosts
            .get(&host.authority)
            .is_some_and(|served| served.source == host.source);
        let limit = pq.limits.host_series;
        let exported_now = pq.exported;
        let entry = match pq.entries.get_mut(&host.authority) {
            Some(entry)
                if current
                    && entry.generation == ticket.generation
                    && entry.source == host.source =>
            {
                entry
            }
            _ => {
                drop(pq);
                crate::health::record_dynamic_host_pq_probe(network, &host.source, "dropped");
                return;
            }
        };
        let previous = entry.result_at(now);
        match outcome {
            ProbeOutcome::Pq | ProbeOutcome::Classic => {
                entry.pq = Some(outcome == ProbeOutcome::Pq);
                entry.learned_at = Some(now);
                entry.unknown_since = None;
                entry.unknown_streak = 0;
                entry.due_at = now + jittered(PQ_PROBE_TTL);
            }
            ProbeOutcome::Unknown | ProbeOutcome::Unsupported | ProbeOutcome::NotRun => {
                // Before an expired value is cleared: its expiry may be the earlier start.
                entry.note_nothing_learned(now);
                if entry.result_at(now).is_none() {
                    entry.pq = None;
                    entry.learned_at = None;
                }
                entry.unknown_streak = entry.unknown_streak.saturating_add(1);
                let doublings = entry.unknown_streak.saturating_sub(1).min(8);
                let retry = PQ_PROBE_MIN_INTERVAL
                    .saturating_mul(1u32 << doublings)
                    .min(PQ_PROBE_TTL);
                entry.due_at = now + retry;
            }
        }
        let result = entry.result_at(now);
        let mut newly_exported = false;
        if !entry.exported && exported_now < limit {
            entry.exported = true;
            newly_exported = true;
        }
        if entry.exported {
            crate::health::record_dynamic_host_pq(network, &host.source, &host.authority, result);
        }
        if newly_exported {
            pq.exported += 1;
        }
        Self::record_pq_counts(network, &pq, now);
        drop(pq);
        crate::health::record_dynamic_host_pq_probe(network, &host.source, outcome.as_str());
        if result != previous {
            info!(
                source = %host.source,
                host = %host.authority,
                pq = ?result,
                previous = ?previous,
                probe = outcome.as_str(),
                network = %network,
                "Dynamic hosts: post-quantum key exchange support of a host changed"
            );
        }
    }

    /// Bring every time-dependent probe metric up to `now`: each exported host's
    /// `ohttp_dynamic_host_pq` (a value past [`PQ_RESULT_MAX_AGE`] reads -1) and the counts per
    /// source, the unknown-for-a-day count included.
    fn refresh_pq_metrics(&self) {
        let network = &self.inner.settings.network;
        let now = self.pq_now();
        let pq = self.inner.pq.lock();
        for (authority, entry) in &pq.entries {
            if entry.exported {
                crate::health::record_dynamic_host_pq(
                    network,
                    &entry.source,
                    authority,
                    entry.result_at(now),
                );
            }
        }
        Self::record_pq_counts(network, &pq, now);
    }

    /// `ohttp_dynamic_hosts_pq{network, source, state}` and
    /// `ohttp_dynamic_hosts_pq_unknown_stale{network, source}` from the entries (a value older
    /// than [`PQ_RESULT_MAX_AGE`] counts as unknown).
    fn record_pq_counts(network: &str, pq: &PqState, now: Instant) {
        let mut counts: HashMap<&str, [i64; 4]> = HashMap::new();
        for entry in pq.entries.values() {
            let slot = match entry.result_at(now) {
                Some(true) => 0,
                Some(false) => 1,
                None => 2,
            };
            let counts = counts.entry(entry.source.as_str()).or_default();
            counts[slot] += 1;
            if entry
                .nothing_learned_since(now)
                .is_some_and(|since| now.saturating_duration_since(since) >= PQ_UNKNOWN_ALERT_AFTER)
            {
                counts[3] += 1;
            }
        }
        for (source, [yes, no, unknown, stale]) in counts {
            crate::health::record_dynamic_hosts_pq(network, source, yes, no, unknown, stale);
        }
    }

    /// The probe bookkeeping of a swap of the served set to `snapshot`, under the `pq` lock the
    /// caller holds while it stores `snapshot` (so no probe result lands between the two):
    /// forget the hosts no longer served or served by another source now (and their series),
    /// give every host of `changed_source` a new generation (due at once or
    /// [`PQ_PROBE_MIN_INTERVAL`] after its last probe), and wake the probe task.
    fn sync_pq_locked(&self, pq: &mut PqState, snapshot: &Snapshot, changed_source: Option<&str>) {
        let network = &self.inner.settings.network;
        let now = self.pq_now();
        let mut removed_exported = 0;
        let mut touched: Vec<String> = Vec::new();
        pq.entries.retain(|authority, entry| {
            let keep = snapshot
                .hosts
                .get(authority)
                .is_some_and(|h| h.source == entry.source);
            if !keep {
                touched.push(entry.source.clone());
                if entry.exported {
                    crate::health::remove_dynamic_host_pq(network, &entry.source, authority);
                    removed_exported += 1;
                }
            }
            keep
        });
        pq.exported -= removed_exported;
        if let Some(source) = changed_source {
            let mut renew: Vec<String> = pq
                .entries
                .iter()
                .filter(|(_, e)| e.source == source)
                .map(|(a, _)| a.clone())
                .collect();
            renew.sort();
            for authority in renew {
                let generation = pq.generation();
                if let Some(entry) = pq.entries.get_mut(&authority) {
                    entry.generation = generation;
                    let earliest = entry
                        .last_probe
                        .map_or(now, |at| at + PQ_PROBE_MIN_INTERVAL);
                    entry.due_at = earliest.max(now);
                }
            }
        }
        for source in touched {
            crate::health::record_dynamic_hosts_pq(network, &source, 0, 0, 0, 0);
        }
        Self::record_pq_counts(network, pq, now);
        self.inner.probe_wake.notify_one();
    }

    /// Let the tests decide whether probes can learn anything (`false`: as a build without the
    /// hybrid groups).
    #[cfg(test)]
    pub(crate) fn set_pq_capable(&self, capable: fn() -> bool) {
        *self.inner.pq_capable.lock() = capable;
    }

    /// Replace the prober (tests: local servers or fixed answers; such a prober can always
    /// learn something).
    #[cfg(test)]
    pub(crate) fn set_prober(&self, prober: Prober) {
        *self.inner.prober.lock() = prober;
        *self.inner.pq_capable.lock() = || true;
    }

    /// Lower the probe limits (tests).
    #[cfg(test)]
    pub(crate) fn set_pq_limits(&self, per_run: usize, per_hour: usize, host_series: usize) {
        self.inner.pq.lock().limits = PqLimits {
            per_run,
            per_hour,
            host_series,
        };
    }

    /// The clock of the probe state.
    fn pq_now(&self) -> Instant {
        #[cfg(test)]
        return Instant::now() + *self.inner.pq_clock_skew.lock();
        #[cfg(not(test))]
        Instant::now()
    }

    /// Move the probe state's clock on by `by` (tests of the renewal and the limits).
    #[cfg(test)]
    pub(crate) fn age_pq_results(&self, by: Duration) {
        *self.inner.pq_clock_skew.lock() += by;
    }

    /// Refresh every source once, concurrently. Used at startup, before the gateway serves:
    /// bounded by the fetch timeout, and a failure only leaves that source without hosts.
    pub async fn refresh_all(&self) {
        let refreshes = (0..self.inner.sources.len()).map(|index| self.refresh_source(index));
        futures_util::future::join_all(refreshes).await;
    }

    /// Start one refresh task per source. Each waits its interval (with +-10 % jitter, so
    /// replicas do not fetch in step; at most `RETRY_SECS` after a failure), then refreshes.
    pub fn spawn_refresh_tasks(&self) {
        for index in 0..self.inner.sources.len() {
            let hosts = self.clone();
            tokio::spawn(async move {
                // The startup refresh already ran; its outcome is not known here, so the
                // first wait is the short one.
                let mut last = RefreshResult::FetchError;
                loop {
                    let wait = next_wait(hosts.inner.sources[index].refresh, last);
                    tokio::time::sleep(jittered(wait)).await;
                    last = hosts.refresh_source(index).await;
                }
            });
        }
    }

    /// Fetch, verify and apply the document of source `index`. Never panics on its content;
    /// on any failure the source's last accepted hosts stay.
    pub async fn refresh_source(&self, index: usize) -> RefreshResult {
        let source = &self.inner.sources[index];
        let settings = &self.inner.settings;
        let result = match self.fetch_and_apply(index).await {
            Ok(result) => result,
            Err((result, reason)) => {
                warn!(
                    source = %source.name,
                    result = result.as_str(),
                    reason = %reason,
                    network = %settings.network,
                    "Dynamic hosts: refresh failed, the last accepted hosts stay"
                );
                result
            }
        };
        crate::health::record_dynamic_hosts_refresh(
            &settings.network,
            &source.name,
            result.as_str(),
        );
        if result.is_success() {
            crate::health::record_dynamic_hosts_success(&settings.network, &source.name);
        }
        self.note_read(index, result);
        result
    }

    async fn fetch_and_apply(
        &self,
        index: usize,
    ) -> std::result::Result<RefreshResult, (RefreshResult, String)> {
        let source = &self.inner.sources[index];
        let settings = &self.inner.settings;

        // One budget for the whole refresh: the document and, when configured, its signature.
        let deadline = tokio::time::Instant::now() + settings.fetch_timeout;
        let document = fetch_bounded(&source.url, settings.max_document_bytes, deadline)
            .await
            .map_err(|e| match e {
                FetchError::TooLarge => (
                    RefreshResult::TooLarge,
                    format!("document over {} bytes", settings.max_document_bytes),
                ),
                FetchError::Other(reason) => (RefreshResult::FetchError, reason),
            })?;
        let hash: [u8; 32] = Sha256::digest(&document).into();

        {
            let state = self.inner.state.lock();
            if state[index].document_hash == Some(hash) {
                return Ok(RefreshResult::Unchanged);
            }
        }

        if let Some(signature) = &source.signature {
            let detached = fetch_bounded(&signature.url, MAX_SIGNATURE_BYTES, deadline)
                .await
                .map_err(|e| match e {
                    FetchError::TooLarge => (
                        RefreshResult::Signature,
                        "signature document too large".to_string(),
                    ),
                    FetchError::Other(reason) => {
                        (RefreshResult::FetchError, format!("signature: {reason}"))
                    }
                })?;
            verify_detached(&document, &detached, &signature.keys)
                .map_err(|reason| (RefreshResult::Signature, reason.to_string()))?;
        }

        let extracted = extract_hosts(source, &document)?;
        Ok(self.apply(index, hash, extracted))
    }

    /// Apply `document` as if source `index` had just served it (no fetch, no signature).
    #[cfg(test)]
    pub(crate) fn load_document(&self, index: usize, document: &[u8]) -> RefreshResult {
        let result = match extract_hosts(&self.inner.sources[index], document) {
            Ok(extracted) => self.apply(index, Sha256::digest(document).into(), extracted),
            Err((result, _)) => result,
        };
        self.note_read(index, result);
        result
    }

    /// One source named `name` with one list at `/hosts` (URL strings) and `routes`, loaded
    /// with `urls`: the dynamic hosts of a unit test that needs no HTTP source.
    #[cfg(test)]
    pub(crate) fn for_tests(name: &str, routes: &str, urls: &[&str], reserved: Reserved) -> Self {
        let config = serde_json::json!([{
            "name": name,
            "url": "https://source.example.com/hosts.json",
            "lists": [{ "pointer": "/hosts", "routes": routes, "read_routes": "GET /*" }],
            "rate_limit": "2/60s",
        }]);
        let hosts = Self::parse(&config.to_string(), reserved, Settings::for_tests())
            .expect("the test source parses");
        let document = serde_json::json!({ "hosts": urls });
        assert!(hosts
            .load_document(0, document.to_string().as_bytes())
            .is_success());
        hosts
    }

    /// Serve `authority` -> `base_url` from source 0 without any validation: for the test that
    /// shows the connect-time check holds even for an entry validation would have refused.
    #[cfg(test)]
    pub(crate) fn insert_unvalidated(&self, authority: &str, base_url: &str) {
        let source = &self.inner.sources[0];
        let mut hosts = self.inner.snapshot.load().hosts.clone();
        hosts.insert(
            authority.to_string(),
            Arc::new(DynamicHost {
                authority: authority.to_string(),
                base_url: base_url.to_string(),
                source: source.name.clone(),
                label: source.label.clone(),
                routes: vec![("GET".to_string(), "/*".to_string())],
                grants: vec![Grant {
                    routes: vec![("GET".to_string(), "/*".to_string())],
                    read_routes: Vec::new(),
                }],
                semaphore: Arc::new(Semaphore::new(4)),
                rate: None,
            }),
        );
        self.inner.snapshot.store(Arc::new(Snapshot { hosts }));
    }

    /// Point the served `authority` (a host of an accepted document) at `base_url` without any
    /// validation, keeping the routes and grants its lists gave it (`insert_unvalidated` replaces
    /// them with `GET /*`): for tests that keep the request off the network.
    #[cfg(test)]
    #[allow(dead_code, reason = "used by the binary's tests only")]
    pub(crate) fn redirect_unvalidated(&self, authority: &str, base_url: &str) {
        let mut hosts = self.inner.snapshot.load().hosts.clone();
        let served = hosts.get(authority).expect("a served host").clone();
        hosts.insert(
            authority.to_string(),
            Arc::new(DynamicHost {
                authority: served.authority.clone(),
                base_url: base_url.to_string(),
                source: served.source.clone(),
                label: served.label.clone(),
                routes: served.routes.clone(),
                grants: served.grants.clone(),
                semaphore: served.semaphore.clone(),
                rate: served.rate.clone(),
            }),
        );
        self.inner.snapshot.store(Arc::new(Snapshot { hosts }));
    }

    /// Admit the hosts of an accepted document (growth cap), store them as the source's
    /// last-known-good and swap the served set.
    fn apply(&self, index: usize, hash: [u8; 32], extracted: Extracted) -> RefreshResult {
        let source = &self.inner.sources[index];
        let settings = &self.inner.settings;
        let mut state = self.inner.state.lock();

        let previous: HashSet<&str> = state[index]
            .hosts
            .iter()
            .map(|h| h.target.authority.as_str())
            .collect();
        let first_load = !state[index].loaded;
        let mut admitted = Vec::with_capacity(extracted.hosts.len());
        let mut added = Vec::new();
        let mut held = 0usize;
        for host in extracted.hosts {
            if first_load || previous.contains(host.target.authority.as_str()) {
                admitted.push(host);
            } else if added.len() < source.max_new_hosts {
                added.push(host.target.authority.clone());
                admitted.push(host);
            } else {
                held += 1;
            }
        }
        let now: HashSet<&str> = admitted
            .iter()
            .map(|h| h.target.authority.as_str())
            .collect();
        let removed: Vec<String> = previous
            .iter()
            .filter(|a| !now.contains(*a))
            .map(|a| a.to_string())
            .collect();
        drop(now);
        drop(previous);

        state[index].hosts = admitted;
        state[index].loaded = true;
        // With hosts held back the same document must be read again at the next refresh.
        state[index].document_hash = (held == 0).then_some(hash);

        let (snapshot, served, shadowed) = self.merge(&mut state);
        // A list that gained or lost a host is probed again as a whole; its new hosts are due
        // anyway. The swap and its probe bookkeeping are one step (under the `pq` lock), so a
        // probe result cannot land between them.
        let list_changed = first_load || !added.is_empty() || !removed.is_empty();
        {
            let mut pq = self.inner.pq.lock();
            self.sync_pq_locked(
                &mut pq,
                &snapshot,
                list_changed.then_some(source.name.as_str()),
            );
            self.inner.snapshot.store(Arc::new(snapshot));
        }
        // The gauges are written in the order the snapshots are stored (still under the lock),
        // so a slower concurrent refresh of another source cannot leave older counts behind.
        for (i, s) in self.inner.sources.iter().enumerate() {
            crate::health::record_dynamic_hosts(&settings.network, &s.name, served[i], shadowed[i]);
        }
        crate::health::record_dynamic_hosts_document(
            &settings.network,
            &source.name,
            held,
            extracted.rejected,
        );
        drop(state);

        info!(
            source = %source.name,
            hosts = served[index],
            shadowed = shadowed[index],
            added = %loggable_hosts(&added, first_load),
            removed = %loggable_hosts(&removed, false),
            held,
            rejected = extracted.rejected,
            rejected_reasons = %extracted.reasons.join("; "),
            network = %settings.network,
            "Dynamic hosts: document accepted"
        );
        if first_load && served[index] + shadowed[index] > source.max_new_hosts {
            // The growth cap does not bound the first document of a process: make it visible.
            info!(
                source = %source.name,
                hosts = served[index] + shadowed[index],
                max_new_hosts_per_refresh = source.max_new_hosts,
                network = %settings.network,
                "Dynamic hosts: the first document of this process lists more hosts than one later refresh would admit"
            );
        }
        if held > 0 {
            warn!(
                source = %source.name,
                held,
                max_new_hosts_per_refresh = source.max_new_hosts,
                network = %settings.network,
                "Dynamic hosts: more new hosts than one refresh admits, the rest wait for the next refreshes"
            );
            RefreshResult::Partial
        } else {
            RefreshResult::Ok
        }
    }

    /// Build the served set from every source's last-known-good hosts. Returns it with, per
    /// source, the hosts it serves and the hosts it lists that the static configuration or an
    /// earlier source owns. An entry whose source and routes did not change is carried over, so
    /// its in-flight and rate counters survive the swap.
    fn merge(&self, state: &mut [SourceState]) -> (Snapshot, Vec<usize>, Vec<usize>) {
        let settings = &self.inner.settings;
        let current = self.inner.snapshot.load();
        let mut hosts: HashMap<String, Arc<DynamicHost>> = HashMap::new();
        let mut served = vec![0usize; state.len()];
        let mut shadowed = vec![0usize; state.len()];
        for (index, (source, source_state)) in
            self.inner.sources.iter().zip(state.iter_mut()).enumerate()
        {
            // Limits only for the hosts the source lists now; new ones for new hosts.
            let listed: HashSet<&str> = source_state
                .hosts
                .iter()
                .map(|h| h.target.authority.as_str())
                .collect();
            source_state
                .limits
                .retain(|authority, _| listed.contains(authority.as_str()));
            for spec in &source_state.hosts {
                let authority = &spec.target.authority;
                let limits = source_state
                    .limits
                    .entry(authority.clone())
                    .or_insert_with(|| HostLimits {
                        semaphore: Arc::new(Semaphore::new(settings.max_inflight_per_host)),
                        rate: source.rate_limit.map(|(limit, window)| {
                            Arc::new(Mutex::new(RateWindow::new(limit, window)))
                        }),
                    })
                    .clone();
                if self.inner.reserved.contains(&spec.target) || hosts.contains_key(authority) {
                    shadowed[index] += 1;
                    continue;
                }
                // The entry is kept when nothing about it changed.
                let unchanged = current.hosts.get(authority).filter(|existing| {
                    existing.source == source.name && existing.grants == spec.grants
                });
                let entry = match unchanged {
                    Some(existing) => existing.clone(),
                    None => {
                        let mut routes: Vec<Rule> = Vec::new();
                        for rule in spec.grants.iter().flat_map(|g| &g.routes) {
                            if !routes.contains(rule) {
                                routes.push(rule.clone());
                            }
                        }
                        Arc::new(DynamicHost {
                            authority: authority.clone(),
                            base_url: spec.target.base_url.clone(),
                            source: source.name.clone(),
                            label: source.label.clone(),
                            routes,
                            grants: spec.grants.clone(),
                            semaphore: limits.semaphore,
                            rate: limits.rate,
                        })
                    }
                };
                hosts.insert(authority.clone(), entry);
                served[index] += 1;
            }
        }
        (Snapshot { hosts }, served, shadowed)
    }
}

/// Host names for a log line: at most `MAX_LOGGED_HOSTS`, then a count. The first load of a
/// process names none (every host is "added"); its count is in the `hosts` field.
fn loggable_hosts(hosts: &[String], first_load: bool) -> String {
    if first_load || hosts.is_empty() {
        return "-".to_string();
    }
    let mut out = hosts
        .iter()
        .take(MAX_LOGGED_HOSTS)
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    if hosts.len() > MAX_LOGGED_HOSTS {
        out.push_str(&format!(",+{}", hosts.len() - MAX_LOGGED_HOSTS));
    }
    out
}

/// The wait before the next refresh: the source's interval after an accepted document, at most
/// `RETRY_SECS` after a failure.
fn next_wait(refresh: Duration, last: RefreshResult) -> Duration {
    if last.is_success() {
        refresh
    } else {
        refresh.min(Duration::from_secs(RETRY_SECS))
    }
}

fn jittered(wait: Duration) -> Duration {
    use rand::RngExt as _;
    wait.mul_f64(rand::rng().random_range(0.9..1.1))
}

fn parse_source(raw: RawSource, insecure_source_urls: bool) -> Result<SourceConfig> {
    let name = raw.name.trim().to_string();
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        bail!("Invalid DYNAMIC_HOST_SOURCES name '{name}': 1 to 32 characters of a-z, 0-9, '-' and '_'");
    }
    check_source_url(&name, "url", &raw.url, insecure_source_urls)?;

    let refresh_secs = raw.refresh_secs.unwrap_or(DEFAULT_REFRESH_SECS);
    if !(MIN_REFRESH_SECS..=MAX_REFRESH_SECS).contains(&refresh_secs) {
        bail!(
            "Invalid DYNAMIC_HOST_SOURCES '{name}': refresh_secs must be {MIN_REFRESH_SECS}..={MAX_REFRESH_SECS}"
        );
    }
    let max_hosts = raw.max_hosts.unwrap_or(DEFAULT_MAX_HOSTS);
    if !(1..=MAX_HOSTS_CEILING).contains(&max_hosts) {
        bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': max_hosts must be 1..={MAX_HOSTS_CEILING}");
    }
    let max_new_hosts = raw
        .max_new_hosts_per_refresh
        .unwrap_or(DEFAULT_MAX_NEW_HOSTS.min(max_hosts));
    if !(1..=max_hosts).contains(&max_new_hosts) {
        bail!(
            "Invalid DYNAMIC_HOST_SOURCES '{name}': max_new_hosts_per_refresh must be 1..=max_hosts ({max_hosts})"
        );
    }

    if raw.lists.is_empty() || raw.lists.len() > MAX_LISTS {
        bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': 1 to {MAX_LISTS} lists");
    }
    let mut lists = Vec::with_capacity(raw.lists.len());
    for list in raw.lists {
        if !(list.pointer.is_empty() || list.pointer.starts_with('/')) {
            bail!(
                "Invalid DYNAMIC_HOST_SOURCES '{name}': pointer '{}' must be empty or start with / (RFC 6901)",
                list.pointer
            );
        }
        if list.url_field.as_deref() == Some("") {
            bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': url_field must not be empty");
        }
        let routes = parse_rules("DYNAMIC_HOST_SOURCES routes", &list.routes)?;
        if routes.is_empty() {
            bail!(
                "Invalid DYNAMIC_HOST_SOURCES '{name}': list '{}' has no routes",
                list.pointer
            );
        }
        let read_routes = parse_rules(
            "DYNAMIC_HOST_SOURCES read_routes",
            list.read_routes.as_deref().unwrap_or(""),
        )?;
        lists.push(ListConfig {
            pointer: list.pointer,
            url_field: list.url_field,
            routes,
            read_routes,
        });
    }

    let mut host_suffixes = Vec::with_capacity(raw.host_suffixes.len());
    for suffix in raw.host_suffixes {
        let suffix = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': host_suffixes entry '{suffix}'");
        }
        host_suffixes.push(suffix);
    }
    if raw.allow_ports.contains(&0) {
        bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': allow_ports must not contain 0");
    }

    let rate_limit = match raw.rate_limit.as_deref().map(str::trim) {
        Some(spec) if !spec.is_empty() => Some(crate::third_party_cache::parse_rate_spec(
            "DYNAMIC_HOST_SOURCES rate_limit",
            spec,
        )?),
        _ => None,
    };

    let signature = match (raw.signature_url, raw.signature_keys.is_empty()) {
        (None, true) => None,
        (Some(url), false) => {
            check_source_url(&name, "signature_url", &url, insecure_source_urls)?;
            let mut keys = Vec::with_capacity(raw.signature_keys.len());
            for key in &raw.signature_keys {
                let bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
                    .decode(key.trim())
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| {
                        anyhow!(
                            "Invalid DYNAMIC_HOST_SOURCES '{name}': signature_keys entries are base64 Ed25519 public keys (32 bytes)"
                        )
                    })?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| {
                    anyhow!("Invalid DYNAMIC_HOST_SOURCES '{name}': signature_keys entry is not an Ed25519 public key")
                })?;
                if let Some(why) = key_defect(&key) {
                    bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': signature_keys entry {why}");
                }
                keys.push(key);
            }
            Some(SignatureConfig { url, keys })
        }
        _ => bail!(
            "Invalid DYNAMIC_HOST_SOURCES '{name}': signature_url and signature_keys go together"
        ),
    };

    Ok(SourceConfig {
        label: format!("dynamic:{name}"),
        name,
        url: raw.url,
        refresh: Duration::from_secs(refresh_secs),
        lists,
        host_suffixes,
        allow_ports: raw.allow_ports,
        max_hosts,
        max_new_hosts,
        rate_limit,
        signature,
    })
}

/// A source (or signature) URL: `https://` with a host and no userinfo.
fn check_source_url(name: &str, field: &str, url: &str, insecure: bool) -> Result<()> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|_| anyhow!("Invalid DYNAMIC_HOST_SOURCES '{name}': {field} is not a URL"))?;
    let https = uri.scheme_str() == Some("https");
    let plain = insecure && uri.scheme_str() == Some("http");
    if !(https || plain) {
        bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': {field} must be an https:// URL");
    }
    match uri.authority() {
        Some(authority) if !authority.as_str().contains('@') && !authority.host().is_empty() => {
            Ok(())
        }
        _ => bail!("Invalid DYNAMIC_HOST_SOURCES '{name}': {field} needs a host and no userinfo"),
    }
}

/// The hosts of a document, validated.
struct Extracted {
    /// Unique hosts in document order (a host of several lists has the union of their routes).
    hosts: Vec<HostSpec>,
    /// Entries skipped: not a string, or refused by [`parse_host_url`].
    rejected: usize,
    /// Up to four distinct reasons for the skipped entries (fixed texts).
    reasons: Vec<&'static str>,
}

/// Parse `document` and collect the hosts of every list of `source`.
fn extract_hosts(
    source: &SourceConfig,
    document: &[u8],
) -> std::result::Result<Extracted, (RefreshResult, String)> {
    let value: serde_json::Value = serde_json::from_slice(document).map_err(|e| {
        (
            RefreshResult::ParseError,
            format!("not JSON: {}", e.classify_text()),
        )
    })?;

    let mut hosts: Vec<HostSpec> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut rejected = 0usize;
    let mut reasons: Vec<&'static str> = Vec::new();
    // Entries looked at, valid or not: bounds the work on a document made of junk entries.
    let mut examined = 0usize;
    let max_examined = source.max_hosts.saturating_mul(4);

    for list in &source.lists {
        let grant = Grant {
            routes: list.routes.clone(),
            read_routes: list.read_routes.clone(),
        };
        let Some(array) = value.pointer(&list.pointer).and_then(|v| v.as_array()) else {
            return Err((
                RefreshResult::Invalid,
                format!("list '{}' is missing or not an array", list.pointer),
            ));
        };
        for element in array {
            examined += 1;
            if examined > max_examined {
                return Err((
                    RefreshResult::Invalid,
                    format!("more than {max_examined} entries"),
                ));
            }
            let url = match &list.url_field {
                Some(field) => element.get(field).and_then(|v| v.as_str()),
                None => element.as_str(),
            };
            let target = url
                .ok_or("entry has no URL string")
                .and_then(|u| parse_host_url(u, &source.allow_ports, &source.host_suffixes));
            let target = match target {
                Ok(target) => target,
                Err(reason) => {
                    rejected += 1;
                    if reasons.len() < 4 && !reasons.contains(&reason) {
                        reasons.push(reason);
                    }
                    continue;
                }
            };
            match index.get(&target.authority) {
                Some(&at) => {
                    // Named again: by another list (one more grant) or twice by this one.
                    if !hosts[at].grants.contains(&grant) {
                        hosts[at].grants.push(grant.clone());
                    }
                }
                None => {
                    if hosts.len() >= source.max_hosts {
                        return Err((
                            RefreshResult::Invalid,
                            format!("more than max_hosts ({}) hosts", source.max_hosts),
                        ));
                    }
                    index.insert(target.authority.clone(), hosts.len());
                    hosts.push(HostSpec {
                        target,
                        grants: vec![grant.clone()],
                    });
                }
            }
        }
    }
    if hosts.is_empty() {
        return Err((
            RefreshResult::Empty,
            format!(
                "no valid host ({rejected} entries refused: {})",
                reasons.join("; ")
            ),
        ));
    }
    Ok(Extracted {
        hosts,
        rejected,
        reasons,
    })
}

/// The hosts `document` would yield for a source with one list at `/hosts` (plain URL strings).
/// For the fuzz target: the document is untrusted input.
#[cfg(feature = "fuzzing")]
#[allow(dead_code, reason = "library API, unused by the binary")]
pub fn fuzz_extract(document: &[u8]) -> usize {
    let source = SourceConfig {
        name: "fuzz".to_string(),
        label: "dynamic:fuzz".to_string(),
        url: "https://source.example.com/hosts.json".to_string(),
        refresh: Duration::from_secs(DEFAULT_REFRESH_SECS),
        lists: vec![
            ListConfig {
                pointer: "/hosts".to_string(),
                url_field: None,
                routes: vec![("GET".to_string(), "/*".to_string())],
                read_routes: Vec::new(),
            },
            ListConfig {
                pointer: "/servers".to_string(),
                url_field: Some("url".to_string()),
                routes: vec![("POST".to_string(), "/v1/*".to_string())],
                read_routes: Vec::new(),
            },
        ],
        host_suffixes: Vec::new(),
        allow_ports: vec![8443],
        max_hosts: 16,
        max_new_hosts: 4,
        rate_limit: None,
        signature: None,
    };
    match extract_hosts(&source, document) {
        Ok(extracted) => {
            assert!(!extracted.hosts.is_empty() && extracted.hosts.len() <= source.max_hosts);
            for host in &extracted.hosts {
                // What was accepted parses again to itself and is never a non-public literal.
                let again = parse_host_url(&host.target.base_url, &source.allow_ports, &[])
                    .expect("an accepted URL is valid");
                assert_eq!(again, host.target);
                assert!(!host.grants.is_empty());
            }
            extracted.hosts.len()
        }
        Err(_) => 0,
    }
}

trait ClassifyText {
    fn classify_text(&self) -> &'static str;
}

impl ClassifyText for serde_json::Error {
    /// The kind of a JSON error without the document's content.
    fn classify_text(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "unexpected data",
            serde_json::error::Category::Eof => "unexpected end",
        }
    }
}

/// Why `key` is not what Ed25519 key generation yields, or `None`: of small order, a
/// non-canonical encoding, or with a small-order component (outside the prime-order subgroup).
/// The client refuses the same keys as its signer and relay weights keys, with the same texts
/// (both suites check `client/testdata/ed25519-key-policy.json`). The text completes "the key
/// ...".
pub(crate) fn key_defect(key: &ed25519_dalek::VerifyingKey) -> Option<&'static str> {
    let point = key.to_edwards();
    if key.is_weak() {
        Some("is a weak (small-order) Ed25519 public key")
    } else if point.compress().as_bytes() != key.as_bytes() {
        Some("is a non-canonical encoding of an Ed25519 public key")
    } else if !point.is_torsion_free() {
        Some("is an Ed25519 public key with a small-order component")
    } else {
        None
    }
}

/// Verify the detached Ed25519 signature of `document`: `detached` is the base64 text of the
/// 64-byte signature (surrounding whitespace ignored) or the 64 raw bytes; it must verify
/// (strict) under one of `keys`.
fn verify_detached(
    document: &[u8],
    detached: &[u8],
    keys: &[ed25519_dalek::VerifyingKey],
) -> std::result::Result<(), &'static str> {
    let decoded = std::str::from_utf8(detached)
        .ok()
        .and_then(|text| {
            base64::engine::general_purpose::STANDARD
                .decode(text.trim())
                .ok()
        })
        .filter(|bytes| bytes.len() == 64);
    let bytes: [u8; 64] = match decoded {
        Some(bytes) => bytes.try_into().map_err(|_| "signature is not 64 bytes")?,
        None => detached
            .try_into()
            .map_err(|_| "signature is neither base64 nor 64 raw bytes")?,
    };
    let signature = ed25519_dalek::Signature::from_bytes(&bytes);
    if keys
        .iter()
        .any(|key| key.verify_strict(document, &signature).is_ok())
    {
        Ok(())
    } else {
        Err("signature does not verify under a configured key")
    }
}

enum FetchError {
    TooLarge,
    Other(String),
}

type FetchClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The client that fetches source documents: no connection is kept between refreshes.
fn fetch_client() -> &'static FetchClient {
    static CLIENT: OnceLock<FetchClient> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(HttpsConnector::new())
    })
}

/// `GET url`: the body of a 200 answer of at most `max_bytes`, complete (connect, head and
/// body) by `deadline`. A redirect is not followed.
async fn fetch_bounded(
    url: &str,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<Vec<u8>, FetchError> {
    let fetch = async {
        let request = hyper::Request::builder()
            .method("GET")
            .uri(url)
            .header("accept", "application/json")
            .header("user-agent", "ohttp-gateway/1.0")
            .body(Full::new(Bytes::new()))
            .map_err(|_| FetchError::Other("request could not be built".to_string()))?;
        let response = fetch_client()
            .request(request)
            .await
            .map_err(|e| FetchError::Other(transport_reason(&e)))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(FetchError::Other(format!("status {status}")));
        }
        let declared = response
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|len| len > max_bytes as u64) {
            return Err(FetchError::TooLarge);
        }
        let mut body = response.into_body();
        let mut bytes: Vec<u8> = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| FetchError::Other("body read failed".to_string()))?;
            if let Some(data) = frame.data_ref() {
                if bytes.len() + data.len() > max_bytes {
                    return Err(FetchError::TooLarge);
                }
                bytes.extend_from_slice(data);
            }
        }
        Ok(bytes)
    };
    match tokio::time::timeout_at(deadline, fetch).await {
        Ok(result) => result,
        Err(_) => Err(FetchError::Other(
            "no complete answer within the fetch timeout".to_string(),
        )),
    }
}

/// A transport error as logged: its kind, never the URL.
fn transport_reason(e: &hyper_util::client::legacy::Error) -> String {
    if e.is_connect() {
        "connect failed".to_string()
    } else {
        "request failed".to_string()
    }
}

#[cfg(test)]
#[path = "dynamic_hosts_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dynamic_hosts_pq_tests.rs"]
mod pq_tests;
