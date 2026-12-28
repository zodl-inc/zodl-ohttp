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

//! `Client`: requests through one relay to one gateway.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use reqwest::{redirect, StatusCode};

use crate::chunked::{
    check_suite, collect_response, encapsulate_chunked_request_for, ChunkedResponseDecoder,
    ResponseEvent, SuitePin, CONTENT_TYPE_CHUNKED_RES,
};
use crate::{
    check_size, encode_request_for_suite, open_signed_config, retry_after_delay, signed_config_url,
    Error, HostListAnswer, HttpError, HttpErrorKind, Limits, Network, NoHostList, OhttpNetworks,
    OuterHeaders, PqFloor, RelayBackoff, RelayProbe, RelaySelector, Request, Response,
    SignedConfigUrlRule, SizeGuard, Suite, SuiteKeyConfig, GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES,
    MAX_THIRD_PARTY_HOSTS_BYTES,
};

/// Where a gateway's key configuration is fetched, and how it is authenticated.
///
/// The fetch is a plain HTTPS `GET` of the URL, not sealed: whoever serves the URL sees the
/// client's address fetch it, once per configuration rather than per request.
///
/// A wallet uses [`KeyConfigSource::Signed`] ([`Client::for_network`] builds it from the
/// application's [`crate::OhttpConfig`]). The unsigned source exists only with the cargo
/// feature `insecure-plain-key-config` and only for `Client::insecure_for_local_testing`:
/// whoever serves an unsigned document, the relay when it is fetched through the relay, can
/// hand out a key of its own and read every request sealed to it.
// A `VerifyingKey` keeps its decompressed point, so `Signed` is the larger variant; a source is
// built once per client.
///
/// Its `Debug` output names the variant and the network only, never the URL or the key.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
#[non_exhaustive]
pub enum KeyConfigSource {
    /// An `application/ohttp-keys` document (RFC 9458 §3), authenticated by the HTTPS
    /// connection alone (no redirect is followed): the server of the URL is trusted with every
    /// request. Only with the feature `insecure-plain-key-config`, and refused by
    /// [`Client::new`]: for tests against a local gateway.
    #[cfg(feature = "insecure-plain-key-config")]
    Plain {
        /// The document's URL.
        url: String,
    },
    /// The gateway's signed envelope, checked against a pinned key
    /// ([`crate::open_signed_config`]) and fetched again once it expires.
    Signed {
        /// The envelope's URL.
        url: String,
        /// The network the envelope must name.
        network: Network,
        /// The gateway's configuration-signing key: [`Client::new`] refuses one of small order,
        /// a non-canonical encoding or one with a small-order component.
        signer: VerifyingKey,
    },
    /// The gateway's version 2 envelope, signed with Ed25519 and SLH-DSA-SHA2-256s, checked by
    /// the network's [`crate::EnvelopeV2Verifier`] (both signatures, then the anti-rollback
    /// state, persisted before the envelope is used). Only [`Client::with_envelope_v2`] builds
    /// it (its contents are private). Only with the feature `unstable-anti-rollback`.
    #[cfg(feature = "unstable-anti-rollback")]
    SignedV2(EnvelopeV2Source),
}

impl std::fmt::Debug for KeyConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "insecure-plain-key-config")]
            KeyConfigSource::Plain { .. } => f
                .debug_struct("Plain")
                .field("url", &format_args!("<set>"))
                .finish(),
            KeyConfigSource::Signed { network, .. } => f
                .debug_struct("Signed")
                .field("url", &format_args!("<set>"))
                .field("network", network)
                .field("signer", &format_args!("<set>"))
                .finish(),
            #[cfg(feature = "unstable-anti-rollback")]
            KeyConfigSource::SignedV2(source) => f
                .debug_struct("SignedV2")
                .field("url", &format_args!("<set>"))
                .field("verifier", &source.verifier)
                .finish(),
        }
    }
}

impl KeyConfigSource {
    fn url(&self) -> &str {
        match self {
            #[cfg(feature = "insecure-plain-key-config")]
            KeyConfigSource::Plain { url } => url,
            KeyConfigSource::Signed { url, .. } => url,
            #[cfg(feature = "unstable-anti-rollback")]
            KeyConfigSource::SignedV2(source) => &source.url,
        }
    }
}

/// The version 2 key source of [`KeyConfigSource::SignedV2`]: the envelope URL and the network's
/// verifier. Not constructible outside the crate.
#[cfg(feature = "unstable-anti-rollback")]
#[derive(Clone)]
pub struct EnvelopeV2Source {
    url: String,
    verifier: std::sync::Arc<crate::EnvelopeV2Verifier>,
}

/// A version 2 source handed to a constructor: only [`Client::with_envelope_v2`] builds one, from
/// the client's own envelope URLs and network.
#[cfg(feature = "unstable-anti-rollback")]
fn v2_source_refused() -> Error {
    Error::Setup {
        what: "key configuration source",
        rule: "must not be a version 2 source (use Client::with_envelope_v2)",
    }
}

/// The longest timeout [`Client::send`] and [`Client::send_stream`] apply: a longer one (such
/// as `Duration::MAX` for "no timeout") is this long, so that the deadline and the timeouts
/// handed to the HTTP stack stay finite.
const MAX_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Requests through one oblivious relay to the gateway behind it.
///
/// The gateway's key configuration is fetched on first use and kept: until a signed one
/// expires (an unsigned one after its `Cache-Control: max-age`, or 5 minutes), or until the
/// gateway refuses it (outer `400` or `422`, whatever the body says, as after a key rotation),
/// when it is discarded: the refused request is returned as [`Error::Refused`] (never sent
/// again, since an outer status does not prove that it did not run) and the next request
/// fetches a fresh configuration. No redirect is followed, and only `https://` is spoken.
///
/// **TLS:** every connection of the client (relays, key-configuration URLs) uses its own TLS
/// configuration (`relay_tls_config`): TLS 1.3, the post-quantum hybrid key exchange
/// X25519MLKEM768 only, the web PKI root certificates. A server without X25519MLKEM768 is
/// refused (a TLS error). No process-wide TLS state is read or changed.
pub struct Client {
    relays: Relays,
    keys: KeyConfigSource,
    /// Where else the signed envelope may be fetched, after `keys`' URL: the envelope URLs of
    /// the other relays of a list, in list order (any of them is as good: the envelope is
    /// signed).
    other_key_urls: Vec<String>,
    /// The positions in the relay list of the relays each key source goes through: `keys`'
    /// URL first, then each of `other_key_urls`; empty for a source that goes through no relay
    /// of a list (a direct URL), which relay exclusions do not concern.
    key_source_relays: Vec<Vec<usize>>,
    /// The network's configuration (`Client::for_network`): its relay policy (relay weights,
    /// exclusions) is checked again before every attempt.
    policy: Option<Box<crate::OhttpConfig>>,
    /// The network's configuration when it has a relay weights key: the envelopes fetched are
    /// checked for its block (also with a single relay, for the diagnostics).
    weights_config: Option<Box<crate::OhttpConfig>>,
    /// The lowest suite level a key document must offer ([`crate::OhttpConfig::pq_floor`]
    /// with [`Client::for_network`], else [`PqFloor::None`] unless
    /// [`Client::with_pq_floor`] sets one).
    pq_floor: PqFloor,
    http: reqwest::Client,
    config: Mutex<KeyCache>,
}

/// A timeout of an attempt that had less than this to run is the caller's short deadline, not
/// the relay's fault: it does not hold the relay out.
const MIN_TIMEOUT_TO_BLAME: Duration = Duration::from_secs(5);

/// How long a client with a relay list waits for a connection to a relay, unless
/// [`Client::for_network_with_connect_timeout`] sets another: a relay that does not answer at
/// all fails as a connection failure, before anything is sent, so the request can move to
/// another relay instead of spending its whole timeout. Long enough for a slow mobile link
/// (several lost SYNs, a slow TLS handshake); a client on links slower still sets more.
pub const DEFAULT_LIST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The most the first envelope source gets of the timeout when there are others: a source that
/// does not answer leaves time for the next.
const FIRST_KEY_SOURCE_TIMEOUT: Duration = Duration::from_secs(10);
/// How many more envelope sources a key fetch asks for the relay weights object alone.
#[cfg(feature = "unstable-relay-weights-v2")]
const MAX_WEIGHTS_ONLY_SOURCES: usize = 2;
/// The most time each of them gets.
#[cfg(feature = "unstable-relay-weights-v2")]
const WEIGHTS_ONLY_SOURCE_TIMEOUT: Duration = Duration::from_secs(2);
/// The least the first envelope source gets, when the timeout allows it.
const MIN_FIRST_KEY_SOURCE_TIMEOUT: Duration = Duration::from_secs(3);

/// Where a client posts: one relay URL, or the relays of a network's configuration, chosen per
/// request ([`crate::OhttpConfig::choose_relay`]).
enum Relays {
    Fixed(String),
    Configured(Box<crate::OhttpConfig>),
}

impl Relays {
    /// The index of the relay the next request goes to, and the probe the choice let through;
    /// `None` when no relay may be used.
    fn choose(&self) -> Option<(usize, RelayProbe)> {
        match self {
            Relays::Fixed(_) => Some((0, RelayProbe::NONE)),
            Relays::Configured(config) => {
                RelaySelector::global().choose_probe(&config.weighted_relays())
            }
        }
    }

    /// The URL of the relay at `index`.
    fn url(&self, index: usize) -> &str {
        match self {
            Relays::Fixed(url) => url,
            Relays::Configured(config) => config.relays()[index].url(),
        }
    }

    /// Whether the relays are a configured list with a relay weights key.
    fn has_weights_key(&self) -> bool {
        #[cfg(feature = "unstable-relay-weights-v2")]
        let keyed = |c: &crate::OhttpConfig| {
            c.relay_weights_key().is_some() || c.relay_weights_pq_key().is_some()
        };
        #[cfg(not(feature = "unstable-relay-weights-v2"))]
        let keyed = |c: &crate::OhttpConfig| c.relay_weights_key().is_some();
        matches!(self, Relays::Configured(config) if keyed(config))
    }

    /// Whether every relay is paused by a `Retry-After` (every relay not excluded by the relay
    /// weights in force: an excluded one takes no request either way).
    fn all_paused(&self) -> bool {
        match self {
            Relays::Fixed(url) => RelayBackoff::global().remaining(url).is_some(),
            Relays::Configured(config) => config
                .weighted_relays()
                .iter()
                .filter(|relay| !relay.excluded())
                .all(|relay| RelayBackoff::global().remaining(relay.url()).is_some()),
        }
    }

    /// Whether outcomes are reported to [`RelaySelector::global`]: a list of relays.
    fn is_list(&self) -> bool {
        matches!(self, Relays::Configured(_))
    }

    /// The relay to take over from the one at `index`, if one is available, and the probe the
    /// choice let through.
    fn alternative(&self, index: usize) -> Option<(usize, RelayProbe)> {
        match self {
            Relays::Fixed(_) => None,
            Relays::Configured(config) => {
                RelaySelector::global().alternative(&config.weighted_relays(), index)
            }
        }
    }
}

/// The key configuration kept, and a generation that every change of it (an install or a
/// drop) moves on, so that a fetch that began before a change does not undo it.
#[derive(Default)]
struct KeyCache {
    kept: Option<Fetched>,
    generation: u64,
}

impl KeyCache {
    /// Installs `fetched`, from a fetch that began at `generation`, and returns the
    /// configuration to seal to. If the cache changed while the fetch ran, another request
    /// installed a configuration (kept: it is at least as new) or dropped the one the gateway
    /// refused (the fetch may have brought that one back): the cache is left as that change
    /// made it, and the request seals to the kept configuration if usable, else to what it
    /// fetched.
    fn install(&mut self, generation: u64, fetched: Fetched, now: u64) -> SuiteKeyConfig {
        if self.generation != generation {
            if let Some(other) = self.kept.as_ref().filter(|f| f.usable(now)) {
                return other.config.clone();
            }
            return fetched.config;
        }
        let config = fetched.config.clone();
        self.kept = Some(fetched);
        self.generation += 1;
        config
    }

    /// Drops the kept configuration after the gateway or a sealing refused `sealed_to`, only if
    /// it is still the one kept (another request may have installed a newer one meanwhile).
    fn drop_refused(&mut self, sealed_to: &SuiteKeyConfig) {
        if self.kept.as_ref().is_some_and(|f| f.config == *sealed_to) {
            self.kept = None;
            self.generation += 1;
        }
    }
}

#[derive(Clone)]
struct Fetched {
    config: SuiteKeyConfig,
    /// The end of the configuration's cache life, in Unix seconds: a signed one's `not_after`,
    /// an unsigned one's fetch time plus its `max-age` (or 5 minutes).
    not_after: Option<u64>,
}

impl Fetched {
    /// Whether the configuration may still be sealed to at `now` (Unix seconds).
    fn usable(&self, now: u64) -> bool {
        self.not_after.is_none_or(|end| now < end)
    }
}

impl Client {
    /// A client posting to the relay at `relay_url`, sealing to the key of the signed envelope
    /// at the `KeyConfigSource::Signed` URL.
    ///
    /// Refused with [`Error::Setup`]:
    ///
    /// - a relay URL that breaks the syntax rules of
    ///   [`crate::OhttpConfigParams::relay_url`] (the client posts to its canonical form, as
    ///   [`crate::OhttpConfig::relay_url`] describes it);
    /// - an envelope URL that is not `https://` with a non-empty host, or that has userinfo
    ///   (an empty one included), a backslash, whitespace or a control character;
    /// - the unsigned source.
    ///
    /// The client also speaks `https://` only on the wire, so no redirect or later change of
    /// scheme can reach a plain-HTTP server. This constructor does not know the gateway host,
    /// so it does not apply the gateway-host rule: a relay on the gateway's own host is refused
    /// only by [`crate::OhttpConfig::new`], and so through [`Client::for_network`].
    ///
    /// Use it for a relay that serves the signed envelope at a URL none of the
    /// [`SignedConfigUrlRule`]s derives; otherwise use [`Client::for_network`].
    ///
    /// Also [`Error::Setup`] if the TLS backend cannot be initialized; nothing here panics.
    pub fn new(relay_url: impl Into<String>, keys: KeyConfigSource) -> Result<Self, Error> {
        Self::checked(relay_url.into(), keys, reqwest::Client::builder())
    }

    /// The client of `network` under the application's configuration of it in `networks`:
    /// posting to the configured relay URL, sealing to the key of the gateway's signed envelope,
    /// checked against the signing key configured for `network`.
    ///
    /// With a relay list, each request goes to [`crate::OhttpConfig::choose_relay`]'s choice,
    /// and the outcome is reported to [`crate::RelaySelector::global`] (a success once the
    /// answer is complete) with the choice's [`crate::RelayProbe`]. When every relay of the
    /// list has its probe out at once (all came off their holds within
    /// [`crate::RELAY_PROBE_WINDOW`], after the device was offline, say), a request still goes,
    /// to the relay drawn, as no probe: its success ends that relay's hold, and with it the
    /// probe, whose own report then counts as a stale one. That is the one case where a request
    /// that is no probe goes to a relay while its probe is out. A request goes through another relay instead, once, only when
    /// nothing was sent: its relay is paused, or connecting to it failed (connecting is bounded
    /// by [`DEFAULT_LIST_CONNECT_TIMEOUT`]). Any other failure, an outer error status included, is returned, and the next
    /// request goes elsewhere. The envelope is fetched through
    /// the first relay listed ([`crate::OhttpConfig::relay_url`]), and through the others in
    /// list order when that fails.
    ///
    /// The envelope must be served where `url_rule` derives it from the relay URL
    /// ([`signed_config_url`]): with [`SignedConfigUrlRule::ReplaceRelaySuffix`] (what
    /// [`crate::ClientProfile::LIBRARY`] uses) `https://relay.example/relay` gives
    /// `https://relay.example/ohttp-configs/signed`. For a relay that serves it elsewhere, use
    /// [`Client::new`] with [`KeyConfigSource::Signed`] and its URL.
    ///
    /// The network and its configuration come from the same place, so they cannot disagree.
    /// [`Error::KeyConfig`] when OHTTP is off for `network`; otherwise as [`Client::new`].
    pub fn for_network(
        networks: &OhttpNetworks,
        network: Network,
        url_rule: SignedConfigUrlRule,
    ) -> Result<Self, Error> {
        Self::for_network_with(
            networks,
            network,
            url_rule,
            reqwest::Client::builder(),
            DEFAULT_LIST_CONNECT_TIMEOUT,
        )
    }

    /// [`Client::for_network`] with another bound on connecting to a relay of a list than
    /// [`DEFAULT_LIST_CONNECT_TIMEOUT`] (a relay that does not answer within it is a connection
    /// failure: the request moves to another relay, nothing having been sent). Without a relay
    /// list there is no such bound, as with [`Client::for_network`]. A timeout over a year is a
    /// year; a zero timeout is refused with [`Error::Setup`] (no connection could ever be made).
    pub fn for_network_with_connect_timeout(
        networks: &OhttpNetworks,
        network: Network,
        url_rule: SignedConfigUrlRule,
        connect_timeout: Duration,
    ) -> Result<Self, Error> {
        if connect_timeout.is_zero() {
            return Err(Error::Setup {
                what: "connect timeout",
                rule: "must be longer than zero",
            });
        }
        Self::for_network_with(
            networks,
            network,
            url_rule,
            reqwest::Client::builder(),
            connect_timeout,
        )
    }

    /// [`Client::for_network`] with the HTTP stack `builder`.
    fn for_network_with(
        networks: &OhttpNetworks,
        network: Network,
        url_rule: SignedConfigUrlRule,
        builder: reqwest::ClientBuilder,
        connect_timeout: Duration,
    ) -> Result<Self, Error> {
        let config = networks.require(network)?;
        let url = signed_config_url(config.relay_url(), url_rule)?;
        let builder = if config.relays().len() > 1 {
            builder.connect_timeout(connect_timeout.min(MAX_TIMEOUT))
        } else {
            builder
        };
        let mut client = Self::checked(
            config.relay_url().to_owned(),
            KeyConfigSource::Signed {
                url,
                network,
                signer: *config.signing_pubkey(),
            },
            builder,
        )?;
        // Which relays each source goes through: every relay whose envelope URL it is (the
        // grouping, and the check of it, of the configuration). The first source is relay 0's.
        let mut sources = config.envelope_sources(url_rule)?.into_iter();
        if let Some((_, relays)) = sources.next() {
            client.key_source_relays = vec![relays];
        }
        for (url, relays) in sources {
            client.other_key_urls.push(url);
            client.key_source_relays.push(relays);
        }
        if config.relays().len() > 1 {
            client.relays = Relays::Configured(Box::new(config.clone()));
        }
        client.policy = Some(Box::new(config.clone()));
        #[cfg(feature = "unstable-relay-weights-v2")]
        let keyed = config.relay_weights_key().is_some() || config.relay_weights_pq_key().is_some();
        #[cfg(not(feature = "unstable-relay-weights-v2"))]
        let keyed = config.relay_weights_key().is_some();
        if keyed {
            client.weights_config = Some(Box::new(config.clone()));
        }
        client.pq_floor = config.pq_floor();
        Ok(client)
    }

    /// This client with its post-quantum floor raised to `floor`
    /// ([`crate::OhttpConfig::with_pq_floor`] describes it): the floor becomes the higher of
    /// the one it had ([`Client::for_network`] takes the network configuration's) and `floor`,
    /// so this never lowers it. A kept key configuration below the new floor is dropped, so the
    /// next request fetches the key document again; every configuration is also checked against
    /// the floor before a request is sealed to it.
    ///
    /// With [`PqFloor::Pq1`] a key document without a hybrid configuration is refused. The
    /// signed key document of today's gateways (the `/ohttp-configs/signed` envelope, its first
    /// version) lists the classic configuration only, so a client with the floor `pq1` fails
    /// closed against it (no OHTTP, never classic) until the gateway serves the next envelope
    /// version, which only clients with the hybrid suite request.
    pub fn with_pq_floor(mut self, floor: PqFloor) -> Self {
        self.pq_floor = self.pq_floor.max(floor);
        let cache = self.config.get_mut().unwrap_or_else(|e| e.into_inner());
        if cache
            .kept
            .as_ref()
            .is_some_and(|f| !self.pq_floor.admits(f.config.suite()))
        {
            cache.kept = None;
            cache.generation += 1;
        }
        self
    }

    /// The client's post-quantum floor ([`Client::with_pq_floor`]).
    pub fn pq_floor(&self) -> PqFloor {
        self.pq_floor
    }

    /// This client reading the version 2 envelope instead of the version 1 one: from each
    /// envelope URL with the path segment `v2` added ([`crate::envelope_v2_url`]), checked by an
    /// [`crate::EnvelopeV2Verifier`] of `keys` and `rollback` (the anti-rollback state of the
    /// client's network, persisted before an envelope is used). A version 1 envelope, or anything
    /// else that is no valid version 2 envelope, is then a failed source: the client never falls
    /// back to version 1. Its floor becomes the higher of its own and the state's compiled one;
    /// the relay weights block of version 1 envelopes is no longer read. With a post-quantum
    /// relay weights key (feature `unstable-relay-weights-v2`), the version 2 relay weights
    /// object a policy version 2 envelope carries is taken as by
    /// `OhttpConfig::take_relay_weights_v2_from_envelope_v2`, from every source the
    /// envelope comes from (DNS included), once the envelope is accepted and its configurations
    /// chosen; a source counts as supplying the object only with one valid now (taken, or the
    /// one held). Without that key the configured shares apply. At most
    /// [`crate::ENVELOPE_V2_VERIFICATIONS_PER_WINDOW`] SLH-DSA verifications run per
    /// [`crate::ENVELOPE_V2_VERIFICATION_WINDOW`] (only envelopes that passed every cheaper
    /// check count, the anti-rollback verdict included), the bytes of the last accepted envelope
    /// are not verified again (only their time and the state), and an envelope refused for good
    /// is not checked again; outcomes that may change (time, storage, budget) are never
    /// remembered.
    ///
    /// The DNS last-resort source goes through [`Client::accept_envelope_v2_from_dns`], which
    /// shares the verifier. Once a client reads version 2, the version 1 DNS record
    /// ([`crate::envelope_from_doh_json`]) must not be used for it.
    ///
    /// [`Error::Setup`] when the client reads no signed envelope (the unsigned test source, or
    /// version 2 already), an envelope URL takes no path segment, or `rollback` is the state of
    /// another network. Only with the feature `unstable-anti-rollback`.
    #[cfg(feature = "unstable-anti-rollback")]
    pub fn with_envelope_v2(
        mut self,
        keys: crate::EnvelopeV2Keys,
        rollback: std::sync::Arc<crate::AntiRollback>,
    ) -> Result<Self, Error> {
        let (url, network) = match &self.keys {
            KeyConfigSource::Signed { url, network, .. } => (url.clone(), *network),
            _ => {
                return Err(Error::Setup {
                    what: "key configuration source",
                    rule: "must be the version 1 signed envelope to move to version 2",
                })
            }
        };
        let verifier =
            std::sync::Arc::new(crate::EnvelopeV2Verifier::new(network, keys, rollback)?);
        self.pq_floor = self.pq_floor.max(verifier.rollback().compiled().pq_floor);
        let mut others = Vec::with_capacity(self.other_key_urls.len());
        for other in &self.other_key_urls {
            others.push(crate::envelope_v2_url(other)?);
        }
        self.keys = KeyConfigSource::SignedV2(EnvelopeV2Source {
            url: crate::envelope_v2_url(&url)?,
            verifier,
        });
        self.other_key_urls = others;
        // Only a configuration that reads version 2 objects takes anything from a version 2
        // envelope (it carries no version 1 block).
        #[cfg(feature = "unstable-relay-weights-v2")]
        {
            self.weights_config = self
                .weights_config
                .take()
                .filter(|config| config.relay_weights_pq_key().is_some());
        }
        #[cfg(not(feature = "unstable-relay-weights-v2"))]
        {
            self.weights_config = None;
        }
        let cache = self.config.get_mut().unwrap_or_else(|e| e.into_inner());
        cache.kept = None;
        cache.generation += 1;
        Ok(self)
    }

    /// The version 2 envelope `envelope` from the DNS last-resort source (assembled by
    /// [`crate::EnvelopeV2Manifest`]), checked by this client's verifier (the same budget and
    /// anti-rollback state as its HTTPS fetches) and, when accepted, kept as the configuration to
    /// seal to. [`Error::Setup`] when the client does not read version 2
    /// ([`Client::with_envelope_v2`]).
    #[cfg(feature = "unstable-anti-rollback")]
    pub fn accept_envelope_v2_from_dns(&self, envelope: &[u8]) -> Result<(), Error> {
        let KeyConfigSource::SignedV2(source) = &self.keys else {
            return Err(Error::Setup {
                what: "key configuration source",
                rule: "must be the version 2 envelope to take one from DNS",
            });
        };
        let generation = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        let (fetched, _) = self.fetched_v2(&source.verifier, envelope)?;
        self.config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .install(generation, fetched, unix_now());
        Ok(())
    }

    /// The configuration of the version 2 envelope `body`, once `verifier` accepted it, and
    /// whether it supplied the relay weights: with a post-quantum relay weights key, a version
    /// 2 object valid now that was taken (or is the one held); without one, always. The object
    /// is taken only once the configuration was chosen, and its outcome never fails the source.
    #[cfg(feature = "unstable-anti-rollback")]
    fn fetched_v2(
        &self,
        verifier: &crate::EnvelopeV2Verifier,
        body: &[u8],
    ) -> Result<(Fetched, bool), Error> {
        let now = unix_now();
        let accepted = verifier.accept(body, now)?;
        let fetched = Fetched {
            config: SuiteKeyConfig::select(
                accepted.configs(),
                self.pq_floor.max(accepted.floor()),
            )?,
            not_after: Some(accepted.not_after()),
        };
        #[cfg(feature = "unstable-relay-weights-v2")]
        if let Some(config) = self
            .weights_config
            .as_ref()
            .filter(|config| config.relay_weights_pq_key().is_some())
        {
            let supplied = config
                .take_relay_weights_v2_from_envelope_v2_for(verifier.network(), &accepted, now)
                .is_ok();
            return Ok((fetched, supplied));
        }
        Ok((fetched, true))
    }

    /// A client without the checks of [`Client::new`]: `http://` URLs and the unsigned source
    /// are used as given. Only with the feature `insecure-plain-key-config`, for tests against a
    /// gateway on the local machine. A plain-HTTP relay exposes the client's requests to anyone
    /// on the path, and an unsigned source lets its server read them; never use this in a
    /// wallet. [`Error::Setup`] if the TLS backend cannot be initialized.
    #[cfg(feature = "insecure-plain-key-config")]
    pub fn insecure_for_local_testing(
        relay_url: impl Into<String>,
        keys: KeyConfigSource,
    ) -> Result<Self, Error> {
        Self::assemble(relay_url.into(), keys, reqwest::Client::builder(), false)
    }

    /// [`Client::new`] with the HTTP stack `builder` (tests add their own root certificate).
    fn checked(
        relay_url: String,
        keys: KeyConfigSource,
        builder: reqwest::ClientBuilder,
    ) -> Result<Self, Error> {
        // The relay URL under the rules of `OhttpConfig::new`, in its canonical form.
        let relay_url = crate::config::parse_relay_url(&relay_url)
            .map_err(|rule| Error::Setup {
                what: "relay URL",
                rule,
            })?
            .url;
        match &keys {
            #[cfg(feature = "insecure-plain-key-config")]
            KeyConfigSource::Plain { .. } => {
                return Err(Error::Setup {
                    what: "key configuration source",
                    rule: "must be signed (the unsigned one is for tests only)",
                })
            }
            KeyConfigSource::Signed { url, signer, .. } => {
                check_https_url(url, "key-configuration URL")?;
                if let Some(rule) = crate::signed::ed25519_key_defect(signer) {
                    return Err(Error::Setup {
                        what: "key-configuration signer",
                        rule,
                    });
                }
            }
            #[cfg(feature = "unstable-anti-rollback")]
            KeyConfigSource::SignedV2(_) => return Err(v2_source_refused()),
        }
        Self::assemble(relay_url, keys, builder, true)
    }

    fn assemble(
        relay_url: String,
        keys: KeyConfigSource,
        builder: reqwest::ClientBuilder,
        https_only: bool,
    ) -> Result<Self, Error> {
        #[cfg(feature = "unstable-anti-rollback")]
        if matches!(keys, KeyConfigSource::SignedV2(_)) {
            return Err(v2_source_refused());
        }
        let tls = relay_tls_config().map_err(|_| Error::Setup {
            what: "TLS backend",
            rule: "could not be initialized",
        })?;
        let http = builder
            .use_preconfigured_tls(tls)
            .redirect(redirect::Policy::none())
            // No retries inside the HTTP stack either (by default it sends a request again
            // after an HTTP/2 refusal the peer asserts, such as REFUSED_STREAM): whether a
            // request may be sent twice is decided here, and an assertion of the relay's proves
            // nothing about what ran beyond it.
            .retry(reqwest::retry::never())
            .https_only(https_only)
            .build()
            .map_err(|_| Error::Setup {
                what: "TLS backend",
                rule: "could not be initialized",
            })?;
        Ok(Client {
            relays: Relays::Fixed(relay_url),
            keys,
            other_key_urls: Vec::new(),
            key_source_relays: vec![Vec::new()],
            policy: None,
            weights_config: None,
            pq_floor: PqFloor::None,
            http,
            config: Mutex::new(KeyCache::default()),
        })
    }

    /// Sends `request` through the relay and returns the backend's answer, whatever its
    /// status, all within `timeout` (a key-configuration fetch included). Fails when the relay,
    /// the gateway or the key-configuration URL cannot be reached or refuses ([`Error::Http`], [`Error::Refused`]), or when the answer is not a
    /// sealed response that opens. The inner trailers are appended to the headers.
    ///
    /// A `timeout` of more than a year (`Duration::MAX` for "no timeout") is a year; no
    /// timeout panics.
    ///
    /// A sealed request over 10 MiB is not sent: it fails as an outer `413` would. Nothing is
    /// sent through a relay whose `Retry-After` pause is still running ([`Error::Backoff`]).
    pub async fn send(&self, request: &Request, timeout: Duration) -> Result<Response, Error> {
        let mut stream = self.send_stream(request, timeout).await?;
        let mut events = Vec::new();
        while let Some(event) = stream.next().await {
            events.push(event?);
        }
        collect_response(events)
    }

    /// Fetches the list of third-party hosts the gateway `gateway_host` carries (the
    /// gateway's own host name, as for lightwalletd calls), through the relay like any other
    /// request, within `timeout`. `revision`: the revision of the list held, sent as
    /// `if-none-match`; the answer is then [`HostListAnswer::NotModified`] while that list is
    /// still the gateway's.
    ///
    /// [`Error::NoHostList`] when the gateway's answer is no list (it does not publish one, has
    /// no complete list at the moment, or sent a document this crate does not read or one
    /// over 256 KiB, which is not read to its end): keep what is held. Any other error is
    /// that of [`send`](Self::send).
    /// [`ThirdPartyHosts`](crate::ThirdPartyHosts) holds the list and decides when to fetch
    /// it again.
    pub async fn third_party_hosts(
        &self,
        gateway_host: &str,
        revision: Option<&str>,
        timeout: Duration,
    ) -> Result<HostListAnswer, Error> {
        let request = crate::third_party_hosts_request(gateway_host, revision);
        let sent_revision = request
            .headers
            .iter()
            .any(|(name, _)| name == "if-none-match");
        let response = match self.host_list_exchange(&request, timeout).await {
            Err(Error::TooLarge { .. }) => return Err(Error::NoHostList(NoHostList::TooLarge)),
            other => other?,
        };
        match crate::read_third_party_hosts(&response) {
            Ok(HostListAnswer::NotModified) if !sent_revision => {
                Err(Error::NoHostList(NoHostList::UnexpectedNotModified))
            }
            Ok(answer) => Ok(answer),
            Err(reason) => Err(Error::NoHostList(reason)),
        }
    }

    /// [`send`](Self::send) for a host list request: the answer's body is read up to
    /// [`MAX_THIRD_PARTY_HOSTS_BYTES`] and no further ([`Error::TooLarge`] beyond it).
    pub(crate) async fn host_list_exchange(
        &self,
        request: &Request,
        timeout: Duration,
    ) -> Result<Response, Error> {
        let mut stream = self.send_stream(request, timeout).await?;
        let mut events = Vec::new();
        let mut body_bytes = 0usize;
        while let Some(event) = stream.next().await {
            let event = event?;
            if let ResponseEvent::Data(data) = &event {
                body_bytes = body_bytes.saturating_add(data.len());
                if body_bytes > MAX_THIRD_PARTY_HOSTS_BYTES {
                    return Err(Error::TooLarge {
                        max: MAX_THIRD_PARTY_HOSTS_BYTES,
                    });
                }
            }
            events.push(event);
        }
        collect_response(events)
    }

    /// Like [`send`](Self::send), but returns the inner response as it streams: the head, then
    /// every body chunk as the gateway sends it (a `GetBlockRange` block arrives before the
    /// next is fetched), then the trailers and [`ResponseEvent::End`]. The outer exchange
    /// (key configuration, outer status and media type) is complete
    /// when this returns; `timeout` then also bounds the whole body.
    ///
    /// A request the gateway refuses as stale (an inner `400` with `ohttp-freshness: rejected`,
    /// see [`crate::freshness`]) is sealed afresh and sent once more: the refusal carried the
    /// gateway clock, so the second attempt is stamped right. Never more than one such retry.
    pub async fn send_stream(
        &self,
        request: &Request,
        timeout: Duration,
    ) -> Result<ResponseStream, Error> {
        // Never `Instant + Duration`, which panics on overflow (a binding may pass
        // `Duration::MAX` for "no timeout"): the timeout is capped, and the sum is checked.
        let now = Instant::now();
        let deadline = now.checked_add(timeout.min(MAX_TIMEOUT)).unwrap_or(now);
        // The suite of the first attempt: a retry within this call is sealed under the same
        // suite, or not sent (`send_stream_once`).
        let mut pin = SuitePin::new();
        let mut stream = self.send_stream_once(request, deadline, &mut pin).await?;
        match stream.next().await {
            Some(Ok(ResponseEvent::Head { status, headers }))
                if crate::freshness::is_rejection(status, &headers) =>
            {
                drop(stream);
                self.send_stream_once(request, deadline, &mut pin).await
            }
            Some(Ok(event)) => {
                stream.pending.push_front(event);
                Ok(stream)
            }
            Some(Err(e)) => Err(e),
            None => Ok(stream),
        }
    }

    /// One exchange: the outer loop (key configuration, outer status
    /// and media type), within `deadline`. Encoded here, so that every call carries a current
    /// `ohttp-freshness` stamp.
    ///
    /// `pin` holds the suite the call's first attempt was sealed under (none before it): every
    /// later attempt of the same call must use it, else the call fails with
    /// [`Error::KeyConfig`] and nothing more is sent (a request is never sent again under
    /// another configuration's suite). Every configuration is checked against the client's
    /// post-quantum floor before anything is sealed to it; the suite is pinned once the request
    /// is sealed (the same checks as every checked sealing of the crate).
    async fn send_stream_once(
        &self,
        request: &Request,
        deadline: Instant,
        pin: &mut SuitePin,
    ) -> Result<ResponseStream, Error> {
        let remaining = || deadline.saturating_duration_since(Instant::now());
        // Encoded for the classic suite first, so that a request that cannot be framed fails
        // before anything is fetched; encoded again if the key is of another suite (whose
        // padding differs).
        let mut encoded = (
            Suite::X25519HkdfSha256Aes128Gcm,
            encode_for(request, Suite::X25519HkdfSha256Aes128Gcm)?,
        );
        // Whether the request has moved to another relay already: at most once.
        let mut moved = false;
        // With a relay weights key, the key configuration first: the envelope may carry the
        // block that sets the shares this choice uses (a cached configuration costs nothing).
        // Not while every relay is paused: that request fails on the pause, nothing sent.
        if self.relays.has_weights_key() && !self.relays.all_paused() {
            self.key_config(remaining()).await?;
        }
        let Some((mut index, mut probe)) = self.relays.choose().filter(|&(i, _)| self.permitted(i))
        else {
            return Err(no_relay());
        };
        loop {
            let relay_url = self.relays.url(index);
            // The relay policy as it is now (an object may have been taken since the choice,
            // during a key fetch for instance): an excluded relay gets nothing; the request
            // moves once, as for a pause, or fails.
            if !self.permitted(index) {
                match (!moved).then(|| self.relays.alternative(index)).flatten() {
                    Some(other) if self.permitted(other.0) => {
                        moved = true;
                        (index, probe) = other;
                        continue;
                    }
                    _ => return Err(no_relay()),
                }
            }
            if let Some(wait) = RelayBackoff::global().remaining(relay_url) {
                // Nothing was sent: another relay may take it.
                // At most one move, decided before choosing (a choice may claim a probe).
                match (!moved).then(|| self.relays.alternative(index)).flatten() {
                    Some(other) => {
                        moved = true;
                        (index, probe) = other;
                        continue;
                    }
                    None => return Err(Error::Backoff { wait }),
                }
            }
            let config = self.key_config(remaining()).await?;
            check_suite(config.suite(), self.pq_floor, pin)?;
            if encoded.0 != config.suite() {
                encoded = (config.suite(), encode_for(request, config.suite())?);
            }
            // Sealed afresh on every attempt: the gateway answers a repeated nonce with 409.
            let (sealed, opener) = match encapsulate_chunked_request_for(&config, &encoded.1) {
                Ok(sealed) => sealed,
                // A key the sealing refused (selection never seals to a hybrid key; its checks
                // make this unreachable for a selected one, kept as a defence): the configuration
                // is dropped so that the next request fetches it afresh. Nothing was sealed.
                Err(e @ Error::KeyConfig(_)) => {
                    self.config
                        .lock()
                        .expect("never poisoned")
                        .drop_refused(&config);
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            pin.pin(config.suite())?;
            // Refused here as the relay would refuse it, before anything is uploaded.
            if check_size(sealed.len(), Some(GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES)).is_err() {
                return Err(Error::Refused { status: 413 });
            }
            // Checked again here: another request may have been answered 429, or an exclusion
            // taken, while this one fetched the key configuration.
            if RelayBackoff::global().remaining(relay_url).is_some() || !self.permitted(index) {
                continue;
            }
            let mut post = self.http.post(relay_url);
            for (name, value) in OuterHeaders::LIBRARY.relay_post(None) {
                post = post.header(name, value);
            }
            let budget = remaining();
            let sent_at = Instant::now();
            let resp = match post.body(sealed).timeout(budget).send().await {
                Ok(resp) => resp,
                Err(e) => {
                    // Decided on the HTTP stack's own error: only a failure while connecting
                    // (TCP or the TLS handshake) means that no byte of the request was sent.
                    // Anything later may have reached the gateway, and is never sent again.
                    let unsent = e.is_connect();
                    let error = Error::from(e);
                    if !self.relays.is_list() {
                        return Err(error);
                    }
                    let callers_deadline = budget < MIN_TIMEOUT_TO_BLAME
                        && matches!(&error, Error::Http(h) if h.kind() == HttpErrorKind::Timeout);
                    if !callers_deadline {
                        RelaySelector::global().note_failure_of_probe(relay_url, sent_at, probe);
                    }
                    if unsent && !moved {
                        if let Some(other) = self
                            .relays
                            .alternative(index)
                            .filter(|&(i, _)| self.permitted(i))
                        {
                            moved = true;
                            (index, probe) = other;
                            continue;
                        }
                    }
                    return Err(error);
                }
            };
            let status = resp.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                let delay = retry_after_delay(
                    resp.headers()
                        .get(RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                );
                if let Some(delay) = delay {
                    RelayBackoff::global().note(relay_url, delay);
                }
            }
            if self.relays.is_list() && crate::relay_status_fails_over(status.as_u16()) {
                RelaySelector::global().note_failure_of_probe(relay_url, sent_at, probe);
            }
            // A refusal about the request itself: the relay answered, which ends its probe
            // after a hold (neither a success nor a failure).
            if self.relays.is_list() && crate::relay_status_answered(status.as_u16()) {
                RelaySelector::global().note_answered_of(relay_url, probe);
            }
            // The gateway could not open the request (a key rotation, among others): the kept
            // configuration is dropped, so that the next request fetches it afresh. This one is
            // not sent again: an outer status, which anyone between the client and the gateway
            // can write, proves nothing about whether the request ran.
            if matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ) {
                // Only if it is still the one this request was sealed to: another request may
                // have fetched a newer one meanwhile.
                self.config
                    .lock()
                    .expect("never poisoned")
                    .drop_refused(&config);
            }
            if !status.is_success() {
                return Err(Error::Refused {
                    status: status.as_u16(),
                });
            }
            let media_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            let essence = media_type.split(';').next().unwrap_or_default().trim();
            if !essence.eq_ignore_ascii_case(CONTENT_TYPE_CHUNKED_RES) {
                // A success that is no sealed answer (an error page): the relay's fault.
                if self.relays.is_list() {
                    RelaySelector::global().note_failure_of_probe(relay_url, sent_at, probe);
                }
                return Err(Error::MediaType(crate::shown_media_type(media_type)));
            }
            let guard = Limits::LIBRARY.response_guard();
            if let Some(declared) = resp.content_length() {
                guard.check_declared(declared)?;
            }
            // Reported once the answer is complete (or breaks off), by the stream.
            let reported_relay = self
                .relays
                .is_list()
                .then(|| (relay_url.to_owned(), sent_at, probe));
            return Ok(ResponseStream {
                resp: Some(resp),
                decoder: opener.decoder(),
                guard,
                pending: std::collections::VecDeque::new(),
                relay: reported_relay,
            });
        }
    }

    /// The key configuration to seal to: the one kept, or a fresh one when none is kept (the
    /// gateway refused it, see `send_stream_once`) or it expired.
    async fn key_config(&self, timeout: Duration) -> Result<SuiteKeyConfig, Error> {
        let generation = {
            let cache = self.config.lock().expect("never poisoned");
            if let Some(fetched) = cache
                .kept
                .as_ref()
                .filter(|f| f.usable(unix_now()) && self.pq_floor.admits(f.config.suite()))
            {
                return Ok(fetched.config.clone());
            }
            cache.generation
        };
        let fetched = self.fetch(timeout).await?;
        Ok(self
            .config
            .lock()
            .expect("never poisoned")
            .install(generation, fetched, unix_now()))
    }

    /// The key configuration from the first envelope source that gives one (sources in the
    /// order of [`key_sources`](Self::key_sources), all within `timeout`). The error is the
    /// first source's. A source that goes through an excluded relay is never tried (checked
    /// again right before each attempt). With a post-quantum relay weights key, when the source
    /// that gave the keys carried no valid version 2 object and the newest one is missing or in
    /// the last quarter of its validity, up to two more sources (never excluded, never of weight
    /// 0) are asked for the object alone, within what is left of `timeout`.
    async fn fetch(&self, timeout: Duration) -> Result<Fetched, Error> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let sources = self.key_sources();
        if sources.is_empty() {
            return Err(no_relay());
        }
        if sources.len() == 1 {
            let (url, relays) = &sources[0];
            if !self.source_permitted(relays) {
                return Err(no_relay());
            }
            return self
                .fetch_from(url, timeout)
                .await
                .map(|(fetched, _)| fetched);
        }
        // The first source gets half the time (at least 3 s, at most 10 s), each other one an
        // equal part of what is left, so that one that does not answer leaves time for the next.
        let first_budget = (timeout / 2)
            .max(timeout.min(MIN_FIRST_KEY_SOURCE_TIMEOUT))
            .min(FIRST_KEY_SOURCE_TIMEOUT);
        let mut first_error: Option<Error> = None;
        for (i, (url, relays)) in sources.iter().enumerate() {
            let budget = if i == 0 {
                first_budget
            } else {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                left / (sources.len() - i) as u32
            };
            // The policy as it is now: an object taken since the list was made counts.
            if !self.source_permitted(relays) {
                continue;
            }
            match self.fetch_from(url, budget).await {
                Ok((fetched, supplied)) => {
                    if !supplied {
                        self.look_for_weights(&sources[i + 1..], deadline).await;
                    }
                    return Ok(fetched);
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        Err(first_error.unwrap_or_else(no_relay))
    }

    /// Asks up to two of `sources` for the version 2 relay weights object alone, when it is due
    /// (missing, or in the last quarter of its validity): never a source through an excluded
    /// relay or a relay of weight 0, each within at most 2 s of what is left before `deadline`.
    #[cfg_attr(not(feature = "unstable-relay-weights-v2"), allow(unused_variables))]
    async fn look_for_weights(&self, sources: &[(&str, Vec<usize>)], deadline: Instant) {
        #[cfg(feature = "unstable-relay-weights-v2")]
        {
            let Some(config) = &self.weights_config else {
                return;
            };
            if config.relay_weights_pq_key().is_none() || !config.relay_weights_v2_due(unix_now()) {
                return;
            }
            let mut asked = 0;
            for (url, relays) in sources {
                if asked == MAX_WEIGHTS_ONLY_SOURCES {
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let snapshot = config.weighted_relays();
                let usable = !relays.is_empty()
                    && relays.iter().all(|&i| {
                        snapshot
                            .get(i)
                            .is_some_and(|r| !r.excluded() && r.weight() > 0)
                    });
                if !usable {
                    continue;
                }
                asked += 1;
                let budget = (left / 2).min(WEIGHTS_ONLY_SOURCE_TIMEOUT);
                if let Ok((_, true)) = self.fetch_from(url, budget).await {
                    return;
                }
            }
        }
    }

    /// The envelope URLs in the order they are tried, each with the relays it goes through
    /// (none for a direct URL), from one snapshot of the relay policy
    /// (`OhttpConfig::order_key_sources`): those through an excluded relay left out, the first
    /// drawn among the relays above 0, those of weight 0 last while a block or object sets
    /// shares (a relay can withhold the block, which its envelope signature does not cover).
    fn key_sources(&self) -> Vec<(&str, Vec<usize>)> {
        debug_assert_eq!(self.key_source_relays.len(), self.other_key_urls.len() + 1);
        let sources: Vec<(&str, Vec<usize>)> = std::iter::once(self.keys.url())
            .chain(self.other_key_urls.iter().map(String::as_str))
            .zip(self.key_source_relays.iter().cloned())
            .collect();
        match &self.policy {
            Some(config) => config.order_key_sources(sources, crate::relays::source_draw()),
            None => sources,
        }
    }

    /// Whether the relay at `index` may take a request now (the policy of the network's
    /// configuration, read again).
    fn permitted(&self, index: usize) -> bool {
        match &self.policy {
            Some(config) => config
                .weighted_relays()
                .get(index)
                .is_some_and(|r| !r.excluded()),
            None => true,
        }
    }

    /// Whether a key source through `relays` may be fetched now (one snapshot of the policy for
    /// all of them).
    fn source_permitted(&self, relays: &[usize]) -> bool {
        match &self.policy {
            Some(config) => {
                let snapshot = config.weighted_relays();
                relays
                    .iter()
                    .all(|&i| snapshot.get(i).is_some_and(|r| !r.excluded()))
            }
            None => true,
        }
    }

    /// The configuration from `url`, and whether the envelope supplied the relay weights: with
    /// a post-quantum relay weights key, a version 2 object that was taken (or is the one held);
    /// without one, always.
    async fn fetch_from(&self, url: &str, timeout: Duration) -> Result<(Fetched, bool), Error> {
        let headers = match &self.keys {
            #[cfg(feature = "insecure-plain-key-config")]
            KeyConfigSource::Plain { .. } => OuterHeaders::LIBRARY.key_fetch_plain(None),
            KeyConfigSource::Signed { .. } => OuterHeaders::LIBRARY.key_fetch_signed(None),
            #[cfg(feature = "unstable-anti-rollback")]
            KeyConfigSource::SignedV2(_) => OuterHeaders::LIBRARY.key_fetch_envelope_v2(None),
        };
        let mut get = self.http.get(url);
        for (name, value) in headers {
            get = get.header(name, value);
        }
        let resp = get.timeout(timeout).send().await?;
        // Never followed (the stack's policy is none); reported as what it is.
        if resp.status().is_redirection() {
            return Err(Error::Http(HttpError::new(HttpErrorKind::RedirectRefused)));
        }
        let resp = resp.error_for_status()?;
        // How long an unsigned document may be kept; a signed one is kept until its `not_after`.
        #[cfg(feature = "insecure-plain-key-config")]
        let max_age = crate::unsigned_cache_secs(
            resp.headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
        );
        let guard = match &self.keys {
            #[cfg(feature = "unstable-anti-rollback")]
            KeyConfigSource::SignedV2(_) => SizeGuard::new(Some(crate::MAX_ENVELOPE_V2_BYTES)),
            _ => Limits::LIBRARY.key_config_guard(),
        };
        let body = read_limited(resp, guard).await?;
        match &self.keys {
            #[cfg(feature = "insecure-plain-key-config")]
            KeyConfigSource::Plain { .. } => Ok((
                Fetched {
                    config: SuiteKeyConfig::select(&body, self.pq_floor)?,
                    not_after: Some(unix_now().saturating_add(max_age)),
                },
                true,
            )),
            KeyConfigSource::Signed {
                network, signer, ..
            } => {
                let now = unix_now();
                let keys = open_signed_config(&body, network.as_str(), signer, now)?;
                // The relay weights block the envelope may carry, when the network has a relay
                // weights key (ignored when it does not check out; the keys stand either way).
                #[cfg_attr(not(feature = "unstable-relay-weights-v2"), allow(unused_mut))]
                let mut supplied = true;
                if let Some(config) = &self.weights_config {
                    #[cfg(feature = "unstable-relay-weights-v2")]
                    let pq = config.relay_weights_pq_key().is_some();
                    #[cfg(not(feature = "unstable-relay-weights-v2"))]
                    let pq = false;
                    if pq {
                        // Supplied: an object valid now, taken or already the newest.
                        #[cfg(feature = "unstable-relay-weights-v2")]
                        {
                            supplied = crate::weights_v2::take_from_envelope_v2(
                                config, &body, *network, now,
                            )
                            .is_ok();
                        }
                    } else {
                        let _ = crate::weights::take_from_envelope(
                            config,
                            &body,
                            *network,
                            now,
                            crate::SignatureCheck::Strict,
                        );
                    }
                }
                Ok((
                    Fetched {
                        config: SuiteKeyConfig::select(&keys.document, self.pq_floor)?,
                        not_after: Some(keys.not_after),
                    },
                    supplied,
                ))
            }
            #[cfg(feature = "unstable-anti-rollback")]
            KeyConfigSource::SignedV2(source) => self.fetched_v2(&source.verifier, &body),
        }
    }
}

/// The error of a request no relay may take (relay weights version 2: every relay excluded,
/// or the state not loaded or unreadable).
fn no_relay() -> Error {
    #[cfg(feature = "unstable-relay-weights-v2")]
    {
        Error::NoRelay
    }
    #[cfg(not(feature = "unstable-relay-weights-v2"))]
    {
        Error::KeyConfig("no relay may be used".into())
    }
}

/// `request` encoded for `suite`; one above the suite-independent content cap
/// ([`crate::MAX_REQUEST_CONTENT_BYTES`]) fails as the relay would refuse it (an outer 413),
/// before anything is sent and before it is encoded.
fn encode_for(request: &Request, suite: Suite) -> Result<Vec<u8>, Error> {
    match encode_request_for_suite(request, suite) {
        Err(Error::TooLarge { max }) if max == crate::MAX_REQUEST_CONTENT_BYTES => {
            Err(Error::Refused { status: 413 })
        }
        other => other,
    }
}

/// The inner response of [`Client::send_stream`], one [`ResponseEvent`] at a time.
///
/// The sealed body is read from the relay as it arrives and opened chunk by chunk; the
/// response is refused as soon as it passes the size limit. After [`ResponseEvent::End`]
/// (or an error) `next` returns `None`.
pub struct ResponseStream {
    resp: Option<reqwest::Response>,
    decoder: ChunkedResponseDecoder,
    guard: SizeGuard,
    pending: std::collections::VecDeque<ResponseEvent>,
    /// The relay of a list the answer comes through, when the request was sent and the probe
    /// its choice let through: a success
    /// once the answer is complete, a failure should it break off.
    relay: Option<(String, Instant, RelayProbe)>,
}

impl ResponseStream {
    /// The next event, or `None` once the response has ended.
    #[allow(clippy::should_implement_trait)]
    pub async fn next(&mut self) -> Option<Result<ResponseEvent, Error>> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Some(Ok(event));
            }
            let resp = self.resp.as_mut()?;
            let step = match resp.chunk().await {
                Ok(Some(chunk)) => self
                    .guard
                    .push(chunk.len())
                    .and_then(|()| self.decoder.push(&chunk)),
                Ok(None) => {
                    self.resp = None;
                    let end = self.decoder.finish();
                    if let Some((relay, sent_at, probe)) = self.relay.take() {
                        match &end {
                            Ok(_) => RelaySelector::global()
                                .note_success_of_probe(&relay, sent_at, probe),
                            // Cut short on its way: the relay's.
                            Err(_) => RelaySelector::global()
                                .note_failure_of_probe(&relay, sent_at, probe),
                        }
                    }
                    end
                }
                Err(e) => {
                    // The answer broke off on its way through the relay (a timeout is the
                    // caller's deadline on the whole body, and not held against it).
                    if let Some((relay, sent_at, probe)) = self.relay.take() {
                        if !e.is_timeout() {
                            RelaySelector::global().note_failure_of_probe(&relay, sent_at, probe);
                        }
                    }
                    Err(Error::from(e))
                }
            };
            match step {
                Ok(events) => self.pending.extend(events),
                Err(e) => {
                    // An answer that does not open: the relay's (a transport failure was reported
                    // above, or deliberately not, for a timeout). One too large says nothing
                    // about the relay: the request asked for it.
                    if let Some((relay, sent_at, probe)) = self.relay.take() {
                        if !matches!(e, Error::TooLarge { .. }) {
                            RelaySelector::global().note_failure_of_probe(&relay, sent_at, probe);
                        }
                    }
                    self.resp = None;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// `resp`'s body, refused as soon as the length it announces, or the bytes read so far, pass
/// the guard's limit: an oversized answer is never buffered.
async fn read_limited(mut resp: reqwest::Response, mut guard: SizeGuard) -> Result<Vec<u8>, Error> {
    if let Some(declared) = resp.content_length() {
        guard.check_declared(declared)?;
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        guard.push(chunk.len())?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The rustls provider of the relay connections: aws-lc-rs, with the TLS 1.3 cipher suites
/// and the one key exchange group named here, the post-quantum hybrid X25519MLKEM768 (no
/// classical group: a server without the hybrid is refused).
fn relay_tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
    rustls::crypto::CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    }
}

/// The TLS configuration of every connection of a [`Client`], handed to reqwest
/// (`use_preconfigured_tls`, which takes it as it is): `relay_tls_provider`, TLS 1.3 only, the
/// web PKI root certificates (the set of reqwest's `rustls-tls-webpki-roots`), no client
/// certificate, SNI on, ALPN `http/1.1` only. It is the client's own: the rustls process default
/// provider is neither read nor installed. The tests' builds also trust the test root.
///
/// Public with the feature `unstable-relay-tls` (crate root), for this repository's e2e client,
/// which speaks to relays as a `Client` does: unstable, not covered by semantic versioning.
pub fn relay_tls_config() -> Result<rustls::ClientConfig, rustls::Error> {
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    #[cfg(test)]
    let roots = {
        let mut roots = roots;
        roots.add(rustls::pki_types::CertificateDer::from(
            tests::tls::material().root.clone(),
        ))?;
        roots
    };
    let mut config =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(relay_tls_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Checks that `value`, the `what` of a client, is an `https://` URL (the scheme written in
/// lower case) with a host and without userinfo (not even an empty one, `https://@host/`, which
/// the URL parser drops).
fn check_https_url(value: &str, what: &'static str) -> Result<(), Error> {
    let refused = |rule| Err(Error::Setup { what, rule });
    let Some(after_scheme) = value.strip_prefix("https://") else {
        return refused("must be an https:// URL");
    };
    // First of all: the URL parser drops tab, CR and LF wherever they are, so the checks on
    // the text as written below would otherwise see another URL than the one it reads.
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return refused("must not contain whitespace or control characters");
    }
    // A backslash is read as a path separator by some URL parsers and not by others, so the
    // host would depend on who reads the URL.
    if value.contains('\\') {
        return refused("must not contain a backslash");
    }
    // The authority as written: the URL parser would skip extra slashes (`https:////@host/`)
    // and so recover a host, dropping an empty userinfo on the way.
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return refused("must have a host");
    }
    if authority.contains('@') {
        return refused("must not contain userinfo");
    }
    let Ok(url) = url::Url::parse(value) else {
        return refused("must be a valid URL");
    };
    if url.host_str().is_none_or(str::is_empty) {
        return refused("must have a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return refused("must not contain userinfo");
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyConfig;

    #[test]
    fn a_key_configuration_source_debug_shows_no_value() {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key();
        let source = KeyConfigSource::Signed {
            url: "https://keys.example/ohttp-configs/signed".into(),
            network: Network::Testnet,
            signer,
        };
        let shown = format!("{source:?}");
        assert_eq!(
            shown,
            "Signed { url: <set>, network: Testnet, signer: <set> }"
        );
        let key_hex = hex::encode(signer.as_bytes());
        for part in ["keys.example", "ohttp-configs", key_hex.as_str()] {
            assert!(!shown.contains(part), "{shown}");
        }
        assert!(!format!("{source:#?}").contains("keys.example"));
    }

    #[cfg(feature = "insecure-plain-key-config")]
    #[test]
    fn an_unsigned_source_debug_shows_no_url() {
        let source = KeyConfigSource::Plain {
            url: "https://keys.example/ohttp-configs".into(),
        };
        let shown = format!("{source:?}");
        assert_eq!(shown, "Plain { url: <set> }");
        for shown in [shown, format!("{source:#?}")] {
            assert!(!shown.contains("keys.example") && !shown.contains("ohttp-configs"));
        }
    }

    #[test]
    fn a_signed_configuration_is_used_until_it_expires() {
        let config: SuiteKeyConfig =
            KeyConfig::select(&crate::encapsulation::tests::usable_document())
                .unwrap()
                .into();
        let signed = Fetched {
            config: config.clone(),
            not_after: Some(1_000),
        };
        assert!(signed.usable(999));
        assert!(!signed.usable(1_000));
        let plain = Fetched {
            config,
            not_after: None,
        };
        assert!(plain.usable(u64::MAX));
    }

    #[test]
    fn a_client_for_a_network_uses_the_signed_envelope_where_the_rule_puts_it() {
        let networks = crate::config::tests::example();
        for network in [Network::Mainnet, Network::Testnet] {
            let config = networks.get(network).unwrap();
            let relay = config.relay_url();
            for rule in [
                SignedConfigUrlRule::ReplaceRelaySuffix,
                SignedConfigUrlRule::TrimThenReplaceRelaySuffix,
                SignedConfigUrlRule::RelayHostRoot,
            ] {
                let client = Client::for_network(&networks, network, rule).unwrap();
                assert_eq!(client.relays.url(client.relays.choose().unwrap().0), relay);
                // Irrefutable without the feature `insecure-plain-key-config`.
                #[allow(irrefutable_let_patterns)]
                let KeyConfigSource::Signed {
                    url,
                    network: named,
                    signer,
                } = &client.keys
                else {
                    panic!("a client for a network trusts an unsigned key");
                };
                assert_eq!(url, &signed_config_url(relay, rule).unwrap());
                assert_eq!(*named, network);
                assert_eq!(signer, config.signing_pubkey());
            }
        }
        let off = OhttpNetworks::default();
        assert!(matches!(
            Client::for_network(
                &off,
                Network::Mainnet,
                SignedConfigUrlRule::ReplaceRelaySuffix
            ),
            Err(Error::KeyConfig(_))
        ));
    }

    #[test]
    fn a_client_refuses_anything_but_https_urls() {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key();
        let signed = |url: &str| KeyConfigSource::Signed {
            url: url.to_string(),
            network: Network::Testnet,
            signer,
        };
        let good_keys = "https://relay.example/ohttp-configs/signed";
        let refused = |relay: &str, keys: &str| match Client::new(relay, signed(keys)) {
            Err(Error::Setup { what, rule }) => (what, rule),
            Err(e) => panic!("{relay} {keys}: {e}"),
            Ok(_) => panic!("{relay} {keys} accepted"),
        };
        for relay in [
            "http://relay.example/relay",
            "HTTPS://relay.example/relay",
            "relay.example/relay",
            "https://",
            "https://user@relay.example/relay",
            "https://@relay.example/relay",
            "https://:@relay.example/relay",
            "https://relay.example/relay?x=1",
            "https://relay.example/relay#x",
        ] {
            assert_eq!(refused(relay, good_keys).0, "relay URL", "{relay}");
        }
        for keys in [
            "http://relay.example/ohttp-configs/signed",
            "https://user:pw@relay.example/ohttp-configs/signed",
            "https://@relay.example/ohttp-configs/signed",
            "https://:@relay.example/ohttp-configs/signed",
            "https:////@relay.example/k",
            "https://\\@relay.example/k",
            "https:///relay.example/k",
            "https://\t/@relay.example/k",
            "https://\n/relay.example/k",
            "https://relay.example/k\r\n",
            "https:// relay.example/k",
            "ftp://relay.example/ohttp-configs/signed",
        ] {
            assert_eq!(
                refused("https://relay.example/relay", keys).0,
                "key-configuration URL",
                "{keys}"
            );
        }
        assert_eq!(
            refused("http://relay.example/relay", good_keys).1,
            "must be an https:// URL"
        );
        // An empty authority, which the URL parser would skip to recover a host (dropping an
        // empty userinfo), and a backslash, which parsers read differently.
        assert_eq!(
            refused("https://relay.example/relay", "https:////@relay.example/k").1,
            "must have a host"
        );
        assert_eq!(
            refused("https://relay.example/relay", "https:///relay.example/k").1,
            "must have a host"
        );
        assert_eq!(
            refused("https://relay.example/relay", "https://\\@relay.example/k").1,
            "must not contain a backslash"
        );
        // Whitespace and control characters, which the URL parser would drop (tab, CR, LF)
        // before reading the host, so that the checks above would see another URL.
        for keys in [
            "https://\t/@relay.example/k",
            "https://\n/relay.example/k",
            "https://relay.example/k\r\n",
            "https:// relay.example/k",
        ] {
            assert_eq!(
                refused("https://relay.example/relay", keys).1,
                "must not contain whitespace or control characters",
                "{keys:?}"
            );
        }
        // An empty userinfo, which the URL parser would drop, is userinfo too.
        assert_eq!(
            refused("https://relay.example/relay", "https://@relay.example/k").1,
            "must not contain userinfo"
        );
        Client::new("https://relay.example/relay", signed(good_keys)).unwrap();
        Client::new("https://[2001:db8::1]:8443/relay", signed(good_keys)).unwrap();
        // The relay URL is used in its canonical form.
        let client =
            Client::new("https://Relay.Example:443/a/../relay/", signed(good_keys)).unwrap();
        assert_eq!(client.relays.url(0), "https://relay.example/relay");
    }

    #[cfg(feature = "insecure-plain-key-config")]
    #[test]
    fn the_unsigned_source_is_for_the_testing_constructor_only() {
        let plain = || KeyConfigSource::Plain {
            url: "https://relay.example/ohttp-configs".to_string(),
        };
        let Err(Error::Setup { what, .. }) = Client::new("https://relay.example/relay", plain())
        else {
            panic!("Client::new took an unsigned source");
        };
        assert_eq!(what, "key configuration source");
        Client::insecure_for_local_testing("http://127.0.0.1:1/relay", plain()).unwrap();
    }

    /// The test TLS server: a root and a leaf for `localhost` only, generated once per test
    /// process (nothing is shipped), so these tests exercise the production checks and an
    /// `https://`-only client against a real handshake.
    pub(crate) mod tls {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, OnceLock};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        /// The root (DER), the leaf (DER) and the leaf's key (PKCS #8 DER).
        pub(crate) struct Material {
            pub(crate) root: Vec<u8>,
            pub(crate) leaf: Vec<u8>,
            pub(crate) key: Vec<u8>,
        }

        /// The test servers' provider: aws-lc-rs with its defaults (the hybrid group among
        /// them), so that the client's hybrid-only connections complete.
        pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
            Arc::new(rustls::crypto::aws_lc_rs::default_provider())
        }

        pub(crate) fn material() -> &'static Material {
            static MATERIAL: OnceLock<Material> = OnceLock::new();
            MATERIAL.get_or_init(|| {
                let mut root = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
                root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                root.key_usages = vec![
                    rcgen::KeyUsagePurpose::KeyCertSign,
                    rcgen::KeyUsagePurpose::DigitalSignature,
                ];
                root.distinguished_name = rcgen::DistinguishedName::new();
                root.distinguished_name
                    .push(rcgen::DnType::CommonName, "test root");
                let root_key = rcgen::KeyPair::generate().unwrap();
                let root_cert = root.self_signed(&root_key).unwrap();
                let issuer = rcgen::Issuer::new(root, root_key);
                let mut leaf =
                    rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
                leaf.distinguished_name = rcgen::DistinguishedName::new();
                leaf.distinguished_name
                    .push(rcgen::DnType::CommonName, "localhost");
                leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
                let leaf_key = rcgen::KeyPair::generate().unwrap();
                let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
                Material {
                    root: root_cert.der().to_vec(),
                    leaf: leaf_cert.der().to_vec(),
                    key: leaf_key.serialize_der(),
                }
            })
        }

        /// An HTTP stack for the test servers. Its TLS is the client's (`relay_tls_config`,
        /// which trusts the test root in test builds): reqwest's own TLS settings would be
        /// ignored, the configuration being handed to it as it is.
        pub(crate) fn builder() -> reqwest::ClientBuilder {
            reqwest::Client::builder()
        }

        /// What a server answers a request for `path` with: the raw HTTP/1.1 response, or
        /// `None` to keep the connection open without answering.
        pub(crate) type Answer = Arc<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;

        /// A raw HTTP/1.1 response.
        pub(crate) fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
            let mut out = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len());
            for (name, value) in headers {
                out.push_str(&format!("{name}: {value}\r\n"));
            }
            out.push_str("connection: close\r\n\r\n");
            let mut out = out.into_bytes();
            out.extend_from_slice(body);
            out
        }

        /// A listener on 127.0.0.1, its port and the number of connections it accepted. With
        /// `tls`, it speaks TLS with the test leaf; otherwise plain TCP.
        pub(crate) async fn serve(tls: bool, answer: Answer) -> (u16, Arc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicUsize::new(0));
            let count = accepted.clone();
            let acceptor = tls.then(|| {
                let material = material();
                let certs = vec![rustls::pki_types::CertificateDer::from(
                    material.leaf.clone(),
                )];
                let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(material.key.clone()),
                );
                let config = rustls::ServerConfig::builder_with_provider(provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap();
                tokio_rustls::TlsAcceptor::from(Arc::new(config))
            });
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let answer = answer.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        match acceptor {
                            Some(acceptor) => {
                                if let Ok(stream) = acceptor.accept(tcp).await {
                                    exchange(stream, answer).await;
                                }
                            }
                            None => exchange(tcp, answer).await,
                        }
                    });
                }
            });
            (port, accepted)
        }

        async fn exchange<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: S, answer: Answer) {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte).await {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let path = head.split(' ').nth(1).unwrap_or_default().to_string();
            match answer(&path) {
                Some(bytes) => {
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.shutdown().await;
                }
                // Hold the connection until the client gives up.
                None => tokio::time::sleep(std::time::Duration::from_secs(60)).await,
            }
        }

        pub(crate) fn count(accepted: &AtomicUsize) -> usize {
            accepted.load(Ordering::SeqCst)
        }
    }

    /// An envelope of `usable_document()` for `testnet`, signed with the seed `[5; 32]`, valid
    /// around now.
    fn signed_envelope() -> (Vec<u8>, VerifyingKey) {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        use sha2::Digest as _;
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let document = crate::encapsulation::tests::usable_document();
        let (not_before, not_after) = (unix_now() - 60, unix_now() + 3_600);
        let mut message = b"zodl-ohttp-configs-v1\0testnet\0".to_vec();
        message.extend_from_slice(&not_before.to_be_bytes());
        message.extend_from_slice(&not_after.to_be_bytes());
        message.extend_from_slice(&document);
        let b64 = base64::engine::general_purpose::STANDARD;
        let envelope = serde_json::json!({
            "v": 1,
            "network": "testnet",
            "configs": b64.encode(&document),
            "not_before": not_before,
            "not_after": not_after,
            "key_id": hex::encode(&sha2::Sha256::digest(key.verifying_key().as_bytes())[..4]),
            "sig": b64.encode(key.sign(&message).to_bytes()),
        });
        (envelope.to_string().into_bytes(), key.verifying_key())
    }

    fn signed_at(url: String, signer: VerifyingKey) -> KeyConfigSource {
        KeyConfigSource::Signed {
            url,
            network: Network::Testnet,
            signer,
        }
    }

    /// The production checks over a real TLS handshake: the envelope is fetched and opened,
    /// then the request is posted to the relay (which refuses it here).
    #[tokio::test]
    async fn the_production_client_fetches_and_posts_over_https() {
        let (envelope, signer) = signed_envelope();
        let (port, accepted) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                Some(match path {
                    "/ohttp-configs/signed" => {
                        tls::response("200 OK", &[("content-type", "application/json")], &envelope)
                    }
                    _ => tls::response("503 Service Unavailable", &[], b""),
                })
            }),
        )
        .await;
        let base = format!("https://localhost:{port}");
        let client = Client::checked(
            format!("{base}/relay"),
            signed_at(format!("{base}/ohttp-configs/signed"), signer),
            tls::builder(),
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 503 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the relay's refusal was not reported");
        };
        assert_eq!(tls::count(&accepted), 2, "one fetch, one post");
    }

    /// A relay's `Content-Type` that is no media type (here a URL) never reaches the error.
    #[tokio::test]
    async fn a_wrong_media_type_shows_no_relay_text() {
        let (envelope, signer) = signed_envelope();
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                Some(match path {
                    "/ohttp-configs/signed" => {
                        tls::response("200 OK", &[("content-type", "application/json")], &envelope)
                    }
                    _ => tls::response(
                        "200 OK",
                        &[("content-type", "https://relay.example/private-path")],
                        b"",
                    ),
                })
            }),
        )
        .await;
        let base = format!("https://localhost:{port}");
        let client = Client::checked(
            format!("{base}/relay"),
            signed_at(format!("{base}/ohttp-configs/signed"), signer),
            tls::builder(),
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(error) = client.send(&request, Duration::from_secs(10)).await else {
            panic!("a wrong media type was accepted");
        };
        let Error::MediaType(shown) = &error else {
            panic!("{error}");
        };
        assert_eq!(shown, crate::NOT_A_MEDIA_TYPE);
        let text = format!("{error} {error:?}");
        assert!(
            !text.contains("relay.example") && !text.contains("private"),
            "{text}"
        );
    }

    /// An `http://` relay with an `https://` envelope: refused at construction, and a client
    /// that skipped the checks still never reaches the relay, its HTTP stack being https-only.
    #[tokio::test]
    async fn a_plain_http_relay_is_never_contacted() {
        let (envelope, signer) = signed_envelope();
        let (keys_port, keys_accepted) = tls::serve(
            true,
            std::sync::Arc::new(move |_: &str| {
                Some(tls::response(
                    "200 OK",
                    &[("content-type", "application/json")],
                    &envelope,
                ))
            }),
        )
        .await;
        let (relay_port, relay_accepted) = tls::serve(
            false,
            std::sync::Arc::new(|_: &str| Some(tls::response("200 OK", &[], b""))),
        )
        .await;
        let relay = format!("http://127.0.0.1:{relay_port}/relay");
        let keys = format!("https://localhost:{keys_port}/ohttp-configs/signed");
        let Err(Error::Setup { what, .. }) = Client::checked(
            relay.clone(),
            signed_at(keys.clone(), signer),
            tls::builder(),
        ) else {
            panic!("a plain-HTTP relay was accepted");
        };
        assert_eq!(what, "relay URL");
        let bypassed =
            Client::assemble(relay, signed_at(keys, signer), tls::builder(), true).unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Http(_)) = bypassed.send(&request, Duration::from_secs(10)).await else {
            panic!("a plain-HTTP relay was posted to");
        };
        assert_eq!(tls::count(&keys_accepted), 1, "the envelope was fetched");
        assert_eq!(
            tls::count(&relay_accepted),
            0,
            "the relay was never contacted"
        );
    }

    /// A redirect from the `https://` envelope URL to an `http://` one is not followed.
    #[tokio::test]
    async fn a_redirect_to_plain_http_is_not_followed() {
        let (target_port, target_accepted) = tls::serve(
            false,
            std::sync::Arc::new(|_: &str| Some(tls::response("200 OK", &[], b"{}"))),
        )
        .await;
        let location = format!("http://127.0.0.1:{target_port}/ohttp-configs/signed");
        let (port, accepted) = tls::serve(
            true,
            std::sync::Arc::new(move |_: &str| {
                Some(tls::response(
                    "302 Found",
                    &[("location", location.as_str())],
                    b"",
                ))
            }),
        )
        .await;
        let (_, signer) = signed_envelope();
        let base = format!("https://localhost:{port}");
        let client = Client::checked(
            format!("{base}/relay"),
            signed_at(format!("{base}/ohttp-configs/signed"), signer),
            tls::builder(),
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Http(error)) = client.send(&request, Duration::from_secs(10)).await else {
            panic!("a redirect was followed or ignored");
        };
        assert_eq!(error.kind(), HttpErrorKind::RedirectRefused);
        assert_eq!(tls::count(&accepted), 1);
        assert_eq!(tls::count(&target_accepted), 0, "the redirect was followed");
    }

    /// A timeout too long to add to the clock (what a binding may pass for "no timeout") is
    /// capped, not a panic: the request fails as any other against a port nothing listens on.
    #[tokio::test]
    async fn an_unbounded_timeout_does_not_panic() {
        // Reserved for this test (bound, never listening): refused, and not taken meanwhile.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let base = format!(
            "https://127.0.0.1:{}",
            reserved.local_addr().unwrap().port()
        );
        let (_, signer) = signed_envelope();
        let client = Client::checked(
            format!("{base}/relay"),
            signed_at(format!("{base}/ohttp-configs/signed"), signer),
            tls::builder(),
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(matches!(
            client.send(&request, Duration::MAX).await,
            Err(Error::Http(_))
        ));
        assert!(matches!(
            client.send_stream(&request, Duration::MAX).await,
            Err(Error::Http(_))
        ));
    }

    /// A relay list: the post goes to the relay drawn (share 100), which cannot be reached, so
    /// it is sent once more through the other relay, which also served the envelope (it is
    /// listed first). Its refusal is returned, and the unreachable relay is held out.
    #[tokio::test]
    async fn a_relay_that_cannot_be_reached_hands_the_request_to_another() {
        let (envelope, signer) = signed_envelope();
        let (port, accepted) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                Some(match path {
                    "/ohttp-configs/signed" => {
                        tls::response("200 OK", &[("content-type", "application/json")], &envelope)
                    }
                    _ => tls::response("413 Payload Too Large", &[], b""),
                })
            }),
        )
        .await;
        // Reserved for this test (bound, never listening): refused, and not taken meanwhile.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let unreachable = format!(
            "https://127.0.0.1:{}/relay",
            reserved.local_addr().unwrap().port()
        );
        let reachable = format!("https://localhost:{port}/relay");
        let mut config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: &format!("{reachable},{unreachable}"),
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &hex::encode(signer.as_bytes()),
        })
        .unwrap();
        // Every request draws the unreachable relay; the other is its fallback only.
        config.set_shares_for_test(&[0, 100]);
        let networks = OhttpNetworks::new(None, Some(config)).unwrap();
        let client = Client::for_network_with(
            &networks,
            Network::Testnet,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            tls::builder(),
            DEFAULT_LIST_CONNECT_TIMEOUT,
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not reach the other relay");
        };
        assert_eq!(tls::count(&accepted), 2, "one fetch, one post");
        // The unreachable relay is held out: the next request goes to the other at once.
        assert_eq!(
            client.relays.url(client.relays.choose().unwrap().0),
            reachable
        );
    }

    /// Two relays on one local server, told apart by path: `/a` (share 0, listed first, so the
    /// envelope is fetched through it first) and `/b` (share 100, so every request draws it).
    /// `answer` gets the path; the counter counts the requests of each path.
    async fn two_relays(
        answer: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> (
        Client,
        String,
        String,
        std::sync::Arc<Mutex<std::collections::HashMap<String, usize>>>,
    ) {
        let (client, base, seen) = relays_on("{base}/a,{base}/b", &[0, 100], answer).await;
        (client, format!("{base}/a"), format!("{base}/b"), seen)
    }

    /// A client of the relay list `spec` (`{base}` standing for the local server's
    /// `https://localhost:<port>`) with the relays' `shares` (so that the tests know which relay
    /// a request draws), the base, and the requests the server saw by path.
    async fn relays_on(
        spec: &str,
        shares: &[u32],
        answer: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> (
        Client,
        String,
        std::sync::Arc<Mutex<std::collections::HashMap<String, usize>>>,
    ) {
        let (_, signer) = signed_envelope();
        let seen = std::sync::Arc::new(Mutex::new(std::collections::HashMap::new()));
        let counter = seen.clone();
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                *counter.lock().unwrap().entry(path.to_string()).or_insert(0) += 1;
                answer(path)
            }),
        )
        .await;
        let base = format!("https://localhost:{port}");
        let mut config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: &spec.replace("{base}", &base),
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &hex::encode(signer.as_bytes()),
        })
        .unwrap();
        config.set_shares_for_test(shares);
        let networks = OhttpNetworks::new(None, Some(config)).unwrap();
        let client = Client::for_network_with(
            &networks,
            Network::Testnet,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            tls::builder(),
            DEFAULT_LIST_CONNECT_TIMEOUT,
        )
        .unwrap();
        (client, base, seen)
    }

    /// A port nothing listens on, held for the test.
    fn refusing_port() -> (tokio::net::TcpSocket, u16) {
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = reserved.local_addr().unwrap().port();
        (reserved, port)
    }

    fn refused(status: &str) -> Vec<u8> {
        tls::response(status, &[], b"")
    }

    /// An answer that does not open (a sealed body cut or corrupted on its way) holds the relay
    /// out.
    #[tokio::test]
    async fn an_answer_that_does_not_open_holds_the_relay_out() {
        let (client, a, b, _) = two_relays(|path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                "/b" => tls::response(
                    "200 OK",
                    &[("content-type", CONTENT_TYPE_CHUNKED_RES)],
                    b"\x00\x01not a sealed response",
                ),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        assert_eq!(client.relays.url(client.relays.choose().unwrap().0), a);
        RelaySelector::global().note_success(&b);
    }

    /// A 429 is returned as it is (an outer status never proves that nothing ran, so the
    /// request is not sent again), and the relay's pause sends the next request elsewhere.
    #[tokio::test]
    async fn a_429_is_returned_and_the_next_request_goes_elsewhere() {
        let (client, _, b, seen) = two_relays(|path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                "/b" => tls::response("429 Too Many Requests", &[("retry-after", "30")], b""),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 429 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the 429 was not returned");
        };
        assert_eq!(seen.lock().unwrap().get("/a"), None, "sent again");
        assert!(RelayBackoff::global().remaining(&b).is_some());
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the next request did not go to the other relay");
        };
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            (seen.get("/b"), seen.get("/a")),
            (Some(&1), Some(&1)),
            "{seen:?}"
        );
    }

    /// A relay paused by an earlier `Retry-After` is not sent to: the request goes through
    /// another relay at once.
    #[tokio::test]
    async fn a_paused_relay_hands_the_request_over_before_anything_is_sent() {
        let (client, _, b, seen) = two_relays(|path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        RelayBackoff::global().note(&b, Duration::from_secs(30));
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not go to the other relay");
        };
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            (seen.get("/b"), seen.get("/a")),
            (None, Some(&1)),
            "{seen:?}"
        );
    }

    /// A request moves once at most: after a second relay it cannot reach, it fails.
    #[tokio::test]
    async fn a_request_moves_to_another_relay_once_at_most() {
        let (_r1, p1) = refusing_port();
        let (_r2, p2) = refusing_port();
        let spec = format!("{{base}}/k,https://127.0.0.1:{p1}/relay,https://127.0.0.1:{p2}/relay");
        let (client, _, seen) = relays_on(&spec, &[0, 100, 50], |path| {
            Some(match path {
                "/k/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        let request = Request::new("POST", "backend.example", "/v1/write").body(vec![1; 8]);
        let Err(Error::Http(error)) = client.send(&request, Duration::from_secs(10)).await else {
            panic!("a request moved more than once");
        };
        assert_eq!(error.kind(), HttpErrorKind::Connect);
        assert_eq!(seen.lock().unwrap().get("/k"), None, "moved a second time");
    }

    /// The first envelope source does not answer: it gets part of the timeout, and the
    /// envelope comes through the next relay.
    #[tokio::test]
    async fn an_envelope_source_that_hangs_leaves_time_for_the_next() {
        let (client, _, _, seen) = two_relays(|path| match path {
            "/a/ohttp-configs/signed" => None,
            "/b/ohttp-configs/signed" => Some(envelope_answer()),
            _ => Some(refused("413 Payload Too Large")),
        })
        .await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(6)).await
        else {
            panic!("the second envelope source was not used in time");
        };
        assert_eq!(seen.lock().unwrap().get("/b"), Some(&1));
    }

    fn envelope_answer() -> Vec<u8> {
        let (envelope, _) = signed_envelope();
        tls::response("200 OK", &[("content-type", "application/json")], &envelope)
    }

    /// A relay that takes the request and then drops the connection may have delivered it:
    /// the request is not sent again, through it or any other relay.
    #[tokio::test]
    async fn a_request_that_may_have_been_delivered_is_never_sent_again() {
        let (client, _, b, seen) = two_relays(|path| match path {
            "/a/ohttp-configs/signed" => Some(envelope_answer()),
            // Read the request, then close without a word.
            _ => Some(Vec::new()),
        })
        .await;
        let request = Request::new("POST", "backend.example", "/v1/write").body(vec![1; 64]);
        let Err(Error::Http(error)) = client.send(&request, Duration::from_secs(10)).await else {
            panic!("a dropped exchange was not reported");
        };
        assert_ne!(error.kind(), HttpErrorKind::Connect);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/b"), Some(&1), "{seen:?}");
        assert_eq!(
            seen.get("/a"),
            None,
            "sent again through the other relay: {seen:?}"
        );
        // The relay that broke off is held out.
        assert_ne!(client.relays.url(client.relays.choose().unwrap().0), b);
        RelaySelector::global().note_success(&b);
    }

    /// A relay answering 503 is held out, and the envelope comes through the next relay when
    /// the first listed cannot serve it.
    #[tokio::test]
    async fn a_failing_relay_is_held_out_and_the_envelope_has_a_second_source() {
        let (client, a, b, seen) = two_relays(|path| {
            Some(match path {
                "/b/ohttp-configs/signed" => envelope_answer(),
                "/a/ohttp-configs/signed" => tls::response("503 Service Unavailable", &[], b""),
                _ => tls::response("503 Service Unavailable", &[], b""),
            })
        })
        .await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 503 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the relay's refusal was not reported");
        };
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1));
            assert_eq!(seen.get("/b/ohttp-configs/signed"), Some(&1));
            assert_eq!(seen.get("/b"), Some(&1));
        }
        // `/b` is held out: the next request goes to `/a` though its share is 0.
        assert_eq!(client.relays.url(client.relays.choose().unwrap().0), a);
        RelaySelector::global().note_success(&b);
        assert_eq!(client.relays.url(client.relays.choose().unwrap().0), b);
    }

    /// The relay weights keys of the exclusion tests (the envelope's signer is seed 5).
    #[cfg(feature = "unstable-relay-weights-v2")]
    const ED: u8 = 81;
    #[cfg(feature = "unstable-relay-weights-v2")]
    const ML: u8 = 91;

    /// What an exclusion test gets: the client, the base URL, the requests seen by path, and the
    /// network's configuration (the one the client checks), to take objects into.
    #[cfg(feature = "unstable-relay-weights-v2")]
    type Excluding = (
        Client,
        String,
        std::sync::Arc<Mutex<std::collections::HashMap<String, usize>>>,
        crate::OhttpConfig,
    );

    /// A client of the relay list `spec` (as [`relays_on`]) whose configuration has both relay
    /// weights keys and, when `load`, its state loaded from a fresh memory storage. Each test's
    /// list names its own port, so its state is its own.
    #[cfg(feature = "unstable-relay-weights-v2")]
    async fn relays_v2(
        spec: &str,
        load: bool,
        answer: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Excluding {
        let (_, signer) = signed_envelope();
        let seen = std::sync::Arc::new(Mutex::new(std::collections::HashMap::new()));
        let counter = seen.clone();
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                *counter.lock().unwrap().entry(path.to_string()).or_insert(0) += 1;
                answer(path)
            }),
        )
        .await;
        let base = format!("https://localhost:{port}");
        let config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: &spec.replace("{base}", &base),
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &hex::encode(signer.as_bytes()),
        })
        .unwrap()
        .with_relay_weights_key(&crate::config::tests::key_hex(ED))
        .unwrap()
        .with_relay_weights_pq_key(1, &crate::weights_v2::tests::ml_pub_hex(ML))
        .unwrap();
        if load {
            config
                .load_relay_weights_v2(
                    Network::Testnet,
                    std::sync::Arc::new(crate::VolatileRelayWeightsStorage::new()),
                )
                .unwrap();
        }
        let networks = OhttpNetworks::new(None, Some(config.clone())).unwrap();
        let client = Client::for_network_with(
            &networks,
            Network::Testnet,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            tls::builder(),
            DEFAULT_LIST_CONNECT_TIMEOUT,
        )
        .unwrap();
        (client, base, seen, config)
    }

    /// A signed object for `config`, signed `seq_offset` seconds after now.
    #[cfg(feature = "unstable-relay-weights-v2")]
    fn object(
        config: &crate::OhttpConfig,
        seq_offset: u64,
        weights: &[u8],
        exclude: &[u8],
    ) -> Vec<u8> {
        crate::weights_v2::tests::Object::new(config, unix_now() + seq_offset, weights, exclude)
            .signed(ED, ML)
    }

    /// Takes the object of [`object`] through the public path.
    #[cfg(feature = "unstable-relay-weights-v2")]
    fn install(config: &crate::OhttpConfig, seq_offset: u64, weights: &[u8], exclude: &[u8]) {
        config
            .take_relay_weights_v2(
                Network::Testnet,
                &object(config, seq_offset, weights, exclude),
            )
            .unwrap();
    }

    #[cfg(feature = "unstable-relay-weights-v2")]
    fn never_reached(seen: &std::collections::HashMap<String, usize>, prefix: &str) {
        assert!(
            seen.keys().all(|path| !path.starts_with(prefix)),
            "the excluded relay {prefix} got a request: {seen:?}"
        );
    }

    /// With relay weights version 2, a relay list whose relays all give one envelope URL under
    /// the URL rule is refused (excluding any would leave no source); one where only some share
    /// a URL is taken, and an exclusion of a shared relay leaves the other sources.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[test]
    fn relays_that_all_share_one_envelope_url_are_refused_with_relay_weights_version_2() {
        let (_, signer) = signed_envelope();
        let config = |relays: &str, pq: bool| {
            let config = crate::OhttpConfig::new(crate::OhttpConfigParams {
                gateway_host: "ohttp-gateway-testnet.example",
                relay_url: relays,
                keys_dns_name: "testnet.ohttp-keys.example",
                signing_pubkey: &hex::encode(signer.as_bytes()),
            })
            .unwrap()
            .with_relay_weights_key(&crate::config::tests::key_hex(ED))
            .unwrap();
            if pq {
                config
                    .with_relay_weights_pq_key(1, &crate::weights_v2::tests::ml_pub_hex(ML))
                    .unwrap()
            } else {
                config
            }
        };
        let client = |config: crate::OhttpConfig, rule| {
            let networks = OhttpNetworks::new(None, Some(config)).unwrap();
            Client::for_network_with(
                &networks,
                Network::Testnet,
                rule,
                tls::builder(),
                DEFAULT_LIST_CONNECT_TIMEOUT,
            )
        };
        let all_shared = "https://relay-a.example/one,https://relay-a.example/two";
        // Under the host-root rule both relays give https://relay-a.example/ohttp-configs/signed.
        let Err(Error::Setup { what, rule }) =
            client(config(all_shared, true), SignedConfigUrlRule::RelayHostRoot)
        else {
            panic!("one envelope URL for every relay was taken");
        };
        assert_eq!(
            (what, rule),
            ("relay list", crate::config::SHARED_ENVELOPE_URL_RULE)
        );
        assert!(matches!(
            config(all_shared, true).signed_config_sources(SignedConfigUrlRule::RelayHostRoot),
            Err(Error::Setup { .. })
        ));
        // Distinct URLs under the suffix rule, or no post-quantum key: taken.
        assert!(client(
            config(all_shared, true),
            SignedConfigUrlRule::ReplaceRelaySuffix
        )
        .is_ok());
        assert!(client(
            config(all_shared, false),
            SignedConfigUrlRule::RelayHostRoot
        )
        .is_ok());
        // Two relays sharing a URL beside a third with its own: taken. Excluding a shared one
        // leaves the third relay's source (the shared one is skipped, never fetched).
        let some_shared = format!("{all_shared},https://relay-b.example/relay");
        let with_pq = config(&some_shared, true);
        let client = client(with_pq.clone(), SignedConfigUrlRule::RelayHostRoot).unwrap();
        assert_eq!(client.key_sources().len(), 2);
        let sources = with_pq
            .signed_config_sources(SignedConfigUrlRule::RelayHostRoot)
            .unwrap();
        assert_eq!(sources.len(), 2);
        with_pq
            .take_relay_weights_v2(
                Network::Testnet,
                &object(&with_pq, 0, &[0, 50, 50], &[1, 0, 0]),
            )
            .unwrap();
        let sources = with_pq
            .signed_config_sources(SignedConfigUrlRule::RelayHostRoot)
            .unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(
            sources[0].url,
            "https://relay-b.example/ohttp-configs/signed"
        );
        let left = client.key_sources();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0, "https://relay-b.example/ohttp-configs/signed");
    }

    /// A request that cannot reach the relay drawn moves to the relay of weight 0 (a soft
    /// drain), never to the excluded one; no envelope goes through it either.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn a_request_hands_over_to_a_relay_of_weight_zero_never_to_an_excluded_one() {
        let (_reserved, port) = refusing_port();
        let spec = format!("{{base}}/a,https://127.0.0.1:{port}/relay,{{base}}/c");
        let (client, base, seen, config) = relays_v2(&spec, true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" | "/c/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[0, 100, 0], &[0, 0, 1]);
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not reach the relay of weight 0");
        };
        assert_eq!(
            client.relays.url(client.relays.choose().unwrap().0),
            format!("{base}/a")
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a"), Some(&1), "{seen:?}");
        never_reached(&seen, "/c");
        RelaySelector::global().note_success(&format!("https://127.0.0.1:{port}/relay"));
    }

    /// With every relay that is not excluded paused, the request fails on the pause: nothing is
    /// sent, nothing goes to the excluded relay, and the public choice with a criterion gives
    /// none.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn with_every_other_relay_paused_the_request_fails_rather_than_use_an_excluded_relay() {
        let (client, base, seen, config) = relays_v2("{base}/a,{base}/b,{base}/c", true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[0, 100, 0], &[0, 0, 1]);
        for relay in ["a", "b"] {
            RelayBackoff::global().note(&format!("{base}/{relay}"), Duration::from_secs(30));
        }
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Backoff { wait }) = client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not fail on the pause");
        };
        assert!(wait > Duration::from_secs(20));
        assert!(seen.lock().unwrap().is_empty(), "something was sent");
        assert!(config.choose_relay_where(|_| true).is_none());
        for _ in 0..32 {
            assert_ne!(
                client.relays.url(client.relays.choose().unwrap().0),
                format!("{base}/c")
            );
        }
    }

    /// A 429 from the only relay above 0 moves the next request to the soft-drained relay; a
    /// 429 from that one too leaves no relay, the excluded one untouched.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn after_429s_an_excluded_relay_is_still_never_used() {
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b,{base}/c", true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                "/a" | "/b" => {
                    tls::response("429 Too Many Requests", &[("retry-after", "30")], b"")
                }
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[0, 100, 0], &[0, 0, 1]);
        let request = Request::new("GET", "backend.example", "/v1/info");
        for _ in 0..2 {
            let Err(Error::Refused { status: 429 }) =
                client.send(&request, Duration::from_secs(10)).await
            else {
                panic!("the 429 was not returned");
            };
        }
        let Err(Error::Backoff { .. }) = client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not fail on the pauses");
        };
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            (seen.get("/b"), seen.get("/a")),
            (Some(&1), Some(&1)),
            "{seen:?}"
        );
        never_reached(&seen, "/c");
    }

    /// The first relay excluded: its envelope URL is never fetched; the next relay's is.
    /// Excluded the other way round with the first source failing: the fetch fails.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn the_envelope_is_never_fetched_through_an_excluded_relay() {
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, |path| {
            Some(match path {
                "/b/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[0, 100], &[1, 0]);
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not go through the second relay");
        };
        let seen_now = seen.lock().unwrap().clone();
        assert_eq!(
            seen_now.get("/b/ohttp-configs/signed"),
            Some(&1),
            "{seen_now:?}"
        );
        assert_eq!(seen_now.get("/b"), Some(&1), "{seen_now:?}");
        never_reached(&seen_now, "/a");

        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, |path| {
            Some(match path {
                "/b/ohttp-configs/signed" => envelope_answer(),
                _ => tls::response("503 Service Unavailable", &[], b""),
            })
        })
        .await;
        install(&config, 0, &[100, 0], &[0, 1]);
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1), "{seen:?}");
        never_reached(&seen, "/b");
    }

    /// An object taken between two requests applies to the next one at once.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn an_object_taken_between_requests_applies_to_the_next() {
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[0, 100], &[0, 0]);
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        install(&config, 1, &[100, 0], &[0, 1]);
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            (seen.get("/b"), seen.get("/a")),
            (Some(&1), Some(&1)),
            "{seen:?}"
        );
    }

    /// A choice made before an object is taken is checked again before anything is sent: the
    /// relay chosen, excluded since, is no longer permitted, and the request goes elsewhere.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn a_choice_is_checked_again_before_it_is_sent() {
        let (client, base, seen, config) = relays_v2("{base}/a,{base}/b", true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[0, 100], &[0, 0]);
        let (index, _) = client.relays.choose().unwrap();
        assert_eq!(client.relays.url(index), format!("{base}/b"));
        assert!(client.permitted(index));
        let epoch = config.relay_policy_epoch();
        install(&config, 1, &[100, 0], &[0, 1]);
        assert_ne!(config.relay_policy_epoch(), epoch);
        assert!(!client.permitted(index));
        assert!(!config.relay_permitted(&format!("{base}/b")));
        assert!(config.relay_permitted(&format!("{base}/a")));
        assert!(!config.relay_permitted("https://elsewhere.example/relay"));
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        never_reached(&seen, "/b");
    }

    /// An object taken while the envelope is fetched (between two sources): the next source,
    /// excluded now, is never fetched.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn an_exclusion_taken_during_the_envelope_fetch_skips_the_next_source() {
        type Pending = std::sync::Arc<Mutex<Option<(crate::OhttpConfig, Vec<u8>)>>>;
        let pending: Pending = std::sync::Arc::new(Mutex::new(None));
        let hook = pending.clone();
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, move |path| {
            if path == "/a/ohttp-configs/signed" {
                if let Some((config, object)) = hook.lock().unwrap().take() {
                    config
                        .take_relay_weights_v2(Network::Testnet, &object)
                        .unwrap();
                }
                return Some(tls::response("503 Service Unavailable", &[], b""));
            }
            Some(match path {
                "/b/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[100, 0], &[0, 0]);
        *pending.lock().unwrap() = Some((config.clone(), object(&config, 1, &[100, 0], &[0, 1])));
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1), "{seen:?}");
        never_reached(&seen, "/b");
        assert_eq!(config.excluded_relays(), vec![false, true]);
    }

    /// Without the state loaded, objects still work from memory: no lockout.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn without_the_state_loaded_objects_work_from_memory() {
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", false, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[100, 0], &[0, 1]);
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a"), Some(&1), "{seen:?}");
        never_reached(&seen, "/b");
    }

    /// An envelope carrying an expired object (an old one a relay replays, also one that
    /// excluded the others) changes nothing: it is no weights source, nothing is excluded.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn a_replayed_expired_object_is_never_taken() {
        use base64::Engine as _;
        type Slot = std::sync::Arc<Mutex<Option<Vec<u8>>>>;
        let carried: Slot = std::sync::Arc::new(Mutex::new(None));
        let served = carried.clone();
        let (client, base, seen, config) = relays_v2("{base}/a,{base}/b", true, move |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => {
                    let (envelope, _) = signed_envelope();
                    let mut text = String::from_utf8(envelope).unwrap();
                    text.pop();
                    let object = served.lock().unwrap().clone().unwrap();
                    text.push_str(&format!(
                        ",\"relay_weights_v2\":\"{}\"}}",
                        base64::engine::general_purpose::STANDARD.encode(object)
                    ));
                    tls::response(
                        "200 OK",
                        &[("content-type", "application/json")],
                        text.as_bytes(),
                    )
                }
                "/b/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        // Signed 40 days ago, valid 7 days: expired; it excluded relay b.
        let mut old = crate::weights_v2::tests::Object::new(
            &config,
            unix_now() - 40 * 86_400,
            &[100, 0],
            &[0, 1],
        );
        old.not_after = old.not_before + 7 * 86_400;
        *carried.lock().unwrap() = Some(old.signed(ED, ML));
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        assert_eq!(config.excluded_relays(), vec![false, false]);
        assert!(config.relay_permitted(&format!("{base}/b")));
        // The keys came from the first source; the object being due, the second was asked.
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/b/ohttp-configs/signed"), Some(&1), "{seen:?}");
    }

    /// A weights-only look never goes to a relay of weight 0, and happens only when the newest
    /// object is due (missing or in the last quarter of its validity).
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn the_weights_only_look_skips_relays_of_weight_zero_and_waits_until_due() {
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b,{base}/c", true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed"
                | "/b/ohttp-configs/signed"
                | "/c/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        // Valid 360 s, 300 s of it gone: due.
        let now = unix_now();
        let mut due =
            crate::weights_v2::tests::Object::new(&config, now, &[100, 0, 50], &[0, 0, 0]);
        due.not_before = now - 300;
        due.not_after = now + 60;
        config
            .take_relay_weights_v2(Network::Testnet, &due.signed(ED, ML))
            .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/c/ohttp-configs/signed"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b/ohttp-configs/signed"), None, "{seen:?}");

        // Not due: only the source that gave the keys.
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, |path| {
            Some(match path {
                "/a/ohttp-configs/signed" | "/b/ohttp-configs/signed" => envelope_answer(),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        install(&config, 0, &[50, 50], &[0, 0]);
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b/ohttp-configs/signed"), None, "{seen:?}");
    }

    /// An envelope without a version 2 object gives the keys at once; the object being due (none
    /// held), the next source is asked for it alone, and its object is taken.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn an_envelope_without_the_object_counts_as_failed_for_the_weights() {
        use base64::Engine as _;
        type Slot = std::sync::Arc<Mutex<Option<Vec<u8>>>>;
        let carried: Slot = std::sync::Arc::new(Mutex::new(None));
        let served = carried.clone();
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, move |path| {
            Some(match path {
                "/a/ohttp-configs/signed" => envelope_answer(),
                "/b/ohttp-configs/signed" => {
                    let (envelope, _) = signed_envelope();
                    let mut text = String::from_utf8(envelope).unwrap();
                    text.pop();
                    let object = served.lock().unwrap().clone().unwrap();
                    text.push_str(&format!(
                        ",\"relay_weights_v2\":\"{}\"}}",
                        base64::engine::general_purpose::STANDARD.encode(object)
                    ));
                    tls::response(
                        "200 OK",
                        &[("content-type", "application/json")],
                        text.as_bytes(),
                    )
                }
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        *carried.lock().unwrap() = Some(object(&config, 0, &[100, 0], &[0, 0]));
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(client
            .send(&request, Duration::from_secs(10))
            .await
            .is_err());
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b/ohttp-configs/signed"), Some(&1), "{seen:?}");
        let crate::RelayWeightsStatus::Block(held) = config.relay_weights() else {
            panic!("the object of the second source was not taken");
        };
        assert_eq!(held.weights(), vec![100, 0]);
        // The source order: the relay of weight 0 last now.
        let order: Vec<String> = config
            .signed_config_sources(SignedConfigUrlRule::ReplaceRelaySuffix)
            .unwrap()
            .into_iter()
            .map(|s| s.url)
            .collect();
        assert!(order[0].ends_with("/a/ohttp-configs/signed"), "{order:?}");
        assert!(order[1].ends_with("/b/ohttp-configs/signed"), "{order:?}");
    }

    fn fetched(seed: u8, not_after: u64) -> Fetched {
        let mut document = crate::encapsulation::tests::usable_document();
        // Another key: the public key bytes follow the key id and the KEM id.
        for byte in &mut document[5..37] {
            *byte = seed;
        }
        Fetched {
            config: KeyConfig::select(&document).unwrap().into(),
            not_after: Some(not_after),
        }
    }

    /// Raising the floor drops a kept classic configuration and never lowers the floor: a
    /// client that cached X25519 and is then moved to `pq1` does not seal to the cached key.
    #[test]
    fn raising_the_floor_drops_a_kept_classic_configuration() {
        let source = KeyConfigSource::Signed {
            url: "https://relay.example/ohttp-configs/signed".to_string(),
            network: Network::Testnet,
            signer: ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key(),
        };
        let client = Client::new("https://relay.example/relay", source).unwrap();
        assert_eq!(client.pq_floor(), PqFloor::None);
        let far = unix_now() + 3_600;
        {
            let mut cache = client.config.lock().unwrap();
            let generation = cache.generation;
            cache.install(generation, fetched(1, far), unix_now());
            assert!(cache.kept.is_some());
        }
        // `none` keeps it.
        let client = client.with_pq_floor(PqFloor::None);
        assert!(client.config.lock().unwrap().kept.is_some());
        let client = client.with_pq_floor(PqFloor::Pq1);
        assert_eq!(client.pq_floor(), PqFloor::Pq1);
        {
            let mut cache = client.config.lock().unwrap();
            assert!(cache.kept.is_none(), "the classic key was kept under pq1");
            // A classic key installed later (a fetch that began before) is never handed out.
            let generation = cache.generation;
            cache.install(generation, fetched(2, far), unix_now());
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Not used: the kept classic key is below the floor, so a fetch is attempted (and
        // fails here, there is no gateway), never a seal to the classic key.
        assert!(runtime
            .block_on(client.key_config(Duration::from_millis(50)))
            .is_err());
        // The floor is never lowered.
        let client = client.with_pq_floor(PqFloor::None);
        assert_eq!(client.pq_floor(), PqFloor::Pq1);
    }

    /// A fetch installs what it brought only if nothing changed the cache while it ran.
    #[test]
    fn a_fetch_installs_only_if_the_cache_did_not_change_meanwhile() {
        let (k1, k2, k3) = (fetched(1, 1_000), fetched(2, 1_000), fetched(3, 1_000));
        // Two fetches begin at generation 0; the first to finish installs.
        let mut cache = KeyCache::default();
        assert_eq!(cache.install(0, k1.clone(), 10), k1.config);
        assert_eq!(cache.generation, 1);
        // The slower one, with an older key, does not overwrite it, and seals to the kept one.
        assert_eq!(cache.install(0, k2, 10), k1.config);
        assert_eq!(cache.kept.as_ref().unwrap().config, k1.config);
        // A refusal of k1 drops it; a fetch that began before the drop and brings k1 back does
        // not cache it (it seals to what it fetched, nothing usable being kept).
        let generation = cache.generation;
        cache.drop_refused(&k1.config);
        assert!(cache.kept.is_none());
        assert_eq!(cache.install(generation, k1.clone(), 10), k1.config);
        assert!(cache.kept.is_none(), "a dropped key came back");
        // A fetch that began after the drop installs.
        let generation = cache.generation;
        assert_eq!(cache.install(generation, k3.clone(), 10), k3.config);
        assert_eq!(cache.kept.as_ref().unwrap().config, k3.config);
        // A late refusal of a key no longer kept drops nothing.
        cache.drop_refused(&k1.config);
        assert_eq!(cache.kept.as_ref().unwrap().config, k3.config);
    }

    /// The TLS configuration handed to reqwest: X25519MLKEM768 only, the TLS 1.3 cipher suites,
    /// ALPN `http/1.1`.
    #[test]
    fn the_relay_tls_is_hybrid_only() {
        use rustls::{CipherSuite, NamedGroup};
        let config = relay_tls_config().unwrap();
        let provider = config.crypto_provider();
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>(),
            [NamedGroup::X25519MLKEM768]
        );
        assert_eq!(
            provider
                .cipher_suites
                .iter()
                .map(|s| s.suite())
                .collect::<Vec<_>>(),
            [
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
    }

    /// A TLS handshake of a `Client`'s HTTP stack with a server that has the key exchange
    /// `groups` only: the server's view of it (handshake kind and negotiated group, or why it
    /// failed) and what the client's request returned.
    async fn handshake_with(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> (
        Result<(Option<rustls::HandshakeKind>, Option<rustls::NamedGroup>), String>,
        Result<reqwest::StatusCode, Error>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let material = tls::material();
        let certs = vec![rustls::pki_types::CertificateDer::from(
            material.leaf.clone(),
        )];
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(material.key.clone()),
        );
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let config = std::sync::Arc::new(
            rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = match tokio_rustls::TlsAcceptor::from(config).accept(tcp).await {
                Ok(stream) => stream,
                Err(e) => return Err(e.to_string()),
            };
            let (_, conn) = stream.get_ref();
            let seen = (
                conn.handshake_kind(),
                conn.negotiated_key_exchange_group().map(|g| g.name()),
            );
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let _ = stream.write_all(&tls::response("200 OK", &[], b"")).await;
            let _ = stream.shutdown().await;
            Ok(seen)
        });
        let (_, signer) = signed_envelope();
        let client = Client::assemble(
            format!("https://localhost:{port}/relay"),
            signed_at(
                format!("https://localhost:{port}/ohttp-configs/signed"),
                signer,
            ),
            tls::builder(),
            true,
        )
        .unwrap();
        let answer = client
            .http
            .get(format!("https://localhost:{port}/probe"))
            .send()
            .await
            .map(|r| r.status())
            .map_err(Error::from);
        let seen = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("no handshake within 20 s")
            .unwrap();
        (seen, answer)
    }

    /// A relay with the hybrid group: a full handshake on X25519MLKEM768 (the client's one key
    /// share), no HelloRetryRequest.
    #[tokio::test]
    async fn a_hybrid_relay_gets_x25519mlkem768() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let (seen, answer) = handshake_with(vec![kx_group::X25519MLKEM768, kx_group::X25519]).await;
        assert_eq!(
            seen,
            Ok((
                Some(rustls::HandshakeKind::Full),
                Some(rustls::NamedGroup::X25519MLKEM768),
            ))
        );
        assert_eq!(answer.unwrap(), reqwest::StatusCode::OK);
    }

    /// A classical relay (X25519 only) is refused: no group in common, the handshake fails on
    /// both sides and the request is a TLS error.
    #[tokio::test]
    async fn a_classical_relay_is_refused() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let (seen, answer) = handshake_with(vec![kx_group::X25519]).await;
        assert!(seen.is_err(), "{seen:?}");
        match answer {
            Err(Error::Http(e)) => assert_eq!(e.kind(), HttpErrorKind::Tls, "{e:?}"),
            other => panic!("not a TLS error: {other:?}"),
        }
    }

    #[test]
    fn a_zero_connect_timeout_is_refused() {
        let networks = crate::config::tests::example();
        let Err(Error::Setup { what, .. }) = Client::for_network_with_connect_timeout(
            &networks,
            Network::Mainnet,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            Duration::ZERO,
        ) else {
            panic!("a zero connect timeout was accepted");
        };
        assert_eq!(what, "connect timeout");
        // Any other one builds, a year and over included.
        for timeout in [Duration::from_millis(1), Duration::MAX] {
            Client::for_network_with_connect_timeout(
                &networks,
                Network::Mainnet,
                SignedConfigUrlRule::ReplaceRelaySuffix,
                timeout,
            )
            .unwrap();
        }
    }

    /// Neither output of a transport error names the host, the address, the port or the path.
    fn assert_shows_no_peer(error: &Error, port: u16) {
        let shown = format!("{error} | {error:?}");
        for part in [
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            port.to_string(),
            "/ohttp-configs".to_string(),
            "/relay".to_string(),
            "https".to_string(),
        ] {
            assert!(!shown.contains(&part), "{shown} shows {part}");
        }
    }

    async fn transport_error(base: &str) -> Error {
        let (_, signer) = signed_envelope();
        let client = Client::checked(
            format!("{base}/relay"),
            signed_at(format!("{base}/ohttp-configs/signed"), signer),
            tls::builder(),
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        match client.send(&request, Duration::from_millis(1_500)).await {
            Err(error) => error,
            Ok(_) => panic!("{base} answered"),
        }
    }

    #[tokio::test]
    async fn a_refused_connection_is_a_kind_only() {
        // Reserved for this test (bound, never listening): refused, and not taken meanwhile.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = reserved.local_addr().unwrap().port();
        let error = transport_error(&format!("https://127.0.0.1:{port}")).await;
        let Error::Http(http) = &error else {
            panic!("{error}");
        };
        assert_eq!(http.kind(), HttpErrorKind::Connect);
        assert_shows_no_peer(&error, port);
    }

    #[tokio::test]
    async fn a_certificate_for_another_name_is_a_kind_only() {
        // The test leaf is for `localhost`; asked for by address, it does not match.
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(|_: &str| Some(tls::response("200 OK", &[], b""))),
        )
        .await;
        let error = transport_error(&format!("https://127.0.0.1:{port}")).await;
        let Error::Http(http) = &error else {
            panic!("{error}");
        };
        assert!(http.transport_error_not_log_safe().is_some());
        assert_eq!(
            http.kind(),
            HttpErrorKind::Tls,
            "{:?}",
            http.transport_error_not_log_safe()
        );
        assert_shows_no_peer(&error, port);
    }

    #[tokio::test]
    async fn a_timeout_is_a_kind_only() {
        // Accepts and completes the handshake, then never answers.
        let (port, _) = tls::serve(true, std::sync::Arc::new(|_: &str| None)).await;
        let error = transport_error(&format!("https://localhost:{port}")).await;
        let Error::Http(http) = &error else {
            panic!("{error}");
        };
        assert_eq!(http.kind(), HttpErrorKind::Timeout);
        assert_shows_no_peer(&error, port);
    }

    #[tokio::test]
    async fn an_error_status_is_a_kind_only() {
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(|_: &str| Some(tls::response("404 Not Found", &[], b"/relay"))),
        )
        .await;
        let error = transport_error(&format!("https://localhost:{port}")).await;
        let Error::Http(http) = &error else {
            panic!("{error}");
        };
        assert_eq!(http.kind(), HttpErrorKind::Status(404));
        assert_shows_no_peer(&error, port);
    }

    /// A client of the relays `/a` and `/b` on one local server, with the relay weights key of
    /// the seed `[weights_seed; 32]`, whose envelope (fetched through `/a`) carries the block
    /// `block(config)` when it gives one; and the requests the server saw by path.
    async fn weighted_client(
        weights_seed: u8,
        block: impl Fn(&crate::OhttpConfig) -> Option<Vec<u8>>,
    ) -> (
        Client,
        crate::OhttpConfig,
        std::sync::Arc<Mutex<std::collections::HashMap<String, usize>>>,
    ) {
        weighted_client_serving(weights_seed, block, |_| None).await
    }

    /// [`weighted_client`], the server answering a path with `override_answer`'s answer when it
    /// gives one (a failing envelope source, say), else as `weighted_client`'s does.
    async fn weighted_client_serving(
        weights_seed: u8,
        block: impl Fn(&crate::OhttpConfig) -> Option<Vec<u8>>,
        override_answer: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> (
        Client,
        crate::OhttpConfig,
        std::sync::Arc<Mutex<std::collections::HashMap<String, usize>>>,
    ) {
        let (envelope, signer) = signed_envelope();
        let seen = std::sync::Arc::new(Mutex::new(std::collections::HashMap::new()));
        let counter = seen.clone();
        let served = std::sync::Arc::new(Mutex::new(envelope));
        let answer_with = served.clone();
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                *counter.lock().unwrap().entry(path.to_string()).or_insert(0) += 1;
                if let Some(answer) = override_answer(path) {
                    return Some(answer);
                }
                Some(match path {
                    "/a/ohttp-configs/signed" | "/b/ohttp-configs/signed" => tls::response(
                        "200 OK",
                        &[("content-type", "application/json")],
                        &answer_with.lock().unwrap(),
                    ),
                    _ => refused("413 Payload Too Large"),
                })
            }),
        )
        .await;
        let base = format!("https://localhost:{port}");
        let config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: &format!("{base}/a,{base}/b"),
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &hex::encode(signer.as_bytes()),
        })
        .unwrap()
        .with_relay_weights_key(&crate::config::tests::key_hex(weights_seed))
        .unwrap();
        if let Some(block) = block(&config) {
            let mut envelope = served.lock().unwrap().clone();
            envelope.pop();
            envelope.extend_from_slice(b",\"relay_weights\":");
            envelope.extend_from_slice(&block);
            envelope.push(b'}');
            *served.lock().unwrap() = envelope;
        }
        let networks = OhttpNetworks::new(None, Some(config.clone())).unwrap();
        let client = Client::for_network_with(
            &networks,
            Network::Testnet,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            tls::builder(),
            DEFAULT_LIST_CONNECT_TIMEOUT,
        )
        .unwrap();
        (client, config, seen)
    }

    /// The block changes where requests go and nothing else: the same requests, of the same
    /// shape, are made with and without it.
    #[tokio::test]
    async fn a_relay_weights_block_adds_no_request_and_steers_the_posts() {
        let request = Request::new("GET", "backend.example", "/v1/info");
        let (with, config, seen_with) = weighted_client(40, |config| {
            Some(crate::weights::tests::Fields::new(config, unix_now(), &[0, 100]).signed(40))
        })
        .await;
        for _ in 0..6 {
            let Err(Error::Refused { status: 413 }) =
                with.send(&request, Duration::from_secs(10)).await
            else {
                panic!("the request was not posted");
            };
        }
        let crate::RelayWeightsStatus::Block(held) = config.relay_weights() else {
            panic!("the client did not take the block");
        };
        assert_eq!(held.weights(), vec![0, 100]);
        let seen_with = seen_with.lock().unwrap().clone();
        assert_eq!(seen_with.get("/b"), Some(&6), "{seen_with:?}");
        assert_eq!(seen_with.get("/a"), None, "{seen_with:?}");

        let (without, config, seen_without) = weighted_client(41, |_| None).await;
        for _ in 0..6 {
            let Err(Error::Refused { status: 413 }) =
                without.send(&request, Duration::from_secs(10)).await
            else {
                panic!("the request was not posted");
            };
        }
        assert_eq!(
            config.relay_weights(),
            crate::RelayWeightsStatus::AppDefaults
        );
        let seen_without = seen_without.lock().unwrap().clone();
        // One envelope fetch through the first relay, six posts, with or without the block.
        let fetches = |seen: &std::collections::HashMap<String, usize>| {
            seen.iter()
                .filter(|(path, _)| path.ends_with("/ohttp-configs/signed"))
                .map(|(path, &n)| (path.clone(), n))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            fetches(&seen_with),
            vec![("/a/ohttp-configs/signed".to_string(), 1)]
        );
        assert_eq!(fetches(&seen_with), fetches(&seen_without));
        let total = |seen: &std::collections::HashMap<String, usize>| seen.values().sum::<usize>();
        assert_eq!(total(&seen_with), total(&seen_without));
        assert_eq!(total(&seen_with), 7);
    }

    /// A hold or a pause another test thread left on a relay URL (a test given the port of an
    /// earlier test's server again) does not move this test's posts: each test thread has a
    /// selector and a pause table of its own.
    #[tokio::test]
    async fn another_test_threads_holds_and_pauses_do_not_steer_the_posts() {
        let (client, config, seen) = weighted_client(42, |config| {
            Some(crate::weights::tests::Fields::new(config, unix_now(), &[0, 100]).signed(42))
        })
        .await;
        let b = config.relays()[1].url().to_string();
        std::thread::spawn(move || {
            RelaySelector::global().note_failure(&b);
            RelayBackoff::global().note(&b, Duration::from_secs(30));
        })
        .join()
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request was not posted");
        };
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            (seen.get("/b"), seen.get("/a")),
            (Some(&1), None),
            "{seen:?}"
        );
    }

    /// With a weights key and every relay paused, the first request fails on the pause: no key
    /// configuration is fetched and nothing is sent.
    #[tokio::test]
    async fn a_weighted_client_fails_on_the_pause_before_any_fetch() {
        let (client, config, seen) = weighted_client(42, |_| None).await;
        for relay in config.relays() {
            RelayBackoff::global().note(relay.url(), Duration::from_secs(30));
        }
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Backoff { .. }) = client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not fail on the pause");
        };
        assert!(seen.lock().unwrap().is_empty(), "something was sent");
    }

    /// The envelope source failing (first relay), the key configuration and the block come
    /// through the next relay, and the request goes out with the block's weights.
    #[tokio::test]
    async fn a_failing_first_envelope_source_falls_back_and_still_takes_the_block() {
        let (client, config, seen) = weighted_client_serving(
            43,
            |config| {
                Some(crate::weights::tests::Fields::new(config, unix_now(), &[0, 100]).signed(43))
            },
            |path| (path == "/a/ohttp-configs/signed").then(|| refused("503 Service Unavailable")),
        )
        .await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request was not posted");
        };
        assert!(matches!(
            config.relay_weights(),
            crate::RelayWeightsStatus::Block(_)
        ));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b/ohttp-configs/signed"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/a"), None, "{seen:?}");
    }

    /// Every envelope source failing: the key-configuration error is returned and nothing is
    /// posted.
    #[tokio::test]
    async fn no_envelope_from_any_source_posts_nothing() {
        let (client, config, seen) = weighted_client_serving(
            44,
            |_| None,
            |path| {
                path.ends_with("/ohttp-configs/signed")
                    .then(|| refused("404 Not Found"))
            },
        )
        .await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Http(http)) = client.send(&request, Duration::from_secs(10)).await else {
            panic!("not the envelope source's error");
        };
        assert_eq!(http.kind(), HttpErrorKind::Status(404));
        assert_eq!(
            config.relay_weights(),
            crate::RelayWeightsStatus::AppDefaults
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a"), None, "{seen:?}");
        assert_eq!(seen.get("/b"), None, "{seen:?}");
        assert!(seen.contains_key("/a/ohttp-configs/signed"), "{seen:?}");
    }

    /// While a block gives the first relay weight 0, the envelope is fetched through the
    /// others first.
    #[tokio::test]
    async fn a_held_block_puts_weight_zero_envelope_sources_last() {
        let (client, _config, _) = weighted_client(45, |config| {
            Some(crate::weights::tests::Fields::new(config, unix_now(), &[0, 100]).signed(45))
        })
        .await;
        let before = client.key_sources();
        assert!(
            before[0].0.ends_with("/a/ohttp-configs/signed"),
            "{before:?}"
        );
        let request = Request::new("GET", "backend.example", "/v1/info");
        let _ = client.send(&request, Duration::from_secs(10)).await;
        let after = client.key_sources();
        assert!(after[0].0.ends_with("/b/ohttp-configs/signed"), "{after:?}");
        assert!(after[1].0.ends_with("/a/ohttp-configs/signed"), "{after:?}");
    }

    /// A single-relay client of a network with a weights key takes the block too (for the
    /// diagnostics; with one relay there is no choice to weigh).
    #[tokio::test]
    async fn a_single_relay_client_takes_the_block_for_diagnostics() {
        let (envelope, signer) = signed_envelope();
        let served = std::sync::Arc::new(Mutex::new(envelope));
        let answer_with = served.clone();
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                Some(match path {
                    "/a/ohttp-configs/signed" => tls::response(
                        "200 OK",
                        &[("content-type", "application/json")],
                        &answer_with.lock().unwrap(),
                    ),
                    _ => refused("413 Payload Too Large"),
                })
            }),
        )
        .await;
        let config = crate::OhttpConfig::new(crate::OhttpConfigParams {
            gateway_host: "ohttp-gateway-testnet.example",
            relay_url: &format!("https://localhost:{port}/a"),
            keys_dns_name: "testnet.ohttp-keys.example",
            signing_pubkey: &hex::encode(signer.as_bytes()),
        })
        .unwrap()
        .with_relay_weights_key(&crate::config::tests::key_hex(46))
        .unwrap();
        let block = crate::weights::tests::Fields::new(&config, unix_now(), &[100]).signed(46);
        let mut envelope = served.lock().unwrap().clone();
        envelope.pop();
        envelope.extend_from_slice(b",\"relay_weights\":");
        envelope.extend_from_slice(&block);
        envelope.push(b'}');
        *served.lock().unwrap() = envelope;
        let networks = OhttpNetworks::new(None, Some(config.clone())).unwrap();
        let client = Client::for_network_with(
            &networks,
            Network::Testnet,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            tls::builder(),
            DEFAULT_LIST_CONNECT_TIMEOUT,
        )
        .unwrap();
        let request = Request::new("GET", "backend.example", "/v1/info");
        let _ = client.send(&request, Duration::from_secs(10)).await;
        assert!(matches!(
            config.relay_weights(),
            crate::RelayWeightsStatus::Block(_)
        ));
    }

    /// A client of the version 2 envelope against a TLS server serving `v2` on the v2 path and
    /// a valid version 1 envelope on the version 1 path, which must never be used.
    #[cfg(feature = "unstable-anti-rollback")]
    async fn v2_client(
        v2: Vec<u8>,
        keys: crate::EnvelopeV2Keys,
        rollback: std::sync::Arc<crate::AntiRollback>,
    ) -> (Client, std::sync::Arc<std::sync::Mutex<Vec<String>>>, u16) {
        let (v1, signer) = signed_envelope();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let (port, _) = tls::serve(
            true,
            std::sync::Arc::new(move |path: &str| {
                log.lock().unwrap().push(path.to_string());
                Some(match path {
                    "/ohttp-configs/signed/v2" => tls::response(
                        "200 OK",
                        &[("content-type", "application/octet-stream")],
                        &v2,
                    ),
                    "/ohttp-configs/signed" => {
                        tls::response("200 OK", &[("content-type", "application/json")], &v1)
                    }
                    _ => tls::response("503 Service Unavailable", &[], b""),
                })
            }),
        )
        .await;
        let base = format!("https://localhost:{port}");
        let client = Client::checked(
            format!("{base}/relay"),
            signed_at(format!("{base}/ohttp-configs/signed"), signer),
            tls::builder(),
        )
        .unwrap()
        .with_envelope_v2(keys, rollback)
        .unwrap();
        (client, seen, port)
    }

    #[cfg(feature = "unstable-anti-rollback")]
    fn v2_rollback(network: Network) -> std::sync::Arc<crate::AntiRollback> {
        std::sync::Arc::new(crate::AntiRollback::new(
            network,
            crate::CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(crate::rollback::MemoryRollbackStorage::new()),
        ))
    }

    #[cfg(feature = "unstable-anti-rollback")]
    fn v2_envelope(signer: &crate::envelope_v2::tests::TestSigner, kg: u64) -> Vec<u8> {
        v2_envelope_with(signer, kg, &[])
    }

    /// A version 2 envelope carrying the relay weights object `weights` (policy version 2), or
    /// none when it is empty (policy version 1).
    #[cfg(feature = "unstable-anti-rollback")]
    fn v2_envelope_with(
        signer: &crate::envelope_v2::tests::TestSigner,
        kg: u64,
        weights: &[u8],
    ) -> Vec<u8> {
        let doc = crate::envelope_v2::tests::hybrid_doc_with(1, 2);
        signer.sign(&crate::EnvelopeV2Fields {
            network: "testnet",
            signing_generation: signer.generation,
            min_signing_generation: 0,
            keyset_generation: kg,
            policy_version: if weights.is_empty() {
                crate::ENVELOPE_V2_POLICY_VERSION
            } else {
                crate::ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS
            },
            pq_floor: 1,
            not_before: unix_now() - 300,
            not_after: unix_now() + 21_300,
            configs: &doc,
            weights,
        })
    }

    /// A client of the version 2 envelope that cannot read version 2 relay weights objects (no
    /// such key) still takes the configuration of an envelope that carries one.
    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn a_v2_client_without_the_weights_key_reads_an_envelope_with_an_object() {
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let rollback = v2_rollback(Network::Testnet);
        let body = v2_envelope_with(&signer, 3, b"an object nobody here checks");
        let (client, seen, _) = v2_client(body, keys, rollback.clone()).await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 503 }) =
            client.send(&request, Duration::from_secs(20)).await
        else {
            panic!("the request was not sent");
        };
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/ohttp-configs/signed/v2".to_string(), "/relay".to_string()]
        );
        assert_eq!(rollback.state().unwrap().position(), Some((1, 3)));
    }

    /// A client of the version 2 envelope with both relay weights keys takes the object the
    /// envelope carries (policy version 2): its exclusion is in force for the request it sends.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn a_v2_client_takes_the_relay_weights_object_its_envelope_carries() {
        type Slot = std::sync::Arc<Mutex<Option<Vec<u8>>>>;
        let carried: Slot = std::sync::Arc::new(Mutex::new(None));
        let served = carried.clone();
        let (client, base, seen, config) = relays_v2("{base}/a,{base}/b", true, move |path| {
            Some(match path {
                "/a/ohttp-configs/signed/v2" | "/b/ohttp-configs/signed/v2" => tls::response(
                    "200 OK",
                    &[("content-type", "application/octet-stream")],
                    &served.lock().unwrap().clone().unwrap(),
                ),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let client = client
            .with_envelope_v2(keys, v2_rollback(Network::Testnet))
            .unwrap();
        let object = object(&config, 0, &[100, 0], &[0, 1]);
        let envelope = v2_envelope_with(&signer, 3, &object);
        *carried.lock().unwrap() = Some(envelope.clone());
        assert_eq!(config.excluded_relays(), vec![false, false]);
        // From the DNS source first: the keys and the object, no relay fetched.
        client.accept_envelope_v2_from_dns(&envelope).unwrap();
        assert_eq!(config.excluded_relays(), vec![false, true]);
        assert!(!config.relay_permitted(&format!("{base}/b")));
        assert!(seen.lock().unwrap().is_empty());
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not reach the relay left");
        };
        let snapshot = seen.lock().unwrap().clone();
        assert_eq!(snapshot.get("/a"), Some(&1), "{snapshot:?}");
        assert_eq!(snapshot.get("/b"), None, "{snapshot:?}");
        assert_eq!(snapshot.len(), 1, "{snapshot:?}");
    }

    /// The same envelope through a relay: one source gives the keys and a valid object, which is
    /// taken before the request is sent, and no other source is asked.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn a_v2_client_fetching_an_envelope_with_a_valid_object_asks_one_source() {
        type Slot = std::sync::Arc<Mutex<Option<Vec<u8>>>>;
        let carried: Slot = std::sync::Arc::new(Mutex::new(None));
        let served = carried.clone();
        let (client, base, seen, config) = relays_v2("{base}/a,{base}/b", true, move |path| {
            Some(match path {
                "/a/ohttp-configs/signed/v2" | "/b/ohttp-configs/signed/v2" => tls::response(
                    "200 OK",
                    &[("content-type", "application/octet-stream")],
                    &served.lock().unwrap().clone().unwrap(),
                ),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let client = client
            .with_envelope_v2(keys, v2_rollback(Network::Testnet))
            .unwrap();
        let object = object(&config, 0, &[100, 0], &[0, 1]);
        *carried.lock().unwrap() = Some(v2_envelope_with(&signer, 3, &object));
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request did not reach the relay left");
        };
        assert_eq!(config.excluded_relays(), vec![false, true]);
        assert!(!config.relay_permitted(&format!("{base}/b")));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b"), None, "{seen:?}");
        let fetched: usize = seen
            .iter()
            .filter(|(path, _)| path.ends_with("/ohttp-configs/signed/v2"))
            .map(|(_, n)| n)
            .sum();
        assert_eq!(fetched, 1, "{seen:?}");
    }

    /// A version 2 envelope that carries no object, or an expired one (that excluded a relay),
    /// supplies no weights: the keys stand, nothing is excluded, and the other source is asked
    /// for the object (it is due, none being held).
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[tokio::test]
    async fn a_v2_envelope_without_a_valid_object_supplies_no_weights() {
        type Slot = std::sync::Arc<Mutex<Option<(Vec<u8>, Vec<u8>)>>>;
        let carried: Slot = std::sync::Arc::new(Mutex::new(None));
        let served = carried.clone();
        let (client, _, seen, config) = relays_v2("{base}/a,{base}/b", true, move |path| {
            let (a, b) = served.lock().unwrap().clone().unwrap();
            Some(match path {
                "/a/ohttp-configs/signed/v2" => tls::response(
                    "200 OK",
                    &[("content-type", "application/octet-stream")],
                    &a,
                ),
                "/b/ohttp-configs/signed/v2" => tls::response(
                    "200 OK",
                    &[("content-type", "application/octet-stream")],
                    &b,
                ),
                _ => refused("413 Payload Too Large"),
            })
        })
        .await;
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let rollback = v2_rollback(Network::Testnet);
        let client = client.with_envelope_v2(keys, rollback.clone()).unwrap();
        // Signed 40 days ago, valid 7 days: expired; it excluded relay b.
        let mut old = crate::weights_v2::tests::Object::new(
            &config,
            unix_now() - 40 * 86_400,
            &[100, 0],
            &[0, 1],
        );
        old.not_after = old.not_before + 7 * 86_400;
        *carried.lock().unwrap() = Some((
            v2_envelope_with(&signer, 3, &old.signed(ED, ML)),
            v2_envelope(&signer, 3),
        ));
        let request = Request::new("GET", "backend.example", "/v1/info");
        // The keys stood: the request was sealed and reached a relay (which refused it).
        let Err(Error::Refused { status: 413 }) =
            client.send(&request, Duration::from_secs(10)).await
        else {
            panic!("the request was not sent");
        };
        assert_eq!(rollback.state().unwrap().position(), Some((1, 3)));
        assert_eq!(config.excluded_relays(), vec![false, false]);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.get("/a/ohttp-configs/signed/v2"), Some(&1), "{seen:?}");
        assert_eq!(seen.get("/b/ohttp-configs/signed/v2"), Some(&1), "{seen:?}");
    }

    /// The version 2 envelope is fetched from its own path, accepted by the anti-rollback state
    /// and sealed to under the hybrid suite; the version 1 path is never requested.
    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn a_v2_client_reads_only_the_v2_envelope() {
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let rollback = v2_rollback(Network::Testnet);
        let (client, seen, _) = v2_client(v2_envelope(&signer, 3), keys, rollback.clone()).await;
        assert_eq!(client.pq_floor(), PqFloor::Pq1);
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 503 }) =
            client.send(&request, Duration::from_secs(20)).await
        else {
            panic!("the relay's refusal was not reported");
        };
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/ohttp-configs/signed/v2".to_string(), "/relay".to_string()]
        );
        assert_eq!(rollback.state().unwrap().position(), Some((1, 3)));
        assert!(!format!("{:?}", client.keys).contains("localhost"));
    }

    /// A hybrid key is encapsulated to for the first time at the first sealing, not at the
    /// envelope's acceptance: a key that sealing refuses fails the request with the error a
    /// refused document gives, nothing is posted, and the configuration is dropped (the next
    /// request fetches the envelope again and is refused the same way).
    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn a_hybrid_key_refused_at_its_first_sealing_is_never_sent_to() {
        let doc = crate::envelope_v2::tests::hybrid_doc_with(1, 2);
        let hybrid = SuiteKeyConfig::select(&doc, PqFloor::Pq1).unwrap();
        // Thread-local: the default `#[tokio::test]` runtime seals on this thread.
        let _guard = crate::chunked::tests::refuse_at_sealing(hybrid.public_key());
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let (client, seen, _) =
            v2_client(v2_envelope(&signer, 3), keys, v2_rollback(Network::Testnet)).await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        for fetches in 1..=2 {
            let Err(Error::KeyConfig(what)) = client.send(&request, Duration::from_secs(20)).await
            else {
                panic!("a request was sent to a key its sealing refused");
            };
            assert_eq!(what, "the gateway's key is not usable for its suite");
            assert_eq!(
                *seen.lock().unwrap(),
                vec!["/ohttp-configs/signed/v2".to_string(); fetches],
                "nothing posted, the configuration fetched again"
            );
        }
        let cache = client.config.lock().unwrap();
        assert!(
            cache.kept.is_none(),
            "the refused configuration is not kept"
        );
    }

    /// A version 1 envelope (or any other answer) on the version 2 path is a failed source,
    /// and so is an older key set than the state holds: nothing is sent.
    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn a_v2_client_never_falls_back() {
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let (v1, _) = signed_envelope();
        let (client, seen, _) = v2_client(v1, keys.clone(), v2_rollback(Network::Testnet)).await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(matches!(
            client.send(&request, Duration::from_secs(20)).await,
            Err(Error::KeyConfig(_))
        ));
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/ohttp-configs/signed/v2".to_string()]
        );
        // The state holds key set 5; the relay hands out key set 4.
        let rollback = v2_rollback(Network::Testnet);
        crate::EnvelopeV2Verifier::new(Network::Testnet, keys.clone(), rollback.clone())
            .unwrap()
            .accept(&v2_envelope(&signer, 5), unix_now())
            .unwrap();
        let (client, seen, _) = v2_client(v2_envelope(&signer, 4), keys, rollback).await;
        assert!(matches!(
            client.send(&request, Duration::from_secs(20)).await,
            Err(Error::Rollback(crate::RollbackError::Rollback))
        ));
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/ohttp-configs/signed/v2".to_string()]
        );
    }

    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn a_v2_client_needs_the_state_of_its_network() {
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let (_, v1_signer) = signed_envelope();
        let client = Client::checked(
            "https://relay.example/relay".into(),
            signed_at(
                "https://relay.example/ohttp-configs/signed".into(),
                v1_signer,
            ),
            tls::builder(),
        )
        .unwrap();
        assert!(matches!(
            client.with_envelope_v2(keys, v2_rollback(Network::Mainnet)),
            Err(Error::Setup { .. })
        ));
    }

    /// A storage that loads nothing and refuses every write.
    #[cfg(feature = "unstable-anti-rollback")]
    struct RefusingStorage;

    #[cfg(feature = "unstable-anti-rollback")]
    impl crate::RollbackStorage for RefusingStorage {
        fn load(&self) -> Result<Option<Vec<u8>>, crate::StorageError> {
            Ok(None)
        }
        fn compare_and_swap(
            &self,
            _: u64,
            _: &[u8],
        ) -> Result<crate::CasOutcome, crate::StorageError> {
            Err(crate::StorageError("disk full".into()))
        }
        fn confirm(&self, _: u64) -> Result<crate::CasOutcome, crate::StorageError> {
            Err(crate::StorageError("disk full".into()))
        }
    }

    /// When the anti-rollback state cannot be written, the envelope is not used: nothing is
    /// sealed or sent.
    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn a_v2_envelope_whose_state_cannot_be_stored_is_not_used() {
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let rollback = std::sync::Arc::new(crate::AntiRollback::new(
            Network::Testnet,
            crate::CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(RefusingStorage),
        ));
        let (client, seen, _) = v2_client(v2_envelope(&signer, 1), keys, rollback).await;
        let request = Request::new("GET", "backend.example", "/v1/info");
        assert!(matches!(
            client.send(&request, Duration::from_secs(20)).await,
            Err(Error::Rollback(crate::RollbackError::Storage(_)))
        ));
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/ohttp-configs/signed/v2".to_string()]
        );
    }

    /// The DNS source shares the verifier: its envelope is accepted into the same state and
    /// used for the next request (no HTTPS fetch then), and it cannot bypass the state.
    #[cfg(feature = "unstable-anti-rollback")]
    #[tokio::test]
    async fn the_dns_source_shares_the_verifier_and_the_state() {
        let signer = crate::envelope_v2::tests::TestSigner::new(7, 1);
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        let rollback = v2_rollback(Network::Testnet);
        let (client, seen, _) = v2_client(v2_envelope(&signer, 1), keys, rollback.clone()).await;
        // A key set HTTPS took, then the same from DNS, then a newer one.
        crate::EnvelopeV2Verifier::new(
            Network::Testnet,
            crate::envelope_v2::tests::keys_of(&[&signer]),
            rollback.clone(),
        )
        .unwrap()
        .accept(&v2_envelope(&signer, 1), unix_now())
        .unwrap();
        client
            .accept_envelope_v2_from_dns(&v2_envelope(&signer, 1))
            .unwrap();
        client
            .accept_envelope_v2_from_dns(&v2_envelope(&signer, 6))
            .unwrap();
        assert_eq!(rollback.state().unwrap().position(), Some((1, 6)));
        let request = Request::new("GET", "backend.example", "/v1/info");
        let Err(Error::Refused { status: 503 }) =
            client.send(&request, Duration::from_secs(20)).await
        else {
            panic!("the relay's refusal was not reported");
        };
        assert_eq!(*seen.lock().unwrap(), vec!["/relay".to_string()]);
        // An older key set from DNS is refused by the same state.
        assert!(matches!(
            client.accept_envelope_v2_from_dns(&v2_envelope(&signer, 2)),
            Err(Error::Rollback(crate::RollbackError::Rollback))
        ));
        // A version 1 client has no DNS version 2 entry.
        let (_, v1_signer) = signed_envelope();
        let v1 = Client::checked(
            "https://relay.example/relay".into(),
            signed_at(
                "https://relay.example/ohttp-configs/signed".into(),
                v1_signer,
            ),
            tls::builder(),
        )
        .unwrap();
        assert!(matches!(
            v1.accept_envelope_v2_from_dns(&v2_envelope(&signer, 7)),
            Err(Error::Setup { .. })
        ));
        // A version 2 source cannot be handed to a constructor, and a version 2 client cannot
        // be turned into one again (no way back to a version 1 source either).
        let source = client.keys.clone();
        assert!(matches!(
            Client::checked(
                "https://relay.example/relay".into(),
                source.clone(),
                tls::builder()
            ),
            Err(Error::Setup { .. })
        ));
        assert!(matches!(
            Client::assemble(
                "https://relay.example/relay".into(),
                source,
                tls::builder(),
                false
            ),
            Err(Error::Setup { .. })
        ));
        let keys = crate::envelope_v2::tests::keys_of(&[&signer]);
        assert!(matches!(
            client.with_envelope_v2(keys, rollback),
            Err(Error::Setup { .. })
        ));
    }
}
