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

//! The OHTTP configuration of each network, passed in by the application at runtime.
//!
//! The crate carries no endpoint, host name or key. An application that speaks OHTTP on a
//! network builds an [`OhttpConfig`] for it from [`OhttpConfigParams`] (gateway host, relay URL,
//! keys DNS name and signing key), then an [`OhttpNetworks`] holding the configuration of mainnet, testnet, both or neither,
//! and passes that to every function that needs one. A network without a configuration has
//! OHTTP off: [`OhttpNetworks::relay_for`] returns `None` for every host,
//! [`crate::NetworkRule::KnownHosts`] refuses them, and [`crate::verify_signed_config`] and the
//! DNS source refuse that network.
//!
//! Both constructors validate what they are given and fail with a [`ConfigError`] that names the
//! field and the rule, never the value. The `Debug` output of a configuration shows only which
//! fields are set, so a configuration can be logged without exposing it.

use std::fmt;

use ed25519_dalek::VerifyingKey;

use std::borrow::Cow;

use crate::relays::{parse_relay_list, Relay, RelayProbe, RelaySelector};
use crate::signed::Network;
use crate::suite::PqFloor;
use crate::weights::{relay_set_bytes, reweighted, RelayWeightsStatus, WeightsStore};

/// One value of an [`OhttpConfig`], as a [`ConfigError`] names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigField {
    /// [`OhttpConfig::gateway_host`].
    GatewayHost,
    /// [`OhttpConfig::relay_url`].
    RelayUrl,
    /// [`OhttpConfig::keys_dns_name`].
    KeysDnsName,
    /// [`OhttpConfig::signing_pubkey`].
    SigningPubkey,
}

impl ConfigField {
    /// Every field, in the order of [`OhttpConfigParams`]' fields.
    pub const ALL: [ConfigField; 4] = [
        ConfigField::GatewayHost,
        ConfigField::RelayUrl,
        ConfigField::KeysDnsName,
        ConfigField::SigningPubkey,
    ];

    /// The field's name: `gateway_host`, `relay_url`, `keys_dns_name` or `signing_pubkey`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConfigField::GatewayHost => "gateway_host",
            ConfigField::RelayUrl => "relay_url",
            ConfigField::KeysDnsName => "keys_dns_name",
            ConfigField::SigningPubkey => "signing_pubkey",
        }
    }
}

impl fmt::Display for ConfigField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why an OHTTP configuration was refused. Names the field and the rule, never the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A field is empty.
    #[error("OHTTP configuration: {field} is empty")]
    Empty {
        /// The empty field.
        field: ConfigField,
    },
    /// A field is set but does not have the form its rule requires.
    #[error("OHTTP configuration: {field} {rule}")]
    Invalid {
        /// The malformed field.
        field: ConfigField,
        /// The rule it breaks, for example `must be an https:// URL`.
        rule: &'static str,
    },
    /// Mainnet and testnet have the same value of a field (host names compared ignoring ASCII
    /// case, relay URLs by host, port and path, see [`OhttpNetworks::new`]).
    #[error("OHTTP configuration: mainnet and testnet must not share the {field}")]
    SharedAcrossNetworks {
        /// The shared field.
        field: ConfigField,
    },
    /// A network's relay weights key ([`OhttpConfig::with_relay_weights_key`]) is the other
    /// network's relay weights key or signing key: a relay weights key is one network's alone.
    /// When both networks' keys are crossed, mainnet is named.
    #[error("OHTTP configuration: the {} relay_weights_pubkey must not be a key of the other network", .network.as_str())]
    RelayWeightsKeyShared {
        /// The network whose relay weights key is refused.
        network: crate::Network,
    },
}

impl ConfigError {
    /// The field the error is about. [`ConfigError::RelayWeightsKeyShared`] concerns the relay
    /// weights key, which is no [`ConfigField`]: it gives [`ConfigField::SigningPubkey`], the key
    /// field closest to it; [`field_name`](Self::field_name) names it exactly.
    pub const fn field(&self) -> ConfigField {
        match *self {
            ConfigError::Empty { field }
            | ConfigError::Invalid { field, .. }
            | ConfigError::SharedAcrossNetworks { field } => field,
            ConfigError::RelayWeightsKeyShared { .. } => ConfigField::SigningPubkey,
        }
    }

    /// The name of the field the error is about, as the error message gives it:
    /// [`ConfigField::as_str`] of [`field`](Self::field), or `relay_weights_pubkey`.
    pub const fn field_name(&self) -> &'static str {
        match *self {
            ConfigError::RelayWeightsKeyShared { .. } => "relay_weights_pubkey",
            _ => self.field().as_str(),
        }
    }
}

/// The values of one network's OHTTP configuration, as the application has them, for
/// [`OhttpConfig::new`] to check. Named fields, so that two values of the same form (the gateway
/// host and the keys DNS name) cannot be swapped silently.
///
/// Its `Debug` output names the fields only, never their values.
#[derive(Clone, Copy)]
pub struct OhttpConfigParams<'a> {
    /// The gateway's host name, which is also the inner `:authority` of light client server
    /// requests; a lower-case bare DNS host name (no scheme, port, path or trailing dot).
    pub gateway_host: &'a str,
    /// The URL sealed requests are posted to; `https://`, a host (DNS name or IP address) other
    /// than a gateway host (both compared as the URL parser reads them, so a gateway host
    /// written as a numeric IPv4 alias is the address it names, and an IPv6 literal that embeds
    /// an IPv4 address, `::ffff:a.b.c.d`, `::a.b.c.d` (only when `a` and `b` are not both
    /// zero: `::` to `::ffff` are plain IPv6 addresses) or `64:ff9b::a.b.c.d`, is on that
    /// address), an optional numeric port and an optional path; ASCII, without userinfo, query,
    /// fragment, backslash, whitespace, control characters, encoded `/` or `\` and empty path
    /// segments. Kept in its canonical form ([`OhttpConfig::relay_url`]), one trailing `/`
    /// removed.
    ///
    /// Or several relays: relay URLs under the rules above separated by `,`, each one after the
    /// first starting `https://` (a value is read as a list only where a `,` is followed by
    /// `https://`: any other `,` stays part of a URL's path, as before; an entry other than the last
    /// must not end with `,`), at most 8, no relay twice. Each request then goes to one of them at random, each relay getting an equal
    /// share, and to another while one fails (see [`crate::RelaySelector`]). The order is
    /// significant: the first relay is the network's relay as [`OhttpConfig::relay_url`] gives
    /// it (the signed key configuration is fetched through it first), relays fail over in list
    /// order, and [`OhttpConfig::relays`] keeps it, so that a relay can be referred
    /// to by its position. A client that splits its requests asks
    /// [`OhttpConfig::choose_relay`] for each one.
    pub relay_url: &'a str,
    /// The DNS TXT name of the gateway's signed key configuration, the last-resort source of
    /// it; a lower-case bare DNS host name.
    pub keys_dns_name: &'a str,
    /// The gateway's key-configuration signing key, raw Ed25519 as 64 hex digits (either case).
    pub signing_pubkey: &'a str,
}

impl fmt::Debug for OhttpConfigParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let values = [
            self.gateway_host,
            self.relay_url,
            self.keys_dns_name,
            self.signing_pubkey,
        ];
        let mut s = f.debug_struct("OhttpConfigParams");
        for (field, value) in ConfigField::ALL.into_iter().zip(values) {
            let shown: &dyn fmt::Debug = if value.is_empty() { &Unset } else { &Set };
            s.field(field.as_str(), shown);
        }
        s.finish()
    }
}

/// The OHTTP configuration of one network.
///
/// Built by [`OhttpConfig::new`], which validates every value; once built it is complete and
/// well-formed. Its `Debug` output names the fields only, never their values.
#[derive(Clone, PartialEq, Eq)]
pub struct OhttpConfig {
    gateway_host: String,
    /// The relays, in the order the configuration lists them; never empty.
    relays: Vec<Relay>,
    keys_dns_name: String,
    signing_pubkey: VerifyingKey,
    /// The gateway host as the URL parser reads it, for comparisons with relay hosts.
    gateway_key: String,
    /// The key relay weights blocks are signed with, if the application configures one.
    relay_weights_key: Option<VerifyingKey>,
    /// The fingerprint of the relay list ([`crate::relay_set`]).
    relay_set: [u8; 8],
    /// The post-quantum floor ([`OhttpConfig::with_pq_floor`]).
    pq_floor: PqFloor,
    /// The post-quantum relay weights key, if the application configures one
    /// ([`OhttpConfig::with_relay_weights_pq_key`]).
    #[cfg(feature = "unstable-relay-weights-v2")]
    relay_weights_pq: Option<std::sync::Arc<crate::weights_v2::RelayWeightsPqKey>>,
    /// The version 2 fingerprint of the relay list ([`crate::relay_set_v2`]).
    #[cfg(feature = "unstable-relay-weights-v2")]
    relay_set_v2: [u8; 32],
}

/// Why a relay weights key was refused ([`OhttpConfig::with_relay_weights_key`]). Names no
/// value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RelayWeightsKeyError {
    /// Not a raw Ed25519 public key as 64 hex digits, the canonical encoding of a point in the
    /// prime-order subgroup.
    #[error("OHTTP configuration: relay_weights_pubkey {0}")]
    Invalid(&'static str),
    /// The key-configuration signing key: the two keys must differ.
    #[error("OHTTP configuration: relay_weights_pubkey must not be the signing_pubkey")]
    SameAsSigningKey,
    /// Not a raw ML-DSA-87 public key as 5,184 hex digits, or a generation of 0
    /// ([`OhttpConfig::with_relay_weights_pq_key`]).
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[error("OHTTP configuration: relay_weights_pubkey_pq {0}")]
    InvalidPq(&'static str),
}

impl OhttpConfig {
    /// A network's configuration from `params`, each value checked as its field of
    /// [`OhttpConfigParams`] describes.
    ///
    /// Fails on the first empty or malformed value, in field order. Values are taken as given:
    /// surrounding whitespace is an error, not trimmed. The values are copied, the relay URL in
    /// its canonical form; `params` is not kept.
    pub fn new(params: OhttpConfigParams<'_>) -> Result<Self, ConfigError> {
        let OhttpConfigParams {
            gateway_host,
            relay_url,
            keys_dns_name,
            signing_pubkey,
        } = params;
        let values = [gateway_host, relay_url, keys_dns_name, signing_pubkey];
        for (field, value) in ConfigField::ALL.into_iter().zip(values) {
            if value.is_empty() {
                return Err(ConfigError::Empty { field });
            }
        }
        let invalid = |field| move |rule| ConfigError::Invalid { field, rule };
        check_host_name(gateway_host).map_err(invalid(ConfigField::GatewayHost))?;
        let relays = parse_relay_list(relay_url).map_err(invalid(ConfigField::RelayUrl))?;
        // A relay on the gateway's own host would hand the gateway the client's address. Both
        // sides in the URL parser's form, so that a gateway host written as a numeric IPv4
        // alias (`0xc0000201`, `0300.0.2.1`, `192.0.513`) matches a relay on that address, and
        // an IPv6 literal that embeds an IPv4 address matches a gateway on that address.
        let gateway_key = host_key(gateway_host);
        if relays.iter().any(|r| r.target.on_host(&gateway_key)) {
            return Err(invalid(ConfigField::RelayUrl)(RELAY_ON_GATEWAY_HOST));
        }
        check_host_name(keys_dns_name).map_err(invalid(ConfigField::KeysDnsName))?;
        let signing_pubkey =
            parse_signing_pubkey(signing_pubkey).map_err(invalid(ConfigField::SigningPubkey))?;
        let relay_set = relay_set_bytes(relays.iter().map(Relay::url));
        #[cfg(feature = "unstable-relay-weights-v2")]
        // At most MAX_RELAYS (8) relays of bounded URLs: always a list the format names.
        let relay_set_v2 = crate::weights_v2::relay_set_v2(relays.iter().map(Relay::url)).ok_or(
            ConfigError::Invalid {
                field: ConfigField::RelayUrl,
                rule: "must be a list the relay weights format can name",
            },
        )?;
        Ok(OhttpConfig {
            gateway_host: gateway_host.to_owned(),
            relays,
            keys_dns_name: keys_dns_name.to_owned(),
            signing_pubkey,
            gateway_key,
            relay_weights_key: None,
            relay_set,
            pq_floor: PqFloor::None,
            #[cfg(feature = "unstable-relay-weights-v2")]
            relay_weights_pq: None,
            #[cfg(feature = "unstable-relay-weights-v2")]
            relay_set_v2,
        })
    }

    /// This configuration with the key relay weights blocks are signed with: raw Ed25519 as 64
    /// hex digits (either case), distinct from the key-configuration signing key. An empty
    /// value means no key (it clears one set before). A key is one network's alone:
    /// [`OhttpNetworks::new`] refuses a weights key that is the other network's weights or
    /// signing key ([`ConfigError::RelayWeightsKeyShared`], naming `relay_weights_pubkey`).
    ///
    /// With a key, the relay weights block that a checked envelope carries
    /// ([`crate::verify_signed_config`], and the envelopes `Client::for_network`
    /// fetches) is checked against it, and a valid one sets the shares of the relays for its
    /// validity ([`relay_weights`](Self::relay_weights)). Without one, every relay of the list
    /// gets an equal share, and no block is ever read.
    pub fn with_relay_weights_key(mut self, key: &str) -> Result<Self, RelayWeightsKeyError> {
        if key.is_empty() {
            self.relay_weights_key = None;
            return Ok(self);
        }
        let key = parse_signing_pubkey(key).map_err(RelayWeightsKeyError::Invalid)?;
        if key == self.signing_pubkey {
            return Err(RelayWeightsKeyError::SameAsSigningKey);
        }
        self.relay_weights_key = Some(key);
        Ok(self)
    }

    /// The relay weights key, if one is configured.
    pub fn relay_weights_key(&self) -> Option<&VerifyingKey> {
        self.relay_weights_key.as_ref()
    }

    /// This configuration with the post-quantum half of its relay weights keys: the raw
    /// ML-DSA-87 public key as 5,184 hex digits (either case), of the key pair generation
    /// `generation` (from 1). An empty value means none (it clears one set before).
    ///
    /// With it, and with the Ed25519 relay weights key
    /// ([`with_relay_weights_key`](Self::with_relay_weights_key)), the shares come from version
    /// 2 relay weights objects only ([`take_relay_weights_v2`](Self::take_relay_weights_v2)):
    /// both signatures must check out, and a version 1 block is never taken (it cannot carry
    /// the exclusions of version 2, so it never replaces an object held). Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn with_relay_weights_pq_key(
        mut self,
        generation: u64,
        key: &str,
    ) -> Result<Self, RelayWeightsKeyError> {
        if key.is_empty() {
            self.relay_weights_pq = None;
            return Ok(self);
        }
        if self.relay_weights_key.is_none() {
            return Err(RelayWeightsKeyError::InvalidPq(
                "needs the Ed25519 relay weights key first (with_relay_weights_key)",
            ));
        }
        let key = crate::weights_v2::RelayWeightsPqKey::new(generation, key)
            .map_err(RelayWeightsKeyError::InvalidPq)?;
        self.relay_weights_pq = Some(std::sync::Arc::new(key));
        Ok(self)
    }

    /// The post-quantum relay weights key, if one is configured.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn relay_weights_pq_key(&self) -> Option<&crate::weights_v2::RelayWeightsPqKey> {
        self.relay_weights_pq.as_deref()
    }

    /// Loads the relay weights state of `network` from `storage` (`docs/relay-weights.md`,
    /// "State"): once at startup, before the first request, for a configuration with a
    /// post-quantum relay weights key; one storage per network, one writer per storage. The
    /// stored object is checked again (both signatures, network, generation, relay list) and
    /// applies while it is valid; an expired one sets the rollback floor only. Nothing here
    /// fails closed: an unreadable storage or a record that does not check out is reported
    /// ([`crate::RelayWeightsV2Event`]) and ignored, a record of another key generation or relay
    /// list (another release) is ignored. Without a load, objects work from memory only (reported
    /// once). Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn load_relay_weights_v2(
        &self,
        network: crate::Network,
        storage: std::sync::Arc<dyn crate::RelayWeightsStorage>,
    ) -> Result<crate::RelayWeightsV2Loaded, crate::RelayWeightsV2Refused> {
        let keys = self
            .relay_weights_v2_keys(network)
            .ok_or(crate::RelayWeightsV2Refused::NoKey)?;
        crate::weights_v2_state::V2Store::global().load(&keys, storage, crate::weights::unix_now())
    }

    /// Forgets the relay weights state of `network` (the object held and the rollback floor)
    /// and clears its storage: the application's shares apply until a new object is taken.
    /// For an application that has to recover from a broken state on purpose. Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn reset_relay_weights_v2(
        &self,
        network: crate::Network,
    ) -> Result<(), crate::StorageError> {
        match self.relay_weights_v2_keys(network) {
            Some(keys) => crate::weights_v2_state::V2Store::global().reset(&keys.at),
            None => Ok(()),
        }
    }

    /// Checks the version 2 relay weights object `object` of `network` from an envelope
    /// (`docs/relay-weights.md`, "Version 2") against this configuration's relay weights keys
    /// and relays, and takes it when it is valid now and above the rollback floor (key
    /// generation, then `seq`; the same object again changes nothing). It applies at once, while
    /// it is valid: its shares, and no request to a relay it excludes; then it is kept in the
    /// storage of [`load_relay_weights_v2`](Self::load_relay_weights_v2) (a failed write is
    /// reported, the object still applies). Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn take_relay_weights_v2(
        &self,
        network: crate::Network,
        object: &[u8],
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        self.take_relay_weights_v2_for(network, object, crate::weights::unix_now())
    }

    /// [`take_relay_weights_v2`](Self::take_relay_weights_v2) at `now` (Unix seconds).
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn take_relay_weights_v2_for(
        &self,
        network: crate::Network,
        object: &[u8],
        now: u64,
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        let keys = self
            .relay_weights_v2_keys(network)
            .ok_or(crate::RelayWeightsV2Refused::NoKey)?;
        crate::weights_v2_state::V2Store::global().take(
            &keys,
            object,
            now,
            crate::weights_v2_state::Offer::Envelope,
        )
    }

    /// An object shipped with the application (the newest at build time), taken after
    /// [`load_relay_weights_v2`](Self::load_relay_weights_v2) and before the first request: it
    /// applies while it is valid; an expired one only raises the rollback floor (never its
    /// exclusions). `Rollback` means the state already holds a newer object: ignore it.
    /// Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn seed_relay_weights_v2(
        &self,
        network: crate::Network,
        object: &[u8],
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        self.seed_relay_weights_v2_for(network, object, crate::weights::unix_now())
    }

    /// [`seed_relay_weights_v2`](Self::seed_relay_weights_v2) at `now` (Unix seconds).
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn seed_relay_weights_v2_for(
        &self,
        network: crate::Network,
        object: &[u8],
        now: u64,
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        let keys = self
            .relay_weights_v2_keys(network)
            .ok_or(crate::RelayWeightsV2Refused::NoKey)?;
        crate::weights_v2_state::V2Store::global().take(
            &keys,
            object,
            now,
            crate::weights_v2_state::Offer::Bundled,
        )
    }

    /// The version 2 object the envelope `envelope` (version 1, already checked) carries in its
    /// field `relay_weights_v2` (standard base64 of the object), taken as by
    /// [`take_relay_weights_v2`](Self::take_relay_weights_v2). Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn take_relay_weights_v2_from_envelope(
        &self,
        network: crate::Network,
        envelope: &[u8],
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        let object = crate::weights_v2::object_of_envelope(envelope)?;
        self.take_relay_weights_v2(network, &object)
    }

    /// The version 2 object the version 2 envelope `envelope` carries (policy version 2,
    /// [`crate::AcceptedEnvelopeV2::relay_weights_object`]), taken as by
    /// [`take_relay_weights_v2`](Self::take_relay_weights_v2): checked on its own (both of its
    /// signatures with this configuration's relay weights keys, network, relay list, validity
    /// now, rollback floor), so the envelope having been accepted vouches for nothing in it.
    /// `Absent` when the envelope carries none (policy version 1). Whatever the outcome, the
    /// envelope's configurations stand. Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn take_relay_weights_v2_from_envelope_v2(
        &self,
        network: crate::Network,
        envelope: &crate::AcceptedEnvelopeV2,
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        self.take_relay_weights_v2_from_envelope_v2_for(
            network,
            envelope,
            crate::weights::unix_now(),
        )
    }

    /// [`take_relay_weights_v2_from_envelope_v2`](Self::take_relay_weights_v2_from_envelope_v2)
    /// at `now` (Unix seconds).
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn take_relay_weights_v2_from_envelope_v2_for(
        &self,
        network: crate::Network,
        envelope: &crate::AcceptedEnvelopeV2,
        now: u64,
    ) -> Result<crate::RelayWeights, crate::RelayWeightsV2Refused> {
        let object = envelope
            .relay_weights_object()
            .ok_or(crate::RelayWeightsV2Refused::Absent)?;
        self.take_relay_weights_v2_for(network, object, now)
    }

    /// What the version 2 state of this configuration checks objects against.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub(crate) fn relay_weights_v2_keys(
        &self,
        network: crate::Network,
    ) -> Option<crate::weights_v2_state::Keys<'_>> {
        Some(crate::weights_v2_state::Keys {
            at: self.relay_weights_held_key()?,
            network,
            ed: self.relay_weights_key.as_ref()?,
            pq: self.relay_weights_pq.as_deref()?,
            urls: self.relays.iter().map(Relay::url).collect(),
        })
    }

    /// Whether the newest version 2 object is missing, or within the last quarter of its
    /// validity: a key fetch then looks for a new one beyond the source that gave the keys.
    #[cfg(feature = "unstable-relay-weights-v2")]
    #[cfg_attr(not(feature = "client"), allow(dead_code))]
    pub(crate) fn relay_weights_v2_due(&self, now: u64) -> bool {
        let Some(at) = self.relay_weights_held_key() else {
            return false;
        };
        match crate::weights_v2_state::V2Store::global().newest(&at) {
            None => true,
            Some(held) => {
                let span = held.not_after().saturating_sub(held.not_before());
                now >= held.not_after().saturating_sub(span / 4)
            }
        }
    }

    /// The relays excluded now, in list order. For a diagnostics screen. Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn excluded_relays(&self) -> Vec<bool> {
        self.excluded_relays_at(crate::weights::unix_now())
    }

    /// [`excluded_relays`](Self::excluded_relays) at `now` (Unix seconds).
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn excluded_relays_at(&self, now: u64) -> Vec<bool> {
        self.weighted_relays_at(now)
            .iter()
            .map(Relay::excluded)
            .collect()
    }

    /// A number that moves on whenever the relay weights state of any configuration of the
    /// process changes. Read it before choosing; an integration that keeps a choice checks it
    /// again with [`relay_permitted`](Self::relay_permitted) (or
    /// [`source_permitted`](Self::source_permitted)) when the epoch moved, immediately before it
    /// connects. Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn relay_policy_epoch(&self) -> u64 {
        crate::weights_v2_state::V2Store::global().epoch()
    }

    /// Whether a request may go to the relay `relay_url` now: one of this configuration's
    /// relays (any spelling of it) and not excluded. Check it immediately before connecting and
    /// before every retry or move to another relay; bytes already sent are out of its reach.
    /// Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn relay_permitted(&self, relay_url: &str) -> bool {
        let Ok(target) = parse_relay_url(relay_url) else {
            return false;
        };
        self.weighted_relays()
            .iter()
            .any(|r| r.target.same_relay(&target) && !r.excluded())
    }

    /// The signed envelope sources under `rule`, in the order to try them, for an integration
    /// that fetches the envelope itself (`INTEGRATION.md`, section 2): one per envelope URL,
    /// each with the relays it goes through (relays that give the same URL share one source);
    /// none that goes through an excluded relay; the first one drawn at random among the
    /// relays above 0, those of weight 0 last while an object sets shares. Check each again with
    /// [`source_permitted`](Self::source_permitted) immediately before fetching it. Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn signed_config_sources(
        &self,
        rule: crate::SignedConfigUrlRule,
    ) -> Result<Vec<SignedConfigSource>, crate::Error> {
        let sources = self.envelope_sources(rule)?;
        Ok(self
            .order_key_sources(sources, crate::relays::source_draw())
            .into_iter()
            .map(|(url, relays)| SignedConfigSource {
                url,
                relay_urls: relays
                    .iter()
                    .map(|&i| self.relays[i].url().to_owned())
                    .collect(),
            })
            .collect())
    }

    /// The envelope URLs of the relays under `rule`, one per URL with the relays that give it,
    /// in list order; with a post-quantum relay weights key, refused (`Error::Setup`,
    /// [`SHARED_ENVELOPE_URL_RULE`]) when every relay gives one and the same URL (two relays or
    /// more): excluding any of them would leave no envelope source for the object that lifts the
    /// exclusion. The one place this is checked (`Client::for_network` and
    /// [`signed_config_sources`](Self::signed_config_sources)).
    #[cfg_attr(
        not(any(feature = "client", feature = "unstable-relay-weights-v2")),
        allow(dead_code)
    )]
    pub(crate) fn envelope_sources(
        &self,
        rule: crate::SignedConfigUrlRule,
    ) -> Result<Vec<(String, Vec<usize>)>, crate::Error> {
        let mut sources: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, relay) in self.relays.iter().enumerate() {
            let url = crate::signed_config_url(relay.url(), rule)?;
            match sources.iter_mut().find(|(u, _)| *u == url) {
                Some((_, relays)) => relays.push(i),
                None => sources.push((url, vec![i])),
            }
        }
        #[cfg(feature = "unstable-relay-weights-v2")]
        if self.relay_weights_pq.is_some() && sources.len() == 1 && sources[0].1.len() > 1 {
            return Err(crate::Error::Setup {
                what: "relay list",
                rule: SHARED_ENVELOPE_URL_RULE,
            });
        }
        Ok(sources)
    }

    /// Whether the envelope source `source` may be fetched now: every relay it goes through is
    /// one of this configuration's and not excluded, read from one snapshot of the policy.
    /// Unstable.
    #[cfg(feature = "unstable-relay-weights-v2")]
    pub fn source_permitted(&self, source: &SignedConfigSource) -> bool {
        let snapshot = self.weighted_relays();
        !source.relay_urls.is_empty()
            && source.relay_urls.iter().all(|url| {
                parse_relay_url(url).is_ok_and(|target| {
                    snapshot
                        .iter()
                        .any(|r| r.target.same_relay(&target) && !r.excluded())
                })
            })
    }

    /// `sources` (each with the relays it goes through; none: a direct URL) in the order to
    /// try them, from one snapshot of the relay policy: those through an excluded relay left
    /// out; the first drawn (`draw`) among the sources whose relays are above 0; those of
    /// weight 0 last while a block or object sets shares; list order otherwise.
    #[cfg_attr(
        not(any(feature = "client", feature = "unstable-relay-weights-v2")),
        allow(dead_code)
    )]
    pub(crate) fn order_key_sources<T>(
        &self,
        mut sources: Vec<(T, Vec<usize>)>,
        draw: u64,
    ) -> Vec<(T, Vec<usize>)> {
        let now = crate::weights::unix_now();
        let snapshot = self.weighted_relays_at(now);
        let shares_set = matches!(self.relay_weights_at(now), RelayWeightsStatus::Block(_));
        let excluded = |i: &usize| snapshot.get(*i).is_none_or(|r| r.excluded());
        sources.retain(|(_, relays)| !relays.iter().any(excluded));
        let zero = |relays: &[usize]| {
            !relays.is_empty() && relays.iter().all(|&i| snapshot[i].weight() == 0)
        };
        if shares_set {
            // Stable: list order among the sources above 0, and among those of 0.
            sources.sort_by_key(|(_, relays)| zero(relays));
        }
        // The first source drawn among those above 0 (rotated to the front, the rest in order),
        // so that no one relay serves every first fetch.
        let above = sources
            .iter()
            .take_while(|(_, relays)| !(shares_set && zero(relays)))
            .count();
        if above > 1 {
            let first = (draw % above as u64) as usize;
            sources[..above].rotate_left(first);
        }
        sources
    }

    /// Where the block or object of this configuration is held: by the Ed25519 weights key and
    /// the relay list (version 1), or, with a post-quantum key, by the key pair, its generation
    /// and the version 2 relay list fingerprint. `None` without a weights key.
    pub(crate) fn relay_weights_held_key(&self) -> Option<crate::weights::HeldKey> {
        let ed = self.relay_weights_key.as_ref()?;
        #[cfg(feature = "unstable-relay-weights-v2")]
        if let Some(pq) = self.relay_weights_pq.as_deref() {
            use sha2::Digest as _;
            let mut hasher = sha2::Sha256::new();
            hasher.update(ed.as_bytes());
            hasher.update(pq.key_id_bytes());
            hasher.update(pq.generation().to_be_bytes());
            return Some(crate::weights::HeldKey::V2(
                hasher.finalize().into(),
                self.relay_set_v2,
            ));
        }
        Some(crate::weights::HeldKey::V1(ed.to_bytes(), self.relay_set))
    }

    /// This configuration with the post-quantum floor `floor`: the lowest suite level a key
    /// document must offer for a client of this network to seal to it ([`PqFloor`]). With
    /// [`PqFloor::Pq1`] a verified key document without a hybrid configuration is a failed
    /// source, so OHTTP is unavailable rather than classic (it never falls back to the
    /// classic suite, and never to anything outside OHTTP). Default [`PqFloor::None`], today's
    /// behaviour: the strongest suite offered is still preferred.
    ///
    /// The value belongs to the application's configuration of the release; it is never read
    /// from the network.
    pub fn with_pq_floor(mut self, floor: PqFloor) -> Self {
        self.pq_floor = floor;
        self
    }

    /// The post-quantum floor ([`OhttpConfig::with_pq_floor`]).
    pub fn pq_floor(&self) -> PqFloor {
        self.pq_floor
    }

    /// The fingerprint of the relay list as a relay weights block names it ([`crate::relay_set`]
    /// of [`relays`](Self::relays)' URLs): 16 lower-case hex digits.
    pub fn relay_set(&self) -> String {
        hex::encode(self.relay_set)
    }

    pub(crate) fn relay_set_bytes(&self) -> [u8; 8] {
        self.relay_set
    }

    /// The shares the relays get now: the block held for this configuration, while it is
    /// valid, or the application's own (equal) shares. For a diagnostics screen, which shows
    /// the block id ([`crate::RelayWeights::id`]) or "app defaults".
    pub fn relay_weights(&self) -> RelayWeightsStatus {
        self.relay_weights_at(crate::weights::unix_now())
    }

    /// [`relay_weights`](Self::relay_weights) at `now` (Unix seconds).
    pub fn relay_weights_at(&self, now: u64) -> RelayWeightsStatus {
        match self.held_block(now) {
            Some(block) => RelayWeightsStatus::Block(block),
            None => RelayWeightsStatus::AppDefaults,
        }
    }

    fn held_block(&self, now: u64) -> Option<crate::RelayWeights> {
        #[cfg(feature = "unstable-relay-weights-v2")]
        if self.relay_weights_pq.is_some() {
            let at = self.relay_weights_held_key()?;
            return crate::weights_v2_state::V2Store::global().in_force(&at, now);
        }
        WeightsStore::global().active_at(self.relay_weights_held_key()?, now)
    }

    /// The relays with the shares and exclusions in force at `now`: those of the block or
    /// object in force (valid now), else the configuration's own, every relay included.
    pub(crate) fn weighted_relays_at(&self, now: u64) -> Cow<'_, [Relay]> {
        match self.held_block(now) {
            Some(block) => Cow::Owned(reweighted(&self.relays, &block)),
            None => Cow::Borrowed(&self.relays),
        }
    }

    /// [`weighted_relays_at`](Self::weighted_relays_at) now.
    pub(crate) fn weighted_relays(&self) -> Cow<'_, [Relay]> {
        #[cfg(feature = "unstable-relay-weights-v2")]
        let keyed = self.relay_weights_key.is_some() || self.relay_weights_pq.is_some();
        #[cfg(not(feature = "unstable-relay-weights-v2"))]
        let keyed = self.relay_weights_key.is_some();
        if !keyed {
            return Cow::Borrowed(&self.relays);
        }
        self.weighted_relays_at(crate::weights::unix_now())
    }

    /// The gateway host name.
    pub fn gateway_host(&self) -> &str {
        &self.gateway_host
    }

    /// The relay URL, canonical: as given, but for a host in lower case and an IP address in its
    /// standard form, no `:443`, dot segments resolved, percent-encoding normalized and no
    /// trailing `/` (see [`OhttpConfigParams::relay_url`]).
    ///
    /// With a relay list, the first relay listed: the one the signed key configuration is
    /// fetched through first ([`crate::signed_config_url`]). Always the same value, so it can key
    /// caches; the relay a request is posted to is [`choose_relay`](Self::choose_relay)'s. It
    /// may be an excluded relay (relay weights version 2): an integration that fetches the
    /// envelope itself takes the URLs from `signed_config_sources` then, never from this.
    pub fn relay_url(&self) -> &str {
        self.relays[0].url()
    }

    /// The relay to post the next request to. With one relay, always
    /// [`relay_url`](Self::relay_url). With a list, a fresh random choice on every call (each
    /// relay an equal share, or the shares of a valid relay weights block held for this
    /// configuration, see [`with_relay_weights_key`](Self::with_relay_weights_key); a relay of
    /// share 0 is never drawn, only taken over to while the others are out), passed on
    /// down the failover order while the relay drawn is held out after a failure or paused by a
    /// `Retry-After` ([`crate::RelaySelector::global`]). Call it for each request, and report
    /// the outcome with [`crate::RelaySelector::note_failure`] /
    /// [`crate::RelaySelector::note_success`].
    ///
    /// This choice may make the request a relay's probe after its hold without saying so:
    /// its reports, without a [`RelayProbe`], count as they did in 2.3.0, so a late one may end
    /// a newer probe, and a refusal cannot end the probe (it lasts its
    /// [`crate::RELAY_PROBE_WINDOW`]). Prefer [`choose_relay_where`](Self::choose_relay_where)
    /// (`|_| true` with no criterion) and report with its [`RelayProbe`].
    ///
    /// Never an excluded relay (relay weights version 2: a valid object always leaves a relay
    /// above 0).
    pub fn choose_relay(&self) -> &str {
        let relays = self.weighted_relays();
        let i = RelaySelector::global()
            .choose(&relays)
            .or_else(|| relays.iter().position(|r| !r.excluded()))
            .unwrap_or(0);
        self.relays[i].url()
    }

    /// [`choose_relay`](Self::choose_relay), passing over a relay for which `eligible` is false
    /// as if it were paused: one the caller cannot send to (a pause of its own, kept per
    /// transport, that the selector does not see). Such a relay is never let through as the
    /// probe after its hold, so a choice the caller then cannot use spends no probe, and never
    /// returned. `eligible` is asked once per relay, before the choice. `None` when no eligible
    /// relay can take the request (none is eligible, or every eligible one is paused by a
    /// `Retry-After`, has its probe out or is excluded by the relay weights in force): fail the
    /// request locally, nothing sent. A pause is final here, a hold is advice (a held relay is
    /// still returned when no other is free). A relay passed over fails nothing, so it takes no
    /// part in its list's outage; a hold it had from an outage of the whole list is still
    /// cleared by a success of another. A network of one relay gets it whenever it is eligible
    /// and not paused (with no other relay to take its share it is never held out), with
    /// [`RelayProbe::NONE`].
    ///
    /// With the relay, the [`RelayProbe`] the choice let through, if it made the request the
    /// relay's probe after a hold: keep it with the request and pass it back with its report
    /// ([`crate::RelaySelector::note_failure_of_probe`],
    /// [`crate::RelaySelector::note_success_of_probe`], [`crate::RelaySelector::note_answered_of`]),
    /// so that a request sent late never ends a newer probe.
    pub fn choose_relay_where(
        &self,
        eligible: impl Fn(&str) -> bool,
    ) -> Option<(&str, RelayProbe)> {
        RelaySelector::global()
            .choose_where(&self.weighted_relays(), &eligible)
            .map(|(i, probe)| (self.relays[i].url(), probe))
    }

    /// Gives the relays these shares instead of equal ones, for the tests of `Client`.
    #[cfg(all(test, feature = "client"))]
    pub(crate) fn set_shares_for_test(&mut self, shares: &[u32]) {
        self.relays = self
            .relays
            .iter()
            .zip(shares)
            .map(|(relay, &share)| crate::relays::Relay::weighted(relay.target.clone(), share))
            .collect();
    }

    /// The relays, in the order the configuration lists them.
    pub fn relays(&self) -> &[Relay] {
        &self.relays
    }

    /// The DNS TXT name of the signed key configuration.
    pub fn keys_dns_name(&self) -> &str {
        &self.keys_dns_name
    }

    /// The key-configuration signing key.
    pub fn signing_pubkey(&self) -> &VerifyingKey {
        &self.signing_pubkey
    }
}

impl fmt::Debug for OhttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every field of a built configuration is set; the values are never printed.
        let mut s = f.debug_struct("OhttpConfig");
        for field in ConfigField::ALL {
            s.field(field.as_str(), &Set);
        }
        // Named only when set, so that the output of a configuration without one is as before.
        if self.relay_weights_key.is_some() {
            s.field("relay_weights_pubkey", &Set);
        }
        // A floor is not secret; shown only when not the default, as above.
        if self.pq_floor != PqFloor::None {
            s.field("pq_floor", &self.pq_floor);
        }
        s.finish()
    }
}

/// Stands in for a set value in `Debug` output.
struct Set;

impl fmt::Debug for Set {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<set>")
    }
}

/// Stands in for an empty value in `Debug` output.
struct Unset;

impl fmt::Debug for Unset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<empty>")
    }
}

/// The OHTTP configuration of both networks; a network without one has OHTTP off.
///
/// [`OhttpNetworks::default`] has both networks off. Its `Debug` output shows which networks
/// are configured, never a value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OhttpNetworks {
    mainnet: Option<OhttpConfig>,
    testnet: Option<OhttpConfig>,
}

impl OhttpNetworks {
    /// The configuration of mainnet and testnet, `None` for a network with OHTTP off.
    ///
    /// When both are given they must not share a value: not the gateway host, the relay URL
    /// (the same host, port and path: the host and the path compared ignoring ASCII case, an IPv6
    /// literal in any of its spellings, an IPv6 literal that embeds an IPv4 address the same as
    /// that address, no port the same as port 443), the keys DNS name
    /// (ignoring ASCII case), nor the signing key. The error names the first shared field. Nor
    /// may one network's relay be on the other's gateway host
    /// ([`ConfigError::Invalid`] for [`ConfigField::RelayUrl`]). Gateway hosts are compared,
    /// with each other and with relay hosts, in the form the URL parser reads them in: a gateway
    /// host that is a numeric IPv4 alias (`0xc0000201`, `0300.0.2.1`, `192.0.513`) is the
    /// address it names, and a relay on an IPv6 literal that embeds an IPv4 address
    /// (`::ffff:a.b.c.d`, `64:ff9b::a.b.c.d`, or `::a.b.c.d` when `a` and `b` are not both
    /// zero, so not `::` to `::ffff`) is on that address.
    pub fn new(
        mainnet: Option<OhttpConfig>,
        testnet: Option<OhttpConfig>,
    ) -> Result<Self, ConfigError> {
        if let (Some(main), Some(test)) = (&mainnet, &testnet) {
            let on = |config: &OhttpConfig, gateway_key: &str| {
                config.relays.iter().any(|r| r.target.on_host(gateway_key))
            };
            if on(main, &test.gateway_key) || on(test, &main.gateway_key) {
                return Err(ConfigError::Invalid {
                    field: ConfigField::RelayUrl,
                    rule: RELAY_ON_GATEWAY_HOST,
                });
            }
            let shared = [
                (
                    ConfigField::GatewayHost,
                    main.gateway_key.eq_ignore_ascii_case(&test.gateway_key),
                ),
                (
                    ConfigField::RelayUrl,
                    main.relays
                        .iter()
                        .any(|m| test.relays.iter().any(|t| m.target.same_relay(&t.target))),
                ),
                (
                    ConfigField::KeysDnsName,
                    main.keys_dns_name.eq_ignore_ascii_case(&test.keys_dns_name),
                ),
                (
                    ConfigField::SigningPubkey,
                    main.signing_pubkey == test.signing_pubkey,
                ),
            ];
            if let Some(&(field, _)) = shared.iter().find(|&&(_, same)| same) {
                return Err(ConfigError::SharedAcrossNetworks { field });
            }
            // A relay weights key is one network's alone: neither the other network's weights
            // key nor its signing key.
            let crossed = |config: &OhttpConfig, other: &OhttpConfig| {
                config.relay_weights_key.is_some_and(|key| {
                    Some(key) == other.relay_weights_key || key == other.signing_pubkey
                })
            };
            for (network, config, other) in [
                (crate::Network::Mainnet, main, test),
                (crate::Network::Testnet, test, main),
            ] {
                #[cfg(feature = "unstable-relay-weights-v2")]
                let crossed = |config: &OhttpConfig, other: &OhttpConfig| {
                    crossed(config, other)
                        || config.relay_weights_pq_key().is_some_and(|pq| {
                            other
                                .relay_weights_pq_key()
                                .is_some_and(|o| o.key_id_bytes() == pq.key_id_bytes())
                        })
                };
                if crossed(config, other) {
                    return Err(ConfigError::RelayWeightsKeyShared { network });
                }
            }
        }
        Ok(OhttpNetworks { mainnet, testnet })
    }

    /// The configuration of `network`, `None` when OHTTP is off for it.
    pub fn get(&self, network: Network) -> Option<&OhttpConfig> {
        match network {
            Network::Mainnet => self.mainnet.as_ref(),
            Network::Testnet => self.testnet.as_ref(),
        }
    }

    /// The network whose gateway host is exactly `gateway_host` (no case folding, no prefix or
    /// suffix matching), if one is configured.
    pub fn network_of_host(&self, gateway_host: &str) -> Option<Network> {
        [Network::Mainnet, Network::Testnet]
            .into_iter()
            .find(|&network| {
                self.get(network)
                    .is_some_and(|config| config.gateway_host == gateway_host)
            })
    }

    /// The relay URL for `gateway_host` ([`OhttpConfig::relay_url`]: with a relay list, the
    /// first relay listed), or `None` when it is not exactly the gateway host of a configured
    /// network: `None` means OHTTP is off for that host.
    pub fn relay_for(&self, gateway_host: &str) -> Option<&str> {
        let network = self.network_of_host(gateway_host)?;
        self.get(network).map(OhttpConfig::relay_url)
    }

    /// The relay to post the next request to `gateway_host` through
    /// ([`OhttpConfig::choose_relay`]: with a relay list, a fresh choice on every call), or
    /// `None` as for [`relay_for`](Self::relay_for). Prefer
    /// [`choose_relay_for_where`](Self::choose_relay_for_where), for its [`RelayProbe`]
    /// ([`OhttpConfig::choose_relay`] says why).
    pub fn choose_relay_for(&self, gateway_host: &str) -> Option<&str> {
        let network = self.network_of_host(gateway_host)?;
        let config = self.get(network)?;
        RelaySelector::global()
            .choose(&config.weighted_relays())
            .map(|i| config.relays[i].url())
    }

    /// [`choose_relay_for`](Self::choose_relay_for) with the caller's criterion
    /// ([`OhttpConfig::choose_relay_where`]); `None` also for a host of no network.
    pub fn choose_relay_for_where(
        &self,
        gateway_host: &str,
        eligible: impl Fn(&str) -> bool,
    ) -> Option<(&str, RelayProbe)> {
        let network = self.network_of_host(gateway_host)?;
        self.get(network)?.choose_relay_where(&eligible)
    }

    /// The configuration of `network`, or [`crate::Error::KeyConfig`] naming the network when
    /// OHTTP is off for it.
    pub(crate) fn require(&self, network: Network) -> Result<&OhttpConfig, crate::Error> {
        self.get(network).ok_or_else(|| {
            crate::Error::KeyConfig(format!("no OHTTP configuration for {}", network.as_str()))
        })
    }
}

/// `value` in the canonical form [`OhttpConfig::relay_url`] keeps a relay URL in, under the
/// rules of [`OhttpConfigParams::relay_url`] (except the gateway-host rule, which needs the
/// gateway host): for a caller that posts to a relay URL it did not get from an [`OhttpConfig`].
/// The error is [`ConfigError::Invalid`] for [`ConfigField::RelayUrl`], naming the rule only.
pub fn canonical_relay_url(value: &str) -> Result<String, ConfigError> {
    if value.is_empty() {
        return Err(ConfigError::Empty {
            field: ConfigField::RelayUrl,
        });
    }
    parse_relay_url(value)
        .map(|relay| relay.url)
        .map_err(|rule| ConfigError::Invalid {
            field: ConfigField::RelayUrl,
            rule,
        })
}

/// `host` (a checked gateway host name) as the URL parser reads it and as
/// [`RelayTarget::host`] holds a relay host: a name that the URL standard reads as an IPv4
/// address (a numeric alias such as `0xc0000201`, `0300.0.2.1`, `3221225985` or `192.0.513`) as
/// that address in dotted decimal, any other name as the parser gives it (the same name, for
/// every name `check_host_name` accepts). A name the parser refuses (such as `1.2.3.4.5`) is
/// kept as given: no relay URL can name it, so it cannot match one.
fn host_key(host: &str) -> String {
    match url::Url::parse(&format!("https://{host}/")) {
        Ok(url) => match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Domain(name)) => name.to_owned(),
            // Not reachable for a checked host name (no brackets, never empty).
            Some(url::Host::Ipv6(_)) | None => host.to_owned(),
        },
        Err(_) => host.to_owned(),
    }
}

/// The IPv4 address an IPv6 address `ip` that is not IPv4-mapped (`::ffff:a.b.c.d`, which
/// [`RelayTarget::host`] already holds as its IPv4 address) names in its last 32 bits: an
/// IPv4-compatible address (`::a.b.c.d`, RFC 4291 §2.5.5.1, deprecated), read as one only when
/// the high 16 bits of `a.b.c.d` are not zero (so not `::`, `::1` or `::2` to `::ffff`, which
/// are ordinary IPv6 addresses), or one under the NAT64 well-known prefix (`64:ff9b::a.b.c.d`,
/// RFC 6052 §2.1). A relay on such an address counts as on the gateway host of that IPv4
/// address, and as the same relay as one on it. Deliberately not matched:
/// an IPv4-translated address (`::ffff:0:a.b.c.d`), 6to4, Teredo and a network-specific NAT64
/// prefix, which name another host or cannot be told from the address alone.
fn embedded_ipv4(ip: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let [a, b, c, d, e, f, high, low] = ip.segments();
    let compatible = [a, b, c, d, e, f] == [0; 6] && high != 0;
    let nat64 = [a, b, c, d, e, f] == [0x64, 0xff9b, 0, 0, 0, 0];
    (compatible || nat64).then(|| {
        let [o1, o2] = high.to_be_bytes();
        let [o3, o4] = low.to_be_bytes();
        std::net::Ipv4Addr::new(o1, o2, o3, o4)
    })
}

/// The rule broken by a relay list of two relays or more that all give one envelope URL under
/// the URL rule, with a post-quantum relay weights key: excluding any of them would leave no
/// envelope source for the object that lifts the exclusion (`OhttpConfig::envelope_sources`).
#[cfg(feature = "unstable-relay-weights-v2")]
pub(crate) const SHARED_ENVELOPE_URL_RULE: &str =
    "must not give every relay one and the same envelope URL under the URL rule when relay \
     weights version 2 are configured (excluding any relay would leave no source for the object \
     that lifts the exclusion)";

/// The rule broken by a relay URL on a gateway host.
const RELAY_ON_GATEWAY_HOST: &str = "must not be on a gateway host";

/// A signed envelope source for an integration that fetches the envelope itself
/// ([`OhttpConfig::signed_config_sources`]): its URL and the relays it goes through. Unstable.
#[cfg(feature = "unstable-relay-weights-v2")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConfigSource {
    /// The envelope URL to fetch.
    pub url: String,
    /// The canonical URLs of the relays the fetch goes through (more than one when relays share
    /// the envelope URL); check them with [`OhttpConfig::source_permitted`].
    pub relay_urls: Vec<String>,
}

/// A checked relay URL, canonical.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelayTarget {
    /// The URL as the client uses it: `https://`, the host as the URL parser serializes it
    /// (lower case; an IPv4 address in dotted decimal whatever form it was written in; an IPv6
    /// literal bracketed, in its standard form), `:port` unless it is 443, and the path with its
    /// dot segments resolved, its percent-encoding normalized and one trailing `/` removed.
    pub(crate) url: String,
    /// The host for comparisons: as in `url` without brackets, an IPv4-mapped IPv6 address as
    /// its IPv4 address.
    pub(crate) host: String,
    /// The IPv4 address, dotted decimal, that an IPv6 literal host other than an IPv4-mapped
    /// one embeds ([`embedded_ipv4`]), for the gateway-host rule and relay identity.
    pub(crate) embedded_ipv4: Option<String>,
    /// The port, 443 when the URL has none.
    pub(crate) port: u16,
    /// The path as in `url` (empty for the root).
    pub(crate) path: String,
}

impl RelayTarget {
    /// Whether the relay is on the host `gateway_key` (a [`host_key`]): its host, or the IPv4
    /// address its IPv6 literal embeds.
    pub(crate) fn on_host(&self, gateway_key: &str) -> bool {
        self.host == gateway_key || self.embedded_ipv4.as_deref() == Some(gateway_key)
    }

    /// The host as relays are told apart: the IPv4 address an IPv6 literal embeds, else
    /// [`RelayTarget::host`].
    pub(crate) fn identity_host(&self) -> &str {
        self.embedded_ipv4.as_deref().unwrap_or(&self.host)
    }

    /// Whether `self` and `other` are the same relay: the same host (an IPv6 literal that
    /// embeds an IPv4 address as that address) and port and the same path ignoring ASCII case
    /// (conservative: two paths differing in case only count as one).
    pub(crate) fn same_relay(&self, other: &RelayTarget) -> bool {
        self.identity_host() == other.identity_host()
            && self.port == other.port
            && self.path.eq_ignore_ascii_case(&other.path)
    }
}

/// Checks a relay URL and returns its canonical form: `https://` (lower case, as written), then
/// a host (a DNS host name, an IPv4 address in any form the URL standard reads, or a bracketed
/// IPv6 address) with an optional port from 1 to 65535, then an optional path; ASCII only, no
/// userinfo, query, fragment, backslash, whitespace or control characters, no encoded `/` or
/// `\` (`%2F`, `%5C`) and no empty path segment (`//`). One trailing `/` is removed
/// (`https://relay.example/relay/` is `https://relay.example/relay`): the signed
/// key-configuration URL is derived from the relay URL by replacing its path, which a query,
/// a fragment or a trailing slash would break. The error completes "`relay_url` ...".
pub(crate) fn parse_relay_url(value: &str) -> Result<RelayTarget, &'static str> {
    let Some(after_scheme) = value.strip_prefix("https://") else {
        return Err("must be an https:// URL");
    };
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("must not contain whitespace or control characters");
    }
    // A host in Unicode would be read in its punycode form; the value must already be that.
    if !value.is_ascii() {
        return Err("must have a valid host");
    }
    if value.contains(['?', '#']) {
        return Err("must not contain a query or fragment");
    }
    // A backslash is read as a path separator by some URL parsers and not by others, so the
    // host would depend on who reads the URL.
    if value.contains('\\') {
        return Err("must not contain a backslash");
    }
    // The authority as written: the URL parser would skip extra slashes (`https:///relay`
    // naming the host `relay`) and drop an empty port (`host:`).
    let authority = after_scheme.split('/').next().unwrap_or_default();
    // No userinfo (`user@`, `user:password@`): a relay URL never carries credentials, and an
    // `@` would make the host something other than what the value seems to name.
    if authority.contains('@') {
        return Err("must not contain userinfo");
    }
    if authority.is_empty() || authority.starts_with(':') {
        return Err("must have a non-empty host");
    }
    if authority.ends_with(':') {
        return Err("must have a numeric port from 1 to 65535");
    }
    // The path as written, checked before the parser resolves dot segments, which could hide
    // an empty segment (`/a/..//relay`) or join an encoded separator to the path.
    check_raw_path(&after_scheme[authority.len()..])?;
    let url = match url::Url::parse(value) {
        Ok(url) => url,
        Err(url::ParseError::EmptyHost) => return Err("must have a non-empty host"),
        Err(url::ParseError::InvalidPort) => {
            return Err("must have a numeric port from 1 to 65535")
        }
        Err(_) => return Err("must have a valid host"),
    };
    let mut embedded = None;
    let host = match url.host() {
        Some(url::Host::Domain(name)) => {
            if check_host_name(name).is_err() {
                return Err("must have a valid host");
            }
            name.to_owned()
        }
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => match ip.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                embedded = embedded_ipv4(&ip).map(|v4| v4.to_string());
                ip.to_string()
            }
        },
        None => return Err("must have a non-empty host"),
    };
    let port = match url.port() {
        Some(0) => return Err("must have a numeric port from 1 to 65535"),
        Some(port) => port,
        None => 443,
    };
    let path = url.path();
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return Err("must not contain an encoded '/' or '\\'");
    }
    let mut path = normalize_percent_encoding(path);
    // One trailing slash is dropped; the root (`/`) is the empty path.
    if path.ends_with('/') {
        path.pop();
    }
    if path.contains("//") || path.ends_with('/') {
        return Err("must not contain an empty path segment ('//')");
    }
    let host_in_url = url.host_str().unwrap_or_default();
    let canonical = match url.port() {
        Some(port) => format!("https://{host_in_url}:{port}{path}"),
        None => format!("https://{host_in_url}{path}"),
    };
    Ok(RelayTarget {
        url: canonical,
        host,
        embedded_ipv4: embedded,
        port,
        path,
    })
}

/// The rules on the path of a relay URL as written: every `%` followed by exactly two hex
/// digits, no encoded `/` or `\\` (`%2F`, `%5C`, either case), and, one trailing `/` aside, no
/// empty segment (`//`). The error completes "`relay_url` ...".
fn check_raw_path(path: &str) -> Result<(), &'static str> {
    let bytes = path.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let hex = |j: usize| bytes.get(j).is_some_and(u8::is_ascii_hexdigit);
        if b == b'%' && !(hex(i + 1) && hex(i + 2)) {
            return Err("must not contain a '%' not followed by two hex digits");
        }
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return Err("must not contain an encoded '/' or '\\'");
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.contains("//") || path.ends_with('/') {
        return Err("must not contain an empty path segment ('//')");
    }
    Ok(())
}

/// `path` with every percent-encoded unreserved character (RFC 3986 §2.3: letters, digits,
/// `-`, `.`, `_`, `~`) decoded and the hex digits of every other one in upper case, so that
/// equivalent spellings of a path compare equal (RFC 3986 §6.2.2.2).
fn normalize_percent_encoding(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        // Exactly `%` and two hex digits (`u8::from_str_radix` alone would also take `+a`).
        let encoded = bytes[i] == b'%'
            && bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
            && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
        if encoded {
            let hex = &path[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                    out.push(byte as char);
                } else {
                    out.push('%');
                    out.push_str(&hex.to_ascii_uppercase());
                }
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Checks a host name: at most 253 characters of dot-separated labels of 1 to 63 lower-case
/// letters, digits and '-', no label starting or ending with '-'; so no scheme, port, path,
/// upper case or trailing dot. Host names are matched exactly (the gateway host is also the
/// inner `:authority`), so only the lower-case form is accepted. The error completes
/// "`<field>` ...".
fn check_host_name(value: &str) -> Result<(), &'static str> {
    let valid = value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        });
    if valid {
        Ok(())
    } else {
        Err("must be a lower-case bare DNS host name (no scheme, port, path or trailing dot)")
    }
}

/// Parses a signing key: 32 bytes of raw Ed25519 public key as 64 hex digits, the canonical
/// encoding of a point on the curve in the prime-order subgroup (so not of small order and
/// without a small-order component). The error completes "`signing_pubkey` ...".
fn parse_signing_pubkey(value: &str) -> Result<VerifyingKey, &'static str> {
    let malformed = "must be a raw Ed25519 public key as 64 hex digits";
    if value.len() != 64 {
        return Err(malformed);
    }
    let bytes: [u8; 32] = hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(malformed)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| "is not a valid Ed25519 public key")?;
    if let Some(why) = crate::signed::ed25519_key_defect(&key) {
        return Err(why);
    }
    Ok(key)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A valid signing key, hex: the public key of the seed `[seed; 32]`.
    pub(crate) fn key_hex(seed: u8) -> String {
        hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .as_bytes(),
        )
    }

    /// Both networks on, with example values (RFC 2606).
    pub(crate) fn example() -> OhttpNetworks {
        OhttpNetworks::new(
            Some(
                OhttpConfig::new(OhttpConfigParams {
                    gateway_host: "ohttp-gateway.example",
                    relay_url: "https://relay-mainnet.example/relay",
                    keys_dns_name: "mainnet.ohttp-keys.example",
                    signing_pubkey: &key_hex(1),
                })
                .unwrap(),
            ),
            Some(
                OhttpConfig::new(OhttpConfigParams {
                    gateway_host: "ohttp-gateway-testnet.example",
                    relay_url: "https://relay-testnet.example/relay",
                    keys_dns_name: "testnet.ohttp-keys.example",
                    signing_pubkey: &key_hex(2),
                })
                .unwrap(),
            ),
        )
        .unwrap()
    }

    #[test]
    fn a_relay_url_is_canonicalized_on_its_own() {
        assert_eq!(
            canonical_relay_url("https://Relay.Example:443/a/../relay/").unwrap(),
            "https://relay.example/relay"
        );
        assert_eq!(
            canonical_relay_url(""),
            Err(ConfigError::Empty {
                field: ConfigField::RelayUrl
            })
        );
        assert_eq!(
            canonical_relay_url("http://relay.example/relay"),
            Err(ConfigError::Invalid {
                field: ConfigField::RelayUrl,
                rule: "must be an https:// URL"
            })
        );
    }

    fn config(gateway_host: &str, relay_url: &str, seed: u8) -> Result<OhttpConfig, ConfigError> {
        OhttpConfig::new(OhttpConfigParams {
            gateway_host,
            relay_url,
            keys_dns_name: &format!("keys-{seed}.example"),
            signing_pubkey: &key_hex(seed),
        })
    }

    const ON_GATEWAY: ConfigError = ConfigError::Invalid {
        field: ConfigField::RelayUrl,
        rule: RELAY_ON_GATEWAY_HOST,
    };

    #[test]
    fn a_numeric_ipv4_alias_is_the_address_it_names() {
        for alias in [
            "192.0.2.1",
            "0xc0000201",
            "0300.0.2.1",
            "0xc0.0.2.1",
            "3221225985",
            "192.0.513",
            "192.513",
        ] {
            assert_eq!(host_key(alias), "192.0.2.1", "{alias}");
        }
        for name in [
            "ohttp-gateway.example",
            "xn--bcher-kva.example",
            "1.2.3.4.5",
            "09.0.0.1",
            "a0xc0000201",
        ] {
            assert_eq!(host_key(name), name);
        }
        // A relay on a name in its `xn--` form is on the gateway host of the same name.
        assert_eq!(
            config(
                "xn--bcher-kva.example",
                "https://XN--Bcher-Kva.example/relay",
                1
            ),
            Err(ON_GATEWAY)
        );
    }

    #[test]
    fn a_relay_on_a_numeric_alias_of_the_gateway_host_is_refused() {
        for (gateway, relay) in [
            ("0xc0000201", "https://192.0.2.1/relay"),
            ("0300.0.2.1", "https://192.0.2.1:8443/relay"),
            ("3221225985", "https://[::ffff:192.0.2.1]/relay"),
            ("192.0.513", "https://0xc0000201/relay"),
            ("192.0.2.1", "https://0300.0.2.1/relay"),
        ] {
            assert_eq!(
                config(gateway, relay, 1),
                Err(ON_GATEWAY),
                "{gateway} {relay}"
            );
        }
        // Another address is not the gateway's.
        assert!(config("0xc0000201", "https://192.0.2.2/relay", 1).is_ok());
    }

    #[test]
    fn a_relay_on_an_ipv6_literal_embedding_the_gateway_address_is_refused() {
        for relay in [
            // IPv4-mapped, IPv4-compatible and NAT64 (well-known prefix), in several spellings.
            "https://[::ffff:c000:201]/relay",
            "https://[::192.0.2.1]/relay",
            "https://[::c000:201]:8443/relay",
            "https://[0:0:0:0:0:0:c000:0201]/relay",
            "https://[64:ff9b::192.0.2.1]/relay",
            "https://[64:ff9b::c000:201]/relay",
            "https://[0064:FF9B:0:0:0:0:C000:0201]/relay",
        ] {
            for gateway in ["192.0.2.1", "0xc0000201"] {
                assert_eq!(
                    config(gateway, relay, 1),
                    Err(ON_GATEWAY),
                    "{gateway} {relay}"
                );
            }
            // Another gateway address, or a gateway name: no match.
            assert!(config("192.0.2.2", relay, 1).is_ok(), "{relay}");
            assert!(config("ohttp-gateway.example", relay, 1).is_ok(), "{relay}");
        }
        // The canonical URL keeps the IPv6 literal; only the comparison reads the embedding.
        assert_eq!(
            config("192.0.2.2", "https://[64:ff9b::192.0.2.1]/relay", 1)
                .unwrap()
                .relay_url(),
            "https://[64:ff9b::c000:201]/relay"
        );
        // IPv4-compatible needs the high 16 bits of the IPv4 address set.
        for (gateway, relay) in [
            ("0.1.0.0", "https://[::0.1.0.0]/relay"),
            ("0.1.0.0", "https://[::1:0]/relay"),
            ("198.51.100.7", "https://[::198.51.100.7]/relay"),
            ("255.255.255.255", "https://[::ffff:ffff]/relay"),
        ] {
            assert_eq!(
                config(gateway, relay, 1),
                Err(ON_GATEWAY),
                "{gateway} {relay}"
            );
        }
        for not_embedding in [
            // Loopback, unspecified and the rest of ::/112 are not IPv4-compatible addresses.
            ("0.0.0.1", "https://[::1]/relay"),
            ("0.0.0.0", "https://[::]/relay"),
            ("0.0.0.2", "https://[::2]/relay"),
            ("0.0.255.255", "https://[::ffff]/relay"),
            ("0.0.1.0", "https://[::0.0.1.0]/relay"),
            // Another prefix (6to4, a network-specific NAT64 prefix): another host.
            ("192.0.2.1", "https://[2002:c000:201::1]/relay"),
            ("192.0.2.1", "https://[2001:db8::c000:201]/relay"),
            ("192.0.2.1", "https://[64:ff9b:1::c000:201]/relay"),
            // IPv4-translated (`::ffff:0:a.b.c.d`) is not IPv4-mapped.
            ("192.0.2.1", "https://[::ffff:0:c000:201]/relay"),
        ] {
            let (gateway, relay) = not_embedding;
            assert!(config(gateway, relay, 1).is_ok(), "{gateway} {relay}");
        }
    }

    #[test]
    fn an_embedded_ipv4_relay_is_compared_with_the_other_networks_gateway() {
        let main = config("192.0.2.1", "https://relay-mainnet.example/relay", 1).unwrap();
        for relay in [
            "https://[::192.0.2.1]/relay",
            "https://[64:ff9b::c000:201]/relay",
        ] {
            let test = config("ohttp-gateway-testnet.example", relay, 2).unwrap();
            assert_eq!(
                OhttpNetworks::new(Some(main.clone()), Some(test.clone())),
                Err(ON_GATEWAY),
                "{relay}"
            );
            assert_eq!(
                OhttpNetworks::new(Some(test), Some(main.clone())),
                Err(ON_GATEWAY),
                "{relay}"
            );
        }
    }

    #[test]
    fn an_embedded_ipv4_relay_is_the_relay_on_that_address() {
        let shared = Err(ConfigError::SharedAcrossNetworks {
            field: ConfigField::RelayUrl,
        });
        for (mainnet_relay, testnet_relay) in [
            (
                "https://192.0.2.1/relay",
                "https://[64:ff9b::c000:201]/relay",
            ),
            ("https://192.0.2.1/relay", "https://[::192.0.2.1]:443/Relay"),
            (
                "https://[::ffff:192.0.2.1]/relay",
                "https://[::c000:201]/relay",
            ),
            (
                "https://[64:ff9b::192.0.2.1]/relay",
                "https://[::192.0.2.1]/relay",
            ),
            (
                "https://0xc0000201:8443/relay",
                "https://[64:ff9b::c000:201]:8443/relay",
            ),
        ] {
            let main = config("ohttp-gateway.example", mainnet_relay, 1).unwrap();
            let test = config("ohttp-gateway-testnet.example", testnet_relay, 2).unwrap();
            assert_eq!(
                OhttpNetworks::new(Some(main.clone()), Some(test.clone())),
                shared,
                "{mainnet_relay} {testnet_relay}"
            );
            assert_eq!(
                OhttpNetworks::new(Some(test), Some(main)),
                shared,
                "{testnet_relay} {mainnet_relay}"
            );
        }
        // Another port, path or address, or an IPv6 address that embeds none: two relays.
        for (mainnet_relay, testnet_relay) in [
            (
                "https://192.0.2.1/relay",
                "https://[64:ff9b::c000:201]:8443/relay",
            ),
            (
                "https://192.0.2.1/relay",
                "https://[64:ff9b::c000:201]/other",
            ),
            (
                "https://192.0.2.1/relay",
                "https://[64:ff9b::c000:202]/relay",
            ),
            ("https://0.0.0.2/relay", "https://[::2]/relay"),
            (
                "https://192.0.2.1/relay",
                "https://[::ffff:0:c000:201]/relay",
            ),
        ] {
            let main = config("ohttp-gateway.example", mainnet_relay, 1).unwrap();
            let test = config("ohttp-gateway-testnet.example", testnet_relay, 2).unwrap();
            assert!(
                OhttpNetworks::new(Some(main), Some(test)).is_ok(),
                "{mainnet_relay} {testnet_relay}"
            );
        }
    }

    #[test]
    fn numeric_aliases_are_compared_across_networks() {
        let main = config("0xc0000201", "https://relay-mainnet.example/relay", 1).unwrap();
        let test = config(
            "ohttp-gateway-testnet.example",
            "https://192.0.2.1/relay",
            2,
        )
        .unwrap();
        assert_eq!(
            OhttpNetworks::new(Some(main.clone()), Some(test.clone())),
            Err(ON_GATEWAY)
        );
        assert_eq!(
            OhttpNetworks::new(Some(test), Some(main.clone())),
            Err(ON_GATEWAY)
        );
        let same_gateway = config("192.0.513", "https://relay-testnet.example/relay", 2).unwrap();
        assert_eq!(
            OhttpNetworks::new(Some(main), Some(same_gateway)),
            Err(ConfigError::SharedAcrossNetworks {
                field: ConfigField::GatewayHost
            })
        );
    }

    #[test]
    fn relay_for_maps_each_configured_gateway() {
        let networks = example();
        assert_eq!(
            networks.relay_for("ohttp-gateway.example"),
            Some("https://relay-mainnet.example/relay")
        );
        assert_eq!(
            networks.relay_for("ohttp-gateway-testnet.example"),
            Some("https://relay-testnet.example/relay")
        );
        assert_eq!(networks.relay_for("unknown.example"), None);
        assert_eq!(networks.relay_for("ohttp-gateway-staging.example"), None);
    }

    #[test]
    fn relay_for_matches_exact_hosts_only() {
        let networks = example();
        for host in [
            "ohttp-gateway",
            ".example",
            "ohttp-gateway.example.evil.example",
            "OHTTP-GATEWAY.example",
            "",
        ] {
            assert_eq!(networks.relay_for(host), None, "{host}");
            assert_eq!(networks.network_of_host(host), None, "{host}");
        }
    }

    #[test]
    fn a_network_without_a_configuration_is_off() {
        let networks = example();
        let mainnet_only =
            OhttpNetworks::new(networks.get(Network::Mainnet).cloned(), None).unwrap();
        assert_eq!(
            mainnet_only.relay_for("ohttp-gateway-testnet.example"),
            None
        );
        assert!(mainnet_only.get(Network::Testnet).is_none());
        assert!(mainnet_only.require(Network::Testnet).is_err());
        assert_eq!(
            mainnet_only.relay_for("ohttp-gateway.example"),
            Some("https://relay-mainnet.example/relay")
        );
        let off = OhttpNetworks::default();
        for network in [Network::Mainnet, Network::Testnet] {
            assert!(off.get(network).is_none());
            let Err(crate::Error::KeyConfig(message)) = off.require(network) else {
                panic!("an unconfigured network has a configuration");
            };
            assert_eq!(
                message,
                format!("no OHTTP configuration for {}", network.as_str())
            );
        }
        assert_eq!(off.relay_for("ohttp-gateway.example"), None);
        assert_eq!(off.network_of_host(""), None);
    }

    #[test]
    fn a_relay_list_is_checked_like_a_relay_url() {
        let list = "https://relay-a.example/relay,https://relay-b.example/gateway";
        let main = config("ohttp-gateway.example", list, 1).unwrap();
        assert_eq!(main.relays().len(), 2);
        assert_eq!(main.relay_url(), "https://relay-a.example/relay");
        let chosen = main.choose_relay();
        assert!(main.relays().iter().any(|r| r.url() == chosen));
        // No relay of the list on the gateway host.
        assert_eq!(
            config("relay-b.example", list, 1),
            Err(ConfigError::Invalid {
                field: ConfigField::RelayUrl,
                rule: RELAY_ON_GATEWAY_HOST
            })
        );
        assert!(matches!(
            config(
                "ohttp-gateway.example",
                "https://relay-a.example/relay,https://relay-a.example/relay/",
                1
            ),
            Err(ConfigError::Invalid {
                field: ConfigField::RelayUrl,
                ..
            })
        ));
        // Mainnet and testnet share no relay of either list.
        let test = config(
            "ohttp-gateway-testnet.example",
            "https://relay-c.example/relay,https://Relay-B.example/gateway/",
            2,
        )
        .unwrap();
        assert_eq!(
            OhttpNetworks::new(Some(main.clone()), Some(test)),
            Err(ConfigError::SharedAcrossNetworks {
                field: ConfigField::RelayUrl
            })
        );
        // Nor is one network's relay on the other's gateway host.
        let test = config(
            "ohttp-gateway-testnet.example",
            "https://relay-c.example/relay,https://ohttp-gateway.example/relay",
            2,
        )
        .unwrap();
        assert_eq!(
            OhttpNetworks::new(Some(main.clone()), Some(test)),
            Err(ConfigError::Invalid {
                field: ConfigField::RelayUrl,
                rule: RELAY_ON_GATEWAY_HOST
            })
        );
        let test = config(
            "ohttp-gateway-testnet.example",
            "https://relay-c.example/relay",
            2,
        )
        .unwrap();
        let networks = OhttpNetworks::new(Some(main), Some(test)).unwrap();
        assert_eq!(
            networks.relay_for("ohttp-gateway.example"),
            Some("https://relay-a.example/relay")
        );
        assert_eq!(
            networks.relay_for("ohttp-gateway-testnet.example"),
            Some("https://relay-c.example/relay")
        );
        assert_eq!(networks.choose_relay_for("lightwalletd.example"), None);
        let relay = networks.choose_relay_for("ohttp-gateway.example").unwrap();
        assert!(
            relay.starts_with("https://relay-a.example")
                || relay.starts_with("https://relay-b.example")
        );
        // A list configuration shows no value either.
        assert!(!format!("{networks:?}").contains("example"));
    }

    #[test]
    fn a_choice_with_the_callers_criterion_returns_only_an_eligible_relay() {
        let list = "https://relay-a.example/relay,https://relay-b.example/gateway";
        let main = config("ohttp-gateway.example", list, 1).unwrap();
        for _ in 0..50 {
            assert_eq!(
                main.choose_relay_where(|url| url.contains("relay-b"))
                    .map(|(url, _)| url),
                Some("https://relay-b.example/gateway")
            );
        }
        assert_eq!(main.choose_relay_where(|_| false), None);
        let single = config("ohttp-gateway.example", "https://relay-a.example/relay", 1).unwrap();
        assert_eq!(single.choose_relay_where(|_| false), None);
        assert_eq!(
            single.choose_relay_where(|_| true),
            Some(("https://relay-a.example/relay", RelayProbe::NONE))
        );
        assert_eq!(
            single.choose_relay_where(|_| true).map(|(url, _)| url),
            Some("https://relay-a.example/relay")
        );
    }
}
