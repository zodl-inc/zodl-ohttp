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

//! The outer HTTP exchange with the relay, without the I/O: what to send, what an answer
//! means, and how large it may be.
//!
//! Everything here except the [`RelayBackoff`] table is a pure function of its arguments, so a
//! client that does its own I/O (`HttpURLConnection` or a Tor stream on Android, `URLSession`
//! on iOS, hyper in Slipstream) makes the same decisions as any other given the same policy.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::{Error, RESPONSE_MEDIA_TYPE};

/// The largest encapsulated request the gateway reads; it answers 413 to a larger one.
pub const GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES: usize = 10 * 1024 * 1024;
/// The largest backend body a client accepts from the gateway, 256 MiB. A gateway relays bodies
/// up to its `MAX_UPSTREAM_RESPONSE_BYTES` (which must not exceed this) and answers a larger
/// upstream body with an error instead.
pub const GATEWAY_MAX_UPSTREAM_RESPONSE_BYTES: usize = 268_435_456;
/// The room the sealed form of a maximal answer takes beyond its body: the header fields
/// (the gateway passes an allowlist of them), the Binary HTTP framing, the per-chunk AEAD tags
/// and length prefixes. For a 256 MiB response in 16 KiB chunks, this is about 320 KiB.
const SEALED_RESPONSE_OVERHEAD_BYTES: usize = 1024 * 1024;
/// The largest sealed response a client reads, for every client: the gateway's largest body
/// plus 1 MiB for the chunking overhead. The cap applies to the sealed bytes, before
/// decryption; enforce it as they arrive with [`SizeGuard`].
pub const GATEWAY_MAX_SEALED_RESPONSE_BYTES: usize =
    GATEWAY_MAX_UPSTREAM_RESPONSE_BYTES + SEALED_RESPONSE_OVERHEAD_BYTES;

/// The most bytes of a key-configuration document or signed envelope read: a few keys take a
/// few hundred bytes, an envelope under 10 KiB.
pub const MAX_KEY_CONFIG_BYTES: usize = 64 * 1024;

/// Which outer statuses mean the relay forwarded a sealed answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuccessStatus {
    /// Exactly 200.
    Exactly200,
    /// Any 2xx.
    Any2xx,
}

impl SuccessStatus {
    /// Whether `status` is a success under this rule; also the test a key-configuration
    /// fetch's status is held to.
    pub fn accepts(self, status: u16) -> bool {
        match self {
            SuccessStatus::Exactly200 => status == 200,
            SuccessStatus::Any2xx => (200..300).contains(&status),
        }
    }
}

/// How an outer answer is classified by [`classify_outer_response`]. Where the three wallet
/// clients differed when this was written, each has a preset ([`crate::ClientProfile`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OuterPolicy {
    /// Which statuses are success.
    pub success: SuccessStatus,
    /// How many bytes of a non-success answer's body are counted for the size
    /// [`OuterOutcome::Refused`] shows; `None` for all of it. (An outer `400` or `422` is a
    /// [`OuterOutcome::RefetchKeyConfig`] whatever its body says.)
    pub body_window: Option<usize>,
    /// Whether a success answer must be labelled `message/ohttp-chunked-res`.
    pub require_response_media_type: bool,
}

impl OuterPolicy {
    /// The preset of this library's [`crate::ClientProfile::LIBRARY`]: 200 only, no media type
    /// check. (The networked `Client` applies its own checks: any 2xx, and the
    /// `message/ohttp-chunked-res` label is required.)
    pub const LIBRARY: OuterPolicy = OuterPolicy {
        success: SuccessStatus::Exactly200,
        body_window: None,
        require_response_media_type: false,
    };
    /// The Android SDK (`OhttpTransport.roundTrip`): 200 only, a window of the first 200 bytes
    /// of an error body (quoted as at most 120 characters).
    pub const ANDROID: OuterPolicy = OuterPolicy {
        success: SuccessStatus::Exactly200,
        body_window: Some(200),
        require_response_media_type: false,
    };
    /// The Swift SDK (`OHTTPTransport.roundTrip`): 200 only, a window of the first 200 bytes of
    /// an error body (quoted as at most 120 characters).
    pub const IOS: OuterPolicy = OuterPolicy {
        success: SuccessStatus::Exactly200,
        body_window: Some(200),
        require_response_media_type: false,
    };
    /// Slipstream (`OhttpClient::round_trip`): 200 only, the whole error body as the window
    /// (quoted as at most 120 characters).
    pub const SLIPSTREAM: OuterPolicy = OuterPolicy {
        success: SuccessStatus::Exactly200,
        body_window: None,
        require_response_media_type: false,
    };
}

/// An outer answer, as far as [`classify_outer_response`] needs it.
#[derive(Clone, Copy, Debug)]
pub struct OuterResponse<'a> {
    /// The outer HTTP status.
    pub status: u16,
    /// The `Content-Type` header, if any.
    pub content_type: Option<&'a str>,
    /// The body of a non-success answer, the first [`OuterPolicy::body_window`] bytes of it at
    /// least. [`classify_outer_response`] does not read it for a success answer, so a caller
    /// that classifies first need not buffer one: a sealed answer is fed to a
    /// [`crate::ChunkedResponseDecoder`] as it streams.
    pub body: &'a [u8],
}

/// The most characters of the media type [`OuterOutcome::WrongMediaType`] (and
/// `Error::MediaType`) shows; every one shown, from a fixed set, is shorter.
pub const MAX_MEDIA_TYPE_CHARS: usize = 64;

/// The most characters [`OuterOutcome::Refused`] shows of a refusal (its body's size; no text
/// of the body is shown).
pub const MAX_REFUSED_DETAIL_CHARS: usize = 120;

/// What an outer answer means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OuterOutcome {
    /// The body is a sealed response: open it with the request's
    /// [`crate::ChunkedResponseOpener`] (or its [`crate::ChunkedResponseDecoder`]).
    Sealed,
    /// The gateway could not open the request (a key rotation, among others): drop the kept key
    /// configuration, so that the next request fetches it afresh, and report this one as
    /// refused. Do not send it again: an outer status, which anything between the client and
    /// the gateway can write, does not prove that the request did not run, and a `WRITE` must
    /// not run twice. Only for `attempt` 0.
    RefetchKeyConfig,
    /// The relay or the gateway refused the request.
    Refused {
        /// The outer status.
        status: u16,
        /// The size of the body, `"<N bytes>"`, or empty for none: never its text, which is
        /// whatever the relay sent and may name an address, a URL or an identifier. Safe to
        /// log.
        detail: String,
    },
    /// A success status, but not labelled `message/ohttp-chunked-res`.
    WrongMediaType {
        /// The media type of the `Content-Type` received: a registered top-level type and a
        /// common subtype (else `*`), lower case, parameters dropped; or
        /// [`crate::NOT_A_MEDIA_TYPE`]. No free text of the relay's.
        content_type: String,
    },
}

/// What the outer answer `response` means, under `policy`. `attempt` is 0 for the first post
/// of a request; a caller that still posts once more after an outer `400`/`422` (no longer
/// advised, see [`OuterOutcome::RefetchKeyConfig`]) passes 1 for that post.
///
/// An outer `400` (the gateway could not open the request) or `422` (key configuration
/// problem) on the first attempt is [`OuterOutcome::RefetchKeyConfig`] for every client,
/// whatever the body says; on a later one it is refused. The ZIP ("Outer response contract and
/// decapsulation failure handling") has the client refetch and retry once; this crate refetches
/// for the next request but never retries the refused one, since an outer status does not
/// prove that it did not run. A `409` is never a refetch: the sealing is
/// fresh on every attempt, so a repeat of the same ciphertext cannot happen here. `413`,
/// `401`, `426`, `500`, `502`, `503` are refused, and the wrapper surfaces them as transient.
pub fn classify_outer_response(
    policy: &OuterPolicy,
    response: &OuterResponse<'_>,
    attempt: u32,
) -> OuterOutcome {
    let window = policy.body_window.map_or(response.body, |n| {
        &response.body[..n.min(response.body.len())]
    });
    if attempt == 0 && matches!(response.status, 400 | 422) {
        return OuterOutcome::RefetchKeyConfig;
    }
    if !policy.success.accepts(response.status) {
        return OuterOutcome::Refused {
            status: response.status,
            detail: refused_detail(window),
        };
    }
    if policy.require_response_media_type {
        let content_type = response.content_type.unwrap_or_default();
        let essence = content_type.split(';').next().unwrap_or_default().trim();
        if !essence.eq_ignore_ascii_case(RESPONSE_MEDIA_TYPE) {
            return OuterOutcome::WrongMediaType {
                content_type: crate::shown_media_type(content_type),
            };
        }
    }
    OuterOutcome::Sealed
}

/// What [`OuterOutcome::Refused`] shows of a refusal's body (the part `policy.body_window`
/// lets through): its size, never its text.
fn refused_detail(window: &[u8]) -> String {
    if window.is_empty() {
        String::new()
    } else {
        format!("<{} bytes>", window.len())
    }
}

/// The `User-Agent` every [`OuterHeaders`] preset sends to the relay, on the post and on the
/// key-configuration fetch. The relay sees the client address, so one fixed value keeps the
/// `User-Agent` from telling the clients apart by their HTTP stack or application (other
/// properties of the transport still can; see [`OuterHeaders`]). It is part of this crate's
/// public surface: changing it is a breaking change.
pub const RELAY_USER_AGENT: &str = "zodl-ohttp/1";

/// The `Accept-Language` every [`OuterHeaders`] preset sends to the relay, on the post and on the
/// key-configuration fetch. Set explicitly so that a platform HTTP stack does not add the
/// device's language list, which would tell the relay about the user. Nothing the relay or the
/// gateway answers depends on it.
pub const RELAY_ACCEPT_LANGUAGE: &str = "en";

/// The `Accept` of the fetch of the signed key configuration (`/ohttp-configs/signed`), the
/// media type the gateway labels the envelope with.
pub const SIGNED_CONFIG_MEDIA_TYPE: &str = "application/json";
/// The media type of the version 2 envelope (a binary document).
#[cfg(feature = "unstable-anti-rollback")]
pub const ENVELOPE_V2_MEDIA_TYPE: &str = "application/octet-stream";

/// The media type of an unsigned key-configuration document (`/ohttp-configs`, RFC 9458 §3).
pub const KEY_CONFIG_MEDIA_TYPE: &str = "application/ohttp-keys";

/// The headers the client sets on its own requests to the relay (those the HTTP stack adds
/// by itself, `Host` and `Content-Length`, are not listed).
///
/// Every preset is the same, [`OuterHeaders::LIBRARY`], and lists, in this order:
///
/// | Header | Post ([`relay_post`]) | Signed fetch ([`key_fetch_signed`], [`key_fetch`]) | Unsigned fetch ([`key_fetch_plain`]) |
/// |---|---|---|---|
/// | `Content-Type` | `message/ohttp-chunked-req` | | |
/// | `Accept` | `message/ohttp-chunked-res` | `application/json` | `application/ohttp-keys` |
/// | `Accept-Encoding` | `identity` | `identity` | `identity` |
/// | `Accept-Language` | `en` ([`RELAY_ACCEPT_LANGUAGE`]) | `en` | `en` |
/// | `User-Agent` | `zodl-ohttp/1` ([`RELAY_USER_AGENT`]) | `zodl-ohttp/1` | `zodl-ohttp/1` |
/// | `X-Client-Trace-Id` | the caller's, if it passes one | never | never |
///
/// A client that sends exactly these headers (setting each one explicitly, so that its HTTP
/// stack adds no `User-Agent`, `Accept-Language` or `Accept-Encoding` of its own, and adding
/// nothing else) sends the relay the same header names and values whichever preset it uses. That
/// removes the differences this crate controls. It does not hide what the transport itself
/// shows the relay (TLS and HTTP/2 parameters, header order and compression, connection reuse,
/// timing), which differs between HTTP stacks; nor a debug build's trace ids, whose format
/// differs per [`crate::TracePolicy`]; nor the key-configuration URL where the presets'
/// [`SignedConfigUrlRule`]s derive different ones. They agree only when the relay URL's path is
/// exactly `/relay` or empty (`/ohttp-configs/signed` at the host's root either way); for any
/// other path, nested ones such as `/testnet/relay` included, the replacing rules keep the rest
/// of the path (`/testnet/ohttp-configs/signed`) while [`SignedConfigUrlRule::RelayHostRoot`]
/// fetches the host's root.
///
/// [`relay_post`]: Self::relay_post
/// [`key_fetch`]: Self::key_fetch
/// [`key_fetch_signed`]: Self::key_fetch_signed
/// [`key_fetch_plain`]: Self::key_fetch_plain
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OuterHeaders {
    /// `Accept: message/ohttp-chunked-res` on the post.
    pub post_accept: bool,
    /// `Accept-Encoding: identity` on the post.
    pub post_accept_encoding_identity: bool,
    /// A fixed `User-Agent` on every request ([`RELAY_USER_AGENT`] in every preset).
    pub user_agent: Option<&'static str>,
    /// A fixed `Accept-Language` on every request ([`RELAY_ACCEPT_LANGUAGE`] in every preset).
    /// Set, so that a platform HTTP stack does not send the device's language list.
    pub accept_language: Option<&'static str>,
    /// An `Accept` on the key-configuration fetch: [`SIGNED_CONFIG_MEDIA_TYPE`] for the signed
    /// envelope, [`KEY_CONFIG_MEDIA_TYPE`] for the unsigned document.
    pub key_fetch_accept: bool,
    /// `Accept-Encoding: identity` on the key-configuration fetch.
    pub key_fetch_accept_encoding_identity: bool,
    /// Whether the key-configuration fetch carries `X-Client-Trace-Id` as the post does (no
    /// preset does).
    pub trace_on_key_fetch: bool,
}

impl OuterHeaders {
    /// The headers of every preset, as the table above lists them.
    pub const LIBRARY: OuterHeaders = OuterHeaders {
        post_accept: true,
        post_accept_encoding_identity: true,
        user_agent: Some(RELAY_USER_AGENT),
        accept_language: Some(RELAY_ACCEPT_LANGUAGE),
        key_fetch_accept: true,
        key_fetch_accept_encoding_identity: true,
        trace_on_key_fetch: false,
    };
    /// The Android SDK: as [`OuterHeaders::LIBRARY`] (its fetch had no `Accept-Encoding`).
    pub const ANDROID: OuterHeaders = OuterHeaders::LIBRARY;
    /// The Swift SDK: as [`OuterHeaders::LIBRARY`] (its fetch asked for
    /// `application/ohttp-keys` while it got JSON, had no `Accept-Encoding`, and carried the
    /// trace id).
    pub const IOS: OuterHeaders = OuterHeaders::LIBRARY;
    /// Slipstream: as [`OuterHeaders::LIBRARY`].
    pub const SLIPSTREAM: OuterHeaders = OuterHeaders::LIBRARY;

    /// The headers of the post of a sealed request; `trace` is the `X-Client-Trace-Id` value,
    /// if one is being sent.
    pub fn relay_post(&self, trace: Option<&str>) -> Vec<(&'static str, String)> {
        let mut headers = vec![("Content-Type", crate::REQUEST_MEDIA_TYPE.to_string())];
        if self.post_accept {
            headers.push(("Accept", RESPONSE_MEDIA_TYPE.to_string()));
        }
        if self.post_accept_encoding_identity {
            headers.push(("Accept-Encoding", "identity".to_string()));
        }
        self.push_fixed(&mut headers);
        if let Some(trace) = trace {
            headers.push(("X-Client-Trace-Id", trace.to_string()));
        }
        headers
    }

    /// The headers of the fetch of the signed key configuration (`/ohttp-configs/signed`):
    /// [`key_fetch_signed`](Self::key_fetch_signed).
    pub fn key_fetch(&self, trace: Option<&str>) -> Vec<(&'static str, String)> {
        self.key_fetch_signed(trace)
    }

    /// The headers of the fetch of the signed key configuration (`/ohttp-configs/signed`),
    /// asking for [`SIGNED_CONFIG_MEDIA_TYPE`].
    pub fn key_fetch_signed(&self, trace: Option<&str>) -> Vec<(&'static str, String)> {
        self.key_fetch_for(SIGNED_CONFIG_MEDIA_TYPE, trace)
    }

    /// The headers of the fetch of the version 2 envelope (`/ohttp-configs/signed/v2`), asking
    /// for [`ENVELOPE_V2_MEDIA_TYPE`].
    #[cfg(feature = "unstable-anti-rollback")]
    pub fn key_fetch_envelope_v2(&self, trace: Option<&str>) -> Vec<(&'static str, String)> {
        self.key_fetch_for(ENVELOPE_V2_MEDIA_TYPE, trace)
    }

    /// The headers of the fetch of the unsigned key-configuration document (`/ohttp-configs`),
    /// asking for [`KEY_CONFIG_MEDIA_TYPE`]. Only tests fetch it: a wallet trusts a key only
    /// through the signed envelope.
    pub fn key_fetch_plain(&self, trace: Option<&str>) -> Vec<(&'static str, String)> {
        self.key_fetch_for(KEY_CONFIG_MEDIA_TYPE, trace)
    }

    fn key_fetch_for(
        &self,
        media_type: &'static str,
        trace: Option<&str>,
    ) -> Vec<(&'static str, String)> {
        let mut headers = Vec::new();
        if self.key_fetch_accept {
            headers.push(("Accept", media_type.to_string()));
        }
        if self.key_fetch_accept_encoding_identity {
            headers.push(("Accept-Encoding", "identity".to_string()));
        }
        self.push_fixed(&mut headers);
        if let (true, Some(trace)) = (self.trace_on_key_fetch, trace) {
            headers.push(("X-Client-Trace-Id", trace.to_string()));
        }
        headers
    }

    /// The fixed `Accept-Language` and `User-Agent`.
    fn push_fixed(&self, headers: &mut Vec<(&'static str, String)>) {
        if let Some(language) = self.accept_language {
            headers.push(("Accept-Language", language.to_string()));
        }
        if let Some(agent) = self.user_agent {
            headers.push(("User-Agent", agent.to_string()));
        }
    }
}

/// Byte limits on what is read from the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of a sealed response read, if capped.
    pub max_sealed_response_bytes: Option<usize>,
    /// The most bytes of a key-configuration document or envelope read, if capped.
    pub max_key_config_bytes: Option<usize>,
    /// The most bytes of a sealed request sent, if capped.
    pub max_sealed_request_bytes: Option<usize>,
}

impl Limits {
    /// Nothing capped.
    pub const UNLIMITED: Limits = Limits {
        max_sealed_response_bytes: None,
        max_key_config_bytes: None,
        max_sealed_request_bytes: None,
    };
    /// This library's `Client`: the limits every preset shares ([`Limits::WALLET`]).
    pub const LIBRARY: Limits = Limits::WALLET;
    /// The Android SDK: as [`Limits::WALLET`] (it was 64 MiB for a response and for a
    /// key-configuration fetch, and had no request cap).
    pub const ANDROID: Limits = Limits::WALLET;
    /// The Swift SDK: as [`Limits::WALLET`] (nothing was capped before this crate).
    pub const IOS: Limits = Limits::WALLET;
    /// Slipstream: as [`Limits::WALLET`] (nothing was capped before this crate).
    pub const SLIPSTREAM: Limits = Limits::WALLET;

    /// The limits of every preset: a sealed response of [`GATEWAY_MAX_SEALED_RESPONSE_BYTES`],
    /// a key-configuration document or envelope of [`MAX_KEY_CONFIG_BYTES`] (64 KiB, enforced
    /// on the bytes as they are read and again by [`crate::verify_signed_config`] before it
    /// parses anything), and a sealed request of [`GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES`]
    /// (10 MiB, which the gateway and the relay answer with 413 above; a client checks
    /// the sealed body against it with [`check_size`] before anything is sent).
    pub const WALLET: Limits = Limits {
        max_sealed_response_bytes: Some(GATEWAY_MAX_SEALED_RESPONSE_BYTES),
        max_key_config_bytes: Some(MAX_KEY_CONFIG_BYTES),
        max_sealed_request_bytes: Some(GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES),
    };

    /// A guard for the sealed response being read: feed it every chunk and stop reading at its
    /// first error, rather than buffering what will be refused.
    pub fn response_guard(&self) -> SizeGuard {
        SizeGuard::new(self.max_sealed_response_bytes)
    }

    /// A guard for the key-configuration document or envelope being read.
    pub fn key_config_guard(&self) -> SizeGuard {
        SizeGuard::new(self.max_key_config_bytes)
    }
}

/// A running count of the bytes read against a limit, for a body read in chunks: [`push`]
/// fails once the total passes the limit, as [`check_size`] does for a whole body.
///
/// [`push`]: SizeGuard::push
#[derive(Clone, Copy, Debug)]
pub struct SizeGuard {
    max: Option<usize>,
    seen: usize,
}

impl SizeGuard {
    /// A guard that lets `max` bytes through, or any number for `None`.
    pub fn new(max: Option<usize>) -> Self {
        SizeGuard { max, seen: 0 }
    }

    /// Counts `chunk_len` more bytes. Once it has failed every later call fails too, and
    /// nothing more should be read.
    pub fn push(&mut self, chunk_len: usize) -> Result<(), Error> {
        self.seen = self.seen.saturating_add(chunk_len);
        check_size(self.seen, self.max)
    }

    /// Checks a length the peer announced (`Content-Length`) before reading any of the body:
    /// an error if it alone is more than the limit allows, counting nothing.
    pub fn check_declared(&self, declared: u64) -> Result<(), Error> {
        match self.max {
            Some(max) if declared > max as u64 => Err(Error::TooLarge { max }),
            _ => Ok(()),
        }
    }

    /// The bytes counted so far.
    pub fn seen(&self) -> usize {
        self.seen
    }
}

/// `len` bytes against `max`: an error once it is more.
pub fn check_size(len: usize, max: Option<usize>) -> Result<(), Error> {
    match max {
        Some(max) if len > max => Err(Error::TooLarge { max }),
        _ => Ok(()),
    }
}

/// The longest `Retry-After` honoured: a relay asking for more is capped at this.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(120);

/// The delay of an outer `429`'s `Retry-After` header, in the delay-seconds form, capped at
/// [`MAX_RETRY_AFTER`]. The HTTP-date form is not supported and gives `None`.
pub fn retry_after_delay(value: Option<&str>) -> Option<Duration> {
    let secs: u64 = value?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

/// The pause each relay asked for with `Retry-After`, kept per relay URL so that every request
/// through that relay waits for it, not only the one that was answered `429`.
///
/// [`note`](Self::note) records a pause when a `429` arrives; [`remaining`](Self::remaining)
/// is checked before every post, and a request is not sent while a pause is running.
/// [`RelayBackoff::global`] is the one table a process shares. Its `Debug` output gives the
/// number of relays in the table only (`<locked>` while the table is in use; formatting never
/// waits for it), never a relay URL or a pause.
#[derive(Default)]
pub struct RelayBackoff {
    not_before: Mutex<HashMap<String, Instant>>,
}

impl std::fmt::Debug for RelayBackoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never waits for the table: formatting while it is in use, by this thread included,
        // must return.
        let relays = match self.not_before.try_lock() {
            Ok(map) => Some(map.len()),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner().len()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        let mut s = f.debug_struct("RelayBackoff");
        match relays {
            Some(relays) => s.field("relays", &relays),
            None => s.field("relays", &format_args!("<locked>")),
        };
        s.finish()
    }
}

impl RelayBackoff {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide table.
    pub fn global() -> &'static RelayBackoff {
        // In the unit tests each test thread has a table of its own, as for
        // [`crate::RelaySelector::global`]: no test finds a pause another test left on a port
        // it is given again.
        #[cfg(test)]
        {
            thread_local! {
                static TABLE: &'static RelayBackoff = Box::leak(Box::default());
            }
            TABLE.with(|table| *table)
        }
        #[cfg(not(test))]
        {
            static GLOBAL: std::sync::OnceLock<RelayBackoff> = std::sync::OnceLock::new();
            GLOBAL.get_or_init(RelayBackoff::new)
        }
    }

    /// The relay at `relay_url` asked for `delay` (capped at [`MAX_RETRY_AFTER`]) before the
    /// next request. A shorter pause never cuts a running one short.
    pub fn note(&self, relay_url: &str, delay: Duration) {
        self.note_at(relay_url, delay, Instant::now());
    }

    /// [`note`](Self::note) at `now`.
    pub fn note_at(&self, relay_url: &str, delay: Duration, now: Instant) {
        let until = now + delay.min(MAX_RETRY_AFTER);
        let mut map = self.not_before.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, t| *t > now);
        let entry = map.entry(relay_url.to_string()).or_insert(until);
        if *entry < until {
            *entry = until;
        }
    }

    /// What is left of the pause the relay at `relay_url` asked for, or `None` when a request
    /// may be sent now.
    pub fn remaining(&self, relay_url: &str) -> Option<Duration> {
        self.remaining_at(relay_url, Instant::now())
    }

    /// [`remaining`](Self::remaining) at `now`.
    pub fn remaining_at(&self, relay_url: &str, now: Instant) -> Option<Duration> {
        let map = self.not_before.lock().unwrap_or_else(|p| p.into_inner());
        map.get(relay_url)
            .and_then(|until| until.checked_duration_since(now))
            .filter(|left| !left.is_zero())
    }
}

/// The key-configuration cache rules of a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachePolicy {
    /// Seconds before a signed configuration's `not_after` it is no longer used.
    pub refresh_margin_secs: u64,
    /// Whether the kept configuration is dropped before the fetch that replaces it, so that
    /// a failed fetch leaves none (rather than the stale one) to be used next.
    pub drop_before_refetch: bool,
}

impl CachePolicy {
    /// This library's `Client`, and every preset: a signed configuration is used until its
    /// `not_after` (ZIP, "Retrieval, caching and rotation") and the kept one is discarded
    /// before the fetch that replaces it after an outer `400` or `422`, so that a failed fetch
    /// leaves none to be used next.
    pub const LIBRARY: CachePolicy = CachePolicy {
        refresh_margin_secs: 0,
        drop_before_refetch: true,
    };
    /// The Android SDK: as the library (it kept the refused one; now discarded, per the ZIP).
    pub const ANDROID: CachePolicy = CachePolicy::LIBRARY;
    /// The Swift SDK: as the library.
    pub const IOS: CachePolicy = CachePolicy::LIBRARY;
    /// Slipstream: as the library (it refetched 60 s early and kept the refused one).
    pub const SLIPSTREAM: CachePolicy = CachePolicy::LIBRARY;

    /// Whether a configuration valid until `not_after` (Unix seconds; `None` for one that
    /// does not expire) may still be sealed to at `now`.
    pub fn is_fresh(&self, not_after: Option<u64>, now: u64) -> bool {
        not_after.is_none_or(|end| now.saturating_add(self.refresh_margin_secs) < end)
    }
}

/// How long the key configuration the unsigned endpoint (`/ohttp-configs`) serves may be
/// cached, in seconds: the `max-age` of its `Cache-Control` header, or
/// [`UNSIGNED_DEFAULT_CACHE_SECS`] (5 minutes) when there is none (ZIP, "Retrieval, caching and
/// rotation": "at most the `max-age` advertised"). `max-age=0` and `no-store` / `no-cache` give
/// 0: fetch again for the next request. A signed envelope is cached until its `not_after`
/// instead ([`CachePolicy::is_fresh`]).
pub fn unsigned_cache_secs(cache_control: Option<&str>) -> u64 {
    let Some(header) = cache_control else {
        return UNSIGNED_DEFAULT_CACHE_SECS;
    };
    let mut max_age = None;
    let mut no_cache = false;
    for directive in header.split(',') {
        let directive = directive.trim();
        let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
        let name = name.trim();
        if name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache") {
            no_cache = true;
        } else if name.eq_ignore_ascii_case("max-age") && max_age.is_none() {
            // An unparsable value is as good as none; a huge one saturates.
            let digits = value.trim().trim_matches('"');
            max_age = Some(
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    digits.parse::<u64>().unwrap_or(u64::MAX)
                } else {
                    UNSIGNED_DEFAULT_CACHE_SECS
                },
            );
        }
    }
    if no_cache {
        0
    } else {
        max_age.unwrap_or(UNSIGNED_DEFAULT_CACHE_SECS)
    }
}

/// The cache lifetime of an unsigned key configuration that carries no `max-age`.
pub const UNSIGNED_DEFAULT_CACHE_SECS: u64 = 300;

/// How the URL of the signed key configuration is derived from the relay's URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedConfigUrlRule {
    /// Trailing slashes trimmed, then a final `/relay` replaced by `/ohttp-configs/signed`,
    /// or that appended if the URL does not end in `/relay` (Android).
    TrimThenReplaceRelaySuffix,
    /// A final `/relay` replaced by `/ohttp-configs/signed`, or that appended (iOS).
    ReplaceRelaySuffix,
    /// `/ohttp-configs/signed` on the relay's host and port, whatever the relay's path
    /// (Slipstream).
    RelayHostRoot,
}

/// The URL of the signed key configuration of the relay at `relay_url`, under `rule`.
///
/// The relay URL is split into its origin (scheme and authority) and its path, and only the
/// path is rewritten: a final `/relay` segment is replaced, so `https://relay` (a single-label
/// host, empty path) gives `https://relay/ohttp-configs/signed`, never another host.
///
/// `relay_url` is taken as text, not parsed: pass the canonical form
/// ([`crate::OhttpConfig::relay_url`] or [`crate::canonical_relay_url`]). For other text the
/// rule applies to it as written, so a trailing `/`, a default `:443` or a dot segment gives a
/// URL other than the canonical form's (`https://relay.example/relay/` under
/// [`SignedConfigUrlRule::ReplaceRelaySuffix`] gives `.../relay//ohttp-configs/signed`).
pub fn signed_config_url(relay_url: &str, rule: SignedConfigUrlRule) -> Result<String, Error> {
    const SIGNED: &str = "/ohttp-configs/signed";
    // The origin ends where the path (or a query or fragment) starts after `scheme://`; a value
    // without `://` is all path.
    let (origin, path) = match relay_url.find("://") {
        Some(scheme_end) => {
            let rest = &relay_url[scheme_end + 3..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            relay_url.split_at(scheme_end + 3 + end)
        }
        None => ("", relay_url),
    };
    let replace = |path: &str| match path.strip_suffix("/relay") {
        Some(root) => format!("{origin}{root}{SIGNED}"),
        None => format!("{origin}{path}{SIGNED}"),
    };
    match rule {
        SignedConfigUrlRule::TrimThenReplaceRelaySuffix => Ok(replace(path.trim_end_matches('/'))),
        SignedConfigUrlRule::ReplaceRelaySuffix => Ok(replace(path)),
        SignedConfigUrlRule::RelayHostRoot => {
            let authority = origin
                .strip_prefix("https://")
                .ok_or_else(|| Error::KeyConfig("relay URL must be https".into()))?;
            if authority.is_empty() {
                return Err(Error::KeyConfig("relay URL without host".into()));
            }
            Ok(format!("{origin}{SIGNED}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outer<'a>(status: u16, content_type: Option<&'a str>, body: &'a [u8]) -> OuterResponse<'a> {
        OuterResponse {
            status,
            content_type,
            body,
        }
    }

    const PROBLEM: &[u8] =
        br#"{"type":"https://iana.org/assignments/http-problem-types#ohttp-key","status":422}"#;

    const ALL: [OuterPolicy; 4] = [
        OuterPolicy::LIBRARY,
        OuterPolicy::ANDROID,
        OuterPolicy::IOS,
        OuterPolicy::SLIPSTREAM,
    ];

    /// An outer 400 or 422 is a key refetch for every client, whatever the body says, on the
    /// first post (the request itself is not sent again, see `RefetchKeyConfig`); on a later
    /// one it is refused.
    #[test]
    fn a_400_or_422_is_a_key_refetch_for_every_client_whatever_the_body() {
        let bodies: [&[u8]; 6] = [
            PROBLEM,
            b"",
            b"nope",
            b"the HPKE key is unknown",
            b"OHTTP-KEY",
            &[0xff, 0xfe],
        ];
        for policy in ALL {
            for status in [400u16, 422] {
                for body in bodies {
                    assert_eq!(
                        classify_outer_response(&policy, &outer(status, None, body), 0),
                        OuterOutcome::RefetchKeyConfig,
                        "{status} {body:?}"
                    );
                    // The second one is permanent.
                    assert!(matches!(
                        classify_outer_response(&policy, &outer(status, None, body), 1),
                        OuterOutcome::Refused { status: s, .. } if s == status
                    ));
                }
            }
        }
    }

    #[test]
    fn no_other_status_is_a_refetch() {
        for policy in ALL {
            for status in [401u16, 403, 404, 409, 413, 426, 429, 500, 502, 503, 504] {
                for attempt in [0, 1] {
                    assert!(
                        matches!(
                            classify_outer_response(&policy, &outer(status, None, PROBLEM), attempt),
                            OuterOutcome::Refused { status: s, .. } if s == status
                        ),
                        "{status} attempt {attempt}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_body_window_bounds_what_is_counted() {
        let body = vec![b'x'; 300];
        for (policy, window) in [
            (OuterPolicy::ANDROID, 200),
            (OuterPolicy::IOS, 200),
            (OuterPolicy::SLIPSTREAM, 300),
            (OuterPolicy::LIBRARY, 300),
        ] {
            let OuterOutcome::Refused { detail, .. } =
                classify_outer_response(&policy, &outer(503, None, &body), 0)
            else {
                panic!("a 503 was not refused");
            };
            assert_eq!(detail, format!("<{window} bytes>"));
        }
        let OuterOutcome::Refused { detail, .. } =
            classify_outer_response(&OuterPolicy::LIBRARY, &outer(503, None, b""), 0)
        else {
            panic!("a 503 was not refused");
        };
        assert_eq!(detail, "");
    }

    /// No text of the relay's body reaches the refusal: it could name an address or a URL.
    #[test]
    fn a_refusal_shows_no_body_text() {
        let body = b"see https://relay.example/private-path from 192.0.2.1\r\nInjected: x";
        for policy in [
            OuterPolicy::LIBRARY,
            OuterPolicy::ANDROID,
            OuterPolicy::IOS,
            OuterPolicy::SLIPSTREAM,
        ] {
            let outcome = classify_outer_response(&policy, &outer(502, None, body), 0);
            let shown = format!("{outcome:?}");
            for part in ["relay.example", "192.0.2.1", "Injected", "see"] {
                assert!(!shown.contains(part), "{shown}");
            }
        }
    }

    /// Of the relay's `Content-Type` only a fixed media type is shown, never other text.
    #[test]
    fn a_wrong_media_type_shows_the_media_type_only() {
        let policy = OuterPolicy {
            require_response_media_type: true,
            ..OuterPolicy::LIBRARY
        };
        let shown = |value: &str| {
            let OuterOutcome::WrongMediaType { content_type } =
                classify_outer_response(&policy, &outer(200, Some(value), &[]), 0)
            else {
                panic!("a wrong label was accepted");
            };
            content_type
        };
        assert_eq!(shown("Text/HTML; charset=utf-8"), "text/html");
        assert_eq!(
            shown("text/plain; relay=https://relay.example/x"),
            "text/plain"
        );
        assert_eq!(shown("message/ohttp-res"), "message/ohttp-res");
        // A subtype that is not a common one is not shown: it could be any text.
        for value in ["text/relay-a.example", &format!("text/{}", "a".repeat(80))] {
            assert_eq!(shown(value), "text/*", "{value:?}");
        }
        assert_eq!(shown("application/vnd.relay.example+json"), "application/*");
        for value in [
            "https://relay.example/private-path",
            "relay.example/private-path",
            "relay-a.example/relay",
            "relay.example",
            "",
            "/html",
            "text/",
            "text/a/b",
            "text/invalid subtype",
            "text/html\r\nX-Injected: 1",
        ] {
            assert_eq!(shown(value), crate::NOT_A_MEDIA_TYPE, "{value:?}");
        }
    }

    #[test]
    fn an_unsigned_configuration_is_cached_for_its_max_age_or_five_minutes() {
        assert_eq!(unsigned_cache_secs(None), 300);
        assert_eq!(unsigned_cache_secs(Some("")), 300);
        assert_eq!(unsigned_cache_secs(Some("public")), 300);
        assert_eq!(unsigned_cache_secs(Some("max-age=300")), 300);
        assert_eq!(unsigned_cache_secs(Some("public, max-age=60")), 60);
        assert_eq!(unsigned_cache_secs(Some("Max-Age=\"90\", public")), 90);
        assert_eq!(unsigned_cache_secs(Some("max-age=0")), 0);
        assert_eq!(unsigned_cache_secs(Some("no-store")), 0);
        assert_eq!(unsigned_cache_secs(Some("no-cache, max-age=600")), 0);
        assert_eq!(unsigned_cache_secs(Some("max-age=abc")), 300);
        assert_eq!(unsigned_cache_secs(Some("max-age=-5")), 300);
        assert_eq!(
            unsigned_cache_secs(Some("max-age=99999999999999999999999")),
            u64::MAX
        );
    }

    /// Slipstream sliced its error body as `&body_str[..160]`, which panics inside a multi-byte
    /// character; the window here is bytes, and the text replaces what it cuts.
    #[test]
    fn a_body_cut_inside_a_multi_byte_character_is_text_not_a_panic() {
        for policy in [
            OuterPolicy::LIBRARY,
            OuterPolicy::ANDROID,
            OuterPolicy::IOS,
            OuterPolicy::SLIPSTREAM,
        ] {
            for prefix in [198usize, 199, 200, 201] {
                let mut body = vec![b'a'; prefix];
                body.extend_from_slice("é€😀".repeat(50).as_bytes());
                for status in [400u16, 422, 500, 503] {
                    let outcome = classify_outer_response(&policy, &outer(status, None, &body), 1);
                    let OuterOutcome::Refused { detail, .. } = outcome else {
                        panic!("not refused");
                    };
                    assert!(detail.ends_with(" bytes>"), "{detail}");
                    // And on the first attempt, where a 400 or 422 is decided by its status alone.
                    let _ = classify_outer_response(&policy, &outer(status, None, &body), 0);
                }
            }
        }
        // A relay URL with multi-byte characters is an error or a URL, never a panic.
        for rule in [
            SignedConfigUrlRule::TrimThenReplaceRelaySuffix,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            SignedConfigUrlRule::RelayHostRoot,
        ] {
            let _ = signed_config_url("https://ré.example/é/relay/", rule);
            let _ = signed_config_url("https://", rule);
            let _ = signed_config_url("", rule);
        }
    }

    #[test]
    fn success_and_the_media_type_are_options() {
        let sealed = outer(200, Some("message/ohttp-chunked-res"), &[]);
        for policy in [
            OuterPolicy::LIBRARY,
            OuterPolicy::ANDROID,
            OuterPolicy::IOS,
            OuterPolicy::SLIPSTREAM,
        ] {
            assert_eq!(
                classify_outer_response(&policy, &sealed, 0),
                OuterOutcome::Sealed
            );
        }
        // Any other 2xx is refused by every preset.
        let no_content = outer(204, Some("message/ohttp-chunked-res"), &[]);
        for policy in [
            OuterPolicy::LIBRARY,
            OuterPolicy::ANDROID,
            OuterPolicy::IOS,
            OuterPolicy::SLIPSTREAM,
        ] {
            assert!(matches!(
                classify_outer_response(&policy, &no_content, 0),
                OuterOutcome::Refused { status: 204, .. }
            ));
        }
        // A wrong label is accepted by every preset.
        let wrong = outer(200, Some("text/html; charset=utf-8"), &[]);
        for policy in [
            OuterPolicy::LIBRARY,
            OuterPolicy::ANDROID,
            OuterPolicy::IOS,
            OuterPolicy::SLIPSTREAM,
        ] {
            assert_eq!(
                classify_outer_response(&policy, &wrong, 0),
                OuterOutcome::Sealed
            );
        }
        let parameters = outer(200, Some("Message/OHTTP-Chunked-Res; x=y"), &[]);
        assert_eq!(
            classify_outer_response(&OuterPolicy::LIBRARY, &parameters, 0),
            OuterOutcome::Sealed
        );
    }

    #[test]
    fn size_limits_count_the_total() {
        assert!(check_size(10, Some(10)).is_ok());
        assert!(matches!(
            check_size(11, Some(10)),
            Err(Error::TooLarge { max: 10 })
        ));
        assert!(check_size(usize::MAX, None).is_ok());
        let mut guard = SizeGuard::new(Some(10));
        guard.push(6).unwrap();
        guard.push(4).unwrap();
        assert_eq!(guard.seen(), 10);
        assert!(guard.push(1).is_err());
        assert!(guard.push(0).is_err(), "a failed guard stays failed");
    }

    #[test]
    fn the_key_configuration_cap_is_64_kib_for_every_preset_and_exact() {
        for limits in [
            Limits::LIBRARY,
            Limits::ANDROID,
            Limits::IOS,
            Limits::SLIPSTREAM,
        ] {
            assert_eq!(limits.max_key_config_bytes, Some(65_536));
            let mut guard = limits.key_config_guard();
            guard.push(65_536).unwrap();
            assert!(matches!(
                guard.push(1),
                Err(Error::TooLarge { max: 65_536 })
            ));
            // A declared length is refused before any byte is read.
            let guard = limits.key_config_guard();
            assert!(guard.check_declared(65_536).is_ok());
            assert!(guard.check_declared(65_537).is_err());
            assert_eq!(limits.max_sealed_request_bytes, Some(10 * 1024 * 1024));
        }
    }

    #[test]
    fn a_stream_is_aborted_as_soon_as_it_passes_the_cap() {
        // The limit is the same for every client.
        for limits in [
            Limits::LIBRARY,
            Limits::ANDROID,
            Limits::IOS,
            Limits::SLIPSTREAM,
        ] {
            assert_eq!(
                limits.max_sealed_response_bytes,
                Some(GATEWAY_MAX_SEALED_RESPONSE_BYTES)
            );
            let mut guard = limits.response_guard();
            let chunk = 1 << 20;
            let mut chunks = 0usize;
            // Feed 1 MiB chunks of an endless stream: the cap is 257 MiB, so 257 chunks pass
            // and the 258th is refused; the guard was told of at most one chunk past the cap.
            while guard.push(chunk).is_ok() {
                chunks += 1;
                assert!(chunks < 10_000, "the guard never fired");
            }
            assert_eq!(chunks, 257);
            assert!(guard.seen() <= GATEWAY_MAX_SEALED_RESPONSE_BYTES + chunk);
        }
        assert_eq!(GATEWAY_MAX_UPSTREAM_RESPONSE_BYTES, 268_435_456);
        // A declared length over the cap is refused with nothing read.
        let guard = Limits::IOS.response_guard();
        assert!(guard
            .check_declared(GATEWAY_MAX_SEALED_RESPONSE_BYTES as u64)
            .is_ok());
        assert!(matches!(
            guard.check_declared(GATEWAY_MAX_SEALED_RESPONSE_BYTES as u64 + 1),
            Err(Error::TooLarge { .. })
        ));
        assert!(SizeGuard::new(None).check_declared(u64::MAX).is_ok());
        // Saturating, not wrapping.
        let mut guard = SizeGuard::new(Some(10));
        assert!(guard.push(usize::MAX).is_err());
        assert!(guard.push(usize::MAX).is_err());
    }

    #[test]
    fn maximal_response_with_gateway_chunk_size_fits() {
        // A response of exactly 256 MiB of plaintext, sealed with the gateway's default 16 KiB
        // chunks, must fit within GATEWAY_MAX_SEALED_RESPONSE_BYTES.
        const GATEWAY_CHUNK_SIZE: usize = 16384;
        const CHUNK_OVERHEAD: usize = 4 + 16; // length prefix + AEAD tag
        let plaintext_size = GATEWAY_MAX_UPSTREAM_RESPONSE_BYTES;
        let num_chunks = plaintext_size.div_ceil(GATEWAY_CHUNK_SIZE);
        let sealed_size = plaintext_size + num_chunks * CHUNK_OVERHEAD;
        assert!(
            sealed_size <= GATEWAY_MAX_SEALED_RESPONSE_BYTES,
            "A maximal 256 MiB response in {}-byte chunks needs {} bytes sealed, \
             but the limit is {}",
            GATEWAY_CHUNK_SIZE,
            sealed_size,
            GATEWAY_MAX_SEALED_RESPONSE_BYTES
        );
        // The overhead is about 320 KiB for a maximal response.
        let overhead = sealed_size - plaintext_size;
        assert!((320 * 1024..330 * 1024).contains(&overhead));
    }

    #[test]
    fn the_cache_margin_and_the_urls() {
        assert!(CachePolicy::ANDROID.is_fresh(Some(1000), 999));
        assert!(!CachePolicy::ANDROID.is_fresh(Some(1000), 1000));
        // Every client uses a signed configuration until `not_after`, no earlier.
        assert!(CachePolicy::SLIPSTREAM.is_fresh(Some(1000), 999));
        assert!(!CachePolicy::SLIPSTREAM.is_fresh(Some(1000), 1000));
        assert!(CachePolicy::IOS.is_fresh(None, u64::MAX));

        let url = |relay, rule| signed_config_url(relay, rule).unwrap();
        for rule in [
            SignedConfigUrlRule::TrimThenReplaceRelaySuffix,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            SignedConfigUrlRule::RelayHostRoot,
        ] {
            assert_eq!(
                url("https://relay.example/relay", rule),
                "https://relay.example/ohttp-configs/signed"
            );
        }
        assert_eq!(
            url(
                "https://relay.example/relay/",
                SignedConfigUrlRule::TrimThenReplaceRelaySuffix
            ),
            "https://relay.example/ohttp-configs/signed"
        );
        assert_eq!(
            url(
                "https://relay.example/relay/",
                SignedConfigUrlRule::ReplaceRelaySuffix
            ),
            "https://relay.example/relay//ohttp-configs/signed"
        );
        assert_eq!(
            url(
                "https://relay.example:8443/a/b?c",
                SignedConfigUrlRule::RelayHostRoot
            ),
            "https://relay.example:8443/ohttp-configs/signed"
        );
        assert!(signed_config_url(
            "http://relay.example/relay",
            SignedConfigUrlRule::RelayHostRoot
        )
        .is_err());
    }

    /// Only the path is rewritten: a single-label host at the root keeps its host.
    #[test]
    fn the_signed_url_rewrites_the_path_only() {
        for rule in [
            SignedConfigUrlRule::TrimThenReplaceRelaySuffix,
            SignedConfigUrlRule::ReplaceRelaySuffix,
            SignedConfigUrlRule::RelayHostRoot,
        ] {
            for relay in ["https://relay", "https://relay/", "https://relay/relay"] {
                let url = signed_config_url(relay, rule).unwrap();
                if rule == SignedConfigUrlRule::ReplaceRelaySuffix && relay == "https://relay/" {
                    assert_eq!(url, "https://relay//ohttp-configs/signed");
                } else {
                    assert_eq!(
                        url, "https://relay/ohttp-configs/signed",
                        "{relay} {rule:?}"
                    );
                }
            }
            assert_eq!(
                signed_config_url("https://relay:8443", rule).unwrap(),
                "https://relay:8443/ohttp-configs/signed"
            );
        }
    }

    /// The shapes a configured relay URL takes (`OhttpConfig::relay_url` is canonical: no
    /// trailing `/`), under every rule.
    #[test]
    fn the_signed_url_of_each_shipped_shape() {
        use SignedConfigUrlRule::*;
        for (relay, replaced, root) in [
            (
                "https://relay.example/relay",
                "https://relay.example/ohttp-configs/signed",
                "https://relay.example/ohttp-configs/signed",
            ),
            (
                "https://relay.example/testnet",
                "https://relay.example/testnet/ohttp-configs/signed",
                "https://relay.example/ohttp-configs/signed",
            ),
            (
                "https://relay.example/testnet/relay",
                "https://relay.example/testnet/ohttp-configs/signed",
                "https://relay.example/ohttp-configs/signed",
            ),
            (
                "https://relay.example",
                "https://relay.example/ohttp-configs/signed",
                "https://relay.example/ohttp-configs/signed",
            ),
            (
                "https://relay.example:8443/mainnet/relay",
                "https://relay.example:8443/mainnet/ohttp-configs/signed",
                "https://relay.example:8443/ohttp-configs/signed",
            ),
        ] {
            for (rule, want) in [
                (TrimThenReplaceRelaySuffix, replaced),
                (ReplaceRelaySuffix, replaced),
                (RelayHostRoot, root),
            ] {
                assert_eq!(
                    signed_config_url(relay, rule).unwrap(),
                    want,
                    "{relay} {rule:?}"
                );
            }
        }
    }

    #[test]
    fn retry_after_is_delay_seconds_capped() {
        assert_eq!(retry_after_delay(None), None);
        assert_eq!(retry_after_delay(Some(" 7 ")), Some(Duration::from_secs(7)));
        assert_eq!(retry_after_delay(Some("86400")), Some(MAX_RETRY_AFTER));
        assert_eq!(
            retry_after_delay(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            None
        );
        assert_eq!(retry_after_delay(Some("-1")), None);
    }

    #[test]
    fn a_relay_backoff_debug_shows_no_relay_url() {
        let backoff = RelayBackoff::new();
        assert_eq!(format!("{backoff:?}"), "RelayBackoff { relays: 0 }");
        backoff.note("https://relay.example/relay", Duration::from_secs(30));
        let shown = format!("{backoff:?}");
        assert_eq!(shown, "RelayBackoff { relays: 1 }");
        assert!(!shown.contains("relay.example"));
    }

    #[test]
    fn a_relay_backoff_debug_does_not_wait_for_the_table() {
        let backoff = RelayBackoff::new();
        backoff.note("https://relay.example/relay", Duration::from_secs(30));
        // Held by this very thread: a blocking lock would never return.
        let held = backoff.not_before.lock().unwrap();
        let shown = format!("{backoff:?}");
        assert_eq!(shown, "RelayBackoff { relays: <locked> }");
        assert!(!shown.contains("relay.example"));
        drop(held);
        assert_eq!(format!("{backoff:?}"), "RelayBackoff { relays: 1 }");
    }

    #[test]
    fn a_relay_backoff_debug_counts_a_poisoned_table() {
        let backoff = std::sync::Arc::new(RelayBackoff::new());
        backoff.note("https://relay.example/relay", Duration::from_secs(30));
        let poisoner = backoff.clone();
        let _ = std::thread::spawn(move || {
            let _held = poisoner.not_before.lock().unwrap();
            panic!("poisons the table");
        })
        .join();
        assert!(backoff.not_before.is_poisoned());
        assert_eq!(format!("{backoff:?}"), "RelayBackoff { relays: 1 }");
    }

    #[test]
    fn a_relay_pause_holds_every_request_through_that_relay() {
        let backoff = RelayBackoff::new();
        let t0 = Instant::now();
        assert_eq!(backoff.remaining_at("https://a/relay", t0), None);
        backoff.note_at("https://a/relay", Duration::from_secs(10), t0);
        let t3 = t0 + Duration::from_secs(3);
        assert_eq!(
            backoff.remaining_at("https://a/relay", t3),
            Some(Duration::from_secs(7))
        );
        // Another relay is not held.
        assert_eq!(backoff.remaining_at("https://b/relay", t3), None);
        // A shorter pause does not cut the running one short; a longer one extends it.
        backoff.note_at("https://a/relay", Duration::from_secs(1), t3);
        assert_eq!(
            backoff.remaining_at("https://a/relay", t3),
            Some(Duration::from_secs(7))
        );
        backoff.note_at("https://a/relay", Duration::from_secs(20), t3);
        assert_eq!(
            backoff.remaining_at("https://a/relay", t3),
            Some(Duration::from_secs(20))
        );
        // Capped, and over once it has run.
        backoff.note_at("https://c/relay", Duration::from_secs(10_000), t0);
        assert_eq!(
            backoff.remaining_at("https://c/relay", t0),
            Some(MAX_RETRY_AFTER)
        );
        assert_eq!(
            backoff.remaining_at("https://a/relay", t3 + Duration::from_secs(20)),
            None
        );
    }

    const HEADER_PRESETS: [OuterHeaders; 4] = [
        OuterHeaders::LIBRARY,
        OuterHeaders::ANDROID,
        OuterHeaders::IOS,
        OuterHeaders::SLIPSTREAM,
    ];

    #[test]
    fn every_preset_sends_the_relay_the_same_headers() {
        for preset in HEADER_PRESETS {
            assert_eq!(preset, OuterHeaders::LIBRARY);
            for trace in [None, Some("t")] {
                assert_eq!(
                    preset.relay_post(trace),
                    OuterHeaders::LIBRARY.relay_post(trace)
                );
                assert_eq!(
                    preset.key_fetch(trace),
                    OuterHeaders::LIBRARY.key_fetch(trace)
                );
                assert_eq!(
                    preset.key_fetch_plain(trace),
                    OuterHeaders::LIBRARY.key_fetch_plain(trace)
                );
            }
        }
        // Through the profiles too, which is what a foreign-function boundary hands out.
        for id in 1..=5 {
            let profile = crate::ClientProfile::by_id(id).unwrap();
            assert_eq!(profile.headers, OuterHeaders::LIBRARY, "profile {id}");
        }
    }

    #[test]
    fn the_header_sets_are_exactly_these() {
        let owned = |pairs: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
            pairs.iter().map(|&(k, v)| (k, v.to_string())).collect()
        };
        for preset in HEADER_PRESETS {
            assert_eq!(
                preset.relay_post(None),
                owned(&[
                    ("Content-Type", "message/ohttp-chunked-req"),
                    ("Accept", "message/ohttp-chunked-res"),
                    ("Accept-Encoding", "identity"),
                    ("Accept-Language", "en"),
                    ("User-Agent", "zodl-ohttp/1"),
                ])
            );
            assert_eq!(
                preset.relay_post(Some("t")),
                owned(&[
                    ("Content-Type", "message/ohttp-chunked-req"),
                    ("Accept", "message/ohttp-chunked-res"),
                    ("Accept-Encoding", "identity"),
                    ("Accept-Language", "en"),
                    ("User-Agent", "zodl-ohttp/1"),
                    ("X-Client-Trace-Id", "t"),
                ])
            );
            // No trace id on a key fetch, whether or not the posts carry one; one `Accept` per
            // endpoint.
            for trace in [None, Some("t")] {
                let signed = owned(&[
                    ("Accept", "application/json"),
                    ("Accept-Encoding", "identity"),
                    ("Accept-Language", "en"),
                    ("User-Agent", "zodl-ohttp/1"),
                ]);
                assert_eq!(preset.key_fetch(trace), signed);
                assert_eq!(preset.key_fetch_signed(trace), signed);
                assert_eq!(
                    preset.key_fetch_plain(trace),
                    owned(&[
                        ("Accept", "application/ohttp-keys"),
                        ("Accept-Encoding", "identity"),
                        ("Accept-Language", "en"),
                        ("User-Agent", "zodl-ohttp/1"),
                    ])
                );
            }
            assert_eq!(preset.accept_language, Some(RELAY_ACCEPT_LANGUAGE));
        }
    }

    #[test]
    fn every_preset_sends_the_one_fixed_user_agent() {
        fn agents(h: Vec<(&'static str, String)>) -> Vec<String> {
            h.into_iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v)
                .collect()
        }
        assert_eq!(RELAY_USER_AGENT, "zodl-ohttp/1");
        for preset in HEADER_PRESETS {
            assert_eq!(preset.user_agent, Some(RELAY_USER_AGENT));
            for trace in [None, Some("t")] {
                assert_eq!(agents(preset.relay_post(trace)), ["zodl-ohttp/1"]);
                assert_eq!(agents(preset.key_fetch(trace)), ["zodl-ohttp/1"]);
            }
        }
    }
}
