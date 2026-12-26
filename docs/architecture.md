# OHTTP Architecture

## Overview

Oblivious HTTP (RFC 9458) splits what a light wallet reveals between two parties that do not
collude:

- the **relay**, run by an independent operator, sees the wallet's IP address but only an
  encrypted blob;
- the **gateway** (this repository, run by the gateway operator) sees the request but only the relay's address.

The wallet encrypts every request with HPKE (RFC 9180) to the gateway's public key before it
leaves the device. The gateway uses the chunked variant (draft-ietf-ohai-chunked-ohttp) only, so
long answers such as a `GetBlockRange` stream back as they are produced.

## Hops

```
┌───────────────┐
│ Wallet (Zodl) │  1. obtain and verify the gateway's signed key configuration
│ zodl-ohttp-   │  2. encode the request as Binary HTTP, seal it with HPKE
│ client        │  3. POST message/ohttp-chunked-req to the relay
└───────┬───────┘
        │ sealed request (client IP visible here)
┌───────▼───────┐
│ Relay         │  forwards the body unchanged, drops client-identifying headers,
│ (independent  │  adds its own X-Request-Id and X-Relay-Secret
│  operator)    │
└───────┬───────┘
        │ sealed request (only the relay's address visible here)
┌───────▼───────┐
│ OHTTP Gateway │  authenticates the relay, checks replay, opens the request,
│ (this repo)   │  enforces the routing policy, seals the answer as it streams
└───┬───────┬───┘
    │       │ plaintext inner request
┌───▼────┐ ┌▼──────────────────────────┐
│ light- │ │ allowlisted third-party   │
│ walletd│ │ HTTP APIs (BACKENDS)      │
│ (gRPC) │ │                           │
└───┬────┘ └───────────────────────────┘
┌───▼────┐
│ Zebra  │  full node
└────────┘
```

The answer travels back the same way: the gateway seals it under a key derived from the
request's HPKE context, the relay returns it unchanged, and only the wallet can open it.

The inner request's `:authority` selects the upstream: a `GATEWAY_HOSTS` name goes to
lightwalletd, an exact `BACKENDS` alias to that alias's base URL, anything else is refused with
an inner 403. Every alias has an explicit allowlist of methods and paths (`BACKENDS_POLICY`).
Hosts that a service publishes in a server list can be served without a static entry
(`DYNAMIC_HOST_SOURCES`): the gateway reads the list periodically, serves each listed host as
itself on configured routes only, connects to public addresses only, and keeps the last accepted
list when the source fails. The gateway can publish the set of third-party hosts it carries to
wallets (`THIRD_PARTY_HOSTS_PUBLISH`), so that they need no compiled copy of it.
Only an allowlist of request and response headers crosses the gateway; credentials an upstream
needs are injected by the gateway (`BACKEND_HEADERS`) and never come from the client.

## Privacy model

| Party | Sees | Does not see |
|---|---|---|
| Relay | client IP, timing, sizes of sealed requests and responses (for typical light-wallet traffic a strong hint of which requests are transaction broadcasts, see "Request padding"), the outer headers and the URLs it is asked for | request or response content, which upstream is called |
| Gateway | request and response content, timing, sizes, the relay's address | client IP |
| Upstream (lightwalletd, third-party API) | the request the gateway forwards, the gateway's address | client IP, relay |

Linking a client address to request content requires the relay operator and the gateway
operator to combine their records. The gateway is built so that its own records do not help:

- The gateway logs no client address (it never receives one) and no request content beyond the
  method, the path (for third-party aliases, the policy pattern that admitted it, not the
  concrete path or query) and status.
- The relay's `X-Request-Id` is logged only as an HMAC under a random key that exists only in the
  memory of the running process; after a restart nobody can map relay ids to gateway log lines.
- Only `X-Client-Trace-Id`, which a client sends only when deliberately debugging, appears in
  both the relay's and the gateway's logs.
- Response padding (below) coarsens the answer sizes the relay sees, and request padding the
  request sizes; neither reliably hides a transaction broadcast or timing ("Request padding").
- Every client preset sends the relay the same outer headers, with a fixed `User-Agent` and
  `Accept-Language` (`client/INTEGRATION.md`, section 4), so the headers do not tell wallets or
  platforms apart. The HTTP stack's TLS and HTTP/2 behaviour, connection reuse and timing still
  can, and so can the key-configuration URL where the presets derive different ones. They agree
  only when the relay URL's path is exactly `/relay` or empty: every preset then fetches
  `/ohttp-configs/signed` at the relay host's root. For any other path, nested ones such as
  `/testnet/relay` included, the other presets keep the rest of the path
  (`/testnet/ohttp-configs/signed`) while Slipstream fetches the host's root.

What remains is timing and size correlation by colluding operators, which OHTTP does not
address.

## Relay authentication

`POST /gateway` requires exactly one `X-Relay-Secret` header whose value matches one entry of
`RELAY_SECRET`; anything else is an outer 401. Each entry can be named (`name=secret`), so one
gateway serves several relays and the metric `ohttp_relay_requests_total{relay}` and the log field
`relay` say which relay forwarded a request. Rotating a relay's secret means listing the old and
the new secret for that relay for the length of the switch. Secrets are compared as SHA-256
digests against every entry in constant time.

With `RELAY_SECRET_ON_KEY_CONFIG=require` the key-configuration GETs need the secret too, so the
configuration is only obtainable through a relay. `ALLOW_UNAUTHENTICATED_RELAY` removes the
check; it is meant for local tests, or for an origin that admits authorised relays by other means
(source address allowlist, mutual TLS) in front of it.

## Key configuration and rotation

The gateway's HPKE keys are X25519 private keys from `HPKE_KEYS` (or `HPKE_PRIVATE_KEY`); it
never generates one in `ohttp` mode. The suite is DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
AES-128-GCM. `/ohttp-configs` publishes the advertised keys, preferred first;
`HPKE_ACCEPT_ONLY_KEYS` are accepted for decapsulation but not published, which is what makes a
rotation safe: a key is accepted before it is advertised and after it stops being advertised
until every cached configuration has expired (procedure: `gateway/README.md`, "HPKE key
rotation"). A request sealed to a key the gateway no longer has fails with an outer 400; the
client then drops its cached configuration, fetches a fresh one and sends the request once more,
sealed afresh.

`/ohttp-configs/signed` wraps the same document in an Ed25519-signed JSON envelope bound to the
network and to a validity window (`gateway/README.md`, "Signed key configuration"). The wallet
trusts a key configuration only through that envelope.

## Key configuration discovery

A network is OHTTP-capable in a wallet only when the application passes in its configuration
at runtime: gateway host, relay URL (`https://` only), keys DNS name and signing key (raw
Ed25519, 64 hex digits), as an `OhttpConfig` per network held by an `OhttpNetworks`
(`client/src/config.rs`, `client/INTEGRATION.md` section 1). The crate carries no value of its
own. A network without a configuration has OHTTP off; an incomplete or malformed configuration,
or one sharing a value between mainnet and testnet, is refused when it is built.

1. **Through the relay.** The client fetches `GET /ohttp-configs/signed` through its relay (the
   URL is derived from the relay URL, `signed_config_url`). The relay forwards the GET to the
   gateway and returns the answer unchanged, so the gateway never sees the client's address here
   either.
2. **DNS, last resort.** If that fails, the client may read the envelope from a DNS TXT record
   named by the network's configured keys DNS name over
   DNS-over-HTTPS, JSON API, using the public resolvers in `client/src/dns.rs` (`DOH_RESOLVERS`,
   tried in order; `doh_query_url` builds the query and disables EDNS Client Subnet where the
   resolver supports the parameter). `envelope_from_doh_json` accepts only a `Status` 0 answer
   with TXT records (type 16) for exactly the queried name, concatenates the character-strings
   of the record in order (presentation format, `\"`, `\\` and `\DDD` decimal escapes), requires
   exactly one distinct TXT value, and base64-decodes it into the envelope, refusing anything
   over 64 KiB (`MAX_KEY_CONFIG_BYTES`). Without a configuration for the network this source is
   off.
   The library supplies the parsing; the wallet SDK performs the HTTPS fetch over its own
   transport.

Either way the envelope is then verified the same way (`verify_signed_config`, `client/src/signed.rs`):

- version 1, `network` equal to the network the configuration binds to the gateway host,
  `key_id` equal to the first four bytes of SHA-256 of the pinned key, a valid Ed25519 signature
  by the network's pinned key (its configured signing key) over the exact signed message;
- `not_before < not_after`, `not_after - not_before` at most 86400 s, `not_after` at most
  86400 s ahead of the device clock, and the device clock within the window widened by
  `CLOCK_SKEW_SECS` (60 s) on each side;
- the envelope at most 64 KiB, the decoded document at most 4096 bytes, repeated JSON keys
  refused, unknown fields ignored;
- the remaining policy options (base64 strictness, strict or standard Ed25519 verification) as
  the caller's `SignedConfigPolicy` sets them.

A verified configuration is used until its `not_after`. The key selected from it is the first
configuration that offers the suite.

## Replay protection and freshness

The replay check runs after the Encapsulated Request has been fully decapsulated, every chunk and
the final one included. The gateway then stores the request's replay identity in the security Redis
(`REDIS_SECURITY_URL`, no eviction) for 600 s; the same request again within that time is a replay
(outer 409). The replay identity is the SHA-256 of the request (`hdr || enc`, every chunk with its
length prefix, the final marker and the final chunk). Chunk lengths and final markers must use the
shortest varint encoding, an acceptance policy of this gateway that is stricter than RFC 9000 §16
(the first-party client always writes the shortest encoding); any other is an outer 400. A request
that does not decapsulate is an outer 400 and creates no replay entry. The check fails closed:
while the security Redis gives no verdict, a request that decapsulates gets the outer 503, unless
`REPLAY_UNAVAILABLE_FALLBACK` lets the peer stores decide it (see below); a request that does not
decapsulate gets the outer 400 in either case. Because a client seals every attempt afresh (new
ephemeral key, new ciphertext), a legitimate retry never collides with its predecessor. Upgrading
needs no store migration.

Inner requests carry `ohttp-freshness: <unix seconds>`, the client's estimate of the gateway
clock; every sealed response carries `ohttp-server-time`, from which the client learns its
offset. With `REPLAY_FRESHNESS=enforce` the gateway refuses timestamps further than
`REPLAY_FRESHNESS_WINDOW_SECS` (at most half the nonce TTL) from its clock with an inner 400
marked `ohttp-freshness: rejected`; the client corrects its offset from that response and
retries once. Together the two make an Encapsulated Request executable at most once: inside the
window its nonce is still held, outside it the timestamp is refused.

For a replicated security Redis, `REPLAY_WRITE_WAIT_REPLICAS` delays every WRITE (any inner request
not on `REPLAY_READ_ROUTES`, which defaults to the read-only lightwalletd RPCs) until its nonce is on that many replicas, so a failover of the store
cannot forget it. READs are not delayed: replaying one changes nothing and its answer is sealed
to the original client.

After a failover of such a store, the promoted primary resynchronises its replicas and cannot
acknowledge anything for a while. With replay peers (`REPLAY_PEER_URLS`, below), a WRITE whose
nonce the local primary took as new but whose acknowledgement came back short is confirmed at
the peer stores instead: the nonce must be new there too and acknowledged by the peer's own
replicas (`REPLAY_PEER_WAIT_REPLICAS`), else the WRITE fails closed as before; a peer holding the
nonce makes it a replay. The nonce is then written back to the local store until its replicas
have it. A replay is refused even if the local store lost the nonce before the write-back (for
example because the gateway that admitted it stopped), because every WRITE is also checked at the
peers (below). Without peers that acknowledge on their replicas nothing changes.

The same applies to an `async-reads` origin's WRITE check at the hub (its peer store): a short
acknowledgement there is covered by the standby stores (`REPLAY_STANDBY_URLS`, `SET NX` + `WAIT`)
or by the origin's own replica wait, and the nonce is written back to the hub.

That check costs one round trip to the hub: the `SET NX` and the hub's `WAIT` are pipelined on
one of the hub's `WAIT` connections. `WAIT` acknowledges every write its connection made before
it, so when it acknowledges, the nonce that `SET NX` stored is on the hub's replicas, which is
what a separate `SET XX` + `WAIT` established before. A short acknowledgement gets one more
attempt (`SET XX` + `WAIT`); an answer that does not tell whether the nonce was stored (an error
reply, no reply) is resolved with `SET key value NX GET` and the request's own value before the
WRITE can run, so a lost reply never turns the request's own nonce into a replay and never
admits a WRITE whose nonce another request holds.

### WRITE forwarding

A read origin far from the hub store still pays one round trip to the hub for every WRITE, and
then another to the upstream. With `REPLAY_WRITE_FORWARD_URL` it sends each WRITE instead to a
gateway next to the hub store, on that gateway's forwarded-WRITE listener
(`WRITE_FORWARD_BIND_ADDR`, authenticated with a forwarding secret, never the public port):

1. The read origin does what it does for every request: it takes the nonce of the
   Encapsulated Request at its own store, decrypts it and classifies it. A replay there is
   refused at once.
2. A WRITE is posted, as the very bytes the relay sent, to the receiving gateway, with what
   the read origin's own decision would require (a second store, a replica acknowledgement).
   That gateway declines what it cannot meet; otherwise it handles the request as one from a
   relay, always as a WRITE: it opens it with the same keys (before any store is asked, so a
   request it cannot open costs no nonce), takes the nonce (computed from those bytes, so it is
   the nonce every origin uses for them) at its own store (the hub store) with its replica wait
   and its check of every WRITE at its fallback store, then applies freshness, route policy,
   third-party rules and the upstream call. Nothing is taken on the read origin's word but the
   classification as a WRITE, which only adds checks.
3. The receiving gateway's sealed answer is streamed back unchanged. No plaintext of a request
   crosses the link between the two gateways.

Replay protection stays global and fail-closed: the WRITE runs only after the stores that
decide it took its nonce as new, now asked by the receiving gateway, which treats every
forwarded request as a WRITE and, when the read origin checks a second store, declines unless it
checks one too. Any answer of the receiving gateway other than its sealed answer or a replay
means it did not run the WRITE (a refused secret, busy, a replay store not connected, a request
it cannot open: it opens the request before taking the nonce), and so does a connection that
cannot be opened: the read origin then decides the WRITE itself, exactly as without forwarding
(the hub check, the standby stores and their fallbacks). Both paths ask the same stores for the
same nonce, so the WRITE cannot run twice; a nonce the receiving gateway took before declining
makes the local decision a replay. A WRITE that was sent and got no answer in time, or whose
connection broke, fails closed, since the receiving gateway may have run it, and so does one
whose store there gave no verdict after the nonce may have been stored (deciding it locally
would find the request's own nonce and answer a replay); the client retries
with a new Encapsulated Request. The connection is PINGed every 2 s, so a receiving gateway that
vanished without closing it is noticed within seconds. Third-party WRITEs take the same path, so
the receiving gateway's per-backend caps and third-party rules apply to them. The link must not
answer on the receiving gateway's behalf (no proxy of its own in between, so no TLS-terminating
proxy either). In cleartext (`http://`) it must also be private. With `https://` it is TLS 1.3
between the two gateways themselves (`WRITE_FORWARD_TLS` on the listener, a client certificate on
the read origin where the listener requires one, hybrid X25519MLKEM768 key exchange by default):
the forwarding client hands a connection to its HTTP/2 client only once the receiving gateway has
sent its HTTP/2 preface after the handshake, so a refused client certificate (which TLS 1.3
reports after the client's side of the handshake is done) is still "no connection" and decided
locally, never a failure after sending.

The receiving gateway's own security store must be the hub store of the read origins, its second
store their standby stores, with the same one-sided routes and fail-closed settings; the two
gateways cannot check that against each other. Its second store must never be a forwarding
origin's own store: an origin with its own replica wait and no standby stores is itself a store
others fall back to,
and the receiving gateway would find each nonce that origin took first and refuse the WRITE as a
replay, so such an origin is refused as a forwarder at startup. It must not share the read origin's own security store (it would find each
forwarded nonce already taken), and a gateway is never both: the two settings together are a
startup error.

Every WRITE that the deciding store (the local store in `failover` mode, the hub in
`async-reads`) admitted is also `SET NX` synchronously at the fallback store (the peers, or a read
origin's standby stores), and a nonce held there is a replay; an unreachable fallback store keeps
the first verdict only for a route on `REPLAY_ONE_SIDED_WRITE_ROUTES` (below) and fails any other
WRITE closed. With `REPLAY_UNAVAILABLE_FALLBACK` a deciding store that gives no verdict at
all (unreachable, a timeout, an error) is replaced by the fallback store, under the same rules:
new and acknowledged there runs, held there is a replay, anything else fails closed, and a WRITE
nonce is written back; again only READs and listed WRITE routes are decided by one store. A `failover`-mode gateway decides READs that way too (`SET NX` at the
peers, not written back: a replayed READ changes nothing), after decapsulating the request to
classify it. A request refused or failed closed after its nonce was stored stays refused for
those exact bytes; a client seals every attempt afresh, so its retry is a new nonce.

An `async-reads` origin whose own store is the fallback store (no standby stores, its own replica
wait: the standby origin and its read spoke) does the same when its own store gives no verdict:
the hub, which decides its WRITEs anyway, decides the request alone (READ: `SET NX`; WRITE on
`REPLAY_ONE_SIDED_WRITE_ROUTES`: `SET NX` + the hub's `WAIT`; any other WRITE fails closed), and a
WRITE nonce is written back to the own store. That holds with `REPLAY_PEER_FAIL_CLOSED_WRITES=0`
too (an unreachable hub is tolerated there for listed routes, an unreachable own store is not).

Such a gateway also stays healthy for a load balancer: `/healthz` answers 200
while its own store does not answer but every peer answered the last housekeeping PING (every
10 s), and 503 once no store can decide, or once the WRITEs decided at the peers keep failing
closed (`REPLAY_FALLBACK_HEALTH_FAILURES` in a row). The state can lag by one round (up to 10 s plus the peer
timeout) in either direction. WRITEs decided this way are queued for write-back to the local
store; if that queue is full, further WRITEs fail closed (`result="overflow"`) while READs keep
being served.

Why both stores: `SET NX` on one store admits a key once, so two gateways run the same WRITE
only if each found its nonce new at a store the other did not ask. One network partition is
enough for that, no second failure: cut the link between the region of the deciding store and the
region of the fallback store, and a gateway on each side reaches only its own side's store. A
gateway next to the deciding store that kept its own verdict when the fallback store did not
answer, and an origin next to the fallback store that decided there when the hub did not answer,
would both run the same sealed bytes sent to each of them (a relay can send a request twice).

So a WRITE runs only once both stores took its nonce as new: the deciding store and the second
store this gateway consults synchronously (the peers in `sync` and `failover` mode, a read
origin's confirming standby stores, the own store of an `async-reads` origin with its own replica
wait). Every path that would let it run on one store's verdict alone fails it closed
(`ohttp_replay_write_fallback_total{result="one_sided_refused"}`): an unreachable peer tolerated by
`REPLAY_PEER_FAIL_CLOSED=0` or `REPLAY_PEER_FAIL_CLOSED_WRITES=0`, an unreachable fallback store in
the check of every WRITE, and the unavailable fallback. The short-acknowledgement paths still
apply, because both stores took the nonce there and one of them has it on its replicas.

`REPLAY_ONE_SIDED_WRITE_ROUTES` lists the WRITE routes that keep the one-sided paths (empty by
default). Only a route whose upstream refuses a second copy of the same request belongs there,
such as lightwalletd `SendTransaction` (the chain never takes one transaction twice): for such a
route a partition can run the request once at each side, which the upstream turns into one
effect. A nonce admitted at one store only reaches the other by the write-back or the background
hand-off as soon as it is reachable. The check of every WRITE must run on every gateway that asks
the deciding store (gauge `ohttp_replay_fallback_check`, with the settings of the WRITE
fallback), so the unavailable fallback stays off until all of them report it.

### Final transactions a read origin cannot store

A read origin's permanent tier and cache tier are replicas of the hub's: a final `GetTransaction`
answer it fetched cannot be stored there, so the next request for the same transaction at a read
origin would miss again. Over a TLS forwarding link the read origin names such a transaction, by
its txid only, to the receiving gateway (`POST /ohttp-gateway/internal/v1/final-tx` on the same
listener, the same secret and client certificate; never over `http://`). It queues the txid after
the answer was stored and never waits for it (a full queue drops it). The receiving gateway takes
it over TLS only and stores the transaction as it stores its own answers: from its cache tier when
that holds a current answer, else from its own upstream, through every check of the permanent
tier. It never takes bytes from the read origin, so a read origin cannot plant an entry, and the
upstream behind the hub already serves the read origins' own calls, so it learns nothing new.
Both sides are bounded (a queue of 1024; each transaction once per 10 minutes at a read origin and
once per 9 at the hub, up to 4096 txids remembered, the hub forgetting at once one whose fill
decided nothing; two fills at once at the hub) and fail open: a hint lost anywhere only leaves the transaction uncached, as
before.

## Response framing: chunks and padding

Every response is a chunked OHTTP message: a response nonce, then non-final chunks of
`CHUNK_SIZE` plaintext bytes (shorter after a stall, below) and a final chunk, each sealed with AES-128-GCM under keys derived from the
request's HPKE context. Chunk boundaries never follow message boundaries. When upstream data
stalls for `CHUNK_FLUSH_MS`, the bytes collected so far go out as a shorter chunk, so a stream
keeps moving. With `RESPONSE_PADDING=on` (default) the final chunk is zero-padded to
`CHUNK_SIZE`, so a response that does not stall is a whole number of chunks and its size says
little about which blocks or transactions were fetched. `sensitive` leaves a
few small, uninformative answers unpadded.

## Request padding

The client pads every request to a fixed size class with zero bytes after the trailer section
of its Binary HTTP message (RFC 9292 §3.8), before sealing it: a `SendTransaction` to 16 KiB
(32 KiB if larger, then the next multiple of 32 KiB), every other request to the next multiple
of 4 KiB, never past what fits under the 10 MiB sealed-request cap. The padding is part of the
encoding (`encode_bhttp_request`), so every client sharing the crate has the same size classes.
The gateway skips zero padding and refuses any non-zero byte after the message. Measured cost:
none measurable for 4 and 8 KiB requests, a few milliseconds (up to about 20 ms at the median
over long paths) for 16 KiB, where the request needs a second network round of packets.

What the size classes hide from the relay (and from anyone on the network path):

- which of the small light-client calls a request is (`GetLatestBlock`, `GetTreeState`,
  `GetBlockRange` and the rest are 4 KiB each), and the exact size of what it carries;
- the exact size of a transaction: a send of up to about 16 KiB is one class, a larger one is
  known only to within 32 KiB.

What they do not hide, for typical light-wallet traffic (none of this is a guaranteed
identification; it is a strong statistical fingerprint):

- **That a request is very likely a transaction broadcast.** In typical traffic no other
  lightwalletd call comes near 16 KiB (one that lists many addresses or transaction ids can),
  so a request in the 16 KiB class or above is very likely a `SendTransaction`,
  and the relay, which knows the client's address, learns that this address very likely sent a
  transaction at that moment. It is not a certain classifier: calls to third-party APIs through
  the gateway (`BACKENDS`) are padded like every other call and can land in the same classes, or
  in others, depending on their size. Padding every request to 16 KiB would remove the size
  hint, at four times the upload of every other request on mobile connections, and would still
  leave the timing, so the classes are kept.
- **Timing.** The relay sees when each request is posted. An accepted transaction reaches the
  mempool of every node moments later, so a relay that runs a node, or anyone it shares its logs
  with, can match the time of a likely broadcast against transactions arriving in the mempool
  and so link the client's address to a transaction id with a probability that grows the fewer
  transactions arrive in that window. A transaction the node rejects never arrives, so a post is
  not always matched. The sequence and spacing of a session's requests (a sync, a send) is
  visible in the same way.
- **Response sizes and counts.** The gateway pads the final chunk of a response
  (`RESPONSE_PADDING`), so a response's size says little about which blocks were fetched, but
  the relay still sees how large each response is to within a chunk and how many requests a
  session makes.

Hiding the client's address from the relay itself, and so the link between an address and a
send, is the job of the transport below OHTTP (a wallet in Tor mode reaches the relay over Tor),
not of the padding.

## Multiple origins

Several gateways can serve one gateway host name, for example behind a load balancer that
routes by geography or fails over between origins. They then must share the HPKE keys, the
signing seed and the relay secrets; `ohttp_key_config_info` and the startup log line let an
operator check that every origin publishes the same configuration (identical envelopes within an
issuance slot, because signing is deterministic). `ORIGIN_ID` labels logs and metrics; it is never
sent to clients.

Replay protection spans origins when each one lists the others' security Redis in
`REPLAY_PEER_URLS`: a nonce held by any store is a replay. `REPLAY_PEER_MODE` chooses how:

- `sync`: every nonce is written to every peer before the request runs;
- `async-reads`: READ requests (`REPLAY_READ_ROUTES`) are checked locally and replicated in the
  background, WRITEs stay synchronous; when replication lags or a peer fails, READs fall back to
  the synchronous path until the peers have recovered;
- `failover`: every request is checked locally and replicated in the background, for an
  active/passive pair whose passive store must already hold every nonce when traffic moves.

A standby origin, one that runs WRITEs on its own store only while the peers' store is
unreachable, refuses a replay of a WRITE only if its store already holds the nonce. The origin
that owns the shared store replicates its own requests there (`failover`); an origin that checks
its WRITEs at the shared store lists the standby store in `REPLAY_STANDBY_URLS`, which hands every
WRITE nonce it admits to that store in the background. In the other direction, a WRITE the standby
ran on its own store reaches the shared store once it is reachable again; until the standby has
reconnected (backoff up to 5 s) an origin checking only at the shared store would not see it.

The settings that decide what happens when a peer is unreachable (`REPLAY_PEER_FAIL_CLOSED`,
`REPLAY_PEER_FAIL_CLOSED_WRITES`, `REPLAY_PEER_WAIT_REPLICAS`, `REPLAY_LOCAL_WAITAOF_MS`) are
described in `gateway/CONFIG.md`. Without `REPLAY_PEER_URLS` none of this is active.

## Bounded resources

Every input is bounded before it is processed: the Encapsulated Request (10 MiB, read within
30 s), concurrent requests, concurrent upstream calls in total, per alias and per lightwalletd
call class (long scans cannot starve `SendTransaction` or `GetLatestBlock`), `GetBlockRange`
spans, upstream response size and time, and the request header read time per connection. All
limits are in `gateway/CONFIG.md`. Malformed `:authority` and `:path` values are refused before
any upstream URI is built, and the URI built is checked against the selected upstream.
