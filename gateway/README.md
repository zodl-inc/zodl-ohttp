# OHTTP Gateway

The Oblivious Gateway Resource (RFC 9458) for Zcash light wallets, in Rust. It accepts chunked
Encapsulated Requests (draft-ietf-ohai-chunked-ohttp) from authorised relays only, opens them
with HPKE (RFC 9180), forwards the Binary HTTP (RFC 9292) inner request to lightwalletd (gRPC)
or to an allowlisted third-party HTTP API, and seals the answer back to the client as it
streams.

The crate is `zodl-ohttp-gateway` (library `zodl_ohttp_gateway`, binary `zodl-ohttp-gateway`). It is
not published on crates.io and is unrelated to the `ohttp-gateway` crate there; it is built into
the `ohttp-gateway` image only, whose name is unchanged; its binary is
`/app/zodl-ohttp-gateway`, the image's entrypoint.

Every setting is a key of the configuration files (named after the environment variable it
replaces, which only `backfill` still reads): see [CONFIG.md](CONFIG.md). The design, privacy model
and protocol details are in [../docs/architecture.md](../docs/architecture.md); logs and
metrics in [../docs/observability.md](../docs/observability.md).

## Endpoints

Public listener (`PORT`, default 8080):

| Path | Method | Answer |
|---|---|---|
| `/gateway` | POST | An Encapsulated Request, `Content-Type: message/ohttp-chunked-req`, with `X-Relay-Secret`. Answers `message/ohttp-chunked-res`. |
| `/ohttp-configs` | GET | The key configuration, `application/ohttp-keys` (RFC 9458 §3), `Cache-Control: max-age=300`. |
| `/ohttp-configs/signed` | GET | The signed key configuration envelope (JSON, below), `Cache-Control: max-age=300`. 503 without `CONFIGS_SIGNING_SEED_HEX`. |
| `/healthz` | GET | `200 ok` while replay protection works, lightwalletd is reachable and recent lightwalletd calls did not fail too often (`HEALTHZ_LWD_ERROR_RATIO`), else `503 unavailable`. Replay protection works while the security Redis answers and its connection reaches a primary (not while its last `ROLE` said replica, or a reconnect after a failover signal has been pending for more than 2 s), or, with `REPLAY_UNAVAILABLE_FALLBACK` (`failover` mode, or `async-reads` whose own store is the fallback store: `ohttp_replay_local_fallback` 1), while it does not but every peer store answers and decides in its place (`ohttp_replay_serving_via_fallback`) and the WRITEs decided there do not keep failing (`REPLAY_FALLBACK_HEALTH_FAILURES`). At startup it also waits (`REPLAY_STARTUP_STORES_WAIT_SECS`, default 10 s) until the replay peers and standby stores are connected, each with an open `WAIT` connection where its replica acknowledgement is required, and the local `WAIT` pool has a usable connection. Unauthenticated, no I/O, no details in the body: a monitor path for a load balancer. |
| `/health/startup` | GET | `200` once the process is listening and the startup gate of the replay stores is open (`503 starting` while it waits, as for `/healthz`, at most `REPLAY_STARTUP_STORES_WAIT_SECS`). Does not depend on lightwalletd. |

Inside OHTTP only (an inner request to a `GATEWAY_HOSTS` name; not a path of the public
listener): `GET /ohttp-gateway/v1/third-party-hosts`, the third-party hosts this gateway carries
and their routes, for wallets, when `THIRD_PARTY_HOSTS_PUBLISH` is set (see
[CONFIG.md](CONFIG.md), "The host list for wallets").

Any other method on these paths, and any other path in `ohttp` mode, answers `426`. With
`RELAY_SECRET_ON_KEY_CONFIG=require` the two key-configuration GETs need `X-Relay-Secret` too.

Observability listener (port 9090, bind address `INTERNAL_BIND_ADDR`; keep it internal):

| Path | Answer |
|---|---|
| `/health`, `/health/live` | `200` while the process runs, with lightwalletd reachability in the body. |
| `/health/ready` | `503` once lightwalletd has been unreachable for more than 60 s, else `200`. |
| `/metrics` | Prometheus text format. |

### Outer status codes of `POST /gateway`

Failures before the request is opened cannot be sealed and are plain outer statuses:
`401` (missing, duplicated or wrong `X-Relay-Secret`), `426` (wrong content type), `413`
(body over 10 MiB), `400` (body unreadable, or the request does not decapsulate: unknown key
id, malformed or forged ciphertext), `409` (replay: the same Encapsulated Request was seen
within the nonce TTL; a replay found only at a peer origin is answered inside the sealed
response instead), `503` (in-flight limit reached, with `Retry-After: 1`; or replay
protection unavailable). Everything after decapsulation, errors included, is a sealed inner
response: inner `403` for an unknown or malformed authority or an operation not allowed by the
policy, inner `400` for a malformed path or a stale request, gRPC statuses for lightwalletd
calls.

## Build and run

```bash
cargo build --release            # binary target/release/zodl-ohttp-gateway
cargo test                       # store-backed tests need a Redis on 127.0.0.1:6379 and fail without it;
                                 # OHTTP_TEST_ALLOW_NO_STORE=1 skips them instead (ignored when CI is set)
docker build -t ohttp-gateway -f Dockerfile ..  # context: the repository root
```

A minimal local run (two Redis databases, a lightwalletd on 9067). The gateway reads its
configuration from the files on its command line only (CONFIG.md), secrets from files:

```bash
mkdir -p local/secrets && chmod 700 local/secrets
echo "local=$(openssl rand -hex 32)" > local/secrets/relay_secrets
echo "1:$(openssl rand -hex 32)" > local/secrets/hpke_keys
openssl rand -hex 32 > local/secrets/configs_signing_seed
cat > local/gateway.toml <<'TOML'
schema = 1
gateway_hosts = ["ohttp-gateway.example"]

[secrets]
relay_secrets = { file = "local/secrets/relay_secrets" }
hpke_keys = { file = "local/secrets/hpke_keys" }
configs_signing_seed = { file = "local/secrets/configs_signing_seed" }

[settings]
relay_secrets = { secret = "relay_secrets" }
hpke_keys = { secret = "hpke_keys" }
configs_signing_seed_hex = { secret = "configs_signing_seed" }
TOML
cat > local/host.toml <<'TOML'
schema = 1

[settings]
network = "testnet"
lwd_addr = "localhost:9067"
redis_url = "redis://127.0.0.1:6379/0"
redis_security_url = "redis://127.0.0.1:6379/1"
TOML
cargo run --release -- --config local/gateway.toml --host-config local/host.toml --check-config
cargo run --release -- --config local/gateway.toml --host-config local/host.toml
```

TLS is terminated in front of the gateway. The relay simulator (`../relay-simulator`) and the
e2e client (`../e2e-client`, `../scripts/test-e2e.sh`) exercise a running gateway end to end.

`zodl-ohttp-gateway backfill` fills the permanent block tier from lightwalletd and exits; it
reads its configuration from the environment, the one exception (CONFIG.md,
"`zodl-ohttp-gateway backfill`").

## Signed key configuration

`GET /ohttp-configs/signed` returns:

```json
{
  "v": 1,
  "network": "mainnet",
  "configs": "<base64 of the application/ohttp-keys document>",
  "not_before": 1699999700,
  "not_after": 1700021300,
  "key_id": "<first 4 bytes of SHA-256 of the signing public key, hex>",
  "sig": "<base64 Ed25519 signature>"
}
```

The signature covers `"zodl-ohttp-configs-v1" || 0x00 || network || 0x00 || u64be(not_before) ||
u64be(not_after) || configs` (the decoded document). Envelopes are issued per one-hour slot:
`not_before` is the slot start minus 300 s and `not_after` the slot start plus 21300 s, so every
envelope is valid for 21600 s (`MAX_ISSUED_VALIDITY_SECS`) and overlaps the next one by five
hours. Ed25519 is deterministic, so every gateway with the same seed, network and keys serves the
identical envelope within a slot. Clients pin the public key of `CONFIGS_SIGNING_SEED_HEX` in
their OHTTP configuration; `../docs/signed-configs-test-vector.json` is a test vector with a test key.

## HPKE key rotation

`HPKE_KEYS` and `HPKE_ACCEPT_ONLY_KEYS` below are the settings `hpke_keys` and
`hpke_accept_only_keys`, each a secret file; a phase is a change of those files and a restart.
A key is accepted before it is advertised and stays accepted after it is no longer advertised,
long enough for every cached configuration to expire. Signed envelopes live 21600 s, so a key
must stay accepted for **21720 s after the last moment it was advertised** (21600 + 120 s of
margin); the unsigned `/ohttp-configs` (`max-age=300`) needs less. When several origins serve one
gateway name, each phase must be running on all of them before the next starts. Rotating from key
A (id 1) to key B (id 2):

| Phase | `HPKE_KEYS` (advertised) | `HPKE_ACCEPT_ONLY_KEYS` | Before the next phase |
|---|---|---|---|
| 0 | `1:A` | - | - |
| 1 accept | `1:A` | `2:B` | every origin runs phase 1 |
| 2 advertise | `2:B,1:A` (B preferred) | - | every origin runs phase 2 |
| 3 stop advertising A | `2:B` | `1:A` | 21720 s after the last origin stopped advertising A |
| 4 retire A | `2:B` | - | - |

Check each phase with the startup log line "HPKE key configuration loaded" (`key_ids`,
`accept_only_key_ids`, `key_config_fingerprint`) and the metric `ohttp_key_config_info`. A
client that still holds a retired key gets an outer 400, refetches the configuration and retries
once, so an emergency revocation can skip the waits at the cost of one extra round trip per
client.

## Caching

The cache is consulted only after the authority has been resolved: only requests for the
gateway's own lightwalletd are served from or stored in the lightwalletd caches, and only
successful answers (HTTP 200, grpc-status 0) are stored. There are no TTLs; entries are tied to
chain state:

- A chain follower (one leader per network, elected through a Redis lock) polls the tip and
  keeps a height-to-hash index of recent blocks. On a reorg it walks back to the fork point and
  deletes the affected index entries and cached blocks, nullifiers and tree states. A
  lightwalletd answering with a lower tip on the indexed chain is behind, not a reorg. A leader
  whose stored tip stops moving while another process's lightwalletd is ahead is replaced by
  that process (`CHAIN_TIP_STALE_SECS`). The tip, every index entry with its block and every
  deletion of a reorg are written only while the writer holds the lock with its own token, so
  a leader replaced during a slow tick cannot write the index of another fork, delete what its
  successor wrote or move the tip back. Followers keep the tip fresh only while the leader
  confirms it (`{chain}tip_seen`); the leader confirms a tip only for 10 minutes after it
  moved (`{chain}tip_at`, whichever process wrote it), so a lightwalletd stuck at or behind the
  tip cannot keep it fresh, and one that stays behind gives the lock up. A tip's age is at
  least as long as a process has read the same stored record on its own clock, so a `tip_at`
  ahead of a process's clock delays neither its stale-leader probe nor, after it takes the
  lock, the end of the confirmations by more than the bound after its first read of that
  record. A process that takes the lock over a tip whose `tip_at` is more than 2 s ahead of
  its clock replaces it, with its first confirmation and in the same script, by the time it
  counts the tip's age from, so followers read that age too; a leader whose own clock stepped
  back does the same for a `tip_at` that is left that far ahead, and counts its confirmation
  bound on its local clock as well. A tip that moves while `tip_at` stays (a leader that writes neither key, after a
  rollback) is followed as one without `tip_at`, unless the stamp the leader writes with
  every `tip_at` (`{chain}tip_stamp`, in the same script) vouches for the read: it names
  exactly that tip and time, the process remembers no leftover verdict for that time, and it
  did not read the same stamp value before next to another stored tip. When only the stamp
  key is lost afterwards (evicted) while that tip and time stay, what it vouched for stands. A tip a
  follower serves from its own lightwalletd ahead of a stale leader is dropped when the stored
  chain forks under it, when the lock is taken while that cannot be checked, and, as leader,
  when it indexes a lower tip of another fork.
- Blocks (`GetBlockRange` per block, `GetBlock`, `GetBlockNullifiers`) are served only while
  their hash matches the index; final blocks can live in the permanent tier
  (`PERMANENT_REDIS_URL`). `GetTreeState`, mined `GetTransaction` and `GetSubtreeRoots` entries
  are validated against the index the same way. A `GetTransaction` answer mined 100 or more
  below the tip also goes to the permanent tier, bound to the tier's block at its height,
  when that block lists the transaction, or, for a transaction it leaves out (one without
  shielded parts), when the light client server's listing of the same block with the
  transparent pool lists it (`GetBlockRange` of that height with `poolTypes` `TRANSPARENT`,
  only on a store that takes writes, off the request path, two at a time per process, the
  listings of the last 64 heights kept, at most 262144 txids; `PERMANENT_TX_TRANSPARENT`), and is
  served from there when the
  cache tier has no current entry (waiting at most 500 ms for it), while that block and the
  index still name the block it was bound to (with no index entry, only below the index
  window): a repaired height stops serving the transactions of the block it replaced, and a
  gateway whose permanent store takes writes deletes them when it reads them. Remote read
  origins with a replicated permanent store serve them from their replica; a final answer such a
  read origin cannot store is named (its txid only, over the TLS forwarding link) to the gateway
  at the hub, which stores it from its own upstream with the same checks
  (`REPLAY_WRITE_FORWARD_TX_HINTS`, `ohttp_final_tx_hints_total`). Final answers found
  in the cache tier are copied there, once per key and at most four at a time per process. Only
  the canonical form of the request is kept there (`POST`, `application/grpc`, a `TxFilter`
  holding only the 32-byte txid), so a transaction has one entry. At most 4 GiB of such
  answers are written (`perm:{network}:txbytes:v1` counts them, reserved before each write and
  returned when the budget was passed or an entry was already there). Tip-scoped answers (`GetLightdInfo`,
  `GetLatestTreeState`, `GetAddressUtxos*`) are keyed by the tip hash; a `GetLatestTreeState`
  answer is stored and served only when its height and hash are that tip, a `GetLightdInfo`
  answer only when its `blockHeight` is at least the tip height (no hash to compare: an
  instance behind is caught, one on another fork at the same height is not). `GetLatestBlock` is
  answered from the follower's tip.
- `GetMempoolStream` subscribers share one upstream stream per process; identical upstream calls
  in flight are coalesced; `SendTransaction` is never cached or coalesced.
- A shared epoch counter in the security Redis is part of every cache key: incrementing it
  flushes every cached answer at once. Each security store keeps its own counter, so a flush of
  several origins is one increment per store. While the security Redis gives no answer (the peer
  stores decide in its place) a change of a replay peer's counter against the value last seen
  for that store (or a peer never seen) is taken as such a flush and the gateway moves to a
  fresh random epoch (`ohttp_epoch_bump_seen_at_peer_total`); once its own store answers again,
  that store's counter applies again, so increment it too.
- Third-party answers are cached only for the routes in `THIRD_PARTY_CACHE_ROUTES`.

## Timeouts and relays

A relay typically closes a response that stays silent for too long between bytes. The gateway
keeps long answers moving: `GetMempoolStream` ends cleanly after `LONG_POLL_MAX_INITIAL_SILENCE_SECS`
without a first message and `LONG_POLL_IDLE_SECS` after the last one; `text/event-stream`
answers get keep-alive comments every `SSE_KEEPALIVE_SECS`; partial data is flushed as a short
chunk after `CHUNK_FLUSH_MS`. Every upstream call is bounded by `LWD_TIMEOUT_SECS` in total, and
a lightwalletd call by its class: an RPC with one answer by `LWD_UNARY_TIMEOUT_SECS`, a
server-streaming RPC by `LWD_STREAM_IDLE_SECS` of silence (for the head and between frames),
`SendTransaction` by `LWD_SEND_TIMEOUT_SECS` (default `LWD_TIMEOUT_SECS`). An
upstream that sends no response head at all (an unresponsive backend) can still exceed a relay's
silence limit; the client then sees the relay's error.

A lightwalletd connection must be established within `LWD_CONNECT_TIMEOUT_MS`. A call that could
not connect, or whose connection ended before the request was written to it, is sent once more;
a read (every lightwalletd RPC except `SendTransaction`) is also
sent once more when it got a transport error. With `LWD_ENDPOINTS`, a read without a response head
after `LWD_HEDGE_DELAY_MS` (default half of its head deadline) is also sent to another instance
while the first attempt keeps running: the first head wins, and the other attempt is not
counted as a failure. It is not cancelled at that point (a cancelled call can cost the node
behind lightwalletd an RPC slot): it runs to its end in a task of its own and its answer is
discarded. It is still cancelled when `LWD_HEDGE_MAX_INFLIGHT` such attempts are running
already, when it has no response head at the call's head deadline, and when reading its body
takes more than 10 s or 8 MiB (see `LWD_HEDGE_DELAY_MS` and `LWD_HEDGE_MAX_INFLIGHT` in
[CONFIG.md](CONFIG.md)). Heavy calls, `GetMempoolStream` and the transparent-address RPCs
are not hedged; hedges are bounded by `LWD_HEDGE_MAX_INFLIGHT` and to one in ten reads (six a
minute are always allowed). The second attempt goes to another lightwalletd instance, and an
instance that failed, or lost two hedges in a row, is skipped for 30 s. A `SendTransaction` that may have reached lightwalletd is never
sent a second time by the gateway (only a connect error, and an error by which the HTTP client
says the request was not written, are followed by the one retry; every other error fails it), and a call that fails after its response head arrived is not
retried.

## Third-party host list: wallet integration

For wallet SDKs. A wallet sends a third-party request through the gateway only when it knows
the gateway carries the host; anything else it refuses, and it never falls back to a direct
connection. A compiled copy of the gateway's hosts goes stale whenever the gateway's set
changes, so the gateway publishes the set (`THIRD_PARTY_HOSTS_PUBLISH`, see
[CONFIG.md](CONFIG.md)).

**Request.** An ordinary OHTTP request to the gateway that carries the third-party hosts, with
the inner request

```
GET /ohttp-gateway/v1/third-party-hosts
:authority  <the gateway's own host name, as for lightwalletd calls>
if-none-match: "<revision>"        (optional, when a list is held)
```

No body, no query, no credential. The path exists only inside OHTTP; a plain HTTPS request to
it is not answered.

**Answer.** `200`, `content-type: application/json`, `cache-control: max-age=<max_age_secs>`,
`etag: "<revision>"`:

```json
{"version":1,"revision":"5b0c1d9e7a3f2c44","scope":"all","max_age_secs":300,
 "hosts":[{"host":"query.example.org:8443","routes":["GET /root","POST /v1/query"],"pq":true},
          {"host":"api.example.org","routes":["GET /*","POST /*"],"pq":false}]}
```

- `host`: exactly what the wallet puts in `:authority` to reach that host through the gateway:
  a lower-case name, with `:port` only for a port other than 443. Compare whole values,
  case-insensitively; no suffix or wildcard matching.
- `routes`: what the gateway forwards to the host, `METHOD /path`: `*` as method means any;
  a path ending in `/*` is a prefix on a segment boundary (`/a/*` matches `/a` and `/a/b`, not
  `/ab`), any other path is exact (a query string may follow). Informational for a wallet: the
  gateway enforces them (inner `403 policy denied`).
- `pq` (optional, hosts read from published server lists only): `true` when the gateway's last
  probe of the host (a handshake configured as its request connections are, the certificate
  verified) agreed on a hybrid (ML-KEM) TLS key exchange; `false` when it agreed on a classical
  group or TLS 1.2. Absent: unknown (not probed yet, nothing authenticated learned, a host of
  the static configuration, an older gateway). The gateway offers the hybrid group first on
  every connection either way; `pq` describes the host when probed, not one particular
  connection. Where a service offers several servers for one purpose, prefer `true`, then
  unknown, then `false`, keeping the service's order within each (the client crate:
  `ThirdPartyHosts::filter_servers_pq_first`, `CarriedServers::choose`). A non-boolean value
  reads as absent. It is a preference, not a guarantee: it never makes a server usable or
  unusable. `CarriedServers::choose` takes the first usable server marked `true`; when none is
  usable, the first usable unknown one; only then the first usable one marked `false` (the
  service's order within each group). A server marked `false` is chosen only when no server
  marked `true` and no unknown one is usable. Making the gateway's probes of a host fail moves it
  to unknown (the gateway counts hosts unknown for a day for an alert); it does not make it
  unreachable.
- Order: the hosts with `pq: true` first, then those without `pq`, then `pq: false`, each group
  by name. Nothing may
  depend on the order: the order to try a service's servers in comes from the service's own
  list, preferring `pq: true` among them.
- `scope`: `all`: the list is every third-party host this gateway carries; a host that is
  not in it is not carried. `dynamic`: the list holds only the hosts the gateway reads from
  published server lists; hosts the gateway carries by static configuration are not in it,
  so for those the compiled list stays in force. A gateway meant to replace the compiled list
  publishes `all`.
- `revision`: names this document (it changes when anything in it changes). `304` (no body)
  answers an `if-none-match` that carries it: keep the held list and restart its lifetime.
- `max_age_secs`: how long to use the list before asking again.
- `version`: `1`. Unknown top-level or per-host fields must be ignored; a document with another
  `version` must be treated as no list.

**No list.** A gateway that does not publish the list answers this request like any other
unknown lightwalletd path (an inner `403`, a gRPC error or a `404`, depending on its
configuration). A gateway that publishes it but has no complete list answers an inner `503`: until
every published server list it reads has been read once since the process started (one that
keeps failing keeps it at `503`), or if the document would exceed 256 KiB. Treat every answer that is not
a `200` with a parsable `version` 1 document (or a `304` for a held revision), any transport
error, and any body larger than 256 KiB (the gateway never sends a larger one) as "no list":
keep what is held, the bootstrap list if nothing was fetched yet.

**What a wallet should do.**

1. The allowed hosts are, at any moment:
   - before any list was fetched: the compiled (bootstrap) list;
   - while the list held has `scope` `all`: exactly the hosts of that list (a host it lacks
     is not carried by the gateway, whatever the compiled list says);
   - while the list held has `scope` `dynamic`, or a `scope` the wallet does not know: the
     hosts of that list plus the compiled list.

   "The list held" is the last one fetched successfully; it replaces the one before it as a
   whole, also when its `scope` differs. A gateway is expected to keep its `scope`.
2. Fetch the list through OHTTP, from the same relay and gateway pair that carries the
   third-party requests. Never fetch it directly.
3. Hold it in memory for `max_age_secs` (clamp to 30 s..24 h, the range a gateway can set).
   When it is older, refresh in the background (one fetch at a time) and keep using the held
   list meanwhile. After a failed refresh keep the held list and retry with backoff (for
   example 30 s, doubling to 5 min).
4. Allow a third-party request when its `host[:port]` is an allowed host by rule 1. Refuse
   everything else as before. Never send a refused request directly.
5. When choosing among the servers a service's own discovery document offers, drop the ones
   the gateway does not carry and use the rest; fail only when none is left. For a host that
   is not allowed by rule 1, one refresh (if the list is older than a few seconds) before
   refusing picks up a host that was added since.
6. Replicas of a gateway refresh independently, so for a short time one replica can list a host
   another does not serve yet. An inner `403` with the body `unknown authority` for a listed
   host means that: try another server of the service, and refresh the list (at most once per
   30 s for this reason).
7. The list is per gateway. A wallet that talks to more than one gateway (one per network)
   keeps one list per gateway.

The list tells a wallet where the gateway will forward. It does not authenticate the hosts:
which servers a wallet uses still comes from the service's own discovery and its checks.

The client crate implements these rules (`zodl-ohttp-client` from 2.1.0: `ThirdPartyHosts`,
`third_party_hosts_request`, `read_third_party_hosts`; `client/INTEGRATION.md`, section 5), so
a wallet built on it calls the crate instead of implementing them again.

## Metrics

All metrics are registered in `src/health.rs` and served on `:9090/metrics`. Request ids and
trace ids are never labels. `network` is `NETWORK`.

| Metric | Labels | Meaning |
|---|---|---|
| `ohttp_requests_total` | `status, mode, network, hop, method, http_status, grpc_status, backend, route_class, relay, kem, traffic` | Requests by outcome. `relay`: the `RELAY_SECRETS` entry that authenticated the request (on the receiving gateway of a forwarded WRITE, the `WRITE_FORWARD_SECRETS` entry), `-` without relay authentication or before it ([docs/observability.md](../docs/observability.md)); a relay named `-` cannot be told apart from that `-`. `kem`: the HPKE suite of the request's key (`x25519`, `mlkem1024p384`), `-` before the request was decapsulated. Every per-request counter and histogram recorded after decapsulation carries the same `kem` label (each such row lists `kem`; CHANGES has the full list); on those, `-` means recorded before the request was decapsulated (a decryption error) or on a task of its own: a background prefetch or refresh, a copy to the permanent tier, the async replication of nonces (`ohttp_replay_peer_total`), the chain follower's fetches (`ohttp_lwd_tip_learned_total`), the losing attempt of a hedged read once detached (`ohttp_lwd_hedges_total{event="loser_expired"}`), and a cache fill (which runs detached even for one request), so what a fill records (such as the results of `ohttp_cache_requests_total` that storing an answer records, or the lightwalletd permit waits of a cached method) carries `-`. So `sum by (backend, rpc, kem) (rate(ohttp_request_duration_seconds_count[5m]))` tells, per route, how many answered requests used the hybrid suite at the gateway the relay reached (a forwarded WRITE is observed at the read origin only). Not labelled: what is recorded before or at decapsulation (`ohttp_relay_requests_total`, `ohttp_relay_request_id_total`, `ohttp_admission_rejected_total`, `ohttp_decrypt_errors_total`; `ohttp_decapsulate_duration_seconds` has its own `kem`), the response-side `ohttp_response_class_spill_total` and `ohttp_response_wire_budget_exceeded_total`, which already had `kem`, the metrics of background or per-connection work (replication, write-back, store reconnects and fallback health, the chain follower and its tip polls, the final repair, the mempool fan-out, the connections of WRITE forwarding, dynamic hosts and query value sources, relay weights, the key envelope), and gauges and info metrics. `traffic`: `synthetic` for a request whose outer request carried a valid `X-Client-Trace-Id` (synthetic checks, test tools and debug builds send one; release clients do not) or whose decapsulated request carries exactly one inner field `x-ohttp-synthetic: 1` (from its BHTTP parse on, see below), else `user`; the outer signal is taken when the request arrives, so refusals carry it too. The same `traffic` label is on `ohttp_request_duration_seconds`, `ohttp_request_processing_duration_seconds` and `ohttp_request_body_read_duration_seconds`, so user traffic is `traffic="user"` in each; the other per-request metrics are not split (see [docs/observability.md](../docs/observability.md)). A read origin marks a forwarded synthetic WRITE with one header bit (`x-write-forward-traffic: synthetic`, never the trace id), so the receiving gateway labels it the same, its declines included (a valid `X-Client-Trace-Id` on the forwarded request counts too, as at a relay entry). A relay cannot read or drop the inner field; the gateway's parser removes it, so no backend sees it; it is one bit, no identifier. What is recorded before the parse (relay authentication, admission, the body read's refusals, `decrypt_error`, `replay`, `replay_unavailable`, `parse_error`) carries only the outer signal. A sender that sets only the trace id (a debug build, another tool) is still `user` through a relay that drops it. The class is asserted by the sender: any sender can label its requests `synthetic`, so error, abuse and saturation alerts should aggregate over `traffic`. |
| `ohttp_request_duration_seconds` | `network, hop, backend, rpc, kem, traffic` | Request duration (histogram). `kem`: the HPKE suite of the request's key (`x25519`, `mlkem1024p384`), as in `ohttp_requests_total` (`-` there: see that row). `traffic`: `synthetic` or `user`, as in `ohttp_requests_total`. |
| `ohttp_traced_request_duration_seconds` | `network, hop, backend, rpc, kem` | **Deprecated** (kept for one release; to be removed in the next): the same observations as `ohttp_request_duration_seconds{traffic="synthetic"}`, without the `traffic` label. Use `ohttp_request_duration_seconds{traffic="user"}` for real-user latency instead of the old `main - (traced or main * 0)` subtraction: un-aggregated it now returns the full duration, synthetic traffic included, without an error (no `main * 0` series matches a traced one), so aggregate both sides without `traffic` or use `{traffic="user"}`. Same buckets; observed for synthetic requests (an outer `X-Client-Trace-Id` or the inner `x-ohttp-synthetic` marker); only answered requests (refusals record no duration). `kem`: as in `ohttp_request_duration_seconds`. |
| `ohttp_request_processing_duration_seconds` | `network, hop, backend, rpc, kem, traffic` | Each observation of `ohttp_request_duration_seconds` (same labels and buckets) counted from the moment the request's body was read in full instead of the start of its handling, so the time the body took to arrive is not in it. It still holds everything after the read: decapsulation, the replay check, upstream calls and, at a read origin, the forwarding of a WRITE; like `ohttp_request_duration_seconds` it ends when the answer is dispatched (a streamed answer's transfer is not in it). A relay that streams the request body as it arrives from the client adds the client's upload time to the request duration, not to this one. Synthetic requests are `traffic="synthetic"` (there is no traced copy of it). It is not the difference of the two histograms, which cover different requests and labels: the subtraction is done per request. `kem`: the suite of the request's key; `traffic`: as in `ohttp_requests_total`. |
| `ohttp_request_body_read_duration_seconds` | `network, relay, kem, traffic` | Time from the start of the handling of an Encapsulated Request until its body was read in full (histogram, 0.5 ms to 30 s, the body read deadline): the checks before the read (relay authentication, content type, admission) and the transfer of the body to the gateway. Small for a small body that a relay or load balancer buffered; with a relay that streams the request body, it adds the time the rest of the body took to arrive from the client. Observed once per request whose body was read in full, refusals after that included (a request that does not open, a replay); not for a request refused before the read or whose body was not read in full (`request_too_large`, `body_unreadable`, the body budget's `gateway_busy`). `relay`: as in `ohttp_requests_total`. `kem`: the suite of the request's key, `-` for a request that was not decapsulated. A forwarded WRITE is observed at the read origin and at the receiving gateway when that gateway read the body in full (under the `WRITE_FORWARD_SECRETS` name), as in `ohttp_decapsulate_duration_seconds`. `traffic`: as in `ohttp_requests_total`. |
| `ohttp_requests_in_flight` | `network` | Requests in flight. |
| `ohttp_relay_requests_total` | `network, relay, edge` | Authenticated `POST /gateway` by relay name and edge location (below). |
| `ohttp_relay_request_id_total` | `network, state` | Relay correlation id `present`, `missing` or `invalid`. |
| `ohttp_decrypt_errors_total` | - | Requests that did not decapsulate. |
| `ohttp_encrypt_errors_total` | `kem` | Response chunks that could not be sealed (should stay 0). |
| `ohttp_policy_denied_total` | `alias, kem` | Inner requests refused by `BACKENDS_POLICY`, or by the routes of a dynamic host (`alias` is then `dynamic:<source>`). |
| `ohttp_freshness_total` | `network, result, kem` | Freshness verdicts: `fresh`, `missing`, `malformed`, `stale`. |
| `ohttp_chunks_sent_total` | `network, kind, kem` | Sealed response chunks: `full`, `flush`, `final`. |
| `ohttp_response_truncated_total` | `network, kem` | Upstream answers cut at `MAX_UPSTREAM_RESPONSE_BYTES`. |
| `ohttp_upstream_requests_total` | `network, backend, rpc, http_status, grpc_status, kem` | Upstream requests. `rpc` is a known lightwalletd method name; for a third-party (`BACKENDS`) request the `BACKENDS_POLICY` entry that admitted it (`GET /v0/status`); else `other`. |
| `ohttp_upstream_request_duration_seconds` | `network, backend, rpc, kem` | Upstream duration (histogram). |
| `ohttp_upstream_errors_total` | `network, backend, error_type, kem` | Upstream errors. |
| `ohttp_upstream_calls_total` | `network, rpc, kem` | Calls actually sent to lightwalletd, after caches and coalescing (each chunk of a split UTXO read, and its `GetLatestBlock` tip checks, counted as a call). |
| `ohttp_upstream_blocks_total` | `network, kem` | Blocks fetched from lightwalletd for `GetBlockRange`. |
| `ohttp_singleflight_joins_total` | `network, rpc, kem` | Calls that joined an identical call in flight. |
| `ohttp_lwd_errors_total` | `kem` | lightwalletd forwarding errors. |
| `ohttp_lwd_connect_retries_total` | `kem` | lightwalletd calls retried after a failed connection attempt. |
| `ohttp_lwd_read_retries_total` | `network, reason, kem` | lightwalletd reads sent a second time because the first attempt failed before its response head. `reason`: `error` (transport error); `timeout` is no longer produced (see `ohttp_lwd_hedges_total`). |
| `ohttp_lwd_hedges_total` | `network, event, kem` | Hedged lightwalletd reads: `started` (sent to another instance as well after `LWD_HEDGE_DELAY_MS` without a head), `won` (the hedge's head came first), `no_permit` (not hedged: `LWD_HEDGE_MAX_INFLIGHT` in flight), `rate_limited` (not hedged: six or more hedges in the last minute already, and one more would exceed one in ten of its hedgeable reads), `loser_skipped` (an instance lost its second or a later hedge in a row, with no response head from it in between, and is skipped for 30 s; not a lightwalletd failure), `loser_detached` (the attempt that lost the race runs to its end in a task of its own, its answer discarded), `loser_cancelled` (it was cancelled instead: `LWD_HEDGE_MAX_INFLIGHT` detached ones were running), `loser_expired` (a detached one was cut by its head deadline, or by the bound on reading its body: 10 s, 8 MiB), `below_ignored` (the hedge of a read of a height only the first attempt's instance is known to have, sent to an instance within `LWD_TIP_READ_SLACK_BLOCKS` below it, answered an error head while the first attempt still ran: ignored, the call waits for the first attempt). |
| `ohttp_lwd_tip_picks_total` | `network, attempt, choice, kem` | `LWD_ENDPOINTS` instances chosen by their known tips (`LWD_TIP_AWARE`). `attempt`: `first`, `hedge`, `retry`. `choice`: `at_height` (among the instances known to have the height the read names; for `GetLightdInfo` and `GetLatestTreeState`, the chain follower's tip height, else above it), `highest` (among those with the highest known tip; for a read of the tip, also those at most `LWD_TIP_READ_SLACK_BLOCKS` below it; for the hedge of a read of one answer of a height only the first attempt's instance is known to have, the other one with the highest known tip, at most `LWD_TIP_READ_SLACK_BLOCKS` below the height), `none_at_height` (hedge only: not sent, the first attempt is at an instance known to have the height, whose latest poll did not fail, and no other one is known to have it or, for a read of one answer, to be within `LWD_TIP_READ_SLACK_BLOCKS` below it; a block range never gets that hedge). Choices the tips took no part in (no known tip, a single candidate, every candidate qualifies) are not counted. |
| `ohttp_lwd_utxo_split_total` | `network, rpc, outcome, kem` | `GetAddressUtxos` and `GetAddressUtxosStream` reads of more distinct addresses than `lwd_utxo_split_addresses`. `outcome`: `split` (answered from chunks run at once), `chunk_error` (a chunk failed; the request failed with the first failed chunk), and sent as one request: `chunk_unanswered` (an instance did not answer a chunk, a transport error that the one request retries on another instance, or the lightwalletd concurrency limit refused one), `unsplit_max_entries`, `unsplit_addresses` (more than 64 chunks), `unsplit_body`, `no_permit` (fewer than two of `lwd_utxo_split_max_inflight` free), `tip_unknown` (no chosen instance answered its tip), `tip_moved` (an instance named another block after the chunks, or did not answer then, or an output is above it), `unmergeable` (outputs of different transactions at one height from different chunks, or an answer the merge cannot read), `oversize` (chunk answers over 8 MiB, a unary answer over 10000 outputs). |
| `ohttp_lwd_tip_polls_total` | `network, result` | Tip polls (`GetLatestBlock`, `LWD_TIP_POLL_MS`) per instance and round: `ok` (its tip recorded), `failed` (it keeps its last known tip for three poll intervals, at least 5 s). |
| `ohttp_lwd_tip_learned_total` | `network, kem` | Answers of an `LWD_ENDPOINTS` instance that raised its known tip between tip polls (`LWD_TIP_AWARE`): a `GetLatestBlock` answer or a block of `GetBlock` or `GetBlockRange` (the chain follower's fetches included) at a height above the tip its last poll, not yet aged out, found. |
| `ohttp_lwd_backend_tip_lag_blocks` | `network, position` | Blocks each instance's known tip is behind the highest known tip after the last poll; `-1` while unknown (no answer yet, or none for three poll intervals). `position`: the instance's index in the sorted list of resolved addresses, never the address. Not set while the name resolves to one address. |
| `ohttp_lwd_unsent_retries_total` | `network, call, kem` | Calls sent a second time, on a new connection, because the first connection ended before the request was written to it. `call`: `send` (`SendTransaction`), `other` (any other call that has no read retry). Reads of the gateway's own lightwalletd retried for that reason count in `ohttp_lwd_read_retries_total`. |
| `ohttp_lwd_mempool_no_head_total` | `network, kem` | `GetMempoolStream` calls without a response head within their deadline, ended cleanly (an empty mempool, or an instance that does not answer). |
| `ohttp_healthz_lwd_error_ratio` | `network` | Share of failed lightwalletd calls in the `/healthz` error window at the last `/healthz`; `-1` while fewer than `HEALTHZ_LWD_MIN_ERRORS` failed. |
| `ohttp_lwd_reachable` | `network` | 1 while lightwalletd is reachable. |
| `ohttp_lwd_shed_total` | `network, class, kem` | lightwalletd calls refused because their class was at its cap. |
| `ohttp_send_tx_results_total` | `network, relay, kem, result` | `SendTransaction` calls by the verdict in lightwalletd's `SendResponse` (lightwalletd answers gRPC OK with the node's error code and message). `result`: `accepted` (`errorCode` 0), `duplicate` (already in the node's mempool or queued), `mined` (already in the chain), `expired`, `double_spend` (an input or note already spent, in the chain or by a mempool transaction), `fee`, `invalid` (other validation failures), `malformed` (not a transaction), `unavailable` (the node could not take transactions), `cancelled` (verification cancelled), `other` (an error the classification does not know), `no_answer` (no `SendResponse`: a gRPC error, a failed call or stream). `duplicate` and `mined` are repeated broadcasts of a transaction that is fine. Only the class is kept: the message (which can name the transaction or the outputs it spends) is never stored or logged. Counted by the gateway that calls lightwalletd (a forwarded WRITE at the receiving gateway). `kem`: the HPKE suite of the request's key (`x25519`, `mlkem1024p384`), as in `ohttp_requests_total` (`-` there: see that row). |
| `ohttp_lwd_timeouts_total` | `network, class, phase, kem` | lightwalletd call attempts cut by their deadline (the attempt that lost a hedged read is not counted, also when its deadline cuts it after the race: `ohttp_lwd_hedges_total{event="loser_expired"}`). `class`: `unary`, `stream`, `send` (`SendTransaction`); `phase`: `head` (no response head in time), `body` (the call's overall deadline: the unary deadline, or `LWD_TIMEOUT_SECS` for a stream), `gap` (a stream silent too long). |
| `ohttp_lwd_pool_resets_total` | `network, kem` | Pooled lightwalletd clients replaced after a call ran into its deadline (`LWD_CONNECTION_POOL`). |
| `ohttp_lwd_permit_waited_total` | `network, class, kem` | Calls that waited for a permit. |
| `ohttp_lwd_permit_wait_seconds` | `network, class, kem` | Permit wait time (histogram). |
| `ohttp_third_party_cache_total` | `network, authority, result, kem` | Third-party cache `hit` / `miss`. |
| `ohttp_third_party_limited_total` | `network, authority, kem` | Third-party calls refused by `THIRD_PARTY_RATE_LIMITS`, or by the `rate_limit` of a dynamic host source (then `authority` is `dynamic:<source>`). |
| `ohttp_integration_denied_total` | `integration, reason, kem` | Requests to a `coinbase` integration (`integration`: its table label) answered without an upstream call because they were refused: `policy` (not one of its routes), `disabled` (`enabled = false`), `invalid_request`, `invalid_address`, `stale_timestamp` (a session request's `timestamp` more than 300 s from the gateway's clock), `invalid_signature` (its `signature` is not the address's), `clock_unavailable` (the gateway's clock reads before the Unix epoch: answered `503 unavailable`), `unexpected_body` (a body on `GET /v1/availability`), `sell_unavailable` (a sell without a `redirect_url`), `rate_limited` (its `rate_limit` or `status_rate_limit`). |
| `ohttp_integration_sign_failures_total` | `integration, kem` | Upstream calls of a `coinbase` integration not made because no request could be signed (no usable key: the startup log names its secret), answered `503 unavailable`. |
| `ohttp_query_value_source_refresh_total` | `network, source, result` | Refreshes of a `THIRD_PARTY_QUERY_VALUE_SOURCES` source: `ok`, `transport`, `status`, `oversize`, `json`, `pointer`, `empty`, `too_many`, `too_few`. After any result but `ok` the current list stays. |
| `ohttp_query_value_source_values` | `network, source` | Values in the current list of a source (its fallback before the first accepted refresh; 0 = `{from:}` admits nothing). |
| `ohttp_query_value_source_last_success_timestamp_seconds` | `network, source` | Unix time of the last accepted refresh of a source; 0 until the first one. |
| `ohttp_query_value_source_skipped_total` | `network, source` | Items a source's pointer selected that were not valid values (missing, not a string, outside `[A-Za-z0-9._~-]` or longer than 64). |
| `ohttp_dynamic_hosts` | `network, source` | Third-party hosts served from a dynamic host source (`DYNAMIC_HOST_SOURCES`). |
| `ohttp_dynamic_hosts_refresh_total` | `network, source, result` | Refreshes of a source: `ok`, `unchanged`, `partial` (new hosts held by `max_new_hosts_per_refresh`), `fetch_error`, `too_large`, `parse_error`, `invalid`, `empty`, `signature`. After any result but the first three the last accepted hosts stay served. |
| `ohttp_dynamic_hosts_last_success_timestamp_seconds` | `network, source` | Unix time of the last refresh whose document was accepted. |
| `ohttp_dynamic_hosts_held` | `network, source` | New hosts of the current document not admitted yet. |
| `ohttp_dynamic_hosts_rejected` | `network, source` | Entries of the last accepted document refused by validation. |
| `ohttp_dynamic_hosts_shadowed` | `network, source` | Listed hosts that the static configuration (`BACKENDS` aliases and targets, `GATEWAY_HOSTS`, `LWD_ADDR`) or an earlier source keeps. |
| `ohttp_dynamic_host_pq` | `network, source, host` | A served dynamic host's post-quantum probe result: 1 `pq: true`, 0 `pq: false`, -1 unknown (CONFIG.md, "Post-quantum probe"). At most 256 series per process, given to the first hosts whose probe ends (hosts beyond it only in `ohttp_dynamic_hosts_pq`); a series is removed when its host is no longer served. The live series are bounded; a source that keeps replacing its hosts still makes new series over time in the metrics store, so prefer the aggregate for alerts. |
| `ohttp_dynamic_hosts_pq` | `network, source, state` | Served dynamic hosts by result: `pq`, `classic`, `unknown`. |
| `ohttp_dynamic_host_pq_probes_total` | `network, source, result` | Post-quantum probes of dynamic hosts: `pq`, `classic` (both from a handshake with a verified certificate), `unknown` (nothing authenticated learned: the result before it stays), `unsupported` (this build's TLS library has no hybrid group). |
| `ohttp_dynamic_hosts_pq_unknown_stale` | `network, source` | Served dynamic hosts about which nothing has been learned for 24 h or more (probes that learn nothing or cannot run, or an expired value). Updated every minute whether or not a probe ran. Alert when above 0. |
| `ohttp_redis_connected` | `network` | 1 while both the cache and the security Redis are connected. |
| `ohttp_cache_redis_connected` | `network` | Cache Redis connection. |
| `ohttp_security_redis_connected` | `network` | Security Redis PING (0 also when not configured). |
| `ohttp_redis_op_timeout_total` | `network, operation, kem` | Redis operation timeouts. |
| `ohttp_cache_requests_total` | `network, rpc, result, kem` | Cache lookups by result. Also counts answers not stored: `not_positioned`, `not_indexed`. With a permanent tier, `GetTransaction` also counts `permanent_hit` (a lookup the cache tier could not answer, served from the permanent tier: counted instead of its `miss`, `validated_stale` or `unvalidated`). Lookups are then `hit` + `permanent_hit` + `miss` + `validated_stale` + `unvalidated` (the hit ratio is `hit` + `permanent_hit` over those); every other result is an extra event: `permanent_stale` (a permanent entry not served because the tier's block or the index at its height names another block, counted with the lookup's own result; a hub's fill of a hinted transaction that finds such an entry counts it too), `permanent_promoted` (after a cache tier `hit`: the final answer copied to the permanent tier) and, for every positioned answer to a miss of a canonical request, its finality: `not_final` (also with no fresh tip, or below the tier's floor), or `final_stored`, `final_present` (an entry was there), `final_read_only` (the tier is a read-only replica; the transaction is then named to the gateway at the hub, `ohttp_final_tx_hints_total`), `final_unconfirmed` (the tier's block at its height is missing, the index names another block, or it has no entry inside the index window, or neither that block nor the transparent listing of the same block lists the txid: `ohttp_permanent_tx_listing_total`), `final_full` (the budget is spent, or its counter is unreadable), `final_error`. The pinned backfill and sweep count under `rpc="GetTreeState"` (see `PINNED_BACKFILL_WORKERS` in CONFIG.md), among them `pinned_fetch_detached`: a sweep fill was abandoned while one of its upstream calls was in flight (the call runs to its end, its answer unused). |
| `ohttp_permanent_tx_listing_total` | `network, result` | Final `GetTransaction` answers whose txid the permanent tier's unfiltered block at their height leaves out, checked against the light client server's listing of the same block with the transparent pool (`PERMANENT_TX_TRANSPARENT`): `listed` (the listing lists the txid: confirmed, then written bound to that block unless the budget or an entry already there stops it, or the block or the index changed meanwhile), `not_listed`, `other_block` (the listing is of another block at that height, a server on another chain or behind: not kept), `busy` (both fetch permits taken, on the write path of an answer, which does not wait: not asked, unconfirmed; promotions and hinted fills wait), `failed` (an error, no answer within 10 s, not exactly one block). A listing is kept for its height while it names the tier's block (the last 64 heights, at most 262144 txids together), so the transactions of one block cost one call. |
| `ohttp_final_tx_hints_total` | `network, side, result` | Final transactions a read origin's read-only permanent tier could not take (`final_read_only`), named by txid to the gateway at the hub over the TLS forwarding link (`REPLAY_WRITE_FORWARD_TX_HINTS`, `WRITE_FORWARD_TX_HINTS`), one per transaction. `side="origin"`: `queued`, `repeat` (named recently: a read origin takes a transaction once per 10 minutes from its batch's `202`, the hub once per 9 minutes, each remembering up to 4096 txids, all forgotten at once when full), `dropped` (1024 waiting already), `sent` (taken: `202`), `refused` (any other status, `503` included: the hub's queue was full for some of the batch), `failed` (no connection, no answer within 5 s), `skipped` (within `REPLAY_WRITE_FORWARD_BACKOFF_MS` after a batch not taken); a batch not taken may be named again. `side="hub"`: `queued`, `repeat`, `dropped`, `refused` (a hint request without TLS, the forwarding secret, or the client certificate the listener requires), then each fill: `stored` (an entry bound to a block the repair replaced, which the read origin cannot delete, is deleted and filled again), `present` (an entry is there and served), `kept` (an entry is there that is not served and was not deleted: the block and the index disagree, or a store did not answer), `not_final`, `unconfirmed` (also with no index entry inside the window yet), `undecided` (the transparent listing gave no verdict: `ohttp_permanent_tx_listing_total`), `full` (nothing fetched), `read_only`, `no_tier`, `no_tip`, `not_stored` (a mempool transaction, or an answer without a chain position), `fetch_failed` (no answer within 10 s, or an error answer of the server), `error`. The hub forgets at once every txid whose fill decided nothing (`fetch_failed`, `error`, `undecided`, `kept`, `no_tip`, `read_only`, `not_final`), so its next hint fills it again, and takes any other again after 9 minutes; a read origin names a transaction that still misses again after 10 minutes. The hub fills from its own cache tier or upstream, never from bytes of the read origin. |
| `ohttp_cache_tip_mismatch_total` | `network, rpc, phase, kem` | Tip-scoped answers not at the tip of their key: `store` (not cached), `store_behind` (an answer without a chain position from an instance whose known tip is below the tip of its key: not cached, nor is the end of a per-entry `GetSubtreeRoots` list remembered for that tip; see `LWD_TIP_AWARE`), `lookup` (a stored entry deleted and fetched again; the request counts as a miss above). |
| `ohttp_cache_tip_height` | `network` | Tip height known to the cache. |
| `ohttp_local_cache_total` | `network, result, kem` | In-process LRU `hit`, `miss`, `oversized`. |
| `ohttp_block_cache_hits_total`, `ohttp_block_cache_misses_total` | `network, kem` | Per-block cache lookups for `GetBlockRange`. |
| `ohttp_block_cache_stale_total` | `network, kem` | Cached blocks dropped because their hash no longer matched the index (with `final_repair`, final ones are kept, not served, and reported). |
| `ohttp_block_cache_unvalidated_total` | `network, kem` | Cached blocks inside the index window without an index entry (not served). |
| `ohttp_block_cache_continuity_mismatch_total` | `network, kem` | Cached blocks dropped because they did not chain to their neighbour (with `final_repair`, final ones are kept and reported). |
| `ohttp_block_cache_final_suspects_total` | `network, kem` | Stored final entries found not chaining to their neighbour, or (cache tier) not named by the index: one per block range, or per entry in a lookup (`final_repair`: reported to the repair, not deleted; written at most every 10 s per process). |
| `ohttp_block_cache_stale_final_total` | `network, tier, action` | Stored final entries the repair found naming a block off the indexed chain: `tier` `permanent`, `cache`, `index`, `pinned`; `action` `removed`, `kept` (a store that takes no writes) or `unconfirmed` (the second answers differed, or fewer lightwalletd instances than `FINAL_REPAIR_MIN_BACKENDS`: nothing changed). |
| `ohttp_final_repair_total` | `network, trigger, result` | Repair walks: `trigger` `reorg`, `mismatch` or `audit` (the periodic walk, `FINAL_REPAIR_AUDIT_HOURS`); `result` `started`, `done`, `bounded`, `too_deep`, `unanchored`, `unconfirmed` (a source or an instance gave no complete answer, or the batch or the instance list changed during a chunked confirmation, or it passed its 2-minute bound), `blocked_disagreement` (a lightwalletd instance answered other blocks: nothing changed until every instance agrees; worth an alert, see `ohttp_final_repair_instance_disagreed`), `insufficient_backends` (stale entries found, but fewer lightwalletd instances than `FINAL_REPAIR_MIN_BACKENDS`: nothing changed; worth an alert), `store_error`, `lost_lock`, `aborted`, `restarted`. Every `ohttp_final_repair_*` series carries `network`; its value is that deployment's `NETWORK` (for example `mainnet` or `testnet`), the same in every process of a deployment. |
| `ohttp_final_repair_instances` | `network` | Distinct lightwalletd instances the repair counted at its last check: the resolved addresses, deduplicated, the larger count per IP family (`-1`: unknown). |
| `ohttp_final_repair_instance_disagreed` | `network, address` | `1` while the instance at `address` (`ip:port`) answered other blocks than the indexed chain at the last confirmation that asked it, as leader of this process (`result="blocked_disagreement"`), else `0` (also after a finished walk). The named instance may be the correct one: compare the indexed chain with the network before fixing or removing an instance; an address no longer resolved loses its gauge at the next check, and a process that stops leading removes them all. Without `LWD_ENDPOINTS` the single target has no gauge and appears in the log as `default` (the `LWD_ADDR` target). `address` is the resolved socket address exactly as dialled, `ip:port` (`[ip]:port` for IPv6, `[ip%scope]:port`, numeric scope id, for a scoped link-local IPv6 address), never a host name nor another port. |
| `ohttp_final_repair_instance_unanswered` | `network, address` | `1` while the instance at `address` gave no complete answer at the last confirmation that asked it, as leader of this process (`result="unconfirmed"`), else `0` (the call runs on the repair's own permits, `FINAL_REPAIR_CONFIRM_PERMITS`, which the request load does not shed). Removed as the gauge above. `address` as above. |
| `ohttp_local_cache_flushes_total` | `network` | In-memory LRU cleared after a repair batch started to change stored entries (or, after a failed read, on the first successful read of the repair generation), or when the first clean walk after entries were kept on a store that takes no writes publishes a generation (`{chain}final_kept`) (a marker naming every pool, after more than seven filters were kept, is not released: every covering clean walk clears the LRUs until it expires, a day after the last kept batch). |
| `ohttp_permanent_store_connected` | `network` | Permanent tier PING. |
| `ohttp_permanent_store_replica` | `network` | 1 while the permanent tier store is a read-only replica (`INFO replication`, or a write refused with `READONLY`): its writes are skipped and final blocks stay in the cache tier. |
| `ohttp_permanent_writes_skipped_total` | `network, op` | Permanent tier writes not sent to a replica. |
| `ohttp_block_permanent_total` | `network, result` | Permanent tier `hit`, `miss`, `stored`, `promoted`, `backfilled`. |
| `ohttp_chain_leader` | `network` | 1 while this process leads the chain follower. |
| `ohttp_chain_tip_age_seconds` | `network` | Seconds since the leader last moved the stored tip, as this process sees it (`-1`: unknown); on a follower at least as long as it has read the same stored record (its own clock), so a `tip_at` ahead of its clock does not read as a fresh tip for longer than that. |
| `ohttp_chain_tip_at_rewrites_total` | `network` | Times this process, as leader, replaced a stored `tip_at` more than 2 s ahead of its clock by the tip's time on its clock, with a confirmation (a tip it took over, or its own after its clock stepped back). |
| `ohttp_chain_tip_stamp_lost_total` | `network` | Stored tip records whose `{chain}tip_stamp` key was gone on a read while the tip and `tip_at` it had vouched for were still stored (counted when the loss is first read); the earlier verdict is kept. |
| `ohttp_chain_tip_time_ahead_seconds` | `network` | How far the stored `tip_at` was ahead of this process's clock at its last read as a follower or at a takeover (`0`: not ahead, or no `tip_at`): a discrepancy between the stored time and this clock (a writer clock ahead, this clock behind, or a clock step). |
| `ohttp_chain_stale_leader_total` | `network, action` | Times this process found the stored tip unmoved past `CHAIN_TIP_STALE_SECS` with its own lightwalletd ahead: `local_tip` (served its own tip), `takeover` (took the leader lock). |
| `ohttp_chain_reorgs_total` | `network` | Reorgs detected. |
| `ohttp_chain_reorg_unlinked_total` | `network` | Reorgs of the chain follower stopped before anything was invalidated: the walk-back did not answer the tip claim's block at its height, or the refetched blocks did not link to the indexed fork block (at a missing index entry: the parent the new block named) or had not the block this tick's answer named (answers of two chains, for example instances a block apart behind one address). Retried on the next tick. |
| `ohttp_chain_deep_reorgs_total` | `network` | Reorgs of the index deeper than the finality depth (100), or of unknown depth: no fork point found within the walk-back, or the walk-back stopped at a missing index entry (except the retry of a reorg whose invalidation or block write failed, or of a reorg to a lower tip whose tip write failed). Treated as a chain switch; stored final entries above the fork point may belong to the old chain. Worth an alert. |
| `ohttp_chain_reorg_depth` | - | Blocks invalidated per reorg (histogram). |
| `ohttp_mempool_subscribers` | `network` | Clients subscribed to the mempool fan-out. |
| `ohttp_mempool_upstream_streams_total` | `network, reason` | Upstream `GetMempoolStream` sessions ended, by reason. |
| `ohttp_replay_rejected_total` | `network, kem` | Requests refused as replays. |
| `ohttp_replay_write_wait_total` | `network, result, kem` | WRITE nonces checked for replica acknowledgement (`REPLAY_WRITE_WAIT_REPLICAS`). |
| `ohttp_replay_write_wait_seconds` | `network, kem` | Time to that acknowledgement (histogram). |
| `ohttp_write_stage_duration_seconds` | `network, stage, result, backend, rpc, kem` | Time of each stage of a WRITE (histogram, 0.5 ms to 10 s). `stage`: `local` (local `SET NX`; `new`, `unavailable`), `hub` (an `async-reads` origin's hub `SET NX` with its pipelined `WAIT`; `acknowledged`, `short`, `failed`, `fresh`, `replay`, `unavailable`), `standby` (its concurrent standby `SET NX`; `fresh`, `replay`, `unavailable`), `replica_wait` (the local replica wait; `acknowledged`, `failed`), `upstream_lwd` (the lightwalletd call of a WRITE such as `SendTransaction`; `ok`, `error`), `upstream_third_party` (the upstream call of a third-party WRITE until its response head, not cache hits or the cap's 429; `ok`, `error`), `forward` (a forwarded WRITE until the head of the answer; `answered`, `replay`, `declined`, `failed`). `backend` and `rpc`: for `forward`, computed by the same functions as the labels of `ohttp_request_duration_seconds`, so a slow third-party route does not read as a slow forwarding link: `backend` is `lwd`, a `BACKENDS` alias (the configured key; the lookup drops the request's port first, so a key configured with a port never matches: such a request gets the alias configured without the port, `lwd` for a gateway host, else `other`), `dynamic:<source>` (a dynamic host source's configured name) or `other` (also a light client server request whose authority is not in `GATEWAY_HOSTS`); `rpc` a light client server method name (`SendTransaction`; `other` for an unknown one), the method and path pattern of the first configured rule that matches a third-party request (a `BACKENDS_POLICY` entry of the authority as configured, or a route of the source's lists, such as `POST /v0/quote`), or `other`. An alias named with a port it is not configured with keeps the alias as `backend` and gets the method-name rule as `rpc` (a known light client server method name, else `other`), as in `ohttp_request_duration_seconds`. Never a request's own method, path or query: one histogram per `backend`, `rpc`, `result` and `kem` that was attempted, bounded by the method names and the configuration. A client can choose among the bounded values: an unknown authority or an alias with a port it is not configured with gets one of the 20 light client server method names or `other` as `rpc`, so the forward stage holds at most (configured rules + (aliases + dynamic sources + 2) x 21) `backend`/`rpc` pairs per `result`, the same pairs `ohttp_request_duration_seconds` already has, each up to three times (once per `kem`). Per route: `histogram_quantile(0.95, sum by (le, backend, rpc) (rate(ohttp_write_stage_duration_seconds_bucket{stage="forward"}[5m])))`. Empty for every other stage (`backend="",rpc=""` in the exposition, no label once stored), so these two add nothing to those series. `kem`: the suite of the request's key, on every stage (see `ohttp_requests_total`). Stages overlap (`hub` and `standby` run concurrently; `forward` spans the receiving gateway's own stages) and do not cover everything (decryption, a fallback confirmation after a short hub acknowledgement): read them one by one, do not sum them. |
| `ohttp_replay_hub_check_total` | `network, path, kem` | WRITE nonce checks at a hub peer with a replica acknowledgement: `pipelined` (`SET NX` and `WAIT` in one round trip) or `main` (`SET NX` on the main connection, then the acknowledgement: no idle `WAIT` connection at that moment, or `REPLAY_WAIT_CONNS=1`). |
| `ohttp_write_forward_total` | `network, result, kem` | WRITEs a read origin forwarded (`REPLAY_WRITE_FORWARD_URL`): `answered` (the sealed answer streamed back), `replay` (the hub store held the nonce), `connect` / `unsent` / `declined` / `declined_once` / `skipped` (not run by the receiving gateway: decided at the read origin as without forwarding; `unsent` = given up before the HTTP client asked for its body (waiting for its connection), so none of it was sent; `skipped` = within `REPLAY_WRITE_FORWARD_BACKOFF_MS` after a lasting reason, an `unclear` answer or three `declined_once` in a row), `timeout` / `transport` / `unclear` (failed closed: sent without an answer, or the receiving gateway's store gave no verdict after the nonce may have been stored). Each forwarded WRITE also counts at the read origin in `ohttp_requests_total{status="forwarded"}`, with the client's `ohttp_request_duration_seconds`, and at the receiving gateway with `mode="forwarded"`, without a request duration. `ohttp_replay_rejected_total`: an outer 409 of the receiving gateway is counted by the read origin, a replay answered in the sealed answer by the receiving gateway. |
| `ohttp_write_forward_connections_total` | `network, mode, client_cert, group, result` | Connections to the forwarded-WRITE listener with `WRITE_FORWARD_TLS` `optional` or `required` (none with `off`). `client_cert`: `verified`, `missing`, `invalid` (a TLS connection's client certificate: presented and verified, none, presented and not verifying: always refused), `plaintext` (cleartext HTTP/2), `failed` (a TLS handshake that failed otherwise or did not finish in time), `none` (not a byte before the close or the deadline: a port probe or a health check). `group`: the TLS key exchange group (`x25519mlkem768`, `secp256r1mlkem768`, `mlkem768`, `mlkem1024`, `x25519`, `secp256r1`, `secp384r1`, `other`; `-` without one). `result`: `accepted`, `refused` (closed), `declined` (cleartext under `required`: served, a lasting decline on every request). Before switching `optional` to `required`: `sum by (client_cert) (increase(ohttp_write_forward_connections_total{mode="optional"}[1d]))` only `verified`. |
| `ohttp_write_forward_client_connections_total` | `network, transport, result, group` | Connections a read origin's forwarding client opened or tried to open. `transport`: `plain`, `tls`. `result`: `ok`, `tcp_failed`, `handshake_failed` (the TLS handshake failed at the read origin: the receiving gateway's certificate, no common parameters), `refused` (after the handshake the receiving gateway sent an alert or a close, typically its check of this origin's certificate, or bytes that are not an HTTP/2 server preface), `timeout` (no handshake or no whole HTTP/2 preface within the connect timeout, one budget for the whole TLS connection; a TCP connect that does not finish in it is `tcp_failed`). Every result but `ok` is a connect failure: a WRITE waiting for that connection is decided at the read origin (`ohttp_write_forward_total{result="connect"}`, or `unsent` when its own timeout passed first). `group` as above. |
| `ohttp_replay_write_fallback_total` | `network, path, result, kem` | WRITE nonces decided at a second store. `path`: `short_ack` (the local acknowledgement was short), `local_unavailable` (the local store gave no verdict, `REPLAY_UNAVAILABLE_FALLBACK`), `hub_short_ack` / `hub_unavailable` (the same for the hub of an `async-reads` origin), `check` / `window` (`failover` mode: the check of every WRITE at the peers, `window` within one nonce TTL after startup or a local store failover), `hub_check` / `hub_window` (the same at the standby stores of an `async-reads` origin), `peer_tolerated` (a peer that gave no verdict was tolerated: `REPLAY_PEER_FAIL_CLOSED=0` in `sync` mode, `REPLAY_PEER_FAIL_CLOSED_WRITES=0`). `result`: `accepted`, `replay`, `unavailable`, `unacknowledged`, `overflow`, `one_sided_refused` (only one store took the nonce and the route is not on `REPLAY_ONE_SIDED_WRITE_ROUTES`: fail-closed). |
| `ohttp_replay_read_fallback_total` | `network, result, kem` | READ nonces decided at the peers (the hub, for an `async-reads` origin) because the local store gave no verdict (`REPLAY_UNAVAILABLE_FALLBACK`). |
| `ohttp_replay_fallback_check` | `network` | 1 when every WRITE this gateway admits is also checked at a fallback store synchronously; `REPLAY_UNAVAILABLE_FALLBACK` is safe only while every gateway with peers reports 1. |
| `ohttp_replay_serving_via_fallback` | `network` | 1 while the security Redis does not answer and this gateway keeps serving (`/healthz` healthy) because the peer stores decide its requests: `REPLAY_UNAVAILABLE_FALLBACK` with `ohttp_replay_local_fallback` 1, the check of every WRITE on, and every peer answering its last housekeeping PING (every 10 s). 0 when the security Redis answers, or when nothing can decide (then `/healthz` fails). WRITEs beyond the write-back capacity still fail closed (`ohttp_replay_write_fallback_total{result="overflow"}`). |
| `ohttp_replay_local_fallback` | `network` | 1 when a request the security Redis gives no verdict on is decided at the peer stores instead of failing closed (`REPLAY_UNAVAILABLE_FALLBACK`): `failover` mode, or `async-reads` without standby stores and with `REPLAY_WRITE_WAIT_REPLICAS` (the own store is the fallback store; the hub decides). |
| `ohttp_replay_unavailable_fallback` | `network, target` | 1 for the store the unavailable fallback replaces on this gateway (`local`, `standby`, `local_replicas`); all 0 when off, and on an `async-reads` origin with `REPLAY_PEER_FAIL_CLOSED_WRITES=0`, where only its own store is replaced (`ohttp_replay_local_fallback`). |
| `ohttp_replay_write_back_total` | `network, result` | Nonces admitted through the peers rewritten to the local store: `written` (acknowledged by its replicas) or `expired`. |
| `ohttp_replay_write_back_pending` | `network` | Such nonces still waiting for the local replicas. |
| `ohttp_replay_fallback_writes_failing` | `network` | 1 while the last `REPLAY_FALLBACK_HEALTH_FAILURES` WRITEs decided at the peer stores for an unreachable security Redis all failed closed; `/healthz` then no longer stays 200 through the fallback. |
| `ohttp_replay_wait_saturated_total` | `network, store, kem` | WRITE nonces whose replica wait found every dedicated `WAIT` connection of the store (`local`, or a `peer`) busy for the whole wait budget (`REPLAY_WAIT_CONNS`); decided as a short acknowledgement once a `SET XX` found the nonce. Rises while the store's replicas resync. |
| `ohttp_key_config_info` | `network, fingerprint, signing_key_id` | Always 1: first 16 hex of SHA-256 of `/ohttp-configs` and the signing key id. |
| `ohttp_origin_info` | `network, origin` | Always 1: `ORIGIN_ID`. |
| `ohttp_replay_peers_configured` | `network` | Number of `REPLAY_PEER_URLS`. |
| `ohttp_replay_standby_stores_configured` | `network` | Number of `REPLAY_STANDBY_URLS`. Their per-peer series use `peer` labels after the `REPLAY_PEER_URLS` ones (one peer: the first standby store is `peer="1"`). |
| `ohttp_replay_peer_connected` | `network, peer` | Peer store PING, per peer index. |
| `ohttp_replay_standby_connected` | `network, peer` | Standby store (`REPLAY_STANDBY_URLS`) PING; separate from `ohttp_replay_peer_connected`, which only covers the peers. |
| `ohttp_replay_peer_total` | `network, peer, result, kem` | Nonce writes to peers: `fresh`, `replay`, `replay_async`, `error`, `timeout`, `disconnected`. |
| `ohttp_replay_peer_consecutive_failures` | `network, peer` | Failures since the last success. |
| `ohttp_replay_class_total` | `network, class, kem` | Inner requests classified `read` / `write` (only with peers). |
| `ohttp_replay_mode_effective` | `network, mode` | 1 for the mode in effect: `sync`, `async-reads`, `async-reads-strict`, `failover`. |
| `ohttp_replay_mode_switches_total` | `network, to, reason` | Switches between background and synchronous READ replication. |
| `ohttp_replay_replication_lag_seconds` | `network, peer` | Background replication lag (histogram). |
| `ohttp_replay_replication_healthy` | `network, peer` | 1 while background replication to the peer is healthy. |
| `ohttp_replay_async_queue_depth` | `network, peer` | Nonces waiting for background replication. |
| `ohttp_replay_async_dropped_total` | `network, peer, reason` | Nonces not replicated: `overflow`, `expired`. |
| `ohttp_replay_local_aof_total` | `network, result, kem` | WRITE nonces checked for a local AOF fsync (`REPLAY_LOCAL_WAITAOF_MS`). |
| `ohttp_replay_local_aof_seconds` | `network, kem` | Time to that fsync (histogram). |

`edge` in `ohttp_relay_requests_total` is a three-letter edge location code taken from an edge
request-id header when the relay's network adds one, else `-`; it names a part of the relay's
network, never a client.

## License

AGPL-3.0-only with commercial licensing available; see the repository's
[LICENSE](../LICENSE), [LICENSE-EXCEPTIONS.md](../LICENSE-EXCEPTIONS.md) and
[COMMERCIAL-LICENSE.md](../COMMERCIAL-LICENSE.md).
