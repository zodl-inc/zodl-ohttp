# Observability and request correlation

The gateway writes one JSON log line per event to stdout (`RUST_LOG` filters them) and serves
Prometheus metrics on the internal port 9090 (`/metrics`). The full metric list is in
`gateway/README.md`, "Metrics". Nothing in the logs or metrics identifies a client: the gateway
never receives a client address (the debug-only `X-Client-Trace-Id` below is the one deliberate
exception).

## Correlation ids

Every hop mints its own id; no id is trusted across a hop boundary.

| Log field (gateway) | Origin | Purpose |
|---|---|---|
| `request_id` | the gateway, a fresh UUIDv4 per request | Key of all gateway log lines of a request. The only id the gateway sends upstream (`X-Request-Id`, and `grpc-request-id` metadata on gRPC calls). |
| `relay_request_id` | the relay's `X-Request-Id` (else a relay's trace header the gateway recognises), or `-` | Logged only as HMAC-SHA256 under a random per-process key, truncated to 16 hex characters. |
| `relay_request_id_source` | the gateway | Which header the relay id came from, or `none`. |
| `client_trace_id` | the client, opt-in (`X-Client-Trace-Id`) | Debugging only, see below. |
| `relay` | the gateway | Name of the `RELAY_SECRET` entry that authenticated the request (`relay-<n>` for a bare entry, `-` without relay authentication). |
| `origin` | the gateway | `ORIGIN_ID`, or `-`. |
| `network` | the gateway | `NETWORK`. |
| `hop` | the gateway | `ohttp` (the outer exchange), `lwd` (lightwalletd), `upstream` (a third-party backend), `gateway` (an answer of the gateway itself). |

The relay id is untrusted input: it is accepted only if it matches
`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`, is never forwarded upstream or echoed to the client, and
only ever appears as that HMAC. A missing or invalid relay id does not reject the request; it is
counted in `ohttp_relay_request_id_total{state="missing"|"invalid"}`.

Because the HMAC key exists only in the memory of the running process, the same relay id maps to
the same value for as long as the process runs, and to nothing anyone can recompute after it
exits. The gateway's logs therefore cannot be joined with a relay's logs (which pair the relay id
with the client address) on the relay id after the fact.

## Per-request log lines

| Message | Fields beyond the ids |
|---|---|
| `Gateway received OHTTP request` | `bytes_in`, `body_read_ms` (from the start of the handling until the body was read in full), `kem` (always `-`: it precedes decapsulation) |
| `Serving lightwalletd request` | `method`, `path`, `route`, `grpc_status`, `bytes_out`, `duration_ms`, `kem` |
| `Streaming lightwalletd request` / `Lightwalletd response ended` | `route`, `grpc_status`, `outcome`, `bytes_out`, `duration_ms`, `kem` |
| `Serving third-party request` | `method`, `path` (the policy pattern that admitted it, not the concrete path or query), `status`, `bytes_out`, `duration_ms`, `kem` |
| `Serving gateway request` | `method`, `path`, `route`, `status`, `bytes_out`, `duration_ms`, `kem` |
| `Forwarding to backend (streaming)` | `backend`, `method`, `path` (third-party: the policy pattern), `kem` |
| `Forwarding to backend` | `backend`, `method`, `uri`, `kem` |

The `duration_ms` of the later lines counts from the start of the handling, before the body was
read, so it includes `body_read_ms`: the checks before the read and the transfer of the body to
the gateway, small for a small body that a relay or load balancer buffered, plus the client's
upload time behind a relay that streams the request body as it arrives from the client. On a
`Serving ...` line, `duration_ms` less `body_read_ms` (lines joined on `request_id`) is the time
after the read until the answer was dispatched, upstream calls included; on `Lightwalletd response
ended` it also holds the time the streamed answer took to send. For a request with a later line
that carries `duration_ms`, `body_read_ms` adds nothing the log did not carry before (to the
millisecond): the arrival line was already logged once the body had been read, and the handling
started `duration_ms` before the later line. For any other request whose body was read (a refusal
after the read, such as a request that does not open, a replay, a parse or freshness refusal or a
full decapsulation queue, or a request abandoned after the read), it is new: the time from the
start of the handling to the end of the body, that is the gateway's checks before the read plus
the transfer of the body, over the relay's link, plus, behind a relay that streams the request
body, the client's upload. It carries nothing of the request's content beyond what `bytes_in` gives.

`kem` is the HPKE suite of the request's key (`x25519`, `mlkem1024p384`; `-` before the request was
decapsulated): the same value as the `kem` label of the metrics recorded while the request is
handled (work on a task of its own, such as a cache fill, is labelled `-`). It is not request data:
the Encapsulated Request's header, which the relay sees in the clear, carries its KEM identifier.

Refusals (relay authentication, replay, decapsulation, policy, limits) are logged at `warn` with
`request_id`, a reason and `kem` (`-` for every refusal before decapsulation, such as relay
authentication, a content type, admission limits, the body size, or a request that does not open).
With `LOG_OUTER_HEADER_NAMES=1` the names of the outer headers each request arrived with are logged
as well, never their values.

## Correlating a request with a relay operator

- **Gateway to upstream**: an upstream call made for one request carries that request's
  `request_id`, so an upstream log line can be matched to the gateway's. Calls the caches make
  on their own (coalesced fetches, the chain follower, backfills) carry their own id or none.
- **Gateway to relay, while debugging**: the client sends `X-Client-Trace-Id` (debug builds
  only). A conforming relay validates it and forwards it unchanged; the gateway logs it as
  `client_trace_id`. Both operators can then find the same request in their own logs by that
  value and compare timestamps. The id is chosen by the person debugging, so it links the
  relay's view (client address) with the gateway's view (content) for exactly those requests;
  never enable it by default.
- **Without a client trace id**, the operators can only compare time windows and aggregate
  counts (per relay name, `ohttp_relay_requests_total{relay}`); no shared id links individual
  requests, by design (timing and size correlation remain, see `docs/architecture.md`).

`X-Client-Trace-Id` must match `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$` (letters, digits, `.`, `_`,
`:`, `-`, at most 64 characters, starting with a letter or digit); the gateway drops an invalid
one. It is never a metric label and is not forwarded upstream.

## What a relay is expected to do

For the ids above to mean anything, a relay in front of the gateway:

1. generates its own `X-Request-Id` for every request and never forwards one from the client;
2. forwards a valid `X-Client-Trace-Id` unchanged and drops an invalid one;
3. forwards no client-identifying header (`X-Forwarded-For`, `X-Real-IP` and similar);
4. forwards `GET /ohttp-configs` and `GET /ohttp-configs/signed` as they are, without caching.

`relay-simulator/` behaves this way and can be used to check a gateway setup locally.

## Health and multi-origin signals

| Signal | Meaning |
|---|---|
| `GET /healthz` (public port) | `200` while `ohttp_lwd_reachable` is 1, either `ohttp_security_redis_connected` or `ohttp_replay_serving_via_fallback` is 1, and the share of failed lightwalletd calls in the error window stays below `HEALTHZ_LWD_ERROR_RATIO` (`ohttp_healthz_lwd_error_ratio`), else `503`. |
| `ohttp_key_config_info{fingerprint,signing_key_id}` | `count by (network) (count by (network, fingerprint) (ohttp_key_config_info)) > 1` across origins means two origins publish different keys. |
| `ohttp_hpke_key_info{key_id,kem,state,fingerprint}` | One series per key held (`state` `advertised` or `accept_only`, `fingerprint` of its public key): `count by (network, key_id) (count by (network, key_id, fingerprint) (ohttp_hpke_key_info)) > 1` across origins means two origins hold different keys under one id, hybrid keys included (which `ohttp_key_config_info` does not cover). |
| `ohttp_envelope_v2_issue_failures_total{reason}` | Version 2 envelopes not issued: `sign`, `verify` (a signature did not verify before publishing; discarded, never served), `record` (the issuance record could not be read, written or synced, its lock failed, or it refuses the configuration: a newer record from another process stops issuing), `record_lock` (another process held the record's lock for over 30 s; retried at the next check, an alert only when it persists), `clock` (the clock reads before 1970), `task`. Any increase is worth a look; `verify` and `record` are alerts. |
| `ohttp_envelope_v2_newest_age_seconds` | Age of the slot of the version 2 envelope served now: below 3600 while issuance keeps up (an envelope pre-signed for the next slot is served only from its start); above 5400, or the largest value (none served), the issuing has stalled. |
| `ohttp_envelope_v2_current_slot_issued` | 1 when the current slot has its own version 2 envelope; 0 for more than a minute or two means issuing has fallen behind. |
| `ohttp_envelope_v2_info{signing_generation,keyset_generation,configs_sha256}` | The version 2 envelope's generations and key configurations digest: the same on every origin of a network, else clients refuse some origins' envelopes. |
| `ohttp_envelope_v2_relay_weights_seq` | The `seq` of the relay weights version 2 object in the version 2 envelope served now (policy version 2), 0 for none: with an object file it follows the object file's within about 75 minutes; origins may differ for a slot while a new object reaches them one after the other. |
| `ohttp_relay_weights_v2_object{state}`, `ohttp_relay_weights_v2_object_not_after_seconds`, `ohttp_relay_weights_v2_refresh_failures_total{reason}` | The object file of `configs_v2_relay_weights_file` as last read (`served` = read; carried only in slots whose window its validity overlaps, else a warning in the log and `ohttp_envelope_v2_relay_weights_seq` 0; `absent`, `invalid`), the `not_after` of the object read (alert well before it, the signer re-signs weekly) and reads that kept the previous state. |
| `ohttp_origin_info{origin}` | Which origin a scrape came from. |
| `ohttp_replay_peer_total{peer,result}` | Nonce writes to peer origins; `replay` is a cross-origin replay refused, `error`/`timeout`/`disconnected` a peer problem. |
| `ohttp_replay_mode_effective{mode}` | Whether background replication is currently trusted (`async-reads`) or degraded (`async-reads-strict`). |

`edge` in `ohttp_relay_requests_total{relay,edge}` is a three-letter location code taken from an
edge request-id header when the relay's network adds one (else `-`). It names a part of the
relay's network, never a client, and is never logged per request.

`relay` in `ohttp_requests_total` (every status, the non-success ones included) is the name of
the `RELAY_SECRETS` entry that authenticated the request, the same value as in
`ohttp_relay_requests_total{relay}`; for a forwarded WRITE on the receiving gateway it is the
name of the `WRITE_FORWARD_SECRETS` entry. It is `-` when relay authentication is off and for a
request refused before authentication (a missing, unknown or duplicated `X-Relay-Secret`, a
forwarding secret that did not match). So errors can be told apart by relay, e.g.
`sum by (relay, status) (rate(ohttp_requests_total{status!="success"}[5m]))`. Only configured
names appear (plus `-`); a relay whose entry is named `-` cannot be told apart from an
unauthenticated request there, so give relays other names. Queries that `sum` keep working; a
query that matches an exact label set (or joins on all labels) needs `relay` added.

`kem` in `ohttp_requests_total` is the HPKE suite of the key the request was sealed to:
`x25519` (the classic suite) or `mlkem1024p384` (the post-quantum hybrid), `-` for a request
counted before it was decapsulated (refused at the relay secret, a content type, or a request
that does not open). It counts suites, never clients: the share of hybrid requests is
`sum(rate(ohttp_requests_total{kem="mlkem1024p384"}[1h])) / sum(rate(ohttp_requests_total{kem!="-"}[1h]))`.
Queries that `sum` keep working; one that matches an exact label set needs `kem` added.

Every per-request counter and histogram recorded after decapsulation carries the same `kem` label
(each such row of the gateway README lists `kem`; what is not labelled is under
`ohttp_requests_total` there, and CHANGES has the full list), so the suite can be read per route.
The share of hybrid requests among the answered `SendTransaction` calls is
`sum(rate(ohttp_request_duration_seconds_count{rpc="SendTransaction",kem="mlkem1024p384"}[1h])) / sum(rate(ohttp_request_duration_seconds_count{rpc="SendTransaction",kem!="-"}[1h]))`,
and `sum by (result, kem) (increase(ohttp_send_tx_results_total[1h]))` splits their outcomes by
suite.

`ohttp_decapsulate_duration_seconds{network,relay,kem,result}` is the time of the decapsulation
stage of one request (the KEM decapsulation, the key schedule and the opening of every request
chunk), `result` `ok` or `error`; a request refused before it (a suite or key id the gateway does
not hold, or an encapsulated key of the wrong length) is not observed. `relay` is the `relay`
label of `ohttp_requests_total` for the same request (a configured `RELAY_SECRETS` name, for a
forwarded WRITE at the receiving gateway its `WRITE_FORWARD_SECRETS` name, `-` when relay
authentication is off), so it stays as bounded as there. A forwarded WRITE is decapsulated twice,
at the read origin (under the relay that sent it) and at the receiving gateway (under the
forwarding secret's name), so a sum over every relay counts it twice. The suites per relay are
`sum by (relay, kem) (rate(ohttp_decapsulate_duration_seconds_count[5m]))`, and the hybrid
suite's decapsulation time per relay is the same histogram's `histogram_quantile` by
`(le, relay)` over `kem="mlkem1024p384"`. Queries that `sum` keep working; one that matches an
exact label set needs `relay` added.

`ohttp_request_duration_seconds` counts from the start of the handling of a request until the
answer is dispatched, so it includes the time the request's body took to arrive.
`ohttp_request_body_read_duration_seconds{network,relay,kem,traffic}` is that time, until the
body was read in full, and `ohttp_request_processing_duration_seconds` each request duration
less its own body read, with the labels and buckets of `ohttp_request_duration_seconds` (upstream
and forwarding time are still in it). The two new histograms cover different requests and
labels, so neither is the difference of the other two. A relay that streams the request body as
it arrives from the client shows in the body read of its `relay`
(`histogram_quantile(0.95, sum by (le, relay, kem) (rate(ohttp_request_body_read_duration_seconds_bucket[5m])))`),
not in the processing duration. On a gateway that receives forwarded WRITEs, `relay` also holds
the forwarding secret's name for those (a forwarded WRITE is observed at each gateway that read
its body in full: not at a receiving gateway that declined it before the read).
Latency objectives of the gateway read the processing duration; the time from the arrival of the
outer request's head to the dispatch of the answer is the request duration.

**Synthetic and user traffic.** A request whose outer request carries a valid `X-Client-Trace-Id`
(synthetic checks, test tools and debug builds send one; release clients do not) is
`traffic="synthetic"` on `ohttp_requests_total`, `ohttp_request_duration_seconds`,
`ohttp_request_processing_duration_seconds` and `ohttp_request_body_read_duration_seconds`; every
other request is `traffic="user"`. The class is taken when the request arrives, so refusals carry
it too, and it is carried into a response streamed after the handler. A read origin marks a
forwarded synthetic WRITE with one header bit on the forwarding link (`x-write-forward-traffic:
synthetic`; the client trace id itself stays at the read origin), and the receiving gateway labels
the WRITE, its declines included, by that mark (or a valid client trace id on the forwarded
request, as at a relay entry). Real-user latency is
`histogram_quantile(0.95, sum by (le) (rate(ohttp_request_processing_duration_seconds_bucket{traffic="user"}[5m])))`.

A relay may drop `X-Client-Trace-Id`, so a synthetic client also marks itself inside the
Encapsulated Request: the inner header field `x-ohttp-synthetic: 1`, which no relay can read,
add or drop. A decapsulated request with exactly one such field, of value `1`, is synthetic as
well. The gateway removes every such field right after the request is parsed, before any other
part of it is read, so no backend ever receives it. It is one bit, never an identifier: it
links nothing, and tells the gateway only that the sender says it is a synthetic check. Release
clients send neither; the e2e tool sends both whenever it is given a trace id, while a sender
that sets only the trace id (a debug build, another tool) is still `user` through a relay that
drops it. The inner mark is
read when the request is parsed: what is recorded before (relay authentication, admission, the
body read's refusals, a request that does not open, a replay, an unavailable replay store, a
BHTTP parse error) carries only the outer signal, so a marked request refused there is `user`
unless its trace id arrived. The body read itself is observed when the handler ends, so it
carries the inner mark too. The e2e tool adds the mark for any non-empty trace id argument, also
one the gateway would not accept as a trace id; it makes the tool's request about 20 bytes
longer than a wallet's, which can move it to another padding size class.

The class is asserted by the sender: any sender can label its requests `synthetic`, refusals
and floods included. Error, abuse and saturation alerts should
therefore aggregate over `traffic`; latency and user-facing objectives can select
`traffic="user"`. Other per-request metrics are not split: the upstream, decapsulation, write
stage, cache, relay and admission metrics hold both classes.

Mixed versions: a gateway that predates the label exports these metrics without `traffic`, and
`{traffic="user"}` selects none of its series (`{traffic!="synthetic"}` covers both while a
rollout runs); a read origin that predates the mark sends none, so an upgraded receiving gateway
counts that read origin's forwarded synthetic WRITEs as `user`.
`ohttp_traced_request_duration_seconds` (the same observations as
`ohttp_request_duration_seconds{traffic="synthetic"}`, without the label) is deprecated and kept
for one release. The label adds one binary dimension; queries that `sum` keep working, one that
matches an exact label set needs `traffic` added.

Each suite has its own decapsulation slots and its own wait queue, so a flood of one suite never
refuses a request of the other: per suite, at most one decapsulation per core runs at once in a
process, each on a blocking thread (never on a runtime worker), and up to 16 per core wait for a
slot, each at most 2 s.
`ohttp_decapsulate_waiting{kem}` is the number waiting now. `ohttp_admission_rejected_total{network,reason}`
counts the requests refused with the outer 503 before decapsulation: `decapsulate_queue_full`
(every slot of the request's suite busy and its queue full), `decapsulate_queue_timeout` (no slot
within the wait), `body_budget` (the next frame of the request's body would take the bodies held
at once over 256 MiB). A body is read into one buffer that grows as its frames arrive (each frame
copied in and dropped), and the buffer's whole capacity is charged, the old and the new buffer both
while it grows; never from a declared length. 32 MiB of the 256 MiB are reserved for bodies of at
most 64 KiB, so slow large uploads that hold the rest do not refuse small requests (enough
concurrent small bodies, slow ones included, can still fill the reserved share). The charge stays with the body until its last copy is dropped (a decapsulation on a
blocking thread included); a body with no byte for 10 s, or not complete within 30 s, is the
outer 400 `body_unreadable`, and a declared length over 10 MiB the outer 413 before anything is read. A decapsulation that fails as a task (a panic on some input) is the same outer 400 to the relay, counted as `ohttp_requests_total{status="decapsulate_task_failed"}` and logged at error level (`OHTTP decapsulation task failed`), apart from the `decrypt_error` of requests that do not open. `ohttp_inflight_request_body_bytes` is what is held now. `ohttp_response_class_spill_total{network,kem}` counts padded responses
of the hybrid suite that took one whole chunk more than the classic suite would have (the content
after the last full chunk fitted a classic final chunk but not the hybrid one, which is 16 bytes
shorter for the hybrid suite's longer response nonce).

## Cardinality

No log line carries an identifier of a user request's content: a replay refusal is logged with
the gateway's own `request_id` but without the request's hash (the replay nonce), and counted in
`ohttp_replay_rejected_total`.

`request_id`, `relay_request_id` and `client_trace_id` are never metric labels. The `rpc` label
is one of the known lightwalletd method names, for a third-party (`BACKENDS`) request the method
and path pattern of the `BACKENDS_POLICY` entry that admitted it (`GET /v0/status`, so bounded by
the configuration), or `other`; a request's own path, query or ids never become labels. The
`backend` label of a host served from a dynamic host source is `dynamic:<source>`, never the
host name: the hosts change with the source's document, the sources only with the configuration.
The refresh log lines of a source name the hosts added and removed (public server names from the
document, at most 16 per line) and counts; they carry no request data.
