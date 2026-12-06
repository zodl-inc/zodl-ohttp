# Relay weights

An application ships with a fixed, ordered list of relays for each network, and every request goes
to one of them, chosen at random. Without anything else each relay gets an equal share. The gateway
operator may publish a small signed block that changes the shares, for example to move traffic away
from a slow relay or to bring in a new relay gradually. The block can do nothing else: it names no
relay, it holds one integer per position of the application's own list together with a fingerprint
of that list, and a client whose list differs in any way ignores it.

## Where the block travels

The block is the value of the top-level field `relay_weights` of the signed key-configuration
envelope (`GET /ohttp-configs/signed`), which every client already fetches through a relay, or
from DNS as the base64 of the same bytes. It adds no request and no identifier. The envelope's own
signature does not cover it: the block carries a signature of its own, under a key of its own. So
whoever carries the envelope (the gateway, a relay, the DNS path) can withhold the block or swap in
an older one that is still valid, but cannot make or change one. A withheld or older block leaves
a client on what it holds (below), so the worst a carrier can do is delay a change, for at most the
validity of the older block; the client fetches the envelope through the relays of weight 0 last.

Clients that do not know the block ignore the field (unknown envelope fields are ignored). The field
appears at most once: under the reference policies (any repeated top-level key refused) an envelope
with it repeated is refused, as for any repeated field. An explicit `null` is no block. A DNS
publisher must publish the envelope's bytes as served, not a re-serialization of them.

## Format

```json
{"v":1,"network":"testnet","seq":1767225600,"not_before":1767225300,"not_after":1769817300,
 "n":2,"set":"377f979ac611fd84","weights":[70,30],"key_id":"6c8f8607","sig":"<base64>"}
```

| Field | Meaning |
|---|---|
| `v` | 1 |
| `network` | `mainnet` or `testnet` |
| `seq` | the signing time, Unix seconds; a client takes no block with a lower `seq` than the one it holds, and none with a `seq` more than 60 s ahead of its clock |
| `not_before`, `not_after` | validity, Unix seconds; `not_before < not_after`, at most 30 days apart |
| `n` | the number of relays of the list, 1 to 8 |
| `set` | the fingerprint of the list, 16 lower-case hex digits (below) |
| `weights` | `n` JSON integers, each 0 to 100, adding up to 100, in list order |
| `key_id` | the first 4 bytes of SHA-256 of the signing key, hex; informational only |
| `sig` | the Ed25519 signature (RFC 8032, pure), 64 bytes, standard base64 with padding |

Exactly these ten fields, each once. The block is at most 4096 bytes.

### `set`

`set` = the first 8 bytes of SHA-256 over each relay URL of the list in its canonical form, each
followed by one line feed (`0x0a`), in list order, as lower-case hex. The canonical form is the one
the client keeps a relay URL in (`canonical_relay_url`): `https://`, the host in lower case (an IPv4
address in dotted decimal, an IPv6 literal bracketed in its standard form), `:port` only when it is
not 443, the path with dot segments resolved, percent-encoding normalized and one trailing `/`
removed. `https://Relay-A.Example:443/relay/` is `https://relay-a.example/relay`.

### Signed message

```
"zodl-ohttp-relay-weights-v1" || 0x00 || network || 0x00 || u64be(seq) || u64be(not_before)
  || u64be(not_after) || u8(n) || set (8 bytes) || u8(weight 1) || ... || u8(weight n)
```

The block id is the SHA-256 of the signed message, 64 lower-case hex digits; it identifies the
block in a log and on a client's diagnostics screen whatever JSON spelling carries it.

## Client rules

A client with a relay weights key configured checks the block after the envelope checks out, and
ignores it (the block it holds, if any, stays in force; otherwise the shares are equal) when any
of these holds:

- it is too large, not a JSON object of exactly the fields above, or a field has another type;
- `v` is not 1, or `network` is not the network of the envelope;
- `n` or the number of weights is not the number of configured relays, or `set` is not the
  configured list's fingerprint;
- a weight is over 100, or the weights do not add up to 100;
- the validity is over 30 days, or the block is not valid now (60 s of clock skew on both ends);
- `seq` is more than 60 s ahead of the clock;
- the signature does not verify under the configured key;
- `seq` is lower than that of the block it holds, or equal to it with another block id.

An ignored block never makes the envelope fail, and never replaces the block the client holds: an
envelope without a block, or with one that is ignored, leaves the held block in force until it
expires. A valid block is held in memory only and applies to every relay choice while it is valid,
checked at each use: once it expires the shares are equal again, even with the envelope still
cached. A relay of weight 0 is never drawn for a request, but
requests still fail over to it; no request goes to a relay outside the configured list. Without a
configured key the block is never read.

## Test vectors

- `relay-weights-test-vector.json`: the key (seed, public key, key id), a relay list as written and
  in canonical form, its `set`, the fields, the signed message, the signature, the block as JSON and
  the block id; and `negative`: blocks a client must ignore, each with the time to check it at and
  the check that refuses it (wrong `set`, bounds, types such as `7e1` or `100.0`, repeated fields
  also under an escaped name, unknown field, `seq` ahead, expiry, validity, domain, signature).
- `relay-url-vectors.json`: relay URLs and their canonical form (case, default port, trailing
  slash, dot segments, percent-encoding, IDNA punycode, IPv4 and IPv6 literals), URLs that are
  refused, and relay lists with their `set`. An implementation that computes `set` itself must
  give these values.

## Version 2

The version 2 object carries the same shares, binds them under two signatures (Ed25519 and
ML-DSA-87), so that a forger has to break both, and adds one mark per relay: **excluded**. It is
read by clients built with the feature `unstable-relay-weights-v2` that configure the network's
post-quantum relay weights key (`OhttpConfig::with_relay_weights_pq_key`), and only by them; a
client with that key never takes a version 1 block (which cannot exclude a relay, so it could undo
an exclusion). Version 1 is unchanged for every other client.

### What weight 0 and excluded mean

| Mark | Drawn for a request | Taken over to when the others are out | Envelope fetched through it |
|---|---|---|---|
| weight above 0 | by its share of the total | yes | yes |
| weight 0 (a soft drain) | never | yes, after every relay above 0 | yes, last |
| excluded (weight must be 0) | never | never | never |

A relay of weight 0 still takes requests when every relay above 0 is held out or paused, so a
drain never costs availability. An excluded relay is sent no new request of any kind: not drawn,
not taken over to after a failure, a `429` or a pause, not the last resort when every other relay
is out, and no envelope is fetched through it, for as long as a valid object excludes it. When
every relay that is not excluded is held out
after failures, one of them is still used (a hold is advice, as without exclusions); when every
one is paused (`Retry-After`) or unusable to the caller, or no envelope source is left, the request
fails (`Error::NoRelay` or `Error::Backoff` in `Client`, `None` from `choose_relay_where`), and
nothing goes to an excluded relay.

### State: valid objects only, rollback floor kept

- **An exclusion is in force only while a valid object carries it** (until `not_after` plus 300 s
  of skew). When the object expires, the application's own shares apply again, every relay
  included; the signer re-signs every week and on every change, so an exclusion stays in force by
  being re-signed, and ends at the latest one validity (at most 30 days) after the signer drops
  it. Keep the validity of objects that carry an exclusion short.
- **Objects from an envelope must be valid now.** An expired or not yet valid object is refused,
  so an old signed object (one that once excluded some relays, say) cannot be replayed to steer a
  client. An object shipped in the application (`OhttpConfig::seed_relay_weights_v2`) applies
  while it is valid; an expired one only raises the rollback floor, never its exclusions.
- **Rollback floor.** An object at or below the newest accepted position (`(key_generation,
  seq)`, or the same position with another id) is refused. The floor and the newest object are
  kept in the application's storage (`RelayWeightsStorage`; `FileRelayWeightsStorage` on Unix,
  mode 0600) and loaded at startup (`OhttpConfig::load_relay_weights_v2`), so a replay of an older,
  still valid object is refused across restarts too.
- **No lockout.** A storage that cannot be read, or a record that does not check out (corrupt,
  another network, signed by other keys), is reported (`RelayWeightsV2Event`, counters,
  `set_relay_weights_v2_observer`) and ignored: no object is held, the application's shares
  apply, and the floor held in memory still refuses anything older. A storage that cannot be
  written is reported; the object still applies. An unusable record is overwritten by the next
  object. A configuration that never loads its state works from memory (reported once).
  `OhttpConfig::reset_relay_weights_v2` forgets the state and clears the storage on purpose (the
  storage stays attached; a write in progress ends before the reset, so nothing from before it
  comes back). When a write finds the storage changed (it held a record all along, say after a
  failed read at startup), the stored record is checked: if it is at or above the object in
  memory it is adopted and never overwritten; only an older or unusable record is replaced.
- **One storage per network, one writer per storage.** `FileRelayWeightsStorage::open` holds an
  exclusive lock for its lifetime; a second writer is refused. Storage I/O never runs under the
  lock the relay choice reads.
- **Another release.** The floor applies per key generation and relay list: a record of another
  generation or list (an upgrade, a downgrade, a key rotation) is ignored, the application's shares
  apply. An object is bound to its relay list (`set` and `n` are signed), so an object for one list
  is refused under any other, with or without a floor: losing the old list's floor never lets an old
  object apply to the new list. A release that rotates the weights keys or changes the relay list ships its own list
  (drop a relay that must stay excluded from it) and may bundle a fresh object.

**Cold start.** With an empty storage the application's shares apply until an object is taken;
the first envelope source is drawn at random among the relays above 0 (never always the first
listed). To exclude from the first launch, ship the newest object in the application and seed it
right after loading.

### Transport

The object travels as the field `relay_weights_v2` of the version 1 envelope (standard base64 of
the binary object), outside the envelope's signature like `relay_weights`, and in the version 2
envelope as its `weights` field under policy version 2 (policy version 1 carries none), where the
envelope's own two signatures commit to it as well. Either way it is checked on its own, as above,
when it is taken: the envelope's signatures vouch for nothing in it, and an object that is refused
never refuses the envelope or its key configuration. The gateway puts the object of its object
file into the envelope of every slot it signs (`configs_v2_relay_weights_file`; a new object
reaches the version 2 envelope within about 75 minutes), and the DNS parts carry the version 2
envelope with it byte for byte. A carrier can withhold the object or serve an older valid one;
the floor refuses older ones, and the validity bounds how long a withheld change waits. A key fetch takes the keys from the first source
that gives them; when that source carried no valid object and the newest object is missing or in
the last quarter of its validity, up to two more sources are asked for the object alone (each at
most 2 s, never a source through an excluded relay or a relay of weight 0).

### Dispatch and scope

- **Checked at dispatch.** `Client` checks the policy again immediately before each connection: a
  relay chosen before an object was taken, the target of a retry or a move to another relay, and
  each envelope source in turn (one snapshot for all the relays a source goes through). This is a
  best-effort boundary, not an atomic one: an object taken in the instant between the check and
  the connection does not stop that connection, and bytes already sent (a request in flight, a
  streamed body) are out of its reach; an idle pooled connection to the relay may stay open until
  the pool closes it, but carries no new request. `OhttpConfig::relay_policy_epoch` moves on with
  every change; an integration that keeps a choice reads it before choosing and checks the choice
  with `relay_permitted` or `source_permitted` before connecting.
- **Per URL.** An exclusion names a relay of the list (its canonical URL), not a host: two relays on
  one host are two relays, and only the marked one is excluded. An envelope URL shared by two relays
  (the same host under a rule that keeps only the host) is skipped while either is excluded; the
  other sources are still used. A list in which every relay gives one and the same envelope URL
  would have no source at all once any relay is excluded (and so could not fetch the object that
  lifts the exclusion until it expired): with the post-quantum key, `Client::for_network` and
  `signed_config_sources` refuse it (`Error::Setup`). An object that excludes every relay with an
  envelope URL of its own has the same effect; the signer should not sign one.
- **What reaches a relay.** In this crate only `Client` sends (requests, probes after a hold and
  envelope fetches, all through the checks above); redirects are never followed; DoH lookups go to
  the DoH resolvers, not to relays. `Client::new` (one relay URL, no configuration) knows no policy:
  use `Client::for_network`. A client reading the version 2 envelope (`with_envelope_v2`) takes the
  object a policy version 2 envelope carries, from relays and DNS alike, when its configuration has
  the post-quantum relay weights key. An integration that does its own I/O (a Tor or
  platform stack) takes relays from `choose_relay_where`, envelope sources from
  `signed_config_sources` (each with the relays it goes through), and checks `relay_permitted` /
  `source_permitted` before each connection; `relay_url()` stays the first relay listed (a stable
  key) and is no fetch target while exclusions are in force.

### Concentration and recovery

An exclusion moves every client's traffic to the relays left: those see more client addresses and
timing, and with one relay left, all of it (one relay that could also correlate with the gateway,
and one point of failure). The signer requires an explicit acknowledgement in the weights file for
any exclusion and never excludes every relay; keep the set of excluded relays small and the time
short. Recovery: an exclusion ends with a newer signed object without it, or at the latest when the
last object carrying it expires; while it is in force and every relay left fails, requests fail
until one of those relays answers again.

### Layout

All integers big-endian, no optional field; any field out of range, any unknown value and any
trailing byte refuses the object.

| Field | Bytes | Value |
|---|---|---|
| `magic` | 8 | ASCII `ZOHTTPW2` |
| `version` | 1 | `0x02` |
| `network` | 1 + length | u8 length (1 to 16), then ASCII `mainnet` or `testnet`; must be the client's network |
| `key_generation` | 8 | the generation of the key pair that signs it; must be the configured one |
| `seq` | 8 | the signing time, Unix seconds |
| `not_before`, `not_after` | 8 + 8 | Unix seconds, `not_before < not_after <= not_before + 2592000` |
| `set` | 32 | SHA-256 of the relay list (below) |
| `n` | 1 | the number of relays, 1 to 16; must be the number configured |
| `weights` | `n` | one byte per relay, in list order, each 0 to 100; at least one above 0 |
| `exclude` | `n` | one byte per relay, in list order: `0x00`, or `0x01` = excluded; an excluded relay must have weight 0 |
| `sig_ed25519` | 1 + 32 + 64 | `0x01`, SHA-256 of the Ed25519 public key, signature |
| `sig_ml_dsa_87` | 1 + 32 + 4627 | `0x03`, SHA-256 of the ML-DSA-87 public key, signature |

The transcript is every byte from `magic` to the end of `exclude` (75 + network length + 2n
bytes, at most 123); the object id is its SHA-256, 64 lower-case hex digits.

- `set` = SHA-256(`"zodl-ohttp-relay-set-v2"` || 0x00 || u8(count), then for each relay, in list
  order, u16(length) || the URL bytes): the URLs in the canonical form above.
- The weights are relative: a relay's share is its weight over the total (no sum rule).
- `sig_ed25519`: Ed25519 (RFC 8032), checked strictly, over `"zodl-ohttp-relay-weights-v2"` ||
  0x00 || transcript, with the network's relay weights key (the version 1 key).
- `sig_ml_dsa_87`: pure ML-DSA-87 (FIPS 204 Algorithm 3, not HashML-DSA) of the transcript under
  the context string `ctx = "zodl-ohttp-relay-weights-v2"` (27 bytes). Profile `0x03` is signing
  from the message representative (`EXTERNAL_MU`), exactly:

  ```
  tr = SHAKE256(pk, 64)                       pk: the raw 2,592-byte public key
  M' = 0x00 || u8(len(ctx)) || ctx || transcript    (0x00: pure, not HashML-DSA; len(ctx) = 27)
  mu = SHAKE256(tr || M', 64)
  ```

  with no Ed25519 domain prefix, no key id and no other hashing in `M'`; the signature of `mu` is
  the ordinary signature of the transcript under `ctx`, and clients verify with
  `ML-DSA.Verify(pk, transcript, signature, ctx)`. `0x04` and every other profile id is refused.

### Client rules (version 2)

A client refuses the object (the state stays as it was) when the layout does not read, a value is
out of range, the network, the key generation, `n` or `set` is not the configured one, a weight is
over 100 or none is above 0, an exclusion byte is not `0x00` or `0x01` or marks a relay of weight
above 0, the validity is over 30 days, the object is not valid now (300 s of clock skew on both
ends; a bundled object is exempt, but applies only while valid), `seq` is more than 300 s ahead,
a signature id or key id is not the configured one, either signature does not verify, or
`(key_generation, seq)` is at or below the floor (equal with the same id is the object held: no
change).

### Test vector

- `relay-weights-v2-test-vector.json`: two objects for two example relays, `[50, 50]` with no relay
  excluded and `[100, 0]` with the second relay excluded: transcripts, object ids, the Ed25519
  signed messages and signatures, the ML-DSA-87 `mu` a signing service is given and its signature,
  and the objects. Both keys are test keys from public seeds. The crate's test recomputes every
  `mu` from the definition above and signs from it; `scripts/check-relay-weights-v2-vector.sh`
  recomputes them with Python's own SHAKE256 and verifies the ML-DSA-87 signatures with OpenSSL
  (3.5 or later, when present).

## Operating it

- **Propagation.** A client reads a new block when it next fetches the envelope: when the cached
  envelope expires (its `not_after`) or the gateway refuses its key. Expect up to the envelope's
  validity. Outages are handled by the per-request failover, not by a block.
- **Revocation.** Only a block with a higher `seq` replaces a held one. Removing the block from the
  gateway revokes nothing: clients that hold it keep it until it expires (new processes start with
  equal shares). To undo a change, sign weights as equal as integers adding up to 100 allow (with
  3 relays, 34/33/33: within one point of the default 1/n), or delete the block and let it lapse.
- **Rollback protection is per process (version 1).** Nothing of a version 1 block is persisted,
  so after a restart a client takes any valid block, also an older one; keep validity short enough
  for that to be acceptable. Version 2 persists its floor ("State" above).
- **Clock.** A client refuses a `seq` more than 60 s ahead of its clock; serve a block a little after
  its `seq`.
