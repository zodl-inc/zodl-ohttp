# Gateway configuration

The gateway reads its configuration from two files given on the command line, and from nothing
else:

```bash
zodl-ohttp-gateway --config /etc/ohttp/gateway.toml --host-config /etc/ohttp/host.toml
```

- the **common file** (`--config`, required): the routing policy and a `[settings]` table with
  the settings that are the same on every origin of a network;
- the **host file** (`--host-config`, optional): `schema`, `[settings]` and `[secrets]` only, the
  settings of one host (addresses, stores, identity, per-host sizing) and its own secrets;
- **secrets** as files only: a `[secrets]` entry is `name = { file = "/run/secrets/<name>" }`
  (a mounted secret file readable only by the gateway's user); no secret value is in either
  file. Secrets are read from these files only, never from the environment: when the
  environment sets the variable of a secret setting (`HPKE_KEYS`, `HPKE_PRIVATE_KEY`,
  `HPKE_ACCEPT_ONLY_KEYS`, `CONFIGS_SIGNING_SEED_HEX`, `RELAY_SECRET`, `RELAY_SECRETS`,
  `REPLAY_WRITE_FORWARD_SECRET`, `WRITE_FORWARD_SECRETS`, `REPLAY_WRITE_FORWARD_TLS_KEY`,
  `WRITE_FORWARD_TLS_KEY`, `FLEXA_PUBLISHABLE_KEY`) to a value
  that is not empty or blank, the gateway does not run, in any mode (serving, `backfill`,
  `--check-config` with or without `--strict`, `--print-effective-config`, `--export-config`);
  the error names the variable, never its value. Only `--help` and `keygen` are exempt.
  `--export-config` exports the policy and the other settings of the environment, and never a
  secret setting: each one is a `[secrets]` entry the operator adds, pointing at its file. A key in the environment would stay readable
  for the life of the process (`/proc/<pid>/environ`, a core dump) and in whatever launched it.

No policy and no setting is read from the environment: a key the files leave out is unset (its
default, the code's). A serving gateway refuses to start when the environment still sets a
policy or setting variable that the files leave out (a deployment that still configures it that
way would run without it); one the files set too is a warning only (the files' value is in
force). An empty or blank policy or setting variable counts as unset: it is neither named nor
refused. The errors and warnings name variables only, never a value. Defaults are the values
in the code;
"unset" means the key is absent (or, for a string, empty) unless a row says otherwise. A
malformed value is a startup error unless a row says it falls back to the default.
[`config.example.toml`](config.example.toml) and [`host.example.toml`](host.example.toml) show
the keys.

Without `--config` the gateway does not start. For one release, and only when the option is not
given and `CONFIG_SOURCE=file` is set, the paths are still taken from `GATEWAY_CONFIG_FILE`
(`--config`) and `GATEWAY_HOST_CONFIG_FILE` (`--host-config`), with a warning naming the
variable; the next release reads neither. A path taken from either variable without
`CONFIG_SOURCE=file` (unset included), and a `CONFIG_SOURCE` set to anything but `file` (an
empty value too: its `env` and `compare` modes are removed), stop the gateway before it reads
the files, and make `--check-config` and `--print-effective-config` fail the same way (exit 1);
so does a `GATEWAY_CONFIG_FILE` / `GATEWAY_HOST_CONFIG_FILE` that is set but blank (or not
UTF-8) where its option is not given. `--config` / `--host-config` on the command line need no
`CONFIG_SOURCE`; with `CONFIG_SOURCE=file`, an option whose variable names another path is a
warning (the option is read; names only). Two parts of the binary still read the environment, neither of them a serving process: the `backfill` subcommand (see
[below](#zodl-ohttp-gateway-backfill)) and the migration tool `--export-config`. Neither reads a
secret setting from it (above: a non-blank one refuses them).

## Configuration file

The common file (`schema = 1`; an unknown key is an error; a key a release removed is accepted
with a warning for one release) holds the policy in the grammar the gateway has always parsed
(each list entry keeps the grammar of the variable it was, named in parentheses below):

- top level: `gateway_hosts` (`GATEWAY_HOSTS`), `backends_policy_default` (`allow` or `deny`,
  `BACKENDS_POLICY_DEFAULT`), `relay_secret_on_key_config` (`RELAY_SECRET_ON_KEY_CONFIG`);
- `[secrets]`: `name = { file = "/path" }`: a regular file of at most 64 KiB, its content
  without one final `\n` or `\r\n` (no permission of the file is checked). A value that is
  empty, blank, or holds a line break or another control character does not resolve. A secret
  file is opened without blocking and must be a regular file (a FIFO, a directory or a device is
  refused). An `{ env = "VAR" }` entry is refused when the files are loaded (with
  `--secrets=skip` too), with an error naming the secret, never a value. A header and a setting
  name a secret; every declared secret must resolve (used or not) where secrets are required.
  Secret values and header values are never logged or printed, not even in an error; an error
  about a file gives the position and kind of the problem with quoted values removed, and may
  name keys, aliases, hosts and route patterns of the policy;
- `[integrations.<label>]`: one alias (`BACKENDS`): `alias`, `upstream`, `kind` (`generic`, the
  default; `flexa`, the alias of `FLEXA_ALIAS`; `near`, the alias of `NEAR_ALIAS`; `cmc` and
  `swapkit`: generic providers that must have a header credential and a query rule on every
  route), and its rules: `routes` (`BACKENDS_POLICY`; leave it out for no entry), `headers`
  (`BACKEND_HEADERS`: `{ name, value, secret }`, `{secret}` in `value` replaced by the secret),
  `cache` (`THIRD_PARTY_CACHE_ROUTES`, `METHOD /path@TTL`; each must be within `routes`),
  `rate_limit` (`THIRD_PARTY_RATE_LIMITS`), `query_rules` (`THIRD_PARTY_QUERY_RULES`),
  `read_routes` (`REPLAY_READ_ROUTES`), `one_sided_write_routes`
  (`REPLAY_ONE_SIDED_WRITE_ROUTES`), `require_pq` (`BACKENDS_REQUIRE_PQ`, see "Routing and
  backends"). Two integrations with one alias, or an alias that is a gateway host, are errors;
- `[integrations.<label>]` with `kind = "coinbase"` (cargo feature `coinbase`, on by default):
  the Coinbase Onramp provider, see "Coinbase integration" below. It takes `alias`, `upstream`,
  `auth`, `enabled`, `rate_limit`, `status_rate_limit` (all required), `redirect_url` and
  `availability`, and none
  of `routes`, `headers`, `cache`, `query_rules`, `read_routes`, `one_sided_write_routes` (its
  routes and their handling are fixed); `auth`, `enabled`, `redirect_url`, `availability` and
  `status_rate_limit` are refused on any other kind;
- `[hosts."<authority>"]`: the same rules for an authority that is no alias: a gateway host's
  `routes` and `headers`, the pseudo authority `lwd` of the replay routes;
- `[value_sources.<name>]` (`THIRD_PARTY_QUERY_VALUE_SOURCES`): `alias`, `route` (`GET /path`),
  `pointer`, `refresh_secs`, `fallback`;
- `[dynamic_hosts]`: `deny_cidrs` (`DYNAMIC_HOSTS_DENY_CIDRS`), `sources` (the sources of
  `DYNAMIC_HOST_SOURCES` as tables);
- `[host_list]`: `publish` (`THIRD_PARTY_HOSTS_PUBLISH`), `max_age_secs`
  (`THIRD_PARTY_HOSTS_MAX_AGE_SECS`);
- `[settings]`: every other setting ([Settings](#settings)).

`PROXY_ALLOW_SUFFIXES` was read by no code; the file has no key for it (`proxy_allow_suffixes`
is accepted with a warning for one release). A separator of an entry's grammar inside one entry
is an error. Every startup check of the policy applies to the file.

The descriptions in the rest of this document name each setting and policy entry by its old
variable name (upper case; also how log lines, errors and the grammar refer to it). In the
files a setting is its key, the variable in lower case ([Settings](#settings)), and a policy
entry is the key named above.

### Coinbase integration

A `kind = "coinbase"` table makes its alias a Coinbase Developer Platform (CDP) Onramp
provider in the gateway: the gateway mints the hosted buy and sell sessions with its own CDP
API key, so the wallet never holds the key, and the gateway's API calls to Coinbase carry no
client IP and nothing of the client's request but the validated values. The browser or app
that opens the hosted page talks to Coinbase directly (Coinbase sees that connection).

Only on a mainnet gateway (`network = "mainnet"`, the default; on any other network a table is
a startup and `--check-config` error). No environment variable ever stood for it, so the export
of an environment has no such table.

```toml
[secrets]
cdp_key = { file = "/run/secrets/cdp_key" }   # one line: {"id": "<key id>", "privateKey": "<base64>"}

[integrations.onramp]
kind = "coinbase"
alias = "onramp.example"
upstream = "https://cdp-api.example"          # https://host[:port], lower case, no path, no default port
auth = { type = "jwt_eddsa", secret = "cdp_key", ttl_secs = 120 }   # ttl_secs 1..=120, default 120
redirect_url = "wallet://onramp/return"       # https or an app scheme; required when a country sells
enabled = true                                # false: the kill switch
rate_limit = "30/60s"                         # the cap of POST /v1/session
status_rate_limit = "120/60s"                 # the cap of POST /v1/sell/status
[integrations.onramp.availability]
countries = { US = { buy = true, sell = true }, DE = { buy = true, sell = false } }   # ISO 3166-1 alpha-2
```

- The key document is CDP's Ed25519 API key, a `[secrets]` entry of the common file (a secret
  declared only in a host file is refused: the table names an unmapped secret), a file read once
  and wiped, JSON `{"id": ..., "privateKey": ...}` on one line
  (a secret holds no line break): `privateKey` is base64 of the 64-byte key pair as CDP issues
  it (its public half must match the seed) or of the 32-byte seed. It is read once with every
  other secret of the files (common or host file), never put into the policy the file renders,
  and the provider's copy is wiped after the signer is made. A key that does not read as a key fails `--check-config` (with
  `--secrets=require`, the default; `--secrets=skip` checks the table without reading it); a
  serving process still starts, logs one error naming the secret (never the value), and
  answers `503 unavailable` on the two POST routes (`ohttp_integration_sign_failures_total`);
  the availability document is still served. A secret that does not resolve at all (no
  readable file) is a startup error, as for every secret.
- `upstream` must be `https://` (`http://` only for a loopback host: `127.0.0.1`, `localhost`,
  `[::1]`, for a local stub).
- The alias is an integration alias whose policy is its three routes; every route is a WRITE
  for the replay check (the table takes no `read_routes`), nothing is cached. Its requests never
  take the generic forward (which refuses the alias): the provider matches the method and path
  exactly, validates the body (at most 1 KiB, a JSON object with exactly the listed members),
  builds the upstream request itself, signs it with a fresh JWT (`Authorization: Bearer`,
  header `alg` `EdDSA`, `kid`, `nonce`, `typ`; claims `iss` `cdp`, `sub`, `nbf` = now minus 5 s
  of leeway for an upstream clock slightly behind, `exp` = `nbf` + `ttl_secs`, `uri` =
  `METHOD host path`) and sends `accept`, `content-type` (with a body), `user-agent` and
  `authorization` only. Asset (`ZEC`) and network (`zcash`) are constants.
- Each upstream route has its cap (`rate_limit`, `status_rate_limit`, `REQUESTS/WINDOWs`),
  spent only by a call that is made: after the body is valid, the key is usable and the
  concurrency permits are held. The availability document has none. A cap is per process:
  N replicas and hosts allow N times the cap in total.
- `POST /v1/session` `{"flow": "buy"|"sell", "address": "t1...", "ref": "<26 to 40 base32>",
  "fiat"?: "USD"|"CAD"|"GBP"|"EUR", "amount"?: "1" to "10000", 2 decimals, with fiat,
  "timestamp": "<unix seconds>", "signature": "<base64>"}`: `POST /onramp/v1/token`, then
  `200 {"url": <hosted page>, "expires_at": <unix seconds, +300>}`. The address must be a Zcash
  mainnet transparent P2PKH address (base58check), and the request signed by that address's
  key (see "Session signature" below): checked after the body and before anything is signed or
  called. A sell without a `redirect_url` is `503 unavailable` (never a URL).
- `POST /v1/sell/status` `{"ref": ...}`: `GET /onramp/v1/sell/user/<ref>/transactions`, then
  `200 {"status": "started"|"success"|"failed"|"unknown"|"not_found", "asset": "ZEC", "network":
  "zcash", "to_address"?: "t1...|t3...", "sell_amount"?: "<ZEC>"}`: `not_found` only for the
  documented empty `transactions` list; otherwise the newest transaction (by `created_at`) of
  the ref (`partner_user_ref`, or of all when none names a ref), `created_at` read as RFC 3339
  and compared in UTC (a candidate without one is `502 upstream`). A document without the list,
  only other refs, a transaction without its status, asset (`ZEC`), network (`zcash`) or the
  currency (`ZEC`) of its amount, or with a deposit address or amount that is not valid, is
  `502 upstream`.
- `GET /v1/availability`: `200 {"enabled": true, "countries": {...}}` from the table, no upstream
  call; with `enabled = false`, `{"enabled": false, "countries": {}}`; with a body, `400
  invalid_request`.
- Fixed answers (`application/json`, `{"error": <code>}`): `400 invalid_address`, `400
  invalid_request` (any other body problem), `401 invalid_signature` (a session request whose
  timestamp is outside the window or whose signature is not the address's; no
  `www-authenticate` header), `503 unavailable` (`enabled = false` on the two
  POST routes, a sell without a redirect, no usable key, or the gateway's concurrency limits),
  `429 rate_limited` with `retry-after` (a cap, or the upstream's 429: its own `retry-after`
  seconds within 1 to 300, else 60), `502 upstream` (any other upstream status, an answer that
  is not the expected shape, or no answer in `lwd_timeout_secs`). The body of an upstream
  answer other than a 2xx is not read. Another route of the alias is the inner `403 policy
  denied`. An upstream body is never forwarded or logged; logs carry the route, the upstream
  status and the outcome, never a body, address, amount, ref, timestamp, signature, token or
  upstream path.

#### Session signature

A session request proves that the wallet holds the key of the address it asks a session for:
`timestamp` and `signature` are required members of the `POST /v1/session` body (strings
both, like every member).

- `timestamp`: the wallet's clock in decimal Unix seconds: digits only, no sign, no leading
  zero, no fraction, at most 10 digits (`"1700000000"`; `"01700000000"`, `"+1700000000"`,
  `"1700000000.0"` and the number `1700000000` are `400 invalid_request`).
- The message is the UTF-8 text `zodl-onramp-session-v1` LF `<address>` LF `<timestamp>`
  (LF = `0x0a`; no trailing LF). The address and the timestamp are the decoded JSON string
  values of the body, exactly as sent. Both are ASCII-restricted (base58 characters, digits),
  so a wallet writes them without JSON escapes and none are expected; the gateway checks
  the decoded value either way.
- It is signed as a Zcash signed message (the `signmessage` convention): the hash is
  SHA-256(SHA-256(`0x16` `"Zcash Signed Message:\n"` `len(message)` `message`)), each length a
  compact size (one byte below 253, which every message here is).
- `signature`: base64 (standard alphabet, padded: 88 characters) of 65 bytes, a header byte,
  then `r` and `s` (32 bytes each, big endian). The header is `31 + recovery id` (0 to 3) when
  the address is the HASH160 of the 33-byte compressed public key (what Zcash wallets use),
  `27 + recovery id` when it is the HASH160 of the 65-byte uncompressed key. `s` must be in the
  lower half of the group order (as every RFC 6979 signer that normalises produces it).

The gateway, in this order: the body as above (else `400`); the timestamp within 300 s of its
clock either way (exactly 300 s is accepted, 301 s is not); the signature decodes to 65 bytes
with a header in 27 to 34 and valid `r`, `s` (both non-zero, below the order, `s` low); the
public key recovered from it and the hash, encoded as the header says, hashes (RIPEMD-160 of
SHA-256) to the address's 20 bytes. Any failure after the body is `401
{"error":"invalid_signature"}`, with no JWT made and no upstream call (reason
`stale_timestamp` or `invalid_signature` of `ohttp_integration_denied_total`). The signature is
checked before the route's cap: an invalid request costs one public-key recovery (of the order
of the request's own HPKE decryption) and does not spend the cap. A gateway clock that reads
before the Unix epoch answers every request to a coinbase alias `503 unavailable` (reason
`clock_unavailable`), the availability document too, without checking anything.

What the signature does and does not cover:

- It covers the address and the timestamp only. `flow`, `ref`, `fiat` and `amount` are not
  signed: whoever holds a signed request can change them. That is bounded: a session is only
  ever for the signer's own address, and each upstream call spends the route's cap.
- A signature is not single use: it can be sent again for as long as its timestamp is in the
  window, up to 600 s in all (from 300 s before to 300 s after the gateway's clock).
- Wallets must produce it internally, for this request only, never through a user-facing
  "sign message" prompt (a user asked to sign arbitrary text for a site could be phished into
  signing this one).
- A `401 invalid_signature` may also mean that the device clock is wrong by more than 300 s:
  the answer is the same for every cause, so a wallet may suggest checking the clock.

Test vector (a key made for this vector only; it must never hold funds):

| | |
|---|---|
| private key | `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` |
| public key (compressed) | `0284bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0` |
| address | `t1RwUkDxFKCydymAzBtTwHtVyH9Tvf6CiiL` |
| timestamp | `1700000000` |
| message (hex) | `7a6f646c2d6f6e72616d702d73657373696f6e2d76310a74315277556b4478464b437964796d417a42745477487456794839547666364369694c0a31373030303030303030` |
| hashed bytes (hex) | `165a63617368205369676e6564204d6573736167653a0a457a6f646c2d6f6e72616d702d73657373696f6e2d76310a74315277556b4478464b437964796d417a42745477487456794839547666364369694c0a31373030303030303030` |
| message hash (hex) | `3e0f90d09a41b6cc3a720cf740dbfc68abe90013111494f05aa170cd4143c7fa` |
| signature (RFC 6979, header 32) | `IJdQ6f64QRlbvvFp2dTb33IU8GeRNmRVE1/re+l6yGVkeTv0Lvbid7DGQ3JxOVXZZ4GpXl24i75ZzDQe1Z5jZAs=` |
| signature (hex) | `209750e9feb841195bbef169d9d4dbdf7214f06791366455135feb7be97ac86564793bf42ef6e277b0c64372713955d96781a95e5db88bbe59cc341ed59e63640b` |

The body of that request at that time:

```json
{"flow":"buy","address":"t1RwUkDxFKCydymAzBtTwHtVyH9Tvf6CiiL","ref":"ABCDEFGHIJKLMNOPQRSTUVWXYZ","timestamp":"1700000000","signature":"IJdQ6f64QRlbvvFp2dTb33IU8GeRNmRVE1/re+l6yGVkeTv0Lvbid7DGQ3JxOVXZZ4GpXl24i75ZzDQe1Z5jZAs="}
```

The same key's uncompressed encoding has the address `t1cJfqUTpZiKZ2r7vLUgQFhuj1yAmtcoDhE`; its
signature at the same timestamp (header 28) is
`HFuzIoquD5CClZMiyd9iWfEJvtBXDyfjy0Wd6TYDz7wqX6MwseZHt1iAQy5YWb0zv4+vgYAZNUqe9u36L7jPuMs=`. The
unit test `coinbase::signature::tests::the_published_vector` (integrations crate) checks every
value above, and that the signer of the tests produces these signatures byte for byte.

`scripts/coinbase-signature-vector.py` is an independent reference for wallet developers,
Python 3 standard library only (its own secp256k1 arithmetic, RFC 6979, RIPEMD-160 and
base58check): `check` reproduces every value above, `vector <key hex> <timestamp>
[uncompressed]` prints them for another key, `verify <address> <timestamp> <signature>` checks
a signature as the gateway does (the clock aside). The integrations tests run it (required
under `CI`).

To verify against the live CDP project before launch (the names the module uses, from CDP's
documentation; a mismatch is a constant in `integrations/src/coinbase.rs`):

- hosted buy page `https://pay.coinbase.com/buy/select-asset` with `sessionToken`,
  `defaultAsset`, `defaultNetwork`, `partnerUserRef`, `redirectUrl`, `fiatCurrency`,
  `presetFiatAmount`;
- hosted sell page `https://pay.coinbase.com/v3/sell/input` with `sessionToken`,
  `partnerUserRef` (older documentation: `partnerUserId`), `redirectUrl`, `defaultAsset`,
  `defaultNetwork`, `fiatCurrency`, `presetFiatAmount` (or `presetCryptoAmount` for an amount
  in ZEC);
- session token API `POST /onramp/v1/token` with `addresses[].address`,
  `addresses[].blockchains`, `assets`, answering `token`;
- offramp transaction status API `GET /onramp/v1/sell/user/<partnerUserRef>/transactions`
  answering `transactions[]` with `status` (`TRANSACTION_STATUS_STARTED`, `_SUCCESS`,
  `_FAILED`), `partner_user_ref`, `created_at`, `asset`, `network`, `to_address`,
  `sell_amount.value`, `sell_amount.currency`;
- the transaction status API's paging and order (the module reads the first page only and
  orders by `created_at` itself);
- the JWT: `kid`/`sub` the key id, `iss` `cdp`, `uri` without a query, a 16-byte hex `nonce`,
  a lifetime of at most 120 s, the 5 s `nbf` leeway accepted.

### Command line

`zodl-ohttp-gateway --config <path> [--host-config <path>] [ACTION]`; no action serves.

| Action | Effect | Exit |
|---|---|---|
| (none) | Serve. The files are loaded first (with every secret, and the policy's startup checks); a missing `--config`, a file that does not load, a secret that does not resolve, a variable of the transition it refuses (above) or a policy or setting variable of the environment that the files leave out stops the gateway before it listens. The policy and setting variables the environment still sets are named in one warning (names only) before the files are read: none of them is read. The startup line `Configuration from the files` has `settings="files"` and the number of settings in `settings_count`. | runs; 1 on a startup error |
| `--check-config [--secrets=require\|skip] [--strict]` | Load and check the files: read every secret file (`require`, the default) or none (`skip`), and run the startup checks on the configuration they stand for. Prints `config OK: <path> (schema 1, digest <16 hex>, ...)` or the error on stderr. The policy and setting variables the environment sets and the files leave out (with which a serving gateway does not start) are named in a warning, an error with `--strict`: a check run in the serving environment before a start must use `--strict` (without it, it exits 0 where serving refuses). | 0 valid, 1 not |
| `--print-effective-config` | The policy of the files (checked first as by `--check-config --secrets=skip`) as canonical JSON: sorted keys, header values `<redacted>`, no secret names, kinds as declared; with files that carry settings, `settings` too: each as written, a secret as `<secret:name>`. | 0, 1 on error |
| `--export-config` | Migration tool: the common file equivalent to the **environment's** policy (the only action that reads it), checked before it is printed (it parses, passes the startup checks of the policy and is the environment's policy; it passes `--check-config` once its secrets point at files). A header value becomes a secret reference: to the variable it equals (or equals after `Bearer ` or `Basic `), else to a new variable for the whole value (named on stderr). | 0, 1 on error |
| `--export-config --host <path>` | Both files of the whole environment: the common file (the policy as above, a `[settings]` table with the common settings) on stdout, the host file (the host settings) written to `<path>`, which must not exist. Each setting goes in the file of its class (table below); a store URL with a password becomes `{ secret = "<key>" }` with a `[secrets]` entry `{ env = "<VARIABLE>" }` naming the variable that holds it. Secret settings are not exported (they are never read from the environment, and a non-blank one refuses the export): add each one as a `[secrets]` entry pointing at its file. Checked before anything is written: both files parse, stand for exactly the environment's settings and pass the startup checks. A value the files cannot stand for exactly (an integer not written as plain digits, a boolean a strict parser refuses) is an error naming the variable. | 0, 1 on error |

The export writes every secret as `{ env = ... }`, which the gateway refuses: before the files
are used, write each value into a file and point its entry at it (`{ file = "/run/secrets/<name>" }`).
An unknown option, or two actions, exit with 2. `backfill` as the first argument ignores
everything after it, as before.

`zodl-ohttp-gateway keygen --kem mlkem1024-p384 --out <path> [--existing <path>]...` generates a
hybrid HPKE key (MLKEM1024-P384, below under `hpke_keys`) and exits: a fresh 32-byte seed from the
operating system's random source, written as hex and a newline to `<path>`, which it creates with
mode 0600 and never overwrites. Only the public key's fingerprint is printed
(`mlkem1024-p384.hpkepq04 public key sha256:<16 hex>`, the first 16 hex digits of the SHA-256 of
the 1665-byte public key, as the startup log shows it); the seed is never on the command line, on
stdout or in a log. The file is written to a temporary file next to it, synced, then linked into
place (so it appears whole or not at all) and its directory synced; a random source that fails is
an error. Each `--existing` file is read as key lists in the `HPKE_KEYS` format (one per line or
comma-separated); every entry must parse (an X25519 private key or a tagged hybrid seed), else the
command fails naming the entry's position, and a new seed equal to any of those keys is refused (a
broken random source). Prefix the written seed with `<key_id>:mlkem1024-p384.hpkepq04:` to put it
in a key list. Exit 0, 1 on an error, 2 on a usage error. Nothing else of the configuration is
read. The gateway also refuses, at startup, a hybrid seed configured under two key ids or equal to
an X25519 private key.

`zodl-ohttp-gateway keygen --sig <ed25519|slh-dsa-sha2-256s|pair> --generation <n> --out <path>
[--existing <path>]...` generates one key of the version 2 envelope's key pair, or both with
`pair` (`configs_signing_v2_keys`, below), and exits: 32 (Ed25519 seed) or 96 (SLH-DSA-SHA2-256s
`SK.seed || SK.prf || PK.seed`, the inputs of FIPS 205 key generation) fresh bytes per key from
the operating system's random source, written as the entries `<alg>:<n>:<hex>` and a newline each
to `<path>`, created with mode 0600 and never overwritten, as `--kem` writes its seed (the text
is built once in a wiping buffer, the keys hex-encoded straight into it). Only the public keys
are printed, as their `configs_signing_v2_public_keys` entries (`<alg>:<n>:<hex public key>`).
Each `--existing` file is read as key entries (`<alg>:<n>:<hex>` or a bare hex seed, one per line
or comma-separated); new keys that share a 32-byte block with any of them, or with each other,
are refused (a broken random source). Generate both halves with the same `--generation`
(`pair` does). Exit 0, 1 on an error, 2 on a usage error.

`--check-config` with a host file checks both files together. When the files carry settings (a
`[settings]` table in the common file, an empty one too, or a host file) it runs every startup
parser of the serving process on them and its mandatory startup checks (the same function the
serving process runs: relay secrets, keys, signing seed, both store URLs in `ohttp` mode (these
with a host file only: a common file alone names no host's stores); the keys and the seed are
decoded; `rust_log` must be a valid filter; nothing connects) and prints a second line
`settings OK: <n> settings from <files> (tuning digest <16 hex>, ...)`. A common file without a
`[settings]` table and without a host file is checked as a policy (the policy's startup checks
only): it is a valid policy, but a gateway serving from it has every setting at its default,
which in `ohttp` mode does not start (no keys, no relay secrets). With `--secrets=skip` a
setting that is a whole secret is left out of the checks, with the checks that need it (the
relay and forwarding secrets and the Flexa key get a placeholder of their form), and a template
gets the placeholder `secret-not-read`. For a move from the environment to the files, the
policy and setting variables the environment sets and the files leave out are named on stderr
(names only: they are not read, and a serving gateway with them set does not start);
`--strict` makes that an error (exit 1). A check run in the serving environment before a start
must use `--strict`: without it, it exits 0 where serving refuses.

`ohttp_config_info{source,digest,tuning_digest}` is 1 on every serving process: `source` is
`file`, `digest` the first 16 hex digits of the SHA-256 of the canonical behaviour form of the
policy in force (keyed kinds as `generic`, method tokens in upper case, gateway hosts and deny
CIDRs as sorted sets, no dynamic sources as an empty list, defaults of unset keys written out),
the same for every way of writing one policy (and for an environment and its export); it is not
the hash of the JSON `--print-effective-config` prints. `tuning_digest`: the same for the
tuning settings in force (the class `tuning` below: no deployment setting, no secret), so one
query shows whether all origins of a network run the same policy and tuning. (The metrics
`ohttp_config_compare_match` and `ohttp_config_settings_compare_match` of the `compare` mode are
removed.)

### Settings

Every setting that is not policy (the table below) is a key of a `[settings]` table: its
variable in lower case (`LWD_TIMEOUT_SECS` = `lwd_timeout_secs`), its value typed: an integer
(non-negative), a number, `true`/`false`, a string, or an array of strings (a comma-separated
variable, one entry per item, no `,` inside one). Each value stands for exactly one value of the
variable, which the same parser reads: integers as their digits, booleans as `1`/`0`, arrays
joined with `,`. A key left out is unset, so every default is the parser's own. An unknown key,
a policy key, or a value of the wrong type is an error naming the key, never the value.

The host file is merged after the common file; a key set in both, or a secret name declared in
both, is an error. The class of a setting says which file it belongs in (and which file
`--export-config --host` writes it to); the gateway accepts every setting in either file. A
process with a common file of only `schema` and the policy, and no host file, has every
setting at its default.

`rust_log` (the `tracing` filter) is read from the files before the first log line (the common
file's, else the host file's; default `info`); the `RUST_LOG` variable is not read by a serving
process.

**Secrets** are never written in a file: a secret setting (class `secret`) must be
`{ secret = "<name>" }`, naming a `[secrets]` entry (`{ file = "/path" }`, as for the header
secrets; checked in both files whether or not the secrets are read). A store URL with a
password (`redis_url` and the other URLs marked "or secret reference") is either the whole URL
from a secret, `{ secret = "<name>" }` (the secret holds the URL as the store client reads it,
password percent-encoded where needed), or, for a single-URL setting, a template whose
`{secret}` is the whole password and appears nowhere else,
`{ secret = "<name>", value = "redis://[user]:{secret}@cache.example:6379" }`: the secret holds
the password itself, percent-encoded into the URL (every byte but `A-Z a-z 0-9 - . _ ~`). A
literal URL with a password is refused: any entry whose part after the scheme holds an `@` with
a `:` before the last one (white space removed first, so a tab, or a `/`, `?` or `#` in the
password, hides nothing); `redis://user@host` without a password is a literal. Only store URL
settings take a template. Every secret is read once at startup and must resolve where secrets
are required; no secret value is logged, printed, compared in the open or part of a digest. A
value from a secret that a parser refuses is reported by the setting's name only.

**Blank values.** An environment variable could be set but blank (empty or white space).
`--export-config --host` keeps a blank string or list as written, leaves a blank value out
where the parser reads it as unset, and refuses it otherwise (`PORT`, `HPKE_KEY_ID`,
`LWD_TIMEOUT_SECS`, `LONG_POLL_*`, `SSE_KEEPALIVE_SECS`, `HEADER_READ_TIMEOUT_SECS`,
`RELAY_SECRET(S)`; white space in `HPKE_KEYS`, `HPKE_PRIVATE_KEY`, `CONFIGS_SIGNING_SEED_HEX`).

Every key, by class (besides these and the policy keys above the gateway reads nothing; the
variables of the transition, `GATEWAY_CONFIG_FILE`, `GATEWAY_HOST_CONFIG_FILE` and
`CONFIG_SOURCE`, are described at the top, and so is the refusal of a variable the files leave
out; `BACKFILL_*` and the settings `backfill` uses come
from the environment, `backfill` only; switches of the test suite are never read by the
gateway itself):

| Key | Class | File | Value | Variable |
|---|---|---|---|---|
| `gateway_mode` | tuning | common | string | `GATEWAY_MODE` |
| `header_read_timeout_secs` | tuning | common | integer | `HEADER_READ_TIMEOUT_SECS` |
| `log_outer_header_names` | tuning | common | boolean | `LOG_OUTER_HEADER_NAMES` |
| `allow_unauthenticated_relay` | tuning | common | boolean | `ALLOW_UNAUTHENTICATED_RELAY` |
| `hpke_key_id` | tuning | common | integer | `HPKE_KEY_ID` |
| `max_inflight_requests` | tuning | common | integer | `MAX_INFLIGHT_REQUESTS` |
| `max_upstream_response_bytes` | tuning | common | integer | `MAX_UPSTREAM_RESPONSE_BYTES` |
| `max_inflight_upstream` | tuning | common | integer | `MAX_INFLIGHT_UPSTREAM` |
| `max_inflight_per_backend` | tuning | common | integer | `MAX_INFLIGHT_PER_BACKEND` |
| `lwd_heavy_block_range` | tuning | common | integer | `LWD_HEAVY_BLOCK_RANGE` |
| `lwd_permit_wait_ms` | tuning | common | integer | `LWD_PERMIT_WAIT_MS` |
| `lwd_permit_max_waiters` | tuning | common | integer | `LWD_PERMIT_MAX_WAITERS` |
| `max_block_range` | tuning | common | integer | `MAX_BLOCK_RANGE` |
| `lwd_timeout_secs` | tuning | common | integer | `LWD_TIMEOUT_SECS` |
| `lwd_unary_timeout_secs` | tuning | common | integer | `LWD_UNARY_TIMEOUT_SECS` |
| `lwd_send_timeout_secs` | tuning | common | integer | `LWD_SEND_TIMEOUT_SECS` |
| `lwd_stream_idle_secs` | tuning | common | integer | `LWD_STREAM_IDLE_SECS` |
| `lwd_connect_timeout_ms` | tuning | common | integer | `LWD_CONNECT_TIMEOUT_MS` |
| `lwd_hedge_delay_ms` | tuning | common | integer | `LWD_HEDGE_DELAY_MS` |
| `lwd_hedge_max_inflight` | tuning | common | integer | `LWD_HEDGE_MAX_INFLIGHT` |
| `lwd_tip_aware` | tuning | common | boolean | `LWD_TIP_AWARE` |
| `lwd_tip_poll_ms` | tuning | common | integer | `LWD_TIP_POLL_MS` |
| `lwd_tip_read_slack_blocks` | tuning | common | integer | `LWD_TIP_READ_SLACK_BLOCKS` |
| `lwd_utxo_split_addresses` | tuning | common | integer | `LWD_UTXO_SPLIT_ADDRESSES` |
| `lwd_utxo_split_request_inflight` | tuning | common | integer | `LWD_UTXO_SPLIT_REQUEST_INFLIGHT` |
| `lwd_utxo_split_max_inflight` | tuning | common | integer | `LWD_UTXO_SPLIT_MAX_INFLIGHT` |
| `long_poll_max_initial_silence_secs` | tuning | common | integer | `LONG_POLL_MAX_INITIAL_SILENCE_SECS` |
| `long_poll_idle_secs` | tuning | common | integer | `LONG_POLL_IDLE_SECS` |
| `sse_keepalive_secs` | tuning | common | integer | `SSE_KEEPALIVE_SECS` |
| `max_cache_get_concurrency` | tuning | common | integer | `MAX_CACHE_GET_CONCURRENCY` |
| `max_large_response_concurrency` | tuning | common | integer | `MAX_LARGE_RESPONSE_CONCURRENCY` |
| `large_response_threshold` | tuning | common | integer | `LARGE_RESPONSE_THRESHOLD` |
| `healthz_lwd_error_ratio` | tuning | common | number | `HEALTHZ_LWD_ERROR_RATIO` |
| `healthz_lwd_error_window_secs` | tuning | common | integer | `HEALTHZ_LWD_ERROR_WINDOW_SECS` |
| `healthz_lwd_min_errors` | tuning | common | integer | `HEALTHZ_LWD_MIN_ERRORS` |
| `redis_op_timeout_ms` | tuning | common | integer | `REDIS_OP_TIMEOUT_MS` |
| `chunk_size` | tuning | common | integer | `CHUNK_SIZE` |
| `chunk_flush_ms` | tuning | common | integer | `CHUNK_FLUSH_MS` |
| `response_padding` | tuning | common | string | `RESPONSE_PADDING` |
| `replay_freshness` | tuning | common | string | `REPLAY_FRESHNESS` |
| `replay_freshness_window_secs` | tuning | common | integer | `REPLAY_FRESHNESS_WINDOW_SECS` |
| `replay_wait_conns` | tuning | common | integer | `REPLAY_WAIT_CONNS` |
| `replay_fallback_health_failures` | tuning | common | integer | `REPLAY_FALLBACK_HEALTH_FAILURES` |
| `replay_fallback_health_window_secs` | tuning | common | integer | `REPLAY_FALLBACK_HEALTH_WINDOW_SECS` |
| `replay_startup_stores_wait_secs` | tuning | common | integer | `REPLAY_STARTUP_STORES_WAIT_SECS` |
| `dynamic_hosts_max_document_bytes` | tuning | common | integer | `DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES` |
| `dynamic_hosts_fetch_timeout_secs` | tuning | common | integer | `DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS` |
| `local_cache_bytes` | tuning | common | integer | `LOCAL_CACHE_BYTES` |
| `local_cache_max_entry_bytes` | tuning | common | integer | `LOCAL_CACHE_MAX_ENTRY_BYTES` |
| `permanent_min_height` | tuning | common | integer | `PERMANENT_MIN_HEIGHT` |
| `permanent_op_timeout_ms` | tuning | common | integer | `PERMANENT_OP_TIMEOUT_MS` |
| `permanent_tx_transparent` | tuning | common | boolean | `PERMANENT_TX_TRANSPARENT` |
| `chain_tip_stale_secs` | tuning | common | integer | `CHAIN_TIP_STALE_SECS` |
| `final_repair` | tuning | common | boolean | `FINAL_REPAIR` |
| `final_repair_min_backends` | tuning | common | integer | `FINAL_REPAIR_MIN_BACKENDS` |
| `final_repair_audit_hours` | tuning | common | integer | `FINAL_REPAIR_AUDIT_HOURS` |
| `final_repair_confirm_permits` | tuning | common | integer | `FINAL_REPAIR_CONFIRM_PERMITS` |
| `final_repair_pinned_read_chunk` | tuning | common | integer | `FINAL_REPAIR_PINNED_READ_CHUNK` |
| `final_repair_pinned_read_timeout_ms` | tuning | common | integer | `FINAL_REPAIR_PINNED_READ_TIMEOUT_MS` |
| `prefetch_tip` | tuning | common | boolean | `PREFETCH_TIP` |
| `prefetch_block_txs_max` | tuning | common | integer | `PREFETCH_BLOCK_TXS_MAX` |
| `prefetch_tree_state` | tuning | common | boolean | `PREFETCH_TREE_STATE` |
| `pinned_treestate_range` | tuning | common | string | `PINNED_TREESTATE_RANGE` |
| `configs_signing_v2_public_keys` | tuning | common | array of strings | `CONFIGS_SIGNING_V2_PUBLIC_KEYS` |
| `configs_v2_keyset_generation` | tuning | common | integer | `CONFIGS_V2_KEYSET_GENERATION` |
| `configs_v2_min_signing_generation` | tuning | common | integer | `CONFIGS_V2_MIN_SIGNING_GENERATION` |
| `configs_v2_pq_floor` | tuning | common | string | `CONFIGS_V2_PQ_FLOOR` |
| `hpke_keys` | secret | common | secret reference | `HPKE_KEYS` |
| `hpke_private_key` | secret | common | secret reference | `HPKE_PRIVATE_KEY` |
| `hpke_accept_only_keys` | secret | common | secret reference | `HPKE_ACCEPT_ONLY_KEYS` |
| `relay_secret` | secret | common | secret reference | `RELAY_SECRET` |
| `relay_secrets` | secret | common | secret reference | `RELAY_SECRETS` |
| `configs_signing_seed_hex` | secret | common | secret reference | `CONFIGS_SIGNING_SEED_HEX` |
| `configs_signing_v2_keys` | secret | common | secret reference | `CONFIGS_SIGNING_V2_KEYS` |
| `flexa_publishable_key` | secret | common | secret reference | `FLEXA_PUBLISHABLE_KEY` |
| `rust_log` | deployment | host | string | `RUST_LOG` |
| `network` | deployment | host | string | `NETWORK` |
| `port` | deployment | host | integer | `PORT` |
| `internal_bind_addr` | deployment | host | string | `INTERNAL_BIND_ADDR` |
| `origin_id` | deployment | host | string | `ORIGIN_ID` |
| `relay_weights_file` | deployment | host | string | `RELAY_WEIGHTS_FILE` |
| `configs_v2_state_file` | deployment | host | string | `CONFIGS_V2_STATE_FILE` |
| `configs_v2_relay_weights_file` | deployment | host | string | `CONFIGS_V2_RELAY_WEIGHTS_FILE` |
| `lwd_addr` | deployment | host | string | `LWD_ADDR` |
| `lwd_endpoints` | deployment | host | string | `LWD_ENDPOINTS` |
| `lwd_connection_pool` | deployment | host | boolean | `LWD_CONNECTION_POOL` |
| `cache_key_backend` | deployment | host | string | `CACHE_KEY_BACKEND` |
| `max_inflight_lwd` | deployment | host | integer | `MAX_INFLIGHT_LWD` |
| `max_inflight_lwd_heavy` | deployment | host | integer | `MAX_INFLIGHT_LWD_HEAVY` |
| `pinned_backfill_workers` | deployment | host | integer | `PINNED_BACKFILL_WORKERS` |
| `prefetch_block_txs` | deployment | host | boolean | `PREFETCH_BLOCK_TXS` |
| `redis_url` | deployment | host | string or secret reference | `REDIS_URL` |
| `redis_security_url` | deployment | host | string or secret reference | `REDIS_SECURITY_URL` |
| `redis_pinned_url` | deployment | host | string or secret reference | `REDIS_PINNED_URL` |
| `redis_pinned_write_url` | deployment | host | string or secret reference | `REDIS_PINNED_WRITE_URL` |
| `permanent_redis_url` | deployment | host | string or secret reference | `PERMANENT_REDIS_URL` |
| `replay_peer_urls` | deployment | host | array of strings or secret reference | `REPLAY_PEER_URLS` |
| `replay_standby_urls` | deployment | host | array of strings or secret reference | `REPLAY_STANDBY_URLS` |
| `replay_peer_mode` | deployment | host | string | `REPLAY_PEER_MODE` |
| `replay_peer_timeout_ms` | deployment | host | integer | `REPLAY_PEER_TIMEOUT_MS` |
| `replay_peer_fail_closed` | deployment | host | boolean | `REPLAY_PEER_FAIL_CLOSED` |
| `replay_peer_fail_closed_writes` | deployment | host | boolean | `REPLAY_PEER_FAIL_CLOSED_WRITES` |
| `replay_peer_wait_replicas` | deployment | host | integer | `REPLAY_PEER_WAIT_REPLICAS` |
| `replay_peer_wait_ms` | deployment | host | integer | `REPLAY_PEER_WAIT_MS` |
| `replay_async_max_lag_ms` | deployment | host | integer | `REPLAY_ASYNC_MAX_LAG_MS` |
| `replay_async_recovery_secs` | deployment | host | integer | `REPLAY_ASYNC_RECOVERY_SECS` |
| `replay_async_failures_before_strict` | deployment | host | integer | `REPLAY_ASYNC_FAILURES_BEFORE_STRICT` |
| `replay_write_wait_replicas` | deployment | host | integer | `REPLAY_WRITE_WAIT_REPLICAS` |
| `replay_write_wait_ms` | deployment | host | integer | `REPLAY_WRITE_WAIT_MS` |
| `replay_unavailable_fallback` | deployment | host | boolean | `REPLAY_UNAVAILABLE_FALLBACK` |
| `replay_local_waitaof_ms` | deployment | host | integer | `REPLAY_LOCAL_WAITAOF_MS` |
| `replay_write_forward_url` | deployment | host | string | `REPLAY_WRITE_FORWARD_URL` |
| `replay_write_forward_connect_timeout_ms` | deployment | host | integer | `REPLAY_WRITE_FORWARD_CONNECT_TIMEOUT_MS` |
| `replay_write_forward_timeout_secs` | deployment | host | integer | `REPLAY_WRITE_FORWARD_TIMEOUT_SECS` |
| `replay_write_forward_backoff_ms` | deployment | host | integer | `REPLAY_WRITE_FORWARD_BACKOFF_MS` |
| `replay_write_forward_tx_hints` | deployment | host | boolean | `REPLAY_WRITE_FORWARD_TX_HINTS` |
| `write_forward_bind_addr` | deployment | host | string | `WRITE_FORWARD_BIND_ADDR` |
| `write_forward_tx_hints` | deployment | host | boolean | `WRITE_FORWARD_TX_HINTS` |
| `replay_write_forward_secret` | secret | host | secret reference | `REPLAY_WRITE_FORWARD_SECRET` |
| `write_forward_secrets` | secret | host | secret reference | `WRITE_FORWARD_SECRETS` |
| `replay_write_forward_tls_ca_file` | deployment | host | string | `REPLAY_WRITE_FORWARD_TLS_CA_FILE` |
| `replay_write_forward_tls_server_name` | deployment | host | string | `REPLAY_WRITE_FORWARD_TLS_SERVER_NAME` |
| `replay_write_forward_tls_cert_file` | deployment | host | string | `REPLAY_WRITE_FORWARD_TLS_CERT_FILE` |
| `replay_write_forward_tls_key` | secret | host | secret reference | `REPLAY_WRITE_FORWARD_TLS_KEY` |
| `write_forward_tls` | deployment | host | string | `WRITE_FORWARD_TLS` |
| `write_forward_tls_cert_file` | deployment | host | string | `WRITE_FORWARD_TLS_CERT_FILE` |
| `write_forward_tls_client_ca_file` | deployment | host | string | `WRITE_FORWARD_TLS_CLIENT_CA_FILE` |
| `write_forward_tls_key` | secret | host | secret reference | `WRITE_FORWARD_TLS_KEY` |

## Mode, network, listener

| Key (variable) | Default | Meaning |
|---|---|---|
| `gateway_mode` (`GATEWAY_MODE`) | `ohttp` | `ohttp`: only Encapsulated Requests on `POST /gateway`; any other path or method answers 426. `proxy`: additionally a plaintext gRPC passthrough to lightwalletd on every other path (testing only, no privacy). |
| `network` (`NETWORK`) | `mainnet` | `mainnet` or `testnet`: the network label of logs and metrics, the `network` the signed key configuration is bound to, and the Sapling activation height used by the permanent tier and as the lowest height of the pinned backfill (419200 for `mainnet`; 280000, the testnet one, for `testnet` and any other label). If unset and `GATEWAY_MODE` is `mainnet` or `testnet`, that value is used. |
| `port` (`PORT`) | `8080` | Public listener (`/gateway`, `/ohttp-configs`, `/ohttp-configs/signed`, `/healthz`, `/health/startup`). The observability listener is set by `INTERNAL_BIND_ADDR`. |
| `internal_bind_addr` (`INTERNAL_BIND_ADDR`) | `0.0.0.0:9090` | Bind address of the internal observability listener (`/health`, `/health/live`, `/health/ready`, `/metrics`): an IP address (port 9090) or `IP:port` (`[v6]:port` for IPv6). The default listens on all interfaces so that Prometheus on other hosts can scrape it. The internal port serves metrics and health and has no authentication: it should not be reachable from untrusted networks (restrict it by firewall or security group, or bind it to a private or loopback address). An unparsable value stops the gateway at startup. |
| `header_read_timeout_secs` (`HEADER_READ_TIMEOUT_SECS`) | `300` | Request header read timeout of both listeners (HTTP/1.1 only). Also bounds how long a keep-alive connection may sit idle, so it must exceed the idle timeout of every proxy that reuses connections to the gateway; values from 1 to 130 are refused, `0` disables it. |
| `rust_log` (`RUST_LOG`) | `info` | `tracing` filter for the JSON logs (`trace`, `debug`, `info`, `warn`, `error`, or per-module directives under the crate's target `zodl_ohttp_gateway`, e.g. `info,zodl_ohttp_gateway::proxy=debug`). |
| `log_outer_header_names` (`LOG_OUTER_HEADER_NAMES`) | `false` | `1`/`true`: log the names (never the values) of the outer headers each request arrives with. A privacy audit aid. |

## Relay authentication

| Key (variable) | Default | Meaning |
|---|---|---|
| `relay_secret` (`RELAY_SECRET`) | unset | Comma-separated list of accepted `X-Relay-Secret` values. An entry is `name=secret` (`name`: 1 to 32 characters of `a-z0-9-`, used as the `relay` label of metrics and logs) or a bare secret, named `relay-<position>`. A remainder of `=` only is base64 padding, not a name. Duplicate names or duplicate secrets are a startup error. Required in `ohttp` mode unless `ALLOW_UNAUTHENTICATED_RELAY` is set. Presented secrets are compared as SHA-256 digests against every entry in constant time. |
| `relay_secrets` (`RELAY_SECRETS`) | unset | Same as `RELAY_SECRET`, same grammar. Setting both is a startup error. |
| `allow_unauthenticated_relay` (`ALLOW_UNAUTHENTICATED_RELAY`) | `false` | `1`/`true`: run `ohttp` mode without relay secrets. Insecure: only for local tests, or behind an edge that admits authorised relays alone. Logged as a warning. |
| `relay_secret_on_key_config` (`RELAY_SECRET_ON_KEY_CONFIG`) | `off` | `require`: `GET /ohttp-configs` and `GET /ohttp-configs/signed` also need exactly one valid `X-Relay-Secret` (otherwise 401), so the key configuration can only be fetched through a relay. Needs relay secrets. Before switching it on, check that every relay forwards the header on these GETs. |

## Keys

| Key (variable) | Default | Meaning |
|---|---|---|
| `hpke_keys` (`HPKE_KEYS`) | unset | Advertised HPKE keys, `<key_id>:<hex X25519 private key>,...`, preferred first. Takes precedence over `HPKE_PRIVATE_KEY`. An entry `<key_id>:mlkem1024-p384.hpkepq04:<hex 32-byte seed>` is a key of the post-quantum hybrid suite (KEM MLKEM1024-P384 `0x0051`, HKDF-SHA384, AES-256-GCM; the construction of draft-ietf-hpke-pq-04 with the combiner of draft-irtf-cfrg-concrete-hybrid-kems-03, `docs/pq-pins.md`), generated by `keygen` (above); any other tag is refused, never guessed. At least one X25519 key and at most one hybrid key are advertised (a hybrid rotation accepts the next key in `HPKE_ACCEPT_ONLY_KEYS` first). The X25519 keys alone make `/ohttp-configs` and the signed envelope: a hybrid key does not change them, byte for byte. A request names its key by id and must name that key's suite (else the outer 400, refused before any decapsulation, as an unknown suite or key id is); a hybrid response carries a 32-byte response nonce, and its padded final chunk is 16 bytes shorter, so that a padded response has the same length in both suites (a response whose rest fits a classic final chunk but not the shorter one takes one more chunk: `ohttp_response_class_spill_total`). |
| `hpke_private_key` (`HPKE_PRIVATE_KEY`) | unset | A single advertised key (hex X25519 private key, 32 bytes), with id `HPKE_KEY_ID`; ignored when `HPKE_KEYS` is set. In `ohttp` mode one of `HPKE_KEYS` or `HPKE_PRIVATE_KEY` is required: the gateway never generates a key and refuses to start without one. In `proxy` mode no key is loaded and the key-configuration endpoints answer 503. |
| `hpke_key_id` (`HPKE_KEY_ID`) | `1` | Key id (0 to 255) of `HPKE_PRIVATE_KEY`. |
| `hpke_accept_only_keys` (`HPKE_ACCEPT_ONLY_KEYS`) | unset | Keys accepted for decapsulation but not published, same format as `HPKE_KEYS` (hybrid keys included, any number of them). Used during a rotation. Key ids must be distinct across both lists. |
| `configs_signing_seed_hex` (`CONFIGS_SIGNING_SEED_HEX`) | unset | Ed25519 seed (64 hex characters) that signs `/ohttp-configs/signed`. Unset: that endpoint answers 503. An invalid seed is a startup error in `ohttp` mode. |
| `configs_signing_v2_keys` (`CONFIGS_SIGNING_V2_KEYS`) | unset | The key pair of the version 2 envelope (below), two entries, one per line or comma-separated: `ed25519:<generation>:<64 hex: seed>` and `slh-dsa-sha2-256s:<generation>:<192 hex: SK.seed \|\| SK.prf \|\| PK.seed>`, both of the same signing generation (decimal), generated by `keygen --sig` (above). A key pair of its own: never the `configs_signing_seed_hex` seed. Independent of every other key: the gateway refuses to start (and `--check-config` refuses the files) when the Ed25519 seed or any 32-byte block of the SLH-DSA entry equals the `configs_signing_seed_hex` seed or a 32-byte block of an HPKE key, or two blocks of the pair are equal. Unset: the version 2 envelope is off (`/ohttp-configs/signed/v2` answers 404) and none of `configs_signing_v2_public_keys`, `configs_v2_keyset_generation`, `configs_v2_min_signing_generation`, `configs_v2_pq_floor`, `configs_v2_state_file` and `configs_v2_relay_weights_file` (below) may be set. |
| `configs_signing_v2_public_keys` (`CONFIGS_SIGNING_V2_PUBLIC_KEYS`) | unset; **required** with the key pair | The key pair's public keys, `ed25519:<generation>:<64 hex>` and `slh-dsa-sha2-256s:<generation>:<128 hex: PK.seed \|\| PK.root>`, as the clients are configured with them. The gateway recomputes them from the key pair (`PK.root` from the seeds) and refuses to start when they differ. |
| `configs_v2_keyset_generation` (`CONFIGS_V2_KEYSET_GENERATION`) | unset; **required** with the key pair | The key-set generation the envelope declares (decimal, 0 to 2^63 - 1, the largest integer a configuration file holds). Raise it at every change of the advertised keys, on every origin, and never lower it: a client refuses another key set at a position it already accepted, and any lower position (the rollout order is below). |
| `configs_v2_min_signing_generation` (`CONFIGS_V2_MIN_SIGNING_GENERATION`) | `0` | The lowest signing generation clients accept from then on (revocation of the generations below it), at most the key pair's. Clients never lower it again. |
| `configs_v2_pq_floor` (`CONFIGS_V2_PQ_FLOOR`) | `pq1` | The post-quantum floor the envelope declares: `pq1` (a client then refuses any envelope of this signing generation without a hybrid key) or, set explicitly, `none`. `pq1` with no advertised hybrid key is a startup error, and a `--check-config` error. |
| `configs_v2_state_file` (`CONFIGS_V2_STATE_FILE`) | unset | Path of the issuance record: the network, the signing, minimum signing and key-set generations, the floor and the SHA-256 of the key configurations the gateway last issued (one line, format 2). At startup its directory must exist and take a new file, and a record of another network, with higher generations, or with other keys, another floor or another minimum signing generation under the same generations, refuses the start; `--check-config` checks the same, except that a directory refusing a new file, or a record refusing to be read, for lack of permission is only a warning there (it may run as another user than the gateway); a readable record is checked in any case. For every slot it signs, the gateway first takes the record's lock (`<path>.lock`, shared by every process using the file: an advisory whole-file lock, `flock` on Unix, so the file system must support it; tried every 100 ms for at most 30 s, logged at info when it has to wait and as a warning past 1 s, a timeout counted as `reason="record_lock"` and retried at the next check; each process holds it for one signature per slot, about 0.6 s on x86-64 and 1.5 s on arm64, so keep to about ten processes per record), reads and checks the record again, signs, and, once the envelope checked out, writes the record (whole or not at all: an exclusive temporary file, renamed, the directory synced) or, found equal, syncs its directory once per process; only then is the envelope published, and only then is the lock released. A record written meanwhile by another process with a higher position (or other keys at this one) stops this process issuing: each attempt is an error, counted in `ohttp_envelope_v2_issue_failures_total{reason="record"}` (as is a failure to read, write or sync the record or to take its lock), and its envelopes run out; restart it with the newer configuration. Temporary files a writer left behind are removed under the lock. Point it at a persistent volume shared by the processes of that origin: on a fresh volume per start the guard is void (a warning is logged when the setting is unset or the record is missing). A failed start that wrote nothing changes nothing; a start that published under a new configuration recorded it, and going back means advertising the previous keys again under a higher generation, never editing the record (remove it only if no envelope of the recorded configuration was ever served). |
| `configs_v2_relay_weights_file` (`CONFIGS_V2_RELAY_WEIGHTS_FILE`) | unset | Path of a version 2 relay weights object (`docs/relay-weights.md`, "Version 2": the binary object, signed with Ed25519 and ML-DSA-87 by a key the gateway does not hold) to carry in the version 2 envelope. Only with the version 2 key pair. Read at startup, before the first slot is signed, and every 10 s in the background (no request waits for it); replace the file by renaming a new one over it. The object goes into the envelope of every slot signed while the file holds it and its validity overlaps the slot's, under policy version 2, so the envelope's two signatures commit to it too; a new object goes into the next slot signed (a slot is never signed twice: within about 75 minutes, the next slot being signed 15 minutes before it starts; a restarted gateway signs the current slot with the object it reads then). The gateway checks the layout only (exactly one object, nothing trimmed or appended, this network, 1 to 16 relays, `not_before` below `not_after`, the two signature ids) and never the signatures, the weights or the relay list, which are the clients' to check; a client that refuses the object still takes the key configuration. A missing or empty file: no object (policy version 1, the envelope byte for byte as without the setting). A file that is not a regular file holding one such object is not carried (warning in the log, `ohttp_relay_weights_v2_object{state="invalid"}`); a read that fails or takes over 2 s keeps what was read before. `ohttp_relay_weights_v2_object_not_after_seconds` is the `not_after` of the object read, `ohttp_envelope_v2_relay_weights_seq` the `seq` of the one in the envelope served now (0: none). Unset: no object, nothing read. |
| `relay_weights_file` (`RELAY_WEIGHTS_FILE`) | unset | Path of a relay weights block (`docs/relay-weights.md`) to serve as the field `relay_weights` of every `/ohttp-configs/signed` envelope, exactly as the file holds it (leading and trailing whitespace removed). The gateway never signs, checks or edits the block (it is signed with a key the gateway does not hold, and the envelope signature does not cover it); it reads the file at startup and every 10 s in the background (no request waits for it), so a new block needs no restart; replace the file by renaming a new one over it. A missing or empty file: no block. A file that is not a regular file holding one JSON object of at most 4096 bytes is not served (warning in the log, `ohttp_relay_weights_block{state="invalid"}`); a read that fails or takes over 2 s keeps what was read before. `ohttp_relay_weights_block_not_after_seconds` is the `not_after` the served block names (read, not checked). Unset: no block, nothing read. |

**Version 2 envelope** (`GET /ohttp-configs/signed/v2`, `application/octet-stream`, `Cache-Control: max-age=300`, behind the same relay-secret rule as the other key-configuration paths). A binary document listing every advertised key, the classic ones first and the hybrid one last (the version 1 envelope and `/ohttp-configs` keep the classic keys only, byte for byte as without it), signed with Ed25519 and with SLH-DSA-SHA2-256s (FIPS 205, pure, deterministic, context `zodl-ohttp-envelope-v2`); layout in the client's `envelope_v2` module. Issued per one-hour slot with the validity of the version 1 envelope (from 5 minutes before the slot to 6 hours after its start). Both signatures are deterministic, so every origin with the same key pair, settings and keys, and the same relay weights object read when it signs (or none), issues the same bytes for a slot (while a new object reaches the origins one after the other, they may issue different envelopes for one slot, each valid); a process never issues a slot twice. Every envelope is checked whole before it can be served, as a client checks it (its length, the transcript byte for byte, the `alg` ids and key ids, both signatures, SLH-DSA by the clients' implementation): one that does not check out is discarded, logged as an error and counted in `ohttp_envelope_v2_issue_failures_total{reason="verify"}`, never served. A signature takes about 0.6 s (x86-64) to 1.5 s (arm64) of CPU on a server core: the current slot's envelope is signed before the gateway serves; a supervised task then checks every minute that the current slot has its envelope (signing it if not, after a failure, a suspension or a clock change) and signs the next one 15 minutes before its slot, on a blocking thread, never on the request path (a slot not signed yet is served by the newest envelope still valid; before the first, 503 with `Retry-After: 5`). `ohttp_envelope_v2_newest_age_seconds` is the age of the slot of the envelope served now (alert when it passes an hour and a half), `ohttp_envelope_v2_current_slot_issued` whether the current slot has its own, `ohttp_envelope_v2_info` the generations and key configurations digest (the same on every origin). Of the issued envelopes the gateway keeps the one of the current slot and the next one, three in all, so that a clock stepped back does not make it sign one slot over and over. Each issued envelope is logged with the SHA-256 of its transcript (`transcript_sha256`) and of its key configurations. It carries the version 2 relay weights object of `configs_v2_relay_weights_file` when one is set and read (policy version 2; the log line then names the object's `seq` and id), else none (policy version 1, as before the setting existed). About 31.7 KB with a classic and a hybrid key, and about 4.8 KB more with an object for two relays.

*Rollout of a key-set change* (a new advertised key, or a key dropped). A client takes the highest `(signing generation, key-set generation)` it sees and from then on refuses every lower one, so: (1) put the new HPKE key accept-only on every origin first (no change to the envelope); (2) then, on every origin in quick succession, advertise it with `configs_v2_keyset_generation` raised by one; an origin not yet updated is refused by the clients that already took the new key set, which move to another source (the next fetch through another relay or origin), and every origin accepts requests to the new key since step 1; (3) drop the old key only after the retirement window of the old envelopes. Never lower the key-set generation and never change the keys without raising it (the issuance record refuses both where it is configured): a rollback is the previous keys advertised again under a higher generation.

*Online signing: compromise scope and recovery.* Every origin holds the version 2 key pair. An attacker who reads it from any one origin can sign envelopes naming keys of his own, any generation and any floor, for every client of the network, until the signing generation is revoked; the two signatures protect against a break of one algorithm, not against a stolen key. The version 1 key is on the same origins and old clients have no successor key, so their authenticity cannot be restored from the server side. Recovery: generate a new pair (`keygen --sig pair --generation <N+1>`) whose public keys the clients' release already carries as the successor pair; deploy it on every origin with `configs_v2_min_signing_generation` set to `N+1`, which revokes generation `N` for every client that receives one envelope of the new pair; rotate the HPKE keys if they may be exposed too; ship a client release with a new successor pair (until then a further revocation needs a release).

## Routing and backends

| Key (variable) | Default | Meaning |
|---|---|---|
| `lwd_addr` (`LWD_ADDR`) | `localhost:9067` | lightwalletd gRPC address (`host:port`, plaintext HTTP/2). |
| `gateway_hosts` (`GATEWAY_HOSTS`) | **required** (`ohttp` mode) | The gateway's own host names (comma-separated, lower-cased, port stripped). An inner request whose `:authority` is one of them goes to lightwalletd; any other authority that is not a `BACKENDS` alias gets an inner 403 `unknown authority`. In `ohttp` mode the gateway refuses to start when it is unset or empty. An empty `:authority` is always refused. |
| `[integrations.<label>]` `alias`, `upstream` (`BACKENDS`) | unset | Third-party aliases, `alias=https://base-url,...`. An inner request whose `:authority` equals an alias (case-insensitive) is sent to that base URL. `lwd` is reserved. `http://` is accepted for tests. |
| `headers` of an integration or `[hosts."<authority>"]` (`BACKEND_HEADERS`) | unset | Headers set on requests to an alias, `alias=Header-Name:value,...` (e.g. an API key). Of the client's inner headers only `content-type`, `grpc-timeout`, `grpc-encoding` and `grpc-accept-encoding` are forwarded and, for `FLEXA_ALIAS` only, the headers listed under `FLEXA_PUBLISHABLE_KEY` and `Authorization`; client cookies never reach a backend. |
| `routes` of an integration or `[hosts."<authority>"]` (`BACKENDS_POLICY`) | unset | Allowed operations per authority, `alias=METHOD /path,METHOD /prefix/*;alias2=...` (`*` method = any; `/*` suffix = prefix match on a segment boundary). A request to an alias without an entry is refused with inner 403 unless `BACKENDS_POLICY_DEFAULT=allow`. An entry for a `GATEWAY_HOSTS` host restricts the lightwalletd routes too. An entry for any other authority is never applied (warned). |
| `require_pq` of an integration (`BACKENDS_REQUIRE_PQ`) | `false` | Post-quantum key exchange towards the integration's upstream. Every `https://` upstream is connected to with OpenSSL's default groups: the hybrid X25519MLKEM768 is offered first and the server chooses, so a server without a hybrid group (or one that prefers a classical group) agrees on a classical one. `true` (the variable: comma-separated aliases) offers **only** the hybrid groups X25519MLKEM768 and SecP384r1MLKEM1024 over TLS 1.3, with the roots and the certificate and host name verification of every backend connection (the same root files, found by the same version of the same crate, `openssl-probe`, as the default client's TLS library): a server without one of them is not connected to, and the request fails as for any upstream that cannot be connected to (the error names `require_pq`). The client is decided once, where the alias is resolved to its upstream, and carried with the request: every forward path takes it from there, so such an alias's request is refused rather than sent any other way (a non-https upstream is refused there too), and the connector checks after the handshake that a hybrid group was agreed. Startup error for an alias that is not in `BACKENDS`, an upstream whose scheme is not `https` (in any case), kind `coinbase`, and a build whose TLS library has no hybrid group (OpenSSL older than 3.5); the client is built at startup. **Rollback:** a release without the setting refuses `require_pq` in a file (unknown key) but silently ignores `BACKENDS_REQUIRE_PQ` in the environment form, which then fails open (classical connections accepted): remove the alias from it, or do not roll back, where that matters. For an upstream known to support the hybrid groups where a classical connection must never happen; no integration needs it today. |
| `backends_policy_default` (`BACKENDS_POLICY_DEFAULT`) | deny | `allow`: aliases without a `BACKENDS_POLICY` entry accept every operation. Insecure. |
| `query_rules` of an integration (`THIRD_PARTY_QUERY_RULES`) | unset | Allowed query strings per exact route of a `BACKENDS` alias, `alias=METHOD /path?name=VALUE&name2=VALUE2,METHOD /path?;alias2=...` (e.g. `prices.example=GET /v1/quotes?symbol=ZEC&convert={in:USD|EUR}`). VALUE is a literal (exact, case-sensitive), `{in:A|B|C}` (exactly one of 1 to 256 distinct alternatives, each 1 to 64 characters of `[A-Za-z0-9._~-]`), `{upper:MIN-MAX}` (MIN to MAX ASCII uppercase letters, MAX at most 32) or `{from:name}` (exactly one value of the current list of `THIRD_PARTY_QUERY_VALUE_SOURCES` source `name`, which must read the same alias); prefer `{in:...}` or `{from:...}` over `{upper:...}` for upstreams the gateway sends a credential to. `/path?` = no query string (an empty one too). A request with the rule's alias, method and exact path must carry exactly the rule's parameters, in the rule's order, each once, no other, every value matching byte for byte on the raw (percent-encoded) query, so a value with `%` or `+` matches only a byte-identical literal; `,` and `;` cannot appear in a literal (write the percent-encoded form, which then must be sent byte for byte). The query is never rewritten: the string checked is the cache key and the upstream request. With several rules for one route any one suffices; one request reads each source list once. Otherwise inner 403 `policy denied` (log reason `query not allowed`, counted in `ohttp_policy_denied_total`), before `THIRD_PARTY_CACHE_ROUTES` and `THIRD_PARTY_RATE_LIMITS`: a refused request reads no cache entry and spends no upstream call. This bounds, but does not remove, cache misses: the admitted value set bounds the distinct cache keys of a route (`/path?` and `/path` are two keys), answers that are not a 200 (or never arrive) are not cached, and `THIRD_PARTY_RATE_LIMITS` still bounds the upstream calls those cost. Startup error for any other pattern, a `{from:}` naming no source or a source of another alias, a prefix path, a path the request side would refuse, an alias not in `BACKENDS` (gateway hosts and dynamic hosts get no query rules), a route its `BACKENDS_POLICY` entry does not allow, any `BACKENDS_POLICY` entry of the alias that contains `?`, and a `BACKENDS_POLICY` entry of the alias that admits a rule's path as a `*`-method or `/*` prefix entry or with another method that has no rule (those would reach the path with any query). Routes without a rule are not affected. |
| `[value_sources.<name>]` (`THIRD_PARTY_QUERY_VALUE_SOURCES`) | unset | Allowed-value lists for `{from:name}`, read from the upstream: `name=alias GET /path#/json/pointer@REFRESH_SECS[@fallback=A|B|C];name2=...` (e.g. `fiat=prices.example GET /v1/fiat/map#/data/*/symbol@21600@fallback=USD|EUR`; `name` is `[a-z0-9_-]{1,32}`; no `@` or `;` in the path or pointer). Only rules of the same alias may use a source. Each process fetches each source itself: first after a random 0 to 5 s after startup (in the background, never delaying it), then every `REFRESH_SECS` (300 to 604800); after a failure again in 60 s, doubling up to `REFRESH_SECS`; every wait +-10 %. Processes keep their own lists, so they can differ for up to `REFRESH_SECS`. The fetch is a `GET` sent through the forwarder like any request to the alias (its `BACKENDS` base URL and `BACKEND_HEADERS` credential, the forwarder's permits, counted in the upstream metrics and logged like other forwards; a forwarder at its permit limit answers a non-200, which is a `status` failure and retried), within 10 s, reading at most 256 KiB; it does not use `THIRD_PARTY_CACHE_ROUTES` and does not count against `THIRD_PARTY_RATE_LIMITS` (its upstream cost is one call per source per process per `REFRESH_SECS`, more while failing, at most about one a minute). The pointer is RFC 6901, a segment `*` iterates an array (at most two); each selected item must be a JSON string of 1 to 64 characters of `[A-Za-z0-9._~-]`, others are skipped (`ohttp_query_value_source_skipped_total`); duplicates are merged; more than 2048 values rejects the document (the walk stops there). **Failure semantics:** a refresh that fails (transport error or timeout, a status other than 200, a body over 256 KiB, not JSON, the pointer not found, no valid value, too many values, or fewer valid values than half the list admitted now, rounded up, at least one) changes nothing: the last accepted list stays, so a list never becomes empty. A list smaller than half the admitted one is never accepted by a refresh, however often it is fetched: the admitted list is held until a restart (with a smaller or no fallback) or a configuration change. Alert on `ohttp_query_value_source_refresh_total{result="too_few"}` and on a stale `ohttp_query_value_source_last_success_timestamp_seconds` (0 = never succeeded). Before the first accepted fetch the `fallback` values (same character rule) are admitted; the first accepted list replaces the fallback (it is not merged), and the half rule compares with the fallback then. Without a fallback `{from:name}` admits nothing (inner 403 `policy denied`) until then. A failed refresh logs its result, HTTP status and error, never the body or values; an accepted change logs counts only. Startup error for a malformed entry, a duplicate name, an alias not in `BACKENDS`, a source no `{from:}` uses, a route the alias's `BACKENDS_POLICY` does not allow through an exact `GET` entry (the same checks as for `THIRD_PARTY_QUERY_RULES` routes), and a source request a query rule of its route would refuse. Unset or blank: no source. |
| none (`PROXY_ALLOW_SUFFIXES`) | unset | Parsed into the configuration (comma-separated domain suffixes, lower-cased) but not used for routing: only exact `BACKENDS` aliases and `GATEWAY_HOSTS` are ever forwarded. Kept for configuration compatibility; setting it has no effect. |
| `kind = "flexa"` of an integration (`FLEXA_ALIAS`) | unset | The `BACKENDS` alias whose upstream is the Flexa API. Requests to it get the Flexa header handling (see `FLEXA_PUBLISHABLE_KEY`), a `text/event-stream` answer is streamed, and its answers are never cached. Unset: no alias gets this handling. |
| `flexa_publishable_key` (`FLEXA_PUBLISHABLE_KEY`) | unset | Publishable key for `FLEXA_ALIAS`. It replaces only the apps' placeholder credential (`Authorization: Basic` of `:publishable_live_zodl_gateway_placeholder`); any other `Authorization` value passes through. That alias also forwards `accept`, `flexa-app`, `flexa-version`, `client-trace-id` and `last-event-id`. |
| `kind = "near"` of an integration (`NEAR_ALIAS`) | unset | The `BACKENDS` alias of the NEAR Intents 1Click API. Only its public `GET /v0/tokens` may appear in `THIRD_PARTY_CACHE_ROUTES` (startup error otherwise). |
| `cache` of an integration (`THIRD_PARTY_CACHE_ROUTES`) | unset | Cached third-party routes, `alias=METHOD /path@TTL_SECS,...;alias2=...`. Only `GET` answers with status 200 are stored; concurrent misses for one key are coalesced. Never for `FLEXA_ALIAS`. Needs the cache Redis. |
| `rate_limit` of an integration (`THIRD_PARTY_RATE_LIMITS`) | unset | Per-alias cap on upstream calls (cache hits do not count), `alias=REQUESTS/WINDOWs,...` (e.g. `prices.example=120/60s`). Over the cap the inner answer is 429 with `retry-after`. Fixed window, per process. |
| `cache_key_backend` (`CACHE_KEY_BACKEND`) | `LWD_ADDR` | Backend name written into cache keys. For an instance that fills the cache from a different lightwalletd address than the serving gateways use. |

### Dynamic third-party hosts

A service whose operators publish their server list in a JSON document can add a server at any
time. With a static `BACKENDS` map the gateway refuses the new host until it is redeployed. A
*dynamic host source* reads such a document periodically and serves the hosts it lists, like a
`BACKENDS` alias whose target is the host itself: a listed `https://vote.example.org` makes the
inner `:authority` `vote.example.org` go to `https://vote.example.org<path>`, on the routes of
its list only. Off unless `DYNAMIC_HOST_SOURCES` is set.

| Key (variable) | Default | Meaning |
|---|---|---|
| `[dynamic_hosts]` `sources` (`DYNAMIC_HOST_SOURCES`) | unset | A JSON array of at most 8 sources (fields below). Unset or empty: no dynamic host. A malformed value, an unknown field or a value out of range is a startup error. |
| `dynamic_hosts_max_document_bytes` (`DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES`) | `262144` | Largest source document read (1024..=8388608). A larger one is refused while it is read (`result="too_large"`). |
| `dynamic_hosts_fetch_timeout_secs` (`DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS`) | `10` | Network time of one refresh of one source in total: fetching the document and, when configured, its signature, each with connect, head and body (1..=60). Checking and applying the document is not part of it. |
| `[dynamic_hosts]` `deny_cidrs` (`DYNAMIC_HOSTS_DENY_CIDRS`) | unset | Address blocks no dynamic host is ever connected to, besides the non-public ones: comma-separated `address/prefix` (IPv4 or IPv6; an IPv4 block also covers its IPv4-mapped and NAT64 forms). For the operator's own public ranges and anything else that trusts the gateway's addresses. An IPv4 block written in IPv4-mapped IPv6 form (prefix 96 or longer) is that IPv4 block; any other IPv6 block covers IPv6 addresses only. Read once, when the process starts. A malformed entry is a startup error. |
| `[host_list]` `publish` (`THIRD_PARTY_HOSTS_PUBLISH`) | `off` | The host list for wallets (below): `off`, `dynamic` (the hosts of the sources) or `all` (the `BACKENDS` aliases too). Any other value is a startup error. |
| `[host_list]` `max_age_secs` (`THIRD_PARTY_HOSTS_MAX_AGE_SECS`) | `300` | How long a wallet may use the host list before it asks again (30..=86400): `max_age_secs` in the document and `cache-control: max-age`. |

Fields of a source:

| Field | Default | Meaning |
|---|---|---|
| `name` | required | 1 to 32 characters of `a-z`, `0-9`, `-`, `_`; unique. The `source` metric label; the hosts' `backend` label is `dynamic:<name>`. |
| `url` | required | The document, `https://` only. Fetched with `GET`; only a `200` counts, a redirect is not followed. This URL (and `signature_url`) is the operator's choice and is fetched with the ordinary client: it may be an internal mirror. The public-address rule below is for the hosts the document lists. |
| `refresh_secs` | `60` | Refresh interval (30..=86400), with ±10 % jitter. After a failed refresh the next attempt comes after `min(refresh_secs, 60)` s, with the same jitter. |
| `lists` | required | 1 to 8 lists: `pointer` (RFC 6901 JSON pointer to an array), `url_field` (the field of each element that holds the URL; omitted: the elements are the URL strings), `routes` (what the hosts of this list may be asked, `METHOD /path,METHOD /prefix/*` as in `BACKENDS_POLICY`; required), `read_routes` (of those, the ones without a side effect, in the same syntax; default none, so every request is a WRITE for the replay check). A host in several lists may be asked what any of them allows; a request is a READ only when every list that allows it also has it in `read_routes`, so a `read_routes` entry never reaches beyond its own list's `routes`. `REPLAY_READ_ROUTES` and `REPLAY_ONE_SIDED_WRITE_ROUTES` are not consulted for a dynamic host. |
| `host_suffixes` | none | When set, a listed host must equal one of these names or be a subdomain of one. |
| `allow_ports` | none | Ports accepted besides 443. A host on another port is addressed as `host:port`. |
| `max_hosts` | `64` | Hosts per document (1..=256). A document that lists more is refused whole (`result="invalid"`). |
| `max_new_hosts_per_refresh` | `8` (at most `max_hosts`) | Hosts not served yet that one refresh admits, in document order; the rest wait for the next refreshes (`result="partial"`, `ohttp_dynamic_hosts_held`). The first document a process accepts is bounded by `max_hosts` only. |
| `rate_limit` | none | Cap on upstream calls per host, `REQUESTS/WINDOWs` as in `THIRD_PARTY_RATE_LIMITS`; over it the inner answer is 429 with `retry-after`. Per process. The window and the in-flight count belong to the host for as long as the source lists it, whatever happens to its routes; a host that leaves the list and returns starts anew. |
| `signature_url`, `signature_keys` | none | Together: the document is accepted only with a detached Ed25519 signature over its exact bytes, fetched from `signature_url` (the base64 text of the 64 bytes, or the 64 raw bytes), that verifies under one of `signature_keys` (base64 public keys; a key of small order, a non-canonical encoding or one with a small-order component, which no Ed25519 key generation yields, is refused at startup). Else `result="signature"`. The signature proves who wrote the document, not that it is the newest one: an older signed document is accepted again. |

```toml
[[dynamic_hosts.sources]]
name = "servers"
url = "https://config.example.org/dynamic.json"
rate_limit = "600/60s"
lists = [
  { pointer = "/api_servers", url_field = "url", routes = "GET /*,POST /*", read_routes = "GET /*" },
  { pointer = "/query_endpoints", url_field = "url", routes = "GET /root,POST /v1/query" },
]
```

Rules:

- **Static configuration wins.** A listed host that is a `BACKENDS` alias, a `GATEWAY_HOSTS`
  name, the host of a `BACKENDS` target or of `LWD_ADDR` is never served from a source
  (`ohttp_dynamic_hosts_shadowed`): what the static configuration forwards to stays reachable
  only under its alias, with that alias' policy, cache and limits. Of two sources that list
  one host, the first in the array serves it.
- A listed URL must be `https://host[:port]` and nothing more: no userinfo, no path (a single
  `/` is accepted), query or fragment. The host is a DNS name of at least two labels whose last
  label is alphabetic (or `xn--`) and not a special-use name (`localhost`, `local`, `internal`,
  `arpa`, `test`, `invalid`, `onion`, `lan`, `home`, `corp`), or a public dotted-quad IPv4
  address; IPv6 literals are not accepted. An entry that fails is skipped
  (`ohttp_dynamic_hosts_rejected`) and the others are served: a host whose entry became
  invalid is no longer served, like a host that was removed. A document whose lists hold more
  than four times `max_hosts` entries in total, valid or not, is refused whole (`invalid`).
- **Only public addresses are connected to.** Requests to dynamic hosts use their own HTTPS
  client, whose resolver drops every address that is not globally routable (loopback, private,
  shared, link-local including the instance metadata address, unique local, multicast,
  documentation, reserved, and the IPv4-mapped, NAT64, 6to4 forms of those) and every address
  in `DYNAMIC_HOSTS_DENY_CIDRS` before a connection is made. A host name without such an
  address fails to connect (inner 502), whatever it resolved to when it was listed. A host
  listed as an IPv4 literal is checked when it is listed and again for every request. TLS
  certificates are verified as for `BACKENDS`.
- A dynamic host gets only the routes of its list: `BACKENDS_POLICY_DEFAULT=allow` does not
  apply. It never receives `BACKEND_HEADERS` values or the `FLEXA_ALIAS` handling, and
  `THIRD_PARTY_CACHE_ROUTES` and `THIRD_PARTY_RATE_LIMITS` do not apply to it. The gateway's
  `X-Request-Id` is not sent to it. The global and per-backend in-flight limits, response size
  limit and timeouts apply as to any third party; without the source's `rate_limit` there is
  no cap on the call rate, only on calls in flight.
- **Last-known-good.** A failed fetch, a status other than 200, an oversized or unparsable
  document, a missing list, a document without a valid host, more hosts than `max_hosts` or a
  signature that does not verify change nothing: the hosts of the last accepted document stay
  served, and the refresh is counted by `result`. A source cannot empty its list. (Single
  invalid entries of an otherwise valid document are skipped, see above.)
- A refresh replaces the served set in one step. A request reads the served set once, before
  its replay check, and uses that entry for its replay class, policy, limits, labels and the
  forward; requests in flight to a host that was removed complete.
- Before it serves, a starting gateway attempts one refresh per source, all at once. The
  network waits of a refresh end after `DYNAMIC_HOSTS_FETCH_TIMEOUT_SECS`; checking and
  applying a document (of at most `DYNAMIC_HOSTS_MAX_DOCUMENT_BYTES`) comes on top. Leave room
  for both in the startup probe's budget; a source that does not answer never stops the start, its hosts are missing until
  it does. Nothing is kept across restarts, so hosts that must be
  reachable while a source is down belong in `BACKENDS`. The same holds when a source's
  document stops listing any valid host: replicas that accepted hosts from it before keep
  them (`result="empty"`), a replica started since then has none, until the source lists
  hosts again or the older replicas restart.
- Every process refreshes on its own. While the source answers, replicas differ for about one
  refresh interval at most (longer while hosts are held by `max_new_hosts_per_refresh`); while
  it does not, each keeps what it last accepted, and a replica started meanwhile has none, for
  as long as the outage lasts. A request for a host a replica does not serve gets the inner
  403 `unknown authority`. A replica without the feature refuses every
  dynamic host, so when moving hosts from `BACKENDS` to a source, remove the static entries
  only after every replica runs with the source.
- In `proxy` mode (`GATEWAY_MODE=proxy`, no OHTTP) a dynamic host is selected by the request's
  `Host`, exactly like a `BACKENDS` alias, under the same rules as above.
- **Post-quantum probe.** Every served host is probed for a hybrid (ML-KEM) TLS key exchange,
  at the addresses its requests could use: one function resolves for both (the public-address
  rule and `DYNAMIC_HOSTS_DENY_CIDRS` above, IPv4 and IPv6), tried in the resolver's order as a
  request connection tries them, each attempt (TCP connect and handshake) within its share of
  what the resolution left of the 5 s; the first address that completes a handshake is the one
  judged (one that does not connect, whose handshake fails or that stalls past its share is
  passed over). A probe is one TLS handshake configured exactly as the request connections
  are (the same library settings, TLS 1.2 or later, OpenSSL's default groups with the hybrid
  X25519MLKEM768 first, the same roots, no ALPN), so its ClientHello is a request
  connection's; the certificate is verified for the host as for every backend connection, and
  nothing is sent after the handshake.
  - `pq: true`: the handshake agreed on a hybrid group.
  - `pq: false`: it agreed on a classical group, or on TLS 1.2. A TLS 1.2 result cannot be
    forced on a server that speaks TLS 1.3: the ClientHello offers TLS 1.3, the Finished
    messages cover it, and OpenSSL refuses a TLS 1.2 answer that carries the RFC 8446
    section 4.1.3 downgrade sentinel; so a verified TLS 1.2 handshake comes from a server
    without TLS 1.3.
  - unknown: everything else (no address, no connection or no answer within 5 s, a reset, an
    alert, a certificate that does not verify, a group the gateway does not offer). Nothing
    unauthenticated decides: an injected alert or a dropped probe gives unknown, never
    `false`. The last learned value stays for at most 7 days without a probe that learns
    something; until a value is learned the host is unknown. Hosts about which nothing has
    been learned for 24 hours or more (their probes learn nothing or cannot run, or their
    value has expired) are counted in `ohttp_dynamic_hosts_pq_unknown_stale` (alert on it
    above 0: their probes keep failing, which is what an on-path party dropping them would
    cause). The probe metrics are brought up to date on every run of the probe task (every
    minute), whether or not a probe ran, so expiry and this count follow the clock.

  When: at startup before serving (waited for at most 5 s; the run is not cancelled then, it
  goes on in the background),
  for a host new to its list, for every host of a list that gained or lost a host (but never
  sooner than 10 minutes after the host's last probe), after an unknown result 10 minutes
  later, doubling with every further unknown one up to an hour, and otherwise when a result is
  about an hour old (+-10 %); checked every minute. At most 8 probes at once, 5 s each (the
  whole probe: resolution, TCP, handshake; resolutions run on at most 8 threads at once, each
  source on at most its equal share of them, and a timed-out probe's resolution keeps its
  slots until it returns), 64 per run and 512 per hour per process, each source having its
  equal share of the hour reserved (first probes included): within a source new hosts first,
  then renewals, then retries; the sources in turn. A source whose list keeps changing cannot
  crowd out the others. A probe counts (and its host waits 10 minutes) only once it has really
  started; one that got no resolver slot in time did not run (`result="not_run"`) and costs
  nothing; what does not fit waits. A learned value older than 7 days is published as unknown whether or not a probe
  ran since. A result
  that arrives after the host's list changed, or after it left or moved to another source, is
  dropped and the probe the change asked for still runs. Each process probes on its own, so
  replicas can briefly publish different results (and revisions).

  What it means: `pq: true` says a request connection to the host agreed on a hybrid group
  when it was probed. The gateway offers the hybrid group first on every connection to every
  upstream either way, and the server chooses; it may choose differently later, or from
  another of its addresses. The result orders the published host list (PQ first, below), is
  exported as `ohttp_dynamic_host_pq` and `ohttp_dynamic_hosts_pq`, and is logged when it
  changes. It never decides whether a host is served or how it is connected to: a wrong or
  missing result only changes which server a wallet prefers, never whether it can reach one,
  and a preference is not a guarantee that the server a wallet ends up using is post-quantum.
  For a connection that must be post-quantum use `require_pq` (static integrations). A build
  whose TLS library has no hybrid group (OpenSSL older than 3.5) schedules no probe at all (no
  resolution, no connection; one line at startup says so), publishes no `pq` and raises no
  alert (`ohttp_dynamic_hosts_pq_unknown_stale` stays 0). The probe and its TLS settings are
  those of a Linux build (OpenSSL, as native-tls uses on Linux).

Published server lists are usually not signed: where such a document carries signatures, they
tend to cover other entries of it, not the server lists and not the document as a whole. So without `signature_url`
the list's only authenticity is TLS to `url`. What a wrong or compromised document can then add
is bounded by the rules above: at most `max_hosts` public HTTPS hosts, at most
`max_new_hosts_per_refresh` more per refresh, reachable on the configured routes only, without
any credential. Public is not the same as harmless: a listed host can be any public service,
including one that trusts the gateway's egress addresses, or the operator's own public
(IPv4 or IPv6) addresses: list those in `DYNAMIC_HOSTS_DENY_CIDRS`. Where the publisher's
hosts share domains, set `host_suffixes`; a source with neither `host_suffixes` nor a signature is logged
at startup. Alert on `ohttp_dynamic_hosts_held > 0` and on refresh results other than `ok` and
`unchanged`. The growth cap does not bound the first document a process accepts (a restart
loads up to `max_hosts` at once; logged when it exceeds `max_new_hosts_per_refresh`), so also
watch `ohttp_dynamic_hosts` itself.

#### The host list for wallets

Wallets refuse to send a third-party request through the gateway unless they know the gateway
carries its host. With `THIRD_PARTY_HOSTS_PUBLISH` the gateway tells them: the inner request
`GET /ohttp-gateway/v1/third-party-hosts` with a `GATEWAY_HOSTS` name as `:authority` (through
OHTTP only; the path does not exist on the public listener) is answered by the gateway itself:

```json
{"version":1,"revision":"5b0c1d9e7a3f2c44","scope":"all","max_age_secs":300,
 "hosts":[{"host":"vote.example.org","routes":["GET /*","POST /*"],"pq":true}]}
```

`host` is what a wallet puts in `:authority`; nothing else about a backend is published (no
alias target, no injected header, no source). `routes` are the operations forwarded, in
`BACKENDS_POLICY` syntax. `pq` (hosts of the sources only, when known): the post-quantum
probe's result (above); unknown and a `BACKENDS` alias (not probed) have no `pq`. Under `all`, a `BACKENDS` alias is listed
with its `BACKENDS_POLICY` rules; one without rules only under `BACKENDS_POLICY_DEFAULT=allow`,
as `* /*`. `hosts`: those with `pq: true` first, then those without `pq`, then `pq: false`, each group sorted by name
(clients must not depend on the order; readers that predate `pq` ignore it). `scope` repeats the mode: `all` = every third-party host the gateway carries, `dynamic`
= only the hosts of the sources (for a wallet that replaces a compiled list, publish `all`).
`revision` is derived from `version`, `scope`, `max_age_secs` and `hosts`, so it changes
exactly when the document does (a `pq` change included) and is the same on replicas with the
same configuration, the same hosts and the same probe results. The answer carries `cache-control: max-age` and
`etag: "<revision>"`; a request whose `if-none-match` names the current revision gets a 304
without a body. The request passes the same checks as any inner request (relay
authentication, freshness, replay) and counts as a READ; the gateway host's `BACKENDS_POLICY`
entry does not apply to it. A process that has no complete list answers an inner 503 instead
of a shorter list: until the document of every source has been read once since the start
(its hosts would be missing although other replicas serve them; a document without any valid
host counts as read, a source that cannot be fetched, parsed or verified does not, so the 503
lasts as long as such a failure; `ohttp_dynamic_hosts_last_success_timestamp_seconds` has no
value for that source), or if the document would exceed 256 KiB (logged
as an error once each time it becomes too large and counted in `ohttp_requests_total{status="unavailable",
backend="gateway"}`; wallets refuse a larger one). With `off` the path is an ordinary lightwalletd
path. What a wallet
does with the list: [README.md](README.md), "Third-party host list: wallet integration".

## Limits and timeouts

| Key (variable) | Default | Meaning |
|---|---|---|
| `max_inflight_requests` (`MAX_INFLIGHT_REQUESTS`) | `1024` | OHTTP requests in flight per process, counted from after relay authentication and the content-type check until the response body ends. Above it: outer 503 with `Retry-After: 1`. Must be a positive integer. |
| `max_upstream_response_bytes` (`MAX_UPSTREAM_RESPONSE_BYTES`) | `67108864` (64 MiB) | Largest upstream response body; a larger one is cut and answered with an error. Capped at the largest body whose sealed response every client accepts in both suites at the configured `CHUNK_SIZE` (256 MiB from 16 KiB chunks up, a few MiB less for smaller chunks; a larger value is lowered to it, with a warning at startup). The sealed response itself is held to the client limit on the wire, stall flushes and the upstream's framing counted: a response that would cross it ends without a final chunk (`ohttp_response_wire_budget_exceeded_total`). |
| `max_inflight_upstream` (`MAX_INFLIGHT_UPSTREAM`) | `256` | Upstream calls in flight per process, all backends together. |
| `max_inflight_per_backend` (`MAX_INFLIGHT_PER_BACKEND`) | `64` | Upstream calls in flight per backend alias. |
| `max_inflight_lwd` (`MAX_INFLIGHT_LWD`) | `128` | lightwalletd calls in flight per process. |
| `max_inflight_lwd_heavy` (`MAX_INFLIGHT_LWD_HEAVY`) | `MAX_INFLIGHT_LWD / 4` (at least 1) | Of those, "heavy" calls at once: long `GetBlockRange`, `GetTransaction`, transparent-address and subtree queries. The rest stay free for `SendTransaction`, `GetLatestBlock`, `GetTreeState` and short ranges. |
| `lwd_heavy_block_range` (`LWD_HEAVY_BLOCK_RANGE`) | `100` | `GetBlockRange` spans above this many blocks count as heavy. |
| `lwd_permit_wait_ms` (`LWD_PERMIT_WAIT_MS`) | `2000` | How long a lightwalletd call waits for a permit before it is refused with `UNAVAILABLE`; `0` refuses at once. A waiting call holds no permit. |
| `lwd_permit_max_waiters` (`LWD_PERMIT_MAX_WAITERS`) | `0` | Calls allowed to wait per class (heavy, general); beyond it they are refused at once. `0` means 4 times the permit count of each class. |
| `max_block_range` (`MAX_BLOCK_RANGE`) | `10000` | Largest `GetBlockRange` span; larger spans get grpc-status 3. |
| `lwd_timeout_secs` (`LWD_TIMEOUT_SECS`) | `80` | Total time (head and body) for one upstream call, lightwalletd or third party. |
| `lwd_unary_timeout_secs` (`LWD_UNARY_TIMEOUT_SECS`) | `10` | Total time of a lightwalletd RPC with one answer (`GetLatestBlock`, `GetTreeState`, `GetTransaction`, ...), at most `LWD_TIMEOUT_SECS`. A lightwalletd that accepts the connection but does not answer costs a call this long, so the client's retry can reach another instance. Not `SendTransaction` (next row). |
| `lwd_send_timeout_secs` (`LWD_SEND_TIMEOUT_SECS`) | `LWD_TIMEOUT_SECS` | Total time of a `SendTransaction` call, at most `LWD_TIMEOUT_SECS`. A broadcast cut by a deadline may still be sent by that lightwalletd while the client sees an error, so by default it keeps the overall timeout. Never retried once it reached lightwalletd. Counted as class `send` in `ohttp_lwd_timeouts_total`. A slow broadcast therefore holds its request up to `LWD_TIMEOUT_SECS` (default 80 s): the relay's and the clients' timeouts must be at least that, or set this lower. |
| `lwd_stream_idle_secs` (`LWD_STREAM_IDLE_SECS`) | `20` | For a server-streaming lightwalletd RPC (`GetBlockRange`, `GetSubtreeRoots`, ...): the longest wait for the response head and for each next frame. A stream that keeps sending runs up to `LWD_TIMEOUT_SECS`. `GetMempoolStream` keeps the long-poll settings below. The transparent-address RPCs (`GetTaddressBalance*`, `GetTaddressTxids`, `GetAddressUtxos*`) keep `LWD_TIMEOUT_SECS` for their first answer (the head and, for a stream, its first message), which waits for an address query of the node; their streams get this bound between frames after the first complete message. |
| `lwd_connection_pool` (`LWD_CONNECTION_POOL`) | `false` | `1`/`true`/`on`: reuse pooled HTTP/2 connections to lightwalletd (idle 60 s, keep-alive PINGs every 20 s, closed when a PING is not answered within 5 s), saving a handshake per call. Three calls within 10 s that run into one of the deadlines above replace the pool (at most once per 5 s), so new calls open new connections; a single slow call does not. Default: a new connection per call, so a call never lands on a lightwalletd instance that has been taken out of service. |
| `lwd_connect_timeout_ms` (`LWD_CONNECT_TIMEOUT_MS`) | `2000` | Longest wait for a connection to lightwalletd. A connection not established in time is a connect error, which every call retries once (no byte of the request was sent). An instance whose network is cut drops the connection attempt instead of refusing it; without this bound a call waited for its whole deadline. |
| `lwd_endpoints` (`LWD_ENDPOINTS`) | - | `host:port` of a name that resolves to one address per lightwalletd instance (for example a headless service of the instances behind `LWD_ADDR`). When set, the gateway resolves it every 5 s and sends each lightwalletd call to one of the addresses at random (unless `LWD_TIP_AWARE` narrows the choice, see there), skipping for 30 s an address whose last attempt failed while another one is left; the one retry (after a connect error, after an error that says the request was not written to its connection, and for a read after any transport error) and the hedge of a read go to another address (which one: `LWD_TIP_AWARE`). One resolution runs at a time; calls use the previous list meanwhile, and wait (at most 1 s, within their own deadline) only for the first one. `LWD_ADDR` stays the logical name (logs, the chain follower's key) and is used while the name has not resolved. Unset: every call goes to `LWD_ADDR`, a retry is a new connection to it, and reads are not hedged. |
| `lwd_hedge_delay_ms` (`LWD_HEDGE_DELAY_MS`) | half of the head deadline | A read (every `CompactTxStreamer` RPC except `SendTransaction`) without a response head after this long is sent to a different `LWD_ENDPOINTS` instance as well (which one, and when none is sent although another instance exists: `LWD_TIP_AWARE`, `ohttp_lwd_tip_picks_total{choice="none_at_height"}`; with `LWD_TIP_AWARE` on and `LWD_ENDPOINTS` set, a value below `LWD_TIP_POLL_MS` is refused at startup); the first head wins, both within the call's whole head deadline. The other attempt is not cancelled (a cancelled call can cost the node behind lightwalletd an RPC slot): it runs to its end in a task of its own and its answer is discarded (`event="loser_detached"`; one whose request was not given to a connection yet is dropped, nothing of it was sent; its head still bounded by the call's head deadline, reading its body by 10 s and 8 MiB, `event="loser_expired"` when one of them cuts it). The loser is not counted as a failure, whatever it ends with; an instance that loses two hedges in a row, with no response head from it in between, is skipped for 30 s at that and each further loss (`event="loser_skipped"`). Not for heavy calls (long block ranges, transactions, transparent-address and subtree queries), `GetMempoolStream` and the transparent-address RPCs. Six hedges a minute are always allowed; above that, at most one hedge per ten hedgeable reads of the last minute (`event="rate_limited"` beyond), so hedging adds at most 10 % more lightwalletd calls plus at most 6 a minute. `0` turns hedging off. Metric `ohttp_lwd_hedges_total`. |
| `lwd_hedge_max_inflight` (`LWD_HEDGE_MAX_INFLIGHT`) | `MAX_INFLIGHT_LWD / 8`, at most `16`, at least `1` | Hedges in flight per process at most (1 to the semaphore maximum); when all are in use a read is not hedged (`event="no_permit"`). A hedge is an upstream call on top of the caller's lightwalletd permit: hedges are not counted in `MAX_INFLIGHT_LWD`, so this bounds the extra concurrent calls. A permit is taken when a hedge is sent and held until the race ends (also while the first attempt still runs after the hedge failed); a read that is not hedged holds none. The same number bounds, apart from the hedges, the attempts that lost a race and run to their end detached: each holds a permit of a second set of this size (not a hedge permit, not one of `MAX_INFLIGHT_LWD`) until it ends; when all are in use the loser is cancelled as before (`event="loser_cancelled"`). So hedging adds at most twice this number of concurrent lightwalletd calls. |
| `lwd_tip_aware` (`LWD_TIP_AWARE`) | `1` | With `LWD_ENDPOINTS`: choose the instance of a read by the tips the instances are known to have, for instances that publish a new tip at different times. An instance's known tip comes from the tip poll (`LWD_TIP_POLL_MS`) and, between polls, from its answers: a `GetLatestBlock` answer or a block of `GetBlock` or `GetBlockRange` raises it to the height it names once the answer is read (the chain follower's fetches of each new tip and its blocks included; only the first 64 bytes of each message are looked at; `ohttp_lwd_tip_learned_total`). An answer only raises a tip a poll found and that has not aged out, without extending its age, and not above what a poll sent after the answer's head came found (the heights of an answer count as of when its head came, however late its body is read); it never lowers a tip or makes one known (`GetLightdInfo` and the tree states are not used: they give the node's height, which may be a block ahead of the blocks the instance serves). Among the instances not skipped after a failure: a read that names a height (`GetBlock`, `GetBlockNullifiers` and `GetTreeState` by height, the higher end of `GetBlockRange` and `GetBlockRangeNullifiers`) goes to one known to have it, else to one with the highest known tip; its retry goes to another instance known to have it, else to the other one with the highest known tip, and so does its hedge, except when the first attempt is at the only instance known to have the height: then, for a read of one answer (`GetBlock`, `GetBlockNullifiers`, `GetTreeState` by height), the hedge goes to the other one with the highest known tip if that tip is at most `LWD_TIP_READ_SLACK_BLOCKS` below the height (it may have got the block since its tip was last known; an error head from such a hedge does not win the race, the call waits for the first attempt, `ohttp_lwd_hedges_total{event="below_ignored"}`), and no hedge is sent otherwise (a block range never gets it: an instance below its top would stream the blocks it has and fail in its trailers). When the latest poll of the first attempt's instance failed (it may hang), the hedge is not held back: it goes to the other one with the highest known tip, as for any read, and its error head wins as before. `GetLightdInfo` and `GetLatestTreeState`, whose answer the cache keeps only at the tip of its key, go to an instance known to be at the chain follower's tip, else to one above it, on every attempt, and when none is (or that tip is not known or stale) as the next reads. `GetLatestBlock`, `GetSubtreeRoots` and the transparent-address queries go to one whose known tip is at most `LWD_TIP_READ_SLACK_BLOCKS` below the highest known tip; their retry and, where the read is hedged (`GetSubtreeRoots` and the transparent-address queries never are), their hedge go to another instance within that slack of the highest other known tip, which may be behind the first one (an older answer instead of a failure; such an answer is not cached). Every other read is sent at random as before; its hedge and retry go to the other instance with the highest known tip. Calls that are not reads (`SendTransaction`) keep the random choice on every attempt. Where the tips leave more than one instance, the one with fewer attempts waiting for their response head (the `GetMempoolStream` long poll not counted), of two drawn at random, takes the read. An instance whose tip is not known (no poll answer yet, or none for three poll intervals, at least 5 s) is left out of the choices the tips narrow once another one's is known (the first attempt of a read that needs no height, and calls that are not reads, still go to any instance); while no tip is known the choice is random. Only the request and the instances' state decide, nothing about the client. A tip-scoped answer without a chain position (`GetAddressUtxos`, `GetAddressUtxosStream`, a `GetSubtreeRoots` that is not assembled per entry) from an instance whose known tip (the lower of the ones known when the call was sent and when its answer came) is below the tip of its cache key is not cached, nor is the end of a per-entry `GetSubtreeRoots` list remembered for that tip (`ohttp_cache_tip_mismatch_total{phase="store_behind"}`); this holds as well for a read of the tip sent within the slack. Whether and where a hedge is sent is decided once, when the hedge delay ends, on the tips known then; a fixed `LWD_HEDGE_DELAY_MS` below `LWD_TIP_POLL_MS` is refused at startup. `0`: the random choice, the hedge and retry targets and the cache as before, no tip poll, nothing learned from answers and no attempts counted. Without `LWD_ENDPOINTS`, or while it resolves to one address, nothing changes. Metrics `ohttp_lwd_tip_picks_total`, `ohttp_lwd_tip_polls_total`, `ohttp_lwd_tip_learned_total`, `ohttp_lwd_backend_tip_lag_blocks`. |
| `lwd_tip_poll_ms` (`LWD_TIP_POLL_MS`) | `250` | With `LWD_ENDPOINTS` and `LWD_TIP_AWARE`: every this many milliseconds (`100` to `10000`, or `0`), and once more as soon as the chain follower's tip changes (after the round in flight, if any), each resolved address is sent one `GetLatestBlock` on a connection of its own (bounded by the interval, at least 1 s and at most 2 s: a briefly slow answer is waited for rather than cancelled; rounds do not overlap, so an instance that does not answer delays the next round by that much; not retried, not hedged, not counted in `MAX_INFLIGHT_LWD` or `/healthz`, never skips an instance; the connection is replaced after a failed poll) and the height it answers is kept as its known tip. An instance that does not answer keeps its last tip for three intervals (at least 5 s), then has no known tip. Cost at the default: four calls a second per instance and gateway process, each a 5-byte request and an answer of about 40 bytes on a kept HTTP/2 connection; depending on the lightwalletd version, each can also cost the node behind the instance one RPC (four a second per instance and gateway process). Nothing is polled, and no tip kept, while the name resolves to one address. `0`: no poll, so no tip is known (nothing is learned from answers either) and the choice stays random. |
| `lwd_tip_read_slack_blocks` (`LWD_TIP_READ_SLACK_BLOCKS`) | `1` | With `LWD_ENDPOINTS` and `LWD_TIP_AWARE` (`0` to `10`): how many blocks below the highest known tip an instance may be and still take a read of the tip (`GetLatestBlock`, `GetSubtreeRoots`, the transparent-address queries; `GetLightdInfo` and `GetLatestTreeState` only while no instance is known to be at the chain follower's tip), so that after a new block the instance that has it first does not take all of them until the others' tips are known to have caught up; and how many blocks below the height of a read of one answer (`GetBlock`, `GetBlockNullifiers`, `GetTreeState` by height) the other instance with the highest known tip may be and still take its hedge when only the first attempt's instance is known to have the height. Reads that name a height still go to an instance known to have it. An answer without a chain position from an instance below the tip of its cache key is not cached. `0`: reads of the tip go to the instances with the highest known tip only, and no such hedge is sent. |
| `lwd_utxo_split_addresses` (`LWD_UTXO_SPLIT_ADDRESSES`) | `16` | With `LWD_ENDPOINTS` resolving to two distinct addresses or more (each must be one backend): a `GetAddressUtxos` or `GetAddressUtxosStream` request with `maxEntries` 0 and more distinct addresses than this (`2` to `128`) is sent to lightwalletd as several requests of at most this many addresses each (as even as possible, the distinct addresses in request order, `startHeight` as asked), run at once over the instances a read of the tip may go to (less those below the highest known tip), and answered as the one request: the outputs by height, and at one height one chunk's in its own order, or the outputs of one transaction from several chunks by output index. Outputs of different transactions at one height from different chunks (their order in the block is not in the answer), `maxEntries` other than 0 (the backends cut a page at different places), more addresses than 64 chunks, and a request body that does not encode back to the same bytes are sent as they are. Every chunk is answered at one tip: each instance that takes chunks is asked `GetLatestBlock` (at most 2 s each) before the first chunk and after the last one ends, and the merged answer is returned only when all of them name the same block both times and no output is above it; otherwise the request is sent as it is. The tip checks, the chunks and a request then sent as it is all run within the deadline of the one call; a chunk not started by then is not sent and the request fails with that deadline. So the answer leaves once every chunk has ended (a stream's first message too); chunk answers over 8 MiB, or a unary answer of more than 10000 outputs, are sent as one request instead. A chunk that fails fails the request with the first failed chunk in request order (its status, none of its messages), and no further chunk is started; a chunk its instance does not answer at all (a transport error), or that the lightwalletd concurrency limit refuses, has the request sent as it is, with its retry on another instance. Every chunk takes the lightwalletd permits of any call; the chunks go to the gateway's own instances only. Without `LWD_ENDPOINTS` nothing is split. The backends must answer `GetLatestBlock` from the state their address query reads (a lightwalletd that asks its node, not its block cache), order the outputs of one height by transaction position and output index (behind lightwalletd, a Zebra-family node), and not cap a unary answer below 10000 outputs (a merge of chunks that each fit would hide it); where one of these does not hold, set `0`. `0`: off. Metric `ohttp_lwd_utxo_split_total`; each chunk and tip check counts in `ohttp_upstream_calls_total`. |
| `lwd_utxo_split_request_inflight` (`LWD_UTXO_SPLIT_REQUEST_INFLIGHT`) | `4` | With `lwd_utxo_split_addresses` on: chunks of one request in flight at most (`2` to `16`), and how many instances it asks for. |
| `lwd_utxo_split_max_inflight` (`LWD_UTXO_SPLIT_MAX_INFLIGHT`) | `16` | With `lwd_utxo_split_addresses` on: chunks of all requests of the process in flight at most (`2` to `256`), held to half of `MAX_INFLIGHT_LWD` and of `MAX_INFLIGHT_LWD_HEAVY` (these reads are heavy) so that other calls keep their permits; below `2` the split is off. A request takes its chunk permits when it starts (`lwd_utxo_split_request_inflight`, or as many as are free, at least two) and holds them until its chunks end; with fewer than two free it is sent as it is (`outcome="no_permit"`). |
| `long_poll_max_initial_silence_secs` (`LONG_POLL_MAX_INITIAL_SILENCE_SECS`) | `25` | `GetMempoolStream`: the stream ends cleanly (grpc-status 0) if no message arrives within this time. Values above 25 are clamped to 25. |
| `long_poll_idle_secs` (`LONG_POLL_IDLE_SECS`) | `3` | `GetMempoolStream`: the stream ends cleanly after this much silence following a message. Clamped to 25. |
| `sse_keepalive_secs` (`SSE_KEEPALIVE_SECS`) | `20` | For a `text/event-stream` answer, a `: keep-alive` comment is sent after this much upstream silence. `0` falls back to 20; values above 25 are clamped to 25. |
| `max_cache_get_concurrency` (`MAX_CACHE_GET_CONCURRENCY`) | `64` | Cache lookups in flight; beyond it a request bypasses the cache. |
| `max_large_response_concurrency` (`MAX_LARGE_RESPONSE_CONCURRENCY`) | `1` | Buffered upstream responses above `LARGE_RESPONSE_THRESHOLD` that may be held at once; when exhausted, the response still proceeds and a warning is logged. |
| `large_response_threshold` (`LARGE_RESPONSE_THRESHOLD`) | `8388608` (8 MiB) | Size above which a buffered response counts as large. |
| `healthz_lwd_error_ratio` (`HEALTHZ_LWD_ERROR_RATIO`) | `0.2` | `/healthz` answers 503 while, over the last `HEALTHZ_LWD_ERROR_WINDOW_SECS`, at least `HEALTHZ_LWD_MIN_ERRORS` lightwalletd calls failed and the failed ones are at least this share of all lightwalletd calls. A call failed when it got no response head after its retry (connect or transport error, deadline); errors that lightwalletd answers (a gRPC status) do not count, nor does a late head of `GetMempoolStream` (an empty mempool) or of a transparent-address RPC (a slow node query). This catches a lightwalletd that answers only some connections (one of several instances unreachable from this origin) while the chain follower's probe still passes. Between 0 and 1; `0` turns it off. Gauge `ohttp_healthz_lwd_error_ratio`. |
| `healthz_lwd_error_window_secs` (`HEALTHZ_LWD_ERROR_WINDOW_SECS`) | `30` | The window of `HEALTHZ_LWD_ERROR_RATIO`, 1 to 600 seconds. |
| `healthz_lwd_min_errors` (`HEALTHZ_LWD_MIN_ERRORS`) | `5` | Failed calls needed in the window before the ratio counts. |
| `redis_op_timeout_ms` (`REDIS_OP_TIMEOUT_MS`) | `250` | Timeout of one cache or security Redis operation. |

The Encapsulated Request body is limited to 10 MiB (outer 413 above it) and must arrive within
30 s of the read starting (outer 400 otherwise). Neither is configurable.

## Responses

| Key (variable) | Default | Meaning |
|---|---|---|
| `chunk_size` (`CHUNK_SIZE`) | `16384` | Size of every non-final chunk of a chunked OHTTP response, in bytes; 1024 to 65536 (the client refuses response chunks above 64 KiB), anything else refuses to start. |
| `chunk_flush_ms` (`CHUNK_FLUSH_MS`) | `50` | When upstream data stalls for this long, the bytes collected so far are sent as a short chunk. Not limited in number: a flush is skipped only when the sealed response would then have no room left, within the client limit, for the rest of the body `MAX_UPSTREAM_RESPONSE_BYTES` still allows (the encoder then waits for a full chunk or the end). |
| `response_padding` (`RESPONSE_PADDING`) | `on` | `on`: the final chunk is zero-padded to `CHUNK_SIZE`, so response sizes are rounded up to whole chunks. `sensitive`: `GetLatestBlock`, `GetLightdInfo` and `SendTransaction` answers are left unpadded, every other answer is padded. `off`: no padding. |

## Replay protection and freshness

| Key (variable) | Default | Meaning |
|---|---|---|
| `redis_security_url` (`REDIS_SECURITY_URL`) | unset | Redis (`redis://` or `rediss://`, TLS 1.3 only) for replay nonces and the cache epoch; must use `maxmemory-policy noeviction`. Its user (and the users of `REPLAY_PEER_URLS` / `REPLAY_STANDBY_URLS`) should be allowed `ROLE`: every new connection is accepted only on a node that says `ROLE master`; where the ACL refuses `ROLE` (`NOPERM`) connections are accepted without that check (a write on a replica still fails closed with `READONLY`). Required in `ohttp` mode together with `REDIS_URL`. While it is unreachable at startup the gateway retries every 5 s before listening. |
| `replay_freshness` (`REPLAY_FRESHNESS`) | `observe` | Inner `ohttp-freshness` timestamp check. `off`: ignored. `observe`: missing or stale timestamps are counted (`ohttp_freshness_total`) but served. `enforce`: refused with inner 400 carrying `ohttp-freshness: rejected`. |
| `replay_freshness_window_secs` (`REPLAY_FRESHNESS_WINDOW_SECS`) | `300` | Accepted distance from the gateway clock, either direction. At most half the nonce TTL (600 s). |
| `replay_write_wait_replicas` (`REPLAY_WRITE_WAIT_REPLICAS`) | `0` | When above 0, a WRITE request (anything not on `REPLAY_READ_ROUTES`) runs only after its nonce is acknowledged by this many replicas of the security Redis (`WAIT` on a dedicated connection); otherwise it is refused with inner 503 (grpc-status 14 for lightwalletd calls). For a replicated store with automatic failover. |
| `replay_wait_conns` (`REPLAY_WAIT_CONNS`) | `8` | Dedicated `WAIT` connections per store (the local security Redis for `REPLAY_WRITE_WAIT_REPLICAS`, each peer and standby store for `REPLAY_PEER_WAIT_REPLICAS`), 1 to 32; with `REPLAY_PEER_WAIT_REPLICAS=0` each peer and standby store has one connection for the `SET NX` retry instead. Used in two modes. **Shared** (normal): while that store's `WAIT`s return within their round trip plus half their timeout, many are in flight on each connection (round robin), which puts no cap on the WRITE rate. **Exclusive**: for 10 s after a `WAIT` of that store took longer, came back short or timed out (a resync), each connection serves one WRITE at a time, because `WAIT` blocks its connection and the `WAIT`s queued behind a slow one would run out of time. Then at most `REPLAY_WAIT_CONNS / (round trip + WAIT time)` WRITEs per second wait for that store's replicas, e.g. 8 / (0.1 s + 0.1 s) = 40 per second per pod for a store 100 ms away; a WRITE that finds every connection busy until less than its whole `WAIT` would still fit is treated as a short acknowledgement once a `SET XX` on the main connection found its nonce: the peer fallback may confirm it, otherwise it fails closed (`ohttp_replay_wait_saturated_total`). A connection stays with its WRITE until its `WAIT` is answered, also when the request gave up meanwhile, and a connection is leased only once no shared `WAIT` is left on it (nor used shared while leased). Only an open connection that reaches the primary is handed out: a WRITE waits for one to be released or opened until the last moment its whole `WAIT` still fits, then takes the saturated path if every open one was busy, or fails closed if none was open. A `WAIT` that gets no answer within its budget replaces that one connection; a second connection of the same store doing so within 5 s replaces all of them (only that counts as a change of the store for the WRITE fallback). A burst that arrives in shared mode at the very start of a resync queues on the connections before the switch, and the part of it that runs out of time counts as no answer (`REPLAY_UNAVAILABLE_FALLBACK` decides those). Housekeeping PINGs one idle connection per store and round; the last idle one (and the only one of a pool of one) is checked as shared work, so it is not PINGed while the pool hands out its connections exclusively. |
| `replay_write_wait_ms` (`REPLAY_WRITE_WAIT_MS`) | `100` | `WAIT` timeout for `REPLAY_WRITE_WAIT_REPLICAS`. After a failover of the store, WRITEs are admitted again once the promoted primary has this many replicas: with one replica in total, that is when the old primary has rejoined as a replica. With `REPLAY_PEER_URLS` and `REPLAY_PEER_WAIT_REPLICAS` >= 1, a WRITE whose nonce is new on the local primary but short of acknowledgements is confirmed at the peer stores instead (new there and acknowledged by their replicas; held there = replay; otherwise fail-closed) and written back locally later; see `docs/architecture.md`. Keep it below about 1.25 s: a housekeeping check of a `WAIT` connection gets that budget within its round, and a longer `WAIT` makes busy connections fail their checks. |

## Multiple origins

All of these are inert unless `REPLAY_PEER_URLS` is set (except `ORIGIN_ID`, which is a label
only, and `REPLAY_STANDBY_URLS`). See `docs/architecture.md`, "Multiple origins".

| Key (variable) | Default | Meaning |
|---|---|---|
| `origin_id` (`ORIGIN_ID`) | `-` | Label of this origin, at most 32 characters of `[A-Za-z0-9._-]`. Log field `origin` and metric `ohttp_origin_info`; never sent to clients. |
| `replay_peer_urls` (`REPLAY_PEER_URLS`) | unset | The other origins' security Redis, comma-separated `redis://` / `rediss://` URLs, no duplicates. A nonce that any store already holds is a replay. |
| `replay_peer_timeout_ms` (`REPLAY_PEER_TIMEOUT_MS`) | `150` | Budget for the concurrent peer round trips of one request. |
| `replay_peer_fail_closed` (`REPLAY_PEER_FAIL_CLOSED`) | `false` | `1`/`true`: a peer error or timeout refuses the request like a local security Redis failure. Default: the local verdict stands and the failure is counted; for a WRITE only if its route is on `REPLAY_ONE_SIDED_WRITE_ROUTES` (any other WRITE fails closed). |
| `replay_peer_mode` (`REPLAY_PEER_MODE`) | `sync` | `sync`: every nonce is written to every peer before the request runs. `async-reads`: READ requests are checked locally and their nonces replicated to the peers in the background; WRITEs stay synchronous. `failover`: every request is checked locally and every nonce replicated in the background (active/passive pair). |
| `replay_peer_fail_closed_writes` (`REPLAY_PEER_FAIL_CLOSED_WRITES`) | `true` | In `async-reads`: whether an unreachable peer refuses a WRITE. `0`/`false`: a WRITE on `REPLAY_ONE_SIDED_WRITE_ROUTES` runs on the local check alone while the peers are unreachable; the nonce is then replicated to those peers in the background once they are reachable again (until the nonce TTL). Any other WRITE still fails closed. |
| `replay_standby_urls` (`REPLAY_STANDBY_URLS`) | unset | The security Redis of each standby origin (one that runs WRITEs on its own store while the peers' store is unreachable), comma-separated `redis://` / `rediss://` URLs, none of them also in `REPLAY_PEER_URLS`. Every WRITE that passed the replay checks is also replicated there in the background (queue per store, retried until the nonce TTL). The hand-off never delays or refuses a request; with `REPLAY_PEER_WAIT_REPLICAS` >= 1 the stores also confirm `async-reads` WRITEs synchronously while the peers' store cannot acknowledge, and for one nonce TTL after startup or a disruption of it (a nonce held there is a replay; see `docs/architecture.md`). Set it on every origin whose WRITE check goes to a store the standby does not receive from (for example a read origin in `async-reads` checking WRITEs at the primary origin's store). |
| `read_routes` of an integration or `[hosts."<authority>"]` (`lwd`: `[hosts.lwd]`) (`REPLAY_READ_ROUTES`) | every read-only lightwalletd RPC | READ allowlist for `async-reads`, in `BACKENDS_POLICY` syntax; the pseudo-authority `lwd` stands for the gateway's own lightwalletd. Anything not listed is a WRITE. The default lists no third-party route; a value replaces the default entirely, so include the `lwd=` entry. |
| `one_sided_write_routes` (`lwd`: `[hosts.lwd]`) (`REPLAY_ONE_SIDED_WRITE_ROUTES`) | empty | The WRITE routes that may run on the verdict of one replay store alone, in `REPLAY_READ_ROUTES` syntax (`lwd` = the gateway's own lightwalletd). Every other WRITE runs only once both the store that decides it (the local store in `sync` and `failover` mode, the hub in `async-reads`) and the second store it consults synchronously (the peers, the confirming standby stores, or the own store of an `async-reads` origin with `REPLAY_WRITE_WAIT_REPLICAS`) took its nonce as new; where one of them gives no verdict it fails closed (inner 503 / grpc-status 14, `ohttp_replay_write_fallback_total{result="one_sided_refused"}`) instead of running on the other's verdict (a peer tolerated by `REPLAY_PEER_FAIL_CLOSED[_WRITES]=0`, a fallback store that did not answer the check of every WRITE, `REPLAY_UNAVAILABLE_FALLBACK`). One network partition between two stores can run a listed route once at each side, so list only routes whose upstream refuses a second copy of the same request by itself, e.g. `lwd=POST /cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction` (the chain never takes one transaction twice). A peer or standby `SET NX` that times out on such a both-stores path (and, with `REPLAY_PEER_FAIL_CLOSED=1`, on any `sync`-mode request) is retried once, at once, over another connection to that store (a `WAIT` connection; only with `REPLAY_PEER_WAIT_REPLICAS=0`, which opens no `WAIT` pool, one retry connection of its own per peer and standby store; `SET key value NX GET` with the request's own value, so a first write that landed is told from another request's): **this retry needs Redis >= 7.0 at the peer and standby stores; older stores answer it with an error and the WRITE fails closed as before.** **Upgrading:** a deployment that relies on WRITEs running while a peer, the hub or a standby store is unreachable must list those routes before it upgrades; the default refuses every such one-sided admission. **Exception:** a `failover`-mode origin without the peer fallback (no `REPLAY_WRITE_WAIT_REPLICAS`, or `REPLAY_PEER_WAIT_REPLICAS=0`) consults no second store on the request path: it decides every WRITE on its local store and only replicates the nonce afterwards, so this list does not apply there and a request sent to it and to a peer at the same time can run at both (an active/passive pair only; logged as a warning at startup). See `docs/architecture.md`. |
| `replay_async_max_lag_ms` (`REPLAY_ASYNC_MAX_LAG_MS`) | `500` | Background replication counts as degraded when its lag exceeds this; READs then use the synchronous path. |
| `replay_async_recovery_secs` (`REPLAY_ASYNC_RECOVERY_SECS`) | `30` | How long replication must be healthy again before READs return to the background path. |
| `replay_async_failures_before_strict` (`REPLAY_ASYNC_FAILURES_BEFORE_STRICT`) | `3` | Consecutive peer failures that degrade background replication. |
| `replay_peer_wait_replicas` (`REPLAY_PEER_WAIT_REPLICAS`) | `1` | A WRITE nonce stored synchronously at a peer must reach this many replicas of that peer's store (`WAIT`) before the request runs; `0` turns it off (a peer store without replicas). On an `async-reads` origin the hub's `SET NX` and this `WAIT` go out together, one round trip, on one of the hub's `WAIT` connections (`REPLAY_WAIT_CONNS` >= 2) that no other request uses at that moment; otherwise `SET NX` on the main connection and then the `WAIT` as before. An error answer to that pipeline is resolved with `SET ... NX GET`, and a pipeline without a clear answer (none in time, or its connection broke) is asked again the same way on another connection, which needs Redis >= 7.0 at the hub. |
| `replay_peer_wait_ms` (`REPLAY_PEER_WAIT_MS`) | `100` | `WAIT` timeout at the peer; a failed attempt is retried once. Both settings also apply to the standby stores (`REPLAY_STANDBY_URLS`) when the hub fallback confirms a WRITE there. Keep it below about 1.25 s: a housekeeping check of a `WAIT` connection gets that budget within its round, and a longer `WAIT` makes busy connections fail their checks. |
| `replay_unavailable_fallback` (`REPLAY_UNAVAILABLE_FALLBACK`) | `false` | `1`/`true`: when the store that decides a request gives no verdict at all (unreachable, a timeout, an error), the request is decided at the fallback store instead of failing closed. `failover` mode (the local store is the deciding one): READs by `SET NX` at the peers, WRITEs by `SET NX` + the peers' `WAIT`. `async-reads` with `REPLAY_PEER_FAIL_CLOSED_WRITES` on (the hub is the deciding one): WRITEs confirmed at the standby stores (`SET NX` + `WAIT`), or by the local replicas when the origin has `REPLAY_WRITE_WAIT_REPLICAS`. `async-reads` without standby stores and with `REPLAY_WRITE_WAIT_REPLICAS` (the own store is the fallback store), whatever `REPLAY_PEER_FAIL_CLOSED_WRITES` says: when the own store gives no verdict, READs by `SET NX` at the hub and WRITEs by `SET NX` + the hub's `WAIT` (`ohttp_replay_local_fallback`). A nonce held there is a replay, anything else fails closed, and a WRITE nonce is written back to the deciding store (READ nonces are not: a replayed READ changes nothing). Only one store decides then, so a WRITE is decided this way only if its route is on `REPLAY_ONE_SIDED_WRITE_ROUTES`; any other WRITE fails closed (except after a local `SET NX` that took the nonce and a `WAIT` that got no answer, which counts like a short acknowledgement). Turn it on only once every origin that checks at the same stores reports `ohttp_replay_fallback_check` 1, i.e. runs a version that checks every WRITE at the fallback store and has the settings for it (`failover`: `REPLAY_WRITE_WAIT_REPLICAS` and `REPLAY_PEER_WAIT_REPLICAS` >= 1; `async-reads`: standby stores with `REPLAY_PEER_WAIT_REPLICAS` >= 1, or its own replica wait); see `docs/architecture.md`. Gauge `ohttp_replay_unavailable_fallback`. In `failover` mode, and on such an `async-reads` origin, it also changes `/healthz`: while the local store does not answer but every peer answered its last housekeeping PING (every 10 s), `/healthz` stays 200 (`ohttp_replay_serving_via_fallback` 1), so a load balancer keeps the origin; it fails when no store can decide. |
| `replay_fallback_health_failures` (`REPLAY_FALLBACK_HEALTH_FAILURES`) | `20` | While the security Redis gives no verdict and the peer stores decide in its place (`REPLAY_UNAVAILABLE_FALLBACK`), `/healthz` stays 200 only as long as the WRITEs decided there do not keep failing: after this many in a row failed closed (`result` `unacknowledged`, `unavailable` or `overflow` on `path="local_unavailable"`: a peer short of replicas, a full write-back queue, a broken peer `WAIT` connection; and WRITEs refused because they are not on `REPLAY_ONE_SIDED_WRITE_ROUTES` while the own store gives no verdict), each within `REPLAY_FALLBACK_HEALTH_WINDOW_SECS` of the one before, it answers 503 (`ohttp_replay_fallback_writes_failing`) and stays so until the security Redis answers again or a WRITE decided through the fallback runs; it does not come back on a timer. Refusals caused by a peer that does not answer do not count. READs that still arrive are decided at the peers as before. `0`: off. |
| `replay_fallback_health_window_secs` (`REPLAY_FALLBACK_HEALTH_WINDOW_SECS`) | `60` | See `REPLAY_FALLBACK_HEALTH_FAILURES`: failures further apart than this start a new count. |
| `replay_startup_stores_wait_secs` (`REPLAY_STARTUP_STORES_WAIT_SECS`) | `10` | At startup, `/healthz` and `/health/startup` (the readiness probe) answer 503 (`ohttp_replay_stores_pending` 1) until every replay peer and standby store is connected, with at least one open `WAIT` connection where its replica acknowledgement is required (`REPLAY_PEER_WAIT_REPLICAS`), and the local `WAIT` pool has a usable connection; at most this long, then the gateway reports ready anyway and warns. A WRITE that is not on `REPLAY_ONE_SIDED_WRITE_ROUTES` needs those stores, and a pod that took traffic before they connected would refuse it. `0`: do not wait. |
| `replay_local_waitaof_ms` (`REPLAY_LOCAL_WAITAOF_MS`) | auto (`2000`) | Only in `async-reads` with `REPLAY_PEER_FAIL_CLOSED_WRITES=0`: a WRITE whose nonce no peer took runs only after the local security Redis has fsynced it (`WAITAOF 1 0`). Unset: on if the store answers a `WAITAOF` probe at startup, off otherwise. `0`: off. A positive value: required (startup fails without AOF), with that timeout. |

### WRITE forwarding

A read origin can hand its WRITEs to a gateway next to the hub store instead of deciding them
across the long round trips to that store and calling the upstream from afar (see
`docs/architecture.md`, "WRITE forwarding"). Off unless both sides are configured; READs are
never forwarded.

| Key (variable) | Default | Meaning |
|---|---|---|
| `replay_write_forward_url` (`REPLAY_WRITE_FORWARD_URL`) | unset | Read origin (`REPLAY_PEER_MODE=async-reads` with `REPLAY_PEER_URLS`, and not `REPLAY_WRITE_WAIT_REPLICAS` > 0 without `REPLAY_STANDBY_URLS`, else a startup error): `http://host:port` or `https://host:port` of a gateway with `WRITE_FORWARD_BIND_ADDR` next to the hub store. Every WRITE whose nonce the local store took as new (or gave no verdict on) is posted there as the Encapsulated Request the relay sent (HTTP/2, pooled, PINGed every 2 s, closed after 5 s without an answer; without a proxy of its own in between: the request and the answer stay sealed to the client). `http://`: cleartext, the forwarding secret in clear, for a private network only. `https://`: TLS 1.3 (`replay_write_forward_tls_*` below), the receiving gateway's listener with `write_forward_tls`. That gateway handles it like a request from a relay, always as a WRITE (nonce, replay stores, replica wait, decryption, route policy, freshness, third-party rules, upstream), and its sealed answer is streamed back unchanged. This origin states what its own decision would require (header `ohttp-write-forward-requires`: `second-store` with confirming standby stores, `replica-ack=N` with `REPLAY_PEER_WAIT_REPLICAS` or its own `REPLAY_WRITE_WAIT_REPLICAS`, N the larger), and the receiving gateway declines what it cannot meet (`second-store`: its peers in `sync` mode or `ohttp_replay_fallback_check` 1; `replica-ack=N`: its own `REPLAY_WRITE_WAIT_REPLICAS` >= N). Run the receiving gateway with `REPLAY_UNAVAILABLE_FALLBACK` where the read origins have it: an error of its own store check fails the forwarded WRITE closed, where the read origin would have decided it at its fallback store. A `409` there is refused as a peer replay. Any other answer from it (a refused secret, busy, not every replay store connected there, a requirement it cannot meet, a request it cannot open) means it did not run the WRITE: it is decided here as without forwarding, as it is when no connection can be opened. A WRITE sent without an answer in time, or whose connection broke, or whose store there gave no verdict after the nonce may have been stored, fails closed (inner 503 / grpc-status 14). **Required, not checked:** the receiving gateway's own security store is the hub store this origin lists in `REPLAY_PEER_URLS`, its second store (peers or fallback store) is this origin's `REPLAY_STANDBY_URLS`, and both list the same `REPLAY_ONE_SIDED_WRITE_ROUTES`, fail-closed settings and route policy. Its second store must never be a forwarding origin's own store: an origin with its own replica wait and no standby stores (`REPLAY_WRITE_WAIT_REPLICAS` > 0 without `REPLAY_STANDBY_URLS`, a store other origins fall back to) is refused as a forwarder at startup. Unset: off. Needs `REDIS_SECURITY_URL`; refused together with `WRITE_FORWARD_BIND_ADDR`. The receiving gateway must use the hub store as its own security store (not this origin's), and the same `REPLAY_READ_ROUTES`, `REPLAY_ONE_SIDED_WRITE_ROUTES` and route policy. |
| `replay_write_forward_secret` (`REPLAY_WRITE_FORWARD_SECRET`) | unset | Required with `REPLAY_WRITE_FORWARD_URL`: the secret part of one `WRITE_FORWARD_SECRETS` entry of the receiving gateway (visible ASCII), sent as `X-Write-Forward-Secret`. |
| `replay_write_forward_connect_timeout_ms` (`REPLAY_WRITE_FORWARD_CONNECT_TIMEOUT_MS`) | `1000` | Connection timeout of the forwarding client: with `http://` each TCP connect attempt, as before; with `https://` the name resolution, the TCP connect, the TLS handshake and the receiving gateway's HTTP/2 server preface (a whole SETTINGS frame) together, in this one budget (an `https://` connection takes about three round trips: allow for them). A connection that cannot be opened (with TLS: a failed handshake, a certificate either end refuses, no preface in time, other bytes than a preface): the WRITE is decided here. |
| `replay_write_forward_timeout_secs` (`REPLAY_WRITE_FORWARD_TIMEOUT_SECS`) | `90` | Until the head of the receiving gateway's answer, which comes once its upstream answered: keep it above that gateway's upstream timeouts (`LWD_SEND_TIMEOUT_SECS`, third-party timeouts). No answer by then fails closed, unless the HTTP client had not yet asked for the WRITE's body (it was still waiting for its connection; nothing of it was sent and its body then never is): then it is decided here, as with no connection (`unsent`). |
| `replay_write_forward_backoff_ms` (`REPLAY_WRITE_FORWARD_BACKOFF_MS`) | `5000` | After a WRITE the receiving gateway did not run for a lasting reason (no connection, the secret, not ready, a requirement), WRITEs are decided here at once for this long, without trying. An unclear answer of its store also starts it; a one-off decline (busy, a request it could not open) starts it only after three in a row. Clients cannot cause either: the read origin opens every request before it forwards it. |
| `replay_write_forward_tx_hints` (`REPLAY_WRITE_FORWARD_TX_HINTS`) | `1` | Read origin with an `https://` `replay_write_forward_url` (with `http://` nothing is sent: the txids would cross the link in clear): a final `GetTransaction` answer its read-only permanent tier cannot take (`final_read_only`) is named, by its txid only, to the receiving gateway (`POST /ohttp-gateway/internal/v1/final-tx` on its forwarded-WRITE listener, the forwarding secret, the same TLS connection pool), which stores it from its own stores or upstream (`write_forward_tx_hints`). Queued after the answer was stored, never waited for: at most 1024 waiting (more are dropped), sent in batches of at most 64, each transaction once per 10 minutes from its batch's `202` (up to 4096 txids remembered, all forgotten at once when full); a batch not answered `202` within 5 s (a `503` when the hub's queue was full for some of it) is dropped and nothing is sent for `replay_write_forward_backoff_ms`. No WRITE metric, backoff or decline count is touched. `0`: off. |
| `write_forward_bind_addr` (`WRITE_FORWARD_BIND_ADDR`) | unset | Receiving gateway: `IP:port` of a listener of its own for forwarded WRITEs (`POST /ohttp-gateway/internal/v1/write`, and `POST /ohttp-gateway/internal/v1/final-tx` for `write_forward_tx_hints`; HTTP/2 only: cleartext, and TLS with `write_forward_tls`; never the public port, which does not answer that path). At most 256 connections, each must send the HTTP/2 preface within 10 s (with `write_forward_tls`: a TLS connection its handshake within 10 s of the accept and its preface within 10 s after it), idle ones are PINGed. Expose it to the read origins only. Needs `REDIS_SECURITY_URL`. It should check every WRITE at a second store (its peers in `sync` mode, or the check of every WRITE at a fallback store, `ohttp_replay_fallback_check` 1) and have its own replica wait (`REPLAY_WRITE_WAIT_REPLICAS`): otherwise it declines the WRITEs of read origins that require them (logged at startup). A forwarded request is opened before its replay check, so one it cannot open (keys that differ from the read origin's) costs no nonce. |
| `write_forward_tx_hints` (`WRITE_FORWARD_TX_HINTS`) | `1` | Receiving gateway with a permanent tier: the listener also takes the final transactions read origins name (`POST /ohttp-gateway/internal/v1/final-tx`, 32-byte txids, at most 64 per request), only over TLS (`write_forward_tls`; never in cleartext), with a forwarding secret and, with `required`, a verified client certificate; else `403`. Each txid is queued (at most 1024: a request some of whose txids find it full gets `503`, and those are dropped) and taken once per 9 minutes (shorter than a read origin's 10, so a transaction named again is filled again; up to 4096 remembered; one whose fill decided nothing, such as no answer of the upstream or no verdict of the transparent listing, is forgotten at once, so its next hint fills it again), and filled two at a time: from this gateway's cache tier when it holds a current answer, else with its own `GetTransaction` upstream call (within 10 s), into its cache tier and its permanent tier with every check of the permanent tier (nothing is fetched while the budget is spent); an entry bound to a block the repair replaced is deleted and filled again. Nothing of the read origin's answer is used. `0`, or no permanent tier: `503`. |
| `write_forward_secrets` (`WRITE_FORWARD_SECRETS`) | unset | Required with `WRITE_FORWARD_BIND_ADDR`: accepted forwarding secrets, `RELAY_SECRETS` syntax (`name=secret`, comma-separated); the name is the `relay` label and log field of the forwarded requests, so give all read origins one name unless telling them apart there is wanted. A missing, duplicated or unknown secret gets 401 (the read origin then decides the WRITE). |
| `replay_write_forward_tls_ca_file` (`REPLAY_WRITE_FORWARD_TLS_CA_FILE`) | unset | Required with an `https://` URL, refused with `http://`: a PEM file of the trust anchors the receiving gateway's certificate is checked against (only these, not the system roots). Read once at startup, like every TLS file below (at most 256 KiB, a regular file; `--check-config` reads none of them). |
| `replay_write_forward_tls_server_name` (`REPLAY_WRITE_FORWARD_TLS_SERVER_NAME`) | the URL's host | The DNS name or IP address the receiving gateway's certificate must be valid for, when it is not the URL's host (an address behind a load balancer). |
| `replay_write_forward_tls_cert_file` (`REPLAY_WRITE_FORWARD_TLS_CERT_FILE`) | unset | This origin's client certificate chain (PEM, the leaf first), presented to the receiving gateway; with `replay_write_forward_tls_key`, both or neither. Without it the connection carries no client certificate (a `required` listener refuses it). |
| `replay_write_forward_tls_key` (`REPLAY_WRITE_FORWARD_TLS_KEY`) | unset | Secret: the private key of that certificate, its DER encoding (PKCS#8, or SEC1 / PKCS#1) in base64 on one line (`openssl pkcs8 -topk8 -nocrypt -outform DER -in key.pem \| base64 -w0`), as the secret file holds it. |
| `write_forward_tls` (`WRITE_FORWARD_TLS`) | `off` | The listener's TLS (the forwarding secret has travelled in clear before TLS: rotate it once every read origin uses `https://`): `off` (cleartext HTTP/2 only, as before); `optional` (TLS 1.3 with a client certificate requested and verified against `write_forward_tls_client_ca_file` when presented: one that does not verify fails the handshake, which the read origin takes as no connection; TLS without a certificate and cleartext HTTP/2 on the same port, told apart by the first byte, are served); `required` (TLS 1.3 with a client certificate that verifies, else the handshake fails; a cleartext connection is served, and every request on it gets `403` and `ohttp-write-forward-decline: lasting` whatever its forwarding secret (so a client without a certificate cannot tell a right secret from a wrong one), so that a read origin still on cleartext decides its WRITEs itself; a verified TLS request still needs a valid forwarding secret, else `401`). Nothing runs without a valid forwarding secret, in every mode. Each connection counts in `ohttp_write_forward_connections_total` with what it presented: move the read origins to `https://` under `optional`, then switch to `required` once only `client_cert="verified"` connections are accepted (a read origin whose certificate does not verify shows as `invalid`/`refused` and decides its WRITEs itself meanwhile). Both ends: TLS 1.3 only, ALPN `h2`, the rustls defaults with X25519MLKEM768 first, no session resumption, no early data. A TLS connection must finish its handshake within 10 s of the accept, and send the HTTP/2 preface within 10 s after it. |
| `write_forward_tls_cert_file` (`WRITE_FORWARD_TLS_CERT_FILE`) | unset | Required with `write_forward_tls` `optional` or `required`: the listener's certificate chain (PEM, the leaf first), valid for the name the read origins check (`replay_write_forward_tls_server_name` or their URL's host). |
| `write_forward_tls_client_ca_file` (`WRITE_FORWARD_TLS_CLIENT_CA_FILE`) | unset | Required with `write_forward_tls` `optional` or `required`: a PEM file of the trust anchors of the read origins' client certificates. Every client certificate that chains to them (with the client-auth usage) is accepted, with no name check and no revocation list: use an authority that issues for this link only, and revoke a certificate by replacing that authority (and the forwarding secret) and restarting the listener. The certificate is checked at each handshake; the read origin keeps one connection open for as long as it lives, so a certificate that expires on an open connection is noticed at the next reconnect. |
| `write_forward_tls_key` (`WRITE_FORWARD_TLS_KEY`) | unset | Secret, required with `write_forward_tls` `optional` or `required`: the listener's private key, in the form of `replay_write_forward_tls_key`. The certificate, key and trust anchor files of both ends are read at startup only: a renewed certificate takes effect at the next restart. An expired or refused certificate makes every forwarded WRITE a local decision (`ohttp_write_forward_total{result="connect"}`, then `skipped` during the backoff; `ohttp_write_forward_client_connections_total{result="handshake_failed"}` or `{result="refused"}` at the read origin, `ohttp_write_forward_connections_total{result="refused"}` at the listener): alert on those. |

## Caches

| Key (variable) | Default | Meaning |
|---|---|---|
| `redis_url` (`REDIS_URL`) | unset | Cache Redis (`redis://` or `rediss://`), an evicting policy such as `allkeys-lfu`. Required in `ohttp` mode. A `rediss://` store, this one or any other, is connected to over TLS 1.3 only. |
| `local_cache_bytes` (`LOCAL_CACHE_BYTES`) | `268435456` (256 MiB) | In-process LRU in front of the cache Redis for blocks and tree states; `0` disables it. |
| `local_cache_max_entry_bytes` (`LOCAL_CACHE_MAX_ENTRY_BYTES`) | `65536` | Values larger than this are not admitted to the in-process LRU. |
| `permanent_redis_url` (`PERMANENT_REDIS_URL`) | unset | Disk-backed store speaking the Redis protocol, without eviction, for final blocks (100 or more below the tip) and final `GetTransaction` answers (README, "Caching"; at most 4 GiB of these). It is written only when it is a primary; a read-only replica of it is read only. An epoch bump does not remove these answers: to drop them, delete `perm:{network}:tx:v1:*` and `perm:{network}:txbytes:v1` (which also reopens a spent budget). Unreachable at startup: disabled until the next restart. |
| `permanent_min_height` (`PERMANENT_MIN_HEIGHT`) | Sapling activation of `NETWORK` | Lowest height kept in the permanent tier. |
| `permanent_op_timeout_ms` (`PERMANENT_OP_TIMEOUT_MS`) | `2000` (serving), `5000` (`backfill`) | Timeout of one permanent-tier operation. |
| `permanent_tx_transparent` (`PERMANENT_TX_TRANSPARENT`) | `1` | A final `GetTransaction` answer whose txid the permanent tier's unfiltered block leaves out (a transaction without shielded parts) is written when the light client server's listing of the same block with the transparent pool (`GetBlockRange` of that one height, `poolTypes` `TRANSPARENT`) is the block at that height with the hash of the tier's block, which the index names too, and lists the txid; the entry is bound to that block as any other. Asked only by a gateway whose permanent tier takes writes, after the answer (never on the request path), at most two calls at once per process, each within 10 s and 8 MiB; the txids of the last 64 heights whose listing named the tier's block are kept in memory (at most 262144 txids together; a larger listing is not kept). Promotions and hinted fills (`write_forward_tx_hints`), bounded by their own permits, wait for a fetch permit; the write path of an answer does not (no permit free: unconfirmed). A promotion whose listing gave no verdict is tried again by a hit a minute later at the earliest. A server that ignores `poolTypes` lists only the shielded transactions again: nothing more is confirmed. `0`: such answers stay in the cache tier only, as before. |
| `chain_tip_stale_secs` (`CHAIN_TIP_STALE_SECS`) | `150` | A stored chain tip unmoved for longer (by its `tip_at`, and by how long a process has read the same stored record on its own clock) makes the chain follower's other processes compare it with their own lightwalletd: one that is ahead serves its own tip (for at most 30 s after its lightwalletd last answered with it) and, still ahead on the next check with the same stored tip and lock holder, takes the leader lock over. |
| `final_repair` (`FINAL_REPAIR`) | `1` | Repair of stored final entries of another chain, after the backends moved to another chain deeper than the finality depth. Only the repair replaces a stored final entry: every other permanent write goes only where no entry is. A `GetBlockRange` that finds a final entry (permanent tier, or cache tier 100 or more below the tip) that does not chain to its neighbour serves lightwalletd's blocks for the rest of the range without storing their final ones, and reports the height. The chain follower's leader then walks down from its indexed tip, 100 heights per idle tick and at most 20000 deep, also after a reorg of the index deeper than 100 blocks; no walk starts before its index is 10 blocks above the first tip it held and above the last chain switch. It replaces or deletes the permanent, cache tier, index and pinned entries that name a block other than the walk's, once each batch links by `prevHash` to the indexed tip and the heights involved are answered the same way again through the follower's source and by every lightwalletd instance asked on its own (one call per resolved address, no hedge, no retry, no other address); nothing is written to a read-only store. Safety comes before progress, and a repair is never decided by majority: one instance that answers other blocks blocks the batch (`result="blocked_disagreement"`, the instance's address in `ohttp_final_repair_instance_disagreed`), one that does not answer leaves it unconfirmed, and the repair tries again every 5 minutes until every instance and the index agree (the instance named may be the correct one when the index follows the other chain: compare the indexed chain with the network before fixing or removing an instance). Before a batch changes anything, the generation it owes other processes is recorded and the record confirmed (nothing changes without it); a chain switch's records are written and confirmed before its reorg invalidates anything. A failed leader tick hands the lock over, which ends a walk and starts the settling again: a walk needs about 10 blocks without a failed leader tick to start. Processes clear their in-memory LRU after a batch started to change stored entries, or when the first clean walk after entries were kept on a store that takes no writes publishes a generation (`{chain}final_kept`) (a marker naming every pool, after more than seven filters were kept, is not released: every covering clean walk clears the LRUs until it expires, a day after the last kept batch) (and on their first successful read of the generation, counted when an earlier one failed). `0`: a final entry that does not chain is deleted and replaced by the next fetch, as before, and nothing is repaired. |
| `final_repair_min_backends` (`FINAL_REPAIR_MIN_BACKENDS`) | `2` | With `final_repair` on, the repair replaces or deletes no stored entry while the request path's lightwalletd pool has fewer distinct instances than this: every resolved `LWD_ENDPOINTS` address, deduplicated (one that failed recently included), counted per IP family and the larger count taken, so a dual-stack name is one; `LWD_ADDR` alone is one (`ohttp_final_repair_instances`). A batch with stale entries it could change ends `insufficient_backends` and keeps the request (entries on a store that takes no writes are counted `kept` as always); the request path still keeps the entry, serves lightwalletd's blocks and reports the height. Every resolved address of both IP families is asked on its own and must answer: one the gateway cannot reach leaves batches unconfirmed (named in `ohttp_final_repair_instance_unanswered`; the calls run on the repair's own permits, `final_repair_confirm_permits`, which the request load does not shed). With one backend there is nothing to corroborate its answers against; `1` trusts it, and `1` without resolved `LWD_ENDPOINTS` addresses trusts a single answer through `LWD_ADDR` plus the follower's own (a load-balanced `LWD_ADDR` needs `LWD_ENDPOINTS` for the per-instance check). **Each address `LWD_ENDPOINTS` resolves to must be a distinct lightwalletd instance** (no second name, port or proxy address of the same one): the gateway cannot tell them apart, since no lightwalletd answer identifies an instance (the `GetLightdInfo` fields are the same for every instance of one build and configuration). |
| `final_repair_audit_hours` (`FINAL_REPAIR_AUDIT_HOURS`) | `6` | With `final_repair` on, how often the chain follower's leader walks the whole repair depth (20000 below its indexed tip) with no request pending, under the same rules and per-tick bound as any walk (`trigger="audit"`); an audit that finishes writes `{chain}final_audit` for the period (one per period across all processes), any other end starts it again after the 5-minute cooldown, and one cut off by a reorg or a leader change on the next settled idle tick. It catches stale entries whose request was lost. `0`: off. |
| `final_repair_confirm_permits` (`FINAL_REPAIR_CONFIRM_PERMITS`) | `4` | With `final_repair` on, the repair's own lightwalletd permits for its calls to one instance (`1` to `64`): the request load neither takes nor sheds them, and they are not counted against `max_inflight_lwd`. It is also how many instances one confirmation chunk asks: with more resolved addresses, a batch's confirmation asks them in chunks of this size, one chunk per idle tick (each chunk within the 5 s confirmation deadline, the whole confirmation within 2 minutes), and changes nothing until every instance has answered the same blocks; one that answers other blocks in any chunk blocks the batch. |
| `final_repair_pinned_read_chunk` (`FINAL_REPAIR_PINNED_READ_CHUNK`) | `25` | With `final_repair` on and the pinned tier set, how many pinned entries one read of the repair asks for (`10` to `100`); a batch's entries are read in chunks of this size. With `redis_pinned_write_url` set, the write store is asked only for the SHA-1 of each entry, in one read per batch (a read-only Lua script, `EVAL` with `flags=no-writes`: Redis 7 or later) and the entries it holds are read from the pinned store (`redis_pinned_url`) under `redis_op_timeout_ms` (at most `final_repair_pinned_read_timeout_ms`), without a retry: an entry of the pinned store is compared only when it has the write store's digest, every other entry the write store holds (absent from the pinned store, different there, or in a chunk the pinned store did not answer, after which the rest of the batch is not asked there) is read from the write store, and stale entries are deleted on the write store, as before; nothing is written to the pinned store. A write store that refuses the script (or a `GET` in it), or closes the connection on it, has every entry read from it; one that does not answer it ends the batch `store_error`. |
| `final_repair_pinned_read_timeout_ms` (`FINAL_REPAIR_PINNED_READ_TIMEOUT_MS`) | `3000` | With `final_repair` on, the bound of each read of the write store, of a pinned store that is its own write store, and of the pinned store when the store pinned entries are written to is a read replica (the entries are then only counted) (`100` to `10000`); the whole pinned read of a batch is bounded by four of them. A read that gets no answer in time, or whose connection breaks, is asked once more, after a timeout on a new connection (a replacement already running is waited for, at most the same bound); one that fails again, or a batch over its whole bound, ends the walk `store_error`. Counted in `ohttp_redis_op_timeout_total`: `pinned_repair_read` (no answer, also after the retry, or the batch's bound passed), `pinned_repair_error` (the store answered an error), `pinned_repair_read_retry` (a read asked again), `pinned_repair_local_read` (a chunk the pinned store did not answer; its entries were read from the write store), `pinned_repair_digests_refused` (the write store refused the digest script or closed the connection on it; the entries were read from it). |
| `prefetch_tip` (`PREFETCH_TIP`) | `1` | On every new tip, the chain follower's leader fetches `GetLightdInfo` and `GetLatestTreeState` once and caches them under the tip, and writes the tip's `GetSubtreeRoots` end markers from the tip block's commitment tree sizes, so the first requests after a block are cache hits. `0` turns it off. |
| `prefetch_block_txs` (`PREFETCH_BLOCK_TXS`) | `0` | `1`: the leader also fetches every transaction of each new block with `GetTransaction` and caches it (validated like a Client's answer), so wallets syncing to the tip find recent transactions cached. Costs one upstream call per transaction. |
| `prefetch_block_txs_max` (`PREFETCH_BLOCK_TXS_MAX`) | `100` | With `PREFETCH_BLOCK_TXS=1`: blocks with more transactions than this are skipped. |
| `prefetch_tree_state` (`PREFETCH_TREE_STATE`) | `0` | `1`: the leader also fetches `GetTreeState` of each new tip height (and of tips it skipped, at most 10) and caches it as the validated answer of a Client's height-only request. Wallets ask for the tree state at the height they last synced to; those heights are not final yet, so the pinned tier never has them. Costs one upstream call per block. |
| `redis_pinned_url` (`REDIS_PINNED_URL`) | unset | Optional Redis (no eviction) for `GetTreeState` answers by height. Needs `PINNED_TREESTATE_RANGE`. Only heights deeper than 100 blocks below a fresh tip are looked up there (only those are written). May be a read replica: the gateway asks its `ROLE` at startup and then writes nothing to it (and asks again every 5 minutes, and after a `READONLY` answer). |
| `redis_pinned_write_url` (`REDIS_PINNED_WRITE_URL`) | unset | Where pinned entries are written instead of `REDIS_PINNED_URL`, for a `REDIS_PINNED_URL` that is a read replica: normally its primary, so that a height the replica misses is written once for every gateway reading a replica of it. Writes are off the request path; their timeout is at least 2 s. Unreachable at startup: entries are written to `REDIS_PINNED_URL` (nothing when that is a replica) while the gateway keeps trying to connect it in the background (backoff 1 s up to 60 s); once connected, its `ROLE` is asked and it is used without a restart. A store whose `ROLE` does not answer in time is not written to and asked again after 30 s. |
| `pinned_treestate_range` (`PINNED_TREESTATE_RANGE`) | unset | Inclusive height range for the pinned tier, `start-end` or `start-` (open end); `start` at least 1. Lookups use the whole range. The backfill workers and the sweep (`PINNED_BACKFILL_WORKERS`) fill it from the network's Sapling activation at the earliest (419200 for `NETWORK=mainnet`; 280000 for `testnet` and any other label): there is no tree state below it, so a range that starts lower costs nothing there, and one that ends below it is never backfilled. Sweep holes below that height, and below the range start after the range was raised, are dropped. |
| `pinned_backfill_workers` (`PINNED_BACKFILL_WORKERS`) | `0` | Background workers per process that fill the pinned range; `0`: write-through only. They share a cursor in the store; about every 10 minutes a sweep also checks the heights the cursor passed (from a shared mark on, one process per batch of 500) and fills any that are missing, such as a height whose claim was lost to a timeout (`ohttp_cache_requests_total{rpc="GetTreeState",result="pinned_sweep"}`); one it cannot fill is kept and retried by later sweeps (`result="pinned_sweep_failed"` per failed fill; dropped after 10 retries on which the upstream answered, `pinned_sweep_dropped`). Heights below the Sapling activation are skipped by the workers (the cursor moves past them in one step; a step the store refuses is logged at most once a minute and tried again before the next claim, the workers skipping those heights one by one meanwhile) and by the sweep; holes recorded there by an earlier version, and holes below the range start after the range was raised, are dropped without an upstream call, also as `pinned_sweep_dropped` (counted, with one log line of their number at most once a minute, once the store has removed them). When the store the entries go to changes during a fill, the fill is abandoned and counted: `pinned_backfill_superseded` for the height a worker had claimed, `pinned_sweep_superseded` for a sweep fill (within a second plus the bound of one claim command, four store timeouts and at least 2 s on a separate write store, of the change; its claim of the batch is then released by one more such command, checked by its token). An abandoned sweep fill (changed store, lost claim, fill timeout) does not cancel its upstream call in flight: the call runs to its end, its answer unused (`pinned_fetch_detached`); at most 3 sweep-started upstream calls per cache are alive at a time, awaited or abandoned; a sweep fill waits for one, within its fill timeout, only while all three are. While the store the entries go to does not take writes (a read replica, or no `ROLE` answer), the workers wait and the sweep skips its passes; they start once it does (a promoted replica, a write store that became reachable). All of them use the same store and choose again when it changes or a cursor command fails. |

## `zodl-ohttp-gateway backfill`

The `backfill` subcommand fills the permanent tier from lightwalletd and exits. It is the one
part of the gateway that still reads its configuration from the environment (no `--config`;
everything after `backfill` is ignored). It reads
`NETWORK`, `LWD_ADDR`, `LWD_TIMEOUT_SECS`, `MAX_INFLIGHT_LWD`, `PERMANENT_REDIS_URL` (required),
`PERMANENT_OP_TIMEOUT_MS`, `PERMANENT_MIN_HEIGHT` and the variables below (a malformed
`BACKFILL_*` number falls back to its default):

| Variable | Default | Meaning |
|---|---|---|
| `BACKFILL_START` | `PERMANENT_MIN_HEIGHT` | First height. |
| `BACKFILL_END` | tip - 100 | Last height; capped at tip - 100. |
| `BACKFILL_BATCH` | `500` | Heights per batch. |
| `BACKFILL_CONCURRENCY` | `2` | Batches in flight. |
| `BACKFILL_PAUSE_MS` | `200` | Pause after every run fetched and written. |
| `BACKFILL_POOL` | empty | Pool filter variant to fill; the empty filter is what wallets request. |

The run is resumable: present heights are skipped and a checkpoint is kept in the store.
