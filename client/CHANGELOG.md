# Changelog

[Keep a Changelog](https://keepachangelog.com).

## 4.0.1 - 2026-12-29

A patch release: the public API is unchanged. The exact pins of the hybrid suite move to the
newest release of each one's line; the wire format and every pinned vector are unchanged.

### Changed

- `base64` 0.23 (was 0.22), without its default feature `simd-unsafe` (only the scalar engine is
  used), so a build without the feature `client` takes `base64` 0.23.1 with the features `alloc`
  and `std`, as 0.22.1 had. The encodings the crate reads and writes (signed configurations,
  relay weights, the envelope in DNS TXT records) are unchanged; a new test pins what the strict
  and the lenient base64 policies accept. `client/dependency-graph.txt` (default and all
  features) is unchanged: `hyper-util` already brought `base64` 0.23.1 with its default features,
  and 0.22.1 stays there through `reqwest`.
- Development dependency `criterion` 0.8 (was 0.7) for the benchmarks; it adds `alloca`,
  `page_size` and, on Windows only, `winapi` to the lock file.
- Lock file only: `tokio` 1.55.1 (was 1.53.4), `mio` 1.2.6 (was 1.2.3) and, for Windows targets
  only, `windows-link` 0.101.0 (Rust 1.85; tokio 1.55 no longer uses `windows-sys` for its own
  Windows bindings). These are in the client's normal dependency graph (through `hyper`, `hyper-rustls`,
  `hyper-util`, `reqwest`, `tokio-rustls` and `tower`), so `client/dependency-graph.txt` is
  regenerated. tokio 1.55 needs Rust 1.85, below the crate's MSRV (1.89); the manifest is
  unchanged. The gateway's parking_lot 0.13 (a development dependency of the tests) adds
  `parking_lot` 0.13.0, `parking_lot_core` 0.10.0, `lock_api` 0.5.0 and `redox_syscall` 0.9.5
  next to the 0.12 line, which stays; they need Rust 1.95, so the client's tests in this
  repository (which build the gateway) need the pinned toolchain, as before. The published
  crate's tests do not build the gateway and still run on the MSRV.
- Lock file only, for the gateway's bhttp update (the gateway is a development dependency of
  the client's tests): `bhttp` 0.5.4 becomes 0.9.0, `thiserror` 1.0.69 and `thiserror-impl`
  1.0.69 are removed. None of this is in the client's normal or build dependency graph
  (`client/dependency-graph.txt` is unchanged). Two new tests encode requests under every profile
  and parse them with the gateway's stricter parser: requests shaped like the wallets' pass, and
  a raw non-ASCII path or a header value with white space at an end is refused.
- Lock file only, for the gateway's rand update (the gateway is a development dependency of
  the client's tests): `rand` 0.8.8 becomes 0.10.5, `chacha20` 0.10.2 is added, `rand_chacha`
  0.3.1 and `ppv-lite86` 0.2.21 are removed; in the tests' build `getrandom` 0.4.3 gains its
  `rand_core` 0.10 support and `rand_core` 0.6.4 no longer depends on `getrandom` 0.2.17. None of
  this is in the client's normal or build dependency graph (`client/dependency-graph.txt` is
  unchanged).
- The exact pins of the hybrid suite's construction crates move to the newest release of each
  one's line (docs/pq-pins.md, versions and checksums): `hpke` 0.15.3 (was 0.15.2), `ml-kem` 0.3.8
  (0.3.4), `module-lattice` 0.2.7 (0.2.4), `keccak` 0.2.3 (0.2.2), `crypto-bigint` 0.7.12
  (0.7.11), `hybrid-array` 0.4.16 (0.4.15), `ctutils` 0.4.9 (0.4.8), and `ml-dsa` 0.1.3 (0.1.2)
  for the version 2 relay weights object. `cpufeatures` (0.3.2, was 0.3.1) is now pinned exactly
  too (on the architectures it builds for), as it selects the code paths below. The bytes are
  unchanged: every pinned request, response and relay weights vector passes as before. What
  changes beneath them:
  - `ml-kem` rewrites its arithmetic on every target: the NTT and inverse NTT on the shared
    Montgomery kernels of `module-lattice`, compression and decompression, CBD and rejection
    sampling, the 12-bit decoding of keys, and the K-PKE key generation, encryption and
    decryption. On top of that, its NTT and inverse NTT run with NEON on little-endian AArch64
    (always) and, with its NTT-domain products, with AVX2 on x86 and x86-64 when the CPU has it.
    It samples the matrix and noise with parallel Keccak states (`keccak`'s `parallel` feature is
    now enabled). Its new cache of an encapsulation key's expanded matrix needs its `alloc`
    feature, which no build of this repository enables.
  - `ml-dsa` (the relay weights object's ML-DSA-87 verification) moves its NTT, inverse NTT,
    products, reduction and the division of its hint decomposition to the same kernels, on every
    target; on 32-bit targets their 32-bit products are computed from 16-bit halves.
  - `keccak` picks an AVX-512VL, AVX2 or portable backend at run time on x86-64, for every SHA3
    and SHAKE use (the combiner, seed expansion, ML-DSA).
  - `cpufeatures` 0.3.2 rewrites its CPU and OS feature detection, which also picks the AES,
    carry-less multiplication and SHA-2 backends of the classic suite: on Linux and Android an
    AArch64 feature now needs every capability bit it implies (Android also reads `ro.arch` and
    reports only NEON, CRC, AES and SHA-2 on Exynos 9810 devices); on Apple platforms the new
    `FEAT_*` sysctl keys are read next to the legacy ones and a failing query reads as absent
    instead of panicking; on x86 CPU errata are masked. It also has a build script: it runs
    `rustc --print target-features` for the `*-unknown-linux-gnu` triple of the target's
    architecture (no target standard library needed) and fails the build if that fails.
  - `ctutils` 0.4.9 changes the bound of `CtLookup`'s index to its new `CtIndex` trait, a
    source-breaking change that `ctutils` shipped in its own patch release. No crate of the client's graph uses it, but the exact pin
    puts 0.4.9 in every consumer's graph: a consumer's own crate that looks up with a custom index
    type needs `CtIndex` for it.
  - `hpke` 0.15.3 changes only code outside the client's suites (an explicit guard and a zero nonce
    size in the export-only AEAD, the SHAKE and TurboSHAKE one-stage KDFs, X-Wing key import).
  - `crypto-bigint`'s fix is in `BoxedMontyParams::new`, which the suite does not use; the
    constant-time hardening of `module-lattice` and `ml-dsa` (fixed-iteration multiplication,
    Montgomery instead of wide Barrett products) is aimed at 32-bit RISC-V and Cortex-M3.
  - `ml-kem` 0.3.8 and `keccak` 0.2.3 need Rust 1.89, the client's MSRV.

## 4.0.0

A breaking release: the RNG traits of the `*_with_rng` functions move to `rand_core` 0.10, the
release `hpke` 0.15 takes. The response direction (the chunked responses' key and nonce
derivation and AEAD) moves to the same releases of `aes-gcm`, `hkdf` and `sha2` as the HPKE suites
themselves, so one RustCrypto line remains in the crate's dependency graph. The wire format is
byte for byte as before: every pinned request and response vector passes unchanged.

### Breaking changes / migration

- **BREAKING:** `encapsulate_chunked_request_with_rng`, `encapsulate_chunked_request_for_with_rng`,
  `encapsulate_chunked_request_checked_with_rng` and `prepare_chunked_request_for_with_rng` take
  `R: rand_core::CryptoRng` of `rand_core` 0.10 (was `R: CryptoRng + RngCore` of `rand_core` 0.9).
  The crate re-exports that release as `zodl_ohttp_client::rand_core`. Migration:
  - a caller that passes the operating system's generator: `rand_core` 0.10 has no `OsRng`; pass
    `rand::rngs::SysRng` of `rand` 0.10 behind `rand_core::UnwrapErr`, or call the functions
    without `_with_rng`, which draw from the operating system themselves (and fail the sealing
    with `Error::Seal` when it fails);
  - a caller's own generator (a test's fixed bytes, a seeded generator) implements
    `rand_core::TryRng` with `type Error = core::convert::Infallible` (`try_next_u32`,
    `try_next_u64`, `try_fill_bytes`, each returning `Ok`) and the marker
    `rand_core::TryCryptoRng`; `rand_core` 0.10 then provides `Rng` (`next_u32`, `next_u64`,
    `fill_bytes`) and `CryptoRng` for it. `RngCore` remains in 0.10 only as a deprecated alias of
    `Rng`.
  Nothing else in the public API changes. The functions draw the same bytes, in the same order,
  as before.
- **For builds that configure the operating system's random source:** the crate's own draws now go
  through `getrandom` 0.4 (was 0.3, through `rand_core` 0.9). A build that selected a `getrandom`
  backend for 0.3 (the `getrandom_backend` cfg, a custom backend, `wasm_js` on
  wasm32-unknown-unknown) must select it for 0.4 as well (getrandom 0.4's documentation). The iOS
  and Android targets need nothing.

### Changed

- The response direction uses `aes-gcm` 0.11.1, `hkdf` 0.13.0 and `sha2` 0.11.3 (were 0.10.3,
  0.12.4, 0.10.9), the releases `hpke` already used; every SHA-256 of the crate (signed
  configurations, the version 2 envelope, relay weights, the rollback state's digest) uses
  `sha2` 0.11.3 too. A new test checks both suites' response key, nonce and chunks against values
  computed without these crates. The AES key schedule and the GHASH key of every response cipher
  are still wiped when it is dropped.
- The crate's own random draws (the `encapsulate_chunked_request*` and
  `prepare_chunked_request_for` functions without `_with_rng`, relay choice, trace ids) call
  `getrandom` 0.4 directly (was `rand_core` 0.9's `OsRng` over `getrandom` 0.3); what happens
  when the operating system's source fails is unchanged.
- Dependency graph (`client/dependency-graph.txt`, normal and build dependencies, all targets,
  default and all features): crates removed: `aead` 0.5.2, `aes` 0.8.4, `aes-gcm` 0.10.3,
  `block-buffer` 0.10.4, `cipher` 0.4.4, `cpufeatures` 0.2.17, `crypto-common` 0.1.7, `ctr` 0.9.2,
  `digest` 0.10.7, `generic-array` 0.14.7, `getrandom` 0.2.17 and 0.3.4, `ghash` 0.5.1, `hkdf`
  0.12.4, `hmac` 0.12.1, `inout` 0.1.4, `opaque-debug` 0.3.1, `polyval` 0.6.2, `r-efi` 5.3.0,
  `rand_core` 0.6.4 and 0.9.5, `sha2` 0.10.9, `universal-hash` 0.5.1, `version_check` 0.9.5,
  `wasip2` 1.0.4, `wit-bindgen` 0.57.1. Added: none (`getrandom` 0.4.3, before a build dependency
  only, is now also a normal one). `zeroize` no longer has its `aarch64` feature on (it was
  enabled through `aes` 0.8). The manifest no longer pins the 0.10 line (the `pin-*-0-*`
  entries and `aes-zeroize`, `ghash-zeroize`, `polyval-zeroize`, `aes-gcm-zeroize`).
- Lock file only, for the gateway's prost update (the gateway is a development dependency of
  the client's tests): `prost` and `prost-derive` 0.13.5 become 0.14.6. Neither is in the
  client's normal or build dependency graph (`client/dependency-graph.txt` is unchanged).
- Lock file only, for the gateway's redis update (the gateway is a development dependency of
  the client's tests). Crates removed: `core-foundation` 0.9.4, `futures` 0.3.34,
  `futures-executor` 0.3.34, `futures-io` 0.3.34, `openssl-probe` 0.1.6, `redis` 0.25.5,
  `rustls` 0.22.4, `rustls-native-certs` 0.7.3, `rustls-webpki` 0.102.8, `security-framework`
  2.11.1, `tokio-retry` 0.3.2, `tokio-rustls` 0.25.0, `webpki-roots` 0.26.11. Crates added:
  `arcstr` 1.2.0, `async-lock` 3.5.0, `backon` 1.7.1, `event-listener` 5.4.2,
  `event-listener-strategy` 0.5.4, `parking` 2.2.1, `redis` 1.8.6, `rustls-native-certs` 0.8.5,
  `xxhash-rust` 0.8.21. Edges moved: `futures-util` no longer depends on `futures-channel`,
  `futures-io` and `memchr`, nor `futures-channel` on `futures-sink` (features that only the
  removed `futures` enabled); the gateway now depends on `redis` 1.8.6 and `socket2` 0.6.5. No
  other edge moves. None of this is in the normal or build dependency graph of a target the
  wallets ship: `cargo tree -e no-dev --target <t>` of the client is the same before and after,
  edge for edge, for aarch64-apple-ios, aarch64-apple-ios-sim, x86_64-apple-ios,
  aarch64-linux-android, armv7-linux-androideabi, x86_64-linux-android and i686-linux-android,
  each with the default, all and no default features. The commands and their outputs are recorded with the change's review
  (regenerated on the final revision before it is merged).

## 3.0.0

A breaking release: the Ed25519 dependency moves to a new major version, signer and relay
weights keys that no honest key generation yields are refused (a new error path), and a
`Client`'s relay TLS is post-quantum hybrid only. Signing, signature verification and the wire
format are byte for byte as before.

### Breaking changes / migration

- **BREAKING:** `ed25519-dalek` 3 (was 2), with the traits crate `signature` 3 (was 2), so
  `curve25519-dalek` 4 is no longer in this crate's dependency tree, and the crate requires
  `curve25519-dalek` 5.1 or later (RUSTSEC-2026-0620). That does not remove a separate
  `curve25519-dalek` 4 that a wallet pulls in through other dependencies: check with
  `cargo tree -i curve25519-dalek@4`. The re-exported `VerifyingKey` (the signer of
  `open_signed_config` and `KeyConfigSource::Signed`, `OhttpConfig::signing_pubkey`,
  `OhttpConfig::relay_weights_key`) is now ed25519-dalek 3's type, and its `Verifier` impl is
  signature 3's. Code that passes a key built with its own ed25519-dalek 2 must build it with
  `zodl_ohttp_client::VerifyingKey` (or ed25519-dalek 3) instead; code that calls `verify` on it
  through signature 2's `Verifier` (or ed25519-dalek 2's re-export of it) must import signature
  3's (`ed25519_dalek::Verifier` of version 3). `from_bytes`, `to_bytes` and `as_bytes` are
  unchanged.
- **BREAKING:** a signer or relay weights key is refused when it is of small order, a
  non-canonical encoding of a point, or a point with a small-order component (outside the
  prime-order subgroup); honestly generated keys are never any of these, whatever generated them
  (this crate, another Ed25519 library, a KMS or an HSM: a public key is the base point times a
  scalar, so it is in the prime-order subgroup and encoded canonically). A deployment key that is
  refused now was not produced by Ed25519 key generation: replace it, and check a new key against
  the gateway before upgrading. Before, only a small-order key was refused, and only by
  `OhttpConfig::new`, `with_relay_weights_key` and `EnvelopeV2Keys::new`; the non-canonical and
  small-order-component checks are new there, and every check is new in `Client::new`,
  `open_signed_config` and `verify_signed_config_with`. Where: `OhttpConfig::new`
  (`ConfigError::Invalid`, field `signing_pubkey`), `OhttpConfig::with_relay_weights_key`
  (`RelayWeightsKeyError::Invalid`), `Client::new` with `KeyConfigSource::Signed` (`Error::Setup`,
  `what` = `key-configuration signer`), `open_signed_config` and `verify_signed_config_with` under
  every policy (`Error::KeyConfig`, before the envelope is read), and `EnvelopeV2Keys::new`
  (`Error::Setup`). The signature checks themselves (`SignatureCheck::Strict` = `verify_strict`,
  `SignatureCheck::Standard` = `verify`) are unchanged; the standard one relies on an honest key,
  which these checks now ensure.
- **BREAKING:** relay TLS is post-quantum hybrid only. Every connection of a `Client` (relays,
  key-configuration URLs) uses the client's own TLS configuration, handed to reqwest as is:
  TLS 1.3, the key exchange X25519MLKEM768 only, the web PKI root certificates, HTTP/1.1 only
  (ALPN `http/1.1`, also in a build where another crate turns on reqwest's `http2`). A relay or
  endpoint without X25519MLKEM768 is refused (`HttpErrorKind::Tls`). The rustls process default
  provider is neither read nor installed. The crate now builds the AWS-LC C library
  (`aws-lc-sys`, README "Building").
- **BREAKING, for builds that use rustls or reqwest themselves:** the feature `client` turns on
  rustls's `aws_lc_rs` provider and no longer reqwest's `rustls-tls` (ring's provider and the web
  PKI roots). Such a build may now need to install a process default or turn on reqwest features
  of its own, else it panics at run time: INTEGRATION.md §3 "TLS".

### Added

- Feature `unstable-relay-tls` (not covered by semantic versioning): `relay_tls_config`, the TLS
  configuration of a `Client`'s connections, for this repository's e2e client.

### Fixed

- Documentation only, no change in behaviour: the 2.7.0 note on `CarriedServers::choose` says
  that "when no confirmed server is usable the service's order decides among the rest". The
  choice is strictly ordered: the first usable server marked `true`, else the first usable
  unknown one, else the first usable one marked `false`, the service's order within each group.
  The module documentation of `AntiRollback` now also says what an envelope with an older
  validity start at an equal position can still change (the revocation floor and the signed
  floor, through rules 1 to 4); only the time floor and the position stay as they are.

## 2.7.0

No breaking change to the API (a minor release: new public items, and the behaviour changes
listed under "Changed"; the classic suite's wire format is byte for byte as before).

### Added

- Third-party host list: `CarriedHost::pq` and `CarriedServer::pq` (`Option<bool>`: the
  gateway's `pq` of the host, `None` when it publishes none or a non-boolean),
  `ThirdPartyHosts::pq` / `is_pq`, `ThirdPartyHosts::filter_servers_pq_first`,
  `CarriedServers::pq_first` and `CarriedServers::choose`: among the servers a service offers
  for one purpose, those marked `true` first, then unknown, then `false` (the service's order
  kept within each), and the first usable one in that order. A list without `pq` (an older
  gateway) reads as before: everything unknown, the service's order. `pq` is a preference, not a
  guarantee: it never makes a server usable or unusable, and when no confirmed server is usable
  the service's order decides among the rest. Compatibility: `CarriedHost` and `CarriedServer`
  were already `#[non_exhaustive]` before this release, so code outside the crate could neither
  build them nor destructure them without `..`; the new fields need no change there. Code that
  matches them with `..` and code that reads their existing fields is unaffected.
- The post-quantum hybrid suite: MLKEM1024-P384 (HPKE KEM `0x0051`, ML-KEM-1024 and P-384, the
  construction of draft-ietf-hpke-pq-04 with the combiner of draft-irtf-cfrg-concrete-hybrid-kems-03),
  HKDF-SHA384, AES-256-GCM. `Suite` names both suites; `Suite::PREFERENCE` is the order a client
  picks in (hybrid first), whatever the order of the gateway's list.
- `SuiteKeyConfig` (`X25519(KeyConfig)` or `MlKem1024P384(HybridKeyConfig)`) and
  `SuiteKeyConfig::select` / `select_with`: the strongest suite a key document offers, never one
  below a `PqFloor`. A document without a hybrid entry is read exactly as `KeyConfig::select_with`
  reads it (the first usable X25519 entry, nothing after it looked at). A document with one is read
  whole first (a hybrid entry beyond `max_configs` entries counts, and so does a truncated last entry
  that names the hybrid KEM: both refuse the document): a malformed entry anywhere refuses it, an
  entry of the hybrid KEM that is not exactly one 1665-byte key with HKDF-SHA384 and AES-256-GCM
  refuses it under every layout, and so does any invalid key of a suite this crate speaks (a hybrid key whose ML-KEM half is not canonical or whose P-384 point is compressed,
  off the curve or the identity; an X25519 key HPKE refuses), whichever entry would be chosen:
  never a fall back to another entry or suite. `to_bytes` / `from_bytes` (33 bytes classic,
  unchanged; `HYBRID_KEY_BYTES` hybrid).
- `encapsulate_chunked_request_for` / `_with_rng`: sealing under the configuration's suite; the
  response opener (`ChunkedResponseOpener::suite`) reads the suite's 32-byte response nonce
  (`max(Nn, Nk)`) and derives the AES-256-GCM key with HKDF-SHA384.
- `encode_request_for_suite` / `encode_bhttp_request_for_suite`: request padding per suite. The
  hybrid suite pads to the capacity of the same size class (the class less its longer encapsulated
  key, 1633 bytes, from the complete framing), so a hybrid request is as long on the wire as a
  classic one of the same class; a message between that capacity and the class goes one class up.
  `MAX_REQUEST_CONTENT_BYTES`: the largest message either suite accepts (the same in both).
- `PqFloor` (`none`, `pq1`) and `OhttpConfig::with_pq_floor` / `pq_floor`, `Client::with_pq_floor`
  / `pq_floor`: with `pq1` a key document without a hybrid configuration is a failed source (OHTTP
  unavailable, never classic). Default `none`. `Client::with_pq_floor` only raises the floor (the
  higher of the one it had and the new one) and drops a kept configuration below it; every
  configuration is checked against the floor before a request is sealed. The signed key document
  of the first envelope version lists the classic configuration only, so `pq1` fails closed
  against it until the gateway serves the next envelope version.
- Feature `unstable-anti-rollback` (off by default, not covered by semantic versioning):
  `AntiRollback`, the persistent anti-rollback state of a network (signing and key-set generation,
  revocation floor, signed post-quantum floor, relay weights position), with `RollbackStorage` (the
  application's durable compare-and-swap store) and, on Unix, `FileRollbackStorage`; fed by the
  version 2 envelope (below).
- The version 2 key-configuration envelope, under the same unstable feature (which now also
  brings in its crates, `slh-dsa` 0.2.0 and `signature` 3.0.0, pinned; without it the client does
  not depend on them): a binary document on its own path (`/ohttp-configs/signed/v2`; the version
  1 envelope and its path are unchanged) carrying the network, the signing, minimum signing and
  key-set generations, a policy version, the signed post-quantum floor, the validity and the
  gateway's full key list (the hybrid key included), signed with Ed25519 (domain
  `zodl-ohttp-envelope-v2`) and SLH-DSA-SHA2-256s (FIPS 205, pure, context
  `zodl-ohttp-envelope-v2`). `EnvelopeV2Keys` (the configured current and successor pairs,
  `ed25519:<generation>:<hex>` and `slh-dsa-sha2-256s:<generation>:<hex>`; any other algorithm
  refused). `EnvelopeV2Verifier` is the only way to accept one (`AcceptedEnvelopeV2`): the cheap
  checks first (layout, network, the pair of the declared signing generation only, key ids, the
  validity: 5 minutes of skew, at most a day, Ed25519, the anti-rollback verdict), then SLH-DSA,
  then the anti-rollback state, persisted before the configurations are handed out
  (`Error::Rollback` when it refuses). Its budget: at most 6 SLH-DSA verifications per 10 minutes
  (only envelopes that pass every cheaper check count). `Client::with_envelope_v2` (only the version 2 path, built by
  path segment, never a fall back to version 1) and `Client::accept_envelope_v2_from_dns` (the
  DNS parts through the same verifier); DNS parts: `envelope_v2_manifest_name`,
  `EnvelopeV2Manifest` (a manifest `pq.<name>` and at most 24 immutable parts of at most 3,900
  characters, every answer bounded before it is parsed, assembled only when every part of the
  named generation is there once and their SHA-256 matches). The version 1 DNS record must not be
  used by a client that reads version 2. Limits: 96 KiB per envelope, 16 KiB of key
  configurations; a relay weights object is refused under policy version 1.
- Version 2 envelope, policy version 2 (`ENVELOPE_V2_POLICY_VERSION_RELAY_WEIGHTS`): the
  envelope's `weights` field carries a version 2 relay weights object (at least one byte; policy
  version 1 still carries none, and any other policy version is refused), covered by the
  envelope's signatures. `AcceptedEnvelopeV2::policy_version` and `relay_weights_object` hand it
  out unread; `OhttpConfig::take_relay_weights_v2_from_envelope_v2` (and `_for`) takes it
  through the relay weights state exactly as `take_relay_weights_v2` does (both of its own
  signatures, network, relay list, validity now, rollback floor). An object refused there never
  refuses the envelope. `Client::with_envelope_v2` keeps a configuration with the post-quantum
  relay weights key and takes the object of every version 2 envelope it accepts (relays and the
  DNS parts); a source supplies the weights only with an object valid now, else the next sources
  are asked for it as for version 1 envelopes. Under the unstable features: a build of this crate
  from before policy version 2 refuses envelopes that carry an object.
- The anti-rollback state keeps a time floor (the largest accepted `not_before`, blob format 2):
  a timed candidate (`EnvelopeCandidate::at_time`) is refused when the clock reads more than
  `TIME_SKEW_SECS` before it (`RollbackError::ClockBehind`); an older validity start at an equal
  position is accepted and changes nothing. A format 1 blob is read (time floor 0) and written as
  format 2 at the next update; a stored blob that is no readable state (another format, damaged,
  truncated) is refused (`RollbackError::UnreadableState`) instead of being read as no state, until
  the application clears its storage. No format 1 blob was ever written by a released crate.
- The verifier runs the read-only anti-rollback verdict before charging an SLH-DSA verification,
  remembers only final refusals (layout, signatures, a refusal by the envelope's own fields and the
  compiled floors alone), never the ones that may change (time, budget, and every verdict of the
  stored state, which the application may reset), and checks only the time and the state again for the
  bytes it last accepted. `Client::new` and `Client::insecure_for_local_testing` refuse a version 2
  source.
- `prepare_chunked_request_for` / `_with_rng` and `PreparedChunkedRequest`: the request-independent
  part of `encapsulate_chunked_request_for` (the KEM's encapsulation, the HPKE key schedule and the
  response secret) done ahead of the request, for a pool of sender contexts the caller fills off the
  request path. `PreparedChunkedRequest::seal_for(config, floor, pin, request)` seals one request
  with AEAD alone, to the bytes the inline call gives from the same random draws, only for the
  configuration current at that moment (`is_for`: suite, key id and public key), a suite at or
  above the `PqFloor` and the suite the request's `SuitePin` holds, else `Error::KeyConfig` and
  nothing sealed; `seal_request_for` also encodes the request for the context's suite (its
  padding). `seal_unchecked` skips those checks (for a context sealed right after it was prepared).
  A context is single use (consumed by every sealing; neither `Clone` nor `Copy`, checked at
  compile time), `Send` and `Sync`, has a redacted `Debug` and zeroizes its secrets when dropped;
  `suite()`, `key_id()`, `age()` and `approx_bytes()` describe it. Its HPKE state is boxed, so a
  context is moved (into and out of a pool) by its pointer and no move leaves a copy of the key
  schedule behind. `encapsulate_chunked_request_for`
  and `encapsulate_chunked_request` are now a prepare followed by a seal, byte for byte as before.
  The crate keeps no pool: the caller drops its contexts when the key configuration changes, keeps
  them briefly, never persists them, never lets them cross a `fork` or a memory snapshot (two copies
  of a context would reuse a key and nonce), and seals inline with the checked sealing when it has
  none.
- `SuitePin`: the suite of one request across its attempts, for callers without `Client` (the
  sans-IO path): the first successful sealing pins it, a later attempt under another suite is
  refused; a sealing that fails (an unusable restored key, a failed random source, a request that
  cannot be encoded) pins nothing. `Client` uses the same checks.
  `encapsulate_chunked_request_checked` / `_with_rng` and `encapsulate_request_checked`: the inline
  sealing with the floor (checked for any configuration, one restored with
  `SuiteKeyConfig::from_bytes` too) and the pin, the fallback of an empty pool.
- A sealing draws at most 4096 bytes from its random source: the hybrid suite's ephemeral P-384
  scalar is drawn by rejection sampling, and a source that only gives rejected values (one that
  fails into zeros) now ends the sealing with `Error::Seal` instead of drawing forever.
- The AES-GCM state inside HPKE sender contexts (AES key schedule, GHASH key) is zeroized on drop
  (the `zeroize` feature of hpke's `aes-gcm`), and so is the AES key schedule of the response
  ciphers (the `zeroize` features of `aes-gcm` 0.10, `aes`, `ghash` and `polyval`; their GHASH key
  only on polyval 0.6's software backend, whose hardware backends do not wipe it).
- `hpke` (`=0.15.2`) and every crate beneath it that computes the hybrid suite (ML-KEM-1024, P-384,
  SHA3 and SHAKE, HKDF-SHA384, AES-256-GCM and their arithmetic and constant-time crates), and the
  crates of the response direction (`aes-gcm` 0.10, `hkdf` 0.12, `sha2` 0.10 and those beneath
  them; the table of `docs/pq-pins.md` in the repository) are pinned exactly: a consumer of the
  crate resolves the reviewed versions.
- `tests/vectors/hpke-pq-mlkem1024-p384.json`: the known-answer vectors the hybrid suite is tested
  against.
- Feature `unstable-relay-weights-v2` (off by default, not covered by semantic versioning; it
  enables `unstable-anti-rollback`): version 2 relay weights objects, signed with Ed25519 and
  ML-DSA-87 (`ml-dsa` `=0.1.2`, pinned), with a per-relay exclusion mark (`docs/relay-weights.md`,
  "Version 2"). `OhttpConfig::with_relay_weights_pq_key(generation, hex)` (after
  `with_relay_weights_key`) / `relay_weights_pq_key` (`RelayWeightsPqKey`);
  `load_relay_weights_v2` (`RelayWeightsStorage`, `FileRelayWeightsStorage` (one writer, mode
  0600), `VolatileRelayWeightsStorage`, `RelayWeightsV2Loaded`), `reset_relay_weights_v2`;
  `take_relay_weights_v2` / `_for` / `_from_envelope` (the envelope field `relay_weights_v2`),
  `seed_relay_weights_v2` / `_for` (an object shipped with the application),
  `RelayWeightsV2Refused`; `excluded_relays` / `_at`, `relay_permitted`, `relay_policy_epoch`,
  `signed_config_sources` (`SignedConfigSource`), `source_permitted`; `RelayWeightsV2Event`,
  `set_relay_weights_v2_observer`, `relay_weights_v2_counters`; `relay_set_v2` (`None` for a
  list it cannot encode), `Error::NoRelay` and the format's constants. With a post-quantum key
  configured a version 1 block is never taken; an exclusion is in force only while a valid object
  carries it; objects from an envelope must be valid now; the rollback floor is stored and an
  older object is refused across restarts; storage failures and unusable records are reported and
  ignored, never a lockout. The gateway serves the object only in the version 2 envelope
  (policy version 2, above), never in the version 1 envelope.
- `RelayWeights::excluded` and `RelayWeights::key_generation` (all `false` and 0 for a version 1
  block).
- An excluded relay gets no new request: the choice (`choose_relay`, `choose_relay_where`, the
  networks' choices and `Client`) never draws it, never hands a request over to it and never takes
  it as the last resort; `Client` checks the policy again right before each connection (a choice
  made earlier, a retry, a move, each envelope source; best effort, not atomic) and fetches no
  envelope through it. A key fetch returns the keys from the first source that gives them, the
  first source drawn at random among the relays above 0. With
  every relay that is not excluded held out, one of them is still used (a hold is advice, as
  before); with every one paused or unusable to the caller, the request fails, never going to an
  excluded relay. A relay of weight 0 that is not excluded is unchanged: never drawn, still taken
  over to. Only a version 2 object excludes, so without the feature nothing changes.

### Changed

- A hybrid (MLKEM1024-P384) key is no longer sealed to when it is selected under
  `KeySelection::LIBRARY` (`validate_key`, also behind `SuiteKeyConfig::select` and the version 2
  envelope's acceptance): one sealing's cost less on every key document taken. Selection still
  checks it by its encoding under every preset (the FIPS 203 modulus check of the ML-KEM half,
  the P-384 point uncompressed, on the curve and not the identity), which is its complete
  validation: the encapsulation cannot fail for a key that passes it. Its first encapsulation is
  the first sealing's (the first context a pool prepares, or the first inline sealing). Every
  hybrid sealing parses the key through the same checks before anything is drawn or sealed. With
  the operating system's random source failing, selecting a document of a hybrid key alone under
  `KeySelection::LIBRARY` now succeeds (it was refused with `Error::KeyConfig`); the failure is the
  first sealing's `Error::Seal`.
- **Behaviour change for callers that match on the error class:** sealing to a restored hybrid
  configuration (`SuiteKeyConfig::from_bytes`) whose key those checks refuse now fails with the
  `Error::KeyConfig` selection gives ("the gateway's key is not usable for its suite"), on every
  sealing, inline and prepared; it was `Error::Seal`. From `prepare_chunked_request_for` an
  `Error::KeyConfig` only ever means such a key: drop the configuration. A failed random source
  is still `Error::Seal`. `Client` drops a configuration a sealing refuses this way, so the next
  request fetches it again. The classic suite is unchanged: its key is still sealed to at
  selection under `validate_key`, and a refused restored classic key is still `Error::Seal`.
- **Breaking for configurations with the post-quantum relay weights key (feature
  `unstable-relay-weights-v2`):** `Client::for_network` and `OhttpConfig::signed_config_sources`
  refuse (`Error::Setup`, "relay list") a list of two relays or more that all give one and the
  same envelope URL under the URL rule (two relays on one host under `RelayHostRoot`, say), which
  were accepted before: excluding any of them would leave no envelope source. Give at least one
  relay an envelope URL of its own (another host, or a rule that keeps the path). Lists where only
  some relays share a URL are accepted, and configurations without the key are unchanged.
- `choose_relay_where` / `choose_relay_for_where` give `None` when every eligible relay is paused
  by a `Retry-After` (they returned a paused relay for the caller to fail on): with a criterion a
  pause is final, a hold stays advice. `choose_relay` and `Client` are unchanged.

- `Client` seals to the hybrid configuration when the key document offers one, and refuses a
  message above `MAX_REQUEST_CONTENT_BYTES` before encoding it (an outer 413, as before for a
  sealed request over 10 MiB): in the classic suite that is at most 1633 bytes less than before,
  at the 10 MiB edge. A retry within one call (after a freshness refusal, or on another relay) is
  sealed under the suite of the call's first attempt, or not sent (`Error::KeyConfig`).
- A response chunk counter is capped (`GATEWAY_MAX_SEALED_RESPONSE_BYTES` / 18 + 1 chunks): a
  longer response fails with `Error::BhttpFormat`, far above any response the gateway sends.

- hpke 0.15 (was 0.13), with no change on the wire: the same suite, key schedule, chunked framing,
  padding and response keys. hpke 0.15 clamps an X25519 private key when it parses it; the public
  key and the shared secret are the same. The public API is unchanged
  (`encapsulate_chunked_request_with_rng` keeps its rand_core 0.9 bounds).
- Minimum supported Rust version 1.89 (was 1.88), for the AES crate hpke 0.15 brings.

## 2.6.0

No breaking change (a minor release: new public items, and two behaviour changes below).

### Added

- `ConfigError::RelayWeightsKeyShared { network }` and `ConfigError::field_name()`.
- `docs/relay-url-vectors.json`: relay URL canonical forms, refusals and relay list fingerprints
  (`set`), for implementations outside this crate. Three more negative cases in
  `docs/relay-weights-test-vector.json` (a weight `7e1`, a weight `100.0`, a field repeated under an
  escaped name).

### Changed

- `OhttpNetworks::new` refuses a relay weights key that is the other network's weights or signing
  key with `ConfigError::RelayWeightsKeyShared`, naming `relay_weights_pubkey` (2.5.0 returned
  `SharedAcrossNetworks { field: SigningPubkey }`). `ConfigError::field()` still gives
  `ConfigField::SigningPubkey` for it, the closest field; `field_name()` names it exactly. With
  both networks' keys crossed, the error names mainnet.
- `Client::for_network` takes the relay weights block of the envelopes it fetches also for a
  network of a single relay (its diagnostics, `OhttpConfig::relay_weights`, now show the block;
  with one relay there is no choice to weigh).

## 2.5.0

No breaking change (a minor release: new public items). Without a relay weights key nothing
changes.

### Added

- Relay weights: the shares of a network's relays from a separately signed block, `relay_weights`,
  that the gateway's signed key-configuration envelope may carry (`docs/relay-weights.md`). The
  block names no relay: `n`, the fingerprint `set` of the configured list and one integer weight
  per position, adding up to 100. Its Ed25519 signature (RFC 8032) covers a message of its own
  (domain `zodl-ohttp-relay-weights-v1`, network, `seq`, validity, `n`, `set`, weights), under a
  key of its own; the envelope's signature does not cover it.
  - `OhttpConfig::with_relay_weights_key(hex)` (an empty value: none; refused if it is the
    key-configuration signing key, `RelayWeightsKeyError`), `relay_weights_key()`,
    `relay_set()`, and `relay_weights()` / `relay_weights_at(now)`: `RelayWeightsStatus::AppDefaults`
    or `RelayWeightsStatus::Block(RelayWeights)` (`id()`, the block id for a diagnostics screen;
    `seq()`, `not_before()`, `not_after()`, `weights()`, `valid_at(now)`).
  - `relay_set(urls)` and the constants `RELAY_WEIGHTS_DOMAIN`,
    `RELAY_WEIGHTS_FIELD`, `RELAY_WEIGHTS_TOTAL`, `MAX_RELAY_WEIGHTS_BLOCK_BYTES`,
    `MAX_RELAY_WEIGHTS_VALIDITY_SECS`.
  - `docs/relay-weights-test-vector.json`: key, relay list, set, signed message, signature,
    block and block id.

### Changed

- `verify_signed_config` (and the envelopes `Client::for_network` fetches) also check the block
  when the network's configuration has a relay weights key, under the envelope's signature
  check. A valid block is held in memory (nothing is persisted) and applies, from then on and
  at every choice, while it is valid: `choose_relay`, `choose_relay_where`,
  `choose_relay_for(_where)` and `Client` draw by its weights; the failover order follows them,
  and a relay of weight 0 is never drawn, only taken over to while the others are out. Probes,
  holds and failover are unchanged, and no choice leaves the configured list.
- A block is ignored (the block held, if any, stays in force; otherwise equal shares) when:
  no key is configured (the block is not read); it is over 4096 bytes, not a JSON object of exactly its ten fields (each once), or a
  field has another type (weights must be JSON integers); `v` is not 1; it names the other
  network; `n` or the number of weights is not the number of relays; `set` is not the list's
  fingerprint; a weight is over 100 or the weights do not add up to 100; it is valid for more
  than 30 days, or not now (60 s of skew on each end); `seq` is more than 60 s ahead of the
  clock; the signature does not verify; or `seq` is lower than that of the block held, or equal
  to it with another block id. An ignored block never makes the envelope fail, and neither it nor
  an envelope without a block drops the block held. An expired block stops applying at once,
  without a new fetch.
- `Client`: with a relay weights key, the key configuration is fetched before the first relay
  choice (so that the block it carries applies to that choice), and while a block is held the
  envelope is fetched through the relays of weight 0 last.
- `OhttpNetworks::new` refuses a relay weights key that is the other network's weights or signing
  key (`ConfigError::SharedAcrossNetworks` of `ConfigField::SigningPubkey`). A process holds the
  blocks of at most 16 keys and relay lists; a block for another one is then ignored (nothing held
  is ever forgotten, so no older block can come back).

## 2.4.0

No breaking change (a minor release: new public items).

### Added

- `RelayProbe`: which probe a relay choice let through after the relay's hold, if any. An
  opaque value (a counter, no URL, no time; `to_raw` / `from_raw` for a foreign-function
  interface) the caller keeps with the request and passes back with its report, so that only
  the report of the relay's current probe ends that probe. A request chosen as a probe but sent
  late, after a newer probe replaced it, reports for a probe no longer current: its report
  never ends the newer probe (its answer changes nothing, its success only makes older failures
  older news, its failure counts as any failure, so that a relay whose probes hang past the
  window is still held). `RelayProbe::NONE` for a request that was no probe. `choose_relay` /
  `choose_relay_for` return none: their reports count as in 2.3.0; prefer the `_where` forms.
- `OhttpConfig::choose_relay_where(eligible)` / `OhttpNetworks::choose_relay_for_where(host,
  eligible)`: the relay choice with the caller's own criterion, returning the relay and its
  `RelayProbe`. A relay for which `eligible` is false (a pause the caller keeps per transport,
  for example) is passed over as if paused, never let through as the probe after its hold
  (a choice the caller cannot use spends no probe), and never returned. `eligible` is asked
  once per relay and choice. `None` when no eligible relay can take the request (none is
  eligible, or every eligible one has its probe out); an eligible relay paused by
  `Retry-After` may still be returned, as by `choose_relay`.
- `RelaySelector::note_failure_of_probe(relay_url, sent_at, probe)` /
  `note_success_of_probe(relay_url, sent_at, probe)`: `note_failure_of` / `note_success_of`
  for a request with the `RelayProbe` of its choice. With `RelayProbe::NONE`, exactly the
  forms without it.
- `relay_status_answered(status)` and `RelaySelector::note_answered_of(relay_url, probe)`: an
  outer refusal about the request itself (`400`, `409`, `413`, `415`, `422`, `426`) shows the
  relay answered but not that it delivered; reported this way it ends the relay's current
  probe after a hold, neither a success nor a failure, so the next request probes again instead
  of the relay staying at one request per `RELAY_PROBE_WINDOW`.

### Changed

- `Client` keeps the `RelayProbe` of each choice and reports with it. When every relay of
  a list has its probe out at once, a request still goes, to the relay drawn, as no probe;
  its success ends that relay's hold and the probe with it (the one case where a request that
  is no probe goes during a probe; the `_where` choices return `None` instead). A relay whose
  probe is out is no longer released by another relay's success in a shared outage: its own
  probe's report decides. `Client` also reports those refusals through a relay of a list
  with `note_answered_of`. The request itself is still
  refused and never resent.

## 2.3.0

No breaking change (a minor release: new public items).

### Added

- `Client::for_network_with_connect_timeout` and `DEFAULT_LIST_CONNECT_TIMEOUT` (10 s): the
  bound on connecting to a relay of a list can be set for links slower than a slow mobile one
  (zero is refused, over a year is a year).
- `RELAY_PROBE_WINDOW`, `MASKED_FAILURES_TO_HOLD`, `MASKED_FAILURE_WINDOW` (see Changed).

### Changed

- After a relay's hold ends, one request at a time goes to it as a probe; the others keep
  going to the other relays until the probe reports (or `RELAY_PROBE_WINDOW`, 30 s, passes),
  instead of every request that draws it at once. The fallback that ignores holds (every relay
  out) leaves a relay with a probe out alone too (a paused relay is chosen instead: the request
  then fails locally, nothing posted); a probe outlives the memory of its hold. Each `choose_relay()` call may make its
  request the probe: call it only for a request that will be sent.
- A relay that answers some requests and hangs others is held: a failure set aside because a
  request sent later through it succeeded counts after all once `MASKED_FAILURES_TO_HOLD` (3)
  such failures fall within a rolling `MASKED_FAILURE_WINDOW` (5 min). Any failure reported to
  the selector counts (a caller's whole-body deadline is never reported); a hold only moves
  load.

### Tests

- An HTTP/2 relay that refuses a stream (`REFUSED_STREAM`) after reading the request: the
  request is not sent again by the HTTP stack.
- The key-configuration cache under concurrent fetches and a refusal: a slower fetch neither
  replaces a newer configuration nor brings back a dropped one.

## 2.2.0

Every configuration value accepted by 2.1.0 means what it did: a value is read as a relay list
only where a `,` is followed by `https://`, which no valid 2.1.0 relay URL contains (its path
would have an empty segment). Two behaviour changes apply to every client, single relay
included, both for safety (see Changed): no request is sent again after an outer `400`/`422`,
and errors no longer quote the relay's text.

### Added

- Several relays in front of one gateway. `OhttpConfigParams::relay_url` may list relay URLs
  separated by `,` (each entry after the first starting `https://`): each under the relay URL
  rules, at most 8 (`MAX_RELAYS`), no relay twice. Every relay of a list gets an equal share of
  the requests. The mainnet/testnet and gateway-host rules apply to every relay of a list. The
  order is significant: the first relay is the stable one and the envelope source, relays fail
  over in list order, and `relays()` keeps it.
  - `OhttpConfig::relay_url()` / `OhttpNetworks::relay_for(host)`: the first relay listed,
    always the same, the one the signed key configuration is fetched through. An integration
    that only bumps the crate keeps posting there.
  - `OhttpConfig::choose_relay()` / `OhttpNetworks::choose_relay_for(host)`: the relay for the
    next request, a fresh random choice on every call, each relay an equal share (operating
    system RNG, with a non-cryptographic fallback should it fail; nothing derived from the wallet, no choice kept or stored), passed on down the
    failover order while the relay drawn is held out or paused. With one relay, that relay.
  - `OhttpConfig::relays()`: `Relay { url() }` in configuration order.
  - `RelaySelector::global()`: `note_failure(relay_url)` holds a relay out of the choice for
    60 s (`RELAY_FAILOVER_HOLD`), doubling while it keeps failing on requests sent after each
    hold ended, up to 16 min (`MAX_RELAY_FAILOVER_HOLD`), where its list has another relay; a
    running `RelayBackoff` pause also takes a relay out. Failures of several relays at once
    (device offline, gateway down) are not doubled, and a success through a relay that failed
    lately itself releases the holds of the others that failed meanwhile. `note_success(relay_url)` ends the hold.
    `note_failure_of` / `note_success_of(relay_url, sent_at)` take the instant the request was
    sent: a late report neither ends nor lengthens a hold that began after it. URLs are compared
    canonically; at most 64 relays are held (`MAX_HELD_RELAYS`). Failover order: the others in
    list order (while a relay is out its share goes to the next in that order); with every
    relay out, a held relay before a paused one, else the relay drawn. Its `Debug` output shows a count only.
  - `relay_status_fails_over(status)`: the outer statuses that hold a relay out (`429`, `5xx`,
    `3xx`, `401`, `403`, `404`, `405`, `407`, `421`).
  - `Client::for_network` with a list: each request goes to `choose_relay()`'s relay; the
    outcome is reported (success once the answer is complete; failure on a transport failure, a
    failing status, a success without a sealed answer, a body that breaks off or ends short; a
    timeout only when the attempt had 5 s or more). A request moves to another relay once when
    nothing was sent: its relay is paused, or the connection or TLS handshake failed
    (`reqwest::Error::is_connect`; connecting is bounded by 10 s). Any outer error status and any
    failure after connecting is returned: the request is never sent again. The envelope is
    fetched through the first relay (half the timeout, at least 3 s and at most 10 s, while
    there are others), then the others in list order, each an equal part of what is left; a
    fetch failure does not hold a relay out.

### Changed

- `Client` no longer sends a request again after an outer `400`/`422`: it drops the kept key
  configuration (the next request fetches it afresh) and returns `Error::Refused`. An outer
  status, which anything between the client and the gateway can write, does not prove that the
  request did not run, and a `WRITE` must not run twice. After a key rotation the requests
  already sealed to the old configuration may be refused; the next ones fetch it afresh. `OuterOutcome::RefetchKeyConfig` documents the same rule for sans-IO
  callers.
- `reqwest` 0.12.28 or later (for `reqwest::retry`, used to turn the stack's retries off).
- `Client` turns off the HTTP stack's own retries (reqwest's default resends a request after
  an HTTP/2 refusal such as `REFUSED_STREAM`): whether a request may be sent twice is decided
  by the client alone.
- `OuterOutcome::Refused::detail` shows the size of the refusal's body (`<N bytes>`, empty for
  none), never its text.
- `Error::MediaType` and `OuterOutcome::WrongMediaType` show only the media type of the
  relay's `Content-Type`: a registered top-level type and a common subtype (else `*`, as in
  `text/*`), lower case, parameters dropped, or the new constant `NOT_A_MEDIA_TYPE`; never free
  text of the relay's, which could carry a URL or a host into a log line.

- `INTEGRATION.md` section 4: a request may be sent again only when nothing was sent (a
  failure while connecting); after any later
  failure a `WRITE` is not sent again (the old text called every transport error before an
  answer "just another iteration").

## 2.1.0

No breaking change. `Error` (non-exhaustive) gains the variant `NoHostList`.

### Added

- The third-party host list of a gateway (`gateway/README.md`, "Third-party host list: wallet
  integration"), so that every wallet uses one implementation of it instead of a compiled copy
  of the gateway's hosts. No new dependency; nothing starts a task or a timer.
  - `third_party_hosts_request(gateway_host, revision)` builds the inner request
    (`GET /ohttp-gateway/v1/third-party-hosts`, `if-none-match` for a held revision) and
    `read_third_party_hosts(&Response)` reads the answer: `HostListAnswer::List(HostList)`
    (`revision`, `scope`, `max_age_secs`, `hosts` of `CarriedHost { host, routes }`),
    `HostListAnswer::NotModified`, or `NoHostList` (`Status(n)`, `TooLarge`, `Malformed`,
    `Version`, `UnexpectedNotModified`). Unknown fields are ignored, any `version` other than 1
    is no list, a body over 256 KiB (`MAX_THIRD_PARTY_HOSTS_BYTES`) is refused, an entry of
    `hosts` that is not well-formed or whose `host` is no `host[:port]` is left out.
  - `ThirdPartyHosts::new(bootstrap)` holds the compiled list and the list last fetched.
    `is_carried(host)` / `carried_authority(host)` compare `host[:port]` whole and
    case-insensitively (no suffix matching, no other equivalence: `name:443` is not `name`):
    the bootstrap list before a fetch, exactly the list while its scope is `all`, the list plus
    the bootstrap list while it is `dynamic` or unknown. `filter_servers(urls)` keeps the
    `https` server URLs the gateway carries, each with the `:authority` to send
    (`CarriedServer { url, authority }`), and says whether any is left (`CarriedServers::any`),
    so a caller drops servers the gateway does not carry instead of failing; nothing suggests a
    direct connection. A server URL must be plain: `https://`, no userinfo, whitespace or
    backslash, the host written as it is sent.
  - Refreshing, sans-IO: `begin_refresh()` returns a `HostListRefresh` when one is due (no list
    yet, the list older than `max_age_secs` clamped to 30 s..24 h, or asked for) and none is
    running (`is_refreshing()`); `finish_refresh(refresh, Some(&response) | None)` or
    `fail_refresh(refresh, reason)` ends it (`RefreshOutcome`). A failure keeps what is held
    and starts a backoff (30 s, doubling to 5 min); a refresh that was asked for is tried
    again after it. `report_unknown_authority(host)` (after `is_unknown_authority(&response)`,
    an inner `403 unknown authority`, for a listed host) asks for a refresh at most once per
    30 s; `refresh_before_refusing()` says whether one is worth it before a host is refused
    (no list yet, or one older than 5 s). Every one of these has an `_at(.., now)` form. A
    refresh is finished only at the holder that began it and within 5 minutes of its
    beginning; otherwise it changes nothing (`RefreshOutcome::Superseded`).
  - With the feature `client`: `Client::third_party_hosts(gateway_host, revision, timeout)` and
    `ThirdPartyHosts::refresh(&client, gateway_host, timeout)`; both stop reading the answer at
    256 KiB. `refresh` limits its exchange to four minutes, gives it up when its future is
    dropped, and returns `RefreshOutcome::Running` when another refresh is in flight (a host
    refused at that moment may be in the list that refresh brings).
  - The new public structs and `HostListAnswer` are `#[non_exhaustive]`.
- `Error::NoHostList(NoHostList)`: the gateway's answer to a host list request is no list.
  Like every error of the library it shows a status or a fixed text only.

### Documentation

- `INTEGRATION.md`: section 5, "The gateway's third-party hosts".

## 2.0.2

No API or wire-format change.

### Fixed

- `OhttpConfig::new` and `OhttpNetworks::new` read the IPv4 address an IPv6 relay host names,
  besides the IPv4-mapped form (`::ffff:a.b.c.d`) already compared: an IPv4-compatible address
  (`[::192.0.2.1]`, a deprecated form, read as one only when the high 16 bits of the IPv4
  address are not zero) and one under the NAT64 well-known prefix (`[64:ff9b::c000:201]`)
  count as on the gateway host of that IPv4 address (in any of its numeric spellings), so such
  a relay URL is now refused (`ConfigError::Invalid`, field `relay_url`, rule `must not be on
  a gateway host`). `::`, `::1` to `::ffff`, the IPv4-translated form (`::ffff:0:a.b.c.d`),
  other prefixes (6to4, Teredo, a network-specific NAT64 prefix) and a gateway host that is a
  name are not affected. The relay URL keeps its IPv6 form (`relay_url()` is unchanged).
- `OhttpNetworks::new` tells relays apart the same way: a relay on such an IPv6 literal is the
  relay on the IPv4 address it embeds (`https://192.0.2.1/relay` and
  `https://[64:ff9b::c000:201]/relay` are one relay), so mainnet and testnet relays that differ
  only in this spelling are now `SharedAcrossNetworks` for `relay_url`.
- A configuration that passed only because of such a literal is now refused.

## 2.0.1

No API or wire-format change.

### Fixed

- `OhttpConfig::new` and `OhttpNetworks::new` compare a gateway host with relay hosts (and the
  two gateway hosts with each other) as the URL parser reads it: a gateway host written as a
  numeric IPv4 alias (`0xc0000201`, `0300.0.2.1`, `3221225985`, `192.0.513`) is the address it
  names, so a relay URL on that address is now refused (`ConfigError::Invalid`, field
  `relay_url`), as a relay on the gateway's dotted-decimal address already was, and two such
  spellings of one gateway host are `SharedAcrossNetworks`. A configuration that passed only
  because of the alias is now refused.
- The `Debug` of `KeyConfigSource` shows the variant and the network only (`url` and `signer`
  are `<set>`), and that of `RelayBackoff` the number of relays in the table only, instead of
  URLs, keys and pauses. Formatting a `RelayBackoff` never waits for its table: while the table
  is in use it shows `relays: <locked>`.

### Documentation

- `INTEGRATION.md`: what is log-safe is the output of the errors the library produces (a caller
  can build an `Error` with any text); `Error::Setup` lists `TLS backend` among its `what`
  values; the request-padding fingerprint ("no other lightwalletd call comes near 16 KiB") holds
  for typical traffic only (`docs/architecture.md`).
- `Cargo.toml` no longer sets `homepage` to the repository URL (cargo warns that it is
  redundant).

## 2.0.0

A breaking release: the client refuses configurations and sources that let the relay read
requests or tell clients apart. The migration list comes first; the sections after it describe
each change.

### Breaking changes / migration

- `Client::new(relay_url, keys)` returns `Result<Client, Error>` and refuses (new
  `Error::Setup { what, rule }`) a relay URL that breaks the relay URL syntax rules of
  `OhttpConfig::new` (below; not the gateway-host rule, which needs the gateway host and is
  applied only by `OhttpConfig::new`, and so through `Client::for_network`), an envelope URL that is not `https://` with a host (an empty authority, `https:///host/`,
  included), with userinfo (an empty one, `https://@host/`, included), a backslash, whitespace
  or a control character (the URL parser would drop a tab, CR or LF and read another URL), and
  the unsigned source; a TLS backend that cannot be initialized is `Error::Setup` too (no
  constructor panics, which matters across an FFI boundary). Add `?`. A wallet builds its client
  with the new `Client::for_network(&networks, network, url_rule)` instead.
- `KeyConfigSource::Plain` and `Client::insecure_for_local_testing` (no checks, `http://`
  allowed, returns `Result`) exist only with the new cargo feature `insecure-plain-key-config`;
  `Client::new` refuses `Plain`. `KeyConfigSource` is `#[non_exhaustive]`. Code that used the
  unsigned source in production must switch to `KeyConfigSource::Signed` (or
  `Client::for_network`); tests enable the feature.
- `KeyConfigSource::Signed { network }` is a `Network`, not a `String`.
- `Client` speaks `https://` only on the wire: a relay post or key fetch to any other scheme fails
  before anything is sent, so no redirect or bypass can reach a plain-HTTP server.
- **Wire change at the relay:** every `OuterHeaders` preset is now the same (`ANDROID`, `IOS`
  and `SLIPSTREAM` are `LIBRARY`), so the headers no longer tell the relay which client sent a
  request. The exact lists and what changes per preset are under "Changed".
- `OuterHeaders` has a new field `accept_language: Option<&'static str>` and
  `key_fetch_accept` is a `bool` (the `Accept` value follows from the endpoint); code that
  builds an `OuterHeaders` literal must set them. Use the presets.
- `OuterHeaders::key_fetch` is the fetch of the signed envelope; the new `key_fetch_signed` is
  the same and `key_fetch_plain` is the fetch of the unsigned `/ohttp-configs` document.
- `OhttpConfig::new` refuses a relay on the gateway host (`ConfigError::Invalid`, field
  `relay_url`): it would hand the gateway the client's address; a security fix, so there is no
  opt-out. `Client::new` does not know the gateway host and cannot apply this rule.
- `OhttpConfig::new` refuses more relay URL syntax (`ConfigError::Invalid`, field `relay_url`),
  and `Client::new` applies the same syntax rules to its relay URL: non-ASCII text (write a host
  in its `xn--` form), and hosts the URL standard does not read (`[:]` passed the old character
  check); and, checked on the path as written, before dot segments are resolved: an encoded `/`
  or `\` (`%2F`, `%5C`), an empty path segment (`//`, so `/a/..//relay` too) and a `%` not
  followed by two hex digits. Check the shipped configurations.
- `OhttpNetworks::new` compares the two relay URLs by canonical host, port and path (see
  "Changed") instead of as strings, so two spellings of one relay are now refused as shared, and
  it refuses a network's relay on the other network's gateway host.
- `OhttpConfig::relay_url()` returns the canonical form instead of the value as given: one
  trailing `/` removed (a configuration ending in `/relay/` keeps working and no longer derives
  `.../relay//ohttp-configs/signed`), the host in lower case, an IPv4 address in dotted decimal
  whatever form it was written in, an IPv6 address in its standard form, no `:443`, dot segments
  resolved and percent-encoding normalized. Requests go to that URL.
- `Error::Http` holds an `HttpError` instead of a `reqwest::Error`. Its `Display` and `Debug` give
  only an `HttpErrorKind` (`Connect`, `Tls`, `Timeout`, `Status(n)`, `RedirectRefused`, `Body`,
  `Request`, `Other`): never a URL, host, address, port or the HTTP stack's own message, and it
  has no `source()`, so error-chain printers do not reach the underlying error either. Match on
  `HttpError::kind()`; `HttpError::transport_error_not_log_safe()` returns the underlying error
  for local debugging (not log-safe). A redirect on the key-configuration fetch is now
  `HttpErrorKind::RedirectRefused` (it was read as a body and failed as `Error::KeyConfig`).
- `Error::KeyConfig` and `Error::MediaType` texts changed (they no longer quote peer text or key
  ids, see "Changed"); code matching on the messages must be updated.
- `OuterOutcome::Refused::detail` is at most `MAX_REFUSED_DETAIL_CHARS` (120) characters of
  printable ASCII, anything else replaced by `?` (it was up to the policy's whole window, with
  newlines and any text); `OuterOutcome::WrongMediaType::content_type` and `Error::MediaType` at
  most `MAX_MEDIA_TYPE_CHARS` (64).
- `signed_config_url` rewrites the relay URL's path only: `https://relay` (a single-label host,
  empty path) gives `https://relay/ohttp-configs/signed` under every rule, where the replacing
  rules used to turn the host itself into `https://ohttp-configs/signed`.
- New dependencies: `url` (always, also with `default-features = false`, for the relay URL
  checks; it brings `idna` and its ICU-based normalization tables into builds without the
  `client` feature, which had none of them before) and `rustls` (with the `client` feature, the
  version reqwest already uses, to tell TLS failures apart). Both were already in the dependency
  tree of the `client` feature through reqwest.

### Added

- `Client::for_network(&OhttpNetworks, Network, SignedConfigUrlRule)`: a client posting to the
  configured relay URL and sealing to the key of the gateway's signed envelope, fetched where the
  rule derives it from the relay URL and checked against the signing key configured for that
  network. The network and its configuration come from the same place, so they cannot disagree.
- `Client::insecure_for_local_testing` (feature `insecure-plain-key-config`): no checks,
  `http://` allowed, the unsigned source; for tests against a local gateway.
- `Error::Setup`, naming what a `Client` constructor refused and the rule, never the value.
- `HttpError`, `HttpErrorKind`, `canonical_relay_url` (the canonical form `OhttpConfig` keeps,
  for a caller with a relay URL of its own) and the constants `MAX_REFUSED_DETAIL_CHARS` and
  `MAX_MEDIA_TYPE_CHARS`.

### Changed

- Every preset sends the relay the same headers, in this order.
  Post: `Content-Type: message/ohttp-chunked-req`, `Accept: message/ohttp-chunked-res`,
  `Accept-Encoding: identity`, `Accept-Language: en`, `User-Agent: zodl-ohttp/1`, and
  `X-Client-Trace-Id` when the caller passes one. Signed key-configuration fetch
  (`key_fetch_signed`, `key_fetch`): `Accept: application/json`, `Accept-Encoding: identity`,
  `Accept-Language: en`, `User-Agent: zodl-ohttp/1`, never a trace id. Unsigned document
  (`key_fetch_plain`): the same with `Accept: application/ohttp-keys`. For the presets this
  changes: `LIBRARY` fetch (gains `Accept: application/json` and `Accept-Encoding: identity`),
  `ANDROID` fetch (gains `Accept-Encoding: identity`), `IOS` fetch (`Accept:
  application/ohttp-keys` becomes `application/json`, the type the signed endpoint serves; gains
  `Accept-Encoding: identity`; no longer carries the trace id), and every post and fetch (gains
  `Accept-Language: en`). The gateway reads none of these headers. New constants
  `RELAY_ACCEPT_LANGUAGE`, `SIGNED_CONFIG_MEDIA_TYPE`, `KEY_CONFIG_MEDIA_TYPE`.
- What identical headers do not hide, now documented: the HTTP stack's TLS and HTTP/2 behaviour
  (and header order and compression), connection reuse, timing, the format of a debug build's
  trace ids, and the key-configuration URL itself where the presets' `SignedConfigUrlRule`s
  derive different ones. They agree only when the relay URL's path is exactly `/relay` or empty;
  for any other path, nested ones such as `/testnet/relay` included, the replacing rules keep the
  rest of the path (`/testnet/ohttp-configs/signed`) while Slipstream's `RelayHostRoot` fetches
  `/ohttp-configs/signed` at the host's root. The 1.1.0 note that the fixed `User-Agent` keeps
  the relay from telling clients apart "by their HTTP stack" claimed more than a header can do.
- The e2e client (`e2e-client/`, not part of the crate) sends exactly these header sets, posts to
  the canonical relay URL and follows no redirect, so a run through real relays sends what
  wallets send and fails where a wallet would.
- Relay URLs are parsed with the URL standard's parser and compared by canonical host
  (an IPv4-mapped IPv6 address as its IPv4 address), port (443 when absent) and path (ignoring
  ASCII case, as before): `https://h/relay`, `https://h:443/relay/` and `https://h/a/../relay`
  are one relay, and so are `https://192.0.2.1/relay`, `https://0xc0000201/relay` and
  `https://[::ffff:192.0.2.1]/relay`.
- `Error::KeyConfig` from the signed envelope and the DoH answer no longer quotes the peer's text:
  not the envelope's `network` or `key_id` (the expected network is named; no key id is, the
  pinned one would tell a log reader which deployment the client is configured for), not an
  unknown or duplicated field name (one of the envelope's own fields is still named), not a JSON
  parser message (only its kind, line and column), not a character of a malformed TXT record.
  Before, a relay or resolver could put up to 64 KiB of text, newlines included, into the error
  and so into a wallet's logs. `Error::MediaType` holds at most 64 characters of the
  `Content-Type`, non-printable characters replaced by `?`.
- The published crate's tests pass on their own: the tests that need the gateway's code or the
  repository's `docs/` (`tests/gateway.rs`, `tests/gateway_core.rs`, `tests/chunked.rs`, the new
  `tests/workspace.rs`) are excluded from the package and run in the repository's CI, the unit
  tests no longer use the gateway, and the signed-configuration test vector ships in `testdata/`
  (checked to be the documented one). Before, `cargo test` on the published crate failed to
  build.
- Documentation: `INTEGRATION.md`, `docs/architecture.md` and the rustdoc of
  `encode_bhttp_request` say what request padding hides and what it does not: for typical
  light-wallet traffic the size class is a strong statistical fingerprint of a broadcast (a
  request of 16 KiB or more is very likely a `SendTransaction`, though calls to third-party APIs
  through the gateway can land in the same or other classes), and the time of the post can be
  matched, probabilistically, against the transaction's arrival in the mempool (a rejected
  transaction never arrives). The 1.0.0 entry below no longer claims that the relay sees "a few
  request sizes only". The padding itself is unchanged.
- The crate-level example builds its client with `Client::for_network` (the signed source). It
  used `KeyConfigSource::Plain` on the relay host, which lets the relay substitute its own key.
- `Client::send` and `Client::send_stream` no longer panic on a timeout too long to add to the
  clock (`Duration::MAX`, as a binding may pass for "no timeout"): a timeout of more than a year
  is a year.

## 1.1.0

### Changed

- Every `OuterHeaders` preset (`LIBRARY`, `ANDROID`, `IOS`, `SLIPSTREAM`) now sends the same fixed
  `User-Agent: zodl-ohttp/1` to the relay, on the post and on the key-configuration fetch, and
  the library `Client` sends it on its key-configuration fetch too. The relay sees the client
  address, and a User-Agent that differs per client or HTTP stack lets it tell clients apart.
  The value is the new public constant `RELAY_USER_AGENT`; changing it later is a breaking
  change. Behaviour change for callers that relied on the HTTP stack's default User-Agent
  (`LIBRARY`, `ANDROID`, `IOS`) or on the old slipstream value `zodl-slipstream-ohttp/0.1`.

## 1.0.1

crates.io metadata, no code change: the crate is published on crates.io (repository, homepage,
documentation, readme, keywords and categories in the manifest; the package carries a README and
the license files).

## 1.0.0

The crate carries no OHTTP endpoints or keys any more, not even from its build: the application
passes the configuration of each network in at runtime. A breaking change for every caller.

### Added

- `OhttpConfig`: the configuration of one network (gateway host, relay URL, keys DNS name,
  signing key), built by `OhttpConfig::new(OhttpConfigParams { gateway_host, relay_url,
  keys_dns_name, signing_pubkey })`; the named fields keep two values of the same form from being
  swapped by position. `OhttpConfig::new` requires all four values and checks them: the gateway host
  and the keys DNS name are lower-case bare DNS host names, the relay URL is `https://` with a
  valid host, an optional numeric port and an optional path, and without userinfo, query,
  fragment, backslash, whitespace or control characters, the signing key is a raw Ed25519
  public key as 64 hex digits, a valid point not of small order. Accessors `gateway_host`,
  `relay_url`, `keys_dns_name`, `signing_pubkey`.
- `OhttpNetworks`: the configurations of mainnet and testnet, either or both `None` (OHTTP off
  for that network; `OhttpNetworks::default()` has both off). `OhttpNetworks::new` refuses two
  configurations that share a gateway host, relay URL or keys DNS name (compared ignoring ASCII
  case) or a signing key. `get`, `network_of_host` and `relay_for` (exact host match, as before).
- `ConfigError` (`Empty`, `Invalid`, `SharedAcrossNetworks`) and `ConfigField`: a refused
  configuration names the field and the rule, never the value. The `Debug` output of
  `OhttpConfigParams`, `OhttpConfig` and `OhttpNetworks` shows only which fields and networks are
  set.

### Changed

- Requests are padded to fixed size buckets: `encode_bhttp_request` (and so `encode_request` and
  `Client`) appends zero padding after the trailer section (RFC 9292 §3.8) up to 16 KiB for a
  lightwalletd `SendTransaction` (32 KiB if larger, then the next multiple of 32 KiB) and up to
  the next multiple of 4 KiB for every other request, never past what fits under the 10 MiB
  sealed-request cap. The relay and the network then no longer see which of the small calls a
  request is or the exact size of a transaction; for typical light-wallet traffic a request in the
  `SendTransaction` classes is still very likely a broadcast, and its timing can be matched
  against the mempool (`docs/architecture.md`, "Request padding"). No API change; a gateway
  accepts the padding (this release's gateway also refuses non-zero bytes there).
- `verify_signed_config`, `doh_query_url` and `envelope_from_doh_json` take the
  `&OhttpNetworks` as their first argument, and `NetworkRule::network_for` takes it before the
  host; they read the signing key, the keys DNS name and the gateway hosts from it. For a network
  without a configuration they behave as an unconfigured build did: `Error::KeyConfig`, `None`,
  or no network for the host.
- The `Error::KeyConfig` of `NetworkRule::KnownHosts` for an unknown host no longer contains the
  host, nor does that of `signed_config_url` contain the relay URL.

### Removed

- The build-time configuration: `build.rs`, the `ZODL_OHTTP_*` build variables and
  `ZODL_OHTTP_REQUIRE`. Setting them has no effect.
- `relay_for` (now `OhttpNetworks::relay_for`), `GATEWAY_HOST_MAINNET`, `GATEWAY_HOST_TESTNET`,
  `MAINNET_SIGNING_KEY_HEX`, `TESTNET_SIGNING_KEY_HEX`, `Network::pinned_signing_key` (now
  `OhttpConfig::signing_pubkey`) and `key_config_dns_name` (now `OhttpConfig::keys_dns_name`).

## 0.1.2

### Changed

- The build-time endpoint configuration is all or nothing per network: when any of a network's
  four variables (`ZODL_OHTTP_GATEWAY_HOST_*`, `ZODL_OHTTP_RELAY_URL_*`,
  `ZODL_OHTTP_KEYS_DNS_NAME_*`, `ZODL_OHTTP_SIGNING_PUBKEY_*`) is set while another of the same
  network is unset or empty, the build fails with a message naming the network and the missing
  variables. Before, a partial configuration built and silently left OHTTP off for that
  network. With no variable set the build still succeeds with OHTTP off.
- When both networks are configured, the build fails if mainnet and testnet share a gateway
  host, relay URL, keys DNS name or signing key (compared ignoring ASCII case).
- Build script error messages name the variable and the rule only; they no longer include the
  rejected value.

### Added

- Opt-in strict mode: with `ZODL_OHTTP_REQUIRE=1` the build fails unless all eight endpoint
  variables are set. Unset, empty or `0` leaves it off; any other value fails the build.

## 0.1.1

### Changed

- Response chunks are capped: `ChunkedResponseDecoder::push` and
  `ChunkedResponseOpener::open` fail with `Error::BhttpFormat` when a chunk's declared length
  exceeds `chunked::MAX_SEALED_RESPONSE_CHUNK_BYTES` (65552 = 64 KiB plaintext + 16-byte AEAD
  tag), as soon as the length prefix is read and without waiting for the rest of the chunk, or
  when the final chunk grows past it. The cap bounds what the decoder keeps across `push`
  calls; the bytes of the one `push` call that carries an oversized length prefix are already
  buffered when it fails. The gateway emits chunks of `CHUNK_SIZE` (16384 by default) plus the
  tag, so the cap leaves 4x headroom; before, only the ~257 MiB whole-response limit bounded a
  chunk a hostile relay could make the decoder buffer ahead of the tag check. New constants
  `chunked::MAX_RESPONSE_CHUNK_PLAINTEXT_BYTES` and `chunked::MAX_SEALED_RESPONSE_CHUNK_BYTES`.
- `ChunkedResponseOpener::open` refuses a non-final chunk whose plaintext is empty with
  `Error::BhttpFormat`, as `ChunkedResponseDecoder::push` already did (draft-ietf-ohai-chunked-ohttp:
  a non-final chunk must not be empty).
- The build-time relay URLs (`ZODL_OHTTP_RELAY_URL_*`) must have a non-empty host and no
  userinfo: `https://:443/relay` and `https://user@host/relay` now fail the build.

## 0.1.0 — initial public release

### Added

- Chunked OHTTP (draft-ietf-ohai-chunked-ohttp) request encapsulation
  (`encapsulate_chunked_request`) and streaming response decapsulation
  (`ChunkedResponseDecoder`, `ChunkedResponseOpener`) for the suite DHKEM(X25519, HKDF-SHA256),
  HKDF-SHA256, AES-128-GCM. Every attempt is sealed afresh; the response secret is zeroized and
  never printed.
- Key configuration selection from `application/ohttp-keys` documents (`KeyConfig::select`,
  `KeyConfig::select_with`).
- Signed key configuration verification (`open_signed_config`, `verify_signed_config`,
  `SignedConfigPolicy`): Ed25519 against a pinned per-network key, network binding, validity
  window with 60 s clock skew, size limits.
- Build-time endpoint configuration (`ZODL_OHTTP_GATEWAY_HOST_*`, `ZODL_OHTTP_RELAY_URL_*`,
  `ZODL_OHTTP_SIGNING_PUBKEY_*`, `ZODL_OHTTP_KEYS_DNS_NAME_*`), validated by `build.rs`; a
  network without all required values is off. `relay_for`, `NetworkRule`.
- DNS-over-HTTPS as a last-resort source of the signed key configuration
  (`key_config_dns_name`, `doh_query_url`, `envelope_from_doh_json`, `DOH_RESOLVERS`).
- Binary HTTP (RFC 9292) codec keeping trailers and interim responses (`encode_bhttp_request`,
  `decode_bhttp_response`, `Request`, `Response`).
- Outer response classification without I/O (`classify_outer_response`): a key-configuration
  refetch and one fresh retry after an outer 400 or 422, `Retry-After` handling on 429
  (`RelayBackoff`), size limits enforced while bytes arrive (`Limits`, `SizeGuard`).
- Request freshness (`freshness`): `ohttp-freshness` stamps from the gateway clock offset, one
  retry after a freshness refusal.
- Debug trace ids (`ClientTrace`) and per-client option bundles (`ClientProfile`).
- `Client` (default feature `client`): requests through one relay to one gateway over reqwest,
  key configuration cached and refreshed, no redirects followed. Without the feature the crate
  has no network or runtime dependency.
- No `unsafe`, no panics on malformed input.
