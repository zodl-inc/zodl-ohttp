# Post-quantum suite: pinned construction

The hybrid suite of the gateway and the client is HPKE KEM `0x0051` (MLKEM1024-P384), KDF
HKDF-SHA384 (`0x0002`), AEAD AES-256-GCM (`0x0002`), base mode. This file records exactly which
construction that is, the documents and vectors it was checked against, and the crate versions
that implement it, so that a later change of any of them is noticed rather than silently taken.

## Construction

- `0x0051` means the construction of **draft-ietf-hpke-pq-04** (the reference of its IANA
  registration) with the combiner of **draft-irtf-cfrg-concrete-hybrid-kems-03**, as the `hpke`
  crate 0.15 implements it: a 32-byte seed expanded with SHAKE256 into an ML-KEM-1024 seed (64
  bytes) and a P-384 scalar seed (48 bytes, rejection sampled); public key and encapsulated key
  `ML-KEM-1024 (1568 bytes) || P-384 uncompressed point (97 bytes)` = 1665 bytes; shared secret
  `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`.
- `0x0051` is the construction of draft-irtf-cfrg-concrete-hybrid-kems-03 and -04 and of
  draft-ietf-hpke-pq-05, with Nek = Nct = 1665 (ML-KEM-1024 1568 bytes and the uncompressed P-384
  point, 97), as the crate implements it and as the IANA size table of draft-ietf-hpke-pq-04 lists
  it. The 1629-byte form of draft-irtf-cfrg-concrete-hybrid-kems-02, which draft-ietf-hpke-pq-04
  cites, is not used (below, "Equivalence of the drafts").
- That meaning is never reinterpreted. A later draft or RFC that changes the computation under the
  same number is not deployed under `0x0051`: a changed construction needs a distinct registered
  KEM identifier, as an additional suite.
- Stored keys name their construction: a key entry is `<id>:mlkem1024-p384.hpkepq04:<hex seed>`;
  the gateway refuses any other tag. The tests check that every pinned seed still gives its
  published public key (`gateway/src/hpke.rs`, `client/tests/pq_vectors.rs`), so a crate upgrade
  that moved the construction fails them.

## Documents

SHA-256 of the exact texts used (the `.txt` renderings of the IETF archive):

| Document | SHA-256 |
|---|---|
| draft-ietf-hpke-pq-04 | `c7f6108845bc9ceb1aa94dc43b05e691714a99a34ed193f7923159587208400d` |
| draft-ietf-hpke-pq-05 | `c3afa3981c7e2aacac4912a8b58eca14a92a10c66c4fd4e9ff078195a1ac9c5d` |
| draft-irtf-cfrg-concrete-hybrid-kems-02 | `64bdd5773f79d49b6ce2598ebdfaf4792718a77310c83fd9294bb3cc70b734c8` |
| draft-irtf-cfrg-concrete-hybrid-kems-03 | `2292aa51d2b0e3bfe5f46ae67d945855c6fe8df7792f1e9af3cc7477a7b098b5` |
| draft-irtf-cfrg-concrete-hybrid-kems-04 | `b47aa429c2db5b53f74a6e68cdaf4f30bb754e84d72b0dca0849e92a0916353c` |

## Vectors

`client/tests/vectors/hpke-pq-mlkem1024-p384.json` holds two complete vectors of the suite (key
derivation, encapsulation, shared secret, key schedule values, ten encryptions in order, five
exports):

1. `hpke-pq-6433c8f`: the MLKEM1024-P384 entry of `test-vectors.json` of the drafts' repository
   `hpkewg/hpke-pq` at commit `6433c8fce0b8b749dfc86c1095081a88698ccfab` (file SHA-256
   `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`; the same file, byte for
   byte, as the `hpke` crate's `test-vectors/pq-6433c8f.json`). It is Appendix A.6 of
   draft-ietf-hpke-pq-05.
2. `draft-ietf-hpke-pq-04-A.6`: Appendix A.6 of draft-ietf-hpke-pq-04 (a vector of its own: other
   inputs, other outputs).

Both are checked against the drafts' texts themselves, not a transcription: CI downloads
draft-ietf-hpke-pq-04 and -05 from the IETF archive and checks each against its SHA-256 in
"Documents" (`scripts/fetch-pq-drafts.sh`), and `client/tests/draft_text.rs` parses each text's
Appendix A.6 and compares every field, in order, with the file: -05 A.6 with vector 1, -04 A.6
with vector 2. Without the texts that test fails in CI (and is skipped outside it).

Both pass on both sides: the key pair from `ikmR`, the stored seed's public key, the
encapsulation from `ikmE` (also through the client's own request sealing), the shared secret
through the KEM alone, every encryption and export, and the decapsulation
(`client/tests/pq_vectors.rs`; the gateway checks the seeds in `src/hpke.rs`). The key schedule
values (`key`, `base_nonce`, `exporter_secret`, every nonce, ciphertext and export) are also
recomputed in the test from the shared secret by an RFC 9180 key schedule written there without
the `hpke` crate, and so is the client's own sealing of a request under its own `info`.

A second implementation, `hpke-rs` 0.8.1 with the libcrux backend (a dev-dependency of the gateway's
tests only), reproduces every vector (key pair, decapsulation, encryptions, exports) and
interoperates with the gateway and the `hpke` crate both ways, and decides every mutated
encapsulated key as the `hpke` crate does (`gateway/tests/hybrid_interop.rs`).

## Equivalence of the drafts (checked by diff of the texts above)

- draft-ietf-hpke-pq-04 and -05: the normative text is identical (KEM identifiers, suite ids
  `KEM\x00\x51`, `DeriveKeyPair` with SHAKE256 `LabeledDerive`, the IANA table with Nsecret 32,
  Nenc 1665, Npk 1665, Nsk 32). The differences are dates, references (-05 cites
  concrete-hybrid-kems-03, -04 cites -02), names of KDFs in the titles of other vectors, an added
  sentence on deterministic encapsulation, and new vector values.
- draft-irtf-cfrg-concrete-hybrid-kems-03 and -04: the normative text is identical (MLKEM1024-P384:
  Group P-384 with Nseed 48, Nscalar 48, Nelem 97, Nss 48; KEM ML-KEM-1024; PRG SHAKE-256; KDF
  SHA3-256; label `MLKEM1024-P384`; Nseed 32, Nek 1665, Ndk 32, Nct 1665, Nss 32). -04 adds an
  appendix on deterministic encapsulation (informative) and renumbers the vectors.
- draft-irtf-cfrg-concrete-hybrid-kems-02 and -03, MLKEM1024-P384: the group (P-384, Nseed 48,
  Nscalar 48, Nelem 97, Nss 48, rejection-sampled `RandomScalar`), the KEM (ML-KEM-1024), PRG
  SHAKE-256, KDF SHA3-256 and the label `MLKEM1024-P384` are the same, and so is the combiner. What
  changed: the hybrid Nek and Nct, 1629 in -02 and 1665 (= 1568 + 97) in -03; the ML-KEM-1024
  component sizes, listed in -02 as Nek 1629, Ndk 32, Nct 1629 and in -03 as FIPS 203 has them
  (Nek 1568, Ndk 64, Nct 1568); the ML-KEM-768 sizes corrected likewise; the generators defined;
  `RandomScalar` of the Curve25519 group (not used here) changed to the identity; `GenerateKeyPair`
  and `DeriveKeyPair` return `(dk, ek)`; editorial changes. The -02 numbers for MLKEM1024-P384 match
  neither its own uncompressed 97-byte P-384 element nor any ML-KEM-1024 size: an error of -02 that
  -03 corrected.
- draft-ietf-hpke-pq-04 cites concrete-hybrid-kems-02 but its own IANA table lists Nenc = Npk =
  1665; -05 cites -03. The construction under `0x0051` is the 1665-byte one (under "Construction");
  the 1629-byte form is never used.

## Crates

The versions that implement the suite, in both directions: hpke and every crate beneath it whose
code the suite runs (the KEM, the KDF, the AEAD and the arithmetic, hashing and constant-time
crates they are built on), then the crates of the response direction, which this repository
computes itself outside hpke (the chunked-response key and nonce with HKDF-SHA384 over `hkdf`
0.12 and `sha2` 0.10 from the HPKE export, the response chunks with AES-256-GCM of `aes-gcm`
0.10), with the checksums of `gateway/Cargo.lock` (every lock file of the repository names the
same):

| Crate | Version | Checksum | What it computes |
|---|---|---|---|
| hpke | 0.15.2 | `34d620bb85b79e01a3447fa82ac496a7b8e1c4e63d961c18593f0a80f2f4741b` | the HPKE suite: key schedule, KEM combiner and AEAD calls |
| ml-kem | 0.3.4 | `84ca78b66f46050d49fa21693ae8adab2081d8101b65d8067316b6b70b64a0d1` | ML-KEM-1024 |
| module-lattice | 0.2.4 | `c4a1e412c8ee83a1c678f427806219c49c96b2511b9f07497514f0e43fb26155` | ML-KEM polynomial arithmetic and encoding |
| kem | 0.3.0 | `01737161ba802849cfd486b5bd209d38ba4943494c249a8126005170c7621edd` | the KEM traits ML-KEM implements |
| sha3 | 0.12.0 | `bc9bad02c26382724b2d2692c6f179285e4b54eeecd7968f52a50059c3c11759` | SHA3-256 (the combiner) |
| shake | 0.1.0 | `09057cb2149ad4cbd2da1e26b351f9a4c354219421229c69c3063e6f61947c4a` | SHAKE256 (seed expansion) |
| keccak | 0.2.2 | `d8f198d1db720e4940b5a493201d199d9f24f568f8f746bd13706243a2f71598` | the Keccak permutation |
| sponge-cursor | 0.1.0 | `3a0219bd7d979d58245a4f41f695e1ac9f8befdffadd7f61f1bae9e39abc6620` | the sponge state of SHA3 and SHAKE |
| p384 | 0.14.0 | `d17b851e6b3e378ab4ecb07fa2ed23f4d15f075735f8fec9fa1e7bdce5f8301f` | P-384 |
| primefield | 0.14.0 | `c555a6e4eb7d4e158fcb028c835c3b8642206ddc279b5c6b202ef9a8bdb592f4` | P-384 field arithmetic |
| primeorder | 0.14.0 | `5c9f42978c78a00e3d68f69fc03e57a234debae69da4020a4fb588fcdcd07b06` | P-384 group arithmetic |
| elliptic-curve | 0.14.3 | `900f37e7e18d74a2347389af6cd69e3a30d5cc9e697f40004865679aa75e9c7c` | point and scalar types, SEC1 decoding |
| crypto-bigint | 0.7.11 | `914c195c4d7fbc5ed7f88d14cbf85914d5c664967658d43404b263913a477e82` | big-integer arithmetic |
| fiat-crypto | 0.3.0 | `64cd1e32ddd350061ae6edb1b082d7c54915b5c672c389143b9a63403a109f24` | P-384 field arithmetic (generated) |
| ff | 0.14.0 | `a1f686ab92a9fb0eaf188f6c6c87b89490baa6fdb0db4544ba4dc47f7942489f` | field traits |
| group | 0.14.0 | `7fd1a1c7a5206c5b7a3f5a0d7ccd3ff85d0c8f5133d62a02680255b0004af5f4` | group traits |
| wnaf | 0.14.1 | `795ca18b3fdb5e62bf982199278341ddcf7ebf7d32e25e212ad05d496e95f6fa` | scalar multiplication |
| sec1 | 0.8.1 | `d56d437c2f19203ce5f7122e507831de96f3d2d4d3be5af44a0b0a09d8a80e4d` | SEC1 point encoding |
| hybrid-array | 0.4.15 | `27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17` | fixed-size arrays of every component |
| ctutils | 0.4.8 | `261af4dc7a06ea8a527a8717d8cbba3417530d6ea14e1edb3de6b67806be474f` | constant-time selection |
| cmov | 0.5.4 | `0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a` | constant-time moves |
| subtle | 2.6.1 | `13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292` | constant-time comparison and selection |
| hkdf | 0.13.0 | `4aaa26c720c68b866f2c96ef5c1264b3e6f473fe5d4ce61cd44bbe913e553018` | HKDF (HKDF-SHA384) |
| hmac | 0.13.0 | `6303bc9732ae41b04cb554b844a762b4115a61bfaa81e3e83050991eeb56863f` | HMAC |
| sha2 | 0.11.3 | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` | SHA-384 |
| digest | 0.11.3 | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` | hash traits |
| block-buffer | 0.12.1 | `d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa` | hash block buffering |
| crypto-common | 0.2.2 | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` | common cipher and hash traits |
| aead | 0.6.1 | `1973cfbc1a2daf9cf550e74e1f088c28e7f7d8c1e1418fb6c9dc5184b7e84c99` | AEAD traits |
| aes-gcm | 0.11.1 | `7f2b8006a0c83f52b62ba44a97b58bf76fe2f70a329e588f67f89691d93d498f` | AES-256-GCM |
| aes | 0.9.4 | `fc0fc36d7440d015b45468ba08a21e80e056ebbd014c611c6298bb7503e04bd1` | AES |
| ctr | 0.10.1 | `baaca1c4b237092596f64d571e9db6ce4109c4ef9742e27590f1709594461f21` | CTR mode |
| cipher | 0.5.2 | `e8cf2a2c93cd704877c0858356ed03480ff301ee950b43f1cbe4573b088bfa6c` | cipher traits |
| ghash | 0.6.0 | `2eecf2d5dc9b66b732b97707a0210906b1d30523eb773193ab777c0c84b3e8d5` | GHASH |
| polyval | 0.7.3 | `f0fa31d631f2b2cb2a544d0aa321ce847a94764d701ca2becc411138b93d49cd` | POLYVAL (GHASH arithmetic) |
| universal-hash | 0.6.1 | `f4987bdc12753382e0bec4a65c50738ffaabc998b9cdd1f952fb5f39b0048a96` | universal hash traits |
| inout | 0.2.6 | `3a580c13f0ffc335ef42dd3f6b1a41b726051c5e1656d9a3aa6fddb3c5dfbbf9` | in-place buffers of the ciphers |
| aes-gcm | 0.10.3 | `831010a0f742e1209b3bcea8fab6a8e149051ba6099432c8cb2cc117dec3ead1` | AES-256-GCM of the chunked responses |
| aes | 0.8.4 | `b169f7a6d4742236a0a00c541b845991d0ac43e546831af1249753ab4c3aa3a0` | AES (responses) |
| ctr | 0.9.2 | `0369ee1ad671834580515889b80f2ea915f23b8be8d0daa4bbaf2ac5c7590835` | CTR mode (responses) |
| cipher | 0.4.4 | `773f3b9af64447d2ce9850330c473515014aa235e6a783b02db81ff39e4a3dad` | cipher traits (responses) |
| ghash | 0.5.1 | `f0d8a4362ccb29cb0b265253fb0a2728f592895ee6854fd9bc13f2ffda266ff1` | GHASH (responses) |
| polyval | 0.6.2 | `9d1fe60d06143b2430aa532c94cfe9e29783047f06c0d7fd359a9a51b729fa25` | POLYVAL (responses) |
| universal-hash | 0.5.1 | `fc1de2c688dc15305988b563c3854064043356019f97a4b46276fe734c4f07ea` | universal hash traits (responses) |
| aead | 0.5.2 | `d122413f284cf2d62fb1b7db97e02edb8cda96d769b16e443a4f6195e35662b0` | AEAD traits (responses) |
| inout | 0.1.4 | `879f10e63c20629ecabbb64a8010319738c66a5cd0c29b02d63d272b03751d01` | in-place buffers (responses) |
| hkdf | 0.12.4 | `7b5f8eb2ad728638ea2c7d47a21db23b7b58a72ed6a38256b8a1849f15fbbdf7` | HKDF of the response key and nonce (SHA-384 hybrid, SHA-256 classic) |
| hmac | 0.12.1 | `6c49c37c09c17a53d937dfbb742eb3a961d65a994e6bcdcf37e7399d0cc8ab5e` | HMAC (responses) |
| sha2 | 0.10.9 | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` | SHA-384 and SHA-256 (responses) |
| digest | 0.10.7 | `9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292` | hash traits (responses) |
| block-buffer | 0.10.4 | `3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71` | hash block buffering (responses) |
| crypto-common | 0.1.7 | `78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a` | common traits (responses) |
| generic-array | 0.14.7 | `85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a` | fixed-size arrays (responses) |

Not listed, as they compute none of the suite's values: `zeroize` (wiping), `typenum` (sizes at
compile time), `rand_core` (the random source's traits), `getrandom` (the operating system's
random source: it computes no value of the suite, but every ephemeral secret of the client's
sealings and every key `keygen` writes comes from it, so it is in the scope of every audit of these
crates and a release of it is reviewed like one of the table), `cpufeatures` and `cpubits` (CPU detection; `cpufeatures` picks the AES and
carry-less multiplication backend, so it matters for the side-channel profile, not for the
values), `opaque-debug`, `num-traits`, `cfg-if`, `libc`, and the crates of the other suites hpke
is built with (X25519, P-256, P-521, X-Wing, TurboSHAKE).

An upgrade of any of them is accepted only with every vector and pinned seed above passing, and
with the gateway's refusals of another encoding of a valid `enc` still passing: the P-384 point of
a valid request under the SEC1 tags 0x02, 0x06 and 0x07 (the same X and Y), off the curve or all
zero, and an altered ML-KEM ciphertext (`test_malformed_hybrid_requests_are_refused`), so an
accepted request has exactly one encoding and its replay identity, the hash of its bytes, names
it. The response direction's known-answer vector must pass too: a fixed hybrid request (from a
fixed `ikmE`) opened by the gateway and its response sealed under a fixed 32-byte nonce, compared
byte for byte (`test_the_hybrid_suite_is_pinned_byte_for_byte` in `gateway/src/hpke.rs`; the client
opens the same bytes in `client/tests/chunked.rs`), which runs HKDF-SHA384 of `hkdf` 0.12 / `sha2`
0.10 and AES-256-GCM of `aes-gcm` 0.10.

Every crate of the table is pinned exactly (`=<version>`) in the client and the gateway
manifests (hpke, `ml-kem`, `p384`, `sha3` and the response direction's direct dependencies
under their names, the others renamed `pin-<crate>` or `pin-<crate>-<line>`, as other releases of
some of them are dependencies under their own names; the gateway's own `subtle` dependency carries
its pin), so a consumer of the
published client resolves exactly these releases whatever its own lock file holds: a newer release
of any of them is a change of this file and of the manifests. `scripts/check-pq-pins.sh` checks a
lock file: each crate of the table at its version and checksum, and no other release of the same
semver-compatible line (a crate of two lines, `sha2 0.10` and `sha2 0.11` for example, has a row
for each: Cargo resolves one release per line). CI runs it on every lock file of the repository
that builds the suite, on the one `cargo package` writes for the published client, and on a fresh
project that depends on the packaged client and resolves its own lock file; with
`--only-file=scripts/pq-pins-integrations.txt` (and every table) on the integrations' lock file,
the rows it shares with the suite (`sha2@0.11`, `digest@0.11`, `signature@3`, ...) without
building the suite; a row of any table the file does not name fails when that lock file has a
release on its line.

The pins were also resolved in the lock files of the client's consumers (the Android and Swift
wallet SDKs and the wallet core library they share), each with the packaged client patched in and
only the crates of the table allowed to move: every pin resolves in those graphs, and the check
passes on the lock files that result. A consumer that itself requires an exact other release of
one of these crates cannot take this client until one of the two changes.

The gateway's interoperability tests use a second implementation (`hpke-rs` with the libcrux
backend, dev-dependencies only). Its lock entries name `bindgen`, `clang-sys` and `crabgrind`, which
`libcrux-secrets` declares only for `cfg(valgrind_ct_test)`: they are never built, not even for the
tests, and CI checks that no gateway build (normal, build or dev dependencies) includes them.

## Crates of the version 2 envelope

The crates of the version 2 envelope's SLH-DSA-SHA2-256s signature, in the gateway (which signs) and
in the client builds with the feature `unstable-anti-rollback` (which verify: the fuzz targets and
the e2e client; the e2e client's tests also sign their envelopes with `slh-dsa`, test-only and
pinned by `=0.2.0` in its manifest, so outside `--signer`); without the feature the client does not
depend on them. `scripts/check-pq-pins.sh --envelope-v2` checks them in the lock files of those
builds. SLH-DSA-SHA2-256s hashes with the `sha2` 0.11, `hmac` 0.13 and `digest` 0.11 releases of the
table above (SHA-256, SHA-512 and HMAC of FIPS 205 §11.2). Not listed: `zerocopy` (the byte views of
the hash addresses), `pkcs8`, `const-oid`, `der`, `spki` (key encodings never used here).

| Crate | Version | Checksum | What it computes |
|---|---|---|---|
| slh-dsa | 0.2.0 | `0dd7976c8380341ee0de5d3f492465e8dd7d4f8a8d77819676346de9143313a8` | SLH-DSA-SHA2-256s (FIPS 205): the version 2 envelope's second signature |
| signature | 3.0.0 | `28d567dcbaf0049cb8ac2608a76cd95ff9e4412e1899d389ee400918ca7537f5` | the signature traits SLH-DSA implements |

## Crate of the version 2 relay weights object

The crate of the version 2 relay weights object's ML-DSA-87 signature, in the client builds with
the feature `unstable-relay-weights-v2` (which verify; signing is done elsewhere, from the
signature's message representative); without the feature the client does not depend on it.
`scripts/check-pq-pins.sh --relay-weights-v2` checks it in the client's lock file. Its lattice
arithmetic, SHAKE256 and arrays are the `module-lattice`, `shake`, `hybrid-array`, `ctutils` and
`crypto-common` releases of the table "Crates", and its traits the `signature` release of the
table above. Verification uses no secret. Not independently audited (its README says so); the
tests check it against signatures of the signer's independent verifier.

| Crate | Version | Checksum | What it computes |
|---|---|---|---|
| ml-dsa | 0.1.2 | `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c` | ML-DSA-87 (FIPS 204) verification: the version 2 relay weights object's second signature |

## Crate of the version 2 envelope's signer

The gateway makes the SLH-DSA-SHA2-256s signature with `fips205` (key generation from the stored
seeds with `keygen_from_seed`, deterministic pure signing with a context) and checks it before
publishing with `slh-dsa`, the crate the clients verify with. `scripts/check-pq-pins.sh --signer`
checks it in the gateway's lock files (the client has it as a test dependency only). It hashes
with `sha2` 0.10.9 of the table above; its `sha3` (SHAKE parameter sets) is not used by
SLH-DSA-SHA2-256s.

| Crate | Version | Checksum | What it computes |
|---|---|---|---|
| fips205 | 0.5.0 | `4a5a5dcc490a93ad15deabf0534af8b2b6e9d20e01e8066f6fcba4da7e316100` | SLH-DSA-SHA2-256s key generation and signing on the gateway |

Review status, as recorded on 2026-12-04: neither crate has been independently audited. `slh-dsa`
says so in its README. `fips205` claims no audit. Its constant-time claim for key generation and
signing (no branch, loop bound or memory index on secret data; the same number of hash calls per
signature) is the crate's own: its README cites source review, counts of hash calls in every
parameter set and `dudect` measurements, at the source level only. Its private key derives
`Zeroize` and `ZeroizeOnDrop`. Verification uses public data only, so clients make no
constant-time demand on `slh-dsa`. The two implementations check each other in the tests: the
ACVP vectors on both, and the gateway's signatures made again byte for byte with `slh-dsa`.

## SLH-DSA-SHA2-256s (the version 2 envelope)

The version 2 key-configuration envelope is signed with Ed25519 and SLH-DSA-SHA2-256s (FIPS 205,
Table 2: public key 64 bytes, signature 29,792 bytes): the pure variant (`slh_sign`, Algorithm
22; not HashSLH-DSA), deterministic (`opt_rand = PK.seed`, §9.2), with the context string
`zodl-ohttp-envelope-v2`, verified with `slh_verify` (Algorithm 24). The gateway signs with
`fips205` 0.5.0 and checks with `slh-dsa` 0.2.0; the client verifies with `slh-dsa` (tables
above). A signing key is stored as
`SK.seed || SK.prf || PK.seed`, the inputs of `slh_keygen_internal` (Algorithm 18); `PK.root` is
recomputed at load and must equal the configured public key.

Known answers: `docs/vectors/slh-dsa-sha2-256s-acvp.json` holds the SLH-DSA-SHA2-256s groups of
NIST's ACVP vectors (`usnistgov/ACVP-Server` at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`, `gen-val/json-files/*/internalProjection.json`, the
SHA-256 of each source file recorded in the JSON), extracted by
`scripts/extract-slh-dsa-acvp.py` (the extract's SHA-256:
`0b13f16ca037e26d2f028aa2601a55447351c0ded9258eba3f753c4b24063ed0`; source files:
keyGen `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592`, sigGen
`88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347`, sigVer
`fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`). CI fetches the three files
at that commit, checks them, extracts again and compares byte for byte
(`scripts/check-slh-dsa-acvp.sh`); the client's test checks the extract's SHA-256. The extract
holds every key generation test (10), every deterministic pure
signature test with a context (7) and two hedged ones, and every pure verification test (14,
2 valid and 12 invalid: modified message, modified signature parts, wrong lengths). They pass in
`slh-dsa` and in `fips205` (`client/tests/slh_dsa_acvp.rs`; the gateway's own key generation and
signing through `fips205` in `src/signing_v2.rs`). `slh-dsa` verifies every envelope the gateway
issues and signs the same bytes deterministically (`client/tests/envelope_v2.rs`).

