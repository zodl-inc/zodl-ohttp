#!/usr/bin/env bash
# Copyright © 2026 Znewco, Inc. (d/b/a Zcash Open Development Lab)
# SPDX-License-Identifier: AGPL-3.0-only
#
# This file is part of ZODL OHTTP.
#
# ZODL OHTTP is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License,
# version 3 only, as published by the Free Software Foundation.
#
# ZODL OHTTP is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# Commercial licensing: see COMMERCIAL-LICENSE.md.
#
# The version 2 relay weights test vector (docs/relay-weights-v2-test-vector.json) checked by
# implementations other than the client's: every `mu_hex` recomputed with Python's own SHAKE256
# from its definition (docs/relay-weights.md, "Layout"), every Ed25519 signed message rebuilt,
# every object's layout and id checked, and, with OpenSSL 3.5 or later, every ML-DSA-87
# signature verified under the context string (and refused without it).
#
# The crate's copy (client/testdata) must be the documented one byte for byte. With
# --require-openssl, an OpenSSL without ML-DSA-87 is a failure, not a skip (CI runs it so, in a
# Debian 13 container with OpenSSL 3.5).
#
#   check-relay-weights-v2-vector.sh [--require-openssl] [vector.json]
set -euo pipefail

require=0
if [[ "${1:-}" == "--require-openssl" ]]; then
  require=1
  shift
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
vector="${1:-$root/docs/relay-weights-v2-test-vector.json}"
if [[ $# -eq 0 ]]; then
  cmp "$root/docs/relay-weights-v2-test-vector.json" "$root/client/testdata/relay-weights-v2-test-vector.json"
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -I - "$vector" "$work" <<'PY'
import hashlib, json, sys

path, work = sys.argv[1], sys.argv[2]
v = json.load(open(path))
want = {"description", "network", "key_generation", "relay_urls", "relay_set_input_hex", "set",
        "ed25519", "mldsa87", "blocks"}
assert set(v) == want, f"vector fields: {sorted(set(v) ^ want)}"
ctx = v["mldsa87"]["context"].encode()
assert ctx == b"zodl-ohttp-relay-weights-v2" and len(ctx) == 27
pk = bytes.fromhex(v["mldsa87"]["public_key_hex"])
assert len(pk) == 2592
assert hashlib.sha256(pk).hexdigest() == v["mldsa87"]["key_id"]
ed_pub = bytes.fromhex(v["ed25519"]["public_key_hex"])
assert hashlib.sha256(ed_pub).hexdigest() == v["ed25519"]["key_id"]
set_input = bytes.fromhex(v["relay_set_input_hex"])
expect = b"zodl-ohttp-relay-set-v2\x00" + bytes([len(v["relay_urls"])])
for u in v["relay_urls"]:
    expect += len(u).to_bytes(2, "big") + u.encode("ascii")
assert set_input == expect and hashlib.sha256(set_input).hexdigest() == v["set"]
block_fields = {"seq", "not_before", "not_after", "weights", "exclude", "transcript_hex", "block_id",
                "mu_hex", "ed25519_signed_message_hex", "ed25519_signature_hex",
                "mldsa87_signature_hex", "block_hex"}
tr = hashlib.shake_256(pk).digest(64)
for i, b in enumerate(v["blocks"]):
    assert set(b) == block_fields, f"block {i} fields: {sorted(set(b) ^ block_fields)}"
    t = bytes.fromhex(b["transcript_hex"])
    net = v["network"].encode()
    n = len(b["weights"])
    head = (b"ZOHTTPW2\x02" + bytes([len(net)]) + net
            + b"".join(x.to_bytes(8, "big") for x in (v["key_generation"], b["seq"], b["not_before"], b["not_after"]))
            + bytes.fromhex(v["set"]) + bytes([n]) + bytes(b["weights"])
            + bytes(1 if e else 0 for e in b["exclude"]))
    assert t == head, f"block {i}: transcript"
    assert hashlib.sha256(t).hexdigest() == b["block_id"]
    mu = hashlib.shake_256(tr + b"\x00" + bytes([len(ctx)]) + ctx + t).digest(64)
    assert mu.hex() == b["mu_hex"], f"block {i}: mu"
    assert bytes.fromhex(b["ed25519_signed_message_hex"]) == ctx + b"\x00" + t
    sig = bytes.fromhex(b["mldsa87_signature_hex"])
    assert len(sig) == 4627
    blk = bytes.fromhex(b["block_hex"])
    assert blk == (t + b"\x01" + hashlib.sha256(ed_pub).digest() + bytes.fromhex(b["ed25519_signature_hex"])
                   + b"\x03" + hashlib.sha256(pk).digest() + sig), f"block {i}: layout"
    open(f"{work}/t{i}", "wb").write(t)
    open(f"{work}/s{i}", "wb").write(sig)
# DER SubjectPublicKeyInfo of ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19) around the raw key.
open(f"{work}/pk.der", "wb").write(bytes.fromhex("30820a32300b060960864801650304031303820a2100") + pk)
open(f"{work}/count", "w").write(str(len(v["blocks"])))
print(f"relay weights v2 vector: {len(v['blocks'])} blocks, mu, transcripts, ids and layout as specified")
PY

algorithms="$(openssl list -signature-algorithms 2>/dev/null || true)"
if grep -qi 'ML-DSA-87' <<< "$algorithms"; then
  count="$(cat "$work/count")"
  for ((i = 0; i < count; i++)); do
    base=(openssl pkeyutl -verify -pubin -inkey "$work/pk.der" -keyform DER -rawin -in "$work/t$i" -sigfile "$work/s$i")
    "${base[@]}" -pkeyopt "context-string:zodl-ohttp-relay-weights-v2" >/dev/null
    if "${base[@]}" >/dev/null 2>&1; then
      echo "block $i: verified without the context string"; exit 1
    fi
  done
  echo "relay weights v2 vector: $count ML-DSA-87 signatures verified by $(openssl version | cut -d' ' -f1-2)"
elif [[ $require -eq 1 ]]; then
  echo "relay weights v2 vector: OpenSSL without ML-DSA-87 ($(openssl version 2>/dev/null || echo none)), required"
  exit 1
else
  echo "relay weights v2 vector: OpenSSL without ML-DSA-87 ($(openssl version | cut -d' ' -f1-2)), signatures not checked here"
fi
