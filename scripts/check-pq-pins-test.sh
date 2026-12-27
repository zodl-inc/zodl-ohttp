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
# Negative fixtures for check-pq-pins.sh: the repository's own lock file passes, and each
# changed copy of it fails: a second release on a pinned line, a wrong checksum, another release
# of a line the table pins (sha2 0.10.8 beside 0.11.3), a pinned crate missing; the version 2
# envelope's table is checked only with --envelope-v2, the relay weights object's only with
# --relay-weights-v2.
#
#   check-pq-pins-test.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check="$root/scripts/check-pq-pins.sh"
lock="$root/gateway/Cargo.lock"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

expect() { # <pass|fail> <name> <lock file> [option]
  local want=$1 name=$2 file=$3 out rc=0
  out="$(bash "$check" ${4:+"$4"} "$file" 2>&1)" || rc=$?
  if [[ $want == pass && $rc -ne 0 ]] || [[ $want == fail && $rc -eq 0 ]]; then
    echo "check-pq-pins-test: $name: expected $want, got exit $rc"; echo "$out"; exit 1
  fi
  echo "ok: $name ($want)"
}

package() { # <name> <version> <checksum>
  printf '\n[[package]]\nname = "%s"\nversion = "%s"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n' "$1" "$2" "$3"
}

expect pass "the repository's lock file" "$lock"

{ cat "$lock"; package module-lattice 0.2.5 "$(printf 'a%.0s' {1..64})"; } > "$dir/second-release.lock"
expect fail "a second release on a pinned line" "$dir/second-release.lock"

zeros="$(printf '0%.0s' {1..64})"
awk -v z="$zeros" '/^name = "ml-kem"$/ {m=1} m && /^checksum = / {print "checksum = \"" z "\""; m=0; next} {print}' "$lock" > "$dir/checksum.lock"
grep -q "checksum = \"$zeros\"" "$dir/checksum.lock"
expect fail "a wrong checksum" "$dir/checksum.lock"

{ cat "$lock"; package sha2 0.10.8 "$(printf 'b%.0s' {1..64})"; } > "$dir/sha2.lock"
expect fail "sha2 0.10.8 beside 0.10.9 and 0.11.3" "$dir/sha2.lock"

awk '/^\[\[package\]\]$/ {if (blk != "" && blk !~ /name = "sha2"\nversion = "0.10.9"/) printf "%s", blk; blk=""} {blk = blk $0 "\n"} END {if (blk !~ /name = "sha2"\nversion = "0.10.9"/) printf "%s", blk}' "$lock" > "$dir/sha2-replaced.lock"
{ cat "$dir/sha2-replaced.lock"; package sha2 0.10.8 "$(printf 'c%.0s' {1..64})"; } > "$dir/sha2-only-0108.lock"
expect fail "sha2 0.10.8 instead of 0.10.9" "$dir/sha2-only-0108.lock"

grep -v '^name = "primefield"$' "$lock" > "$dir/missing.lock"
expect fail "a pinned crate missing" "$dir/missing.lock"

expect pass "the repository's lock file with the version 2 envelope's crates" "$lock" --envelope-v2
grep -v '^name = "slh-dsa"$' "$lock" > "$dir/no-slh-dsa.lock"
expect pass "a lock file without the version 2 envelope (a wallet build)" "$dir/no-slh-dsa.lock"
expect fail "the version 2 envelope's crate missing" "$dir/no-slh-dsa.lock" --envelope-v2
expect pass "the gateway's lock file with the signer's crate" "$lock" --signer
grep -v '^name = "fips205"$' "$lock" > "$dir/no-fips205.lock"
expect fail "the signer's crate missing" "$dir/no-fips205.lock" --signer

client_lock="$root/client/Cargo.lock"
expect pass "the client's lock file with the version 2 relay weights object's crate" "$client_lock" --relay-weights-v2
grep -v '^name = "ml-dsa"$' "$client_lock" > "$dir/no-ml-dsa.lock"
expect pass "a lock file without the version 2 relay weights object (a wallet build)" "$dir/no-ml-dsa.lock"
expect fail "the version 2 relay weights object's crate missing" "$dir/no-ml-dsa.lock" --relay-weights-v2

integrations_lock="$root/integrations/Cargo.lock"
# The rows the integrations share with the suite (as CI names them).
shared="--only=sha2@0.10,sha2@0.11,digest@0.10,digest@0.11,block-buffer@0.10,block-buffer@0.12,crypto-common@0.1,crypto-common@0.2,hybrid-array@0.4,subtle@2,hmac@0.12,fiat-crypto@0.3,generic-array@0.14"
expect fail "the integrations' lock file (without the suite) under the full check" "$integrations_lock"
# Every other row (hpke, ml-kem, ...: absent; elliptic-curve: only on another line) is skipped.
expect pass "the integrations' lock file, the rows it shares" "$integrations_lock" "$shared"
{ cat "$integrations_lock"; package sha2 0.11.4 "$(printf 'd%.0s' {1..64})"; } > "$dir/integrations-sha2.lock"
expect fail "a second sha2 0.11 release, with --only" "$dir/integrations-sha2.lock" "$shared"
awk '/^name = "sha2"$/ {m=1} m && /^version = "0.11.3"$/ {print "version = \"0.12.0\""; m=0; next} /^name = / && !/"sha2"/ {m=0} {print}' "$integrations_lock" > "$dir/integrations-sha2-012.lock"
grep -q '^version = "0.12.0"$' "$dir/integrations-sha2-012.lock"
expect fail "sha2 0.12.0 instead of 0.11.3 (a shared crate on another line), with --only" "$dir/integrations-sha2-012.lock" "$shared"
awk '/^\[\[package\]\]$/ {if (blk != "" && blk !~ /name = "hybrid-array"\n/) printf "%s", blk; blk=""} {blk = blk $0 "\n"} END {if (blk !~ /name = "hybrid-array"\n/) printf "%s", blk}' "$integrations_lock" > "$dir/integrations-no-hybrid-array.lock"
if grep -q '^name = "hybrid-array"$' "$dir/integrations-no-hybrid-array.lock"; then echo "check-pq-pins-test: hybrid-array not removed"; exit 1; fi
expect fail "a shared crate removed, with --only" "$dir/integrations-no-hybrid-array.lock" "$shared"
expect fail "a name that is no row of the table" "$integrations_lock" --only=sha2@0.12

echo "check-pq-pins-test: all fixtures behave"
