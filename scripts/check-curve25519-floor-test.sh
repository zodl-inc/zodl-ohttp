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
# Fixtures for check-curve25519-floor.sh: the repository's lock files pass (`--tracked`); a copy
# with an older release (4.1.3, 5.0.0, a 5.1.0 pre-release) beside or instead of 5.1.0 fails, so
# does one from another source (git) or none (a path), and a missing lock file; a lock file
# without curve25519-dalek passes.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check="$root/scripts/check-curve25519-floor.sh"
lock="$root/gateway/Cargo.lock"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

expect() { # <pass|fail> <name> <lock file>...
  local want=$1 name=$2 out rc=0
  shift 2
  out="$(bash "$check" "$@" 2>&1)" || rc=$?
  if [[ $want == pass && $rc -ne 0 ]] || [[ $want == fail && $rc -eq 0 ]]; then
    echo "check-curve25519-floor-test: $name: expected $want, got exit $rc"; echo "$out"; exit 1
  fi
  echo "ok: $name ($want)"
}

package() { # <version>
  printf '\n[[package]]\nname = "curve25519-dalek"\nversion = "%s"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n' "$1" "$(printf 'e%.0s' {1..64})"
}

expect pass "the repository's lock files" --tracked
expect pass "the repository's lock files and one more" --tracked "$lock"
for old in 4.1.3 5.0.0 5.1.0-rc.1; do
  { cat "$lock"; package "$old"; } > "$dir/beside-$old.lock"
  expect fail "curve25519-dalek $old beside 5.1.0" "$dir/beside-$old.lock"
  sed "/^name = \"curve25519-dalek\"$/{n;s/^version = \"5\.1\.0\"$/version = \"$old\"/}" "$lock" > "$dir/instead-$old.lock"
  grep -q "^version = \"$old\"$" "$dir/instead-$old.lock"
  expect fail "curve25519-dalek $old instead of 5.1.0" "$dir/instead-$old.lock"
done
{ cat "$lock"; package 5.2.0; } > "$dir/newer.lock"
expect pass "a newer release beside 5.1.0" "$dir/newer.lock"
expect fail "a missing lock file" "$lock" "$dir/none.lock"
expect pass "a lock file without curve25519-dalek" "$root/relay-simulator/Cargo.lock"
sed '/^name = "curve25519-dalek"$/{n;n;s|^source = .*|source = "git+https://example.invalid/curve25519-dalek#0000000"|}' "$lock" > "$dir/git.lock"
grep -q '^source = "git+https://example.invalid' "$dir/git.lock"
expect fail "curve25519-dalek 5.1.0 from git" "$dir/git.lock"
sed '/^name = "curve25519-dalek"$/{n;n;/^source = /d}' "$lock" > "$dir/path.lock"
[[ "$(grep -c '^source = ' "$dir/path.lock")" -lt "$(grep -c '^source = ' "$lock")" ]]
expect fail "curve25519-dalek 5.1.0 without a source (a path)" "$dir/path.lock"
expect fail "no lock file named"
expect fail "an unknown option" --all

echo "check-curve25519-floor-test: all fixtures behave"
