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
# Fixtures for check-curve25519-floor.sh: the repository's lock files pass (`--tracked`). The
# other fixtures are synthetic lock files (independent of the versions the repository resolves):
# an older release (4.1.3, 5.0.0, a 5.1.0 pre-release) beside or instead of 5.1.0 fails, so does
# a release from another source (git) or none (a path), a registry release without a valid
# checksum, an entry without a version, and a missing lock file; newer releases and a lock file
# without curve25519-dalek pass.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check="$root/scripts/check-curve25519-floor.sh"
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

registry='source = "registry+https://github.com/rust-lang/crates.io-index"'
good_sum="checksum = \"$(printf 'e%.0s' {1..64})\""
package() { # <name> <version, empty: none> [<source line>] [<checksum line>] (empty: none)
  local source="${3-$registry}" sum="${4-$good_sum}"
  printf '\n[[package]]\nname = "%s"\n' "$1"
  [[ -n "$2" ]] && printf 'version = "%s"\n' "$2"
  [[ -n "$source" ]] && printf '%s\n' "$source"
  [[ -n "$sum" ]] && printf '%s\n' "$sum"
  return 0
}
# A lock file of a few packages, curve25519-dalek among them at <version>.
synthetic() { # <curve25519-dalek version> [<its source line>] [<its checksum line>]
  printf '# synthetic\nversion = 4\n'
  package ed25519-dalek 3.0.0
  package curve25519-dalek "$1" "${2-$registry}" "${3-$good_sum}"
  package subtle 2.6.1
}

expect pass "the repository's lock files" --tracked
synthetic 5.1.0 > "$dir/base.lock"
expect pass "the repository's lock files and one more" --tracked "$dir/base.lock"
expect pass "a synthetic lock file with 5.1.0" "$dir/base.lock"
for old in 4.1.3 5.0.0 5.1.0-rc.1; do
  { cat "$dir/base.lock"; package curve25519-dalek "$old"; } > "$dir/beside-$old.lock"
  expect fail "curve25519-dalek $old beside 5.1.0" "$dir/beside-$old.lock"
  synthetic "$old" > "$dir/instead-$old.lock"
  expect fail "curve25519-dalek $old instead of 5.1.0" "$dir/instead-$old.lock"
done
for newer in 5.1.1 5.2.0 6.0.0; do
  synthetic "$newer" > "$dir/newer-$newer.lock"
  expect pass "curve25519-dalek $newer" "$dir/newer-$newer.lock"
done
expect fail "a missing lock file" "$dir/base.lock" "$dir/none.lock"
{ printf '# synthetic\nversion = 4\n'; package subtle 2.6.1; } > "$dir/without.lock"
if grep -q '^name = "curve25519-dalek"$' "$dir/without.lock"; then
  echo "check-curve25519-floor-test: the lock file without curve25519-dalek has it"; exit 1
fi
expect pass "a lock file without curve25519-dalek" "$dir/without.lock"
synthetic 5.1.0 'source = "git+https://example.invalid/curve25519-dalek#0000000"' > "$dir/git.lock"
expect fail "curve25519-dalek 5.1.0 from git" "$dir/git.lock"
synthetic 5.1.0 '' > "$dir/path.lock"
if [[ "$(grep -c '^source = ' "$dir/path.lock")" -ne 2 ]]; then
  echo "check-curve25519-floor-test: the path fixture still has a curve25519-dalek source"; exit 1
fi
expect fail "curve25519-dalek 5.1.0 without a source (a path)" "$dir/path.lock"
synthetic 5.1.0 "$registry" '' > "$dir/no-checksum.lock"
expect fail "curve25519-dalek 5.1.0 from crates.io without a checksum" "$dir/no-checksum.lock"
for bad in "$(printf 'e%.0s' {1..63})" "$(printf 'E%.0s' {1..64})" "$(printf 'g%.0s' {1..64})" ""; do
  synthetic 5.1.0 "$registry" "checksum = \"$bad\"" > "$dir/bad-checksum.lock"
  expect fail "curve25519-dalek 5.1.0 with the checksum \"${bad:0:8}...\" (${#bad} characters)" "$dir/bad-checksum.lock"
done
synthetic '' > "$dir/no-version.lock"
expect fail "a curve25519-dalek entry without a version" "$dir/no-version.lock"
expect fail "no lock file named"
expect fail "an unknown option" --all

echo "check-curve25519-floor-test: all fixtures behave"
