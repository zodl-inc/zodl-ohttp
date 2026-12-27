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
# Every curve25519-dalek release in the lock files is 5.1.0 or later (the releases before 5.1.0
# are affected by RUSTSEC-2026-0620) and comes from crates.io, locked to its registry content by a
# checksum (64 lower-case hex digits); an entry without a version is malformed and refused. `--tracked` checks every lock
# file git tracks in the repository; further lock files (the ones CI writes: the packaged
# client's, a fresh consumer's) are named as arguments. A lock file without curve25519-dalek
# passes; a lock file that does not exist is an error.
#
#   check-curve25519-floor.sh [--tracked] [<Cargo.lock>...]
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
usage() { echo "usage: check-curve25519-floor.sh [--tracked] [<Cargo.lock>...]" >&2; exit 2; }
locks=()
if [[ "${1:-}" == --tracked ]]; then
  shift
  while IFS= read -r f; do locks+=("$root/$f"); done < <(git -C "$root" ls-files '*Cargo.lock')
  [[ ${#locks[@]} -gt 0 ]] || { echo "::error title=curve25519-dalek::git tracks no lock file"; exit 1; }
fi
[[ "${1:-}" != --* ]] || usage
locks+=("$@")
[[ ${#locks[@]} -gt 0 ]] || usage
crates_io="registry+https://github.com/rust-lang/crates.io-index"
status=0
for lock in "${locks[@]}"; do
  if [[ ! -f "$lock" ]]; then
    echo "::error title=curve25519-dalek::${lock}: no such lock file"
    status=1
    continue
  fi
  # version, source and checksum (`-` for none), one line per curve25519-dalek entry
  entries="$(awk '
    function f(x) { return x == "" ? "-" : x }
    function out() { if (n == "curve25519-dalek") print f(v)" "f(src)" "f(sum) }
    /^\[\[package\]\]/ { out(); n=""; v=""; src=""; sum="" }
    /^name = /     { gsub(/"/, "", $3); n=$3 }
    /^version = /  { gsub(/"/, "", $3); v=$3 }
    /^source = /   { gsub(/"/, "", $3); src=$3 }
    /^checksum = / { gsub(/"/, "", $3); sum=$3 }
    END { out() }
  ' "$lock")"
  while read -r v src sum; do
    [[ -n "$v" ]] || continue
    if [[ "$v" == - ]]; then
      echo "::error title=curve25519-dalek::${lock}: a curve25519-dalek entry without a version"
      status=1
      continue
    fi
    IFS=. read -r major minor patch <<< "${v%%[-+]*}"
    # A pre-release of 5.1.0 (5.1.0-rc.1) is before 5.1.0.
    if (( major < 5 || (major == 5 && minor < 1) )) || [[ "$major.$minor.$patch" == 5.1.0 && "$v" == *-* ]]; then
      echo "::error title=curve25519-dalek::${lock}: curve25519-dalek ${v} is older than 5.1.0"
      status=1
    fi
    if [[ "$src" != "$crates_io" ]]; then
      echo "::error title=curve25519-dalek::${lock}: curve25519-dalek ${v} does not come from crates.io (${src})"
      status=1
    elif [[ ! "$sum" =~ ^[0-9a-f]{64}$ ]]; then
      echo "::error title=curve25519-dalek::${lock}: curve25519-dalek ${v} has no valid checksum (${sum})"
      status=1
    fi
  done <<< "$entries"
done
[[ "$status" -eq 0 ]] && echo "curve25519-dalek 5.1.0 or later, from crates.io: ${locks[*]}"
exit "$status"
