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
# The crates that implement the hybrid suite's construction (`docs/pq-pins.md`, table "Crates"),
# checked in Cargo lock files: each must resolve the version and checksum of the table, and no
# other release of the same semver-compatible line (`0.x`, or the major version from 1 on). A crate
# of two lines in the table (`sha2 0.10` and `0.11`) has a row for each.
#
#   check-pq-pins.sh <Cargo.lock>...
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="$(awk '/^## Crates/{on=1} on && /^\| [a-z0-9-]+ \| [0-9]/{gsub(/`/,""); print $2" "$4" "$6}' "$root/docs/pq-pins.md")"
if [[ -z "$pins" ]]; then
  echo "::error title=pq-pins::no crate table in docs/pq-pins.md"
  exit 1
fi
[[ $# -gt 0 ]] || { echo "usage: check-pq-pins.sh <Cargo.lock>..." >&2; exit 2; }

# The semver-compatible line of a version: 0.0.z, 0.y, or x.
line() {
  local major minor patch
  IFS=. read -r major minor patch <<< "${1%%[-+]*}"
  if [[ "$major" != 0 ]]; then echo "$major"
  elif [[ "$minor" != 0 ]]; then echo "0.$minor"
  else echo "0.0.$patch"; fi
}

status=0
for lock in "$@"; do
  # name version checksum, one line per package of the lock file
  packages="$(awk '
    /^\[\[package\]\]/ { if (name != "") print name" "version" "sum; name=""; version=""; sum="-" }
    /^name = /     { gsub(/"/, "", $3); name=$3 }
    /^version = /  { gsub(/"/, "", $3); version=$3 }
    /^checksum = / { gsub(/"/, "", $3); sum=$3 }
    END { if (name != "") print name" "version" "sum }
  ' "$lock")"
  while read -r name version checksum; do
    want="$(line "$version")"
    found=""
    while read -r n v c; do
      [[ -n "$n" && "$(line "$v")" == "$want" ]] && found+="${found:+, }$n $v $c"
    done < <(printf '%s\n' "$packages" | awk -v n="$name" '$1 == n')
    if [[ "$found" != "$name $version $checksum" ]]; then
      echo "::error title=pq-pins::${lock}: ${name} must be exactly ${version} (${checksum}), found: ${found:-none}"
      status=1
    fi
  done <<< "$pins"
done
[[ "$status" -eq 0 ]] && echo "construction crates as pinned in docs/pq-pins.md: $*"
exit "$status"
