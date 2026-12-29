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
# of two lines has a row for each (`sha2 0.11` in "Crates", `sha2 0.10` in the signer's table).
#
# With `--envelope-v2` the crates of the version 2 envelope (table "Crates of the version 2
# envelope") are checked too: for the lock files of builds with the client's feature
# `unstable-anti-rollback`, and the gateway's; with `--signer` the crate the gateway signs it with
# (table "Crate of the version 2 envelope's signer"), for the gateway's lock files. With
# `--only-file=<file>` (for a build that shares some of the crates without the suite, the
# integrations: scripts/pq-pins-integrations.txt) checks only the rows the file names, one per
# line as crate and semver line (`sha2@0.11`; `#` starts a comment): each must be in the lock file
# at its version and checksum, alone on its line. A row the file does not name is skipped, unless
# the lock file has a release on its line: then the list is stale, and that fails too. A name that
# is no row of the table, or a row named twice, is a usage error (exit 2).
#
#   check-pq-pins.sh [--envelope-v2] [--signer] [--relay-weights-v2] [--only-file=<file>] <Cargo.lock>...
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
table() { # <heading>
  awk -v h="$1" '/^## /{on=($0 == h)} on && /^\| [a-z0-9-]+ \| [0-9]/{gsub(/`/,""); print $2" "$4" "$6}' "$root/docs/pq-pins.md"
}
pins="$(table "## Crates")"
if [[ -z "$pins" ]]; then
  echo "::error title=pq-pins::no crate table in docs/pq-pins.md"
  exit 1
fi
added=""
only=""
only_file=""
add() { # <heading>, once
  local rows
  [[ "$added" == *"[$1]"* ]] && return
  added+="[$1]"
  rows="$(table "$1")"
  [[ -n "$rows" ]] || { echo "::error title=pq-pins::no table \"$1\" in docs/pq-pins.md"; exit 1; }
  pins+=$'\n'"$rows"
}
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --envelope-v2) add "## Crates of the version 2 envelope" ;;
    --signer) add "## Crate of the version 2 envelope's signer" ;;
    --relay-weights-v2) add "## Crate of the version 2 relay weights object" ;;
    --only-file=*)
      only_file="${1#--only-file=}"
      [[ -f "$only_file" ]] || { echo "check-pq-pins.sh: --only-file: no such file: $only_file" >&2; exit 2; }
      only="$(awk '{sub(/#.*/, ""); gsub(/[[:space:]]/, "")} $0 != "" {printf "%s%s", sep, $0; sep=","}' "$only_file")"
      [[ -n "$only" ]] || { echo "check-pq-pins.sh: --only-file: $only_file names no row" >&2; exit 2; }
      twice="$(tr , '\n' <<< "$only" | sort | uniq -d | paste -sd, -)"
      [[ -z "$twice" ]] || { echo "check-pq-pins.sh: --only-file: $only_file names twice: $twice" >&2; exit 2; }
      ;;
    *) echo "usage: check-pq-pins.sh [--envelope-v2] [--signer] [--relay-weights-v2] [--only-file=<file>] <Cargo.lock>..." >&2; exit 2 ;;
  esac
  shift
done
[[ $# -gt 0 ]] || { echo "usage: check-pq-pins.sh [--envelope-v2] [--signer] [--relay-weights-v2] [--only-file=<file>] <Cargo.lock>..." >&2; exit 2; }

# The semver-compatible line of a version: 0.0.z, 0.y, or x.
line() {
  local major minor patch
  IFS=. read -r major minor patch <<< "${1%%[-+]*}"
  if [[ "$major" != 0 ]]; then echo "$major"
  elif [[ "$minor" != 0 ]]; then echo "0.$minor"
  else echo "0.0.$patch"; fi
}

all_pins="$pins"
if [[ -n "$only" ]]; then
  kept=""
  IFS=, read -r -a wanted <<< "$only"
  for w in "${wanted[@]}"; do
    row="$(while read -r n v c; do [[ "$n@$(line "$v")" == "$w" ]] && echo "$n $v $c"; done <<< "$pins"; true)"
    [[ -n "$row" ]] || { echo "check-pq-pins.sh: --only-file: $w is no row of docs/pq-pins.md" >&2; exit 2; }
    kept+="${kept:+$'\n'}$row"
  done
  pins="$kept"
fi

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
  if [[ -n "$only" ]]; then
    # A row the list does not name, with a release on its line in the lock file: a stale list.
    while read -r name version checksum; do
      want="$(line "$version")"
      [[ ",$only," == *",$name@$want,"* ]] && continue
      while read -r n v c; do
        if [[ -n "$n" && "$(line "$v")" == "$want" ]]; then
          echo "::error title=pq-pins::${lock}: ${name}@${want} is a row of docs/pq-pins.md and the lock file has ${n} ${v}, but ${only_file} does not name it"
          status=1
        fi
      done < <(printf '%s\n' "$packages" | awk -v n="$name" '$1 == n')
    done <<< "$all_pins"
  fi
done
[[ "$status" -eq 0 ]] && echo "construction crates as pinned in docs/pq-pins.md: $*"
exit "$status"
