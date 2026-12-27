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
# Every curve25519-dalek release in the lock files named is 5.1.0 or later: the releases before
# 5.1.0 are affected by RUSTSEC-2026-0620. A lock file without curve25519-dalek passes; a lock
# file that does not exist is an error.
#
#   check-curve25519-floor.sh <Cargo.lock>...
set -euo pipefail

[[ $# -gt 0 ]] || { echo "usage: check-curve25519-floor.sh <Cargo.lock>..." >&2; exit 2; }
status=0
for lock in "$@"; do
  if [[ ! -f "$lock" ]]; then
    echo "::error title=curve25519-dalek::${lock}: no such lock file"
    status=1
    continue
  fi
  versions="$(awk '/^\[\[package\]\]/ {n=""} /^name = / {gsub(/"/, "", $3); n=$3} /^version = / && n == "curve25519-dalek" {gsub(/"/, "", $3); print $3}' "$lock")"
  while read -r v; do
    [[ -n "$v" ]] || continue
    IFS=. read -r major minor patch <<< "${v%%[-+]*}"
    # A pre-release of 5.1.0 (5.1.0-rc.1) is before 5.1.0.
    if (( major < 5 || (major == 5 && minor < 1) )) || [[ "$major.$minor.$patch" == 5.1.0 && "$v" == *-* ]]; then
      echo "::error title=curve25519-dalek::${lock}: curve25519-dalek ${v} is older than 5.1.0"
      status=1
    fi
  done <<< "$versions"
done
[[ "$status" -eq 0 ]] && echo "curve25519-dalek 5.1.0 or later: $*"
exit "$status"
