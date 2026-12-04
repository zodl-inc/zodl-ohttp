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
# The texts of the drafts whose Appendix A.6 vectors the client's tests read
# (`client/tests/draft_text.rs`), downloaded from the IETF archive into <dir> and checked against
# their SHA-256 in docs/pq-pins.md (table "Documents"): a text that differs fails here.
#
#   fetch-pq-drafts.sh <dir>
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $# -eq 1 ]] || { echo "usage: fetch-pq-drafts.sh <dir>" >&2; exit 2; }
dir="$1"
mkdir -p "$dir"
for doc in draft-ietf-hpke-pq-04 draft-ietf-hpke-pq-05; do
  want="$(awk -v d="$doc" -F'|' '{gsub(/[ `]/, "", $2); gsub(/[ `]/, "", $3)} $2 == d {print $3}' "$root/docs/pq-pins.md")"
  if [[ ! "$want" =~ ^[0-9a-f]{64}$ ]]; then
    echo "::error title=pq-drafts::no SHA-256 of ${doc} in docs/pq-pins.md"
    exit 1
  fi
  curl -sSf --retry 3 --max-time 60 -o "$dir/$doc.txt" "https://www.ietf.org/archive/id/$doc.txt"
  got="$(sha256sum "$dir/$doc.txt" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    echo "::error title=pq-drafts::${doc}.txt has SHA-256 ${got}, docs/pq-pins.md pins ${want}"
    exit 1
  fi
done
echo "draft texts as pinned in docs/pq-pins.md: $dir"
