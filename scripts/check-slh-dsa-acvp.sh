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
# The SLH-DSA-SHA2-256s known-answer vectors of the tests (docs/vectors/slh-dsa-sha2-256s-acvp.json)
# against their source: NIST's ACVP files at the pinned commit are fetched, each checked against
# its SHA-256, extracted again by scripts/extract-slh-dsa-acvp.py and compared byte for byte with
# the file in the repository, whose own SHA-256 is pinned too (docs/pq-pins.md).
#
#   check-slh-dsa-acvp.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
extract_sha256=0b13f16ca037e26d2f028aa2601a55447351c0ded9258eba3f753c4b24063ed0
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

file="$root/docs/vectors/slh-dsa-sha2-256s-acvp.json"
echo "$extract_sha256  $file" | sha256sum -c --quiet - \
  || { echo "::error title=slh-dsa-acvp::$file is not the pinned extract"; exit 1; }

while read -r name sha256; do
  curl -fsSL --retry 3 -o "$dir/$name.json" "$base/SLH-DSA-$name-FIPS205/internalProjection.json"
  echo "$sha256  $dir/$name.json" | sha256sum -c --quiet - \
    || { echo "::error title=slh-dsa-acvp::SLH-DSA-$name-FIPS205 is not the pinned file"; exit 1; }
done <<'FILES'
keyGen 37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592
sigGen 88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347
sigVer fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0
FILES

python3 -I "$root/scripts/extract-slh-dsa-acvp.py" "$commit" \
  "$dir/keyGen.json" "$dir/sigGen.json" "$dir/sigVer.json" "$dir/extract.json"
cmp "$dir/extract.json" "$file" \
  || { echo "::error title=slh-dsa-acvp::the extract differs from the ACVP files"; exit 1; }
echo "SLH-DSA vectors: $file is the extract of ACVP-Server $commit"
