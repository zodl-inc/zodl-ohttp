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
# The client's dependency graph for all targets and all features (a superset of what any wallet
# build links), compared with the checked-in client/dependency-graph.txt: every crate of its normal
# and build dependencies (name, version, source, enabled features) with `--target all`, with the
# default features and with all features, flattened and sorted. The checkout's root is written `<root>` and the client's own
# version `<version>`, so a release bump alone changes nothing.
#
#   check-client-dependency-graph.sh               compare (exit 0 same, 1 changed, 2 error)
#   check-client-dependency-graph.sh --update      rewrite client/dependency-graph.txt
#   check-client-dependency-graph.sh --normalise <root> < tree   (for the fixtures)
#
# A change is accepted by committing the regenerated file: its diff is what the review sees.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
expected=$root/client/dependency-graph.txt

normalise() {
    ROOT=$1 perl -pe 's/\Q$ENV{ROOT}\E/<root>/g; s/ \(\*\)$//;
        s/^(\S+) v\S+( \(<root>\/client\))/$1 v<version>$2/'
}
if [ "${1:-}" = --normalise ]; then
    normalise "$2"
    exit 0
fi

graph() {
    local sel out
    for sel in "" --all-features; do
        echo "# ${sel:-default features}"
        # shellcheck disable=SC2086 # $sel: one flag or none
        out=$(cd "$root/client" && cargo tree --locked -e no-dev --target all $sel \
            --prefix none --format '{p} [{f}]') || return 2
        printf '%s\n' "$out" | normalise "$root" | LC_ALL=C sort -u || return 2
    done
}
actual=$(graph) || exit 2

if [ "${1:-}" = --update ]; then
    printf '%s\n' "$actual" > "$expected"
    exit 0
fi
rc=0
diff -u "$expected" <(printf '%s\n' "$actual") || rc=$?
[ "$rc" != 0 ] || exit 0
[ "$rc" = 1 ] || exit 2
echo "the client's dependency graph changed (diff above). If intended: run $0 --update and commit client/dependency-graph.txt" >&2
exit 1
