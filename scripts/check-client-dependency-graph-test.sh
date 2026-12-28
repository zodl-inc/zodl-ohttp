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
# Fixtures for check-client-dependency-graph.sh, each on a copy of HEAD (a worktree): the
# normalisation; HEAD matches its snapshot; a lock-only move of a crate fails with that crate in
# the diff and passes after --update; a dev-dependency change alone and a client version bump
# alone pass.
#
#   check-client-dependency-graph-test.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
dir="$(mktemp -d)"
worktrees=()
cleanup() {
    for w in "${worktrees[@]}"; do git -C "$root" worktree remove --force "$w" >/dev/null 2>&1 || true; done
    rm -rf "$dir"
}
trap cleanup EXIT
copy() {
    git -C "$root" worktree add --detach --quiet "$dir/$1" HEAD
    worktrees+=("$dir/$1")
}
fail() { echo "FAIL: $1" >&2; exit 1; }
check() { bash "$dir/$1/scripts/check-client-dependency-graph.sh" "${@:2}"; }

# 1. Normalisation: the root, `(*)`, and only the client package at <root>/client.
printf '%s\n' 'zodl-ohttp-client v3.0.0 (/x/r/client) [default]' \
    'zodl-ohttp-client v3.0.0 (/x/r/other) [default]' 'log v0.4.34 [std] (*)' |
    bash "$root/scripts/check-client-dependency-graph.sh" --normalise /x/r > "$dir/norm.txt"
printf '%s\n' 'zodl-ohttp-client v<version> (<root>/client) [default]' \
    'zodl-ohttp-client v3.0.0 (<root>/other) [default]' 'log v0.4.34 [std]' | cmp -s - "$dir/norm.txt" ||
    fail "normalisation: $(cat "$dir/norm.txt")"
echo "ok: normalisation"

# 2. HEAD matches its snapshot.
copy same
check same > "$dir/same.log" 2>&1 || { cat "$dir/same.log" >&2; fail "HEAD does not match its snapshot"; }
echo "ok: HEAD matches client/dependency-graph.txt"

# 3. A lock-only move: the first of these crates whose previous patch release the requirements allow.
copy moved
moved=""
for crate in log itoa memchr pin-project-lite bytes; do
    version=$(grep -A1 "^name = \"$crate\"$" "$dir/moved/client/Cargo.lock" | sed -n 's/^version = "\(.*\)"/\1/p' | head -n1) || true
    patch=${version##*.}
    [ -n "$version" ] && [ "$patch" -gt 0 ] || continue
    if (cd "$dir/moved/client" && cargo update --quiet -p "$crate@$version" --precise "${version%.*}.$((patch - 1))") 2>/dev/null; then
        moved="$crate $version"
        break
    fi
done
[ -n "$moved" ] || { echo "fixture precondition failed: no crate could be moved" >&2; exit 2; }
rc=0
check moved > "$dir/moved.log" 2>&1 || rc=$?
[ "$rc" = 1 ] || { cat "$dir/moved.log" >&2; fail "a lock-only move ($moved): exit $rc, expected 1"; }
grep -q "^-${moved% *} v${moved#* } " "$dir/moved.log" || { cat "$dir/moved.log" >&2; fail "the moved crate is not in the diff"; }
grep -q -- "--update" "$dir/moved.log"
check moved --update
check moved > /dev/null || fail "after --update"
echo "ok: a lock-only move ($moved) fails with exit 1, passes after --update"

# 4. A dev dependency of the client, alone (already in the lock file).
copy dev
printf '\n[dev-dependencies.fixture-only-dev-dependency-marker]\npackage = "itoa"\nversion = "1"\n' >> "$dir/dev/client/Cargo.toml"
(cd "$dir/dev/client" && cargo metadata --quiet --format-version 1 > /dev/null)
check dev > "$dir/dev.log" 2>&1 || { cat "$dir/dev.log" >&2; fail "a dev dependency change"; }
echo "ok: a dev dependency change alone passes"

# 5. A client version bump alone.
copy bumped
sed -i '0,/^version = "/s/^version = "\([0-9]*\)\.\([0-9]*\)\.\([0-9]*\)"$/version = "\1.\2.9\3"/' "$dir/bumped/client/Cargo.toml"
(cd "$dir/bumped/client" && cargo metadata --quiet --format-version 1 > /dev/null)
git -C "$dir/bumped" diff --quiet -- client/Cargo.lock && { echo "fixture precondition failed: no version bump" >&2; exit 2; }
check bumped > "$dir/bumped.log" 2>&1 || { cat "$dir/bumped.log" >&2; fail "a client version bump"; }
echo "ok: a client version bump alone passes"
