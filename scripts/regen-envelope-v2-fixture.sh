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
# Reproduces client/testdata/envelope-v2-committed.b64 from the revision <rev> (for its origin:
# a revision of ed25519-dalek 2.2.0, such as the merge base with main before the move to
# ed25519-dalek 3) and compares it byte for byte with the committed file. The revision's tree
# gets this revision's client/tests/envelope_v2.rs (its helpers issue the envelope at the test's
# fixed time from fixed keys) and one test that writes the envelope; nothing else of it changes.
# Prints the revision, its ed25519-dalek version and the SHA-256 of both; exits 0 only when they
# are the same bytes. Builds with cargo: run it on a build host.
#
#   regen-envelope-v2-fixture.sh <rev>
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: regen-envelope-v2-fixture.sh <rev>" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rev="$(git -C "$root" rev-parse --verify "$1^{commit}")"
committed="$root/client/testdata/envelope-v2-committed.b64"
[[ -f "$committed" ]] || { echo "regen-envelope-v2-fixture: no $committed" >&2; exit 1; }
work="$(mktemp -d)"
cleanup() { git -C "$root" worktree remove --force "$work/tree" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

git -C "$root" worktree add --detach --quiet "$work/tree" "$rev"
dalek="$(awk '/^name = "ed25519-dalek"$/ {getline; gsub(/"/, "", $3); print $3}' "$work/tree/client/Cargo.lock")"
cp "$root/client/tests/envelope_v2.rs" "$work/tree/client/tests/envelope_v2.rs"
cat >> "$work/tree/client/tests/envelope_v2.rs" <<'RS'

#[test]
fn regen_envelope_v2_fixture() {
    let out = std::env::var("OHTTP_ENVELOPE_V2_OUT").unwrap();
    let issued = signer(1, 1).sign_at(COMMITTED_AT).unwrap();
    let text = base64::engine::general_purpose::STANDARD.encode(&issued);
    std::fs::write(out, format!("{text}\n")).unwrap();
}
RS
(cd "$work/tree/client" && OHTTP_ENVELOPE_V2_OUT="$work/regenerated.b64" \
  cargo test --locked --features unstable-anti-rollback --test envelope_v2 -- --exact regen_envelope_v2_fixture) \
  2>&1 | tee "$work/test.log"
# Exactly the one generating test ran and passed, and it wrote an envelope.
if ! grep -q '^test result: ok\. 1 passed; 0 failed;' "$work/test.log"; then
  echo "regen-envelope-v2-fixture: the generating test did not run exactly once and pass" >&2
  exit 1
fi
if [[ ! -s "$work/regenerated.b64" ]] || [[ "$(base64 -d < "$work/regenerated.b64" | wc -c)" -eq 0 ]]; then
  echo "regen-envelope-v2-fixture: the generating test wrote no envelope" >&2
  exit 1
fi

digest() { base64 -d < "$1" | sha256sum | cut -d' ' -f1; }
echo "revision:        $rev (ed25519-dalek ${dalek:-none})"
echo "regenerated:     $(digest "$work/regenerated.b64") ($(base64 -d < "$work/regenerated.b64" | wc -c) bytes)"
echo "committed:       $(digest "$committed") ($(base64 -d < "$committed" | wc -c) bytes)"
if cmp -s <(base64 -d < "$work/regenerated.b64") <(base64 -d < "$committed"); then
  echo "regen-envelope-v2-fixture: the same bytes"
else
  echo "regen-envelope-v2-fixture: the bytes differ" >&2
  exit 1
fi
