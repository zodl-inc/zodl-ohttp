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
# The Rust toolchain pin of rust-toolchain.toml, checked where it is repeated.
#
#   check-toolchain.sh files   every Rust builder image (`FROM rust:<channel>-...` in each
#                              Dockerfile) names the channel of rust-toolchain.toml
#   check-toolchain.sh rustc   the `rustc` on PATH (as rustup selects it here) is that channel
#
# The channel is read from rust-toolchain.toml next to this script's directory, so the check
# also works from a directory outside the repository (the packaged client crate).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
channel="$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' "$root/rust-toolchain.toml")"
if [[ ! "$channel" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error title=toolchain::rust-toolchain.toml names no exact channel (got '${channel}')"
  exit 1
fi

case "${1:-}" in
  files)
    status=0
    for file in gateway/Dockerfile relay-simulator/Dockerfile e2e-client/Dockerfile; do
      builders="$(grep -c '^FROM rust:' "$root/$file" || true)"
      pinned="$(grep -c "^FROM rust:${channel}-" "$root/$file" || true)"
      if [[ "$builders" -eq 0 || "$builders" -ne "$pinned" ]]; then
        echo "::error file=${file},title=toolchain::a Rust builder image is not rust:${channel}"
        status=1
      fi
    done
    [[ "$status" -eq 0 ]] && echo "every Rust builder image is rust:${channel}"
    exit "$status"
    ;;
  rustc)
    version="$(rustc --version)"
    echo "$version"
    if [[ "$version" != "rustc ${channel} "* ]]; then
      echo "::error title=toolchain::rustc is not ${channel} (rust-toolchain.toml)"
      exit 1
    fi
    ;;
  *)
    echo "usage: check-toolchain.sh files|rustc" >&2
    exit 2
    ;;
esac
