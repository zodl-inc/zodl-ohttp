#!/usr/bin/env python3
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
# The SLH-DSA-SHA2-256s test groups of NIST's ACVP vectors (usnistgov/ACVP-Server,
# gen-val/json-files, the internalProjection.json of SLH-DSA-keyGen-FIPS205,
# SLH-DSA-sigGen-FIPS205 and SLH-DSA-sigVer-FIPS205) that the version 2 envelope's profile
# uses, written to docs/vectors/slh-dsa-sha2-256s-acvp.json:
#
#   keyGen: every SLH-DSA-SHA2-256s test;
#   sigGen: the deterministic pure groups with the external interface (with a context) and the
#           first two tests of the hedged one;
#   sigVer: the pure group with the external interface.
#
#   extract-slh-dsa-acvp.py <ACVP-Server commit> <keyGen.json> <sigGen.json> <sigVer.json> <out>
import hashlib
import json
import sys


def load(path):
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest(), json.loads(data)


def groups(doc, want):
    out = []
    for g in doc["testGroups"]:
        if g.get("parameterSet") != "SLH-DSA-SHA2-256s":
            continue
        if not all(g.get(k) == v for k, v in want.items()):
            continue
        out.append(g)
    return out


def main():
    commit, keygen_path, siggen_path, sigver_path, out_path = sys.argv[1:6]
    keygen_sha, keygen = load(keygen_path)
    siggen_sha, siggen = load(siggen_path)
    sigver_sha, sigver = load(sigver_path)
    result = {
        "source": "https://github.com/usnistgov/ACVP-Server",
        "commit": commit,
        "files": {
            "gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json": keygen_sha,
            "gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json": siggen_sha,
            "gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json": sigver_sha,
        },
        "keyGen": [],
        "sigGen": [],
        "sigVer": [],
    }
    for g in groups(keygen, {}):
        for t in g["tests"]:
            result["keyGen"].append(
                {k: t[k] for k in ("tcId", "skSeed", "skPrf", "pkSeed", "sk", "pk")}
            )
    for g in groups(siggen, {"signatureInterface": "external", "preHash": "pure"}):
        tests = g["tests"] if g["deterministic"] else g["tests"][:2]
        for t in tests:
            entry = {k: t[k] for k in ("tcId", "sk", "pk", "message", "context", "signature")}
            entry["tgId"] = g["tgId"]
            entry["deterministic"] = g["deterministic"]
            if not g["deterministic"]:
                entry["additionalRandomness"] = t["additionalRandomness"]
            result["sigGen"].append(entry)
    for g in groups(sigver, {"signatureInterface": "external", "preHash": "pure"}):
        for t in g["tests"]:
            entry = {
                k: t[k]
                for k in ("tcId", "pk", "message", "context", "signature", "testPassed", "reason")
            }
            entry["tgId"] = g["tgId"]
            result["sigVer"].append(entry)
    with open(out_path, "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
        f.write("\n")


main()
