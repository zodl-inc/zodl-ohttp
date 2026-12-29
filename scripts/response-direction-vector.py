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

"""The response direction's vector of `the_response_direction_matches_an_independent_computation`
(client/src/chunked.rs), computed without the Rust crates: draft-ietf-ohai-chunked-ohttp-08 §6.2
with HKDF written here over the standard library's HMAC and the AES-GCM of the `cryptography`
package (pip install cryptography).

    response-direction-vector.py
        print, for the classic and the hybrid suite, the response key, the base nonce and the two
        sealed chunks of the test (counter 0 "a response chunk" without AAD, counter 1 empty with
        AAD "final"), from the test's fixed enc, export secret and response nonce.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def hkdf(hash_fn, salt, ikm, info, length):
    prk = hmac.new(salt, ikm, hash_fn).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hash_fn).digest()
        out += block
        counter += 1
    return out[:length]


# suite, hash, key length, enc length, export secret length, response nonce length
SUITES = [
    ("classic", hashlib.sha256, 16, 32, 16, 16),
    ("hybrid", hashlib.sha384, 32, 1665, 32, 32),
]

for name, hash_fn, key_len, enc_len, secret_len, nonce_len in SUITES:
    enc = bytes((i * 7 + 1) & 0xFF for i in range(enc_len))
    secret = bytes((0x40 + i) & 0xFF for i in range(secret_len))
    response_nonce = bytes((0xA0 + i) & 0xFF for i in range(nonce_len))
    salt = enc + response_nonce
    key = hkdf(hash_fn, salt, secret, b"key", key_len)
    base = hkdf(hash_fn, salt, secret, b"nonce", 12)

    def chunk_nonce(counter):
        nonce = bytearray(base)
        for i, b in enumerate(counter.to_bytes(8, "big")):
            nonce[4 + i] ^= b
        return bytes(nonce)

    aead = AESGCM(key)
    chunk = aead.encrypt(chunk_nonce(0), b"a response chunk", b"")
    last = aead.encrypt(chunk_nonce(1), b"", b"final")
    print(f"{name}: key {key.hex()} nonce {base.hex()}")
    print(f"  chunk {chunk.hex()}")
    print(f"  last  {last.hex()}")
