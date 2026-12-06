// Copyright © 2026 Znewco, Inc. (d/b/a Zcash Open Development Lab)
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of ZODL OHTTP.
//
// ZODL OHTTP is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License,
// version 3 only, as published by the Free Software Foundation.
//
// ZODL OHTTP is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// Affero General Public License for more details.
//
// Commercial licensing: see COMMERCIAL-LICENSE.md.

//! The version 2 relay weights object (`docs/relay-weights.md`, "Version 2") the version 2
//! envelope carries (`configs_v2_relay_weights_file`): read from a file like the version 1
//! block ([`crate::relay_weights::RelayWeightsFile`]: at startup and every 10 s in the
//! background, a failed read keeps what was read before), and put into the envelope of every
//! slot the gateway signs from then on ([`crate::signing_v2`]).
//!
//! The gateway holds no key to check the object's signatures, and does not need one: clients
//! check the object on its own, with the relay weights keys, and an object they refuse never
//! costs them the key configuration. The file is read as a binary object (no whitespace is
//! removed) and served only when its layout reads, it is of the gateway's network and its
//! validity window is ordered; it is never edited. A missing or empty file means no object.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::relay_weights::{BlockFile, Kind};

/// The object's first bytes.
pub const MAGIC: &[u8; 8] = b"ZOHTTPW2";
/// Its version byte.
pub const VERSION: u8 = 2;
/// The `alg` ids of its two signatures, in their order: Ed25519, then ML-DSA-87.
pub const SIG_ALG_ED25519: u8 = 0x01;
/// See [`SIG_ALG_ED25519`].
pub const SIG_ALG_ML_DSA_87: u8 = 0x03;
/// The length of an ML-DSA-87 signature.
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;
/// The most relays an object names.
pub const MAX_RELAYS: usize = 16;
/// The longest network name an object carries.
const MAX_NETWORK_BYTES: usize = 16;
/// The longest an object can be (what clients accept): 16 relays and a network name of 16
/// bytes.
pub const MAX_OBJECT_BYTES: usize = 8
    + 1
    + 1
    + MAX_NETWORK_BYTES
    + 4 * 8
    + 32
    + 1
    + 2 * MAX_RELAYS
    + (1 + 32 + 64)
    + (1 + 32 + ML_DSA_87_SIGNATURE_BYTES);

/// A version 2 object as read from the file: its bytes, served as they are, and the fields the
/// gateway looks at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectV2 {
    bytes: Arc<[u8]>,
    seq: u64,
    not_before: u64,
    not_after: u64,
    id: [u8; 32],
}

impl ObjectV2 {
    /// The object's bytes, exactly as the file holds them.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Its `seq` (the signing time).
    pub fn seq(&self) -> u64 {
        self.seq
    }
    /// Start of its validity, Unix seconds (not checked against the clock).
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    /// End of its validity, Unix seconds.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
    /// Its id: the SHA-256 of its transcript, as the signer logs it, in hex.
    pub fn id_hex(&self) -> String {
        hex::encode(self.id)
    }
    /// Whether its validity overlaps the window `not_before..not_after` (of an envelope): an
    /// object with none of its validity inside the window is not put into that envelope.
    pub fn overlaps(&self, not_before: u64, not_after: u64) -> bool {
        self.not_before < not_after && not_before < self.not_after
    }
}

/// `bytes` as the version 2 object of `network`: the layout of `docs/relay-weights.md`
/// ("Layout"), exactly, with no trailing byte; the network named in it must be `network`, `n`
/// 1 to 16, `not_before` below `not_after` and the signature ids `0x01` then `0x03`. The
/// weights, the exclusions, the relay list fingerprint and the signatures are left to the
/// clients. An empty file is no object.
pub fn parse_object(bytes: &[u8], network: &str) -> BlockFile<ObjectV2> {
    if bytes.is_empty() {
        return BlockFile::Absent;
    }
    match read(bytes, network) {
        Ok(object) => BlockFile::Block(object),
        Err(why) => BlockFile::Invalid(why),
    }
}

fn read(bytes: &[u8], network: &str) -> Result<ObjectV2, &'static str> {
    if bytes.len() > MAX_OBJECT_BYTES {
        return Err("larger than a version 2 object");
    }
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], &'static str> {
        let end = at
            .checked_add(n)
            .filter(|&end| end <= bytes.len())
            .ok_or("truncated")?;
        let out = &bytes[at..end];
        at = end;
        Ok(out)
    };
    let u64_of = |b: &[u8]| u64::from_be_bytes(b.try_into().expect("8 bytes"));
    if take(8)? != MAGIC {
        return Err("not a version 2 object");
    }
    if take(1)? != [VERSION] {
        return Err("not a version 2 object");
    }
    let network_len = usize::from(take(1)?[0]);
    if !(1..=MAX_NETWORK_BYTES).contains(&network_len) {
        return Err("network name out of range");
    }
    if take(network_len)? != network.as_bytes() {
        return Err("for another network");
    }
    let _key_generation = take(8)?;
    let seq = u64_of(take(8)?);
    let not_before = u64_of(take(8)?);
    let not_after = u64_of(take(8)?);
    let _set = take(32)?;
    let n = usize::from(take(1)?[0]);
    if !(1..=MAX_RELAYS).contains(&n) {
        return Err("relay count out of range");
    }
    let _weights = take(n)?;
    let _exclude = take(n)?;
    let transcript_end = 75 + network_len + 2 * n;
    if take(1)? != [SIG_ALG_ED25519] {
        return Err("signature algorithm");
    }
    take(32 + 64)?;
    if take(1)? != [SIG_ALG_ML_DSA_87] {
        return Err("signature algorithm");
    }
    take(32 + ML_DSA_87_SIGNATURE_BYTES)?;
    if at != bytes.len() {
        return Err("trailing bytes");
    }
    if not_before >= not_after {
        return Err("validity window out of order");
    }
    Ok(ObjectV2 {
        bytes: Arc::from(bytes),
        seq,
        not_before,
        not_after,
        id: Sha256::digest(&bytes[..transcript_end]).into(),
    })
}

impl Kind for ObjectV2 {
    const MAX_FILE_BYTES: u64 = MAX_OBJECT_BYTES as u64;
    const TOO_LARGE: &'static str = "larger than a version 2 object";

    fn parse(bytes: &[u8], network: &str) -> BlockFile<Self> {
        parse_object(bytes, network)
    }

    fn same(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }

    fn init_metrics(network: &str) {
        crate::health::init_relay_weights_v2_refresh_failures(network);
    }

    fn refresh_failed(network: &str, reason: &'static str) {
        crate::health::record_relay_weights_v2_refresh_failure(network, reason);
    }

    fn report(network: &str, read: &BlockFile<Self>) {
        match read {
            BlockFile::Absent => {
                info!(
                    network,
                    "relay weights v2: no object file, none put into the version 2 envelope"
                );
                crate::health::record_relay_weights_v2(network, "absent", 0);
            }
            BlockFile::Block(object) => {
                info!(
                    network,
                    seq = object.seq,
                    not_after = object.not_after,
                    id = %object.id_hex(),
                    bytes = object.bytes.len(),
                    "relay weights v2: object read; carried in the version 2 envelope from the next slot signed whose validity it overlaps"
                );
                crate::health::record_relay_weights_v2(network, "served", object.not_after);
            }
            BlockFile::Invalid(why) => {
                warn!(
                    network,
                    why, "relay weights v2: the object file is not served"
                );
                crate::health::record_relay_weights_v2(network, "invalid", 0);
            }
        }
    }

    fn record_unreadable(network: &str) {
        crate::health::record_relay_weights_v2(network, "invalid", 0);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The client library's published vector (`docs/relay-weights-v2-test-vector.json`): the
    /// objects of `testnet`, `[50, 50]` and `[100, 0]` with the second relay excluded, valid
    /// from 1,699,999,700 to 1,702,591,700.
    pub(crate) fn vector_objects() -> Vec<Vec<u8>> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../docs/relay-weights-v2-test-vector.json"
        );
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        v["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| hex::decode(b["block_hex"].as_str().unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn the_vector_objects_are_read_as_they_are() {
        let ids = [
            "58e0a9ceff2b6d6994ff77d771418b96b26acf019be80a21ebbfd5a827d9bf00",
            "1ef8cc292f7d2dfcfc9137a0a7207c91470f068c0877ca40766b53b3d9f6521c",
        ];
        for (bytes, id) in vector_objects().iter().zip(ids) {
            let BlockFile::Block(object) = parse_object(bytes, "testnet") else {
                panic!("not an object");
            };
            assert_eq!(object.bytes(), bytes.as_slice());
            assert_eq!(object.id_hex(), id);
            assert_eq!(
                (object.seq(), object.not_before(), object.not_after()),
                (1_700_000_000, 1_699_999_700, 1_702_591_700)
            );
            assert!(object.overlaps(1_699_999_000, 1_700_000_000));
            assert!(!object.overlaps(1_702_591_700, 1_702_600_000));
            assert!(!object.overlaps(1_699_000_000, 1_699_999_700));
            assert!(bytes.len() <= MAX_OBJECT_BYTES);
        }
    }

    #[test]
    fn anything_else_is_not_served() {
        let good = vector_objects().remove(0);
        assert_eq!(parse_object(b"", "testnet"), BlockFile::Absent);
        assert_eq!(
            parse_object(&good, "mainnet"),
            BlockFile::Invalid("for another network")
        );
        let mutate = |at: usize, value: u8| {
            let mut b = good.clone();
            b[at] = value;
            b
        };
        let transcript = 75 + 7 + 4;
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (mutate(0, b'Y'), "not a version 2 object"),
            (mutate(8, 1), "not a version 2 object"),
            (mutate(9, 0), "network name out of range"),
            (mutate(9, 17), "network name out of range"),
            (mutate(81, 0), "relay count out of range"),
            (mutate(81, 17), "relay count out of range"),
            (mutate(transcript, 0x02), "signature algorithm"),
            (mutate(transcript + 97, 0x04), "signature algorithm"),
            ([good.as_slice(), &[0]].concat(), "trailing bytes"),
            (good[..good.len() - 1].to_vec(), "truncated"),
            (good[..40].to_vec(), "truncated"),
            (b"\n".to_vec(), "truncated"),
            (
                vec![0; MAX_OBJECT_BYTES + 1],
                "larger than a version 2 object",
            ),
        ];
        for (bytes, why) in cases {
            assert_eq!(
                parse_object(&bytes, "testnet"),
                BlockFile::Invalid(why),
                "{why}"
            );
        }
        // not_before at or after not_after (not_before is bytes 33..41, not_after 41..49).
        let mut swapped = good.clone();
        let (nb, na) = (swapped[33..41].to_vec(), swapped[41..49].to_vec());
        swapped[33..41].copy_from_slice(&na);
        swapped[41..49].copy_from_slice(&nb);
        assert_eq!(
            parse_object(&swapped, "testnet"),
            BlockFile::Invalid("validity window out of order")
        );
    }

    #[test]
    fn the_longest_object_is_read_and_one_byte_more_is_not() {
        // 16 relays and a 16-byte network name: exactly MAX_OBJECT_BYTES.
        let network = "sixteen-bytes-ok";
        let mut b = MAGIC.to_vec();
        b.push(VERSION);
        b.push(16);
        b.extend_from_slice(network.as_bytes());
        b.extend_from_slice(&1u64.to_be_bytes());
        b.extend_from_slice(&5u64.to_be_bytes());
        b.extend_from_slice(&4u64.to_be_bytes());
        b.extend_from_slice(&9u64.to_be_bytes());
        b.extend_from_slice(&[0x11; 32]);
        b.push(16);
        b.extend_from_slice(&[6; 16]);
        b.extend_from_slice(&[0; 16]);
        b.push(SIG_ALG_ED25519);
        b.extend_from_slice(&[0x22; 32 + 64]);
        b.push(SIG_ALG_ML_DSA_87);
        b.extend_from_slice(&[0x33; 32 + ML_DSA_87_SIGNATURE_BYTES]);
        assert_eq!(b.len(), MAX_OBJECT_BYTES);
        let BlockFile::Block(object) = parse_object(&b, network) else {
            panic!("the longest object was not read");
        };
        assert_eq!(
            (object.seq(), object.not_before(), object.not_after()),
            (5, 4, 9)
        );
        b.push(0);
        assert_eq!(
            parse_object(&b, network),
            BlockFile::Invalid("larger than a version 2 object")
        );
    }

    #[tokio::test]
    async fn the_file_is_read_by_refresh_and_a_broken_one_is_not_served() {
        let dir = std::env::temp_dir().join(format!("relay-weights-v2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay-weights-v2.bin");
        let _ = std::fs::remove_file(&path);
        let objects = vector_objects();
        let file = crate::relay_weights::RelayWeightsFile::<ObjectV2>::of_kind(&path, "testnet");
        file.refresh().await;
        assert!(file.current().is_none());
        std::fs::write(&path, &objects[0]).unwrap();
        assert!(file.current().is_none());
        file.refresh().await;
        assert_eq!(file.current().unwrap().bytes(), objects[0].as_slice());
        std::fs::write(&path, &objects[1]).unwrap();
        file.refresh().await;
        assert_eq!(file.current().unwrap().bytes(), objects[1].as_slice());
        // A trailing newline is a trailing byte: binary, nothing is trimmed.
        std::fs::write(&path, [objects[1].as_slice(), b"\n"].concat()).unwrap();
        file.refresh().await;
        assert!(file.current().is_none());
        std::fs::write(&path, vec![0u8; 3 * MAX_OBJECT_BYTES]).unwrap();
        file.refresh().await;
        assert!(file.current().is_none());
        std::fs::write(&path, &objects[0]).unwrap();
        file.refresh().await;
        assert!(file.current().is_some());
        std::fs::remove_file(&path).unwrap();
        file.refresh().await;
        assert!(file.current().is_none());
        let _ = std::fs::remove_dir(&dir);
    }
}
