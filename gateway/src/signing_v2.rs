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

//! The version 2 key-configuration envelope (`GET /ohttp-configs/signed/v2`): a binary document
//! listing every advertised key (the classic ones first, then the hybrid one), signed with
//! Ed25519 and with SLH-DSA-SHA2-256s by a key pair of its own, separate from the version 1
//! signing seed and from every HPKE key (checked at startup). Served only when that key pair is
//! configured; the version 1 envelope (`/ohttp-configs/signed`) is not changed by it in any way.
//!
//! Layout and signatures: the client's `envelope_v2` module (`magic` `ZOHTTPE2`, version 2, the
//! network, the signing, minimum signing and key-set generations, the policy version, the
//! signed post-quantum floor, the validity, the key configurations, the relay weights object,
//! then `alg || key_id || signature` for Ed25519 over `"zodl-ohttp-envelope-v2" || 0x00 || T`
//! and for SLH-DSA-SHA2-256s, FIPS 205 pure `slh_sign` of `T` under the context
//! `"zodl-ohttp-envelope-v2"`, deterministic).
//!
//! Relay weights: with `configs_v2_relay_weights_file` ([`RELAY_WEIGHTS_FILE_SETTING`]) the
//! version 2 relay weights object that file holds ([`crate::relay_weights_v2`]) goes into the
//! envelope of every slot signed while it is read and its validity overlaps the slot's, under
//! policy version 2 ([`POLICY_VERSION_RELAY_WEIGHTS`]); the envelope's signatures then commit
//! to it as well as to the object's own two. Without one, the envelope is policy version 1 with
//! an empty object, byte for byte what it was before this setting existed. A new object goes
//! into the next slot signed (a slot is never signed twice), so within about 75 minutes (a
//! restarted gateway signs the current slot with the object it reads then).
//!
//! Issuance: per [`crate::signing::ISSUANCE_SLOT_SECS`] slot, the same validity window as the
//! version 1 envelope ([`crate::signing::issuance_window`]). Both signatures are deterministic,
//! so every origin with the same keys, settings and key configuration, and the same relay
//! weights object read when it signs (or none), issues byte-identical envelopes for a slot
//! (while a new object reaches the origins one after the other they may differ for a slot). A
//! process never issues a slot twice. Every envelope is verified (both signatures) before it
//! can be served; one that does not verify is discarded and counted. A
//! signature takes up to about 1.5 s of CPU, so it is never made on the request path: the
//! current slot's envelope is signed before the gateway serves; a supervised task then checks
//! every minute that the current slot has its envelope (issuing it if not) and signs the next
//! slot's [`PRESIGN_LEAD_SECS`] before it starts, on a blocking thread.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use ed25519_dalek::Signer as _;
use fips205::slh_dsa_sha2_256s as f205;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
use parking_lot::{Mutex, RwLock};
use rand::TryCryptoRng;
use sha2::{Digest, Sha256};
use slh_dsa::Sha2_256s;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::relay_weights_v2::ObjectV2;
use crate::signing::{issuance_window, ISSUANCE_SLOT_SECS};

/// The path of the version 2 envelope.
pub const ENVELOPE_V2_PATH: &str = "/ohttp-configs/signed/v2";
/// Its media type.
pub const ENVELOPE_V2_MEDIA_TYPE: &str = "application/octet-stream";
/// The envelope's first bytes.
pub const MAGIC: &[u8; 8] = b"ZOHTTPE2";
/// Its version byte.
pub const VERSION: u8 = 2;
/// The Ed25519 domain separator and the SLH-DSA context string.
pub const CONTEXT: &[u8] = b"zodl-ohttp-envelope-v2";
/// The policy version of an envelope that carries no relay weights object (its length 0).
pub const POLICY_VERSION: u16 = 1;
/// The policy version of an envelope that carries a version 2 relay weights object.
pub const POLICY_VERSION_RELAY_WEIGHTS: u16 = 2;
/// The most bytes of key configurations the envelope carries (what clients accept).
pub const MAX_CONFIGS_BYTES: usize = 16 * 1024;
/// The most bytes of an issued envelope (clients accept up to 96 KiB).
pub const MAX_ENVELOPE_BYTES: usize = 64 * 1024;
/// The longest network name the envelope carries (what clients accept).
pub const MAX_NETWORK_BYTES: usize = 16;
/// How long before its slot starts the next slot's envelope is signed.
pub const PRESIGN_LEAD_SECS: u64 = 900;
/// How often the issuing task checks the issued envelopes.
pub const CHECK_INTERVAL_SECS: u64 = 60;
/// The `alg` ids of the two signatures.
pub const SIG_ALG_ED25519: u8 = 0x01;
/// See [`SIG_ALG_ED25519`].
pub const SIG_ALG_SLH_DSA_SHA2_256S: u8 = 0x02;
/// The length of an SLH-DSA-SHA2-256s signature.
pub const SLH_DSA_SIGNATURE_BYTES: usize = 29_792;
/// The key algorithm names of the settings (and of the clients' configuration).
pub const ALG_ED25519: &str = "ed25519";
/// See [`ALG_ED25519`].
pub const ALG_SLH_DSA_SHA2_256S: &str = "slh-dsa-sha2-256s";

/// The secret setting: the key pair, `ed25519:<generation>:<64 hex seed>` and
/// `slh-dsa-sha2-256s:<generation>:<192 hex: SK.seed || SK.prf || PK.seed>`, one per line or
/// comma-separated.
pub const KEYS_SETTING: &str = "CONFIGS_SIGNING_V2_KEYS";
/// The key pair's public keys, `ed25519:<generation>:<64 hex>` and
/// `slh-dsa-sha2-256s:<generation>:<128 hex: PK.seed || PK.root>` (what the clients configure):
/// must be the ones of [`KEYS_SETTING`].
pub const PUBLIC_KEYS_SETTING: &str = "CONFIGS_SIGNING_V2_PUBLIC_KEYS";
/// The key-set generation the envelope declares (required).
pub const KEYSET_GENERATION_SETTING: &str = "CONFIGS_V2_KEYSET_GENERATION";
/// The minimum signing generation the envelope declares (default 0).
pub const MIN_SIGNING_GENERATION_SETTING: &str = "CONFIGS_V2_MIN_SIGNING_GENERATION";
/// The post-quantum floor the envelope declares, `pq1` (default) or `none`.
pub const PQ_FLOOR_SETTING: &str = "CONFIGS_V2_PQ_FLOOR";
/// The issuance record: a file holding the generations and the configurations digest last
/// issued, against which a restart is checked (optional).
pub const STATE_FILE_SETTING: &str = "CONFIGS_V2_STATE_FILE";
/// The version 2 relay weights object file the envelope carries (optional).
pub const RELAY_WEIGHTS_FILE_SETTING: &str = "CONFIGS_V2_RELAY_WEIGHTS_FILE";

/// The settings of the version 2 envelope. Its `Debug` output shows no key.
pub struct Settings {
    keys: Zeroizing<String>,
    public_keys: Vec<String>,
    keyset_generation: u64,
    min_signing_generation: u64,
    pq_floor: u8,
    state_file: Option<PathBuf>,
    relay_weights_file: Option<PathBuf>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("public_keys", &self.public_keys)
            .field("keyset_generation", &self.keyset_generation)
            .field("min_signing_generation", &self.min_signing_generation)
            .field("pq_floor", &self.pq_floor)
            .field("state_file", &self.state_file)
            .field("relay_weights_file", &self.relay_weights_file)
            .finish_non_exhaustive()
    }
}

fn generation(text: &str) -> Option<u64> {
    let ok = !text.is_empty()
        && text.len() <= 20
        && text.bytes().all(|b| b.is_ascii_digit())
        && !(text.len() > 1 && text.starts_with('0'));
    ok.then(|| text.parse().ok()).flatten()
}

fn floor_level(text: &str) -> Result<u8> {
    match text.trim() {
        "pq1" => Ok(1),
        "none" => Ok(0),
        _ => bail!(
            "{} must be pq1 or none",
            PQ_FLOOR_SETTING.to_ascii_lowercase()
        ),
    }
}

impl Settings {
    /// Settings of the given values (for tests and tools; a serving gateway reads them from its
    /// files, [`Settings::from_env`]): the key pair's entries, its public keys, the key-set and
    /// minimum signing generations, the floor (`pq1` or `none`) and the issuance record.
    pub fn new(
        keys: &str,
        public_keys: &[&str],
        keyset_generation: u64,
        min_signing_generation: u64,
        pq_floor: &str,
        state_file: Option<&Path>,
    ) -> Result<Self> {
        Ok(Self {
            keys: Zeroizing::new(keys.to_string()),
            public_keys: public_keys.iter().map(|k| k.trim().to_string()).collect(),
            keyset_generation,
            min_signing_generation,
            pq_floor: floor_level(pq_floor)?,
            state_file: state_file.map(Path::to_path_buf),
            relay_weights_file: None,
        })
    }

    /// The settings in force, `None` when [`KEYS_SETTING`] is not set (then none of the others
    /// may be). An error names the setting, never a value.
    pub fn from_env() -> Result<Option<Self>> {
        let set = |v: Result<String, std::env::VarError>| v.ok().filter(|v| !v.trim().is_empty());
        let keys = set(crate::config_source::var("CONFIGS_SIGNING_V2_KEYS")).map(Zeroizing::new);
        let public_keys = set(crate::config_source::var("CONFIGS_SIGNING_V2_PUBLIC_KEYS"));
        let keyset = set(crate::config_source::var("CONFIGS_V2_KEYSET_GENERATION"));
        let min = set(crate::config_source::var(
            "CONFIGS_V2_MIN_SIGNING_GENERATION",
        ));
        let floor = set(crate::config_source::var("CONFIGS_V2_PQ_FLOOR"));
        let state_file = set(crate::config_source::var("CONFIGS_V2_STATE_FILE"));
        let relay_weights_file = set(crate::config_source::var("CONFIGS_V2_RELAY_WEIGHTS_FILE"));
        let Some(keys) = keys else {
            for (name, set) in [
                (PUBLIC_KEYS_SETTING, public_keys.is_some()),
                (KEYSET_GENERATION_SETTING, keyset.is_some()),
                (MIN_SIGNING_GENERATION_SETTING, min.is_some()),
                (PQ_FLOOR_SETTING, floor.is_some()),
                (STATE_FILE_SETTING, state_file.is_some()),
                (RELAY_WEIGHTS_FILE_SETTING, relay_weights_file.is_some()),
            ] {
                if set {
                    bail!(
                        "{} is set without {}: the version 2 envelope needs its key pair",
                        name.to_ascii_lowercase(),
                        KEYS_SETTING.to_ascii_lowercase()
                    );
                }
            }
            return Ok(None);
        };
        let public_keys: Vec<String> = public_keys
            .ok_or_else(|| {
                anyhow!(
                    "{} needs {} (the public keys the clients are configured with)",
                    KEYS_SETTING.to_ascii_lowercase(),
                    PUBLIC_KEYS_SETTING.to_ascii_lowercase()
                )
            })?
            .split(',')
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let keyset_generation = keyset
            .as_deref()
            .map(|v| {
                generation(v).ok_or_else(|| {
                    anyhow!(
                        "{} must be a decimal integer",
                        KEYSET_GENERATION_SETTING.to_ascii_lowercase()
                    )
                })
            })
            .transpose()?
            .ok_or_else(|| {
                anyhow!(
                    "{} needs {} (raised at every change of the advertised keys)",
                    KEYS_SETTING.to_ascii_lowercase(),
                    KEYSET_GENERATION_SETTING.to_ascii_lowercase()
                )
            })?;
        let min_signing_generation = match min.as_deref() {
            None => 0,
            Some(v) => generation(v).ok_or_else(|| {
                anyhow!(
                    "{} must be a decimal integer",
                    MIN_SIGNING_GENERATION_SETTING.to_ascii_lowercase()
                )
            })?,
        };
        let pq_floor = floor_level(floor.as_deref().unwrap_or("pq1"))?;
        Ok(Some(Self {
            keys,
            public_keys,
            keyset_generation,
            min_signing_generation,
            pq_floor,
            state_file: state_file.map(PathBuf::from),
            relay_weights_file: relay_weights_file.map(PathBuf::from),
        }))
    }

    /// The version 2 relay weights object file, if one is configured.
    pub fn relay_weights_file(&self) -> Option<&Path> {
        self.relay_weights_file.as_deref()
    }

    /// Refuse the key pair when any of its 32-byte blocks (the Ed25519 seed, `SK.seed`,
    /// `SK.prf`, `PK.seed`) equals another of them or a 32-byte block of `others` (the version 1
    /// signing seed and the HPKE keys): the version 2 keys are independent of every other key.
    /// The error names no key.
    pub fn check_separation(&self, others: &[Zeroizing<Vec<u8>>]) -> Result<()> {
        let what = KEYS_SETTING.to_ascii_lowercase();
        let (ed_entry, slh_entry) = split_pair(&self.keys, &what)?;
        let (_, ed) = parse_entry(ed_entry, ALG_ED25519, 32, &what)?;
        let (_, slh) = parse_entry(slh_entry, ALG_SLH_DSA_SHA2_256S, 96, &what)?;
        let own: Vec<&[u8]> = ed.chunks(32).chain(slh.chunks(32)).collect();
        for (i, a) in own.iter().enumerate() {
            if own[i + 1..]
                .iter()
                .any(|b| bool::from(subtle::ConstantTimeEq::ct_eq(*a, *b)))
            {
                bail!("{what}: two of its 32-byte blocks are equal");
            }
            for other in others {
                if other
                    .chunks(32)
                    .any(|b| b.len() == 32 && bool::from(subtle::ConstantTimeEq::ct_eq(*a, b)))
                {
                    bail!(
                        "{what}: a key equals the version 1 signing seed or an HPKE key; the version 2 key pair must be independent"
                    );
                }
            }
        }
        Ok(())
    }
}

/// The secret bytes of the other keys of `config` (the version 1 signing seed, the HPKE keys
/// advertised and accept-only), for [`Settings::check_separation`]; entries that do not decode
/// are left to their own parsers.
pub fn other_secrets(config: &crate::config::Config) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let decode = |text: &str| {
        let hex_key = text.rsplit(':').next().unwrap_or(text).trim();
        hex::decode(hex_key).ok().map(Zeroizing::new)
    };
    let mut out = Vec::new();
    if let Some(seed) = &config.configs_signing_seed {
        out.extend(decode(seed));
    }
    if let Some(key) = &config.hpke_private_key {
        out.extend(decode(key));
    }
    for (_, key) in &config.hpke_keys {
        out.extend(decode(key));
    }
    for (_, key) in crate::config::hpke_accept_only_keys_from_env()? {
        out.extend(decode(&Zeroizing::new(key)));
    }
    Ok(out)
}

/// Whether the key state `keys` advertises a hybrid key (what the floor `pq1` needs).
pub fn advertises_hybrid(keys: &crate::hpke::KeyState) -> bool {
    keys.key_fingerprints()
        .iter()
        .any(|(_, suite, advertised, _)| *advertised && *suite == crate::hpke::Suite::MlKem1024P384)
}

/// The issuance record of [`STATE_FILE_SETTING`]: the network, the signing, minimum signing and
/// key-set generations, the floor and the SHA-256 of the key configurations last issued:
/// everything that, with the key pair, decides an envelope's bytes at a position. One line,
/// `zodl-ohttp-envelope-v2-record 2 <signing> <key set> <minimum signing> <floor> <configs
/// SHA-256 hex> <network>` and a newline (format 2; no record of an earlier format was ever
/// deployed, and one is refused as not a record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuanceRecord {
    /// The network.
    pub network: String,
    /// The signing generation.
    pub signing_generation: u64,
    /// The key-set generation.
    pub keyset_generation: u64,
    /// The minimum signing generation declared.
    pub min_signing_generation: u64,
    /// The post-quantum floor declared (its level).
    pub pq_floor: u8,
    /// The SHA-256 of the key configurations.
    pub configs_sha256: [u8; 32],
}

/// The directory of `path` (`.` for a bare file name).
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// A temporary file next to `path`, created exclusively (never a file another writer holds).
fn exclusive_temp(path: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(
            ".tmp-{}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let tmp = PathBuf::from(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

impl IssuanceRecord {
    fn encode(&self) -> String {
        format!(
            "zodl-ohttp-envelope-v2-record 2 {} {} {} {} {} {}\n",
            self.signing_generation,
            self.keyset_generation,
            self.min_signing_generation,
            self.pq_floor,
            hex::encode(self.configs_sha256),
            self.network
        )
    }

    fn decode(text: &str) -> Option<Self> {
        // The network last: the rest of the line, whatever ASCII it holds.
        let f: Vec<&str> = text.strip_suffix('\n')?.splitn(8, ' ').collect();
        let ["zodl-ohttp-envelope-v2-record", "2", sg, kg, msg, floor, h, network] = f.as_slice()
        else {
            return None;
        };
        check_network(network).ok()?;
        let mut configs_sha256 = [0u8; 32];
        hex::decode_to_slice(h, &mut configs_sha256).ok()?;
        Some(Self {
            network: network.to_string(),
            signing_generation: generation(sg)?,
            keyset_generation: generation(kg)?,
            min_signing_generation: generation(msg)?,
            pq_floor: match *floor {
                "0" => 0,
                "1" => 1,
                _ => return None,
            },
            configs_sha256,
        })
    }

    /// The record at `path`, `None` when there is none yet; an error for a file that is not a
    /// record (never guessed).
    pub fn read(path: &Path) -> Result<Option<Self>> {
        Self::read_io(path).map_err(|e| {
            anyhow!(
                "cannot read {}: {}",
                STATE_FILE_SETTING.to_ascii_lowercase(),
                e.kind()
            )
        })?
    }

    /// [`Self::read`], with a failure to read the file as its I/O error.
    fn read_io(path: &Path) -> std::io::Result<Result<Option<Self>>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Self::decode(&text).map(Some).ok_or_else(|| {
                anyhow!(
                    "{} is not an issuance record",
                    STATE_FILE_SETTING.to_ascii_lowercase()
                )
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ok(None)),
            Err(e) => Err(e),
        }
    }

    /// Write the record to `path` whole or not at all: an exclusively created temporary file
    /// next to it, synced, renamed over it, the directory (`.` for a bare file name) synced.
    pub fn write(&self, path: &Path) -> Result<()> {
        let io = |e: std::io::Error| {
            anyhow!(
                "cannot write {}: {}",
                STATE_FILE_SETTING.to_ascii_lowercase(),
                e.kind()
            )
        };
        let (tmp, mut file) = exclusive_temp(path).map_err(io)?;
        let written = std::io::Write::write_all(&mut file, self.encode().as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&tmp, path));
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(io(e));
        }
        sync_dir(parent_dir(path)).map_err(io)
    }

    /// Whether `next` may follow this record: the same network, and a higher position, or the
    /// same position with the same key configurations, minimum signing generation and floor
    /// (the same bytes). Anything else would make clients that accepted this record's envelopes
    /// refuse the next ones (an older position) or treat them as equivocation, or origins issue
    /// different bytes at one position.
    pub fn check_next(&self, next: &IssuanceRecord) -> Result<()> {
        if next.network != self.network {
            bail!(
                "{} is the issuance record of another network ({:?}, not {:?}): one record per network",
                STATE_FILE_SETTING.to_ascii_lowercase(),
                self.network,
                next.network
            );
        }
        let (old, new) = (
            (self.signing_generation, self.keyset_generation),
            (next.signing_generation, next.keyset_generation),
        );
        if new < old {
            bail!(
                "the configured generations (signing {}, key set {}) are below the ones issued before (signing {}, key set {}): clients refuse them; raise {}",
                new.0,
                new.1,
                old.0,
                old.1,
                KEYSET_GENERATION_SETTING.to_ascii_lowercase()
            );
        }
        if new == old
            && (next.configs_sha256 != self.configs_sha256
                || next.min_signing_generation != self.min_signing_generation
                || next.pq_floor != self.pq_floor)
        {
            bail!(
                "the advertised keys, the minimum signing generation or the floor changed but the generations (signing {}, key set {}) did not: clients refuse another key set at a position they accepted, and origins would issue different bytes there; raise {}",
                new.0,
                new.1,
                KEYSET_GENERATION_SETTING.to_ascii_lowercase()
            );
        }
        Ok(())
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if tests::FAIL_DIR_SYNC.with(|left| {
        let n = left.get();
        left.set(n.saturating_sub(1));
        n > 0
    }) {
        return Err(std::io::Error::other("injected directory sync failure"));
    }
    std::fs::File::open(dir).and_then(|d| d.sync_all())
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) -> std::io::Result<()> {
    Ok(())
}

/// How long an issuance waits for another process to release the issuance record's lock. Each
/// holder keeps it for one signature, its check and the record's write (about 0.6 s on x86-64,
/// 1.5 s on arm64, per slot and process), so up to about ten processes per record wait well
/// within it at the same pre-signing time.
const RECORD_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// How often the lock is tried meanwhile.
const RECORD_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(100);
/// How long a wait for the lock is routine (logged at info); longer is logged as a warning.
const RECORD_LOCK_ROUTINE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// The interprocess lock of the issuance record at `path` (`<path>.lock`, an advisory
/// whole-file lock, `flock` on Unix, held until dropped): one process at a time reads, checks
/// and writes the record and publishes its envelope. Tried without blocking, again every
/// [`RECORD_LOCK_POLL`] for at most [`RECORD_LOCK_WAIT`] (logged at info when it has to wait, as
/// a warning once the wait passes [`RECORD_LOCK_ROUTINE_WAIT`]). The error says whether the
/// wait timed out (`true`) or the lock failed (a file system without such locks).
fn lock_record(path: &Path, network: &str) -> Result<std::fs::File, (bool, anyhow::Error)> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(PathBuf::from(name))
        .map_err(|e| {
            (
                false,
                anyhow!("cannot open the issuance record's lock: {}", e.kind()),
            )
        })?;
    let started = Instant::now();
    let (mut logged, mut warned) = (false, false);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                let waited = started.elapsed();
                if !logged {
                    logged = true;
                    info!(network = %network, "Version 2 envelope: the issuance record is locked by another process; waiting for it");
                }
                if !warned && waited >= RECORD_LOCK_ROUTINE_WAIT {
                    warned = true;
                    warn!(
                        network = %network,
                        "Version 2 envelope: the issuance record has been locked by another process for over {} s; waiting for it (at most {} s)",
                        RECORD_LOCK_ROUTINE_WAIT.as_secs(),
                        RECORD_LOCK_WAIT.as_secs()
                    );
                }
                if waited >= RECORD_LOCK_WAIT {
                    return Err((
                        true,
                        anyhow!(
                            "the issuance record stayed locked by another process for {} s",
                            RECORD_LOCK_WAIT.as_secs()
                        ),
                    ));
                }
                std::thread::sleep(RECORD_LOCK_POLL);
            }
            Err(std::fs::TryLockError::Error(e)) => return Err((
                false,
                anyhow!(
                    "cannot lock the issuance record ({}): its file system must support whole-file advisory locks (flock)",
                    e.kind()
                ),
            )),
        }
    }
}

/// Removes the temporary files a writer of the record at `path` left behind when it stopped
/// between creating and renaming one (`<name>.tmp-*` next to it). Only under the record's lock,
/// which every writer holds while its temporary file exists; the startup and `--check-config`
/// probe ([`check_writable`]) creates one without the lock, and removing it under the probe is
/// harmless (the probe ignores the failed removal of its own file).
fn remove_stale_temps(path: &Path) {
    let (Some(name), Ok(entries)) = (path.file_name(), std::fs::read_dir(parent_dir(path))) else {
        return;
    };
    let mut prefix = name.to_owned();
    prefix.push(".tmp-");
    let prefix = prefix.to_string_lossy().into_owned();
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// That the directory of `path` exists and takes a new file (checked at startup and by
/// `--check-config`, before any signature).
fn check_writable(path: &Path) -> std::io::Result<()> {
    let (tmp, file) = exclusive_temp(path)?;
    drop(file);
    let _ = std::fs::remove_file(tmp);
    Ok(())
}

/// A random source that fails: deterministic SLH-DSA signing must draw nothing, and a change of
/// that in the crate would fail here instead of signing hedged. It implements the random source
/// traits of `fips205` (`rand_core` 0.6), which is all that version of `rand_core` is used for.
struct NoRandom;

impl rand_core_06::RngCore for NoRandom {
    fn next_u32(&mut self) -> u32 {
        panic!("deterministic signing drew from the random source")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("deterministic signing drew from the random source")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("deterministic signing drew from the random source")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core_06::Error> {
        // A custom error code: `Error::new` needs `rand_core`'s `std` feature, which this
        // dependency does not enable.
        const CODE: std::num::NonZeroU32 =
            match std::num::NonZeroU32::new(rand_core_06::Error::CUSTOM_START) {
                Some(code) => code,
                None => unreachable!(),
            };
        Err(rand_core_06::Error::from(CODE))
    }
}

impl rand_core_06::CryptoRng for NoRandom {}

/// An issued envelope.
struct Issued {
    slot_start: u64,
    not_before: u64,
    not_after: u64,
    bytes: Bytes,
    /// The `seq` of the relay weights object it carries (0: none).
    relay_weights_seq: u64,
}

/// The signer and the issued envelopes of the version 2 envelope.
pub struct EnvelopeV2Signer {
    network: String,
    generation: u64,
    min_signing_generation: u64,
    keyset_generation: u64,
    pq_floor: u8,
    ed25519: ed25519_dalek::SigningKey,
    ed25519_id: [u8; 32],
    /// The SLH-DSA signing key (`fips205`: constant-time key generation and signing, wiped
    /// when dropped).
    slh_dsa: f205::PrivateKey,
    /// Its public key, for the check before publishing (`slh-dsa`, the clients' verifier).
    slh_dsa_public: slh_dsa::VerifyingKey<Sha2_256s>,
    slh_dsa_id: [u8; 32],
    configs: Vec<u8>,
    configs_sha256: [u8; 32],
    state_file: Option<PathBuf>,
    /// The version 2 relay weights object file ([`RELAY_WEIGHTS_FILE_SETTING`]), read in the
    /// background; what it holds when a slot is signed goes into that slot's envelope.
    relay_weights: Option<Arc<crate::relay_weights::RelayWeightsFile<ObjectV2>>>,
    /// The issuance lock of this process (one issuance at a time, so a slot is signed once),
    /// holding whether the issuance record is known durable already (written or found equal,
    /// and its directory synced, before an envelope of this process was published).
    issuing: Mutex<bool>,
    /// The number of signatures made (the tests).
    #[cfg(test)]
    signatures: std::sync::atomic::AtomicUsize,
    issued: RwLock<VecDeque<Issued>>,
    /// Changes the next signed envelope (the tests of the check before publishing).
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    mutate_next: Mutex<Option<Box<dyn Fn(&mut Vec<u8>) + Send + Sync>>>,
    /// Runs right before the next envelope is published, under the locks (the tests).
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    before_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// `<alg>:<generation>:<hex>` of `len` bytes: the generation and the bytes (zeroized).
fn parse_entry(
    entry: &str,
    alg: &str,
    len: usize,
    what: &str,
) -> Result<(u64, Zeroizing<Vec<u8>>)> {
    let malformed = || {
        anyhow!(
            "{what}: an entry is not `{alg}:<generation>:<{} hex>`",
            2 * len
        )
    };
    let mut parts = entry.trim().splitn(3, ':');
    let (Some(a), Some(g), Some(hex_key)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(malformed());
    };
    if a != alg {
        return Err(malformed());
    }
    let g = generation(g).ok_or_else(malformed)?;
    if hex_key.len() != 2 * len {
        return Err(malformed());
    }
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    hex::decode_to_slice(hex_key, &mut bytes[..]).map_err(|_| malformed())?;
    Ok((g, bytes))
}

/// The two entries of a key list (one per line or comma-separated): by algorithm.
fn split_pair<'a>(text: &'a str, what: &str) -> Result<(&'a str, &'a str)> {
    let entries: Vec<&str> = text
        .split([',', '\n'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .collect();
    let find = |alg: &str| {
        let prefix = format!("{alg}:");
        let found: Vec<&str> = entries
            .iter()
            .copied()
            .filter(|e| e.starts_with(&prefix))
            .collect();
        match found.as_slice() {
            [one] => Ok(*one),
            _ => Err(anyhow!("{what}: exactly one {alg} entry is required")),
        }
    };
    let pair = (find(ALG_ED25519)?, find(ALG_SLH_DSA_SHA2_256S)?);
    if entries.len() != 2 {
        bail!("{what}: exactly two entries are required ({ALG_ED25519}, {ALG_SLH_DSA_SHA2_256S})");
    }
    Ok(pair)
}

/// The SLH-DSA-SHA2-256s signing key and public key (`PK.seed || PK.root`) of the stored
/// `SK.seed || SK.prf || PK.seed`: FIPS 205 key generation from those seeds (`fips205`
/// `keygen_from_seed`), which recomputes `PK.root`. The seed copies are wiped.
fn slh_dsa_key(stored: &[u8]) -> (f205::PrivateKey, [u8; 64]) {
    let seed = |i: usize| {
        let mut b = Zeroizing::new([0u8; 32]);
        b.copy_from_slice(&stored[32 * i..32 * (i + 1)]);
        b
    };
    let (sk_seed, sk_prf, pk_seed) = (seed(0), seed(1), seed(2));
    let (public, private) = f205::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
    (private, public.into_bytes())
}

/// The current Unix time; `None` on a clock before 1970 (then nothing is served or signed).
fn now_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// A network name the envelope can carry: ASCII, 1 to [`MAX_NETWORK_BYTES`] bytes.
fn check_network(network: &str) -> Result<()> {
    if network.is_empty() || network.len() > MAX_NETWORK_BYTES || !network.is_ascii() {
        bail!("the network name must be 1 to {MAX_NETWORK_BYTES} ASCII characters for the version 2 envelope");
    }
    Ok(())
}

impl EnvelopeV2Signer {
    /// The signer of `network`'s version 2 envelope of the key configurations `configs` (every
    /// advertised key), under `settings`. Refused when the network name does not fit the
    /// envelope, the public keys are not the key pair's, the two halves carry different
    /// generations, the minimum signing generation is above the pair's, `configs` is too long,
    /// the floor is `pq1` and no hybrid key is advertised (`has_hybrid`), or the issuance record
    /// ([`STATE_FILE_SETTING`]) shows generations above these or other keys at these generations
    /// ([`IssuanceRecord::check_next`]).
    pub fn new(
        network: &str,
        settings: &Settings,
        configs: Vec<u8>,
        has_hybrid: bool,
    ) -> Result<Self> {
        Self::build(network, settings, configs, has_hybrid, false)
    }

    /// The checks of [`Self::new`], for `--check-config`, which may run as another user than
    /// the gateway: a state file directory that refuses a new file for lack of permission is a
    /// warning there (and the record is not read), since the gateway checks both again when it
    /// starts.
    pub fn check_config(
        network: &str,
        settings: &Settings,
        configs: Vec<u8>,
        has_hybrid: bool,
    ) -> Result<()> {
        Self::build(network, settings, configs, has_hybrid, true).map(|_| ())
    }

    fn build(
        network: &str,
        settings: &Settings,
        configs: Vec<u8>,
        has_hybrid: bool,
        check_only: bool,
    ) -> Result<Self> {
        check_network(network)?;
        let what = KEYS_SETTING.to_ascii_lowercase();
        let (ed_entry, slh_entry) = split_pair(&settings.keys, &what)?;
        let (ed_generation, ed_seed) = parse_entry(ed_entry, ALG_ED25519, 32, &what)?;
        let (slh_generation, slh_stored) =
            parse_entry(slh_entry, ALG_SLH_DSA_SHA2_256S, 96, &what)?;
        if ed_generation != slh_generation {
            bail!("{what}: both keys must carry the same signing generation");
        }
        let generation = ed_generation;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&ed_seed);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&seed);
        let (slh_dsa, slh_public) = slh_dsa_key(&slh_stored);
        let slh_dsa_public = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(&slh_public[..])
            .map_err(|_| anyhow!("{what}: the SLH-DSA public key does not decode"))?;
        let ed_public = ed25519.verifying_key().to_bytes();
        let expected = [
            format!("{ALG_ED25519}:{generation}:{}", hex::encode(ed_public)),
            format!(
                "{ALG_SLH_DSA_SHA2_256S}:{generation}:{}",
                hex::encode(slh_public.as_slice())
            ),
        ];
        let mut configured: Vec<String> = settings
            .public_keys
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        configured.sort();
        let mut derived = expected.to_vec();
        derived.sort();
        if configured != derived {
            bail!(
                "{} are not the public keys of {what} (both halves, the same generation)",
                PUBLIC_KEYS_SETTING.to_ascii_lowercase()
            );
        }
        if settings.min_signing_generation > generation {
            bail!(
                "{} is above the key pair's signing generation",
                MIN_SIGNING_GENERATION_SETTING.to_ascii_lowercase()
            );
        }
        if configs.len() > MAX_CONFIGS_BYTES {
            bail!("the key configurations are longer than the version 2 envelope carries");
        }
        if settings.pq_floor > 0 && !has_hybrid {
            bail!(
                "{} is pq1 (the default) but no hybrid key is advertised: every client would refuse the envelope",
                PQ_FLOOR_SETTING.to_ascii_lowercase()
            );
        }
        let configs_sha256: [u8; 32] = Sha256::digest(&configs).into();
        let signer = Self {
            network: network.to_string(),
            generation,
            min_signing_generation: settings.min_signing_generation,
            keyset_generation: settings.keyset_generation,
            pq_floor: settings.pq_floor,
            ed25519_id: Sha256::digest(ed_public).into(),
            ed25519,
            slh_dsa_id: Sha256::digest(slh_public.as_slice()).into(),
            slh_dsa,
            slh_dsa_public,
            configs,
            configs_sha256,
            state_file: settings.state_file.clone(),
            relay_weights: None,
            issuing: Mutex::new(false),
            issued: RwLock::new(VecDeque::new()),
            #[cfg(test)]
            signatures: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            mutate_next: Mutex::new(None),
            #[cfg(test)]
            before_publish: Mutex::new(None),
        };
        let probe = |path: &Path| {
            check_writable(path).map_err(|e| {
                (
                    e.kind(),
                    anyhow!(
                        "{}: the directory does not take a new file ({})",
                        STATE_FILE_SETTING.to_ascii_lowercase(),
                        e.kind()
                    ),
                )
            })
        };
        match &signer.state_file {
            Some(path) => {
                match probe(path) {
                    Err((std::io::ErrorKind::PermissionDenied, e)) if check_only => warn!(
                        network = %signer.network,
                        error = %e,
                        "Version 2 envelope: the directory is not checked here; --check-config may run as another user than the gateway, which checks it when it starts"
                    ),
                    Err((_, e)) => return Err(e),
                    Ok(()) => {}
                }
                // The record is checked whenever it can be read, also by --check-config as
                // another user.
                let previous = match IssuanceRecord::read_io(path) {
                    Ok(record) => record?,
                    Err(e) if check_only && e.kind() == std::io::ErrorKind::PermissionDenied => {
                        warn!(
                            network = %signer.network,
                            "Version 2 envelope: the issuance record is not readable here and not checked; the gateway checks it when it starts"
                        );
                        return Ok(signer);
                    }
                    Err(e) => bail!(
                        "cannot read {}: {}",
                        STATE_FILE_SETTING.to_ascii_lowercase(),
                        e.kind()
                    ),
                };
                match previous {
                    Some(previous) => previous.check_next(&signer.record())?,
                    None => warn!(
                        network = %signer.network,
                        "Version 2 envelope: no issuance record yet at {} (a first start; on a later start it must be there, on a persistent volume)",
                        STATE_FILE_SETTING.to_ascii_lowercase()
                    ),
                }
            }
            None => warn!(
                network = %signer.network,
                "Version 2 envelope without {}: a restart with other keys under the same generations is not caught here; follow the rollout order of CONFIG.md",
                STATE_FILE_SETTING.to_ascii_lowercase()
            ),
        }
        Ok(signer)
    }

    /// The key pair's signing generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The key-set generation the envelope declares.
    pub fn keyset_generation(&self) -> u64 {
        self.keyset_generation
    }

    /// The first 16 hex digits of the SHA-256 of the key configurations it lists.
    pub fn configs_fingerprint(&self) -> String {
        hex::encode(&self.configs_sha256[..8])
    }

    /// What the issuance record holds for this signer.
    pub fn record(&self) -> IssuanceRecord {
        IssuanceRecord {
            network: self.network.clone(),
            signing_generation: self.generation,
            keyset_generation: self.keyset_generation,
            min_signing_generation: self.min_signing_generation,
            pq_floor: self.pq_floor,
            configs_sha256: self.configs_sha256,
        }
    }

    /// The public keys, as the clients configure them.
    pub fn public_keys(&self) -> [String; 2] {
        [
            format!(
                "{ALG_ED25519}:{}:{}",
                self.generation,
                hex::encode(self.ed25519.verifying_key().to_bytes())
            ),
            format!(
                "{ALG_SLH_DSA_SHA2_256S}:{}:{}",
                self.generation,
                hex::encode(self.slh_dsa_public.to_bytes().as_slice())
            ),
        ]
    }

    /// This signer putting the version 2 relay weights object of `file` (started, see
    /// [`crate::relay_weights::RelayWeightsFile::start`]) into the envelope of every slot it
    /// signs while the file holds one whose validity overlaps the slot's.
    pub fn with_relay_weights(
        mut self,
        file: Arc<crate::relay_weights::RelayWeightsFile<ObjectV2>>,
    ) -> Self {
        self.relay_weights = Some(file);
        self
    }

    /// The relay weights object for the envelope valid from `not_before` to `not_after`: the
    /// one the file holds now, if its validity overlaps the envelope's (one that does not is
    /// left out, with a warning).
    fn relay_weights_for(&self, not_before: u64, not_after: u64) -> Option<ObjectV2> {
        let object = self.relay_weights.as_ref()?.current()?;
        if object.overlaps(not_before, not_after) {
            return Some(object);
        }
        warn!(
            network = %self.network,
            seq = object.seq(),
            object_not_before = object.not_before(),
            object_not_after = object.not_after(),
            envelope_not_before = not_before,
            envelope_not_after = not_after,
            "Version 2 envelope: the relay weights object is not valid in this envelope's window; left out (policy version 1)"
        );
        None
    }

    /// The transcript of the envelope valid from `not_before` to `not_after` carrying the relay
    /// weights object `weights` (empty: none, policy version 1; else policy version 2).
    pub fn transcript(&self, not_before: u64, not_after: u64, weights: &[u8]) -> Vec<u8> {
        let network = self.network.as_bytes();
        let mut t = Vec::with_capacity(70 + network.len() + self.configs.len() + weights.len());
        t.extend_from_slice(MAGIC);
        t.push(VERSION);
        // Checked at construction: 1 to 16 bytes.
        t.push(network.len() as u8);
        t.extend_from_slice(network);
        t.extend_from_slice(&self.generation.to_be_bytes());
        t.extend_from_slice(&self.min_signing_generation.to_be_bytes());
        t.extend_from_slice(&self.keyset_generation.to_be_bytes());
        let policy_version = if weights.is_empty() {
            POLICY_VERSION
        } else {
            POLICY_VERSION_RELAY_WEIGHTS
        };
        t.extend_from_slice(&policy_version.to_be_bytes());
        t.push(self.pq_floor);
        t.extend_from_slice(&not_before.to_be_bytes());
        t.extend_from_slice(&not_after.to_be_bytes());
        t.extend_from_slice(&(self.configs.len() as u32).to_be_bytes());
        t.extend_from_slice(&self.configs);
        // At most a version 2 object (`relay_weights_v2::MAX_OBJECT_BYTES`).
        t.extend_from_slice(&(weights.len() as u32).to_be_bytes());
        t.extend_from_slice(weights);
        t
    }

    /// The envelope of the issuance slot of `now`, signed (deterministic), with the relay
    /// weights object the file holds now. Not checked: see [`Self::issue_at`], which checks it
    /// whole before publishing; for benchmarks and tests.
    #[doc(hidden)]
    pub fn sign_at(&self, now: u64) -> Result<Vec<u8>> {
        let (not_before, not_after) = issuance_window(now);
        let object = self.relay_weights_for(not_before, not_after);
        self.sign_at_with(now, object.as_ref().map_or(&[][..], ObjectV2::bytes))
    }

    /// The envelope of the issuance slot of `now` carrying the relay weights object `weights`
    /// (as it is; empty: none), signed. Not checked; for benchmarks, fuzzing and tests.
    #[doc(hidden)]
    pub fn sign_at_with(&self, now: u64, weights: &[u8]) -> Result<Vec<u8>> {
        let (not_before, not_after) = issuance_window(now);
        if weights.len() > crate::relay_weights_v2::MAX_OBJECT_BYTES {
            bail!("the relay weights object is longer than a version 2 object");
        }
        let t = self.transcript(not_before, not_after, weights);
        let ed_sig = self.ed25519.sign(&ed25519_message(&t));
        // Deterministic (FIPS 205 §9.2: `opt_rand = PK.seed`): a random source that fails, so
        // that a signature that would draw from it fails instead of being hedged.
        let slh_sig = self
            .slh_dsa
            .try_sign_with_rng(&mut NoRandom, &t, CONTEXT, false)
            .map_err(|_| anyhow!("SLH-DSA signing failed"))?;
        #[cfg(test)]
        self.signatures
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if slh_sig.len() != SLH_DSA_SIGNATURE_BYTES {
            bail!("SLH-DSA signature of the wrong length");
        }
        let mut out = t;
        out.push(SIG_ALG_ED25519);
        out.extend_from_slice(&self.ed25519_id);
        out.extend_from_slice(&ed_sig.to_bytes());
        out.push(SIG_ALG_SLH_DSA_SHA2_256S);
        out.extend_from_slice(&self.slh_dsa_id);
        out.extend_from_slice(slh_sig.as_slice());
        #[cfg(test)]
        if let Some(mutate) = self.mutate_next.lock().take() {
            mutate(&mut out);
        }
        if out.len() > MAX_ENVELOPE_BYTES {
            bail!("the version 2 envelope would be longer than {MAX_ENVELOPE_BYTES} bytes");
        }
        Ok(out)
    }

    /// `envelope`, the one of the window `not_before`..`not_after` carrying `weights`, checked
    /// whole as a client checks it: its exact length, the transcript byte for byte (every
    /// field, the policy version and the relay weights object included), the two `alg` ids in
    /// their order, both key ids, then both signatures (Ed25519 `verify_strict`; SLH-DSA with
    /// the context, by `slh-dsa`, the clients' verifier).
    fn verify(
        &self,
        envelope: &[u8],
        not_before: u64,
        not_after: u64,
        weights: &[u8],
    ) -> Result<()> {
        let t = self.transcript(not_before, not_after, weights);
        let sigs = (1 + 32 + 64) + (1 + 32 + SLH_DSA_SIGNATURE_BYTES);
        if envelope.len() != t.len() + sigs {
            bail!(
                "the envelope is {} bytes, not {}",
                envelope.len(),
                t.len() + sigs
            );
        }
        let (got, rest) = envelope.split_at(t.len());
        if got != t.as_slice() {
            bail!("the transcript is not the one signed");
        }
        let (ed, slh) = rest.split_at(1 + 32 + 64);
        if ed[0] != SIG_ALG_ED25519 || slh[0] != SIG_ALG_SLH_DSA_SHA2_256S {
            bail!("a signature algorithm id is wrong");
        }
        if ed[1..33] != self.ed25519_id || slh[1..33] != self.slh_dsa_id {
            bail!("a key id is wrong");
        }
        let ed_sig = ed25519_dalek::Signature::from_slice(&ed[33..])
            .map_err(|_| anyhow!("Ed25519 signature malformed"))?;
        self.ed25519
            .verifying_key()
            .verify_strict(&ed25519_message(&t), &ed_sig)
            .map_err(|_| anyhow!("Ed25519 signature does not verify"))?;
        let slh_sig = slh_dsa::Signature::<Sha2_256s>::try_from(&slh[33..])
            .map_err(|_| anyhow!("SLH-DSA signature malformed"))?;
        self.slh_dsa_public
            .try_verify_with_context(&t, CONTEXT, &slh_sig)
            .map_err(|_| anyhow!("SLH-DSA signature does not verify"))
    }

    /// [`Self::issue_slot`] of the slot of `now`, at `now`.
    pub fn issue_at(&self, now: u64) -> Result<Bytes> {
        self.issue_slot(now, now)
    }

    /// The envelope of the slot starting at `slot_start`, when issued.
    fn issued_slot(&self, slot_start: u64) -> Option<Bytes> {
        self.issued
            .read()
            .iter()
            .find(|i| i.slot_start == slot_start)
            .map(|i| i.bytes.clone())
    }

    /// Sign the envelope of the slot of `at`, check it whole ([`Self::verify`]) and keep it
    /// for serving; a slot already issued by this process is returned as it was, never signed
    /// again (one issuance at a time: a caller that waited for another gets its envelope). An
    /// envelope that does not check out is discarded, counted
    /// (`ohttp_envelope_v2_issue_failures_total{reason="verify"}`) and never served. With an
    /// issuance record, for every slot this process signs, under the record's interprocess
    /// lock, held until the envelope is published: the record is read and checked before the
    /// signature (a record another process wrote since, with a higher position or other keys at
    /// this one, stops this process issuing: an error, counted as `reason="record"`); once the
    /// envelope checked out it is written (whole, its directory synced), or, found equal, its
    /// directory is synced once per process; only then is the envelope published. A failure to
    /// lock, read or write the record is counted as `reason="record"` and nothing is published.
    /// Of the issued envelopes the one of the slot of `now` and the next one are always kept,
    /// and three in all (the farthest from `now` goes). Logs the SHA-256 of its transcript and
    /// of the key configurations.
    pub fn issue_slot(&self, at: u64, now: u64) -> Result<Bytes> {
        let slot_start = at - at % ISSUANCE_SLOT_SECS;
        if let Some(bytes) = self.issued_slot(slot_start) {
            return Ok(bytes);
        }
        let mut durable = self.issuing.lock();
        // Issued by the caller this one waited for.
        if let Some(bytes) = self.issued_slot(slot_start) {
            return Ok(bytes);
        }
        let record_failed = |e: anyhow::Error| {
            crate::health::inc_envelope_v2_issue_failure(&self.network, "record");
            error!(network = %self.network, error = %e, "Version 2 envelope: not issued (issuance record)");
            e
        };
        // The record first, under its lock, before any signature: another process may have
        // written a newer one since this one started or last issued.
        let record = match &self.state_file {
            Some(path) => {
                let lock = lock_record(path, &self.network).map_err(|(timed_out, e)| {
                    if timed_out {
                        crate::health::inc_envelope_v2_issue_failure(&self.network, "record_lock");
                        warn!(network = %self.network, error = %e, "Version 2 envelope: not issued; retried at the next check");
                        e
                    } else {
                        record_failed(e)
                    }
                })?;
                if !*durable {
                    remove_stale_temps(path);
                }
                let previous = IssuanceRecord::read(path).map_err(record_failed)?;
                if let Some(previous) = &previous {
                    previous.check_next(&self.record()).map_err(|e| {
                        record_failed(e.context(
                            "the issuance record refuses this configuration; this process stops issuing",
                        ))
                    })?;
                }
                Some((path, lock, previous))
            }
            None => None,
        };
        let started = Instant::now();
        let (not_before, not_after) = issuance_window(at);
        // Read once: the envelope is signed and checked with the same object.
        let object = self.relay_weights_for(not_before, not_after);
        let weights = object.as_ref().map_or(&[][..], ObjectV2::bytes);
        let envelope = self.sign_at_with(at, weights).inspect_err(|e| {
            crate::health::inc_envelope_v2_issue_failure(&self.network, "sign");
            error!(network = %self.network, error = %e, "Version 2 envelope: signing failed");
        })?;
        if let Err(e) = self.verify(&envelope, not_before, not_after, weights) {
            crate::health::inc_envelope_v2_issue_failure(&self.network, "verify");
            error!(
                network = %self.network,
                error = %e,
                "Version 2 envelope: the signed envelope did not check out before publishing; it is discarded"
            );
            bail!("the signed envelope did not check out: {e}");
        }
        if let Some((path, _, previous)) = &record {
            if previous.as_ref() != Some(&self.record()) {
                // Durable again only once this write and its directory sync succeeded (the
                // record may have been removed or replaced since this process last wrote it).
                *durable = false;
                self.record().write(path).map_err(record_failed)?;
            } else if !*durable {
                // Found equal: written by an earlier process, which may have stopped between
                // its rename and its directory sync.
                sync_dir(parent_dir(path))
                    .map_err(|e| {
                        anyhow!(
                            "cannot sync the directory of {}: {}",
                            STATE_FILE_SETTING.to_ascii_lowercase(),
                            e.kind()
                        )
                    })
                    .map_err(record_failed)?;
            }
        }
        *durable = true;
        #[cfg(test)]
        if let Some(hook) = self.before_publish.lock().take() {
            hook();
        }
        let bytes = Bytes::from(envelope);
        {
            let mut issued = self.issued.write();
            issued.push_back(Issued {
                slot_start,
                not_before,
                not_after,
                bytes: bytes.clone(),
                relay_weights_seq: object.as_ref().map_or(0, ObjectV2::seq),
            });
            let current = now - now % ISSUANCE_SLOT_SECS;
            while issued.len() > 3 {
                let farthest = issued
                    .iter()
                    .enumerate()
                    .filter(|(_, i)| {
                        i.slot_start != current && i.slot_start != current + ISSUANCE_SLOT_SECS
                    })
                    .max_by_key(|(_, i)| i.slot_start.abs_diff(current))
                    .map(|(n, _)| n);
                match farthest {
                    Some(n) => {
                        issued.remove(n);
                    }
                    None => break,
                }
            }
            issued.make_contiguous().sort_by_key(|i| i.slot_start);
        }
        // Published: the record's lock and the issuance lock go.
        drop(record);
        drop(durable);
        let transcript_len = bytes.len() - (1 + 32 + 64) - (1 + 32 + SLH_DSA_SIGNATURE_BYTES);
        info!(
            network = %self.network,
            signing_generation = self.generation,
            keyset_generation = self.keyset_generation,
            configs_sha256 = %hex::encode(self.configs_sha256),
            not_before,
            not_after,
            bytes = bytes.len(),
            transcript_sha256 = %hex::encode(Sha256::digest(&bytes[..transcript_len])),
            relay_weights_seq = object.as_ref().map_or(0, ObjectV2::seq),
            relay_weights_id = %object.as_ref().map_or_else(String::new, ObjectV2::id_hex),
            sign_ms = started.elapsed().as_millis() as u64,
            "Version 2 key-configuration envelope issued"
        );
        Ok(bytes)
    }

    /// The issued envelope to serve at `now`: the one of the slot of `now`, else the newest
    /// issued one valid at `now` (while the slot's is still being signed).
    fn served_at(&self, now: u64) -> Option<(u64, Bytes, u64)> {
        let slot_start = now - now % ISSUANCE_SLOT_SECS;
        let issued = self.issued.read();
        issued
            .iter()
            .find(|i| i.slot_start == slot_start)
            .or_else(|| {
                issued
                    .iter()
                    .rev()
                    .find(|i| i.not_before <= now && now < i.not_after)
            })
            .map(|i| (i.slot_start, i.bytes.clone(), i.relay_weights_seq))
    }

    /// The envelope to serve at `now` ([`Self::served_at`]). Never signs.
    pub fn current_at(&self, now: u64) -> Option<Bytes> {
        self.served_at(now).map(|(_, bytes, _)| bytes)
    }

    /// [`Self::current_at`] now.
    pub fn current(&self) -> Option<Bytes> {
        self.current_at(now_secs()?)
    }

    /// Seconds from the start of the slot of the envelope served at `now` to `now`; `None`
    /// when none is served.
    pub fn served_age_at(&self, now: u64) -> Option<u64> {
        self.served_at(now)
            .map(|(slot_start, _, _)| now.saturating_sub(slot_start))
    }

    /// Whether the slot of `now` has its envelope.
    pub fn current_slot_issued_at(&self, now: u64) -> bool {
        let slot_start = now - now % ISSUANCE_SLOT_SECS;
        self.issued
            .read()
            .iter()
            .any(|i| i.slot_start == slot_start)
    }

    /// One check of the issuing task at `now`: the current slot's envelope first (issued if
    /// missing, after a failure, a suspension or a clock change), then, within
    /// [`PRESIGN_LEAD_SECS`] of the next slot, the next one's. Updates the metrics: the age of
    /// the envelope served now (the largest value when none is) and whether the current slot
    /// has its own.
    pub fn tick(&self, now: u64) -> Result<()> {
        let result = self.issue_at(now).and_then(|_| {
            let next_slot = now - now % ISSUANCE_SLOT_SECS + ISSUANCE_SLOT_SECS;
            if now >= next_slot.saturating_sub(PRESIGN_LEAD_SECS) {
                self.issue_slot(next_slot, now).map(|_| ())
            } else {
                Ok(())
            }
        });
        crate::health::set_envelope_v2_newest_age(
            &self.network,
            self.served_age_at(now)
                .and_then(|age| i64::try_from(age).ok())
                .unwrap_or(i64::MAX),
        );
        crate::health::set_envelope_v2_current_slot_issued(
            &self.network,
            self.current_slot_issued_at(now),
        );
        crate::health::set_envelope_v2_relay_weights_seq(
            &self.network,
            self.served_at(now).map_or(0, |(_, _, seq)| seq),
        );
        result
    }

    /// Sign the current slot's envelope (before the gateway serves), on a blocking thread.
    pub async fn issue_current(self: &Arc<Self>) -> Result<()> {
        let signer = self.clone();
        tokio::task::spawn_blocking(move || {
            let now = now_secs().ok_or_else(|| anyhow!("the clock is before 1970"))?;
            signer.issue_at(now).map(|_| ())
        })
        .await
        .map_err(|_| anyhow!("the signing task failed"))?
    }

    /// The issuing task, for as long as the gateway runs: every [`CHECK_INTERVAL_SECS`], one
    /// [`Self::tick`] on a blocking thread. A failure is logged and counted, and retried at the
    /// next check; a task that panics is counted and started again.
    pub async fn run(self: Arc<Self>) {
        loop {
            let signer = self.clone();
            let task = tokio::spawn(async move {
                loop {
                    let ticker = signer.clone();
                    let network = signer.network.clone();
                    let result = tokio::task::spawn_blocking(move || match now_secs() {
                        Some(now) => ticker.tick(now),
                        None => {
                            crate::health::inc_envelope_v2_issue_failure(&network, "clock");
                            Err(anyhow!("the clock is before 1970"))
                        }
                    })
                    .await;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => warn!(
                            network = %signer.network,
                            error = %e,
                            "Version 2 envelope: issuing failed; retried at the next check"
                        ),
                        Err(_) => {
                            crate::health::inc_envelope_v2_issue_failure(&signer.network, "task");
                            error!(network = %signer.network, "Version 2 envelope: the signing task failed");
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(CHECK_INTERVAL_SECS)).await;
                }
            });
            if task.await.is_err() {
                crate::health::inc_envelope_v2_issue_failure(&self.network, "task");
                error!(network = %self.network, "Version 2 envelope: the issuing task stopped; started again");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    }
}

/// The message the Ed25519 half signs: the domain separator, a zero byte, the transcript.
fn ed25519_message(transcript: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(CONTEXT.len() + 1 + transcript.len());
    message.extend_from_slice(CONTEXT);
    message.push(0);
    message.extend_from_slice(transcript);
    message
}

/// `zodl-ohttp-gateway keygen --sig <ed25519|slh-dsa-sha2-256s|pair> --generation <n> --out <path>
/// [--existing <path>]...`: a fresh key (or, with `pair`, both keys) of the version 2
/// envelope's key pair, written as its [`KEYS_SETTING`] entry (`<alg>:<n>:<hex>` and a newline,
/// one per key) to `<path>`, which is created with mode 0600 and never overwritten; only the
/// public keys are printed, as their [`PUBLIC_KEYS_SETTING`] entries. Each `--existing` file is
/// read as key entries (`<alg>:<n>:<hex>` or a bare hex seed, one per line or comma-separated);
/// a new key sharing 32 bytes with any of them, or two equal 32-byte blocks within the new
/// keys, is refused (a broken random source). `None` when the arguments are not this command.
pub fn keygen_command(args: &[String]) -> Option<i32> {
    if args.get(1).map(String::as_str) != Some("keygen") || !args.iter().any(|a| a == "--sig") {
        return None;
    }
    let usage = "usage: zodl-ohttp-gateway keygen --sig <ed25519|slh-dsa-sha2-256s|pair> --generation <n> --out <path> [--existing <path>]...";
    let (mut alg, mut gen_text, mut out, mut existing) = (None, None, None, Vec::new());
    let mut rest = args[2..].iter();
    while let Some(arg) = rest.next() {
        match (arg.as_str(), rest.next()) {
            ("--sig", Some(v)) => alg = Some(v.clone()),
            ("--generation", Some(v)) => gen_text = Some(v.clone()),
            ("--out", Some(v)) => out = Some(v.clone()),
            ("--existing", Some(v)) => existing.push(v.clone()),
            _ => {
                eprintln!("{usage}");
                return Some(2);
            }
        }
    }
    let (Some(alg), Some(gen_text), Some(out)) = (alg, gen_text, out) else {
        eprintln!("{usage}");
        return Some(2);
    };
    let Some(generation) = generation(&gen_text) else {
        eprintln!("--generation must be a decimal integer\n{usage}");
        return Some(2);
    };
    let algs: &[&str] = match alg.as_str() {
        ALG_ED25519 => &[ALG_ED25519],
        ALG_SLH_DSA_SHA2_256S => &[ALG_SLH_DSA_SHA2_256S],
        "pair" => &[ALG_ED25519, ALG_SLH_DSA_SHA2_256S],
        _ => {
            eprintln!(
                "unknown --sig (known: {ALG_ED25519}, {ALG_SLH_DSA_SHA2_256S}, pair)\n{usage}"
            );
            return Some(2);
        }
    };
    let mut known: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for path in &existing {
        match existing_secrets(Path::new(path)) {
            Ok(found) => known.extend(found),
            Err(e) => {
                eprintln!("--existing {path}: {e}");
                return Some(1);
            }
        }
    }
    match keygen_to_file(
        Path::new(&out),
        algs,
        generation,
        &known,
        &mut rand::rngs::SysRng,
    ) {
        Ok(public) => {
            for line in public {
                println!("{line}");
            }
            Some(0)
        }
        Err(e) => {
            eprintln!("keygen: {e}");
            Some(1)
        }
    }
}

/// The secrets of a key file: `<alg>:<n>:<hex>` entries or bare hex seeds.
fn existing_secrets(path: &Path) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| anyhow!("cannot read the file: {}", e.kind()))?,
    );
    let mut out = Vec::new();
    for (i, entry) in text.split([',', '\n']).map(str::trim).enumerate() {
        if entry.is_empty() {
            continue;
        }
        let hex_key = entry.rsplit(':').next().unwrap_or(entry);
        let bytes = Zeroizing::new(
            hex::decode(hex_key).map_err(|_| anyhow!("entry {i} is not a key entry"))?,
        );
        out.push(bytes);
    }
    Ok(out)
}

/// The secret length of a key algorithm of the pair.
fn secret_len(alg: &str) -> usize {
    if alg == ALG_ED25519 {
        32
    } else {
        96
    }
}

/// Draw the keys `algs` from `rng` (no 32-byte block repeated, none shared with `existing`),
/// write their entries to `out` and return the public keys' entries. The file's text is built
/// once, in a zeroizing buffer of its final size, the secrets hex-encoded straight into it: no
/// copy of a secret is left in memory that is not wiped.
fn keygen_to_file<R: TryCryptoRng>(
    out: &Path,
    algs: &[&str],
    generation: u64,
    existing: &[Zeroizing<Vec<u8>>],
    rng: &mut R,
) -> Result<Vec<String>> {
    let mut secrets: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(algs.len());
    for alg in algs {
        let mut secret = Zeroizing::new(vec![0u8; secret_len(alg)]);
        rng.try_fill_bytes(&mut secret[..])
            .map_err(|_| anyhow!("the random source failed"))?;
        secrets.push(secret);
    }
    let blocks: Vec<&[u8]> = secrets.iter().flat_map(|s| s.chunks(32)).collect();
    let known: Vec<&[u8]> = existing.iter().flat_map(|s| s.chunks(32)).collect();
    for (i, block) in blocks.iter().enumerate() {
        if blocks[i + 1..].contains(block) || known.contains(block) {
            bail!("the new key repeats a 32-byte block; the random source is broken");
        }
    }
    let prefixes: Vec<String> = algs
        .iter()
        .map(|alg| format!("{alg}:{generation}:"))
        .collect();
    let len: usize = prefixes
        .iter()
        .zip(&secrets)
        .map(|(p, s)| p.len() + 2 * s.len() + 1)
        .sum();
    let mut text = Zeroizing::new(vec![0u8; len]);
    let mut at = 0;
    let mut public = Vec::with_capacity(algs.len());
    for ((alg, prefix), secret) in algs.iter().zip(&prefixes).zip(&secrets) {
        text[at..at + prefix.len()].copy_from_slice(prefix.as_bytes());
        at += prefix.len();
        hex::encode_to_slice(&secret[..], &mut text[at..at + 2 * secret.len()])
            .map_err(|_| anyhow!("the key does not encode"))?;
        at += 2 * secret.len();
        text[at] = b'\n';
        at += 1;
        let key = if *alg == ALG_ED25519 {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(secret);
            hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes(),
            )
        } else {
            hex::encode(slh_dsa_key(secret).1)
        };
        public.push(format!("{prefix}{key}"));
    }
    debug_assert_eq!(at, len);
    crate::hpke::write_new_secret_file(out, &text)?;
    Ok(public)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    thread_local! {
        /// How many directory syncs of this thread fail next (fault injection).
        pub(crate) static FAIL_DIR_SYNC: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// A fresh directory of its own for a test.
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("signing-v2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The test signer with the key-set generation `kg`, the key configurations `configs` and
    /// the issuance record `record`.
    fn recorded_signer(record: &Path, configs: Vec<u8>, kg: u64) -> Result<EnvelopeV2Signer> {
        let s = Settings {
            keyset_generation: kg,
            state_file: Some(record.to_path_buf()),
            ..settings(derived_public_keys())
        };
        EnvelopeV2Signer::new("testnet", &s, configs, true)
    }

    /// A key pair of the tests: Ed25519 seed `[1; 32]`, SLH-DSA seeds `[2; 32] [3; 32] [4; 32]`.
    pub(crate) const TEST_KEYS: &str = concat!(
        "ed25519:3:0101010101010101010101010101010101010101010101010101010101010101\n",
        "slh-dsa-sha2-256s:3:",
        "0202020202020202020202020202020202020202020202020202020202020202",
        "0303030303030303030303030303030303030303030303030303030303030303",
        "0404040404040404040404040404040404040404040404040404040404040404\n",
    );

    fn settings(public_keys: Vec<String>) -> Settings {
        Settings {
            keys: Zeroizing::new(TEST_KEYS.to_string()),
            public_keys,
            keyset_generation: 7,
            min_signing_generation: 2,
            pq_floor: 1,
            state_file: None,
            relay_weights_file: None,
        }
    }

    fn derived_public_keys() -> Vec<String> {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let (_, slh) = slh_dsa_key(&[[2u8; 32], [3; 32], [4; 32]].concat());
        vec![
            format!("ed25519:3:{}", hex::encode(ed.to_bytes())),
            format!("slh-dsa-sha2-256s:3:{}", hex::encode(slh)),
        ]
    }

    pub(crate) fn test_signer(configs: Vec<u8>) -> EnvelopeV2Signer {
        EnvelopeV2Signer::new("testnet", &settings(derived_public_keys()), configs, true).unwrap()
    }

    #[test]
    fn the_key_pair_and_its_public_keys_are_checked() {
        let configs = vec![0u8; 43];
        let signer = test_signer(configs.clone());
        assert_eq!(signer.generation(), 3);
        assert_eq!(signer.public_keys().to_vec(), derived_public_keys());
        // Public keys of another pair, one missing, in upper case (accepted), swapped.
        let mut other = derived_public_keys();
        other[1] = other[1].replacen(":3:", ":4:", 1);
        assert!(EnvelopeV2Signer::new("testnet", &settings(other), configs.clone(), true).is_err());
        let one = vec![derived_public_keys()[0].clone()];
        assert!(EnvelopeV2Signer::new("testnet", &settings(one), configs.clone(), true).is_err());
        let upper: Vec<String> = derived_public_keys()
            .iter()
            .map(|k| {
                k.to_ascii_uppercase()
                    .replacen("ED25519", "ed25519", 1)
                    .replacen("SLH-DSA-SHA2-256S", "slh-dsa-sha2-256s", 1)
            })
            .collect();
        assert!(EnvelopeV2Signer::new("testnet", &settings(upper), configs.clone(), true).is_ok());
        let mut swapped = derived_public_keys();
        swapped.reverse();
        assert!(
            EnvelopeV2Signer::new("testnet", &settings(swapped), configs.clone(), true).is_ok()
        );
        // Halves of different generations, a third entry, a missing half, a malformed seed.
        for keys in [
            TEST_KEYS.replacen("ed25519:3:", "ed25519:4:", 1),
            format!("{TEST_KEYS}ed25519:3:{}\n", "05".repeat(32)),
            TEST_KEYS.lines().next().unwrap().to_string(),
            TEST_KEYS.replacen("0101", "zz01", 1),
            TEST_KEYS.replacen("ed25519:3:", "ed448:3:", 1),
        ] {
            let s = Settings {
                keys: Zeroizing::new(keys),
                ..settings(derived_public_keys())
            };
            assert!(EnvelopeV2Signer::new("testnet", &s, configs.clone(), true).is_err());
        }
        // A minimum signing generation above the pair's; pq1 without a hybrid key; configs too
        // long.
        let high = Settings {
            min_signing_generation: 4,
            ..settings(derived_public_keys())
        };
        assert!(EnvelopeV2Signer::new("testnet", &high, configs.clone(), true).is_err());
        assert!(EnvelopeV2Signer::new(
            "testnet",
            &settings(derived_public_keys()),
            configs.clone(),
            false
        )
        .is_err());
        assert!(EnvelopeV2Signer::new(
            "testnet",
            &settings(derived_public_keys()),
            vec![0; MAX_CONFIGS_BYTES + 1],
            true
        )
        .is_err());
        // No error shows a key.
        let e = EnvelopeV2Signer::new(
            "testnet",
            &Settings {
                keys: Zeroizing::new(TEST_KEYS.replacen("ed25519:3:", "ed25519:4:", 1)),
                ..settings(derived_public_keys())
            },
            configs,
            true,
        )
        .err()
        .unwrap();
        assert!(!format!("{e:#}").contains("0101"));
    }

    #[test]
    fn the_layout_is_pinned_and_both_signatures_verify() {
        let configs: Vec<u8> = (0..43).collect();
        let signer = test_signer(configs.clone());
        let now = 1_700_000_000;
        let body = signer.sign_at(now).unwrap();
        let (nb, na) = issuance_window(now);
        // Header fields 60 bytes for `testnet`, then configs, an empty weights object and the
        // two signature fields.
        assert_eq!(body.len(), 60 + 4 + 43 + 4 + 97 + 29_825);
        let t = &body[..60 + 4 + 43 + 4];
        let mut expected = b"ZOHTTPE2\x02\x07testnet".to_vec();
        expected.extend_from_slice(&3u64.to_be_bytes());
        expected.extend_from_slice(&2u64.to_be_bytes());
        expected.extend_from_slice(&7u64.to_be_bytes());
        expected.extend_from_slice(&[0, 1, 1]);
        expected.extend_from_slice(&nb.to_be_bytes());
        expected.extend_from_slice(&na.to_be_bytes());
        expected.extend_from_slice(&43u32.to_be_bytes());
        expected.extend_from_slice(&configs);
        expected.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(t, expected.as_slice());
        // Ed25519 over the domain separator, SLH-DSA with the context.
        let ed = &body[t.len()..t.len() + 97];
        assert_eq!(ed[0], 0x01);
        let ed_public = signer.ed25519.verifying_key();
        assert_eq!(&ed[1..33], Sha256::digest(ed_public.to_bytes()).as_slice());
        let mut message = b"zodl-ohttp-envelope-v2\0".to_vec();
        message.extend_from_slice(t);
        ed_public
            .verify_strict(
                &message,
                &ed25519_dalek::Signature::from_slice(&ed[33..]).unwrap(),
            )
            .unwrap();
        let slh = &body[t.len() + 97..];
        assert_eq!(slh[0], 0x02);
        let vk = &signer.slh_dsa_public;
        assert_eq!(
            &slh[1..33],
            Sha256::digest(vk.to_bytes().as_slice()).as_slice()
        );
        let sig = slh_dsa::Signature::<Sha2_256s>::try_from(&slh[33..]).unwrap();
        vk.try_verify_with_context(t, CONTEXT, &sig).unwrap();
        assert!(vk.try_verify_with_context(t, b"", &sig).is_err());
    }

    #[test]
    fn issuance_is_deterministic_per_slot_and_never_on_the_request_path() {
        let configs: Vec<u8> = (0..43).collect();
        let a = test_signer(configs.clone());
        let b = test_signer(configs);
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        // Nothing is served before anything was issued.
        assert!(a.current_at(slot + 5).is_none());
        let ea = a.issue_at(slot + 5).unwrap();
        let eb = b.issue_at(slot + 3000).unwrap();
        assert_eq!(ea, eb, "two origins, one slot: the same bytes");
        assert_eq!(a.current_at(slot + 10).unwrap(), ea);
        // The next slot, pre-signed: served from its start; until then the current one.
        let next = a.issue_at(slot + ISSUANCE_SLOT_SECS).unwrap();
        assert_ne!(next, ea);
        assert_eq!(a.current_at(slot + ISSUANCE_SLOT_SECS - 1).unwrap(), ea);
        assert_eq!(a.current_at(slot + ISSUANCE_SLOT_SECS).unwrap(), next);
        // A slot not issued yet is served by the newest envelope still valid.
        assert_eq!(a.current_at(slot + 3 * ISSUANCE_SLOT_SECS).unwrap(), next);
        // Issuing the same slot again signs nothing new.
        assert_eq!(a.issue_at(slot + 7).unwrap(), ea);
    }

    #[test]
    fn signing_matches_the_nist_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../docs/vectors/slh-dsa-sha2-256s-acvp.json"
        );
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let hexf = |t: &serde_json::Value, f: &str| hex::decode(t[f].as_str().unwrap()).unwrap();
        for t in v["keyGen"].as_array().unwrap() {
            let stored = [hexf(t, "skSeed"), hexf(t, "skPrf"), hexf(t, "pkSeed")].concat();
            let (private, public) = slh_dsa_key(&stored);
            assert_eq!(
                public.as_slice(),
                hexf(t, "pk"),
                "keyGen tcId {}",
                t["tcId"]
            );
            assert_eq!(
                private.into_bytes().as_slice(),
                hexf(t, "sk"),
                "keyGen tcId {}",
                t["tcId"]
            );
        }
        let mut n = 0;
        for t in v["sigGen"].as_array().unwrap() {
            if t["deterministic"] != true {
                continue;
            }
            // The stored form is the first 96 bytes of the vector's private key.
            let sk = hexf(t, "sk");
            let (key, _) = slh_dsa_key(&sk[..96]);
            assert_eq!(key.clone().into_bytes().as_slice(), sk.as_slice());
            let sig = key
                .try_sign_with_rng(
                    &mut NoRandom,
                    &hexf(t, "message"),
                    &hexf(t, "context"),
                    false,
                )
                .unwrap();
            assert_eq!(
                sig.as_slice(),
                hexf(t, "signature"),
                "sigGen tcId {}",
                t["tcId"]
            );
            n += 1;
        }
        assert_eq!(n, 7);
    }

    #[test]
    fn keygen_writes_entries_the_signer_reads() {
        let dir = std::env::temp_dir().join(format!("signing-v2-keygen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ed_path = dir.join("ed");
        let slh_path = dir.join("slh");
        let pair_path = dir.join("pair");
        let ed_public =
            keygen_to_file(&ed_path, &[ALG_ED25519], 9, &[], &mut rand::rngs::SysRng).unwrap();
        let existing = existing_secrets(&ed_path).unwrap();
        let slh_public = keygen_to_file(
            &slh_path,
            &[ALG_SLH_DSA_SHA2_256S],
            9,
            &existing,
            &mut rand::rngs::SysRng,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&slh_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Never overwritten.
        assert!(keygen_to_file(&ed_path, &[ALG_ED25519], 9, &[], &mut rand::rngs::SysRng).is_err());
        let keys = format!(
            "{}{}",
            std::fs::read_to_string(&ed_path).unwrap(),
            std::fs::read_to_string(&slh_path).unwrap()
        );
        assert_eq!(keys.lines().count(), 2);
        let public: Vec<&str> = ed_public
            .iter()
            .chain(&slh_public)
            .map(String::as_str)
            .collect();
        let s = Settings::new(&keys, &public, 1, 0, "none", None).unwrap();
        assert!(EnvelopeV2Signer::new("mainnet", &s, vec![0; 43], false).is_ok());
        // Both halves in one file.
        let pair_public = keygen_to_file(
            &pair_path,
            &[ALG_ED25519, ALG_SLH_DSA_SHA2_256S],
            4,
            &[],
            &mut rand::rngs::SysRng,
        )
        .unwrap();
        let pair = std::fs::read_to_string(&pair_path).unwrap();
        let public: Vec<&str> = pair_public.iter().map(String::as_str).collect();
        let s = Settings::new(&pair, &public, 1, 0, "none", None).unwrap();
        assert_eq!(
            EnvelopeV2Signer::new("mainnet", &s, vec![0; 43], false)
                .unwrap()
                .generation(),
            4
        );
        // A random source that repeats an existing key, or a block within the new key.
        struct Repeat(Vec<u8>);
        impl rand::TryRng for Repeat {
            type Error = std::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(0)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(0)
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                for (d, s) in dest.iter_mut().zip(self.0.iter().cycle()) {
                    *d = *s;
                }
                Ok(())
            }
        }
        impl TryCryptoRng for Repeat {}
        let mut repeat = Repeat(existing[0].to_vec());
        assert!(keygen_to_file(
            &dir.join("again"),
            &[ALG_SLH_DSA_SHA2_256S],
            9,
            &existing,
            &mut repeat
        )
        .is_err());
        let mut repeat = Repeat((0..32).collect());
        assert!(keygen_to_file(
            &dir.join("again2"),
            &[ALG_SLH_DSA_SHA2_256S],
            9,
            &[],
            &mut repeat
        )
        .is_err());
        assert!(!dir.join("again").exists() && !dir.join("again2").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The SHA-256 of the whole envelope of the test key pair, `testnet`, configurations
    /// `0..43`, at 1,700,000,000: pins the layout and both signatures byte for byte.
    const PINNED_ENVELOPE_SHA256: &str =
        "401b5aacab4c7922fd5cac0a561cc1de32963a89421b1d3535f5d6222998dbfa";

    #[test]
    fn the_whole_envelope_is_pinned() {
        let signer = test_signer((0..43).collect());
        let body = signer.sign_at(1_700_000_000).unwrap();
        let digest = hex::encode(Sha256::digest(&body));
        eprintln!("pinned envelope sha256 {digest}");
        assert_eq!(digest, PINNED_ENVELOPE_SHA256);
    }

    /// The envelope of [`PINNED_ENVELOPE_SHA256`] carrying the client library's first
    /// published relay weights object (`[50, 50]`, valid from 1,699,999,700 to 1,702,591,700).
    const PINNED_ENVELOPE_WITH_WEIGHTS_SHA256: &str =
        "29b5fe6f4b2f3dbee352b4da5498d822ca441d57783df1c1ef98f2bb0162810d";

    /// A started relay weights object file at `path` holding `object` (or nothing).
    async fn weights_file(
        path: &Path,
        object: Option<&[u8]>,
    ) -> Arc<crate::relay_weights::RelayWeightsFile<ObjectV2>> {
        match object {
            Some(object) => std::fs::write(path, object).unwrap(),
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
        crate::relay_weights::RelayWeightsFile::<ObjectV2>::of_kind(path, "testnet")
            .start()
            .await
    }

    #[tokio::test]
    async fn an_envelope_carries_the_relay_weights_object_under_policy_version_2() {
        let dir = temp_dir("weights-layout");
        let objects = crate::relay_weights_v2::tests::vector_objects();
        let configs: Vec<u8> = (0..43).collect();
        let now = 1_700_000_000;
        let (nb, na) = issuance_window(now);
        let without = test_signer(configs.clone()).sign_at(now).unwrap();
        let file = weights_file(&dir.join("w.bin"), Some(&objects[0])).await;
        let signer = test_signer(configs.clone()).with_relay_weights(file.clone());
        let body = signer.sign_at(now).unwrap();
        // The same envelope as without the object, but policy version 2 and the object in its
        // field: exactly the object's bytes longer.
        assert_eq!(body.len(), without.len() + objects[0].len());
        let t_len = 60 + 4 + 43 + 4 + objects[0].len();
        let t = &body[..t_len];
        let mut expected = without[..60 + 4 + 43].to_vec();
        expected[17 + 24..17 + 26].copy_from_slice(&POLICY_VERSION_RELAY_WEIGHTS.to_be_bytes());
        expected.extend_from_slice(&(objects[0].len() as u32).to_be_bytes());
        expected.extend_from_slice(&objects[0]);
        assert_eq!(t, expected.as_slice());
        assert_eq!(&without[17 + 24..17 + 26], &POLICY_VERSION.to_be_bytes());
        // Both envelope signatures cover the object, and the whole envelope checks out.
        signer.verify(&body, nb, na, &objects[0]).unwrap();
        assert!(signer.verify(&body, nb, na, &[]).is_err());
        assert!(signer.verify(&body, nb, na, &objects[1]).is_err());
        let digest = hex::encode(Sha256::digest(&body));
        eprintln!("pinned envelope with relay weights sha256 {digest}");
        assert_eq!(digest, PINNED_ENVELOPE_WITH_WEIGHTS_SHA256);
        // About 5 KB more; with the longest object it would still be well under the limit.
        assert!(body.len() - without.len() <= crate::relay_weights_v2::MAX_OBJECT_BYTES);
        assert!(without.len() + crate::relay_weights_v2::MAX_OBJECT_BYTES < MAX_ENVELOPE_BYTES);
        // An object none of whose validity is in the slot's window is left out: policy 1,
        // byte for byte the envelope without the setting.
        let later = 1_702_591_700 + 24 * 3600;
        let alone = test_signer(configs.clone()).sign_at(later).unwrap();
        assert_eq!(signer.sign_at(later).unwrap(), alone);
        // No file, or an empty one: policy 1 too.
        let empty = dir.join("empty.bin");
        std::fs::write(&empty, b"").unwrap();
        for file in [weights_file(&dir.join("none.bin"), None).await, {
            let f = crate::relay_weights::RelayWeightsFile::<ObjectV2>::of_kind(&empty, "testnet");
            f.start().await
        }] {
            let signer = test_signer(configs.clone()).with_relay_weights(file);
            assert_eq!(signer.sign_at(now).unwrap(), without);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_new_object_goes_into_the_next_slot_signed_and_never_re_signs_a_slot() {
        let dir = temp_dir("weights-slots");
        let path = dir.join("w.bin");
        let objects = crate::relay_weights_v2::tests::vector_objects();
        let file = weights_file(&path, Some(&objects[0])).await;
        let signer = test_signer((0..43).collect()).with_relay_weights(file.clone());
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let first = signer.issue_at(slot + 5).unwrap();
        signer.tick(slot + 6).unwrap();
        // What the gauge ohttp_envelope_v2_relay_weights_seq is set to (the gauge itself is
        // shared with the other tests of this network).
        assert_eq!(signer.served_at(slot + 6).unwrap().2, 1_700_000_000);
        let carried = |e: &[u8], o: &[u8]| e.windows(o.len()).any(|w| w == o);
        assert!(carried(&first, &objects[0]));
        // Another object in the file: the slot already issued stays as it was.
        std::fs::write(&path, &objects[1]).unwrap();
        file.refresh().await;
        assert_eq!(signer.issue_at(slot + 10).unwrap(), first);
        assert_eq!(signer.current_at(slot + 10).unwrap(), first);
        // The next slot (pre-signed or not) carries the new one.
        let next = signer.issue_at(slot + ISSUANCE_SLOT_SECS).unwrap();
        assert!(carried(&next, &objects[1]) && !carried(&next, &objects[0]));
        // A file that no longer holds an object stops it from being carried from the next slot
        // signed on.
        std::fs::write(&path, [objects[1].as_slice(), b"x"].concat()).unwrap();
        file.refresh().await;
        let third = signer.issue_at(slot + 2 * ISSUANCE_SLOT_SECS).unwrap();
        assert!(!carried(&third, &objects[1]));
        assert_eq!(&third[17 + 24..17 + 26], &POLICY_VERSION.to_be_bytes());
        signer.tick(slot + 2 * ISSUANCE_SLOT_SECS + 1).unwrap();
        assert_eq!(
            signer
                .served_at(slot + 2 * ISSUANCE_SLOT_SECS + 1)
                .unwrap()
                .2,
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_object_of_another_network_is_never_carried() {
        let dir = temp_dir("weights-network");
        let path = dir.join("w.bin");
        let objects = crate::relay_weights_v2::tests::vector_objects();
        std::fs::write(&path, &objects[0]).unwrap();
        let file = crate::relay_weights::RelayWeightsFile::<ObjectV2>::of_kind(&path, "mainnet")
            .start()
            .await;
        assert!(file.current().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_envelope_that_does_not_check_out_is_never_served() {
        let signer = test_signer((0..43).collect());
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let good = signer.sign_at(slot).unwrap();
        let t_len = good.len() - 97 - (1 + 32 + SLH_DSA_SIGNATURE_BYTES);
        type Mutation = Box<dyn Fn(&mut Vec<u8>) + Send + Sync>;
        let flip = |at: usize| -> Mutation { Box::new(move |e: &mut Vec<u8>| e[at] ^= 1) };
        let cases: Vec<(&str, Mutation)> = vec![
            ("magic", flip(0)),
            ("version", flip(8)),
            ("network length", flip(9)),
            ("network", flip(10)),
            ("signing generation", flip(17 + 7)),
            ("key-set generation", flip(17 + 23)),
            ("floor", flip(17 + 26)),
            ("not_after", flip(17 + 40)),
            ("configs length", flip(17 + 43 + 3)),
            ("configs", flip(t_len - 10)),
            ("weights length", flip(t_len - 1)),
            ("Ed25519 alg", flip(t_len)),
            ("Ed25519 key id", flip(t_len + 1)),
            ("Ed25519 signature", flip(t_len + 40)),
            ("SLH-DSA alg", flip(t_len + 97)),
            ("SLH-DSA key id", flip(t_len + 98)),
            ("SLH-DSA signature", flip(good.len() - 1)),
            (
                "truncated",
                Box::new(|e: &mut Vec<u8>| {
                    e.pop();
                }),
            ),
            ("trailing byte", Box::new(|e: &mut Vec<u8>| e.push(0))),
            (
                "signatures swapped order",
                Box::new(move |e: &mut Vec<u8>| {
                    e[t_len] = SIG_ALG_SLH_DSA_SHA2_256S;
                    e[t_len + 97] = SIG_ALG_ED25519;
                }),
            ),
        ];
        for (what, mutation) in cases {
            *signer.mutate_next.lock() = Some(mutation);
            let e = signer.issue_at(slot + 1).unwrap_err();
            assert!(
                format!("{e:#}").contains("did not check out"),
                "{what}: {e:#}"
            );
            assert!(signer.current_at(slot + 1).is_none(), "{what}");
        }
        // The next attempt signs again and serves a checked envelope.
        let issued = signer.issue_at(slot + 2).unwrap();
        let (nb, na) = issuance_window(slot);
        signer.verify(&issued, nb, na, &[]).unwrap();
        assert_eq!(issued.as_ref(), good.as_slice());
        assert_eq!(signer.current_at(slot + 3).unwrap(), issued);
    }

    #[test]
    fn the_issuing_task_repairs_a_missing_current_slot() {
        let signer = test_signer((0..43).collect());
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        // Started mid-slot: the current slot, not the next one yet.
        signer.tick(slot + 100).unwrap();
        assert!(signer.current_at(slot + 100).is_some());
        assert_eq!(signer.issued.read().len(), 1);
        assert_eq!(signer.served_age_at(slot + 100), Some(100));
        assert!(signer.current_slot_issued_at(slot + 100));
        // Within the lead time: the next slot too.
        signer
            .tick(slot + ISSUANCE_SLOT_SECS - PRESIGN_LEAD_SECS)
            .unwrap();
        assert_eq!(signer.issued.read().len(), 2);
        // Suspended for seven hours (every envelope expired): the current slot first.
        let later = slot + 7 * ISSUANCE_SLOT_SECS + 10;
        assert!(signer.current_at(later).is_none());
        assert_eq!(signer.served_age_at(later), None);
        assert!(!signer.current_slot_issued_at(later));
        signer.tick(later).unwrap();
        let served = signer.current_at(later).unwrap();
        assert_eq!(served, signer.sign_at(later).unwrap());
        // The clock moved back an hour: that slot is issued again on demand, as signed then.
        let earlier = later - ISSUANCE_SLOT_SECS;
        signer.tick(earlier).unwrap();
        assert_eq!(
            signer.current_at(earlier).unwrap(),
            signer.sign_at(earlier).unwrap()
        );
    }

    #[test]
    fn a_clock_stepped_back_with_a_full_buffer_keeps_its_current_slot() {
        use std::sync::atomic::Ordering::SeqCst;
        let signer = test_signer((0..43).collect());
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let h = ISSUANCE_SLOT_SECS;
        // A full buffer: slots +5h, +6h, +7h.
        for n in 5..8 {
            signer.issue_at(slot + n * h + 1).unwrap();
        }
        assert_eq!(signer.issued.read().len(), 3);
        // The clock steps back to +1h (four slots before the oldest held).
        let back = slot + h + 10;
        signer.tick(back).unwrap();
        let signed = signer.signatures.load(SeqCst);
        assert!(signer.current_slot_issued_at(back));
        assert_eq!(
            signer.current_at(back).unwrap(),
            signer.sign_at(back).unwrap()
        );
        let signed_check = signer.signatures.load(SeqCst);
        assert_eq!(signed_check, signed + 1);
        // Further ticks in that slot sign nothing: the slot stayed.
        for t in [back + 60, back + 120, back + 1_800] {
            signer.tick(t).unwrap();
        }
        assert_eq!(signer.signatures.load(SeqCst), signed_check);
        // In the lead time the next slot is kept next to it; the farthest one goes.
        signer.tick(slot + 2 * h - PRESIGN_LEAD_SECS).unwrap();
        let held: Vec<u64> = signer.issued.read().iter().map(|i| i.slot_start).collect();
        assert!(
            held.contains(&(slot + h)) && held.contains(&(slot + 2 * h)),
            "{held:?}"
        );
        assert_eq!(held.len(), 3);
        assert_eq!(signer.served_age_at(back), Some(10));
    }

    #[test]
    fn the_v2_keys_are_independent_of_the_other_keys() {
        let s = settings(derived_public_keys());
        s.check_separation(&[]).unwrap();
        for other in [[1u8; 32], [3; 32], [4; 32]] {
            let e = s
                .check_separation(&[Zeroizing::new(other.to_vec())])
                .unwrap_err();
            assert!(!format!("{e:#}").contains("0101"), "{e:#}");
        }
        // A block of an HPKE key list entry of 64 bytes too.
        let long = [[9u8; 32], [2; 32]].concat();
        assert!(s.check_separation(&[Zeroizing::new(long)]).is_err());
        // Two equal blocks within the pair.
        let same = Settings {
            keys: Zeroizing::new(TEST_KEYS.replace(&"04".repeat(32), &"03".repeat(32))),
            ..settings(derived_public_keys())
        };
        assert!(same.check_separation(&[]).is_err());
        // The version 1 seed and the HPKE keys of a configuration.
        let mut config = crate::config::test_config();
        config.configs_signing_seed = Some("01".repeat(32));
        config.hpke_keys = vec![(1, "aa".repeat(32))];
        assert!(s
            .check_separation(&other_secrets(&config).unwrap())
            .is_err());
        config.configs_signing_seed = Some("22".repeat(32));
        s.check_separation(&other_secrets(&config).unwrap())
            .unwrap();
        config.hpke_keys = vec![(
            9,
            format!("{}:{}", crate::hpke::HYBRID_KEY_TAG, "02".repeat(32)),
        )];
        assert!(s
            .check_separation(&other_secrets(&config).unwrap())
            .is_err());
    }

    #[test]
    fn the_network_name_must_fit_the_envelope() {
        for bad in ["", "a-network-name-of-17", "testnét"] {
            assert!(
                EnvelopeV2Signer::new(bad, &settings(derived_public_keys()), vec![0; 43], true)
                    .is_err(),
                "{bad:?}"
            );
        }
        for good in ["t", "sixteen-bytes-ok"] {
            let signer =
                EnvelopeV2Signer::new(good, &settings(derived_public_keys()), vec![0; 43], true)
                    .unwrap();
            let t = signer.transcript(0, 1, &[]);
            assert_eq!(usize::from(t[9]), good.len());
            assert_eq!(&t[10..10 + good.len()], good.as_bytes());
        }
    }

    #[test]
    fn the_floor_is_pq1_unless_set_to_none() {
        assert_eq!(floor_level("pq1").unwrap(), 1);
        assert_eq!(floor_level("none").unwrap(), 0);
        assert!(floor_level("pq2").is_err() && floor_level("").is_err());
        let _env = crate::config::test_env_lock();
        let settings = |extra: &[(&str, &str)]| {
            let mut map: std::collections::BTreeMap<String, String> = [
                ("CONFIGS_SIGNING_V2_KEYS", TEST_KEYS),
                ("CONFIGS_V2_KEYSET_GENERATION", "1"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
            map.insert(
                "CONFIGS_SIGNING_V2_PUBLIC_KEYS".into(),
                derived_public_keys().join(","),
            );
            for (k, v) in extra {
                map.insert(k.to_string(), v.to_string());
            }
            crate::config_source::with_config(std::collections::BTreeMap::new(), map, || {
                Settings::from_env().map(|s| s.map(|s| s.pq_floor))
            })
        };
        assert_eq!(settings(&[]).unwrap(), Some(1));
        assert_eq!(
            settings(&[("CONFIGS_V2_PQ_FLOOR", "none")]).unwrap(),
            Some(0)
        );
        assert!(settings(&[("CONFIGS_V2_PQ_FLOOR", "maybe")]).is_err());
    }

    #[test]
    fn a_restart_never_changes_the_keys_under_issued_generations() {
        let dir = std::env::temp_dir().join(format!("signing-v2-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("record");
        let with = |configs: Vec<u8>, kg: u64| {
            let s = Settings {
                keyset_generation: kg,
                state_file: Some(record.clone()),
                ..settings(derived_public_keys())
            };
            EnvelopeV2Signer::new("testnet", &s, configs, true)
        };
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        // First start: no record yet; issuing writes it.
        let a = with(vec![1; 43], 7).unwrap();
        assert!(IssuanceRecord::read(&record).unwrap().is_none());
        a.issue_at(slot).unwrap();
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(a.record()));
        // A restart with the same keys and generations: fine, the same bytes.
        let again = with(vec![1; 43], 7).unwrap();
        assert_eq!(again.issue_at(slot).unwrap(), a.issue_at(slot).unwrap());
        // Other keys under the same generation, or a lower generation: refused at startup.
        let e = with(vec![2; 43], 7).err().unwrap();
        assert!(format!("{e:#}").contains("raise"), "{e:#}");
        assert!(with(vec![1; 43], 6).is_err());
        // Other keys under a raised generation: fine, and the record follows.
        let b = with(vec![2; 43], 8).unwrap();
        b.issue_at(slot + ISSUANCE_SLOT_SECS).unwrap();
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(b.record()));
        assert!(with(vec![1; 43], 7).is_err());
        // The floor or the minimum signing generation changed under the same generations: the
        // same refusal (origins would issue different bytes at one position).
        let floor = Settings {
            keyset_generation: 8,
            pq_floor: 0,
            state_file: Some(record.clone()),
            ..settings(derived_public_keys())
        };
        assert!(EnvelopeV2Signer::new("testnet", &floor, vec![2; 43], true).is_err());
        let revoke = Settings {
            keyset_generation: 8,
            min_signing_generation: 3,
            state_file: Some(record.clone()),
            ..settings(derived_public_keys())
        };
        assert!(EnvelopeV2Signer::new("testnet", &revoke, vec![2; 43], true).is_err());
        // A file that is not a record is an error, never guessed.
        std::fs::write(&record, "garbage").unwrap();
        assert!(with(vec![2; 43], 8).is_err());
        // A directory that does not exist is refused at startup (and by --check-config).
        let missing = Settings {
            state_file: Some(dir.join("no-such-dir").join("record")),
            ..settings(derived_public_keys())
        };
        assert!(EnvelopeV2Signer::new("testnet", &missing, vec![2; 43], true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlapping_starts_cannot_publish_out_of_order() {
        let dir = std::env::temp_dir().join(format!("signing-v2-overlap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("record");
        let with = |configs: Vec<u8>, kg: u64| {
            let s = Settings {
                keyset_generation: kg,
                state_file: Some(record.clone()),
                ..settings(derived_public_keys())
            };
            EnvelopeV2Signer::new("testnet", &s, configs, true).unwrap()
        };
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        with(vec![1; 43], 6).issue_at(slot).unwrap();
        // Two processes start against generation 6: one for 7, one for 8; 8 publishes first.
        let seven = with(vec![2; 43], 7);
        let eight = with(vec![3; 43], 8);
        eight.issue_at(slot).unwrap();
        // 7 checks the record again under its lock before publishing: refused, nothing served.
        let e = seven.issue_at(slot).unwrap_err();
        assert!(format!("{e:#}").contains("below"), "{e:#}");
        assert!(seven.current_at(slot).is_none());
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(eight.record()));
        // No temporary file is left behind.
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.contains(".tmp-")), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bare_record_file_name_syncs_the_current_directory() {
        assert_eq!(parent_dir(Path::new("envelope-v2.record")), Path::new("."));
        assert_eq!(
            parent_dir(Path::new("/var/lib/x/record")),
            Path::new("/var/lib/x")
        );
        let r = IssuanceRecord {
            network: "a network".into(),
            signing_generation: 3,
            keyset_generation: u64::MAX >> 1,
            min_signing_generation: 2,
            pq_floor: 1,
            configs_sha256: [7; 32],
        };
        assert_eq!(IssuanceRecord::decode(&r.encode()), Some(r.clone()));
        assert!(r.encode().starts_with("zodl-ohttp-envelope-v2-record 2 3 "));
        assert!(IssuanceRecord::decode(&r.encode().replace("record 2 ", "record 1 ")).is_none());
        assert!(IssuanceRecord::decode(r.encode().trim_end()).is_none());
        // A record of another network is refused.
        let other = IssuanceRecord {
            network: "b network".into(),
            ..r.clone()
        };
        let e = r.check_next(&other).unwrap_err();
        assert!(format!("{e:#}").contains("another network"), "{e:#}");
    }

    #[test]
    fn concurrent_issuance_of_a_slot_signs_once() {
        let signer = Arc::new(test_signer(vec![0u8; 43]));
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let start = Arc::new(std::sync::Barrier::new(4));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (signer, start) = (signer.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    signer.issue_at(slot).unwrap()
                })
            })
            .collect();
        let all: Vec<Bytes> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(all.iter().all(|b| *b == all[0]));
        assert_eq!(
            signer.signatures.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_envelope_is_published_only_once_its_record_is_durable() {
        let dir = temp_dir("durable");
        let record = dir.join("record");
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let signer = recorded_signer(&record, vec![1; 43], 7).unwrap();
        // The rename succeeds, the directory sync fails: nothing is published.
        FAIL_DIR_SYNC.with(|f| f.set(1));
        assert!(signer.issue_at(slot).is_err());
        assert_eq!(
            IssuanceRecord::read(&record).unwrap(),
            Some(signer.record())
        );
        assert!(signer.current_at(slot).is_none());
        // The retry finds the record equal and syncs the directory before publishing: a failure
        // there publishes nothing either.
        FAIL_DIR_SYNC.with(|f| f.set(1));
        assert!(signer.issue_at(slot).is_err());
        assert!(signer.current_at(slot).is_none());
        signer.issue_at(slot).unwrap();
        assert!(signer.current_at(slot).is_some());
        // A new process finding the record equal syncs the directory too.
        let restarted = recorded_signer(&record, vec![1; 43], 7).unwrap();
        FAIL_DIR_SYNC.with(|f| f.set(1));
        assert!(restarted.issue_at(slot).is_err());
        assert!(restarted.current_at(slot).is_none());
        restarted.issue_at(slot).unwrap();
        // Once durable, a later slot with the record equal syncs nothing more.
        FAIL_DIR_SYNC.with(|f| f.set(1));
        restarted.issue_at(slot + ISSUANCE_SLOT_SECS).unwrap();
        FAIL_DIR_SYNC.with(|f| f.set(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_durable_signer_rewriting_its_record_publishes_only_once_it_is_durable_again() {
        let dir = temp_dir("durable-again");
        let record = dir.join("record");
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let signer = recorded_signer(&record, vec![1; 43], 7).unwrap();
        signer.issue_at(slot).unwrap();
        // The record is removed (or replaced by a lower one) under a durable signer: the next
        // slot writes it again; the rename succeeds, the directory sync fails.
        for replace in [None, Some("lower")] {
            let next = slot + ISSUANCE_SLOT_SECS * if replace.is_none() { 1 } else { 2 };
            match replace {
                None => std::fs::remove_file(&record).unwrap(),
                Some(_) => IssuanceRecord {
                    keyset_generation: 6,
                    ..signer.record()
                }
                .write(&record)
                .unwrap(),
            }
            FAIL_DIR_SYNC.with(|f| f.set(1));
            assert!(signer.issue_at(next).is_err());
            assert_eq!(
                IssuanceRecord::read(&record).unwrap(),
                Some(signer.record())
            );
            assert!(!signer.current_slot_issued_at(next));
            // The retry finds the record equal and syncs the directory: a failure there still
            // publishes nothing, a success publishes.
            FAIL_DIR_SYNC.with(|f| f.set(1));
            assert!(signer.issue_at(next).is_err());
            assert!(!signer.current_slot_issued_at(next));
            signer.issue_at(next).unwrap();
            assert!(signer.current_slot_issued_at(next));
        }
        FAIL_DIR_SYNC.with(|f| f.set(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_record_lock_is_held_until_the_envelope_is_published() {
        let dir = temp_dir("publish");
        let record = dir.join("record");
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        let seven = Arc::new(recorded_signer(&record, vec![1; 43], 7).unwrap());
        let eight = Arc::new(recorded_signer(&record, vec![2; 43], 8).unwrap());
        let (paused, resume) = (
            Arc::new(std::sync::Barrier::new(2)),
            Arc::new(std::sync::Barrier::new(2)),
        );
        let hook = (paused.clone(), resume.clone());
        *seven.before_publish.lock() = Some(Box::new(move || {
            hook.0.wait();
            hook.1.wait();
        }));
        let a = {
            let seven = seven.clone();
            std::thread::spawn(move || seven.issue_at(slot))
        };
        // 7 wrote its record and holds the lock; its envelope is not published yet.
        paused.wait();
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(seven.record()));
        assert!(seven.current_at(slot).is_none());
        let b = {
            let eight = eight.clone();
            std::thread::spawn(move || eight.issue_at(slot))
        };
        // 8 waits for the lock: it neither writes the record nor publishes meanwhile.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(seven.record()));
        assert!(eight.current_at(slot).is_none());
        resume.wait();
        a.join().unwrap().unwrap();
        b.join().unwrap().unwrap();
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(eight.record()));
        // 7 reads the record again before its next slot: superseded, it stops issuing.
        let next = slot + ISSUANCE_SLOT_SECS;
        let e = seven.issue_at(next).unwrap_err();
        assert!(format!("{e:#}").contains("stops issuing"), "{e:#}");
        assert!(!seven.current_slot_issued_at(next));
        assert_eq!(IssuanceRecord::read(&record).unwrap(), Some(eight.record()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_temporary_files_of_the_record_are_removed() {
        let dir = temp_dir("stale");
        let record = dir.join("record");
        std::fs::write(dir.join("record.tmp-1-2-3"), "partial").unwrap();
        std::fs::write(dir.join("other.tmp-1"), "not ours").unwrap();
        let slot = 1_700_000_000 - 1_700_000_000 % ISSUANCE_SLOT_SECS;
        recorded_signer(&record, vec![1; 43], 7)
            .unwrap()
            .issue_at(slot)
            .unwrap();
        assert!(!dir.join("record.tmp-1-2-3").exists());
        assert!(dir.join("other.tmp-1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_config_as_another_user_only_warns_about_the_state_directory() {
        let dir = temp_dir("check-config");
        let record = dir.join("record");
        let s = Settings {
            state_file: Some(record.clone()),
            ..settings(derived_public_keys())
        };
        // A directory that does not exist stays an error for both.
        let missing = Settings {
            state_file: Some(dir.join("no-such-dir").join("record")),
            ..settings(derived_public_keys())
        };
        assert!(EnvelopeV2Signer::check_config("testnet", &missing, vec![1; 43], true).is_err());
        EnvelopeV2Signer::check_config("testnet", &s, vec![1; 43], true).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            // Root ignores the mode: nothing to see there.
            if std::fs::write(dir.join("probe"), "").is_err() {
                assert!(EnvelopeV2Signer::new("testnet", &s, vec![1; 43], true).is_err());
                EnvelopeV2Signer::check_config("testnet", &s, vec![1; 43], true).unwrap();
            }
            // A read-only directory with a readable record: the record is still checked.
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            IssuanceRecord {
                keyset_generation: 9,
                ..recorded_signer(&record, vec![1; 43], 7).unwrap().record()
            }
            .write(&record)
            .unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let e = EnvelopeV2Signer::check_config("testnet", &s, vec![1; 43], true).unwrap_err();
            assert!(format!("{e:#}").contains("below"), "{e:#}");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
