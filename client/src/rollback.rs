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

//! The persistent anti-rollback state of one network.
//!
//! A signature authenticates a key document; it does not make the policy in it monotonic. A
//! replayed older document, or one an attacker holding an older signing key signs, must not move
//! a client back to an older key set, a revoked signing generation or a lower post-quantum floor.
//! [`AntiRollback`] keeps, per network, the highest accepted position and floors, persisted by the
//! application through a [`RollbackStorage`] before a document is used.
//!
//! State ([`RollbackState`]):
//!
//! - `position = (signing_generation, keyset_generation)`, compared lexicographically, and the
//!   SHA-256 of the configurations accepted at it;
//! - `min_signing_generation`: the revocation floor, the lowest signing generation still
//!   accepted;
//! - `signed_floor = (level, signing_generation)`: the highest signed [`PqFloor`] accepted, bound
//!   to the signing generation that signed it;
//! - `weights_position = (key_generation, seq)`: the highest accepted relay weights position;
//! - `version`, one more per write (the compare-and-swap of [`RollbackStorage`]).
//!
//! The values compiled into the application's release ([`CompiledFloors`]) are a floor of their
//! own: the effective post-quantum floor is `max(compiled, signed)`, the effective revocation
//! floor `max(compiled, stored)`. A lost or cleared state falls back to them; an unreadable one is
//! refused until the application clears it (below).
//!
//! Accepting a document (the caller has verified its signatures with the configured key pair of
//! the declared signing generation, and its validity window; [`EnvelopeCandidate`]), in this
//! order, any failure refusing it with nothing stored:
//!
//! 1. its `min_signing_generation` is at most its `signing_generation`, and its signing
//!    generation is at least the effective revocation floor;
//! 2. its position is at least the stored one; at an equal position its configurations must be
//!    the ones accepted there (else equivocation);
//! 3. its signed floor is a level this crate implements, and its configurations offer a suite at
//!    or above `max(effective floor, its floor)`;
//! 4. the new state: its position; the revocation floor raised to its `min_signing_generation`;
//!    the signed floor replaced by its own when its signing generation is newer than the one of
//!    the stored floor (a successor generation clears a floor a compromised older signer
//!    raised), else raised; written through the storage before the document is used.
//!
//! Positions decide rollback; a candidate that carries its validity start and the time it is
//! checked at ([`EnvelopeCandidate::at_time`], what the version 2 envelope's verifier always
//! sets) is also held to the time floor, the largest `not_before` accepted so far: refused when
//! the clock reads more than [`TIME_SKEW_SECS`] before it (a clock moved back could otherwise
//! revive an expired envelope). The time floor only grows. An older validity start at an equal
//! position is accepted (the same position holds the same configurations, and an older slot of
//! the same key set is still valid during its overlap): it leaves the time floor and the position
//! as they are. Rules 1 to 4 still apply to its other fields: its `min_signing_generation` can
//! raise the revocation floor, and its signed floor can raise (or, from a newer signing
//! generation, replace) the stored one. When none of them changes the state, nothing is written.
//! The limit of the time floor: it only refuses a clock more than [`TIME_SKEW_SECS`] before the
//! last accepted `not_before`; it cannot tell that an envelope of a key set the client never saw
//! replaced is superseded. A first use with an empty state relies on the device clock and the
//! release's compiled floors alone: nothing can tell there that a valid envelope is the latest
//! one.
//!
//! The stored state is format 2 (with the time floor). A format 1 state (without it) is read
//! with a time floor of 0 and written as format 2 at the next update. A stored blob that is no
//! state this crate reads (another format, damaged, truncated) is refused
//! ([`RollbackError::UnreadableState`]), never read as no state: only the application resets it,
//! by clearing its storage on purpose.
//!
//! Stated limits of this version:
//!
//! - Rule 3 checks a successor generation's first document against the floor in force, as the
//!   design orders it, before rule 4 replaces the floor: a floor that a compromised older
//!   generation raised is cleared only by a successor document that meets it. Harmless while
//!   `pq1` is the only level above `none`.
//! - Rule 3 reads the configurations under [`KeySelection::LIBRARY`] whatever preset the
//!   application uses, and validates every key ([`SuiteKeyConfig`]), without sealing to one.
//!
//! The verifier of the version 2 envelope ([`crate::accept_envelope_v2`]) builds the
//! [`EnvelopeCandidate`]s. This module is unstable (feature `unstable-anti-rollback`), with that
//! verifier: its API changes without a major release until the version 2 envelope is.

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::encapsulation::{KeySelection, SuiteKeyConfig};
use crate::signed::Network;
use crate::suite::PqFloor;

/// The values of the application's release that no document can lower.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompiledFloors {
    /// The post-quantum floor of the release (the network's [`crate::OhttpConfig::pq_floor`]).
    pub pq_floor: PqFloor,
    /// The lowest signing generation the release accepts.
    pub min_signing_generation: u64,
}

impl CompiledFloors {
    /// The release's post-quantum floor and lowest accepted signing generation.
    pub fn new(pq_floor: PqFloor, min_signing_generation: u64) -> Self {
        Self {
            pq_floor,
            min_signing_generation,
        }
    }
}

/// The state of one network ([`AntiRollback`]): see the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackState {
    time_floor: u64,
    position: Option<(u64, u64)>,
    position_digest: [u8; 32],
    min_signing_generation: u64,
    signed_floor: Option<(PqFloor, u64)>,
    weights_position: Option<(u64, u64)>,
    version: u64,
}

impl RollbackState {
    /// The state before any document was accepted.
    const INITIAL: RollbackState = RollbackState {
        time_floor: 0,
        position: None,
        position_digest: [0; 32],
        min_signing_generation: 0,
        signed_floor: None,
        weights_position: None,
        version: 0,
    };

    /// The highest accepted `(signing_generation, keyset_generation)`, if any.
    pub fn position(&self) -> Option<(u64, u64)> {
        self.position
    }

    /// The SHA-256 of the configurations accepted at [`RollbackState::position`].
    pub fn position_digest(&self) -> Option<[u8; 32]> {
        self.position.map(|_| self.position_digest)
    }

    /// The stored revocation floor (the compiled one not included).
    pub fn min_signing_generation(&self) -> u64 {
        self.min_signing_generation
    }

    /// The highest signed floor accepted and the signing generation that signed it.
    pub fn signed_floor(&self) -> Option<(PqFloor, u64)> {
        self.signed_floor
    }

    /// The highest accepted relay weights `(key_generation, seq)`, if any.
    pub fn weights_position(&self) -> Option<(u64, u64)> {
        self.weights_position
    }

    /// The largest `not_before` accepted (Unix seconds; 0 before the first timed acceptance).
    pub fn time_floor(&self) -> u64 {
        self.time_floor
    }

    /// The number of writes the stored state has seen (0 before the first).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The effective post-quantum floor under `compiled`.
    pub fn effective_floor(&self, compiled: &CompiledFloors) -> PqFloor {
        let signed = self.signed_floor.map_or(PqFloor::None, |(floor, _)| floor);
        compiled.pq_floor.max(signed)
    }

    /// The effective revocation floor under `compiled`.
    pub fn effective_min_signing_generation(&self, compiled: &CompiledFloors) -> u64 {
        compiled
            .min_signing_generation
            .max(self.min_signing_generation)
    }

    /// The blob of this state for `network`: `ZOHTTPAR`, format 2, the network name, the
    /// version, a presence byte, the fields (big-endian, absent ones as zeros), the time floor,
    /// then the SHA-256 of everything before it.
    fn encode(&self, network: Network) -> Vec<u8> {
        let name = network.as_str().as_bytes();
        let mut out = Vec::with_capacity(BLOB_FIXED_LEN + name.len());
        out.extend_from_slice(BLOB_MAGIC);
        out.push(BLOB_FORMAT);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out.extend_from_slice(&self.version.to_be_bytes());
        let present = u8::from(self.position.is_some())
            | (u8::from(self.signed_floor.is_some()) << 1)
            | (u8::from(self.weights_position.is_some()) << 2);
        out.push(present);
        let (sg, kg) = self.position.unwrap_or((0, 0));
        out.extend_from_slice(&sg.to_be_bytes());
        out.extend_from_slice(&kg.to_be_bytes());
        out.extend_from_slice(if self.position.is_some() {
            &self.position_digest
        } else {
            &[0; 32]
        });
        out.extend_from_slice(&self.min_signing_generation.to_be_bytes());
        let (floor, floor_sg) = self.signed_floor.unwrap_or((PqFloor::None, 0));
        out.push(floor.level());
        out.extend_from_slice(&floor_sg.to_be_bytes());
        let (wg, seq) = self.weights_position.unwrap_or((0, 0));
        out.extend_from_slice(&wg.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&self.time_floor.to_be_bytes());
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// The state in `blob` and the network it names, or `None` for anything that is not exactly
    /// a blob [`RollbackState::encode`] wrote (a truncated, extended or altered one included).
    fn decode(blob: &[u8]) -> Option<(RollbackState, &str)> {
        let (body, digest) = blob.split_at_checked(blob.len().checked_sub(32)?)?;
        if Sha256::digest(body).as_slice() != digest {
            return None;
        }
        let mut r = Reader(body);
        if r.take(BLOB_MAGIC.len())? != BLOB_MAGIC {
            return None;
        }
        // Format 1 (before the time floor): the same fields without it, read with a time floor
        // of 0 and written back as format 2 at the next update.
        let format = r.u8()?;
        if format != BLOB_FORMAT && format != 1 {
            return None;
        }
        let name_len = usize::from(r.u8()?);
        let name = std::str::from_utf8(r.take(name_len)?).ok()?;
        let version = r.u64()?;
        let present = r.u8()?;
        if present & !0b111 != 0 {
            return None;
        }
        let (sg, kg) = (r.u64()?, r.u64()?);
        let position_digest: [u8; 32] = r.take(32)?.try_into().ok()?;
        let min_signing_generation = r.u64()?;
        let floor = PqFloor::from_level(r.u8()?)?;
        let floor_sg = r.u64()?;
        let (wg, seq) = (r.u64()?, r.u64()?);
        let time_floor = if format == 1 { 0 } else { r.u64()? };
        if !r.0.is_empty() {
            return None;
        }
        let absent_is_zero = |present: bool, zero: bool| present || zero;
        if !absent_is_zero(
            present & 1 != 0,
            sg == 0 && kg == 0 && position_digest == [0; 32],
        ) || !absent_is_zero(present & 2 != 0, floor == PqFloor::None && floor_sg == 0)
            || !absent_is_zero(present & 4 != 0, wg == 0 && seq == 0)
        {
            return None;
        }
        Some((
            RollbackState {
                time_floor,
                position: (present & 1 != 0).then_some((sg, kg)),
                position_digest,
                min_signing_generation,
                signed_floor: (present & 2 != 0).then_some((floor, floor_sg)),
                weights_position: (present & 4 != 0).then_some((wg, seq)),
                version,
            },
            name,
        ))
    }
}

const BLOB_MAGIC: &[u8; 8] = b"ZOHTTPAR";
const BLOB_FORMAT: u8 = 2;
/// The blob's length without the network name.
const BLOB_FIXED_LEN: usize = 8 + 1 + 1 + 8 + 1 + 8 + 8 + 32 + 8 + 1 + 8 + 8 + 8 + 8 + 32;

/// The clock skew the time floor allows (the version 2 envelope's validity skew).
pub const TIME_SKEW_SECS: u64 = 300;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")))
    }
}

/// The version of a stored blob (what [`RollbackStorage::compare_and_swap`] compares), `0` for
/// anything that is not a blob this crate wrote (nothing stored, or a corrupt or truncated
/// blob, which the state machine treats as no state).
pub fn rollback_blob_version(blob: &[u8]) -> u64 {
    RollbackState::decode(blob).map_or(0, |(state, _)| state.version)
}

/// A storage failure: the state is not used, and the document that needed it is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("anti-rollback storage: {0}")]
pub struct StorageError(
    /// What failed (no secret, no path).
    pub String,
);

/// The outcome of [`RollbackStorage::compare_and_swap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CasOutcome {
    /// The blob was written durably.
    Written,
    /// The stored blob's version was not the expected one (another process wrote first):
    /// nothing was written.
    Conflict,
}

/// Where the application keeps the anti-rollback state of one network: app-private storage
/// that survives restarts and updates of the application.
pub trait RollbackStorage: Send + Sync {
    /// The stored blob, `None` if nothing is stored.
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError>;

    /// Store `blob` if the stored blob's version ([`rollback_blob_version`], `0` when nothing or
    /// no valid blob is stored) is `expected_version`, else nothing ([`CasOutcome::Conflict`]).
    /// [`CasOutcome::Written`] only once the blob is durable (written to a temporary file,
    /// synced and renamed over the old one, or the platform's atomic store): a crash at any
    /// point must leave either the old blob or the new one.
    fn compare_and_swap(
        &self,
        expected_version: u64,
        blob: &[u8],
    ) -> Result<CasOutcome, StorageError>;

    /// Confirm that the stored blob is still the one of version `expected_version` and make it
    /// durable, as [`RollbackStorage::compare_and_swap`] does after a write, atomically with
    /// respect to every compare-and-swap of the storage (under the same lock): called before a
    /// document is used on a state that needs no new write. [`CasOutcome::Written`] when the
    /// version is unchanged and the blob durable (an earlier write may have been renamed into
    /// place but not yet made durable when it failed), [`CasOutcome::Conflict`] when another
    /// writer stored a newer state since it was loaded: the state machine then loads and
    /// decides again, so a document is never used on a state that was already superseded.
    fn confirm(&self, expected_version: u64) -> Result<CasOutcome, StorageError>;
}

/// A [`RollbackStorage`] in memory, for the tests (it does not survive the process).
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct MemoryRollbackStorage {
    blob: Mutex<Option<Vec<u8>>>,
}

#[cfg(test)]
impl MemoryRollbackStorage {
    /// An empty storage.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Clears the storage, as an application resetting its storage does.
    pub(crate) fn clear(&self) {
        *self.blob.lock().expect("never poisoned") = None;
    }
}

#[cfg(test)]
impl RollbackStorage for MemoryRollbackStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.blob.lock().expect("never poisoned").clone())
    }

    fn compare_and_swap(
        &self,
        expected_version: u64,
        blob: &[u8],
    ) -> Result<CasOutcome, StorageError> {
        let mut stored = self.blob.lock().expect("never poisoned");
        let current = stored.as_deref().map_or(0, rollback_blob_version);
        if current != expected_version {
            return Ok(CasOutcome::Conflict);
        }
        *stored = Some(blob.to_vec());
        Ok(CasOutcome::Written)
    }

    fn confirm(&self, expected_version: u64) -> Result<CasOutcome, StorageError> {
        let stored = self.blob.lock().expect("never poisoned");
        let current = stored.as_deref().map_or(0, rollback_blob_version);
        Ok(if current == expected_version {
            CasOutcome::Written
        } else {
            CasOutcome::Conflict
        })
    }
}

/// A [`RollbackStorage`] in one file (for a client that has a data directory of its own): the
/// blob is written to `<path>.tmp`, synced, renamed over `<path>`, and the directory that holds
/// them synced (the current directory for a bare file name); the compare-and-swap holds an
/// exclusive lock on `<path>.lock`, so processes sharing the file serialize their updates.
/// [`CasOutcome::Written`] only once all of that succeeded: any failure, the directory sync
/// included, is a [`StorageError`]. Unix only (the directory sync is what makes the rename
/// durable).
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct FileRollbackStorage {
    path: PathBuf,
}

#[cfg(unix)]
impl FileRollbackStorage {
    /// The storage in the file `path` (created on the first write; its directory must exist).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }
}

#[cfg(unix)]
pub(crate) fn io_error(what: &str, e: std::io::Error) -> StorageError {
    StorageError(format!("{what}: {:?}", e.kind()))
}

#[cfg(unix)]
fn read_blob(path: &Path) -> Result<Option<Vec<u8>>, StorageError> {
    // A blob is about a hundred bytes; anything far larger is not one.
    read_bounded(path, 4096)
}

/// The file `path`, at most `max` bytes of it; `None` when there is no file.
#[cfg(unix)]
pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Option<Vec<u8>>, StorageError> {
    match std::fs::File::open(path) {
        Ok(mut file) => {
            let mut blob = Vec::new();
            Read::take(&mut file, max)
                .read_to_end(&mut blob)
                .map_err(|e| io_error("read", e))?;
            Ok(Some(blob))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_error("open", e)),
    }
}

/// The directory whose entry for `path` a rename changes: its parent, or the current directory
/// for a bare file name.
#[cfg(unix)]
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Sync the directory `dir` (its entries, a rename included).
#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// `tmp` renamed over `path`, then `sync_dir` of their directory: an error from either step is
/// returned (the rename may then have happened without being durable).
#[cfg(unix)]
pub(crate) fn replace_durably(
    tmp: &Path,
    path: &Path,
    sync_dir: impl Fn(&Path) -> std::io::Result<()>,
) -> Result<(), StorageError> {
    std::fs::rename(tmp, path).map_err(|e| io_error("rename", e))?;
    sync_dir(parent_dir(path)).map_err(|e| io_error("sync the directory", e))
}

#[cfg(unix)]
impl RollbackStorage for FileRollbackStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        read_blob(&self.path)
    }

    fn compare_and_swap(
        &self,
        expected_version: u64,
        blob: &[u8],
    ) -> Result<CasOutcome, StorageError> {
        let _lock = self.lock()?;
        let current = read_blob(&self.path)?
            .as_deref()
            .map_or(0, rollback_blob_version);
        if current != expected_version {
            return Ok(CasOutcome::Conflict);
        }
        let tmp = self.sibling(".tmp");
        let mut file = std::fs::File::create(&tmp).map_err(|e| io_error("create", e))?;
        file.write_all(blob)
            .and_then(|()| file.sync_all())
            .map_err(|e| io_error("write", e))?;
        drop(file);
        replace_durably(&tmp, &self.path, sync_dir)?;
        Ok(CasOutcome::Written)
    }

    fn confirm(&self, expected_version: u64) -> Result<CasOutcome, StorageError> {
        // Under the lock of every compare-and-swap: no write lands between the version check
        // and the answer.
        let _lock = self.lock()?;
        let current = read_blob(&self.path)?
            .as_deref()
            .map_or(0, rollback_blob_version);
        if current != expected_version {
            return Ok(CasOutcome::Conflict);
        }
        match std::fs::File::open(&self.path) {
            Ok(file) => file.sync_all().map_err(|e| io_error("sync", e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CasOutcome::Written),
            Err(e) => return Err(io_error("open", e)),
        }
        sync_dir(parent_dir(&self.path)).map_err(|e| io_error("sync the directory", e))?;
        Ok(CasOutcome::Written)
    }
}

#[cfg(unix)]
impl FileRollbackStorage {
    /// The exclusive lock on `<path>.lock`, held until the returned file is dropped.
    fn lock(&self) -> Result<std::fs::File, StorageError> {
        lock_file(&self.sibling(".lock"))
    }
}

/// The exclusive lock on the file `path` (created if needed), held until the returned file is
/// dropped.
#[cfg(unix)]
pub(crate) fn lock_file(path: &Path) -> Result<std::fs::File, StorageError> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(|e| io_error("lock file", e))?;
    lock.lock().map_err(|e| io_error("lock", e))?;
    Ok(lock)
}

/// The fields of a key document the state machine decides on. The caller builds it only from a
/// document whose signatures it verified with the configured key pair of `signing_generation`,
/// and whose validity window holds.
#[derive(Clone, Copy, Debug)]
pub struct EnvelopeCandidate<'a> {
    time: Option<(u64, u64)>,
    signing_generation: u64,
    min_signing_generation: u64,
    keyset_generation: u64,
    pq_floor: u8,
    configs: &'a [u8],
}

impl<'a> EnvelopeCandidate<'a> {
    /// A verified document's signing generation, minimum signing generation, key-set
    /// generation, signed floor (the level number as signed) and `application/ohttp-keys`
    /// configurations.
    pub fn new(
        signing_generation: u64,
        min_signing_generation: u64,
        keyset_generation: u64,
        pq_floor: u8,
        configs: &'a [u8],
    ) -> Self {
        Self {
            time: None,
            signing_generation,
            min_signing_generation,
            keyset_generation,
            pq_floor,
            configs,
        }
    }

    /// This candidate with its validity start `not_before` and the time `now` it is checked at
    /// (Unix seconds), so that the time floor applies (module documentation).
    pub fn at_time(mut self, not_before: u64, now: u64) -> Self {
        self.time = Some((not_before, now));
        self
    }
}

/// Why a document or a relay weights position was refused (nothing was stored).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RollbackError {
    /// The document's minimum signing generation is above its own signing generation.
    #[error("the minimum signing generation is above the signing generation")]
    MinAboveSigning,
    /// The document's signing generation is revoked (below the effective revocation floor).
    #[error("the signing generation is revoked")]
    Revoked,
    /// The document's position is below the stored one.
    #[error("an older key set than the one accepted")]
    Rollback,
    /// Another key set at the stored position: equivocation by the signer.
    #[error("a different key set at the accepted position")]
    Equivocation,
    /// The signed floor is a level this crate does not implement.
    #[error("an unknown post-quantum floor level {0}")]
    UnknownFloor(u8),
    /// The configurations offer no suite at or above the floor.
    #[error("no configuration at or above the post-quantum floor {0}")]
    BelowFloor(PqFloor),
    /// The configurations do not parse.
    #[error("malformed configurations: {0}")]
    Malformed(String),
    /// The clock reads more than [`TIME_SKEW_SECS`] before the time floor (a clock moved back).
    #[error("the clock is behind the latest accepted envelope")]
    ClockBehind,
    /// The storage holds something that is not a state this crate can read (an unknown blob
    /// format, a damaged or truncated blob): refused, never read as an empty state or written
    /// over. Only the application resets it, by clearing its storage on purpose (the compiled
    /// floors then apply alone).
    #[error("the anti-rollback storage holds no readable state")]
    UnreadableState,
    /// A relay weights position not above the stored one.
    #[error("a relay weights position not above the accepted one")]
    WeightsNotNewer,
    /// The storage failed; the document is not used.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Other writers kept winning the compare-and-swap.
    #[error("the anti-rollback state kept changing under this update")]
    Contended,
    /// The storage holds a valid state of another network: it is never read as this
    /// network's, and never written over (one storage per network).
    #[error("the anti-rollback storage holds the state of another network")]
    OtherNetwork,
}

/// How many times an update is retried after losing the compare-and-swap.
const MAX_CAS_ATTEMPTS: usize = 8;

/// The anti-rollback state machine of one network: see the module documentation.
pub struct AntiRollback {
    network: Network,
    compiled: CompiledFloors,
    storage: Box<dyn RollbackStorage>,
    /// Serializes the updates of this process.
    update: Mutex<()>,
}

impl std::fmt::Debug for AntiRollback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiRollback")
            .field("network", &self.network)
            .field("compiled", &self.compiled)
            .finish_non_exhaustive()
    }
}

impl AntiRollback {
    /// The state machine of `network`, under the release's `compiled` floors, stored in
    /// `storage`.
    pub fn new(
        network: Network,
        compiled: CompiledFloors,
        storage: Box<dyn RollbackStorage>,
    ) -> Self {
        Self {
            network,
            compiled,
            storage,
            update: Mutex::new(()),
        }
    }

    /// The network whose state this is.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The release's compiled floors.
    pub fn compiled(&self) -> CompiledFloors {
        self.compiled
    }

    /// The stored state; the initial state when nothing is stored (the compiled floors then
    /// apply alone); [`RollbackError::UnreadableState`] for a blob that is no state. A valid blob of another network is
    /// [`RollbackError::OtherNetwork`].
    pub fn state(&self) -> Result<RollbackState, RollbackError> {
        let blob = self.storage.load()?;
        self.decode(blob.as_deref())
    }

    /// The state in `blob` for this network ([`AntiRollback::state`]).
    fn decode(&self, blob: Option<&[u8]>) -> Result<RollbackState, RollbackError> {
        let Some(blob) = blob else {
            return Ok(RollbackState::INITIAL);
        };
        match RollbackState::decode(blob) {
            None => Err(RollbackError::UnreadableState),
            Some((state, name)) if name == self.network.as_str() => Ok(state),
            Some(_) => Err(RollbackError::OtherNetwork),
        }
    }

    /// The effective post-quantum floor: `max(compiled, signed)`.
    pub fn effective_floor(&self) -> Result<PqFloor, RollbackError> {
        Ok(self.state()?.effective_floor(&self.compiled))
    }

    /// Whether `candidate` would be accepted by the state stored now, without writing anything
    /// (a verdict to act on before costly work; [`AntiRollback::accept_envelope`] still decides).
    pub(crate) fn check_envelope(
        &self,
        candidate: &EnvelopeCandidate<'_>,
    ) -> Result<(), RollbackError> {
        let state = self.state()?;
        decide_envelope(&state, &self.compiled, candidate).map(|_| ())
    }

    /// Whether `candidate` is refused whatever the stored state: by its own bytes and the
    /// compiled floors alone (the initial state is the most permissive one). Only such a verdict
    /// holds for good; any other refusal (an older position, a revoked generation, another key
    /// set at the stored position, a signed floor) depends on the storage, which the application
    /// may reset.
    pub(crate) fn refuses_in_every_state(&self, candidate: &EnvelopeCandidate<'_>) -> bool {
        refused_in_every_state(&self.compiled, candidate)
    }

    /// Accept `candidate` (see the module documentation), persisting the new state before it
    /// returns. On success the document may be used; on any error it must not be.
    pub fn accept_envelope(
        &self,
        candidate: &EnvelopeCandidate<'_>,
    ) -> Result<RollbackState, RollbackError> {
        self.update(|state| decide_envelope(state, &self.compiled, candidate))
    }

    /// Accept the relay weights position `(key_generation, seq)` of a verified relay weights
    /// block: it must be above the stored one (lexicographically). Persisted before it returns.
    pub fn accept_weights(
        &self,
        key_generation: u64,
        seq: u64,
    ) -> Result<RollbackState, RollbackError> {
        self.update(|state| {
            if state
                .weights_position
                .is_some_and(|stored| (key_generation, seq) <= stored)
            {
                return Err(RollbackError::WeightsNotNewer);
            }
            let mut next = *state;
            next.weights_position = Some((key_generation, seq));
            Ok(next)
        })
    }

    /// Load, decide, and store with a compare-and-swap on the version, again from the load when
    /// another writer won. Unchanged state is not written again, but confirmed current (and
    /// durable) under the storage's lock ([`RollbackStorage::confirm`]), again from the load when
    /// another writer stored a newer state meanwhile. The boundary of the check: the answer
    /// holds for the state stored when it is given; a document used after it may meet a newer
    /// state in another process, which that process decided on its own.
    fn update(
        &self,
        decide: impl Fn(&RollbackState) -> Result<RollbackState, RollbackError>,
    ) -> Result<RollbackState, RollbackError> {
        let _serialized = self.update.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..MAX_CAS_ATTEMPTS {
            let blob = self.storage.load()?;
            let stored_version = blob.as_deref().map_or(0, rollback_blob_version);
            let state = self.decode(blob.as_deref())?;
            let mut next = decide(&state)?;
            next.version = state.version;
            if next == state && stored_version == state.version && blob.is_some() {
                // Nothing to write, but the stored blob is made durable before the document
                // is used (an earlier write may have failed after its rename), and confirmed
                // still current under the storage's lock: if another writer stored a newer
                // state since the load, decide again on that one.
                match self.storage.confirm(stored_version)? {
                    CasOutcome::Written => return Ok(state),
                    CasOutcome::Conflict => continue,
                }
            }
            next.version = stored_version
                .checked_add(1)
                .ok_or(RollbackError::Contended)?;
            match self
                .storage
                .compare_and_swap(stored_version, &next.encode(self.network))?
            {
                CasOutcome::Written => return Ok(next),
                CasOutcome::Conflict => continue,
            }
        }
        Err(RollbackError::Contended)
    }
}

/// Whether the initial state refuses `candidate` with a verdict of the candidate's own fields
/// and `compiled` alone: a minimum signing generation above its own, a signing generation
/// below the compiled minimum, an unknown floor level, configurations that do not parse or
/// offer no suite at the compiled and signed floor. The initial state is the most permissive
/// one (no position, no time floor, only the compiled floors), so such a verdict holds in every
/// state; any other refusal of the initial state (none exists today) is not taken as final.
fn refused_in_every_state(compiled: &CompiledFloors, candidate: &EnvelopeCandidate<'_>) -> bool {
    matches!(
        decide_envelope(&RollbackState::INITIAL, compiled, candidate),
        Err(RollbackError::MinAboveSigning
            | RollbackError::Revoked
            | RollbackError::UnknownFloor(_)
            | RollbackError::BelowFloor(_)
            | RollbackError::Malformed(_))
    )
}

/// Rules 1 to 4 of the module documentation: the next state, or why `candidate` is refused.
fn decide_envelope(
    state: &RollbackState,
    compiled: &CompiledFloors,
    candidate: &EnvelopeCandidate<'_>,
) -> Result<RollbackState, RollbackError> {
    let sg = candidate.signing_generation;
    if candidate.min_signing_generation > sg {
        return Err(RollbackError::MinAboveSigning);
    }
    if sg < state.effective_min_signing_generation(compiled) {
        return Err(RollbackError::Revoked);
    }
    let position = (sg, candidate.keyset_generation);
    let digest: [u8; 32] = Sha256::digest(candidate.configs).into();
    if let Some((_, now)) = candidate.time {
        if now.saturating_add(TIME_SKEW_SECS) < state.time_floor {
            return Err(RollbackError::ClockBehind);
        }
    }
    if let Some(stored) = state.position {
        if position < stored {
            return Err(RollbackError::Rollback);
        }
        if position == stored && digest != state.position_digest {
            return Err(RollbackError::Equivocation);
        }
    }
    let signed = PqFloor::from_level(candidate.pq_floor)
        .ok_or(RollbackError::UnknownFloor(candidate.pq_floor))?;
    let required = state.effective_floor(compiled).max(signed);
    let strongest = SuiteKeyConfig::strongest_offered(candidate.configs, &KeySelection::LIBRARY)
        .map_err(|e| RollbackError::Malformed(e.to_string()))?;
    if !strongest.is_some_and(|suite| required.admits(suite)) {
        return Err(RollbackError::BelowFloor(required));
    }
    let signed_floor = match state.signed_floor {
        Some((floor, floor_sg)) if floor_sg >= sg => (floor.max(signed), floor_sg),
        _ => (signed, sg),
    };
    Ok(RollbackState {
        time_floor: candidate.time.map_or(state.time_floor, |(not_before, _)| {
            state.time_floor.max(not_before)
        }),
        position: Some(position),
        position_digest: digest,
        min_signing_generation: state
            .min_signing_generation
            .max(candidate.min_signing_generation),
        signed_floor: Some(signed_floor),
        weights_position: state.weights_position,
        version: state.version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A key document of one configuration of `kem` (with its own suite pair and a valid key).
    fn configs(kem: u16) -> Vec<u8> {
        use hpke::{Kem, Serializable};
        let (public_key, kdf, aead) = match kem {
            0x0020 => (vec![7u8; 32], 1u16, 1u16),
            _ => {
                let (_, pk) = hpke::kem::MlKem1024P384::derive_keypair(&[7; 32]);
                (pk.to_bytes().to_vec(), 2, 2)
            }
        };
        let mut config = vec![1u8];
        config.extend_from_slice(&kem.to_be_bytes());
        config.extend(public_key);
        config.extend_from_slice(&4u16.to_be_bytes());
        config.extend_from_slice(&kdf.to_be_bytes());
        config.extend_from_slice(&aead.to_be_bytes());
        let mut doc = (config.len() as u16).to_be_bytes().to_vec();
        doc.extend(config);
        doc
    }

    fn both() -> Vec<u8> {
        [configs(0x0020), configs(0x0051)].concat()
    }

    fn machine(compiled: CompiledFloors) -> (AntiRollback, Arc<MemoryRollbackStorage>) {
        let storage = Arc::new(MemoryRollbackStorage::new());
        let shared = SharedStorage(storage.clone());
        (
            AntiRollback::new(Network::Mainnet, compiled, Box::new(shared)),
            storage,
        )
    }

    /// Lets a test look at the storage the state machine owns.
    struct SharedStorage<S>(Arc<S>);

    impl<S: RollbackStorage> RollbackStorage for SharedStorage<S> {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            self.0.load()
        }
        fn compare_and_swap(&self, v: u64, blob: &[u8]) -> Result<CasOutcome, StorageError> {
            self.0.compare_and_swap(v, blob)
        }
        fn confirm(&self, v: u64) -> Result<CasOutcome, StorageError> {
            self.0.confirm(v)
        }
    }

    fn pq1() -> CompiledFloors {
        CompiledFloors {
            pq_floor: PqFloor::Pq1,
            min_signing_generation: 0,
        }
    }

    #[test]
    fn a_refusal_by_the_initial_state_holds_in_every_state() {
        let classic = configs(0x0020);
        let hybrid = configs(0x0051);
        let both = both();
        let docs: [&[u8]; 5] = [&classic, &hybrid, &both, b"not configurations", &[]];
        let gens = [0u64, 1, 5];
        let mut states = vec![RollbackState::INITIAL];
        for position in [None, Some((1, 1)), Some((2, 0)), Some((5, 5))] {
            for digest in [[0u8; 32], Sha256::digest(&both).into()] {
                for min_signing_generation in [0, 2, 6] {
                    for signed_floor in [None, Some((PqFloor::None, 1)), Some((PqFloor::Pq1, 2))] {
                        for time_floor in [0, u64::MAX] {
                            states.push(RollbackState {
                                time_floor,
                                position,
                                position_digest: digest,
                                min_signing_generation,
                                signed_floor,
                                weights_position: None,
                                version: 1,
                            });
                        }
                    }
                }
            }
        }
        let mut finals = std::collections::HashSet::new();
        for compiled in [
            CompiledFloors::default(),
            pq1(),
            CompiledFloors {
                pq_floor: PqFloor::None,
                min_signing_generation: 2,
            },
        ] {
            for doc in docs {
                for &sg in &gens {
                    for &msg in &gens {
                        for kg in [0u64, 1, 5] {
                            for floor in [0u8, 1, 2] {
                                for time in [None, Some((NOW_FOR_STATES, NOW_FOR_STATES))] {
                                    let mut c = EnvelopeCandidate::new(sg, msg, kg, floor, doc);
                                    if let Some((nb, now)) = time {
                                        c = c.at_time(nb, now);
                                    }
                                    if !refused_in_every_state(&compiled, &c) {
                                        continue;
                                    }
                                    let initial =
                                        decide_envelope(&RollbackState::INITIAL, &compiled, &c)
                                            .unwrap_err();
                                    finals.insert(std::mem::discriminant(&initial));
                                    for state in &states {
                                        assert!(
                                            decide_envelope(state, &compiled, &c).is_err(),
                                            "{initial:?} by the initial state, accepted by {state:?}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Every final kind was reached.
        assert_eq!(finals.len(), 5, "{finals:?}");
        // An older position than a stored one is refused there, and not for good.
        let stored = RollbackState {
            position: Some((5, 5)),
            ..RollbackState::INITIAL
        };
        let c = EnvelopeCandidate::new(1, 0, 1, 1, &both);
        assert_eq!(
            decide_envelope(&stored, &pq1(), &c),
            Err(RollbackError::Rollback)
        );
        assert!(!refused_in_every_state(&pq1(), &c));
    }

    const NOW_FOR_STATES: u64 = 1_800_000_000;

    #[test]
    fn positions_only_go_up() {
        let (m, _) = machine(pq1());
        let doc = both();
        let at = |sg, kg| EnvelopeCandidate::new(sg, 0, kg, 1, &doc);
        m.accept_envelope(&at(1, 5)).unwrap();
        assert_eq!(m.state().unwrap().position(), Some((1, 5)));
        // The same position with the same key set: accepted, nothing written again.
        let version = m.state().unwrap().version();
        m.accept_envelope(&at(1, 5)).unwrap();
        assert_eq!(m.state().unwrap().version(), version);
        assert_eq!(m.accept_envelope(&at(1, 4)), Err(RollbackError::Rollback));
        assert_eq!(
            m.accept_envelope(&at(0, u64::MAX)),
            Err(RollbackError::Rollback)
        );
        m.accept_envelope(&at(2, 0)).unwrap();
        // An attacker holding generation 1 cannot outrun generation 2 with any key-set number.
        assert_eq!(
            m.accept_envelope(&at(1, u64::MAX)),
            Err(RollbackError::Rollback)
        );
        m.accept_envelope(&at(u64::MAX, u64::MAX)).unwrap();
        assert_eq!(m.state().unwrap().position(), Some((u64::MAX, u64::MAX)));
    }

    #[test]
    fn another_key_set_at_the_same_position_is_equivocation() {
        let (m, _) = machine(CompiledFloors::default());
        let a = both();
        let b = [configs(0x0051), configs(0x0020)].concat();
        m.accept_envelope(&EnvelopeCandidate::new(3, 0, 3, 0, &a))
            .unwrap();
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(3, 0, 3, 0, &b)),
            Err(RollbackError::Equivocation)
        );
        m.accept_envelope(&EnvelopeCandidate::new(3, 0, 4, 0, &b))
            .unwrap();
    }

    #[test]
    fn revocation_floors_hold() {
        let (m, _) = machine(CompiledFloors {
            pq_floor: PqFloor::Pq1,
            min_signing_generation: 2,
        });
        let doc = both();
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 9, 1, &doc)),
            Err(RollbackError::Revoked),
            "below the compiled floor"
        );
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(3, 4, 0, 1, &doc)),
            Err(RollbackError::MinAboveSigning)
        );
        // Generation 4 revokes everything below it.
        m.accept_envelope(&EnvelopeCandidate::new(4, 4, 0, 1, &doc))
            .unwrap();
        assert_eq!(m.state().unwrap().min_signing_generation(), 4);
        // A later document of generation 4 that names a lower minimum does not lower it.
        m.accept_envelope(&EnvelopeCandidate::new(4, 2, 1, 1, &doc))
            .unwrap();
        assert_eq!(m.state().unwrap().min_signing_generation(), 4);
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(u64::MAX, u64::MAX, 0, 1, &doc))
                .unwrap()
                .min_signing_generation(),
            u64::MAX
        );
    }

    #[test]
    fn floors_never_drop_below_the_compiled_one_and_a_successor_clears_a_poisoned_one() {
        let classic_only = configs(0x0020);
        let doc = both();
        // Compiled `none`: a classic-only document is fine until a signed `pq1` raises it.
        let (m, _) = machine(CompiledFloors::default());
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 0, 0, &classic_only))
            .unwrap();
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc))
            .unwrap();
        assert_eq!(m.effective_floor().unwrap(), PqFloor::Pq1);
        // Within generation 1 the floor only grows: a later `none` keeps `pq1`.
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 0, &classic_only)),
            Err(RollbackError::BelowFloor(PqFloor::Pq1))
        );
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 0, &doc))
            .unwrap();
        assert_eq!(m.effective_floor().unwrap(), PqFloor::Pq1);
        // The successor generation 2 signs `none`. Its first document is still checked against
        // the floor in force (rule 3), then the floor of generation 1 is replaced by its own.
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(2, 0, 0, 0, &classic_only)),
            Err(RollbackError::BelowFloor(PqFloor::Pq1))
        );
        m.accept_envelope(&EnvelopeCandidate::new(2, 0, 0, 0, &doc))
            .unwrap();
        assert_eq!(m.effective_floor().unwrap(), PqFloor::None);
        m.accept_envelope(&EnvelopeCandidate::new(2, 0, 1, 0, &classic_only))
            .unwrap();

        // Compiled `pq1`: no signed value takes the floor below it.
        let (m, _) = machine(pq1());
        m.accept_envelope(&EnvelopeCandidate::new(5, 0, 0, 0, &doc))
            .unwrap();
        assert_eq!(m.effective_floor().unwrap(), PqFloor::Pq1);
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(6, 0, 0, 0, &classic_only)),
            Err(RollbackError::BelowFloor(PqFloor::Pq1))
        );
        // A level above what the crate implements is refused, so a signer cannot lock clients
        // out with it.
        for level in [2, 3, u8::MAX] {
            assert_eq!(
                m.accept_envelope(&EnvelopeCandidate::new(7, 0, 0, level, &doc)),
                Err(RollbackError::UnknownFloor(level))
            );
        }
        assert_eq!(
            m.state().unwrap().position(),
            Some((5, 0)),
            "nothing stored"
        );
    }

    #[test]
    fn malformed_configurations_are_refused() {
        let (m, storage) = machine(CompiledFloors::default());
        let mut doc = both();
        doc.push(0);
        assert!(matches!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 0, 0, &doc)),
            Err(RollbackError::Malformed(_))
        ));
        assert!(matches!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 0, 0, &[])),
            Err(RollbackError::BelowFloor(_))
        ));
        assert_eq!(storage.load().unwrap(), None, "nothing stored");
    }

    #[test]
    fn relay_weights_positions_only_go_up() {
        let (m, _) = machine(CompiledFloors::default());
        m.accept_weights(1, 100).unwrap();
        assert_eq!(
            m.accept_weights(1, 100),
            Err(RollbackError::WeightsNotNewer)
        );
        assert_eq!(m.accept_weights(1, 99), Err(RollbackError::WeightsNotNewer));
        assert_eq!(
            m.accept_weights(0, u64::MAX),
            Err(RollbackError::WeightsNotNewer)
        );
        m.accept_weights(1, 101).unwrap();
        m.accept_weights(2, 0).unwrap();
        m.accept_weights(u64::MAX, u64::MAX).unwrap();
        assert_eq!(
            m.accept_weights(u64::MAX, u64::MAX),
            Err(RollbackError::WeightsNotNewer)
        );
        assert_eq!(
            m.state().unwrap().weights_position(),
            Some((u64::MAX, u64::MAX))
        );
    }

    #[test]
    fn the_time_floor_survives_a_restart_and_refuses_a_clock_moved_back() {
        let doc = both();
        let (m, storage) = machine(pq1());
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc).at_time(10_000, 10_100))
            .unwrap();
        assert_eq!(m.state().unwrap().time_floor(), 10_000);
        // The application restarts: the floor comes back from the storage.
        let m = AntiRollback::new(Network::Mainnet, pq1(), Box::new(SharedStorage(storage)));
        assert_eq!(m.state().unwrap().time_floor(), 10_000);
        // The clock set back past the skew: refused, whatever the envelope.
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc).at_time(10_000, 9_699)),
            Err(RollbackError::ClockBehind)
        );
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(2, 0, 0, 1, &doc).at_time(9_000, 9_000)),
            Err(RollbackError::ClockBehind)
        );
        // Within the skew the same envelope is fine.
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc).at_time(10_000, 9_700))
            .unwrap();
        // An older slot at the same position is accepted and changes nothing (no write); a newer
        // one raises the floor.
        let before = m.state().unwrap();
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc).at_time(6_400, 10_200))
            .unwrap();
        assert_eq!(m.state().unwrap(), before);
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc).at_time(13_600, 13_700))
            .unwrap();
        assert_eq!(m.state().unwrap().time_floor(), 13_600);
        // A higher position may start earlier (another origin's slot), the floor never drops; the
        // same envelope again, and after a restart, is still accepted.
        let higher = EnvelopeCandidate::new(1, 0, 2, 1, &doc).at_time(10_000, 13_700);
        m.accept_envelope(&higher).unwrap();
        assert_eq!(m.state().unwrap().time_floor(), 13_600);
        let version = m.state().unwrap().version();
        m.accept_envelope(&higher).unwrap();
        assert_eq!(m.state().unwrap().version(), version, "nothing written");
        // An untimed candidate leaves the floor as it is.
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 3, 1, &doc))
            .unwrap();
        assert_eq!(m.state().unwrap().time_floor(), 13_600);
    }

    /// A format 1 blob (before the time floor) of `state`, as that format wrote it.
    fn format_1(state: &RollbackState, network: Network) -> Vec<u8> {
        let mut v2 = state.encode(network);
        v2.truncate(v2.len() - 32 - 8);
        v2[BLOB_MAGIC.len()] = 1;
        let digest = Sha256::digest(&v2);
        v2.extend_from_slice(&digest);
        v2
    }

    #[test]
    fn a_format_1_state_is_read_and_migrated_through_the_compare_and_swap() {
        let doc = both();
        let (m, storage) = machine(pq1());
        m.accept_envelope(&EnvelopeCandidate::new(3, 2, 5, 1, &doc))
            .unwrap();
        m.accept_weights(4, 9).unwrap();
        let state = m.state().unwrap();
        let old = format_1(&state, Network::Mainnet);
        *storage.blob.lock().unwrap() = Some(old.clone());
        // Read: every field kept, the time floor 0, the version unchanged.
        let read = m.state().unwrap();
        assert_eq!(read, state);
        assert_eq!(read.time_floor(), 0);
        assert_eq!(rollback_blob_version(&old), state.version());
        // Its protections hold: an older position and a revoked generation are refused.
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(3, 2, 4, 1, &doc)),
            Err(RollbackError::Rollback)
        );
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 9, 1, &doc)),
            Err(RollbackError::Revoked)
        );
        // The first update swaps it for a format 2 blob, through the version compare-and-swap.
        m.accept_envelope(&EnvelopeCandidate::new(3, 2, 6, 1, &doc).at_time(500, 600))
            .unwrap();
        let new = storage.load().unwrap().unwrap();
        assert_eq!(new[BLOB_MAGIC.len()], BLOB_FORMAT);
        assert_eq!(rollback_blob_version(&new), state.version() + 1);
        let after = m.state().unwrap();
        assert_eq!(after.position(), Some((3, 6)));
        assert_eq!(after.min_signing_generation(), 2);
        assert_eq!(after.weights_position(), Some((4, 9)));
        assert_eq!(after.time_floor(), 500);
        // An unknown format with a valid digest is refused, not read as no state.
        let mut unknown = old[..old.len() - 32].to_vec();
        unknown[BLOB_MAGIC.len()] = 3;
        let digest = Sha256::digest(&unknown);
        unknown.extend_from_slice(&digest);
        *storage.blob.lock().unwrap() = Some(unknown);
        assert_eq!(m.state(), Err(RollbackError::UnreadableState));
    }

    #[test]
    fn two_processes_migrating_a_format_1_state_settle_on_one_state() {
        let doc = both();
        let (m, storage) = machine(pq1());
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc))
            .unwrap();
        let state = m.state().unwrap();
        *storage.blob.lock().unwrap() = Some(format_1(&state, Network::Mainnet));
        let a = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(storage.clone())),
        );
        let b = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(storage.clone())),
        );
        std::thread::scope(|scope| {
            let ta = scope.spawn(|| {
                a.accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 1, &doc).at_time(1_000, 1_000))
            });
            let tb = scope.spawn(|| {
                b.accept_envelope(&EnvelopeCandidate::new(1, 0, 3, 1, &doc).at_time(2_000, 2_000))
            });
            let (ra, rb) = (ta.join().unwrap(), tb.join().unwrap());
            // Both may win in either order; the loser of (1, 2) after (1, 3) is a rollback.
            assert!(
                ra.is_ok()
                    || ra == Err(RollbackError::Rollback)
                    || ra == Err(RollbackError::ClockBehind),
                "{ra:?}"
            );
            rb.unwrap();
        });
        let end = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(storage.clone())),
        )
        .state()
        .unwrap();
        assert_eq!(end.position(), Some((1, 3)));
        assert_eq!(end.time_floor(), 2_000);
        assert_eq!(
            storage.load().unwrap().unwrap()[BLOB_MAGIC.len()],
            BLOB_FORMAT
        );
    }

    #[test]
    fn the_blob_round_trips_and_any_damage_is_refused() {
        let doc = both();
        let (m, storage) = machine(pq1());
        m.accept_envelope(&EnvelopeCandidate::new(u64::MAX, 3, u64::MAX, 1, &doc))
            .unwrap();
        m.accept_weights(u64::MAX, 7).unwrap();
        let blob = storage.load().unwrap().unwrap();
        let (state, name) = RollbackState::decode(&blob).unwrap();
        assert_eq!(name, "mainnet");
        assert_eq!(state, m.state().unwrap());
        assert_eq!(state.encode(Network::Mainnet), blob);
        assert_eq!(rollback_blob_version(&blob), 2);
        for cut in 0..blob.len() {
            assert!(RollbackState::decode(&blob[..cut]).is_none(), "cut {cut}");
            assert_eq!(rollback_blob_version(&blob[..cut]), 0);
        }
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(RollbackState::decode(&bad).is_none(), "byte {i}");
        }
        let mut longer = blob.clone();
        longer.push(0);
        assert!(RollbackState::decode(&longer).is_none());
        // A blob that is no state is refused, read or write, and never written over; once the
        // application clears it, the compiled floors apply and the next write stores a state.
        let corrupt = Arc::new(MemoryRollbackStorage::new());
        corrupt.compare_and_swap(0, b"not a blob at all").unwrap();
        let m = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(corrupt.clone())),
        );
        assert_eq!(m.state(), Err(RollbackError::UnreadableState));
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 0, 1, &doc)),
            Err(RollbackError::UnreadableState)
        );
        assert_eq!(
            corrupt.load().unwrap().as_deref(),
            Some(&b"not a blob at all"[..])
        );
        for damaged in [&blob[..blob.len() - 1], &longer[..]] {
            let s = Arc::new(MemoryRollbackStorage::new());
            s.compare_and_swap(0, damaged).unwrap();
            let m = AntiRollback::new(Network::Mainnet, pq1(), Box::new(SharedStorage(s)));
            assert_eq!(m.state(), Err(RollbackError::UnreadableState));
        }
        *corrupt.blob.lock().unwrap() = None;
        assert_eq!(m.state().unwrap(), RollbackState::INITIAL);
        assert_eq!(m.effective_floor().unwrap(), PqFloor::Pq1);
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 0, 1, &doc))
            .unwrap();
        assert_eq!(m.state().unwrap().version(), 1);
        // Another network's valid blob is a hard error for this one, read or write, and is
        // never written over.
        let other = AntiRollback::new(
            Network::Testnet,
            CompiledFloors::default(),
            Box::new(SharedStorage(corrupt.clone())),
        );
        let before = corrupt.load().unwrap();
        assert_eq!(other.state(), Err(RollbackError::OtherNetwork));
        assert_eq!(other.effective_floor(), Err(RollbackError::OtherNetwork));
        assert_eq!(
            other.accept_envelope(&EnvelopeCandidate::new(9, 0, 9, 0, &doc)),
            Err(RollbackError::OtherNetwork)
        );
        assert_eq!(other.accept_weights(9, 9), Err(RollbackError::OtherNetwork));
        assert_eq!(
            corrupt.load().unwrap(),
            before,
            "the other network's state is kept"
        );
        assert_eq!(m.state().unwrap().version(), 1);
    }

    /// A storage that fails on demand, before or after it writes.
    struct Faulty {
        inner: MemoryRollbackStorage,
        fail_load: AtomicUsize,
        fail_before_write: AtomicUsize,
        fail_after_write: AtomicUsize,
        conflicts: AtomicUsize,
    }

    impl Faulty {
        fn new() -> Self {
            Self {
                inner: MemoryRollbackStorage::new(),
                fail_load: AtomicUsize::new(0),
                fail_before_write: AtomicUsize::new(0),
                fail_after_write: AtomicUsize::new(0),
                conflicts: AtomicUsize::new(0),
            }
        }
    }

    fn take(counter: &AtomicUsize) -> bool {
        let mut n = counter.load(Ordering::SeqCst);
        while n > 0 {
            match counter.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
        false
    }

    impl RollbackStorage for Faulty {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            if take(&self.fail_load) {
                return Err(StorageError("load".into()));
            }
            self.inner.load()
        }
        fn compare_and_swap(&self, v: u64, blob: &[u8]) -> Result<CasOutcome, StorageError> {
            if take(&self.fail_before_write) {
                return Err(StorageError("crash before the write".into()));
            }
            if take(&self.conflicts) {
                // Another process wrote first: its write lands, this one is a conflict.
                let current = self.inner.load()?;
                let version = current.as_deref().map_or(0, rollback_blob_version);
                let (mut state, _) = current
                    .as_deref()
                    .and_then(RollbackState::decode)
                    .unwrap_or((RollbackState::INITIAL, "mainnet"));
                state.version = version + 1;
                state.weights_position = Some((0, state.version));
                self.inner
                    .compare_and_swap(version, &state.encode(Network::Mainnet))?;
                return Ok(CasOutcome::Conflict);
            }
            let outcome = self.inner.compare_and_swap(v, blob)?;
            if take(&self.fail_after_write) {
                return Err(StorageError("crash after the write".into()));
            }
            Ok(outcome)
        }
        fn confirm(&self, v: u64) -> Result<CasOutcome, StorageError> {
            self.inner.confirm(v)
        }
    }

    #[test]
    fn a_failed_or_crashed_write_never_lets_the_document_be_used() {
        let faulty = Arc::new(Faulty::new());
        let m = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(faulty.clone())),
        );
        let doc = both();
        let at = |kg| EnvelopeCandidate::new(1, 0, kg, 1, &doc);
        faulty.fail_load.store(1, Ordering::SeqCst);
        assert!(matches!(
            m.accept_envelope(&at(1)),
            Err(RollbackError::Storage(_))
        ));
        faulty.fail_before_write.store(1, Ordering::SeqCst);
        assert!(matches!(
            m.accept_envelope(&at(1)),
            Err(RollbackError::Storage(_))
        ));
        assert_eq!(
            m.state().unwrap(),
            RollbackState::INITIAL,
            "the old blob stays"
        );
        // A crash after the write: the document is not used, but the new blob is there and
        // safe (a later accept at the same position succeeds without a write).
        faulty.fail_after_write.store(1, Ordering::SeqCst);
        assert!(matches!(
            m.accept_envelope(&at(1)),
            Err(RollbackError::Storage(_))
        ));
        assert_eq!(m.state().unwrap().position(), Some((1, 1)));
        m.accept_envelope(&at(1)).unwrap();
        assert_eq!(m.accept_envelope(&at(0)), Err(RollbackError::Rollback));
    }

    #[test]
    fn a_concurrent_writer_is_merged_not_overwritten() {
        let faulty = Arc::new(Faulty::new());
        let m = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(faulty.clone())),
        );
        let doc = both();
        // Two conflicts: the other writer's weights land each time, and this update is decided
        // again on top of them.
        faulty.conflicts.store(2, Ordering::SeqCst);
        let state = m
            .accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc))
            .unwrap();
        assert_eq!(state.position(), Some((1, 1)));
        assert_eq!(state.weights_position(), Some((0, 2)));
        assert_eq!(state.version(), 3);
        // Losing every attempt is an error, nothing used.
        faulty.conflicts.store(MAX_CAS_ATTEMPTS, Ordering::SeqCst);
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 1, &doc)),
            Err(RollbackError::Contended)
        );
    }

    #[test]
    fn threads_sharing_one_storage_lose_no_update() {
        let storage = Arc::new(MemoryRollbackStorage::new());
        let machines: Vec<_> = (0..4)
            .map(|_| {
                Arc::new(AntiRollback::new(
                    Network::Mainnet,
                    CompiledFloors::default(),
                    Box::new(SharedStorage(storage.clone())),
                ))
            })
            .collect();
        let threads: Vec<_> = machines
            .iter()
            .enumerate()
            .map(|(t, m)| {
                let m = m.clone();
                std::thread::spawn(move || {
                    for i in 0..50u64 {
                        while m.accept_weights(1, i * 4 + t as u64) == Err(RollbackError::Contended)
                        {
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let state = machines[0].state().unwrap();
        assert_eq!(state.weights_position(), Some((1, 199)));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_storage_survives_reopening_and_compares_versions() {
        let dir = std::env::temp_dir().join(format!(
            "zodl-ohttp-rollback-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state");
        let doc = both();
        {
            let m = AntiRollback::new(
                Network::Testnet,
                pq1(),
                Box::new(FileRollbackStorage::new(&path)),
            );
            m.accept_envelope(&EnvelopeCandidate::new(2, 1, 3, 1, &doc))
                .unwrap();
        }
        let m = AntiRollback::new(
            Network::Testnet,
            pq1(),
            Box::new(FileRollbackStorage::new(&path)),
        );
        assert_eq!(m.state().unwrap().position(), Some((2, 3)));
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(2, 1, 2, 1, &doc)),
            Err(RollbackError::Rollback)
        );
        let storage = FileRollbackStorage::new(&path);
        assert_eq!(
            storage.compare_and_swap(0, b"x").unwrap(),
            CasOutcome::Conflict
        );
        assert!(!dir.join("state.tmp").exists());
        let version = rollback_blob_version(&storage.load().unwrap().unwrap());
        assert_eq!(storage.confirm(version).unwrap(), CasOutcome::Written);
        assert_eq!(storage.confirm(version + 1).unwrap(), CasOutcome::Conflict);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The rename is durable only once the directory is synced: a failed directory sync is an
    /// error (never `Written`), and a bare file name syncs the current directory.
    #[cfg(unix)]
    #[test]
    fn a_failed_directory_sync_is_an_error_and_a_bare_name_syncs_the_current_directory() {
        assert_eq!(parent_dir(Path::new("state")), Path::new("."));
        assert_eq!(parent_dir(Path::new("./state")), Path::new("."));
        assert_eq!(parent_dir(Path::new("/a/b/state")), Path::new("/a/b"));
        let dir = std::env::temp_dir().join(format!(
            "zodl-ohttp-rollback-sync-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (tmp, path) = (dir.join("state.tmp"), dir.join("state"));
        std::fs::write(&tmp, b"blob").unwrap();
        let synced = std::sync::Mutex::new(Vec::new());
        let failing = |d: &Path| {
            synced.lock().unwrap().push(d.to_path_buf());
            Err(std::io::Error::other("injected"))
        };
        let e = replace_durably(&tmp, &path, failing).unwrap_err();
        assert!(e.0.contains("sync the directory"), "{e}");
        assert_eq!(*synced.lock().unwrap(), vec![dir.clone()]);
        // A failure before the rename leaves the old file.
        std::fs::write(&path, b"old").unwrap();
        assert!(replace_durably(&dir.join("missing.tmp"), &path, sync_dir).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A state that needs no new write is made durable before the document is used; a storage
    /// whose sync fails refuses the document.
    #[test]
    fn an_unchanged_state_is_synced_before_use() {
        struct SyncFails(MemoryRollbackStorage, AtomicUsize);
        impl RollbackStorage for SyncFails {
            fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
                self.0.load()
            }
            fn compare_and_swap(&self, v: u64, b: &[u8]) -> Result<CasOutcome, StorageError> {
                self.0.compare_and_swap(v, b)
            }
            fn confirm(&self, _v: u64) -> Result<CasOutcome, StorageError> {
                self.1.fetch_add(1, Ordering::SeqCst);
                Err(StorageError("sync".into()))
            }
        }
        let storage = Arc::new(SyncFails(MemoryRollbackStorage::new(), AtomicUsize::new(0)));
        let m = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(storage.clone())),
        );
        let doc = both();
        m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc))
            .unwrap();
        assert_eq!(
            storage.1.load(Ordering::SeqCst),
            0,
            "a write needs no extra sync"
        );
        assert!(matches!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &doc)),
            Err(RollbackError::Storage(_))
        ));
        assert_eq!(storage.1.load(Ordering::SeqCst), 1);
    }

    /// The unchanged-state path cannot accept a document on a state another writer has already
    /// superseded: a second writer stores a newer position between this machine's load and its
    /// confirmation; the confirmation sees the new version, the machine loads and decides again,
    /// and refuses the now older document as a rollback. Deterministic: the second writer runs
    /// inside the first confirmation.
    #[test]
    fn a_second_writer_between_the_load_and_the_unchanged_state_is_seen() {
        struct Racing {
            inner: Arc<MemoryRollbackStorage>,
            second_writer: Mutex<Option<Box<dyn FnOnce() + Send>>>,
            confirms: AtomicUsize,
        }
        impl RollbackStorage for Racing {
            fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
                self.inner.load()
            }
            fn compare_and_swap(&self, v: u64, b: &[u8]) -> Result<CasOutcome, StorageError> {
                self.inner.compare_and_swap(v, b)
            }
            fn confirm(&self, v: u64) -> Result<CasOutcome, StorageError> {
                self.confirms.fetch_add(1, Ordering::SeqCst);
                if let Some(write) = self.second_writer.lock().unwrap().take() {
                    write();
                }
                self.inner.confirm(v)
            }
        }
        let inner = Arc::new(MemoryRollbackStorage::new());
        let doc = both();
        // The state both machines start from: position (1, 2).
        let first = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(inner.clone())),
        );
        first
            .accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 1, &doc))
            .unwrap();
        let racing = Arc::new(Racing {
            inner: inner.clone(),
            second_writer: Mutex::new(None),
            confirms: AtomicUsize::new(0),
        });
        let m = AntiRollback::new(
            Network::Mainnet,
            pq1(),
            Box::new(SharedStorage(racing.clone())),
        );
        let (writer_inner, writer_doc) = (inner.clone(), doc.clone());
        *racing.second_writer.lock().unwrap() = Some(Box::new(move || {
            let other = AntiRollback::new(
                Network::Mainnet,
                pq1(),
                Box::new(SharedStorage(writer_inner)),
            );
            other
                .accept_envelope(&EnvelopeCandidate::new(1, 0, 3, 1, &writer_doc))
                .unwrap();
        }));
        // The same document again needs no write; the second writer moves to (1, 3) meanwhile.
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 1, &doc)),
            Err(RollbackError::Rollback)
        );
        assert_eq!(racing.confirms.load(Ordering::SeqCst), 1);
        assert_eq!(m.state().unwrap().position(), Some((1, 3)));
        // Without a second writer the unchanged state is confirmed once and used.
        assert_eq!(
            m.accept_envelope(&EnvelopeCandidate::new(1, 0, 3, 1, &doc))
                .unwrap()
                .position(),
            Some((1, 3))
        );
        assert_eq!(racing.confirms.load(Ordering::SeqCst), 2);
    }
}
