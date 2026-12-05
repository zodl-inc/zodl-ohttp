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

//! The state of version 2 relay weights (feature `unstable-relay-weights-v2`), per
//! configuration (key pair, generation and relay list):
//!
//! - **An exclusion is in force only while a valid object carries it.** The newest accepted
//!   object applies while it is valid (300 s of skew); once it expires, the application's own
//!   shares apply again, every relay included. Objects offered from an envelope must be valid
//!   now; an object shipped in the application ([`crate::OhttpConfig::seed_relay_weights_v2`])
//!   applies only while valid, and an expired one only raises the rollback floor.
//! - **Rollback floor.** An object at or below the floor (`(key_generation, seq)`, or the same
//!   position with another id) is refused. The floor and the newest object are kept in the
//!   application's storage ([`RelayWeightsStorage`]), so this holds across restarts.
//! - **No lockout.** A storage that cannot be read or written, or a record that does not check
//!   out, is reported ([`RelayWeightsV2Event`], counters) and then treated as no object held
//!   (the application's shares) while the floor held in memory still refuses anything older. An
//!   object that checked out is used even when it could not be stored. A configuration whose
//!   state was never loaded works from memory alone (reported once).
//! - **One writer per storage.** [`FileRelayWeightsStorage`] holds an exclusive lock on its file
//!   for its lifetime: a second one on the same file is refused when opened.
//!
//! Storage I/O never runs under the lock every relay choice reads.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::rollback::{CasOutcome, StorageError};
use crate::signed::Network;
use crate::weights::{HeldKey, RelayWeights};
use crate::weights_v2::{
    check_object, Freshness, RelayWeightsPqKey, RelayWeightsV2Refused, MAX_RELAY_WEIGHTS_V2_BYTES,
};

/// The first bytes of a stored relay weights record.
pub const RELAY_WEIGHTS_RECORD_MAGIC: &[u8; 8] = b"ZOHTTPWR";
/// The record's version byte.
pub const RELAY_WEIGHTS_RECORD_VERSION: u8 = 1;
/// The longest record: the header and the longest object.
pub const MAX_RELAY_WEIGHTS_RECORD_BYTES: usize =
    8 + 1 + 8 + 8 + 32 + 4 + MAX_RELAY_WEIGHTS_V2_BYTES;
/// The most configurations whose state a process keeps. Another one gets the application's
/// shares (its objects are refused with [`RelayWeightsV2Refused::StoreFull`]).
pub const MAX_RELAY_WEIGHTS_V2_STATES: usize = 16;

/// Where the application keeps the relay weights state of one network of one configuration:
/// app-private storage that survives restarts and updates of the application. One storage per
/// network, and one writer per storage (one process, one [`crate::OhttpConfig`] loading it).
pub trait RelayWeightsStorage: Send + Sync {
    /// The stored bytes, `None` if nothing is stored.
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError>;

    /// Replace the stored bytes with `record` if the SHA-256 of the stored bytes is `expected`
    /// (`None`: nothing stored), else nothing ([`CasOutcome::Conflict`]). [`CasOutcome::Written`]
    /// only once the record is durable (a crash leaves the old bytes or the new ones).
    fn compare_and_swap(
        &self,
        expected: Option<[u8; 32]>,
        record: &[u8],
    ) -> Result<CasOutcome, StorageError>;

    /// Remove whatever is stored.
    fn clear(&self) -> Result<(), StorageError>;
}

/// The SHA-256 of stored bytes: what [`RelayWeightsStorage::compare_and_swap`] compares.
pub fn relay_weights_storage_digest(stored: &[u8]) -> [u8; 32] {
    Sha256::digest(stored).into()
}

fn matches(stored: Option<&[u8]>, expected: Option<[u8; 32]>) -> bool {
    stored.map(relay_weights_storage_digest) == expected
}

/// A [`RelayWeightsStorage`] in memory. **Not durable**: after a restart nothing is held and
/// the floor is gone. For tests, and for an application that accepts that.
#[derive(Debug, Default)]
pub struct VolatileRelayWeightsStorage {
    stored: Mutex<Option<Vec<u8>>>,
}

impl VolatileRelayWeightsStorage {
    /// An empty storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// A storage holding `bytes` (a record, or anything else).
    pub fn with_bytes(bytes: Vec<u8>) -> Self {
        Self {
            stored: Mutex::new(Some(bytes)),
        }
    }

    fn stored(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.stored.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl RelayWeightsStorage for VolatileRelayWeightsStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.stored().clone())
    }

    fn compare_and_swap(
        &self,
        expected: Option<[u8; 32]>,
        record: &[u8],
    ) -> Result<CasOutcome, StorageError> {
        let mut stored = self.stored();
        if !matches(stored.as_deref(), expected) {
            return Ok(CasOutcome::Conflict);
        }
        *stored = Some(record.to_vec());
        Ok(CasOutcome::Written)
    }

    fn clear(&self) -> Result<(), StorageError> {
        *self.stored() = None;
        Ok(())
    }
}

/// A [`RelayWeightsStorage`] in one file, owned by one writer: [`open`](Self::open) takes an
/// exclusive lock on `<path>.lock` and holds it until the storage is dropped (a second open of
/// the same file, in this process or another, fails). A record is written to `<path>.tmp`
/// (mode 0600), synced, renamed over the file and the directory synced. Unix only.
#[cfg(unix)]
#[derive(Debug)]
pub struct FileRelayWeightsStorage {
    path: std::path::PathBuf,
    _lock: std::fs::File,
}

#[cfg(unix)]
impl FileRelayWeightsStorage {
    /// The storage in the file `path` (created on the first write; its directory must exist),
    /// or an error when another writer holds it.
    pub fn open(path: impl Into<std::path::PathBuf>) -> Result<Self, StorageError> {
        let path = path.into();
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(sibling(&path, ".lock"))
            .map_err(|e| crate::rollback::io_error("lock file", e))?;
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => {
                StorageError("relay weights storage in use by another writer".into())
            }
            std::fs::TryLockError::Error(e) => crate::rollback::io_error("lock", e),
        })?;
        Ok(Self { path, _lock: lock })
    }
}

#[cfg(unix)]
fn sibling(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

#[cfg(unix)]
impl RelayWeightsStorage for FileRelayWeightsStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        // One byte more than a record: a longer file is no record.
        crate::rollback::read_bounded(&self.path, MAX_RELAY_WEIGHTS_RECORD_BYTES as u64 + 1)
    }

    fn compare_and_swap(
        &self,
        expected: Option<[u8; 32]>,
        record: &[u8],
    ) -> Result<CasOutcome, StorageError> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        if !matches(self.load()?.as_deref(), expected) {
            return Ok(CasOutcome::Conflict);
        }
        let tmp = sibling(&self.path, ".tmp");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| crate::rollback::io_error("create", e))?;
        file.write_all(record)
            .and_then(|()| file.sync_all())
            .map_err(|e| crate::rollback::io_error("write", e))?;
        drop(file);
        crate::rollback::replace_durably(&tmp, &self.path, crate::rollback::sync_dir)?;
        Ok(CasOutcome::Written)
    }

    fn clear(&self) -> Result<(), StorageError> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(crate::rollback::io_error("remove", e)),
        }
        let dir = self
            .path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        crate::rollback::sync_dir(dir)
            .map_err(|e| crate::rollback::io_error("sync the directory", e))
    }
}

/// What happened to a configuration's relay weights state that the application may want to log
/// (the crate logs nothing itself). Names no value of any object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayWeightsV2Event {
    /// A configuration with a post-quantum key took or used objects without its state loaded
    /// ([`crate::OhttpConfig::load_relay_weights_v2`]): it works from memory, nothing survives
    /// a restart. Once per configuration.
    NotLoaded,
    /// The storage could not be read: no object is held (the application's shares).
    StorageReadFailed,
    /// The storage could not be written: the object is used, but not kept for a restart.
    StorageWriteFailed,
    /// The stored record did not check out (corrupt, another network, or signed by other keys):
    /// it is ignored and will be overwritten.
    RecordUnusable,
}

/// How many [`RelayWeightsV2Event`]s of each kind the process saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayWeightsV2Counters {
    /// [`RelayWeightsV2Event::NotLoaded`].
    pub not_loaded: u64,
    /// [`RelayWeightsV2Event::StorageReadFailed`].
    pub storage_read_failed: u64,
    /// [`RelayWeightsV2Event::StorageWriteFailed`].
    pub storage_write_failed: u64,
    /// [`RelayWeightsV2Event::RecordUnusable`].
    pub record_unusable: u64,
}

static COUNTERS: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static OBSERVER: OnceLock<fn(RelayWeightsV2Event)> = OnceLock::new();

/// Sets the function called on every [`RelayWeightsV2Event`] (once per process: `false` when one
/// was set before): where the application logs them. It must not block.
pub fn set_relay_weights_v2_observer(observer: fn(RelayWeightsV2Event)) -> bool {
    OBSERVER.set(observer).is_ok()
}

/// The counters of the events so far.
pub fn relay_weights_v2_counters() -> RelayWeightsV2Counters {
    let get = |i: usize| COUNTERS[i].load(Ordering::Relaxed);
    RelayWeightsV2Counters {
        not_loaded: get(0),
        storage_read_failed: get(1),
        storage_write_failed: get(2),
        record_unusable: get(3),
    }
}

fn report(event: RelayWeightsV2Event) {
    let i = match event {
        RelayWeightsV2Event::NotLoaded => 0,
        RelayWeightsV2Event::StorageReadFailed => 1,
        RelayWeightsV2Event::StorageWriteFailed => 2,
        RelayWeightsV2Event::RecordUnusable => 3,
    };
    COUNTERS[i].fetch_add(1, Ordering::Relaxed);
    if let Some(observer) = OBSERVER.get() {
        observer(event);
    }
}

/// What [`crate::OhttpConfig::load_relay_weights_v2`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayWeightsV2Loaded {
    /// Nothing stored.
    Empty,
    /// A valid object: it applies now.
    Held(RelayWeights),
    /// An object that expired: it sets the floor only.
    Expired,
    /// A record of another key generation or relay list (another release): ignored.
    OtherRelease,
    /// A record that does not check out: ignored (reported).
    Unusable,
    /// The storage could not be read: nothing held (reported).
    ReadFailed,
}

/// A decoded record.
struct Record<'a> {
    generation: u64,
    seq: u64,
    id: [u8; 32],
    object: &'a [u8],
}

/// `magic || version || u64 generation || u64 seq || id || u32 length || object`.
fn encode_record(held: &RelayWeights, object: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(61 + object.len());
    out.extend_from_slice(RELAY_WEIGHTS_RECORD_MAGIC);
    out.push(RELAY_WEIGHTS_RECORD_VERSION);
    out.extend_from_slice(&held.key_generation().to_be_bytes());
    out.extend_from_slice(&held.seq().to_be_bytes());
    out.extend_from_slice(held.id_bytes());
    // At most MAX_RELAY_WEIGHTS_V2_BYTES: a checked object.
    out.extend_from_slice(&(object.len() as u32).to_be_bytes());
    out.extend_from_slice(object);
    out
}

fn decode_record(bytes: &[u8]) -> Option<Record<'_>> {
    if bytes.len() > MAX_RELAY_WEIGHTS_RECORD_BYTES || bytes.len() < 61 {
        return None;
    }
    if &bytes[..8] != RELAY_WEIGHTS_RECORD_MAGIC || bytes[8] != RELAY_WEIGHTS_RECORD_VERSION {
        return None;
    }
    let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]));
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes[25..57]);
    let len = u32::from_be_bytes(bytes[57..61].try_into().ok()?) as usize;
    if bytes.len() != 61 + len {
        return None;
    }
    Some(Record {
        generation: u64_at(9),
        seq: u64_at(17),
        id,
        object: &bytes[61..],
    })
}

/// What a configuration's v2 state needs to check objects.
pub(crate) struct Keys<'a> {
    pub(crate) at: HeldKey,
    pub(crate) network: Network,
    pub(crate) ed: &'a VerifyingKey,
    pub(crate) pq: &'a RelayWeightsPqKey,
    pub(crate) urls: Vec<&'a str>,
}

/// An accepted object and its bytes.
type Held = (RelayWeights, Arc<[u8]>);

/// The state of one configuration.
#[derive(Default)]
struct Slot {
    /// Where it is kept, once loaded.
    storage: Option<Arc<dyn RelayWeightsStorage>>,
    /// The digest of what the storage holds, as last read or written.
    stored: Option<[u8; 32]>,
    /// The newest accepted object and its bytes; it applies only while valid.
    held: Option<Held>,
    /// The highest accepted position and its id (also from an expired object).
    floor: Option<((u64, u64), [u8; 32])>,
    /// Whether [`RelayWeightsV2Event::NotLoaded`] was reported.
    warned: bool,
    /// Serializes the writes of this configuration (outside the map lock).
    writer: Arc<Mutex<()>>,
}

/// The version 2 states of a process, by configuration.
#[derive(Default)]
pub(crate) struct V2Store {
    slots: Mutex<HashMap<HeldKey, Slot>>,
    /// Moves on with every change of any state: a choice made at an older epoch is checked
    /// again before anything is sent.
    epoch: AtomicU64,
}

/// How an object is offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// From an envelope: must be valid now.
    Envelope,
    /// Shipped in the application: applies while valid, else only raises the floor.
    Bundled,
}

impl V2Store {
    /// The store every configuration shares (one per test thread in the unit tests).
    pub(crate) fn global() -> &'static V2Store {
        #[cfg(test)]
        {
            thread_local! {
                static STORE: &'static V2Store = Box::leak(Box::default());
            }
            STORE.with(|store| *store)
        }
        #[cfg(not(test))]
        {
            static GLOBAL: OnceLock<V2Store> = OnceLock::new();
            GLOBAL.get_or_init(V2Store::default)
        }
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<HeldKey, Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The current epoch.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    fn bump(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// The object in force for `at` at `now`: the newest accepted, while it is valid.
    pub(crate) fn in_force(&self, at: &HeldKey, now: u64) -> Option<RelayWeights> {
        self.slots()
            .get(at)
            .and_then(|slot| slot.held.as_ref())
            .map(|(held, _)| held.clone())
            .filter(|held| held.valid_at(now))
    }

    /// The newest accepted object for `at`, valid or not (to tell when to look for a new one).
    #[cfg_attr(not(feature = "client"), allow(dead_code))]
    pub(crate) fn newest(&self, at: &HeldKey) -> Option<RelayWeights> {
        self.slots()
            .get(at)
            .and_then(|slot| slot.held.as_ref())
            .map(|(held, _)| held.clone())
    }

    /// Reads `storage` for `keys` (outside the lock) and makes it the configuration's storage.
    /// Never fails: what cannot be used is reported and ignored. A floor already held in
    /// memory is never lowered.
    pub(crate) fn load(
        &self,
        keys: &Keys<'_>,
        storage: Arc<dyn RelayWeightsStorage>,
        now: u64,
    ) -> Result<RelayWeightsV2Loaded, RelayWeightsV2Refused> {
        let (found, stored, record) = match storage.load() {
            Err(_) => {
                report(RelayWeightsV2Event::StorageReadFailed);
                (RelayWeightsV2Loaded::ReadFailed, None, None)
            }
            Ok(None) => (RelayWeightsV2Loaded::Empty, None, None),
            Ok(Some(bytes)) => {
                let digest = relay_weights_storage_digest(&bytes);
                let (found, record) = read_record(keys, &bytes, now);
                if found == RelayWeightsV2Loaded::Unusable {
                    report(RelayWeightsV2Event::RecordUnusable);
                }
                (found, Some(digest), record)
            }
        };
        let mut slots = self.slots();
        if !slots.contains_key(&keys.at) && slots.len() >= MAX_RELAY_WEIGHTS_V2_STATES {
            return Err(RelayWeightsV2Refused::StoreFull);
        }
        let slot = slots.entry(keys.at).or_default();
        slot.storage = Some(storage);
        slot.stored = stored;
        if let Some((checked, object)) = record {
            let newer = slot
                .floor
                .is_none_or(|(position, _)| checked.position() > position);
            if newer {
                slot.floor = Some((checked.position(), *checked.id_bytes()));
                slot.held = Some((checked, object));
            }
        }
        drop(slots);
        self.bump();
        Ok(found)
    }

    /// Forgets the configuration's state (held object and floor) and clears its storage.
    /// The storage stays attached (later objects are kept again). Serialized with the writes of
    /// the configuration: a write that began before the reset ends first, and one that begins
    /// after it finds nothing to write, so no object from before the reset comes back.
    pub(crate) fn reset(&self, at: &HeldKey) -> Result<(), StorageError> {
        let Some(writer) = self.slots().get(at).map(|slot| slot.writer.clone()) else {
            return Ok(());
        };
        let _writing = writer.lock().unwrap_or_else(|e| e.into_inner());
        let storage = {
            let mut slots = self.slots();
            let Some(slot) = slots.get_mut(at) else {
                return Ok(());
            };
            slot.held = None;
            slot.floor = None;
            slot.stored = None;
            slot.storage.clone()
        };
        self.bump();
        match storage {
            Some(storage) => storage.clear(),
            None => Ok(()),
        }
    }

    /// Checks `object` and, when it is above the floor, makes it the newest (in memory at once,
    /// then in the storage).
    pub(crate) fn take(
        &self,
        keys: &Keys<'_>,
        object: &[u8],
        now: u64,
        offer: Offer,
    ) -> Result<RelayWeights, RelayWeightsV2Refused> {
        use RelayWeightsV2Refused as Refused;
        let freshness = match offer {
            Offer::Envelope => Freshness::Offered,
            Offer::Bundled => Freshness::Stored,
        };
        let checked = check_object(
            object,
            keys.network,
            keys.ed,
            keys.pq,
            &keys.urls,
            now,
            freshness,
        )?;
        let writer = {
            let mut slots = self.slots();
            if !slots.contains_key(&keys.at) && slots.len() >= MAX_RELAY_WEIGHTS_V2_STATES {
                return Err(Refused::StoreFull);
            }
            let slot = slots.entry(keys.at).or_default();
            if slot.storage.is_none() && !slot.warned {
                slot.warned = true;
                report(RelayWeightsV2Event::NotLoaded);
            }
            if let Some((position, id)) = slot.floor {
                if checked.position() < position
                    || (checked.position() == position && checked.id_bytes() != &id)
                {
                    return Err(Refused::Rollback);
                }
                if checked.position() == position {
                    // The newest object, offered again: nothing to do.
                    return Ok(checked);
                }
            }
            slot.floor = Some((checked.position(), *checked.id_bytes()));
            slot.held = Some((checked.clone(), Arc::from(object)));
            slot.storage.as_ref().map(|_| slot.writer.clone())
        };
        self.bump();
        if let Some(writer) = writer {
            self.persist(keys, &writer, now);
        }
        Ok(checked)
    }

    /// Writes the configuration's newest object to its storage (one writer at a time, outside
    /// the map lock; always the newest state in memory). On a conflict the stored record is read
    /// and checked: when it is at or above the object in memory (a newer record the storage held
    /// all along, say after a failed read at startup) it is adopted, never overwritten; only a
    /// record that is older or unusable is replaced.
    fn persist(&self, keys: &Keys<'_>, writer: &Mutex<()>, now: u64) {
        let at = &keys.at;
        let _writing = writer.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..2 {
            let (storage, stored, record) = {
                let slots = self.slots();
                let Some(slot) = slots.get(at) else { return };
                let (Some(storage), Some((held, object))) = (&slot.storage, &slot.held) else {
                    return;
                };
                (storage.clone(), slot.stored, encode_record(held, object))
            };
            let digest = relay_weights_storage_digest(&record);
            if stored == Some(digest) {
                return;
            }
            match storage.compare_and_swap(stored, &record) {
                Ok(CasOutcome::Written) => {
                    if let Some(slot) = self.slots().get_mut(at) {
                        slot.stored = Some(digest);
                    }
                    return;
                }
                Ok(CasOutcome::Conflict) => {
                    let Ok(current) = storage.load() else {
                        report(RelayWeightsV2Event::StorageReadFailed);
                        return;
                    };
                    let stored_record = current
                        .as_deref()
                        .and_then(|bytes| read_record(keys, bytes, now).1);
                    let mut slots = self.slots();
                    let Some(slot) = slots.get_mut(at) else {
                        return;
                    };
                    slot.stored = current.as_deref().map(relay_weights_storage_digest);
                    if let Some((checked, object)) = stored_record {
                        let ours = slot.floor.map(|(position, _)| position);
                        if ours.is_none_or(|position| checked.position() >= position) {
                            // The storage holds this or a newer object: adopt it, write nothing.
                            if ours.is_none_or(|position| checked.position() > position) {
                                slot.floor = Some((checked.position(), *checked.id_bytes()));
                                slot.held = Some((checked, object));
                                drop(slots);
                                self.bump();
                            }
                            return;
                        }
                    }
                }
                Err(_) => {
                    report(RelayWeightsV2Event::StorageWriteFailed);
                    return;
                }
            }
        }
        report(RelayWeightsV2Event::StorageWriteFailed);
    }
}

/// What the stored `bytes` hold for `keys`: the checked object when it is this release's.
fn read_record(keys: &Keys<'_>, bytes: &[u8], now: u64) -> (RelayWeightsV2Loaded, Option<Held>) {
    let Some(record) = decode_record(bytes) else {
        return (RelayWeightsV2Loaded::Unusable, None);
    };
    match check_object(
        record.object,
        keys.network,
        keys.ed,
        keys.pq,
        &keys.urls,
        now,
        Freshness::Stored,
    ) {
        Ok(checked)
            if checked.id_bytes() == &record.id
                && checked.seq() == record.seq
                && checked.key_generation() == record.generation =>
        {
            let state = if checked.valid_at(now) {
                RelayWeightsV2Loaded::Held(checked.clone())
            } else {
                RelayWeightsV2Loaded::Expired
            };
            (state, Some((checked, Arc::from(record.object))))
        }
        // Another key generation or relay list: another release. Its floor does not apply to
        // this one (positions of other lists are unrelated).
        Err(
            RelayWeightsV2Refused::Generation
            | RelayWeightsV2Refused::Set
            | RelayWeightsV2Refused::Count,
        ) => (RelayWeightsV2Loaded::OtherRelease, None),
        _ => (RelayWeightsV2Loaded::Unusable, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weights_v2::tests::{config_v2, Object, A, B, C, NOW};
    use crate::RelayWeightsStatus;

    /// A storage whose every call fails.
    struct Broken;

    impl RelayWeightsStorage for Broken {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            Err(StorageError("broken".into()))
        }
        fn compare_and_swap(
            &self,
            _: Option<[u8; 32]>,
            _: &[u8],
        ) -> Result<CasOutcome, StorageError> {
            Err(StorageError("broken".into()))
        }
        fn clear(&self) -> Result<(), StorageError> {
            Err(StorageError("broken".into()))
        }
    }

    /// A storage that loads but never writes.
    struct ReadOnly(VolatileRelayWeightsStorage);

    impl RelayWeightsStorage for ReadOnly {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            self.0.load()
        }
        fn compare_and_swap(
            &self,
            _: Option<[u8; 32]>,
            _: &[u8],
        ) -> Result<CasOutcome, StorageError> {
            Err(StorageError("read-only".into()))
        }
        fn clear(&self) -> Result<(), StorageError> {
            Err(StorageError("read-only".into()))
        }
    }

    fn excluded(config: &crate::OhttpConfig, now: u64) -> Vec<bool> {
        config.excluded_relays_at(now)
    }

    const N: crate::Network = crate::Network::Testnet;

    fn volatile() -> Arc<dyn RelayWeightsStorage> {
        Arc::new(VolatileRelayWeightsStorage::new())
    }

    #[test]
    fn an_exclusion_holds_while_its_object_is_valid_and_ends_with_it() {
        let config = config_v2(&format!("{A},{B},{C}"), 52, 62, 1);
        config.load_relay_weights_v2(N, volatile()).unwrap();
        let object = Object::new(&config, NOW, &[60, 40, 0], &[0, 0, 1]).signed(52, 62);
        config.take_relay_weights_v2_for(N, &object, NOW).unwrap();
        assert_eq!(excluded(&config, NOW), vec![false, false, true]);
        let shares: Vec<u32> = config
            .weighted_relays_at(NOW)
            .iter()
            .map(|r| r.weight())
            .collect();
        assert_eq!(shares, vec![60, 40, 0]);
        // Valid until not_after + 300 s; then the app's shares, every relay included.
        let not_after = NOW - 300 + 7 * 86_400;
        assert_eq!(excluded(&config, not_after + 300), vec![false, false, true]);
        assert_eq!(
            excluded(&config, not_after + 301),
            vec![false, false, false]
        );
        assert_eq!(
            config.relay_weights_at(not_after + 301),
            RelayWeightsStatus::AppDefaults
        );
        // An expired object from an envelope is refused, a newer valid one lifts the exclusion.
        let mut stale = Object::new(&config, NOW + 10, &[100, 0, 0], &[0, 1, 1]);
        stale.not_after = NOW + 600;
        assert_eq!(
            config.take_relay_weights_v2_for(N, &stale.signed(52, 62), NOW + 1_000),
            Err(RelayWeightsV2Refused::Expired)
        );
        let newer = Object::new(&config, NOW + 20, &[50, 50, 50], &[0, 0, 0]).signed(52, 62);
        config
            .take_relay_weights_v2_for(N, &newer, NOW + 20)
            .unwrap();
        assert_eq!(excluded(&config, NOW + 20), vec![false, false, false]);
    }

    #[test]
    fn the_floor_and_the_newest_object_survive_a_restart() {
        let config = config_v2(&format!("{A},{B}"), 53, 63, 1);
        let storage = volatile();
        config.load_relay_weights_v2(N, storage.clone()).unwrap();
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(53, 63);
        config.take_relay_weights_v2_for(N, &object, NOW).unwrap();
        // "Restart": a fresh store, the same storage.
        let fresh = V2Store::default();
        let keys = config.relay_weights_v2_keys(N).unwrap();
        let RelayWeightsV2Loaded::Held(held) = fresh.load(&keys, storage.clone(), NOW).unwrap()
        else {
            panic!("the object was not read back");
        };
        assert_eq!(held.excluded(), vec![false, true]);
        assert_eq!(fresh.in_force(&keys.at, NOW), Some(held));
        // An older object (still valid) is refused after the restart.
        let older = Object::new(&config, NOW - 100, &[50, 50], &[0, 0]).signed(53, 63);
        assert_eq!(
            fresh.take(&keys, &older, NOW, Offer::Envelope),
            Err(RelayWeightsV2Refused::Rollback)
        );
        // After expiry: read back as the floor only, no exclusion, older still refused.
        let later = NOW + 40 * 86_400;
        let fresh = V2Store::default();
        assert_eq!(
            fresh.load(&keys, storage, later),
            Ok(RelayWeightsV2Loaded::Expired)
        );
        assert_eq!(fresh.in_force(&keys.at, later), None);
        let mut old_valid = Object::new(&config, NOW - 100, &[0, 100], &[1, 0]);
        old_valid.not_before = later - 1_000;
        old_valid.not_after = later;
        assert_eq!(
            fresh.take(&keys, &old_valid.signed(53, 63), later, Offer::Envelope),
            Err(RelayWeightsV2Refused::Rollback)
        );
    }

    #[test]
    fn a_bundled_object_applies_while_valid_and_otherwise_only_raises_the_floor() {
        let config = config_v2(&format!("{A},{B}"), 54, 64, 1);
        config.load_relay_weights_v2(N, volatile()).unwrap();
        let later = NOW + 40 * 86_400;
        // Expired: the floor only, never its exclusions.
        let old = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(54, 64);
        config.seed_relay_weights_v2_for(N, &old, later).unwrap();
        assert_eq!(excluded(&config, later), vec![false, false]);
        let older = {
            let mut f = Object::new(&config, NOW - 10, &[50, 50], &[0, 0]);
            f.not_before = later - 1_000;
            f.not_after = later;
            f.signed(54, 64)
        };
        assert_eq!(
            config.take_relay_weights_v2_for(N, &older, later),
            Err(RelayWeightsV2Refused::Rollback)
        );
        // Valid: it applies.
        let fresh = config_v2(&format!("{A},{B}"), 54, 65, 1);
        fresh.load_relay_weights_v2(N, volatile()).unwrap();
        let bundled = Object::new(&fresh, NOW, &[100, 0], &[0, 1]).signed(54, 65);
        fresh.seed_relay_weights_v2_for(N, &bundled, NOW).unwrap();
        assert_eq!(excluded(&fresh, NOW), vec![false, true]);
    }

    #[test]
    fn storage_failures_never_lock_out() {
        // Unreadable: nothing held, objects still taken and used.
        let config = config_v2(&format!("{A},{B}"), 55, 66, 1);
        let before = relay_weights_v2_counters();
        assert_eq!(
            config.load_relay_weights_v2(N, Arc::new(Broken)),
            Ok(RelayWeightsV2Loaded::ReadFailed)
        );
        assert_eq!(excluded(&config, NOW), vec![false, false]);
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(55, 66);
        config.take_relay_weights_v2_for(N, &object, NOW).unwrap();
        assert_eq!(excluded(&config, NOW), vec![false, true]);
        let after = relay_weights_v2_counters();
        assert!(after.storage_read_failed > before.storage_read_failed);
        assert!(after.storage_write_failed > before.storage_write_failed);
        // Read-only: the object is used though it could not be kept; the floor in memory
        // still refuses an older one.
        let config = config_v2(&format!("{A},{B}"), 55, 67, 1);
        config
            .load_relay_weights_v2(N, Arc::new(ReadOnly(VolatileRelayWeightsStorage::new())))
            .unwrap();
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(55, 67);
        config.take_relay_weights_v2_for(N, &object, NOW).unwrap();
        assert_eq!(excluded(&config, NOW), vec![false, true]);
        let older = Object::new(&config, NOW - 1, &[50, 50], &[0, 0]).signed(55, 67);
        assert_eq!(
            config.take_relay_weights_v2_for(N, &older, NOW),
            Err(RelayWeightsV2Refused::Rollback)
        );
    }

    #[test]
    fn an_unusable_record_is_ignored_and_overwritten() {
        let config = config_v2(&format!("{A},{B}"), 56, 68, 1);
        let good = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(56, 68);
        let held = {
            let ok = Arc::new(VolatileRelayWeightsStorage::new());
            config.load_relay_weights_v2(N, ok.clone()).unwrap();
            config.take_relay_weights_v2_for(N, &good, NOW).unwrap();
            ok.load().unwrap().unwrap()
        };
        let mut flipped = held.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        let mut wrong_seq = held.clone();
        wrong_seq[24] ^= 1;
        let mut wrong_count = held.clone();
        // The object's `n` byte (relay count): a corrupted count is unusable, not "another
        // release", because the record's id no longer matches.
        let n_at = 61 + 8 + 1 + 1 + 7 + 32 + 32;
        wrong_count[n_at] = 3;
        for (name, bytes) in [
            ("not a record", b"junk".to_vec()),
            ("object signature", flipped),
            ("record seq", wrong_seq),
            ("object count", wrong_count),
            ("truncated", held[..held.len() - 1].to_vec()),
        ] {
            let other = config_v2(&format!("{A},{B}"), 56, 68, 1);
            let storage = Arc::new(VolatileRelayWeightsStorage::with_bytes(bytes));
            let fresh = V2Store::default();
            let keys = other.relay_weights_v2_keys(N).unwrap();
            let found = fresh.load(&keys, storage.clone(), NOW).unwrap();
            assert!(
                matches!(
                    found,
                    RelayWeightsV2Loaded::Unusable | RelayWeightsV2Loaded::OtherRelease
                ),
                "{name}: {found:?}"
            );
            assert_eq!(fresh.in_force(&keys.at, NOW), None, "{name}");
            fresh.take(&keys, &good, NOW, Offer::Envelope).unwrap();
            let stored = storage.load().unwrap().unwrap();
            assert_eq!(stored, held, "{name}: not overwritten");
        }
    }

    #[test]
    fn records_of_other_releases_set_nothing_and_no_floor() {
        let storage = volatile();
        let gen2 = config_v2(&format!("{A},{B}"), 57, 69, 2);
        gen2.load_relay_weights_v2(N, storage.clone()).unwrap();
        let mut f = Object::new(&gen2, NOW + 1_000, &[100, 0], &[0, 1]);
        f.key_generation = 2;
        gen2.take_relay_weights_v2_for(N, &f.signed(57, 69), NOW + 1_000)
            .unwrap();
        // An older generation with this storage (a downgrade): defaults, no lockout, and
        // its own objects are taken (no floor from the other generation).
        let gen1 = config_v2(&format!("{A},{B}"), 57, 70, 1);
        let fresh = V2Store::default();
        let keys = gen1.relay_weights_v2_keys(N).unwrap();
        assert_eq!(
            fresh.load(&keys, storage.clone(), NOW),
            Ok(RelayWeightsV2Loaded::OtherRelease)
        );
        let own = Object::new(&gen1, NOW, &[50, 50], &[0, 0]).signed(57, 70);
        fresh.take(&keys, &own, NOW, Offer::Envelope).unwrap();
        // Another relay list, same keys: defaults.
        let other_list = config_v2(&format!("{A},{C}"), 57, 69, 2);
        let fresh = V2Store::default();
        let keys = other_list.relay_weights_v2_keys(N).unwrap();
        assert_eq!(
            fresh.load(&keys, storage, NOW + 1_000),
            Ok(RelayWeightsV2Loaded::OtherRelease)
        );
        assert_eq!(fresh.in_force(&keys.at, NOW + 1_000), None);
    }

    #[test]
    fn without_a_loaded_state_objects_work_from_memory_and_it_is_reported_once() {
        let config = config_v2(&format!("{A},{B}"), 58, 71, 1);
        let before = relay_weights_v2_counters().not_loaded;
        let a = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(58, 71);
        config.take_relay_weights_v2_for(N, &a, NOW).unwrap();
        let b = Object::new(&config, NOW + 1, &[100, 0], &[0, 1]).signed(58, 71);
        config.take_relay_weights_v2_for(N, &b, NOW + 1).unwrap();
        // Reported (the counters are the process's), and once for this configuration.
        assert!(relay_weights_v2_counters().not_loaded > before);
        let keys = config.relay_weights_v2_keys(N).unwrap();
        assert!(V2Store::global().slots().get(&keys.at).unwrap().warned);
        assert_eq!(excluded(&config, NOW + 1), vec![false, true]);
    }

    #[test]
    fn a_reset_forgets_the_state_and_clears_the_storage() {
        let config = config_v2(&format!("{A},{B}"), 59, 72, 1);
        let storage = Arc::new(VolatileRelayWeightsStorage::new());
        config.load_relay_weights_v2(N, storage.clone()).unwrap();
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(59, 72);
        config.take_relay_weights_v2_for(N, &object, NOW).unwrap();
        assert!(storage.load().unwrap().is_some());
        config.reset_relay_weights_v2(N).unwrap();
        assert_eq!(storage.load().unwrap(), None);
        assert_eq!(excluded(&config, NOW), vec![false, false]);
        let older = Object::new(&config, NOW - 1, &[50, 50], &[0, 0]).signed(59, 72);
        config.take_relay_weights_v2_for(N, &older, NOW).unwrap();
    }

    /// A storage whose first load fails, then works.
    struct FirstReadFails {
        inner: VolatileRelayWeightsStorage,
        failed: std::sync::atomic::AtomicBool,
    }

    impl RelayWeightsStorage for FirstReadFails {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            if !self.failed.swap(true, Ordering::SeqCst) {
                return Err(StorageError("locked".into()));
            }
            self.inner.load()
        }
        fn compare_and_swap(
            &self,
            expected: Option<[u8; 32]>,
            record: &[u8],
        ) -> Result<CasOutcome, StorageError> {
            self.inner.compare_and_swap(expected, record)
        }
        fn clear(&self) -> Result<(), StorageError> {
            self.inner.clear()
        }
    }

    #[test]
    fn a_conflict_adopts_a_newer_stored_record_and_never_overwrites_it() {
        let config = config_v2(&format!("{A},{B}"), 62, 75, 1);
        // The storage holds seq NOW + 100 (excluding B), written by an earlier run.
        let newer = Object::new(&config, NOW + 100, &[100, 0], &[0, 1]).signed(62, 75);
        let seed = V2Store::default();
        let keys = config.relay_weights_v2_keys(N).unwrap();
        let inner = Arc::new(VolatileRelayWeightsStorage::new());
        seed.load(&keys, inner.clone(), NOW).unwrap();
        seed.take(&keys, &newer, NOW + 100, Offer::Envelope)
            .unwrap();
        let stored = inner.load().unwrap().unwrap();
        // This run's first read fails (a locked device, say); an older, still valid object
        // arrives and is taken (the floor in memory is empty).
        let storage = Arc::new(FirstReadFails {
            inner: VolatileRelayWeightsStorage::with_bytes(stored.clone()),
            failed: std::sync::atomic::AtomicBool::new(false),
        });
        let store = V2Store::default();
        assert_eq!(
            store.load(&keys, storage.clone(), NOW + 100),
            Ok(RelayWeightsV2Loaded::ReadFailed)
        );
        let older = Object::new(&config, NOW + 50, &[50, 50], &[0, 0]).signed(62, 75);
        store
            .take(&keys, &older, NOW + 100, Offer::Envelope)
            .unwrap();
        // The write conflicts, the stored record is read and is newer: adopted, not overwritten.
        assert_eq!(storage.inner.load().unwrap().unwrap(), stored);
        let held = store.in_force(&keys.at, NOW + 100).unwrap();
        assert_eq!(
            (held.seq(), held.excluded()),
            (NOW + 100, vec![false, true])
        );
        // And the older object is refused from now on.
        assert_eq!(
            store.take(&keys, &older, NOW + 100, Offer::Envelope),
            Err(RelayWeightsV2Refused::Rollback)
        );
        // An older or unusable stored record is replaced by a newer object as before.
        let junk = Arc::new(FirstReadFails {
            inner: VolatileRelayWeightsStorage::with_bytes(b"junk".to_vec()),
            failed: std::sync::atomic::AtomicBool::new(false),
        });
        let store = V2Store::default();
        store.load(&keys, junk.clone(), NOW + 100).unwrap();
        store
            .take(&keys, &newer, NOW + 100, Offer::Envelope)
            .unwrap();
        assert_eq!(junk.inner.load().unwrap().unwrap(), stored);
    }

    /// A storage whose writes wait for the test (`entered` is signalled first).
    struct GatedWrites {
        inner: VolatileRelayWeightsStorage,
        entered: std::sync::Barrier,
        release: std::sync::Barrier,
    }

    impl RelayWeightsStorage for GatedWrites {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.load()
        }
        fn compare_and_swap(
            &self,
            expected: Option<[u8; 32]>,
            record: &[u8],
        ) -> Result<CasOutcome, StorageError> {
            self.entered.wait();
            self.release.wait();
            self.inner.compare_and_swap(expected, record)
        }
        fn clear(&self) -> Result<(), StorageError> {
            self.inner.clear()
        }
    }

    #[test]
    fn a_reset_during_a_write_never_lets_the_written_object_come_back() {
        let config = config_v2(&format!("{A},{B}"), 63, 76, 1);
        let keys = config.relay_weights_v2_keys(N).unwrap();
        let storage = Arc::new(GatedWrites {
            inner: VolatileRelayWeightsStorage::new(),
            entered: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        let store = V2Store::default();
        store.load(&keys, storage.clone(), NOW).unwrap();
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(63, 76);
        let reset_done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            // The write of the first object to the empty storage, held before its
            // compare-and-swap.
            scope.spawn(|| {
                store.take(&keys, &object, NOW, Offer::Envelope).unwrap();
            });
            storage.entered.wait();
            // The reset waits for the write in progress.
            let reset = scope.spawn(|| {
                store.reset(&keys.at).unwrap();
                reset_done.store(true, Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!reset_done.load(Ordering::SeqCst), "the reset did not wait");
            storage.release.wait();
            reset.join().unwrap();
        });
        // The write landed first, then the reset cleared it: nothing comes back.
        assert_eq!(storage.inner.load().unwrap(), None);
        assert_eq!(store.in_force(&keys.at, NOW), None);
        let fresh = V2Store::default();
        assert_eq!(
            fresh.load(&keys, storage.clone(), NOW),
            Ok(RelayWeightsV2Loaded::Empty)
        );
    }

    #[test]
    fn an_object_for_one_relay_list_never_applies_to_another() {
        // Same keys and generation, another list: the object names its list (set, n) and is
        // refused, also with no floor at all (a new release, an empty or overwritten storage).
        let list_a = config_v2(&format!("{A},{B}"), 64, 77, 1);
        let list_b = config_v2(&format!("{A},{C}"), 64, 77, 1);
        let list_c = config_v2(&format!("{A},{B},{C}"), 64, 77, 1);
        let for_a = Object::new(&list_a, NOW, &[100, 0], &[0, 1]).signed(64, 77);
        let fresh = V2Store::default();
        let keys = list_b.relay_weights_v2_keys(N).unwrap();
        assert_eq!(
            fresh.take(&keys, &for_a, NOW, Offer::Envelope),
            Err(RelayWeightsV2Refused::Set)
        );
        assert_eq!(
            fresh.take(&keys, &for_a, NOW, Offer::Bundled),
            Err(RelayWeightsV2Refused::Set)
        );
        let keys = list_c.relay_weights_v2_keys(N).unwrap();
        assert_eq!(
            fresh.take(&keys, &for_a, NOW, Offer::Envelope),
            Err(RelayWeightsV2Refused::Count)
        );
        assert_eq!(fresh.in_force(&keys.at, NOW), None);
    }

    #[test]
    fn the_store_is_bounded() {
        let store = V2Store::default();
        let configs: Vec<crate::OhttpConfig> = (0..=MAX_RELAY_WEIGHTS_V2_STATES)
            .map(|i| config_v2(&format!("{A},https://relay-{i}.example/relay"), 60, 73, 1))
            .collect();
        for config in &configs[..MAX_RELAY_WEIGHTS_V2_STATES] {
            let keys = config.relay_weights_v2_keys(N).unwrap();
            store.load(&keys, volatile(), NOW).unwrap();
        }
        let last = configs.last().unwrap();
        let keys = last.relay_weights_v2_keys(N).unwrap();
        assert_eq!(
            store.load(&keys, volatile(), NOW),
            Err(RelayWeightsV2Refused::StoreFull)
        );
        let object = Object::new(last, NOW, &[100, 0], &[0, 1]).signed(60, 73);
        assert_eq!(
            store.take(&keys, &object, NOW, Offer::Envelope),
            Err(RelayWeightsV2Refused::StoreFull)
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_file_storage_has_one_writer_round_trips_and_clears() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "zohttp-weights-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("weights.bin");
        let _ = std::fs::remove_file(&path);
        let config = config_v2(&format!("{A},{B}"), 61, 74, 1);
        let file = Arc::new(FileRelayWeightsStorage::open(&path).unwrap());
        assert!(
            FileRelayWeightsStorage::open(&path).is_err(),
            "a second writer"
        );
        assert_eq!(file.load().unwrap(), None);
        // A store of its own, so that dropping it lets go of the file.
        let store = V2Store::default();
        let keys = config.relay_weights_v2_keys(N).unwrap();
        store.load(&keys, file.clone(), NOW).unwrap();
        let object = Object::new(&config, NOW, &[100, 0], &[0, 1]).signed(61, 74);
        store.take(&keys, &object, NOW, Offer::Envelope).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let bytes = file.load().unwrap().unwrap();
        let fresh = V2Store::default();
        let RelayWeightsV2Loaded::Held(held) = fresh
            .load(
                &keys,
                Arc::new(VolatileRelayWeightsStorage::with_bytes(bytes)),
                NOW,
            )
            .unwrap()
        else {
            panic!("not read back");
        };
        assert_eq!(held.excluded(), vec![false, true]);
        file.clear().unwrap();
        assert_eq!(file.load().unwrap(), None);
        // A reset keeps the storage attached; it is released once nothing holds it any more.
        store.reset(&keys.at).unwrap();
        assert!(
            FileRelayWeightsStorage::open(&path).is_err(),
            "still attached"
        );
        drop(store);
        drop(file);
        assert!(
            FileRelayWeightsStorage::open(&path).is_ok(),
            "released on drop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
