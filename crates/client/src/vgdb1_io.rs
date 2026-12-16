//! Whole-file `VGDB1` container I/O, magic-byte sniffing, sidecar file locking, optimistic
//! `generation` CAS, slot/hint header synchronization, and `Vgdb1Persister` implementation.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use vaelguard_core::{
    Id, KeyBytes, KeyStatus, StoreError, VaultLocalUnlockSlot, validate_local_factor_hint_json,
    validate_uuid_v7,
};
use vaelguard_seal::{
    DEFAULT_VGDB1_CHUNK_SIZE, FactorManifest, KeyKind, MAX_VGDB1_HEADER_BYTES,
    MAX_VGDB1_PLAINTEXT_BYTES, MAX_VGDB1_SLOTS, MIN_VGDB1_HEADER_BYTES, OpenLimits,
    VGDB1_FIXED_HEADER_LEN, VGDB1_FLAG_FIPS_MODE, VGDB1_HEADER_MAC_LEN, VGDB1_SLOT_STATUS_ACTIVE,
    VgEnvelope, Vgdb1CipherSuite, Vgdb1FactorHint, Vgdb1Header, Vgdb1KdfPolicy, Vgdb1SealParams,
    Vgdb1UnlockSlot, is_sqlite3_magic, is_vgdb1_magic, seal_vgdb1_container, validate_slot_label,
    verify_vgdb1_header_only,
};
use vaelguard_store::sqlite::{RamSnapshot, Vgdb1Persister};
use zeroize::Zeroizing;

use crate::error::ClientError;

/// Maximum valid `VGDB1` container file size (`256 MiB` plaintext + `256 KiB` header + framing).
pub const MAX_VGDB1_FILE_BYTES: u64 = MAX_VGDB1_PLAINTEXT_BYTES + 16 * 1024 * 1024;

/// Detected vault database container format from magic-byte sniffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedContainer {
    /// Whole-file `VGDB1\0` encrypted container.
    Vgdb1,
    /// Legacy plaintext `SQLite format 3\0` database.
    PlainSqlite,
}

/// Validate a filesystem `.vgdb` path (rejects empty, `:memory:`, `file:`, NUL, non-UTF8, control chars).
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if the path is unsafe or invalid.
pub fn validate_vgdb_file_path(path: &Path) -> Result<(), ClientError> {
    let raw = path
        .to_str()
        .ok_or(ClientError::InvalidInput("vault path must be valid UTF-8"))?;
    if raw.is_empty()
        || raw == ":memory:"
        || raw.len() > 4096
        || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F)
        || raw.chars().any(char::is_control)
        || raw
            .as_bytes()
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
    {
        return Err(ClientError::InvalidInput("invalid vault database path"));
    }
    Ok(())
}

/// Reject symlinks on `path` (if it exists) and all existing ancestor directories.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if any symlink or non-directory ancestor is encountered.
pub fn ensure_no_symlinks_on_vgdb_path(path: &Path) -> Result<(), ClientError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ClientError::InvalidInput(
            "vault database path must be a regular non-symlink file",
        ));
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "vault database parent path must not traverse symlinks",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(ClientError::Io(
                    "failed inspecting vault database ancestor directory",
                ));
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

fn parent_dir_of(path: &Path) -> Result<&Path, ClientError> {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => Ok(p),
        Some(_) => Ok(Path::new(".")),
        None => Err(ClientError::InvalidInput(
            "vault database path has no parent directory",
        )),
    }
}

/// Ensure parent directory exists, creating missing directories with `0o700` permissions
/// without ever `chmod`-ing an already-existing parent directory (such as `.` or `/tmp`).
pub(crate) fn ensure_vgdb_parent_dir(path: &Path) -> Result<(), ClientError> {
    let parent = parent_dir_of(path)?;
    ensure_no_symlinks_on_vgdb_path(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let uid = crate::config::current_uid()?;
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "vault parent path is not a directory",
                    ));
                }
                if meta.uid() != uid {
                    return Err(ClientError::InvalidInput(
                        "vault parent directory owner mismatch",
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut missing = Vec::new();
                let mut cur = Some(parent);
                while let Some(dir) = cur {
                    if dir.as_os_str().is_empty() {
                        break;
                    }
                    match std::fs::symlink_metadata(dir) {
                        Ok(_) => break,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            missing.push(dir.to_path_buf());
                            cur = dir.parent();
                        }
                        Err(_) => {
                            return Err(ClientError::Io(
                                "failed inspecting missing vault parent directory",
                            ));
                        }
                    }
                }
                for d in missing.into_iter().rev() {
                    match std::fs::DirBuilder::new().mode(0o700).create(&d) {
                        Ok(()) => {
                            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                                .map_err(|_| {
                                    ClientError::Io("failed setting 0700 on vault parent dir")
                                })?;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(_) => {
                            return Err(ClientError::Io("failed creating vault parent directory"));
                        }
                    }
                }
                let meta = std::fs::symlink_metadata(parent)
                    .map_err(|_| ClientError::Io("failed stating vault parent directory"))?;
                if meta.uid() != uid {
                    return Err(ClientError::InvalidInput(
                        "vault parent directory owner mismatch",
                    ));
                }
                Ok(())
            }
            Err(_) => Err(ClientError::Io("failed inspecting vault parent directory")),
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "vault parent path is not a directory",
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)
                    .map_err(|_| ClientError::Io("failed creating vault parent directory"))?;
                let meta = std::fs::symlink_metadata(parent)
                    .map_err(|_| ClientError::Io("failed stating vault parent directory"))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "vault parent path is not a directory",
                    ));
                }
                Ok(())
            }
            Err(_) => Err(ClientError::Io("failed inspecting vault parent directory")),
        }
    }
}

/// Canonical sidecar lockfile path `<parent>/.<name>.vgdb.lock`.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if `db_path` lacks a valid UTF-8 parent or file name.
pub fn sidecar_lock_path(db_path: &Path) -> Result<PathBuf, ClientError> {
    validate_vgdb_file_path(db_path)?;
    let parent = parent_dir_of(db_path)?;
    let file_name =
        db_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ClientError::InvalidInput(
                "invalid vault database file name",
            ))?;
    let stem = file_name.strip_suffix(".vgdb").unwrap_or(file_name);
    Ok(parent.join(format!(".{stem}.vgdb.lock")))
}

fn open_sidecar_lockfile(lock_path: &Path) -> Result<File, ClientError> {
    ensure_no_symlinks_on_vgdb_path(lock_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(lock_path)
        .map_err(|_| ClientError::Io("failed opening vault sidecar lockfile"))?;
    let meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating vault sidecar lockfile"))?;
    if !meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "vault sidecar lockfile is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != crate::config::current_uid()? {
            return Err(ClientError::InvalidInput(
                "vault sidecar lockfile owner mismatch",
            ));
        }
        if (meta.permissions().mode() & 0o777) != 0o600 {
            std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| ClientError::Io("failed enforcing 0600 on sidecar lockfile"))?;
        }
    }
    Ok(file)
}

/// Sniff container magic bytes (`"VGDB1\0"` vs `"SQLite format 3\0"`) using `O_NOFOLLOW`.
///
/// # Errors
/// Returns [`ClientError::NotFound`] if missing, [`ClientError::InvalidInput`] on symlink or
/// unrecognized header, or [`ClientError::Io`] on I/O failure.
pub fn sniff_container_format(path: &Path) -> Result<DetectedContainer, ClientError> {
    validate_vgdb_file_path(path)?;
    ensure_no_symlinks_on_vgdb_path(path)?;
    let mut file = crate::config::open_regular_nofollow_readonly(path)?;
    let mut buf = [0u8; 16];
    let n = file
        .read(&mut buf)
        .map_err(|_| ClientError::Io("failed reading vault magic header"))?;
    let prefix = &buf[..n];
    if is_vgdb1_magic(prefix) {
        Ok(DetectedContainer::Vgdb1)
    } else if is_sqlite3_magic(prefix) {
        Ok(DetectedContainer::PlainSqlite)
    } else {
        Err(ClientError::InvalidInput(
            "unrecognized vault database magic header",
        ))
    }
}

/// Read and structurally decode an unverified `VGDB1` header under a shared sidecar lock.
///
/// # Errors
/// Returns [`ClientError`] on lock, I/O, bounds, or header decode failure.
pub fn read_vgdb1_header_unverified(path: &Path) -> Result<Vgdb1Header, ClientError> {
    validate_vgdb_file_path(path)?;
    ensure_no_symlinks_on_vgdb_path(path)?;
    let lock_path = sidecar_lock_path(path)?;
    let lock_file = open_sidecar_lockfile(&lock_path)?;
    lock_file
        .lock_shared()
        .map_err(|_| ClientError::Io("failed acquiring shared sidecar lock"))?;

    let mut file = crate::config::open_regular_nofollow_readonly(path)?;
    let meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating VGDB1 file"))?;
    if meta.len() < MIN_VGDB1_HEADER_BYTES as u64 || meta.len() > MAX_VGDB1_FILE_BYTES {
        return Err(ClientError::InvalidInput("VGDB1 file size out of bounds"));
    }

    let mut prefix = [0u8; VGDB1_FIXED_HEADER_LEN];
    file.read_exact(&mut prefix)
        .map_err(|_| ClientError::Io("failed reading VGDB1 fixed header"))?;
    let summary = verify_vgdb1_header_only(&prefix)?;
    let header_len =
        usize::try_from(summary.header_len).map_err(|_| ClientError::InvalidInput("header_len"))?;
    let mut header_bytes = vec![0u8; header_len];
    header_bytes[..VGDB1_FIXED_HEADER_LEN].copy_from_slice(&prefix);
    file.read_exact(&mut header_bytes[VGDB1_FIXED_HEADER_LEN..])
        .map_err(|_| ClientError::Io("failed reading VGDB1 slot header"))?;

    let header = Vgdb1Header::decode_unverified(&header_bytes)?;
    drop(lock_file);
    Ok(header)
}

/// Read an entire `VGDB1` container file into a [`Zeroizing<Vec<u8>>`] buffer under a shared
/// sidecar lock, verifying its unverified header bounds before returning.
///
/// # Errors
/// Returns [`ClientError`] on lock, I/O, bounds, or header decode failure.
pub fn read_vgdb1_bytes_locked(
    path: &Path,
) -> Result<(Vgdb1Header, Zeroizing<Vec<u8>>), ClientError> {
    validate_vgdb_file_path(path)?;
    ensure_no_symlinks_on_vgdb_path(path)?;
    let lock_path = sidecar_lock_path(path)?;
    let lock_file = open_sidecar_lockfile(&lock_path)?;
    lock_file
        .lock_shared()
        .map_err(|_| ClientError::Io("failed acquiring shared sidecar lock"))?;

    let mut file = crate::config::open_regular_nofollow_readonly(path)?;
    let meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating VGDB1 file"))?;
    if meta.len() < MIN_VGDB1_HEADER_BYTES as u64 || meta.len() > MAX_VGDB1_FILE_BYTES {
        return Err(ClientError::InvalidInput("VGDB1 file size out of bounds"));
    }
    let len_usize = usize::try_from(meta.len())
        .map_err(|_| ClientError::InvalidInput("VGDB1 size overflow"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(len_usize + 1));
    std::io::Read::by_ref(&mut file)
        .take(MAX_VGDB1_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ClientError::Io("failed reading VGDB1 container"))?;
    if bytes.len() as u64 > MAX_VGDB1_FILE_BYTES {
        return Err(ClientError::InvalidInput(
            "VGDB1 container exceeds max size",
        ));
    }

    let header = Vgdb1Header::decode_unverified(&bytes)?;
    drop(lock_file);
    Ok((header, bytes))
}

/// Convert SQLite `vault_local_unlock_slot` rows (plus in-memory factor hints supplied by the
/// persister, since Mark 2 hints live only in the `VGDB1` header) into canonical `VGDB1` header
/// slots, verifying `db_id`, `1..=64` active slots, `<= 256 KiB` encoded header ceiling, and
/// `FIPS_MODE` slot policies.
///
/// # Errors
/// Returns [`StoreError`] if `db_id`, slot count, header size, or slot/hint validation fails.
#[allow(clippy::too_many_lines)]
pub fn build_vgdb1_slots_from_rows(
    slots: &[VaultLocalUnlockSlot],
    hints: &[(Id, Vgdb1FactorHint)],
    expected_db_id: Option<[u8; 16]>,
    fips_mode: bool,
    kdf_policy: Vgdb1KdfPolicy,
) -> Result<([u8; 16], Vec<Vgdb1UnlockSlot>), StoreError> {
    let root_slot = slots
        .iter()
        .min_by_key(|s| (s.created_at, s.id))
        .ok_or(StoreError::NotFound)?;
    let db_id = *root_slot.id.as_bytes();
    if !validate_uuid_v7(root_slot.id) {
        return Err(StoreError::Corrupt);
    }
    if let Some(exp) = expected_db_id
        && db_id != exp
    {
        return Err(StoreError::Conflict);
    }

    let mut active_rows: Vec<&VaultLocalUnlockSlot> = slots
        .iter()
        .filter(|s| s.status == KeyStatus::Active && s.wrapped_local_mk.is_some())
        .collect();
    active_rows.sort_by_key(|s| (s.created_at, s.id));
    if active_rows.is_empty() || active_rows.len() > MAX_VGDB1_SLOTS {
        return Err(StoreError::Invalid);
    }

    let limits = if fips_mode || kdf_policy == Vgdb1KdfPolicy::Fips {
        OpenLimits::fips()
    } else {
        OpenLimits::standard()
    };

    let mut total_header_bytes = VGDB1_FIXED_HEADER_LEN + VGDB1_HEADER_MAC_LEN;
    let mut out_slots = Vec::with_capacity(active_rows.len());

    for row in active_rows {
        validate_slot_label(&row.slot_label).map_err(|_| StoreError::Invalid)?;
        let manifest =
            FactorManifest::decode(&row.factor_manifest, &limits).map_err(|e| match e {
                vaelguard_seal::SealError::FipsDisallowed(_) => StoreError::PolicyViolation,
                _ => StoreError::Invalid,
            })?;
        let wrapped_mk = row.wrapped_local_mk.as_deref().ok_or(StoreError::Corrupt)?;
        let env_hdr = VgEnvelope::parse_header(wrapped_mk, KeyKind::SymmetricKey, &limits)
            .map_err(|e| match e {
                vaelguard_seal::SealError::FipsDisallowed(_) => StoreError::PolicyViolation,
                _ => StoreError::Invalid,
            })?;
        if env_hdr.header_ext.slot_id != Some(row.id)
            || env_hdr.header_ext.dek_epoch != Some(1)
            || env_hdr.ciphertext_len != 32
        {
            return Err(StoreError::Corrupt);
        }

        let mut slot_hints: Vec<Vgdb1FactorHint> = hints
            .iter()
            .filter(|(slot_id, _)| *slot_id == row.id)
            .map(|(_, h)| h.clone())
            .collect();
        slot_hints.sort_by_key(|h| h.factor_idx);
        let mut prev_idx: Option<u8> = None;
        for h in &slot_hints {
            let idx_usize = usize::from(h.factor_idx);
            let Some(desc) = manifest.descriptors.get(idx_usize) else {
                return Err(StoreError::Invalid);
            };
            if desc.kind() != h.factor_kind {
                return Err(StoreError::Invalid);
            }
            if prev_idx.is_some_and(|p| h.factor_idx <= p) {
                return Err(StoreError::Invalid);
            }
            prev_idx = Some(h.factor_idx);
            validate_local_factor_hint_json(h.factor_kind, &h.hint_json)
                .map_err(|_| StoreError::Invalid)?;
            total_header_bytes = total_header_bytes
                .checked_add(4 + h.hint_json.len())
                .ok_or(StoreError::Invalid)?;
        }

        let slot_fixed_wire = 28usize
            .checked_add(row.slot_label.len())
            .and_then(|n| n.checked_add(row.factor_manifest.len()))
            .and_then(|n| n.checked_add(wrapped_mk.len()))
            .ok_or(StoreError::Invalid)?;
        total_header_bytes = total_header_bytes
            .checked_add(slot_fixed_wire)
            .ok_or(StoreError::Invalid)?;
        if total_header_bytes > MAX_VGDB1_HEADER_BYTES {
            return Err(StoreError::Invalid);
        }

        out_slots.push(Vgdb1UnlockSlot {
            slot_id: row.id,
            mk_epoch: 1,
            status: VGDB1_SLOT_STATUS_ACTIVE,
            slot_label: row.slot_label.clone(),
            factor_manifest: row.factor_manifest.clone(),
            wrapped_local_mk: wrapped_mk.to_vec(),
            factor_hints: slot_hints,
        });
    }

    Ok((db_id, out_slots))
}

struct PersisterMutableState {
    local_mk: Option<KeyBytes>,
    loaded_generation: u64,
    /// Mark 2 factor hints (header-only; never persisted in SQLite tables).
    hints: Vec<(Id, Vgdb1FactorHint)>,
}

/// Atomic whole-file `VGDB1` persister implementing [`Vgdb1Persister`] with sidecar locking and
/// optimistic `generation` CAS.
pub struct Vgdb1DiskPersister {
    path: PathBuf,
    lock_path: PathBuf,
    db_id: [u8; 16],
    flags: u32,
    cipher_suite: Vgdb1CipherSuite,
    kdf_policy: Vgdb1KdfPolicy,
    chunk_size: u32,
    state: Mutex<PersisterMutableState>,
}

impl std::fmt::Debug for Vgdb1DiskPersister {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vgdb1DiskPersister")
            .field("path", &"[redacted]")
            .field("flags", &self.flags)
            .field("cipher_suite", &self.cipher_suite)
            .field("kdf_policy", &self.kdf_policy)
            .field("chunk_size", &self.chunk_size)
            .finish_non_exhaustive()
    }
}

impl Vgdb1DiskPersister {
    /// Construct a persister for `path` with initial `loaded_generation` (`0` before first write on
    /// `init`, or `header.generation` after unlocking an existing file).
    ///
    /// # Errors
    /// Returns [`ClientError`] if `path` or its sidecar lock path is invalid.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: PathBuf,
        db_id: [u8; 16],
        flags: u32,
        cipher_suite: Vgdb1CipherSuite,
        kdf_policy: Vgdb1KdfPolicy,
        chunk_size: u32,
        local_mk: KeyBytes,
        loaded_generation: u64,
    ) -> Result<Self, ClientError> {
        let lock_path = sidecar_lock_path(&path)?;
        Ok(Self {
            path,
            lock_path,
            db_id,
            flags,
            cipher_suite,
            kdf_policy,
            chunk_size: if chunk_size == 0 {
                DEFAULT_VGDB1_CHUNK_SIZE
            } else {
                chunk_size
            },
            state: Mutex::new(PersisterMutableState {
                local_mk: Some(local_mk),
                loaded_generation,
                hints: Vec::new(),
            }),
        })
    }

    /// Return `true` if `VGDB1_FLAG_FIPS_MODE` is set.
    #[must_use]
    pub const fn fips_mode(&self) -> bool {
        (self.flags & VGDB1_FLAG_FIPS_MODE) != 0
    }

    /// Borrow the container cipher suite.
    #[must_use]
    pub const fn cipher_suite(&self) -> Vgdb1CipherSuite {
        self.cipher_suite
    }

    /// Borrow the container KDF policy.
    #[must_use]
    pub const fn kdf_policy(&self) -> Vgdb1KdfPolicy {
        self.kdf_policy
    }

    /// Borrow the container chunk size.
    #[must_use]
    pub const fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Current expected on-disk generation counter.
    #[must_use]
    pub fn loaded_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loaded_generation
    }

    /// Seed header factor hints from an existing container header (unlock path).
    pub fn seed_hints_from_header(&self, header: &Vgdb1Header) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.hints.clear();
        for slot in &header.unlock_slots {
            for hint in &slot.factor_hints {
                guard.hints.push((slot.slot_id, hint.clone()));
            }
        }
    }

    /// Insert or replace one header factor hint (Mark 2 hints live only in the `VGDB1` header).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if the hint JSON is invalid for its kind.
    pub fn upsert_hint(&self, slot_id: Id, hint: Vgdb1FactorHint) -> Result<(), ClientError> {
        validate_local_factor_hint_json(hint.factor_kind, &hint.hint_json)
            .map_err(|_| ClientError::InvalidInput("invalid factor hint"))?;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .hints
            .retain(|(s, h)| !(*s == slot_id && h.factor_idx == hint.factor_idx));
        guard.hints.push((slot_id, hint));
        Ok(())
    }

    /// Snapshot current header factor hints.
    #[must_use]
    pub fn hints(&self) -> Vec<(Id, Vgdb1FactorHint)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hints
            .clone()
    }

    /// Wipe `local_mk` inside this persister (called on `LocalVaultClient::lock()`).
    pub fn wipe_mk(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.local_mk = None;
    }
}

#[async_trait]
impl Vgdb1Persister for Vgdb1DiskPersister {
    fn validate_pre_commit(&self, slots: &[VaultLocalUnlockSlot]) -> Result<(), StoreError> {
        let hints = self.hints();
        let _ = build_vgdb1_slots_from_rows(
            slots,
            &hints,
            Some(self.db_id),
            self.fips_mode(),
            self.kdf_policy,
        )?;
        Ok(())
    }

    async fn persist_snapshot(&self, snapshot: RamSnapshot) -> Result<(), StoreError> {
        // Clone Arc-like handle? We execute directly in spawn_blocking via cloned state?
        // Wait: `persist_snapshot(&self, ...)` borrows `&self`; use `tokio::task::block_in_place`
        // if multi-thread runtime or spawn_blocking with owned data. Let's check!
        // Because `LocalVaultClient` tests may run on current-thread or multi-thread tokio runtimes,
        // `persist_blocking` uses only fast std file/crypto calls; let's move owned fields into
        // `spawn_blocking` so it NEVER panics on current_thread tokio runtime!
        let path = self.path.clone();
        let lock_path = self.lock_path.clone();
        let db_id = self.db_id;
        let flags = self.flags;
        let cipher_suite = self.cipher_suite;
        let kdf_policy = self.kdf_policy;
        let chunk_size = self.chunk_size;
        let (mk, expected_gen, hints) = {
            let guard = self.state.lock().map_err(|_| StoreError::Store)?;
            let Some(ref mk) = guard.local_mk else {
                return Err(StoreError::Denied);
            };
            (
                KeyBytes::new(*mk.expose()),
                guard.loaded_generation,
                guard.hints.clone(),
            )
        };

        let next_gen = tokio::task::spawn_blocking(move || {
            persist_snapshot_blocking(
                &path,
                &lock_path,
                db_id,
                flags,
                cipher_suite,
                kdf_policy,
                chunk_size,
                &mk,
                expected_gen,
                &hints,
                &snapshot,
            )
        })
        .await
        .map_err(|_| StoreError::Store)??;

        let mut guard = self.state.lock().map_err(|_| StoreError::Store)?;
        guard.loaded_generation = next_gen;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_snapshot_blocking(
    path: &Path,
    lock_path: &Path,
    db_id: [u8; 16],
    flags: u32,
    cipher_suite: Vgdb1CipherSuite,
    kdf_policy: Vgdb1KdfPolicy,
    chunk_size: u32,
    mk: &KeyBytes,
    expected_gen: u64,
    hints: &[(Id, Vgdb1FactorHint)],
    snapshot: &RamSnapshot,
) -> Result<u64, StoreError> {
    ensure_vgdb_parent_dir(path).map_err(|_| StoreError::Invalid)?;
    let lock_file = open_sidecar_lockfile(lock_path).map_err(|_| StoreError::Store)?;
    lock_file.lock().map_err(|_| StoreError::Store)?;

    ensure_no_symlinks_on_vgdb_path(path).map_err(|_| StoreError::Invalid)?;

    match crate::config::open_regular_nofollow_readonly(path) {
        Ok(mut existing) => {
            let mut prefix = [0u8; VGDB1_FIXED_HEADER_LEN];
            existing
                .read_exact(&mut prefix)
                .map_err(|_| StoreError::Corrupt)?;
            let summary = verify_vgdb1_header_only(&prefix).map_err(|_| StoreError::Corrupt)?;
            if summary.generation != expected_gen || summary.db_id != db_id {
                return Err(StoreError::Conflict);
            }
        }
        Err(ClientError::NotFound) if expected_gen == 0 => {}
        Err(ClientError::NotFound) => return Err(StoreError::Conflict),
        Err(ClientError::InvalidInput(_)) => return Err(StoreError::Invalid),
        Err(_) => return Err(StoreError::Store),
    }

    let next_gen = expected_gen.checked_add(1).ok_or(StoreError::Corrupt)?;
    let fips_mode = (flags & VGDB1_FLAG_FIPS_MODE) != 0;
    let (_, unlock_slots) =
        build_vgdb1_slots_from_rows(&snapshot.slots, hints, Some(db_id), fips_mode, kdf_policy)?;

    let params = Vgdb1SealParams {
        flags,
        cipher_suite,
        kdf_policy,
        chunk_size,
        db_id,
        generation: next_gen,
        unlock_slots,
    };
    let sealed = Zeroizing::new(
        seal_vgdb1_container(&params, mk, &snapshot.sqlite_bytes).map_err(|e| match e {
            vaelguard_seal::SealError::FipsDisallowed(_) => StoreError::PolicyViolation,
            vaelguard_seal::SealError::InvalidInput
            | vaelguard_seal::SealError::InvalidConfig
            | vaelguard_seal::SealError::Oversized => StoreError::Invalid,
            _ => StoreError::Store,
        })?,
    );

    write_bytes_atomic_0600(path, &sealed).map_err(|_| StoreError::Store)?;
    drop(lock_file);
    Ok(next_gen)
}

/// Atomically write `bytes` to `dest_path` using an `O_CREAT | O_EXCL | O_NOFOLLOW` `0o600` temp
/// file, `sync_all()`, `rename`, `set_permissions(0o600)`, and parent directory `sync_all()`.
///
/// # Errors
/// Returns [`ClientError`] on path validation, symlink detection, RNG failure, or I/O failure.
pub fn write_bytes_atomic_0600(dest_path: &Path, bytes: &[u8]) -> Result<(), ClientError> {
    write_bytes_atomic_0600_inner(dest_path, bytes, true)
}

fn write_bytes_atomic_0600_inner(
    dest_path: &Path,
    bytes: &[u8],
    allow_overwrite: bool,
) -> Result<(), ClientError> {
    validate_vgdb_file_path(dest_path)?;
    ensure_vgdb_parent_dir(dest_path)?;
    let parent = parent_dir_of(dest_path)?;
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ClientError::InvalidInput("invalid target file name"))?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| ClientError::Io("rng failure"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

    let write_res = (|| -> Result<(), ClientError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|_| ClientError::Io("failed creating temp VGDB1 file"))?;
        f.write_all(bytes)
            .map_err(|_| ClientError::Io("failed writing temp VGDB1 file"))?;
        f.sync_all()
            .map_err(|_| ClientError::Io("failed syncing temp VGDB1 file"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = ensure_no_symlinks_on_vgdb_path(dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if allow_overwrite {
        if std::fs::rename(&tmp_path, dest_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io("failed renaming temp VGDB1 file"));
        }
    } else {
        match std::fs::hard_link(&tmp_path, dest_path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ClientError::InvalidInput(
                    "backup destination already exists",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                match std::fs::symlink_metadata(dest_path) {
                    Ok(_) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(ClientError::InvalidInput(
                            "backup destination already exists",
                        ));
                    }
                    Err(me) if me.kind() == std::io::ErrorKind::NotFound => {
                        if std::fs::rename(&tmp_path, dest_path).is_err() {
                            let _ = std::fs::remove_file(&tmp_path);
                            return Err(ClientError::Io("failed renaming temp VGDB1 file"));
                        }
                    }
                    Err(_) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(ClientError::Io("failed checking backup destination"));
                    }
                }
            }
            Err(_) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ClientError::Io("failed linking temp VGDB1 file"));
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| ClientError::Io("failed enforcing 0600 on VGDB1 file"))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

/// Remove stale `-wal` and `-shm` SQLite sidecars next to `db_path` (if present and non-symlink)
/// and `sync_all()` the parent directory.
pub(crate) fn remove_sqlite_wal_shm_sidecars(db_path: &Path) {
    let os_bytes = db_path.as_os_str().as_encoded_bytes();
    if let Ok(base) = std::str::from_utf8(os_bytes) {
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{base}{suffix}"));
            if let Ok(meta) = std::fs::symlink_metadata(&sidecar)
                && meta.file_type().is_file()
            {
                let _ = std::fs::remove_file(&sidecar);
            }
        }
    }
    if let Ok(parent) = parent_dir_of(db_path)
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

/// Seal and atomically write a standalone `VGDB1` container (used for `backup_to` and
/// `seal_plaintext_vgdb`) under an exclusive sidecar lock on `dest_path`.
///
/// # Errors
/// Returns [`ClientError`] on lock, path, sealing, or I/O failure.
pub fn write_sealed_vgdb1_locked(
    dest_path: &Path,
    params: &Vgdb1SealParams,
    local_mk: &KeyBytes,
    sqlite_bytes: &[u8],
    cleanup_wal_shm: bool,
    allow_overwrite: bool,
) -> Result<(), ClientError> {
    validate_vgdb_file_path(dest_path)?;
    ensure_vgdb_parent_dir(dest_path)?;
    let lock_path = sidecar_lock_path(dest_path)?;
    let lock_file = open_sidecar_lockfile(&lock_path)?;
    lock_file
        .lock()
        .map_err(|_| ClientError::Io("failed acquiring exclusive sidecar lock"))?;

    if !allow_overwrite {
        match std::fs::symlink_metadata(dest_path) {
            Ok(_) => {
                return Err(ClientError::InvalidInput(
                    "backup destination already exists",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(ClientError::Io("failed checking backup destination"));
            }
        }
    }

    let sealed = Zeroizing::new(seal_vgdb1_container(params, local_mk, sqlite_bytes)?);
    write_bytes_atomic_0600_inner(dest_path, &sealed, allow_overwrite)?;
    if cleanup_wal_shm {
        remove_sqlite_wal_shm_sidecars(dest_path);
    }
    drop(lock_file);
    Ok(())
}
