//! Bounded, non-symlink regular-file and path-existence guards.

use std::fs::OpenOptions;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::CliError;

/// Verify that `path` (if not `:memory:`) already exists as a regular non-symlink file.
///
/// Prevents local read/unlock/backup/sync commands from silently creating an empty SQLite file
/// when the caller mistypes `--local-db` / `--db`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if the file does not exist or is a symlink/directory.
pub fn ensure_existing_local_db_file(path: &Path) -> Result<(), CliError> {
    if path == Path::new(":memory:") {
        return Ok(());
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::InvalidArgs(format!(
                "local database does not exist: {} (run 'vaelguard local init' first)",
                path.display()
            )));
        }
        Err(err) => {
            return Err(CliError::Io(format!(
                "failed inspecting local database {}: {}",
                path.display(),
                err.kind()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::InvalidArgs(format!(
            "local database path must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn check_no_symlinks_on_ancestors(path: &Path) -> Result<(), CliError> {
    let mut cur = path.parent();
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        let meta = std::fs::symlink_metadata(p).map_err(|err| {
            CliError::Io(format!("failed inspecting {}: {}", p.display(), err.kind()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CliError::InvalidArgs(format!(
                "refusing symlink ancestor in path {}",
                path.display()
            )));
        }
        cur = p.parent();
    }
    Ok(())
}

/// Verify that `path` exists as a regular non-symlink file (with no symlinked ancestors)
/// and does not exceed `max_bytes`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] or [`CliError::Io`] on missing, symlink, non-regular,
/// or oversized files.
pub fn ensure_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<(), CliError> {
    check_no_symlinks_on_ancestors(path)?;
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CliError::InvalidArgs(format!("{label} does not exist: {}", path.display()))
        } else {
            CliError::Io(format!(
                "failed inspecting {label} {}: {}",
                path.display(),
                err.kind()
            ))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::InvalidArgs(format!(
            "{label} must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(CliError::InvalidArgs(format!(
            "{label} exceeds {max_bytes} byte limit"
        )));
    }
    Ok(())
}

/// Read up to `max_bytes` from `reader` using fixed-size zeroizing chunks (no growing heap
/// reallocations that could leave secret residue behind in freed slabs), then assemble once into
/// an exact-sized [`Zeroizing<Vec<u8>>`].
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] if `max_bytes` is exceeded, or [`CliError::Io`] on read failure.
pub fn read_bounded_reader<R: std::io::Read>(
    reader: &mut R,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    const CHUNK_CAP: usize = 8192;
    let mut chunks: Vec<(Zeroizing<Box<[u8]>>, usize)> = Vec::new();
    let mut total_len: usize = 0;

    loop {
        let mut buf = Zeroizing::new(vec![0u8; CHUNK_CAP].into_boxed_slice());
        let mut used = 0usize;
        while used < CHUNK_CAP {
            let n = reader
                .read(&mut buf[used..])
                .map_err(|err| CliError::Io(format!("failed reading {label}: {}", err.kind())))?;
            if n == 0 {
                break;
            }
            used += n;
            total_len = total_len
                .checked_add(n)
                .filter(|&len| len <= max_bytes)
                .ok_or_else(|| {
                    CliError::InvalidArgs(format!("{label} exceeds {max_bytes} byte limit"))
                })?;
        }
        if used > 0 {
            chunks.push((buf, used));
        }
        if used < CHUNK_CAP {
            break;
        }
    }

    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    for (buf, used) in chunks {
        out.extend_from_slice(&buf[..used]);
    }
    Ok(out)
}

/// Read a regular non-symlink file up to `max_bytes` into a pre-sized [`Zeroizing<Vec<u8>>`].
///
/// Matches `crates/seal/src/unlock.rs` defenses: checks `symlink_metadata`, forbids symlinks,
/// opens with `O_NOFOLLOW | O_NONBLOCK` on Unix, verifies `fd.metadata().is_file()` and
/// matching `(dev, ino)` to prevent TOCTOU swaps, and bounds reads to `max_bytes`.
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] or [`CliError::Io`] on symlink, non-regular file, FIFO,
/// size limit exceeded, or read failure.
pub fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    check_no_symlinks_on_ancestors(path)?;
    let sym_meta = std::fs::symlink_metadata(path).map_err(|err| {
        CliError::Io(format!(
            "failed reading {label} {}: {}",
            path.display(),
            err.kind()
        ))
    })?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(CliError::InvalidArgs(format!(
            "{label} must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    let declared_len = usize::try_from(sym_meta.len())
        .map_err(|_| CliError::InvalidArgs(format!("{label} exceeds {max_bytes} byte limit")))?;
    if declared_len > max_bytes {
        return Err(CliError::InvalidArgs(format!(
            "{label} exceeds {max_bytes} byte limit"
        )));
    }

    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(path).map_err(|err| {
            CliError::Io(format!(
                "failed opening {label} {}: {}",
                path.display(),
                err.kind()
            ))
        })?
    };

    let fd_meta = file.metadata().map_err(|err| {
        CliError::Io(format!(
            "failed inspecting {label} {}: {}",
            path.display(),
            err.kind()
        ))
    })?;
    if !fd_meta.is_file() {
        return Err(CliError::InvalidArgs(format!(
            "{label} must be a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if sym_meta.dev() != fd_meta.dev() || sym_meta.ino() != fd_meta.ino() {
            return Err(CliError::InvalidArgs(format!(
                "{label} changed concurrently during open: {}",
                path.display()
            )));
        }
    }

    let _ = declared_len;
    let mut file = file;
    read_bounded_reader(&mut file, max_bytes, label)
}

/// Atomically write `bytes` to `path` with `0600` permissions (refusing symlink ancestors/targets).
///
/// # Errors
/// Returns [`CliError::InvalidArgs`] or [`CliError::Io`] on symlink, missing parent, or write failure.
pub fn write_regular_file_0600(path: &Path, bytes: &[u8], label: &str) -> Result<(), CliError> {
    use std::io::Write as _;

    check_no_symlinks_on_ancestors(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(CliError::InvalidArgs(format!(
            "{label} parent directory does not exist: {}",
            parent.display()
        )));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CliError::InvalidArgs(format!(
            "{label} destination must not be a symlink or directory: {}",
            path.display()
        )));
    }

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| CliError::Io("rng failure".to_owned()))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::InvalidArgs(format!("invalid {label} file name")))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

    let write_res = (|| -> Result<(), CliError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(0);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|err| CliError::Io(format!("failed creating temp {label}: {}", err.kind())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|err| {
                    CliError::Io(format!("failed setting 0600 on {label}: {}", err.kind()))
                })?;
        }
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|err| CliError::Io(format!("failed writing {label}: {}", err.kind())))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!(
            "failed renaming {label}: {}",
            err.kind()
        )));
    }
    Ok(())
}

/// Create a new private file, never replacing an existing file or following symlinks.
///
/// # Errors
/// Rejects existing destinations, symlink ancestors, and I/O failures.
#[cfg(any(unix, windows))]
pub fn write_new_file_0600(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write as _;
    check_no_symlinks_on_ancestors(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(0);
    }
    let mut file = options.open(path).map_err(|e| {
        CliError::Io(format!(
            "cannot create output ({}); choose a new path",
            e.kind()
        ))
    })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        return Err(CliError::Io(format!(
            "cannot write output: {}; a partial private file may remain",
            e.kind()
        )));
    }
    Ok(())
}

/// Fail closed where private file creation has no implemented platform guarantee.
///
/// # Errors
/// Always returns an unsupported-platform error.
#[cfg(not(any(unix, windows)))]
pub fn write_new_file_0600(_path: &Path, _bytes: &[u8]) -> Result<(), CliError> {
    Err(CliError::Io(
        "private file creation is not supported on this platform".into(),
    ))
}
