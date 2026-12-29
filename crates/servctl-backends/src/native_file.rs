//! Shared secure native-file handling for mutation backends.
//!
//! All servctl mutation backends edit native configuration files with the same
//! safety rules: absolute paths without traversal, regular root-owned files
//! only, no symlink following, bounded reads, compare-before-write, atomic
//! temporary-file publication with fsync, and SHA-256 state fingerprints.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

use servctl_core::{ErrorCode, OperationId, RecoveryResource, ServctlError, StateFingerprint};
use sha2::{Digest, Sha256};

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn fingerprint(resource: &str, bytes: &[u8]) -> StateFingerprint {
    StateFingerprint {
        resource_key: resource.to_string(),
        digest: digest(bytes),
    }
}

pub(crate) fn fingerprints_match(
    current: &[StateFingerprint],
    expected: &[StateFingerprint],
) -> bool {
    fn map(fingerprints: &[StateFingerprint]) -> std::collections::BTreeMap<String, String> {
        fingerprints
            .iter()
            .map(|fingerprint| (fingerprint.resource_key.clone(), fingerprint.digest.clone()))
            .collect()
    }
    current.len() == expected.len() && map(current) == map(expected)
}

pub(crate) fn fingerprint_digest(
    fingerprints: &[StateFingerprint],
    resource: &str,
) -> Result<String, ServctlError> {
    fingerprints
        .iter()
        .find(|fingerprint| fingerprint.resource_key == resource)
        .map(|fingerprint| fingerprint.digest.clone())
        .ok_or_else(|| ServctlError::invalid_input("state fingerprint is missing"))
}

pub(crate) fn recovery_resource(resource: &str, path: &Path, bytes: &[u8]) -> RecoveryResource {
    RecoveryResource {
        resource_key: resource.to_string(),
        native_reference: path.to_string_lossy().into_owned(),
        content_digest: digest(bytes),
    }
}

pub(crate) fn validate_absolute_path(path: &Path) -> Result<(), ServctlError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "native path must be absolute without traversal: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn fsync_directory(path: &Path) -> Result<(), ServctlError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to open native directory for fsync: {error}"),
        )
    })?;
    file.sync_all().map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to fsync native directory: {error}"),
        )
    })
}

pub(crate) fn check_native_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    require_root: bool,
) -> Result<(), ServctlError> {
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native path is not a regular file: {}", path.display()),
        ));
    }
    if require_root && metadata.uid() != 0 {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native file is not root-owned: {}", path.display()),
        ));
    }
    Ok(())
}

/// Read a native file with symlink-safe opens, metadata checks, and a bounded
/// size. `max_bytes` bounds each backend's accepted native file size.
pub(crate) fn read_native_file(
    path: &Path,
    require_root: bool,
    max_bytes: u64,
) -> Result<Vec<u8>, ServctlError> {
    validate_absolute_path(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("unable to inspect native file {}: {error}", path.display()),
        )
    })?;
    check_native_metadata(path, &metadata, require_root)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("unable to open native file {}: {error}", path.display()),
        )
    })?;
    let opened = file.metadata().map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "unable to inspect opened native file {}: {error}",
                path.display()
            ),
        )
    })?;
    check_native_metadata(path, &opened, require_root)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("unable to read native file {}: {error}", path.display()),
            )
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native file is too large: {}", path.display()),
        ));
    }
    Ok(bytes)
}

/// Read a text file below a trusted root for a read-only backend.
///
/// Unlike mutation reads, this helper deliberately resolves approved symlinks
/// (for example `/etc/resolv.conf` and `/etc/os-release`) before opening the
/// final regular file. The canonical target must remain below `root`, and the
/// final open still uses `O_NOFOLLOW` with metadata rechecks and a byte bound.
/// Root ownership is not required: procfs and some read-only fixtures are not
/// root-owned even though they are safe discovery inputs.
pub(crate) fn read_text_file_at(
    root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<String, ServctlError> {
    let canonical_root = fs::canonicalize(root).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!(
                "unable to resolve native read root {}: {error}",
                root.display()
            ),
        )
    })?;
    let canonical_path = fs::canonicalize(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "unable to resolve native read path {}: {error}",
                path.display()
            ),
        )
    })?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native read path escapes its root: {}", path.display()),
        ));
    }
    let bytes = read_native_file(&canonical_path, false, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native read path is not UTF-8 text: {}", path.display()),
        )
    })
}

pub(crate) fn read_text_file_below(
    root: &Path,
    relative: &str,
    max_bytes: u64,
) -> Result<String, ServctlError> {
    read_text_file_at(root, &root.join(relative), max_bytes)
}

/// Enumerate a directory below the same canonical-root boundary used for
/// read-only files. The returned iterator refers to the resolved directory,
/// so callers cannot accidentally enumerate through a symlink escape.
pub(crate) fn read_dir_below(root: &Path, relative: &str) -> Result<fs::ReadDir, ServctlError> {
    let canonical_root = fs::canonicalize(root).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!(
                "unable to resolve native read root {}: {error}",
                root.display()
            ),
        )
    })?;
    let path = root.join(relative);
    let canonical_path = fs::canonicalize(&path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "unable to resolve native read directory {}: {error}",
                path.display()
            ),
        )
    })?;
    if !canonical_path.starts_with(&canonical_root) || !canonical_path.is_dir() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native read directory is invalid: {}", path.display()),
        ));
    }
    fs::read_dir(canonical_path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!(
                "unable to enumerate native read directory {}: {error}",
                path.display()
            ),
        )
    })
}

/// Atomically replace a native file after verifying its expected current
/// bytes. The replacement is written to a same-directory temporary file,
/// fsynced, re-checked against concurrent edits, renamed into place, and the
/// parent directory is fsynced. Failed attempts remove the temporary file.
pub(crate) fn write_native_file(
    path: &Path,
    expected: &[u8],
    replacement: &[u8],
    require_root: bool,
    max_bytes: u64,
) -> Result<(), ServctlError> {
    if read_native_file(path, require_root, max_bytes)? != expected {
        return Err(ServctlError::new(
            ErrorCode::StalePlan,
            format!("native file changed before update: {}", path.display()),
        ));
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "unable to inspect update target {}: {error}",
                path.display()
            ),
        )
    })?;
    check_native_metadata(path, &metadata, require_root)?;
    let mode = metadata.permissions().mode() & 0o777;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "native path has no valid file name",
            )
        })?;
    let temporary =
        path.with_file_name(format!(".{file_name}.{}.tmp", OperationId::new().as_str()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut file = options.open(&temporary).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to create native update temporary file: {error}"),
            )
        })?;
        // OpenOptions::mode is filtered through the process umask. Apply the
        // original mode explicitly so an update cannot silently change the
        // target's permission bits (for example 0644 becoming 0600).
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to preserve native update permissions: {error}"),
                )
            })?;
        file.write_all(replacement).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to write native update temporary file: {error}"),
            )
        })?;
        file.sync_all().map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to fsync native update temporary file: {error}"),
            )
        })?;
        if read_native_file(path, require_root, max_bytes)? != expected {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "native file changed while preparing update",
            ));
        }
        fs::rename(&temporary, path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to publish native update: {error}"),
            )
        })?;
        let parent = path.parent().ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "native path has no parent directory",
            )
        })?;
        fsync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "servctl-native-file-test-{}",
            OperationId::new().as_str()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn read_only_helper_allows_approved_symlinks_and_bounds_reads() {
        let root = test_dir();
        fs::create_dir(root.join("etc")).unwrap();
        fs::write(root.join("target.conf"), b"nameserver 192.0.2.1\n").unwrap();
        std::os::unix::fs::symlink("../target.conf", root.join("etc/resolv.conf")).unwrap();
        let text = read_text_file_below(&root, "etc/resolv.conf", 1024).unwrap();
        assert_eq!(text, "nameserver 192.0.2.1\n");
        assert!(read_text_file_below(&root, "etc/resolv.conf", 4).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn read_only_helper_rejects_symlink_escape() {
        let root = test_dir();
        let outside = test_dir();
        fs::write(outside.join("secret"), b"do-not-read").unwrap();
        fs::create_dir(root.join("etc")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("etc/resolv.conf")).unwrap();
        assert!(read_text_file_below(&root, "etc/resolv.conf", 1024).is_err());
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(outside);
    }

    #[test]
    fn native_update_preserves_mode_under_restrictive_umask() {
        const CHILD_ENV: &str = "SERVCTL_NATIVE_FILE_UMASK_CHILD";
        const TEST_NAME: &str =
            "native_file::tests::native_update_preserves_mode_under_restrictive_umask";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(TEST_NAME)
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "umask child failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        // The child runs only this exact test, so changing its process umask
        // cannot race with other tests in the parent test process.
        let previous = unsafe { libc::umask(0o077) };
        let root = test_dir();
        let path = root.join("native.conf");
        fs::write(&path, b"before").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let result = write_native_file(&path, b"before", b"after", false, 1024);
        let mode = fs::metadata(&path)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or(0);
        unsafe {
            libc::umask(previous);
        }
        result.unwrap();
        assert_eq!(mode, 0o644);
        assert_eq!(fs::read(&path).unwrap(), b"after");
        let _ = fs::remove_dir_all(root);
    }
}
