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
