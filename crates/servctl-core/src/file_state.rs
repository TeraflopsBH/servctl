use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::state::{
    AuditEvent, NativeStatus, OperationRecord, OperationReport, OperationStore, RecoveryMaterial,
    RecoveryResource, StepEvent,
};
use crate::{
    ErrorCode, ErrorRecord, OperationId, OperationOutcome, OperationPlan, OperationState,
    ServctlError, can_transition, is_sha256, legal_transitions, redact_sensitive_values,
};

pub const FILE_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_STATE_FILE_SIZE: u64 = 16 * 1024 * 1024;
const MAX_RECOVERY_FILE_SIZE: u64 = 16 * 1024 * 1024;
const STICKY_LOCK_PARENT: &str = "/run/lock";

// Debian's standard /run/lock is root-owned and sticky (1777). It is safe
// only as an ancestor of servctl's own root-owned 0700 directory; never
// exempt servctl's runtime directory or any other writable ancestor.
fn is_sticky_root_owned_lock_parent(path: &Path, uid: u32, mode: u32) -> bool {
    path == Path::new(STICKY_LOCK_PARENT) && uid == 0 && mode & 0o1000 != 0
}

#[derive(Debug, Clone)]
pub struct FileStatePaths {
    pub operations_root: PathBuf,
    pub quarantine_root: PathBuf,
    pub audit_path: PathBuf,
    pub lock_path: PathBuf,
    require_root: bool,
}

impl Default for FileStatePaths {
    fn default() -> Self {
        Self {
            operations_root: PathBuf::from("/var/lib/servctl/operations"),
            quarantine_root: PathBuf::from("/var/lib/servctl/state/quarantine"),
            audit_path: PathBuf::from("/var/log/servctl/audit.log"),
            lock_path: PathBuf::from("/run/lock/servctl/mutation.lock"),
            require_root: true,
        }
    }
}

impl FileStatePaths {
    pub fn new(
        operations_root: impl Into<PathBuf>,
        quarantine_root: impl Into<PathBuf>,
        audit_path: impl Into<PathBuf>,
        lock_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            operations_root: operations_root.into(),
            quarantine_root: quarantine_root.into(),
            audit_path: audit_path.into(),
            lock_path: lock_path.into(),
            require_root: true,
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn for_testing(root: &Path) -> Self {
        Self {
            operations_root: root.join("operations"),
            quarantine_root: root.join("quarantine"),
            audit_path: root.join("audit.log"),
            lock_path: root.join("mutation.lock"),
            require_root: false,
        }
    }
}

pub struct FileOperationStore {
    paths: FileStatePaths,
    lock_file: Option<File>,
}

impl FileOperationStore {
    pub fn new(paths: FileStatePaths) -> Self {
        Self {
            paths,
            lock_file: None,
        }
    }

    pub fn paths(&self) -> &FileStatePaths {
        &self.paths
    }

    fn validate_paths(&self) -> Result<(), ServctlError> {
        for path in [
            &self.paths.operations_root,
            &self.paths.quarantine_root,
            &self.paths.audit_path,
            &self.paths.lock_path,
        ] {
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
            {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "state paths must be absolute and contain no traversal components",
                ));
            }
        }
        Ok(())
    }

    fn operation_dir(&self, operation_id: &OperationId) -> PathBuf {
        self.paths.operations_root.join(operation_id.as_str())
    }

    fn intent_path(&self, operation_id: &OperationId) -> PathBuf {
        self.operation_dir(operation_id).join("intent.json")
    }

    fn journal_path(&self, operation_id: &OperationId) -> PathBuf {
        self.operation_dir(operation_id).join("journal.json")
    }

    fn steps_path(&self, operation_id: &OperationId) -> PathBuf {
        self.operation_dir(operation_id).join("steps.jsonl")
    }

    fn recovery_dir(&self, operation_id: &OperationId) -> PathBuf {
        self.operation_dir(operation_id).join("recovery")
    }

    fn ensure_directory(&self, path: &Path) -> Result<(), ServctlError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && parent != path {
                self.ensure_directory(parent)?;
            }
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) => self.check_directory(path, &metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder
                    .create(path)
                    .map_err(|error| state_io("unable to create secure state directory", error))?;
                let metadata = fs::symlink_metadata(path)
                    .map_err(|error| state_io("unable to inspect new state directory", error))?;
                self.check_directory(path, &metadata)
            }
            Err(error) => Err(state_io("unable to inspect state directory", error)),
        }
    }

    fn check_directory(&self, path: &Path, metadata: &fs::Metadata) -> Result<(), ServctlError> {
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("state path is not a real directory: {}", path.display()),
            ));
        }
        if self.paths.require_root && metadata.uid() != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("state directory is not root-owned: {}", path.display()),
            ));
        }
        let mode = metadata.permissions().mode();
        let sticky_lock_parent = is_sticky_root_owned_lock_parent(path, metadata.uid(), mode);
        if self.paths.require_root && mode & 0o022 != 0 && !sticky_lock_parent {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "state directory is group/other writable: {}",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    fn check_private_file(&self, path: &Path, metadata: &fs::Metadata) -> Result<(), ServctlError> {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("state path is not a regular file: {}", path.display()),
            ));
        }
        if self.paths.require_root && metadata.uid() != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("state file is not root-owned: {}", path.display()),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("state file has unsafe permissions: {}", path.display()),
            ));
        }
        Ok(())
    }

    fn check_source_file(&self, path: &Path, metadata: &fs::Metadata) -> Result<(), ServctlError> {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("recovery source is not a regular file: {}", path.display()),
            ));
        }
        if self.paths.require_root && metadata.uid() != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("recovery source is not root-owned: {}", path.display()),
            ));
        }
        Ok(())
    }

    fn open_read_state(&self, path: &Path) -> Result<File, ServctlError> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|error| state_io("unable to inspect state file", error))?;
        self.check_private_file(path, &metadata)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| state_io("unable to open state file", error))?;
        let opened = file
            .metadata()
            .map_err(|error| state_io("unable to inspect opened state file", error))?;
        self.check_private_file(path, &opened)?;
        Ok(file)
    }

    fn open_append_state(&self, path: &Path) -> Result<File, ServctlError> {
        if let Some(parent) = path.parent() {
            self.ensure_directory(parent)?;
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) => self.check_private_file(path, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(state_io("unable to inspect append file", error)),
        }
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| state_io("unable to open append file", error))?;
        let opened = file
            .metadata()
            .map_err(|error| state_io("unable to inspect opened append file", error))?;
        self.check_private_file(path, &opened)?;
        Ok(file)
    }

    fn create_new_state(&self, path: &Path) -> Result<File, ServctlError> {
        if let Some(parent) = path.parent() {
            self.ensure_directory(parent)?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| state_io("unable to create state file", error))?;
        let opened = file
            .metadata()
            .map_err(|error| state_io("unable to inspect new state file", error))?;
        self.check_private_file(path, &opened)?;
        Ok(file)
    }

    fn open_lock_file(&self) -> Result<File, ServctlError> {
        if let Some(parent) = self.paths.lock_path.parent() {
            self.ensure_directory(parent)?;
        }
        match fs::symlink_metadata(&self.paths.lock_path) {
            Ok(metadata) => self.check_private_file(&self.paths.lock_path, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(state_io("unable to inspect lock file", error)),
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.paths.lock_path)
            .map_err(|error| state_io("unable to open mutation lock", error))?;
        let opened = file
            .metadata()
            .map_err(|error| state_io("unable to inspect opened mutation lock", error))?;
        self.check_private_file(&self.paths.lock_path, &opened)?;
        Ok(file)
    }

    fn read_recovery_source(&self, resource: &RecoveryResource) -> Result<Vec<u8>, ServctlError> {
        let path = Path::new(&resource.native_reference);
        if !path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            return Err(ServctlError::invalid_input(
                "recovery source must be an absolute path without traversal",
            ));
        }
        // Recovery sources are read-only inputs. Never create their parent
        // directories while attempting to read them.
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && resource.content_digest == sha256_hex(&[]) =>
            {
                // A plan may bind an absent native file as its previous
                // state (for example a newly created configuration file):
                // the approved precondition digest is then the digest of
                // empty content, and the recovery material is empty. Any
                // other missing source remains a hard error.
                return Ok(Vec::new());
            }
            Err(error) => return Err(state_io("unable to inspect recovery source", error)),
        };
        self.check_source_file(path, &metadata)?;
        if metadata.len() > MAX_RECOVERY_FILE_SIZE {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery source exceeds the safe size limit",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| state_io("unable to open recovery source", error))?;
        let opened = file
            .metadata()
            .map_err(|error| state_io("unable to inspect opened recovery source", error))?;
        self.check_source_file(path, &opened)?;
        let mut bytes = Vec::new();
        file.take(MAX_RECOVERY_FILE_SIZE + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| state_io("unable to read recovery source", error))?;
        if bytes.len() as u64 > MAX_RECOVERY_FILE_SIZE {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery source exceeds the safe size limit",
            ));
        }
        Ok(bytes)
    }

    fn read_json<T: DeserializeOwned>(&self, path: &Path) -> Result<T, ServctlError> {
        let file = self.open_read_state(path)?;
        let length = file
            .metadata()
            .map_err(|error| state_io("unable to inspect state file length", error))?
            .len();
        if length > MAX_STATE_FILE_SIZE {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state file exceeds the safe size limit",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_STATE_FILE_SIZE + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| state_io("unable to read state file", error))?;
        if bytes.len() as u64 > MAX_STATE_FILE_SIZE {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state file exceeds the safe size limit",
            ));
        }
        serde_json::from_slice(&bytes).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "corrupt state JSON in {} at line {} column {}",
                    path.display(),
                    error.line(),
                    error.column()
                ),
            )
        })
    }

    fn read_json_if_exists<T: DeserializeOwned>(
        &self,
        path: &Path,
    ) -> Result<Option<T>, ServctlError> {
        match fs::symlink_metadata(path) {
            Ok(_) => self.read_json(path).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(state_io("unable to inspect optional state file", error)),
        }
    }

    fn write_temp(&self, path: &Path, bytes: &[u8]) -> Result<PathBuf, ServctlError> {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                ServctlError::new(ErrorCode::StateCorrupt, "state path has no valid file name")
            })?;
        let temporary = path.with_file_name(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = self.create_new_state(&temporary)?;
            file.write_all(bytes)
                .map_err(|error| state_io("unable to write temporary state", error))?;
            file.sync_all()
                .map_err(|error| state_io("unable to fsync temporary state", error))?;
            Ok(temporary.clone())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn write_new_bytes(&self, path: &Path, bytes: &[u8]) -> Result<(), ServctlError> {
        let temporary = self.write_temp(path, bytes)?;
        if let Err(error) = fs::hard_link(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(state_io("unable to publish new state file", error));
        }
        fs::remove_file(&temporary)
            .map_err(|error| state_io("unable to remove temporary state", error))?;
        if let Some(parent) = path.parent() {
            self.fsync_directory(parent)?;
        }
        Ok(())
    }

    /// Retry-safe publication for an upgrade of an existing planned operation.
    /// If a previous attempt already published identical bytes, verify them
    /// through the same private-file checks and continue; never overwrite or
    /// trust a differing file.
    fn write_or_verify_bytes(&self, path: &Path, bytes: &[u8]) -> Result<(), ServctlError> {
        match self.write_new_bytes(path, bytes) {
            Ok(()) => Ok(()),
            Err(publish_error) => {
                let mut file = match self.open_read_state(path) {
                    Ok(file) => file,
                    Err(_) => return Err(publish_error),
                };
                let mut existing = Vec::new();
                file.read_to_end(&mut existing)
                    .map_err(|error| state_io("unable to verify published state", error))?;
                if existing == bytes {
                    Ok(())
                } else {
                    Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        format!(
                            "published state differs from approved material: {}",
                            path.display()
                        ),
                    ))
                }
            }
        }
    }

    fn write_json_new<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ServctlError> {
        let bytes = serde_json::to_vec(value).map_err(|error| {
            ServctlError::internal(format!("unable to serialize state JSON: {error}"))
        })?;
        self.write_new_bytes(path, &bytes)
    }

    fn write_json_atomic<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ServctlError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => self.check_private_file(path, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(state_io("unable to inspect atomic target", error)),
        }
        let bytes = serde_json::to_vec(value).map_err(|error| {
            ServctlError::internal(format!("unable to serialize state JSON: {error}"))
        })?;
        let temporary = self.write_temp(path, &bytes)?;
        if let Err(error) = fs::rename(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(state_io("unable to atomically replace state file", error));
        }
        if let Some(parent) = path.parent() {
            self.fsync_directory(parent)?;
        }
        Ok(())
    }

    fn fsync_directory(&self, path: &Path) -> Result<(), ServctlError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| state_io("unable to open state directory for fsync", error))?;
        file.sync_all()
            .map_err(|error| state_io("unable to fsync state directory", error))
    }

    fn append_jsonl<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ServctlError> {
        let mut bytes = serde_json::to_vec(value).map_err(|error| {
            ServctlError::internal(format!("unable to serialize JSONL record: {error}"))
        })?;
        bytes.push(b'\n');
        let mut file = self.open_append_state(path)?;
        file.write_all(&bytes)
            .map_err(|error| state_io("unable to append JSONL record", error))?;
        file.sync_all()
            .map_err(|error| state_io("unable to fsync JSONL record", error))
    }

    fn read_journal(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<JournalFile>, ServctlError> {
        let journal = self.read_json_if_exists(&self.journal_path(operation_id))?;
        if let Some(journal) = &journal {
            self.validate_journal(journal, operation_id)?;
        }
        Ok(journal)
    }

    fn validate_journal(
        &self,
        journal: &JournalFile,
        operation_id: &OperationId,
    ) -> Result<(), ServctlError> {
        if journal.schema_version != FILE_STATE_SCHEMA_VERSION
            || journal.operation_id != *operation_id
            || !is_sha256(&journal.plan_digest)
            || journal.phase.outcome().is_some() != journal.outcome.is_some()
            || journal
                .phase
                .outcome()
                .is_some_and(|outcome| Some(outcome) != journal.outcome)
        {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "journal schema, identity, digest, or outcome is inconsistent",
            ));
        }
        Ok(())
    }

    fn transition_journal(
        &self,
        path: &Path,
        mut journal: JournalFile,
        target: OperationState,
        allow_post_intent: bool,
    ) -> Result<JournalFile, ServctlError> {
        let from = journal.phase;
        let transitions = transition_path(from, target, allow_post_intent).ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "illegal journal transition from {} to {}",
                    from.as_str(),
                    target.as_str()
                ),
            )
        })?;
        if transitions.is_empty() {
            self.write_json_atomic(path, &journal)?;
        } else {
            for next in transitions {
                journal.phase = next;
                journal.outcome = next.outcome();
                journal.updated_at_unix = now_unix();
                self.write_json_atomic(path, &journal)?;
            }
        }
        Ok(journal)
    }

    fn record_from_journal(journal: &JournalFile) -> OperationRecord {
        OperationRecord {
            operation_id: journal.operation_id.clone(),
            plan_digest: journal.plan_digest.clone(),
            phase: journal.phase,
            outcome: journal.outcome,
            original_error: journal.original_error.clone(),
            recovery_error: journal.recovery_error.clone(),
            quarantined: journal.quarantined,
            recovery_of: journal.recovery_of.clone(),
        }
    }

    fn operation_ids(&self) -> Result<Vec<OperationId>, ServctlError> {
        self.validate_paths()?;
        let metadata = match fs::symlink_metadata(&self.paths.operations_root) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(state_io("unable to inspect operations root", error)),
        };
        self.check_directory(&self.paths.operations_root, &metadata)?;
        let entries = fs::read_dir(&self.paths.operations_root)
            .map_err(|error| state_io("unable to read operations root", error))?;
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| state_io("unable to read operation entry", error))?;
            let file_type = entry
                .file_type()
                .map_err(|error| state_io("unable to inspect operation entry", error))?;
            if !file_type.is_dir() || file_type.is_symlink() {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "operations root contains a non-directory or symlink entry",
                ));
            }
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "operation directory name is not valid UTF-8",
                )
            })?;
            let id = OperationId::parse(name.to_string()).map_err(|_| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "operations root contains an invalid operation ID",
                )
            })?;
            ids.push(id);
        }
        ids.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(ids)
    }

    fn validate_recovery_material(
        &self,
        original_plan: &OperationPlan,
        recovery: &RecoveryMaterial,
    ) -> Result<(), ServctlError> {
        recovery.validate()?;
        if recovery.operation_id != original_plan.operation_id {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery manifest is bound to a different operation",
            ));
        }
        let expected: BTreeMap<_, _> = original_plan
            .preconditions
            .iter()
            .map(|fingerprint| {
                (
                    fingerprint.resource_key.as_str(),
                    fingerprint.digest.as_str(),
                )
            })
            .collect();
        let actual: BTreeMap<_, _> = recovery
            .resources
            .iter()
            .map(|resource| {
                (
                    resource.resource_key.as_str(),
                    resource.content_digest.as_str(),
                )
            })
            .collect();
        if expected != actual || recovery.resources.len() != original_plan.preconditions.len() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery manifest does not match the original plan resources",
            ));
        }
        for resource in &recovery.resources {
            let path = Path::new(&resource.native_reference);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
            {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "recovery manifest contains an unsafe native reference",
                ));
            }
        }
        Ok(())
    }
}

impl FileOperationStore {
    /// Return the journal for an existing matching planned operation, or
    /// refuse any other partial/duplicate durable state. Planned records are
    /// the only queued state that may be upgraded without reconciliation.
    fn planned_journal(&self, plan: &OperationPlan) -> Result<Option<JournalFile>, ServctlError> {
        let intent =
            self.read_json_if_exists::<OperationPlan>(&self.intent_path(&plan.operation_id))?;
        let journal = self.read_journal(&plan.operation_id)?;
        match (intent, journal) {
            (Some(intent), Some(journal))
                if journal.phase == OperationState::Planned
                    && intent.operation_id == plan.operation_id
                    && intent.plan_digest == plan.plan_digest =>
            {
                Ok(Some(journal))
            }
            (None, None) => Ok(None),
            _ => Err(ServctlError::new(
                ErrorCode::LockBusy,
                "operation ID already has durable state; reconciliation is required",
            )),
        }
    }

    /// Persist an immutable plan and a durable queued journal entry without
    /// capturing recovery material or starting native execution. The normal
    /// mutation engine upgrades this record immediately before apply.
    pub fn persist_planned(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
        self.validate_paths()?;
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if self.planned_journal(plan)?.is_some() {
            return Err(ServctlError::new(
                ErrorCode::LockBusy,
                "operation ID already has durable state; reconciliation is required",
            ));
        }
        let operation_dir = self.operation_dir(&plan.operation_id);
        let operation_dir_existed = operation_dir.exists();
        let result = (|| {
            self.ensure_directory(&operation_dir)?;
            if let Err(error) = self.write_json_new(&self.intent_path(&plan.operation_id), plan) {
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!("intent publication is uncertain; reconciliation is required: {error}"),
                ));
            }
            let journal = JournalFile::new(plan, OperationState::Planned);
            if let Err(error) =
                self.write_json_new(&self.journal_path(&plan.operation_id), &journal)
            {
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!("planned intent is durable but its journal is incomplete: {error}"),
                ));
            }
            Ok(())
        })();
        if result.is_err() && !operation_dir_existed {
            let _ = fs::remove_dir_all(&operation_dir);
        }
        result
    }

    fn finish_locked<T>(&mut self, result: Result<T, ServctlError>) -> Result<T, ServctlError> {
        let release = self.release_lock();
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("operation journal updated but mutation lock release failed: {error}"),
            )),
            (Ok(value), Ok(())) => Ok(value),
        }
    }

    /// Atomically persist a queued operation while holding the host mutation
    /// lock. Authorization and confirmation are checked by the caller before
    /// this low-level store operation.
    pub fn queue_planned(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
        self.acquire_lock()?;
        let result = self.persist_planned(plan);
        self.finish_locked(result)
    }

    /// Cancel only a durable queued operation. The lock is held across the
    /// phase check and journal update so execution cannot win the race.
    pub fn cancel_planned(
        &mut self,
        operation_id: &OperationId,
    ) -> Result<OperationReport, ServctlError> {
        self.acquire_lock()?;
        let result = (|| {
            let record = self
                .get(operation_id)?
                .ok_or_else(|| ServctlError::invalid_input("operation not found"))?;
            if record.phase != OperationState::Planned {
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    "only planned operations can be cancelled before apply",
                ));
            }
            let plan = self.intent(operation_id)?.ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "planned operation is missing durable intent",
                )
            })?;
            let error = ServctlError::new(ErrorCode::Cancelled, "cancelled before apply");
            self.finish(
                &plan,
                OperationOutcome::Cancelled,
                Some(error.record()),
                None,
            )?;
            let record = self
                .get(operation_id)?
                .ok_or_else(|| ServctlError::internal("cancelled operation disappeared"))?;
            Ok(OperationReport {
                operation_id: operation_id.clone(),
                outcome: record.outcome.unwrap_or(OperationOutcome::Unknown),
                original_error: record.original_error,
                recovery_error: record.recovery_error,
            })
        })();
        self.finish_locked(result)
    }
}

impl OperationStore for FileOperationStore {
    fn acquire_lock(&mut self) -> Result<(), ServctlError> {
        self.validate_paths()?;
        if self.lock_file.is_some() {
            return Err(ServctlError::new(
                ErrorCode::LockBusy,
                "mutation lock is already held",
            ));
        }
        let file = self.open_lock_file()?;
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(ServctlError::new(
                    ErrorCode::LockBusy,
                    "another servctl mutation holds the host lock",
                ));
            }
            return Err(state_io("unable to acquire mutation lock", error));
        }
        self.lock_file = Some(file);
        Ok(())
    }

    fn persist_intent(
        &mut self,
        plan: &OperationPlan,
        recovery: &RecoveryMaterial,
    ) -> Result<(), ServctlError> {
        self.validate_paths()?;
        plan.validate_mutation()?;
        plan.verify_digest()?;
        recovery.validate()?;
        if recovery.operation_id != plan.operation_id {
            return Err(ServctlError::invalid_input(
                "recovery material is bound to a different operation",
            ));
        }
        let planned = self.planned_journal(plan)?;
        let upgrading = planned.is_some();
        let operation_dir = self.operation_dir(&plan.operation_id);
        self.ensure_directory(&operation_dir)?;
        let recovery_dir = self.recovery_dir(&plan.operation_id);
        let material_dir = recovery_dir.join("material");
        self.ensure_directory(&material_dir)?;
        for (index, resource) in recovery.resources.iter().enumerate() {
            let bytes = self.read_recovery_source(resource)?;
            let actual_digest = sha256_hex(&bytes);
            if actual_digest != resource.content_digest {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "recovery source digest does not match the approved material",
                ));
            }
            let path = material_dir.join(format!("{index:04}.bin"));
            if upgrading {
                self.write_or_verify_bytes(&path, &bytes)?;
            } else {
                self.write_new_bytes(&path, &bytes)?;
            }
        }
        let manifest = serde_json::to_vec(recovery).map_err(|error| {
            ServctlError::internal(format!("unable to serialize recovery manifest: {error}"))
        })?;
        let manifest_path = recovery_dir.join("manifest.json");
        if upgrading {
            self.write_or_verify_bytes(&manifest_path, &manifest)?;
        } else {
            self.write_new_bytes(&manifest_path, &manifest)?;
        }
        if let Some(journal) = planned {
            self.transition_journal(
                &self.journal_path(&plan.operation_id),
                journal,
                OperationState::IntentPersisted,
                true,
            )?;
            return Ok(());
        }
        if let Err(error) = self.write_json_new(&self.intent_path(&plan.operation_id), plan) {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("intent publication is uncertain; reconciliation is required: {error}"),
            ));
        }
        let journal = JournalFile::new(plan, OperationState::IntentPersisted);
        if let Err(error) = self.write_json_new(&self.journal_path(&plan.operation_id), &journal) {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("intent is durable but its journal is incomplete: {error}"),
            ));
        }
        Ok(())
    }

    /// ADR-0013 runtime-state intent: immutable intent and journal without
    /// file recovery material. Previous-state evidence is journaled separately
    /// before the first native mutation.
    fn persist_runtime_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
        self.validate_paths()?;
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let planned = self.planned_journal(plan)?;
        let operation_dir = self.operation_dir(&plan.operation_id);
        self.ensure_directory(&operation_dir)?;
        if let Some(journal) = planned {
            self.transition_journal(
                &self.journal_path(&plan.operation_id),
                journal,
                OperationState::IntentPersisted,
                true,
            )?;
            return Ok(());
        }
        if let Err(error) = self.write_json_new(&self.intent_path(&plan.operation_id), plan) {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("intent publication is uncertain; reconciliation is required: {error}"),
            ));
        }
        let journal = JournalFile::new(plan, OperationState::IntentPersisted);
        if let Err(error) = self.write_json_new(&self.journal_path(&plan.operation_id), &journal) {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("intent is durable but its journal is incomplete: {error}"),
            ));
        }
        Ok(())
    }

    fn record_step(
        &mut self,
        operation_id: &OperationId,
        event: StepEvent,
        native_operation: &str,
        status: Option<NativeStatus>,
        error: Option<ErrorRecord>,
    ) -> Result<(), ServctlError> {
        self.validate_paths()?;
        if native_operation.trim().is_empty()
            || !native_operation.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
            })
        {
            return Err(ServctlError::invalid_input(
                "invalid native operation label",
            ));
        }
        let intent: OperationPlan = self
            .read_json_if_exists(&self.intent_path(operation_id))?
            .ok_or_else(|| {
                ServctlError::new(ErrorCode::StateCorrupt, "step requires a durable intent")
            })?;
        intent.verify_digest()?;
        if intent.operation_id != *operation_id {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "intent operation identity does not match the step",
            ));
        }
        let mut journal = self.read_journal(operation_id)?.ok_or_else(|| {
            ServctlError::new(ErrorCode::StateCorrupt, "step requires a durable journal")
        })?;
        if journal.phase.is_terminal() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "terminal operation cannot receive another step",
            ));
        }
        let next_phase = match (event, native_operation) {
            (StepEvent::StepStarted, "apply") => OperationState::Applying,
            (StepEvent::StepFinished, "apply") => OperationState::Verifying,
            (StepEvent::Recovery, "recover") => OperationState::Recovering,
            (StepEvent::Reconcile, _) => OperationState::Reconciling,
            _ => journal.phase,
        };
        if next_phase != journal.phase && !can_transition(journal.phase, next_phase) {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "step would create an illegal journal transition",
            ));
        }
        let record = StepRecord {
            schema_version: FILE_STATE_SCHEMA_VERSION,
            operation_id: operation_id.clone(),
            event,
            native_operation: native_operation.to_string(),
            status,
            error: error.map(|mut error| {
                error.message = redact_sensitive_values(&error.message);
                error
            }),
            evidence: None,
            recorded_at_unix: now_unix(),
        };
        self.append_jsonl(&self.steps_path(operation_id), &record)?;
        if next_phase != journal.phase {
            journal.phase = next_phase;
            journal.outcome = next_phase.outcome();
            journal.updated_at_unix = now_unix();
            self.write_json_atomic(&self.journal_path(operation_id), &journal)?;
        }
        Ok(())
    }

    /// ADR-0013: journal previous-state evidence captured immediately before a
    /// runtime-state mutation. Uses a verification step record so the normal
    /// phase-transition rules are preserved.
    fn record_state_evidence(
        &mut self,
        operation_id: &OperationId,
        evidence: &BTreeMap<String, String>,
    ) -> Result<(), ServctlError> {
        self.validate_paths()?;
        if evidence.is_empty()
            || evidence
                .keys()
                .any(|key| key.trim().is_empty() || key.contains(['\n', '\r']))
            || evidence.values().any(|value| value.is_empty())
        {
            return Err(ServctlError::invalid_input(
                "state evidence must have non-empty keys and values",
            ));
        }
        let intent: OperationPlan = self
            .read_json_if_exists(&self.intent_path(operation_id))?
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "evidence requires a durable intent",
                )
            })?;
        intent.verify_digest()?;
        if intent.operation_id != *operation_id {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "intent operation identity does not match the evidence",
            ));
        }
        let journal = self.read_journal(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "evidence requires a durable journal",
            )
        })?;
        if journal.phase.is_terminal() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "terminal operation cannot receive state evidence",
            ));
        }
        let record = StepRecord {
            schema_version: FILE_STATE_SCHEMA_VERSION,
            operation_id: operation_id.clone(),
            event: StepEvent::Verification,
            native_operation: "previous_state".to_string(),
            status: None,
            error: None,
            evidence: Some(evidence.clone()),
            recorded_at_unix: now_unix(),
        };
        self.append_jsonl(&self.steps_path(operation_id), &record)
    }

    /// ADR-0013: read back the latest journaled previous-state evidence for
    /// inverse recovery of a runtime-state operation.
    fn state_evidence(
        &mut self,
        operation_id: &OperationId,
    ) -> Result<Option<BTreeMap<String, String>>, ServctlError> {
        self.validate_paths()?;
        let path = self.steps_path(operation_id);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => self.check_private_file(&path, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(state_io("unable to inspect step journal", error)),
        }
        let content = fs::read_to_string(&path)
            .map_err(|error| state_io("unable to read step journal", error))?;
        let mut evidence = None;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let record: StepRecord = serde_json::from_str(line).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("invalid step record in journal: {error}"),
                )
            })?;
            if record.native_operation == "previous_state" {
                evidence = record.evidence;
            }
        }
        Ok(evidence)
    }

    fn record_audit(&mut self, event: AuditEvent) -> Result<(), ServctlError> {
        self.validate_paths()?;
        let event = AuditEvent {
            actor: redact_sensitive_values(&event.actor),
            operation_type: redact_sensitive_values(&event.operation_type),
            authorization: redact_sensitive_values(&event.authorization),
            error: event.error.map(|mut error| {
                error.message = redact_sensitive_values(&error.message);
                error
            }),
            ..event
        };
        let record = AuditRecord {
            schema_version: FILE_STATE_SCHEMA_VERSION,
            recorded_at_unix: now_unix(),
            event,
        };
        self.append_jsonl(&self.paths.audit_path, &record)
            .map_err(|error| ServctlError::new(ErrorCode::AuditUnavailable, error.message))
    }

    fn finish(
        &mut self,
        plan: &OperationPlan,
        outcome: OperationOutcome,
        original_error: Option<ErrorRecord>,
        recovery_error: Option<ErrorRecord>,
    ) -> Result<(), ServctlError> {
        self.validate_paths()?;
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let operation_id = &plan.operation_id;
        let path = self.journal_path(operation_id);
        let target = state_for_outcome(outcome);
        let has_intent = self.intent(operation_id)?.is_some();
        let existing = self.read_journal(operation_id)?;
        let mut journal = match existing {
            Some(journal) => {
                if phase_requires_intent(journal.phase) && !has_intent {
                    return Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "post-intent journal is missing durable intent",
                    ));
                }
                if !has_intent
                    && !matches!(
                        outcome,
                        OperationOutcome::Rejected
                            | OperationOutcome::Cancelled
                            | OperationOutcome::Failed
                            | OperationOutcome::RecoveryRequired
                            | OperationOutcome::Unknown
                    )
                {
                    return Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "clean outcomes require durable intent",
                    ));
                }
                if journal.phase.is_terminal() {
                    return Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "terminal operation history cannot be rewritten",
                    ));
                }
                journal
            }
            None => {
                if !matches!(
                    outcome,
                    OperationOutcome::Rejected
                        | OperationOutcome::Cancelled
                        | OperationOutcome::Failed
                ) {
                    return Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "post-intent outcome requires an existing journal",
                    ));
                }
                JournalFile::new(plan, target)
            }
        };
        journal.original_error = original_error.map(|mut error| {
            error.message = redact_sensitive_values(&error.message);
            error
        });
        journal.recovery_error = recovery_error.map(|mut error| {
            error.message = redact_sensitive_values(&error.message);
            error
        });
        journal.quarantined |= matches!(
            outcome,
            OperationOutcome::PartiallyApplied
                | OperationOutcome::RollbackFailed
                | OperationOutcome::RecoveryRequired
                | OperationOutcome::Interrupted
                | OperationOutcome::Unknown
        );
        self.transition_journal(&path, journal, target, has_intent)?;
        Ok(())
    }

    fn release_lock(&mut self) -> Result<(), ServctlError> {
        let Some(file) = self.lock_file.as_ref() else {
            return Ok(());
        };
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        if result != 0 {
            return Err(state_io(
                "unable to release mutation lock",
                io::Error::last_os_error(),
            ));
        }
        self.lock_file = None;
        Ok(())
    }

    fn intent(
        &mut self,
        operation_id: &OperationId,
    ) -> Result<Option<OperationPlan>, ServctlError> {
        self.validate_paths()?;
        let intent: Option<OperationPlan> =
            self.read_json_if_exists(&self.intent_path(operation_id))?;
        if let Some(plan) = &intent {
            plan.validate_mutation()?;
            plan.verify_digest()?;
            if plan.operation_id != *operation_id {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "intent operation identity does not match the requested operation",
                ));
            }
        }
        Ok(intent.map(|mut plan| {
            plan.redact_display_summaries();
            plan
        }))
    }

    fn get(&mut self, operation_id: &OperationId) -> Result<Option<OperationRecord>, ServctlError> {
        self.validate_paths()?;
        Ok(self
            .read_journal(operation_id)?
            .as_ref()
            .map(Self::record_from_journal))
    }

    fn list_operations(&mut self) -> Result<Vec<OperationRecord>, ServctlError> {
        let ids = self.operation_ids()?;
        let mut records = Vec::with_capacity(ids.len());
        for id in ids {
            let record = self.get(&id)?.ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "operation directory has no readable journal",
                )
            })?;
            records.push(record);
        }
        Ok(records)
    }

    fn persist_recovery_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
        self.validate_paths()?;
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let original_id = plan.recovery_of.clone().ok_or_else(|| {
            ServctlError::invalid_input("recovery intent requires an original operation reference")
        })?;
        if original_id == plan.operation_id {
            return Err(ServctlError::invalid_input(
                "recovery operation must have a different ID",
            ));
        }
        let original_plan = self.intent(&original_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot recover an operation without durable intent",
            )
        })?;
        original_plan.validate_mutation()?;
        original_plan.verify_digest()?;
        if original_plan.recovery_of.is_some() {
            return Err(ServctlError::unsupported(
                "recovery chains are not supported in schema 1",
            ));
        }
        let original_record = self.get(&original_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot recover a missing operation record",
            )
        })?;
        if original_record.plan_digest != original_plan.plan_digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "original operation record and intent are bound to different plans",
            ));
        }
        if !original_record.phase.is_unresolved() {
            return Err(ServctlError::invalid_input(
                "only unresolved operations can be recovered explicitly",
            ));
        }
        if self
            .read_json_if_exists::<OperationPlan>(&self.intent_path(&plan.operation_id))?
            .is_some()
            || self.read_journal(&plan.operation_id)?.is_some()
        {
            return Err(ServctlError::new(
                ErrorCode::LockBusy,
                "recovery operation ID already has durable state",
            ));
        }
        let manifest_path = self.recovery_dir(&original_id).join("manifest.json");
        let recovery = self.read_json_if_exists::<RecoveryMaterial>(&manifest_path)?;
        // ADR-0013: a runtime-state original has no file recovery material;
        // its previous-state evidence lives in the step journal and must be
        // present before a linked recovery operation is created.
        let material = match recovery {
            Some(recovery) => {
                self.validate_recovery_material(&original_plan, &recovery)?;
                if recovery.operation_id != original_id {
                    return Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "recovery manifest operation ID does not match its reference",
                    ));
                }
                let new_recovery =
                    RecoveryMaterial::new(plan.operation_id.clone(), recovery.resources.clone())?;
                let source_dir = self.recovery_dir(&original_id).join("material");
                let source_metadata = fs::symlink_metadata(&source_dir).map_err(|error| {
                    state_io("unable to inspect original recovery material", error)
                })?;
                self.check_directory(&source_dir, &source_metadata)?;
                // Verify every original recovery source before creating any recovery
                // operation state, so a refused recovery cannot leave a journal-less
                // operation directory behind.
                let mut verified = Vec::with_capacity(recovery.resources.len());
                for (index, resource) in recovery.resources.iter().enumerate() {
                    let file_name = format!("{index:04}.bin");
                    let source_path = source_dir.join(&file_name);
                    let source_resource = RecoveryResource {
                        native_reference: source_path.to_string_lossy().into_owned(),
                        ..resource.clone()
                    };
                    let bytes = self.read_recovery_source(&source_resource)?;
                    if sha256_hex(&bytes) != resource.content_digest {
                        return Err(ServctlError::new(
                            ErrorCode::StateCorrupt,
                            "original recovery material digest does not match its manifest",
                        ));
                    }
                    verified.push((file_name, bytes));
                }
                Some((new_recovery, verified))
            }
            None => {
                if self.state_evidence(&original_id)?.is_none() {
                    return Err(ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "original runtime-state operation has no previous-state evidence",
                    ));
                }
                None
            }
        };
        let operation_dir = self.operation_dir(&plan.operation_id);
        let operation_dir_existed = fs::symlink_metadata(&operation_dir).is_ok();
        let recovery_dir = self.recovery_dir(&plan.operation_id);
        let material_dir = recovery_dir.join("material");
        let write_result = (|| {
            self.ensure_directory(&operation_dir)?;
            if let Some((new_recovery, verified)) = &material {
                self.ensure_directory(&recovery_dir)?;
                self.ensure_directory(&material_dir)?;
                for (file_name, bytes) in verified {
                    self.write_new_bytes(&material_dir.join(file_name), bytes)?;
                }
                self.write_json_new(&recovery_dir.join("manifest.json"), new_recovery)?;
            }
            self.write_json_new(&self.intent_path(&plan.operation_id), plan)?;
            let journal = JournalFile::new(plan, OperationState::IntentPersisted);
            self.write_json_new(&self.journal_path(&plan.operation_id), &journal)?;
            Ok(())
        })();
        if write_result.is_err() && !operation_dir_existed {
            // The recovery operation never persisted intent or a journal;
            // remove any partial directory so operation listing stays readable.
            let _ = fs::remove_dir_all(&operation_dir);
        }
        write_result
    }

    fn clear_quarantine(
        &mut self,
        operation_id: &OperationId,
        recovery_id: &OperationId,
    ) -> Result<(), ServctlError> {
        self.validate_paths()?;
        let recovery_plan = self.intent(recovery_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "quarantine clearing requires a recovery intent",
            )
        })?;
        if recovery_plan.recovery_of.as_ref() != Some(operation_id) {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery intent does not reference the quarantined operation",
            ));
        }
        let recovery_record = self.get(recovery_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "quarantine clearing requires a recovery journal",
            )
        })?;
        if recovery_record.plan_digest != recovery_plan.plan_digest
            || !matches!(
                recovery_record.phase,
                OperationState::Recovering | OperationState::RolledBack
            )
        {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery journal is not in a verified recovery state",
            ));
        }
        let original_plan = self.intent(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "quarantine clearing requires the original intent",
            )
        })?;
        let mut journal = self.read_journal(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "quarantine clearing requires the original journal",
            )
        })?;
        if journal.plan_digest != original_plan.plan_digest || !journal.phase.is_unresolved() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "original journal is not an unresolved operation bound to the recovery",
            ));
        }
        if !journal.quarantined {
            return Ok(());
        }
        journal.quarantined = false;
        journal.updated_at_unix = now_unix();
        self.write_json_atomic(&self.journal_path(operation_id), &journal)?;
        Ok(())
    }

    fn reconcile(&mut self, operation_id: &OperationId) -> Result<OperationRecord, ServctlError> {
        self.validate_paths()?;
        let mut journal = self.read_journal(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot reconcile a missing journal",
            )
        })?;
        if journal.phase == OperationState::Planned {
            // A queued operation has not started native execution. Reconciliation
            // must not turn it into a quarantined recovery record.
            return Ok(Self::record_from_journal(&journal));
        }
        if journal.phase.is_terminal() {
            return Ok(Self::record_from_journal(&journal));
        }
        let has_intent = self.intent(operation_id)?.is_some();
        if has_intent && !journal.phase.is_terminal() {
            journal.recovery_error = journal.recovery_error.or_else(|| {
                Some(
                    ServctlError::new(
                        ErrorCode::PartialOrUncertain,
                        "startup reconciliation requires native readback; no write was replayed",
                    )
                    .record(),
                )
            });
            journal.quarantined = true;
            journal = self.transition_journal(
                &self.journal_path(operation_id),
                journal,
                OperationState::RecoveryRequired,
                has_intent,
            )?;
        }
        Ok(Self::record_from_journal(&journal))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalFile {
    schema_version: u32,
    operation_id: OperationId,
    phase: OperationState,
    outcome: Option<OperationOutcome>,
    original_error: Option<ErrorRecord>,
    recovery_error: Option<ErrorRecord>,
    quarantined: bool,
    plan_digest: String,
    /// ADR-0016 linked recovery reference; optional so schema-1 journals
    /// written before this field remain readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_of: Option<OperationId>,
    updated_at_unix: u64,
}

impl JournalFile {
    fn new(plan: &OperationPlan, phase: OperationState) -> Self {
        Self {
            schema_version: FILE_STATE_SCHEMA_VERSION,
            operation_id: plan.operation_id.clone(),
            phase,
            outcome: phase.outcome(),
            original_error: None,
            recovery_error: None,
            quarantined: false,
            plan_digest: plan.plan_digest.clone(),
            recovery_of: plan.recovery_of.clone(),
            updated_at_unix: now_unix(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StepRecord {
    schema_version: u32,
    operation_id: OperationId,
    event: StepEvent,
    native_operation: String,
    status: Option<NativeStatus>,
    error: Option<ErrorRecord>,
    /// ADR-0013 previous-state evidence for runtime-state operations. Optional
    /// so schema-1 step records written before this field remain readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<BTreeMap<String, String>>,
    recorded_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditRecord {
    schema_version: u32,
    recorded_at_unix: u64,
    event: AuditEvent,
}

fn phase_requires_intent(phase: OperationState) -> bool {
    matches!(
        phase,
        OperationState::IntentPersisted
            | OperationState::Applying
            | OperationState::Verifying
            | OperationState::Reconciling
            | OperationState::Recovering
            | OperationState::PartiallyApplied
            | OperationState::Interrupted
    )
}

fn transition_path(
    from: OperationState,
    target: OperationState,
    allow_post_intent: bool,
) -> Option<Vec<OperationState>> {
    let mut queue = VecDeque::new();
    queue.push_back(vec![from]);
    let mut visited = vec![from];
    while let Some(path) = queue.pop_front() {
        let current = *path.last()?;
        if current == target {
            return Some(path.into_iter().skip(1).collect());
        }
        for next in legal_transitions(current) {
            if !allow_post_intent && phase_requires_intent(*next) {
                continue;
            }
            if !visited.contains(next) {
                visited.push(*next);
                let mut next_path = path.clone();
                next_path.push(*next);
                queue.push_back(next_path);
            }
        }
    }
    None
}

fn state_for_outcome(outcome: OperationOutcome) -> OperationState {
    match outcome {
        OperationOutcome::Succeeded => OperationState::Succeeded,
        OperationOutcome::NoChange => OperationState::NoChange,
        OperationOutcome::Failed => OperationState::Failed,
        OperationOutcome::PartiallyApplied => OperationState::PartiallyApplied,
        OperationOutcome::RolledBack => OperationState::RolledBack,
        OperationOutcome::RollbackFailed => OperationState::RollbackFailed,
        OperationOutcome::RecoveryRequired => OperationState::RecoveryRequired,
        OperationOutcome::Interrupted => OperationState::Interrupted,
        OperationOutcome::Rejected => OperationState::Rejected,
        OperationOutcome::Cancelled => OperationState::Cancelled,
        OperationOutcome::Unknown => OperationState::Unknown,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(64);
    for byte in Sha256::digest(bytes).iter() {
        write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

fn state_io(context: &str, error: io::Error) -> ServctlError {
    ServctlError::new(ErrorCode::StateUnavailable, format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::plan::{
        OperationId, PlannedChange, PrivilegeLevel, RecoveryPolicy, VerificationPolicy,
    };
    use crate::{Capability, ConfirmationPolicy, CorrelationId, RiskClass};

    #[test]
    fn sticky_lock_parent_exception_is_narrow() {
        assert!(is_sticky_root_owned_lock_parent(
            Path::new("/run/lock"),
            0,
            0o1777
        ));
        assert!(!is_sticky_root_owned_lock_parent(
            Path::new("/run/lock"),
            1000,
            0o1777
        ));
        assert!(!is_sticky_root_owned_lock_parent(
            Path::new("/tmp"),
            0,
            0o1777
        ));
        assert!(!is_sticky_root_owned_lock_parent(
            Path::new("/run/lock/servctl"),
            0,
            0o1777
        ));
    }

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("servctl-file-state-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self { path }
        }

        fn paths(&self) -> FileStatePaths {
            FileStatePaths {
                operations_root: self.path.join("operations"),
                quarantine_root: self.path.join("quarantine"),
                audit_path: self.path.join("audit.log"),
                lock_path: self.path.join("mutation.lock"),
                require_root: false,
            }
        }

        fn source(&self, contents: &[u8]) -> PathBuf {
            let path = self.path.join("source.hostname");
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn plan(source_digest: &str) -> OperationPlan {
        OperationPlan {
            schema_version: 1,
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: "hostname".to_string(),
                action: "set".to_string(),
                before_digest: source_digest.to_string(),
                after_digest: "c".repeat(64),
                summary: "set hostname".to_string(),
            }],
            resource_keys: vec!["hostname".to_string()],
            preconditions: vec![crate::StateFingerprint {
                resource_key: "hostname".to_string(),
                digest: source_digest.to_string(),
            }],
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: "set hostname".to_string(),
            plan_digest: String::new(),
        }
        .bind()
        .unwrap()
    }

    fn recovery(plan: &OperationPlan, source: &Path, digest: &str) -> RecoveryMaterial {
        RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: "hostname".to_string(),
                native_reference: source.to_string_lossy().into_owned(),
                content_digest: digest.to_string(),
            }],
        )
        .unwrap()
    }

    fn audit_event(plan: &OperationPlan) -> AuditEvent {
        AuditEvent {
            operation_id: plan.operation_id.clone(),
            correlation_id: CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            actor: "alice password=hunter2".to_string(),
            operation_type: plan.operation_type.clone(),
            authorization: "granted".to_string(),
            outcome: None,
            error: None,
        }
    }

    #[test]
    fn planned_intent_can_be_cancelled_before_apply() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_planned(&plan).unwrap();
        assert_eq!(
            store.get(&plan.operation_id).unwrap().unwrap().phase,
            OperationState::Planned
        );
        assert!(!store.recovery_dir(&plan.operation_id).exists());
        let reconciled = store.reconcile(&plan.operation_id).unwrap();
        assert_eq!(reconciled.phase, OperationState::Planned);
        assert!(!reconciled.quarantined);
        let error = ServctlError::new(ErrorCode::Cancelled, "cancelled before apply");
        store
            .finish(
                &plan,
                OperationOutcome::Cancelled,
                Some(error.record()),
                None,
            )
            .unwrap();
        let record = store.get(&plan.operation_id).unwrap().unwrap();
        assert_eq!(record.phase, OperationState::Cancelled);
        assert_eq!(record.outcome, Some(OperationOutcome::Cancelled));
        let material = recovery(&plan, &source, &digest);
        assert!(store.persist_intent(&plan, &material).is_err());
    }

    #[test]
    fn planned_cancellation_refuses_after_intent_persistence() {
        let directory = TestDir::new();
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_planned(&plan).unwrap();
        store.persist_runtime_intent(&plan).unwrap();
        let error = store.cancel_planned(&plan.operation_id).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert_eq!(
            store.get(&plan.operation_id).unwrap().unwrap().phase,
            OperationState::IntentPersisted
        );
    }

    #[test]
    fn planned_file_intent_upgrades_with_recovery_material() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_planned(&plan).unwrap();
        store.persist_intent(&plan, &material).unwrap();
        assert_eq!(
            store.get(&plan.operation_id).unwrap().unwrap().phase,
            OperationState::IntentPersisted
        );
        assert!(
            store
                .recovery_dir(&plan.operation_id)
                .join("manifest.json")
                .is_file()
        );
    }

    #[test]
    fn planned_runtime_intent_upgrades_without_recovery_material() {
        let directory = TestDir::new();
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_planned(&plan).unwrap();
        store.persist_runtime_intent(&plan).unwrap();
        assert_eq!(
            store.get(&plan.operation_id).unwrap().unwrap().phase,
            OperationState::IntentPersisted
        );
        assert!(!store.recovery_dir(&plan.operation_id).exists());
    }

    #[test]
    fn planned_file_upgrade_verifies_existing_material() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_planned(&plan).unwrap();
        let recovery_dir = store.recovery_dir(&plan.operation_id);
        let material_dir = recovery_dir.join("material");
        store.ensure_directory(&material_dir).unwrap();
        store
            .write_new_bytes(&material_dir.join("0000.bin"), &fs::read(&source).unwrap())
            .unwrap();
        store
            .write_new_bytes(
                &recovery_dir.join("manifest.json"),
                &serde_json::to_vec(&material).unwrap(),
            )
            .unwrap();
        store.persist_intent(&plan, &material).unwrap();
        assert_eq!(
            store.get(&plan.operation_id).unwrap().unwrap().phase,
            OperationState::IntentPersisted
        );
    }

    #[test]
    fn planned_cancellation_uses_the_host_lock() {
        let directory = TestDir::new();
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let paths = directory.paths();
        let mut first = FileOperationStore::new(paths.clone());
        first.persist_planned(&plan).unwrap();
        let mut second = FileOperationStore::new(paths);
        first.acquire_lock().unwrap();
        let error = second.cancel_planned(&plan.operation_id).unwrap_err();
        assert_eq!(error.code, ErrorCode::LockBusy);
        first.release_lock().unwrap();
        let report = second.cancel_planned(&plan.operation_id).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Cancelled);
    }

    #[test]
    fn persists_verified_intent_and_finalizes_legal_recovery_transition() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.acquire_lock().unwrap();
        store.persist_intent(&plan, &material).unwrap();
        assert!(store.intent_path(&plan.operation_id).is_file());
        assert!(
            store
                .recovery_dir(&plan.operation_id)
                .join("manifest.json")
                .is_file()
        );
        assert!(
            store
                .recovery_dir(&plan.operation_id)
                .join("material/0000.bin")
                .is_file()
        );
        store.record_audit(audit_event(&plan)).unwrap();
        store
            .record_step(
                &plan.operation_id,
                StepEvent::StepStarted,
                "apply",
                None,
                None,
            )
            .unwrap();
        store
            .record_step(
                &plan.operation_id,
                StepEvent::StepFinished,
                "apply",
                None,
                None,
            )
            .unwrap();
        store
            .finish(
                &plan,
                OperationOutcome::RecoveryRequired,
                Some(ServctlError::execution("original failure").record()),
                None,
            )
            .unwrap();
        let journal = store.read_journal(&plan.operation_id).unwrap().unwrap();
        assert_eq!(journal.phase, OperationState::RecoveryRequired);
        assert_eq!(journal.outcome, Some(OperationOutcome::RecoveryRequired));
        assert!(journal.quarantined);
        assert!(store.steps_path(&plan.operation_id).is_file());
        store.release_lock().unwrap();
    }

    #[test]
    fn lock_is_exclusive_between_store_handles() {
        let directory = TestDir::new();
        let paths = directory.paths();
        let mut first = FileOperationStore::new(paths.clone());
        let mut second = FileOperationStore::new(paths);
        first.acquire_lock().unwrap();
        let error = second.acquire_lock().unwrap_err();
        assert_eq!(error.code, ErrorCode::LockBusy);
        first.release_lock().unwrap();
        second.acquire_lock().unwrap();
        second.release_lock().unwrap();
    }

    #[test]
    fn symlink_intent_is_refused_without_overwriting_target() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        let operation_dir = store.operation_dir(&plan.operation_id);
        fs::create_dir_all(&operation_dir).unwrap();
        let outside = directory.path.join("outside.json");
        fs::write(&outside, b"{\"safe\":true}").unwrap();
        std::os::unix::fs::symlink(&outside, store.intent_path(&plan.operation_id)).unwrap();
        let error = store.persist_intent(&plan, &material).unwrap_err();
        assert!(error.code == ErrorCode::StateCorrupt || error.code == ErrorCode::LockBusy);
        assert_eq!(fs::read(&outside).unwrap(), b"{\"safe\":true}");
    }

    #[test]
    fn corrupt_journal_fails_closed() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_intent(&plan, &material).unwrap();
        let path = store.journal_path(&plan.operation_id);
        fs::write(&path, b"not json").unwrap();
        let error = store
            .record_step(
                &plan.operation_id,
                StepEvent::StepStarted,
                "apply",
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert_eq!(fs::read(&path).unwrap(), b"not json");
    }

    #[test]
    fn loaded_intent_redacts_display_summaries_without_changing_digest() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_intent(&plan, &material).unwrap();
        let path = store.intent_path(&plan.operation_id);
        let mut value = serde_json::to_value(&plan).unwrap();
        value["summary"] = serde_json::Value::String("password=hunter2".to_string());
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let loaded = store.intent(&plan.operation_id).unwrap().unwrap();
        assert!(!loaded.summary.contains("hunter2"));
        assert!(loaded.summary.contains("<redacted>"));
        assert_eq!(loaded.plan_digest, plan.plan_digest);
    }

    #[test]
    fn corrupt_state_errors_do_not_echo_json_values() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_intent(&plan, &material).unwrap();
        let path = store.journal_path(&plan.operation_id);
        fs::write(&path, b"{\"password\":\"hunter2\"").unwrap();
        let error = store
            .record_step(
                &plan.operation_id,
                StepEvent::StepStarted,
                "apply",
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(!error.message.contains("hunter2"), "{}", error.message);
    }

    #[test]
    fn reading_recovery_source_does_not_create_missing_directories() {
        let directory = TestDir::new();
        let store = FileOperationStore::new(directory.paths());
        let missing = directory.path.join("missing/source.hostname");
        let resource = RecoveryResource {
            resource_key: "hostname".to_string(),
            native_reference: missing.to_string_lossy().into_owned(),
            content_digest: "0".repeat(64),
        };
        assert!(store.read_recovery_source(&resource).is_err());
        assert!(!directory.path.join("missing").exists());
    }

    #[test]
    fn absent_recovery_source_yields_empty_material_only_for_empty_digest() {
        let directory = TestDir::new();
        let store = FileOperationStore::new(directory.paths());
        let missing = directory.path.join("missing/source.list");
        // A missing source bound to the digest of empty content (an absent
        // previous file) yields empty recovery material.
        let absent = RecoveryResource {
            resource_key: "etc/apt/sources.list.d/servctl-test.list".to_string(),
            native_reference: missing.to_string_lossy().into_owned(),
            content_digest: sha256_hex(&[]),
        };
        assert_eq!(
            store.read_recovery_source(&absent).unwrap(),
            Vec::<u8>::new()
        );
        // Any other missing source remains a hard error.
        let mut wrong_digest = absent.clone();
        wrong_digest.content_digest = "0".repeat(64);
        assert!(store.read_recovery_source(&wrong_digest).is_err());
    }

    #[test]
    fn recovery_digest_mismatch_blocks_intent() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &"0".repeat(64));
        let mut store = FileOperationStore::new(directory.paths());
        let error = store.persist_intent(&plan, &material).unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(!store.intent_path(&plan.operation_id).exists());
    }

    #[test]
    fn refused_recovery_leaves_no_journal_less_operation_directory() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let original = plan(&digest);
        let material = recovery(&original, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_intent(&original, &material).unwrap();
        store
            .finish(
                &original,
                OperationOutcome::RecoveryRequired,
                Some(ServctlError::execution("crashed after intent").record()),
                None,
            )
            .unwrap();
        // Tamper with the durable recovery material after intent persisted.
        let material_file = store
            .recovery_dir(&original.operation_id)
            .join("material/0000.bin");
        let mut tampered = fs::read(&material_file).unwrap();
        tampered.extend_from_slice(b"tampered\n");
        fs::write(&material_file, tampered).unwrap();
        let mut recovery_plan = plan(&digest);
        recovery_plan.operation_id =
            OperationId::parse("523e4567-e89b-12d3-a456-426614174001").unwrap();
        recovery_plan.recovery_of = Some(original.operation_id.clone());
        recovery_plan.plan_digest = String::new();
        let recovery_plan = recovery_plan.bind().unwrap();
        let error = store.persist_recovery_intent(&recovery_plan).unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt, "{error:?}");
        // The refused recovery must not leave a journal-less directory that
        // breaks operation listing.
        assert!(!store.operation_dir(&recovery_plan.operation_id).exists());
        let records = store.list_operations().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation_id, original.operation_id);
    }

    #[test]
    fn finish_without_intent_cannot_invent_a_clean_outcome() {
        let directory = TestDir::new();
        let plan = plan(&"b".repeat(64));
        let mut store = FileOperationStore::new(directory.paths());
        let path = store.journal_path(&plan.operation_id);
        let journal = JournalFile::new(&plan, OperationState::Planned);
        store.write_json_new(&path, &journal).unwrap();
        let error = store
            .finish(&plan, OperationOutcome::Succeeded, None, None)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert_eq!(
            store
                .read_journal(&plan.operation_id)
                .unwrap()
                .unwrap()
                .phase,
            OperationState::Planned
        );
    }

    #[test]
    fn pre_intent_rejection_can_be_journaled() {
        let directory = TestDir::new();
        let plan = plan(&"b".repeat(64));
        let mut store = FileOperationStore::new(directory.paths());
        store
            .finish(
                &plan,
                OperationOutcome::Rejected,
                Some(ServctlError::new(ErrorCode::StalePlan, "stale").record()),
                None,
            )
            .unwrap();
        let journal = store.read_journal(&plan.operation_id).unwrap().unwrap();
        assert_eq!(journal.phase, OperationState::Rejected);
        assert!(!store.intent_path(&plan.operation_id).exists());
    }

    #[test]
    fn transition_paths_follow_the_legal_graph() {
        for (from, target) in [
            (OperationState::RecoveryRequired, OperationState::Succeeded),
            (OperationState::Verifying, OperationState::RecoveryRequired),
        ] {
            let path = transition_path(from, target, true).unwrap();
            let mut current = from;
            for next in path {
                assert!(can_transition(current, next));
                current = next;
            }
            assert_eq!(current, target);
        }
        assert_eq!(
            transition_path(
                OperationState::Planned,
                OperationState::IntentPersisted,
                true
            )
            .unwrap(),
            vec![OperationState::IntentPersisted]
        );
        assert!(transition_path(OperationState::Succeeded, OperationState::Failed, true).is_none());
        assert!(
            transition_path(OperationState::Verifying, OperationState::Rejected, true).is_none()
        );
        assert!(
            transition_path(OperationState::Planned, OperationState::Succeeded, false).is_none()
        );
        assert!(
            transition_path(OperationState::Locked, OperationState::Succeeded, false).is_none()
        );
        assert!(
            transition_path(
                OperationState::Planned,
                OperationState::RecoveryRequired,
                false
            )
            .is_some()
        );
    }

    #[test]
    fn reconciliation_marks_unresolved_state_without_replaying() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = sha256_hex(b"old-hostname\n");
        let plan = plan(&digest);
        let material = recovery(&plan, &source, &digest);
        let mut store = FileOperationStore::new(directory.paths());
        store.persist_intent(&plan, &material).unwrap();
        store
            .record_step(
                &plan.operation_id,
                StepEvent::StepStarted,
                "apply",
                None,
                None,
            )
            .unwrap();
        store
            .record_step(
                &plan.operation_id,
                StepEvent::StepFinished,
                "apply",
                None,
                None,
            )
            .unwrap();
        let before = fs::read(store.steps_path(&plan.operation_id)).unwrap();
        let record = store.reconcile(&plan.operation_id).unwrap();
        assert_eq!(record.phase, OperationState::RecoveryRequired);
        assert!(record.quarantined);
        assert_eq!(
            fs::read(store.steps_path(&plan.operation_id)).unwrap(),
            before
        );
    }

    #[test]
    fn audit_persistence_failure_has_a_stable_error() {
        let directory = TestDir::new();
        let plan = plan(&"b".repeat(64));
        let mut store = FileOperationStore::new(directory.paths());
        fs::create_dir(&store.paths.audit_path).unwrap();
        let error = store.record_audit(audit_event(&plan)).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuditUnavailable);
    }

    #[test]
    fn audit_records_redact_sensitive_assignments() {
        let directory = TestDir::new();
        let plan = plan(&"b".repeat(64));
        let mut store = FileOperationStore::new(directory.paths());
        store.record_audit(audit_event(&plan)).unwrap();
        let audit = fs::read_to_string(&store.paths.audit_path).unwrap();
        assert!(!audit.contains("hunter2"));
        assert!(audit.contains("<redacted>"));
    }

    #[test]
    fn lock_helper_child() {
        let Ok(directory) = std::env::var("SERVCTL_LOCK_HELPER_DIR") else {
            return;
        };
        let directory = PathBuf::from(directory);
        let mut store = FileOperationStore::new(FileStatePaths::for_testing(&directory));
        store.acquire_lock().unwrap();
        fs::write(directory.join("ready"), b"ready").unwrap();
        let release = directory.join("release");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !release.exists() {
            assert!(Instant::now() < deadline, "lock helper timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
        store.release_lock().unwrap();
    }

    #[test]
    fn lock_is_exclusive_across_processes() {
        let directory = TestDir::new();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "file_state::tests::lock_helper_child",
                "--nocapture",
            ])
            .env("SERVCTL_LOCK_HELPER_DIR", &directory.path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = ChildGuard(child);
        let ready = directory.path.join("ready");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.exists() {
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!("lock helper exited before readiness: {status}");
            }
            assert!(
                Instant::now() < deadline,
                "lock helper did not become ready"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut store = FileOperationStore::new(directory.paths());
        let error = store.acquire_lock().unwrap_err();
        assert_eq!(error.code, ErrorCode::LockBusy);

        fs::write(directory.path.join("release"), b"release").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "lock helper failed: {status}");
                break;
            }
            assert!(Instant::now() < deadline, "lock helper did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
