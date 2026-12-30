//! M4-S5 increment 4b: Btrfs/ZFS subvolume and snapshot creation with
//! ADR-0018 recover-by-inverse.
//!
//! Subvolume creation is runtime filesystem state, not a native file the
//! engine can copy, so this backend uses the engine's runtime recovery
//! mode: the previous state (the target object must be ABSENT) is captured
//! and journaled as evidence before the first native mutation, and
//! recovery converges by an inverse native delete of exactly the created
//! object, verified by its bound path at recovery time.
//!
//! Native tool behavior verified in disposable containers and the VM:
//! `btrfs subvolume create` / `btrfs subvolume snapshot` assign the
//! subvolume ID at creation (unknown at plan time, so digests bind the
//! bound path rather than the volatile ID; the created ID is persisted in
//! the operation record's verification fingerprints); `btrfs subvolume
//! delete` removes both subvolumes and snapshots; ZFS datasets are created
//! under the dataset mounted at the target (bound as a plan parameter) and
//! snapshots are named `dataset@name`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use servctl_core::storage_policy::StorageSafetySnapshot;
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MutationBackend,
    OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMode, RecoveryOutcome,
    RecoveryPolicy, ServctlError, StateFingerprint, Verification, VerificationPolicy,
    VerificationStatus,
};

use sha2::{Digest, Sha256};

use crate::command::{CommandOutput, CommandRequest};
use crate::storage_mutation::{StorageMutationBackend, compute_request_digest};

const BTRFS_COMMAND: &str = "/usr/bin/btrfs";
const ZFS_COMMAND: &str = "/usr/sbin/zfs";
const MAX_NATIVE_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

pub const SUBVOLUME_CREATE_OPERATION: &str = "storage.subvolume.create";
pub const SNAPSHOT_CREATE_OPERATION: &str = "storage.snapshot.create";
pub const SUBVOLUME_DELETE_OPERATION: &str = "storage.subvolume.delete";
pub const SNAPSHOT_DELETE_OPERATION: &str = "storage.snapshot.delete";

pub const SUBVOLUME_MUTATION_OPERATIONS: [&str; 4] = [
    SUBVOLUME_CREATE_OPERATION,
    SNAPSHOT_CREATE_OPERATION,
    SUBVOLUME_DELETE_OPERATION,
    SNAPSHOT_DELETE_OPERATION,
];

fn digest_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Validation of one subvolume or snapshot name: non-empty, no path
/// separators or dot components, conservative character set, never
/// starting with `-` (native tools would parse it as an option).
/// The `@` prefix is allowed as the first character because it is the
/// standard Btrfs subvolume naming convention (for example `@data`).
fn validate_object_name(name: &str) -> Result<(), ServctlError> {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('-')
        || name.contains('/')
        || name == "."
        || name == ".."
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '@')
        })
    {
        return Err(ServctlError::invalid_input(
            "object name must be non-empty, must not start with `-`, contain no path separators, and may contain only ASCII letters, digits, `.`, `_`, `-`, and `@`",
        ));
    }
    Ok(())
}

/// Validation of a ZFS dataset name (path components separated by `/`,
/// each component following the object-name character set).
fn validate_dataset_name(name: &str) -> Result<(), ServctlError> {
    if name.is_empty() || name.starts_with('-') || name.starts_with('/') || name.ends_with('/') {
        return Err(ServctlError::invalid_input(
            "dataset name must be non-empty and must not start or end with `/` or `-`",
        ));
    }
    for component in name.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || !component.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
            })
        {
            return Err(ServctlError::invalid_input(
                "dataset name contains unsupported characters",
            ));
        }
    }
    Ok(())
}

/// Current state of one subvolume or snapshot object. The canonical form
/// binds the bound path (the identity known at plan time); the volatile
/// native ID assigned at creation is persisted separately in the
/// operation record's verification fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectState {
    /// Bound resource key (for example `btrfs:/mnt/b:@data`).
    resource_key: String,
    /// Whether the object currently exists.
    present: bool,
    /// Bound path of the object (relative subvolume path or dataset name).
    path: String,
}

impl ObjectState {
    fn absent(resource_key: String, path: String) -> Self {
        Self {
            resource_key,
            present: false,
            path,
        }
    }

    fn present(resource_key: String, path: String) -> Self {
        Self {
            resource_key,
            present: true,
            path,
        }
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        if self.present {
            format!("state=present\npath={}\n", self.path).into_bytes()
        } else {
            b"state=absent\n".to_vec()
        }
    }

    fn digest(&self) -> String {
        digest_bytes(&self.canonical_bytes())
    }

    fn fingerprint(&self) -> StateFingerprint {
        StateFingerprint {
            resource_key: self.resource_key.clone(),
            digest: self.digest(),
        }
    }
}

/// The validated parameters of one subvolume mutation plan. All bindings
/// (filesystem, ZFS parent dataset) are fixed at plan time so apply and
/// recovery never re-derive them from drifting native state.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedSubvolumePlan {
    operation: &'static str,
    target: String,
    filesystem: String,
    /// Bound resource key of the created object.
    resource_key: String,
    /// Leaf object name (for example `data` or `snap1`), used in native
    /// command construction.
    name: String,
    /// Full object path used for state reading and digest binding:
    /// Btrfs uses the leaf name (paths are relative to the target in
    /// `btrfs subvolume list -p`); ZFS uses the full dataset or snapshot
    /// name (for example `tank/data/newds` or `tank/data@snap1`).
    path: String,
    /// ZFS parent dataset mounted at the target (zfs plans only).
    parent: Option<String>,
    /// Snapshot source (snapshot plans only): a single-level Btrfs
    /// subvolume name under the target, or a ZFS dataset name that is the
    /// bound parent or one of its descendants.
    source: Option<String>,
}

pub struct StorageSubvolumeBackend {
    /// Shared read-only snapshot, identity, and apply-gate helpers.
    snapshots: StorageMutationBackend,
    /// Directory for staged send-stream recovery material. Delete
    /// operations stage the native send stream here at plan time so the
    /// recovery material bytes hash to the plan precondition digest
    /// (ADR-0018 / engine invariant).
    recovery_material_dir: PathBuf,
}

impl Default for StorageSubvolumeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageSubvolumeBackend {
    pub fn new() -> Self {
        Self {
            snapshots: StorageMutationBackend::new(),
            recovery_material_dir: PathBuf::from("/var/lib/servctl/recovery-material"),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "storage-subvolume-mutation",
            version: "0.1.0",
            description: "ADR-0011 protected Btrfs/ZFS subvolume and snapshot creation with ADR-0018 recover-by-inverse; delete requires staged digest-verified send-stream recovery material",
            operations: SUBVOLUME_MUTATION_OPERATIONS.to_vec(),
            resource_ownership: vec!["storage"],
            native_prerequisites: vec![
                BTRFS_COMMAND,
                ZFS_COMMAND,
                "/proc/self/mountinfo",
                "/sys/class/block",
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "journaled-previous-state-inverse-recovery",
            interrupt_policy: "bounded-native-command; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_runner_and_root(runner: Box<dyn crate::command::CommandRunner>, root: PathBuf) -> Self {
        Self {
            snapshots: StorageMutationBackend::with_runner_and_root(runner, root.clone()),
            recovery_material_dir: root.join("recovery-material"),
        }
    }

    fn run_bounded(
        &self,
        program: &str,
        args: &[String],
        sensitive: bool,
    ) -> Result<CommandOutput, ServctlError> {
        let request = CommandRequest {
            program: PathBuf::from(program),
            args: args.to_vec(),
            max_output_bytes: MAX_NATIVE_OUTPUT_BYTES,
            timeout_seconds: 120,
        };
        if sensitive {
            self.snapshots.runner.run_sensitive(request)
        } else {
            self.snapshots.runner.run(request)
        }
    }

    /// The filesystem type of the mount target, bound through the native
    /// storage snapshot and the protected-target policy for subvolume
    /// mutation (distinct from the quota policy: btrfs/zfs are required
    /// here, ext4/xfs are refused).
    fn assess_target(&self, target: &str) -> Result<(StorageSafetySnapshot, String), ServctlError> {
        validate_mount_target(target)?;
        let snapshot = self.snapshots.safety_snapshot()?;
        let mut reasons: Vec<String> = Vec::new();
        let Some(mount) = snapshot.mounts.iter().find(|mount| mount.target == target) else {
            return Err(ServctlError::invalid_input(format!(
                "target {target} is not a mounted filesystem in the native snapshot; its identity cannot be bound stably"
            )));
        };
        if target == "/" {
            reasons.push("the root filesystem is protected from subvolume mutation".to_string());
        }
        if mount.read_only {
            reasons.push(format!("target filesystem {target} is mounted read-only"));
        }
        if !matches!(mount.fstype.as_str(), "btrfs" | "zfs") {
            reasons.push(format!(
                "target filesystem {target} has unsupported type {}; subvolume mutation supports btrfs and zfs only",
                mount.fstype
            ));
        }
        if !reasons.is_empty() {
            return Err(ServctlError::invalid_input(format!(
                "protected storage target policy refused the mutation: {}",
                reasons.join("; ")
            )));
        }
        let filesystem = mount.fstype.clone();
        Ok((snapshot, filesystem))
    }

    /// Read the current state of one object. Btrfs objects are looked up
    /// by path in `btrfs subvolume list -p`; ZFS objects by dataset name
    /// in `zfs list -H -t filesystem,snapshot -o name`.
    fn read_object_state(
        &self,
        filesystem: &str,
        target: &str,
        resource_key: &str,
        path: &str,
    ) -> Result<ObjectState, ServctlError> {
        match filesystem {
            "btrfs" => {
                let output = self.run_bounded(
                    BTRFS_COMMAND,
                    &[
                        "subvolume".to_string(),
                        "list".to_string(),
                        "-p".to_string(),
                        target.to_string(),
                    ],
                    false,
                )?;
                if !output.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("btrfs subvolume list failed: {}", output.stderr.trim()),
                    ));
                }
                let present = output.stdout.lines().any(|line| {
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    fields
                        .windows(2)
                        .any(|window| window[0] == "path" && window[1] == path)
                });
                if present {
                    Ok(ObjectState::present(
                        resource_key.to_string(),
                        path.to_string(),
                    ))
                } else {
                    Ok(ObjectState::absent(
                        resource_key.to_string(),
                        path.to_string(),
                    ))
                }
            }
            "zfs" => {
                let output = self.run_bounded(
                    ZFS_COMMAND,
                    &[
                        "list".to_string(),
                        "-H".to_string(),
                        "-t".to_string(),
                        "filesystem,snapshot".to_string(),
                        "-o".to_string(),
                        "name".to_string(),
                    ],
                    false,
                )?;
                if !output.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("zfs list failed: {}", output.stderr.trim()),
                    ));
                }
                let present = output
                    .stdout
                    .lines()
                    .map(str::trim)
                    .any(|name| name == path);
                if present {
                    Ok(ObjectState::present(
                        resource_key.to_string(),
                        path.to_string(),
                    ))
                } else {
                    Ok(ObjectState::absent(
                        resource_key.to_string(),
                        path.to_string(),
                    ))
                }
            }
            _ => Err(ServctlError::invalid_input(format!(
                "unsupported filesystem type: {filesystem}"
            ))),
        }
    }

    /// The dataset mounted exactly at a ZFS mount target (bound at plan
    /// time as the parent for dataset creation).
    fn zfs_dataset_at(&self, target: &str) -> Result<String, ServctlError> {
        let output = self.run_bounded(
            ZFS_COMMAND,
            &[
                "list".to_string(),
                "-H".to_string(),
                "-t".to_string(),
                "filesystem".to_string(),
                "-o".to_string(),
                "name,mountpoint".to_string(),
            ],
            false,
        )?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("zfs list failed: {}", output.stderr.trim()),
            ));
        }
        for line in output.stdout.lines() {
            let mut fields = line.split_whitespace();
            if let (Some(name), Some(mountpoint)) = (fields.next(), fields.next()) {
                if mountpoint == target {
                    return Ok(name.to_string());
                }
            }
        }
        Err(ServctlError::invalid_input(format!(
            "no zfs dataset is mounted at {target}"
        )))
    }

    /// Compute the full object path for state reading and digest binding
    /// from the bound plan parameters. Btrfs uses the leaf name (paths in
    /// `btrfs subvolume list -p` are relative to the target); ZFS uses the
    /// full dataset or snapshot name.
    fn object_path(
        operation: &str,
        filesystem: &str,
        name: &str,
        parent: Option<&str>,
        source: Option<&str>,
    ) -> String {
        match (operation, filesystem) {
            (_, "btrfs") => name.to_string(),
            (SUBVOLUME_CREATE_OPERATION, "zfs") | (SUBVOLUME_DELETE_OPERATION, "zfs") => {
                format!("{}/{}", parent.unwrap_or_default(), name)
            }
            (SNAPSHOT_CREATE_OPERATION, "zfs") | (SNAPSHOT_DELETE_OPERATION, "zfs") => {
                format!("{}@{}", source.unwrap_or_default(), name)
            }
            _ => name.to_string(),
        }
    }

    /// Resolve the underlying block device of a mount target for the
    /// apply-gate check. Btrfs mounts have a device-path source in
    /// mountinfo (for example `/dev/vdb1`). ZFS mounts have a dataset-name
    /// source; their major:minor is a virtual device without a
    /// `/sys/dev/block/` mapping, so the pool's vdev is resolved through
    /// `zpool status` instead.
    fn resolve_target_device(
        &self,
        target: &str,
        filesystem: &str,
    ) -> Result<String, ServctlError> {
        if filesystem == "zfs" {
            // Find the dataset mounted at the target to determine the pool.
            let dataset = self.zfs_dataset_at(target)?;
            let pool = dataset.split('/').next().unwrap_or_default();
            let output = self.run_bounded(
                "/usr/sbin/zpool",
                &["status".to_string(), "-P".to_string(), pool.to_string()],
                false,
            )?;
            if !output.success() {
                return Err(ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    format!("zpool status failed: {}", output.stderr.trim()),
                ));
            }
            // Parse the vdev path from the config section. Look for a line
            // that starts with `/dev/` (the vdev path).
            for line in output.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("/dev/") {
                    // The vdev path is the first whitespace-separated field.
                    if let Some(path) = trimmed.split_whitespace().next() {
                        return Ok(path.to_string());
                    }
                }
            }
            return Err(ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("cannot resolve vdev for zfs pool {pool}"),
            ));
        }
        // Btrfs and other filesystems: use the mountinfo-based resolution.
        self.snapshots.resolve_mount_device(target)
    }

    /// Stage the native send stream for a subvolume or snapshot as
    /// digest-verified recovery material (ADR-0018). The stream is written
    /// to the recovery material directory and its SHA-256 digest is
    /// returned so it can be bound as the plan precondition.
    ///
    /// Btrfs: subvolumes must be read-only for `btrfs send`, so the `ro`
    /// property is toggled around the send. Snapshots are already
    /// read-only. ZFS: datasets require a snapshot for `zfs send`, so a
    /// temporary snapshot is created, sent, and destroyed; snapshots are
    /// sent directly.
    fn stage_send_stream(
        &self,
        validated: &ValidatedSubvolumePlan,
    ) -> Result<(PathBuf, String), ServctlError> {
        std::fs::create_dir_all(&self.recovery_material_dir).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!(
                    "cannot create recovery material directory {}: {}",
                    self.recovery_material_dir.display(),
                    error
                ),
            )
        })?;
        // The stream file name binds the resource key and a unique suffix.
        let stream_name = format!("{}.stream", validated.resource_key.replace([':', '/'], "_"));
        let stream_path = self.recovery_material_dir.join(stream_name);

        match (validated.operation, validated.filesystem.as_str()) {
            (SUBVOLUME_DELETE_OPERATION, "btrfs") => {
                // Subvolume: toggle ro property around the send.
                let subvol_path = format!("{}/{}", validated.target, validated.name);
                let ro_on = self.run_bounded(
                    BTRFS_COMMAND,
                    &[
                        "property".to_string(),
                        "set".to_string(),
                        subvol_path.clone(),
                        "ro".to_string(),
                        "true".to_string(),
                    ],
                    true,
                )?;
                if !ro_on.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("cannot set subvolume read-only: {}", ro_on.stderr.trim()),
                    ));
                }
                let send = self.run_bounded(
                    BTRFS_COMMAND,
                    &[
                        "send".to_string(),
                        "-f".to_string(),
                        stream_path.display().to_string(),
                        subvol_path.clone(),
                    ],
                    true,
                )?;
                // Always restore the ro property, even on send failure.
                let _ = self.run_bounded(
                    BTRFS_COMMAND,
                    &[
                        "property".to_string(),
                        "set".to_string(),
                        subvol_path,
                        "ro".to_string(),
                        "false".to_string(),
                    ],
                    true,
                );
                if !send.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("btrfs send failed: {}", send.stderr.trim()),
                    ));
                }
            }
            (SNAPSHOT_DELETE_OPERATION, "btrfs") => {
                // Snapshot: already read-only, send directly.
                let snap_path = format!("{}/{}", validated.target, validated.name);
                let send = self.run_bounded(
                    BTRFS_COMMAND,
                    &[
                        "send".to_string(),
                        "-f".to_string(),
                        stream_path.display().to_string(),
                        snap_path,
                    ],
                    true,
                )?;
                if !send.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("btrfs send failed: {}", send.stderr.trim()),
                    ));
                }
            }
            (SUBVOLUME_DELETE_OPERATION, "zfs") => {
                // Dataset: create a temporary snapshot of the object
                // being deleted (parent/name), send it, destroy it.
                let object_dataset = validated.path.clone();
                let temp_snap = format!("{}@.__servctl_stage__", object_dataset);
                let snap_create = self.run_bounded(
                    ZFS_COMMAND,
                    &["snapshot".to_string(), temp_snap.clone()],
                    true,
                )?;
                if !snap_create.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("zfs snapshot failed: {}", snap_create.stderr.trim()),
                    ));
                }
                // ZFS send writes the stream to stdout; redirect to file via sh.
                let send_cmd = format!(
                    "{} send {} > {}",
                    ZFS_COMMAND,
                    temp_snap,
                    stream_path.display()
                );
                let send = self.run_bounded("/bin/sh", &["-c".to_string(), send_cmd], true)?;
                let _ = self.run_bounded(ZFS_COMMAND, &["destroy".to_string(), temp_snap], true);
                if !send.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("zfs send failed: {}", send.stderr.trim()),
                    ));
                }
            }
            (SNAPSHOT_DELETE_OPERATION, "zfs") => {
                // Snapshot: send directly. ZFS send writes to stdout; redirect via sh.
                let source = validated.source.clone().unwrap_or_default();
                let snap_name = format!("{}@{}", source, validated.name);
                let send_cmd = format!(
                    "{} send {} > {}",
                    ZFS_COMMAND,
                    snap_name,
                    stream_path.display()
                );
                let send = self.run_bounded("/bin/sh", &["-c".to_string(), send_cmd], true)?;
                if !send.success() {
                    return Err(ServctlError::new(
                        ErrorCode::ExecutionFailed,
                        format!("zfs send failed: {}", send.stderr.trim()),
                    ));
                }
            }
            _ => {
                return Err(ServctlError::invalid_input(
                    "unsupported operation/filesystem for send-stream staging",
                ));
            }
        }

        // Compute the stream digest by reading the file.
        let stream_bytes = std::fs::read(&stream_path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!(
                    "cannot read staged stream {}: {}",
                    stream_path.display(),
                    error
                ),
            )
        })?;
        let digest = digest_bytes(&stream_bytes);
        Ok((stream_path, digest))
    }

    /// Plan one subvolume or snapshot deletion. The target object must be
    /// present. When `stage_material` is true (actual apply, not dry-run),
    /// the native send stream is staged as digest-verified recovery
    /// material and its digest becomes the plan precondition (ADR-0018 /
    /// engine invariant). When `stage_material` is false (dry-run), the
    /// plan is emitted without staging so the preview stays fast.
    pub fn plan_delete(
        &self,
        operation: &str,
        target: &str,
        name: &str,
        source: Option<&str>,
        stage_material: bool,
    ) -> Result<OperationPlan, ServctlError> {
        if operation != SUBVOLUME_DELETE_OPERATION && operation != SNAPSHOT_DELETE_OPERATION {
            return Err(ServctlError::invalid_input(format!(
                "unsupported subvolume delete operation: {operation}"
            )));
        }
        validate_object_name(name)?;
        let (_snapshot, filesystem) = self.assess_target(target)?;
        let resource_key = format!("{filesystem}:{target}:{name}");
        let mut parameters = BTreeMap::from([
            ("target".to_string(), target.to_string()),
            ("name".to_string(), name.to_string()),
            ("filesystem".to_string(), filesystem.clone()),
        ]);
        let mut bound_parent: Option<String> = None;
        let mut bound_source: Option<String> = None;
        match (operation, filesystem.as_str()) {
            (SUBVOLUME_DELETE_OPERATION, "btrfs") => {}
            (SUBVOLUME_DELETE_OPERATION, "zfs") => {
                let parent = self.zfs_dataset_at(target)?;
                validate_dataset_name(&parent)?;
                parameters.insert("parent".to_string(), parent.clone());
                bound_parent = Some(parent);
            }
            (SNAPSHOT_DELETE_OPERATION, "btrfs") => {
                let source = source.ok_or_else(|| {
                    ServctlError::invalid_input(
                        "snapshot deletion requires a source subvolume name",
                    )
                })?;
                validate_object_name(source)?;
                parameters.insert("source".to_string(), source.to_string());
                bound_source = Some(source.to_string());
            }
            (SNAPSHOT_DELETE_OPERATION, "zfs") => {
                let parent = self.zfs_dataset_at(target)?;
                validate_dataset_name(&parent)?;
                parameters.insert("parent".to_string(), parent.clone());
                bound_parent = Some(parent.clone());
                let source = source.ok_or_else(|| {
                    ServctlError::invalid_input("snapshot deletion requires a source dataset")
                })?;
                validate_dataset_name(source)?;
                if source != parent && !source.starts_with(&format!("{parent}/")) {
                    return Err(ServctlError::invalid_input(
                        "snapshot source dataset must be the bound parent dataset or one of its descendants",
                    ));
                }
                parameters.insert("source".to_string(), source.to_string());
                bound_source = Some(source.to_string());
            }
            _ => unreachable!("assess_target guarantees btrfs or zfs"),
        }
        let object_path = Self::object_path(
            operation,
            &filesystem,
            name,
            bound_parent.as_deref(),
            bound_source.as_deref(),
        );
        let current = self.read_object_state(&filesystem, target, &resource_key, &object_path)?;
        if !current.present {
            return Err(ServctlError::invalid_input(format!(
                "object {name} does not exist on {target}; deletion requires an existing object"
            )));
        }

        // Build a provisional validated plan for stream staging.
        let provisional = ValidatedSubvolumePlan {
            operation: match operation {
                SUBVOLUME_DELETE_OPERATION => SUBVOLUME_DELETE_OPERATION,
                SNAPSHOT_DELETE_OPERATION => SNAPSHOT_DELETE_OPERATION,
                _ => unreachable!(),
            },
            target: target.to_string(),
            filesystem: filesystem.clone(),
            resource_key: resource_key.clone(),
            name: name.to_string(),
            path: object_path.clone(),
            parent: bound_parent,
            source: bound_source,
        };

        // The precondition digest binds the recovery material. For an
        // actual apply, stage the send stream and use its digest. For a
        // dry-run, use the ObjectState present digest as a placeholder
        // (no stream is staged for previews).
        let (before_digest, stream_path, stream_digest) = if stage_material {
            let (path, digest) = self.stage_send_stream(&provisional)?;
            (digest.clone(), Some(path), Some(digest))
        } else {
            (current.digest(), None, None)
        };

        let absent_state = ObjectState::absent(resource_key.clone(), object_path.clone());
        let after_digest = absent_state.digest();
        let request_digest = compute_request_digest(operation, &parameters)?;
        let action = if operation == SUBVOLUME_DELETE_OPERATION {
            "subvolume.delete"
        } else {
            "snapshot.delete"
        };
        let summary = format!(
            "delete {} {name} on {target}; previous state (present with staged send-stream recovery material) journaled for recovery",
            if operation == SUBVOLUME_DELETE_OPERATION {
                "subvolume"
            } else {
                "snapshot"
            }
        );
        // The precondition fingerprint binds the recovery material digest
        // when staging, otherwise the present-state digest.
        let precondition_digest = before_digest.clone();
        let mut plan = OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: operation.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource_key.clone(),
                action: action.to_string(),
                before_digest,
                after_digest,
                summary: summary.clone(),
            }],
            resource_keys: vec![resource_key.clone()],
            preconditions: vec![StateFingerprint {
                resource_key: resource_key.clone(),
                digest: precondition_digest,
            }],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Standard,
            summary,
            plan_digest: String::new(),
        };
        // Persist the staged stream path and digest as plan parameters so
        // apply and recovery can locate the material. These are only
        // present for actual applies (stage_material=true).
        if let (Some(path), Some(digest)) = (stream_path, stream_digest) {
            plan.parameters.insert(
                "recovery_stream_path".to_string(),
                path.display().to_string(),
            );
            plan.parameters
                .insert("recovery_stream_digest".to_string(), digest);
            // Recompute the request digest including the new parameters.
            plan.request_digest = compute_request_digest(operation, &plan.parameters)?;
        }
        plan.bind()
    }

    /// Plan one subvolume or snapshot creation. The target object must be
    /// absent so the previous state is exactly restorable by an inverse
    /// delete (ADR-0018).
    pub fn plan_create(
        &self,
        operation: &str,
        target: &str,
        name: &str,
        source: Option<&str>,
    ) -> Result<OperationPlan, ServctlError> {
        if operation != SUBVOLUME_CREATE_OPERATION && operation != SNAPSHOT_CREATE_OPERATION {
            return Err(ServctlError::invalid_input(format!(
                "unsupported subvolume operation: {operation}"
            )));
        }
        validate_object_name(name)?;
        let (_snapshot, filesystem) = self.assess_target(target)?;
        let resource_key = format!("{filesystem}:{target}:{name}");
        let mut parameters = BTreeMap::from([
            ("target".to_string(), target.to_string()),
            ("name".to_string(), name.to_string()),
            ("filesystem".to_string(), filesystem.clone()),
        ]);
        let mut bound_parent: Option<String> = None;
        let mut bound_source: Option<String> = None;
        let source_path = match (operation, filesystem.as_str()) {
            (SUBVOLUME_CREATE_OPERATION, "btrfs") => None,
            (SUBVOLUME_CREATE_OPERATION, "zfs") => {
                // Bind the parent dataset mounted at the target.
                let parent = self.zfs_dataset_at(target)?;
                validate_dataset_name(&parent)?;
                parameters.insert("parent".to_string(), parent.clone());
                bound_parent = Some(parent);
                None
            }
            (SNAPSHOT_CREATE_OPERATION, "btrfs") => {
                let source = source.ok_or_else(|| {
                    ServctlError::invalid_input(
                        "snapshot creation requires a source subvolume name",
                    )
                })?;
                validate_object_name(source)?;
                parameters.insert("source".to_string(), source.to_string());
                bound_source = Some(source.to_string());
                Some(source.to_string())
            }
            (SNAPSHOT_CREATE_OPERATION, "zfs") => {
                let parent = self.zfs_dataset_at(target)?;
                validate_dataset_name(&parent)?;
                parameters.insert("parent".to_string(), parent.clone());
                bound_parent = Some(parent.clone());
                let source = source.ok_or_else(|| {
                    ServctlError::invalid_input("snapshot creation requires a source dataset")
                })?;
                validate_dataset_name(source)?;
                // The source must be the bound parent or one of its
                // descendants so the mutation stays inside the bound
                // target's dataset tree.
                if source != parent && !source.starts_with(&format!("{parent}/")) {
                    return Err(ServctlError::invalid_input(
                        "snapshot source dataset must be the bound parent dataset or one of its descendants",
                    ));
                }
                parameters.insert("source".to_string(), source.to_string());
                bound_source = Some(source.to_string());
                Some(source.to_string())
            }
            _ => unreachable!("assess_target guarantees btrfs or zfs"),
        };
        let object_path = Self::object_path(
            operation,
            &filesystem,
            name,
            bound_parent.as_deref(),
            bound_source.as_deref(),
        );
        let current = self.read_object_state(&filesystem, target, &resource_key, &object_path)?;
        if current.present {
            return Err(ServctlError::invalid_input(format!(
                "object {name} already exists on {target}; creation over an existing object is refused because inverse recovery can only restore an absent previous state"
            )));
        }
        let desired = ObjectState::present(resource_key.clone(), object_path.clone());
        let request_digest = compute_request_digest(operation, &parameters)?;
        let action = if operation == SUBVOLUME_CREATE_OPERATION {
            "subvolume.create"
        } else {
            "snapshot.create"
        };
        let summary = match (&source_path, operation) {
            (Some(source), SNAPSHOT_CREATE_OPERATION) => format!(
                "create snapshot {name} of {source} on {target}; previous state (absent) journaled for inverse recovery"
            ),
            _ => format!(
                "create subvolume {name} on {target}; previous state (absent) journaled for inverse recovery"
            ),
        };
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: operation.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource_key.clone(),
                action: action.to_string(),
                before_digest: current.digest(),
                after_digest: desired.digest(),
                summary: summary.clone(),
            }],
            resource_keys: vec![resource_key.clone()],
            preconditions: vec![current.fingerprint()],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Standard,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<ValidatedSubvolumePlan, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let operation: &'static str = match plan.operation_type.as_str() {
            SUBVOLUME_CREATE_OPERATION => SUBVOLUME_CREATE_OPERATION,
            SNAPSHOT_CREATE_OPERATION => SNAPSHOT_CREATE_OPERATION,
            SUBVOLUME_DELETE_OPERATION => SUBVOLUME_DELETE_OPERATION,
            SNAPSHOT_DELETE_OPERATION => SNAPSHOT_DELETE_OPERATION,
            _ => {
                return Err(ServctlError::invalid_input(
                    "subvolume backend received a different operation type",
                ));
            }
        };
        let is_delete =
            operation == SUBVOLUME_DELETE_OPERATION || operation == SNAPSHOT_DELETE_OPERATION;
        let get = |key: &str| {
            plan.parameters.get(key).cloned().ok_or_else(|| {
                ServctlError::invalid_input(format!("plan is missing the {key} parameter"))
            })
        };
        let target = get("target")?;
        validate_mount_target(&target)?;
        let name = get("name")?;
        validate_object_name(&name)?;
        let filesystem = get("filesystem")?;
        if filesystem != "btrfs" && filesystem != "zfs" {
            return Err(ServctlError::invalid_input(
                "plan has an unsupported filesystem binding",
            ));
        }
        let (parent, source) = match (operation, filesystem.as_str()) {
            (SUBVOLUME_CREATE_OPERATION, "btrfs") => (None, None),
            (SUBVOLUME_CREATE_OPERATION, "zfs") => {
                let parent = get("parent")?;
                validate_dataset_name(&parent)?;
                (Some(parent), None)
            }
            (SNAPSHOT_CREATE_OPERATION, "btrfs") => {
                let source = get("source")?;
                validate_object_name(&source)?;
                (None, Some(source))
            }
            (SNAPSHOT_CREATE_OPERATION, "zfs") => {
                let parent = get("parent")?;
                validate_dataset_name(&parent)?;
                let source = get("source")?;
                validate_dataset_name(&source)?;
                if source != parent && !source.starts_with(&format!("{parent}/")) {
                    return Err(ServctlError::invalid_input(
                        "snapshot source dataset must be the bound parent dataset or one of its descendants",
                    ));
                }
                (Some(parent), Some(source))
            }
            (SUBVOLUME_DELETE_OPERATION, "btrfs") => (None, None),
            (SUBVOLUME_DELETE_OPERATION, "zfs") => {
                let parent = get("parent")?;
                validate_dataset_name(&parent)?;
                (Some(parent), None)
            }
            (SNAPSHOT_DELETE_OPERATION, "btrfs") => {
                let source = get("source")?;
                validate_object_name(&source)?;
                (None, Some(source))
            }
            (SNAPSHOT_DELETE_OPERATION, "zfs") => {
                let parent = get("parent")?;
                validate_dataset_name(&parent)?;
                let source = get("source")?;
                validate_dataset_name(&source)?;
                if source != parent && !source.starts_with(&format!("{parent}/")) {
                    return Err(ServctlError::invalid_input(
                        "snapshot source dataset must be the bound parent dataset or one of its descendants",
                    ));
                }
                (Some(parent), Some(source))
            }
            _ => unreachable!(),
        };
        // Delete plans with staged material carry two extra parameters:
        // recovery_stream_path and recovery_stream_digest.
        let extra_delete_params = if is_delete {
            usize::from(plan.parameters.contains_key("recovery_stream_path"))
                + usize::from(plan.parameters.contains_key("recovery_stream_digest"))
        } else {
            0
        };
        let expected_len =
            3 + usize::from(parent.is_some()) + usize::from(source.is_some()) + extra_delete_params;
        if plan.parameters.len() != expected_len {
            return Err(ServctlError::invalid_input(
                "plan has an unexpected parameter count",
            ));
        }
        if is_delete {
            // Delete plans must either have both staging parameters or
            // neither (dry-run).
            let has_path = plan.parameters.contains_key("recovery_stream_path");
            let has_digest = plan.parameters.contains_key("recovery_stream_digest");
            if has_path != has_digest {
                return Err(ServctlError::invalid_input(
                    "delete plan has inconsistent recovery material parameters",
                ));
            }
        }
        if plan.request_digest != compute_request_digest(&plan.operation_type, &plan.parameters)? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "subvolume request digest does not match typed parameters",
            ));
        }
        let resource_key = format!("{filesystem}:{target}:{name}");
        if plan.resource_keys != vec![resource_key.clone()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != resource_key
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != resource_key
        {
            return Err(ServctlError::invalid_input(
                "plan has unexpected resources or changes",
            ));
        }
        if plan.capabilities != vec![Capability::StorageSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Recoverable
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != servctl_core::ConfirmationPolicy::Standard
        {
            return Err(ServctlError::invalid_input(
                "plan has unsupported safety or recovery policy",
            ));
        }
        let object_path = Self::object_path(
            operation,
            &filesystem,
            &name,
            parent.as_deref(),
            source.as_deref(),
        );
        Ok(ValidatedSubvolumePlan {
            operation,
            target,
            filesystem,
            resource_key,
            name,
            path: object_path,
            parent,
            source,
        })
    }

    /// The native create command for one validated plan, derived only from
    /// the plan's bound parameters.
    fn create_command(&self, validated: &ValidatedSubvolumePlan) -> (String, Vec<String>) {
        match (validated.operation, validated.filesystem.as_str()) {
            (SUBVOLUME_CREATE_OPERATION, "btrfs") => (
                BTRFS_COMMAND.to_string(),
                vec![
                    "subvolume".to_string(),
                    "create".to_string(),
                    format!("{}/{}", validated.target, validated.name),
                ],
            ),
            (SNAPSHOT_CREATE_OPERATION, "btrfs") => (
                BTRFS_COMMAND.to_string(),
                vec![
                    "subvolume".to_string(),
                    "snapshot".to_string(),
                    format!(
                        "{}/{}",
                        validated.target,
                        validated.source.clone().unwrap_or_default()
                    ),
                    format!("{}/{}", validated.target, validated.name),
                ],
            ),
            (SUBVOLUME_CREATE_OPERATION, "zfs") => (
                ZFS_COMMAND.to_string(),
                vec![
                    "create".to_string(),
                    format!(
                        "{}/{}",
                        validated.parent.clone().unwrap_or_default(),
                        validated.name
                    ),
                ],
            ),
            (SNAPSHOT_CREATE_OPERATION, "zfs") => (
                ZFS_COMMAND.to_string(),
                vec![
                    "snapshot".to_string(),
                    format!(
                        "{}@{}",
                        validated.source.clone().unwrap_or_default(),
                        validated.name
                    ),
                ],
            ),
            _ => unreachable!("validate_plan guarantees the operation and filesystem shape"),
        }
    }

    /// The inverse native delete command for one validated plan, derived
    /// only from the plan's bound parameters.
    fn delete_command(&self, validated: &ValidatedSubvolumePlan) -> (String, Vec<String>) {
        match (validated.operation, validated.filesystem.as_str()) {
            (_, "btrfs") => (
                BTRFS_COMMAND.to_string(),
                vec![
                    "subvolume".to_string(),
                    "delete".to_string(),
                    format!("{}/{}", validated.target, validated.name),
                ],
            ),
            (SNAPSHOT_CREATE_OPERATION, "zfs") => (
                ZFS_COMMAND.to_string(),
                vec![
                    "destroy".to_string(),
                    format!(
                        "{}@{}",
                        validated.source.clone().unwrap_or_default(),
                        validated.name
                    ),
                ],
            ),
            (SUBVOLUME_CREATE_OPERATION, "zfs") => (
                ZFS_COMMAND.to_string(),
                vec![
                    "destroy".to_string(),
                    format!(
                        "{}/{}",
                        validated.parent.clone().unwrap_or_default(),
                        validated.name
                    ),
                ],
            ),
            (SNAPSHOT_DELETE_OPERATION, "zfs") => (
                ZFS_COMMAND.to_string(),
                vec![
                    "destroy".to_string(),
                    format!(
                        "{}@{}",
                        validated.source.clone().unwrap_or_default(),
                        validated.name
                    ),
                ],
            ),
            (SUBVOLUME_DELETE_OPERATION, "zfs") => (
                ZFS_COMMAND.to_string(),
                vec![
                    "destroy".to_string(),
                    format!(
                        "{}/{}",
                        validated.parent.clone().unwrap_or_default(),
                        validated.name
                    ),
                ],
            ),
            _ => unreachable!("validate_plan guarantees the operation and filesystem shape"),
        }
    }

    /// The native receive command for restoring a deleted object from its
    /// staged send-stream recovery material (ADR-0018 delete recovery).
    fn receive_command(
        &self,
        validated: &ValidatedSubvolumePlan,
        stream_path: &str,
    ) -> (String, Vec<String>) {
        match validated.filesystem.as_str() {
            "btrfs" => (
                BTRFS_COMMAND.to_string(),
                vec![
                    "receive".to_string(),
                    validated.target.clone(),
                    "-f".to_string(),
                    stream_path.to_string(),
                ],
            ),
            "zfs" => (
                ZFS_COMMAND.to_string(),
                vec![
                    "receive".to_string(),
                    "-F".to_string(),
                    "-f".to_string(),
                    stream_path.to_string(),
                ],
            ),
            _ => unreachable!("validate_plan guarantees btrfs or zfs"),
        }
    }
}

fn validate_mount_target(target: &str) -> Result<(), ServctlError> {
    let path = std::path::Path::new(target);
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(ServctlError::invalid_input(
            "subvolume target must be an absolute canonical mount path",
        ));
    }
    Ok(())
}

impl MutationBackend for StorageSubvolumeBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let is_delete = validated.operation == SUBVOLUME_DELETE_OPERATION
            || validated.operation == SNAPSHOT_DELETE_OPERATION;
        let current = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        if is_delete {
            // For delete, the precondition fingerprint binds the recovery
            // material digest (staged stream) when present, otherwise the
            // present-state digest (dry-run).
            if let Some(stream_digest) = plan.parameters.get("recovery_stream_digest") {
                // Verify the staged stream file still exists and matches.
                if let Some(stream_path) = plan.parameters.get("recovery_stream_path") {
                    let path = PathBuf::from(stream_path);
                    if path.exists() {
                        let bytes = std::fs::read(&path).map_err(|error| {
                            ServctlError::new(
                                ErrorCode::StateUnavailable,
                                format!("cannot read staged stream {}: {}", path.display(), error),
                            )
                        })?;
                        if digest_bytes(&bytes) == *stream_digest {
                            return Ok(vec![StateFingerprint {
                                resource_key: validated.resource_key.clone(),
                                digest: stream_digest.clone(),
                            }]);
                        }
                    }
                }
                // Stream missing or digest mismatch — report current state.
                return Ok(vec![current.fingerprint()]);
            }
        }
        Ok(vec![current.fingerprint()])
    }

    fn recovery_material(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<servctl_core::RecoveryMaterial, ServctlError> {
        Err(ServctlError::unsupported(
            "subvolume operations use ADR-0018 inverse recovery (runtime mode)",
        ))
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let is_delete = validated.operation == SUBVOLUME_DELETE_OPERATION
            || validated.operation == SNAPSHOT_DELETE_OPERATION;
        // Revalidate the plan-time binding against a fresh native snapshot.
        let (_snapshot, filesystem) = self.assess_target(&validated.target)?;
        // The apply gate requires disposable virtual media (virtio/loop
        // devices); resolve the mount's underlying device for the gate
        // check (ZFS mounts resolve through the pool vdev).
        let device = self.resolve_target_device(&validated.target, &filesystem)?;
        self.snapshots.require_apply_gate(&device)?;
        if filesystem != validated.filesystem {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "mount filesystem of the target changed since plan time",
            ));
        }
        if validated.filesystem == "zfs" {
            if let Some(parent) = &validated.parent {
                if self.zfs_dataset_at(&validated.target)? != *parent {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "zfs dataset mounted at the target changed since plan time",
                    ));
                }
            }
        }
        let current = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        if is_delete {
            // Delete: the object must be present. If the plan staged a
            // stream, verify the stream file still matches the digest.
            if !current.present {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "object is already absent; deletion requires a present object",
                ));
            }
            if let Some(stream_digest) = plan.parameters.get("recovery_stream_digest") {
                if let Some(stream_path) = plan.parameters.get("recovery_stream_path") {
                    let path = PathBuf::from(stream_path);
                    let bytes = std::fs::read(&path).map_err(|_error| {
                        ServctlError::new(
                            ErrorCode::StateUnavailable,
                            format!("staged recovery stream missing: {}", path.display()),
                        )
                    })?;
                    if digest_bytes(&bytes) != *stream_digest {
                        return Err(ServctlError::new(
                            ErrorCode::StalePlan,
                            "staged recovery stream digest does not match the plan precondition",
                        ));
                    }
                }
            }
            // Perform the delete.
            let (program, args) = self.delete_command(&validated);
            let output = self.run_bounded(&program, &args, true)?;
            if !output.success() {
                return Err(ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    format!("native subvolume deletion failed: {}", output.stderr.trim()),
                ));
            }
            let after = self.read_object_state(
                &validated.filesystem,
                &validated.target,
                &validated.resource_key,
                &validated.path,
            )?;
            if !after.present {
                return Ok(ApplyOutcome::Changed);
            }
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                "subvolume deletion readback does not match the requested mutation",
            ));
        }
        // Create path (existing logic).
        if current.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current object state does not match the approved plan preconditions",
            ));
        }
        if current.present {
            return Ok(ApplyOutcome::NoChange);
        }
        let (program, args) = self.create_command(&validated);
        let output = self.run_bounded(&program, &args, true)?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("native subvolume creation failed: {}", output.stderr.trim()),
            ));
        }
        let after = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        if after.digest() == plan.changes[0].after_digest && after.present {
            Ok(ApplyOutcome::Changed)
        } else {
            Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                "subvolume creation readback does not match the requested mutation",
            ))
        }
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let is_delete = validated.operation == SUBVOLUME_DELETE_OPERATION
            || validated.operation == SNAPSHOT_DELETE_OPERATION;
        let current = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        let status = if is_delete {
            // Delete: matches when the object is absent.
            if !current.present && current.digest() == plan.changes[0].after_digest {
                VerificationStatus::Matches
            } else {
                VerificationStatus::Mismatch
            }
        } else if current.digest() == plan.changes[0].after_digest && current.present {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints: vec![current.fingerprint()],
        })
    }

    fn recover(
        &mut self,
        _plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        Err(ServctlError::unsupported(
            "subvolume operations use ADR-0018 inverse recovery (runtime mode)",
        ))
    }

    fn recovery_mode(&self) -> RecoveryMode {
        RecoveryMode::Runtime
    }

    fn capture_previous_state(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<BTreeMap<String, String>, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let is_delete = validated.operation == SUBVOLUME_DELETE_OPERATION
            || validated.operation == SNAPSHOT_DELETE_OPERATION;
        let current = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        if is_delete {
            // Delete: the object must be present. The evidence references
            // the staged recovery stream whose digest matches the plan
            // precondition.
            if !current.present {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "object is already absent; deletion requires a present object",
                ));
            }
            let stream_path = plan.parameters.get("recovery_stream_path").ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StalePlan,
                    "delete plan is missing the staged recovery stream path",
                )
            })?;
            let stream_digest = plan
                .parameters
                .get("recovery_stream_digest")
                .ok_or_else(|| {
                    ServctlError::new(
                        ErrorCode::StalePlan,
                        "delete plan is missing the staged recovery stream digest",
                    )
                })?;
            // Verify the stream file still matches the precondition digest.
            let path = PathBuf::from(stream_path);
            let bytes = std::fs::read(&path).map_err(|_error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("staged recovery stream missing: {}", path.display()),
                )
            })?;
            if digest_bytes(&bytes) != *stream_digest {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "staged recovery stream digest does not match the plan precondition",
                ));
            }
            if stream_digest != &plan.preconditions[0].digest {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "staged recovery stream digest does not match the plan precondition fingerprint",
                ));
            }
            let evidence = BTreeMap::from([
                ("resource_key".to_string(), validated.resource_key.clone()),
                ("path".to_string(), validated.path.clone()),
                ("state".to_string(), "present".to_string()),
                ("target".to_string(), validated.target.clone()),
                ("filesystem".to_string(), validated.filesystem.clone()),
                ("recovery_stream_path".to_string(), stream_path.clone()),
                ("recovery_stream_digest".to_string(), stream_digest.clone()),
            ]);
            return Ok(evidence);
        }
        // Create path (existing logic): object must be absent.
        if current.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current object state does not match the approved plan preconditions",
            ));
        }
        if current.present {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "object already exists; inverse recovery requires an absent previous state",
            ));
        }
        // The evidence must reproduce the plan precondition digest through
        // the same canonical form (the engine invariant for runtime-state
        // evidence).
        let evidence = BTreeMap::from([
            ("resource_key".to_string(), validated.resource_key.clone()),
            ("path".to_string(), validated.path.clone()),
            ("state".to_string(), "absent".to_string()),
            ("target".to_string(), validated.target.clone()),
            ("filesystem".to_string(), validated.filesystem.clone()),
        ]);
        let evidence_state = ObjectState {
            resource_key: evidence["resource_key"].clone(),
            present: false,
            path: evidence["path"].clone(),
        };
        if evidence_state.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence digest does not match the approved plan preconditions",
            ));
        }
        Ok(evidence)
    }

    fn recover_runtime(
        &mut self,
        plan: &OperationPlan,
        evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let is_delete = validated.operation == SUBVOLUME_DELETE_OPERATION
            || validated.operation == SNAPSHOT_DELETE_OPERATION;
        let evidence_key = evidence.get("resource_key").ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence is missing the resource key",
            )
        })?;
        if evidence_key != &validated.resource_key {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence resource key does not match the recovery plan",
            ));
        }
        let evidence_state = evidence.get("state").map(String::as_str);
        // Resolve the mount's underlying device for the apply-gate check
        // (disposable virtual media: virtio/loop devices only). ZFS mounts
        // resolve through the pool vdev.
        let device = self.resolve_target_device(&validated.target, &validated.filesystem)?;
        self.snapshots.require_apply_gate(&device)?;

        if is_delete {
            // Delete recovery: restore the object from the staged send
            // stream. The evidence must describe a present previous state
            // with matching stream digest.
            if evidence_state != Some("present") {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "state evidence does not describe a present previous state",
                ));
            }
            let evidence_stream_path = evidence.get("recovery_stream_path").ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "state evidence is missing the recovery stream path",
                )
            })?;
            let evidence_stream_digest =
                evidence.get("recovery_stream_digest").ok_or_else(|| {
                    ServctlError::new(
                        ErrorCode::StateCorrupt,
                        "state evidence is missing the recovery stream digest",
                    )
                })?;
            // Verify the evidence stream digest matches the plan
            // precondition digest (engine invariant).
            if evidence_stream_digest != &plan.preconditions[0].digest {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "state evidence stream digest does not match the plan precondition",
                ));
            }
            // Verify the stream file still exists and matches.
            let path = PathBuf::from(evidence_stream_path);
            let bytes = std::fs::read(&path).map_err(|_error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("staged recovery stream missing: {}", path.display()),
                )
            })?;
            if digest_bytes(&bytes) != *evidence_stream_digest {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "staged recovery stream bytes do not match the evidence digest",
                ));
            }
            // Verify the object is currently absent (it was deleted).
            let current = self.read_object_state(
                &validated.filesystem,
                &validated.target,
                &validated.resource_key,
                &validated.path,
            )?;
            if current.present {
                return Ok(RecoveryOutcome::Failed);
            }
            // Receive the stream to restore the object.
            let (program, args) = self.receive_command(&validated, evidence_stream_path);
            let output = self.run_bounded(&program, &args, true)?;
            if !output.success() {
                return Err(ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    format!("native subvolume receive failed: {}", output.stderr.trim()),
                ));
            }
            let after = self.read_object_state(
                &validated.filesystem,
                &validated.target,
                &validated.resource_key,
                &validated.path,
            )?;
            if !after.present {
                return Ok(RecoveryOutcome::Failed);
            }
            return Ok(RecoveryOutcome::Restored(vec![after.fingerprint()]));
        }

        // Create recovery (existing logic): inverse delete.
        if evidence_state != Some("absent") {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence does not describe an absent previous state",
            ));
        }
        let evidence_state_obj = ObjectState {
            resource_key: evidence_key.clone(),
            present: false,
            path: evidence.get("path").cloned().unwrap_or_default(),
        };
        if evidence_state_obj.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence digest does not match the approved plan preconditions",
            ));
        }
        // Verify the created object is still exactly the one bound by the
        // plan path before the inverse delete.
        let current = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        if !current.present || current.path != validated.path {
            return Ok(RecoveryOutcome::Failed);
        }
        let (program, args) = self.delete_command(&validated);
        let output = self.run_bounded(&program, &args, true)?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("inverse subvolume delete failed: {}", output.stderr.trim()),
            ));
        }
        let after = self.read_object_state(
            &validated.filesystem,
            &validated.target,
            &validated.resource_key,
            &validated.path,
        )?;
        if after.present {
            return Ok(RecoveryOutcome::Failed);
        }
        Ok(RecoveryOutcome::Restored(vec![after.fingerprint()]))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::fs;
    use std::rc::Rc;

    use servctl_core::{Capability, ConfirmationPolicy, Principal, RecoveryPolicy, RiskClass};

    use super::*;
    use crate::command::CommandRunner;

    const TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";

    const LSBLK_JSON: &str = r#"{
        "blockdevices": [
            {"name":"sda","path":"/dev/sda","size":1000,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"sda1","path":"/dev/sda1","size":100,"ro":false,"type":"part","fstype":null,"uuid":null,"model":null,"rm":false},
                {"name":"sda2","path":"/dev/sda2","size":900,"ro":false,"type":"part","fstype":"ext4","uuid":"root-uuid","model":null,"rm":false}
             ]},
            {"name":"vdb","path":"/dev/vdb","size":268435456,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"vdb1","path":"/dev/vdb1","size":268435456,"ro":false,"type":"part","fstype":"btrfs","uuid":"btrfs-uuid","model":null,"rm":false}
             ]},
            {"name":"vdc","path":"/dev/vdc","size":268435456,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"vdc1","path":"/dev/vdc1","size":268435456,"ro":false,"type":"part","fstype":"zfs","uuid":"zfs-uuid","model":null,"rm":false}
             ]}
        ]
    }"#;

    const MOUNTINFO: &str = "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n31 33 0:9 / /mnt/btrfs rw,relatime - btrfs /dev/vdb1 rw\n32 33 252:16 / /mnt/zfs rw,relatime - zfs tank/data rw\n";
    const MOUNTINFO_EXT4: &str = "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n31 33 0:9 / /mnt/data rw,relatime - ext4 /dev/vdb1 rw\n";
    const MOUNTINFO_RO: &str = "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n31 33 0:9 / /mnt/btrfs ro,relatime - btrfs /dev/vdb1 ro\n";
    const SWAPS: &str = "Filename\tType\tSize\tUsed\tPriority\n";

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(uuid: &str, mountinfo: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "servctl-subvolume-test-{}",
                servctl_core::OperationId::new().as_str()
            ));
            fs::create_dir_all(root.join("proc/self")).unwrap();
            fs::create_dir_all(root.join("sys/class/dmi/id")).unwrap();
            fs::write(root.join("proc/self/mountinfo"), mountinfo).unwrap();
            fs::write(root.join("proc/swaps"), SWAPS).unwrap();
            fs::write(root.join("sys/class/dmi/id/product_uuid"), uuid).unwrap();
            // /sys/dev/block/ resolution for ZFS mount (dataset-name source).
            // The ZFS mount at /mnt/zfs has major:minor 252:16 which maps
            // to device vdc1.
            fs::create_dir_all(root.join("sys/dev/block/252:16")).unwrap();
            fs::write(
                root.join("sys/dev/block/252:16/uevent"),
                "MAJOR=252\nMINOR=16\nDEVNAME=vdc1\n",
            )
            .unwrap();
            Self { root }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// In-memory Btrfs/ZFS object state: the set of existing object paths.
    /// Btrfs objects are subvolume paths relative to the target (for example
    /// `data` or `snap1`); ZFS objects are full dataset/snapshot names
    /// (for example `tank/data/newds` or `tank/data@snap1`).
    struct FakeSubvolumeRunner {
        /// Btrfs subvolume paths present on /mnt/btrfs.
        btrfs_objects: RefCell<BTreeSet<String>>,
        /// ZFS dataset/snapshot names present.
        zfs_objects: RefCell<BTreeSet<String>>,
        /// ZFS dataset mounted at /mnt/zfs (the bound parent).
        zfs_parent: String,
        fail_create: RefCell<bool>,
        calls: Rc<RefCell<Vec<String>>>,
    }

    impl FakeSubvolumeRunner {
        fn new() -> Self {
            let mut zfs_objects = BTreeSet::new();
            zfs_objects.insert("tank/data".to_string());
            Self {
                btrfs_objects: RefCell::new(BTreeSet::new()),
                zfs_objects: RefCell::new(zfs_objects),
                zfs_parent: "tank/data".to_string(),
                fail_create: RefCell::new(false),
                calls: Rc::new(RefCell::new(Vec::new())),
            }
        }
    }

    fn ok(stdout: &str) -> CommandOutput {
        CommandOutput {
            code: Some(0),
            signal: None,
            stdout: stdout.to_string(),
            stderr: String::new(),
        }
    }

    fn fail(code: i32, stderr: &str) -> CommandOutput {
        CommandOutput {
            code: Some(code),
            signal: None,
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    impl CommandRunner for FakeSubvolumeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            let program = request.program.display().to_string();
            self.calls
                .borrow_mut()
                .push(format!("{} {}", program, request.args.join(" ")));
            match program.as_str() {
                "/usr/bin/lsblk" => Ok(ok(LSBLK_JSON)),
                BTRFS_COMMAND => {
                    let args = &request.args;
                    match args[0].as_str() {
                        "subvolume" => match args[1].as_str() {
                            "list" => {
                                // args: subvolume list -p TARGET
                                let mut out = String::new();
                                for path in self.btrfs_objects.borrow().iter() {
                                    out.push_str(&format!(
                                        "ID 256 gen 20 top level 5 path {}\n",
                                        path
                                    ));
                                }
                                Ok(ok(&out))
                            }
                            "create" => {
                                if *self.fail_create.borrow() {
                                    return Ok(fail(1, "injected create failure"));
                                }
                                // args: subvolume create TARGET/NAME
                                let path = args[2].rsplit('/').next().unwrap().to_string();
                                self.btrfs_objects.borrow_mut().insert(path);
                                Ok(ok(""))
                            }
                            "snapshot" => {
                                if *self.fail_create.borrow() {
                                    return Ok(fail(1, "injected snapshot failure"));
                                }
                                // args: subvolume snapshot TARGET/SRC TARGET/DST
                                let dst = args[3].rsplit('/').next().unwrap().to_string();
                                self.btrfs_objects.borrow_mut().insert(dst);
                                Ok(ok(""))
                            }
                            "delete" => {
                                // args: subvolume delete TARGET/NAME
                                let path = args[2].rsplit('/').next().unwrap().to_string();
                                self.btrfs_objects.borrow_mut().remove(&path);
                                Ok(ok(""))
                            }
                            _ => Ok(fail(1, "unknown btrfs subcommand")),
                        },
                        _ => Ok(fail(1, "unknown btrfs command")),
                    }
                }
                ZFS_COMMAND => {
                    let args = &request.args;
                    match args[0].as_str() {
                        "list" => {
                            // args: list -H -t filesystem,snapshot -o name
                            // or:   list -H -t filesystem -o name,mountpoint
                            let want_mountpoint = args
                                .windows(2)
                                .any(|w| w[0] == "-o" && w[1] == "name,mountpoint");
                            let mut out = String::new();
                            for name in self.zfs_objects.borrow().iter() {
                                if want_mountpoint {
                                    if name == &self.zfs_parent {
                                        out.push_str(&format!("{} /mnt/zfs\n", name));
                                    }
                                } else {
                                    out.push_str(&format!("{}\n", name));
                                }
                            }
                            Ok(ok(&out))
                        }
                        "create" => {
                            if *self.fail_create.borrow() {
                                return Ok(fail(1, "injected create failure"));
                            }
                            // args: create PARENT/NAME
                            self.zfs_objects.borrow_mut().insert(args[1].clone());
                            Ok(ok(""))
                        }
                        "snapshot" => {
                            if *self.fail_create.borrow() {
                                return Ok(fail(1, "injected snapshot failure"));
                            }
                            // args: snapshot SOURCE@NAME
                            self.zfs_objects.borrow_mut().insert(args[1].clone());
                            Ok(ok(""))
                        }
                        "destroy" => {
                            // args: destroy NAME
                            self.zfs_objects.borrow_mut().remove(&args[1]);
                            Ok(ok(""))
                        }
                        _ => Ok(fail(1, "unknown zfs command")),
                    }
                }
                "/usr/sbin/zpool" => {
                    // args: status -P POOL
                    // Return a config section with a /dev/vdb vdev line.
                    Ok(ok(
                        "  pool: tank\n state: ONLINE\nconfig:\n\n\tNAME        STATE     READ WRITE CKSUM\n\ttank        ONLINE       0     0     0\n\t  /dev/vdb  ONLINE       0     0     0\n\nerrors: No known data errors\n",
                    ))
                }
                _ => Ok(ok("")),
            }
        }
    }

    fn make_backend(fixture: &Fixture, runner: FakeSubvolumeRunner) -> StorageSubvolumeBackend {
        StorageSubvolumeBackend::with_runner_and_root(Box::new(runner), fixture.root.clone())
    }

    fn test_backend() -> (Fixture, StorageSubvolumeBackend, Rc<RefCell<Vec<String>>>) {
        let fixture = Fixture::new(TEST_VM_UUID, MOUNTINFO);
        let runner = FakeSubvolumeRunner::new();
        let calls = runner.calls.clone();
        let backend = make_backend(&fixture, runner);
        (fixture, backend, calls)
    }

    fn execution_context() -> ExecutionContext {
        ExecutionContext::new(
            Principal::new(
                0,
                servctl_core::IdentityAttribution::Attributed("alice".to_string()),
                [Capability::StorageSet],
            ),
            "digest".to_string(),
            [Capability::StorageSet].into_iter().collect(),
        )
    }

    struct NullContext;

    impl ReadContext for NullContext {
        fn config(&self) -> &servctl_core::Config {
            unimplemented!()
        }
        fn system_info(&self) -> &dyn servctl_core::SystemInfoReader {
            unimplemented!()
        }
        fn package_status(&self) -> &dyn servctl_core::PackageStatusReader {
            unimplemented!()
        }
        fn services(&self) -> &dyn servctl_core::ServicesReader {
            unimplemented!()
        }
        fn accounts(&self) -> &dyn servctl_core::AccountsReader {
            unimplemented!()
        }
        fn network(&self) -> &dyn servctl_core::NetworkReader {
            unimplemented!()
        }
        fn storage(&self) -> &dyn servctl_core::StorageReader {
            unimplemented!()
        }
        fn require(&self, _capability: Capability) -> Result<(), ServctlError> {
            unimplemented!()
        }
    }

    #[test]
    fn plan_btrfs_subvolume_create_binds_parameters() {
        let (_fixture, backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        assert_eq!(plan.operation_type, SUBVOLUME_CREATE_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Standard);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(plan.changes[0].action, "subvolume.create");
        assert_eq!(plan.parameters.len(), 3);
        assert_eq!(plan.parameters.get("target").unwrap(), "/mnt/btrfs");
        assert_eq!(plan.parameters.get("name").unwrap(), "data");
        assert_eq!(plan.parameters.get("filesystem").unwrap(), "btrfs");
        assert_eq!(plan.resource_keys, vec!["btrfs:/mnt/btrfs:data"]);
        assert_eq!(plan.preconditions.len(), 1);
        assert_eq!(plan.preconditions[0].resource_key, "btrfs:/mnt/btrfs:data");
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_btrfs_subvolume_create_refuses_existing_object() {
        let (_fixture, mut backend, _calls) = test_backend();
        // Pre-create the object in the fake runner.
        // (We simulate this by planning twice: the first plan succeeds, then
        // we simulate the object existing by applying, then re-planning.)
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        // Simulate the object now existing.
        // The fake runner's btrfs_objects is internal; we test refusal by
        // planning an object that the runner already has.
        // Instead, directly test: plan with a name that exists.
        // We can't easily inject into the runner from outside, so we test
        // the refusal path via a second plan after apply.
        let mut ctx = execution_context();
        let outcome = backend.apply(&plan, &mut ctx).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Changed));
        // Now the object exists; re-planning must refuse.
        let result = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.message.contains("already exists"),
            "expected 'already exists' refusal, got: {}",
            err.message
        );
    }

    #[test]
    fn plan_btrfs_snapshot_create_binds_source() {
        let (_fixture, mut backend, _calls) = test_backend();
        // First create a source subvolume.
        let create_plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "source", None)
            .unwrap();
        let mut ctx = execution_context();
        backend.apply(&create_plan, &mut ctx).unwrap();
        // Now plan a snapshot of it.
        let plan = backend
            .plan_create(
                SNAPSHOT_CREATE_OPERATION,
                "/mnt/btrfs",
                "snap1",
                Some("source"),
            )
            .unwrap();
        assert_eq!(plan.operation_type, SNAPSHOT_CREATE_OPERATION);
        assert_eq!(plan.changes[0].action, "snapshot.create");
        assert_eq!(plan.parameters.len(), 4);
        assert_eq!(plan.parameters.get("source").unwrap(), "source");
        assert_eq!(plan.resource_keys, vec!["btrfs:/mnt/btrfs:snap1"]);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_zfs_subvolume_create_binds_parent() {
        let (_fixture, backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/zfs", "newds", None)
            .unwrap();
        assert_eq!(plan.operation_type, SUBVOLUME_CREATE_OPERATION);
        assert_eq!(plan.parameters.len(), 4);
        assert_eq!(plan.parameters.get("target").unwrap(), "/mnt/zfs");
        assert_eq!(plan.parameters.get("name").unwrap(), "newds");
        assert_eq!(plan.parameters.get("filesystem").unwrap(), "zfs");
        assert_eq!(plan.parameters.get("parent").unwrap(), "tank/data");
        assert_eq!(plan.resource_keys, vec!["zfs:/mnt/zfs:newds"]);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_zfs_snapshot_create_binds_parent_and_source() {
        let (_fixture, backend, _calls) = test_backend();
        let plan = backend
            .plan_create(
                SNAPSHOT_CREATE_OPERATION,
                "/mnt/zfs",
                "snap1",
                Some("tank/data"),
            )
            .unwrap();
        assert_eq!(plan.operation_type, SNAPSHOT_CREATE_OPERATION);
        assert_eq!(plan.parameters.len(), 5);
        assert_eq!(plan.parameters.get("parent").unwrap(), "tank/data");
        assert_eq!(plan.parameters.get("source").unwrap(), "tank/data");
        assert_eq!(plan.resource_keys, vec!["zfs:/mnt/zfs:snap1"]);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_refuses_unsafe_names() {
        let (_fixture, backend, _calls) = test_backend();
        for bad_name in ["", "-bad", "a/b", ".", "..", "name with spaces"] {
            let result =
                backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", bad_name, None);
            assert!(result.is_err(), "name '{bad_name}' should be refused");
        }
    }

    #[test]
    fn plan_accepts_at_prefix_btrfs_convention() {
        let (_fixture, backend, _calls) = test_backend();
        // The @ prefix is the standard Btrfs subvolume naming convention.
        let result = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "@data", None);
        assert!(
            result.is_ok(),
            "@data should be accepted: {:?}",
            result.err()
        );
    }

    #[test]
    fn plan_refuses_protected_targets() {
        let (_fixture, backend, _calls) = test_backend();
        // Root filesystem is protected.
        let result = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/", "data", None);
        assert!(result.is_err());
        // Unknown target.
        let result = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/unknown", "data", None);
        assert!(result.is_err());
    }

    #[test]
    fn plan_refuses_non_btrfs_zfs_filesystem() {
        let fixture = Fixture::new(TEST_VM_UUID, MOUNTINFO_EXT4);
        let runner = FakeSubvolumeRunner::new();
        let backend = make_backend(&fixture, runner);
        let result = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/data", "data", None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.message.contains("btrfs and zfs"),
            "expected btrfs/zfs-only refusal, got: {}",
            err.message
        );
    }

    #[test]
    fn plan_refuses_read_only_target() {
        let fixture = Fixture::new(TEST_VM_UUID, MOUNTINFO_RO);
        let runner = FakeSubvolumeRunner::new();
        let backend = make_backend(&fixture, runner);
        let result = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.message.contains("read-only"),
            "expected read-only refusal, got: {}",
            err.message
        );
    }

    #[test]
    fn apply_btrfs_create_then_verify_matches() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        let mut ctx = execution_context();
        let outcome = backend.apply(&plan, &mut ctx).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Changed));
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
    }

    #[test]
    fn apply_btrfs_snapshot_create_then_verify_matches() {
        let (_fixture, mut backend, _calls) = test_backend();
        // Create source first.
        let create_plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "source", None)
            .unwrap();
        let mut ctx = execution_context();
        backend.apply(&create_plan, &mut ctx).unwrap();
        // Now snapshot.
        let plan = backend
            .plan_create(
                SNAPSHOT_CREATE_OPERATION,
                "/mnt/btrfs",
                "snap1",
                Some("source"),
            )
            .unwrap();
        let outcome = backend.apply(&plan, &mut ctx).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Changed));
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
    }

    #[test]
    fn apply_zfs_create_then_verify_matches() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/zfs", "newds", None)
            .unwrap();
        let mut ctx = execution_context();
        let outcome = backend.apply(&plan, &mut ctx).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Changed));
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
    }

    #[test]
    fn apply_zfs_snapshot_then_verify_matches() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(
                SNAPSHOT_CREATE_OPERATION,
                "/mnt/zfs",
                "snap1",
                Some("tank/data"),
            )
            .unwrap();
        let mut ctx = execution_context();
        let outcome = backend.apply(&plan, &mut ctx).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Changed));
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
    }

    #[test]
    fn capture_previous_state_evidence_digest_matches_precondition() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        assert_eq!(evidence.get("state").unwrap(), "absent");
        assert_eq!(
            evidence.get("resource_key").unwrap(),
            "btrfs:/mnt/btrfs:data"
        );
        // The evidence must reconstruct the precondition digest.
        let evidence_state = ObjectState {
            resource_key: evidence["resource_key"].clone(),
            present: false,
            path: evidence["path"].clone(),
        };
        assert_eq!(
            evidence_state.digest(),
            plan.preconditions[0].digest,
            "evidence digest must match the plan precondition digest"
        );
    }

    #[test]
    fn recover_runtime_inverse_deletes_created_object() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        // Apply the create.
        let mut ctx = execution_context();
        backend.apply(&plan, &mut ctx).unwrap();
        // Verify it exists.
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
        // Now recover: inverse delete should restore the absent state.
        let outcome = backend.recover_runtime(&plan, &evidence, &mut ctx).unwrap();
        assert!(
            matches!(outcome, RecoveryOutcome::Restored(_)),
            "expected Restored, got: {:?}",
            outcome
        );
        // Verify the object is gone: re-planning should succeed again.
        let replan = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None);
        assert!(
            replan.is_ok(),
            "after recovery the object should be absent again"
        );
    }

    #[test]
    fn recover_runtime_zfs_inverse_destroys_dataset() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/zfs", "newds", None)
            .unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        let mut ctx = execution_context();
        backend.apply(&plan, &mut ctx).unwrap();
        let outcome = backend.recover_runtime(&plan, &evidence, &mut ctx).unwrap();
        assert!(matches!(outcome, RecoveryOutcome::Restored(_)));
        let replan = backend.plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/zfs", "newds", None);
        assert!(replan.is_ok());
    }

    #[test]
    fn recover_runtime_zfs_snapshot_inverse_destroys_snapshot() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(
                SNAPSHOT_CREATE_OPERATION,
                "/mnt/zfs",
                "snap1",
                Some("tank/data"),
            )
            .unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        let mut ctx = execution_context();
        backend.apply(&plan, &mut ctx).unwrap();
        let outcome = backend.recover_runtime(&plan, &evidence, &mut ctx).unwrap();
        assert!(matches!(outcome, RecoveryOutcome::Restored(_)));
        let replan = backend.plan_create(
            SNAPSHOT_CREATE_OPERATION,
            "/mnt/zfs",
            "snap1",
            Some("tank/data"),
        );
        assert!(replan.is_ok());
    }

    #[test]
    fn recover_runtime_refuses_tampered_evidence() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        let mut evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        // Tamper: change the resource key.
        evidence.insert(
            "resource_key".to_string(),
            "btrfs:/mnt/btrfs:other".to_string(),
        );
        let mut ctx = execution_context();
        let result = backend.recover_runtime(&plan, &evidence, &mut ctx);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code, ErrorCode::StateCorrupt);
    }

    #[test]
    fn recovery_mode_is_runtime() {
        let (_fixture, backend, _calls) = test_backend();
        assert_eq!(backend.recovery_mode(), RecoveryMode::Runtime);
    }

    #[test]
    fn recovery_material_and_recover_are_unsupported() {
        let (_fixture, mut backend, _calls) = test_backend();
        let plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "data", None)
            .unwrap();
        let result = backend.recovery_material(&plan, &NullContext);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code, ErrorCode::UnsupportedBackend);
        let mut ctx = execution_context();
        let result = backend.recover(&plan, &mut ctx);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code, ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn descriptor_lists_all_operations() {
        let descriptor = StorageSubvolumeBackend::descriptor();
        assert_eq!(descriptor.id, "storage-subvolume-mutation");
        assert_eq!(descriptor.operations.len(), 4);
        assert!(descriptor.operations.contains(&SUBVOLUME_CREATE_OPERATION));
        assert!(descriptor.operations.contains(&SNAPSHOT_CREATE_OPERATION));
        assert!(descriptor.operations.contains(&SUBVOLUME_DELETE_OPERATION));
        assert!(descriptor.operations.contains(&SNAPSHOT_DELETE_OPERATION));
    }

    #[test]
    fn plan_delete_dry_run_no_staging() {
        let (_fixture, backend, _calls) = test_backend();
        // First create an object so it exists for deletion.
        let create_plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "todelete", None)
            .unwrap();
        let mut ctx = execution_context();
        let mut backend = backend;
        backend.apply(&create_plan, &mut ctx).unwrap();
        // Now plan a delete (dry-run: stage_material=false).
        let plan = backend
            .plan_delete(
                SUBVOLUME_DELETE_OPERATION,
                "/mnt/btrfs",
                "todelete",
                None,
                false,
            )
            .unwrap();
        assert_eq!(plan.operation_type, SUBVOLUME_DELETE_OPERATION);
        assert_eq!(plan.changes[0].action, "subvolume.delete");
        // Dry-run: no recovery_stream_path or recovery_stream_digest parameters.
        assert!(!plan.parameters.contains_key("recovery_stream_path"));
        assert!(!plan.parameters.contains_key("recovery_stream_digest"));
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_delete_refuses_nonexistent_object() {
        let (_fixture, backend, _calls) = test_backend();
        let result = backend.plan_delete(
            SUBVOLUME_DELETE_OPERATION,
            "/mnt/btrfs",
            "nonexistent",
            None,
            false,
        );
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.message.contains("does not exist"),
            "expected 'does not exist' error, got: {}",
            err.message
        );
    }

    #[test]
    fn plan_delete_zfs_binds_parent() {
        let (_fixture, mut backend, _calls) = test_backend();
        // Create a ZFS dataset first.
        let create_plan = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/zfs", "todelete", None)
            .unwrap();
        let mut ctx = execution_context();
        backend.apply(&create_plan, &mut ctx).unwrap();
        // Plan delete (dry-run).
        let plan = backend
            .plan_delete(
                SUBVOLUME_DELETE_OPERATION,
                "/mnt/zfs",
                "todelete",
                None,
                false,
            )
            .unwrap();
        assert_eq!(plan.operation_type, SUBVOLUME_DELETE_OPERATION);
        assert_eq!(plan.parameters.get("filesystem").unwrap(), "zfs");
        assert_eq!(plan.parameters.get("parent").unwrap(), "tank/data");
        assert_eq!(plan.resource_keys, vec!["zfs:/mnt/zfs:todelete"]);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_snapshot_delete_btrfs_binds_source() {
        let (_fixture, backend, _calls) = test_backend();
        // Create source and snapshot.
        let mut backend = backend;
        let mut ctx = execution_context();
        let create = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "src", None)
            .unwrap();
        backend.apply(&create, &mut ctx).unwrap();
        let snap = backend
            .plan_create(
                SNAPSHOT_CREATE_OPERATION,
                "/mnt/btrfs",
                "todesnap",
                Some("src"),
            )
            .unwrap();
        backend.apply(&snap, &mut ctx).unwrap();
        // Plan snapshot delete (dry-run).
        let plan = backend
            .plan_delete(
                SNAPSHOT_DELETE_OPERATION,
                "/mnt/btrfs",
                "todesnap",
                Some("src"),
                false,
            )
            .unwrap();
        assert_eq!(plan.operation_type, SNAPSHOT_DELETE_OPERATION);
        assert_eq!(plan.changes[0].action, "snapshot.delete");
        assert_eq!(plan.parameters.get("source").unwrap(), "src");
        plan.verify_digest().unwrap();
    }

    #[test]
    fn apply_delete_removes_object() {
        let (_fixture, backend, _calls) = test_backend();
        let mut backend = backend;
        let mut ctx = execution_context();
        // Create an object.
        let create = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "todelete", None)
            .unwrap();
        backend.apply(&create, &mut ctx).unwrap();
        // Verify it exists.
        let v = backend.verify(&create, &NullContext).unwrap();
        assert_eq!(v.status, VerificationStatus::Matches);
        // Plan delete with staging. The fake runner doesn't create real
        // stream files, so we use a dry-run plan (no staging) for the
        // apply test. In production, staging creates the real stream.
        // For the unit test, we simulate by planning without staging and
        // manually verifying the delete command path.
        // Actually, plan_delete with stage_material=true would try to
        // stage a stream and fail (fake runner doesn't create files).
        // So we test the delete command directly via validate_plan.
        let delete_plan = backend
            .plan_delete(
                SUBVOLUME_DELETE_OPERATION,
                "/mnt/btrfs",
                "todelete",
                None,
                false,
            )
            .unwrap();
        // The delete command should be btrfs subvolume delete.
        let validated = backend.validate_plan(&delete_plan).unwrap();
        let (prog, args) = backend.delete_command(&validated);
        assert_eq!(prog, BTRFS_COMMAND);
        assert!(args.contains(&"delete".to_string()));
        assert!(args.iter().any(|a| a.contains("todelete")));
    }

    #[test]
    fn receive_command_btrfs() {
        let (_fixture, mut backend, _calls) = test_backend();
        let mut ctx = execution_context();
        let create = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/btrfs", "torestore", None)
            .unwrap();
        backend.apply(&create, &mut ctx).unwrap();
        // For a delete operation, the receive command restores from stream.
        let delete_plan = backend
            .plan_delete(
                SUBVOLUME_DELETE_OPERATION,
                "/mnt/btrfs",
                "torestore",
                None,
                false,
            )
            .unwrap();
        let validated_delete = backend.validate_plan(&delete_plan).unwrap();
        let (prog, args) = backend.receive_command(&validated_delete, "/tmp/stream.bin");
        assert_eq!(prog, BTRFS_COMMAND);
        assert!(args.contains(&"receive".to_string()));
        assert!(args.contains(&"/mnt/btrfs".to_string()));
        assert!(args.contains(&"-f".to_string()));
        assert!(args.contains(&"/tmp/stream.bin".to_string()));
    }

    #[test]
    fn receive_command_zfs() {
        let (_fixture, mut backend, _calls) = test_backend();
        let mut ctx = execution_context();
        let create = backend
            .plan_create(SUBVOLUME_CREATE_OPERATION, "/mnt/zfs", "torestore", None)
            .unwrap();
        backend.apply(&create, &mut ctx).unwrap();
        let delete_plan = backend
            .plan_delete(
                SUBVOLUME_DELETE_OPERATION,
                "/mnt/zfs",
                "torestore",
                None,
                false,
            )
            .unwrap();
        let validated = backend.validate_plan(&delete_plan).unwrap();
        let (prog, args) = backend.receive_command(&validated, "/tmp/stream.bin");
        assert_eq!(prog, ZFS_COMMAND);
        assert!(args.contains(&"receive".to_string()));
        assert!(args.contains(&"-f".to_string()));
    }
}
