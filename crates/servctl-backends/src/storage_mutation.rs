//! M4-S2 increment 1: `storage.mount.set` (live mount of a block device).
//!
//! Implements the owner-approved ADR-0011 protected storage target policy:
//! root/boot/swap/held/unbound targets are refused through the shared core
//! policy (`servctl_core::storage_policy`), every plan binds its target by
//! device path + filesystem UUID + device size + mount table entry and
//! revalidates them immediately before the native action (`stale_plan` on
//! drift), and storage mutations require typed destructive confirmation.
//!
//! Mount is recoverable by the inverse `umount`: previous mount state is
//! journaled as ADR-0013 runtime evidence and linked or automatic recovery
//! restores it through inverse native operations only.
//!
//! Apply is default-closed: it requires the `storage-apply-test` Cargo
//! feature, the disposable M4-N5 VM identity (DMI product UUID), and a
//! virtio (`vd*`) or loop device as disposable virtual media. Normal builds
//! and packages refuse every storage mutation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::json;
use sha2::{Digest, Sha256};

use servctl_core::storage_policy::{
    DeviceIdentity, StorageSafetySnapshot, TargetAssessment, assess_mount_target,
    assess_unmount_target, binding_device_missing, binding_drift,
};
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MountEntry,
    MutationBackend, OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMode,
    RecoveryOutcome, RecoveryPolicy, ServctlError, StateFingerprint, Verification,
    VerificationPolicy, VerificationStatus,
};

use crate::command::{CommandOutput, CommandRequest, CommandRunner, NativeCommandRunner};
use crate::native_file::{read_dir_below, read_text_file_below};
use crate::storage::{parse_lsblk, parse_mountinfo, parse_swaps, valid_device_name};

const LSBLK_COMMAND: &str = "/usr/bin/lsblk";
const MOUNT_COMMAND: &str = "/usr/bin/mount";
const UMOUNT_COMMAND: &str = "/usr/bin/umount";
const MAX_LSBLK_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STORAGE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const STORAGE_MOUNT_OPERATION: &str = "storage.mount.set";
pub const STORAGE_UNMOUNT_OPERATION: &str = "storage.unmount.set";

/// Disposable M4-N5 VM identity (ADR-0009 test isolation).
const STORAGE_APPLY_TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";

fn digest_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn compute_request_digest(
    operation_type: &str,
    parameters: &BTreeMap<String, String>,
) -> Result<String, ServctlError> {
    let value = json!({
        "operation_type": operation_type,
        "parameters": parameters,
    });
    let bytes = serde_json::to_vec(&value).map_err(|error| {
        ServctlError::internal(format!("unable to serialize digest input: {error}"))
    })?;
    Ok(digest_bytes(&bytes))
}

/// Validate a device path and mount target without touching native state.
fn validate_paths(source: &str, target: &str) -> Result<(), ServctlError> {
    let Some(name) = source.strip_prefix("/dev/") else {
        return Err(ServctlError::invalid_input(
            "storage mount source must be a device path below /dev",
        ));
    };
    if !valid_device_name(name) || name.contains('/') {
        return Err(ServctlError::invalid_input(
            "storage mount source has an invalid device name",
        ));
    }
    if !target.starts_with('/') || target.len() > 4096 || target.contains("..") {
        return Err(ServctlError::invalid_input(
            "storage mount target must be an absolute path without traversal",
        ));
    }
    if target
        .chars()
        .any(|character| character.is_control() || character == ' ')
    {
        return Err(ServctlError::invalid_input(
            "storage mount target must not contain control characters or spaces",
        ));
    }
    Ok(())
}

/// Runtime mount state of one target, bound to the planned source.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountState {
    source: String,
    target: String,
    mounted: bool,
}

impl MountState {
    fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "source={}\ntarget={}\nmounted={}\n",
            self.source, self.target, self.mounted
        )
        .into_bytes()
    }

    fn digest(&self) -> String {
        digest_bytes(&self.canonical_bytes())
    }

    fn fingerprint(&self) -> StateFingerprint {
        StateFingerprint {
            resource_key: self.target.clone(),
            digest: self.digest(),
        }
    }
}

pub struct StorageMutationBackend {
    runner: Box<dyn CommandRunner>,
    pub(crate) root: PathBuf,
}

impl Default for StorageMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageMutationBackend {
    pub fn new() -> Self {
        Self {
            runner: Box::new(NativeCommandRunner),
            root: PathBuf::from("/"),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "storage-native-mutation",
            version: "0.1.0",
            description: "ADR-0011 protected storage mount/unmount mutations with stable binding and inverse recovery",
            operations: vec![STORAGE_MOUNT_OPERATION, STORAGE_UNMOUNT_OPERATION],
            resource_ownership: vec!["storage"],
            native_prerequisites: vec![
                LSBLK_COMMAND,
                MOUNT_COMMAND,
                UMOUNT_COMMAND,
                "/proc/self/mountinfo",
                "/proc/swaps",
                "/sys/class/block",
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "journaled-previous-state-inverse-umount",
            interrupt_policy: "bounded-native-command; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    pub(crate) fn with_runner_and_root(runner: Box<dyn CommandRunner>, root: PathBuf) -> Self {
        Self { runner, root }
    }

    pub(crate) fn read_text(&self, relative: &str) -> Result<String, ServctlError> {
        read_text_file_below(&self.root, relative, MAX_STORAGE_FILE_BYTES).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to read {relative}: {}", error.message),
            )
        })
    }

    fn holders(&self, name: &str) -> Result<Vec<String>, ServctlError> {
        if !valid_device_name(name) {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "lsblk entry has an invalid device name",
            ));
        }
        let relative = format!("sys/class/block/{name}/holders");
        let Ok(entries) = read_dir_below(&self.root, &relative) else {
            return Ok(Vec::new());
        };
        let mut holders: Vec<String> = entries
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        holders.sort();
        Ok(holders)
    }

    /// Fresh read-only native snapshot for the ADR-0011 policy and binding.
    pub(crate) fn safety_snapshot(&self) -> Result<StorageSafetySnapshot, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(LSBLK_COMMAND),
            args: vec![
                "--json".to_string(),
                "--bytes".to_string(),
                "--output".to_string(),
                "NAME,PATH,SIZE,RO,TYPE,FSTYPE,UUID,MODEL,RM".to_string(),
            ],
            max_output_bytes: MAX_LSBLK_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("lsblk failed: {}", output.stderr.trim()),
            ));
        }
        let devices = parse_lsblk(&output.stdout)?;
        let mounts = parse_mountinfo(&self.read_text("proc/self/mountinfo")?);
        let swaps = parse_swaps(&self.read_text("proc/swaps")?);
        let identities = devices
            .iter()
            .map(|device| {
                Ok(DeviceIdentity {
                    name: device.name.clone(),
                    path: device.path.clone(),
                    size_bytes: device.size_bytes,
                    fs_uuid: device.fs_uuid.clone(),
                    filesystem: device.filesystem.clone(),
                    kind: device.kind.clone(),
                    holders: self.holders(&device.name)?,
                })
            })
            .collect::<Result<Vec<_>, ServctlError>>()?;
        Ok(StorageSafetySnapshot {
            devices: identities,
            mounts,
            swap_paths: swaps.into_iter().map(|swap| swap.path).collect(),
        })
    }

    /// Current mount state of the target. An unmounted target keeps the
    /// planned source in its identity so digests stay comparable.
    fn read_mount_state(&self, source: &str, target: &str) -> Result<MountState, ServctlError> {
        let mounts = parse_mountinfo(&self.read_text("proc/self/mountinfo")?);
        Ok(match mounts.iter().find(|mount| mount.target == target) {
            Some(MountEntry {
                source: actual,
                target,
                ..
            }) => MountState {
                source: actual.clone(),
                target: target.clone(),
                mounted: true,
            },
            None => MountState {
                source: source.to_string(),
                target: target.to_string(),
                mounted: false,
            },
        })
    }

    /// Disposable VM identity check shared with the fstab backend.
    pub(crate) fn test_vm_identity_matches(&self) -> bool {
        if !cfg!(any(feature = "storage-apply-test", test)) {
            return false;
        }
        let Ok(uuid) = self.read_text("sys/class/dmi/id/product_uuid") else {
            return false;
        };
        uuid.trim() == STORAGE_APPLY_TEST_VM_UUID
    }

    /// Default-closed apply gate: test feature + disposable VM identity +
    /// disposable virtual media only (virtio or loop devices).
    fn apply_gate_allowed(&self, source: &str) -> bool {
        if !self.test_vm_identity_matches() {
            return false;
        }
        let name = source.rsplit('/').next().unwrap_or_default();
        name.starts_with("vd") || name.starts_with("loop")
    }

    fn require_apply_gate(&self, source: &str) -> Result<(), ServctlError> {
        if !self.apply_gate_allowed(source) {
            return Err(ServctlError::unsupported(
                "storage apply is refused in this build; the storage-apply-test feature, the disposable VM identity, and virtio/loop virtual media are required",
            ));
        }
        Ok(())
    }

    /// Revalidate the plan-time binding and the protected-target policy
    /// against a fresh native snapshot. Returns the fresh snapshot.
    fn revalidate(&self, plan: &OperationPlan) -> Result<StorageSafetySnapshot, ServctlError> {
        let source = plan.parameters.get("source").ok_or_else(|| {
            ServctlError::invalid_input("storage plan is missing the source parameter")
        })?;
        let target = plan.parameters.get("target").ok_or_else(|| {
            ServctlError::invalid_input("storage plan is missing the target parameter")
        })?;
        let snapshot = self.safety_snapshot()?;
        if binding_device_missing(&snapshot, source) {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!("bound device {source} disappeared since plan time"),
            ));
        }
        let expected_uuid = plan.parameters.get("device_uuid").map(String::as_str);
        let expected_uuid = (expected_uuid != Some("none"))
            .then_some(expected_uuid)
            .flatten();
        let expected_size = plan
            .parameters
            .get("device_size")
            .and_then(|size| size.parse::<u64>().ok())
            .ok_or_else(|| {
                ServctlError::invalid_input("storage plan has an invalid device size binding")
            })?;
        if let Some(drift) = binding_drift(&snapshot, source, expected_uuid, expected_size) {
            return Err(ServctlError::new(ErrorCode::StalePlan, drift));
        }
        let assessment = match plan.operation_type.as_str() {
            STORAGE_MOUNT_OPERATION => assess_mount_target(&snapshot, source, target),
            STORAGE_UNMOUNT_OPERATION => assess_unmount_target(&snapshot, source, target),
            _ => {
                return Err(ServctlError::invalid_input(
                    "storage backend received a different operation type",
                ));
            }
        };
        match assessment {
            TargetAssessment::Allowed => Ok(snapshot),
            TargetAssessment::Refused(reasons) => Err(ServctlError::invalid_input(
                TargetAssessment::refusal_message(&reasons),
            )),
        }
    }

    /// Build the typed mount plan with the full ADR-0011 stable binding.
    pub fn plan_mount(&self, source: &str, target: &str) -> Result<OperationPlan, ServctlError> {
        validate_paths(source, target)?;
        let snapshot = self.safety_snapshot()?;
        match assess_mount_target(&snapshot, source, target) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let device = snapshot
            .devices
            .iter()
            .find(|device| device.path == source)
            .ok_or_else(|| ServctlError::invalid_input("source device is not present"))?;
        let current = self.read_mount_state(source, target)?;
        let desired = MountState {
            source: source.to_string(),
            target: target.to_string(),
            mounted: true,
        };
        let parameters = BTreeMap::from([
            ("source".to_string(), source.to_string()),
            ("target".to_string(), target.to_string()),
            (
                "device_uuid".to_string(),
                device.fs_uuid.clone().unwrap_or_else(|| "none".to_string()),
            ),
            ("device_size".to_string(), device.size_bytes.to_string()),
        ]);
        let request_digest = compute_request_digest(STORAGE_MOUNT_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: STORAGE_MOUNT_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: target.to_string(),
                action: "mount".to_string(),
                before_digest: current.digest(),
                after_digest: desired.digest(),
                summary: format!(
                    "mount {source} at {target} with explicit destructive confirmation; inverse umount recovery restores the previous mount state"
                ),
            }],
            resource_keys: vec![target.to_string()],
            preconditions: vec![current.fingerprint()],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("mount {source} at {target}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    /// Build the typed unmount plan. The source is taken from the current
    /// mount table entry and bound like a mount plan; the desired state is
    /// the same target unmounted, and recovery remounts the previous source.
    pub fn plan_unmount(&self, target: &str) -> Result<OperationPlan, ServctlError> {
        if !target.starts_with('/') || target.len() > 4096 || target.contains("..") {
            return Err(ServctlError::invalid_input(
                "storage unmount target must be an absolute path without traversal",
            ));
        }
        if target
            .chars()
            .any(|character| character.is_control() || character == ' ')
        {
            return Err(ServctlError::invalid_input(
                "storage unmount target must not contain control characters or spaces",
            ));
        }
        let snapshot = self.safety_snapshot()?;
        let Some(mount) = snapshot.mounts.iter().find(|mount| mount.target == target) else {
            return Err(ServctlError::invalid_input(format!(
                "mount target {target} is not mounted"
            )));
        };
        let source = mount.source.clone();
        match assess_unmount_target(&snapshot, &source, target) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let device = snapshot
            .devices
            .iter()
            .find(|device| device.path == source)
            .ok_or_else(|| {
                ServctlError::invalid_input(
                    "unmount source is not a bound block device; refusing unstable identity",
                )
            })?;
        let current = self.read_mount_state(&source, target)?;
        let desired = MountState {
            source: source.clone(),
            target: target.to_string(),
            mounted: false,
        };
        let parameters = BTreeMap::from([
            ("source".to_string(), source.clone()),
            ("target".to_string(), target.to_string()),
            (
                "device_uuid".to_string(),
                device.fs_uuid.clone().unwrap_or_else(|| "none".to_string()),
            ),
            ("device_size".to_string(), device.size_bytes.to_string()),
        ]);
        let request_digest = compute_request_digest(STORAGE_UNMOUNT_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: STORAGE_UNMOUNT_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: target.to_string(),
                action: "unmount".to_string(),
                before_digest: current.digest(),
                after_digest: desired.digest(),
                summary: format!(
                    "unmount {target} ({source}) with explicit destructive confirmation; inverse mount recovery restores the previous mount state"
                ),
            }],
            resource_keys: vec![target.to_string()],
            preconditions: vec![current.fingerprint()],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("unmount {target}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(String, String), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let expected_action = match plan.operation_type.as_str() {
            STORAGE_MOUNT_OPERATION => "mount",
            STORAGE_UNMOUNT_OPERATION => "unmount",
            _ => {
                return Err(ServctlError::invalid_input(
                    "storage backend received a different operation type",
                ));
            }
        };
        let source = plan.parameters.get("source").cloned().ok_or_else(|| {
            ServctlError::invalid_input("storage plan is missing the source parameter")
        })?;
        let target = plan.parameters.get("target").cloned().ok_or_else(|| {
            ServctlError::invalid_input("storage plan is missing the target parameter")
        })?;
        validate_paths(&source, &target)?;
        if plan.parameters.len() != 4
            || !plan.parameters.contains_key("device_uuid")
            || plan
                .parameters
                .get("device_size")
                .and_then(|size| size.parse::<u64>().ok())
                .is_none()
            || plan.request_digest
                != compute_request_digest(&plan.operation_type, &plan.parameters)?
        {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "storage request digest does not match typed parameters",
            ));
        }
        if plan.resource_keys != vec![target.clone()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != target
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != target
            || plan.changes[0].action != expected_action
        {
            return Err(ServctlError::invalid_input(
                "storage plan has unexpected resources or changes",
            ));
        }
        if plan.capabilities != vec![Capability::StorageSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Recoverable
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != servctl_core::ConfirmationPolicy::Destructive
        {
            return Err(ServctlError::invalid_input(
                "storage plan has unsupported safety or recovery policy",
            ));
        }
        Ok((source, target))
    }

    fn run_native(
        &self,
        program: &str,
        args: &[&str],
        sensitive: bool,
    ) -> Result<CommandOutput, ServctlError> {
        let request = CommandRequest {
            program: PathBuf::from(program),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: 1024 * 1024,
            timeout_seconds: 120,
        };
        if sensitive {
            self.runner.run_sensitive(request)
        } else {
            self.runner.run(request)
        }
    }
}

impl MutationBackend for StorageMutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        let (source, target) = self.validate_plan(plan)?;
        Ok(vec![self.read_mount_state(&source, &target)?.fingerprint()])
    }

    fn recovery_material(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<servctl_core::RecoveryMaterial, ServctlError> {
        Err(ServctlError::unsupported(
            "storage mount operations use ADR-0013 runtime evidence and inverse umount recovery",
        ))
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let (source, target) = self.validate_plan(plan)?;
        self.require_apply_gate(&source)?;
        self.revalidate(plan)?;
        let before = self.read_mount_state(&source, &target)?;
        if before.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current mount state does not match the approved plan preconditions",
            ));
        }
        let unmount = plan.operation_type == STORAGE_UNMOUNT_OPERATION;
        let desired = MountState {
            source: source.clone(),
            target: target.clone(),
            mounted: !unmount,
        };
        if before.digest() == desired.digest() {
            return Ok(ApplyOutcome::NoChange);
        }
        let output = if unmount {
            self.run_native(UMOUNT_COMMAND, &[&target], false)?
        } else {
            self.run_native(MOUNT_COMMAND, &[&source, &target], false)?
        };
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!(
                    "native storage {} failed: {}",
                    if unmount { "umount" } else { "mount" },
                    output.stderr.trim()
                ),
            ));
        }
        let after = self.read_mount_state(&source, &target)?;
        if after.digest() == before.digest() {
            Ok(ApplyOutcome::NoChange)
        } else {
            Ok(ApplyOutcome::Changed)
        }
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let (source, target) = self.validate_plan(plan)?;
        let current = self.read_mount_state(&source, &target)?;
        let status = if current.digest() == plan.changes[0].after_digest {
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
            "storage mount operations use ADR-0013 runtime evidence and inverse umount recovery",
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
        let (source, target) = self.validate_plan(plan)?;
        self.revalidate(plan)?;
        let current = self.read_mount_state(&source, &target)?;
        if current.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current mount state does not match the approved plan preconditions",
            ));
        }
        Ok(BTreeMap::from([
            ("source".to_string(), source),
            ("target".to_string(), target),
            ("mounted".to_string(), current.mounted.to_string()),
            ("actual_source".to_string(), current.source),
        ]))
    }

    fn recover_runtime(
        &mut self,
        plan: &OperationPlan,
        evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        let (source, target) = self.validate_plan(plan)?;
        self.require_apply_gate(&source)?;
        let evidence_source = evidence.get("source").ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence is missing the source",
            )
        })?;
        let evidence_target = evidence.get("target").ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence is missing the target",
            )
        })?;
        if evidence_source != &source || evidence_target != &target {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence does not match the recovery plan",
            ));
        }
        let previous = MountState {
            source: evidence
                .get("actual_source")
                .cloned()
                .unwrap_or_else(|| source.clone()),
            target: target.clone(),
            mounted: evidence.get("mounted").map(String::as_str) == Some("true"),
        };
        if previous.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence digest does not match the approved plan preconditions",
            ));
        }
        let current = self.read_mount_state(&source, &target)?;
        if current.digest() != previous.digest() {
            // Inverse native recovery only: remount the previous source when
            // it was mounted, or umount the target when it was not.
            let output = match (previous.mounted, current.mounted) {
                (false, true) => self.run_native(UMOUNT_COMMAND, &[&target], true)?,
                (true, false) => {
                    self.run_native(MOUNT_COMMAND, &[&previous.source, &target], true)?
                }
                _ => {
                    return Ok(RecoveryOutcome::Failed);
                }
            };
            if !output.success() {
                return Err(ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    format!("inverse storage recovery failed: {}", output.stderr.trim()),
                ));
            }
        }
        let restored = self.read_mount_state(&source, &target)?;
        if restored.digest() == previous.digest() {
            Ok(RecoveryOutcome::Restored(vec![restored.fingerprint()]))
        } else {
            Ok(RecoveryOutcome::Failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::rc::Rc;

    use servctl_core::{ConfirmationPolicy, Principal, RiskClass};

    use super::*;

    const LSBLK_JSON: &str = r#"{
        "blockdevices": [
            {"name":"sda","path":"/dev/sda","size":1000,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"sda2","path":"/dev/sda2","size":900,"ro":false,"type":"part","fstype":"ext4","uuid":"root-uuid","model":null,"rm":false}
             ]},
            {"name":"vdb","path":"/dev/vdb","size":1048576,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"vdb1","path":"/dev/vdb1","size":1048576,"ro":false,"type":"part","fstype":"ext4","uuid":"test-uuid","model":null,"rm":false}
             ]},
            {"name":"dm-2","path":"/dev/dm-2","size":2048,"ro":false,"type":"crypt","fstype":"crypto_LUKS","uuid":"swap-uuid","model":null,"rm":false}
        ]
    }"#;

    const MOUNTINFO: &str = "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n";
    const SWAPS: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/dm-2                               partition\t2002940\t\t15616\t\t-1\n";

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(uuid: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "servctl-storage-mutation-test-{}",
                servctl_core::OperationId::new().as_str()
            ));
            fs::create_dir_all(root.join("proc/self")).unwrap();
            fs::create_dir_all(root.join("sys/class/dmi/id")).unwrap();
            fs::write(root.join("proc/self/mountinfo"), MOUNTINFO).unwrap();
            fs::write(root.join("proc/swaps"), SWAPS).unwrap();
            fs::write(root.join("sys/class/dmi/id/product_uuid"), uuid).unwrap();
            Self { root }
        }

        fn mountinfo(&self) -> String {
            fs::read_to_string(self.root.join("proc/self/mountinfo")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    struct FakeStorageRunner {
        lsblk: RefCell<String>,
        fail_mount: Cell<bool>,
        calls: Rc<RefCell<Vec<String>>>,
    }

    impl FakeStorageRunner {
        fn new() -> Self {
            Self {
                lsblk: RefCell::new(LSBLK_JSON.to_string()),
                fail_mount: Cell::new(false),
                calls: Rc::new(RefCell::new(Vec::new())),
            }
        }
    }

    impl CommandRunner for FakeStorageRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(format!(
                "{} {}",
                request.program.display(),
                request.args.join(" ")
            ));
            let program = request.program.display().to_string();
            let ok = |stdout: &str| CommandOutput {
                code: Some(0),
                signal: None,
                stdout: stdout.to_string(),
                stderr: String::new(),
            };
            if program == LSBLK_COMMAND {
                return Ok(ok(&self.lsblk.borrow()));
            }
            // The fake runner cannot reach the fixture root through the
            // request; mount/umount state is driven by the tests directly.
            if program == MOUNT_COMMAND {
                if self.fail_mount.get() {
                    return Ok(CommandOutput {
                        code: Some(32),
                        signal: None,
                        stdout: String::new(),
                        stderr: "injected mount failure".to_string(),
                    });
                }
                return Ok(ok(""));
            }
            Ok(ok(""))
        }
    }

    /// Runner whose mount/umount commands actually rewrite the fixture
    /// mountinfo, simulating native state transitions.
    struct StateFakeRunner {
        inner: FakeStorageRunner,
        root: PathBuf,
    }

    impl CommandRunner for StateFakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            let program = request.program.display().to_string();
            if program == MOUNT_COMMAND && !self.inner.fail_mount.get() {
                self.inner.calls.borrow_mut().push(format!(
                    "{} {}",
                    request.program.display(),
                    request.args.join(" ")
                ));
                let source = &request.args[0];
                let target = &request.args[1];
                let mut content =
                    fs::read_to_string(self.root.join("proc/self/mountinfo")).unwrap();
                content.push_str(&format!("31 33 0:9 / {target} rw - ext4 {source} rw\n"));
                fs::write(self.root.join("proc/self/mountinfo"), content).unwrap();
                return Ok(CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if program == UMOUNT_COMMAND {
                self.inner.calls.borrow_mut().push(format!(
                    "{} {}",
                    request.program.display(),
                    request.args.join(" ")
                ));
                let target = &request.args[0];
                let content = fs::read_to_string(self.root.join("proc/self/mountinfo")).unwrap();
                let kept: String = content
                    .lines()
                    .filter(|line| {
                        let fields: Vec<&str> = line.split_whitespace().collect();
                        fields.get(4) != Some(&target.as_str())
                    })
                    .map(|line| format!("{line}\n"))
                    .collect();
                fs::write(self.root.join("proc/self/mountinfo"), kept).unwrap();
                return Ok(CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            self.inner.run(request)
        }
    }

    fn make_backend(fixture: &Fixture, runner: FakeStorageRunner) -> StorageMutationBackend {
        StorageMutationBackend::with_runner_and_root(
            Box::new(StateFakeRunner {
                inner: runner,
                root: fixture.root.clone(),
            }),
            fixture.root.clone(),
        )
    }

    fn test_backend() -> (Fixture, StorageMutationBackend) {
        let fixture = Fixture::new(STORAGE_APPLY_TEST_VM_UUID);
        let backend = make_backend(&fixture, FakeStorageRunner::new());
        (fixture, backend)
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
    fn plan_mount_binds_stable_identity_and_destructive_policy() {
        let (_fixture, backend) = test_backend();
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        assert_eq!(plan.operation_type, STORAGE_MOUNT_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(plan.capabilities, vec![Capability::StorageSet]);
        assert_eq!(plan.parameters.get("device_uuid").unwrap(), "test-uuid");
        assert_eq!(plan.parameters.get("device_size").unwrap(), "1048576");
        assert_ne!(
            plan.changes[0].before_digest, plan.changes[0].after_digest,
            "mount changes the unmounted state into the mounted state"
        );
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_refuses_every_protected_target_category() {
        let (_fixture, backend) = test_backend();
        for (source, target) in [
            ("/dev/sda2", "/mnt/test"), // root filesystem device
            ("/dev/vdb1", "/"),         // protected target
            ("/dev/vdb1", "/boot/efi"),
            ("/dev/dm-2", "/mnt/test"),    // active swap area
            ("/dev/missing", "/mnt/test"), // unbound identity
        ] {
            let error = backend.plan_mount(source, target).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput, "{source} at {target}");
        }
        // A device with holders is protected even without swap.
        let fixture = Fixture::new(STORAGE_APPLY_TEST_VM_UUID);
        fs::create_dir_all(fixture.root.join("sys/class/block/vdb1/holders")).unwrap();
        fs::write(fixture.root.join("sys/class/block/vdb1/holders/dm-0"), b"").unwrap();
        let backend = make_backend(&fixture, FakeStorageRunner::new());
        assert!(
            backend.plan_mount("/dev/vdb1", "/mnt/test").is_err(),
            "held device must be refused"
        );
    }

    #[test]
    fn apply_mounts_then_no_change_and_verifies() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::NoChange
        );
    }

    #[test]
    fn apply_is_refused_outside_the_disposable_vm_identity() {
        let fixture = Fixture::new("not-the-test-vm");
        let mut backend = make_backend(&fixture, FakeStorageRunner::new());
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn apply_failure_with_unchanged_state_is_a_clean_mismatch() {
        let (fixture, _backend) = test_backend();
        let failing = FakeStorageRunner::new();
        failing.fail_mount.set(true);
        let mut backend = make_backend(&fixture, failing);
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Mismatch);
        assert_eq!(
            verification.fingerprints[0].digest, plan.preconditions[0].digest,
            "a failed mount leaves the precondition state, so the engine reports Failed"
        );
    }

    #[test]
    fn capture_previous_state_rejects_binding_drift() {
        let (fixture, mut backend) = test_backend();
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        assert_eq!(evidence.get("mounted").unwrap(), "false");
        assert!(evidence.values().all(|value| !value.is_empty()));
        // Simulate a device resize since plan time through the lsblk fixture.
        let mut runner = FakeStorageRunner::new();
        runner.lsblk = RefCell::new(LSBLK_JSON.replace("1048576", "2097152"));
        let mut drifted = make_backend(&fixture, runner);
        let error = drifted
            .capture_previous_state(&plan, &NullContext)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
    }

    #[test]
    fn recover_runtime_inverse_umount_restores_previous_state() {
        let (fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        backend.apply(&plan, &mut context).unwrap();
        assert!(fixture.mountinfo().contains("/mnt/test"));
        let outcome = backend
            .recover_runtime(&plan, &evidence, &mut context)
            .unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints[0].digest, plan.preconditions[0].digest);
            }
            other => panic!("expected Restored, got {other:?}"),
        }
        assert!(!fixture.mountinfo().contains("/mnt/test"));
    }

    #[test]
    fn plan_unmount_binds_policy_and_refuses_protected_targets() {
        let (fixture, mut backend) = test_backend();
        let mut context = execution_context();
        // Mount first so the unmount plan has a mounted target.
        let mount_plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        backend.apply(&mount_plan, &mut context).unwrap();
        let plan = backend.plan_unmount("/mnt/test").unwrap();
        assert_eq!(plan.operation_type, STORAGE_UNMOUNT_OPERATION);
        assert_eq!(plan.changes[0].action, "unmount");
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        plan.verify_digest().unwrap();
        // Unmounted target is refused.
        assert!(backend.plan_unmount("/mnt/other").is_err());
        // Root target and root device are refused.
        assert!(backend.plan_unmount("/").is_err());
        // Swap-backed source is refused.
        let swap_mount = backend.plan_mount("/dev/dm-2", "/mnt/swap");
        assert!(
            swap_mount.is_err(),
            "swap source must be refused for mount too"
        );
        drop(fixture);
    }

    #[test]
    fn apply_unmount_and_inverse_mount_recovery_roundtrip() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let mount_plan = backend.plan_mount("/dev/vdb1", "/mnt/test").unwrap();
        backend.apply(&mount_plan, &mut context).unwrap();
        let unmount_plan = backend.plan_unmount("/mnt/test").unwrap();
        let evidence = backend
            .capture_previous_state(&unmount_plan, &NullContext)
            .unwrap();
        assert_eq!(evidence.get("mounted").unwrap(), "true");
        assert_eq!(
            backend.apply(&unmount_plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(
            backend.verify(&unmount_plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
        // Inverse recovery remounts the previous source.
        let outcome = backend
            .recover_runtime(&unmount_plan, &evidence, &mut context)
            .unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints[0].digest, unmount_plan.preconditions[0].digest);
            }
            other => panic!("expected Restored, got {other:?}"),
        }
    }

    #[test]
    fn descriptor_declares_the_mutation_operation() {
        let descriptor = StorageMutationBackend::descriptor();
        assert_eq!(
            descriptor.operations,
            vec![STORAGE_MOUNT_OPERATION, STORAGE_UNMOUNT_OPERATION]
        );
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }
}
