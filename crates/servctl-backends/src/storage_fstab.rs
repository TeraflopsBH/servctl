//! M4-S2 increment 3: persistent mount configuration (`storage.fstab.add` /
//! `storage.fstab.remove`) with secure native config edits and verification.
//!
//! Implements ADR-0011 for `/etc/fstab`: protected targets and root/boot/swap
//! source devices are refused through the shared core policy, every plan
//! binds the source device by path + filesystem UUID + size and revalidates
//! before the edit (`stale_plan` on drift), and both operations require
//! typed destructive confirmation.
//!
//! The backend uses the engine's **file recovery mode**: the previous fstab
//! content is captured as digest-verified recovery material before the first
//! write, and recovery restores the exact previous bytes. Edits preserve all
//! unrelated lines byte-identically and are written atomically (temp file +
//! rename with the original permissions).
//!
//! Apply is default-closed like the other storage mutations: the
//! `storage-apply-test` feature, the disposable VM identity, and (for
//! `add`) virtio/loop media are required. Normal builds refuse every fstab
//! mutation.

use std::collections::BTreeMap;
use std::path::PathBuf;

#[cfg(test)]
use crate::command::CommandRunner;

use serde_json::json;
use sha2::{Digest, Sha256};

use servctl_core::storage_policy::{
    StorageSafetySnapshot, TargetAssessment, assess_fstab_target, binding_device_missing,
    binding_drift,
};
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MutationBackend,
    OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMaterial, RecoveryMode,
    RecoveryOutcome, RecoveryPolicy, RecoveryResource, ServctlError, StateFingerprint,
    Verification, VerificationPolicy, VerificationStatus,
};

use crate::storage_mutation::StorageMutationBackend;

pub const STORAGE_FSTAB_ADD_OPERATION: &str = "storage.fstab.add";
pub const STORAGE_FSTAB_REMOVE_OPERATION: &str = "storage.fstab.remove";
const FSTAB_RESOURCE: &str = "etc/fstab";
const DEFAULT_FSTAB_PATH: &str = "etc/fstab";
const DEFAULT_RECOVERY_ROOT: &str = "/var/lib/servctl/operations";
const MAX_FSTAB_BYTES: usize = 1024 * 1024;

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

fn fingerprint(resource_key: &str, bytes: &[u8]) -> StateFingerprint {
    StateFingerprint {
        resource_key: resource_key.to_string(),
        digest: digest_bytes(bytes),
    }
}

/// One parsed fstab line. Raw lines are preserved byte-identically for
/// unrelated entries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FstabEntry {
    source: String,
    target: String,
    raw_line: String,
}

/// Unescape the octal escapes used by fstab paths.
fn unescape_fstab_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn parse_fstab(content: &str) -> Vec<FstabEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        entries.push(FstabEntry {
            source: fields[0].to_string(),
            target: unescape_fstab_path(fields[1]),
            raw_line: line.to_string(),
        });
    }
    entries
}

fn validate_target(target: &str) -> Result<(), ServctlError> {
    if !target.starts_with('/') || target.len() > 4096 || target.contains("..") {
        return Err(ServctlError::invalid_input(
            "fstab target must be an absolute path without traversal",
        ));
    }
    if target
        .chars()
        .any(|character| character.is_control() || character == ' ')
    {
        return Err(ServctlError::invalid_input(
            "fstab target must not contain control characters or spaces",
        ));
    }
    Ok(())
}

fn validate_source(source: &str) -> Result<(), ServctlError> {
    let Some(name) = source.strip_prefix("/dev/") else {
        return Err(ServctlError::invalid_input(
            "fstab source must be a device path below /dev",
        ));
    };
    if name.is_empty()
        || name.contains('/')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
    {
        return Err(ServctlError::invalid_input(
            "fstab source has an invalid device name",
        ));
    }
    Ok(())
}

pub struct StorageFstabBackend {
    /// Shared read-only snapshot and identity helpers.
    snapshots: StorageMutationBackend,
    recovery_root: PathBuf,
}

impl Default for StorageFstabBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageFstabBackend {
    pub fn new() -> Self {
        Self {
            snapshots: StorageMutationBackend::new(),
            recovery_root: PathBuf::from(DEFAULT_RECOVERY_ROOT),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "storage-fstab-mutation",
            version: "0.1.0",
            description: "ADR-0011 persistent fstab configuration with file recovery and atomic edits",
            operations: vec![STORAGE_FSTAB_ADD_OPERATION, STORAGE_FSTAB_REMOVE_OPERATION],
            resource_ownership: vec!["storage"],
            native_prerequisites: vec!["/etc/fstab", "/proc/self/mountinfo", "/proc/swaps"],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "exact-previous-fstab-file-recovery",
            interrupt_policy: "atomic-write; digest-verified-recovery-material",
        }
    }

    #[cfg(test)]
    fn with_roots(runner: Box<dyn CommandRunner>, root: PathBuf, recovery_root: PathBuf) -> Self {
        Self {
            snapshots: StorageMutationBackend::with_runner_and_root(runner, root),
            recovery_root,
        }
    }

    fn fstab_path(&self) -> PathBuf {
        self.snapshots.root.join(DEFAULT_FSTAB_PATH)
    }

    fn read_fstab(&self) -> Result<Vec<u8>, ServctlError> {
        let path = self.fstab_path();
        let bytes = std::fs::read(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to read {}: {error}", path.display()),
            )
        })?;
        if bytes.len() > MAX_FSTAB_BYTES {
            return Err(ServctlError::new(
                ErrorCode::StateUnavailable,
                "fstab exceeds the maximum readable size",
            ));
        }
        Ok(bytes)
    }

    fn write_fstab_atomic(&self, bytes: &[u8]) -> Result<(), ServctlError> {
        let path = self.fstab_path();
        let metadata = std::fs::metadata(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to stat {}: {error}", path.display()),
            )
        })?;
        let temporary = path.with_file_name(format!(
            ".fstab.servctl-{}.tmp",
            servctl_core::OperationId::new().as_str()
        ));
        let result = (|| -> Result<(), ServctlError> {
            {
                use std::io::Write;
                let mut file = std::fs::File::create(&temporary).map_err(|error| {
                    ServctlError::execution(format!("unable to create fstab temp file: {error}"))
                })?;
                file.write_all(bytes).map_err(|error| {
                    ServctlError::execution(format!("unable to write fstab temp file: {error}"))
                })?;
                file.sync_all().map_err(|error| {
                    ServctlError::execution(format!("unable to sync fstab temp file: {error}"))
                })?;
            }
            std::fs::set_permissions(&temporary, metadata.permissions()).map_err(|error| {
                ServctlError::execution(format!("unable to set fstab temp permissions: {error}"))
            })?;
            std::fs::rename(&temporary, &path).map_err(|error| {
                ServctlError::execution(format!("unable to replace fstab atomically: {error}"))
            })?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    /// Revalidate the plan-time binding, policy, and fstab preconditions
    /// against fresh native state.
    fn revalidate(&self, plan: &OperationPlan) -> Result<(Vec<u8>, String), ServctlError> {
        let remove = plan.operation_type == STORAGE_FSTAB_REMOVE_OPERATION;
        let source = plan.parameters.get("source").ok_or_else(|| {
            ServctlError::invalid_input("fstab plan is missing the source parameter")
        })?;
        let target = plan.parameters.get("target").ok_or_else(|| {
            ServctlError::invalid_input("fstab plan is missing the target parameter")
        })?;
        validate_source(source)?;
        validate_target(target)?;
        let snapshot: StorageSafetySnapshot = self.snapshots.safety_snapshot()?;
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
                ServctlError::invalid_input("fstab plan has an invalid device size binding")
            })?;
        if let Some(drift) = binding_drift(&snapshot, source, expected_uuid, expected_size) {
            return Err(ServctlError::new(ErrorCode::StalePlan, drift));
        }
        match assess_fstab_target(&snapshot, source, target, remove) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let bytes = self.read_fstab()?;
        if digest_bytes(&bytes) != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current fstab content does not match the approved plan preconditions",
            ));
        }
        let entries = parse_fstab(&String::from_utf8_lossy(&bytes));
        let has_target = entries.iter().any(|entry| entry.target == *target);
        if !remove && has_target {
            return Err(ServctlError::invalid_input(format!(
                "fstab already contains an entry for {target}"
            )));
        }
        if remove && !has_target {
            return Err(ServctlError::invalid_input(format!(
                "fstab has no entry for {target}"
            )));
        }
        Ok((bytes, target.clone()))
    }

    fn build_plan(
        &self,
        operation_type: &str,
        source: &str,
        target: &str,
    ) -> Result<OperationPlan, ServctlError> {
        let remove = operation_type == STORAGE_FSTAB_REMOVE_OPERATION;
        validate_source(source)?;
        validate_target(target)?;
        let snapshot = self.snapshots.safety_snapshot()?;
        match assess_fstab_target(&snapshot, source, target, remove) {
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
        let uuid = device.fs_uuid.clone().ok_or_else(|| {
            ServctlError::invalid_input(
                "source filesystem has no UUID; refusing an unstable fstab identity",
            )
        })?;
        let fstype = device
            .filesystem
            .clone()
            .ok_or_else(|| ServctlError::invalid_input("source filesystem type is unknown"))?;
        let bytes = self.read_fstab()?;
        let entries = parse_fstab(&String::from_utf8_lossy(&bytes));
        let has_target = entries.iter().any(|entry| entry.target == target);
        if !remove && has_target {
            return Err(ServctlError::invalid_input(format!(
                "fstab already contains an entry for {target}"
            )));
        }
        if remove && !has_target {
            return Err(ServctlError::invalid_input(format!(
                "fstab has no entry for {target}"
            )));
        }
        let new_bytes = if remove {
            let content = String::from_utf8_lossy(&bytes);
            content
                .lines()
                .filter(|line| {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        return true;
                    }
                    let fields: Vec<&str> = trimmed.split_whitespace().collect();
                    fields.get(1).map(|field| unescape_fstab_path(field))
                        != Some(target.to_string())
                })
                .map(|line| format!("{line}\n"))
                .collect::<String>()
                .into_bytes()
        } else {
            let mut content = String::from_utf8_lossy(&bytes).into_owned();
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(&format!("UUID={uuid} {target} {fstype} defaults 0 2\n"));
            content.into_bytes()
        };
        let action = if remove { "remove" } else { "add" };
        let parameters = BTreeMap::from([
            ("source".to_string(), source.to_string()),
            ("target".to_string(), target.to_string()),
            ("device_uuid".to_string(), uuid),
            ("device_size".to_string(), device.size_bytes.to_string()),
        ]);
        let request_digest = compute_request_digest(operation_type, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: operation_type.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: FSTAB_RESOURCE.to_string(),
                action: action.to_string(),
                before_digest: digest_bytes(&bytes),
                after_digest: digest_bytes(&new_bytes),
                summary: format!(
                    "{action} persistent fstab entry for {target} with explicit destructive confirmation; exact previous fstab recovery material"
                ),
            }],
            resource_keys: vec![FSTAB_RESOURCE.to_string()],
            preconditions: vec![fingerprint(FSTAB_RESOURCE, &bytes)],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("{action} fstab entry for {target}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    pub fn plan_add(&self, source: &str, target: &str) -> Result<OperationPlan, ServctlError> {
        self.build_plan(STORAGE_FSTAB_ADD_OPERATION, source, target)
    }

    /// Build a removal plan. The fstab entry source may be a `UUID=` or
    /// `/dev/` reference; it is resolved to the bound device path first.
    pub fn plan_remove(&self, target: &str) -> Result<OperationPlan, ServctlError> {
        validate_target(target)?;
        let bytes = self.read_fstab()?;
        let entries = parse_fstab(&String::from_utf8_lossy(&bytes));
        let entry = entries
            .iter()
            .find(|entry| entry.target == target)
            .ok_or_else(|| {
                ServctlError::invalid_input(format!("fstab has no entry for {target}"))
            })?;
        let snapshot = self.snapshots.safety_snapshot()?;
        let source = if let Some(device) = snapshot
            .devices
            .iter()
            .find(|device| device.path == entry.source)
        {
            device.path.clone()
        } else if let Some(uuid) = entry.source.strip_prefix("UUID=") {
            snapshot
                .devices
                .iter()
                .find(|device| device.fs_uuid.as_deref() == Some(uuid))
                .map(|device| device.path.clone())
                .ok_or_else(|| {
                    ServctlError::invalid_input(format!(
                        "fstab entry UUID {uuid} does not match any bound device"
                    ))
                })?
        } else {
            return Err(ServctlError::invalid_input(
                "fstab entry source is not a resolvable bound device",
            ));
        };
        self.build_plan(STORAGE_FSTAB_REMOVE_OPERATION, &source, target)
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let remove = match plan.operation_type.as_str() {
            STORAGE_FSTAB_ADD_OPERATION => false,
            STORAGE_FSTAB_REMOVE_OPERATION => true,
            _ => {
                return Err(ServctlError::invalid_input(
                    "fstab backend received a different operation type",
                ));
            }
        };
        let source = plan.parameters.get("source").ok_or_else(|| {
            ServctlError::invalid_input("fstab plan is missing the source parameter")
        })?;
        let target = plan.parameters.get("target").ok_or_else(|| {
            ServctlError::invalid_input("fstab plan is missing the target parameter")
        })?;
        validate_source(source)?;
        validate_target(target)?;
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
                "fstab request digest does not match typed parameters",
            ));
        }
        let action = if remove { "remove" } else { "add" };
        if plan.resource_keys != vec![FSTAB_RESOURCE.to_string()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != FSTAB_RESOURCE
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != FSTAB_RESOURCE
            || plan.changes[0].action != action
        {
            return Err(ServctlError::invalid_input(
                "fstab plan has unexpected resources or changes",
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
                "fstab plan has unsupported safety or recovery policy",
            ));
        }
        Ok(())
    }

    fn require_apply_gate(&self, source: Option<&str>) -> Result<(), ServctlError> {
        if !self.snapshots.test_vm_identity_matches() {
            return Err(ServctlError::unsupported(
                "fstab apply is refused in this build; the storage-apply-test feature and the disposable VM identity are required",
            ));
        }
        if let Some(source) = source {
            let name = source.rsplit('/').next().unwrap_or_default();
            if !name.starts_with("vd") && !name.starts_with("loop") {
                return Err(ServctlError::unsupported(
                    "fstab add requires virtio/loop disposable virtual media",
                ));
            }
        }
        Ok(())
    }

    fn read_recovery_bytes(
        &self,
        plan: &OperationPlan,
        index: usize,
    ) -> Result<Vec<u8>, ServctlError> {
        let expected = &plan.preconditions[0].digest;
        // The engine passes the linked recovery plan (a new operation ID)
        // to recover(); the material lives in the original operation's
        // journal directory, referenced through recovery_of.
        let owner = plan
            .recovery_of
            .clone()
            .unwrap_or_else(|| plan.operation_id.clone());
        let path = self
            .recovery_root
            .join(owner.as_str())
            .join("recovery/material")
            .join(format!("{index:04}.bin"));
        let bytes = std::fs::read(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!(
                    "unable to read recovery material {}: {error}",
                    path.display()
                ),
            )
        })?;
        if digest_bytes(&bytes) != *expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }
}

impl MutationBackend for StorageFstabBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        self.validate_plan(plan)?;
        Ok(vec![fingerprint(FSTAB_RESOURCE, &self.read_fstab()?)])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        self.validate_plan(plan)?;
        let bytes = self.read_fstab()?;
        if digest_bytes(&bytes) != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current fstab content does not match the approved plan preconditions",
            ));
        }
        RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: FSTAB_RESOURCE.to_string(),
                native_reference: self.fstab_path().to_string_lossy().into_owned(),
                content_digest: digest_bytes(&bytes),
            }],
        )
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        self.validate_plan(plan)?;
        let remove = plan.operation_type == STORAGE_FSTAB_REMOVE_OPERATION;
        let source = plan.parameters.get("source").cloned().ok_or_else(|| {
            ServctlError::invalid_input("fstab plan is missing the source parameter")
        })?;
        self.require_apply_gate(if remove { None } else { Some(&source) })?;
        let (before_bytes, target) = self.revalidate(plan)?;
        let before_digest = digest_bytes(&before_bytes);
        let new_bytes = if remove {
            String::from_utf8_lossy(&before_bytes)
                .lines()
                .filter(|line| {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        return true;
                    }
                    let fields: Vec<&str> = trimmed.split_whitespace().collect();
                    fields.get(1).map(|field| unescape_fstab_path(field)) != Some(target.clone())
                })
                .map(|line| format!("{line}\n"))
                .collect::<String>()
                .into_bytes()
        } else {
            let device = self
                .snapshots
                .safety_snapshot()?
                .devices
                .into_iter()
                .find(|device| device.path == source)
                .ok_or_else(|| ServctlError::invalid_input("source device is not present"))?;
            let uuid = device
                .fs_uuid
                .ok_or_else(|| ServctlError::invalid_input("source filesystem has no UUID"))?;
            let fstype = device
                .filesystem
                .ok_or_else(|| ServctlError::invalid_input("source filesystem type is unknown"))?;
            let mut content = String::from_utf8_lossy(&before_bytes).into_owned();
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(&format!("UUID={uuid} {target} {fstype} defaults 0 2\n"));
            content.into_bytes()
        };
        if digest_bytes(&new_bytes) == before_digest {
            return Ok(ApplyOutcome::NoChange);
        }
        self.write_fstab_atomic(&new_bytes)?;
        let after = self.read_fstab()?;
        if digest_bytes(&after) == before_digest {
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
        self.validate_plan(plan)?;
        let current = self.read_fstab()?;
        let status = if digest_bytes(&current) == plan.changes[0].after_digest {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints: vec![fingerprint(FSTAB_RESOURCE, &current)],
        })
    }

    fn recover(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        self.validate_plan(plan)?;
        let bytes = self.read_recovery_bytes(plan, 0)?;
        self.write_fstab_atomic(&bytes)?;
        let restored = self.read_fstab()?;
        if digest_bytes(&restored) == plan.preconditions[0].digest {
            Ok(RecoveryOutcome::Restored(vec![fingerprint(
                FSTAB_RESOURCE,
                &restored,
            )]))
        } else {
            Ok(RecoveryOutcome::Failed)
        }
    }

    fn recovery_mode(&self) -> RecoveryMode {
        RecoveryMode::File
    }

    fn capture_previous_state(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<BTreeMap<String, String>, ServctlError> {
        Err(ServctlError::unsupported(
            "fstab operations use file recovery material",
        ))
    }

    fn recover_runtime(
        &mut self,
        _plan: &OperationPlan,
        _evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        Err(ServctlError::unsupported(
            "fstab operations use file recovery material",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::rc::Rc;

    use servctl_core::{ConfirmationPolicy, Principal, RiskClass};

    use super::*;
    use crate::command::{CommandOutput, CommandRequest, CommandRunner};

    const LSBLK_JSON: &str = r#"{
        "blockdevices": [
            {"name":"sda","path":"/dev/sda","size":1000,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"sda2","path":"/dev/sda2","size":900,"ro":false,"type":"part","fstype":"ext4","uuid":"root-uuid","model":null,"rm":false}
             ]},
            {"name":"vdb","path":"/dev/vdb","size":1048576,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"vdb1","path":"/dev/vdb1","size":1048576,"ro":false,"type":"part","fstype":"ext4","uuid":"test-uuid","model":null,"rm":false}
             ]}
        ]
    }"#;

    const MOUNTINFO: &str = "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n";
    const SWAPS: &str = "Filename\tType\tSize\tUsed\tPriority\n";
    const FSTAB: &str =
        "# comment line\nUUID=root-uuid / ext4 defaults 0 1\n\ntmpfs /tmp tmpfs defaults 0 0\n";

    struct Fixture {
        root: PathBuf,
        recovery_root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let id = servctl_core::OperationId::new().as_str().to_string();
            let root = std::env::temp_dir().join(format!("servctl-fstab-test-{id}"));
            let recovery_root = std::env::temp_dir().join(format!("servctl-fstab-recovery-{id}"));
            fs::create_dir_all(root.join("proc/self")).unwrap();
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::create_dir_all(root.join("sys/class/dmi/id")).unwrap();
            fs::write(root.join("proc/self/mountinfo"), MOUNTINFO).unwrap();
            fs::write(root.join("proc/swaps"), SWAPS).unwrap();
            fs::write(root.join("etc/fstab"), FSTAB).unwrap();
            fs::write(
                root.join("sys/class/dmi/id/product_uuid"),
                "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c",
            )
            .unwrap();
            Self {
                root,
                recovery_root,
            }
        }

        fn fstab(&self) -> String {
            fs::read_to_string(self.root.join("etc/fstab")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
            let _ = fs::remove_dir_all(&self.recovery_root);
        }
    }

    struct FakeRunner {
        calls: Rc<RefCell<Vec<String>>>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(format!(
                "{} {}",
                request.program.display(),
                request.args.join(" ")
            ));
            Ok(CommandOutput {
                code: Some(0),
                signal: None,
                stdout: LSBLK_JSON.to_string(),
                stderr: String::new(),
            })
        }
    }

    fn backend(fixture: &Fixture) -> StorageFstabBackend {
        StorageFstabBackend::with_roots(
            Box::new(FakeRunner {
                calls: Rc::new(RefCell::new(Vec::new())),
            }),
            fixture.root.clone(),
            fixture.recovery_root.clone(),
        )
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
    fn plan_add_binds_policy_and_preserves_unrelated_lines() {
        let fixture = Fixture::new();
        let backend = backend(&fixture);
        let plan = backend.plan_add("/dev/vdb1", "/mnt/data").unwrap();
        assert_eq!(plan.operation_type, STORAGE_FSTAB_ADD_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(backend.recovery_mode(), RecoveryMode::File);
        plan.verify_digest().unwrap();
        // Refusals: protected target, root device, unknown device.
        assert!(backend.plan_add("/dev/vdb1", "/").is_err());
        assert!(backend.plan_add("/dev/sda2", "/mnt/data").is_err());
        assert!(backend.plan_add("/dev/missing", "/mnt/data").is_err());
        // Existing target is refused.
        assert!(backend.plan_add("/dev/vdb1", "/tmp").is_err());
    }

    #[test]
    fn apply_add_then_remove_restores_original_bytes() {
        let fixture = Fixture::new();
        let mut backend = backend(&fixture);
        let mut context = execution_context();
        let original = fixture.fstab();
        let add_plan = backend.plan_add("/dev/vdb1", "/mnt/data").unwrap();
        assert_eq!(
            backend.apply(&add_plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        let added = fixture.fstab();
        assert!(added.contains("UUID=test-uuid /mnt/data ext4 defaults 0 2"));
        assert!(added.contains("# comment line"));
        assert!(added.contains("UUID=root-uuid / ext4 defaults 0 1"));
        assert_eq!(
            backend.verify(&add_plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
        // Re-adding the same target is refused.
        assert!(backend.plan_add("/dev/vdb1", "/mnt/data").is_err());
        // Removal restores the exact original bytes.
        let remove_plan = backend.plan_remove("/mnt/data").unwrap();
        assert_eq!(
            backend.apply(&remove_plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(fixture.fstab(), original);
        assert_eq!(
            backend.verify(&remove_plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
        // Removing a missing entry is refused.
        assert!(backend.plan_remove("/mnt/data").is_err());
    }

    #[test]
    fn recovery_material_and_recover_restore_exact_previous_bytes() {
        let fixture = Fixture::new();
        let mut backend = backend(&fixture);
        let mut context = execution_context();
        let original = fixture.fstab();
        let add_plan = backend.plan_add("/dev/vdb1", "/mnt/data").unwrap();
        let material = backend.recovery_material(&add_plan, &NullContext).unwrap();
        assert_eq!(material.resources.len(), 1);
        // Simulate the store copying the recovery source into the operation
        // material directory, then mutate fstab through apply.
        let material_dir = fixture
            .recovery_root
            .join(add_plan.operation_id.as_str())
            .join("recovery/material");
        fs::create_dir_all(&material_dir).unwrap();
        fs::write(material_dir.join("0000.bin"), original.as_bytes()).unwrap();
        backend.apply(&add_plan, &mut context).unwrap();
        assert_ne!(fixture.fstab(), original);
        // Recovery restores the exact previous bytes. The engine passes the
        // linked recovery plan (a new operation ID with recovery_of set) to
        // recover(); the material must be read from the original operation's
        // journal directory.
        let mut recovery_plan = add_plan.clone();
        recovery_plan.operation_id = servctl_core::OperationId::new();
        recovery_plan.recovery_of = Some(add_plan.operation_id.clone());
        recovery_plan.plan_digest = String::new();
        recovery_plan = recovery_plan.bind().unwrap();
        let outcome = backend.recover(&recovery_plan, &mut context).unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints[0].digest, add_plan.preconditions[0].digest);
            }
            other => panic!("expected Restored, got {other:?}"),
        }
        assert_eq!(fixture.fstab(), original);
    }

    #[test]
    fn apply_is_refused_outside_the_disposable_vm_identity() {
        let fixture = Fixture::new();
        fs::write(
            fixture.root.join("sys/class/dmi/id/product_uuid"),
            "not-the-test-vm",
        )
        .unwrap();
        let mut backend = backend(&fixture);
        let plan = backend.plan_add("/dev/vdb1", "/mnt/data").unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedBackend);
        assert_eq!(fixture.fstab(), FSTAB);
    }

    #[test]
    fn descriptor_declares_fstab_operations() {
        let descriptor = StorageFstabBackend::descriptor();
        assert_eq!(
            descriptor.operations,
            vec![STORAGE_FSTAB_ADD_OPERATION, STORAGE_FSTAB_REMOVE_OPERATION]
        );
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }
}
