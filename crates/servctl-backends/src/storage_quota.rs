//! M4-S5 increment 1: `storage.quota.set` — user quota limits on mounted
//! ext4/xfs filesystems through the native quota tools (ADR-0017).
//!
//! Previous limits are read through `repquota` and staged as canonical
//! recovery material whose digest equals the plan precondition digest
//! (the engine invariant from ADR-0016 implementation evidence); apply
//! runs `setquota` and verifies the readback; recovery restores the
//! previous limits through `setquota` with readback verification.
//!
//! Native tool behavior verified against quota 4.09 in a Debian 13
//! container: `setquota` returns 0 even when it silently does nothing for
//! a user without an existing quota record, so the backend refuses such
//! targets at plan time and verifies every readback strictly.

use std::path::{Component, Path, PathBuf};

use servctl_core::storage_policy::{StorageSafetySnapshot, TargetAssessment, assess_quota_target};
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MutationBackend,
    OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMaterial, RecoveryMode,
    RecoveryOutcome, RecoveryPolicy, RecoveryResource, ServctlError, StateFingerprint,
    Verification, VerificationPolicy, VerificationStatus,
};

use crate::command::{CommandOutput, CommandRequest};
use crate::storage_mutation::{StorageMutationBackend, compute_request_digest, digest_bytes};

const SETQUOTA_COMMAND: &str = "/usr/sbin/setquota";
const REPQUOTA_COMMAND: &str = "/usr/sbin/repquota";
const ID_COMMAND: &str = "/usr/bin/id";
const GETENT_COMMAND: &str = "/usr/bin/getent";
const MAX_NATIVE_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_RECOVERY_ROOT: &str = "/var/lib/servctl/operations";
pub const STORAGE_QUOTA_SET_OPERATION: &str = "storage.quota.set";

/// Quota limits for one principal on one filesystem. Zero means
/// unlimited, matching the native tools. Block limits use the native
/// 1K-block units (1024 bytes), exactly as `setquota` and `repquota`
/// report them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaLimits {
    pub block_soft: u64,
    pub block_hard: u64,
    pub inode_soft: u64,
    pub inode_hard: u64,
}

impl QuotaLimits {
    /// Canonical identity for binding and recovery: the four limits in a
    /// fixed text form.
    fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "block_soft={} block_hard={} inode_soft={} inode_hard={}\n",
            self.block_soft, self.block_hard, self.inode_soft, self.inode_hard
        )
        .into_bytes()
    }

    fn digest(&self) -> String {
        digest_bytes(&self.canonical_bytes())
    }

    fn fingerprint(&self, resource_key: &str) -> StateFingerprint {
        StateFingerprint {
            resource_key: resource_key.to_string(),
            digest: self.digest(),
        }
    }

    /// Parse canonical binding bytes back into limits. Malformed material
    /// is state corruption, never a silently accepted value.
    fn parse_canonical(bytes: &[u8]) -> Result<QuotaLimits, ServctlError> {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery material is not valid UTF-8",
            )
        })?;
        let mut limits = QuotaLimits {
            block_soft: 0,
            block_hard: 0,
            inode_soft: 0,
            inode_hard: 0,
        };
        let mut seen = 0;
        for field in text.split_whitespace() {
            let Some((key, value)) = field.split_once('=') else {
                return Err(malformed_limits());
            };
            let Ok(value) = value.parse::<u64>() else {
                return Err(malformed_limits());
            };
            match key {
                "block_soft" => limits.block_soft = value,
                "block_hard" => limits.block_hard = value,
                "inode_soft" => limits.inode_soft = value,
                "inode_hard" => limits.inode_hard = value,
                _ => return Err(malformed_limits()),
            }
            seen += 1;
        }
        if seen != 4 || !text.ends_with('\n') {
            return Err(malformed_limits());
        }
        Ok(limits)
    }
}

fn malformed_limits() -> ServctlError {
    ServctlError::new(
        ErrorCode::StateCorrupt,
        "recovery material contains malformed quota limits",
    )
}

/// Quota principal kind: user or group, matching the native `setquota`
/// / `repquota` flags (`-u` / `-g`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKind {
    User,
    Group,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::User => "user",
            PrincipalKind::Group => "group",
        }
    }

    /// Native tool flag selecting the principal kind.
    fn flag(self) -> &'static str {
        match self {
            PrincipalKind::User => "-u",
            PrincipalKind::Group => "-g",
        }
    }
}

/// A validated quota mutation plan with its typed parameters.
struct ValidatedQuotaPlan {
    target: String,
    kind: PrincipalKind,
    name: String,
    device: String,
    limits: QuotaLimits,
}

pub struct StorageQuotaBackend {
    /// Shared read-only snapshot, identity, and apply-gate helpers.
    snapshots: StorageMutationBackend,
    recovery_root: PathBuf,
}

impl Default for StorageQuotaBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageQuotaBackend {
    pub fn new() -> Self {
        Self {
            snapshots: StorageMutationBackend::new(),
            recovery_root: PathBuf::from(DEFAULT_RECOVERY_ROOT),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "storage-quota-mutation",
            version: "0.1.0",
            description: "ADR-0011 protected user and group quota mutations with previous-limits file recovery (ADR-0017)",
            operations: vec![STORAGE_QUOTA_SET_OPERATION],
            resource_ownership: vec!["storage"],
            native_prerequisites: vec![
                SETQUOTA_COMMAND,
                REPQUOTA_COMMAND,
                ID_COMMAND,
                GETENT_COMMAND,
                "/proc/self/mountinfo",
                "/sys/class/block",
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "previous-limits-file-recovery",
            interrupt_policy: "bounded-native-command; digest-verified-recovery-material",
        }
    }

    /// Plan one M4-S5 quota mutation under the ADR-0011
    /// protected-target policy and the ADR-0017 previous-limits recovery
    /// policy, for a user or group principal. Block limits use the native
    /// 1K-block units.
    pub fn plan_set(
        &self,
        target: &str,
        kind: PrincipalKind,
        name: &str,
        requested: QuotaLimits,
    ) -> Result<OperationPlan, ServctlError> {
        validate_mount_target(target)?;
        validate_principal_name(kind, name)?;
        let QuotaLimits {
            block_soft,
            block_hard,
            inode_soft,
            inode_hard,
        } = requested;
        if block_hard < block_soft || inode_hard < inode_soft {
            return Err(ServctlError::invalid_input(
                "hard limits must be greater than or equal to the matching soft limits",
            ));
        }
        let snapshot = self.snapshots.safety_snapshot()?;
        match assess_quota_target(&snapshot, target) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let mount = snapshot
            .mounts
            .iter()
            .find(|mount| mount.target == target)
            .expect("assessment guarantees the mount entry");
        let device = mount.source.clone();
        self.require_principal(kind, name)?;
        let current = self
            .read_limits(&device, target, kind, name)?
            .ok_or_else(|| {
                ServctlError::invalid_input(format!(
                    "{} {name} has no quota record on {target}; the principal must own files on the filesystem and quotacheck must have run before limits can be set",
                    kind.as_str()
                ))
            })?;
        let resource_key = quota_resource_key(target, kind, name);
        let parameters = std::collections::BTreeMap::from([
            ("target".to_string(), target.to_string()),
            (kind.as_str().to_string(), name.to_string()),
            ("device".to_string(), device.clone()),
            ("block_soft".to_string(), block_soft.to_string()),
            ("block_hard".to_string(), block_hard.to_string()),
            ("inode_soft".to_string(), inode_soft.to_string()),
            ("inode_hard".to_string(), inode_hard.to_string()),
            ("limits_digest".to_string(), current.digest()),
        ]);
        let request_digest = compute_request_digest(STORAGE_QUOTA_SET_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: STORAGE_QUOTA_SET_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource_key.clone(),
                action: "quota.set".to_string(),
                before_digest: current.digest(),
                after_digest: requested.digest(),
                summary: format!(
                    "set quota limits for {} {name} on {target} (blocks {block_soft}/{block_hard} 1K-blocks, inodes {inode_soft}/{inode_hard}) with explicit destructive confirmation; previous-limits recovery restores the prior limits on failure",
                    kind.as_str()
                ),
            }],
            resource_keys: vec![resource_key.clone()],
            preconditions: vec![current.fingerprint(&resource_key)],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("set quota limits for {} {name} on {target}", kind.as_str()),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<ValidatedQuotaPlan, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if plan.operation_type != STORAGE_QUOTA_SET_OPERATION {
            return Err(ServctlError::invalid_input(
                "storage quota backend received a different operation type",
            ));
        }
        let get = |key: &str| {
            plan.parameters.get(key).cloned().ok_or_else(|| {
                ServctlError::invalid_input(format!("quota plan is missing the {key} parameter"))
            })
        };
        let target = get("target")?;
        validate_mount_target(&target)?;
        // Exactly one principal parameter: "user" or "group".
        let (kind, name) = match (plan.parameters.get("user"), plan.parameters.get("group")) {
            (Some(user), None) => (PrincipalKind::User, user.clone()),
            (None, Some(group)) => (PrincipalKind::Group, group.clone()),
            _ => {
                return Err(ServctlError::invalid_input(
                    "quota plan must carry exactly one of the user or group parameters",
                ));
            }
        };
        validate_principal_name(kind, &name)?;
        let device = get("device")?;
        let parse_limit = |key: &str| {
            get(key)?.parse::<u64>().map_err(|_| {
                ServctlError::invalid_input(format!("quota plan has an invalid {key} binding"))
            })
        };
        let limits = QuotaLimits {
            block_soft: parse_limit("block_soft")?,
            block_hard: parse_limit("block_hard")?,
            inode_soft: parse_limit("inode_soft")?,
            inode_hard: parse_limit("inode_hard")?,
        };
        if limits.block_hard < limits.block_soft || limits.inode_hard < limits.inode_soft {
            return Err(ServctlError::invalid_input(
                "quota plan has inconsistent soft and hard limits",
            ));
        }
        let limits_digest = get("limits_digest")?;
        if plan.parameters.len() != 8
            || plan.request_digest
                != compute_request_digest(&plan.operation_type, &plan.parameters)?
        {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "quota request digest does not match typed parameters",
            ));
        }
        let resource_key = quota_resource_key(&target, kind, &name);
        if plan.resource_keys != vec![resource_key.clone()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != resource_key
            || plan.preconditions[0].digest != limits_digest
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != resource_key
            || plan.changes[0].action != "quota.set"
        {
            return Err(ServctlError::invalid_input(
                "quota plan has unexpected resources or changes",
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
                "quota plan has unsupported safety or recovery policy",
            ));
        }
        Ok(ValidatedQuotaPlan {
            target,
            kind,
            name,
            device,
            limits,
        })
    }

    /// Read the current limits of the `kind` principal `name` on the
    /// filesystem mounted at `target` through `repquota`. `Ok(None)` means
    /// the principal has no quota record on the filesystem (the native
    /// tools silently ignore limit changes for such principals, so callers
    /// must treat it explicitly).
    fn read_limits(
        &self,
        device: &str,
        target: &str,
        kind: PrincipalKind,
        name: &str,
    ) -> Result<Option<QuotaLimits>, ServctlError> {
        let output = self.snapshots.runner.run(CommandRequest {
            program: PathBuf::from(REPQUOTA_COMMAND),
            args: vec![kind.flag().to_string(), target.to_string()],
            max_output_bytes: MAX_NATIVE_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("repquota failed: {}", output.stderr.trim()),
            ));
        }
        if !output.stdout.contains(&format!("device {device}")) {
            // The report must describe the bound device; a different device
            // means the mount binding drifted.
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!("quota report for {target} does not describe the bound device {device}"),
            ));
        }
        parse_repquota_principal(&output.stdout, kind, name)
    }

    /// Verify that the principal exists natively (`id -u` for users,
    /// `getent group` for groups).
    fn require_principal(&self, kind: PrincipalKind, name: &str) -> Result<(), ServctlError> {
        let (program, args) = match kind {
            PrincipalKind::User => (ID_COMMAND, vec!["-u".to_string(), name.to_string()]),
            PrincipalKind::Group => (GETENT_COMMAND, vec!["group".to_string(), name.to_string()]),
        };
        let output = self.snapshots.runner.run(CommandRequest {
            program: PathBuf::from(program),
            args,
            max_output_bytes: 4096,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::invalid_input(format!(
                "{} {name} does not exist on this system",
                kind.as_str()
            )));
        }
        Ok(())
    }

    /// Revalidate the plan-time binding, the protected-target policy, and
    /// the previous limits against a fresh native snapshot.
    fn revalidate(
        &self,
        plan: &OperationPlan,
        validated: &ValidatedQuotaPlan,
    ) -> Result<QuotaLimits, ServctlError> {
        let snapshot: StorageSafetySnapshot = self.snapshots.safety_snapshot()?;
        match assess_quota_target(&snapshot, &validated.target) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let mount = snapshot
            .mounts
            .iter()
            .find(|mount| mount.target == validated.target)
            .expect("assessment guarantees the mount entry");
        if mount.source != validated.device {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "mount source of {} changed since plan time (was {}, now {})",
                    validated.target, validated.device, mount.source
                ),
            ));
        }
        let current = self
            .read_limits(
                &validated.device,
                &validated.target,
                validated.kind,
                &validated.name,
            )?
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StalePlan,
                    format!(
                        "{} {} lost its quota record on {} since plan time",
                        validated.kind.as_str(),
                        validated.name,
                        validated.target
                    ),
                )
            })?;
        if current.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "quota limits of {} {} on {} changed since plan time",
                    validated.kind.as_str(),
                    validated.name,
                    validated.target
                ),
            ));
        }
        Ok(current)
    }

    fn run_setquota(
        &self,
        kind: PrincipalKind,
        name: &str,
        limits: &QuotaLimits,
        target: &str,
    ) -> Result<CommandOutput, ServctlError> {
        self.snapshots.runner.run(CommandRequest {
            program: PathBuf::from(SETQUOTA_COMMAND),
            args: vec![
                kind.flag().to_string(),
                name.to_string(),
                limits.block_soft.to_string(),
                limits.block_hard.to_string(),
                limits.inode_soft.to_string(),
                limits.inode_hard.to_string(),
                target.to_string(),
            ],
            max_output_bytes: MAX_NATIVE_OUTPUT_BYTES,
            timeout_seconds: 120,
        })
    }

    fn read_recovery_limits(&self, plan: &OperationPlan) -> Result<QuotaLimits, ServctlError> {
        let expected = plan.parameters.get("limits_digest").ok_or_else(|| {
            ServctlError::invalid_input("quota plan is missing the limits_digest binding")
        })?;
        // The engine passes the linked recovery plan (a new operation ID)
        // to recover(), so the material is read from the original
        // operation's journal directory through the recovery_of reference.
        let owner = plan
            .recovery_of
            .clone()
            .unwrap_or_else(|| plan.operation_id.clone());
        let path = self
            .recovery_root
            .join(owner.as_str())
            .join("recovery/material/0000.bin");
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
        QuotaLimits::parse_canonical(&bytes)
    }
}

impl MutationBackend for StorageQuotaBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let current = self
            .read_limits(
                &validated.device,
                &validated.target,
                validated.kind,
                &validated.name,
            )?
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "quota record disappeared; reconciliation is required",
                )
            })?;
        Ok(vec![current.fingerprint(&quota_resource_key(
            &validated.target,
            validated.kind,
            &validated.name,
        ))])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let current = self
            .read_limits(
                &validated.device,
                &validated.target,
                validated.kind,
                &validated.name,
            )?
            .ok_or_else(|| {
                ServctlError::invalid_input(format!(
                    "{} {} has no quota record on the target filesystem",
                    validated.kind.as_str(),
                    validated.name
                ))
            })?;
        // Engine invariant (file_state validate_recovery_material): the
        // staged material bytes must hash to the plan precondition digest,
        // so the canonical limits record is staged verbatim.
        if current.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current quota limits do not match the approved plan preconditions",
            ));
        }
        let content = current.canonical_bytes();
        let path =
            std::env::temp_dir().join(format!("servctl-quota-{}.txt", plan.operation_id.as_str()));
        std::fs::write(&path, &content).map_err(|error| {
            ServctlError::execution(format!("unable to write recovery staging file: {error}"))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: quota_resource_key(
                    &validated.target,
                    validated.kind,
                    &validated.name,
                ),
                native_reference: path.to_string_lossy().into_owned(),
                content_digest: current.digest(),
            }],
        )
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let validated = self.validate_plan(plan)?;
        self.snapshots.require_apply_gate(&validated.device)?;
        // The engine has copied the recovery material into the journal by
        // now; the staging file is no longer needed.
        let _ = std::fs::remove_file(
            std::env::temp_dir().join(format!("servctl-quota-{}.txt", plan.operation_id.as_str())),
        );
        let current = self.revalidate(plan, &validated)?;
        // Identical limits already present are a truthful no_change.
        if current == validated.limits {
            return Ok(ApplyOutcome::NoChange);
        }
        let output = self.run_setquota(
            validated.kind,
            &validated.name,
            &validated.limits,
            &validated.target,
        )?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("native quota mutation failed: {}", output.stderr.trim()),
            ));
        }
        let after = self
            .read_limits(
                &validated.device,
                &validated.target,
                validated.kind,
                &validated.name,
            )?
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    "quota record disappeared during the mutation; reconciliation is required",
                )
            })?;
        if after.digest() == plan.changes[0].after_digest {
            Ok(ApplyOutcome::Changed)
        } else {
            Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                "quota limits readback does not match the requested mutation",
            ))
        }
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let current = self
            .read_limits(
                &validated.device,
                &validated.target,
                validated.kind,
                &validated.name,
            )?
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "quota record disappeared; reconciliation is required",
                )
            })?;
        let resource_key = quota_resource_key(&validated.target, validated.kind, &validated.name);
        let status = if current.digest() == plan.changes[0].after_digest {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints: vec![current.fingerprint(&resource_key)],
        })
    }

    fn recover(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        let validated = self.validate_plan(plan)?;
        self.snapshots.require_apply_gate(&validated.device)?;
        let previous = self.read_recovery_limits(plan)?;
        let output = self.run_setquota(
            validated.kind,
            &validated.name,
            &previous,
            &validated.target,
        )?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("quota limits restore failed: {}", output.stderr.trim()),
            ));
        }
        let restored = self
            .read_limits(
                &validated.device,
                &validated.target,
                validated.kind,
                &validated.name,
            )?
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    "quota record disappeared during the restore; reconciliation is required",
                )
            })?;
        if restored.digest() == plan.preconditions[0].digest {
            Ok(RecoveryOutcome::Restored(vec![restored.fingerprint(
                &quota_resource_key(&validated.target, validated.kind, &validated.name),
            )]))
        } else {
            Ok(RecoveryOutcome::Failed)
        }
    }

    fn recovery_mode(&self) -> RecoveryMode {
        RecoveryMode::File
    }
}

/// Resource key for one quota record. User keys keep the increment-1
/// format (`quota:TARGET:USER`) so existing journals stay readable;
/// group keys carry the kind (`quota:TARGET:group:GROUP`).
fn quota_resource_key(target: &str, kind: PrincipalKind, name: &str) -> String {
    match kind {
        PrincipalKind::User => format!("quota:{target}:{name}"),
        PrincipalKind::Group => format!("quota:{target}:group:{name}"),
    }
}

/// Validate a mount target path: absolute, canonical, no parent or current
/// directory components (the path is passed to native tools as an argument).
fn validate_mount_target(target: &str) -> Result<(), ServctlError> {
    let path = Path::new(target);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ServctlError::invalid_input(
            "quota target must be an absolute canonical mount path",
        ));
    }
    Ok(())
}

/// Validate a principal name for safe use as a native tool argument:
/// non-empty, a conservative character set, and never starting with `-`
/// (which native tools would parse as an option).
fn validate_principal_name(kind: PrincipalKind, name: &str) -> Result<(), ServctlError> {
    if name.is_empty()
        || name.starts_with('-')
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
    {
        return Err(ServctlError::invalid_input(format!(
            "{} name must be non-empty, must not start with `-`, and may contain only ASCII letters, digits, `.`, `_`, and `-`",
            kind.as_str()
        )));
    }
    Ok(())
}

/// Parse one principal's limits out of `repquota -u` / `repquota -g`
/// output. The report lists one line per principal with a flags field and
/// six numeric quota fields in fixed order (block used/soft/hard, file
/// used/soft/hard); grace fields are non-numeric and skipped. A principal
/// without a record yields `Ok(None)`.
fn parse_repquota_principal(
    stdout: &str,
    kind: PrincipalKind,
    name: &str,
) -> Result<Option<QuotaLimits>, ServctlError> {
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&name) {
            continue;
        }
        let numeric: Vec<u64> = fields[1..]
            .iter()
            .filter_map(|field| field.parse::<u64>().ok())
            .collect();
        if numeric.len() != 6 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "repquota report for {} {name} has an unexpected shape",
                    kind.as_str()
                ),
            ));
        }
        return Ok(Some(QuotaLimits {
            block_soft: numeric[1],
            block_hard: numeric[2],
            inode_soft: numeric[4],
            inode_hard: numeric[5],
        }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;

    use servctl_core::{ConfirmationPolicy, Principal, RiskClass};

    use super::*;
    use crate::command::CommandRunner;

    const TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";

    const LSBLK_JSON: &str = r#"{
        "blockdevices": [
            {"name":"vdb","path":"/dev/vdb","size":268435456,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"vdb1","path":"/dev/vdb1","size":268435456,"ro":false,"type":"part","fstype":"ext4","uuid":"data-uuid","model":null,"rm":false}
             ]}
        ]
    }"#;

    const MOUNTINFO: &str = "36 35 8:1 / /mnt/data rw,relatime - ext4 /dev/vdb1 rw\n";
    const MOUNTINFO_RO: &str = "36 35 8:1 / /mnt/data ro,relatime - ext4 /dev/vdb1 ro\n";
    const MOUNTINFO_VFAT: &str = "36 35 8:1 / /mnt/data rw,relatime - vfat /dev/vdb1 rw\n";
    const SWAPS: &str = "Filename\tType\tSize\tUsed\tPriority\n";

    /// In-memory quota state: the limits of `testuser` on /mnt/data.
    #[derive(Clone, Copy)]
    struct Limits {
        block_soft: u64,
        block_hard: u64,
        inode_soft: u64,
        inode_hard: u64,
    }

    struct Fixture {
        root: PathBuf,
        recovery_root: PathBuf,
    }

    impl Fixture {
        fn new(uuid: &str, mountinfo: &str) -> Self {
            let id = servctl_core::OperationId::new();
            let root = std::env::temp_dir().join(format!("servctl-quota-test-{}", id.as_str()));
            let recovery_root =
                std::env::temp_dir().join(format!("servctl-quota-recovery-{}", id.as_str()));
            fs::create_dir_all(root.join("proc/self")).unwrap();
            fs::create_dir_all(root.join("sys/class/dmi/id")).unwrap();
            fs::create_dir_all(&recovery_root).unwrap();
            fs::write(root.join("proc/self/mountinfo"), mountinfo).unwrap();
            fs::write(root.join("proc/swaps"), SWAPS).unwrap();
            fs::write(root.join("sys/class/dmi/id/product_uuid"), uuid).unwrap();
            Self {
                root,
                recovery_root,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
            let _ = fs::remove_dir_all(&self.recovery_root);
        }
    }

    struct FakeQuotaRunner {
        /// User `testuser` limits.
        limits: RefCell<Option<Limits>>,
        /// Group `testgroup` limits.
        group_limits: RefCell<Option<Limits>>,
        fail_setquota: Cell<bool>,
    }

    impl FakeQuotaRunner {
        fn new() -> Self {
            Self {
                limits: RefCell::new(Some(Limits {
                    block_soft: 1000,
                    block_hard: 2000,
                    inode_soft: 100,
                    inode_hard: 200,
                })),
                group_limits: RefCell::new(Some(Limits {
                    block_soft: 3000,
                    block_hard: 4000,
                    inode_soft: 300,
                    inode_hard: 400,
                })),
                fail_setquota: Cell::new(false),
            }
        }

        fn repquota_output(&self, group: bool) -> String {
            let (report_kind, name, limits) = if group {
                ("group", "testgroup", *self.group_limits.borrow())
            } else {
                ("user", "testuser", *self.limits.borrow())
            };
            let mut text = format!(
                "*** Report for {report_kind} quotas on device /dev/vdb1\n\
                 Block grace time: 7days; Inode grace time: 7days\n\
                 used    soft    hard  grace    used  soft  hard  grace\n\
                 ----------------------------------------------------------------------\n"
            );
            if let Some(limits) = limits {
                text.push_str(&format!(
                    "{name}  --     100   {}   {}              1   {}   {}       \n",
                    limits.block_soft, limits.block_hard, limits.inode_soft, limits.inode_hard
                ));
            }
            text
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

    impl CommandRunner for FakeQuotaRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            let program = request.program.display().to_string();
            match program.as_str() {
                "/usr/bin/lsblk" => Ok(ok(LSBLK_JSON)),
                REPQUOTA_COMMAND => {
                    let group = request.args.first().map(String::as_str) == Some("-g");
                    Ok(ok(&self.repquota_output(group)))
                }
                ID_COMMAND => {
                    let user = request.args.last().cloned().unwrap_or_default();
                    if user == "testuser" {
                        Ok(ok("1000\n"))
                    } else {
                        Ok(CommandOutput {
                            code: Some(1),
                            signal: None,
                            stdout: String::new(),
                            stderr: format!("id: '{user}': no such user\n"),
                        })
                    }
                }
                GETENT_COMMAND => {
                    let group = request.args.last().cloned().unwrap_or_default();
                    if group == "testgroup" {
                        Ok(ok("testgroup:x:1000:\n"))
                    } else {
                        Ok(CommandOutput {
                            code: Some(2),
                            signal: None,
                            stdout: String::new(),
                            stderr: format!("getent: '{group}': no such group\n"),
                        })
                    }
                }
                SETQUOTA_COMMAND => {
                    if self.fail_setquota.get() {
                        return Ok(CommandOutput {
                            code: Some(1),
                            signal: None,
                            stdout: String::new(),
                            stderr: "injected setquota failure".to_string(),
                        });
                    }
                    // args: -u|-g name block_soft block_hard inode_soft inode_hard target
                    let args = &request.args;
                    let limits = Limits {
                        block_soft: args[2].parse().unwrap(),
                        block_hard: args[3].parse().unwrap(),
                        inode_soft: args[4].parse().unwrap(),
                        inode_hard: args[5].parse().unwrap(),
                    };
                    if args[0] == "-g" {
                        *self.group_limits.borrow_mut() = Some(limits);
                    } else {
                        *self.limits.borrow_mut() = Some(limits);
                    }
                    Ok(ok(""))
                }
                _ => Ok(ok("")),
            }
        }
    }

    fn make_backend(fixture: &Fixture, runner: FakeQuotaRunner) -> StorageQuotaBackend {
        StorageQuotaBackend {
            snapshots: StorageMutationBackend::with_runner_and_root(
                Box::new(runner),
                fixture.root.clone(),
            ),
            recovery_root: fixture.recovery_root.clone(),
        }
    }

    fn test_backend() -> (Fixture, StorageQuotaBackend) {
        let fixture = Fixture::new(TEST_VM_UUID, MOUNTINFO);
        let backend = make_backend(&fixture, FakeQuotaRunner::new());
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
    fn plan_set_binds_parameters_and_refuses_protected_targets() {
        let (_fixture, backend) = test_backend();
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 10000,
                    block_hard: 20000,
                    inode_soft: 100,
                    inode_hard: 200,
                },
            )
            .unwrap();
        assert_eq!(plan.operation_type, STORAGE_QUOTA_SET_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(plan.changes[0].action, "quota.set");
        assert_eq!(plan.parameters.len(), 8);
        assert_eq!(plan.parameters.get("target").unwrap(), "/mnt/data");
        assert_eq!(plan.parameters.get("user").unwrap(), "testuser");
        assert_eq!(plan.parameters.get("device").unwrap(), "/dev/vdb1");
        assert_eq!(plan.parameters.get("block_soft").unwrap(), "10000");
        assert!(plan.parameters.contains_key("limits_digest"));
        assert_ne!(
            plan.changes[0].before_digest, plan.changes[0].after_digest,
            "a limits change alters the bound record"
        );
        plan.verify_digest().unwrap();
        // Root filesystem, unknown target, and unknown user are refused.
        assert!(
            backend
                .plan_set(
                    "/",
                    PrincipalKind::User,
                    "testuser",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        assert!(
            backend
                .plan_set(
                    "/mnt/nonexistent",
                    PrincipalKind::User,
                    "testuser",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        assert!(
            backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::User,
                    "nosuchuser",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        // Hard below soft is refused.
        assert!(
            backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::User,
                    "testuser",
                    QuotaLimits {
                        block_soft: 20000,
                        block_hard: 10000,
                        inode_soft: 100,
                        inode_hard: 200
                    }
                )
                .is_err()
        );
        // Unsafe user names are refused.
        assert!(
            backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::User,
                    "-x",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        assert!(
            backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::User,
                    "a b",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        // Relative targets are refused.
        assert!(
            backend
                .plan_set(
                    "mnt/data",
                    PrincipalKind::User,
                    "testuser",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn plan_set_refuses_read_only_and_unsupported_filesystems() {
        let ro_fixture = Fixture::new(TEST_VM_UUID, MOUNTINFO_RO);
        let ro_backend = make_backend(&ro_fixture, FakeQuotaRunner::new());
        assert!(
            ro_backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::User,
                    "testuser",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        let vfat_fixture = Fixture::new(TEST_VM_UUID, MOUNTINFO_VFAT);
        let vfat_backend = make_backend(&vfat_fixture, FakeQuotaRunner::new());
        assert!(
            vfat_backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::User,
                    "testuser",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn plan_set_refuses_a_user_without_a_quota_record() {
        let (fixture, _backend) = test_backend();
        let runner = FakeQuotaRunner {
            limits: RefCell::new(None),
            group_limits: RefCell::new(Some(Limits {
                block_soft: 3000,
                block_hard: 4000,
                inode_soft: 300,
                inode_hard: 400,
            })),
            fail_setquota: Cell::new(false),
        };
        let backend = make_backend(&fixture, runner);
        let error = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 1,
                    block_hard: 2,
                    inode_soft: 1,
                    inode_hard: 2,
                },
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert!(error.message.contains("no quota record"));
    }

    #[test]
    fn plan_set_group_binds_group_parameters_and_refuses_unknown_groups() {
        let (_fixture, backend) = test_backend();
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::Group,
                "testgroup",
                QuotaLimits {
                    block_soft: 5000,
                    block_hard: 9000,
                    inode_soft: 50,
                    inode_hard: 90,
                },
            )
            .unwrap();
        assert_eq!(plan.operation_type, STORAGE_QUOTA_SET_OPERATION);
        assert_eq!(plan.parameters.len(), 8);
        assert_eq!(plan.parameters.get("target").unwrap(), "/mnt/data");
        assert_eq!(plan.parameters.get("group").unwrap(), "testgroup");
        assert!(!plan.parameters.contains_key("user"));
        assert_eq!(plan.resource_keys, vec!["quota:/mnt/data:group:testgroup"]);
        assert!(plan.parameters.contains_key("limits_digest"));
        plan.verify_digest().unwrap();
        // User resource keys keep the increment-1 format.
        let user_plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 1,
                    block_hard: 2,
                    inode_soft: 1,
                    inode_hard: 2,
                },
            )
            .unwrap();
        assert_eq!(user_plan.resource_keys, vec!["quota:/mnt/data:testuser"]);
        // Unknown groups and unsafe group names are refused.
        assert!(
            backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::Group,
                    "nosuchgroup",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
        assert!(
            backend
                .plan_set(
                    "/mnt/data",
                    PrincipalKind::Group,
                    "-x",
                    QuotaLimits {
                        block_soft: 1,
                        block_hard: 2,
                        inode_soft: 1,
                        inode_hard: 2
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn plan_set_refuses_a_group_without_a_quota_record() {
        let (fixture, _backend) = test_backend();
        let runner = FakeQuotaRunner {
            limits: RefCell::new(Some(Limits {
                block_soft: 1000,
                block_hard: 2000,
                inode_soft: 100,
                inode_hard: 200,
            })),
            group_limits: RefCell::new(None),
            fail_setquota: Cell::new(false),
        };
        let backend = make_backend(&fixture, runner);
        let error = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::Group,
                "testgroup",
                QuotaLimits {
                    block_soft: 1,
                    block_hard: 2,
                    inode_soft: 1,
                    inode_hard: 2,
                },
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert!(error.message.contains("no quota record"));
    }

    #[test]
    fn apply_set_group_updates_limits_and_verifies() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::Group,
                "testgroup",
                QuotaLimits {
                    block_soft: 5000,
                    block_hard: 9000,
                    inode_soft: 50,
                    inode_hard: 90,
                },
            )
            .unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
    }

    #[test]
    fn plan_set_refuses_a_plan_with_both_principal_parameters() {
        let (_fixture, mut backend) = test_backend();
        let mut plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 1,
                    block_hard: 2,
                    inode_soft: 1,
                    inode_hard: 2,
                },
            )
            .unwrap();
        // Swap the device binding for a second principal parameter and
        // re-bind the plan so the digests are consistent: the plan now
        // carries both user and group and must be refused.
        plan.parameters.remove("device");
        plan.parameters
            .insert("group".to_string(), "testgroup".to_string());
        plan.request_digest =
            compute_request_digest(&plan.operation_type, &plan.parameters).unwrap();
        let plan = plan.bind().unwrap();
        let error = backend.apply(&plan, &mut execution_context()).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn apply_set_updates_limits_and_verifies() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 10000,
                    block_hard: 20000,
                    inode_soft: 100,
                    inode_hard: 200,
                },
            )
            .unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
    }

    #[test]
    fn apply_set_is_no_change_for_identical_limits() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        // The fixture limits are exactly 1000/2000/100/200.
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 1000,
                    block_hard: 2000,
                    inode_soft: 100,
                    inode_hard: 200,
                },
            )
            .unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::NoChange
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
    }

    #[test]
    fn quota_recovery_roundtrip_restores_previous_limits() {
        let (fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 10000,
                    block_hard: 20000,
                    inode_soft: 100,
                    inode_hard: 200,
                },
            )
            .unwrap();
        let material = backend.recovery_material(&plan, &NullContext).unwrap();
        assert_eq!(material.resources.len(), 1);
        let resource = &material.resources[0];
        // Engine invariant: the material matches the plan preconditions
        // 1:1 by resource key and digest.
        assert_eq!(resource.resource_key, plan.preconditions[0].resource_key);
        assert_eq!(resource.content_digest, plan.preconditions[0].digest);
        let material_bytes = fs::read(&resource.native_reference).unwrap();
        assert_eq!(digest_bytes(&material_bytes), resource.content_digest);
        let material_dir = fixture
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material");
        fs::create_dir_all(&material_dir).unwrap();
        fs::write(material_dir.join("0000.bin"), &material_bytes).unwrap();
        // Apply the change, then recover through a linked recovery plan.
        backend.apply(&plan, &mut context).unwrap();
        let mut recovery_plan = plan.clone();
        recovery_plan.operation_id = servctl_core::OperationId::new();
        recovery_plan.recovery_of = Some(plan.operation_id.clone());
        recovery_plan.plan_digest = String::new();
        recovery_plan = recovery_plan.bind().unwrap();
        let outcome = backend.recover(&recovery_plan, &mut context).unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints[0].digest, plan.preconditions[0].digest);
            }
            other => panic!("expected Restored, got {other:?}"),
        }
        // The previous limits are back: verification no longer matches
        // the requested change.
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Mismatch
        );
    }

    #[test]
    fn apply_set_is_refused_outside_the_disposable_vm_identity() {
        let fixture = Fixture::new("not-the-test-vm", MOUNTINFO);
        let mut backend = make_backend(&fixture, FakeQuotaRunner::new());
        let plan = backend
            .plan_set(
                "/mnt/data",
                PrincipalKind::User,
                "testuser",
                QuotaLimits {
                    block_soft: 10000,
                    block_hard: 20000,
                    inode_soft: 100,
                    inode_hard: 200,
                },
            )
            .unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn canonical_limits_roundtrip_through_parse() {
        let limits = QuotaLimits {
            block_soft: 10000,
            block_hard: 20000,
            inode_soft: 100,
            inode_hard: 200,
        };
        let parsed = QuotaLimits::parse_canonical(&limits.canonical_bytes()).unwrap();
        assert_eq!(parsed, limits);
        assert!(QuotaLimits::parse_canonical(b"block_soft=1\n").is_err());
        assert!(
            QuotaLimits::parse_canonical(b"block_soft=x block_hard=2 inode_soft=3 inode_hard=4\n")
                .is_err()
        );
        assert!(
            QuotaLimits::parse_canonical(b"block_soft=1 block_hard=2 inode_soft=3 inode_hard=4")
                .is_err()
        );
    }

    #[test]
    fn repquota_parser_handles_grace_fields_and_missing_users() {
        let report = "*** Report for user quotas on device /dev/vdb1\n\
                      User            used    soft    hard  grace    used  soft  hard  grace\n\
                      testuser  --     100   10000   20000  6days     1   100   200  6days\n";
        let limits = parse_repquota_principal(report, PrincipalKind::User, "testuser")
            .unwrap()
            .unwrap();
        assert_eq!(limits.block_soft, 10000);
        assert_eq!(limits.block_hard, 20000);
        assert_eq!(limits.inode_soft, 100);
        assert_eq!(limits.inode_hard, 200);
        assert!(
            parse_repquota_principal(report, PrincipalKind::User, "nosuchuser")
                .unwrap()
                .is_none()
        );
        let malformed = "testuser  --     100   10000\n";
        assert!(parse_repquota_principal(malformed, PrincipalKind::User, "testuser").is_err());
    }

    #[test]
    fn descriptor_declares_the_quota_operation() {
        let descriptor = StorageQuotaBackend::descriptor();
        assert_eq!(descriptor.operations, vec![STORAGE_QUOTA_SET_OPERATION]);
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }
}
