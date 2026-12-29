//! M3-04: APT package mutations (refresh, install, upgrade).
//!
//! A refresh rewrites `/var/lib/apt/lists` from the configured sources without
//! changing any installed package state. Install and upgrade change the
//! installed package state and are classified destructive: the previous
//! package state cannot be restored by an inverse operation.
//!
//! All three operations use the engine's runtime recovery mode (ADR-0013):
//! the previous state is journaled as evidence before the first native
//! mutation, and no file recovery material is created. There is no automatic
//! rollback — a failed mutation with unchanged state ends `failed`, while a
//! partial or uncertain mutation ends `recovery_required` and is resolved
//! through reconciliation and operator review. Install/upgrade linked
//! recoveries perform native dpkg/apt repair only; they never fabricate a
//! rollback of the previous package state.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::json;
use sha2::{Digest, Sha256};

use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MutationBackend,
    OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMode, RecoveryOutcome,
    RecoveryPolicy, ServctlError, StateFingerprint, Verification, VerificationPolicy,
    VerificationStatus,
};

use crate::command::{CommandOutput, CommandRequest, CommandRunner, NativeCommandRunner};

const APT_GET: &str = "/usr/bin/apt-get";
const DPKG: &str = "/usr/bin/dpkg";
const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const ENV: &str = "/usr/bin/env";
pub const PACKAGES_REFRESH_OPERATION: &str = "packages.refresh";
pub const PACKAGES_INSTALL_OPERATION: &str = "packages.install";
pub const PACKAGES_UPGRADE_OPERATION: &str = "packages.upgrade";
const LISTS_RESOURCE: &str = "var/lib/apt/lists";
const DEFAULT_LISTS_DIR: &str = "/var/lib/apt/lists";
const MAX_LIST_ENTRIES: usize = 100_000;

/// Validate a Debian package name (lowercase letters, digits, `+`, `-`, `.`).
fn validate_package_name(package: &str) -> Result<(), ServctlError> {
    if package.len() < 2 || package.len() > 63 {
        return Err(ServctlError::invalid_input("invalid package name length"));
    }
    let mut chars = package.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return Err(ServctlError::invalid_input(
            "package name must start with a letter or digit",
        ));
    }
    if !package
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
    {
        return Err(ServctlError::invalid_input(
            "package name contains unsupported characters",
        ));
    }
    Ok(())
}

/// Runtime dpkg state of one package, captured through a bounded read-only
/// dpkg-query. Removed-but-config-files and half-installed states are kept
/// distinct from fully installed packages.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageState {
    package: String,
    status: String,
    version: String,
}

impl PackageState {
    fn installed(&self) -> bool {
        self.status.starts_with("ii")
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "package={}\nstatus={}\nversion={}\n",
            self.package, self.status, self.version
        )
        .into_bytes()
    }

    fn digest(&self) -> String {
        digest_bytes(&self.canonical_bytes())
    }

    fn fingerprint(&self) -> StateFingerprint {
        StateFingerprint {
            resource_key: self.package.clone(),
            digest: self.digest(),
        }
    }
}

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

pub struct PackagesMutationBackend {
    runner: Box<dyn CommandRunner>,
    lists_dir: PathBuf,
    /// Set by `apply` so the mandatory readback can truthfully report whether
    /// the native update succeeded. `None` on a fresh backend (reconciliation)
    /// always yields `Mismatch`, never a false clean readback.
    apply_succeeded: Option<bool>,
}

impl Default for PackagesMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PackagesMutationBackend {
    pub fn new() -> Self {
        Self {
            runner: Box::new(NativeCommandRunner),
            lists_dir: PathBuf::from(DEFAULT_LISTS_DIR),
            apply_succeeded: None,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "apt-get-mutation",
            version: "0.1.0",
            description: "APT package list refresh, install and upgrade with journaled runtime evidence and no automatic rollback",
            operations: vec![
                PACKAGES_REFRESH_OPERATION,
                PACKAGES_INSTALL_OPERATION,
                PACKAGES_UPGRADE_OPERATION,
            ],
            resource_ownership: vec!["packages"],
            native_prerequisites: vec![APT_GET, DPKG, DPKG_QUERY],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "journaled-previous-state-no-automatic-rollback",
            interrupt_policy: "bounded-native-command; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_runner(runner: Box<dyn CommandRunner>, lists_dir: PathBuf) -> Self {
        Self {
            runner,
            lists_dir,
            apply_succeeded: None,
        }
    }

    /// Fingerprint the package list directory as the sorted set of entry
    /// names. This is a bounded read of native state, not a content hash of
    /// every list file.
    fn lists_fingerprint(&self) -> Result<StateFingerprint, ServctlError> {
        let entries = fs::read_dir(&self.lists_dir).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to read package list directory: {error}"),
            )
        })?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to read package list directory entry: {error}"),
                )
            })?;
            names.push(entry.file_name().to_string_lossy().into_owned());
            if names.len() > MAX_LIST_ENTRIES {
                return Err(ServctlError::new(
                    ErrorCode::StateUnavailable,
                    "package list directory has too many entries to fingerprint safely",
                ));
            }
        }
        names.sort();
        let digest = digest_bytes(names.join("\n").as_bytes());
        Ok(StateFingerprint {
            resource_key: LISTS_RESOURCE.to_string(),
            digest,
        })
    }

    /// Build the typed refresh plan. The desired list state depends on the
    /// configured sources and cannot be known at plan time, so the planned
    /// after-digest equals the precondition digest; the readback status
    /// reflects whether the native update succeeded, and reconciliation
    /// decides the truthful outcome from the observed list state.
    pub fn plan_refresh(&self) -> Result<OperationPlan, ServctlError> {
        let current = self.lists_fingerprint()?;
        let parameters = BTreeMap::new();
        let request_digest = compute_request_digest(PACKAGES_REFRESH_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: PACKAGES_REFRESH_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: LISTS_RESOURCE.to_string(),
                action: "refresh".to_string(),
                before_digest: current.digest.clone(),
                after_digest: current.digest.clone(),
                summary: "refresh APT package lists from configured sources; no installed package state is changed"
                    .to_string(),
            }],
            resource_keys: vec![LISTS_RESOURCE.to_string()],
            preconditions: vec![current],
            capabilities: vec![Capability::PackagesSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Reversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::ManualIntervention,
            confirmation: servctl_core::ConfirmationPolicy::Standard,
            summary: "refresh APT package lists".to_string(),
            plan_digest: String::new(),
        }
        .bind()
    }

    /// Read the current dpkg state of one package through a bounded
    /// read-only dpkg-query. A package unknown to dpkg is reported as
    /// `not-installed`; other database states (config-files-only, half
    /// installed, triggers-awaited) are preserved verbatim.
    fn read_package_state(&self, package: &str) -> Result<PackageState, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(DPKG_QUERY),
            args: vec![
                "-W".to_string(),
                "-f".to_string(),
                "${db:Status-Abbrev} ${Version}".to_string(),
                package.to_string(),
            ],
            max_output_bytes: 64 * 1024,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            if output.stderr.contains("no packages found") {
                return Ok(PackageState {
                    package: package.to_string(),
                    status: "not-installed".to_string(),
                    version: String::new(),
                });
            }
            return Err(ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("dpkg-query failed: {}", output.stderr.trim()),
            ));
        }
        let stdout = output.stdout;
        let mut parts = stdout.split_whitespace();
        let status = parts.next().unwrap_or_default().to_string();
        let version = parts.next().unwrap_or_default().to_string();
        if status.is_empty() {
            return Err(ServctlError::new(
                ErrorCode::StateUnavailable,
                "dpkg-query returned an empty package status",
            ));
        }
        Ok(PackageState {
            package: package.to_string(),
            status,
            version,
        })
    }

    /// Run apt-get with debconf forced to noninteractive mode. The native
    /// command runner starts with an empty environment and null stdin, so
    /// `/usr/bin/env` sets DEBIAN_FRONTEND without changing CommandRequest.
    /// Interactive conffile and maintainer-script prompts therefore resolve
    /// to dpkg defaults; operators must review modified conffiles afterwards.
    fn run_apt(&self, args: &[&str], sensitive: bool) -> Result<CommandOutput, ServctlError> {
        let mut full_args = vec![
            "DEBIAN_FRONTEND=noninteractive".to_string(),
            APT_GET.to_string(),
        ];
        full_args.extend(args.iter().map(|arg| arg.to_string()));
        let request = CommandRequest {
            program: PathBuf::from(ENV),
            args: full_args,
            max_output_bytes: 8 * 1024 * 1024,
            timeout_seconds: 600,
        };
        if sensitive {
            self.runner.run_sensitive(request)
        } else {
            self.runner.run(request)
        }
    }

    /// Build the typed install or upgrade plan. Both operations are
    /// destructive: the previous package state cannot be restored by an
    /// inverse operation, so recovery is limited to native dpkg/apt repair
    /// under an operator-confirmed linked recovery. The planned after-digest
    /// equals the precondition digest because the resulting version depends
    /// on repository state; apply and readback report the truthful outcome.
    fn plan_package_mutation(
        &self,
        operation_type: &str,
        package: &str,
    ) -> Result<OperationPlan, ServctlError> {
        validate_package_name(package)?;
        let current = self.read_package_state(package)?;
        let action = if operation_type == PACKAGES_INSTALL_OPERATION {
            "install"
        } else {
            "upgrade"
        };
        if action == "upgrade" && !current.installed() {
            return Err(ServctlError::invalid_input(format!(
                "package {package} is not installed; use packages.install instead"
            )));
        }
        let parameters = BTreeMap::from([
            ("action".to_string(), action.to_string()),
            ("package".to_string(), package.to_string()),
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
                resource_key: package.to_string(),
                action: action.to_string(),
                before_digest: current.digest(),
                after_digest: current.digest(),
                summary: format!(
                    "{action} package {package} with explicit destructive confirmation; no automatic rollback; native dpkg/apt repair only through an operator-confirmed linked recovery"
                ),
            }],
            resource_keys: vec![package.to_string()],
            preconditions: vec![current.fingerprint()],
            capabilities: vec![Capability::PackagesSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Irreversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::NativeRepair,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("{action} package {package}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    pub fn plan_install(&self, package: &str) -> Result<OperationPlan, ServctlError> {
        self.plan_package_mutation(PACKAGES_INSTALL_OPERATION, package)
    }

    pub fn plan_upgrade(&self, package: &str) -> Result<OperationPlan, ServctlError> {
        self.plan_package_mutation(PACKAGES_UPGRADE_OPERATION, package)
    }

    /// Native dpkg/apt repair for an interrupted or failed package mutation.
    /// This never restores the previous package state: it only leaves dpkg in
    /// a consistent state, so the linked recovery truthfully reports
    /// `Unknown` instead of a fabricated rollback.
    fn repair_native_state(&self) -> Result<(), ServctlError> {
        let configure = self.runner.run_sensitive(CommandRequest {
            program: PathBuf::from(DPKG),
            args: vec!["--configure".to_string(), "-a".to_string()],
            max_output_bytes: 8 * 1024 * 1024,
            timeout_seconds: 600,
        })?;
        if !configure.success() {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                format!("dpkg --configure -a failed: {}", configure.stderr.trim()),
            ));
        }
        let fix = self.run_apt(&["-f", "install", "-y"], true)?;
        if !fix.success() {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                format!("apt-get -f install failed: {}", fix.stderr.trim()),
            ));
        }
        let audit = self.runner.run(CommandRequest {
            program: PathBuf::from(DPKG),
            args: vec!["--audit".to_string()],
            max_output_bytes: 1024 * 1024,
            timeout_seconds: 60,
        })?;
        if !audit.success() || !audit.stdout.trim().is_empty() {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                format!(
                    "dpkg audit still reports unresolved packages: {}",
                    audit.stdout.trim()
                ),
            ));
        }
        Ok(())
    }

    fn package_fingerprint(&self, plan: &OperationPlan) -> Result<StateFingerprint, ServctlError> {
        let package = plan.parameters.get("package").ok_or_else(|| {
            ServctlError::invalid_input("package plan is missing the package parameter")
        })?;
        Ok(self.read_package_state(package)?.fingerprint())
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        match plan.operation_type.as_str() {
            PACKAGES_REFRESH_OPERATION => self.validate_refresh_plan(plan),
            PACKAGES_INSTALL_OPERATION | PACKAGES_UPGRADE_OPERATION => {
                self.validate_package_plan(plan)
            }
            _ => Err(ServctlError::invalid_input(
                "packages backend received a different operation type",
            )),
        }
    }

    fn validate_refresh_plan(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if plan.operation_type != PACKAGES_REFRESH_OPERATION {
            return Err(ServctlError::invalid_input(
                "packages backend received a different operation type",
            ));
        }
        if !plan.parameters.is_empty() {
            return Err(ServctlError::invalid_input(
                "refresh plan must not carry typed parameters",
            ));
        }
        if plan.request_digest != compute_request_digest(&plan.operation_type, &plan.parameters)? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "packages request digest does not match typed parameters",
            ));
        }
        if plan.resource_keys != vec![LISTS_RESOURCE.to_string()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != LISTS_RESOURCE
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != LISTS_RESOURCE
            || plan.changes[0].action != "refresh"
        {
            return Err(ServctlError::invalid_input(
                "refresh plan has unexpected resources or changes",
            ));
        }
        if plan.capabilities != vec![Capability::PackagesSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Reversible
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::ManualIntervention
            || plan.confirmation != servctl_core::ConfirmationPolicy::Standard
        {
            return Err(ServctlError::invalid_input(
                "refresh plan has unsupported safety or recovery policy",
            ));
        }
        Ok(())
    }

    fn validate_package_plan(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let action = if plan.operation_type == PACKAGES_INSTALL_OPERATION {
            "install"
        } else {
            "upgrade"
        };
        let package = plan.parameters.get("package").ok_or_else(|| {
            ServctlError::invalid_input("package plan is missing the package parameter")
        })?;
        validate_package_name(package)?;
        if plan.parameters.get("action").map(String::as_str) != Some(action)
            || plan.parameters.len() != 2
            || plan.request_digest
                != compute_request_digest(&plan.operation_type, &plan.parameters)?
        {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "packages request digest does not match typed parameters",
            ));
        }
        if plan.resource_keys != vec![package.clone()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != *package
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != *package
            || plan.changes[0].action != action
        {
            return Err(ServctlError::invalid_input(
                "package plan has unexpected resources or changes",
            ));
        }
        if plan.capabilities != vec![Capability::PackagesSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Irreversible
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::NativeRepair
            || plan.confirmation != servctl_core::ConfirmationPolicy::Destructive
        {
            return Err(ServctlError::invalid_input(
                "package plan has unsupported safety or recovery policy",
            ));
        }
        Ok(())
    }

    fn apply_refresh(&mut self) -> Result<ApplyOutcome, ServctlError> {
        let before = self.lists_fingerprint()?;
        let output = self.run_update()?;
        if !output.success() {
            self.apply_succeeded = Some(false);
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("apt-get update failed: {}", output.stderr.trim()),
            ));
        }
        self.apply_succeeded = Some(true);
        let after = self.lists_fingerprint()?;
        if after.digest == before.digest {
            Ok(ApplyOutcome::NoChange)
        } else {
            Ok(ApplyOutcome::Changed)
        }
    }

    fn apply_package_mutation(
        &mut self,
        plan: &OperationPlan,
    ) -> Result<ApplyOutcome, ServctlError> {
        let package = plan.parameters.get("package").ok_or_else(|| {
            ServctlError::invalid_input("package plan is missing the package parameter")
        })?;
        let install = plan.operation_type == PACKAGES_INSTALL_OPERATION;
        let before = self.read_package_state(package)?;
        if install && before.installed() {
            // Re-installing an installed package is a truthful no-op; the
            // operator still needs destructive confirmation because the plan
            // was built as an install mutation.
            self.apply_succeeded = Some(true);
            return Ok(ApplyOutcome::NoChange);
        }
        let args: Vec<&str> = if install {
            vec!["install", "-y", package]
        } else {
            vec!["install", "--only-upgrade", "-y", package]
        };
        let output = self.run_apt(&args, false)?;
        if !output.success() {
            self.apply_succeeded = Some(false);
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("apt-get package mutation failed: {}", output.stderr.trim()),
            ));
        }
        self.apply_succeeded = Some(true);
        let after = self.read_package_state(package)?;
        if after.digest() == before.digest() {
            Ok(ApplyOutcome::NoChange)
        } else {
            Ok(ApplyOutcome::Changed)
        }
    }

    fn run_update(&self) -> Result<CommandOutput, ServctlError> {
        self.runner.run(CommandRequest {
            program: PathBuf::from(APT_GET),
            args: vec!["update".to_string()],
            max_output_bytes: 4 * 1024 * 1024,
            timeout_seconds: 120,
        })
    }
}

impl MutationBackend for PackagesMutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        self.validate_plan(plan)?;
        match plan.operation_type.as_str() {
            PACKAGES_REFRESH_OPERATION => Ok(vec![self.lists_fingerprint()?]),
            _ => Ok(vec![self.package_fingerprint(plan)?]),
        }
    }

    fn recovery_material(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<servctl_core::RecoveryMaterial, ServctlError> {
        Err(ServctlError::unsupported(
            "package list refresh uses ADR-0013 runtime evidence",
        ))
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        self.validate_plan(plan)?;
        match plan.operation_type.as_str() {
            PACKAGES_REFRESH_OPERATION => self.apply_refresh(),
            _ => self.apply_package_mutation(plan),
        }
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        self.validate_plan(plan)?;
        // The readback status reflects whether the native update succeeded in
        // this engine session. A failed update reports Mismatch so the engine
        // can distinguish Failed (lists unchanged) from RecoveryRequired
        // (lists partially changed); a fresh backend reconciling an
        // unresolved operation always reports Mismatch and never a false
        // clean readback.
        let status = if self.apply_succeeded == Some(true) {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        let fingerprint = match plan.operation_type.as_str() {
            PACKAGES_REFRESH_OPERATION => self.lists_fingerprint()?,
            _ => self.package_fingerprint(plan)?,
        };
        Ok(Verification {
            status,
            fingerprints: vec![fingerprint],
        })
    }

    fn recover(
        &mut self,
        _plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        Err(ServctlError::unsupported(
            "package list refresh has no automatic rollback",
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
        self.validate_plan(plan)?;
        match plan.operation_type.as_str() {
            PACKAGES_REFRESH_OPERATION => {
                let current = self.lists_fingerprint()?;
                if current.digest != plan.preconditions[0].digest {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "current package list state does not match the approved plan preconditions",
                    ));
                }
                Ok(BTreeMap::from([
                    ("resource".to_string(), LISTS_RESOURCE.to_string()),
                    ("digest".to_string(), current.digest),
                ]))
            }
            _ => {
                let current = self.package_fingerprint(plan)?;
                if current.digest != plan.preconditions[0].digest {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "current package state does not match the approved plan preconditions",
                    ));
                }
                let package = plan.parameters.get("package").ok_or_else(|| {
                    ServctlError::invalid_input("package plan is missing the package parameter")
                })?;
                let state = self.read_package_state(package)?;
                let mut evidence = BTreeMap::from([
                    ("resource".to_string(), package.clone()),
                    ("status".to_string(), state.status),
                    ("digest".to_string(), current.digest),
                ]);
                // Evidence values must be non-empty; a not-installed package
                // has no version, so the version key is omitted entirely.
                if !state.version.is_empty() {
                    evidence.insert("version".to_string(), state.version);
                }
                Ok(evidence)
            }
        }
    }

    fn recover_runtime(
        &mut self,
        plan: &OperationPlan,
        _evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        match plan.operation_type.as_str() {
            PACKAGES_REFRESH_OPERATION => {
                // A refresh cannot be inverted; uncertainty is resolved by
                // reconciliation and operator review, never by fabricated
                // rollback.
                Ok(RecoveryOutcome::Unknown)
            }
            _ => {
                self.validate_plan(plan)?;
                self.repair_native_state()?;
                // Native repair leaves dpkg consistent but does NOT restore
                // the previous package state, so the truthful outcome is
                // Unknown — never Restored (which would be misread as a
                // completed inverse operation).
                Ok(RecoveryOutcome::Unknown)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use servctl_core::{ConfirmationPolicy, Principal, RiskClass};

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "servctl-packages-mutation-test-{}",
                servctl_core::OperationId::new().as_str()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str) {
            fs::write(self.0.join(name), b"list").unwrap();
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct FakeRunner {
        fail: bool,
        lists_dir: PathBuf,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(request.args.join(" "));
            if self.fail {
                Ok(CommandOutput {
                    code: Some(100),
                    signal: None,
                    stdout: String::new(),
                    stderr: "injected apt-get update failure".to_string(),
                })
            } else {
                // Simulate apt-get update adding one list file the first time.
                let marker = self.lists_dir.join("b.list");
                if !marker.exists() {
                    fs::write(&marker, b"list").unwrap();
                }
                Ok(CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
    }

    fn execution_context() -> ExecutionContext {
        ExecutionContext::new(
            Principal::new(
                0,
                servctl_core::IdentityAttribution::Attributed("alice".to_string()),
                [Capability::PackagesSet],
            ),
            "digest".to_string(),
            [Capability::PackagesSet].into_iter().collect(),
        )
    }

    /// The backend never calls read-context ports; a divergent stub keeps
    /// tests independent of the read engine.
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
    fn plan_binds_refresh_policy() {
        let directory = TestDir::new();
        directory.write("a.list");
        let backend = PackagesMutationBackend::with_runner(
            Box::new(FakeRunner {
                fail: false,
                lists_dir: directory.0.clone(),
                calls: Default::default(),
            }),
            directory.0.clone(),
        );
        let plan = backend.plan_refresh().unwrap();
        assert_eq!(plan.operation_type, PACKAGES_REFRESH_OPERATION);
        assert_eq!(plan.risk, RiskClass::Reversible);
        assert_eq!(plan.recovery, RecoveryPolicy::ManualIntervention);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Standard);
        assert_eq!(plan.capabilities, vec![Capability::PackagesSet]);
        assert_eq!(plan.resource_keys, vec![LISTS_RESOURCE.to_string()]);
        assert_eq!(plan.changes[0].before_digest, plan.changes[0].after_digest);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn apply_reports_changed_and_no_change() {
        let directory = TestDir::new();
        directory.write("a.list");
        let runner = FakeRunner {
            fail: false,
            lists_dir: directory.0.clone(),
            calls: Default::default(),
        };
        let mut backend =
            PackagesMutationBackend::with_runner(Box::new(runner), directory.0.clone());
        let plan = backend.plan_refresh().unwrap();
        let mut context = execution_context();
        // The fake update adds b.list on the first run: the list state
        // changed, so the apply reports Changed; the second run is a no-op.
        let outcome = backend.apply(&plan, &mut context).unwrap();
        assert_eq!(outcome, ApplyOutcome::Changed);
        let outcome = backend.apply(&plan, &mut context).unwrap();
        assert_eq!(outcome, ApplyOutcome::NoChange);
    }

    #[test]
    fn apply_failure_is_a_stable_error() {
        let directory = TestDir::new();
        directory.write("a.list");
        let mut backend = PackagesMutationBackend::with_runner(
            Box::new(FakeRunner {
                fail: true,
                lists_dir: directory.0.clone(),
                calls: Default::default(),
            }),
            directory.0.clone(),
        );
        let plan = backend.plan_refresh().unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert!(error.message.contains("injected apt-get update failure"));
    }

    #[test]
    fn capture_previous_state_rejects_drift() {
        let directory = TestDir::new();
        directory.write("a.list");
        let mut backend = PackagesMutationBackend::with_runner(
            Box::new(FakeRunner {
                fail: false,
                lists_dir: directory.0.clone(),
                calls: Default::default(),
            }),
            directory.0.clone(),
        );
        let plan = backend.plan_refresh().unwrap();
        let context = NullContext;
        let evidence = backend.capture_previous_state(&plan, &context).unwrap();
        assert_eq!(evidence.get("resource").unwrap(), LISTS_RESOURCE);
        directory.write("b.list");
        let error = backend.capture_previous_state(&plan, &context).unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
    }

    #[test]
    fn verify_status_reflects_apply_success_and_reconciliation_default() {
        let directory = TestDir::new();
        directory.write("a.list");
        let mut backend = PackagesMutationBackend::with_runner(
            Box::new(FakeRunner {
                fail: false,
                lists_dir: directory.0.clone(),
                calls: Default::default(),
            }),
            directory.0.clone(),
        );
        let plan = backend.plan_refresh().unwrap();
        let read_context = NullContext;
        // A fresh backend reconciling an unresolved operation must never
        // report a clean readback.
        assert_eq!(
            backend.verify(&plan, &read_context).unwrap().status,
            VerificationStatus::Mismatch
        );
        let mut context = execution_context();
        backend.apply(&plan, &mut context).unwrap();
        assert_eq!(
            backend.verify(&plan, &read_context).unwrap().status,
            VerificationStatus::Matches
        );

        let mut failing = PackagesMutationBackend::with_runner(
            Box::new(FakeRunner {
                fail: true,
                lists_dir: directory.0.clone(),
                calls: Default::default(),
            }),
            directory.0.clone(),
        );
        let plan = failing.plan_refresh().unwrap();
        failing.apply(&plan, &mut context).unwrap_err();
        let verification = failing.verify(&plan, &read_context).unwrap();
        assert_eq!(verification.status, VerificationStatus::Mismatch);
        // The failed update left the lists unchanged, so the engine can
        // truthfully report Failed instead of RecoveryRequired.
        assert_eq!(
            verification.fingerprints[0].digest,
            plan.preconditions[0].digest
        );
    }

    #[test]
    fn runtime_mode_and_descriptor_are_declared() {
        let directory = TestDir::new();
        let backend = PackagesMutationBackend::with_runner(
            Box::new(FakeRunner {
                fail: false,
                lists_dir: directory.0.clone(),
                calls: Default::default(),
            }),
            directory.0.clone(),
        );
        assert_eq!(backend.recovery_mode(), RecoveryMode::Runtime);
        let descriptor = PackagesMutationBackend::descriptor();
        assert_eq!(
            descriptor.operations,
            vec![
                PACKAGES_REFRESH_OPERATION,
                PACKAGES_INSTALL_OPERATION,
                PACKAGES_UPGRADE_OPERATION
            ]
        );
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }

    /// Fake runner simulating dpkg-query, apt-get and dpkg repair against an
    /// in-memory package database.
    struct FakePackageRunner {
        /// package -> (status abbrev, version); missing = unknown to dpkg.
        packages: std::cell::RefCell<BTreeMap<String, (String, String)>>,
        fail_apt: std::cell::Cell<bool>,
        calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl FakePackageRunner {
        fn new(packages: &[(&str, &str, &str)]) -> Self {
            Self {
                packages: std::cell::RefCell::new(
                    packages
                        .iter()
                        .map(|(name, status, version)| {
                            (name.to_string(), (status.to_string(), version.to_string()))
                        })
                        .collect(),
                ),
                fail_apt: std::cell::Cell::new(false),
                calls: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
            }
        }

        fn calls_handle(&self) -> std::rc::Rc<std::cell::RefCell<Vec<String>>> {
            self.calls.clone()
        }

        fn set(&self, name: &str, status: &str, version: &str) {
            self.packages
                .borrow_mut()
                .insert(name.to_string(), (status.to_string(), version.to_string()));
        }

        fn get(&self, name: &str) -> Option<(String, String)> {
            self.packages.borrow().get(name).cloned()
        }
    }

    impl CommandRunner for FakePackageRunner {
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
            if program == DPKG_QUERY {
                let package = request.args.last().cloned().unwrap_or_default();
                return Ok(match self.get(&package) {
                    Some((status, version)) => ok(&format!("{status} {version}")),
                    None => CommandOutput {
                        code: Some(1),
                        signal: None,
                        stdout: String::new(),
                        stderr: format!("dpkg-query: no packages found matching {package}"),
                    },
                });
            }
            if program == ENV {
                // apt-get invocation through the env wrapper.
                if self.fail_apt.get() {
                    return Ok(CommandOutput {
                        code: Some(100),
                        signal: None,
                        stdout: String::new(),
                        stderr: "injected apt-get failure".to_string(),
                    });
                }
                let package = request.args.last().cloned().unwrap_or_default();
                let only_upgrade = request.args.iter().any(|arg| arg == "--only-upgrade");
                return Ok(match self.get(&package) {
                    Some((status, version)) if status.starts_with("ii") => {
                        let new_version = if only_upgrade { "1.1" } else { &version };
                        self.set(&package, "ii", new_version);
                        ok("")
                    }
                    _ if only_upgrade => CommandOutput {
                        code: Some(100),
                        signal: None,
                        stdout: String::new(),
                        stderr: "package is not installed".to_string(),
                    },
                    _ => {
                        self.set(&package, "ii", "1.0");
                        ok("")
                    }
                });
            }
            if program == DPKG {
                // --configure -a and --audit always succeed cleanly.
                return Ok(ok(""));
            }
            Ok(ok(""))
        }
    }

    fn package_backend(runner: FakePackageRunner) -> PackagesMutationBackend {
        PackagesMutationBackend::with_runner(Box::new(runner), PathBuf::from("/var/lib/apt/lists"))
    }

    #[test]
    fn plan_install_binds_destructive_policy() {
        let runner = FakePackageRunner::new(&[]);
        let backend = package_backend(runner);
        let plan = backend.plan_install("m3-04-demo").unwrap();
        assert_eq!(plan.operation_type, PACKAGES_INSTALL_OPERATION);
        assert_eq!(plan.risk, RiskClass::Irreversible);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::NativeRepair);
        assert_eq!(plan.capabilities, vec![Capability::PackagesSet]);
        assert_eq!(plan.resource_keys, vec!["m3-04-demo".to_string()]);
        assert_eq!(plan.changes[0].before_digest, plan.changes[0].after_digest);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_upgrade_refuses_not_installed_package() {
        let runner = FakePackageRunner::new(&[]);
        let backend = package_backend(runner);
        let error = backend.plan_upgrade("m3-04-demo").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn plan_rejects_invalid_package_names() {
        let runner = FakePackageRunner::new(&[]);
        let backend = package_backend(runner);
        for name in ["a", "-bad", "Bad Name", "bad;rm"] {
            assert!(
                backend.plan_install(name).is_err(),
                "package name {name} must be rejected"
            );
        }
    }

    #[test]
    fn apply_install_changes_then_no_change() {
        let runner = FakePackageRunner::new(&[]);
        let mut backend = package_backend(runner);
        let mut context = execution_context();
        let plan = backend.plan_install("m3-04-demo").unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        let plan = backend.plan_install("m3-04-demo").unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::NoChange
        );
    }

    #[test]
    fn apply_upgrade_bumps_version() {
        let runner = FakePackageRunner::new(&[("m3-04-demo", "ii", "1.0")]);
        let mut backend = package_backend(runner);
        let mut context = execution_context();
        let plan = backend.plan_upgrade("m3-04-demo").unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
    }

    #[test]
    fn apply_failure_marks_verification_mismatch() {
        let runner = FakePackageRunner::new(&[]);
        runner.fail_apt.set(true);
        let mut backend = package_backend(runner);
        let plan = backend.plan_install("m3-04-demo").unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Mismatch
        );
    }

    #[test]
    fn capture_previous_state_omits_empty_version_for_not_installed_package() {
        let runner = FakePackageRunner::new(&[]);
        let mut backend = package_backend(runner);
        let plan = backend.plan_install("m3-04-demo").unwrap();
        let evidence = backend.capture_previous_state(&plan, &NullContext).unwrap();
        assert_eq!(evidence.get("status").unwrap(), "not-installed");
        assert!(!evidence.contains_key("version"));
        assert!(evidence.values().all(|value| !value.is_empty()));
    }

    #[test]
    fn recover_runtime_repairs_and_reports_unknown() {
        let runner = FakePackageRunner::new(&[("m3-04-demo", "ii", "1.0")]);
        let calls = runner.calls_handle();
        let mut backend = package_backend(runner);
        let plan = backend.plan_upgrade("m3-04-demo").unwrap();
        let mut context = execution_context();
        let evidence = BTreeMap::from([("resource".to_string(), "m3-04-demo".to_string())]);
        let outcome = backend
            .recover_runtime(&plan, &evidence, &mut context)
            .unwrap();
        assert_eq!(outcome, RecoveryOutcome::Unknown);
        let calls = calls.borrow();
        assert!(calls.iter().any(|call| call.contains("--configure")));
        assert!(calls.iter().any(|call| call.contains("-f install")));
        assert!(calls.iter().any(|call| call.contains("--audit")));
    }
}
