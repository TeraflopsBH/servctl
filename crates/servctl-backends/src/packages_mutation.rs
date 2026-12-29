//! M3-04 increment 1: `packages.refresh` (APT package list refresh).
//!
//! A refresh rewrites `/var/lib/apt/lists` from the configured sources without
//! changing any installed package state. It uses the engine's runtime recovery
//! mode (ADR-0013): the previous package-list state is journaled as evidence
//! before the first native mutation, and no file recovery material is created.
//! A refresh has no automatic rollback — a failed refresh with unchanged
//! lists ends `failed`, while a partial or uncertain refresh ends
//! `recovery_required` and is resolved through reconciliation and operator
//! review, because the previous list state cannot be restored by an inverse
//! operation.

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
pub const PACKAGES_REFRESH_OPERATION: &str = "packages.refresh";
const LISTS_RESOURCE: &str = "var/lib/apt/lists";
const DEFAULT_LISTS_DIR: &str = "/var/lib/apt/lists";
const MAX_LIST_ENTRIES: usize = 100_000;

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
            description: "APT package list refresh with journaled runtime evidence",
            operations: vec![PACKAGES_REFRESH_OPERATION],
            resource_ownership: vec!["packages"],
            native_prerequisites: vec![APT_GET],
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

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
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
        Ok(vec![self.lists_fingerprint()?])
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
        Ok(Verification {
            status,
            fingerprints: vec![self.lists_fingerprint()?],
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

    fn recover_runtime(
        &mut self,
        _plan: &OperationPlan,
        _evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        // A refresh cannot be inverted; uncertainty is resolved by
        // reconciliation and operator review, never by fabricated rollback.
        Ok(RecoveryOutcome::Unknown)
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
        assert_eq!(descriptor.operations, vec![PACKAGES_REFRESH_OPERATION]);
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }
}
