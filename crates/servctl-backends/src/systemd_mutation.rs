//! M3-03 systemd service mutations with ADR-0013 recover-by-inverse.
//!
//! Service active/enabled state is runtime state, not a native file, so this
//! backend uses the engine's runtime recovery mode: previous state is captured
//! immediately before the first native mutation and journaled as evidence;
//! recovery converges native state back to that evidence with inverse
//! `systemctl` operations. No file recovery material is created and no
//! untracked state files are written.
//!
//! Only `.service` units in states whose previous state can be restored
//! exactly by inverse recovery are eligible. Masked units, transient active
//! states, and servctl's own units are refused.

use std::collections::BTreeMap;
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

const SYSTEMCTL: &str = "/usr/bin/systemctl";

pub const SERVICE_START_OPERATION: &str = "system.services.start";
pub const SERVICE_STOP_OPERATION: &str = "system.services.stop";
pub const SERVICE_RESTART_OPERATION: &str = "system.services.restart";
pub const SERVICE_ENABLE_OPERATION: &str = "system.services.enable";
pub const SERVICE_DISABLE_OPERATION: &str = "system.services.disable";

pub const SERVICE_MUTATION_OPERATIONS: [&str; 5] = [
    SERVICE_START_OPERATION,
    SERVICE_STOP_OPERATION,
    SERVICE_RESTART_OPERATION,
    SERVICE_ENABLE_OPERATION,
    SERVICE_DISABLE_OPERATION,
];

const ACTIONS: [&str; 5] = ["start", "stop", "restart", "enable", "disable"];

fn operation_for_action(action: &str) -> Option<&'static str> {
    match action {
        "start" => Some(SERVICE_START_OPERATION),
        "stop" => Some(SERVICE_STOP_OPERATION),
        "restart" => Some(SERVICE_RESTART_OPERATION),
        "enable" => Some(SERVICE_ENABLE_OPERATION),
        "disable" => Some(SERVICE_DISABLE_OPERATION),
        _ => None,
    }
}

fn action_for_operation(operation_type: &str) -> Option<&'static str> {
    ACTIONS
        .into_iter()
        .find(|action| operation_for_action(action) == Some(operation_type))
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

fn digest_json(value: &serde_json::Value) -> Result<String, ServctlError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        ServctlError::internal(format!("unable to serialize digest input: {error}"))
    })?;
    Ok(digest_bytes(&bytes))
}

fn compute_request_digest(
    operation_type: &str,
    parameters: &BTreeMap<String, String>,
) -> Result<String, ServctlError> {
    digest_json(&json!({
        "operation_type": operation_type,
        "parameters": parameters,
    }))
}

/// Validate a service unit name. Only `.service` units with a conservative
/// character set are accepted; servctl's own units are protected so the
/// tool's recovery services cannot be mutated through this backend.
fn validate_unit_name(unit: &str) -> Result<(), ServctlError> {
    if unit.is_empty() || unit.len() > 256 {
        return Err(ServctlError::invalid_input("invalid service unit name"));
    }
    let Some(stem) = unit.strip_suffix(".service") else {
        return Err(ServctlError::invalid_input(
            "only .service units are supported by this backend",
        ));
    };
    if stem.is_empty()
        || !stem.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, ':' | '_' | '-' | '.' | '@')
        })
    {
        return Err(ServctlError::invalid_input(
            "service unit name contains unsupported characters",
        ));
    }
    if stem.starts_with("servctl") {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "servctl's own systemd units are protected from mutation",
        ));
    }
    Ok(())
}

/// Runtime state of one unit, captured through bounded read-only systemctl
/// queries. The canonical form is deterministic so digests are comparable
/// across plan, apply, verification, and recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnitState {
    unit: String,
    active: String,
    enabled: String,
}

impl UnitState {
    fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "unit={}\nactive={}\nenabled={}\n",
            self.unit, self.active, self.enabled
        )
        .into_bytes()
    }

    fn digest(&self) -> String {
        digest_bytes(&self.canonical_bytes())
    }

    fn fingerprint(&self) -> StateFingerprint {
        StateFingerprint {
            resource_key: self.unit.clone(),
            digest: self.digest(),
        }
    }
}

fn state_value(output: &CommandOutput, unit: &str, query: &str) -> Result<String, ServctlError> {
    let value = output.stdout.trim().to_string();
    if output.success() || !value.is_empty() {
        if value.is_empty() || value.chars().any(|character| character.is_whitespace()) {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("systemctl {query} returned an unexpected state for {unit}"),
            ));
        }
        return Ok(value);
    }
    Err(ServctlError::new(
        ErrorCode::ExecutionFailed,
        format!(
            "systemctl {query} failed for {unit}: {}",
            output.stderr.trim()
        ),
    ))
}

fn not_found_error(unit: &str, error: ServctlError) -> ServctlError {
    if error.message.contains("not found") || error.message.contains("could not be found") {
        ServctlError::invalid_input(format!("service not found: {unit}"))
    } else {
        error
    }
}

pub struct SystemdMutationBackend {
    runner: Box<dyn CommandRunner>,
}

impl Default for SystemdMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemdMutationBackend {
    pub fn new() -> Self {
        Self {
            runner: Box::new(NativeCommandRunner),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "systemd-services-mutation",
            version: "0.1.0",
            description: "systemd service mutations with ADR-0013 recover-by-inverse",
            operations: SERVICE_MUTATION_OPERATIONS.to_vec(),
            resource_ownership: vec!["systemd"],
            native_prerequisites: vec![SYSTEMCTL],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "journaled-previous-state-inverse-recovery",
            interrupt_policy: "sensitive-native-command; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_runner(runner: Box<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    fn query(&self, args: &[&str]) -> Result<CommandOutput, ServctlError> {
        self.runner.run(CommandRequest {
            program: PathBuf::from(SYSTEMCTL),
            args: args.iter().map(|argument| argument.to_string()).collect(),
            max_output_bytes: 64 * 1024,
            timeout_seconds: 30,
        })
    }

    fn read_unit_state(&self, unit: &str) -> Result<UnitState, ServctlError> {
        let active = state_value(&self.query(&["is-active", unit])?, unit, "is-active")
            .map_err(|error| not_found_error(unit, error))?;
        let enabled = state_value(&self.query(&["is-enabled", unit])?, unit, "is-enabled")
            .map_err(|error| not_found_error(unit, error))?;
        Ok(UnitState {
            unit: unit.to_string(),
            active,
            enabled,
        })
    }

    fn run_mutation(&self, action: &str, unit: &str) -> Result<CommandOutput, ServctlError> {
        self.runner.run_sensitive(CommandRequest {
            program: PathBuf::from(SYSTEMCTL),
            args: vec![action.to_string(), unit.to_string()],
            max_output_bytes: 64 * 1024,
            timeout_seconds: 60,
        })
    }

    /// Build a typed plan for one service mutation. Eligibility is checked
    /// against current native state so every accepted plan has an exactly
    /// restorable previous state under ADR-0013 inverse recovery.
    pub fn plan_unit_action(
        &self,
        action: &str,
        unit: &str,
    ) -> Result<OperationPlan, ServctlError> {
        let operation_type = operation_for_action(action).ok_or_else(|| {
            ServctlError::invalid_input(format!("unsupported service action: {action}"))
        })?;
        validate_unit_name(unit)?;
        let current = self.read_unit_state(unit)?;
        if matches!(current.enabled.as_str(), "masked" | "masked-runtime") {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                format!("refusing to mutate masked unit {unit}"),
            ));
        }
        match action {
            "start" | "stop" | "restart" => {
                if !matches!(current.active.as_str(), "active" | "inactive") {
                    return Err(ServctlError::unsupported(format!(
                        "refusing {action} on {unit}: active state '{}' cannot be restored exactly by inverse recovery",
                        current.active
                    )));
                }
            }
            "enable" => {
                if current.enabled != "disabled" {
                    return Err(ServctlError::unsupported(format!(
                        "refusing enable on {unit}: current enabled state '{}' does not allow exact inverse recovery",
                        current.enabled
                    )));
                }
            }
            "disable" => {
                if current.enabled != "enabled" {
                    return Err(ServctlError::unsupported(format!(
                        "refusing disable on {unit}: current enabled state '{}' does not allow exact inverse recovery",
                        current.enabled
                    )));
                }
            }
            _ => unreachable!(),
        }
        let desired = desired_state(&current, action);
        let parameters = BTreeMap::from([
            ("action".to_string(), action.to_string()),
            ("unit".to_string(), unit.to_string()),
        ]);
        let request_digest = compute_request_digest(operation_type, &parameters)?;
        let downtime = match action {
            "stop" | "restart" => "; brief downtime for the unit",
            _ => "",
        };
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: operation_type.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: unit.to_string(),
                action: action.to_string(),
                before_digest: current.digest(),
                after_digest: desired.digest(),
                summary: format!(
                    "{action} {unit}{downtime}; previous state journaled for inverse recovery"
                ),
            }],
            resource_keys: vec![unit.to_string()],
            preconditions: vec![current.fingerprint()],
            capabilities: vec![Capability::SystemServicesSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Standard,
            summary: format!("{action} {unit}{downtime}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(String, String), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let action = action_for_operation(&plan.operation_type).ok_or_else(|| {
            ServctlError::invalid_input("service backend received a different operation type")
        })?;
        if plan.parameters.len() != 2 {
            return Err(ServctlError::invalid_input(
                "service plan must contain exactly two typed parameters",
            ));
        }
        let unit = plan
            .parameters
            .get("unit")
            .ok_or_else(|| ServctlError::invalid_input("service plan unit parameter is missing"))?;
        let plan_action = plan.parameters.get("action").ok_or_else(|| {
            ServctlError::invalid_input("service plan action parameter is missing")
        })?;
        if plan_action != action {
            return Err(ServctlError::invalid_input(
                "service plan action parameter does not match its operation type",
            ));
        }
        validate_unit_name(unit)?;
        if plan.request_digest != compute_request_digest(&plan.operation_type, &plan.parameters)? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "service request digest does not match typed parameters",
            ));
        }
        if plan.resource_keys != vec![unit.clone()] || plan.preconditions.len() != 1 {
            return Err(ServctlError::invalid_input(
                "service plan has unexpected resource keys or preconditions",
            ));
        }
        if plan.preconditions[0].resource_key != *unit
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != *unit
            || plan.changes[0].action != action
        {
            return Err(ServctlError::invalid_input(
                "service plan changes do not match its unit and action",
            ));
        }
        if plan.capabilities != vec![Capability::SystemServicesSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Recoverable
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != servctl_core::ConfirmationPolicy::Standard
        {
            return Err(ServctlError::invalid_input(
                "service plan has unsupported safety or recovery policy",
            ));
        }
        Ok((action.to_string(), unit.clone()))
    }

    fn read_plan_states(&self, plan: &OperationPlan) -> Result<Vec<UnitState>, ServctlError> {
        let (_, unit) = self.validate_plan(plan)?;
        Ok(vec![self.read_unit_state(&unit)?])
    }
}

fn desired_state(current: &UnitState, action: &str) -> UnitState {
    let mut desired = current.clone();
    match action {
        "start" | "restart" => desired.active = "active".to_string(),
        "stop" => desired.active = "inactive".to_string(),
        "enable" => desired.enabled = "enabled".to_string(),
        "disable" => desired.enabled = "disabled".to_string(),
        _ => {}
    }
    desired
}

impl MutationBackend for SystemdMutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        Ok(self
            .read_plan_states(plan)?
            .iter()
            .map(UnitState::fingerprint)
            .collect())
    }

    fn recovery_material(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<servctl_core::RecoveryMaterial, ServctlError> {
        Err(ServctlError::unsupported(
            "runtime-state service operations use ADR-0013 inverse recovery",
        ))
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let (action, unit) = self.validate_plan(plan)?;
        let current = self.read_unit_state(&unit)?;
        if current.digest() == plan.changes[0].after_digest {
            return Ok(ApplyOutcome::NoChange);
        }
        let output = self.run_mutation(&action, &unit)?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!(
                    "systemctl {action} failed for {unit}: {}",
                    output.stderr.trim()
                ),
            ));
        }
        Ok(ApplyOutcome::Changed)
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let states = self.read_plan_states(plan)?;
        let desired = &plan.changes[0].after_digest;
        let fingerprints: Vec<StateFingerprint> =
            states.iter().map(UnitState::fingerprint).collect();
        let status = if fingerprints
            .iter()
            .all(|fingerprint| &fingerprint.digest == desired)
        {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints,
        })
    }

    fn recover(
        &mut self,
        _plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        Err(ServctlError::unsupported(
            "runtime-state service operations use ADR-0013 inverse recovery",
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
        let (_, unit) = self.validate_plan(plan)?;
        let current = self.read_unit_state(&unit)?;
        if current.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current unit state does not match the approved plan preconditions",
            ));
        }
        Ok(BTreeMap::from([
            ("unit".to_string(), current.unit),
            ("active".to_string(), current.active),
            ("enabled".to_string(), current.enabled),
        ]))
    }

    fn recover_runtime(
        &mut self,
        plan: &OperationPlan,
        evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        let (_, unit) = self.validate_plan(plan)?;
        let evidence_unit = evidence.get("unit").ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence is missing the unit",
            )
        })?;
        if evidence_unit != &unit {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence unit does not match the recovery plan",
            ));
        }
        let previous = UnitState {
            unit: unit.clone(),
            active: evidence.get("active").cloned().ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "state evidence is missing active state",
                )
            })?,
            enabled: evidence.get("enabled").cloned().ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "state evidence is missing enabled state",
                )
            })?,
        };
        if previous.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "state evidence digest does not match the approved plan preconditions",
            ));
        }
        let current = self.read_unit_state(&unit)?;
        let mut commands: Vec<&str> = Vec::new();
        if current.active != previous.active {
            match previous.active.as_str() {
                "active" => commands.push("start"),
                "inactive" => commands.push("stop"),
                other => {
                    return Err(ServctlError::unsupported(format!(
                        "cannot restore previous active state '{other}' of {unit} by inverse recovery"
                    )));
                }
            }
        }
        if current.enabled != previous.enabled {
            match previous.enabled.as_str() {
                "enabled" => commands.push("enable"),
                "disabled" => commands.push("disable"),
                other => {
                    return Err(ServctlError::unsupported(format!(
                        "cannot restore previous enabled state '{other}' of {unit} by inverse recovery"
                    )));
                }
            }
        }
        for action in commands {
            let output = self.run_mutation(action, &unit)?;
            if !output.success() {
                return Err(ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    format!(
                        "inverse recovery systemctl {action} failed for {unit}: {}",
                        output.stderr.trim()
                    ),
                ));
            }
        }
        let restored = self.read_unit_state(&unit)?;
        if restored.digest() == previous.digest() {
            Ok(RecoveryOutcome::Restored(vec![restored.fingerprint()]))
        } else {
            Ok(RecoveryOutcome::Failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    use servctl_core::{ConfirmationPolicy, OperationId, RiskClass};

    use super::*;

    /// Stateful fake systemctl: tracks one unit's active/enabled state and
    /// records every mutation command.
    struct FakeSystemd {
        active: RefCell<String>,
        enabled: RefCell<String>,
        mutations: RefCell<Vec<String>>,
        fail_mutations: RefCell<bool>,
        active_results: RefCell<VecDeque<String>>,
    }

    impl FakeSystemd {
        fn new(active: &str, enabled: &str) -> Rc<Self> {
            Rc::new(Self {
                active: RefCell::new(active.to_string()),
                enabled: RefCell::new(enabled.to_string()),
                mutations: RefCell::new(Vec::new()),
                fail_mutations: RefCell::new(false),
                active_results: RefCell::new(VecDeque::new()),
            })
        }
    }

    impl CommandRunner for FakeSystemd {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            let args = request.args.clone();
            let output = match args.first().map(String::as_str) {
                Some("is-active") => {
                    let value = self
                        .active_results
                        .borrow_mut()
                        .pop_front()
                        .unwrap_or_else(|| self.active.borrow().clone());
                    let code = if value == "active" { 0 } else { 3 };
                    CommandOutput {
                        code: Some(code),
                        signal: None,
                        stdout: format!("{value}\n"),
                        stderr: String::new(),
                    }
                }
                Some("is-enabled") => {
                    let value = self.enabled.borrow().clone();
                    let code = if value == "enabled" { 0 } else { 1 };
                    CommandOutput {
                        code: Some(code),
                        signal: None,
                        stdout: format!("{value}\n"),
                        stderr: String::new(),
                    }
                }
                Some(action @ ("start" | "stop" | "restart" | "enable" | "disable")) => {
                    self.mutations.borrow_mut().push(args.join(" "));
                    if *self.fail_mutations.borrow() {
                        return Ok(CommandOutput {
                            code: Some(1),
                            signal: None,
                            stdout: String::new(),
                            stderr: "injected systemctl failure".to_string(),
                        });
                    }
                    match action {
                        "start" | "restart" => *self.active.borrow_mut() = "active".to_string(),
                        "stop" => *self.active.borrow_mut() = "inactive".to_string(),
                        "enable" => *self.enabled.borrow_mut() = "enabled".to_string(),
                        "disable" => *self.enabled.borrow_mut() = "disabled".to_string(),
                        _ => {}
                    }
                    CommandOutput {
                        code: Some(0),
                        signal: None,
                        stdout: String::new(),
                        stderr: String::new(),
                    }
                }
                _ => CommandOutput {
                    code: Some(1),
                    signal: None,
                    stdout: String::new(),
                    stderr: "unexpected command".to_string(),
                },
            };
            Ok(output)
        }
    }

    fn make_backend(fake: &Rc<FakeSystemd>) -> SystemdMutationBackend {
        struct Shared(Rc<FakeSystemd>);
        impl CommandRunner for Shared {
            fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
                self.0.run(request)
            }
        }
        SystemdMutationBackend::with_runner(Box::new(Shared(fake.clone())))
    }

    fn execution_context() -> ExecutionContext {
        ExecutionContext::new(
            servctl_core::Principal::new(
                0,
                servctl_core::IdentityAttribution::Attributed("alice".to_string()),
                [Capability::SystemServicesSet],
            ),
            "digest".to_string(),
            [Capability::SystemServicesSet].into_iter().collect(),
        )
    }

    /// The backend never calls read-context ports; a divergent stub keeps
    /// tests independent of the read engine.
    struct NullContext;

    impl servctl_core::ReadContext for NullContext {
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

    fn read_context() -> NullContext {
        NullContext
    }

    #[test]
    fn plan_binds_unit_action_and_preconditions() {
        let fake = FakeSystemd::new("inactive", "disabled");
        let backend = make_backend(&fake);
        let plan = backend.plan_unit_action("start", "demo.service").unwrap();
        assert_eq!(plan.operation_type, SERVICE_START_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Standard);
        assert_eq!(plan.capabilities, vec![Capability::SystemServicesSet]);
        assert_eq!(plan.resource_keys, vec!["demo.service".to_string()]);
        assert_eq!(plan.changes.len(), 1);
        assert_eq!(plan.changes[0].action, "start");
        assert_ne!(plan.changes[0].before_digest, plan.changes[0].after_digest);
        assert_eq!(plan.preconditions[0].digest, plan.changes[0].before_digest);
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_refuses_ineligible_units_and_actions() {
        let fake = FakeSystemd::new("inactive", "disabled");
        let backend = make_backend(&fake);
        assert!(backend.plan_unit_action("start", "demo.socket").is_err());
        assert!(
            backend
                .plan_unit_action("start", "servctl-network-recovery@1.service")
                .is_err()
        );
        assert!(
            backend
                .plan_unit_action("frobnicate", "demo.service")
                .is_err()
        );

        let masked = FakeSystemd::new("inactive", "masked");
        let backend = make_backend(&masked);
        let error = backend
            .plan_unit_action("start", "demo.service")
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);

        let failed = FakeSystemd::new("failed", "disabled");
        let backend = make_backend(&failed);
        assert!(
            backend
                .plan_unit_action("start", "demo.service")
                .unwrap_err()
                .message
                .contains("cannot be restored exactly")
        );
        // enable/disable do not touch active state, so a failed unit stays
        // eligible for enablement changes.
        assert!(backend.plan_unit_action("enable", "demo.service").is_ok());

        let enabled = FakeSystemd::new("active", "enabled");
        let backend = make_backend(&enabled);
        assert!(backend.plan_unit_action("enable", "demo.service").is_err());
        assert!(backend.plan_unit_action("disable", "demo.service").is_ok());
    }

    #[test]
    fn apply_is_idempotent_and_runs_systemctl_otherwise() {
        let fake = FakeSystemd::new("active", "enabled");
        let mut backend = make_backend(&fake);
        let plan = backend.plan_unit_action("start", "demo.service").unwrap();
        let mut context = execution_context();
        let outcome = backend.apply(&plan, &mut context).unwrap();
        assert_eq!(outcome, ApplyOutcome::NoChange);
        assert!(fake.mutations.borrow().is_empty());

        let fake = FakeSystemd::new("inactive", "disabled");
        let mut backend = make_backend(&fake);
        let plan = backend.plan_unit_action("start", "demo.service").unwrap();
        let mut context = execution_context();
        let outcome = backend.apply(&plan, &mut context).unwrap();
        assert_eq!(outcome, ApplyOutcome::Changed);
        assert_eq!(fake.mutations.borrow().as_slice(), ["start demo.service"]);
        assert_eq!(*fake.active.borrow(), "active");
    }

    #[test]
    fn verify_reports_matches_and_mismatch() {
        let fake = FakeSystemd::new("inactive", "disabled");
        let mut backend = make_backend(&fake);
        let plan = backend.plan_unit_action("start", "demo.service").unwrap();
        let context = read_context();
        let verification = backend.verify(&plan, &context).unwrap();
        assert_eq!(verification.status, VerificationStatus::Mismatch);
        *fake.active.borrow_mut() = "active".to_string();
        let verification = backend.verify(&plan, &context).unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
    }

    #[test]
    fn capture_previous_state_rejects_drift() {
        let fake = FakeSystemd::new("inactive", "disabled");
        let mut backend = make_backend(&fake);
        let plan = backend.plan_unit_action("start", "demo.service").unwrap();
        let context = read_context();
        let evidence = backend.capture_previous_state(&plan, &context).unwrap();
        assert_eq!(evidence.get("unit").unwrap(), "demo.service");
        assert_eq!(evidence.get("active").unwrap(), "inactive");
        assert_eq!(evidence.get("enabled").unwrap(), "disabled");

        *fake.active.borrow_mut() = "active".to_string();
        let error = backend.capture_previous_state(&plan, &context).unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
    }

    #[test]
    fn inverse_recovery_converges_to_previous_state() {
        let fake = FakeSystemd::new("inactive", "disabled");
        let mut backend = make_backend(&fake);
        let plan = backend.plan_unit_action("start", "demo.service").unwrap();
        // Simulate a partially applied start: unit is now active but the
        // previous state was inactive/disabled.
        *fake.active.borrow_mut() = "active".to_string();
        let evidence = BTreeMap::from([
            ("unit".to_string(), "demo.service".to_string()),
            ("active".to_string(), "inactive".to_string()),
            ("enabled".to_string(), "disabled".to_string()),
        ]);
        let mut context = execution_context();
        let outcome = backend
            .recover_runtime(&plan, &evidence, &mut context)
            .unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints.len(), 1);
                assert_eq!(fingerprints[0].digest, plan.preconditions[0].digest);
            }
            other => panic!("unexpected recovery outcome: {other:?}"),
        }
        assert_eq!(fake.mutations.borrow().as_slice(), ["stop demo.service"]);
        assert_eq!(*fake.active.borrow(), "inactive");
    }

    #[test]
    fn inverse_recovery_refuses_unrestorable_previous_state() {
        let fake = FakeSystemd::new("active", "enabled");
        let mut backend = make_backend(&fake);
        let plan = backend.plan_unit_action("stop", "demo.service").unwrap();
        let evidence = BTreeMap::from([
            ("unit".to_string(), "demo.service".to_string()),
            ("active".to_string(), "failed".to_string()),
            ("enabled".to_string(), "enabled".to_string()),
        ]);
        // Bind the plan preconditions to the evidence digest so validation
        // reaches the inverse-recovery eligibility check.
        let mut plan = plan;
        let previous = UnitState {
            unit: "demo.service".to_string(),
            active: "failed".to_string(),
            enabled: "enabled".to_string(),
        };
        plan.preconditions[0].digest = previous.digest();
        plan.changes[0].before_digest = previous.digest();
        plan.plan_digest = String::new();
        let plan = plan.bind().unwrap();
        let mut context = execution_context();
        let error = backend
            .recover_runtime(&plan, &evidence, &mut context)
            .unwrap_err();
        assert!(
            error
                .message
                .contains("cannot restore previous active state")
        );
    }

    #[test]
    fn descriptor_declares_runtime_recovery() {
        let descriptor = SystemdMutationBackend::descriptor();
        assert_eq!(descriptor.operations.len(), 5);
        assert_eq!(
            descriptor.recovery,
            "journaled-previous-state-inverse-recovery"
        );
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }

    #[test]
    fn operation_ids_are_stable() {
        assert_eq!(operation_for_action("start"), Some(SERVICE_START_OPERATION));
        assert_eq!(
            action_for_operation(SERVICE_DISABLE_OPERATION),
            Some("disable")
        );
        assert_eq!(action_for_operation("system.services"), None);
        let _ = OperationId::new();
    }
}
