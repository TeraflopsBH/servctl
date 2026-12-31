use std::collections::{BTreeMap, BTreeSet};

use crate::authorization::{Principal, authorize_execution};
use crate::context::{ExecutionContext, ReadContext};
use crate::state::{
    AuditEvent, NativeStatus, OperationDetails, OperationRecord, OperationReport, OperationStore,
    RecoveryMaterial, StepEvent,
};
use crate::{
    Capability, ConfirmationToken, CorrelationId, ErrorCode, ErrorRecord, OperationId,
    OperationOutcome, OperationPlan, OperationState, RecoveryPolicy, ServctlError,
    StateFingerprint,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Changed,
    NoChange,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    Matches,
    Mismatch,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub status: VerificationStatus,
    pub fingerprints: Vec<StateFingerprint>,
}

/// Recovery readback is explicit: `Restored` carries the observed state so the
/// engine can compare it with the plan's pre-change fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Restored(Vec<StateFingerprint>),
    Failed,
    Unknown,
}

/// How an operation restores previous state. File backends copy and
/// digest-verify native files into schema-1 recovery material; runtime-state
/// backends (ADR-0013) journal previous-state evidence and recover by an
/// inverse native operation instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    File,
    Runtime,
}

/// Identifies the mutation backend responsible for a journaled operation.
/// CLI and TUI operation recovery/reconciliation share this mapping so a
/// durable operation always returns to the backend that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationFlavor {
    Hostname,
    Accounts,
    Network,
    Services,
    Packages,
    Storage,
    StorageFstab,
    StoragePartition,
    StorageQuota,
    StorageSubvolume,
    PackagesRepository,
    VirtualDevice,
    Firewall,
}

impl MutationFlavor {
    pub fn from_operation_type(operation_type: &str) -> Result<Self, ServctlError> {
        match operation_type {
            "system.hostname.set" => Ok(Self::Hostname),
            "accounts.user.create"
            | "accounts.user.modify"
            | "accounts.group.create"
            | "accounts.user.delete"
            | "accounts.group.delete" => Ok(Self::Accounts),
            "network.networkd.address.set"
            | "network.networkd.route.set"
            | "network.networkd.dns.set" => Ok(Self::Network),
            "system.services.start"
            | "system.services.stop"
            | "system.services.restart"
            | "system.services.enable"
            | "system.services.disable" => Ok(Self::Services),
            "packages.refresh" | "packages.install" | "packages.upgrade" => Ok(Self::Packages),
            "storage.mount.set" | "storage.unmount.set" | "storage.format.set" => Ok(Self::Storage),
            "storage.partition.create" | "storage.partition.delete" => Ok(Self::StoragePartition),
            "storage.quota.set" => Ok(Self::StorageQuota),
            "storage.fstab.add" | "storage.fstab.remove" => Ok(Self::StorageFstab),
            "storage.subvolume.create"
            | "storage.subvolume.delete"
            | "storage.snapshot.create"
            | "storage.snapshot.delete" => Ok(Self::StorageSubvolume),
            "packages.repository.add" | "packages.repository.remove" => {
                Ok(Self::PackagesRepository)
            }
            "network.bridge.create"
            | "network.bridge.delete"
            | "network.vlan.create"
            | "network.vlan.delete"
            | "network.bond.create"
            | "network.bond.delete" => Ok(Self::VirtualDevice),
            "network.firewall.rule.add" | "network.firewall.rule.remove" => Ok(Self::Firewall),
            _ => Err(ServctlError::unsupported(format!(
                "no mutation backend for operation type {operation_type}"
            ))),
        }
    }

    pub fn capability(self) -> Capability {
        match self {
            Self::Hostname => Capability::SystemHostnameSet,
            Self::Accounts => Capability::SystemAccountsSet,
            Self::Network => Capability::NetworkSet,
            Self::Services => Capability::SystemServicesSet,
            Self::Packages => Capability::PackagesSet,
            Self::Storage
            | Self::StorageFstab
            | Self::StoragePartition
            | Self::StorageQuota
            | Self::StorageSubvolume => Capability::StorageSet,
            Self::PackagesRepository => Capability::PackagesSet,
            Self::VirtualDevice | Self::Firewall => Capability::NetworkSet,
        }
    }
}

pub trait MutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError>;
    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError>;
    fn apply(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError>;
    fn verify(
        &mut self,
        plan: &OperationPlan,
        context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError>;
    /// Perform recovery only after checking for external edits. `Restored`
    /// must contain a native readback of the recovered state.
    fn recover(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError>;
    /// File backends use the default; runtime-state backends override this
    /// (ADR-0013) and leave `recovery_material`/`recover` unsupported.
    fn recovery_mode(&self) -> RecoveryMode {
        RecoveryMode::File
    }
    /// Capture previous runtime state immediately before the first native
    /// action. The engine journals the returned evidence before apply.
    fn capture_previous_state(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<BTreeMap<String, String>, ServctlError> {
        Err(ServctlError::unsupported(
            "previous-state capture is not supported by this backend",
        ))
    }
    /// Recover a runtime-state operation by converging native state to the
    /// journaled previous-state evidence (ADR-0013 inverse recovery).
    fn recover_runtime(
        &mut self,
        _plan: &OperationPlan,
        _evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        Err(ServctlError::unsupported(
            "inverse recovery is not supported by this backend",
        ))
    }
}

pub struct MutationEngine<S, B> {
    store: S,
    backend: B,
}

impl<S: OperationStore, B: MutationBackend> MutationEngine<S, B> {
    pub fn new(store: S, backend: B) -> Self {
        Self { store, backend }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn execute(
        &mut self,
        plan: OperationPlan,
        read_context: &dyn ReadContext,
        principal: &Principal,
        token: &mut ConfirmationToken,
        now_unix: u64,
        correlation_id: CorrelationId,
    ) -> Result<OperationReport, ServctlError> {
        authorize_execution(principal, &plan, token, now_unix)?;
        self.store.acquire_lock()?;
        let result = self.execute_locked(&plan, read_context, principal, correlation_id);
        let release = self.store.release_lock();
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(uncertain("lock release failed", &error)),
            (Ok(report), Ok(())) => Ok(report),
        }
    }

    pub fn reconcile(
        &mut self,
        operation_id: &OperationId,
        read_context: &dyn ReadContext,
    ) -> Result<OperationReport, ServctlError> {
        self.reconcile_with_correlation(operation_id, read_context, CorrelationId::new())
    }

    /// Reconcile an unresolved operation with a caller-supplied correlation ID.
    /// Native writes are never replayed; the durable intent is only read back.
    pub fn reconcile_with_correlation(
        &mut self,
        operation_id: &OperationId,
        read_context: &dyn ReadContext,
        correlation_id: CorrelationId,
    ) -> Result<OperationReport, ServctlError> {
        self.store.acquire_lock()?;
        let result = self.reconcile_locked(operation_id, read_context, correlation_id);
        let release = self.store.release_lock();
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(uncertain("lock release failed", &error)),
            (Ok(report), Ok(())) => Ok(report),
        }
    }

    /// List durable operation records without reconciling or writing them.
    pub fn list_operations(&mut self) -> Result<Vec<OperationRecord>, ServctlError> {
        self.store.list_operations()
    }

    /// Show one operation and its immutable intent without reconciling it.
    pub fn show_operation(
        &mut self,
        operation_id: &OperationId,
    ) -> Result<OperationDetails, ServctlError> {
        let record = self
            .store
            .get(operation_id)?
            .ok_or_else(|| ServctlError::invalid_input("operation not found"))?;
        let plan = self.store.intent(operation_id)?;
        Ok(OperationDetails { record, plan })
    }

    /// Build a new linked recovery plan without acquiring a lock or writing state.
    pub fn recovery_plan(
        &mut self,
        operation_id: &OperationId,
    ) -> Result<OperationPlan, ServctlError> {
        let record = self
            .store
            .get(operation_id)?
            .ok_or_else(|| ServctlError::invalid_input("operation not found"))?;
        let original = self.store.intent(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot recover an operation without durable intent",
            )
        })?;
        Self::validate_original_recovery(&record, &original)?;
        Self::make_recovery_plan(&original, OperationId::new())
    }

    /// Execute an engine-generated linked recovery plan under the host lock.
    pub fn recover(
        &mut self,
        plan: OperationPlan,
        read_context: &dyn ReadContext,
        principal: &Principal,
        token: &mut ConfirmationToken,
        now_unix: u64,
        correlation_id: CorrelationId,
    ) -> Result<OperationReport, ServctlError> {
        authorize_execution(principal, &plan, token, now_unix)?;
        self.store.acquire_lock()?;
        let result = self.recover_locked(plan, read_context, principal, correlation_id);
        let release = self.store.release_lock();
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(uncertain("lock release failed", &error)),
            (Ok(report), Ok(())) => Ok(report),
        }
    }

    fn validate_original_recovery(
        record: &OperationRecord,
        plan: &OperationPlan,
    ) -> Result<(), ServctlError> {
        if record.plan_digest != plan.plan_digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "original operation record and intent are bound to different plans",
            ));
        }
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if plan.recovery_of.is_some() {
            return Err(ServctlError::unsupported(
                "recovery chains are not supported in schema 1",
            ));
        }
        if !record.phase.is_unresolved() {
            return Err(ServctlError::invalid_input(
                "only unresolved operations can be recovered explicitly",
            ));
        }
        if !matches!(
            plan.recovery,
            RecoveryPolicy::RestorePreviousState | RecoveryPolicy::NativeRepair
        ) {
            return Err(ServctlError::invalid_input(
                "the original operation does not permit automatic recovery",
            ));
        }
        Ok(())
    }

    fn make_recovery_plan(
        original: &OperationPlan,
        operation_id: OperationId,
    ) -> Result<OperationPlan, ServctlError> {
        let mut plan = original.clone();
        plan.operation_id = operation_id;
        plan.recovery_of = Some(original.operation_id.clone());
        plan.summary = format!("recover operation {}", original.operation_id.as_str());
        plan.plan_digest = String::new();
        plan.bind()
    }

    fn recover_locked(
        &mut self,
        plan: OperationPlan,
        read_context: &dyn ReadContext,
        principal: &Principal,
        correlation_id: CorrelationId,
    ) -> Result<OperationReport, ServctlError> {
        let original_id = plan.recovery_of.clone().ok_or_else(|| {
            ServctlError::invalid_input(
                "recovery execution requires an original operation reference",
            )
        })?;
        let original_record = self.store.get(&original_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot recover a missing operation record",
            )
        })?;
        let original_plan = self.store.intent(&original_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot recover an operation without durable intent",
            )
        })?;
        Self::validate_original_recovery(&original_record, &original_plan)?;
        let expected = Self::make_recovery_plan(&original_plan, plan.operation_id.clone())?;
        if expected != plan {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "recovery plan was not generated by the mutation engine",
            ));
        }
        let actor = principal.requester()?;
        // Native state must be readable before recovery intent is persisted.
        self.backend.inspect(&plan, read_context)?;
        if let Err(error) = self.store.persist_recovery_intent(&plan) {
            return Err(match error.code {
                ErrorCode::StateUnavailable | ErrorCode::StateCorrupt | ErrorCode::LockBusy => {
                    error
                }
                _ => uncertain(
                    "recovery intent persistence may be incomplete; no native recovery was attempted",
                    &error,
                ),
            });
        }
        if let Err(error) = self.store.record_audit(AuditEvent {
            operation_id: plan.operation_id.clone(),
            correlation_id: correlation_id.clone(),
            actor: actor.clone(),
            operation_type: plan.operation_type.clone(),
            authorization: "recovery_granted".to_string(),
            outcome: None,
            error: None,
        }) {
            return Err(uncertain(
                "pre-recovery audit failed; intent is retained for reconciliation",
                &error,
            ));
        }
        let mut execution = ExecutionContext::new(
            principal.clone(),
            plan.plan_digest.clone(),
            plan.capabilities.iter().copied().collect(),
        );
        let (outcome, recovery_error) = self.recover_operation(&plan, &mut execution);
        if outcome == OperationOutcome::RolledBack {
            if let Err(error) = self
                .store
                .clear_quarantine(&original_id, &plan.operation_id)
            {
                return Err(uncertain(
                    "recovery verified but quarantine could not be cleared; reconciliation is required",
                    &error,
                ));
            }
        }
        let report = OperationReport {
            operation_id: plan.operation_id.clone(),
            outcome,
            original_error: original_record.original_error.clone(),
            recovery_error,
        };
        self.finish_report(&plan, &actor, &correlation_id, report)
    }

    fn reconcile_locked(
        &mut self,
        operation_id: &OperationId,
        read_context: &dyn ReadContext,
        correlation_id: CorrelationId,
    ) -> Result<OperationReport, ServctlError> {
        let record = self.store.get(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot reconcile a missing operation record",
            )
        })?;
        if record.phase.is_terminal() || record.phase == OperationState::Planned {
            return Ok(OperationReport {
                operation_id: operation_id.clone(),
                outcome: record.outcome.unwrap_or(OperationOutcome::Unknown),
                original_error: record.original_error,
                recovery_error: record.recovery_error,
            });
        }
        let plan = self.store.intent(operation_id)?.ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot reconcile an operation without durable intent",
            )
        })?;
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if record.plan_digest != plan.plan_digest {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "operation record and intent are bound to different plans",
            ));
        }

        let verification = self.backend.verify(&plan, read_context);
        let (outcome, recovery_error) = Self::reconcile_outcome(&record, &plan, &verification);
        let report = OperationReport {
            operation_id: operation_id.clone(),
            outcome,
            original_error: record.original_error.clone(),
            recovery_error: recovery_error.or_else(|| record.recovery_error.clone()),
        };
        self.finalize_with_audit(
            &plan,
            "servctl-reconciliation",
            "reconciled",
            &correlation_id,
            &report,
        )?;
        Ok(report)
    }

    fn reconcile_outcome(
        record: &OperationRecord,
        plan: &OperationPlan,
        verification: &Result<Verification, ServctlError>,
    ) -> (OperationOutcome, Option<ErrorRecord>) {
        if record.phase == OperationState::Planned {
            return (
                record.outcome.unwrap_or(OperationOutcome::Unknown),
                record.recovery_error.clone(),
            );
        }
        let verification = match verification {
            Ok(verification)
                if verification.status != VerificationStatus::Unknown
                    && verification_covers_plan(plan, verification) =>
            {
                verification
            }
            Ok(_) => {
                return (
                    OperationOutcome::RecoveryRequired,
                    Some(
                        ServctlError::new(
                            ErrorCode::PartialOrUncertain,
                            "reconciliation readback did not cover the planned resources",
                        )
                        .record(),
                    ),
                );
            }
            Err(error) => {
                return (OperationOutcome::RecoveryRequired, Some(error.record()));
            }
        };

        if record.phase == OperationState::Recovering {
            return (
                OperationOutcome::RecoveryRequired,
                record.recovery_error.clone().or_else(|| {
                    Some(
                        ServctlError::new(
                            ErrorCode::PartialOrUncertain,
                            "recovery is still unresolved; automatic replay is forbidden",
                        )
                        .record(),
                    )
                }),
            );
        }

        let desired = desired_fingerprints(plan);
        let actual_desired = fingerprints_match(&verification.fingerprints, &desired);
        let actual_before = fingerprints_match(&verification.fingerprints, &plan.preconditions);
        if verification.status == VerificationStatus::Matches {
            if actual_desired && record.recovery_error.is_none() {
                let outcome = if record.phase == OperationState::IntentPersisted {
                    OperationOutcome::NoChange
                } else {
                    OperationOutcome::Succeeded
                };
                return (outcome, None);
            }
            return (
                OperationOutcome::RecoveryRequired,
                record.recovery_error.clone().or_else(|| {
                    Some(
                        ServctlError::new(
                            ErrorCode::PartialOrUncertain,
                            "reconciliation readback is inconsistent with the approved plan",
                        )
                        .record(),
                    )
                }),
            );
        }

        if actual_desired {
            return (
                OperationOutcome::RecoveryRequired,
                record.recovery_error.clone().or_else(|| {
                    Some(
                        ServctlError::new(
                            ErrorCode::PartialOrUncertain,
                            "reconciliation readback contradicts its verification status",
                        )
                        .record(),
                    )
                }),
            );
        }
        if actual_before {
            if fingerprints_match(&desired, &plan.preconditions) {
                return (OperationOutcome::NoChange, None);
            }
            if matches!(
                record.phase,
                OperationState::Verifying | OperationState::Reconciling
            ) && record
                .original_error
                .as_ref()
                .is_some_and(|error| error.code == ErrorCode::ExecutionFailed)
            {
                return (OperationOutcome::Failed, None);
            }
        }
        (
            OperationOutcome::RecoveryRequired,
            record.recovery_error.clone().or_else(|| {
                Some(
                    ServctlError::new(
                        ErrorCode::PartialOrUncertain,
                        "native state is partial, externally changed, or unresolved",
                    )
                    .record(),
                )
            }),
        )
    }

    fn execute_locked(
        &mut self,
        plan: &OperationPlan,
        read_context: &dyn ReadContext,
        principal: &Principal,
        correlation_id: CorrelationId,
    ) -> Result<OperationReport, ServctlError> {
        let actor = principal.requester()?;
        if let Some(existing) = self.store.get(&plan.operation_id)? {
            if existing.plan_digest != plan.plan_digest {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "operation ID is already bound to a different plan",
                ));
            }
            if existing.phase != OperationState::Planned {
                let record = self.store.reconcile(&plan.operation_id)?;
                return Ok(OperationReport {
                    operation_id: plan.operation_id.clone(),
                    outcome: record.outcome.unwrap_or(OperationOutcome::Unknown),
                    original_error: record.original_error,
                    recovery_error: record.recovery_error,
                });
            }
        }
        let current = self.backend.inspect(plan, read_context)?;
        if !fingerprints_match(&current, &plan.preconditions) {
            let error = ServctlError::new(
                ErrorCode::StalePlan,
                "current native state does not match the approved plan preconditions",
            );
            let _ = self.store.record_audit(AuditEvent {
                operation_id: plan.operation_id.clone(),
                correlation_id: correlation_id.clone(),
                actor: actor.clone(),
                operation_type: plan.operation_type.clone(),
                authorization: "denied".to_string(),
                outcome: Some(OperationOutcome::Rejected),
                error: Some(error.record()),
            });
            let _ = self
                .store
                .finish(plan, OperationOutcome::Rejected, Some(error.record()), None);
            return Err(error);
        }

        let intent_result = match self.backend.recovery_mode() {
            RecoveryMode::File => {
                let recovery = self.backend.recovery_material(plan, read_context)?;
                self.store.persist_intent(plan, &recovery)
            }
            RecoveryMode::Runtime => self.store.persist_runtime_intent(plan),
        };
        if let Err(error) = intent_result {
            return Err(match error.code {
                ErrorCode::StateUnavailable | ErrorCode::StateCorrupt | ErrorCode::LockBusy => {
                    error
                }
                _ => uncertain(
                    "intent persistence may be incomplete; no native mutation was attempted",
                    &error,
                ),
            });
        }
        if let Err(error) = self.store.record_audit(AuditEvent {
            operation_id: plan.operation_id.clone(),
            correlation_id: correlation_id.clone(),
            actor: actor.clone(),
            operation_type: plan.operation_type.clone(),
            authorization: "granted".to_string(),
            outcome: None,
            error: None,
        }) {
            return Err(uncertain(
                "pre-mutation audit failed; intent is retained for reconciliation",
                &error,
            ));
        }

        let mut execution = ExecutionContext::new(
            principal.clone(),
            plan.plan_digest.clone(),
            plan.capabilities.iter().copied().collect(),
        );
        if self.backend.recovery_mode() == RecoveryMode::Runtime {
            // ADR-0013: previous-state evidence must be durable in the journal
            // before the first native mutation.
            let evidence = match self.backend.capture_previous_state(plan, read_context) {
                Ok(evidence) => evidence,
                Err(error) => {
                    return Err(uncertain(
                        "previous-state capture failed; intent is retained for reconciliation and no native mutation was attempted",
                        &error,
                    ));
                }
            };
            if let Err(error) = self
                .store
                .record_state_evidence(&plan.operation_id, &evidence)
            {
                return Err(uncertain(
                    "previous-state evidence could not be journaled; no native mutation was attempted",
                    &error,
                ));
            }
        }
        if let Err(error) = self.store.record_step(
            &plan.operation_id,
            StepEvent::StepStarted,
            "apply",
            None,
            None,
        ) {
            return Err(uncertain(
                "apply step could not be journaled; no native mutation was attempted",
                &error,
            ));
        }

        let apply_result = self.backend.apply(plan, &mut execution);
        let mut original_error = apply_result.as_ref().err().map(ServctlError::record);
        let apply_status = NativeStatus {
            exit_code: if apply_result.is_ok() { Some(0) } else { None },
            term_signal: None,
        };
        let post_mutation_error = self
            .store
            .record_step(
                &plan.operation_id,
                StepEvent::StepFinished,
                "apply",
                Some(apply_status),
                apply_result.as_ref().err().map(ServctlError::record),
            )
            .err();

        // Readback is mandatory even when apply returned an error.
        let verification = self.backend.verify(plan, read_context);
        if let Err(error) = &verification {
            if original_error.is_none() {
                original_error = Some(error.record());
            }
        }

        let mut should_recover = false;
        let mut outcome = match (&apply_result, &verification) {
            (Ok(ApplyOutcome::Changed), Ok(verification))
                if verification.status == VerificationStatus::Matches
                    && verification_covers_plan(plan, verification) =>
            {
                OperationOutcome::Succeeded
            }
            (Ok(ApplyOutcome::NoChange), Ok(verification))
                if verification.status == VerificationStatus::Matches
                    && verification_covers_plan(plan, verification) =>
            {
                OperationOutcome::NoChange
            }
            (Err(error), Ok(verification)) => {
                original_error = Some(error.record());
                if verification.status == VerificationStatus::Mismatch
                    && verification_covers_plan(plan, verification)
                {
                    if fingerprints_match(&verification.fingerprints, &plan.preconditions) {
                        OperationOutcome::Failed
                    } else {
                        should_recover = true;
                        OperationOutcome::RecoveryRequired
                    }
                } else {
                    OperationOutcome::RecoveryRequired
                }
            }
            (Ok(apply), Ok(verification)) => {
                if verification.status == VerificationStatus::Matches
                    && verification_covers_plan(plan, verification)
                {
                    match apply {
                        ApplyOutcome::Changed => OperationOutcome::Succeeded,
                        ApplyOutcome::NoChange => OperationOutcome::NoChange,
                        ApplyOutcome::Unknown => OperationOutcome::RecoveryRequired,
                    }
                } else if verification.status == VerificationStatus::Mismatch
                    && verification_covers_plan(plan, verification)
                {
                    if fingerprints_match(&verification.fingerprints, &plan.preconditions) {
                        if !matches!(apply, ApplyOutcome::Unknown) {
                            if original_error.is_none() {
                                original_error = Some(
                                    ServctlError::execution(
                                        "apply did not produce the verified pre-change state",
                                    )
                                    .record(),
                                );
                            }
                            OperationOutcome::Failed
                        } else {
                            OperationOutcome::RecoveryRequired
                        }
                    } else {
                        should_recover = true;
                        OperationOutcome::RecoveryRequired
                    }
                } else {
                    OperationOutcome::RecoveryRequired
                }
            }
            (_, Err(_)) => OperationOutcome::RecoveryRequired,
        };

        let mut recovery_error = None;
        if should_recover
            && !matches!(
                plan.recovery,
                RecoveryPolicy::RestorePreviousState | RecoveryPolicy::NativeRepair
            )
        {
            should_recover = false;
            outcome = OperationOutcome::RecoveryRequired;
            recovery_error = Some(
                ServctlError::new(
                    ErrorCode::RecoveryFailed,
                    "the approved plan does not permit automatic recovery",
                )
                .record(),
            );
        }
        if should_recover {
            let recovered = self.recover_operation(plan, &mut execution);
            outcome = recovered.0;
            recovery_error = recovered.1;
        }

        if let Some(error) = post_mutation_error {
            outcome = OperationOutcome::Unknown;
            recovery_error = Some(error.record());
        }
        let report = OperationReport {
            operation_id: plan.operation_id.clone(),
            outcome,
            original_error,
            recovery_error,
        };
        self.finish_report(plan, &actor, &correlation_id, report)
    }

    fn recover_operation(
        &mut self,
        plan: &OperationPlan,
        execution: &mut ExecutionContext,
    ) -> (OperationOutcome, Option<ErrorRecord>) {
        if let Err(error) = self.store.record_step(
            &plan.operation_id,
            StepEvent::Recovery,
            "recover",
            None,
            None,
        ) {
            // A consequential native step requires its durable step-start.
            return (OperationOutcome::RecoveryRequired, Some(error.record()));
        }

        let mut recovery_error = None;
        let result = match self.backend.recovery_mode() {
            RecoveryMode::File => self.backend.recover(plan, execution),
            RecoveryMode::Runtime => {
                // ADR-0013: inverse recovery needs the previous-state evidence
                // journaled on the original operation.
                let owner = plan
                    .recovery_of
                    .clone()
                    .unwrap_or_else(|| plan.operation_id.clone());
                match self.store.state_evidence(&owner) {
                    Ok(Some(evidence)) => {
                        if owner != plan.operation_id {
                            // Copy the evidence into the linked recovery
                            // operation journal before native recovery.
                            if let Err(error) = self
                                .store
                                .record_state_evidence(&plan.operation_id, &evidence)
                            {
                                return (OperationOutcome::RecoveryRequired, Some(error.record()));
                            }
                        }
                        self.backend.recover_runtime(plan, &evidence, execution)
                    }
                    Ok(None) => {
                        return (
                            OperationOutcome::RecoveryRequired,
                            Some(
                                ServctlError::new(
                                    ErrorCode::StateCorrupt,
                                    "runtime-state operation has no journaled previous-state evidence",
                                )
                                .record(),
                            ),
                        );
                    }
                    Err(error) => {
                        return (OperationOutcome::RecoveryRequired, Some(error.record()));
                    }
                }
            }
        };
        let mut outcome = match result {
            Ok(RecoveryOutcome::Restored(fingerprints))
                if fingerprints_match(&fingerprints, &plan.preconditions) =>
            {
                OperationOutcome::RolledBack
            }
            Ok(RecoveryOutcome::Restored(_)) => {
                recovery_error = Some(
                    ServctlError::new(
                        ErrorCode::RecoveryFailed,
                        "recovery readback did not match the pre-change state",
                    )
                    .record(),
                );
                OperationOutcome::RollbackFailed
            }
            Ok(RecoveryOutcome::Failed) => {
                recovery_error = Some(
                    ServctlError::new(
                        ErrorCode::RecoveryFailed,
                        "native recovery reported failure",
                    )
                    .record(),
                );
                OperationOutcome::RollbackFailed
            }
            Ok(RecoveryOutcome::Unknown) => OperationOutcome::RecoveryRequired,
            Err(error) => {
                recovery_error = Some(error.record());
                OperationOutcome::RecoveryRequired
            }
        };
        if let Err(error) = self.store.record_step(
            &plan.operation_id,
            StepEvent::StepFinished,
            "recover",
            Some(NativeStatus {
                exit_code: None,
                term_signal: None,
            }),
            recovery_error.clone(),
        ) {
            recovery_error = Some(error.record());
            outcome = OperationOutcome::RecoveryRequired;
        }
        (outcome, recovery_error)
    }

    fn finalize_with_audit(
        &mut self,
        plan: &OperationPlan,
        actor: &str,
        authorization: &str,
        correlation_id: &CorrelationId,
        report: &OperationReport,
    ) -> Result<(), ServctlError> {
        let audit_event = AuditEvent {
            operation_id: plan.operation_id.clone(),
            correlation_id: correlation_id.clone(),
            actor: actor.to_string(),
            operation_type: plan.operation_type.clone(),
            authorization: authorization.to_string(),
            outcome: Some(report.outcome),
            error: report
                .original_error
                .clone()
                .or_else(|| report.recovery_error.clone()),
        };
        if let Err(audit_error) = self.store.record_audit(audit_event) {
            let recovery_error = report
                .recovery_error
                .clone()
                .or_else(|| Some(audit_error.record()));
            let quarantine_result = self.store.finish(
                plan,
                OperationOutcome::Unknown,
                report.original_error.clone(),
                recovery_error,
            );
            if let Err(quarantine_error) = quarantine_result {
                return Err(uncertain(
                    "operation audit and quarantine could not be finalized; native outcome is unknown",
                    &quarantine_error,
                ));
            }
            return Err(uncertain(
                "operation audit could not be finalized; native outcome is unknown",
                &audit_error,
            ));
        }
        if let Err(finish_error) = self.store.finish(
            plan,
            report.outcome,
            report.original_error.clone(),
            report.recovery_error.clone(),
        ) {
            let recovery_error = report
                .recovery_error
                .clone()
                .or_else(|| Some(finish_error.record()));
            let quarantine_result = self.store.finish(
                plan,
                OperationOutcome::Unknown,
                report.original_error.clone(),
                recovery_error,
            );
            if let Err(quarantine_error) = quarantine_result {
                return Err(uncertain(
                    "operation outcome and quarantine could not be finalized; native outcome is unknown",
                    &quarantine_error,
                ));
            }
            return Err(uncertain(
                "operation outcome could not be finalized; native outcome is unknown",
                &finish_error,
            ));
        }
        Ok(())
    }

    fn finish_report(
        &mut self,
        plan: &OperationPlan,
        actor: &str,
        correlation_id: &CorrelationId,
        report: OperationReport,
    ) -> Result<OperationReport, ServctlError> {
        self.finalize_with_audit(plan, actor, "granted", correlation_id, &report)?;
        Ok(report)
    }
}

fn uncertain(context: &str, error: &ServctlError) -> ServctlError {
    ServctlError::new(
        ErrorCode::PartialOrUncertain,
        format!("{context}: {error}; reconciliation is required"),
    )
}

fn fingerprints_match(current: &[StateFingerprint], expected: &[StateFingerprint]) -> bool {
    let current_map: BTreeMap<_, _> = current
        .iter()
        .map(|fingerprint| (&fingerprint.resource_key, &fingerprint.digest))
        .collect();
    let expected_map: BTreeMap<_, _> = expected
        .iter()
        .map(|fingerprint| (&fingerprint.resource_key, &fingerprint.digest))
        .collect();
    current_map.len() == current.len()
        && expected_map.len() == expected.len()
        && current_map == expected_map
}

fn desired_fingerprints(plan: &OperationPlan) -> Vec<StateFingerprint> {
    plan.resource_keys
        .iter()
        .map(|resource_key| {
            let digest = plan
                .changes
                .iter()
                .rev()
                .find(|change| &change.resource_key == resource_key)
                .map(|change| change.after_digest.clone())
                .or_else(|| {
                    plan.preconditions
                        .iter()
                        .find(|precondition| &precondition.resource_key == resource_key)
                        .map(|precondition| precondition.digest.clone())
                })
                .unwrap_or_default();
            StateFingerprint {
                resource_key: resource_key.clone(),
                digest,
            }
        })
        .collect()
}

fn verification_covers_plan(plan: &OperationPlan, verification: &Verification) -> bool {
    let expected: BTreeSet<_> = plan.resource_keys.iter().map(String::as_str).collect();
    let actual: BTreeSet<_> = verification
        .fingerprints
        .iter()
        .map(|fingerprint| fingerprint.resource_key.as_str())
        .collect();
    expected == actual && actual.len() == verification.fingerprints.len()
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fmt::Write as _;
    use std::fs;
    use std::path::PathBuf;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::plan::{
        OperationId, PlannedChange, PrivilegeLevel, RecoveryPolicy, VerificationPolicy,
    };
    use crate::state::{OperationRecord, RecoveryResource};
    use crate::{
        Capability, Config, FileOperationStore, FileStatePaths, OperationState, PackageStatus,
        PackageStatusReader, RiskClass, SystemInfo, SystemInfoReader,
    };

    struct FakeSystem;
    struct FakePackages;

    impl SystemInfoReader for FakeSystem {
        fn read_system_info(&self) -> Result<SystemInfo, ServctlError> {
            Ok(SystemInfo {
                hostname: "test".to_string(),
                os: "Debian".to_string(),
                os_id: "debian".to_string(),
                os_version: "13".to_string(),
                kernel: "6.12".to_string(),
                architecture: "amd64".to_string(),
            })
        }
    }

    impl PackageStatusReader for FakePackages {
        fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
            Ok(PackageStatus {
                total: 0,
                installed: 0,
                not_installed: 0,
                config_files: 0,
                other: 0,
            })
        }
    }

    struct FakeServices;
    struct FakeAccounts;
    struct FakeNetwork;
    struct FakeStorage;

    impl crate::StorageReader for FakeStorage {
        fn read_block_devices(&self) -> Result<Vec<crate::BlockDevice>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_mounts(&self) -> Result<Vec<crate::MountEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_swaps(&self) -> Result<Vec<crate::SwapEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_quotas(&self) -> Result<Vec<crate::QuotaEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_subvolumes(&self) -> Result<Vec<crate::SubvolumeEntry>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl crate::NetworkReader for FakeNetwork {
        fn read_interfaces(&self) -> Result<Vec<crate::NetworkInterface>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_routes(&self) -> Result<Vec<crate::RouteEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_dns(&self) -> Result<crate::DnsConfig, ServctlError> {
            Ok(crate::DnsConfig {
                nameservers: Vec::new(),
            })
        }
        fn read_firewall(&self) -> Result<Vec<crate::FirewallTable>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_virtual_devices(&self) -> Result<Vec<crate::VirtualDevice>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl crate::ServicesReader for FakeServices {
        fn read_services(&self) -> Result<Vec<crate::ServiceUnitStatus>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl crate::AccountsReader for FakeAccounts {
        fn read_accounts(&self) -> Result<crate::AccountsDirectory, ServctlError> {
            Ok(crate::AccountsDirectory {
                users: Vec::new(),
                groups: Vec::new(),
            })
        }
    }

    struct TestContext {
        config: Config,
        system: FakeSystem,
        packages: FakePackages,
        services: FakeServices,
        accounts: FakeAccounts,
        network: FakeNetwork,
        storage: FakeStorage,
    }

    impl TestContext {
        fn new() -> Self {
            Self {
                config: Config::default(),
                system: FakeSystem,
                packages: FakePackages,
                services: FakeServices,
                accounts: FakeAccounts,
                network: FakeNetwork,
                storage: FakeStorage,
            }
        }
    }

    impl ReadContext for TestContext {
        fn config(&self) -> &Config {
            &self.config
        }

        fn system_info(&self) -> &dyn SystemInfoReader {
            &self.system
        }

        fn package_status(&self) -> &dyn PackageStatusReader {
            &self.packages
        }

        fn services(&self) -> &dyn crate::ServicesReader {
            &self.services
        }

        fn accounts(&self) -> &dyn crate::AccountsReader {
            &self.accounts
        }

        fn network(&self) -> &dyn crate::NetworkReader {
            &self.network
        }

        fn storage(&self) -> &dyn crate::StorageReader {
            &self.storage
        }

        fn require(&self, _capability: Capability) -> Result<(), ServctlError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeBackend {
        current: Vec<StateFingerprint>,
        apply_result: Option<Result<ApplyOutcome, ServctlError>>,
        verify_results: VecDeque<Result<Verification, ServctlError>>,
        recover_result: Option<Result<RecoveryOutcome, ServctlError>>,
        recovery_source: Option<PathBuf>,
        audit_fault_path: Option<PathBuf>,
        calls: Vec<String>,
    }

    impl MutationBackend for FakeBackend {
        fn inspect(
            &mut self,
            _plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<Vec<StateFingerprint>, ServctlError> {
            self.calls.push("inspect".to_string());
            Ok(self.current.clone())
        }

        fn recovery_material(
            &mut self,
            plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<RecoveryMaterial, ServctlError> {
            self.calls.push("recovery_material".to_string());
            let recovery_source = self.recovery_source.clone();
            let resources = plan
                .preconditions
                .iter()
                .map(|fingerprint| RecoveryResource {
                    resource_key: fingerprint.resource_key.clone(),
                    native_reference: recovery_source
                        .as_ref()
                        .map(|path| path.to_string_lossy().into_owned())
                        .unwrap_or_else(|| format!("/fake/{}", fingerprint.resource_key)),
                    content_digest: fingerprint.digest.clone(),
                })
                .collect();
            RecoveryMaterial::new(plan.operation_id.clone(), resources)
        }

        fn apply(
            &mut self,
            _plan: &OperationPlan,
            _context: &mut ExecutionContext,
        ) -> Result<ApplyOutcome, ServctlError> {
            self.calls.push("apply".to_string());
            if let Some(path) = &self.audit_fault_path {
                if path.exists() {
                    fs::remove_file(path).unwrap();
                }
                fs::create_dir(path).unwrap();
            }
            self.apply_result
                .clone()
                .unwrap_or(Ok(ApplyOutcome::Changed))
        }

        fn verify(
            &mut self,
            _plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<Verification, ServctlError> {
            self.calls.push("verify".to_string());
            self.verify_results.pop_front().unwrap_or_else(|| {
                Ok(Verification {
                    status: VerificationStatus::Unknown,
                    fingerprints: Vec::new(),
                })
            })
        }

        fn recover(
            &mut self,
            _plan: &OperationPlan,
            _context: &mut ExecutionContext,
        ) -> Result<RecoveryOutcome, ServctlError> {
            self.calls.push("recover".to_string());
            self.recover_result
                .clone()
                .unwrap_or(Ok(RecoveryOutcome::Unknown))
        }
    }

    #[derive(Default)]
    struct FakeRuntimeBackend {
        current: Vec<StateFingerprint>,
        apply_result: Option<Result<ApplyOutcome, ServctlError>>,
        verify_results: VecDeque<Result<Verification, ServctlError>>,
        recover_result: Option<Result<RecoveryOutcome, ServctlError>>,
        evidence: Option<BTreeMap<String, String>>,
        recovered_evidence: Option<BTreeMap<String, String>>,
        calls: Vec<String>,
    }

    impl MutationBackend for FakeRuntimeBackend {
        fn inspect(
            &mut self,
            _plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<Vec<StateFingerprint>, ServctlError> {
            self.calls.push("inspect".to_string());
            Ok(self.current.clone())
        }

        fn recovery_material(
            &mut self,
            _plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<RecoveryMaterial, ServctlError> {
            Err(ServctlError::unsupported(
                "runtime backend has no file material",
            ))
        }

        fn apply(
            &mut self,
            _plan: &OperationPlan,
            _context: &mut ExecutionContext,
        ) -> Result<ApplyOutcome, ServctlError> {
            self.calls.push("apply".to_string());
            self.apply_result
                .clone()
                .unwrap_or(Ok(ApplyOutcome::Changed))
        }

        fn verify(
            &mut self,
            _plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<Verification, ServctlError> {
            self.calls.push("verify".to_string());
            self.verify_results.pop_front().unwrap_or_else(|| {
                Ok(Verification {
                    status: VerificationStatus::Unknown,
                    fingerprints: Vec::new(),
                })
            })
        }

        fn recover(
            &mut self,
            _plan: &OperationPlan,
            _context: &mut ExecutionContext,
        ) -> Result<RecoveryOutcome, ServctlError> {
            Err(ServctlError::unsupported(
                "runtime backend uses inverse recovery",
            ))
        }

        fn recovery_mode(&self) -> RecoveryMode {
            RecoveryMode::Runtime
        }

        fn capture_previous_state(
            &mut self,
            _plan: &OperationPlan,
            _context: &dyn ReadContext,
        ) -> Result<BTreeMap<String, String>, ServctlError> {
            self.calls.push("capture_previous_state".to_string());
            self.evidence
                .clone()
                .ok_or_else(|| ServctlError::execution("fake previous-state capture failure"))
        }

        fn recover_runtime(
            &mut self,
            _plan: &OperationPlan,
            evidence: &BTreeMap<String, String>,
            _context: &mut ExecutionContext,
        ) -> Result<RecoveryOutcome, ServctlError> {
            self.calls.push("recover_runtime".to_string());
            self.recovered_evidence = Some(evidence.clone());
            self.recover_result
                .clone()
                .unwrap_or(Ok(RecoveryOutcome::Unknown))
        }
    }

    #[derive(Default)]
    struct FakeStore {
        locked: bool,
        intents: Vec<OperationId>,
        steps: Vec<(StepEvent, String)>,
        audits: Vec<AuditEvent>,
        finished: Vec<(OperationId, OperationOutcome)>,
        existing: Option<OperationRecord>,
        intent: Option<OperationPlan>,
        recovery_intent: Option<OperationPlan>,
        recovery_intents: Vec<OperationId>,
        persist_error: Option<ErrorCode>,
        fail_persist: bool,
        fail_audit: bool,
        fail_final_audit: bool,
        fail_finish: bool,
        fail_finish_once: bool,
        fail_recovery_step: bool,
        runtime_intents: Vec<OperationId>,
        evidence: Option<BTreeMap<String, String>>,
        evidence_owner: Option<OperationId>,
    }

    impl OperationStore for FakeStore {
        fn acquire_lock(&mut self) -> Result<(), ServctlError> {
            if self.locked {
                return Err(ServctlError::new(ErrorCode::LockBusy, "fake lock is busy"));
            }
            self.locked = true;
            Ok(())
        }

        fn persist_intent(
            &mut self,
            plan: &OperationPlan,
            _recovery: &RecoveryMaterial,
        ) -> Result<(), ServctlError> {
            if let Some(code) = self.persist_error {
                return Err(ServctlError::new(code, "fake intent failure"));
            }
            if self.fail_persist {
                return Err(ServctlError::execution("fake intent failure"));
            }
            self.intents.push(plan.operation_id.clone());
            self.intent = Some(plan.clone());
            Ok(())
        }

        fn persist_recovery_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
            self.recovery_intents.push(plan.operation_id.clone());
            self.recovery_intent = Some(plan.clone());
            Ok(())
        }

        fn persist_runtime_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
            if self.fail_persist {
                return Err(ServctlError::execution("fake intent failure"));
            }
            self.runtime_intents.push(plan.operation_id.clone());
            self.intent = Some(plan.clone());
            Ok(())
        }

        fn record_state_evidence(
            &mut self,
            operation_id: &OperationId,
            evidence: &BTreeMap<String, String>,
        ) -> Result<(), ServctlError> {
            self.evidence = Some(evidence.clone());
            self.evidence_owner = Some(operation_id.clone());
            self.steps
                .push((StepEvent::Verification, "previous_state".to_string()));
            Ok(())
        }

        fn state_evidence(
            &mut self,
            operation_id: &OperationId,
        ) -> Result<Option<BTreeMap<String, String>>, ServctlError> {
            Ok(self
                .evidence_owner
                .as_ref()
                .filter(|owner| *owner == operation_id)
                .and(self.evidence.clone()))
        }

        fn clear_quarantine(
            &mut self,
            operation_id: &OperationId,
            _recovery_id: &OperationId,
        ) -> Result<(), ServctlError> {
            if let Some(record) = self.existing.as_mut() {
                if &record.operation_id == operation_id {
                    record.quarantined = false;
                }
            }
            Ok(())
        }

        fn record_step(
            &mut self,
            _operation_id: &OperationId,
            event: StepEvent,
            native_operation: &str,
            _status: Option<NativeStatus>,
            _error: Option<ErrorRecord>,
        ) -> Result<(), ServctlError> {
            if self.fail_recovery_step && native_operation == "recover" {
                return Err(ServctlError::execution("fake recovery journal failure"));
            }
            self.steps.push((event, native_operation.to_string()));
            Ok(())
        }

        fn record_audit(&mut self, event: AuditEvent) -> Result<(), ServctlError> {
            if self.fail_audit || (self.fail_final_audit && event.outcome.is_some()) {
                return Err(ServctlError::execution("fake audit failure"));
            }
            self.audits.push(event);
            Ok(())
        }

        fn finish(
            &mut self,
            plan: &OperationPlan,
            outcome: OperationOutcome,
            original_error: Option<ErrorRecord>,
            recovery_error: Option<ErrorRecord>,
        ) -> Result<(), ServctlError> {
            if self.fail_finish || (self.fail_finish_once && self.finished.is_empty()) {
                self.fail_finish_once = false;
                return Err(ServctlError::execution("fake finish failure"));
            }
            self.finished.push((plan.operation_id.clone(), outcome));
            if let Some(record) = self.existing.as_mut() {
                if record.operation_id == plan.operation_id {
                    record.phase = state_for_outcome(outcome);
                    record.outcome = Some(outcome);
                    record.original_error = original_error;
                    record.recovery_error = recovery_error;
                    record.quarantined |= matches!(
                        outcome,
                        OperationOutcome::PartiallyApplied
                            | OperationOutcome::RollbackFailed
                            | OperationOutcome::RecoveryRequired
                            | OperationOutcome::Interrupted
                            | OperationOutcome::Unknown
                    );
                }
            }
            Ok(())
        }

        fn release_lock(&mut self) -> Result<(), ServctlError> {
            self.locked = false;
            Ok(())
        }

        fn intent(
            &mut self,
            operation_id: &OperationId,
        ) -> Result<Option<OperationPlan>, ServctlError> {
            Ok(self
                .intent
                .clone()
                .filter(|plan| &plan.operation_id == operation_id)
                .or_else(|| {
                    self.recovery_intent
                        .clone()
                        .filter(|plan| &plan.operation_id == operation_id)
                }))
        }

        fn get(
            &mut self,
            operation_id: &OperationId,
        ) -> Result<Option<OperationRecord>, ServctlError> {
            Ok(self
                .existing
                .clone()
                .filter(|record| &record.operation_id == operation_id))
        }

        fn list_operations(&mut self) -> Result<Vec<OperationRecord>, ServctlError> {
            Ok(self.existing.clone().into_iter().collect())
        }

        fn reconcile(
            &mut self,
            operation_id: &OperationId,
        ) -> Result<OperationRecord, ServctlError> {
            if let Some(record) = &self.existing {
                if &record.operation_id == operation_id {
                    let mut record = record.clone();
                    if !record.phase.is_terminal() {
                        record.phase = OperationState::RecoveryRequired;
                        record.outcome = Some(OperationOutcome::RecoveryRequired);
                        record.quarantined = true;
                    }
                    return Ok(record);
                }
            }
            Ok(OperationRecord {
                operation_id: operation_id.clone(),
                plan_digest: String::new(),
                phase: OperationState::Unknown,
                outcome: None,
                original_error: None,
                recovery_error: None,
                quarantined: true,
                recovery_of: None,
            })
        }
    }

    fn before() -> String {
        "b".repeat(64)
    }

    fn after() -> String {
        "c".repeat(64)
    }

    fn fingerprint(digest: &str) -> StateFingerprint {
        StateFingerprint {
            resource_key: "hostname".to_string(),
            digest: digest.to_string(),
        }
    }

    fn plan() -> OperationPlan {
        plan_with_before(&before())
    }

    fn plan_with_before(before_digest: &str) -> OperationPlan {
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
                before_digest: before_digest.to_string(),
                after_digest: after(),
                summary: "set hostname".to_string(),
            }],
            resource_keys: vec!["hostname".to_string()],
            preconditions: vec![fingerprint(before_digest)],
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: crate::ConfirmationPolicy::Standard,
            summary: "set hostname".to_string(),
            plan_digest: String::new(),
        }
        .bind()
        .unwrap()
    }

    fn root_principal() -> Principal {
        Principal::new(
            0,
            crate::IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemHostnameSet],
        )
    }

    fn backend() -> FakeBackend {
        FakeBackend {
            current: vec![fingerprint(&before())],
            apply_result: Some(Ok(ApplyOutcome::Changed)),
            verify_results: VecDeque::from([Ok(Verification {
                status: VerificationStatus::Matches,
                fingerprints: vec![fingerprint(&after())],
            })]),
            recover_result: Some(Ok(RecoveryOutcome::Restored(vec![fingerprint(&before())]))),
            ..Default::default()
        }
    }

    fn execute<S: OperationStore>(
        engine: &mut MutationEngine<S, FakeBackend>,
        plan: &OperationPlan,
        principal: &Principal,
    ) -> Result<OperationReport, ServctlError> {
        let context = TestContext::new();
        let mut token = ConfirmationToken::issue(plan, "alice", 100, 50).unwrap();
        engine.execute(
            plan.clone(),
            &context,
            principal,
            &mut token,
            110,
            CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
        )
    }

    fn runtime_evidence() -> BTreeMap<String, String> {
        BTreeMap::from([("state".to_string(), "before".to_string())])
    }

    fn runtime_backend() -> FakeRuntimeBackend {
        FakeRuntimeBackend {
            current: vec![fingerprint(&before())],
            apply_result: Some(Ok(ApplyOutcome::Changed)),
            verify_results: VecDeque::from([Ok(Verification {
                status: VerificationStatus::Matches,
                fingerprints: vec![fingerprint(&after())],
            })]),
            recover_result: Some(Ok(RecoveryOutcome::Restored(vec![fingerprint(&before())]))),
            evidence: Some(runtime_evidence()),
            ..Default::default()
        }
    }

    fn execute_runtime<S: OperationStore>(
        engine: &mut MutationEngine<S, FakeRuntimeBackend>,
        plan: &OperationPlan,
        principal: &Principal,
    ) -> Result<OperationReport, ServctlError> {
        let context = TestContext::new();
        let mut token = ConfirmationToken::issue(plan, "alice", 100, 50).unwrap();
        engine.execute(
            plan.clone(),
            &context,
            principal,
            &mut token,
            110,
            CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
        )
    }

    #[test]
    fn runtime_execute_journals_evidence_before_apply() {
        let plan = plan();
        let mut engine = MutationEngine::new(FakeStore::default(), runtime_backend());
        let report = execute_runtime(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        let store = engine.store();
        assert!(
            store.intents.is_empty(),
            "file intent path must not be used"
        );
        assert_eq!(store.runtime_intents, vec![plan.operation_id.clone()]);
        let apply_index = store
            .steps
            .iter()
            .position(|(_, label)| label == "apply")
            .expect("apply step missing");
        let evidence_index = store
            .steps
            .iter()
            .position(|(_, label)| label == "previous_state")
            .expect("previous-state evidence step missing");
        assert!(
            evidence_index < apply_index,
            "evidence must be durable before the first native mutation"
        );
        assert!(
            store
                .steps
                .contains(&(StepEvent::StepStarted, "apply".to_string()))
        );
    }

    #[test]
    fn runtime_apply_failure_recovers_by_inverse() {
        let plan = plan();
        let mut backend = runtime_backend();
        backend.apply_result = Some(Err(ServctlError::execution("injected apply failure")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&after())],
        })]);
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let report = execute_runtime(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        let backend = engine.backend();
        assert!(backend.calls.iter().any(|call| call == "recover_runtime"));
        assert!(!backend.calls.iter().any(|call| call == "recover"));
        assert_eq!(backend.recovered_evidence, Some(runtime_evidence()));
    }

    #[test]
    fn runtime_missing_evidence_is_recovery_required() {
        let plan = plan();
        let mut backend = runtime_backend();
        backend.apply_result = Some(Err(ServctlError::execution("injected apply failure")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&after())],
        })]);
        let store = FakeStore::default();
        // Simulate a store without evidence support: capture still records via
        // the default trait method, which is unsupported and must fail closed
        // before any native mutation.
        struct NoEvidenceStore(FakeStore);
        impl OperationStore for NoEvidenceStore {
            fn acquire_lock(&mut self) -> Result<(), ServctlError> {
                self.0.acquire_lock()
            }
            fn persist_intent(
                &mut self,
                plan: &OperationPlan,
                recovery: &RecoveryMaterial,
            ) -> Result<(), ServctlError> {
                self.0.persist_intent(plan, recovery)
            }
            fn persist_runtime_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
                self.0.persist_runtime_intent(plan)
            }
            fn record_step(
                &mut self,
                operation_id: &OperationId,
                event: StepEvent,
                native_operation: &str,
                status: Option<NativeStatus>,
                error: Option<ErrorRecord>,
            ) -> Result<(), ServctlError> {
                self.0
                    .record_step(operation_id, event, native_operation, status, error)
            }
            fn record_audit(&mut self, event: AuditEvent) -> Result<(), ServctlError> {
                self.0.record_audit(event)
            }
            fn finish(
                &mut self,
                plan: &OperationPlan,
                outcome: OperationOutcome,
                original_error: Option<ErrorRecord>,
                recovery_error: Option<ErrorRecord>,
            ) -> Result<(), ServctlError> {
                self.0.finish(plan, outcome, original_error, recovery_error)
            }
            fn release_lock(&mut self) -> Result<(), ServctlError> {
                self.0.release_lock()
            }
            fn intent(
                &mut self,
                operation_id: &OperationId,
            ) -> Result<Option<OperationPlan>, ServctlError> {
                self.0.intent(operation_id)
            }
            fn get(
                &mut self,
                operation_id: &OperationId,
            ) -> Result<Option<OperationRecord>, ServctlError> {
                self.0.get(operation_id)
            }
            fn reconcile(
                &mut self,
                operation_id: &OperationId,
            ) -> Result<OperationRecord, ServctlError> {
                self.0.reconcile(operation_id)
            }
        }
        let mut engine = MutationEngine::new(NoEvidenceStore(store), backend);
        let error = execute_runtime(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        let backend = engine.backend();
        assert!(
            !backend.calls.iter().any(|call| call == "apply"),
            "no native mutation may run without durable evidence"
        );
    }

    fn unresolved_store(
        plan: &OperationPlan,
        phase: OperationState,
        original_error: Option<ErrorRecord>,
    ) -> FakeStore {
        FakeStore {
            existing: Some(OperationRecord {
                operation_id: plan.operation_id.clone(),
                plan_digest: plan.plan_digest.clone(),
                phase,
                outcome: phase.outcome(),
                original_error,
                recovery_error: None,
                quarantined: false,
                recovery_of: None,
            }),
            intent: Some(plan.clone()),
            ..Default::default()
        }
    }

    fn reconcile<S: OperationStore>(
        engine: &mut MutationEngine<S, FakeBackend>,
        plan: &OperationPlan,
    ) -> Result<OperationReport, ServctlError> {
        let context = TestContext::new();
        engine.reconcile(&plan.operation_id, &context)
    }

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "servctl-mutation-integration-test-{}",
                uuid::Uuid::new_v4()
            ));
            fs::create_dir(&path).unwrap();
            Self { path }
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

    fn content_digest(contents: &[u8]) -> String {
        let mut encoded = String::with_capacity(64);
        for byte in Sha256::digest(contents).iter() {
            write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
        }
        encoded
    }

    #[test]
    fn successful_apply_is_verified_and_finalized() {
        let plan = plan();
        let mut engine = MutationEngine::new(FakeStore::default(), backend());
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert_eq!(
            engine.backend().calls.join(","),
            "inspect,recovery_material,apply,verify"
        );
        assert_eq!(engine.store().intents.len(), 1);
        assert_eq!(
            engine.store().finished.last().unwrap().1,
            OperationOutcome::Succeeded
        );
        assert!(!engine.store().locked);
    }

    #[test]
    fn stale_preconditions_do_not_reach_apply() {
        let plan = plan();
        let mut backend = backend();
        backend.current = vec![fingerprint(&after())];
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
        assert_eq!(engine.backend().calls.join(","), "inspect");
        assert!(engine.store().intents.is_empty());
    }

    #[test]
    fn apply_error_with_partial_state_attempts_one_verified_recovery() {
        let plan = plan();
        let mut backend = backend();
        backend.apply_result = Some(Err(ServctlError::execution("native apply failed")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&"d".repeat(64))],
        })]);
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        assert!(report.original_error.is_some());
        assert_eq!(
            engine
                .backend()
                .calls
                .iter()
                .filter(|call| call.as_str() == "recover")
                .count(),
            1
        );
        assert_eq!(
            engine.store().finished.last().unwrap().1,
            OperationOutcome::RolledBack
        );
    }

    #[test]
    fn verification_failure_is_not_a_clean_success() {
        let plan = plan();
        let mut backend = backend();
        backend.verify_results = VecDeque::from([Err(ServctlError::execution("readback failed"))]);
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(report.original_error.is_some());
        assert!(!engine.backend().calls.iter().any(|call| call == "recover"));
    }

    #[test]
    fn final_audit_failure_returns_uncertain_error_after_apply() {
        let plan = plan();
        let store = FakeStore {
            fail_final_audit: true,
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());
        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(engine.backend().calls.iter().any(|call| call == "apply"));
        assert_eq!(
            engine.store().finished.last().unwrap().1,
            OperationOutcome::Unknown
        );
    }

    #[test]
    fn reconciliation_audit_failure_leaves_unknown_quarantined_operation() {
        let plan = plan();
        let store = FakeStore {
            fail_final_audit: true,
            ..unresolved_store(&plan, OperationState::Verifying, None)
        };
        let mut engine = MutationEngine::new(store, backend());

        let error = reconcile(&mut engine, &plan).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        let record = engine.store().existing.as_ref().unwrap();
        assert_eq!(record.phase, OperationState::Unknown);
        assert_eq!(record.outcome, Some(OperationOutcome::Unknown));
        assert!(record.quarantined);
        assert_eq!(
            engine.store().finished.last().unwrap().1,
            OperationOutcome::Unknown
        );
    }

    #[test]
    fn transient_finish_failure_attempts_unknown_quarantine() {
        let plan = plan();
        let store = FakeStore {
            fail_finish_once: true,
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());

        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert_eq!(
            engine.store().finished.last().unwrap().1,
            OperationOutcome::Unknown
        );
        assert_eq!(engine.store().audits.len(), 2);
    }

    #[test]
    fn pre_mutation_audit_failure_blocks_native_apply() {
        let plan = plan();
        let store = FakeStore {
            fail_audit: true,
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());
        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert_eq!(
            engine.backend().calls.join(","),
            "inspect,recovery_material"
        );
        assert_eq!(engine.store().intents.len(), 1);
    }

    #[test]
    fn definite_pre_intent_storage_failure_keeps_its_stable_error() {
        let plan = plan();
        let store = FakeStore {
            persist_error: Some(ErrorCode::StateUnavailable),
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());
        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::StateUnavailable);
        assert!(!engine.backend().calls.iter().any(|call| call == "apply"));
    }

    #[test]
    fn recovery_step_failure_prevents_native_recovery() {
        let plan = plan();
        let mut backend = backend();
        backend.apply_result = Some(Err(ServctlError::execution("native apply failed")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&"d".repeat(64))],
        })]);
        let store = FakeStore {
            fail_recovery_step: true,
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(report.recovery_error.is_some());
        assert!(!engine.backend().calls.iter().any(|call| call == "recover"));
    }

    #[test]
    fn manual_recovery_plan_never_calls_native_recovery() {
        let mut plan = plan();
        plan.recovery = RecoveryPolicy::ManualIntervention;
        plan = plan.bind().unwrap();
        let mut backend = backend();
        backend.apply_result = Some(Err(ServctlError::execution("native apply failed")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&"d".repeat(64))],
        })]);
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(!engine.backend().calls.iter().any(|call| call == "recover"));
        assert_eq!(
            report.recovery_error.unwrap().code,
            ErrorCode::RecoveryFailed
        );
    }

    #[test]
    fn recovery_readback_mismatch_is_rollback_failure() {
        let plan = plan();
        let mut backend = backend();
        backend.apply_result = Some(Err(ServctlError::execution("native apply failed")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&"d".repeat(64))],
        })]);
        backend.recover_result = Some(Ok(RecoveryOutcome::Restored(vec![fingerprint(&after())])));
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RollbackFailed);
        assert!(report.original_error.is_some());
        assert!(report.recovery_error.is_some());
    }

    #[test]
    fn verified_no_change_after_apply_error_is_failed_not_recovered() {
        let plan = plan();
        let mut backend = backend();
        backend.apply_result = Some(Err(ServctlError::execution("native apply failed")));
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&before())],
        })]);
        let mut engine = MutationEngine::new(FakeStore::default(), backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Failed);
        assert!(!engine.backend().calls.iter().any(|call| call == "recover"));
    }

    #[test]
    fn unprivileged_mutation_is_denied_before_lock_or_native_calls() {
        let plan = plan();
        let principal = Principal::new(
            1000,
            crate::IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemHostnameSet],
        );
        let mut engine = MutationEngine::new(FakeStore::default(), backend());
        let error = execute(&mut engine, &plan, &principal).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
        assert!(!engine.store().locked);
        assert!(engine.backend().calls.is_empty());
    }

    #[test]
    fn duplicate_terminal_operation_returns_existing_without_native_calls() {
        let plan = plan();
        let store = FakeStore {
            existing: Some(OperationRecord {
                operation_id: plan.operation_id.clone(),
                plan_digest: plan.plan_digest.clone(),
                phase: OperationState::Succeeded,
                outcome: Some(OperationOutcome::Succeeded),
                original_error: None,
                recovery_error: None,
                recovery_of: None,
                quarantined: false,
            }),
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert!(engine.backend().calls.is_empty());
        assert!(engine.store().intents.is_empty());
    }

    #[test]
    fn duplicate_unresolved_operation_is_reconciled_without_apply() {
        let plan = plan();
        let store = FakeStore {
            existing: Some(OperationRecord {
                operation_id: plan.operation_id.clone(),
                plan_digest: plan.plan_digest.clone(),
                phase: OperationState::Verifying,
                outcome: None,
                original_error: Some(ServctlError::execution("interrupted").record()),
                recovery_of: None,
                recovery_error: None,
                quarantined: false,
            }),
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(engine.backend().calls.is_empty());
        assert!(engine.store().intents.is_empty());
    }

    #[test]
    fn duplicate_operation_with_different_plan_is_rejected_before_native_calls() {
        let plan = plan();
        let mut other_plan = plan.clone();
        other_plan.operation_id = plan.operation_id.clone();
        other_plan.request_digest = "d".repeat(64);
        other_plan = other_plan.bind().unwrap();
        let store = FakeStore {
            existing: Some(OperationRecord {
                operation_id: plan.operation_id.clone(),
                plan_digest: other_plan.plan_digest.clone(),
                phase: OperationState::Succeeded,
                outcome: Some(OperationOutcome::Succeeded),
                recovery_of: None,
                original_error: None,
                recovery_error: None,
                quarantined: false,
            }),
            ..Default::default()
        };
        let mut engine = MutationEngine::new(store, backend());
        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
        assert!(engine.backend().calls.is_empty());
    }

    #[test]
    fn file_store_engine_persists_successful_apply() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let mut backend = backend();
        backend.current = vec![fingerprint(&digest)];
        backend.recovery_source = Some(source);
        let store = FileOperationStore::new(FileStatePaths::for_testing(&directory.path));
        let mut engine = MutationEngine::new(store, backend);

        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        let record = engine.store_mut().get(&plan.operation_id).unwrap().unwrap();
        assert_eq!(record.phase, OperationState::Succeeded);
        assert!(
            directory
                .path
                .join("operations")
                .join(plan.operation_id.as_str())
                .join("intent.json")
                .is_file()
        );
    }

    #[test]
    fn file_store_executes_a_planned_operation_once() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let mut backend = backend();
        backend.current = vec![fingerprint(&digest)];
        backend.recovery_source = Some(source);
        let mut store = FileOperationStore::new(FileStatePaths::for_testing(&directory.path));
        store.persist_planned(&plan).unwrap();
        let mut engine = MutationEngine::new(store, backend);
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert_eq!(
            engine
                .backend()
                .calls
                .iter()
                .filter(|call| *call == "apply")
                .count(),
            1
        );
    }

    #[test]
    fn cancelled_planned_operation_never_reaches_apply() {
        let directory = TestDir::new();
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let mut store = FileOperationStore::new(FileStatePaths::for_testing(&directory.path));
        store.persist_planned(&plan).unwrap();
        let error = ServctlError::new(ErrorCode::Cancelled, "cancelled before apply");
        store
            .finish(
                &plan,
                OperationOutcome::Cancelled,
                Some(error.record()),
                None,
            )
            .unwrap();
        let mut engine = MutationEngine::new(store, backend());
        let report = execute(&mut engine, &plan, &root_principal()).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Cancelled);
        assert!(!engine.backend().calls.iter().any(|call| call == "apply"));
    }

    #[test]
    fn planned_reconciliation_is_a_noop() {
        let directory = TestDir::new();
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let mut store = FileOperationStore::new(FileStatePaths::for_testing(&directory.path));
        store.persist_planned(&plan).unwrap();
        let mut engine = MutationEngine::new(store, backend());
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Unknown);
        let record = engine.store_mut().get(&plan.operation_id).unwrap().unwrap();
        assert_eq!(record.phase, OperationState::Planned);
        assert!(!record.quarantined);
        assert!(engine.backend().calls.is_empty());
    }

    #[test]
    fn file_store_audit_failure_blocks_native_apply() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let mut backend = backend();
        backend.current = vec![fingerprint(&digest)];
        backend.recovery_source = Some(source);
        let paths = FileStatePaths::for_testing(&directory.path);
        fs::create_dir(&paths.audit_path).unwrap();
        let store = FileOperationStore::new(paths);
        let mut engine = MutationEngine::new(store, backend);

        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(!engine.backend().calls.iter().any(|call| call == "apply"));
        let record = engine.store_mut().get(&plan.operation_id).unwrap().unwrap();
        assert_eq!(record.phase, OperationState::IntentPersisted);
        assert!(record.outcome.is_none());
    }

    #[test]
    fn file_store_final_audit_failure_leaves_unknown_quarantined_operation() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let paths = FileStatePaths::for_testing(&directory.path);
        let mut backend = backend();
        backend.current = vec![fingerprint(&digest)];
        backend.recovery_source = Some(source);
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Matches,
            fingerprints: desired_fingerprints(&plan),
        })]);
        backend.audit_fault_path = Some(paths.audit_path.clone());
        let store = FileOperationStore::new(paths);
        let mut engine = MutationEngine::new(store, backend);

        let error = execute(&mut engine, &plan, &root_principal()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        let record = engine.store_mut().get(&plan.operation_id).unwrap().unwrap();
        assert_eq!(record.phase, OperationState::Unknown);
        assert_eq!(record.outcome, Some(OperationOutcome::Unknown));
        assert!(record.quarantined);
    }

    #[test]
    fn reconcile_verified_desired_state_does_not_replay() {
        let plan = plan();
        let store = unresolved_store(
            &plan,
            OperationState::Verifying,
            Some(ServctlError::execution("interrupted").record()),
        );
        let mut engine = MutationEngine::new(store, backend());
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert_eq!(engine.backend().calls.join(","), "verify");
        assert_eq!(
            engine.store().existing.as_ref().unwrap().phase,
            OperationState::Succeeded
        );
    }

    #[test]
    fn reconcile_with_correlation_uses_supplied_id() {
        let plan = plan();
        let store = unresolved_store(
            &plan,
            OperationState::Verifying,
            Some(ServctlError::execution("interrupted").record()),
        );
        let mut engine = MutationEngine::new(store, backend());
        let correlation_id = CorrelationId::new();
        let report = engine
            .reconcile_with_correlation(
                &plan.operation_id,
                &TestContext::new(),
                correlation_id.clone(),
            )
            .unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert_eq!(
            engine.store().audits.last().unwrap().correlation_id,
            correlation_id
        );
    }

    #[test]
    fn reconcile_intent_without_apply_can_verify_no_change() {
        let plan = plan();
        let store = unresolved_store(&plan, OperationState::IntentPersisted, None);
        let mut engine = MutationEngine::new(store, backend());
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::NoChange);
        assert_eq!(engine.backend().calls.join(","), "verify");
    }

    #[test]
    fn reconcile_partial_state_stays_unresolved_without_recovery() {
        let plan = plan();
        let store = unresolved_store(
            &plan,
            OperationState::Verifying,
            Some(ServctlError::execution("interrupted").record()),
        );
        let mut backend = backend();
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&"d".repeat(64))],
        })]);
        let mut engine = MutationEngine::new(store, backend);
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert_eq!(engine.backend().calls.join(","), "verify");
        assert!(engine.store().existing.as_ref().unwrap().quarantined);
    }

    #[test]
    fn reconcile_readback_failure_stays_unresolved() {
        let plan = plan();
        let store = unresolved_store(&plan, OperationState::Verifying, None);
        let mut backend = backend();
        backend.verify_results = VecDeque::from([Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            "readback failed",
        ))]);
        let mut engine = MutationEngine::new(store, backend);
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(report.recovery_error.is_some());
        assert_eq!(engine.backend().calls.join(","), "verify");
    }

    #[test]
    fn reconcile_failed_requires_verified_no_change() {
        let plan = plan();
        let store = unresolved_store(
            &plan,
            OperationState::Verifying,
            Some(ServctlError::execution("native failed").record()),
        );
        let mut backend = backend();
        backend.verify_results = VecDeque::from([Ok(Verification {
            status: VerificationStatus::Mismatch,
            fingerprints: vec![fingerprint(&before())],
        })]);
        let mut engine = MutationEngine::new(store, backend);
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Failed);
        assert!(!engine.backend().calls.iter().any(|call| call == "recover"));
    }

    #[test]
    fn reconcile_recovering_state_cannot_be_marked_success() {
        let plan = plan();
        let store = unresolved_store(&plan, OperationState::Recovering, None);
        let mut engine = MutationEngine::new(store, backend());
        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(!engine.backend().calls.iter().any(|call| call == "recover"));
    }

    #[test]
    fn explicit_recovery_uses_a_linked_operation_and_preserves_history() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = content_digest(b"old-hostname\n");
        let original = plan_with_before(&digest);
        let material = RecoveryMaterial::new(
            original.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: "hostname".to_string(),
                native_reference: source.to_string_lossy().into_owned(),
                content_digest: digest.clone(),
            }],
        )
        .unwrap();
        let paths = FileStatePaths::for_testing(&directory.path);
        let mut store = FileOperationStore::new(paths.clone());
        store.acquire_lock().unwrap();
        store.persist_intent(&original, &material).unwrap();
        let unresolved = store.reconcile(&original.operation_id).unwrap();
        assert_eq!(unresolved.phase, OperationState::RecoveryRequired);
        store.release_lock().unwrap();

        let mut backend = backend();
        backend.current = vec![fingerprint(&digest)];
        backend.recover_result = Some(Ok(RecoveryOutcome::Restored(vec![fingerprint(&digest)])));
        let mut engine = MutationEngine::new(FileOperationStore::new(paths), backend);
        let recovery_plan = engine.recovery_plan(&original.operation_id).unwrap();
        assert_ne!(recovery_plan.operation_id, original.operation_id);
        assert_eq!(
            recovery_plan.recovery_of.as_ref(),
            Some(&original.operation_id)
        );
        let context = TestContext::new();
        let principal = root_principal();
        let mut token = ConfirmationToken::issue(&recovery_plan, "alice", 100, 50).unwrap();
        let report = engine
            .recover(
                recovery_plan.clone(),
                &context,
                &principal,
                &mut token,
                110,
                CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            )
            .unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        assert_eq!(report.operation_id, recovery_plan.operation_id);
        assert!(!engine.backend().calls.iter().any(|call| call == "apply"));

        let material_dir = directory
            .path
            .join("operations")
            .join(recovery_plan.operation_id.as_str())
            .join("recovery/material");
        assert_eq!(
            fs::read(material_dir.join("0000.bin")).unwrap(),
            b"old-hostname\n"
        );
        let original_record = engine
            .store_mut()
            .get(&original.operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(original_record.phase, OperationState::RecoveryRequired);
        assert!(!original_record.quarantined);
        let recovery_record = engine
            .store_mut()
            .get(&recovery_plan.operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(recovery_record.phase, OperationState::RolledBack);
    }

    #[test]
    fn explicit_recovery_denies_unprivileged_principal_before_native_calls() {
        let original = plan();
        let store = unresolved_store(&original, OperationState::RecoveryRequired, None);
        let mut engine = MutationEngine::new(store, backend());
        let recovery_plan = engine.recovery_plan(&original.operation_id).unwrap();
        let principal = Principal::new(
            1000,
            crate::IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemHostnameSet],
        );
        let mut token = ConfirmationToken::issue(&recovery_plan, "alice", 100, 50).unwrap();
        let error = engine
            .recover(
                recovery_plan,
                &TestContext::new(),
                &principal,
                &mut token,
                110,
                CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
        assert!(!engine.store().locked);
        assert!(engine.backend().calls.is_empty());
        assert!(engine.store().recovery_intents.is_empty());
    }

    #[test]
    fn history_operations_are_read_only() {
        let original = plan();
        let store = unresolved_store(&original, OperationState::RecoveryRequired, None);
        let mut engine = MutationEngine::new(store, backend());
        let records = engine.list_operations().unwrap();
        assert_eq!(records.len(), 1);
        let details = engine.show_operation(&original.operation_id).unwrap();
        assert_eq!(details.record.operation_id, original.operation_id);
        assert_eq!(details.plan.unwrap().operation_id, original.operation_id);
        assert!(engine.store().steps.is_empty());
        assert!(engine.store().audits.is_empty());
    }

    #[test]
    fn file_store_reconciliation_uses_intent_and_readback() {
        let directory = TestDir::new();
        let source = directory.source(b"old-hostname\n");
        let digest = content_digest(b"old-hostname\n");
        let plan = plan_with_before(&digest);
        let material = RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: "hostname".to_string(),
                native_reference: source.to_string_lossy().into_owned(),
                content_digest: digest.clone(),
            }],
        )
        .unwrap();
        let mut store = FileOperationStore::new(FileStatePaths::for_testing(&directory.path));
        store.acquire_lock().unwrap();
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
        store.release_lock().unwrap();
        let mut backend = backend();
        backend.current = vec![fingerprint(&digest)];
        backend.recovery_source = Some(source);
        let mut engine = MutationEngine::new(store, backend);

        let report = reconcile(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert_eq!(engine.backend().calls.join(","), "verify");
        let record = engine.store_mut().get(&plan.operation_id).unwrap().unwrap();
        assert_eq!(record.phase, OperationState::Succeeded);
    }

    #[test]
    fn runtime_explicit_recovery_uses_and_copies_journaled_evidence() {
        let directory = TestDir::new();
        let original = plan();
        let paths = FileStatePaths::for_testing(&directory.path);
        let mut store = FileOperationStore::new(paths.clone());
        store.acquire_lock().unwrap();
        store.persist_runtime_intent(&original).unwrap();
        store
            .record_state_evidence(&original.operation_id, &runtime_evidence())
            .unwrap();
        let unresolved = store.reconcile(&original.operation_id).unwrap();
        assert_eq!(unresolved.phase, OperationState::RecoveryRequired);
        store.release_lock().unwrap();

        let mut backend = runtime_backend();
        backend.current = vec![fingerprint(&after())];
        let mut engine = MutationEngine::new(FileOperationStore::new(paths.clone()), backend);
        let recovery_plan = engine.recovery_plan(&original.operation_id).unwrap();
        let context = TestContext::new();
        let principal = root_principal();
        let mut token = ConfirmationToken::issue(&recovery_plan, "alice", 100, 50).unwrap();
        let report = engine
            .recover(
                recovery_plan.clone(),
                &context,
                &principal,
                &mut token,
                110,
                CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            )
            .unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        assert_eq!(
            engine.backend().recovered_evidence,
            Some(runtime_evidence())
        );

        // The evidence is copied into the linked recovery operation journal
        // and preserved on the original operation.
        let mut store = FileOperationStore::new(paths);
        assert_eq!(
            store.state_evidence(&recovery_plan.operation_id).unwrap(),
            Some(runtime_evidence())
        );
        assert_eq!(
            store.state_evidence(&original.operation_id).unwrap(),
            Some(runtime_evidence())
        );
        // Runtime-state operations never gain file recovery material.
        assert!(
            !directory
                .path
                .join("operations")
                .join(recovery_plan.operation_id.as_str())
                .join("recovery/manifest.json")
                .exists()
        );
    }
}
