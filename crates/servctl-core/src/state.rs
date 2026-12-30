use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    CorrelationId, ErrorRecord, OperationId, OperationOutcome, OperationPlan, OperationState,
    ServctlError, is_sha256,
};

pub const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryResource {
    pub resource_key: String,
    pub native_reference: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMaterial {
    pub schema_version: u32,
    pub operation_id: OperationId,
    pub resources: Vec<RecoveryResource>,
}

impl RecoveryMaterial {
    pub fn new(
        operation_id: OperationId,
        resources: Vec<RecoveryResource>,
    ) -> Result<Self, ServctlError> {
        let material = Self {
            schema_version: STATE_SCHEMA_VERSION,
            operation_id,
            resources,
        };
        material.validate()?;
        Ok(material)
    }

    pub fn validate(&self) -> Result<(), ServctlError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(ServctlError::new(
                crate::ErrorCode::StateCorrupt,
                "unsupported recovery material schema",
            ));
        }
        if self.resources.is_empty()
            || self.resources.iter().any(|resource| {
                resource.resource_key.trim().is_empty()
                    || resource.native_reference.trim().is_empty()
                    || !is_sha256(&resource.content_digest)
            })
        {
            return Err(ServctlError::invalid_input(
                "recovery material must contain valid resource references and digests",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeStatus {
    pub exit_code: Option<i32>,
    pub term_signal: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepEvent {
    StepStarted,
    StepFinished,
    Verification,
    Reconcile,
    Recovery,
    Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub operation_id: OperationId,
    pub correlation_id: CorrelationId,
    pub actor: String,
    pub operation_type: String,
    pub authorization: String,
    pub outcome: Option<OperationOutcome>,
    pub error: Option<ErrorRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    pub operation_id: OperationId,
    pub plan_digest: String,
    pub phase: OperationState,
    pub outcome: Option<OperationOutcome>,
    pub original_error: Option<ErrorRecord>,
    pub recovery_error: Option<ErrorRecord>,
    pub quarantined: bool,
    /// ADR-0016 linked recovery: the original operation this record
    /// recovers, when this is a recovery operation. Optional so schema-1
    /// journals written before this field remain readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_of: Option<OperationId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDetails {
    pub record: OperationRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<OperationPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationReport {
    pub operation_id: OperationId,
    pub outcome: OperationOutcome,
    pub original_error: Option<ErrorRecord>,
    pub recovery_error: Option<ErrorRecord>,
}

pub trait OperationStore {
    fn acquire_lock(&mut self) -> Result<(), ServctlError>;
    fn persist_intent(
        &mut self,
        plan: &OperationPlan,
        recovery: &RecoveryMaterial,
    ) -> Result<(), ServctlError>;
    fn record_step(
        &mut self,
        operation_id: &OperationId,
        event: StepEvent,
        native_operation: &str,
        status: Option<NativeStatus>,
        error: Option<ErrorRecord>,
    ) -> Result<(), ServctlError>;
    fn record_audit(&mut self, event: AuditEvent) -> Result<(), ServctlError>;
    fn finish(
        &mut self,
        plan: &OperationPlan,
        outcome: OperationOutcome,
        original_error: Option<ErrorRecord>,
        recovery_error: Option<ErrorRecord>,
    ) -> Result<(), ServctlError>;
    fn release_lock(&mut self) -> Result<(), ServctlError>;
    fn intent(&mut self, operation_id: &OperationId)
    -> Result<Option<OperationPlan>, ServctlError>;
    fn get(&mut self, operation_id: &OperationId) -> Result<Option<OperationRecord>, ServctlError>;
    /// List durable operation records without reconciling or writing them.
    fn list_operations(&mut self) -> Result<Vec<OperationRecord>, ServctlError> {
        let _ = self;
        Err(ServctlError::unsupported(
            "operation history is not supported by this store",
        ))
    }
    /// Persist a linked recovery intent and copies of the original recovery material.
    /// The default is fail-closed for stores without explicit recovery support.
    fn persist_recovery_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
        let _ = plan;
        Err(ServctlError::unsupported(
            "explicit recovery is not supported by this store",
        ))
    }
    /// Persist the immutable intent and journal for a runtime-state operation
    /// (ADR-0013) that has no file recovery material. The default is fail-closed.
    fn persist_runtime_intent(&mut self, plan: &OperationPlan) -> Result<(), ServctlError> {
        let _ = plan;
        Err(ServctlError::unsupported(
            "runtime-state intent persistence is not supported by this store",
        ))
    }
    /// Journal previous-state evidence captured immediately before a
    /// runtime-state mutation (ADR-0013 recover-by-inverse). The default is
    /// fail-closed.
    fn record_state_evidence(
        &mut self,
        operation_id: &OperationId,
        evidence: &BTreeMap<String, String>,
    ) -> Result<(), ServctlError> {
        let _ = (operation_id, evidence);
        Err(ServctlError::unsupported(
            "runtime-state evidence is not supported by this store",
        ))
    }
    /// Read back journaled previous-state evidence for a runtime-state
    /// operation, used to build linked inverse recovery. The default is
    /// fail-closed.
    fn state_evidence(
        &mut self,
        operation_id: &OperationId,
    ) -> Result<Option<BTreeMap<String, String>>, ServctlError> {
        let _ = operation_id;
        Err(ServctlError::unsupported(
            "runtime-state evidence is not supported by this store",
        ))
    }
    /// Clear quarantine only after a linked recovery has verified restoration.
    fn clear_quarantine(
        &mut self,
        operation_id: &OperationId,
        recovery_id: &OperationId,
    ) -> Result<(), ServctlError> {
        let _ = (operation_id, recovery_id);
        Err(ServctlError::unsupported(
            "quarantine clearing is not supported by this store",
        ))
    }
    fn reconcile(&mut self, operation_id: &OperationId) -> Result<OperationRecord, ServctlError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_material_requires_verified_references() {
        let operation_id = OperationId::new();
        let material = RecoveryMaterial::new(
            operation_id.clone(),
            vec![RecoveryResource {
                resource_key: "hostname".to_string(),
                native_reference: "/etc/hostname".to_string(),
                content_digest: "a".repeat(64),
            }],
        )
        .unwrap();
        material.validate().unwrap();

        let invalid = RecoveryMaterial {
            schema_version: 99,
            operation_id,
            resources: material.resources,
        };
        assert!(invalid.validate().is_err());
    }
}
