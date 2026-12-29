use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Capability, ErrorCode, RiskClass, ServctlError, redact_sensitive_values};

pub const PLAN_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(String);

impl OperationId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn parse(value: impl Into<String>) -> Result<Self, ServctlError> {
        let value = value.into();
        let parsed = Uuid::parse_str(&value)
            .map_err(|_| ServctlError::invalid_input("operation ID must be a canonical UUID"))?;
        if parsed.to_string() != value {
            return Err(ServctlError::invalid_input(
                "operation ID must be a canonical UUID",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for OperationId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CorrelationId(String);

impl CorrelationId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn parse(value: impl Into<String>) -> Result<Self, ServctlError> {
        let value = value.into();
        let parsed = Uuid::parse_str(&value)
            .map_err(|_| ServctlError::invalid_input("correlation ID must be a canonical UUID"))?;
        if parsed.to_string() != value {
            return Err(ServctlError::invalid_input(
                "correlation ID must be a canonical UUID",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for CorrelationId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    Unprivileged,
    RootOrSudo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationPolicy {
    NativeReadback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPolicy {
    RestorePreviousState,
    NativeRepair,
    ManualIntervention,
    NotReversible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationPolicy {
    Standard,
    Destructive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedChange {
    pub resource_key: String,
    pub action: String,
    pub before_digest: String,
    pub after_digest: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFingerprint {
    pub resource_key: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPlan {
    pub schema_version: u32,
    pub operation_id: OperationId,
    pub operation_type: String,
    pub request_digest: String,
    /// Non-secret typed request parameters needed by the backend.
    /// Empty maps are omitted so existing schema-1 plans remain compatible.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parameters: BTreeMap<String, String>,
    /// Original operation referenced by an explicit recovery operation.
    /// Normal mutation plans leave this empty for schema-1 compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_of: Option<OperationId>,
    pub changes: Vec<PlannedChange>,
    pub resource_keys: Vec<String>,
    pub preconditions: Vec<StateFingerprint>,
    pub capabilities: Vec<Capability>,
    pub required_privileges: PrivilegeLevel,
    pub risk: RiskClass,
    pub verification: VerificationPolicy,
    pub recovery: RecoveryPolicy,
    pub confirmation: ConfirmationPolicy,
    pub summary: String,
    pub plan_digest: String,
}

impl OperationPlan {
    pub fn validate_shape(&self) -> Result<(), ServctlError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(ServctlError::invalid_input(format!(
                "unsupported plan schema version {}; expected {}",
                self.schema_version, PLAN_SCHEMA_VERSION
            )));
        }
        if self.operation_type.trim().is_empty() {
            return Err(ServctlError::invalid_input("plan operation type is empty"));
        }
        if self.recovery_of.as_ref() == Some(&self.operation_id) {
            return Err(ServctlError::invalid_input(
                "a recovery plan must reference a different operation",
            ));
        }
        if !is_sha256(&self.request_digest) {
            return Err(ServctlError::invalid_input(
                "plan request digest must be lowercase SHA-256",
            ));
        }
        if self.parameters.keys().any(|key| key.trim().is_empty())
            || self.parameters.values().any(|value| value.is_empty())
        {
            return Err(ServctlError::invalid_input(
                "plan parameters must have non-empty keys and values",
            ));
        }
        if self.resource_keys.is_empty()
            || self
                .resource_keys
                .iter()
                .any(|resource| resource.trim().is_empty())
        {
            return Err(ServctlError::invalid_input(
                "plan must declare non-empty resource keys",
            ));
        }
        let resources: BTreeSet<_> = self.resource_keys.iter().map(String::as_str).collect();
        if resources.len() != self.resource_keys.len() {
            return Err(ServctlError::invalid_input(
                "plan resource keys must be unique",
            ));
        }
        if self.preconditions.is_empty()
            || self.preconditions.iter().any(|precondition| {
                precondition.resource_key.trim().is_empty() || !is_sha256(&precondition.digest)
            })
        {
            return Err(ServctlError::invalid_input(
                "plan must declare valid state preconditions",
            ));
        }
        let precondition_resources: BTreeSet<_> = self
            .preconditions
            .iter()
            .map(|precondition| precondition.resource_key.as_str())
            .collect();
        if precondition_resources != resources
            || precondition_resources.len() != self.preconditions.len()
        {
            return Err(ServctlError::invalid_input(
                "plan preconditions must cover each declared resource exactly once",
            ));
        }
        if self.capabilities.is_empty() {
            return Err(ServctlError::invalid_input(
                "plan must declare required capabilities",
            ));
        }
        let capabilities: BTreeSet<_> = self.capabilities.iter().copied().collect();
        if capabilities.len() != self.capabilities.len() {
            return Err(ServctlError::invalid_input(
                "plan capabilities must be unique",
            ));
        }
        if self.changes.iter().any(|change| {
            change.resource_key.trim().is_empty()
                || change.action.trim().is_empty()
                || !is_sha256(&change.before_digest)
                || !is_sha256(&change.after_digest)
                || !resources.contains(change.resource_key.as_str())
        }) {
            return Err(ServctlError::invalid_input(
                "plan contains an invalid or undeclared structured change",
            ));
        }
        if self.risk == RiskClass::Irreversible
            && self.confirmation != ConfirmationPolicy::Destructive
        {
            return Err(ServctlError::invalid_input(
                "irreversible plans require destructive confirmation",
            ));
        }
        if self.risk == RiskClass::ReadOnly && self.confirmation == ConfirmationPolicy::Destructive
        {
            return Err(ServctlError::invalid_input(
                "read-only plans cannot require destructive confirmation",
            ));
        }
        match self.risk {
            RiskClass::ReadOnly if self.required_privileges != PrivilegeLevel::Unprivileged => {
                return Err(ServctlError::invalid_input(
                    "read-only plans cannot require privileged execution",
                ));
            }
            risk if risk != RiskClass::ReadOnly
                && self.required_privileges != PrivilegeLevel::RootOrSudo =>
            {
                return Err(ServctlError::invalid_input(
                    "mutation plans must require root or sudo execution",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    pub fn validate_mutation(&self) -> Result<(), ServctlError> {
        self.validate_shape()?;
        if self.risk == RiskClass::ReadOnly {
            return Err(ServctlError::invalid_input(
                "a mutation plan cannot be read-only",
            ));
        }
        if self.changes.is_empty() {
            return Err(ServctlError::invalid_input(
                "mutation plan must contain at least one change",
            ));
        }
        for change in &self.changes {
            let precondition = self
                .preconditions
                .iter()
                .find(|precondition| precondition.resource_key == change.resource_key)
                .ok_or_else(|| {
                    ServctlError::invalid_input(
                        "structured change has no matching state precondition",
                    )
                })?;
            if precondition.digest != change.before_digest {
                return Err(ServctlError::invalid_input(
                    "structured change before_digest does not match its precondition",
                ));
            }
        }
        Ok(())
    }

    pub fn bind(mut self) -> Result<Self, ServctlError> {
        self.validate_mutation()?;
        self.redact_display_summaries();
        self.plan_digest = self.digest()?;
        Ok(self)
    }

    /// Redact human-readable display text without changing the schema-1 digest.
    /// Summaries are not digest authority; this is an output-safety measure for
    /// plans loaded from durable state as well as newly constructed plans.
    pub fn redact_display_summaries(&mut self) {
        self.summary = redact_sensitive_values(&self.summary);
        for change in &mut self.changes {
            change.summary = redact_sensitive_values(&change.summary);
        }
    }

    pub fn digest(&self) -> Result<String, ServctlError> {
        let mut value = serde_json::to_value(self).map_err(|error| {
            ServctlError::internal(format!("unable to serialize operation plan: {error}"))
        })?;
        if let Some(object) = value.as_object_mut() {
            object.remove("plan_digest");
            object.remove("summary");
            if let Some(changes) = object.get_mut("changes").and_then(Value::as_array_mut) {
                for change in changes {
                    if let Some(change) = change.as_object_mut() {
                        change.remove("summary");
                    }
                }
            }
        }
        digest_json(&value)
    }

    pub fn verify_digest(&self) -> Result<(), ServctlError> {
        if !is_sha256(&self.plan_digest) || self.plan_digest != self.digest()? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "plan digest does not match the normalized plan",
            ));
        }
        Ok(())
    }
}

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}

pub fn canonical_json(value: &Value) -> Result<String, ServctlError> {
    serde_json::to_string(&canonicalize(value))
        .map_err(|error| ServctlError::internal(format!("unable to canonicalize JSON: {error}")))
}

pub fn digest_json(value: &Value) -> Result<String, ServctlError> {
    let canonical = canonical_json(value)?;
    Ok(format!("{:x}", Sha256::digest(canonical.as_bytes())))
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<_> = object.iter().collect();
            entries.sort_by_key(|(left, _)| left.to_string());
            let mut sorted = serde_json::Map::new();
            for (key, value) in entries {
                sorted.insert(key.clone(), canonicalize(value));
            }
            Value::Object(sorted)
        }
        Value::Array(values) => Value::Array(values.iter().map(canonicalize).collect()),
        _ => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_plan() -> OperationPlan {
        OperationPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: "hostname".to_string(),
                action: "set".to_string(),
                before_digest: "b".repeat(64),
                after_digest: "c".repeat(64),
                summary: "set hostname".to_string(),
            }],
            resource_keys: vec!["hostname".to_string()],
            preconditions: vec![StateFingerprint {
                resource_key: "hostname".to_string(),
                digest: "b".repeat(64),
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
    }

    #[test]
    fn canonical_json_sorts_object_keys() {
        let value = serde_json::json!({"b": 1, "a": {"d": 2, "c": 3}});
        assert_eq!(
            canonical_json(&value).unwrap(),
            r#"{"a":{"c":3,"d":2},"b":1}"#
        );
    }

    #[test]
    fn typed_parameters_are_digest_bound_and_empty_maps_stay_compatible() {
        let without_parameters = sample_plan().bind().unwrap();
        let encoded = serde_json::to_value(&without_parameters).unwrap();
        assert!(encoded.get("parameters").is_none());

        let mut with_parameters = sample_plan();
        with_parameters
            .parameters
            .insert("hostname".to_string(), "servctl-test".to_string());
        let bound = with_parameters.bind().unwrap();
        assert_ne!(bound.plan_digest, without_parameters.plan_digest);
        bound.verify_digest().unwrap();
        let encoded = serde_json::to_value(&bound).unwrap();
        assert_eq!(encoded["parameters"]["hostname"], "servctl-test");
    }

    #[test]
    fn recovery_reference_is_digest_bound_and_self_reference_is_rejected() {
        let original = sample_plan().bind().unwrap();
        let mut recovery = original.clone();
        recovery.operation_id = OperationId::new();
        recovery.recovery_of = Some(original.operation_id.clone());
        recovery.plan_digest = String::new();
        let recovery = recovery.bind().unwrap();
        assert_ne!(recovery.plan_digest, original.plan_digest);
        recovery.verify_digest().unwrap();
        let encoded = serde_json::to_value(&recovery).unwrap();
        assert_eq!(encoded["recovery_of"], original.operation_id.as_str());

        let mut invalid = original;
        invalid.recovery_of = Some(invalid.operation_id.clone());
        assert!(invalid.validate_mutation().is_err());
    }

    #[test]
    fn bound_plan_digest_covers_changes_but_not_summaries() {
        let plan = sample_plan().bind().unwrap();
        assert!(is_sha256(&plan.plan_digest));
        plan.verify_digest().unwrap();

        let mut changed_summary = plan.clone();
        changed_summary.summary = "different human text".to_string();
        changed_summary.verify_digest().unwrap();

        let mut changed_state = plan;
        changed_state.changes[0].after_digest = "d".repeat(64);
        assert_eq!(
            changed_state.verify_digest().unwrap_err().code,
            ErrorCode::StalePlan
        );
    }

    #[test]
    fn mutation_plan_requires_changes_and_privileges() {
        let mut plan = sample_plan();
        plan.changes.clear();
        assert!(plan.validate_mutation().is_err());

        let mut plan = sample_plan();
        plan.required_privileges = PrivilegeLevel::Unprivileged;
        assert!(plan.validate_mutation().is_err());
    }

    #[test]
    fn irreversible_plans_require_destructive_confirmation() {
        let mut plan = sample_plan();
        plan.risk = RiskClass::Irreversible;
        assert!(plan.validate_mutation().is_err());
        plan.confirmation = ConfirmationPolicy::Destructive;
        assert!(plan.validate_mutation().is_ok());
    }

    #[test]
    fn plan_rejects_duplicate_or_incomplete_resource_metadata() {
        let mut plan = sample_plan();
        plan.resource_keys.push("hostname".to_string());
        assert!(plan.validate_shape().is_err());

        let mut plan = sample_plan();
        plan.preconditions[0].resource_key = "other".to_string();
        assert!(plan.validate_shape().is_err());

        let mut plan = sample_plan();
        plan.capabilities.push(Capability::SystemHostnameSet);
        assert!(plan.validate_shape().is_err());
    }

    #[test]
    fn plan_rejects_undeclared_changes_and_mismatched_before_digests() {
        let mut plan = sample_plan();
        plan.changes[0].resource_key = "other".to_string();
        assert!(plan.validate_mutation().is_err());

        let mut plan = sample_plan();
        plan.changes[0].before_digest = "d".repeat(64);
        assert!(plan.validate_mutation().is_err());
    }
}
