use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::plan::OperationPlan;
use crate::plan::{ConfirmationPolicy, digest_json};
use crate::{Capability, ErrorCode, ServctlError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityAttribution {
    Attributed(String),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub effective_uid: u32,
    pub invoking: IdentityAttribution,
    pub capabilities: BTreeSet<Capability>,
}

impl Principal {
    pub fn new(
        effective_uid: u32,
        invoking: IdentityAttribution,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Self {
        Self {
            effective_uid,
            invoking,
            capabilities: capabilities.into_iter().collect(),
        }
    }

    pub fn is_root(&self) -> bool {
        self.effective_uid == 0
    }

    pub fn requester(&self) -> Result<String, ServctlError> {
        match &self.invoking {
            IdentityAttribution::Attributed(requester) if !requester.trim().is_empty() => {
                Ok(requester.clone())
            }
            _ => Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "requester identity is unknown",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationToken {
    pub operation_id: crate::OperationId,
    pub plan_digest: String,
    pub requester: String,
    pub policy: ConfirmationPolicy,
    pub binding_digest: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub used: bool,
    pub destructive_confirmed: bool,
}

impl ConfirmationToken {
    pub fn issue(
        plan: &OperationPlan,
        requester: impl Into<String>,
        now_unix: u64,
        ttl_seconds: u64,
    ) -> Result<Self, ServctlError> {
        if plan.confirmation == ConfirmationPolicy::Destructive {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "destructive plans require explicit destructive confirmation",
            ));
        }
        Self::issue_inner(plan, requester, now_unix, ttl_seconds, false)
    }

    pub fn issue_destructive(
        plan: &OperationPlan,
        requester: impl Into<String>,
        now_unix: u64,
        ttl_seconds: u64,
        confirmed: bool,
    ) -> Result<Self, ServctlError> {
        if plan.confirmation != ConfirmationPolicy::Destructive {
            return Err(ServctlError::invalid_input(
                "destructive confirmation requires a destructive plan",
            ));
        }
        if !confirmed {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "explicit destructive confirmation is required",
            ));
        }
        Self::issue_inner(plan, requester, now_unix, ttl_seconds, true)
    }

    fn issue_inner(
        plan: &OperationPlan,
        requester: impl Into<String>,
        now_unix: u64,
        ttl_seconds: u64,
        destructive_confirmed: bool,
    ) -> Result<Self, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let requester = requester.into();
        if requester.trim().is_empty() || requester == "unknown" {
            return Err(ServctlError::invalid_input(
                "confirmation requester must be attributed",
            ));
        }
        if ttl_seconds == 0 {
            return Err(ServctlError::invalid_input(
                "confirmation TTL must be positive",
            ));
        }
        let mut token = Self {
            operation_id: plan.operation_id.clone(),
            plan_digest: plan.plan_digest.clone(),
            requester,
            policy: plan.confirmation,
            binding_digest: String::new(),
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_seconds),
            used: false,
            destructive_confirmed,
        };
        token.binding_digest = token.compute_binding()?;
        Ok(token)
    }

    fn compute_binding(&self) -> Result<String, ServctlError> {
        digest_json(&serde_json::json!({
            "operation_id": self.operation_id.as_str(),
            "plan_digest": self.plan_digest,
            "requester": self.requester,
            "confirmation_policy": self.policy,
        }))
    }

    pub fn verify(
        &mut self,
        plan: &OperationPlan,
        requester: &str,
        now_unix: u64,
    ) -> Result<(), ServctlError> {
        let binding_matches = self.binding_digest == self.compute_binding()?;
        let valid = !self.used
            && self.operation_id == plan.operation_id
            && self.plan_digest == plan.plan_digest
            && self.requester == requester
            && self.policy == plan.confirmation
            && (plan.confirmation != ConfirmationPolicy::Destructive || self.destructive_confirmed)
            && now_unix >= self.issued_at_unix
            && now_unix < self.expires_at_unix
            && binding_matches;
        if !valid || plan.verify_digest().is_err() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "confirmation is invalid, expired, reused, or bound to a different plan/requester",
            ));
        }
        self.used = true;
        Ok(())
    }
}

pub fn authorize_mutation_request(
    principal: &Principal,
    plan: &OperationPlan,
) -> Result<(), ServctlError> {
    plan.validate_mutation().map_err(|error| {
        ServctlError::new(
            ErrorCode::AuthorizationDenied,
            format!("mutation plan is not authorized: {error}"),
        )
    })?;
    if !principal.is_root() {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "mutation requires an existing root session or explicit sudo execution",
        ));
    }
    for capability in &plan.capabilities {
        if !principal.capabilities.contains(capability) {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                format!("capability required: {}", capability.as_str()),
            ));
        }
    }
    Ok(())
}

pub fn authorize_execution(
    principal: &Principal,
    plan: &OperationPlan,
    token: &mut ConfirmationToken,
    now_unix: u64,
) -> Result<(), ServctlError> {
    authorize_mutation_request(principal, plan)?;
    let requester = principal.requester()?;
    token.verify(plan, &requester, now_unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RiskClass;
    use crate::plan::{
        OperationId, PlannedChange, PrivilegeLevel, RecoveryPolicy, StateFingerprint,
        VerificationPolicy,
    };

    fn plan() -> OperationPlan {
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
        .bind()
        .unwrap()
    }

    fn root_principal() -> Principal {
        Principal::new(
            0,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemHostnameSet],
        )
    }

    #[test]
    fn unprivileged_mutation_is_denied() {
        let principal = Principal::new(
            1000,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemHostnameSet],
        );
        let error = authorize_mutation_request(&principal, &plan()).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
    }

    #[test]
    fn exact_root_confirmation_succeeds_once() {
        let plan = plan();
        let principal = root_principal();
        let mut token = ConfirmationToken::issue(&plan, "alice", 100, 50).unwrap();
        authorize_execution(&principal, &plan, &mut token, 149).unwrap();
        assert!(token.used);
        let error = authorize_execution(&principal, &plan, &mut token, 150).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
    }

    #[test]
    fn wrong_requester_and_expiry_are_denied() {
        let plan = plan();
        let mut wrong_user = ConfirmationToken::issue(&plan, "alice", 100, 50).unwrap();
        let other = Principal::new(
            0,
            IdentityAttribution::Attributed("bob".to_string()),
            [Capability::SystemHostnameSet],
        );
        assert!(authorize_execution(&other, &plan, &mut wrong_user, 110).is_err());

        let mut expired = ConfirmationToken::issue(&plan, "alice", 100, 50).unwrap();
        assert!(authorize_execution(&root_principal(), &plan, &mut expired, 150).is_err());
    }

    #[test]
    fn mutation_capability_is_required() {
        let principal = Principal::new(0, IdentityAttribution::Attributed("alice".to_string()), []);
        let error = authorize_mutation_request(&principal, &plan()).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
    }

    #[test]
    fn confirmation_is_not_valid_before_issuance() {
        let plan = plan();
        let mut token = ConfirmationToken::issue(&plan, "alice", 100, 50).unwrap();
        let error = authorize_execution(&root_principal(), &plan, &mut token, 99).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
        assert!(!token.used);
    }

    #[test]
    fn destructive_confirmation_requires_an_explicit_opt_in() {
        let mut destructive = plan();
        destructive.risk = RiskClass::Irreversible;
        destructive.confirmation = ConfirmationPolicy::Destructive;
        destructive = destructive.bind().unwrap();

        assert!(ConfirmationToken::issue(&destructive, "alice", 100, 50).is_err());
        assert!(
            ConfirmationToken::issue_destructive(&destructive, "alice", 100, 50, false).is_err()
        );
        let mut token =
            ConfirmationToken::issue_destructive(&destructive, "alice", 100, 50, true).unwrap();
        authorize_execution(&root_principal(), &destructive, &mut token, 110).unwrap();
        assert!(token.destructive_confirmed);
    }
}
