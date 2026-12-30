//! Typed rendering parity helpers for servctl-tui (M3-02).
//!
//! These functions render the same schema-1 core types that the CLI serializes
//! to JSON, so the TUI shows identical plans, errors, phases, and outcomes
//! instead of a parallel data model.

use servctl_core::{
    ConfirmationPolicy, ErrorRecord, OperationPlan, OperationRecord, OperationReport,
    PrivilegeLevel, RecoveryPolicy, ServctlError, VerificationPolicy, redact_sensitive_values,
};

fn short_digest(digest: &str) -> String {
    if digest.len() > 16 {
        format!("{}…", &digest[..16])
    } else {
        digest.to_string()
    }
}

fn risk_name(risk: servctl_core::RiskClass) -> &'static str {
    match risk {
        servctl_core::RiskClass::ReadOnly => "read_only",
        servctl_core::RiskClass::Reversible => "reversible",
        servctl_core::RiskClass::Recoverable => "recoverable",
        servctl_core::RiskClass::Irreversible => "irreversible",
    }
}

fn privilege_name(privilege: PrivilegeLevel) -> &'static str {
    match privilege {
        PrivilegeLevel::Unprivileged => "unprivileged",
        PrivilegeLevel::RootOrSudo => "root_or_sudo",
    }
}

fn verification_name(verification: VerificationPolicy) -> &'static str {
    match verification {
        VerificationPolicy::NativeReadback => "native_readback",
    }
}

fn recovery_name(recovery: RecoveryPolicy) -> &'static str {
    match recovery {
        RecoveryPolicy::RestorePreviousState => "restore_previous_state",
        RecoveryPolicy::NativeRepair => "native_repair",
        RecoveryPolicy::ManualIntervention => "manual_intervention",
        RecoveryPolicy::NotReversible => "not_reversible",
    }
}

fn confirmation_name(confirmation: ConfirmationPolicy) -> &'static str {
    match confirmation {
        ConfirmationPolicy::Standard => "standard",
        ConfirmationPolicy::Destructive => "destructive",
    }
}

/// Render a typed operation plan exactly as the CLI plan view presents it.
pub fn plan_lines(plan: &OperationPlan) -> Vec<String> {
    let mut lines = vec![
        format!(
            "operation: {} ({})",
            plan.operation_id.as_str(),
            plan.operation_type
        ),
        format!("summary: {}", plan.summary),
        format!("plan_digest: {}", plan.plan_digest),
        format!(
            "risk: {} recovery: {} confirmation: {}",
            risk_name(plan.risk),
            recovery_name(plan.recovery),
            confirmation_name(plan.confirmation)
        ),
        format!(
            "privileges: {} verification: {}",
            privilege_name(plan.required_privileges),
            verification_name(plan.verification)
        ),
    ];
    if let Some(recovery_of) = &plan.recovery_of {
        lines.push(format!("recovery_of: {}", recovery_of.as_str()));
    }
    for (key, value) in &plan.parameters {
        lines.push(format!("parameter {key}: {value}"));
    }
    for change in &plan.changes {
        lines.push(format!(
            "change {} {} {} -> {}",
            change.resource_key,
            change.action,
            short_digest(&change.before_digest),
            short_digest(&change.after_digest)
        ));
        lines.push(format!("  {}", change.summary));
    }
    lines
}

fn error_record_lines(prefix: &str, record: &ErrorRecord, lines: &mut Vec<String>) {
    lines.push(format!(
        "{prefix}: {} (retryable: {}, recovery_required: {})",
        record.code.as_str(),
        record.retryable,
        record.recovery_required
    ));
    lines.push(format!("  {}", redact_sensitive_values(&record.message)));
}

/// Render a stable servctl error exactly as the CLI error envelope presents it.
pub fn error_lines(error: &ServctlError) -> Vec<String> {
    vec![
        format!(
            "error: {} (exit {})",
            error.code.as_str(),
            error.code.exit_code()
        ),
        format!("message: {}", redact_sensitive_values(&error.message)),
        format!(
            "retryable: {} recovery_required: {}",
            error.code.retryable(),
            error.code.recovery_required()
        ),
    ]
}

/// Render a durable operation record: phase (progress) and outcome.
pub fn record_lines(record: &OperationRecord) -> Vec<String> {
    let mut lines = vec![
        format!("operation: {}", record.operation_id.as_str()),
        format!("phase: {}", record.phase.as_str()),
        format!(
            "outcome: {}",
            record
                .outcome
                .map(|outcome| outcome.as_str())
                .unwrap_or("unresolved")
        ),
        format!("quarantined: {}", record.quarantined),
    ];
    if let Some(error) = &record.original_error {
        error_record_lines("original_error", error, &mut lines);
    }
    if let Some(error) = &record.recovery_error {
        error_record_lines("recovery_error", error, &mut lines);
    }
    lines
}

/// Render a mutation execution report with the same operation ID, outcome,
/// and independent original/recovery errors as the CLI report.
pub fn report_lines(report: &OperationReport) -> Vec<String> {
    let mut lines = vec![
        format!("operation: {}", report.operation_id.as_str()),
        format!("outcome: {}", report.outcome.as_str()),
    ];
    if let Some(error) = &report.original_error {
        error_record_lines("original_error", error, &mut lines);
    }
    if let Some(error) = &report.recovery_error {
        error_record_lines("recovery_error", error, &mut lines);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use servctl_core::{ErrorCode, OperationId, PlannedChange, RiskClass, StateFingerprint};
    use std::collections::BTreeMap;

    fn sample_plan() -> OperationPlan {
        OperationPlan {
            schema_version: 1,
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: BTreeMap::from([("hostname".to_string(), "servctl-test".to_string())]),
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: "etc/hostname".to_string(),
                action: "set".to_string(),
                before_digest: "b".repeat(64),
                after_digest: "c".repeat(64),
                summary: "set static hostname to servctl-test".to_string(),
            }],
            resource_keys: vec!["etc/hostname".to_string()],
            preconditions: vec![StateFingerprint {
                resource_key: "etc/hostname".to_string(),
                digest: "b".repeat(64),
            }],
            capabilities: vec![servctl_core::Capability::SystemHostnameSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: "set static and kernel hostname to servctl-test; preserve /etc/hosts"
                .to_string(),
            plan_digest: String::new(),
        }
        .bind()
        .unwrap()
    }

    #[test]
    fn plan_lines_match_cli_plan_fields() {
        let plan = sample_plan();
        let lines = plan_lines(&plan);
        let text = lines.join("\n");
        assert!(text.contains("system.hostname.set"), "missing type: {text}");
        assert!(text.contains("servctl-test"), "missing parameter: {text}");
        assert!(text.contains("risk: reversible"), "missing risk: {text}");
        assert!(
            text.contains("recovery: restore_previous_state"),
            "missing recovery: {text}"
        );
        assert!(
            text.contains("confirmation: standard"),
            "missing confirmation: {text}"
        );
        assert!(
            text.contains("privileges: root_or_sudo"),
            "missing privileges: {text}"
        );
        assert!(
            text.contains("verification: native_readback"),
            "missing verification: {text}"
        );
        assert!(
            text.contains("change etc/hostname set"),
            "missing change: {text}"
        );
        assert!(
            text.contains("set static hostname"),
            "missing change summary: {text}"
        );
    }

    #[test]
    fn error_lines_match_cli_error_envelope() {
        let error = ServctlError::new(ErrorCode::StateCorrupt, "corrupt state JSON");
        let lines = error_lines(&error);
        let text = lines.join("\n");
        assert!(
            text.contains("error: state_corrupt (exit 7)"),
            "missing code: {text}"
        );
        assert!(
            text.contains("message: corrupt state JSON"),
            "missing message: {text}"
        );
        assert!(
            text.contains("recovery_required: true"),
            "missing flags: {text}"
        );
    }

    #[test]
    fn record_lines_render_phase_outcome_and_errors() {
        let record = OperationRecord {
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            plan_digest: "d".repeat(64),
            phase: servctl_core::OperationState::RecoveryRequired,
            outcome: Some(servctl_core::OperationOutcome::RecoveryRequired),
            original_error: Some(ErrorRecord {
                code: ErrorCode::ExecutionFailed,
                message: "native apply failed".to_string(),
                retryable: true,
                recovery_required: false,
            }),
            recovery_error: None,
            quarantined: true,
            recovery_of: None,
        };
        let text = record_lines(&record).join("\n");
        assert!(
            text.contains("phase: recovery_required"),
            "missing phase: {text}"
        );
        assert!(
            text.contains("outcome: recovery_required"),
            "missing outcome: {text}"
        );
        assert!(
            text.contains("quarantined: true"),
            "missing quarantine: {text}"
        );
        assert!(
            text.contains("original_error: execution_failed"),
            "missing error: {text}"
        );
        assert!(
            text.contains("native apply failed"),
            "missing error message: {text}"
        );
    }

    #[test]
    fn unresolved_record_renders_unresolved_outcome() {
        let record = OperationRecord {
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            plan_digest: "d".repeat(64),
            phase: servctl_core::OperationState::Applying,
            outcome: None,
            original_error: None,
            recovery_error: None,
            quarantined: false,
            recovery_of: None,
        };
        let text = record_lines(&record).join("\n");
        assert!(
            text.contains("outcome: unresolved"),
            "missing unresolved: {text}"
        );
        assert!(text.contains("phase: applying"), "missing phase: {text}");
    }

    #[test]
    fn report_lines_render_outcome_and_independent_errors() {
        let report = OperationReport {
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            outcome: servctl_core::OperationOutcome::RolledBack,
            original_error: Some(ErrorRecord {
                code: ErrorCode::ExecutionFailed,
                message: "native apply failed".to_string(),
                retryable: true,
                recovery_required: false,
            }),
            recovery_error: None,
        };
        let text = report_lines(&report).join("\n");
        assert!(
            text.contains("outcome: rolled_back"),
            "missing outcome: {text}"
        );
        assert!(
            text.contains("original_error: execution_failed"),
            "missing error: {text}"
        );
        assert!(
            !text.contains("recovery_error"),
            "unexpected recovery error: {text}"
        );
    }
}
