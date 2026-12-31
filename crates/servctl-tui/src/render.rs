//! Typed rendering parity helpers for servctl-tui (M3-02).
//!
//! These functions render the same schema-1 core types that the CLI serializes
//! to JSON, so the TUI shows identical plans, errors, phases, and outcomes
//! instead of a parallel data model.

use servctl_core::{
    ConfirmationPolicy, ErrorRecord, OperationDetails, OperationPlan, OperationRecord,
    OperationReport, PrivilegeLevel, RecoveryPolicy, ServctlError, VerificationPolicy,
    redact_sensitive_values,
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

/// Render one durable operation and its immutable intent. This is the TUI
/// equivalent of the CLI's human-readable `operations show` output.
pub fn details_lines(details: &OperationDetails) -> Vec<String> {
    let record = &details.record;
    let mut lines = vec![
        format!("operation: {}", record.operation_id.as_str()),
        format!("phase: {}", record.phase.as_str()),
        format!(
            "outcome: {}",
            record
                .outcome
                .map(|outcome| outcome.as_str())
                .unwrap_or("pending")
        ),
        format!("plan_digest: {}", record.plan_digest),
        format!("quarantined: {}", record.quarantined),
    ];
    if let Some(error) = &record.original_error {
        error_record_lines("original_error", error, &mut lines);
    }
    if let Some(error) = &record.recovery_error {
        error_record_lines("recovery_error", error, &mut lines);
    }
    if let Some(plan) = &details.plan {
        lines.extend(plan_lines(plan));
    }
    if record.phase.is_unresolved() {
        let id = record.operation_id.as_str();
        lines.push(format!(
            "guidance: inspect native state read-only, then reconcile {id}; reconciliation never replays native writes"
        ));
        lines.push(format!(
            "guidance: preview and explicitly confirm recovery for {id} if reconciliation still requires it"
        ));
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

/// Format a read operation output as human-readable text lines.
/// Replaces the previous JSON serialization which was unreadable in the TUI.
pub fn format_read_output(output: &servctl_core::ReadOutput) -> Vec<String> {
    use servctl_core::ReadOutput;
    match output {
        ReadOutput::SystemInfo(info) => vec![
            format!("Hostname:     {}", info.hostname),
            format!("OS:          {}", info.os),
            format!("OS ID:       {}", info.os_id),
            format!("OS Version:  {}", info.os_version),
            format!("Kernel:      {}", info.kernel),
            format!("Architecture: {}", info.architecture),
        ],
        ReadOutput::PackagesStatus(status) => vec![
            format!("Total packages:       {}", status.total),
            format!("Installed:            {}", status.installed),
            format!("Not installed:        {}", status.not_installed),
            format!("Config files only:    {}", status.config_files),
            format!("Other states:         {}", status.other),
        ],
        ReadOutput::Services(services) => {
            if services.is_empty() {
                return vec!["no services found".to_string()];
            }
            let mut lines = vec![format!("{} services:", services.len())];
            // Show all services — use / to search/filter in the TUI
            for s in services {
                lines.push(format!(
                    "  {:30} {:8} {:8} {}",
                    s.name, s.active, s.sub, s.description
                ));
            }
            lines
        }
        ReadOutput::Accounts(dir) => {
            let mut lines = vec![format!("Users ({}):", dir.users.len())];
            for u in &dir.users {
                lines.push(format!(
                    "  {:20} uid={} gid={} home={}",
                    u.name, u.uid, u.gid, u.home
                ));
            }
            lines.push(format!("Groups ({}):", dir.groups.len()));
            for g in &dir.groups {
                lines.push(format!(
                    "  {:20} gid={} members={}",
                    g.name,
                    g.gid,
                    g.members.join(",")
                ));
            }
            lines
        }
        ReadOutput::NetworkInterfaces(ifaces) => {
            if ifaces.is_empty() {
                return vec!["no network interfaces found".to_string()];
            }
            let mut lines = Vec::new();
            for iface in ifaces {
                lines.push(format!("{}: {}", iface.name, iface.operstate));
                for addr in &iface.addresses {
                    lines.push(format!(
                        "  {} {}/{}",
                        addr.family, addr.local, addr.prefix_len
                    ));
                }
            }
            lines
        }
        ReadOutput::NetworkRoutes(routes) => {
            if routes.is_empty() {
                return vec!["no routes found".to_string()];
            }
            let mut lines = Vec::new();
            for r in routes {
                let gateway = r.gateway.as_deref().unwrap_or("-");
                let interface = r.interface.as_deref().unwrap_or("-");
                lines.push(format!(
                    "{} via {} dev {}",
                    r.destination, gateway, interface
                ));
            }
            lines
        }
        ReadOutput::NetworkDns(dns) => {
            let mut lines = vec!["Nameservers:".to_string()];
            for ns in &dns.nameservers {
                lines.push(format!("  {}", ns));
            }
            lines
        }
        ReadOutput::StorageBlockDevices(devices) => {
            if devices.is_empty() {
                return vec!["no block devices found".to_string()];
            }
            let mut lines = Vec::new();
            for d in devices {
                let size_gb = d.size_bytes as f64 / 1_000_000_000.0;
                lines.push(format!(
                    "  {:12} {:>8.1} GB  {}  {}",
                    d.name,
                    size_gb,
                    d.filesystem.as_deref().unwrap_or("-"),
                    d.mount_points.join(",")
                ));
            }
            lines
        }
        ReadOutput::StorageMounts(mounts) => {
            if mounts.is_empty() {
                return vec!["no mounts found".to_string()];
            }
            let mut lines = Vec::new();
            for m in mounts {
                lines.push(format!("{} on {} type {}", m.source, m.target, m.fstype));
            }
            lines
        }
        ReadOutput::StorageSwaps(swaps) => {
            if swaps.is_empty() {
                return vec!["no swap areas found".to_string()];
            }
            let mut lines = Vec::new();
            for s in swaps {
                lines.push(format!(
                    "{} type={} size={} used={}",
                    s.path, s.kind, s.size_bytes, s.used_bytes
                ));
            }
            lines
        }
        ReadOutput::PackagesRepositories(repositories) => {
            if repositories.is_empty() {
                return vec!["no APT repositories found".to_string()];
            }
            let mut lines = vec![format!("APT repositories ({}):", repositories.len())];
            for repository in repositories {
                lines.push(format!(
                    "  {} ({})",
                    repository.source_file, repository.location
                ));
                lines.push(format!("    types: {}", repository.types.join(", ")));
                lines.push(format!("    uris: {}", repository.uris.join(", ")));
                lines.push(format!("    suites: {}", repository.suites.join(", ")));
                lines.push(format!(
                    "    components: {}",
                    repository.components.join(", ")
                ));
                lines.push(format!(
                    "    signed-by: {}",
                    repository.signed_by.as_deref().unwrap_or("-")
                ));
            }
            lines
        }
        ReadOutput::NetworkFirewall(tables) => {
            if tables.is_empty() {
                return vec!["no firewall tables found".to_string()];
            }
            let mut lines = vec![format!("Firewall tables ({}):", tables.len())];
            for table in tables {
                lines.push(format!("  {} (family {})", table.name, table.family));
                for chain in &table.chains {
                    lines.push(format!(
                        "    {} hook={} priority={} policy={}",
                        chain.name,
                        chain.hook.as_deref().unwrap_or("-"),
                        chain
                            .priority
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        chain.policy.as_deref().unwrap_or("-")
                    ));
                    for rule in &chain.rules {
                        lines.push(format!(
                            "      rule handle={} {}",
                            rule.handle
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            rule.description
                        ));
                    }
                }
            }
            lines
        }
        ReadOutput::NetworkVirtualDevices(devices) => {
            if devices.is_empty() {
                return vec!["no virtual devices found".to_string()];
            }
            let mut lines = vec![format!("Virtual devices ({}):", devices.len())];
            for device in devices {
                let properties = device
                    .properties
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join(",");
                lines.push(format!(
                    "  {} kind={} mac={} mtu={} state={} properties={}",
                    device.name,
                    device.kind,
                    device.mac,
                    device.mtu,
                    device.operstate,
                    if properties.is_empty() {
                        "-".to_string()
                    } else {
                        properties
                    }
                ));
            }
            lines
        }
        ReadOutput::StorageQuotas(quotas) => {
            if quotas.is_empty() {
                return vec!["no quota records found".to_string()];
            }
            let mut lines = vec![format!("Quota records ({}):", quotas.len())];
            for quota in quotas {
                lines.push(format!(
                    "  {} {} {} flags={}",
                    quota.target, quota.principal_kind, quota.name, quota.flags
                ));
                lines.push(format!(
                    "    blocks used={} soft={} hard={} (1K blocks)",
                    quota.block_used, quota.block_soft, quota.block_hard
                ));
                lines.push(format!(
                    "    inodes used={} soft={} hard={}",
                    quota.inode_used, quota.inode_soft, quota.inode_hard
                ));
            }
            lines
        }
        ReadOutput::StorageSubvolumes(entries) => {
            if entries.is_empty() {
                return vec!["no subvolumes or snapshots found".to_string()];
            }
            let mut lines = vec![format!("Subvolumes and snapshots ({}):", entries.len())];
            for entry in entries {
                lines.push(format!(
                    "  {} {} id={} path={} snapshot={}",
                    entry.target,
                    entry.filesystem,
                    entry.id.as_deref().unwrap_or("-"),
                    entry.path,
                    entry.snapshot
                ));
            }
            lines
        }
    }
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
    fn details_lines_include_intent_and_unresolved_guidance() {
        let plan = sample_plan();
        let record = OperationRecord {
            operation_id: plan.operation_id.clone(),
            plan_digest: plan.plan_digest.clone(),
            phase: servctl_core::OperationState::RecoveryRequired,
            outcome: Some(servctl_core::OperationOutcome::RecoveryRequired),
            original_error: None,
            recovery_error: None,
            quarantined: false,
            recovery_of: None,
        };
        let text = details_lines(&OperationDetails {
            record,
            plan: Some(plan),
        })
        .join("\n");
        assert!(text.contains("plan_digest:"), "missing plan digest: {text}");
        assert!(
            text.contains("system.hostname.set"),
            "missing intent: {text}"
        );
        assert!(
            text.contains("guidance:"),
            "missing recovery guidance: {text}"
        );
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

    #[test]
    fn remaining_read_outputs_have_structured_renderers() {
        fn check(output: servctl_core::ReadOutput, expected: &[&str]) {
            let text = format_read_output(&output).join("\n");
            for value in expected {
                assert!(text.contains(value), "missing {value}: {text}");
            }
            assert!(
                !text.contains("not yet available"),
                "fallback remains: {text}"
            );
        }

        check(
            servctl_core::ReadOutput::PackagesRepositories(vec![servctl_core::RepositoryEntry {
                source_file: "/etc/apt/sources.list.d/example.list".to_string(),
                location: "line 1".to_string(),
                types: vec!["deb".to_string()],
                uris: vec!["https://example.invalid/debian".to_string()],
                suites: vec!["stable".to_string()],
                components: vec!["main".to_string()],
                signed_by: Some("/etc/apt/keyrings/example.gpg".to_string()),
            }]),
            &[
                "APT repositories (1):",
                "example.list",
                "https://example.invalid/debian",
                "signed-by: /etc/apt/keyrings/example.gpg",
            ],
        );
        check(
            servctl_core::ReadOutput::NetworkFirewall(vec![servctl_core::FirewallTable {
                name: "filter".to_string(),
                family: "inet".to_string(),
                chains: vec![servctl_core::FirewallChain {
                    name: "input".to_string(),
                    hook: Some("input".to_string()),
                    priority: Some(0),
                    policy: Some("accept".to_string()),
                    rules: vec![servctl_core::FirewallRule {
                        handle: Some(42),
                        description: "ip dport 443 accept".to_string(),
                    }],
                }],
            }]),
            &[
                "Firewall tables (1):",
                "filter (family inet)",
                "input hook=input priority=0 policy=accept",
                "rule handle=42 ip dport 443 accept",
            ],
        );
        check(
            servctl_core::ReadOutput::NetworkVirtualDevices(vec![servctl_core::VirtualDevice {
                name: "br0".to_string(),
                kind: "bridge".to_string(),
                mac: "02:00:00:00:00:01".to_string(),
                mtu: 1500,
                operstate: "up".to_string(),
                properties: BTreeMap::from([("parent".to_string(), "eth0".to_string())]),
            }]),
            &[
                "Virtual devices (1):",
                "br0 kind=bridge",
                "mtu=1500",
                "properties=parent=eth0",
            ],
        );
        check(
            servctl_core::ReadOutput::StorageQuotas(vec![servctl_core::QuotaEntry {
                target: "/mnt/data".to_string(),
                principal_kind: "user".to_string(),
                name: "alice".to_string(),
                flags: "--".to_string(),
                block_used: 10,
                block_soft: 20,
                block_hard: 30,
                inode_used: 1,
                inode_soft: 2,
                inode_hard: 3,
            }]),
            &[
                "Quota records (1):",
                "/mnt/data user alice",
                "blocks used=10 soft=20 hard=30",
                "inodes used=1 soft=2 hard=3",
            ],
        );
        check(
            servctl_core::ReadOutput::StorageSubvolumes(vec![servctl_core::SubvolumeEntry {
                target: "/mnt/btrfs".to_string(),
                filesystem: "btrfs".to_string(),
                id: Some("256".to_string()),
                path: "@data".to_string(),
                snapshot: true,
            }]),
            &[
                "Subvolumes and snapshots (1):",
                "/mnt/btrfs btrfs id=256",
                "path=@data snapshot=true",
            ],
        );
    }
}
