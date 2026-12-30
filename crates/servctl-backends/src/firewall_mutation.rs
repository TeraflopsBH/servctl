//! Persistent nftables firewall rule mutation (M4-N6 increment 3, ADR-0019).
//!
//! File-centric recovery model: the previous state of the nftables
//! configuration file is snapshotted as digest-verified recovery material
//! before the first native write. All firewall changes use destructive
//! confirmation because they can sever network connectivity.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::native_file::{self, digest, recovery_resource};
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ConfirmationPolicy, ErrorCode, ExecutionContext,
    MutationBackend, OperationId, OperationPlan, PlannedChange, PrivilegeLevel, ReadContext,
    RecoveryMaterial, RecoveryOutcome, RecoveryPolicy, RiskClass, ServctlError, StateFingerprint,
    Verification, VerificationPolicy, VerificationStatus,
};

pub const FIREWALL_RULE_ADD_OPERATION: &str = "network.firewall.rule.add";
pub const FIREWALL_RULE_REMOVE_OPERATION: &str = "network.firewall.rule.remove";

const NFTABLES_CONF: &str = "etc/nftables.conf";
const MAX_NFTABLES_FILE_BYTES: u64 = 256 * 1024;

/// Parameters for adding a firewall rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleAddParams {
    /// The nftables rule specification (e.g. "ip dport 443 accept").
    pub rule: String,
    /// Table name (e.g. "inet filter").
    pub table: String,
    /// Chain name within the table.
    pub chain: String,
}

/// Parameters for removing a firewall rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleRemoveParams {
    /// The nftables rule specification to remove.
    pub rule: String,
    /// Table name.
    pub table: String,
    /// Chain name.
    pub chain: String,
}

/// Backend for persistent nftables configuration file mutations.
pub struct FirewallMutationBackend {
    root: PathBuf,
    recovery_root: PathBuf,
    require_root: bool,
}

impl Default for FirewallMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallMutationBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
            recovery_root: PathBuf::from("/var/lib/servctl/operations"),
            require_root: true,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "nftables-native-mutation",
            version: "0.1.0",
            description: "Persistent nftables firewall rule changes with exact-file recovery",
            operations: vec![FIREWALL_RULE_ADD_OPERATION, FIREWALL_RULE_REMOVE_OPERATION],
            resource_ownership: vec!["etc/nftables.conf"],
            native_prerequisites: vec!["/etc/nftables.conf", "/usr/sbin/nft"],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "restore-exact-previous-file",
            interrupt_policy: "bounded-file-writes; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_root(root: PathBuf) -> Self {
        Self {
            recovery_root: root.join("var/lib/servctl/operations"),
            root,
            require_root: false,
        }
    }

    fn native_path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn read_path(&self, path: &Path) -> Result<Vec<u8>, ServctlError> {
        native_file::read_native_file(path, self.require_root, MAX_NFTABLES_FILE_BYTES)
    }

    fn read_config(&self) -> Result<Vec<u8>, ServctlError> {
        let path = self.native_path(NFTABLES_CONF);
        if !path.exists() {
            // Default empty nftables config.
            return Ok(b"#!/usr/sbin/nft -f\n\n".to_vec());
        }
        self.read_path(&path)
    }

    fn write_config(&self, expected: &[u8], replacement: &[u8]) -> Result<(), ServctlError> {
        let path = self.native_path(NFTABLES_CONF);
        if path.exists() {
            native_file::write_native_file(
                &path,
                expected,
                replacement,
                self.require_root,
                MAX_NFTABLES_FILE_BYTES,
            )
        } else {
            // File doesn't exist yet — write directly.
            std::fs::write(&path, replacement).map_err(|e| {
                ServctlError::execution(format!("unable to write {}: {}", path.display(), e))
            })?;
            if let Some(dir) = path.parent() {
                native_file::fsync_directory(dir)?;
            }
            Ok(())
        }
    }

    fn read_recovery_bytes(
        &self,
        plan: &OperationPlan,
        index: usize,
        resource: &str,
    ) -> Result<Vec<u8>, ServctlError> {
        let expected = plan
            .preconditions
            .iter()
            .find(|p| p.resource_key == resource)
            .map(|p| p.digest.clone())
            .ok_or_else(|| ServctlError::invalid_input("recovery resource is missing"))?;
        let path = self
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material")
            .join(format!("{index:04}.bin"));
        let bytes = std::fs::read(&path).map_err(|e| {
            ServctlError::execution(format!("unable to read recovery material: {e}"))
        })?;
        if digest(&bytes) != expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }

    fn validate_plan(
        &self,
        plan: &OperationPlan,
    ) -> Result<(String, String, String, String), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let table = plan
            .parameters
            .get("table")
            .cloned()
            .ok_or_else(|| ServctlError::invalid_input("plan is missing 'table' parameter"))?;
        let chain = plan
            .parameters
            .get("chain")
            .cloned()
            .ok_or_else(|| ServctlError::invalid_input("plan is missing 'chain' parameter"))?;
        let rule = plan
            .parameters
            .get("rule")
            .cloned()
            .ok_or_else(|| ServctlError::invalid_input("plan is missing 'rule' parameter"))?;
        if table.is_empty() || chain.is_empty() || rule.is_empty() {
            return Err(ServctlError::invalid_input(
                "table, chain, and rule must be non-empty",
            ));
        }
        Ok((plan.operation_type.clone(), table, chain, rule))
    }

    /// Add a rule line to the nftables config within the specified chain.
    fn add_rule_to_config(
        config: &[u8],
        _table: &str,
        chain: &str,
        rule: &str,
    ) -> Result<Vec<u8>, ServctlError> {
        let text = String::from_utf8(config.to_vec())
            .map_err(|_| ServctlError::invalid_input("nftables config is not valid UTF-8"))?;
        let rule_line = format!("    {rule}\n");

        // Find the chain block and insert the rule after the chain opening.
        let chain_header = format!("chain {chain} {{");
        if let Some(pos) = text.find(&chain_header) {
            let insert_pos = pos + chain_header.len();
            let mut result = String::new();
            result.push_str(&text[..insert_pos]);
            result.push('\n');
            result.push_str(&rule_line);
            result.push_str(&text[insert_pos..]);
            Ok(result.into_bytes())
        } else {
            Err(ServctlError::invalid_input(format!(
                "chain '{chain}' not found in nftables config; refusing to create chains automatically"
            )))
        }
    }

    /// Remove a rule line from the nftables config.
    fn remove_rule_from_config(
        config: &[u8],
        _table: &str,
        _chain: &str,
        rule: &str,
    ) -> Result<Vec<u8>, ServctlError> {
        let text = String::from_utf8(config.to_vec())
            .map_err(|_| ServctlError::invalid_input("nftables config is not valid UTF-8"))?;
        let rule_line = format!("    {rule}\n");
        if !text.contains(&rule_line) {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!("rule '{rule}' not found in nftables config"),
            ));
        }
        let result = text.replace(&rule_line, "");
        Ok(result.into_bytes())
    }

    pub fn plan_add(&self, params: FirewallRuleAddParams) -> Result<OperationPlan, ServctlError> {
        let current = self.read_config()?;
        let new_config =
            Self::add_rule_to_config(&current, &params.table, &params.chain, &params.rule)?;

        let before_digest = digest(&current);
        let after_digest = digest(&new_config);
        if before_digest == after_digest {
            return Err(ServctlError::invalid_input(
                "rule already exists; no change needed",
            ));
        }

        let mut parameters = BTreeMap::new();
        parameters.insert("table".to_string(), params.table.clone());
        parameters.insert("chain".to_string(), params.chain.clone());
        parameters.insert("rule".to_string(), params.rule.clone());
        let request_digest = servctl_core::digest_json(&serde_json::json!({
            "operation_type": FIREWALL_RULE_ADD_OPERATION,
            "parameters": parameters,
        }))?;

        let summary = format!(
            "add firewall rule '{rule}' to {table}/{chain}; previous config journaled for exact-file recovery",
            rule = params.rule,
            table = params.table,
            chain = params.chain
        );

        OperationPlan {
            schema_version: servctl_core::PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: FIREWALL_RULE_ADD_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: NFTABLES_CONF.to_string(),
                action: "add_rule".to_string(),
                before_digest: before_digest.clone(),
                after_digest: after_digest.clone(),
                summary: summary.clone(),
            }],
            resource_keys: vec![NFTABLES_CONF.to_string()],
            preconditions: vec![StateFingerprint {
                resource_key: NFTABLES_CONF.to_string(),
                digest: before_digest,
            }],
            capabilities: vec![Capability::NetworkSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Destructive,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }

    pub fn plan_remove(
        &self,
        params: FirewallRuleRemoveParams,
    ) -> Result<OperationPlan, ServctlError> {
        let current = self.read_config()?;
        let new_config =
            Self::remove_rule_from_config(&current, &params.table, &params.chain, &params.rule)?;

        let before_digest = digest(&current);
        let after_digest = digest(&new_config);

        let mut parameters = BTreeMap::new();
        parameters.insert("table".to_string(), params.table.clone());
        parameters.insert("chain".to_string(), params.chain.clone());
        parameters.insert("rule".to_string(), params.rule.clone());
        let request_digest = servctl_core::digest_json(&serde_json::json!({
            "operation_type": FIREWALL_RULE_REMOVE_OPERATION,
            "parameters": parameters,
        }))?;

        let summary = format!(
            "remove firewall rule '{rule}' from {table}/{chain}; previous config journaled for exact-file recovery",
            rule = params.rule,
            table = params.table,
            chain = params.chain
        );

        OperationPlan {
            schema_version: servctl_core::PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: FIREWALL_RULE_REMOVE_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: NFTABLES_CONF.to_string(),
                action: "remove_rule".to_string(),
                before_digest: before_digest.clone(),
                after_digest: after_digest.clone(),
                summary: summary.clone(),
            }],
            resource_keys: vec![NFTABLES_CONF.to_string()],
            preconditions: vec![StateFingerprint {
                resource_key: NFTABLES_CONF.to_string(),
                digest: before_digest,
            }],
            capabilities: vec![Capability::NetworkSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Destructive,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }
}

impl MutationBackend for FirewallMutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        self.validate_plan(plan)?;
        let config = self.read_config()?;
        Ok(vec![StateFingerprint {
            resource_key: NFTABLES_CONF.to_string(),
            digest: digest(&config),
        }])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        self.validate_plan(plan)?;
        let config = self.read_config()?;
        let path = self.native_path(NFTABLES_CONF);
        let resources = vec![recovery_resource(NFTABLES_CONF, &path, &config)];
        RecoveryMaterial::new(plan.operation_id.clone(), resources)
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let (operation, table, chain, rule) = self.validate_plan(plan)?;

        // Authorize.
        if context.plan_digest() != plan.plan_digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "execution context is bound to a different plan",
            ));
        }
        context.require(Capability::NetworkSet)?;
        if !context.principal().is_root() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "firewall mutation requires root or sudo",
            ));
        }

        // Verify preconditions.
        let current = self.read_config()?;
        if digest(&current) != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "nftables config changed since plan time",
            ));
        }

        let new_config = if operation == FIREWALL_RULE_ADD_OPERATION {
            Self::add_rule_to_config(&current, &table, &chain, &rule)?
        } else {
            Self::remove_rule_from_config(&current, &table, &chain, &rule)?
        };

        if digest(&new_config) == digest(&current) {
            return Ok(ApplyOutcome::NoChange);
        }

        self.write_config(&current, &new_config)?;
        Ok(ApplyOutcome::Changed)
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        self.validate_plan(plan)?;
        let config = self.read_config()?;
        let current_digest = digest(&config);
        let status = if current_digest == plan.changes[0].after_digest {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints: vec![StateFingerprint {
                resource_key: NFTABLES_CONF.to_string(),
                digest: current_digest,
            }],
        })
    }

    fn recover(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        self.validate_plan(plan)?;

        // Authorize recovery.
        if context.plan_digest() != plan.plan_digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "execution context is bound to a different plan",
            ));
        }
        context.require(Capability::NetworkSet)?;
        if !context.principal().is_root() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "firewall recovery requires root or sudo",
            ));
        }

        let current = self.read_config()?;
        // Verify the config matches the after_digest (i.e., the mutation was applied).
        if digest(&current) != plan.changes[0].after_digest {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                "refusing recovery: config was modified after the firewall change",
            ));
        }

        let previous_bytes = self.read_recovery_bytes(plan, 0, NFTABLES_CONF)?;
        self.write_config(&current, &previous_bytes)?;
        Ok(RecoveryOutcome::Restored(vec![StateFingerprint {
            resource_key: NFTABLES_CONF.to_string(),
            digest: digest(&previous_bytes),
        }]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use servctl_core::OperationId;

    fn temp_backend() -> (PathBuf, FirewallMutationBackend) {
        let root = std::env::temp_dir().join(format!(
            "servctl-firewall-test-{}",
            OperationId::new().as_str()
        ));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let backend = FirewallMutationBackend::with_root(root.clone());
        (root, backend)
    }

    const SAMPLE_CONFIG: &str = "#!/usr/sbin/nft -f\n\ntable inet filter {\n    chain input {\n        type filter hook input priority 0; policy drop;\n    }\n}\n";

    #[test]
    fn plan_add_rule_succeeds() {
        let (_root, backend) = temp_backend();
        std::fs::write(backend.native_path(NFTABLES_CONF), SAMPLE_CONFIG).unwrap();
        let plan = backend
            .plan_add(FirewallRuleAddParams {
                table: "inet filter".to_string(),
                chain: "input".to_string(),
                rule: "ip dport 443 accept".to_string(),
            })
            .unwrap();
        assert_eq!(plan.operation_type, FIREWALL_RULE_ADD_OPERATION);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.risk, RiskClass::Recoverable);
    }

    #[test]
    fn plan_add_rule_refuses_missing_chain() {
        let (_root, backend) = temp_backend();
        std::fs::write(backend.native_path(NFTABLES_CONF), SAMPLE_CONFIG).unwrap();
        let result = backend.plan_add(FirewallRuleAddParams {
            table: "inet filter".to_string(),
            chain: "nonexistent".to_string(),
            rule: "ip dport 443 accept".to_string(),
        });
        assert!(result.is_err());
    }

    #[test]
    fn plan_remove_rule_succeeds() {
        let (_root, backend) = temp_backend();
        let config_with_rule = SAMPLE_CONFIG.replace(
            "        type filter hook input priority 0; policy drop;\n",
            "        type filter hook input priority 0; policy drop;\n        ip dport 443 accept\n",
        );
        std::fs::write(backend.native_path(NFTABLES_CONF), &config_with_rule).unwrap();
        let plan = backend
            .plan_remove(FirewallRuleRemoveParams {
                table: "inet filter".to_string(),
                chain: "input".to_string(),
                rule: "ip dport 443 accept".to_string(),
            })
            .unwrap();
        assert_eq!(plan.operation_type, FIREWALL_RULE_REMOVE_OPERATION);
    }

    #[test]
    fn plan_remove_rule_refuses_missing_rule() {
        let (_root, backend) = temp_backend();
        std::fs::write(backend.native_path(NFTABLES_CONF), SAMPLE_CONFIG).unwrap();
        let result = backend.plan_remove(FirewallRuleRemoveParams {
            table: "inet filter".to_string(),
            chain: "input".to_string(),
            rule: "ip dport 443 accept".to_string(),
        });
        assert!(result.is_err());
    }

    #[test]
    fn add_rule_to_config_inserts_correctly() {
        let result = FirewallMutationBackend::add_rule_to_config(
            SAMPLE_CONFIG.as_bytes(),
            "inet filter",
            "input",
            "ip dport 443 accept",
        )
        .unwrap();
        let text = String::from_utf8(result).unwrap();
        assert!(text.contains("ip dport 443 accept"));
    }

    #[test]
    fn remove_rule_from_config_removes_correctly() {
        let config_with_rule = SAMPLE_CONFIG.replace(
            "        type filter hook input priority 0; policy drop;\n",
            "        type filter hook input priority 0; policy drop;\n        ip dport 443 accept\n",
        );
        let result = FirewallMutationBackend::remove_rule_from_config(
            config_with_rule.as_bytes(),
            "inet filter",
            "input",
            "ip dport 443 accept",
        )
        .unwrap();
        let text = String::from_utf8(result).unwrap();
        assert!(!text.contains("ip dport 443 accept"));
    }
}
