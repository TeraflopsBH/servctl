//! Persistent networkd `.netdev` file mutation for bridges, VLANs, and
//! bonds (M4-N6 increment 2, ADR-0019).
//!
//! File-centric recovery model following the hostname backend pattern:
//! the previous state of the `.netdev` file is snapshotted as
//! digest-verified recovery material before the first native write.
//! Creation recovery is inverse-delete; deletion recovery restores the
//! exact previous bytes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::native_file::{self, digest, recovery_resource};
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ConfirmationPolicy, ErrorCode, ExecutionContext,
    MutationBackend, OperationId, OperationPlan, PlannedChange, PrivilegeLevel, ReadContext,
    RecoveryMaterial, RecoveryOutcome, RecoveryPolicy, RiskClass, ServctlError, StateFingerprint,
    Verification, VerificationPolicy, VerificationStatus,
};

pub const BRIDGE_CREATE_OPERATION: &str = "network.bridge.create";
pub const BRIDGE_DELETE_OPERATION: &str = "network.bridge.delete";
pub const VLAN_CREATE_OPERATION: &str = "network.vlan.create";
pub const VLAN_DELETE_OPERATION: &str = "network.vlan.delete";
pub const BOND_CREATE_OPERATION: &str = "network.bond.create";
pub const BOND_DELETE_OPERATION: &str = "network.bond.delete";

const NETDEV_DIR: &str = "etc/systemd/network";
const MAX_NETDEV_FILE_BYTES: u64 = 64 * 1024;
const ABSENT_BYTES: &[u8] = b"state=absent\n";

/// Parameters for creating a virtual device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDeviceCreateParams {
    pub kind: String,
    pub name: String,
    /// Kind-specific properties (e.g. VLAN id, parent interface).
    pub properties: BTreeMap<String, String>,
}

/// Parameters for deleting a virtual device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDeviceDeleteParams {
    pub kind: String,
    pub name: String,
}

/// Backend for persistent networkd `.netdev` file mutations.
pub struct VirtualDeviceMutationBackend {
    root: PathBuf,
    recovery_root: PathBuf,
    require_root: bool,
}

impl Default for VirtualDeviceMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualDeviceMutationBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
            recovery_root: PathBuf::from("/var/lib/servctl/operations"),
            require_root: true,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "networkd-netdev-mutation",
            version: "0.1.0",
            description: "Persistent networkd .netdev file changes for bridges, VLANs, and bonds",
            operations: vec![
                BRIDGE_CREATE_OPERATION,
                BRIDGE_DELETE_OPERATION,
                VLAN_CREATE_OPERATION,
                VLAN_DELETE_OPERATION,
                BOND_CREATE_OPERATION,
                BOND_DELETE_OPERATION,
            ],
            resource_ownership: vec![NETDEV_DIR],
            native_prerequisites: vec!["/etc/systemd/network"],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "restore-exact-previous-file-or-inverse-delete",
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
        native_file::read_native_file(path, self.require_root, MAX_NETDEV_FILE_BYTES)
    }

    fn validate_kind(kind: &str) -> Result<(), ServctlError> {
        if !matches!(kind, "bridge" | "vlan" | "bond") {
            return Err(ServctlError::invalid_input(format!(
                "unsupported virtual device kind: {kind}; expected bridge, vlan, or bond"
            )));
        }
        Ok(())
    }

    fn validate_name(name: &str) -> Result<(), ServctlError> {
        if name.is_empty()
            || name.len() > 15
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
            || name.starts_with('.')
            || name.ends_with('.')
        {
            return Err(ServctlError::invalid_input(format!(
                "invalid virtual device name: {name}; expected 1-15 alphanumeric, '-', '_', '.' characters"
            )));
        }
        Ok(())
    }

    fn file_name_for(kind: &str, name: &str) -> String {
        format!("10-servctl-{kind}-{name}.netdev")
    }

    fn resource_key_for(file_name: &str) -> String {
        format!("{NETDEV_DIR}/{file_name}")
    }

    /// Generate canonical `.netdev` file content for a virtual device.
    fn generate_netdev_content(
        kind: &str,
        name: &str,
        properties: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, ServctlError> {
        let mut content = String::new();
        content.push_str("[NetDev]\n");
        content.push_str(&format!("Name={name}\n"));
        content.push_str(&format!("Kind={kind}\n"));
        match kind {
            "bridge" => {
                content.push_str("[Bridge]\n");
                if let Some(stp) = properties.get("stp") {
                    content.push_str(&format!("STP={stp}\n"));
                }
                if let Some(vlan) = properties.get("vlan_filtering") {
                    content.push_str(&format!("VLANFiltering={vlan}\n"));
                }
            }
            "vlan" => {
                let id = properties.get("id").ok_or_else(|| {
                    ServctlError::invalid_input("VLAN creation requires an 'id' property")
                })?;
                let parent = properties.get("parent").ok_or_else(|| {
                    ServctlError::invalid_input("VLAN creation requires a 'parent' property")
                })?;
                content.push_str("[VLAN]\n");
                content.push_str(&format!("Id={id}\n"));
                content.push_str(&format!("Parent={parent}\n"));
            }
            "bond" => {
                content.push_str("[Bond]\n");
                if let Some(mode) = properties.get("mode") {
                    content.push_str(&format!("Mode={mode}\n"));
                }
                if let Some(slaves) = properties.get("slaves") {
                    content.push_str(&format!("Slaves={slaves}\n"));
                }
            }
            _ => unreachable!(),
        }
        Ok(content.into_bytes())
    }

    fn operation_for(kind: &str, create: bool) -> &'static str {
        match (kind, create) {
            ("bridge", true) => BRIDGE_CREATE_OPERATION,
            ("bridge", false) => BRIDGE_DELETE_OPERATION,
            ("vlan", true) => VLAN_CREATE_OPERATION,
            ("vlan", false) => VLAN_DELETE_OPERATION,
            ("bond", true) => BOND_CREATE_OPERATION,
            ("bond", false) => BOND_DELETE_OPERATION,
            _ => unreachable!(),
        }
    }

    fn is_create_operation(operation: &str) -> bool {
        operation.ends_with(".create")
    }

    fn kind_from_operation(operation: &str) -> Result<&'static str, ServctlError> {
        if operation.starts_with("network.bridge.") {
            Ok("bridge")
        } else if operation.starts_with("network.vlan.") {
            Ok("vlan")
        } else if operation.starts_with("network.bond.") {
            Ok("bond")
        } else {
            Err(ServctlError::invalid_input(format!(
                "unsupported virtual device operation: {operation}"
            )))
        }
    }

    fn read_file_state(&self, file_name: &str) -> Result<Option<Vec<u8>>, ServctlError> {
        let path = self.native_path(&format!("{NETDEV_DIR}/{file_name}"));
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(self.read_path(&path)?))
    }

    fn write_file(
        &self,
        file_name: &str,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<(), ServctlError> {
        let relative = format!("{NETDEV_DIR}/{file_name}");
        let path = self.native_path(&relative);
        if path.exists() {
            native_file::write_native_file(
                &path,
                expected,
                replacement,
                self.require_root,
                MAX_NETDEV_FILE_BYTES,
            )
        } else {
            // File doesn't exist yet (create operation) — write directly.
            if expected != ABSENT_BYTES {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "file does not exist but expected state was not absent",
                ));
            }
            std::fs::write(&path, replacement).map_err(|e| {
                ServctlError::execution(format!("unable to write {}: {}", path.display(), e))
            })?;
            if let Some(dir) = path.parent() {
                native_file::fsync_directory(dir)?;
            }
            Ok(())
        }
    }

    fn delete_file(&self, file_name: &str) -> Result<(), ServctlError> {
        let path = self.native_path(&format!("{NETDEV_DIR}/{file_name}"));
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| {
                ServctlError::execution(format!("unable to delete {}: {}", path.display(), e))
            })?;
        }
        Ok(())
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

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(String, String, bool), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let kind = Self::kind_from_operation(&plan.operation_type)?;
        let is_create = Self::is_create_operation(&plan.operation_type);
        let name = plan
            .parameters
            .get("name")
            .cloned()
            .ok_or_else(|| ServctlError::invalid_input("plan is missing 'name' parameter"))?;
        Self::validate_name(&name)?;
        Ok((kind.to_string(), name, is_create))
    }

    pub fn plan_create(
        &self,
        params: VirtualDeviceCreateParams,
    ) -> Result<OperationPlan, ServctlError> {
        Self::validate_kind(&params.kind)?;
        Self::validate_name(&params.name)?;
        let operation = Self::operation_for(&params.kind, true);
        let file_name = Self::file_name_for(&params.kind, &params.name);
        let resource_key = Self::resource_key_for(&file_name);
        let path = self.native_path(&format!("{NETDEV_DIR}/{file_name}"));

        // The target file must not exist (creation over existing is refused).
        if path.exists() {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "virtual device file {file_name} already exists; creation over an existing file is refused"
                ),
            ));
        }

        let content =
            Self::generate_netdev_content(&params.kind, &params.name, &params.properties)?;
        let absent_digest = digest(ABSENT_BYTES);
        let after_digest = digest(&content);

        let mut parameters = BTreeMap::new();
        parameters.insert("name".to_string(), params.name.clone());
        parameters.insert(
            "properties".to_string(),
            serde_json::to_string(&params.properties).unwrap_or_default(),
        );
        let request_digest = servctl_core::digest_json(&serde_json::json!({
            "operation_type": operation,
            "parameters": parameters,
        }))?;

        let summary = format!(
            "create {} {}; previous state (absent) journaled for inverse-delete recovery",
            params.kind, params.name
        );

        OperationPlan {
            schema_version: servctl_core::PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: operation.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource_key.clone(),
                action: "create".to_string(),
                before_digest: absent_digest.clone(),
                after_digest: after_digest.clone(),
                summary: summary.clone(),
            }],
            resource_keys: vec![resource_key.clone()],
            preconditions: vec![StateFingerprint {
                resource_key,
                digest: absent_digest,
            }],
            capabilities: vec![Capability::NetworkSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }

    pub fn plan_delete(
        &self,
        params: VirtualDeviceDeleteParams,
    ) -> Result<OperationPlan, ServctlError> {
        Self::validate_kind(&params.kind)?;
        Self::validate_name(&params.name)?;
        let operation = Self::operation_for(&params.kind, false);
        let file_name = Self::file_name_for(&params.kind, &params.name);
        let resource_key = Self::resource_key_for(&file_name);
        let path = self.native_path(&format!("{NETDEV_DIR}/{file_name}"));

        // The target file must exist (deletion of absent is refused).
        if !path.exists() {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "virtual device file {file_name} does not exist; deletion requires a present file"
                ),
            ));
        }

        let current_bytes = self.read_path(&path)?;
        let before_digest = digest(&current_bytes);
        let absent_digest = digest(ABSENT_BYTES);

        let mut parameters = BTreeMap::new();
        parameters.insert("name".to_string(), params.name.clone());
        let request_digest = servctl_core::digest_json(&serde_json::json!({
            "operation_type": operation,
            "parameters": parameters,
        }))?;

        let summary = format!(
            "delete {} {}; previous state (present) journaled for exact-file recovery",
            params.kind, params.name
        );

        OperationPlan {
            schema_version: servctl_core::PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: operation.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource_key.clone(),
                action: "delete".to_string(),
                before_digest: before_digest.clone(),
                after_digest: absent_digest.clone(),
                summary: summary.clone(),
            }],
            resource_keys: vec![resource_key.clone()],
            preconditions: vec![StateFingerprint {
                resource_key,
                digest: before_digest,
            }],
            capabilities: vec![Capability::NetworkSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }
}

impl MutationBackend for VirtualDeviceMutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        let (_, name, is_create) = self.validate_plan(plan)?;
        let kind = Self::kind_from_operation(&plan.operation_type)?;
        let file_name = Self::file_name_for(kind, &name);
        let resource_key = Self::resource_key_for(&file_name);
        let state = self.read_file_state(&file_name)?;
        let digest_value = match state {
            Some(bytes) => digest(&bytes),
            None => digest(ABSENT_BYTES),
        };
        let _ = is_create; // both create and delete inspect the current state
        Ok(vec![StateFingerprint {
            resource_key,
            digest: digest_value,
        }])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        let (kind, name, is_create) = self.validate_plan(plan)?;
        let file_name = Self::file_name_for(&kind, &name);
        let resource_key = Self::resource_key_for(&file_name);
        let path = self.native_path(&format!("{NETDEV_DIR}/{file_name}"));

        if is_create {
            // For create: previous state is absent. Record an empty resource
            // with the absent digest.
            let resources = vec![recovery_resource(&resource_key, &path, ABSENT_BYTES)];
            RecoveryMaterial::new(plan.operation_id.clone(), resources)
        } else {
            // For delete: snapshot the current file bytes.
            if !path.exists() {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "virtual device file is already absent",
                ));
            }
            let bytes = self.read_path(&path)?;
            let resources = vec![recovery_resource(&resource_key, &path, &bytes)];
            RecoveryMaterial::new(plan.operation_id.clone(), resources)
        }
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let (kind, name, is_create) = self.validate_plan(plan)?;
        // Authorize: check plan digest binding and root privilege.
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
                "virtual device mutation requires root or sudo",
            ));
        }

        let file_name = Self::file_name_for(&kind, &name);

        // Verify preconditions.
        let current_state = self.read_file_state(&file_name)?;
        let current_digest = match &current_state {
            Some(bytes) => digest(bytes),
            None => digest(ABSENT_BYTES),
        };
        let precondition_digest = &plan.preconditions[0].digest;
        if current_digest != *precondition_digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current file state does not match plan preconditions",
            ));
        }

        if is_create {
            // Create: file must be absent, write new content.
            if current_state.is_some() {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "file already exists; refusing to overwrite",
                ));
            }
            let properties: BTreeMap<String, String> = plan
                .parameters
                .get("properties")
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            let content = Self::generate_netdev_content(&kind, &name, &properties)?;
            self.write_file(&file_name, ABSENT_BYTES, &content)?;
            Ok(ApplyOutcome::Changed)
        } else {
            // Delete: file must exist and match precondition, then delete.
            if current_state.is_none() {
                return Ok(ApplyOutcome::NoChange);
            }
            self.delete_file(&file_name)?;
            Ok(ApplyOutcome::Changed)
        }
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let (kind, name, is_create) = self.validate_plan(plan)?;
        let file_name = Self::file_name_for(&kind, &name);
        let resource_key = Self::resource_key_for(&file_name);
        let state = self.read_file_state(&file_name)?;

        let status = if is_create {
            // Create verified: file exists and matches after_digest.
            match &state {
                Some(bytes) => {
                    if digest(bytes) == plan.changes[0].after_digest {
                        VerificationStatus::Matches
                    } else {
                        VerificationStatus::Mismatch
                    }
                }
                None => VerificationStatus::Mismatch,
            }
        } else {
            // Delete verified: file is absent.
            if state.is_none() {
                VerificationStatus::Matches
            } else {
                VerificationStatus::Mismatch
            }
        };

        let current_digest = match &state {
            Some(bytes) => digest(bytes),
            None => digest(ABSENT_BYTES),
        };
        Ok(Verification {
            status,
            fingerprints: vec![StateFingerprint {
                resource_key,
                digest: current_digest,
            }],
        })
    }

    fn recover(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        let (kind, name, is_create) = self.validate_plan(plan)?;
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
                "virtual device recovery requires root or sudo",
            ));
        }

        let file_name = Self::file_name_for(&kind, &name);
        let resource_key = Self::resource_key_for(&file_name);
        let path = self.native_path(&format!("{NETDEV_DIR}/{file_name}"));

        if is_create {
            // Create recovery: inverse-delete the created file.
            if !path.exists() {
                // Already absent — recovery complete.
                return Ok(RecoveryOutcome::Restored(vec![StateFingerprint {
                    resource_key,
                    digest: digest(ABSENT_BYTES),
                }]));
            }
            let current_bytes = self.read_path(&path)?;
            // Verify the file matches what we created (after_digest).
            if digest(&current_bytes) != plan.changes[0].after_digest {
                return Err(ServctlError::new(
                    ErrorCode::RecoveryFailed,
                    "refusing recovery: file was modified after creation",
                ));
            }
            self.delete_file(&file_name)?;
            Ok(RecoveryOutcome::Restored(vec![StateFingerprint {
                resource_key,
                digest: digest(ABSENT_BYTES),
            }]))
        } else {
            // Delete recovery: restore the previous file bytes.
            let previous_bytes = self.read_recovery_bytes(plan, 0, &resource_key)?;
            if path.exists() {
                let current_bytes = self.read_path(&path)?;
                // Verify the file matches the absent state (was deleted).
                if digest(&current_bytes) != plan.changes[0].after_digest {
                    return Err(ServctlError::new(
                        ErrorCode::RecoveryFailed,
                        "refusing recovery: file was recreated with different content",
                    ));
                }
            }
            self.write_file(&file_name, ABSENT_BYTES, &previous_bytes)?;
            Ok(RecoveryOutcome::Restored(vec![StateFingerprint {
                resource_key,
                digest: digest(&previous_bytes),
            }]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use servctl_core::OperationId;

    fn temp_backend() -> (PathBuf, VirtualDeviceMutationBackend) {
        let root = std::env::temp_dir().join(format!(
            "servctl-virtual-device-test-{}",
            OperationId::new().as_str()
        ));
        std::fs::create_dir_all(root.join(NETDEV_DIR)).unwrap();
        let backend = VirtualDeviceMutationBackend::with_root(root.clone());
        (root, backend)
    }

    #[test]
    fn plan_create_bridge_succeeds() {
        let (_root, backend) = temp_backend();
        let mut props = BTreeMap::new();
        props.insert("stp".to_string(), "true".to_string());
        let plan = backend
            .plan_create(VirtualDeviceCreateParams {
                kind: "bridge".to_string(),
                name: "br0".to_string(),
                properties: props,
            })
            .unwrap();
        assert_eq!(plan.operation_type, BRIDGE_CREATE_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Standard);
        assert_eq!(plan.resource_keys.len(), 1);
    }

    #[test]
    fn plan_create_refuses_existing_file() {
        let (_root, backend) = temp_backend();
        let netdev = backend.native_path("etc/systemd/network/10-servctl-bridge-br0.netdev");
        std::fs::write(&netdev, b"[NetDev]\n").unwrap();
        let result = backend.plan_create(VirtualDeviceCreateParams {
            kind: "bridge".to_string(),
            name: "br0".to_string(),
            properties: BTreeMap::new(),
        });
        assert!(result.is_err());
    }

    #[test]
    fn plan_delete_requires_existing_file() {
        let (_root, backend) = temp_backend();
        let result = backend.plan_delete(VirtualDeviceDeleteParams {
            kind: "bridge".to_string(),
            name: "br0".to_string(),
        });
        assert!(result.is_err());
    }

    #[test]
    fn plan_delete_succeeds_for_existing_file() {
        let (_root, backend) = temp_backend();
        let netdev = backend.native_path("etc/systemd/network/10-servctl-bridge-br0.netdev");
        std::fs::write(&netdev, b"[NetDev]\nName=br0\nKind=bridge\n").unwrap();
        let plan = backend
            .plan_delete(VirtualDeviceDeleteParams {
                kind: "bridge".to_string(),
                name: "br0".to_string(),
            })
            .unwrap();
        assert_eq!(plan.operation_type, BRIDGE_DELETE_OPERATION);
    }

    #[test]
    fn validate_name_rejects_invalid() {
        assert!(VirtualDeviceMutationBackend::validate_name("").is_err());
        assert!(VirtualDeviceMutationBackend::validate_name(&"a".repeat(16)).is_err());
        assert!(VirtualDeviceMutationBackend::validate_name(".hidden").is_err());
        assert!(VirtualDeviceMutationBackend::validate_name("trailing.").is_err());
        assert!(VirtualDeviceMutationBackend::validate_name("valid-name_1.2").is_ok());
    }

    #[test]
    fn validate_kind_rejects_invalid() {
        assert!(VirtualDeviceMutationBackend::validate_kind("router").is_err());
        assert!(VirtualDeviceMutationBackend::validate_kind("bridge").is_ok());
        assert!(VirtualDeviceMutationBackend::validate_kind("vlan").is_ok());
        assert!(VirtualDeviceMutationBackend::validate_kind("bond").is_ok());
    }

    #[test]
    fn generate_vlan_requires_id_and_parent() {
        let props = BTreeMap::new();
        let result =
            VirtualDeviceMutationBackend::generate_netdev_content("vlan", "vlan10", &props);
        assert!(result.is_err());
    }

    #[test]
    fn generate_vlan_produces_correct_content() {
        let mut props = BTreeMap::new();
        props.insert("id".to_string(), "10".to_string());
        props.insert("parent".to_string(), "eth0".to_string());
        let content =
            VirtualDeviceMutationBackend::generate_netdev_content("vlan", "vlan10", &props)
                .unwrap();
        let text = String::from_utf8(content).unwrap();
        assert!(text.contains("Kind=vlan"));
        assert!(text.contains("Id=10"));
        assert!(text.contains("Parent=eth0"));
    }

    #[test]
    fn generate_bridge_produces_correct_content() {
        let mut props = BTreeMap::new();
        props.insert("stp".to_string(), "true".to_string());
        let content =
            VirtualDeviceMutationBackend::generate_netdev_content("bridge", "br0", &props).unwrap();
        let text = String::from_utf8(content).unwrap();
        assert!(text.contains("Kind=bridge"));
        assert!(text.contains("Name=br0"));
        assert!(text.contains("STP=true"));
    }
}
