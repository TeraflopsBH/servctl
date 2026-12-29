//! M3-04 increment 3: APT repository configuration (`packages.repository.add` /
//! `packages.repository.remove`) with secure native config edits and
//! verification.
//!
//! Implements the owner-approved repository-operations scope: servctl manages
//! one-line source files below `/etc/apt/sources.list.d/` named
//! `servctl-<name>.list`. Every managed file carries a marker line so removal
//! never touches hand-written configuration. New entries always require an
//! existing, root-owned, not group/other-writable keyring referenced through
//! `signed-by=`; servctl never fetches keys and never writes `trusted=yes`.
//!
//! The backend uses the engine's **file recovery mode**: for `remove` the
//! previous file bytes are captured as digest-verified recovery material and
//! recovery restores them exactly; for `add` the previous state is an absent
//! file (the approved precondition digest is the digest of empty content) and
//! recovery removes the created file again. Both operations require typed
//! destructive confirmation and are classified `Recoverable` (ADR note
//! refining ADR-0013: package *state* stays irreversible, repository
//! *configuration files* are recoverable).
//!
//! Apply is default-closed like the storage mutations: the
//! `repository-apply-test` feature and the disposable VM identity are
//! required. Normal builds refuse every repository mutation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::json;
use sha2::{Digest, Sha256};

use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MutationBackend,
    OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMaterial, RecoveryMode,
    RecoveryOutcome, RecoveryPolicy, RecoveryResource, ServctlError, StateFingerprint,
    Verification, VerificationPolicy, VerificationStatus,
};

pub const PACKAGES_REPOSITORY_ADD_OPERATION: &str = "packages.repository.add";
pub const PACKAGES_REPOSITORY_REMOVE_OPERATION: &str = "packages.repository.remove";

const SOURCES_LIST_D: &str = "etc/apt/sources.list.d";
const FILE_PREFIX: &str = "servctl-";
const FILE_SUFFIX: &str = ".list";
const MARKER_LINE: &str =
    "# Managed by servctl (packages.repository). Manual edits are not preserved.";
const DEFAULT_RECOVERY_ROOT: &str = "/var/lib/servctl/operations";
const REPOSITORY_APPLY_TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";
const MAX_SOURCE_FILE_BYTES: usize = 1024 * 1024;
const MAX_COMPONENTS: usize = 8;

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

fn fingerprint(resource_key: &str, bytes: &[u8]) -> StateFingerprint {
    StateFingerprint {
        resource_key: resource_key.to_string(),
        digest: digest_bytes(bytes),
    }
}

fn invalid(message: impl Into<String>) -> ServctlError {
    ServctlError::invalid_input(message)
}

fn validate_name(name: &str) -> Result<(), ServctlError> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid {
        return Err(invalid(format!(
            "repository name {name:?} must be 1-63 lowercase alphanumeric or dash characters starting with a letter or digit"
        )));
    }
    Ok(())
}

fn validate_uri(uri: &str) -> Result<(), ServctlError> {
    let Some((scheme, _)) = uri.split_once("://") else {
        return Err(invalid(format!(
            "repository URI {uri:?} must use an explicit scheme (http, https, ftp, or file)"
        )));
    };
    if !matches!(scheme, "http" | "https" | "ftp" | "file") {
        return Err(invalid(format!(
            "repository URI scheme {scheme:?} is not allowed; use http, https, ftp, or file"
        )));
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("repository URI must not contain whitespace"));
    }
    // Credentials in URIs would be persisted in plans and journals.
    let authority = uri
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or_default())
        .unwrap_or_default();
    if authority.contains('@') {
        return Err(invalid(
            "repository URIs must not contain credentials; configure authentication outside the URI",
        ));
    }
    Ok(())
}

fn validate_suite(suite: &str) -> Result<(), ServctlError> {
    if suite.is_empty()
        || suite
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '[' | ']' | '#' | '\\'))
    {
        return Err(invalid(format!(
            "repository suite {suite:?} must be a single whitespace-free token"
        )));
    }
    Ok(())
}

fn validate_components(components: &str) -> Result<Vec<String>, ServctlError> {
    let parts: Vec<String> = components.split_whitespace().map(str::to_string).collect();
    if parts.is_empty() || parts.len() > MAX_COMPONENTS {
        return Err(invalid(format!(
            "repository requires 1-{} components",
            MAX_COMPONENTS
        )));
    }
    for part in &parts {
        if !part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(invalid(format!(
                "repository component {part:?} must be lowercase alphanumeric or dash characters"
            )));
        }
    }
    Ok(parts)
}

pub struct PackagesRepositoryBackend {
    root: PathBuf,
    recovery_root: PathBuf,
}

impl Default for PackagesRepositoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PackagesRepositoryBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
            recovery_root: PathBuf::from(DEFAULT_RECOVERY_ROOT),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "packages-repository-mutation",
            version: "0.1.0",
            description: "APT repository source configuration with marker-owned files and exact file recovery",
            operations: vec![
                PACKAGES_REPOSITORY_ADD_OPERATION,
                PACKAGES_REPOSITORY_REMOVE_OPERATION,
            ],
            resource_ownership: vec!["packages"],
            native_prerequisites: vec!["/etc/apt/sources.list.d"],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "exact-previous-file-recovery",
            interrupt_policy: "atomic-write; digest-verified-recovery-material",
        }
    }

    #[cfg(test)]
    fn with_roots(root: PathBuf, recovery_root: PathBuf) -> Self {
        Self {
            root,
            recovery_root,
        }
    }

    fn file_relative(name: &str) -> String {
        format!("{SOURCES_LIST_D}/{FILE_PREFIX}{name}{FILE_SUFFIX}")
    }

    fn file_path(&self, name: &str) -> PathBuf {
        self.root.join(Self::file_relative(name))
    }

    fn resource_key(name: &str) -> String {
        Self::file_relative(name)
    }

    /// Read a managed source file below the native root. Returns `None` when
    /// the file is absent.
    fn read_managed(&self, name: &str) -> Result<Option<Vec<u8>>, ServctlError> {
        let path = self.file_path(name);
        match std::fs::read(&path) {
            Ok(bytes) => {
                if bytes.len() > MAX_SOURCE_FILE_BYTES {
                    return Err(ServctlError::new(
                        ErrorCode::StateUnavailable,
                        "managed repository source file exceeds the maximum readable size",
                    ));
                }
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to read {}: {error}", path.display()),
            )),
        }
    }

    /// Validate that a keyring path is absolute, traversal-free, exists below
    /// the native root, is owned by root, and is not group/other-writable.
    fn validate_keyring(&self, keyring: &str) -> Result<(), ServctlError> {
        let path = Path::new(keyring);
        if !path.is_absolute()
            || path.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(invalid(
                "keyring path must be absolute and free of traversal components",
            ));
        }
        let native = self.root.join(
            path.strip_prefix("/")
                .map_err(|_| invalid("keyring path must be absolute"))?,
        );
        let metadata = std::fs::symlink_metadata(&native).map_err(|error| {
            invalid(format!(
                "keyring {} is not present: {error}",
                native.display()
            ))
        })?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(invalid("keyring must be a regular file, not a symlink"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Unit tests run unprivileged, so the root-ownership assertion is
            // only enforced in native builds.
            #[cfg(not(test))]
            if metadata.uid() != 0 {
                return Err(invalid("keyring must be owned by root"));
            }
            if metadata.mode() & 0o022 != 0 {
                return Err(invalid("keyring must not be group- or other-writable"));
            }
        }
        Ok(())
    }

    fn managed_content(
        name: &str,
        uri: &str,
        suite: &str,
        components: &str,
        keyring: &str,
    ) -> Vec<u8> {
        let _ = name;
        format!("{MARKER_LINE}\ndeb [signed-by={keyring}] {uri} {suite} {components}\n")
            .into_bytes()
    }

    fn build_add_plan(
        &self,
        name: &str,
        uri: &str,
        suite: &str,
        components: &str,
        keyring: &str,
    ) -> Result<OperationPlan, ServctlError> {
        validate_name(name)?;
        validate_uri(uri)?;
        validate_suite(suite)?;
        validate_components(components)?;
        self.validate_keyring(keyring)?;
        let resource = Self::resource_key(name);
        if self.read_managed(name)?.is_some() {
            return Err(invalid(format!(
                "repository source file for {name:?} already exists; refusing to overwrite it"
            )));
        }
        let content = Self::managed_content(name, uri, suite, components, keyring);
        let parameters = BTreeMap::from([
            ("name".to_string(), name.to_string()),
            ("uri".to_string(), uri.to_string()),
            ("suite".to_string(), suite.to_string()),
            ("components".to_string(), components.to_string()),
            ("keyring".to_string(), keyring.to_string()),
        ]);
        let request_digest =
            compute_request_digest(PACKAGES_REPOSITORY_ADD_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: PACKAGES_REPOSITORY_ADD_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource.clone(),
                action: "add".to_string(),
                before_digest: digest_bytes(&[]),
                after_digest: digest_bytes(&content),
                summary: format!(
                    "add APT repository source {name:?} with explicit destructive confirmation; exact previous absence recovery"
                ),
            }],
            resource_keys: vec![resource.clone()],
            // The previous state is an absent file: the approved precondition
            // digest is the digest of empty content.
            preconditions: vec![fingerprint(&resource, &[])],
            capabilities: vec![Capability::PackagesSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("add APT repository source {name:?}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn build_remove_plan(&self, name: &str) -> Result<OperationPlan, ServctlError> {
        validate_name(name)?;
        let resource = Self::resource_key(name);
        let bytes = self.read_managed(name)?.ok_or_else(|| {
            invalid(format!(
                "repository source file for {name:?} does not exist"
            ))
        })?;
        let content = String::from_utf8_lossy(&bytes);
        if !content.lines().any(|line| line.trim() == MARKER_LINE) {
            return Err(invalid(format!(
                "repository source file for {name:?} is not managed by servctl; refusing to remove it"
            )));
        }
        let parameters = BTreeMap::from([("name".to_string(), name.to_string())]);
        let request_digest =
            compute_request_digest(PACKAGES_REPOSITORY_REMOVE_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: PACKAGES_REPOSITORY_REMOVE_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource.clone(),
                action: "remove".to_string(),
                before_digest: digest_bytes(&bytes),
                after_digest: digest_bytes(&[]),
                summary: format!(
                    "remove APT repository source {name:?} with explicit destructive confirmation; exact previous bytes recovery"
                ),
            }],
            resource_keys: vec![resource.clone()],
            preconditions: vec![fingerprint(&resource, &bytes)],
            capabilities: vec![Capability::PackagesSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("remove APT repository source {name:?}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    pub fn plan_add(
        &self,
        name: &str,
        uri: &str,
        suite: &str,
        components: &str,
        keyring: &str,
    ) -> Result<OperationPlan, ServctlError> {
        self.build_add_plan(name, uri, suite, components, keyring)
    }

    pub fn plan_remove(&self, name: &str) -> Result<OperationPlan, ServctlError> {
        self.build_remove_plan(name)
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let add = match plan.operation_type.as_str() {
            PACKAGES_REPOSITORY_ADD_OPERATION => true,
            PACKAGES_REPOSITORY_REMOVE_OPERATION => false,
            _ => {
                return Err(invalid(
                    "repository backend received a different operation type",
                ));
            }
        };
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        validate_name(name)?;
        let expected_parameters: usize = if add { 5 } else { 1 };
        if plan.parameters.len() != expected_parameters
            || plan.request_digest
                != compute_request_digest(&plan.operation_type, &plan.parameters)?
        {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "repository request digest does not match typed parameters",
            ));
        }
        if add {
            for key in ["uri", "suite", "components", "keyring"] {
                if !plan.parameters.contains_key(key) {
                    return Err(invalid(format!(
                        "repository add plan is missing the {key} parameter"
                    )));
                }
            }
        }
        let resource = Self::resource_key(name);
        let action = if add { "add" } else { "remove" };
        if plan.resource_keys != vec![resource.clone()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != resource
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != plan.preconditions[0].resource_key
            || plan.changes[0].action != action
        {
            return Err(invalid(
                "repository plan has unexpected resources or changes",
            ));
        }
        if plan.capabilities != vec![Capability::PackagesSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Recoverable
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != servctl_core::ConfirmationPolicy::Destructive
        {
            return Err(invalid(
                "repository plan has unsupported safety or recovery policy",
            ));
        }
        Ok(())
    }

    /// Default-closed apply gate: test feature + disposable VM identity
    /// only. The identity is read below the native root so unit tests can
    /// bind a fixture identity.
    fn require_apply_gate(&self) -> Result<(), ServctlError> {
        let refused = || {
            ServctlError::unsupported(
                "repository apply is refused in this build; the repository-apply-test feature and the disposable VM identity are required",
            )
        };
        if !cfg!(any(feature = "repository-apply-test", test)) {
            return Err(refused());
        }
        let uuid = std::fs::read_to_string(self.root.join("sys/class/dmi/id/product_uuid"))
            .map_err(|_| refused())?;
        if uuid.trim() != REPOSITORY_APPLY_TEST_VM_UUID {
            return Err(refused());
        }
        Ok(())
    }

    /// Revalidate the plan-time binding and file preconditions against fresh
    /// native state. Returns the current file bytes (empty when absent).
    fn revalidate(&self, plan: &OperationPlan) -> Result<Vec<u8>, ServctlError> {
        let add = plan.operation_type == PACKAGES_REPOSITORY_ADD_OPERATION;
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        validate_name(name)?;
        let current = self.read_managed(name)?.unwrap_or_default();
        if digest_bytes(&current) != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current repository source file does not match the approved plan preconditions",
            ));
        }
        if add && self.read_managed(name)?.is_some() {
            return Err(invalid(format!(
                "repository source file for {name:?} already exists; refusing to overwrite it"
            )));
        }
        if !add {
            let content = String::from_utf8_lossy(&current);
            if !content.lines().any(|line| line.trim() == MARKER_LINE) {
                return Err(invalid(format!(
                    "repository source file for {name:?} is not managed by servctl; refusing to remove it"
                )));
            }
        }
        Ok(current)
    }

    fn write_managed_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), ServctlError> {
        let path = self.file_path(name);
        let directory = path.parent().ok_or_else(|| {
            ServctlError::internal("repository source path has no parent directory")
        })?;
        std::fs::create_dir_all(directory).map_err(|error| {
            ServctlError::execution(format!(
                "unable to create repository source directory: {error}"
            ))
        })?;
        let temporary = directory.join(format!(
            ".servctl-repo-{}.tmp",
            servctl_core::OperationId::new().as_str()
        ));
        let result = (|| -> Result<(), ServctlError> {
            {
                use std::io::Write;
                let mut file = std::fs::File::create(&temporary).map_err(|error| {
                    ServctlError::execution(format!(
                        "unable to create repository source temp file: {error}"
                    ))
                })?;
                file.write_all(bytes).map_err(|error| {
                    ServctlError::execution(format!(
                        "unable to write repository source temp file: {error}"
                    ))
                })?;
                file.sync_all().map_err(|error| {
                    ServctlError::execution(format!(
                        "unable to sync repository source temp file: {error}"
                    ))
                })?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644))
                    .map_err(|error| {
                        ServctlError::execution(format!(
                            "unable to set repository source temp permissions: {error}"
                        ))
                    })?;
            }
            std::fs::rename(&temporary, &path).map_err(|error| {
                ServctlError::execution(format!(
                    "unable to replace repository source file atomically: {error}"
                ))
            })?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    fn read_recovery_bytes(&self, plan: &OperationPlan) -> Result<Vec<u8>, ServctlError> {
        let expected = &plan.preconditions[0].digest;
        let path = self
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material/0000.bin");
        let bytes = std::fs::read(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!(
                    "unable to read recovery material {}: {error}",
                    path.display()
                ),
            )
        })?;
        if digest_bytes(&bytes) != *expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }
}

impl MutationBackend for PackagesRepositoryBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        self.validate_plan(plan)?;
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        let current = self.read_managed(name)?.unwrap_or_default();
        Ok(vec![fingerprint(&Self::resource_key(name), &current)])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        self.validate_plan(plan)?;
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        let current = self.read_managed(name)?.unwrap_or_default();
        if digest_bytes(&current) != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current repository source file does not match the approved plan preconditions",
            ));
        }
        RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: Self::resource_key(name),
                native_reference: self.file_path(name).to_string_lossy().into_owned(),
                content_digest: digest_bytes(&current),
            }],
        )
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        self.validate_plan(plan)?;
        self.require_apply_gate()?;
        let add = plan.operation_type == PACKAGES_REPOSITORY_ADD_OPERATION;
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        let before = self.revalidate(plan)?;
        let before_digest = digest_bytes(&before);
        if add {
            let uri = plan
                .parameters
                .get("uri")
                .ok_or_else(|| invalid("repository plan is missing the uri parameter"))?;
            let suite = plan
                .parameters
                .get("suite")
                .ok_or_else(|| invalid("repository plan is missing the suite parameter"))?;
            let components = plan
                .parameters
                .get("components")
                .ok_or_else(|| invalid("repository plan is missing the components parameter"))?;
            let keyring = plan
                .parameters
                .get("keyring")
                .ok_or_else(|| invalid("repository plan is missing the keyring parameter"))?;
            let content = Self::managed_content(name, uri, suite, components, keyring);
            if digest_bytes(&content) == before_digest {
                return Ok(ApplyOutcome::NoChange);
            }
            self.write_managed_atomic(name, &content)?;
        } else {
            if before_digest == digest_bytes(&[]) {
                return Ok(ApplyOutcome::NoChange);
            }
            std::fs::remove_file(self.file_path(name)).map_err(|error| {
                ServctlError::execution(format!("unable to remove repository source file: {error}"))
            })?;
        }
        let after = self.read_managed(name)?.unwrap_or_default();
        if digest_bytes(&after) == before_digest {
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
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        let current = self.read_managed(name)?.unwrap_or_default();
        let status = if digest_bytes(&current) == plan.changes[0].after_digest {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints: vec![fingerprint(&Self::resource_key(name), &current)],
        })
    }

    fn recover(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        self.validate_plan(plan)?;
        let add = plan.operation_type == PACKAGES_REPOSITORY_ADD_OPERATION;
        let name = plan
            .parameters
            .get("name")
            .ok_or_else(|| invalid("repository plan is missing the name parameter"))?;
        let material = self.read_recovery_bytes(plan)?;
        if add {
            // The previous state was an absent file: recovery removes the
            // created file again.
            if self.file_path(name).exists() {
                std::fs::remove_file(self.file_path(name)).map_err(|error| {
                    ServctlError::execution(format!(
                        "unable to remove repository source file during recovery: {error}"
                    ))
                })?;
            }
        } else {
            self.write_managed_atomic(name, &material)?;
        }
        let restored = self.read_managed(name)?.unwrap_or_default();
        if digest_bytes(&restored) == plan.preconditions[0].digest {
            Ok(RecoveryOutcome::Restored(vec![fingerprint(
                &Self::resource_key(name),
                &restored,
            )]))
        } else {
            Ok(RecoveryOutcome::Failed)
        }
    }

    fn recovery_mode(&self) -> RecoveryMode {
        RecoveryMode::File
    }

    fn capture_previous_state(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<BTreeMap<String, String>, ServctlError> {
        Err(ServctlError::unsupported(
            "repository operations use file recovery material",
        ))
    }

    fn recover_runtime(
        &mut self,
        _plan: &OperationPlan,
        _evidence: &BTreeMap<String, String>,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        Err(ServctlError::unsupported(
            "repository operations use file recovery material",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use servctl_core::{ConfirmationPolicy, Principal, RiskClass};

    use super::*;

    const KEYRING: &str = "/etc/apt/keyrings/servctl-test.gpg";
    const TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";

    struct Fixture {
        root: PathBuf,
        recovery_root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            Self::build(true)
        }

        fn without_vm_identity() -> Self {
            Self::build(false)
        }

        fn build(with_vm_identity: bool) -> Self {
            let id = servctl_core::OperationId::new().as_str().to_string();
            let root = std::env::temp_dir().join(format!("servctl-repository-root-{id}"));
            let recovery_root =
                std::env::temp_dir().join(format!("servctl-repository-recovery-{id}"));
            fs::create_dir_all(root.join(SOURCES_LIST_D)).unwrap();
            fs::create_dir_all(root.join("etc/apt/keyrings")).unwrap();
            let keyring = root.join("etc/apt/keyrings/servctl-test.gpg");
            fs::write(&keyring, b"test-keyring").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&keyring, fs::Permissions::from_mode(0o644)).unwrap();
            }
            if with_vm_identity {
                fs::create_dir_all(root.join("sys/class/dmi/id")).unwrap();
                fs::write(root.join("sys/class/dmi/id/product_uuid"), TEST_VM_UUID).unwrap();
            }
            Self {
                root,
                recovery_root,
            }
        }

        fn backend(&self) -> PackagesRepositoryBackend {
            PackagesRepositoryBackend::with_roots(self.root.clone(), self.recovery_root.clone())
        }

        fn managed_path(&self, name: &str) -> PathBuf {
            self.root
                .join(PackagesRepositoryBackend::file_relative(name))
        }

        /// Simulate the engine persisting recovery material for a plan.
        fn persist_material(&self, plan: &OperationPlan, bytes: &[u8]) {
            let material_dir = self
                .recovery_root
                .join(plan.operation_id.as_str())
                .join("recovery/material");
            fs::create_dir_all(&material_dir).unwrap();
            fs::write(material_dir.join("0000.bin"), bytes).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
            let _ = fs::remove_dir_all(&self.recovery_root);
        }
    }

    fn backend(fixture: &Fixture) -> PackagesRepositoryBackend {
        fixture.backend()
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

    fn make_add_plan(backend: &PackagesRepositoryBackend) -> OperationPlan {
        backend
            .plan_add(
                "testrepo",
                "https://example.com/debian",
                "stable",
                "main contrib",
                KEYRING,
            )
            .unwrap()
    }

    #[test]
    fn plan_add_binds_typed_parameters_and_absent_precondition() {
        let fixture = Fixture::new();
        let backend = backend(&fixture);
        let plan = make_add_plan(&backend);
        assert_eq!(plan.operation_type, PACKAGES_REPOSITORY_ADD_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(backend.recovery_mode(), RecoveryMode::File);
        assert_eq!(plan.changes[0].action, "add");
        assert_eq!(plan.preconditions[0].digest, digest_bytes(&[]));
        assert_eq!(
            plan.parameters.get("components").map(String::as_str),
            Some("main contrib")
        );
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_add_refuses_unsafe_inputs() {
        let fixture = Fixture::new();
        let backend = backend(&fixture);
        for (name, uri, suite, components, keyring) in [
            (
                "Bad_Name",
                "https://example.com/d",
                "stable",
                "main",
                KEYRING,
            ),
            (
                "ok",
                "https://user:pass@example.com/d",
                "stable",
                "main",
                KEYRING,
            ),
            ("ok", "https://example.com/d", "bad suite", "main", KEYRING),
            ("ok", "https://example.com/d", "stable", "Main", KEYRING),
            (
                "ok",
                "https://example.com/d",
                "stable",
                "main",
                "/etc/apt/keyrings/missing.gpg",
            ),
            ("ok", "ssh://example.com/d", "stable", "main", KEYRING),
            (
                "ok",
                "https://example.com/d",
                "stable",
                "main",
                "relative/keyring.gpg",
            ),
        ] {
            assert!(
                backend
                    .plan_add(name, uri, suite, components, keyring)
                    .is_err(),
                "expected refusal for {name} {uri} {suite} {components} {keyring}"
            );
        }
    }

    #[test]
    fn apply_add_then_remove_and_recover_restores_original_state() {
        let fixture = Fixture::new();
        let mut backend = backend(&fixture);
        let mut context = execution_context();
        let path = fixture.managed_path("testrepo");

        // Add: previous state is an absent file (empty recovery material).
        let add_plan = make_add_plan(&backend);
        let material = backend.recovery_material(&add_plan, &NullContext).unwrap();
        assert_eq!(material.resources.len(), 1);
        assert_eq!(material.resources[0].content_digest, digest_bytes(&[]));
        fixture.persist_material(&add_plan, b"");
        assert_eq!(
            backend.apply(&add_plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains(MARKER_LINE));
        assert!(content.contains(&format!(
            "deb [signed-by={KEYRING}] https://example.com/debian stable main contrib"
        )));
        assert_eq!(
            backend.verify(&add_plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
        // Re-adding the same name is refused.
        assert!(
            backend
                .plan_add(
                    "testrepo",
                    "https://example.com/debian",
                    "stable",
                    "main",
                    KEYRING
                )
                .is_err()
        );

        // Recovery of the add restores the absent previous state.
        let outcome = backend.recover(&add_plan, &mut context).unwrap();
        assert!(matches!(outcome, RecoveryOutcome::Restored(_)));
        assert!(!path.exists());

        // Add again, then remove: recovery restores the exact previous bytes.
        let add_plan = make_add_plan(&backend);
        fixture.persist_material(&add_plan, b"");
        backend.apply(&add_plan, &mut context).unwrap();
        let original_bytes = fs::read(&path).unwrap();

        let remove_plan = backend.plan_remove("testrepo").unwrap();
        assert_eq!(
            remove_plan.operation_type,
            PACKAGES_REPOSITORY_REMOVE_OPERATION
        );
        assert_eq!(remove_plan.changes[0].action, "remove");
        fixture.persist_material(&remove_plan, &original_bytes);
        assert_eq!(
            backend.apply(&remove_plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert!(!path.exists());
        assert_eq!(
            backend.verify(&remove_plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
        let outcome = backend.recover(&remove_plan, &mut context).unwrap();
        assert!(matches!(outcome, RecoveryOutcome::Restored(_)));
        assert_eq!(fs::read(&path).unwrap(), original_bytes);

        // Removing a missing or unmanaged file is refused.
        assert!(backend.plan_remove("testrepo-missing").is_err());
        let handmade = fixture.managed_path("handmade");
        fs::write(&handmade, "deb https://example.com/d stable main\n").unwrap();
        assert!(backend.plan_remove("handmade").is_err());
    }

    #[test]
    fn apply_is_refused_outside_the_disposable_vm_identity() {
        let fixture = Fixture::without_vm_identity();
        let mut backend = backend(&fixture);
        let mut context = execution_context();
        let plan = make_add_plan(&backend);
        let result = backend.apply(&plan, &mut context);
        assert!(result.is_err());
        assert!(!fixture.managed_path("testrepo").exists());
    }

    #[test]
    fn descriptor_declares_repository_operations() {
        let descriptor = PackagesRepositoryBackend::descriptor();
        assert_eq!(
            descriptor.operations,
            vec![
                PACKAGES_REPOSITORY_ADD_OPERATION,
                PACKAGES_REPOSITORY_REMOVE_OPERATION
            ]
        );
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }
}
