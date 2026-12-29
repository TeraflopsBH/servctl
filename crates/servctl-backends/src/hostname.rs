use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use serde_json::json;
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ConfirmationPolicy, ErrorCode, ExecutionContext,
    MutationBackend, OperationId, OperationPlan, PLAN_SCHEMA_VERSION, PlannedChange,
    PrivilegeLevel, ReadContext, RecoveryMaterial, RecoveryOutcome, RecoveryPolicy,
    RecoveryResource, RiskClass, ServctlError, StateFingerprint, Verification, VerificationPolicy,
    VerificationStatus, digest_json,
};
use sha2::{Digest, Sha256};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};

pub const HOSTNAME_OPERATION: &str = "system.hostname.set";
pub const STATIC_RESOURCE: &str = "etc/hostname";
pub const KERNEL_RESOURCE: &str = "proc/sys/kernel/hostname";
pub const HOSTS_RESOURCE: &str = "etc/hosts";
const RESOURCES: [&str; 3] = [STATIC_RESOURCE, KERNEL_RESOURCE, HOSTS_RESOURCE];
const MAX_NATIVE_FILE_BYTES: u64 = 4096;
const HOSTNAME_COMMAND: &str = "/usr/bin/hostname";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostnameState {
    pub static_hostname: String,
    pub kernel_hostname: String,
}

#[derive(Clone)]
struct NativeState {
    static_bytes: Vec<u8>,
    kernel_bytes: Vec<u8>,
    hosts_bytes: Vec<u8>,
    static_hostname: String,
    kernel_hostname: String,
}

impl NativeState {
    fn fingerprints(&self) -> Vec<StateFingerprint> {
        vec![
            fingerprint(STATIC_RESOURCE, &self.static_bytes),
            fingerprint(KERNEL_RESOURCE, &self.kernel_bytes),
            fingerprint(HOSTS_RESOURCE, &self.hosts_bytes),
        ]
    }
}

pub struct HostnameBackend {
    root: PathBuf,
    recovery_root: PathBuf,
    runner: Box<dyn CommandRunner>,
    require_root: bool,
}

impl Default for HostnameBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl HostnameBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
            recovery_root: PathBuf::from("/var/lib/servctl/operations"),
            runner: Box::new(NativeCommandRunner),
            require_root: true,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "debian-hostname-native",
            version: "0.1.0",
            description: "Static and kernel hostname mutation with durable recovery",
            operations: vec![HOSTNAME_OPERATION],
            resource_ownership: vec!["system.hostname"],
            native_prerequisites: vec![
                "/etc/hostname",
                "/proc/sys/kernel/hostname",
                "/etc/hosts",
                HOSTNAME_COMMAND,
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "restore-exact-previous-static-and-kernel-hostname",
            interrupt_policy: "bounded-native-command; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_root_and_runner(
        root: PathBuf,
        recovery_root: PathBuf,
        runner: Box<dyn CommandRunner>,
    ) -> Self {
        Self {
            root,
            recovery_root,
            runner,
            require_root: false,
        }
    }

    pub fn read_hostname(&self) -> Result<HostnameState, ServctlError> {
        let state = self.read_consistent_state()?;
        Ok(HostnameState {
            static_hostname: state.static_hostname,
            kernel_hostname: state.kernel_hostname,
        })
    }

    pub fn plan_set(&self, desired: &str) -> Result<OperationPlan, ServctlError> {
        validate_hostname(desired)?;
        let current = self.read_consistent_state()?;
        let desired_bytes = canonical_hostname_bytes(desired);
        let static_after = if current.static_bytes == desired_bytes {
            current.static_bytes.clone()
        } else {
            desired_bytes.clone()
        };
        let kernel_after = if current.kernel_bytes == desired_bytes {
            current.kernel_bytes.clone()
        } else {
            desired_bytes
        };
        let hosts_digest = digest(&current.hosts_bytes);
        let parameters = BTreeMap::from([("hostname".to_string(), desired.to_string())]);
        let request_digest = compute_request_digest(&parameters)?;
        let changes = vec![
            PlannedChange {
                resource_key: STATIC_RESOURCE.to_string(),
                action: "set".to_string(),
                before_digest: digest(&current.static_bytes),
                after_digest: digest(&static_after),
                summary: format!("set static hostname to {desired}"),
            },
            PlannedChange {
                resource_key: KERNEL_RESOURCE.to_string(),
                action: "set".to_string(),
                before_digest: digest(&current.kernel_bytes),
                after_digest: digest(&kernel_after),
                summary: format!("set kernel hostname to {desired}"),
            },
            PlannedChange {
                resource_key: HOSTS_RESOURCE.to_string(),
                action: "preserve".to_string(),
                before_digest: hosts_digest.clone(),
                after_digest: hosts_digest,
                summary: "preserve /etc/hosts; aliases and cloud-init ownership are not changed"
                    .to_string(),
            },
        ];
        OperationPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: HOSTNAME_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes,
            resource_keys: RESOURCES
                .iter()
                .map(|resource| resource.to_string())
                .collect(),
            preconditions: current.fingerprints(),
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: format!("set static and kernel hostname to {desired}; preserve /etc/hosts"),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn native_path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn read_state(&self) -> Result<NativeState, ServctlError> {
        let static_bytes = self.read_path(&self.native_path(STATIC_RESOURCE))?;
        let kernel_bytes = self.read_path(&self.native_path(KERNEL_RESOURCE))?;
        let hosts_bytes = self.read_path(&self.native_path(HOSTS_RESOURCE))?;
        let static_hostname = parse_canonical_hostname(&static_bytes, STATIC_RESOURCE)?;
        let kernel_hostname = parse_canonical_hostname(&kernel_bytes, KERNEL_RESOURCE)?;
        Ok(NativeState {
            static_bytes,
            kernel_bytes,
            hosts_bytes,
            static_hostname,
            kernel_hostname,
        })
    }

    fn read_consistent_state(&self) -> Result<NativeState, ServctlError> {
        let state = self.read_state()?;
        if state.static_hostname != state.kernel_hostname {
            return Err(ServctlError::unsupported(
                "static and kernel hostnames differ; refusing ambiguous native state",
            ));
        }
        Ok(state)
    }

    fn read_path(&self, path: &Path) -> Result<Vec<u8>, ServctlError> {
        validate_absolute_path(path)?;
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("unable to inspect native file {}: {error}", path.display()),
            )
        })?;
        self.check_native_metadata(path, &metadata)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("unable to open native file {}: {error}", path.display()),
            )
        })?;
        let opened = file.metadata().map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "unable to inspect opened native file {}: {error}",
                    path.display()
                ),
            )
        })?;
        self.check_native_metadata(path, &opened)?;
        let mut bytes = Vec::new();
        file.take(MAX_NATIVE_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!("unable to read native file {}: {error}", path.display()),
                )
            })?;
        if bytes.len() as u64 > MAX_NATIVE_FILE_BYTES {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("native file is too large: {}", path.display()),
            ));
        }
        Ok(bytes)
    }

    fn check_native_metadata(
        &self,
        path: &Path,
        metadata: &fs::Metadata,
    ) -> Result<(), ServctlError> {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("native path is not a regular file: {}", path.display()),
            ));
        }
        if self.require_root && metadata.uid() != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!("native file is not root-owned: {}", path.display()),
            ));
        }
        Ok(())
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<String, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if plan.operation_type != HOSTNAME_OPERATION {
            return Err(ServctlError::invalid_input(
                "hostname backend received a different operation type",
            ));
        }
        if plan.parameters.len() != 1 {
            return Err(ServctlError::invalid_input(
                "hostname plan must contain exactly one typed parameter",
            ));
        }
        let desired = plan
            .parameters
            .get("hostname")
            .ok_or_else(|| ServctlError::invalid_input("hostname plan parameter is missing"))?;
        validate_hostname(desired)?;
        if plan.request_digest != compute_request_digest(&plan.parameters)? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "hostname request digest does not match typed parameters",
            ));
        }
        if plan
            .resource_keys
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            != RESOURCES
        {
            return Err(ServctlError::invalid_input(
                "hostname plan has unexpected resource keys or ordering",
            ));
        }
        if plan.capabilities != vec![Capability::SystemHostnameSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != RiskClass::Reversible
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != ConfirmationPolicy::Standard
        {
            return Err(ServctlError::invalid_input(
                "hostname plan has unsupported safety or recovery policy",
            ));
        }
        if plan.changes.len() != RESOURCES.len() {
            return Err(ServctlError::invalid_input(
                "hostname plan must contain three structured changes",
            ));
        }
        let desired_digest = digest(&canonical_hostname_bytes(desired));
        for resource in RESOURCES {
            let matching: Vec<_> = plan
                .changes
                .iter()
                .filter(|change| change.resource_key == resource)
                .collect();
            if matching.len() != 1 {
                return Err(ServctlError::invalid_input(
                    "hostname plan must contain each resource exactly once",
                ));
            }
            let change = matching[0];
            if resource == HOSTS_RESOURCE {
                if change.action != "preserve" || change.before_digest != change.after_digest {
                    return Err(ServctlError::invalid_input(
                        "hostname plan must preserve /etc/hosts",
                    ));
                }
            } else {
                if change.action != "set" || change.after_digest != desired_digest {
                    return Err(ServctlError::invalid_input(
                        "hostname plan has an invalid desired state",
                    ));
                }
            }
        }
        Ok(desired.clone())
    }

    fn ensure_preconditions(
        &self,
        plan: &OperationPlan,
        current: &NativeState,
    ) -> Result<(), ServctlError> {
        if !fingerprints_match(&current.fingerprints(), &plan.preconditions) {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current native state does not match hostname plan preconditions",
            ));
        }
        Ok(())
    }

    fn desired_fingerprints(&self, plan: &OperationPlan) -> Vec<StateFingerprint> {
        plan.resource_keys
            .iter()
            .map(|resource| {
                let digest = plan
                    .changes
                    .iter()
                    .rev()
                    .find(|change| &change.resource_key == resource)
                    .map(|change| change.after_digest.clone())
                    .or_else(|| {
                        plan.preconditions
                            .iter()
                            .find(|precondition| &precondition.resource_key == resource)
                            .map(|precondition| precondition.digest.clone())
                    })
                    .unwrap_or_default();
                StateFingerprint {
                    resource_key: resource.clone(),
                    digest,
                }
            })
            .collect()
    }

    fn authorize_execution(
        &self,
        plan: &OperationPlan,
        context: &ExecutionContext,
    ) -> Result<(), ServctlError> {
        if context.plan_digest() != plan.plan_digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "execution context is bound to a different plan",
            ));
        }
        context.require(Capability::SystemHostnameSet)?;
        if !context.principal().is_root() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "hostname mutation requires root or sudo",
            ));
        }
        Ok(())
    }

    fn run_hostname(&self, hostname: &str) -> Result<(), ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(HOSTNAME_COMMAND),
            args: vec![hostname.to_string()],
            max_output_bytes: 4096,
            timeout_seconds: 30,
        })?;
        if output.success() {
            return Ok(());
        }
        let (code, status) = match (output.code, output.signal) {
            (_, Some(signal)) => (ErrorCode::PartialOrUncertain, format!("signal {signal}")),
            (Some(code), None) => (ErrorCode::ExecutionFailed, code.to_string()),
            (None, None) => (ErrorCode::PartialOrUncertain, "unknown".to_string()),
        };
        Err(ServctlError::new(
            code,
            format!(
                "hostname command exited with status {status}: {}",
                output.stderr.trim()
            ),
        ))
    }

    fn write_native_file(
        &self,
        relative: &str,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<(), ServctlError> {
        let path = self.native_path(relative);
        if self.read_path(&path)? != expected {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!("native file changed before update: {}", path.display()),
            ));
        }
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "unable to inspect update target {}: {error}",
                    path.display()
                ),
            )
        })?;
        self.check_native_metadata(&path, &metadata)?;
        let mode = metadata.permissions().mode() & 0o777;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "native path has no valid file name",
                )
            })?;
        let temporary =
            path.with_file_name(format!(".{file_name}.{}.tmp", OperationId::new().as_str()));
        let result = (|| {
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let mut file = options.open(&temporary).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to create native update temporary file: {error}"),
                )
            })?;
            file.write_all(replacement).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to write native update temporary file: {error}"),
                )
            })?;
            file.sync_all().map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to fsync native update temporary file: {error}"),
                )
            })?;
            if self.read_path(&path)? != expected {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "native file changed while preparing update",
                ));
            }
            fs::rename(&temporary, &path).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to publish native update: {error}"),
                )
            })?;
            let parent = path.parent().ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "native path has no parent directory",
                )
            })?;
            fsync_directory(parent)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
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
            .find(|precondition| precondition.resource_key == resource)
            .map(|precondition| precondition.digest.clone())
            .ok_or_else(|| ServctlError::invalid_input("recovery resource is missing"))?;
        let path = self
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material")
            .join(format!("{index:04}.bin"));
        let bytes = self.read_path(&path)?;
        if digest(&bytes) != expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }
}

impl MutationBackend for HostnameBackend {
    fn inspect(
        &mut self,
        _plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        Ok(self.read_state()?.fingerprints())
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        self.validate_plan(plan)?;
        let current = self.read_consistent_state()?;
        self.ensure_preconditions(plan, &current)?;
        let resources = vec![
            recovery_resource(
                STATIC_RESOURCE,
                &self.native_path(STATIC_RESOURCE),
                &current.static_bytes,
            ),
            recovery_resource(
                KERNEL_RESOURCE,
                &self.native_path(KERNEL_RESOURCE),
                &current.kernel_bytes,
            ),
            recovery_resource(
                HOSTS_RESOURCE,
                &self.native_path(HOSTS_RESOURCE),
                &current.hosts_bytes,
            ),
        ];
        RecoveryMaterial::new(plan.operation_id.clone(), resources)
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let desired = self.validate_plan(plan)?;
        self.authorize_execution(plan, context)?;
        let current = self.read_state()?;
        self.ensure_preconditions(plan, &current)?;
        if current.static_hostname != current.kernel_hostname {
            return Err(ServctlError::unsupported(
                "refusing to apply from ambiguous static/kernel state",
            ));
        }
        let desired_bytes = canonical_hostname_bytes(&desired);
        if current.static_bytes == desired_bytes && current.kernel_bytes == desired_bytes {
            return Ok(ApplyOutcome::NoChange);
        }
        if current.static_bytes != desired_bytes {
            self.write_native_file(STATIC_RESOURCE, &current.static_bytes, &desired_bytes)?;
        }
        if current.kernel_hostname != desired {
            self.run_hostname(&desired)?;
        }
        Ok(ApplyOutcome::Changed)
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        self.validate_plan(plan)?;
        let current = self.read_state()?;
        let fingerprints = current.fingerprints();
        let status = if fingerprints_match(&fingerprints, &self.desired_fingerprints(plan)) {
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
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        self.validate_plan(plan)?;
        self.authorize_execution(plan, context)?;
        let current = self.read_state()?;
        let current_fingerprints = current.fingerprints();
        let before_hosts = fingerprint_digest(&plan.preconditions, HOSTS_RESOURCE)?;
        if digest(&current.hosts_bytes) != before_hosts {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                "refusing recovery after an external /etc/hosts change",
            ));
        }
        if fingerprints_match(&current_fingerprints, &plan.preconditions) {
            return Ok(RecoveryOutcome::Restored(current_fingerprints));
        }

        let desired = self.desired_fingerprints(plan);
        let kernel_before = fingerprint_digest(&plan.preconditions, KERNEL_RESOURCE)?;
        let static_after = fingerprint_digest(&desired, STATIC_RESOURCE)?;
        let kernel_after = fingerprint_digest(&desired, KERNEL_RESOURCE)?;
        let static_digest = digest(&current.static_bytes);
        let kernel_digest = digest(&current.kernel_bytes);
        let exact_desired = static_digest == static_after && kernel_digest == kernel_after;
        let expected_partial = static_digest == static_after && kernel_digest == kernel_before;
        if !exact_desired && !expected_partial {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                "refusing recovery from external or ambiguous native state",
            ));
        }

        let previous_static_bytes = self.read_recovery_bytes(plan, 0, STATIC_RESOURCE)?;
        let previous_kernel_bytes = self.read_recovery_bytes(plan, 1, KERNEL_RESOURCE)?;
        let _previous_hosts_bytes = self.read_recovery_bytes(plan, 2, HOSTS_RESOURCE)?;
        let previous_static = parse_canonical_hostname(&previous_static_bytes, STATIC_RESOURCE)?;
        let previous_kernel = parse_canonical_hostname(&previous_kernel_bytes, KERNEL_RESOURCE)?;
        if previous_static != previous_kernel {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material contains inconsistent hostnames",
            ));
        }

        if current.static_bytes != previous_static_bytes {
            self.write_native_file(
                STATIC_RESOURCE,
                &current.static_bytes,
                &previous_static_bytes,
            )?;
        }
        if current.kernel_hostname != previous_kernel {
            self.run_hostname(&previous_kernel)?;
        }
        let recovered = self.read_state()?;
        if fingerprints_match(&recovered.fingerprints(), &plan.preconditions) {
            Ok(RecoveryOutcome::Restored(recovered.fingerprints()))
        } else {
            Ok(RecoveryOutcome::Unknown)
        }
    }
}

fn fingerprint(resource: &str, bytes: &[u8]) -> StateFingerprint {
    StateFingerprint {
        resource_key: resource.to_string(),
        digest: digest(bytes),
    }
}

fn recovery_resource(resource: &str, path: &Path, bytes: &[u8]) -> RecoveryResource {
    RecoveryResource {
        resource_key: resource.to_string(),
        native_reference: path.to_string_lossy().into_owned(),
        content_digest: digest(bytes),
    }
}

fn fingerprint_digest(
    fingerprints: &[StateFingerprint],
    resource: &str,
) -> Result<String, ServctlError> {
    fingerprints
        .iter()
        .find(|fingerprint| fingerprint.resource_key == resource)
        .map(|fingerprint| fingerprint.digest.clone())
        .ok_or_else(|| ServctlError::invalid_input("state fingerprint is missing"))
}

fn fingerprints_match(current: &[StateFingerprint], expected: &[StateFingerprint]) -> bool {
    fn map(fingerprints: &[StateFingerprint]) -> BTreeMap<String, String> {
        fingerprints
            .iter()
            .map(|fingerprint| (fingerprint.resource_key.clone(), fingerprint.digest.clone()))
            .collect()
    }
    current.len() == expected.len() && map(current) == map(expected)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn canonical_hostname_bytes(hostname: &str) -> Vec<u8> {
    format!("{hostname}\n").into_bytes()
}

fn parse_canonical_hostname(bytes: &[u8], resource: &str) -> Result<String, ServctlError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native hostname is not UTF-8: {resource}"),
        )
    })?;
    let hostname = text.strip_suffix('\n').ok_or_else(|| {
        ServctlError::unsupported(format!(
            "native hostname file must contain one newline-terminated value: {resource}"
        ))
    })?;
    if hostname.contains('\n') {
        return Err(ServctlError::unsupported(format!(
            "native hostname file contains multiple values: {resource}"
        )));
    }
    validate_hostname(hostname).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native hostname is invalid in {resource}: {error}"),
        )
    })?;
    if bytes != canonical_hostname_bytes(hostname) {
        return Err(ServctlError::unsupported(format!(
            "native hostname file is not in canonical form: {resource}"
        )));
    }
    Ok(hostname.to_string())
}

pub fn validate_hostname(hostname: &str) -> Result<(), ServctlError> {
    if hostname.is_empty() || hostname.len() > 63 {
        return Err(ServctlError::invalid_input(
            "hostname must contain between 1 and 63 bytes",
        ));
    }
    if !hostname.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
    }) {
        return Err(ServctlError::invalid_input(
            "hostname may contain only lowercase ASCII letters, digits, hyphens, and dots",
        ));
    }
    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            || !label
                .bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        {
            return Err(ServctlError::invalid_input(
                "hostname labels must be non-empty and start/end with a letter or digit",
            ));
        }
    }
    Ok(())
}

fn compute_request_digest(parameters: &BTreeMap<String, String>) -> Result<String, ServctlError> {
    digest_json(&json!({
        "operation_type": HOSTNAME_OPERATION,
        "parameters": parameters,
    }))
}

fn validate_absolute_path(path: &Path) -> Result<(), ServctlError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "native path must be absolute without traversal: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn fsync_directory(path: &Path) -> Result<(), ServctlError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to open native directory for fsync: {error}"),
        )
    })?;
    file.sync_all().map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to fsync native directory: {error}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use servctl_core::{
        AccountsDirectory, AccountsReader, ConfirmationToken, CorrelationId, IdentityAttribution,
        LocalReadContext, MutationEngine, OperationOutcome, OperationReport, OperationStore,
        PackageStatus, PackageStatusReader, Principal, ReadBackends, ServicesReader, SystemInfo,
        SystemInfoReader,
    };

    use super::*;
    use crate::command::CommandOutput;

    struct FakeSystem;
    struct FakePackages;
    struct FakeServices;
    struct FakeAccounts;

    impl AccountsReader for FakeAccounts {
        fn read_accounts(&self) -> Result<AccountsDirectory, ServctlError> {
            Ok(AccountsDirectory {
                users: Vec::new(),
                groups: Vec::new(),
            })
        }
    }

    impl ServicesReader for FakeServices {
        fn read_services(&self) -> Result<Vec<servctl_core::ServiceUnitStatus>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl SystemInfoReader for FakeSystem {
        fn read_system_info(&self) -> Result<SystemInfo, ServctlError> {
            Ok(SystemInfo {
                hostname: "old-host".to_string(),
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

    #[derive(Default)]
    struct FakeState {
        calls: Vec<CommandRequest>,
        fail_hostname: bool,
        edit_hosts_on_failure: bool,
    }

    struct FakeRunner {
        root: PathBuf,
        state: Rc<RefCell<FakeState>>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            let mut state = self.state.borrow_mut();
            state.calls.push(request.clone());
            if request.program.as_path() == Path::new(HOSTNAME_COMMAND) {
                if state.fail_hostname {
                    if state.edit_hosts_on_failure {
                        fs::write(self.root.join(HOSTS_RESOURCE), b"external-edit\n").unwrap();
                    }
                    return Ok(CommandOutput {
                        code: Some(1),
                        signal: None,
                        stdout: String::new(),
                        stderr: "injected hostname failure".to_string(),
                    });
                }
                let hostname = request.args.first().cloned().ok_or_else(|| {
                    ServctlError::invalid_input("hostname command argument is missing")
                })?;
                fs::write(
                    self.root.join(KERNEL_RESOURCE),
                    canonical_hostname_bytes(&hostname),
                )
                .unwrap();
            }
            Ok(CommandOutput {
                code: Some(0),
                signal: None,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    struct TestStore {
        locked: bool,
        intent: Option<OperationPlan>,
        recovery_root: PathBuf,
        finished: Vec<OperationOutcome>,
    }

    impl TestStore {
        fn new(recovery_root: PathBuf) -> Self {
            Self {
                locked: false,
                intent: None,
                recovery_root,
                finished: Vec::new(),
            }
        }
    }

    impl OperationStore for TestStore {
        fn acquire_lock(&mut self) -> Result<(), ServctlError> {
            if self.locked {
                return Err(ServctlError::new(ErrorCode::LockBusy, "test lock is busy"));
            }
            self.locked = true;
            Ok(())
        }

        fn persist_intent(
            &mut self,
            plan: &OperationPlan,
            recovery: &RecoveryMaterial,
        ) -> Result<(), ServctlError> {
            let directory = self
                .recovery_root
                .join(plan.operation_id.as_str())
                .join("recovery/material");
            fs::create_dir_all(&directory).map_err(|error| {
                ServctlError::new(ErrorCode::StateUnavailable, error.to_string())
            })?;
            for (index, resource) in recovery.resources.iter().enumerate() {
                let bytes = fs::read(&resource.native_reference).map_err(|error| {
                    ServctlError::new(ErrorCode::StateUnavailable, error.to_string())
                })?;
                fs::write(directory.join(format!("{index:04}.bin")), bytes).map_err(|error| {
                    ServctlError::new(ErrorCode::StateUnavailable, error.to_string())
                })?;
            }
            self.intent = Some(plan.clone());
            Ok(())
        }

        fn record_step(
            &mut self,
            _operation_id: &OperationId,
            _event: servctl_core::StepEvent,
            _native_operation: &str,
            _status: Option<servctl_core::NativeStatus>,
            _error: Option<servctl_core::ErrorRecord>,
        ) -> Result<(), ServctlError> {
            Ok(())
        }

        fn record_audit(&mut self, _event: servctl_core::AuditEvent) -> Result<(), ServctlError> {
            Ok(())
        }

        fn finish(
            &mut self,
            _plan: &OperationPlan,
            outcome: OperationOutcome,
            _original_error: Option<servctl_core::ErrorRecord>,
            _recovery_error: Option<servctl_core::ErrorRecord>,
        ) -> Result<(), ServctlError> {
            self.finished.push(outcome);
            Ok(())
        }

        fn release_lock(&mut self) -> Result<(), ServctlError> {
            self.locked = false;
            Ok(())
        }

        fn intent(
            &mut self,
            _operation_id: &OperationId,
        ) -> Result<Option<OperationPlan>, ServctlError> {
            Ok(self.intent.clone())
        }

        fn get(
            &mut self,
            _operation_id: &OperationId,
        ) -> Result<Option<servctl_core::OperationRecord>, ServctlError> {
            Ok(None)
        }

        fn reconcile(
            &mut self,
            _operation_id: &OperationId,
        ) -> Result<servctl_core::OperationRecord, ServctlError> {
            Err(ServctlError::internal("not implemented in hostname tests"))
        }
    }

    struct Fixture {
        root: PathBuf,
        recovery_root: PathBuf,
        backend: Option<HostnameBackend>,
        fake: Rc<RefCell<FakeState>>,
    }

    impl Fixture {
        fn new(hostname: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "servctl-hostname-test-{}",
                OperationId::new().as_str()
            ));
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
            fs::write(
                root.join(STATIC_RESOURCE),
                canonical_hostname_bytes(hostname),
            )
            .unwrap();
            fs::write(
                root.join(KERNEL_RESOURCE),
                canonical_hostname_bytes(hostname),
            )
            .unwrap();
            fs::write(root.join(HOSTS_RESOURCE), b"127.0.0.1 localhost\n").unwrap();
            let recovery_root = root.join("operations");
            let fake = Rc::new(RefCell::new(FakeState::default()));
            let runner = FakeRunner {
                root: root.clone(),
                state: fake.clone(),
            };
            let backend = HostnameBackend::with_root_and_runner(
                root.clone(),
                recovery_root.clone(),
                Box::new(runner),
            );
            Self {
                root,
                recovery_root,
                backend: Some(backend),
                fake,
            }
        }

        fn engine(&mut self) -> MutationEngine<TestStore, HostnameBackend> {
            let store = TestStore::new(self.recovery_root.clone());
            MutationEngine::new(store, self.backend.take().unwrap())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn execute(
        engine: &mut MutationEngine<TestStore, HostnameBackend>,
        plan: &OperationPlan,
        uid: u32,
    ) -> Result<OperationReport, ServctlError> {
        let system = FakeSystem;
        let packages = FakePackages;
        let services = FakeServices;
        let accounts = FakeAccounts;
        let context = LocalReadContext::new(
            ReadBackends {
                system: &system,
                packages: &packages,
                services: &services,
                accounts: &accounts,
            },
            [Capability::SystemHostnameSet],
        );
        let principal = Principal::new(
            uid,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemHostnameSet],
        );
        let mut token = ConfirmationToken::issue(plan, "alice", 100, 50).unwrap();
        engine.execute(
            plan.clone(),
            &context,
            &principal,
            &mut token,
            110,
            CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
        )
    }

    #[test]
    fn validates_the_bounded_hostname_subset() {
        for invalid in [
            "",
            "Bad",
            "bad_name",
            "-bad",
            "bad-",
            "bad..name",
            "bad/name",
            &"a".repeat(64),
        ] {
            assert!(validate_hostname(invalid).is_err(), "accepted {invalid:?}");
        }
        validate_hostname("servctl-test.example").unwrap();
    }

    #[test]
    fn plan_binds_typed_parameters_and_preserves_hosts() {
        let fixture = Fixture::new("old-host");
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("new-host")
            .unwrap();
        assert_eq!(
            plan.parameters.get("hostname").map(String::as_str),
            Some("new-host")
        );
        plan.verify_digest().unwrap();
        assert!(plan.changes.iter().any(|change| {
            change.resource_key == HOSTS_RESOURCE && change.action == "preserve"
        }));
        assert_eq!(
            fixture
                .backend
                .as_ref()
                .unwrap()
                .read_hostname()
                .unwrap()
                .static_hostname,
            "old-host"
        );
    }

    #[test]
    fn engine_applies_and_verifies_hostname() {
        let mut fixture = Fixture::new("old-host");
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("new-host")
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert_eq!(
            fs::read_to_string(fixture.root.join(STATIC_RESOURCE)).unwrap(),
            "new-host\n"
        );
        assert_eq!(
            fs::read_to_string(fixture.root.join(KERNEL_RESOURCE)).unwrap(),
            "new-host\n"
        );
        assert_eq!(
            fs::read(fixture.root.join(HOSTS_RESOURCE)).unwrap(),
            b"127.0.0.1 localhost\n"
        );
        assert!(
            fixture
                .fake
                .borrow()
                .calls
                .iter()
                .any(|request| { request.program.as_path() == Path::new(HOSTNAME_COMMAND) })
        );
    }

    #[test]
    fn engine_recovers_a_partial_native_apply() {
        let mut fixture = Fixture::new("old-host");
        fixture.fake.borrow_mut().fail_hostname = true;
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("new-host")
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        assert_eq!(
            fs::read_to_string(fixture.root.join(STATIC_RESOURCE)).unwrap(),
            "old-host\n"
        );
        assert_eq!(
            fs::read_to_string(fixture.root.join(KERNEL_RESOURCE)).unwrap(),
            "old-host\n"
        );
    }

    #[test]
    fn stale_state_is_rejected_before_native_mutation() {
        let mut fixture = Fixture::new("old-host");
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("new-host")
            .unwrap();
        fs::write(fixture.root.join(STATIC_RESOURCE), b"external\n").unwrap();
        let mut engine = fixture.engine();
        let error = execute(&mut engine, &plan, 0).unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
        assert_eq!(
            fs::read_to_string(fixture.root.join(STATIC_RESOURCE)).unwrap(),
            "external\n"
        );
        assert!(fixture.fake.borrow().calls.is_empty());
    }

    #[test]
    fn identical_state_is_a_verified_no_change() {
        let mut fixture = Fixture::new("old-host");
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("old-host")
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::NoChange);
        assert!(fixture.fake.borrow().calls.is_empty());
    }

    #[test]
    fn unprivileged_apply_is_denied_before_native_mutation() {
        let mut fixture = Fixture::new("old-host");
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("new-host")
            .unwrap();
        let mut engine = fixture.engine();
        let error = execute(&mut engine, &plan, 1000).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
        assert_eq!(
            fs::read_to_string(fixture.root.join(STATIC_RESOURCE)).unwrap(),
            "old-host\n"
        );
        assert!(fixture.fake.borrow().calls.is_empty());
    }

    #[test]
    fn external_hosts_edit_is_not_overwritten_during_recovery() {
        let mut fixture = Fixture::new("old-host");
        fixture.fake.borrow_mut().fail_hostname = true;
        fixture.fake.borrow_mut().edit_hosts_on_failure = true;
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_set("new-host")
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert_eq!(
            fs::read(fixture.root.join(HOSTS_RESOURCE)).unwrap(),
            b"external-edit\n"
        );
    }

    #[test]
    fn symlinked_native_state_is_refused() {
        let fixture = Fixture::new("old-host");
        let target = fixture.root.join("etc/hostname-target");
        fs::write(&target, b"old-host\n").unwrap();
        fs::remove_file(fixture.root.join(STATIC_RESOURCE)).unwrap();
        std::os::unix::fs::symlink(&target, fixture.root.join(STATIC_RESOURCE)).unwrap();
        let error = fixture
            .backend
            .as_ref()
            .unwrap()
            .read_hostname()
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
    }
}
