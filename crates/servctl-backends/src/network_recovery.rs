//! Durable, operation-bound persistent recovery-unit management for M4-N4.
//!
//! The state file is created only below an existing operation recovery directory,
//! after the engine has persisted intent. It is recovery metadata, not a
//! replacement for the journal or recovery manifest.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use servctl_core::{ErrorCode, OperationId, OperationPlan, ServctlError, is_sha256};

use crate::command::{CommandRequest, CommandRunner};
use crate::native_file;

pub(crate) const SYSTEMCTL_COMMAND: &str = "/usr/bin/systemctl";
const MAX_STATE_BYTES: u64 = 64 * 1024;
const WATCHDOG_SCHEMA_VERSION: u32 = 1;
const UNIT_PREFIX: &str = "servctl-network-recovery@";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WatchdogState {
    pub schema_version: u32,
    pub operation_id: String,
    pub plan_digest: String,
    pub unit: String,
    pub armed: bool,
}

pub(crate) struct NetworkRecoveryGuard;

impl NetworkRecoveryGuard {
    pub(crate) fn unit_name(operation_id: &OperationId) -> String {
        format!("{UNIT_PREFIX}{}.timer", operation_id.as_str())
    }

    pub(crate) fn state_path(recovery_root: &Path, operation_id: &OperationId) -> PathBuf {
        recovery_root
            .join(operation_id.as_str())
            .join("recovery/watchdog.json")
    }

    pub(crate) fn read(
        recovery_root: &Path,
        require_root: bool,
        operation_id: &OperationId,
    ) -> Result<Option<WatchdogState>, ServctlError> {
        let path = Self::state_path(recovery_root, operation_id);
        let parent = path.parent().ok_or_else(|| {
            ServctlError::new(ErrorCode::StateCorrupt, "watchdog state has no parent")
        })?;
        Self::check_state_directory(recovery_root, parent, require_root)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to inspect watchdog state: {error}"),
                ));
            }
        };
        native_file::check_native_metadata(&path, &metadata, require_root)?;
        if require_root && metadata.permissions().mode() & 0o077 != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "watchdog state has unsafe permissions",
            ));
        }
        let bytes = native_file::read_native_file(&path, require_root, MAX_STATE_BYTES)?;
        let state: WatchdogState = serde_json::from_slice(&bytes).map_err(|_| {
            ServctlError::new(ErrorCode::StateCorrupt, "watchdog state is not valid JSON")
        })?;
        Self::validate_state(&state, operation_id)?;
        Ok(Some(state))
    }

    pub(crate) fn validate_state_for_plan(
        state: &WatchdogState,
        plan: &OperationPlan,
    ) -> Result<(), ServctlError> {
        Self::validate_state(state, &plan.operation_id)?;
        if state.plan_digest != plan.plan_digest || !state.armed {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "watchdog state is not bound to the approved operation plan",
            ));
        }
        Ok(())
    }

    fn validate_state(
        state: &WatchdogState,
        operation_id: &OperationId,
    ) -> Result<(), ServctlError> {
        let parsed = OperationId::parse(state.operation_id.clone()).map_err(|_| {
            ServctlError::new(ErrorCode::StateCorrupt, "watchdog operation ID is invalid")
        })?;
        if parsed != *operation_id
            || state.schema_version != WATCHDOG_SCHEMA_VERSION
            || !is_sha256(&state.plan_digest)
            || state.unit != Self::unit_name(operation_id)
            || !state.armed
        {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "watchdog state identity or policy is inconsistent",
            ));
        }
        Ok(())
    }

    pub(crate) fn arm(
        recovery_root: &Path,
        require_root: bool,
        runner: &dyn CommandRunner,
        plan: &OperationPlan,
    ) -> Result<(), ServctlError> {
        let operation_id = &plan.operation_id;
        let path = Self::state_path(recovery_root, operation_id);
        let parent = path.parent().ok_or_else(|| {
            ServctlError::new(ErrorCode::StateCorrupt, "watchdog state has no parent")
        })?;
        Self::check_state_directory(recovery_root, parent, require_root)?;
        if fs::symlink_metadata(&path).is_ok() {
            return Err(ServctlError::new(
                ErrorCode::LockBusy,
                "a watchdog is already armed for this operation",
            ));
        }
        let unit = Self::unit_name(operation_id);
        Self::ensure_unit_inactive(runner, &unit)?;
        let state = WatchdogState {
            schema_version: WATCHDOG_SCHEMA_VERSION,
            operation_id: operation_id.as_str().to_string(),
            plan_digest: plan.plan_digest.clone(),
            unit: unit.clone(),
            armed: true,
        };
        Self::write_state_new(&path, &state, require_root)?;
        // Once state is durable, any later failure remains recoverable through
        // the operation journal and the persistent unit; never hide it by
        // silently deleting the armed state.
        Self::run_sensitive(runner, SYSTEMCTL_COMMAND, &["enable", "--now", &unit])?;
        Self::ensure_unit_active(runner, &unit)
    }

    pub(crate) fn disarm(
        recovery_root: &Path,
        require_root: bool,
        runner: &dyn CommandRunner,
        operation_id: &OperationId,
    ) -> Result<(), ServctlError> {
        let state = Self::read(recovery_root, require_root, operation_id)?.ok_or_else(|| {
            ServctlError::new(ErrorCode::StateUnavailable, "watchdog state is not armed")
        })?;
        let unit = state.unit.clone();
        let disable = Self::run_sensitive(runner, SYSTEMCTL_COMMAND, &["disable", "--now", &unit]);
        // A missing/already inactive instance is a valid disarmed state. If
        // disable failed for another reason, the inactive check still has to
        // prove the desired state before we remove durable evidence.
        let _ = disable;
        Self::ensure_unit_inactive(runner, &unit)?;
        let path = Self::state_path(recovery_root, operation_id);
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to inspect watchdog state for removal: {error}"),
            )
        })?;
        native_file::check_native_metadata(&path, &metadata, require_root)?;
        fs::remove_file(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to remove watchdog state: {error}"),
            )
        })?;
        Ok(())
    }

    fn ensure_unit_inactive(runner: &dyn CommandRunner, unit: &str) -> Result<(), ServctlError> {
        let output = Self::run_sensitive(
            runner,
            SYSTEMCTL_COMMAND,
            &[
                "show",
                unit,
                "--property=LoadState,ActiveState,UnitFileState",
                "--no-pager",
            ],
        )?;
        if !output.success() {
            return Err(ServctlError::unsupported(format!(
                "unable to inspect recovery unit {unit}: {}",
                output.stderr.trim()
            )));
        }
        let mut load = None;
        let mut active = None;
        let mut file_state = None;
        for line in output.stdout.lines() {
            if let Some((key, value)) = line.split_once('=') {
                match key {
                    "LoadState" => load = Some(value),
                    "ActiveState" => active = Some(value),
                    "UnitFileState" => file_state = Some(value),
                    _ => {}
                }
            }
        }
        let inactive = active == Some("inactive");
        let not_enabled = matches!(
            file_state,
            None | Some("") | Some("disabled") | Some("not-found")
        );
        let load_ok = matches!(load, None | Some("loaded") | Some("not-found"));
        if inactive && not_enabled && load_ok {
            return Ok(());
        }
        Err(ServctlError::unsupported(format!(
            "recovery unit {unit} is already active or enabled; refusing to reuse it"
        )))
    }

    fn ensure_unit_active(runner: &dyn CommandRunner, unit: &str) -> Result<(), ServctlError> {
        for (argument, expected) in [("is-active", "active"), ("is-enabled", "enabled")] {
            let output = Self::run_sensitive(runner, SYSTEMCTL_COMMAND, &[argument, unit])?;
            if !output.success() || output.stdout.trim() != expected {
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!("recovery unit {unit} did not reach {expected} state"),
                ));
            }
        }
        Ok(())
    }

    fn run_sensitive(
        runner: &dyn CommandRunner,
        program: &str,
        args: &[&str],
    ) -> Result<crate::command::CommandOutput, ServctlError> {
        runner.run_sensitive(CommandRequest {
            program: PathBuf::from(program),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: MAX_STATE_BYTES as usize,
            timeout_seconds: 30,
        })
    }

    fn check_state_directory(
        recovery_root: &Path,
        directory: &Path,
        require_root: bool,
    ) -> Result<(), ServctlError> {
        let canonical_root = fs::canonicalize(recovery_root).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to resolve operation recovery root: {error}"),
            )
        })?;
        let canonical_directory = fs::canonicalize(directory).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("operation recovery directory is unavailable: {error}"),
            )
        })?;
        if !canonical_directory.starts_with(&canonical_root) || !canonical_directory.is_dir() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "watchdog state directory escapes the operation recovery root",
            ));
        }
        let metadata = fs::symlink_metadata(directory).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to inspect operation recovery directory: {error}"),
            )
        })?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "operation recovery path is not a real directory",
            ));
        }
        if require_root && (metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0) {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "operation recovery directory is not private and root-owned",
            ));
        }
        Ok(())
    }

    fn write_state_new(
        path: &Path,
        state: &WatchdogState,
        require_root: bool,
    ) -> Result<(), ServctlError> {
        let parent = path.parent().ok_or_else(|| {
            ServctlError::new(ErrorCode::StateCorrupt, "watchdog state has no parent")
        })?;
        let encoded = serde_json::to_vec(state).map_err(|error| {
            ServctlError::internal(format!("unable to encode watchdog state: {error}"))
        })?;
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut file = options.open(path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!("unable to create watchdog state: {error}"),
            )
        })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to protect watchdog state: {error}"),
                )
            })?;
        let result = (|| {
            file.write_all(&encoded).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to write watchdog state: {error}"),
                )
            })?;
            file.write_all(b"\n").map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to terminate watchdog state: {error}"),
                )
            })?;
            file.sync_all().map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateUnavailable,
                    format!("unable to fsync watchdog state: {error}"),
                )
            })?;
            native_file::fsync_directory(parent)
        })();
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        let _ = require_root;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::CommandOutput;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct FakeRunner {
        calls: Rc<RefCell<Vec<CommandRequest>>>,
        active: std::cell::Cell<bool>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(request.clone());
            let args = request.args.join(" ");
            if args.starts_with("enable ") {
                self.active.set(true);
            } else if args.starts_with("disable ") {
                self.active.set(false);
            }
            let active = self.active.get();
            let (code, stdout) = if args.starts_with("show ") {
                if active {
                    (
                        0,
                        "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n".to_string(),
                    )
                } else {
                    (
                        0,
                        "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n".to_string(),
                    )
                }
            } else if args.starts_with("enable ") || args.starts_with("disable ") {
                (0, String::new())
            } else if args.starts_with("is-active ") {
                (
                    if active { 0 } else { 3 },
                    if active { "active\n" } else { "inactive\n" }.to_string(),
                )
            } else if args.starts_with("is-enabled ") {
                (
                    if active { 0 } else { 1 },
                    if active { "enabled\n" } else { "disabled\n" }.to_string(),
                )
            } else {
                (1, String::new())
            };
            Ok(CommandOutput {
                code: Some(code),
                signal: None,
                stdout,
                stderr: String::new(),
            })
        }
    }

    fn plan() -> OperationPlan {
        let mut plan = OperationPlan {
            schema_version: servctl_core::PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: "network.networkd.address.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![servctl_core::PlannedChange {
                resource_key: "etc/systemd/network/test.network".to_string(),
                action: "set".to_string(),
                before_digest: "b".repeat(64),
                after_digest: "c".repeat(64),
                summary: "test".to_string(),
            }],
            resource_keys: vec!["etc/systemd/network/test.network".to_string()],
            preconditions: vec![servctl_core::StateFingerprint {
                resource_key: "etc/systemd/network/test.network".to_string(),
                digest: "b".repeat(64),
            }],
            capabilities: vec![servctl_core::Capability::NetworkSet],
            required_privileges: servctl_core::PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: servctl_core::VerificationPolicy::NativeReadback,
            recovery: servctl_core::RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Standard,
            summary: "test".to_string(),
            plan_digest: String::new(),
        };
        plan.plan_digest = plan.digest().unwrap();
        plan
    }

    fn fixture() -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "servctl-recovery-guard-test-{}",
            OperationId::new().as_str()
        ));
        let recovery = root.join("operations");
        fs::create_dir_all(recovery.join("recovery")).unwrap();
        (root, recovery)
    }

    #[test]
    fn arm_persists_state_before_enabling_and_disarm_removes_it() {
        let (_root, recovery) = fixture();
        let plan = plan();
        let operation_dir = recovery.join(plan.operation_id.as_str()).join("recovery");
        fs::create_dir_all(&operation_dir).unwrap();
        let calls = Rc::new(RefCell::new(Vec::new()));
        let runner = FakeRunner {
            calls: calls.clone(),
            active: std::cell::Cell::new(false),
        };
        NetworkRecoveryGuard::arm(&recovery, false, &runner, &plan).unwrap();
        let state = NetworkRecoveryGuard::read(&recovery, false, &plan.operation_id)
            .unwrap()
            .unwrap();
        NetworkRecoveryGuard::validate_state_for_plan(&state, &plan).unwrap();
        assert!(state.armed);
        NetworkRecoveryGuard::disarm(&recovery, false, &runner, &plan.operation_id).unwrap();
        assert!(
            NetworkRecoveryGuard::read(&recovery, false, &plan.operation_id)
                .unwrap()
                .is_none()
        );
        let _ = fs::remove_dir_all(_root);
    }
}
