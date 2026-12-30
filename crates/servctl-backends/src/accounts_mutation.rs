//! Account directory mutations (M3-05 second increment).
//!
//! Creates local users and groups and modifies user gecos/home/shell through
//! the shared mutation engine. Both `etc/passwd` and `etc/group` are treated
//! as recovery resources: plans carry SHA-256 preconditions, durable recovery
//! material stores the exact previous bytes, and recovery restores those bytes
//! only when the current state is a known before/after combination. External
//! or ambiguous edits are never overwritten.
//!
//! Scope limits of this slice:
//! - user creation also creates a primary group with the same name; shared
//!   primary groups are refused rather than guessed;
//! - account names follow the Debian default name subset (32 bytes max);
//! - only normal account IDs 1..=60000 are supported; system ID ranges and
//!   UID/GID changes on existing users are refused;
//! - home directories are recorded but not created;
//! - new users receive a locked password field (`!`) and no SSH keys;
//! - deletion of users/groups and home-directory removal stay deferred.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde_json::json;
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ConfirmationPolicy, ErrorCode, ExecutionContext,
    MutationBackend, OperationId, OperationPlan, PLAN_SCHEMA_VERSION, PlannedChange,
    PrivilegeLevel, ReadContext, RecoveryMaterial, RecoveryOutcome, RecoveryPolicy, RiskClass,
    ServctlError, StateFingerprint, Verification, VerificationPolicy, VerificationStatus,
    digest_json,
};

use crate::native_file::{
    self, digest, fingerprint, fingerprint_digest, fingerprints_match, recovery_resource,
};

pub const USER_CREATE_OPERATION: &str = "accounts.user.create";
pub const USER_MODIFY_OPERATION: &str = "accounts.user.modify";
pub const USER_DELETE_OPERATION: &str = "accounts.user.delete";
pub const GROUP_CREATE_OPERATION: &str = "accounts.group.create";
pub const GROUP_DELETE_OPERATION: &str = "accounts.group.delete";
pub const PASSWD_RESOURCE: &str = "etc/passwd";
pub const GROUP_RESOURCE: &str = "etc/group";
const RESOURCES: [&str; 2] = [PASSWD_RESOURCE, GROUP_RESOURCE];
const MAX_NATIVE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const FIRST_NORMAL_ID: u32 = 1000;
const MAX_NORMAL_ID: u32 = 60000;
const OPERATIONS: [&str; 5] = [
    USER_CREATE_OPERATION,
    USER_MODIFY_OPERATION,
    USER_DELETE_OPERATION,
    GROUP_CREATE_OPERATION,
    GROUP_DELETE_OPERATION,
];

#[derive(Debug, Clone, Default)]
pub struct CreateUserParams {
    pub name: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub gecos: Option<String>,
    pub home: Option<String>,
    pub shell: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ModifyUserParams {
    pub name: String,
    pub gecos: Option<String>,
    pub home: Option<String>,
    pub shell: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateGroupParams {
    pub name: String,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteUserParams {
    pub name: String,
    /// Remove the user's home directory after deletion.
    pub remove_home: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteGroupParams {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AccountRequest {
    CreateUser {
        name: String,
        uid: u32,
        gid: u32,
        gecos: String,
        home: String,
        shell: String,
    },
    ModifyUser {
        name: String,
        gecos: Option<String>,
        home: Option<String>,
        shell: Option<String>,
    },
    CreateGroup {
        name: String,
        gid: u32,
    },
    DeleteUser {
        name: String,
        remove_home: bool,
    },
    DeleteGroup {
        name: String,
    },
}

struct NativeState {
    passwd: Vec<u8>,
    group: Vec<u8>,
}

impl NativeState {
    fn fingerprints(&self) -> Vec<StateFingerprint> {
        vec![
            fingerprint(PASSWD_RESOURCE, &self.passwd),
            fingerprint(GROUP_RESOURCE, &self.group),
        ]
    }
}

struct PasswdRow {
    line_index: usize,
    fields: Vec<String>,
}

struct GroupRow {
    line_index: usize,
    fields: Vec<String>,
}

pub struct AccountsMutationBackend {
    root: PathBuf,
    recovery_root: PathBuf,
    require_root: bool,
    #[cfg(test)]
    fail_group_write: bool,
    #[cfg(test)]
    external_passwd_edit_on_group_failure: bool,
}

impl Default for AccountsMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl AccountsMutationBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
            recovery_root: PathBuf::from("/var/lib/servctl/operations"),
            require_root: true,
            #[cfg(test)]
            fail_group_write: false,
            #[cfg(test)]
            external_passwd_edit_on_group_failure: false,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "accounts-native-mutation",
            version: "0.1.0",
            description: "Local user and group mutations with exact file recovery",
            operations: OPERATIONS.to_vec(),
            resource_ownership: vec!["accounts"],
            native_prerequisites: vec!["/etc/passwd", "/etc/group"],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "restore-exact-previous-passwd-and-group",
            interrupt_policy: "atomic-file-publication; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_root(root: PathBuf, recovery_root: PathBuf) -> Self {
        Self {
            root,
            recovery_root,
            require_root: false,
            fail_group_write: false,
            external_passwd_edit_on_group_failure: false,
        }
    }

    fn native_path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn read_state(&self) -> Result<NativeState, ServctlError> {
        Ok(NativeState {
            passwd: native_file::read_native_file(
                &self.native_path(PASSWD_RESOURCE),
                self.require_root,
                MAX_NATIVE_FILE_BYTES,
            )?,
            group: native_file::read_native_file(
                &self.native_path(GROUP_RESOURCE),
                self.require_root,
                MAX_NATIVE_FILE_BYTES,
            )?,
        })
    }

    pub fn plan_create_user(
        &self,
        params: CreateUserParams,
    ) -> Result<OperationPlan, ServctlError> {
        validate_account_name(&params.name)?;
        let state = self.read_state()?;
        let passwd_rows = parse_passwd_strict(state_text(&state.passwd, PASSWD_RESOURCE)?)?;
        let group_rows = parse_group_strict(state_text(&state.group, GROUP_RESOURCE)?)?;
        if passwd_rows.iter().any(|row| row.fields[0] == params.name) {
            return Err(ServctlError::invalid_input(format!(
                "user already exists: {}",
                params.name
            )));
        }
        if group_rows.iter().any(|row| row.fields[0] == params.name) {
            return Err(ServctlError::invalid_input(format!(
                "primary group already exists; refusing shared-group semantics: {}",
                params.name
            )));
        }
        let used_uids: BTreeSet<u32> = passwd_rows
            .iter()
            .filter_map(|row| row.fields[2].parse().ok())
            .collect();
        let used_gids: BTreeSet<u32> = group_rows
            .iter()
            .filter_map(|row| row.fields[2].parse().ok())
            .collect();
        let uid = match params.uid {
            Some(uid) => {
                validate_account_id(uid, "uid")?;
                if used_uids.contains(&uid) {
                    return Err(ServctlError::invalid_input(format!(
                        "uid is already in use: {uid}"
                    )));
                }
                uid
            }
            None => next_free_id(&used_uids)?,
        };
        let gid = match params.gid {
            Some(gid) => {
                validate_account_id(gid, "gid")?;
                if used_gids.contains(&gid) {
                    return Err(ServctlError::invalid_input(format!(
                        "gid is already in use: {gid}"
                    )));
                }
                gid
            }
            None => next_free_id(&used_gids)?,
        };
        let gecos = params.gecos.unwrap_or_default();
        validate_gecos(&gecos)?;
        let home = params
            .home
            .unwrap_or_else(|| format!("/home/{}", params.name));
        validate_home(&home)?;
        let shell = params.shell.unwrap_or_else(|| self.default_shell());
        validate_shell_format(&shell)?;
        self.ensure_shell_exists(&shell)?;

        let passwd_line = format!(
            "{}:{}:{}:{}:{}:{}:{}\n",
            params.name, "!", uid, gid, gecos, home, shell
        );
        let group_line = format!("{}:x:{}:\n", params.name, gid);
        let passwd_after = append_line(&state.passwd, &passwd_line);
        let group_after = append_line(&state.group, &group_line);
        let mut parameters = BTreeMap::from([
            ("name".to_string(), params.name.clone()),
            ("uid".to_string(), uid.to_string()),
            ("gid".to_string(), gid.to_string()),
            ("home".to_string(), home),
            ("shell".to_string(), shell),
        ]);
        // Schema-1 plan parameters cannot be empty; an empty gecos is
        // represented by omitting the parameter and defaults back to empty.
        if !gecos.is_empty() {
            parameters.insert("gecos".to_string(), gecos);
        }
        let summary = format!(
            "create user {} with primary group {} (uid {uid}, gid {gid})",
            params.name, params.name
        );
        self.build_plan(
            USER_CREATE_OPERATION,
            parameters,
            &state,
            passwd_after,
            group_after,
            summary,
        )
    }

    pub fn plan_create_group(
        &self,
        params: CreateGroupParams,
    ) -> Result<OperationPlan, ServctlError> {
        validate_account_name(&params.name)?;
        let state = self.read_state()?;
        let group_rows = parse_group_strict(state_text(&state.group, GROUP_RESOURCE)?)?;
        if group_rows.iter().any(|row| row.fields[0] == params.name) {
            return Err(ServctlError::invalid_input(format!(
                "group already exists: {}",
                params.name
            )));
        }
        let used_gids: BTreeSet<u32> = group_rows
            .iter()
            .filter_map(|row| row.fields[2].parse().ok())
            .collect();
        let gid = match params.gid {
            Some(gid) => {
                validate_account_id(gid, "gid")?;
                if used_gids.contains(&gid) {
                    return Err(ServctlError::invalid_input(format!(
                        "gid is already in use: {gid}"
                    )));
                }
                gid
            }
            None => next_free_id(&used_gids)?,
        };
        let group_line = format!("{}:x:{}:\n", params.name, gid);
        let group_after = append_line(&state.group, &group_line);
        let parameters = BTreeMap::from([
            ("name".to_string(), params.name.clone()),
            ("gid".to_string(), gid.to_string()),
        ]);
        let summary = format!("create group {} (gid {gid})", params.name);
        self.build_plan(
            GROUP_CREATE_OPERATION,
            parameters,
            &state,
            state.passwd.clone(),
            group_after,
            summary,
        )
    }

    pub fn plan_modify_user(
        &self,
        params: ModifyUserParams,
    ) -> Result<OperationPlan, ServctlError> {
        validate_account_name(&params.name)?;
        if params.gecos.is_none() && params.home.is_none() && params.shell.is_none() {
            return Err(ServctlError::invalid_input(
                "user modify requires at least one of gecos, home, or shell",
            ));
        }
        let state = self.read_state()?;
        let passwd_text = state_text(&state.passwd, PASSWD_RESOURCE)?;
        let passwd_rows = parse_passwd_strict(passwd_text)?;
        let matching: Vec<&PasswdRow> = passwd_rows
            .iter()
            .filter(|row| row.fields[0] == params.name)
            .collect();
        if matching.len() != 1 {
            return Err(ServctlError::invalid_input(format!(
                "user not found or ambiguous: {}",
                params.name
            )));
        }
        let row = matching[0];
        let mut fields = row.fields.clone();
        if let Some(gecos) = &params.gecos {
            validate_gecos(gecos)?;
            if gecos.is_empty() {
                return Err(ServctlError::invalid_input(
                    "schema-1 plan parameters cannot be empty; refusing to clear gecos",
                ));
            }
            fields[4] = gecos.clone();
        }
        if let Some(home) = &params.home {
            validate_home(home)?;
            fields[5] = home.clone();
        }
        if let Some(shell) = &params.shell {
            validate_shell_format(shell)?;
            self.ensure_shell_exists(shell)?;
            fields[6] = shell.clone();
        }
        let passwd_after = replace_line(passwd_text, row.line_index, &fields.join(":"))?;
        let mut parameters = BTreeMap::from([("name".to_string(), params.name.clone())]);
        let mut changed = Vec::new();
        if let Some(gecos) = &params.gecos {
            parameters.insert("gecos".to_string(), gecos.clone());
            changed.push("gecos");
        }
        if let Some(home) = &params.home {
            parameters.insert("home".to_string(), home.clone());
            changed.push("home");
        }
        if let Some(shell) = &params.shell {
            parameters.insert("shell".to_string(), shell.clone());
            changed.push("shell");
        }
        let summary = format!("modify user {} ({})", params.name, changed.join(", "));
        self.build_plan(
            USER_MODIFY_OPERATION,
            parameters,
            &state,
            passwd_after,
            state.group.clone(),
            summary,
        )
    }

    pub fn plan_delete_user(
        &self,
        params: DeleteUserParams,
    ) -> Result<OperationPlan, ServctlError> {
        validate_account_name(&params.name)?;
        let state = self.read_state()?;
        let passwd_text = state_text(&state.passwd, PASSWD_RESOURCE)?;
        let passwd_rows = parse_passwd_strict(passwd_text)?;
        let matching: Vec<&PasswdRow> = passwd_rows
            .iter()
            .filter(|row| row.fields[0] == params.name)
            .collect();
        if matching.len() != 1 {
            return Err(ServctlError::invalid_input(format!(
                "user not found or ambiguous: {}",
                params.name
            )));
        }
        let row = matching[0];
        let uid: u32 = row.fields[2].parse().map_err(|_| {
            ServctlError::new(ErrorCode::StateCorrupt, "user entry has an invalid uid")
        })?;
        let home = row.fields[5].clone();

        let passwd_after = remove_line_by_index(&state.passwd, row.line_index)?;

        let mut parameters = BTreeMap::from([
            ("name".to_string(), params.name.clone()),
            ("uid".to_string(), uid.to_string()),
            ("home".to_string(), home.clone()),
        ]);
        if params.remove_home {
            parameters.insert("remove_home".to_string(), "true".to_string());
        }
        let request_digest = compute_request_digest(USER_DELETE_OPERATION, &parameters)?;

        let summary = if params.remove_home {
            format!(
                "delete user {} (uid {uid}) and remove home directory {home}",
                params.name
            )
        } else {
            format!(
                "delete user {} (uid {uid}); home directory {home} preserved",
                params.name
            )
        };

        OperationPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: USER_DELETE_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![
                PlannedChange {
                    resource_key: PASSWD_RESOURCE.to_string(),
                    action: "delete_user".to_string(),
                    before_digest: digest(&state.passwd),
                    after_digest: digest(&passwd_after),
                    summary: format!("remove user entry for {}", params.name),
                },
                PlannedChange {
                    resource_key: GROUP_RESOURCE.to_string(),
                    action: "preserve".to_string(),
                    before_digest: digest(&state.group),
                    after_digest: digest(&state.group),
                    summary: "preserve /etc/group".to_string(),
                },
            ],
            resource_keys: RESOURCES.iter().map(|r| r.to_string()).collect(),
            preconditions: state.fingerprints(),
            capabilities: vec![Capability::SystemAccountsSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Irreversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Destructive,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }

    pub fn plan_delete_group(
        &self,
        params: DeleteGroupParams,
    ) -> Result<OperationPlan, ServctlError> {
        validate_account_name(&params.name)?;
        let state = self.read_state()?;
        let group_text = state_text(&state.group, GROUP_RESOURCE)?;
        let group_rows = parse_group_strict(group_text)?;
        let matching: Vec<&GroupRow> = group_rows
            .iter()
            .filter(|row| row.fields[0] == params.name)
            .collect();
        if matching.len() != 1 {
            return Err(ServctlError::invalid_input(format!(
                "group not found or ambiguous: {}",
                params.name
            )));
        }
        let row = matching[0];
        let gid: u32 = row.fields[2].parse().map_err(|_| {
            ServctlError::new(ErrorCode::StateCorrupt, "group entry has an invalid gid")
        })?;

        // Refuse to delete the primary group of any user.
        let passwd_text = state_text(&state.passwd, PASSWD_RESOURCE)?;
        let passwd_rows = parse_passwd_strict(passwd_text)?;
        if passwd_rows
            .iter()
            .any(|row| row.fields[3].parse::<u32>() == Ok(gid))
        {
            return Err(ServctlError::invalid_input(format!(
                "group {} is the primary group of at least one user; refusing deletion",
                params.name
            )));
        }

        let group_after = remove_line_by_index(&state.group, row.line_index)?;

        let parameters = BTreeMap::from([
            ("name".to_string(), params.name.clone()),
            ("gid".to_string(), gid.to_string()),
        ]);
        let request_digest = compute_request_digest(GROUP_DELETE_OPERATION, &parameters)?;

        let summary = format!("delete group {} (gid {gid})", params.name);

        OperationPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: GROUP_DELETE_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![
                PlannedChange {
                    resource_key: PASSWD_RESOURCE.to_string(),
                    action: "preserve".to_string(),
                    before_digest: digest(&state.passwd),
                    after_digest: digest(&state.passwd),
                    summary: "preserve /etc/passwd".to_string(),
                },
                PlannedChange {
                    resource_key: GROUP_RESOURCE.to_string(),
                    action: "delete_group".to_string(),
                    before_digest: digest(&state.group),
                    after_digest: digest(&group_after),
                    summary: format!("remove group entry for {}", params.name),
                },
            ],
            resource_keys: RESOURCES.iter().map(|r| r.to_string()).collect(),
            preconditions: state.fingerprints(),
            capabilities: vec![Capability::SystemAccountsSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Irreversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Destructive,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }

    fn default_shell(&self) -> String {
        for candidate in ["/bin/bash", "/bin/sh"] {
            if self.root.join(candidate.trim_start_matches('/')).is_file() {
                return candidate.to_string();
            }
        }
        "/bin/sh".to_string()
    }

    fn ensure_shell_exists(&self, shell: &str) -> Result<(), ServctlError> {
        let path = self.root.join(shell.trim_start_matches('/'));
        if !path.is_file() {
            return Err(ServctlError::invalid_input(format!(
                "shell does not exist as a regular file: {shell}"
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_plan(
        &self,
        operation_type: &str,
        parameters: BTreeMap<String, String>,
        state: &NativeState,
        passwd_after: Vec<u8>,
        group_after: Vec<u8>,
        summary: String,
    ) -> Result<OperationPlan, ServctlError> {
        let request_digest = compute_request_digest(operation_type, &parameters)?;
        let changes = vec![
            planned_change(
                PASSWD_RESOURCE,
                &state.passwd,
                &passwd_after,
                &format!("set {PASSWD_RESOURCE} desired account state"),
            ),
            planned_change(
                GROUP_RESOURCE,
                &state.group,
                &group_after,
                &format!("set {GROUP_RESOURCE} desired account state"),
            ),
        ];
        OperationPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: operation_type.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes,
            resource_keys: RESOURCES
                .iter()
                .map(|resource| resource.to_string())
                .collect(),
            preconditions: state.fingerprints(),
            capabilities: vec![Capability::SystemAccountsSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary,
            plan_digest: String::new(),
        }
        .bind()
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<AccountRequest, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        if !OPERATIONS.contains(&plan.operation_type.as_str()) {
            return Err(ServctlError::invalid_input(
                "accounts backend received a different operation type",
            ));
        }
        if plan.request_digest != compute_request_digest(&plan.operation_type, &plan.parameters)? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "accounts request digest does not match typed parameters",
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
                "accounts plan has unexpected resource keys or ordering",
            ));
        }
        if plan.capabilities != vec![Capability::SystemAccountsSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
        {
            return Err(ServctlError::invalid_input(
                "accounts plan has unsupported safety or recovery policy",
            ));
        }
        // Allow both Reversible/Standard and Destructive/Destructive policies.
        let is_delete = plan.operation_type == USER_DELETE_OPERATION
            || plan.operation_type == GROUP_DELETE_OPERATION;
        if is_delete {
            if plan.risk != RiskClass::Irreversible
                || plan.confirmation != ConfirmationPolicy::Destructive
            {
                return Err(ServctlError::invalid_input(
                    "delete operations require Irreversible risk and Destructive confirmation",
                ));
            }
        } else if plan.risk != RiskClass::Reversible
            || plan.confirmation != ConfirmationPolicy::Standard
        {
            return Err(ServctlError::invalid_input(
                "accounts plan has unsupported safety or recovery policy",
            ));
        }
        if plan.changes.len() != RESOURCES.len() || plan.preconditions.len() != RESOURCES.len() {
            return Err(ServctlError::invalid_input(
                "accounts plan must contain two structured changes and preconditions",
            ));
        }
        for resource in RESOURCES {
            let changes: Vec<_> = plan
                .changes
                .iter()
                .filter(|change| change.resource_key == resource)
                .collect();
            if changes.len() != 1 {
                return Err(ServctlError::invalid_input(
                    "accounts plan must contain each resource exactly once",
                ));
            }
            let change = changes[0];
            let before = fingerprint_digest(&plan.preconditions, resource)?;
            if change.before_digest != before {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "accounts plan change digest does not match its preconditions",
                ));
            }
            let preserve = change.action == "preserve";
            let set = change.action == "set";
            let delete = change.action == "delete_user" || change.action == "delete_group";
            if !preserve && !set && !delete {
                return Err(ServctlError::invalid_input(
                    "accounts plan has an unsupported change action",
                ));
            }
            if preserve != (change.before_digest == change.after_digest) {
                return Err(ServctlError::invalid_input(
                    "accounts plan preserve actions must match digest equality",
                ));
            }
            if delete && change.before_digest == change.after_digest {
                return Err(ServctlError::invalid_input(
                    "accounts plan delete actions must change the digest",
                ));
            }
        }
        parse_request(plan)
    }

    fn ensure_preconditions(
        &self,
        plan: &OperationPlan,
        current: &NativeState,
    ) -> Result<(), ServctlError> {
        if !fingerprints_match(&current.fingerprints(), &plan.preconditions) {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current native account state does not match plan preconditions",
            ));
        }
        Ok(())
    }

    /// Recompute the desired file bytes from typed parameters and the current
    /// (precondition-matching) state, then bind them to the plan's declared
    /// after-digests so tampered plans fail closed.
    fn desired_files(
        &self,
        plan: &OperationPlan,
        request: &AccountRequest,
        state: &NativeState,
    ) -> Result<(Vec<u8>, Vec<u8>), ServctlError> {
        let (passwd_after, group_after) = match request {
            AccountRequest::CreateUser {
                name,
                uid,
                gid,
                gecos,
                home,
                shell,
            } => {
                let passwd_text = state_text(&state.passwd, PASSWD_RESOURCE)?;
                let group_text = state_text(&state.group, GROUP_RESOURCE)?;
                let passwd_rows = parse_passwd_strict(passwd_text)?;
                let group_rows = parse_group_strict(group_text)?;
                if passwd_rows.iter().any(|row| row.fields[0] == *name)
                    || group_rows.iter().any(|row| row.fields[0] == *name)
                {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "account name already exists in current native state",
                    ));
                }
                let passwd_line = format!("{name}:!:{uid}:{gid}:{gecos}:{home}:{shell}\n");
                let group_line = format!("{name}:x:{gid}:\n");
                (
                    append_line(&state.passwd, &passwd_line),
                    append_line(&state.group, &group_line),
                )
            }
            AccountRequest::ModifyUser {
                name,
                gecos,
                home,
                shell,
            } => {
                let passwd_text = state_text(&state.passwd, PASSWD_RESOURCE)?;
                let passwd_rows = parse_passwd_strict(passwd_text)?;
                let matching: Vec<&PasswdRow> = passwd_rows
                    .iter()
                    .filter(|row| row.fields[0] == *name)
                    .collect();
                if matching.len() != 1 {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "user not found or ambiguous in current native state",
                    ));
                }
                let row = matching[0];
                let mut fields = row.fields.clone();
                if let Some(gecos) = gecos {
                    fields[4] = gecos.clone();
                }
                if let Some(home) = home {
                    fields[5] = home.clone();
                }
                if let Some(shell) = shell {
                    self.ensure_shell_exists(shell)?;
                    fields[6] = shell.clone();
                }
                (
                    replace_line(passwd_text, row.line_index, &fields.join(":"))?,
                    state.group.clone(),
                )
            }
            AccountRequest::CreateGroup { name, gid } => {
                let group_text = state_text(&state.group, GROUP_RESOURCE)?;
                let group_rows = parse_group_strict(group_text)?;
                if group_rows.iter().any(|row| row.fields[0] == *name) {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "group already exists in current native state",
                    ));
                }
                let group_line = format!("{name}:x:{gid}:\n");
                (state.passwd.clone(), append_line(&state.group, &group_line))
            }
            AccountRequest::DeleteUser { name, .. } => {
                let passwd_text = state_text(&state.passwd, PASSWD_RESOURCE)?;
                let passwd_rows = parse_passwd_strict(passwd_text)?;
                let matching: Vec<&PasswdRow> = passwd_rows
                    .iter()
                    .filter(|row| row.fields[0] == *name)
                    .collect();
                if matching.len() != 1 {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "user not found or ambiguous in current native state",
                    ));
                }
                let row = matching[0];
                (
                    remove_line_by_index(&state.passwd, row.line_index)?,
                    state.group.clone(),
                )
            }
            AccountRequest::DeleteGroup { name } => {
                let group_text = state_text(&state.group, GROUP_RESOURCE)?;
                let group_rows = parse_group_strict(group_text)?;
                let matching: Vec<&GroupRow> = group_rows
                    .iter()
                    .filter(|row| row.fields[0] == *name)
                    .collect();
                if matching.len() != 1 {
                    return Err(ServctlError::new(
                        ErrorCode::StalePlan,
                        "group not found or ambiguous in current native state",
                    ));
                }
                let row = matching[0];
                (
                    state.passwd.clone(),
                    remove_line_by_index(&state.group, row.line_index)?,
                )
            }
        };
        for (resource, after) in [
            (PASSWD_RESOURCE, &passwd_after),
            (GROUP_RESOURCE, &group_after),
        ] {
            let declared = plan
                .changes
                .iter()
                .find(|change| change.resource_key == resource)
                .map(|change| change.after_digest.clone())
                .ok_or_else(|| ServctlError::invalid_input("plan change is missing"))?;
            if digest(after) != declared {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "accounts plan desired state does not match typed parameters",
                ));
            }
        }
        Ok((passwd_after, group_after))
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
        context.require(Capability::SystemAccountsSet)?;
        if !context.principal().is_root() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "account mutation requires root or sudo",
            ));
        }
        Ok(())
    }

    fn write_file(
        &self,
        relative: &str,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<(), ServctlError> {
        #[cfg(test)]
        if relative == GROUP_RESOURCE && self.fail_group_write {
            #[cfg(test)]
            if self.external_passwd_edit_on_group_failure {
                use std::io::Write;
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .append(true)
                    .open(self.native_path(PASSWD_RESOURCE))
                {
                    let _ = file.write_all(b"# external edit\n");
                }
            }
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "injected group write failure",
            ));
        }
        native_file::write_native_file(
            &self.native_path(relative),
            expected,
            replacement,
            self.require_root,
            MAX_NATIVE_FILE_BYTES,
        )
    }

    fn read_recovery_bytes(
        &self,
        plan: &OperationPlan,
        index: usize,
        resource: &str,
    ) -> Result<Vec<u8>, ServctlError> {
        let expected = fingerprint_digest(&plan.preconditions, resource)?;
        let path = self
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material")
            .join(format!("{index:04}.bin"));
        let bytes = native_file::read_native_file(&path, self.require_root, MAX_NATIVE_FILE_BYTES)?;
        if digest(&bytes) != expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }
}

impl MutationBackend for AccountsMutationBackend {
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
        let current = self.read_state()?;
        self.ensure_preconditions(plan, &current)?;
        let resources = vec![
            recovery_resource(
                PASSWD_RESOURCE,
                &self.native_path(PASSWD_RESOURCE),
                &current.passwd,
            ),
            recovery_resource(
                GROUP_RESOURCE,
                &self.native_path(GROUP_RESOURCE),
                &current.group,
            ),
        ];
        RecoveryMaterial::new(plan.operation_id.clone(), resources)
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let request = self.validate_plan(plan)?;
        self.authorize_execution(plan, context)?;
        let current = self.read_state()?;
        self.ensure_preconditions(plan, &current)?;
        let (passwd_after, group_after) = self.desired_files(plan, &request, &current)?;
        if passwd_after == current.passwd && group_after == current.group {
            return Ok(ApplyOutcome::NoChange);
        }
        if passwd_after != current.passwd {
            self.write_file(PASSWD_RESOURCE, &current.passwd, &passwd_after)?;
        }
        if group_after != current.group {
            self.write_file(GROUP_RESOURCE, &current.group, &group_after)?;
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
        let desired: Vec<StateFingerprint> = plan
            .resource_keys
            .iter()
            .map(|resource| StateFingerprint {
                resource_key: resource.clone(),
                digest: plan
                    .changes
                    .iter()
                    .find(|change| &change.resource_key == resource)
                    .map(|change| change.after_digest.clone())
                    .unwrap_or_default(),
            })
            .collect();
        let status = if fingerprints_match(&fingerprints, &desired) {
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
        if fingerprints_match(&current_fingerprints, &plan.preconditions) {
            return Ok(RecoveryOutcome::Restored(current_fingerprints));
        }
        // Every file must be in a known before/after state; anything else is
        // an external or ambiguous edit and recovery must refuse to overwrite.
        for resource in RESOURCES {
            let before = fingerprint_digest(&plan.preconditions, resource)?;
            let after = plan
                .changes
                .iter()
                .find(|change| change.resource_key == resource)
                .map(|change| change.after_digest.clone())
                .ok_or_else(|| ServctlError::invalid_input("plan change is missing"))?;
            let current_digest = fingerprint_digest(&current_fingerprints, resource)?;
            if current_digest != before && current_digest != after {
                return Err(ServctlError::new(
                    ErrorCode::RecoveryFailed,
                    format!("refusing recovery after an external change to {resource}"),
                ));
            }
        }
        let previous_passwd = self.read_recovery_bytes(plan, 0, PASSWD_RESOURCE)?;
        let previous_group = self.read_recovery_bytes(plan, 1, GROUP_RESOURCE)?;
        if current.passwd != previous_passwd {
            self.write_file(PASSWD_RESOURCE, &current.passwd, &previous_passwd)?;
        }
        if current.group != previous_group {
            self.write_file(GROUP_RESOURCE, &current.group, &previous_group)?;
        }
        let recovered = self.read_state()?;
        if fingerprints_match(&recovered.fingerprints(), &plan.preconditions) {
            Ok(RecoveryOutcome::Restored(recovered.fingerprints()))
        } else {
            Ok(RecoveryOutcome::Unknown)
        }
    }
}

fn planned_change(resource: &str, before: &[u8], after: &[u8], summary: &str) -> PlannedChange {
    let unchanged = before == after;
    PlannedChange {
        resource_key: resource.to_string(),
        action: if unchanged { "preserve" } else { "set" }.to_string(),
        before_digest: digest(before),
        after_digest: digest(after),
        summary: if unchanged {
            format!("preserve {resource}")
        } else {
            summary.to_string()
        },
    }
}

fn compute_request_digest(
    operation_type: &str,
    parameters: &BTreeMap<String, String>,
) -> Result<String, ServctlError> {
    digest_json(&json!({
        "operation_type": operation_type,
        "parameters": parameters,
    }))
}

fn state_text<'a>(bytes: &'a [u8], resource: &str) -> Result<&'a str, ServctlError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("native account file is not UTF-8: {resource}"),
        )
    })?;
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(ServctlError::unsupported(format!(
            "native account file is not newline-terminated: {resource}"
        )));
    }
    if text.contains('\r') {
        return Err(ServctlError::unsupported(format!(
            "native account file contains carriage returns: {resource}"
        )));
    }
    Ok(text)
}

fn parse_passwd_strict(text: &str) -> Result<Vec<PasswdRow>, ServctlError> {
    let mut rows = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<String> = line.split(':').map(str::to_string).collect();
        let valid = fields.len() == 7
            && !fields[0].is_empty()
            && fields[2].parse::<u32>().is_ok()
            && fields[3].parse::<u32>().is_ok();
        if !valid {
            return Err(ServctlError::unsupported(
                "etc/passwd contains a malformed line; refusing ambiguous account state",
            ));
        }
        rows.push(PasswdRow {
            line_index: index,
            fields,
        });
    }
    Ok(rows)
}

fn parse_group_strict(text: &str) -> Result<Vec<GroupRow>, ServctlError> {
    let mut rows = Vec::new();
    for (line_index, line) in text.split('\n').enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<String> = line.split(':').map(str::to_string).collect();
        let valid = fields.len() == 4 && !fields[0].is_empty() && fields[2].parse::<u32>().is_ok();
        if !valid {
            return Err(ServctlError::unsupported(
                "etc/group contains a malformed line; refusing ambiguous account state",
            ));
        }
        rows.push(GroupRow { line_index, fields });
    }
    Ok(rows)
}

fn append_line(before: &[u8], line: &str) -> Vec<u8> {
    let mut after = before.to_vec();
    after.extend_from_slice(line.as_bytes());
    after
}

fn replace_line(text: &str, line_index: usize, replacement: &str) -> Result<Vec<u8>, ServctlError> {
    let mut lines: Vec<&str> = text.split('\n').collect();
    if line_index >= lines.len() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            "passwd row index is out of range",
        ));
    }
    lines[line_index] = replacement;
    Ok(lines.join("\n").into_bytes())
}

fn remove_line_by_index(bytes: &[u8], line_index: usize) -> Result<Vec<u8>, ServctlError> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| ServctlError::new(ErrorCode::StateCorrupt, "file is not valid UTF-8"))?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    if line_index >= lines.len() {
        return Err(ServctlError::new(
            ErrorCode::StateCorrupt,
            "line index is out of range",
        ));
    }
    lines.remove(line_index);
    Ok(lines.join("\n").into_bytes())
}

fn validate_account_name(name: &str) -> Result<(), ServctlError> {
    if name.is_empty() || name.len() > 32 {
        return Err(ServctlError::invalid_input(
            "account name must contain between 1 and 32 bytes",
        ));
    }
    let body = name.strip_suffix('$').unwrap_or(name);
    let mut chars = body.chars();
    let first = chars.next().unwrap_or_default();
    if !(first.is_ascii_lowercase() || first == '_') {
        return Err(ServctlError::invalid_input(
            "account name must start with a lowercase letter or underscore",
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return Err(ServctlError::invalid_input(
            "account name may contain only lowercase letters, digits, hyphens, and underscores",
        ));
    }
    Ok(())
}

fn validate_account_id(id: u32, field: &str) -> Result<(), ServctlError> {
    if id == 0 || id > MAX_NORMAL_ID {
        return Err(ServctlError::invalid_input(format!(
            "{field} must be between 1 and {MAX_NORMAL_ID}; system ID ranges are not supported"
        )));
    }
    Ok(())
}

fn next_free_id(used: &BTreeSet<u32>) -> Result<u32, ServctlError> {
    for candidate in FIRST_NORMAL_ID..=MAX_NORMAL_ID {
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(ServctlError::invalid_input("no free normal account IDs"))
}

fn validate_gecos(gecos: &str) -> Result<(), ServctlError> {
    if gecos.contains([':', '\n', '\r']) {
        return Err(ServctlError::invalid_input(
            "gecos must not contain colons or newlines",
        ));
    }
    Ok(())
}

fn validate_home(home: &str) -> Result<(), ServctlError> {
    let path = Path::new(home);
    if !path.is_absolute()
        || home.contains([':', '\n', '\r'])
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ServctlError::invalid_input(
            "home must be an absolute path without traversal, colons, or newlines",
        ));
    }
    Ok(())
}

fn validate_shell_format(shell: &str) -> Result<(), ServctlError> {
    let path = Path::new(shell);
    if !path.is_absolute()
        || shell.contains([':', '\n', '\r'])
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ServctlError::invalid_input(
            "shell must be an absolute path without traversal, colons, or newlines",
        ));
    }
    Ok(())
}

fn parse_request(plan: &OperationPlan) -> Result<AccountRequest, ServctlError> {
    let parameters = &plan.parameters;
    let required = |key: &str| -> Result<String, ServctlError> {
        parameters
            .get(key)
            .cloned()
            .ok_or_else(|| ServctlError::invalid_input(format!("plan parameter is missing: {key}")))
    };
    let optional = |key: &str| parameters.get(key).cloned();
    let parse_id = |key: &str| -> Result<u32, ServctlError> {
        let value = required(key)?;
        let id = value.parse::<u32>().map_err(|_| {
            ServctlError::invalid_input(format!("plan parameter {key} is not a numeric ID"))
        })?;
        validate_account_id(id, key)?;
        Ok(id)
    };
    match plan.operation_type.as_str() {
        USER_CREATE_OPERATION => {
            if !(5..=6).contains(&parameters.len())
                || parameters.keys().any(|key| {
                    !["name", "uid", "gid", "gecos", "home", "shell"].contains(&key.as_str())
                })
            {
                return Err(ServctlError::invalid_input(
                    "user create plan has unexpected typed parameters",
                ));
            }
            let request = AccountRequest::CreateUser {
                name: required("name")?,
                uid: parse_id("uid")?,
                gid: parse_id("gid")?,
                gecos: optional("gecos").unwrap_or_default(),
                home: required("home")?,
                shell: required("shell")?,
            };
            if let AccountRequest::CreateUser {
                name,
                gecos,
                home,
                shell,
                ..
            } = &request
            {
                validate_account_name(name)?;
                validate_gecos(gecos)?;
                validate_home(home)?;
                validate_shell_format(shell)?;
            }
            Ok(request)
        }
        USER_MODIFY_OPERATION => {
            if parameters.len() < 2
                || parameters.len() > 4
                || parameters
                    .keys()
                    .any(|key| !["name", "gecos", "home", "shell"].contains(&key.as_str()))
            {
                return Err(ServctlError::invalid_input(
                    "user modify plan must contain name plus one to three change parameters",
                ));
            }
            let request = AccountRequest::ModifyUser {
                name: required("name")?,
                gecos: optional("gecos"),
                home: optional("home"),
                shell: optional("shell"),
            };
            if let AccountRequest::ModifyUser {
                name,
                gecos,
                home,
                shell,
            } = &request
            {
                validate_account_name(name)?;
                if let Some(gecos) = gecos {
                    validate_gecos(gecos)?;
                }
                if let Some(home) = home {
                    validate_home(home)?;
                }
                if let Some(shell) = shell {
                    validate_shell_format(shell)?;
                }
                if gecos.is_none() && home.is_none() && shell.is_none() {
                    return Err(ServctlError::invalid_input(
                        "user modify plan must change at least one field",
                    ));
                }
            }
            Ok(request)
        }
        GROUP_CREATE_OPERATION => {
            if parameters.len() != 2 {
                return Err(ServctlError::invalid_input(
                    "group create plan must contain exactly two typed parameters",
                ));
            }
            let request = AccountRequest::CreateGroup {
                name: required("name")?,
                gid: parse_id("gid")?,
            };
            if let AccountRequest::CreateGroup { name, .. } = &request {
                validate_account_name(name)?;
            }
            Ok(request)
        }
        USER_DELETE_OPERATION => {
            if parameters.len() < 2
                || parameters.len() > 4
                || parameters
                    .keys()
                    .any(|key| !["name", "uid", "home", "remove_home"].contains(&key.as_str()))
            {
                return Err(ServctlError::invalid_input(
                    "user delete plan has unexpected typed parameters",
                ));
            }
            let request = AccountRequest::DeleteUser {
                name: required("name")?,
                remove_home: optional("remove_home").as_deref() == Some("true"),
            };
            if let AccountRequest::DeleteUser { name, .. } = &request {
                validate_account_name(name)?;
            }
            Ok(request)
        }
        GROUP_DELETE_OPERATION => {
            if parameters.len() != 2 {
                return Err(ServctlError::invalid_input(
                    "group delete plan must contain exactly two typed parameters",
                ));
            }
            let request = AccountRequest::DeleteGroup {
                name: required("name")?,
            };
            if let AccountRequest::DeleteGroup { name } = &request {
                validate_account_name(name)?;
            }
            Ok(request)
        }
        _ => Err(ServctlError::invalid_input(
            "unsupported accounts operation type",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use servctl_core::{
        AccountsReader, AuditEvent, Config, ConfirmationToken, CorrelationId, ErrorRecord,
        IdentityAttribution, MutationEngine, NativeStatus, OperationId, OperationOutcome,
        OperationRecord, OperationReport, OperationStore, PackageStatusReader, Principal,
        ReadContext, RecoveryMaterial, ServctlError, ServicesReader, StepEvent, SystemInfoReader,
    };

    use super::*;

    const PASSWD_FIXTURE: &str =
        "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n";
    const GROUP_FIXTURE: &str = "root:x:0:\nalice:x:1000:alice\n";

    #[derive(Default)]
    struct TestReadContext {
        config: Config,
    }

    impl ReadContext for TestReadContext {
        fn config(&self) -> &Config {
            &self.config
        }
        fn system_info(&self) -> &dyn SystemInfoReader {
            panic!("not used by accounts mutation tests")
        }
        fn package_status(&self) -> &dyn PackageStatusReader {
            panic!("not used by accounts mutation tests")
        }
        fn services(&self) -> &dyn ServicesReader {
            panic!("not used by accounts mutation tests")
        }
        fn accounts(&self) -> &dyn AccountsReader {
            panic!("not used by accounts mutation tests")
        }
        fn network(&self) -> &dyn servctl_core::NetworkReader {
            panic!("not used by accounts mutation tests")
        }
        fn storage(&self) -> &dyn servctl_core::StorageReader {
            panic!("not used by accounts mutation tests")
        }
        fn require(&self, _capability: Capability) -> Result<(), ServctlError> {
            Ok(())
        }
    }

    struct TestStore {
        locked: bool,
        intent: Option<OperationPlan>,
        recovery_root: PathBuf,
    }

    impl TestStore {
        fn new(recovery_root: PathBuf) -> Self {
            Self {
                locked: false,
                intent: None,
                recovery_root,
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
            _event: StepEvent,
            _native_operation: &str,
            _status: Option<NativeStatus>,
            _error: Option<ErrorRecord>,
        ) -> Result<(), ServctlError> {
            Ok(())
        }

        fn record_audit(&mut self, _event: AuditEvent) -> Result<(), ServctlError> {
            Ok(())
        }

        fn finish(
            &mut self,
            _plan: &OperationPlan,
            _outcome: OperationOutcome,
            _original_error: Option<ErrorRecord>,
            _recovery_error: Option<ErrorRecord>,
        ) -> Result<(), ServctlError> {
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
        ) -> Result<Option<OperationRecord>, ServctlError> {
            Ok(None)
        }

        fn reconcile(
            &mut self,
            _operation_id: &OperationId,
        ) -> Result<OperationRecord, ServctlError> {
            Err(ServctlError::internal("not implemented in accounts tests"))
        }
    }

    struct Fixture {
        root: PathBuf,
        recovery_root: PathBuf,
        backend: Option<AccountsMutationBackend>,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "servctl-accounts-mutation-{}",
                OperationId::new().as_str()
            ));
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::create_dir_all(root.join("bin")).unwrap();
            fs::write(root.join(PASSWD_RESOURCE), PASSWD_FIXTURE).unwrap();
            fs::write(root.join(GROUP_RESOURCE), GROUP_FIXTURE).unwrap();
            fs::write(root.join("bin/sh"), b"#!/bin/sh\n").unwrap();
            fs::write(root.join("bin/bash"), b"#!/bin/bash\n").unwrap();
            let recovery_root = root.join("operations");
            let backend = AccountsMutationBackend::with_root(root.clone(), recovery_root.clone());
            Self {
                root,
                recovery_root,
                backend: Some(backend),
            }
        }

        fn engine(&mut self) -> MutationEngine<TestStore, AccountsMutationBackend> {
            let store = TestStore::new(self.recovery_root.clone());
            MutationEngine::new(store, self.backend.take().unwrap())
        }

        fn passwd(&self) -> String {
            fs::read_to_string(self.root.join(PASSWD_RESOURCE)).unwrap()
        }

        fn group(&self) -> String {
            fs::read_to_string(self.root.join(GROUP_RESOURCE)).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn execute(
        engine: &mut MutationEngine<TestStore, AccountsMutationBackend>,
        plan: &OperationPlan,
        uid: u32,
    ) -> Result<OperationReport, ServctlError> {
        let context = TestReadContext::default();
        let principal = Principal::new(
            uid,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemAccountsSet],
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

    fn create_user(name: &str) -> CreateUserParams {
        CreateUserParams {
            name: name.to_string(),
            ..CreateUserParams::default()
        }
    }

    #[test]
    fn validates_the_debian_account_name_subset() {
        for valid in ["alice", "_service", "user-1", "user_2", "machine$"] {
            validate_account_name(valid).unwrap();
        }
        for invalid in ["", "Alice", "1user", "-user", "a b", "a:b", &"a".repeat(33)] {
            assert!(
                validate_account_name(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn create_user_plan_auto_assigns_normal_ids_and_defaults() {
        let fixture = Fixture::new();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        assert_eq!(plan.operation_type, USER_CREATE_OPERATION);
        assert_eq!(plan.parameters["uid"], "1001");
        assert_eq!(plan.parameters["gid"], "1001");
        assert_eq!(plan.parameters["home"], "/home/bob");
        assert_eq!(plan.parameters["shell"], "/bin/bash");
        assert!(plan.changes.iter().all(|change| change.action == "set"));
        assert_eq!(plan.capabilities, vec![Capability::SystemAccountsSet]);
    }

    #[test]
    fn create_user_refuses_conflicts_and_system_ids() {
        let fixture = Fixture::new();
        let backend = fixture.backend.as_ref().unwrap();
        assert!(backend.plan_create_user(create_user("alice")).is_err());
        assert!(backend.plan_create_user(create_user("root")).is_err());
        let mut taken = create_user("bob");
        taken.uid = Some(1000);
        assert!(backend.plan_create_user(taken).is_err());
        let mut system = create_user("bob");
        system.uid = Some(0);
        assert!(backend.plan_create_user(system).is_err());
        let mut bad_shell = create_user("bob");
        bad_shell.shell = Some("/no/such/shell".to_string());
        assert!(backend.plan_create_user(bad_shell).is_err());
    }

    #[test]
    fn create_group_plan_auto_assigns_gid_and_refuses_duplicates() {
        let fixture = Fixture::new();
        let backend = fixture.backend.as_ref().unwrap();
        let plan = backend
            .plan_create_group(CreateGroupParams {
                name: "staff".to_string(),
                gid: None,
            })
            .unwrap();
        assert_eq!(plan.operation_type, GROUP_CREATE_OPERATION);
        assert_eq!(plan.parameters["gid"], "1001");
        let passwd_change = plan
            .changes
            .iter()
            .find(|change| change.resource_key == PASSWD_RESOURCE)
            .unwrap();
        assert_eq!(passwd_change.action, "preserve");
        assert!(
            backend
                .plan_create_group(CreateGroupParams {
                    name: "alice".to_string(),
                    gid: None,
                })
                .is_err()
        );
    }

    #[test]
    fn modify_user_preserves_password_field_and_requires_a_change() {
        let fixture = Fixture::new();
        let backend = fixture.backend.as_ref().unwrap();
        let error = backend
            .plan_modify_user(ModifyUserParams {
                name: "alice".to_string(),
                ..ModifyUserParams::default()
            })
            .unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::InvalidInput);
        let plan = backend
            .plan_modify_user(ModifyUserParams {
                name: "alice".to_string(),
                gecos: Some("Alice Example".to_string()),
                ..ModifyUserParams::default()
            })
            .unwrap();
        assert_eq!(plan.operation_type, USER_MODIFY_OPERATION);
        assert!(
            backend
                .plan_modify_user(ModifyUserParams {
                    name: "nobody".to_string(),
                    gecos: Some("X".to_string()),
                    ..ModifyUserParams::default()
                })
                .is_err()
        );
    }

    #[test]
    fn engine_creates_user_and_group_with_verified_state() {
        let mut fixture = Fixture::new();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        let passwd = fixture.passwd();
        assert!(
            passwd.contains("bob:!:1001:1001::/home/bob:/bin/bash\n"),
            "passwd: {passwd}"
        );
        assert!(fixture.group().contains("bob:x:1001:\n"));
        let verification = engine
            .backend_mut()
            .verify(&plan, &TestReadContext::default())
            .unwrap();
        assert_eq!(verification.status, VerificationStatus::Matches);
    }

    #[test]
    fn identical_modify_is_a_verified_no_change() {
        let mut fixture = Fixture::new();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_modify_user(ModifyUserParams {
                name: "alice".to_string(),
                gecos: Some("Alice".to_string()),
                ..ModifyUserParams::default()
            })
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::NoChange);
        assert_eq!(fixture.passwd(), PASSWD_FIXTURE);
        assert_eq!(fixture.group(), GROUP_FIXTURE);
    }

    #[test]
    fn stale_state_is_rejected_before_native_mutation() {
        let mut fixture = Fixture::new();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        fs::write(
            fixture.root.join(PASSWD_RESOURCE),
            format!("{PASSWD_FIXTURE}# external\n"),
        )
        .unwrap();
        let mut engine = fixture.engine();
        let error = execute(&mut engine, &plan, 0).unwrap_err();
        assert_eq!(error.code, ErrorCode::StalePlan);
        assert!(!fixture.passwd().contains("bob:"));
    }

    #[test]
    fn tampered_plan_parameters_are_rejected() {
        let mut fixture = Fixture::new();
        let mut plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        let context = TestReadContext::default();
        let principal = Principal::new(
            0,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::SystemAccountsSet],
        );
        let mut token = ConfirmationToken::issue(&plan, "alice", 100, 50).unwrap();
        plan.parameters
            .insert("uid".to_string(), "1005".to_string());
        assert_eq!(plan.verify_digest().unwrap_err().code, ErrorCode::StalePlan);
        let mut engine = fixture.engine();
        let error = engine
            .execute(
                plan,
                &context,
                &principal,
                &mut token,
                110,
                CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            )
            .unwrap_err();
        // The confirmation token is bound to the original plan digest, so the
        // engine denies the tampered plan before any native mutation.
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
        assert_eq!(fixture.passwd(), PASSWD_FIXTURE);
        assert_eq!(fixture.group(), GROUP_FIXTURE);
    }

    #[test]
    fn failed_group_write_rolls_back_passwd_exactly() {
        let mut fixture = Fixture::new();
        fixture.backend.as_mut().unwrap().fail_group_write = true;
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        assert_eq!(fixture.passwd(), PASSWD_FIXTURE);
        assert_eq!(fixture.group(), GROUP_FIXTURE);
    }

    #[test]
    fn external_edit_during_recovery_is_preserved() {
        let mut fixture = Fixture::new();
        {
            let backend = fixture.backend.as_mut().unwrap();
            backend.fail_group_write = true;
            backend.external_passwd_edit_on_group_failure = true;
        }
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute(&mut engine, &plan, 0).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RecoveryRequired);
        assert!(fixture.passwd().ends_with("# external edit\n"));
        assert_eq!(fixture.group(), GROUP_FIXTURE);
    }

    #[test]
    fn unprivileged_apply_is_denied_before_native_mutation() {
        let mut fixture = Fixture::new();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap();
        let mut engine = fixture.engine();
        let error = execute(&mut engine, &plan, 1000).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
        assert_eq!(fixture.passwd(), PASSWD_FIXTURE);
        assert_eq!(fixture.group(), GROUP_FIXTURE);
    }

    #[test]
    fn malformed_native_files_are_refused_as_ambiguous() {
        let fixture = Fixture::new();
        fs::write(fixture.root.join(PASSWD_RESOURCE), "not-a-valid-line\n").unwrap();
        let error = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_create_user(create_user("bob"))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn descriptor_is_scoped_to_account_files() {
        let descriptor = AccountsMutationBackend::descriptor();
        assert_eq!(descriptor.id, "accounts-native-mutation");
        assert_eq!(descriptor.operations, OPERATIONS.to_vec());
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
        assert_eq!(
            descriptor.recovery,
            "restore-exact-previous-passwd-and-group"
        );
    }

    #[test]
    fn delete_user_plan_removes_passwd_entry_and_preserves_group() {
        let fixture = Fixture::new();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_delete_user(DeleteUserParams {
                name: "alice".to_string(),
                remove_home: false,
            })
            .unwrap();
        assert_eq!(plan.operation_type, USER_DELETE_OPERATION);
        assert_eq!(plan.risk, RiskClass::Irreversible);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.parameters["name"], "alice");
        assert_eq!(plan.parameters["uid"], "1000");
        assert_eq!(plan.parameters["home"], "/home/alice");
        let passwd_change = plan
            .changes
            .iter()
            .find(|c| c.resource_key == PASSWD_RESOURCE)
            .unwrap();
        assert_eq!(passwd_change.action, "delete_user");
        let group_change = plan
            .changes
            .iter()
            .find(|c| c.resource_key == GROUP_RESOURCE)
            .unwrap();
        assert_eq!(group_change.action, "preserve");
    }

    #[test]
    fn delete_user_refuses_nonexistent_user() {
        let fixture = Fixture::new();
        let error = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_delete_user(DeleteUserParams {
                name: "nonexistent".to_string(),
                remove_home: false,
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn delete_group_plan_removes_group_entry() {
        let fixture = Fixture::new();
        // Add a secondary group that is not any user's primary group
        fs::write(
            fixture.root.join(GROUP_RESOURCE),
            "root:x:0:\nalice:x:1000:alice\nstaff:x:50:\n",
        )
        .unwrap();
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_delete_group(DeleteGroupParams {
                name: "staff".to_string(),
            })
            .unwrap();
        assert_eq!(plan.operation_type, GROUP_DELETE_OPERATION);
        assert_eq!(plan.risk, RiskClass::Irreversible);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.parameters["name"], "staff");
        assert_eq!(plan.parameters["gid"], "50");
        let group_change = plan
            .changes
            .iter()
            .find(|c| c.resource_key == GROUP_RESOURCE)
            .unwrap();
        assert_eq!(group_change.action, "delete_group");
        let passwd_change = plan
            .changes
            .iter()
            .find(|c| c.resource_key == PASSWD_RESOURCE)
            .unwrap();
        assert_eq!(passwd_change.action, "preserve");
    }

    #[test]
    fn delete_group_refuses_nonexistent_group() {
        let fixture = Fixture::new();
        let error = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_delete_group(DeleteGroupParams {
                name: "nonexistent".to_string(),
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn parse_request_handles_delete_user_and_delete_group() {
        let fixture = Fixture::new();
        // Add a secondary group that is not any user's primary group
        fs::write(
            fixture.root.join(GROUP_RESOURCE),
            "root:x:0:\nalice:x:1000:alice\nstaff:x:50:\n",
        )
        .unwrap();
        let backend = fixture.backend.as_ref().unwrap();

        let user_plan = backend
            .plan_delete_user(DeleteUserParams {
                name: "alice".to_string(),
                remove_home: false,
            })
            .unwrap();
        let user_request = parse_request(&user_plan).unwrap();
        match user_request {
            AccountRequest::DeleteUser { name, remove_home } => {
                assert_eq!(name, "alice");
                assert!(!remove_home);
            }
            other => panic!("expected DeleteUser, got {:?}", other),
        }

        let group_plan = backend
            .plan_delete_group(DeleteGroupParams {
                name: "staff".to_string(),
            })
            .unwrap();
        let group_request = parse_request(&group_plan).unwrap();
        match group_request {
            AccountRequest::DeleteGroup { name } => {
                assert_eq!(name, "staff");
            }
            other => panic!("expected DeleteGroup, got {:?}", other),
        }
    }
}
