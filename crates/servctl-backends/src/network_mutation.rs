//! Plan-only systemd-networkd mutations for an explicitly servctl-owned snippet.
//!
//! The backend validates persistent ownership, active networkd binding, and
//! typed requests, then produces schema-1 plans for review. The M4-N4 backend
//! implements journaled apply/verification/recovery with an operation-bound
//! persistent watchdog, but the CLI keeps live apply disabled until the M4-N5
//! disposable-VM evidence and a separate owner authorization are complete.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::json;
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ConfirmationPolicy, ErrorCode, ExecutionContext,
    MutationBackend, MutationFlavor, OperationDetails, OperationId, OperationPlan,
    PLAN_SCHEMA_VERSION, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMaterial,
    RecoveryOutcome, RecoveryPolicy, RiskClass, ServctlError, StateFingerprint, Verification,
    VerificationPolicy, VerificationStatus, digest_json,
};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};
use crate::native_file::{
    self, digest, fingerprint, fingerprints_match, read_dir_below, recovery_resource,
};
use crate::network_recovery::NetworkRecoveryGuard;

pub const NETWORK_ADDRESS_OPERATION: &str = "network.networkd.address.set";
pub const NETWORK_ROUTE_OPERATION: &str = "network.networkd.route.set";
pub const NETWORK_DNS_OPERATION: &str = "network.networkd.dns.set";
const OPERATIONS: [&str; 3] = [
    NETWORK_ADDRESS_OPERATION,
    NETWORK_ROUTE_OPERATION,
    NETWORK_DNS_OPERATION,
];
const MAX_NETWORK_FILE_BYTES: u64 = 1024 * 1024;
const SYSTEMCTL_COMMAND: &str = "/usr/bin/systemctl";
const NETWORKCTL_COMMAND: &str = "/usr/bin/networkctl";
const SNIPPET_MARKER_LINE: &str = "# servctl-networkd-v1\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAddressParams {
    pub interface: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRouteParams {
    pub interface: String,
    pub destination: String,
    pub gateway: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDnsParams {
    pub interface: String,
    pub nameserver: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NetworkRequest {
    Address {
        interface: String,
        address: String,
    },
    Route {
        interface: String,
        destination: String,
        gateway: String,
    },
    Dns {
        interface: String,
        nameserver: String,
    },
}

impl NetworkRequest {
    fn interface(&self) -> &str {
        match self {
            Self::Address { interface, .. }
            | Self::Route { interface, .. }
            | Self::Dns { interface, .. } => interface,
        }
    }

    fn operation_type(&self) -> &'static str {
        match self {
            Self::Address { .. } => NETWORK_ADDRESS_OPERATION,
            Self::Route { .. } => NETWORK_ROUTE_OPERATION,
            Self::Dns { .. } => NETWORK_DNS_OPERATION,
        }
    }

    fn validate(&self) -> Result<(), ServctlError> {
        validate_interface(self.interface())?;
        match self {
            Self::Address { address, .. } => validate_cidr(address, "address")?,
            Self::Route {
                destination,
                gateway,
                ..
            } => {
                validate_route_destination(destination)?;
                validate_ip(gateway, "gateway")?;
            }
            Self::Dns { nameserver, .. } => validate_ip(nameserver, "nameserver")?,
        }
        Ok(())
    }

    fn parameters(&self) -> BTreeMap<String, String> {
        let mut parameters =
            BTreeMap::from([("interface".to_string(), self.interface().to_string())]);
        match self {
            Self::Address { address, .. } => {
                parameters.insert("address".to_string(), address.clone());
            }
            Self::Route {
                destination,
                gateway,
                ..
            } => {
                parameters.insert("destination".to_string(), destination.clone());
                parameters.insert("gateway".to_string(), gateway.clone());
            }
            Self::Dns { nameserver, .. } => {
                parameters.insert("nameserver".to_string(), nameserver.clone());
            }
        }
        parameters
    }

    fn summary(&self) -> String {
        match self {
            Self::Address { interface, address } => {
                format!(
                    "set networkd address {address} on {interface}; apply remains gated on M4-N5 evidence"
                )
            }
            Self::Route {
                interface,
                destination,
                gateway,
            } => format!(
                "set networkd route {destination} via {gateway} on {interface}; apply remains gated on M4-N5 evidence"
            ),
            Self::Dns {
                interface,
                nameserver,
            } => format!(
                "set networkd DNS nameserver {nameserver} on {interface}; apply remains gated on M4-N5 evidence"
            ),
        }
    }
}

#[derive(Debug)]
struct Snippet {
    lines: Vec<String>,
    address: Option<usize>,
    dns: Option<usize>,
    destination: Option<usize>,
    gateway: Option<usize>,
}

impl Snippet {
    fn render(&self, request: &NetworkRequest) -> Result<Vec<u8>, ServctlError> {
        let mut lines = self.lines.clone();
        match request {
            NetworkRequest::Address { address, .. } => {
                let index = self.address.ok_or_else(|| {
                    ServctlError::unsupported("servctl snippet has no existing Address directive")
                })?;
                lines[index] = format!("Address={address}\n");
            }
            NetworkRequest::Dns { nameserver, .. } => {
                let index = self.dns.ok_or_else(|| {
                    ServctlError::unsupported("servctl snippet has no existing DNS directive")
                })?;
                lines[index] = format!("DNS={nameserver}\n");
            }
            NetworkRequest::Route {
                destination,
                gateway,
                ..
            } => {
                let destination_index = self.destination.ok_or_else(|| {
                    ServctlError::unsupported(
                        "servctl snippet has no existing route Destination directive",
                    )
                })?;
                let gateway_index = self.gateway.ok_or_else(|| {
                    ServctlError::unsupported(
                        "servctl snippet has no existing route Gateway directive",
                    )
                })?;
                lines[destination_index] = format!("Destination={destination}\n");
                lines[gateway_index] = format!("Gateway={gateway}\n");
            }
        }
        Ok(lines.concat().into_bytes())
    }

    fn request(
        &self,
        interface: &str,
        operation_type: &str,
    ) -> Result<NetworkRequest, ServctlError> {
        let value = |index: Option<usize>, field: &str| -> Result<String, ServctlError> {
            let index = index.ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("recovery snippet has no {field} directive"),
                )
            })?;
            let line = self.lines[index].trim();
            let (_, value) = line.split_once('=').ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("recovery snippet has a malformed {field} directive"),
                )
            })?;
            Ok(value.trim().to_string())
        };
        let request = match operation_type {
            NETWORK_ADDRESS_OPERATION => NetworkRequest::Address {
                interface: interface.to_string(),
                address: value(self.address, "Address")?,
            },
            NETWORK_ROUTE_OPERATION => NetworkRequest::Route {
                interface: interface.to_string(),
                destination: value(self.destination, "Destination")?,
                gateway: value(self.gateway, "Gateway")?,
            },
            NETWORK_DNS_OPERATION => NetworkRequest::Dns {
                interface: interface.to_string(),
                nameserver: value(self.dns, "DNS")?,
            },
            _ => {
                return Err(ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "recovery material has an unsupported operation type",
                ));
            }
        };
        request.validate().map_err(|error| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "recovery snippet contains an invalid value: {}",
                    error.message
                ),
            )
        })?;
        Ok(request)
    }
}

#[derive(Debug, Clone, Deserialize)]
struct NetworkctlStatus {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "NetworkFile")]
    network_file: String,
    #[serde(rename = "Addresses", default)]
    addresses: Vec<NetworkctlAddress>,
    #[serde(rename = "Routes", default)]
    routes: Vec<NetworkctlRoute>,
    #[serde(rename = "DNS", default)]
    dns: Vec<NetworkctlDns>,
}

#[derive(Debug, Clone, Deserialize)]
struct NetworkctlAddress {
    #[serde(rename = "Family")]
    family: u8,
    #[serde(rename = "Address")]
    address: Vec<u8>,
    #[serde(rename = "PrefixLength")]
    prefix_length: u8,
}

#[derive(Debug, Clone, Deserialize)]
struct NetworkctlRoute {
    #[serde(rename = "Family")]
    family: u8,
    #[serde(rename = "Destination")]
    destination: Vec<u8>,
    #[serde(rename = "DestinationPrefixLength")]
    destination_prefix_length: u8,
    #[serde(rename = "Gateway", default)]
    gateway: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Deserialize)]
struct NetworkctlDns {
    #[serde(rename = "Family")]
    family: u8,
    #[serde(rename = "Address")]
    address: Vec<u8>,
}

struct NativeState {
    relative: String,
    before: Vec<u8>,
    snippet: Snippet,
    status: NetworkctlStatus,
}

pub struct NetworkMutationBackend {
    root: PathBuf,
    recovery_root: PathBuf,
    runner: Box<dyn CommandRunner>,
    require_root: bool,
}

impl Default for NetworkMutationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkMutationBackend {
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
            id: "networkd-native-mutation",
            version: "0.1.0",
            description: "Persistent systemd-networkd changes with operation-bound persistent recovery",
            operations: OPERATIONS.to_vec(),
            resource_ownership: vec!["etc/systemd/network"],
            native_prerequisites: vec![
                "/etc/systemd/network",
                SYSTEMCTL_COMMAND,
                NETWORKCTL_COMMAND,
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "exact-snippet-restore-plus-persistent-independent-watchdog",
            interrupt_policy: "sensitive-commands-never-generically-killed; uncertain-outcome-reconciliation",
        }
    }

    #[cfg(test)]
    fn with_root_and_runner(root: PathBuf, runner: Box<dyn CommandRunner>) -> Self {
        Self {
            recovery_root: root.join("var/lib/servctl/operations"),
            root,
            runner,
            require_root: false,
        }
    }

    pub fn plan_address(
        &self,
        params: NetworkAddressParams,
    ) -> Result<OperationPlan, ServctlError> {
        self.plan(NetworkRequest::Address {
            interface: params.interface,
            address: params.address,
        })
    }

    pub fn plan_route(&self, params: NetworkRouteParams) -> Result<OperationPlan, ServctlError> {
        self.plan(NetworkRequest::Route {
            interface: params.interface,
            destination: params.destination,
            gateway: params.gateway,
        })
    }

    pub fn plan_dns(&self, params: NetworkDnsParams) -> Result<OperationPlan, ServctlError> {
        self.plan(NetworkRequest::Dns {
            interface: params.interface,
            nameserver: params.nameserver,
        })
    }

    fn plan(&self, request: NetworkRequest) -> Result<OperationPlan, ServctlError> {
        request.validate()?;
        let state = self.read_eligible_state(request.interface())?;
        let after = state.snippet.render(&request)?;
        let parameters = request.parameters();
        let request_digest = compute_request_digest(&request, &parameters)?;
        let resource = state.relative.clone();
        let before_digest = digest(&state.before);
        let after_digest = digest(&after);
        OperationPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            operation_id: OperationId::new(),
            operation_type: request.operation_type().to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: resource.clone(),
                action: "set".to_string(),
                before_digest: before_digest.clone(),
                after_digest,
                summary: request.summary(),
            }],
            resource_keys: vec![resource.clone()],
            preconditions: vec![StateFingerprint {
                resource_key: resource,
                digest: before_digest,
            }],
            capabilities: vec![Capability::NetworkSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: request.summary(),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn read_eligible_state(&self, interface: &str) -> Result<NativeState, ServctlError> {
        let relative = snippet_relative(interface)?;
        self.ensure_no_ambiguous_claims(interface, &relative)?;
        let path = self.root.join(&relative);
        let before = native_file::read_native_file(&path, false, MAX_NETWORK_FILE_BYTES).map_err(
            |error| {
                ServctlError::unsupported(format!(
                    "eligible persistent networkd snippet is unavailable: {}",
                    error.message
                ))
            },
        )?;
        let text = std::str::from_utf8(&before)
            .map_err(|_| ServctlError::unsupported("servctl networkd snippet is not UTF-8"))?;
        let snippet = parse_snippet(text, interface)?;
        let status = self.ensure_active_binding(interface, &relative)?;
        Ok(NativeState {
            relative,
            before,
            snippet,
            status,
        })
    }

    fn ensure_active_binding(
        &self,
        interface: &str,
        relative: &str,
    ) -> Result<NetworkctlStatus, ServctlError> {
        let active = self.run_native(SYSTEMCTL_COMMAND, &["is-active", "systemd-networkd"])?;
        if active.trim() != "active" {
            return Err(ServctlError::unsupported(
                "systemd-networkd is not active; network mutation planning is refused",
            ));
        }
        // Debian 13's human-readable status does not include a consistent
        // `on INTERFACE` suffix or route gateways. Its JSON status is the
        // stable native readback boundary for addresses, routes, and DNS.
        let encoded = self.run_native(
            NETWORKCTL_COMMAND,
            &["status", interface, "--json=short", "--no-pager"],
        )?;
        let status: NetworkctlStatus = serde_json::from_str(&encoded)
            .map_err(|_| ServctlError::unsupported("networkctl returned an invalid JSON status"))?;
        let expected_file = format!("/{relative}");
        if status.name != interface || status.network_file != expected_file {
            return Err(ServctlError::unsupported(
                "networkd is not bound to the eligible persistent snippet; refusing ambiguous target",
            ));
        }
        Ok(status)
    }

    fn run_native(&self, program: &str, args: &[&str]) -> Result<String, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(program),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: MAX_NETWORK_FILE_BYTES as usize,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::unsupported(format!(
                "native network ownership check failed: {}",
                output.stderr.trim()
            )));
        }
        Ok(output.stdout)
    }

    fn ensure_no_ambiguous_claims(
        &self,
        interface: &str,
        eligible_relative: &str,
    ) -> Result<(), ServctlError> {
        let eligible_path = fs::canonicalize(self.root.join(eligible_relative)).map_err(|_| {
            ServctlError::unsupported("eligible persistent networkd snippet does not exist")
        })?;
        for directory in [
            "etc/systemd/network",
            "run/systemd/network",
            "lib/systemd/network",
            "usr/lib/systemd/network",
        ] {
            if !self.root.join(directory).exists() {
                continue;
            }
            let entries = read_dir_below(&self.root, directory).map_err(|error| {
                ServctlError::unsupported(format!(
                    "unable to inspect networkd configuration directory: {}",
                    error.message
                ))
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    ServctlError::unsupported(format!(
                        "unable to enumerate networkd configuration: {error}"
                    ))
                })?;
                let path = entry.path();
                if path.extension().and_then(|extension| extension.to_str()) != Some("network") {
                    continue;
                }
                let metadata = fs::symlink_metadata(&path).map_err(|error| {
                    ServctlError::unsupported(format!(
                        "unable to inspect networkd configuration metadata: {error}"
                    ))
                })?;
                if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                    return Err(ServctlError::unsupported(
                        "networkd configuration contains a non-regular or symlinked file",
                    ));
                }
                let bytes = native_file::read_native_file(&path, false, MAX_NETWORK_FILE_BYTES)
                    .map_err(|error| {
                        ServctlError::unsupported(format!(
                            "unable to read networkd configuration safely: {}",
                            error.message
                        ))
                    })?;
                let content = std::str::from_utf8(&bytes).map_err(|_| {
                    ServctlError::unsupported("networkd configuration is not UTF-8")
                })?;
                let canonical = fs::canonicalize(&path).map_err(|error| {
                    ServctlError::unsupported(format!(
                        "unable to resolve networkd configuration path: {error}"
                    ))
                })?;
                if canonical == eligible_path {
                    continue;
                }
                let names = match_claims(content);
                let claims_target = names
                    .iter()
                    .any(|name| name == interface || glob_matches(name, interface));
                let ambiguous_without_name = names.is_empty()
                    && (directory.starts_with("etc/") || directory.starts_with("run/"));
                if claims_target || ambiguous_without_name {
                    return Err(ServctlError::unsupported(format!(
                        "networkd interface {interface} has wildcard, generated, or conflicting ownership in {}",
                        path.display()
                    )));
                }
            }
        }
        Ok(())
    }
}

impl NetworkMutationBackend {
    fn validate_network_plan(&self, plan: &OperationPlan) -> Result<NetworkRequest, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let request = network_request_from_plan(plan)?;
        if plan.operation_type != request.operation_type() {
            return Err(ServctlError::invalid_input(
                "network backend received a different operation type",
            ));
        }
        if plan.request_digest != compute_request_digest(&request, &plan.parameters)? {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "network request digest does not match typed parameters",
            ));
        }
        let relative = snippet_relative(request.interface())?;
        if plan.resource_keys != vec![relative.clone()] {
            return Err(ServctlError::invalid_input(
                "network plan must contain exactly one eligible snippet resource",
            ));
        }
        if plan.capabilities != vec![Capability::NetworkSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != RiskClass::Recoverable
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != ConfirmationPolicy::Standard
        {
            return Err(ServctlError::invalid_input(
                "network plan has unsupported safety or recovery policy",
            ));
        }
        if plan.changes.len() != 1 || plan.preconditions.len() != 1 {
            return Err(ServctlError::invalid_input(
                "network plan must contain one change and one precondition",
            ));
        }
        let change = &plan.changes[0];
        if change.resource_key != relative
            || change.action != "set"
            || plan.preconditions[0].resource_key != relative
            || change.before_digest != plan.preconditions[0].digest
        {
            return Err(ServctlError::invalid_input(
                "network plan has inconsistent resource fingerprints",
            ));
        }
        Ok(request)
    }

    fn ensure_network_preconditions(
        &self,
        plan: &OperationPlan,
        state: &NativeState,
    ) -> Result<(), ServctlError> {
        let current = vec![fingerprint(&state.relative, &state.before)];
        if !fingerprints_match(&current, &plan.preconditions) {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current networkd snippet does not match plan preconditions",
            ));
        }
        Ok(())
    }

    fn desired_network_fingerprints(&self, plan: &OperationPlan) -> Vec<StateFingerprint> {
        plan.resource_keys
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
            .collect()
    }

    fn authorize_network_execution(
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
        context.require(Capability::NetworkSet)?;
        if !context.principal().is_root() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "network mutation requires root or sudo",
            ));
        }
        Ok(())
    }

    fn write_network_file(
        &self,
        relative: &str,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<(), ServctlError> {
        native_file::write_native_file(
            &self.root.join(relative),
            expected,
            replacement,
            self.require_root,
            MAX_NETWORK_FILE_BYTES,
        )
    }

    fn read_network_recovery_bytes(&self, plan: &OperationPlan) -> Result<Vec<u8>, ServctlError> {
        let expected = plan
            .preconditions
            .first()
            .map(|precondition| precondition.digest.clone())
            .ok_or_else(|| ServctlError::invalid_input("network recovery resource is missing"))?;
        let path = self
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material/0000.bin");
        let bytes =
            native_file::read_native_file(&path, self.require_root, MAX_NETWORK_FILE_BYTES)?;
        if digest(&bytes) != expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable network recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }

    fn run_network_command(&self, args: &[&str]) -> Result<String, ServctlError> {
        let output = self.runner.run_sensitive(CommandRequest {
            program: PathBuf::from(NETWORKCTL_COMMAND),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: MAX_NETWORK_FILE_BYTES as usize,
            timeout_seconds: 30,
        })?;
        if output.success() {
            return Ok(output.stdout);
        }
        Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            format!(
                "networkctl could not confirm the requested reconfiguration: {}",
                output.stderr.trim()
            ),
        ))
    }

    fn reload_network(&self, interface: &str) -> Result<(), ServctlError> {
        // Debian 13 networkctl has no --no-reconfigure option. reload applies
        // changed .network/.netdev files; the following command explicitly
        // targets the named interface for the final verification boundary.
        self.run_network_command(&["reload"])?;
        self.run_network_command(&["reconfigure", interface])?;
        Ok(())
    }

    fn arm_recovery(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        NetworkRecoveryGuard::arm(
            &self.recovery_root,
            self.require_root,
            self.runner.as_ref(),
            plan,
        )
    }

    fn disarm_recovery(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        let operation_id = plan.recovery_of.as_ref().unwrap_or(&plan.operation_id);
        // A stale-plan or precondition refusal can happen before arm_recovery.
        // Recovery has already verified the previous file and runtime state at
        // this point, so a missing watchdog is a valid idempotent disarm.
        match NetworkRecoveryGuard::read(&self.recovery_root, self.require_root, operation_id)? {
            Some(_) => NetworkRecoveryGuard::disarm(
                &self.recovery_root,
                self.require_root,
                self.runner.as_ref(),
                operation_id,
            ),
            None => Ok(()),
        }
    }

    /// Return whether this operation still has a bound persistent watchdog.
    pub fn recovery_armed(&self, plan: &OperationPlan) -> Result<bool, ServctlError> {
        match NetworkRecoveryGuard::read(
            &self.recovery_root,
            self.require_root,
            &plan.operation_id,
        )? {
            Some(state) => {
                NetworkRecoveryGuard::validate_state_for_plan(&state, plan)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Ensure the persistent watchdog exists and is bound to this exact plan.
    pub fn ensure_recovery_armed(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        let state =
            NetworkRecoveryGuard::read(&self.recovery_root, self.require_root, &plan.operation_id)?
                .ok_or_else(|| {
                    ServctlError::new(ErrorCode::StateUnavailable, "watchdog state is not armed")
                })?;
        NetworkRecoveryGuard::validate_state_for_plan(&state, plan)
    }

    /// Verify the restored file and the previous runtime values from durable
    /// recovery material. This is used by the persistent recovery service and
    /// by the explicit operator disarm command.
    pub fn recovery_readback_matches(&self, plan: &OperationPlan) -> Result<bool, ServctlError> {
        let request = self.validate_network_plan(plan)?;
        let state = self.read_eligible_state(request.interface())?;
        let previous_bytes = self.read_network_recovery_bytes(plan)?;
        let previous_text = std::str::from_utf8(&previous_bytes).map_err(|_| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "network recovery material is not UTF-8",
            )
        })?;
        let previous_snippet =
            parse_snippet(previous_text, request.interface()).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("network recovery material is invalid: {}", error.message),
                )
            })?;
        let previous_request =
            previous_snippet.request(request.interface(), request.operation_type())?;
        let current = vec![fingerprint(&state.relative, &state.before)];
        Ok(fingerprints_match(&current, &plan.preconditions)
            && runtime_matches(&previous_request, &state.status))
    }

    /// Validate a terminal network operation and its clean readback before
    /// disarming its persistent watchdog. CLI and TUI both use this method so
    /// the safety gate cannot drift between interfaces.
    pub fn disarm_operation_recovery_checked(
        &mut self,
        details: &OperationDetails,
        context: &dyn ReadContext,
    ) -> Result<(), ServctlError> {
        let original = details.plan.as_ref().ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "network recovery requires durable operation intent",
            )
        })?;
        let flavor = MutationFlavor::from_operation_type(&original.operation_type)?;
        if flavor != MutationFlavor::Network || !details.record.phase.is_terminal() {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "network recovery-disarm requires a terminal network operation",
            ));
        }
        if matches!(
            details.record.outcome,
            Some(
                servctl_core::OperationOutcome::Succeeded
                    | servctl_core::OperationOutcome::NoChange
            )
        ) {
            let verification = self.verify(original, context)?;
            if verification.status != VerificationStatus::Matches {
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    "refusing to disarm network recovery without desired runtime readback",
                ));
            }
        } else if !self.recovery_readback_matches(original)? {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "refusing to disarm network recovery without previous runtime readback",
            ));
        }
        self.disarm_operation_recovery(original)
    }

    /// Disarm only after the caller has established a clean recovery readback.
    /// The state and unit are bound to the original operation, not to a linked
    /// recovery operation.
    pub fn disarm_operation_recovery(&self, plan: &OperationPlan) -> Result<(), ServctlError> {
        let Some(state) =
            NetworkRecoveryGuard::read(&self.recovery_root, self.require_root, &plan.operation_id)?
        else {
            return Ok(());
        };
        NetworkRecoveryGuard::validate_state_for_plan(&state, plan)?;
        NetworkRecoveryGuard::disarm(
            &self.recovery_root,
            self.require_root,
            self.runner.as_ref(),
            &plan.operation_id,
        )
    }
}

impl MutationBackend for NetworkMutationBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        let request = self.validate_network_plan(plan)?;
        let state = self.read_eligible_state(request.interface())?;
        Ok(vec![fingerprint(&state.relative, &state.before)])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        let request = self.validate_network_plan(plan)?;
        let state = self.read_eligible_state(request.interface())?;
        self.ensure_network_preconditions(plan, &state)?;
        RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![recovery_resource(
                &state.relative,
                &self.root.join(&state.relative),
                &state.before,
            )],
        )
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let request = self.validate_network_plan(plan)?;
        self.authorize_network_execution(plan, context)?;
        let state = self.read_eligible_state(request.interface())?;
        self.ensure_network_preconditions(plan, &state)?;
        let desired = state.snippet.render(&request)?;
        if state.before == desired {
            return Ok(ApplyOutcome::NoChange);
        }
        // The persistent watchdog is durable before the first byte changes.
        // It is deliberately left armed after a successful apply; the recovery
        // service disarms it only after reading a clean journal outcome.
        self.arm_recovery(plan)?;
        self.write_network_file(&state.relative, &state.before, &desired)?;
        self.reload_network(request.interface())?;
        Ok(ApplyOutcome::Changed)
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let request = self.validate_network_plan(plan)?;
        let state = self.read_eligible_state(request.interface())?;
        let fingerprints = vec![fingerprint(&state.relative, &state.before)];
        let desired = self.desired_network_fingerprints(plan);
        let status = if fingerprints_match(&fingerprints, &desired)
            && runtime_matches(&request, &state.status)
        {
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
        let request = self.validate_network_plan(plan)?;
        self.authorize_network_execution(plan, context)?;
        let state = self.read_eligible_state(request.interface())?;
        let current = vec![fingerprint(&state.relative, &state.before)];
        let previous_bytes = self.read_network_recovery_bytes(plan)?;
        let previous_text = std::str::from_utf8(&previous_bytes).map_err(|_| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "network recovery material is not UTF-8",
            )
        })?;
        let previous_snippet =
            parse_snippet(previous_text, request.interface()).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("network recovery material is invalid: {}", error.message),
                )
            })?;
        let previous_request =
            previous_snippet.request(request.interface(), request.operation_type())?;
        if fingerprints_match(&current, &plan.preconditions) {
            if !runtime_matches(&previous_request, &state.status) {
                return Ok(RecoveryOutcome::Unknown);
            }
            self.disarm_recovery(plan)?;
            return Ok(RecoveryOutcome::Restored(current));
        }
        let desired = self.desired_network_fingerprints(plan);
        let current_digest = &current[0].digest;
        if current_digest != &plan.preconditions[0].digest && current_digest != &desired[0].digest {
            return Err(ServctlError::new(
                ErrorCode::RecoveryFailed,
                "refusing network recovery after an external or ambiguous snippet change",
            ));
        }
        self.write_network_file(&state.relative, &state.before, &previous_bytes)?;
        self.reload_network(request.interface())?;
        let recovered = self.read_eligible_state(request.interface())?;
        let recovered_fingerprints = vec![fingerprint(&recovered.relative, &recovered.before)];
        if fingerprints_match(&recovered_fingerprints, &plan.preconditions)
            && runtime_matches(&previous_request, &recovered.status)
        {
            self.disarm_recovery(plan)?;
            Ok(RecoveryOutcome::Restored(recovered_fingerprints))
        } else {
            Ok(RecoveryOutcome::Unknown)
        }
    }
}

fn snippet_relative(interface: &str) -> Result<String, ServctlError> {
    validate_interface(interface)?;
    Ok(format!(
        "etc/systemd/network/50-servctl-{interface}.network"
    ))
}

fn compute_request_digest(
    request: &NetworkRequest,
    parameters: &BTreeMap<String, String>,
) -> Result<String, ServctlError> {
    digest_json(&json!({
        "operation_type": request.operation_type(),
        "parameters": parameters,
    }))
}

fn network_request_from_plan(plan: &OperationPlan) -> Result<NetworkRequest, ServctlError> {
    let interface = plan
        .parameters
        .get("interface")
        .ok_or_else(|| ServctlError::invalid_input("network plan interface is missing"))?;
    validate_interface(interface)?;
    let request =
        match plan.operation_type.as_str() {
            NETWORK_ADDRESS_OPERATION => {
                if plan.parameters.len() != 2 {
                    return Err(ServctlError::invalid_input(
                        "address plan must contain exactly interface and address",
                    ));
                }
                NetworkRequest::Address {
                    interface: interface.clone(),
                    address: plan.parameters.get("address").cloned().ok_or_else(|| {
                        ServctlError::invalid_input("address plan parameter is missing")
                    })?,
                }
            }
            NETWORK_ROUTE_OPERATION => {
                if plan.parameters.len() != 3 {
                    return Err(ServctlError::invalid_input(
                        "route plan must contain exactly interface, destination, and gateway",
                    ));
                }
                NetworkRequest::Route {
                    interface: interface.clone(),
                    destination: plan.parameters.get("destination").cloned().ok_or_else(|| {
                        ServctlError::invalid_input("route plan destination is missing")
                    })?,
                    gateway: plan.parameters.get("gateway").cloned().ok_or_else(|| {
                        ServctlError::invalid_input("route plan gateway is missing")
                    })?,
                }
            }
            NETWORK_DNS_OPERATION => {
                if plan.parameters.len() != 2 {
                    return Err(ServctlError::invalid_input(
                        "DNS plan must contain exactly interface and nameserver",
                    ));
                }
                NetworkRequest::Dns {
                    interface: interface.clone(),
                    nameserver: plan.parameters.get("nameserver").cloned().ok_or_else(|| {
                        ServctlError::invalid_input("DNS plan nameserver is missing")
                    })?,
                }
            }
            _ => {
                return Err(ServctlError::invalid_input(
                    "network backend received an unsupported operation type",
                ));
            }
        };
    request.validate()?;
    Ok(request)
}

fn runtime_matches(request: &NetworkRequest, status: &NetworkctlStatus) -> bool {
    if status.name != request.interface() {
        return false;
    }
    match request {
        NetworkRequest::Address { address, .. } => {
            let Some((ip, prefix)) = parse_cidr(address) else {
                return false;
            };
            status.addresses.iter().any(|entry| {
                entry.family == address_family(ip)
                    && entry.prefix_length == prefix
                    && ip_bytes_eq(&entry.address, ip)
            })
        }
        NetworkRequest::Route {
            destination,
            gateway,
            ..
        } => {
            let Ok(gateway) = gateway.parse::<IpAddr>() else {
                return false;
            };
            status.routes.iter().any(|route| {
                route.family == address_family(gateway)
                    && route
                        .gateway
                        .as_deref()
                        .is_some_and(|bytes| ip_bytes_eq(bytes, gateway))
                    && route_destination_matches(route, destination, gateway)
            })
        }
        NetworkRequest::Dns { nameserver, .. } => {
            let Ok(nameserver) = nameserver.parse::<IpAddr>() else {
                return false;
            };
            status.dns.iter().any(|entry| {
                entry.family == address_family(nameserver)
                    && ip_bytes_eq(&entry.address, nameserver)
            })
        }
    }
}

fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = value.split_once('/')?;
    Some((address.parse().ok()?, prefix.parse().ok()?))
}

fn address_family(address: IpAddr) -> u8 {
    if address.is_ipv4() { 2 } else { 10 }
}

fn ip_bytes_eq(bytes: &[u8], address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => bytes == address.octets().as_slice(),
        IpAddr::V6(address) => bytes == address.octets().as_slice(),
    }
}

fn route_destination_matches(route: &NetworkctlRoute, destination: &str, gateway: IpAddr) -> bool {
    if destination == "default" {
        let expected_bytes = if gateway.is_ipv4() { 4 } else { 16 };
        return route.destination_prefix_length == 0
            && route.destination.len() == expected_bytes
            && route.destination.iter().all(|byte| *byte == 0);
    }
    let Some((destination, prefix)) = parse_cidr(destination) else {
        return false;
    };
    route.family == address_family(destination)
        && route.destination_prefix_length == prefix
        && ip_bytes_eq(&route.destination, destination)
}

fn validate_interface(interface: &str) -> Result<(), ServctlError> {
    if interface.is_empty()
        || interface.len() > 15
        || !interface
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        || matches!(interface, "." | "..")
    {
        return Err(ServctlError::invalid_input(
            "interface must be a conservative Linux interface name of at most 15 bytes",
        ));
    }
    Ok(())
}

fn validate_ip(value: &str, field: &str) -> Result<(), ServctlError> {
    value
        .parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| ServctlError::invalid_input(format!("{field} must be one numeric IP address")))
}

fn validate_cidr(value: &str, field: &str) -> Result<(), ServctlError> {
    let (address, prefix) = value
        .split_once('/')
        .ok_or_else(|| ServctlError::invalid_input(format!("{field} must use CIDR notation")))?;
    if prefix.contains('/') {
        return Err(ServctlError::invalid_input(format!(
            "{field} must contain exactly one prefix"
        )));
    }
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| ServctlError::invalid_input(format!("{field} has an invalid IP address")))?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| ServctlError::invalid_input(format!("{field} has an invalid prefix")))?;
    let maximum = if address.is_ipv4() { 32 } else { 128 };
    if prefix > maximum {
        return Err(ServctlError::invalid_input(format!(
            "{field} prefix exceeds the address family maximum"
        )));
    }
    Ok(())
}

fn validate_route_destination(value: &str) -> Result<(), ServctlError> {
    if value == "default" {
        return Ok(());
    }
    validate_cidr(value, "route destination")
}

fn parse_snippet(content: &str, interface: &str) -> Result<Snippet, ServctlError> {
    if !content.ends_with('\n') || content.contains('\r') {
        return Err(ServctlError::unsupported(
            "servctl networkd snippet must use LF line endings and a final newline",
        ));
    }
    let lines: Vec<String> = content.split_inclusive('\n').map(str::to_string).collect();
    if lines.first().map(String::as_str) != Some(SNIPPET_MARKER_LINE) {
        return Err(ServctlError::unsupported(
            "networkd target is not a servctl-owned versioned snippet",
        ));
    }
    let mut snippet = Snippet {
        lines,
        address: None,
        dns: None,
        destination: None,
        gateway: None,
    };
    let mut section = "";
    let mut sections = BTreeSet::new();
    let mut seen_network = false;
    let mut seen_route = false;
    let mut match_name = None;
    for (index, line) in snippet.lines.iter().enumerate().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            if !sections.insert(trimmed) {
                return Err(ServctlError::unsupported(
                    "servctl networkd snippet contains a duplicate section",
                ));
            }
            section = match trimmed {
                "[Match]" => "[Match]",
                "[Network]" => {
                    seen_network = true;
                    "[Network]"
                }
                "[Route]" => {
                    seen_route = true;
                    "[Route]"
                }
                _ => {
                    return Err(ServctlError::unsupported(
                        "servctl networkd snippet contains an unsupported section",
                    ));
                }
            };
            continue;
        }
        let (key, value) = trimmed.split_once('=').ok_or_else(|| {
            ServctlError::unsupported("servctl networkd snippet contains a malformed directive")
        })?;
        let key = key.trim();
        let value = value.trim();
        match (section, key) {
            ("[Match]", "Name") => {
                if match_name.is_some() {
                    return Err(ServctlError::unsupported(
                        "servctl networkd snippet contains duplicate Name directives",
                    ));
                }
                if value != interface {
                    return Err(ServctlError::unsupported(
                        "servctl snippet Name does not exactly match the requested interface",
                    ));
                }
                match_name = Some(value.to_string());
            }
            ("[Network]", "Address") => set_unique(&mut snippet.address, index)?,
            ("[Network]", "DNS") => set_unique(&mut snippet.dns, index)?,
            ("[Route]", "Destination") => set_unique(&mut snippet.destination, index)?,
            ("[Route]", "Gateway") => set_unique(&mut snippet.gateway, index)?,
            _ => {
                return Err(ServctlError::unsupported(
                    "servctl networkd snippet contains an unsupported directive",
                ));
            }
        }
    }
    if match_name.as_deref() != Some(interface) || !seen_network {
        return Err(ServctlError::unsupported(
            "servctl networkd snippet is missing its exact Match or Network section",
        ));
    }
    if snippet.destination.is_some() != snippet.gateway.is_some() {
        return Err(ServctlError::unsupported(
            "servctl networkd route requires both Destination and Gateway",
        ));
    }
    if seen_route && snippet.destination.is_none() {
        return Err(ServctlError::unsupported(
            "servctl networkd route section has no route directives",
        ));
    }
    Ok(snippet)
}

fn set_unique(slot: &mut Option<usize>, index: usize) -> Result<(), ServctlError> {
    if slot.is_some() {
        return Err(ServctlError::unsupported(
            "servctl networkd snippet contains a duplicate directive",
        ));
    }
    *slot = Some(index);
    Ok(())
}

fn match_claims(content: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_match = false;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_match = line == "[Match]";
            continue;
        }
        if !in_match || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "Name" {
                names.extend(value.split_whitespace().map(str::to_string));
            }
        }
    }
    names
}

fn glob_matches(pattern: &str, name: &str) -> bool {
    // networkd also supports character classes. Treat them as potentially
    // matching rather than risking an unsafe exact-name assumption.
    if pattern.contains('[') {
        return true;
    }
    let pattern = pattern.as_bytes();
    let name = name.as_bytes();
    let (mut p, mut n, mut star, mut retry) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = n;
        } else if let Some(star_index) = star {
            p = star_index + 1;
            retry += 1;
            n = retry;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::CommandOutput;
    use crate::{
        AccountsBackend, NetworkBackend, PackageStatusBackend, StorageBackend, SystemInfoBackend,
        SystemdBackend,
    };
    use servctl_core::{
        AuditEvent, ConfirmationToken, CorrelationId, IdentityAttribution, LocalReadContext,
        MutationEngine, OperationOutcome, OperationReport, OperationStore, Principal, ReadBackends,
    };
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

    fn test_ip_bytes(address: IpAddr) -> Vec<u8> {
        match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        }
    }

    fn test_status(address: &str, gateway: &str, dns: &str) -> String {
        let (address, prefix) = address.split_once('/').unwrap();
        let address = address.parse::<IpAddr>().unwrap();
        let gateway = gateway.parse::<IpAddr>().unwrap();
        let dns = dns.parse::<IpAddr>().unwrap();
        let destination = if gateway.is_ipv4() { "0.0.0.0" } else { "::" };
        let destination = destination.parse::<IpAddr>().unwrap();
        json!({
            "Name": "ens3",
            "NetworkFile": "/etc/systemd/network/50-servctl-ens3.network",
            "Addresses": [{
                "Family": if address.is_ipv4() { 2 } else { 10 },
                "Address": test_ip_bytes(address),
                "PrefixLength": prefix.parse::<u8>().unwrap(),
            }],
            "Routes": [{
                "Family": if gateway.is_ipv4() { 2 } else { 10 },
                "Destination": test_ip_bytes(destination),
                "DestinationPrefixLength": 0,
                "Gateway": test_ip_bytes(gateway),
            }],
            "DNS": [{
                "Family": if dns.is_ipv4() { 2 } else { 10 },
                "Address": test_ip_bytes(dns),
            }],
        })
        .to_string()
    }

    fn test_network_status(address: &str, gateway: &str, dns: &str) -> NetworkctlStatus {
        serde_json::from_str(&test_status(address, gateway, dns)).unwrap()
    }

    struct FakeRunner {
        status: String,
        calls: Rc<RefCell<Vec<CommandRequest>>>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(request.clone());
            let program = request.program.to_string_lossy();
            let stdout = if program == SYSTEMCTL_COMMAND {
                "active\n".to_string()
            } else if program == NETWORKCTL_COMMAND {
                self.status.clone()
            } else {
                return Err(ServctlError::unsupported("unexpected native command"));
            };
            Ok(CommandOutput {
                code: Some(0),
                signal: None,
                stdout,
                stderr: String::new(),
            })
        }
    }

    struct ApplyFakeRunner {
        root: PathBuf,
        status: Rc<RefCell<String>>,
        calls: Rc<RefCell<Vec<CommandRequest>>>,
        watchdog_present_at_reload: Rc<RefCell<bool>>,
        reconfigure_failures: Rc<RefCell<usize>>,
    }

    impl ApplyFakeRunner {
        fn output(stdout: String) -> CommandOutput {
            CommandOutput {
                code: Some(0),
                signal: None,
                stdout,
                stderr: String::new(),
            }
        }
    }

    impl CommandRunner for ApplyFakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(request.clone());
            let program = request.program.to_string_lossy();
            let args = request.args;
            if program == SYSTEMCTL_COMMAND {
                return Ok(Self::output(match args.first().map(String::as_str) {
                    Some("show") => {
                        "LoadState=not-found\nActiveState=inactive\nUnitFileState=not-found\n"
                            .to_string()
                    }
                    Some("is-active") => "active\n".to_string(),
                    Some("is-enabled") => "enabled\n".to_string(),
                    Some("enable" | "disable") => String::new(),
                    _ => return Err(ServctlError::unsupported("unexpected systemctl arguments")),
                }));
            }
            if program != NETWORKCTL_COMMAND {
                return Err(ServctlError::unsupported("unexpected native command"));
            }
            match args.first().map(String::as_str) {
                Some("status") => Ok(Self::output(self.status.borrow().clone())),
                Some("reload") => {
                    let operations = self.root.join("var/lib/servctl/operations");
                    let armed = fs::read_dir(operations)
                        .map(|entries| {
                            entries
                                .filter_map(Result::ok)
                                .any(|entry| entry.path().join("recovery/watchdog.json").exists())
                        })
                        .unwrap_or(false);
                    *self.watchdog_present_at_reload.borrow_mut() = armed;
                    Ok(Self::output(String::new()))
                }
                Some("reconfigure") => {
                    let mut failures = self.reconfigure_failures.borrow_mut();
                    if *failures > 0 {
                        *failures -= 1;
                        return Ok(CommandOutput {
                            code: Some(1),
                            signal: None,
                            stdout: String::new(),
                            stderr: "injected reconfigure failure".to_string(),
                        });
                    }
                    drop(failures);
                    let content = fs::read_to_string(
                        self.root
                            .join("etc/systemd/network/50-servctl-ens3.network"),
                    )
                    .map_err(|error| ServctlError::execution(error.to_string()))?;
                    let directive = |name: &str| {
                        content
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix(name)
                                    .and_then(|rest| rest.strip_prefix('='))
                            })
                            .unwrap_or_default()
                            .to_string()
                    };
                    let address = directive("Address");
                    let gateway = directive("Gateway");
                    let dns = directive("DNS");
                    *self.status.borrow_mut() = test_status(&address, &gateway, &dns);
                    Ok(Self::output(String::new()))
                }
                _ => Err(ServctlError::unsupported("unexpected networkctl arguments")),
            }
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

        fn record_audit(&mut self, _event: AuditEvent) -> Result<(), ServctlError> {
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
            Err(ServctlError::internal("not implemented in network tests"))
        }
    }

    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "servctl-network-mutation-test-{}",
            OperationId::new().as_str()
        ));
        fs::create_dir_all(root.join("etc/systemd/network")).unwrap();
        fs::create_dir_all(root.join("run/systemd/network")).unwrap();
        fs::create_dir_all(root.join("lib/systemd/network")).unwrap();
        fs::create_dir_all(root.join("usr/lib/systemd/network")).unwrap();
        fs::write(
            root.join("etc/systemd/network/50-servctl-ens3.network"),
            b"# servctl-networkd-v1\n[Match]\nName=ens3\n\n[Network]\nAddress=192.0.2.10/24\nDNS=192.0.2.53\n\n[Route]\nDestination=0.0.0.0/0\nGateway=192.0.2.1\n",
        )
        .unwrap();
        root
    }

    fn backend(root: &Path) -> NetworkMutationBackend {
        NetworkMutationBackend::with_root_and_runner(
            root.to_path_buf(),
            Box::new(FakeRunner {
                status: test_status("192.0.2.10/24", "192.0.2.1", "192.0.2.53"),
                calls: Rc::new(RefCell::new(Vec::new())),
            }),
        )
    }

    #[test]
    fn plans_are_typed_digest_bound_and_leave_native_files_unchanged() {
        let root = fixture();
        let backend = backend(&root);
        let path = root.join("etc/systemd/network/50-servctl-ens3.network");
        let before = fs::read(&path).unwrap();
        let address = backend
            .plan_address(NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            })
            .unwrap();
        let route = backend
            .plan_route(NetworkRouteParams {
                interface: "ens3".to_string(),
                destination: "default".to_string(),
                gateway: "192.0.2.2".to_string(),
            })
            .unwrap();
        let dns = backend
            .plan_dns(NetworkDnsParams {
                interface: "ens3".to_string(),
                nameserver: "192.0.2.54".to_string(),
            })
            .unwrap();
        for plan in [&address, &route, &dns] {
            plan.validate_mutation().unwrap();
            plan.verify_digest().unwrap();
            assert_eq!(plan.capabilities, vec![Capability::NetworkSet]);
            assert_eq!(plan.risk, RiskClass::Recoverable);
            assert_eq!(plan.resource_keys.len(), 1);
        }
        assert_eq!(fs::read(&path).unwrap(), before);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn checked_disarm_refuses_a_nonterminal_operation() {
        let root = fixture();
        let mut backend = backend(&root);
        let plan = backend
            .plan_address(NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            })
            .unwrap();
        let details = OperationDetails {
            record: servctl_core::OperationRecord {
                operation_id: plan.operation_id.clone(),
                plan_digest: plan.plan_digest.clone(),
                phase: servctl_core::OperationState::Applying,
                outcome: None,
                original_error: None,
                recovery_error: None,
                quarantined: false,
                recovery_of: None,
            },
            plan: Some(plan),
        };
        let system = SystemInfoBackend::new();
        let packages = PackageStatusBackend::new();
        let services = SystemdBackend::new();
        let accounts = AccountsBackend::new();
        let network = NetworkBackend::new();
        let storage = StorageBackend::new();
        let context = LocalReadContext::new(
            ReadBackends {
                system: &system,
                packages: &packages,
                services: &services,
                accounts: &accounts,
                network: &network,
                storage: &storage,
            },
            [Capability::NetworkSet],
        );
        let error = backend
            .disarm_operation_recovery_checked(&details, &context)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rendering_preserves_unrelated_snippet_lines() {
        let root = fixture();
        let backend = backend(&root);
        let state = backend.read_eligible_state("ens3").unwrap();
        let request = NetworkRequest::Address {
            interface: "ens3".to_string(),
            address: "192.0.2.20/24".to_string(),
        };
        let after = String::from_utf8(state.snippet.render(&request).unwrap()).unwrap();
        assert!(after.contains("# servctl-networkd-v1\n"));
        assert!(after.contains("Address=192.0.2.20/24\n"));
        assert!(after.contains("DNS=192.0.2.53\n"));
        assert!(after.contains("Gateway=192.0.2.1\n"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn wildcard_runtime_claim_is_refused() {
        let root = fixture();
        fs::write(
            root.join("run/systemd/network/10-netplan-all.network"),
            b"[Match]\nName=en*\n\n[Network]\nDHCP=yes\n",
        )
        .unwrap();
        let error = backend(&root)
            .plan_address(NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            })
            .unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::UnsupportedBackend);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn empty_runtime_match_is_refused() {
        let root = fixture();
        fs::write(
            root.join("run/systemd/network/empty.network"),
            b"[Match]\n\n[Network]\nDHCP=yes\n",
        )
        .unwrap();
        assert!(
            backend(&root)
                .plan_address(NetworkAddressParams {
                    interface: "ens3".to_string(),
                    address: "192.0.2.20/24".to_string(),
                })
                .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn unknown_directive_and_missing_directive_are_refused() {
        let root = fixture();
        let path = root.join("etc/systemd/network/50-servctl-ens3.network");
        let original = fs::read_to_string(&path).unwrap();
        fs::write(
            &path,
            original.replace("DNS=192.0.2.53", "DNS=192.0.2.53\nUnknown=value"),
        )
        .unwrap();
        assert!(
            backend(&root)
                .plan_dns(NetworkDnsParams {
                    interface: "ens3".to_string(),
                    nameserver: "192.0.2.54".to_string(),
                })
                .is_err()
        );
        fs::write(&path, original.replace("DNS=192.0.2.53\n", "")).unwrap();
        assert!(
            backend(&root)
                .plan_dns(NetworkDnsParams {
                    interface: "ens3".to_string(),
                    nameserver: "192.0.2.54".to_string(),
                })
                .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_requests_are_refused_before_native_commands() {
        let root = fixture();
        let backend = backend(&root);
        for params in [
            NetworkAddressParams {
                interface: "../ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            },
            NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "not-a-cidr".to_string(),
            },
        ] {
            assert!(backend.plan_address(params).is_err());
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn glob_matching_is_conservative_for_character_classes() {
        assert!(glob_matches("en*", "ens3"));
        assert!(glob_matches("ens?", "ens3"));
        assert!(glob_matches("en[sz]3", "ens3"));
        assert!(!glob_matches("eth*", "ens3"));
    }

    struct ApplyFixture {
        root: PathBuf,
        recovery_root: PathBuf,
        backend: Option<NetworkMutationBackend>,
        calls: Rc<RefCell<Vec<CommandRequest>>>,
        watchdog_present_at_reload: Rc<RefCell<bool>>,
    }

    impl ApplyFixture {
        fn new(reconfigure_failures: usize) -> Self {
            let root = fixture();
            let recovery_root = root.join("var/lib/servctl/operations");
            let status = Rc::new(RefCell::new(test_status(
                "192.0.2.10/24",
                "192.0.2.1",
                "192.0.2.53",
            )));
            let calls = Rc::new(RefCell::new(Vec::new()));
            let watchdog_present_at_reload = Rc::new(RefCell::new(false));
            let runner = ApplyFakeRunner {
                root: root.clone(),
                status,
                calls: calls.clone(),
                watchdog_present_at_reload: watchdog_present_at_reload.clone(),
                reconfigure_failures: Rc::new(RefCell::new(reconfigure_failures)),
            };
            let backend =
                NetworkMutationBackend::with_root_and_runner(root.clone(), Box::new(runner));
            Self {
                root,
                recovery_root,
                backend: Some(backend),
                calls,
                watchdog_present_at_reload,
            }
        }

        fn engine(&mut self) -> MutationEngine<TestStore, NetworkMutationBackend> {
            MutationEngine::new(
                TestStore::new(self.recovery_root.clone()),
                self.backend.take().unwrap(),
            )
        }
    }

    impl Drop for ApplyFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn execute_network(
        engine: &mut MutationEngine<TestStore, NetworkMutationBackend>,
        plan: &OperationPlan,
    ) -> Result<OperationReport, ServctlError> {
        let system = SystemInfoBackend::new();
        let packages = PackageStatusBackend::new();
        let services = SystemdBackend::new();
        let accounts = AccountsBackend::new();
        let network = NetworkBackend::new();
        let storage = StorageBackend::new();
        let context = LocalReadContext::new(
            ReadBackends {
                system: &system,
                packages: &packages,
                services: &services,
                accounts: &accounts,
                network: &network,
                storage: &storage,
            },
            [Capability::NetworkSet],
        );
        let principal = Principal::new(
            0,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::NetworkSet],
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
    fn engine_arms_before_write_and_verifies_runtime_readback() {
        let mut fixture = ApplyFixture::new(0);
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_address(NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            })
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute_network(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::Succeeded);
        assert!(*fixture.watchdog_present_at_reload.borrow());
        assert!(
            fs::read_to_string(
                fixture
                    .root
                    .join("etc/systemd/network/50-servctl-ens3.network")
            )
            .unwrap()
            .contains("Address=192.0.2.20/24")
        );
        assert!(
            NetworkRecoveryGuard::state_path(&fixture.recovery_root, &plan.operation_id).exists()
        );
        assert!(fixture.calls.borrow().iter().any(|request| {
            request.program.as_path() == Path::new(NETWORKCTL_COMMAND)
                && request.args.first().map(String::as_str) == Some("reconfigure")
        }));
        assert!(fixture.calls.borrow().iter().any(|request| {
            request.program.as_path() == Path::new(NETWORKCTL_COMMAND)
                && request.args == vec!["reload".to_string()]
        }));
    }

    #[test]
    fn engine_restores_previous_runtime_state_and_disarms_after_rollback() {
        let mut fixture = ApplyFixture::new(1);
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_address(NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            })
            .unwrap();
        let mut engine = fixture.engine();
        let report = execute_network(&mut engine, &plan).unwrap();
        assert_eq!(report.outcome, OperationOutcome::RolledBack);
        let content = fs::read_to_string(
            fixture
                .root
                .join("etc/systemd/network/50-servctl-ens3.network"),
        )
        .unwrap();
        assert!(content.contains("Address=192.0.2.10/24"));
        assert!(
            !NetworkRecoveryGuard::state_path(&fixture.recovery_root, &plan.operation_id).exists()
        );
        assert!(*fixture.watchdog_present_at_reload.borrow());
    }

    #[test]
    fn disarm_recovery_is_idempotent_when_no_watchdog_was_armed() {
        let fixture = ApplyFixture::new(0);
        let plan = fixture
            .backend
            .as_ref()
            .unwrap()
            .plan_address(NetworkAddressParams {
                interface: "ens3".to_string(),
                address: "192.0.2.20/24".to_string(),
            })
            .unwrap();
        fs::create_dir_all(
            fixture
                .recovery_root
                .join(plan.operation_id.as_str())
                .join("recovery"),
        )
        .unwrap();
        fixture
            .backend
            .as_ref()
            .unwrap()
            .disarm_recovery(&plan)
            .unwrap();
    }

    #[test]
    fn runtime_readback_rejects_stale_values() {
        let request = NetworkRequest::Address {
            interface: "ens3".to_string(),
            address: "192.0.2.20/24".to_string(),
        };
        let stale = test_network_status("192.0.2.10/24", "192.0.2.1", "192.0.2.53");
        let current = test_network_status("192.0.2.20/24", "192.0.2.1", "192.0.2.53");
        assert!(!runtime_matches(&request, &stale));
        assert!(runtime_matches(&request, &current));
    }

    #[test]
    fn runtime_readback_checks_prefix_route_and_dns() {
        let mut status = test_network_status("192.0.2.20/24", "192.0.2.1", "192.0.2.53");
        let address = NetworkRequest::Address {
            interface: "ens3".to_string(),
            address: "192.0.2.20/24".to_string(),
        };
        status.addresses[0].prefix_length = 25;
        assert!(!runtime_matches(&address, &status));
        status.addresses[0].prefix_length = 24;
        assert!(runtime_matches(&address, &status));

        let default_route = NetworkRequest::Route {
            interface: "ens3".to_string(),
            destination: "default".to_string(),
            gateway: "192.0.2.1".to_string(),
        };
        assert!(runtime_matches(&default_route, &status));
        let specific_route = NetworkRequest::Route {
            interface: "ens3".to_string(),
            destination: "198.51.100.0/24".to_string(),
            gateway: "192.0.2.1".to_string(),
        };
        assert!(!runtime_matches(&specific_route, &status));
        status.routes[0].destination = vec![198, 51, 100, 0];
        status.routes[0].destination_prefix_length = 24;
        assert!(runtime_matches(&specific_route, &status));
        status.routes[0].destination_prefix_length = 25;
        assert!(!runtime_matches(&specific_route, &status));

        let dns = NetworkRequest::Dns {
            interface: "ens3".to_string(),
            nameserver: "192.0.2.53".to_string(),
        };
        assert!(runtime_matches(&dns, &status));
        status.dns[0].address = vec![192, 0, 2, 54];
        assert!(!runtime_matches(&dns, &status));
    }
}
