//! Plan-only systemd-networkd mutations for an explicitly servctl-owned snippet.
//!
//! This increment deliberately has no `MutationBackend` implementation and no
//! apply path. It validates persistent ownership, active networkd binding, and
//! typed requests, then produces schema-1 plans for review. M4-N4 must add the
//! independent recovery mechanism before any apply engine is enabled.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use serde_json::json;
use servctl_core::{
    BackendDescriptor, Capability, ConfirmationPolicy, OperationId, OperationPlan,
    PLAN_SCHEMA_VERSION, PlannedChange, PrivilegeLevel, RecoveryPolicy, RiskClass, ServctlError,
    StateFingerprint, VerificationPolicy, digest_json,
};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};
use crate::native_file::{self, digest, read_dir_below};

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
                    "set networkd address {address} on {interface}; apply remains recovery-gated"
                )
            }
            Self::Route {
                interface,
                destination,
                gateway,
            } => format!(
                "set networkd route {destination} via {gateway} on {interface}; apply remains recovery-gated"
            ),
            Self::Dns {
                interface,
                nameserver,
            } => format!(
                "set networkd DNS nameserver {nameserver} on {interface}; apply remains recovery-gated"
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
}

struct NativeState {
    relative: String,
    before: Vec<u8>,
    snippet: Snippet,
}

pub struct NetworkMutationBackend {
    root: PathBuf,
    runner: Box<dyn CommandRunner>,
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
            runner: Box::new(NativeCommandRunner),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "networkd-native-plan-only",
            version: "0.1.0",
            description: "Plan-only persistent systemd-networkd changes; apply requires M4-N4 recovery",
            operations: OPERATIONS.to_vec(),
            resource_ownership: vec!["etc/systemd/network"],
            native_prerequisites: vec![
                "/etc/systemd/network",
                SYSTEMCTL_COMMAND,
                NETWORKCTL_COMMAND,
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "independent-m4-n4-recovery-required-before-apply",
            interrupt_policy: "plan-only; no-apply-path",
        }
    }

    #[cfg(test)]
    fn with_root_and_runner(root: PathBuf, runner: Box<dyn CommandRunner>) -> Self {
        Self { root, runner }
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
        self.ensure_active_binding(interface, &relative)?;
        Ok(NativeState {
            relative,
            before,
            snippet,
        })
    }

    fn ensure_active_binding(&self, interface: &str, relative: &str) -> Result<(), ServctlError> {
        let active = self.run_native(SYSTEMCTL_COMMAND, &["is-active", "systemd-networkd"])?;
        if active.trim() != "active" {
            return Err(ServctlError::unsupported(
                "systemd-networkd is not active; network mutation planning is refused",
            ));
        }
        let status = self.run_native(NETWORKCTL_COMMAND, &["status", interface, "--no-pager"])?;
        let expected = format!("Configuring with /{relative}");
        if !status.contains(&expected) {
            return Err(ServctlError::unsupported(
                "networkd is not bound to the eligible persistent snippet; refusing ambiguous target",
            ));
        }
        Ok(())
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
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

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
                status: "ens3: Configuring with /etc/systemd/network/50-servctl-ens3.network\n"
                    .to_string(),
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
}
