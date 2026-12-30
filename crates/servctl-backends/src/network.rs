//! Read-only network discovery (M4-N1 first increment).
//!
//! Runs `ip -json address show` and `ip -json route show` read-only through
//! the bounded native command runner, and parses `etc/resolv.conf` below a
//! configurable root for resolver configuration. No interface, address,
//! route, or DNS setting is changed by this backend.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use servctl_core::{
    BackendDescriptor, DnsConfig, ErrorCode, FirewallChain, FirewallRule, FirewallTable,
    InterfaceManager, NetworkAddress, NetworkInterface, NetworkReader, RouteEntry, ServctlError,
    VirtualDevice,
};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};
use crate::native_file::{read_dir_below, read_text_file_at, read_text_file_below};

const IP_COMMAND: &str = "/usr/bin/ip";
const NMCLI_COMMAND: &str = "/usr/bin/nmcli";
const MAX_IP_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_NETWORK_FILE_BYTES: u64 = 1024 * 1024;

pub struct NetworkBackend {
    runner: Box<dyn CommandRunner>,
    root: PathBuf,
}

impl Default for NetworkBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkBackend {
    pub fn new() -> Self {
        Self {
            runner: Box::new(NativeCommandRunner),
            root: PathBuf::from("/"),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "network-native-read",
            version: "0.1.0",
            description: "Read-only interface, route, resolver, firewall, and virtual device inspection",
            operations: vec![
                "network.interfaces",
                "network.routes",
                "network.dns",
                "network.firewall",
                "network.virtual_devices",
            ],
            resource_ownership: vec!["network"],
            native_prerequisites: vec![IP_COMMAND, "/usr/sbin/nft", "/etc/resolv.conf"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "bounded-read",
        }
    }

    #[cfg(test)]
    fn with_runner_and_root(runner: Box<dyn CommandRunner>, root: PathBuf) -> Self {
        Self { runner, root }
    }

    fn read_text(&self, relative: &str) -> Result<String, ServctlError> {
        let path = self.root.join(relative);
        read_text_file_below(&self.root, relative, MAX_NETWORK_FILE_BYTES).map_err(|error| {
            ServctlError::execution(format!(
                "unable to read {}: {}",
                path.display(),
                error.message
            ))
        })
    }

    fn run_ip(&self, args: &[&str]) -> Result<String, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(IP_COMMAND),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: MAX_IP_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("ip command failed: {}", output.stderr.trim()),
            ));
        }
        Ok(output.stdout)
    }
}

fn parse_json_array(json: &str, command: &str) -> Result<Vec<Value>, ServctlError> {
    let value: Value = serde_json::from_str(json).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "unable to parse {command} JSON output at line {} column {}",
                error.line(),
                error.column()
            ),
        )
    })?;
    value.as_array().cloned().ok_or_else(|| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!("{command} JSON output is not an array"),
        )
    })
}

fn parse_interfaces(json: &str) -> Result<Vec<NetworkInterface>, ServctlError> {
    let entries = parse_json_array(json, "ip address")?;
    let mut interfaces = Vec::new();
    for entry in entries {
        let name = entry.get("ifname").and_then(Value::as_str).ok_or_else(|| {
            ServctlError::new(ErrorCode::StateCorrupt, "ip address entry has no ifname")
        })?;
        let addresses = entry
            .get("addr_info")
            .and_then(Value::as_array)
            .map(|addresses| {
                addresses
                    .iter()
                    .filter_map(|address| {
                        Some(NetworkAddress {
                            family: address.get("family")?.as_str()?.to_string(),
                            local: address.get("local")?.as_str()?.to_string(),
                            prefix_len: address.get("prefixlen")?.as_u64()? as u32,
                            scope: address
                                .get("scope")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_string(),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        interfaces.push(NetworkInterface {
            name: name.to_string(),
            mac: entry
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            mtu: entry.get("mtu").and_then(Value::as_u64).unwrap_or(0) as u32,
            operstate: entry
                .get("operstate")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase(),
            addresses,
            manager: InterfaceManager::Unknown,
        });
    }
    Ok(interfaces)
}

fn parse_routes(json: &str) -> Result<Vec<RouteEntry>, ServctlError> {
    let entries = parse_json_array(json, "ip route")?;
    let mut routes = Vec::new();
    for entry in entries {
        routes.push(RouteEntry {
            destination: entry
                .get("dst")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string(),
            gateway: entry
                .get("gateway")
                .and_then(Value::as_str)
                .map(str::to_string),
            interface: entry.get("dev").and_then(Value::as_str).map(str::to_string),
            protocol: entry
                .get("protocol")
                .and_then(Value::as_str)
                .map(str::to_string),
            metric: entry
                .get("metric")
                .and_then(Value::as_u64)
                .map(|m| m as u32),
        });
    }
    Ok(routes)
}

/// Parse `nmcli -t -f DEVICE device status` output: one device name per
/// line with terse-mode escaping.
fn parse_nmcli_devices(output: &str) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        names.insert(line.replace("\\:", ":").replace("\\\\", "\\"));
    }
    names
}

fn parse_resolv_conf(content: &str) -> DnsConfig {
    let mut nameservers = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(address) = parts.next() {
                nameservers.push(address.to_string());
            }
        }
    }
    DnsConfig { nameservers }
}

/// Parse `nft list ruleset` output into typed firewall tables, chains, and
/// rules. The output format is line-based with indentation indicating
/// nesting: table → chain → rule.
fn parse_nft_ruleset(output: &str) -> Result<Vec<FirewallTable>, ServctlError> {
    let mut tables: Vec<FirewallTable> = Vec::new();
    let mut current_table: Option<usize> = None;
    let mut current_chain: Option<usize> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if trimmed.starts_with("table ") {
            // table <family> <name>
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                tables.push(FirewallTable {
                    family: parts[1].to_string(),
                    name: parts[2].to_string(),
                    chains: Vec::new(),
                });
                current_table = Some(tables.len() - 1);
                current_chain = None;
            }
        } else if trimmed.starts_with("chain ") && current_table.is_some() {
            // chain <name> { ... }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[1].trim_end_matches('{').to_string();
                let mut chain = FirewallChain {
                    name,
                    hook: None,
                    priority: None,
                    policy: None,
                    rules: Vec::new(),
                };
                // Parse chain properties from the same line or following lines.
                if let Some(brace_pos) = trimmed.find('{') {
                    let props = &trimmed[brace_pos + 1..];
                    for prop in props.split(';') {
                        let prop = prop.trim();
                        if let Some(rest) = prop.strip_prefix("type ") {
                            // type <hook> filter; policy ...; priority ...;
                            let prop_parts: Vec<&str> = rest.split_whitespace().collect();
                            if let Some(hook) = prop_parts.first() {
                                chain.hook = Some(hook.to_string());
                            }
                        }
                        if let Some(rest) = prop.strip_prefix("policy ") {
                            chain.policy = Some(rest.trim_end_matches(';').to_string());
                        }
                        if let Some(rest) = prop.strip_prefix("priority ") {
                            if let Ok(p) = rest.trim_end_matches(';').parse::<i32>() {
                                chain.priority = Some(p);
                            }
                        }
                    }
                }
                if let Some(table_idx) = current_table {
                    tables[table_idx].chains.push(chain);
                    current_chain = Some(tables[table_idx].chains.len() - 1);
                }
            }
        } else if indent > 0 {
            // A rule line (indented under a chain).
            if let (Some(table_idx), Some(chain_idx)) = (current_table, current_chain) {
                let handle = extract_handle(trimmed);
                tables[table_idx].chains[chain_idx]
                    .rules
                    .push(FirewallRule {
                        handle,
                        description: trimmed.to_string(),
                    });
            }
        }
    }
    Ok(tables)
}

/// Extract the handle from a rule line like `... # handle 5`.
fn extract_handle(line: &str) -> Option<u64> {
    if let Some(pos) = line.find("# handle ") {
        let rest = &line[pos + 9..];
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        num.parse().ok()
    } else {
        None
    }
}

/// Parse `ip -json link show` output and filter to virtual devices
/// (bridges, VLANs, bonds).
fn parse_virtual_devices(json: &str) -> Result<Vec<VirtualDevice>, ServctlError> {
    let entries = parse_json_array(json, "ip link")?;
    let mut devices = Vec::new();
    for entry in entries {
        let Some(name) = entry.get("ifname").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(linkinfo) = entry.get("linkinfo") else {
            continue;
        };
        let Some(info_kind) = linkinfo.get("info_kind").and_then(|v| v.as_str()) else {
            continue;
        };
        // Only include virtual device types.
        if !matches!(info_kind, "bridge" | "vlan" | "bond") {
            continue;
        }
        let mut properties = std::collections::BTreeMap::new();
        if let Some(info_data) = linkinfo.get("info_data") {
            if let Some(obj) = info_data.as_object() {
                for (key, value) in obj {
                    if let Some(s) = value.as_str() {
                        properties.insert(key.clone(), s.to_string());
                    } else if let Some(n) = value.as_u64() {
                        properties.insert(key.clone(), n.to_string());
                    }
                }
            }
        }
        devices.push(VirtualDevice {
            name: name.to_string(),
            kind: info_kind.to_string(),
            mac: entry
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            mtu: entry.get("mtu").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            operstate: entry
                .get("operstate")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string()
                .to_lowercase(),
            properties,
        });
    }
    Ok(devices)
}

impl NetworkBackend {
    /// Detect which network manager controls each interface, read-only.
    /// NetworkManager is queried through `nmcli` when available (with a
    /// keyfile fallback); systemd-networkd and ifupdown are detected from
    /// their native configuration files. An interface claimed by more than
    /// one manager is reported as `conflict`; an unclaimed interface is
    /// `unknown`, never assumed unmanaged.
    fn detect_managers(&self, interfaces: &mut [NetworkInterface]) {
        let networkd = self.networkd_managed_names();
        let ifupdown = self.ifupdown_managed_names();
        let networkmanager = self.networkmanager_managed_names();
        for interface in interfaces {
            let mut managers = Vec::new();
            if networkmanager.contains(&interface.name) {
                managers.push(InterfaceManager::NetworkManager);
            }
            if networkd.contains(&interface.name) {
                managers.push(InterfaceManager::SystemdNetworkd);
            }
            if ifupdown.contains(&interface.name) {
                managers.push(InterfaceManager::Ifupdown);
            }
            interface.manager = match managers.as_slice() {
                [] => InterfaceManager::Unknown,
                [manager] => *manager,
                _ => InterfaceManager::Conflict,
            };
        }
    }

    /// Exact interface names claimed by systemd-networkd .network files.
    /// Match patterns containing wildcards are ignored rather than guessed.
    fn networkd_managed_names(&self) -> std::collections::BTreeSet<String> {
        let mut names = std::collections::BTreeSet::new();
        for relative in ["etc/systemd/network", "run/systemd/network"] {
            let Ok(entries) = read_dir_below(&self.root, relative) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|extension| extension.to_str()) != Some("network") {
                    continue;
                }
                let Ok(content) = read_text_file_at(&self.root, &path, MAX_NETWORK_FILE_BYTES)
                else {
                    continue;
                };
                let mut in_match = false;
                for line in content.lines() {
                    let line = line.trim();
                    if line.starts_with('[') {
                        in_match = line == "[Match]";
                        continue;
                    }
                    if in_match && !line.starts_with('#') {
                        if let Some((key, value)) = line.split_once('=') {
                            if key.trim() == "Name" {
                                for name in value.split_whitespace() {
                                    if !name.contains(['*', '?']) {
                                        names.insert(name.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        names
    }

    /// Interface names claimed by ifupdown /etc/network/interfaces stanzas.
    fn ifupdown_managed_names(&self) -> std::collections::BTreeSet<String> {
        let mut names = std::collections::BTreeSet::new();
        let Ok(content) = self.read_text("etc/network/interfaces") else {
            return names;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            if parts.next() == Some("iface") {
                if let Some(name) = parts.next() {
                    names.insert(name.to_string());
                }
            }
        }
        names
    }

    /// Interface names managed by NetworkManager: `nmcli` device status when
    /// the tool exists, otherwise connection keyfiles as a fallback.
    fn networkmanager_managed_names(&self) -> std::collections::BTreeSet<String> {
        let mut names = std::collections::BTreeSet::new();
        let nmcli = self.root.join(NMCLI_COMMAND.trim_start_matches('/'));
        if fs::symlink_metadata(&nmcli).is_ok_and(|metadata| metadata.file_type().is_file()) {
            if let Ok(output) = self.run_nmcli() {
                names.extend(parse_nmcli_devices(&output));
            }
            if !names.is_empty() {
                return names;
            }
        }
        // Keyfile fallback: [connection] interface-name=NAME entries.
        if let Ok(entries) = read_dir_below(&self.root, "etc/NetworkManager/system-connections") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|extension| extension.to_str()) != Some("nmconnection")
                {
                    continue;
                }
                let Ok(content) = read_text_file_at(&self.root, &path, MAX_NETWORK_FILE_BYTES)
                else {
                    continue;
                };
                for line in content.lines() {
                    if let Some((key, value)) = line.trim().split_once('=') {
                        if key.trim() == "interface-name" {
                            let name = value.trim();
                            if !name.is_empty() {
                                names.insert(name.to_string());
                            }
                        }
                    }
                }
            }
        }
        names
    }

    fn run_nmcli(&self) -> Result<String, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(NMCLI_COMMAND),
            args: vec![
                "-t".to_string(),
                "-f".to_string(),
                "DEVICE".to_string(),
                "device".to_string(),
                "status".to_string(),
            ],
            max_output_bytes: MAX_IP_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::execution(format!(
                "nmcli device status failed: {}",
                output.stderr.trim()
            )));
        }
        Ok(output.stdout)
    }
}

impl NetworkReader for NetworkBackend {
    fn read_interfaces(&self) -> Result<Vec<NetworkInterface>, ServctlError> {
        let mut interfaces = parse_interfaces(&self.run_ip(&["-json", "address", "show"])?)?;
        self.detect_managers(&mut interfaces);
        Ok(interfaces)
    }

    fn read_routes(&self) -> Result<Vec<RouteEntry>, ServctlError> {
        parse_routes(&self.run_ip(&["-json", "route", "show"])?)
    }

    fn read_dns(&self) -> Result<DnsConfig, ServctlError> {
        let content = self.read_text("etc/resolv.conf")?;
        let mut config = parse_resolv_conf(&content);
        // Detect systemd-resolved stub (127.0.0.53) and also read the
        // upstream resolv.conf which contains the actual upstream servers.
        if config.nameservers.iter().any(|ns| ns == "127.0.0.53") {
            if let Ok(upstream) = self.read_text("run/systemd/resolve/resolv.conf") {
                let upstream_config = parse_resolv_conf(&upstream);
                for ns in upstream_config.nameservers {
                    if !config.nameservers.contains(&ns) {
                        config.nameservers.push(ns);
                    }
                }
            }
        }
        Ok(config)
    }

    fn read_firewall(&self) -> Result<Vec<FirewallTable>, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from("/usr/sbin/nft"),
            args: vec!["list".to_string(), "ruleset".to_string()],
            max_output_bytes: MAX_IP_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("nft command failed: {}", output.stderr.trim()),
            ));
        }
        parse_nft_ruleset(&output.stdout)
    }

    fn read_virtual_devices(&self) -> Result<Vec<VirtualDevice>, ServctlError> {
        let json = self.run_ip(&["-json", "link", "show"])?;
        parse_virtual_devices(&json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESSES_JSON: &str = r#"[
        {"ifindex":1,"ifname":"lo","mtu":65536,"operstate":"UNKNOWN","address":"00:00:00:00:00:00",
         "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"},
                      {"family":"inet6","local":"::1","prefixlen":128,"scope":"host"}]},
        {"ifindex":2,"ifname":"eth0","mtu":1500,"operstate":"UP","address":"00:11:22:33:44:55",
         "addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global"}]}
    ]"#;

    const ROUTES_JSON: &str = r#"[
        {"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"boot","metric":100},
        {"dst":"192.0.2.0","dev":"eth0","protocol":"kernel","scope":"link","prefpref":0}
    ]"#;

    #[test]
    fn parses_interfaces_and_addresses() {
        let interfaces = parse_interfaces(ADDRESSES_JSON).unwrap();
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interfaces[0].name, "lo");
        assert_eq!(interfaces[0].operstate, "unknown");
        assert_eq!(interfaces[0].addresses.len(), 2);
        assert_eq!(interfaces[0].addresses[0].local, "127.0.0.1");
        assert_eq!(interfaces[0].addresses[0].prefix_len, 8);
        assert_eq!(interfaces[1].name, "eth0");
        assert_eq!(interfaces[1].operstate, "up");
        assert_eq!(interfaces[1].mtu, 1500);
        assert_eq!(interfaces[1].mac, "00:11:22:33:44:55");
        assert_eq!(interfaces[1].addresses[0].family, "inet");
        assert_eq!(interfaces[1].addresses[0].scope, "global");
    }

    #[test]
    fn parses_routes_with_optional_fields() {
        let routes = parse_routes(ROUTES_JSON).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].destination, "default");
        assert_eq!(routes[0].gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(routes[0].interface.as_deref(), Some("eth0"));
        assert_eq!(routes[0].protocol.as_deref(), Some("boot"));
        assert_eq!(routes[0].metric, Some(100));
        assert_eq!(routes[1].destination, "192.0.2.0");
        assert_eq!(routes[1].gateway, None);
        assert_eq!(routes[1].metric, None);
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(parse_interfaces("not json").is_err());
        assert!(parse_routes("{}").is_err());
    }

    #[test]
    fn parses_resolv_conf_nameservers() {
        let config = parse_resolv_conf(
            "# comment\n; another\nnameserver 192.0.2.1\nnameserver 192.0.2.2\noptions edns0\n\n",
        );
        assert_eq!(config.nameservers, vec!["192.0.2.1", "192.0.2.2"]);
    }

    struct FakeRunner {
        output: crate::command::CommandOutput,
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &self,
            _request: CommandRequest,
        ) -> Result<crate::command::CommandOutput, ServctlError> {
            Ok(self.output.clone())
        }
    }

    #[test]
    fn command_failure_is_a_stable_error() {
        let backend = NetworkBackend::with_runner_and_root(
            Box::new(FakeRunner {
                output: crate::command::CommandOutput {
                    code: Some(1),
                    signal: None,
                    stdout: String::new(),
                    stderr: "Cannot find device".to_string(),
                },
            }),
            PathBuf::from("/"),
        );
        let error = backend.read_interfaces().unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert!(error.message.contains("Cannot find device"));
    }

    #[test]
    fn successful_command_output_is_parsed() {
        let backend = NetworkBackend::with_runner_and_root(
            Box::new(FakeRunner {
                output: crate::command::CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: ROUTES_JSON.to_string(),
                    stderr: String::new(),
                },
            }),
            PathBuf::from("/"),
        );
        let routes = backend.read_routes().unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].destination, "default");
    }

    #[test]
    fn reads_dns_from_a_fixture_root() {
        let root = std::env::temp_dir().join(format!("servctl-network-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/resolv.conf"), "nameserver 192.0.2.53\n").unwrap();
        let backend = NetworkBackend::with_runner_and_root(
            Box::new(FakeRunner {
                output: crate::command::CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            }),
            root.clone(),
        );
        let config = backend.read_dns().unwrap();
        assert_eq!(config.nameservers, vec!["192.0.2.53"]);
        fs::remove_dir_all(root).unwrap();
    }

    struct FakeNetworkRunner {
        ip_output: String,
        nmcli_output: Option<String>,
    }

    impl CommandRunner for FakeNetworkRunner {
        fn run(
            &self,
            request: CommandRequest,
        ) -> Result<crate::command::CommandOutput, ServctlError> {
            let program = request.program.to_string_lossy();
            let (stdout, code) = if program.ends_with("nmcli") {
                match &self.nmcli_output {
                    Some(output) => (output.clone(), 0),
                    None => (String::new(), 1),
                }
            } else {
                (self.ip_output.clone(), 0)
            };
            Ok(crate::command::CommandOutput {
                code: Some(code),
                signal: None,
                stdout,
                stderr: String::new(),
            })
        }
    }

    fn manager_fixture(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("servctl-network-mgr-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc")).unwrap();
        root
    }

    fn interfaces_by_name(
        root: &std::path::Path,
        nmcli_output: Option<String>,
    ) -> Vec<NetworkInterface> {
        let backend = NetworkBackend::with_runner_and_root(
            Box::new(FakeNetworkRunner {
                ip_output: ADDRESSES_JSON.to_string(),
                nmcli_output,
            }),
            root.to_path_buf(),
        );
        backend.read_interfaces().unwrap()
    }

    fn interface_manager(interfaces: &[NetworkInterface], name: &str) -> InterfaceManager {
        interfaces
            .iter()
            .find(|interface| interface.name == name)
            .unwrap()
            .manager
    }

    #[test]
    fn detects_systemd_networkd_from_match_files() {
        let root = manager_fixture("networkd");
        fs::create_dir_all(root.join("etc/systemd/network")).unwrap();
        fs::write(
            root.join("etc/systemd/network/eth0.network"),
            "[Match]\nName=eth0\n\n[Network]\nDHCP=yes\n",
        )
        .unwrap();
        let interfaces = interfaces_by_name(&root, None);
        assert_eq!(
            interface_manager(&interfaces, "eth0"),
            InterfaceManager::SystemdNetworkd
        );
        assert_eq!(
            interface_manager(&interfaces, "lo"),
            InterfaceManager::Unknown
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ignores_networkd_wildcard_patterns() {
        let root = manager_fixture("networkd-pattern");
        fs::create_dir_all(root.join("etc/systemd/network")).unwrap();
        fs::write(
            root.join("etc/systemd/network/pattern.network"),
            "[Match]\nName=eth*\n",
        )
        .unwrap();
        let interfaces = interfaces_by_name(&root, None);
        assert_eq!(
            interface_manager(&interfaces, "eth0"),
            InterfaceManager::Unknown
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_ifupdown_and_conflicts() {
        let root = manager_fixture("ifupdown");
        fs::create_dir_all(root.join("etc/network")).unwrap();
        fs::write(
            root.join("etc/network/interfaces"),
            "auto eth0\niface eth0 inet dhcp\n",
        )
        .unwrap();
        let interfaces = interfaces_by_name(&root, None);
        assert_eq!(
            interface_manager(&interfaces, "eth0"),
            InterfaceManager::Ifupdown
        );
        // Claiming the same interface through networkd is a conflict.
        fs::create_dir_all(root.join("etc/systemd/network")).unwrap();
        fs::write(
            root.join("etc/systemd/network/eth0.network"),
            "[Match]\nName=eth0\n",
        )
        .unwrap();
        let interfaces = interfaces_by_name(&root, None);
        assert_eq!(
            interface_manager(&interfaces, "eth0"),
            InterfaceManager::Conflict
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_networkmanager_through_nmcli() {
        let root = manager_fixture("networkmanager");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::write(root.join("usr/bin/nmcli"), b"#!/bin/false\n").unwrap();
        let interfaces = interfaces_by_name(&root, Some("eth0\n".to_string()));
        assert_eq!(
            interface_manager(&interfaces, "eth0"),
            InterfaceManager::NetworkManager
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn networkmanager_keyfile_fallback() {
        let root = manager_fixture("networkmanager-keyfile");
        fs::create_dir_all(root.join("etc/NetworkManager/system-connections")).unwrap();
        fs::write(
            root.join("etc/NetworkManager/system-connections/eth0.nmconnection"),
            "[connection]\nid=Wired connection 1\ninterface-name=eth0\n\n[ipv4]\nmethod=auto\n",
        )
        .unwrap();
        let interfaces = interfaces_by_name(&root, None);
        assert_eq!(
            interface_manager(&interfaces, "eth0"),
            InterfaceManager::NetworkManager
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn descriptor_is_read_only() {
        let descriptor = NetworkBackend::descriptor();
        assert_eq!(descriptor.id, "network-native-read");
        assert_eq!(
            descriptor.operations,
            vec![
                "network.interfaces",
                "network.routes",
                "network.dns",
                "network.firewall",
                "network.virtual_devices"
            ]
        );
        assert_eq!(descriptor.lock_scope, "none-read-only");
        assert_eq!(descriptor.recovery, "not-applicable");
    }
}
