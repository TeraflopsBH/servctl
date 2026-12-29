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
    BackendDescriptor, DnsConfig, ErrorCode, NetworkAddress, NetworkInterface, NetworkReader,
    RouteEntry, ServctlError,
};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};

const IP_COMMAND: &str = "/usr/bin/ip";
const MAX_IP_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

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
            description: "Read-only interface, route, and resolver inspection",
            operations: vec!["network.interfaces", "network.routes", "network.dns"],
            resource_ownership: vec!["network"],
            native_prerequisites: vec![IP_COMMAND, "/etc/resolv.conf"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "bounded-read",
        }
    }

    #[cfg(test)]
    fn with_runner_and_root(runner: Box<dyn CommandRunner>, root: PathBuf) -> Self {
        Self { runner, root }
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
            format!("unable to parse {command} JSON output: {error}"),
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

impl NetworkReader for NetworkBackend {
    fn read_interfaces(&self) -> Result<Vec<NetworkInterface>, ServctlError> {
        parse_interfaces(&self.run_ip(&["-json", "address", "show"])?)
    }

    fn read_routes(&self) -> Result<Vec<RouteEntry>, ServctlError> {
        parse_routes(&self.run_ip(&["-json", "route", "show"])?)
    }

    fn read_dns(&self) -> Result<DnsConfig, ServctlError> {
        let path = self.root.join("etc/resolv.conf");
        let content = fs::read_to_string(&path).map_err(|error| {
            ServctlError::execution(format!("unable to read {}: {error}", path.display()))
        })?;
        Ok(parse_resolv_conf(&content))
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

    #[test]
    fn descriptor_is_read_only() {
        let descriptor = NetworkBackend::descriptor();
        assert_eq!(descriptor.id, "network-native-read");
        assert_eq!(
            descriptor.operations,
            vec!["network.interfaces", "network.routes", "network.dns"]
        );
        assert_eq!(descriptor.lock_scope, "none-read-only");
        assert_eq!(descriptor.recovery, "not-applicable");
    }
}
