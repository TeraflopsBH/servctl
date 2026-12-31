//! Read-only systemd service inspection (M3-03 first increment).
//!
//! Runs `systemctl list-units` read-only through the bounded native command
//! runner and parses the stable column layout. No unit is started, stopped,
//! enabled, or otherwise changed by this backend.

use std::path::PathBuf;

use servctl_core::{BackendDescriptor, ErrorCode, ServctlError, ServiceUnitStatus, ServicesReader};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};

const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Parse `systemctl list-units --type=service --all --no-legend --no-pager`
/// output into typed unit statuses. Failed units may carry a `●` or `*`
/// bullet depending on locale (LC_ALL=C uses ASCII `*`).
fn parse_list_units(output: &str) -> Vec<ServiceUnitStatus> {
    let mut units = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches('●')
            .trim_start_matches('*')
            .trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(name), Some(load), Some(active), Some(sub)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let description = parts.collect::<Vec<_>>().join(" ");
        units.push(ServiceUnitStatus {
            name: name.to_string(),
            load: load.to_string(),
            active: active.to_string(),
            sub: sub.to_string(),
            description,
        });
    }
    units
}

pub struct SystemdBackend {
    runner: Box<dyn CommandRunner>,
}

impl Default for SystemdBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemdBackend {
    pub fn new() -> Self {
        Self {
            runner: Box::new(NativeCommandRunner),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "systemd-services-read",
            version: "0.1.0",
            description: "Read-only systemd service unit inspection",
            operations: vec!["system.services"],
            resource_ownership: vec!["systemd"],
            native_prerequisites: vec![SYSTEMCTL],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "not-applicable-read-only",
        }
    }

    #[cfg(test)]
    fn with_runner(runner: Box<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    fn list_units(&self) -> Result<Vec<ServiceUnitStatus>, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(SYSTEMCTL),
            args: vec![
                "list-units".to_string(),
                "--type=service".to_string(),
                "--all".to_string(),
                "--no-legend".to_string(),
                "--no-pager".to_string(),
            ],
            max_output_bytes: 4 * 1024 * 1024,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("systemctl list-units failed: {}", output.stderr.trim()),
            ));
        }
        Ok(parse_list_units(&output.stdout))
    }
}

impl ServicesReader for SystemdBackend {
    fn read_services(&self) -> Result<Vec<ServiceUnitStatus>, ServctlError> {
        self.list_units()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_list_units_columns_and_bullets() {
        let output = "\
ssh.service       loaded active running OpenSSH server daemon
● cron.service    loaded failed failed  Regular background program processing daemon jobs
dbus.service      loaded active running D-Bus System Message Bus

getty@tty1.service loaded active running Getty on tty1
";
        let units = parse_list_units(output);
        assert_eq!(units.len(), 4);
        assert_eq!(units[0].name, "ssh.service");
        assert_eq!(units[0].load, "loaded");
        assert_eq!(units[0].active, "active");
        assert_eq!(units[0].sub, "running");
        assert_eq!(units[0].description, "OpenSSH server daemon");
        assert_eq!(units[1].name, "cron.service");
        assert_eq!(units[1].active, "failed");
        assert_eq!(units[1].sub, "failed");
        assert_eq!(
            units[1].description,
            "Regular background program processing daemon jobs"
        );
        assert_eq!(units[3].name, "getty@tty1.service");
        assert_eq!(units[3].description, "Getty on tty1");
    }

    #[test]
    fn ignores_blank_and_malformed_lines() {
        let units =
            parse_list_units("\n  \nshort line\nvalid.service loaded active running Demo\n");
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].name, "valid.service");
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
        let backend = SystemdBackend::with_runner(Box::new(FakeRunner {
            output: crate::command::CommandOutput {
                code: Some(1),
                signal: None,
                stdout: String::new(),
                stderr: "Unit foo.service not found.".to_string(),
            },
        }));
        let error = backend.read_services().unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert!(
            error.message.contains("not found"),
            "missing stderr: {}",
            error.message
        );
    }

    #[test]
    fn successful_command_output_is_parsed() {
        let backend = SystemdBackend::with_runner(Box::new(FakeRunner {
            output: crate::command::CommandOutput {
                code: Some(0),
                signal: None,
                stdout: "demo.service loaded active running Demo service\n".to_string(),
                stderr: String::new(),
            },
        }));
        let units = backend.read_services().unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].name, "demo.service");
        assert_eq!(units[0].description, "Demo service");
    }

    #[test]
    fn descriptor_is_read_only() {
        let descriptor = SystemdBackend::descriptor();
        assert_eq!(descriptor.id, "systemd-services-read");
        assert_eq!(descriptor.operations, vec!["system.services"]);
        assert_eq!(descriptor.lock_scope, "none-read-only");
    }
}
