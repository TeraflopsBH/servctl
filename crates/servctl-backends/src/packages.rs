use servctl_core::{
    BackendDescriptor, ErrorCode, PackageStatus, PackageStatusReader, ServctlError,
};

use crate::command::{CommandRunner, NativeCommandRunner, NativeReadOperation};

pub struct PackageStatusBackend {
    runner: NativeCommandRunner,
}

impl PackageStatusBackend {
    pub fn new() -> Self {
        Self {
            runner: NativeCommandRunner,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "dpkg-query-read",
            version: "0.1.0",
            description: "Fixed read-only dpkg status inspection",
            operations: vec!["packages.status"],
            resource_ownership: vec!["packages"],
            native_prerequisites: vec!["/usr/bin/dpkg-query"],
            lock_scope: "native-dpkg-query-read",
            recovery: "not-applicable",
            interrupt_policy: "bounded-read; timeout-outcome-unknown",
        }
    }
}

impl Default for PackageStatusBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PackageStatusReader for PackageStatusBackend {
    fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
        read_package_status_with(&self.runner)
    }
}

fn read_package_status_with<R: CommandRunner>(runner: &R) -> Result<PackageStatus, ServctlError> {
    let output = runner.run(NativeReadOperation::DpkgQueryStatus.request())?;
    if !output.success() {
        let (status, code) = match (output.code, output.signal) {
            (_, Some(signal)) => (format!("signal {signal}"), ErrorCode::PartialOrUncertain),
            (Some(code), None) => (code.to_string(), ErrorCode::ExecutionFailed),
            (None, None) => ("unknown".to_string(), ErrorCode::PartialOrUncertain),
        };
        return Err(ServctlError::new(
            code,
            format!(
                "dpkg-query exited with status {status}: {}",
                output.stderr.trim()
            ),
        ));
    }
    parse_package_status(&output.stdout)
}

fn parse_package_status(output: &str) -> Result<PackageStatus, ServctlError> {
    let mut status = PackageStatus {
        total: 0,
        installed: 0,
        not_installed: 0,
        config_files: 0,
        other: 0,
    };

    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let abbreviation = line
            .split('\t')
            .nth(1)
            .ok_or_else(|| ServctlError::execution("unexpected dpkg-query output format"))?;
        let state = abbreviation.chars().take(2).collect::<String>();
        match state.as_str() {
            "ii" => status.installed += 1,
            "un" => status.not_installed += 1,
            "rc" => status.config_files += 1,
            _ => status.other += 1,
        }
        status.total += 1;
    }

    Ok(status)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::command::{CommandOutput, CommandRequest};

    struct FakeRunner {
        output: Result<CommandOutput, ServctlError>,
        requests: RefCell<Vec<CommandRequest>>,
    }

    impl FakeRunner {
        fn new(output: Result<CommandOutput, ServctlError>) -> Self {
            Self {
                output,
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.requests.borrow_mut().push(request);
            self.output.clone()
        }
    }

    fn successful_output(stdout: &str) -> Result<CommandOutput, ServctlError> {
        Ok(CommandOutput {
            code: Some(0),
            signal: None,
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    #[test]
    fn parses_package_status_counts() {
        let status =
            parse_package_status("alpha\tii \nbeta\trc \ngamma\tun \ndelta\thi \n").unwrap();
        assert_eq!(status.total, 4);
        assert_eq!(status.installed, 1);
        assert_eq!(status.not_installed, 1);
        assert_eq!(status.config_files, 1);
        assert_eq!(status.other, 1);
    }

    #[test]
    fn rejects_malformed_output() {
        assert!(parse_package_status("missing-separator\n").is_err());
    }

    #[test]
    fn preserves_native_failure() {
        let runner = FakeRunner::new(Ok(CommandOutput {
            code: Some(1),
            signal: None,
            stdout: String::new(),
            stderr: "native error".to_string(),
        }));
        let error = read_package_status_with(&runner).unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert!(error.message.contains("native error"));
    }

    #[test]
    fn preserves_signal_as_unknown() {
        let runner = FakeRunner::new(Ok(CommandOutput {
            code: None,
            signal: Some(15),
            stdout: String::new(),
            stderr: String::new(),
        }));
        let error = read_package_status_with(&runner).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(error.message.contains("signal 15"));
    }

    #[test]
    fn uses_the_fixed_dpkg_read_operation() {
        let runner = FakeRunner::new(successful_output("alpha\tii \n"));
        let status = read_package_status_with(&runner).unwrap();
        assert_eq!(status.total, 1);
        let requests = runner.requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].program,
            std::path::PathBuf::from("/usr/bin/dpkg-query")
        );
        assert_eq!(requests[0].args.len(), 2);
    }
}
