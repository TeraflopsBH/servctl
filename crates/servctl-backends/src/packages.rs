use std::path::PathBuf;

use servctl_core::{ErrorCode, PackageStatus, PackageStatusReader, ServctlError};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};

const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

pub struct PackageStatusBackend<R = NativeCommandRunner> {
    runner: R,
}

impl PackageStatusBackend<NativeCommandRunner> {
    pub fn new() -> Self {
        Self {
            runner: NativeCommandRunner,
        }
    }
}

impl Default for PackageStatusBackend<NativeCommandRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R> PackageStatusBackend<R> {
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: CommandRunner> PackageStatusReader for PackageStatusBackend<R> {
    fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
        let request = CommandRequest {
            program: PathBuf::from(DPKG_QUERY),
            args: vec![
                "--show".to_string(),
                "--showformat=${binary:Package}\\t${db:Status-Abbrev}\\n".to_string(),
            ],
            max_output_bytes: MAX_OUTPUT_BYTES,
            timeout_seconds: 30,
        };
        let output = self.runner.run(request)?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!(
                    "dpkg-query exited with status {}: {}",
                    output.code.unwrap_or(-1),
                    output.stderr.trim()
                ),
            ));
        }
        parse_package_status(&output.stdout)
    }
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
    use super::*;
    use crate::command::CommandOutput;

    struct FakeRunner {
        output: Result<CommandOutput, ServctlError>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, _request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.output.clone()
        }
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
        let backend = PackageStatusBackend::with_runner(FakeRunner {
            output: Ok(CommandOutput {
                code: Some(1),
                stdout: String::new(),
                stderr: "native error".to_string(),
            }),
        });
        let error = backend.read_package_status().unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert!(error.message.contains("native error"));
    }
}
