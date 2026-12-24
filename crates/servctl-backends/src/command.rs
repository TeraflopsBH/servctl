use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use servctl_core::ServctlError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub max_output_bytes: usize,
    pub timeout_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

pub trait CommandRunner {
    fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError>;
}

#[derive(Debug, Default)]
pub struct NativeCommandRunner;

impl CommandRunner for NativeCommandRunner {
    fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
        if request.program.is_relative() {
            return Err(ServctlError::invalid_input(
                "native command program must be an absolute path",
            ));
        }

        let max_output_bytes = request.max_output_bytes;
        let timeout_seconds = request.timeout_seconds;
        let mut child = Command::new(&request.program)
            .args(&request.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                ServctlError::execution(format!(
                    "unable to execute {}: {error}",
                    request.program.display()
                ))
            })?;

        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ServctlError::internal(
                "native command pipes were not created",
            ));
        };

        let stdout_handle = thread::spawn(move || read_limited(stdout, max_output_bytes));
        let stderr_handle = thread::spawn(move || read_limited(stderr, max_output_bytes));
        let deadline = Instant::now() + Duration::from_secs(timeout_seconds);

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(ServctlError::execution(format!(
                        "unable to wait for {}: {error}",
                        request.program.display()
                    )));
                }
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(ServctlError::execution(format!(
                    "native command timed out after {timeout_seconds} seconds"
                )));
            }
            thread::sleep(Duration::from_millis(10));
        };

        let stdout_result = stdout_handle.join();
        let stderr_result = stderr_handle.join();
        let stdout = reader_result(stdout_result, "stdout")?;
        let stderr = reader_result(stderr_result, "stderr")?;

        if stdout.len() > max_output_bytes || stderr.len() > max_output_bytes {
            return Err(ServctlError::execution(format!(
                "native command output exceeded {} bytes",
                max_output_bytes
            )));
        }

        Ok(CommandOutput {
            code: status.code(),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

fn read_limited<R: Read>(reader: R, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut limited = reader.take(limit.saturating_add(1) as u64);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn reader_result(
    result: thread::Result<std::io::Result<Vec<u8>>>,
    stream: &str,
) -> Result<Vec<u8>, ServctlError> {
    match result {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(error)) => Err(ServctlError::execution(format!(
            "unable to read native command {stream}: {error}"
        ))),
        Err(_) => Err(ServctlError::internal(format!(
            "native command {stream} reader panicked"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_programs_are_rejected() {
        let request = CommandRequest {
            program: PathBuf::from("dpkg-query"),
            args: vec![],
            max_output_bytes: 1024,
            timeout_seconds: 5,
        };
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::InvalidInput);
    }

    #[test]
    fn output_limit_is_enforced() {
        let request = CommandRequest {
            program: PathBuf::from("/usr/bin/printf"),
            args: vec!["123456".to_string()],
            max_output_bytes: 3,
            timeout_seconds: 5,
        };
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::ExecutionFailed);
        assert!(error.message.contains("exceeded"));
    }

    #[test]
    fn timeout_is_enforced() {
        let request = CommandRequest {
            program: PathBuf::from("/usr/bin/sleep"),
            args: vec!["2".to_string()],
            max_output_bytes: 1024,
            timeout_seconds: 0,
        };
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::ExecutionFailed);
        assert!(error.message.contains("timed out"));
    }
}
