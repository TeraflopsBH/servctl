use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

use servctl_core::{ErrorCode, ServctlError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandRequest {
    pub(crate) program: PathBuf,
    pub(crate) args: Vec<String>,
    pub(crate) max_output_bytes: usize,
    pub(crate) timeout_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandOutput {
    pub(crate) code: Option<i32>,
    pub(crate) signal: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl CommandOutput {
    pub(crate) fn success(&self) -> bool {
        self.code == Some(0) && self.signal.is_none()
    }
}

pub(crate) trait CommandRunner {
    fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError>;
}

#[derive(Debug, Default)]
pub(crate) struct NativeCommandRunner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeReadOperation {
    DpkgQueryStatus,
}

impl NativeReadOperation {
    pub(crate) fn request(self) -> CommandRequest {
        match self {
            Self::DpkgQueryStatus => CommandRequest {
                program: PathBuf::from("/usr/bin/dpkg-query"),
                args: vec![
                    "--show".to_string(),
                    "--showformat=${binary:Package}\\t${db:Status-Abbrev}\\n".to_string(),
                ],
                max_output_bytes: 1024 * 1024,
                timeout_seconds: 30,
            },
        }
    }
}

impl CommandRunner for NativeCommandRunner {
    fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
        if request.program.is_relative() {
            return Err(ServctlError::invalid_input(
                "native command program must be an absolute path",
            ));
        }

        let max_output_bytes = request.max_output_bytes;
        let timeout_seconds = request.timeout_seconds;
        let mut command = Command::new(&request.program);
        command
            .args(&request.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);

        let mut child = command.spawn().map_err(|error| {
            ServctlError::execution(format!(
                "unable to execute {}: {error}",
                request.program.display()
            ))
        })?;

        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            terminate(&mut child);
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
                    terminate(&mut child);
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(ServctlError::new(
                        ErrorCode::PartialOrUncertain,
                        format!(
                            "unable to determine native command outcome for {}: {error}",
                            request.program.display()
                        ),
                    ));
                }
            }

            if Instant::now() >= deadline {
                terminate(&mut child);
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!(
                        "native command timed out after {timeout_seconds} seconds; outcome is unknown"
                    ),
                ));
            }
            thread::sleep(Duration::from_millis(10));
        };

        let stdout_result = stdout_handle.join();
        let stderr_result = stderr_handle.join();
        let stdout = reader_result(stdout_result, "stdout")?;
        let stderr = reader_result(stderr_result, "stderr")?;

        if stdout.len() > max_output_bytes || stderr.len() > max_output_bytes {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!(
                    "native command output exceeded {} bytes; outcome is unknown",
                    max_output_bytes
                ),
            ));
        }

        let (code, signal) = status_parts(&status);
        Ok(CommandOutput {
            code,
            signal,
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
        Ok(Err(error)) => Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            format!("unable to read native command {stream}; outcome is unknown: {error}"),
        )),
        Err(_) => Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            format!("native command {stream} reader panicked; outcome is unknown"),
        )),
    }
}

fn status_parts(status: &ExitStatus) -> (Option<i32>, Option<i32>) {
    let code = status.code();
    #[cfg(unix)]
    let signal = status.signal();
    #[cfg(not(unix))]
    let signal = None;
    (code, signal)
}

#[cfg(unix)]
fn terminate(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        if pid > 0 {
            // Safety: the child was spawned with process_group(0), so -pid targets
            // only that child's process group, never the servctl process group.
            let result = unsafe { libc::kill(-pid, libc::SIGKILL) };
            if result == 0 {
                let _ = child.wait();
                return;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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
        assert_eq!(error.code, ErrorCode::InvalidInput);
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
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(error.message.contains("exceeded"));
    }

    #[test]
    fn timeout_is_enforced_and_marked_unknown() {
        let request = CommandRequest {
            program: PathBuf::from("/usr/bin/sleep"),
            args: vec!["2".to_string()],
            max_output_bytes: 1024,
            timeout_seconds: 0,
        };
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(error.message.contains("unknown"));
    }

    #[test]
    fn timeout_kills_the_descendant_process_group() {
        let request = CommandRequest {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_string(), "sleep 5 & wait".to_string()],
            max_output_bytes: 1024,
            timeout_seconds: 1,
        };
        let started = std::time::Instant::now();
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "descendant process kept the command alive"
        );
    }

    #[test]
    fn dpkg_read_operation_has_fixed_arguments() {
        let request = NativeReadOperation::DpkgQueryStatus.request();
        assert_eq!(request.program, PathBuf::from("/usr/bin/dpkg-query"));
        assert_eq!(
            request.args,
            vec![
                "--show".to_string(),
                "--showformat=${binary:Package}\\t${db:Status-Abbrev}\\n".to_string(),
            ]
        );
        assert_eq!(request.timeout_seconds, 30);
    }
}
