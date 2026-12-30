use std::io::{self, ErrorKind, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::fd::AsRawFd;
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

    /// Run a sensitive native operation without generic forced termination on
    /// timeout or output failure. The default is for fixture runners; the
    /// native implementation detaches a reaper and returns an uncertain result.
    fn run_sensitive(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
        self.run(request)
    }

    /// Run a native command with stdin input (for tools that read scripts
    /// from stdin, such as sfdisk). The default is for fixture runners that
    /// do not support input; the native implementation pipes the input to
    /// the child and closes stdin afterwards.
    fn run_with_input(
        &self,
        _request: CommandRequest,
        input: &[u8],
    ) -> Result<CommandOutput, ServctlError> {
        let _ = input;
        Err(ServctlError::unsupported(
            "this command runner does not support stdin input",
        ))
    }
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

impl NativeCommandRunner {
    /// Maximum stdin payload piped to a native command (64 KiB; partition
    /// table scripts are far smaller).
    const MAX_STDIN_BYTES: usize = 64 * 1024;

    fn run_impl(
        &self,
        request: CommandRequest,
        input: Option<&[u8]>,
        kill_on_timeout: bool,
    ) -> Result<CommandOutput, ServctlError> {
        if request.program.is_relative() {
            return Err(ServctlError::invalid_input(
                "native command program must be an absolute path",
            ));
        }
        if let Some(input) = input {
            if input.len() > Self::MAX_STDIN_BYTES {
                return Err(ServctlError::invalid_input(
                    "native command stdin input exceeds the size limit",
                ));
            }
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
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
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

        // Pipe the stdin script to the child and close stdin so the tool
        // sees end-of-file after the input.
        if let Some(input) = input {
            let mut stdin = child.stdin.take().ok_or_else(|| {
                ServctlError::internal("native command stdin pipe was not created")
            })?;
            if let Err(error) = stdin.write_all(input) {
                terminate(&mut child);
                return Err(ServctlError::execution(format!(
                    "unable to write native command stdin: {error}"
                )));
            }
        }

        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take())
        else {
            if kill_on_timeout {
                terminate(&mut child);
            }
            return Err(ServctlError::internal(
                "native command pipes were not created",
            ));
        };
        #[cfg(unix)]
        if let Err(error) = set_nonblocking(&stdout).and_then(|_| set_nonblocking(&stderr)) {
            if kill_on_timeout {
                terminate(&mut child);
            } else {
                detach_sensitive_child(child, stdout, stderr);
            }
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                format!("unable to configure native command pipes: {error}"),
            ));
        }
        #[cfg(not(unix))]
        let _ = (&mut stdout, &mut stderr);

        let mut stdout_buffer = OutputBuffer::new(max_output_bytes);
        let mut stderr_buffer = OutputBuffer::new(max_output_bytes);
        let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
        let mut status = None;
        macro_rules! abort_or_detach {
            () => {
                if kill_on_timeout {
                    abort_child(&mut child, &status);
                } else {
                    detach_sensitive_child(child, stdout, stderr);
                }
            };
        }

        loop {
            if status.is_none() {
                match child.try_wait() {
                    Ok(Some(exit_status)) => status = Some(exit_status),
                    Ok(None) => {}
                    Err(error) => {
                        abort_or_detach!();
                        return Err(ServctlError::new(
                            ErrorCode::PartialOrUncertain,
                            format!(
                                "unable to determine native command outcome for {}: {error}",
                                request.program.display()
                            ),
                        ));
                    }
                }
            }

            if let Err(error) = drain_pipe(&mut stdout, &mut stdout_buffer) {
                abort_or_detach!();
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!("unable to read native command stdout; outcome is unknown: {error}"),
                ));
            }
            if let Err(error) = drain_pipe(&mut stderr, &mut stderr_buffer) {
                abort_or_detach!();
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!("unable to read native command stderr; outcome is unknown: {error}"),
                ));
            }

            if stdout_buffer.overflow || stderr_buffer.overflow {
                abort_or_detach!();
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!(
                        "native command output exceeded {} bytes; outcome is unknown",
                        max_output_bytes
                    ),
                ));
            }

            // Do not wait for pipe EOF after the child exits: an escaped
            // descendant can retain a write end forever. The deadline and
            // nonblocking reads bound the entire operation instead.
            if status.is_some() && stdout_buffer.eof && stderr_buffer.eof {
                break;
            }
            if Instant::now() >= deadline {
                abort_or_detach!();
                return Err(ServctlError::new(
                    ErrorCode::PartialOrUncertain,
                    format!(
                        "native command timed out after {timeout_seconds} seconds; outcome is unknown"
                    ),
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }

        let status = status.expect("child status is set when pipes reach EOF");
        let (code, signal) = status_parts(&status);
        Ok(CommandOutput {
            code,
            signal,
            stdout: String::from_utf8_lossy(&stdout_buffer.bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buffer.bytes).into_owned(),
        })
    }
}

impl CommandRunner for NativeCommandRunner {
    fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
        self.run_impl(request, None, true)
    }

    fn run_sensitive(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
        self.run_impl(request, None, false)
    }

    fn run_with_input(
        &self,
        request: CommandRequest,
        input: &[u8],
    ) -> Result<CommandOutput, ServctlError> {
        self.run_impl(request, Some(input), true)
    }
}

struct OutputBuffer {
    bytes: Vec<u8>,
    limit: usize,
    overflow: bool,
    eof: bool,
}

impl OutputBuffer {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            overflow: false,
            eof: false,
        }
    }
}

/// Drain currently available bytes without ever blocking on a pipe. Output
/// beyond the limit is reported immediately; the caller then terminates the
/// child rather than leaving a full pipe to block it.
fn drain_pipe<R: Read>(reader: &mut R, output: &mut OutputBuffer) -> std::io::Result<()> {
    if output.eof || output.overflow {
        return Ok(());
    }
    let mut chunk = [0_u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                output.eof = true;
                return Ok(());
            }
            Ok(count) => {
                let remaining = output.limit.saturating_sub(output.bytes.len());
                if count > remaining {
                    output.bytes.extend_from_slice(&chunk[..remaining]);
                    output.overflow = true;
                    return Ok(());
                }
                output.bytes.extend_from_slice(&chunk[..count]);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn set_nonblocking<R: AsRawFd>(reader: &R) -> std::io::Result<()> {
    let fd = reader.as_raw_fd();
    // Safety: fcntl is called on a live pipe descriptor owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // Safety: O_NONBLOCK changes only this pipe's file status flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_nonblocking<R>(_reader: &R) -> std::io::Result<()> {
    Ok(())
}

/// Leave a sensitive native process running after an uncertain result. A
/// detached reaper drains both pipes and waits without joining it in the
/// caller, so a timeout never becomes an implicit SIGKILL or an unbounded wait.
fn detach_sensitive_child(mut child: Child, mut stdout: ChildStdout, mut stderr: ChildStderr) {
    let _ = thread::Builder::new()
        .name("servctl-sensitive-reaper".to_string())
        .spawn(move || {
            let output = thread::spawn(move || {
                let _ = io::copy(&mut stdout, &mut io::sink());
            });
            let errors = thread::spawn(move || {
                let _ = io::copy(&mut stderr, &mut io::sink());
            });
            let _ = child.wait();
            let _ = output.join();
            let _ = errors.join();
        });
}

fn abort_child(child: &mut Child, status: &Option<ExitStatus>) {
    if status.is_none() {
        terminate(child);
    } else {
        // try_wait already reaped the child. Do not signal a potentially
        // reused process group merely because a descendant kept a pipe open.
        let _ = child.wait();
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
    fn large_output_cannot_deadlock_on_a_full_pipe() {
        let request = CommandRequest {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_string(), "head -c 100000 /dev/zero".to_string()],
            max_output_bytes: 1024,
            timeout_seconds: 2,
        };
        let started = Instant::now();
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(error.message.contains("exceeded"));
        assert!(started.elapsed() < Duration::from_secs(2));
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
    fn sensitive_timeout_does_not_kill_the_native_process() {
        let marker = std::env::temp_dir().join(format!(
            "servctl-sensitive-timeout-{}",
            servctl_core::OperationId::new().as_str()
        ));
        let request = CommandRequest {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".to_string(),
                format!("sleep 1; printf done > {}", marker.display()),
            ],
            max_output_bytes: 1024,
            timeout_seconds: 0,
        };
        let error = NativeCommandRunner.run_sensitive(request).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        for _ in 0..100 {
            if marker.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "done");
        let _ = std::fs::remove_file(marker);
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
    fn escaped_descendant_cannot_hold_the_runner_open() {
        let pid_path = std::env::temp_dir().join(format!(
            "servctl-escaped-descendant-{}.pid",
            servctl_core::OperationId::new().as_str()
        ));
        let script = format!(
            "setsid sh -c 'echo $$ > {}; exec sleep 5' & wait",
            pid_path.display()
        );
        let request = CommandRequest {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_string(), script],
            max_output_bytes: 1024,
            timeout_seconds: 1,
        };
        let started = Instant::now();
        let error = NativeCommandRunner.run(request).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "escaped descendant held the command runner open"
        );
        if let Ok(pid) = std::fs::read_to_string(&pid_path) {
            if let Ok(pid) = pid.trim().parse::<i32>() {
                // Safety: this is the PID written by the test's own helper.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        let _ = std::fs::remove_file(pid_path);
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
