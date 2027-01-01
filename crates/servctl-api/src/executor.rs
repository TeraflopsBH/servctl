//! Root-only executor process and its protected Unix-socket IPC protocol.
//!
//! The network-facing processes are thin frontends. This module owns the
//! `Executor`, so backend values never cross a thread or process boundary.
//! Mutation and journal permission is derived from the kernel peer UID and
//! the socket policy below; it is never accepted from an IPC request.

use std::ffi::CString;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use servctl_core::{Config, Envelope, ErrorCode, ServctlError};

use crate::{
    ApiRequest, AsyncExecution, Executor, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, ValidatedRequest,
    operator_principal, peer_credentials, read_frame_bounded, validate_request, write_frame,
};

pub const EXECUTOR_IPC_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_EXECUTOR_SOCKET: &str = "/run/servctl-executor/executor.sock";
pub const DEFAULT_EXECUTOR_GROUP: &str = "servctl-api";
pub const DEFAULT_LOCAL_USER: &str = "servctl-api-local";
pub const DEFAULT_UNIX_USER: &str = "servctl-api-unix";
pub const DEFAULT_REMOTE_USER: &str = "servctl-api-remote";
const MAX_ACCEPT_BATCH: usize = 8;

/// A stream wrapper that applies one absolute deadline to all frame reads and
/// writes. `SO_RCVTIMEO` alone is per syscall and would let a trickling peer
/// keep the sequential executor busy forever.
struct DeadlineStream<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    fn new(stream: &'a mut UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "executor IPC connection deadline exceeded",
            ))
        } else {
            Ok(remaining)
        }
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.flush()
    }
}

/// Root executor socket and frontend identity configuration.
#[derive(Debug, Clone)]
pub struct ExecutorOptions {
    pub socket_path: PathBuf,
    pub socket_group: String,
    pub local_user: String,
    pub unix_user: String,
    pub remote_user: String,
}

impl Default for ExecutorOptions {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_EXECUTOR_SOCKET),
            socket_group: DEFAULT_EXECUTOR_GROUP.to_string(),
            local_user: DEFAULT_LOCAL_USER.to_string(),
            unix_user: DEFAULT_UNIX_USER.to_string(),
            remote_user: DEFAULT_REMOTE_USER.to_string(),
        }
    }
}

/// One framed executor reply. `queued` is transport metadata; the envelope
/// remains the same schema-1 API envelope used by the existing transports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorReply {
    pub schema_version: u32,
    pub envelope: Envelope<serde_json::Value>,
    pub queued: bool,
}

impl ExecutorReply {
    fn from_execution(execution: AsyncExecution) -> Self {
        Self {
            schema_version: EXECUTOR_IPC_SCHEMA_VERSION,
            envelope: execution.envelope,
            queued: execution.queued,
        }
    }

    fn error(error: ServctlError) -> Self {
        Self {
            schema_version: EXECUTOR_IPC_SCHEMA_VERSION,
            envelope: Envelope::err(error),
            queued: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerPolicy {
    allow_mutations: bool,
    allow_journal_reads: bool,
}

/// Connect to the root executor and perform one request/response exchange.
/// This is a blocking client intended for a frontend worker thread or the
/// sequential Unix proxy; it never moves an `Executor` value.
pub fn call_executor(
    socket_path: &Path,
    request: &ApiRequest,
) -> Result<ExecutorReply, ServctlError> {
    let payload = serde_json::to_vec(request).map_err(|error| {
        ServctlError::internal(format!("unable to serialize IPC request: {error}"))
    })?;
    if payload.len() > MAX_REQUEST_BYTES {
        return Err(ServctlError::invalid_input(
            "IPC request exceeds the size limit",
        ));
    }
    let mut stream = UnixStream::connect(socket_path).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("unable to connect to executor IPC socket: {error}"),
        )
    })?;
    stream
        .set_read_timeout(Some(crate::EXECUTOR_CLIENT_TIMEOUT))
        .map_err(|error| {
            ServctlError::execution(format!("unable to set IPC read timeout: {error}"))
        })?;
    stream
        .set_write_timeout(Some(crate::EXECUTOR_CLIENT_TIMEOUT))
        .map_err(|error| {
            ServctlError::execution(format!("unable to set IPC write timeout: {error}"))
        })?;
    write_frame(&mut stream, &payload).map_err(|error| {
        ServctlError::new(
            ErrorCode::OutcomeUnknown,
            format!("executor IPC request outcome is unknown; inspect durable state before retrying: {error}"),
        )
    })?;
    let payload = read_frame_bounded(&mut stream, MAX_RESPONSE_BYTES).map_err(|error| {
        ServctlError::new(
            ErrorCode::OutcomeUnknown,
            format!("executor IPC response outcome is unknown; inspect durable state before retrying: {error}"),
        )
    })?;
    let reply: ExecutorReply = serde_json::from_slice(&payload).map_err(|error| {
        ServctlError::new(
            ErrorCode::OutcomeUnknown,
            format!("invalid executor IPC response; outcome is unknown: {error}"),
        )
    })?;
    if reply.schema_version != EXECUTOR_IPC_SCHEMA_VERSION {
        return Err(ServctlError::new(
            ErrorCode::OutcomeUnknown,
            "unsupported executor IPC schema version; outcome is unknown",
        ));
    }
    Ok(reply)
}

/// Run the trusted executor on one root-owned Unix socket. The socket is
/// group-accessible only to the common frontend group; each accepted peer
/// UID is then mapped to an explicit local, Unix, or remote policy.
pub fn serve_executor(config: Config, options: ExecutorOptions) -> Result<(), ServctlError> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "the servctl executor must run as root",
        ));
    }
    if !options.socket_path.is_absolute() {
        return Err(ServctlError::invalid_input(
            "executor IPC socket path must be absolute",
        ));
    }
    let group_gid = lookup_group_gid(&options.socket_group)?;
    if group_gid == 0 {
        return Err(ServctlError::invalid_input(
            "executor IPC group must not be root",
        ));
    }
    let local_uid = lookup_user_uid(&options.local_user)?;
    let unix_uid = lookup_user_uid(&options.unix_user)?;
    let remote_uid = lookup_user_uid(&options.remote_user)?;
    let mut policies = std::collections::BTreeMap::new();
    insert_policy(
        &mut policies,
        local_uid,
        PeerPolicy {
            allow_mutations: true,
            allow_journal_reads: true,
        },
    )?;
    insert_policy(
        &mut policies,
        unix_uid,
        PeerPolicy {
            allow_mutations: false,
            allow_journal_reads: true,
        },
    )?;
    insert_policy(
        &mut policies,
        remote_uid,
        PeerPolicy {
            allow_mutations: false,
            allow_journal_reads: config.remote_tls.allow_remote_journal_reads,
        },
    )?;

    let listener = prepare_listener(&options.socket_path, group_gid)?;
    let mut executor = Executor::new(config)?;
    loop {
        // Drain a bounded batch of already-pending control connections before
        // considering the next queued mutation. This preserves cancel-wins
        // behavior for requests that arrived before dequeue.
        accept_batch(&listener, &mut executor, &policies)?;

        if executor.has_pending() {
            // Wait a short scheduling window for cancellation requests that
            // arrive after the 202 reply but before native apply. Handle one
            // final bounded batch, then dequeue even under a continuous flood.
            if wait_readable(&listener, crate::QUEUED_DEQUEUE_GRACE.as_millis() as i32)? {
                accept_batch(&listener, &mut executor, &policies)?;
            }
            executor.execute_next_queued();
            continue;
        }
        // Sleep until another frontend connection arrives. Native execution
        // remains sequential and on this root executor thread.
        wait_readable(&listener, -1)?;
    }
}

fn accept_batch(
    listener: &UnixListener,
    executor: &mut Executor,
    policies: &std::collections::BTreeMap<u32, PeerPolicy>,
) -> Result<(), ServctlError> {
    for _ in 0..MAX_ACCEPT_BATCH {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(error) = handle_ipc_connection(stream, executor, policies) {
                    eprintln!("executor IPC connection failed: {}", error.code.as_str());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => {
                return Err(ServctlError::execution(format!(
                    "executor IPC accept failed: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn insert_policy(
    policies: &mut std::collections::BTreeMap<u32, PeerPolicy>,
    uid: u32,
    policy: PeerPolicy,
) -> Result<(), ServctlError> {
    if uid == 0 || policies.contains_key(&uid) {
        return Err(ServctlError::invalid_input(
            "executor frontend identities must be distinct non-root users",
        ));
    }
    policies.insert(uid, policy);
    Ok(())
}

fn policy_for_peer(
    peer_uid: u32,
    policies: &std::collections::BTreeMap<u32, PeerPolicy>,
) -> Result<PeerPolicy, ServctlError> {
    // UID 0 is reserved for read-only local diagnostics. Root administrators
    // use the CLI for mutations; IPC never grants mutation authority to UID 0.
    if peer_uid == 0 {
        return Ok(PeerPolicy {
            allow_mutations: false,
            allow_journal_reads: true,
        });
    }
    policies.get(&peer_uid).copied().ok_or_else(|| {
        ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "executor IPC peer is not an authorized frontend",
        )
    })
}

fn handle_ipc_connection(
    mut stream: UnixStream,
    executor: &mut Executor,
    policies: &std::collections::BTreeMap<u32, PeerPolicy>,
) -> Result<(), ServctlError> {
    let (peer_uid, _peer_gid) = peer_credentials(&stream)?;
    let policy = policy_for_peer(peer_uid, policies)?;
    let mut deadline = DeadlineStream::new(&mut stream, crate::EXECUTOR_PEER_IO_TIMEOUT);
    let payload = read_frame_bounded(&mut deadline, MAX_REQUEST_BYTES)?;
    let request: ApiRequest = match serde_json::from_slice(&payload) {
        Ok(request) => request,
        Err(error) => {
            let reply = ExecutorReply::error(ServctlError::invalid_input(format!(
                "malformed executor IPC request: {error}"
            )));
            return write_reply(&mut deadline, &reply);
        }
    };
    let reply = execute_scoped(executor, peer_uid, policy, &request);
    write_reply(&mut deadline, &reply)
}

fn execute_scoped(
    executor: &mut Executor,
    peer_uid: u32,
    policy: PeerPolicy,
    request: &ApiRequest,
) -> ExecutorReply {
    let journal_read = matches!(
        validate_request(request),
        Ok(ValidatedRequest::OperationsList | ValidatedRequest::OperationsShow { .. })
    );
    if journal_read && !policy.allow_journal_reads {
        return ExecutorReply::error(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "journal reads are excluded by the executor remote policy",
        ));
    }
    let principal = if policy.allow_mutations {
        operator_principal()
    } else {
        crate::principal_for_peer(peer_uid)
    };
    ExecutorReply::from_execution(executor.execute_request_async(
        &principal,
        request,
        policy.allow_mutations,
    ))
}

fn write_reply<W: Write>(stream: &mut W, reply: &ExecutorReply) -> Result<(), ServctlError> {
    let mut payload = serde_json::to_vec(reply).map_err(|error| {
        ServctlError::internal(format!("unable to serialize IPC reply: {error}"))
    })?;
    if payload.len() > MAX_RESPONSE_BYTES {
        let fallback = ExecutorReply::error(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            format!("executor IPC response exceeds the {MAX_RESPONSE_BYTES}-byte limit"),
        ));
        payload = serde_json::to_vec(&fallback).map_err(|error| {
            ServctlError::internal(format!("unable to serialize IPC error: {error}"))
        })?;
    }
    write_frame(stream, &payload)
}

pub(crate) fn bind_private_unix_listener(path: &Path) -> io::Result<UnixListener> {
    // SAFETY: the executor and Unix proxy are single-threaded during bind;
    // restore the caller's umask immediately after creating the socket.
    let previous = unsafe { libc::umask(0o077) };
    let result = UnixListener::bind(path);
    unsafe { libc::umask(previous) };
    result
}

pub(crate) fn require_socket_activation_pid() -> Result<(), ServctlError> {
    let expected = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    let Some(expected) = expected else {
        return Err(ServctlError::invalid_input(
            "LISTEN_PID is required when LISTEN_FDS is set",
        ));
    };
    // SAFETY: getpid takes no arguments and has no failure modes.
    if expected != unsafe { libc::getpid() } as u32 {
        return Err(ServctlError::invalid_input(
            "socket activation credentials do not belong to this process",
        ));
    }
    Ok(())
}

fn prepare_listener(path: &Path, group_gid: u32) -> Result<UnixListener, ServctlError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            ServctlError::execution(format!(
                "unable to create executor IPC directory {}: {error}",
                parent.display()
            ))
        })?;
        let metadata = std::fs::symlink_metadata(parent).map_err(|error| {
            ServctlError::execution(format!(
                "unable to inspect executor IPC directory {}: {error}",
                parent.display()
            ))
        })?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "executor IPC parent directory must be a root-owned, non-writable directory",
            ));
        }
    }
    if path.exists() {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            ServctlError::execution(format!("unable to inspect executor IPC socket: {error}"))
        })?;
        if !metadata.file_type().is_socket() || metadata.uid() != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "refusing to replace a non-socket or non-root executor IPC path",
            ));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(ServctlError::new(
                ErrorCode::LockBusy,
                "executor IPC socket is already in use",
            ));
        }
        std::fs::remove_file(path).map_err(|error| {
            ServctlError::execution(format!(
                "unable to remove stale executor IPC socket: {error}"
            ))
        })?;
    }
    let listener = bind_private_unix_listener(path).map_err(|error| {
        ServctlError::execution(format!("unable to bind executor IPC socket: {error}"))
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).map_err(|error| {
        ServctlError::execution(format!(
            "unable to set executor IPC socket permissions: {error}"
        ))
    })?;
    let path_c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ServctlError::invalid_input("executor IPC socket path contains a NUL byte"))?;
    // SAFETY: path_c is a valid NUL-terminated path and the IDs came from
    // the kernel's group database lookups above.
    if unsafe { libc::chown(path_c.as_ptr(), 0, group_gid) } != 0 {
        return Err(ServctlError::execution(format!(
            "unable to set executor IPC socket ownership: {}",
            io::Error::last_os_error()
        )));
    }
    listener.set_nonblocking(true).map_err(|error| {
        ServctlError::execution(format!(
            "unable to set executor IPC nonblocking mode: {error}"
        ))
    })?;
    Ok(listener)
}

fn wait_readable(listener: &UnixListener, timeout_ms: i32) -> Result<bool, ServctlError> {
    let mut descriptor = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor points to one valid pollfd for the duration of the
    // call; the listener fd remains open in self.
    let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(ServctlError::execution(format!(
            "executor IPC poll failed: {error}"
        )));
    }
    Ok(result > 0 && descriptor.revents & libc::POLLIN != 0)
}

fn lookup_user_uid(name: &str) -> Result<u32, ServctlError> {
    let name_c = CString::new(name)
        .map_err(|_| ServctlError::invalid_input("executor user name contains a NUL byte"))?;
    // SAFETY: getpwnam is called on the executor's single thread and the
    // returned pointer is checked before copying the UID.
    let entry = unsafe { libc::getpwnam(name_c.as_ptr()) };
    if entry.is_null() {
        return Err(ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("executor frontend user {name} does not exist"),
        ));
    }
    Ok(unsafe { (*entry).pw_uid })
}

fn lookup_group_gid(name: &str) -> Result<u32, ServctlError> {
    let name_c = CString::new(name)
        .map_err(|_| ServctlError::invalid_input("executor group name contains a NUL byte"))?;
    // SAFETY: getgrnam is called on the executor's single thread and the
    // returned pointer is checked before copying the GID.
    let entry = unsafe { libc::getgrnam(name_c.as_ptr()) };
    if entry.is_null() {
        return Err(ServctlError::new(
            ErrorCode::StateUnavailable,
            format!("executor IPC group {name} does not exist"),
        ));
    }
    Ok(unsafe { (*entry).gr_gid })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_are_versioned_and_carry_queue_metadata() {
        let reply = ExecutorReply::from_execution(AsyncExecution {
            envelope: Envelope::ok(serde_json::json!({"status": "queued"})),
            queued: true,
        });
        assert_eq!(reply.schema_version, EXECUTOR_IPC_SCHEMA_VERSION);
        assert!(reply.queued);
        let encoded = serde_json::to_vec(&reply).unwrap();
        let decoded: ExecutorReply = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.envelope.operation_id, None);
        assert!(decoded.queued);
    }

    fn request(operation: &str) -> ApiRequest {
        ApiRequest {
            schema_version: crate::API_SCHEMA_VERSION,
            operation: operation.to_string(),
            parameters: std::collections::BTreeMap::new(),
            confirmation: None,
        }
    }

    #[test]
    fn scoped_policy_enforces_remote_read_only_and_journal_rules() {
        let root = std::env::temp_dir().join(format!(
            "servctl-executor-policy-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = servctl_core::FileStatePaths::for_testing(&root);
        let mut executor = Executor::new_for_testing(Config::default(), paths).unwrap();
        let remote = PeerPolicy {
            allow_mutations: false,
            allow_journal_reads: false,
        };
        let mut install = request("packages.install");
        install.parameters.insert(
            "package".to_string(),
            serde_json::Value::String("servctl-executor-policy-test".to_string()),
        );
        install.confirmation = Some("destructive-yes".to_string());
        let refused = execute_scoped(&mut executor, 1001, remote, &install);
        assert!(!refused.queued);
        assert_eq!(
            refused.envelope.error.unwrap().code,
            ErrorCode::UnsupportedBackend
        );
        let journal = execute_scoped(&mut executor, 1001, remote, &request("operations.list"));
        assert_eq!(
            journal.envelope.error.unwrap().code,
            ErrorCode::AuthorizationDenied
        );

        let local = PeerPolicy {
            allow_mutations: true,
            allow_journal_reads: true,
        };
        let queued = execute_scoped(&mut executor, 1000, local, &install);
        assert!(queued.queued, "{:?}", queued.envelope);
        let operation_id = queued.envelope.operation_id.unwrap();
        let mut cancel = request("operations.cancel");
        cancel.parameters.insert(
            "operation_id".to_string(),
            serde_json::Value::String(operation_id.as_str().to_string()),
        );
        let cancelled = execute_scoped(&mut executor, 1000, local, &cancel);
        assert!(cancelled.envelope.success, "{:?}", cancelled.envelope);

        drop(executor);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ipc_peer_policy_is_enforced() {
        let root = std::env::temp_dir().join(format!(
            "servctl-executor-peer-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = servctl_core::FileStatePaths::for_testing(&root);
        let mut executor = Executor::new_for_testing(Config::default(), paths).unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        let (peer_uid, _) = peer_credentials(&server).unwrap();
        let mut policies = std::collections::BTreeMap::new();
        if peer_uid != 0 {
            insert_policy(
                &mut policies,
                peer_uid,
                PeerPolicy {
                    allow_mutations: false,
                    allow_journal_reads: false,
                },
            )
            .unwrap();
        }
        let mut install = request("packages.install");
        install.parameters.insert(
            "package".to_string(),
            serde_json::Value::String("servctl-executor-peer-test".to_string()),
        );
        install.confirmation = Some("destructive-yes".to_string());
        let payload = serde_json::to_vec(&install).unwrap();
        write_frame(&mut client, &payload).unwrap();
        handle_ipc_connection(server, &mut executor, &policies).unwrap();
        let payload = read_frame_bounded(&mut client, MAX_RESPONSE_BYTES).unwrap();
        let reply: ExecutorReply = serde_json::from_slice(&payload).unwrap();
        assert!(!reply.queued);
        assert_eq!(
            reply.envelope.error.unwrap().code,
            ErrorCode::UnsupportedBackend
        );

        drop(executor);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uid_zero_is_read_only_for_ipc() {
        let policy = policy_for_peer(0, &std::collections::BTreeMap::new()).unwrap();
        assert!(!policy.allow_mutations);
        assert!(policy.allow_journal_reads);
    }

    #[test]
    fn duplicate_frontend_identities_are_refused() {
        let mut policies = std::collections::BTreeMap::new();
        let policy = PeerPolicy {
            allow_mutations: false,
            allow_journal_reads: true,
        };
        insert_policy(&mut policies, 1000, policy).unwrap();
        assert!(insert_policy(&mut policies, 1000, policy).is_err());
        assert!(insert_policy(&mut policies, 0, policy).is_err());
    }
}
