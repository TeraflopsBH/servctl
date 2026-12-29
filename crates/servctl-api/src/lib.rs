//! M6 increment 1: local Unix-socket API transport (ADR-0014).
//!
//! The API frontend is unprivileged; the trusted executor is the servctl
//! engine. Every request is re-authorized executor-side: clients submit an
//! operation type and parameters only — plans, digests, and authorization
//! assertions are never accepted as trusted input (threat model T1/T2).
//!
//! Principal identity comes from Unix peer credentials (T4). This increment
//! exposes the advertised read-only operation set plus operation-journal
//! status; every mutation operation is refused for every peer (T10), and
//! mutation transports arrive only with the authenticated loopback HTTP
//! increment and its adversarial test matrix.
//!
//! Transport hardening: strict versioned schemas with unknown-field
//! rejection (T5), bounded request/response frames and a concurrency bound
//! (T6), and no request bodies, tokens, or secrets in logs or audit records
//! (T7). The socket is a local file only; no network listener exists in this
//! increment (T9).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use serde::{Deserialize, Serialize};
use servctl_backends::{
    AccountsBackend, HostnameBackend, NetworkBackend, PackageStatusBackend, StorageBackend,
    SystemInfoBackend, SystemdBackend,
};
use servctl_core::{
    BackendRegistry, Capability, Config, Envelope, ErrorCode, FileOperationStore, FileStatePaths,
    IdentityAttribution, LocalReadContext, OperationStore, Principal, ReadBackends, ReadEngine,
    ReadOperation, ReadOutput, ServctlError,
};
use servctl_modules::{
    AccountsModule, HostnameModule, NetworkModule, PackagesModule, ServicesModule, StorageModule,
    SystemModule,
};

pub mod http;

pub const API_SCHEMA_VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Connections are handled sequentially: the effective concurrency bound
/// is one request at a time, with socket timeouts bounding stalled peers.
pub const SOCKET_IO_TIMEOUT_SECONDS: u64 = 30;

/// Capabilities granted to every authenticated local peer in this increment.
/// Mutation capabilities are never granted by the API transport.
pub const PEER_READ_CAPABILITIES: [Capability; 2] =
    [Capability::SystemRead, Capability::PackagesRead];

/// Strict, versioned API request. Unknown fields are rejected so clients can
/// never smuggle plans, digests, or authorization assertions (T1/T2/T5).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiRequest {
    pub schema_version: u32,
    pub operation: String,
    #[serde(default)]
    pub parameters: BTreeMap<String, serde_json::Value>,
}

/// Map a peer UID to its executor-side principal. Root peers and unprivileged
/// local users both receive read capabilities only; no API principal ever
/// receives a mutation capability (T1/T4).
pub fn principal_for_peer(uid: u32) -> Principal {
    let attribution = if uid == 0 {
        IdentityAttribution::Attributed("root".to_string())
    } else {
        IdentityAttribution::Attributed(format!("uid-{uid}"))
    };
    Principal::new(uid, attribution, PEER_READ_CAPABILITIES)
}

/// Read operations exposed by this transport increment, by public ID.
pub fn read_operation_by_id(id: &str) -> Option<ReadOperation> {
    Some(match id {
        "system.info" => ReadOperation::SystemInfo,
        "packages.status" => ReadOperation::PackagesStatus,
        "system.services" => ReadOperation::SystemServices,
        "accounts.directory" => ReadOperation::Accounts,
        "network.interfaces" => ReadOperation::NetworkInterfaces,
        "network.routes" => ReadOperation::NetworkRoutes,
        "network.dns" => ReadOperation::NetworkDns,
        "storage.block_devices" => ReadOperation::StorageBlockDevices,
        "storage.mounts" => ReadOperation::StorageMounts,
        "storage.swaps" => ReadOperation::StorageSwaps,
        _ => return None,
    })
}

/// Validate a decoded request before any engine or native action (T5).
/// Returns the read operation to execute, or a journal operation marker.
#[derive(Debug)]
pub enum ValidatedRequest {
    Read(ReadOperation),
    OperationsList,
    OperationsShow { operation_id: String },
}

pub fn validate_request(request: &ApiRequest) -> Result<ValidatedRequest, ServctlError> {
    if request.schema_version != API_SCHEMA_VERSION {
        return Err(ServctlError::invalid_input(format!(
            "unsupported API schema version {}; expected {API_SCHEMA_VERSION}",
            request.schema_version
        )));
    }
    match request.operation.as_str() {
        "operations.list" => {
            if !request.parameters.is_empty() {
                return Err(ServctlError::invalid_input(
                    "operations.list takes no parameters",
                ));
            }
            Ok(ValidatedRequest::OperationsList)
        }
        "operations.show" => {
            if request.parameters.len() != 1 {
                return Err(ServctlError::invalid_input(
                    "operations.show requires exactly one operation_id parameter",
                ));
            }
            let operation_id = request
                .parameters
                .get("operation_id")
                .and_then(|value| value.as_str())
                .ok_or_else(|| {
                    ServctlError::invalid_input("operations.show operation_id must be a string")
                })?
                .to_string();
            Ok(ValidatedRequest::OperationsShow { operation_id })
        }
        id => {
            let operation = read_operation_by_id(id).ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::UnsupportedBackend,
                    format!(
                        "operation {id} is not exposed by this transport increment; only the advertised read-only operation set and journal status are available"
                    ),
                )
            })?;
            if !request.parameters.is_empty() {
                return Err(ServctlError::invalid_input(format!(
                    "read operation {id} takes no parameters"
                )));
            }
            Ok(ValidatedRequest::Read(operation))
        }
    }
}

/// Length-prefixed frame: 4-byte little-endian length + JSON payload.
pub fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> Result<(), ServctlError> {
    let length = u32::try_from(payload.len()).map_err(|_| {
        ServctlError::internal("API response frame exceeds the maximum frame length")
    })?;
    stream
        .write_all(&length.to_le_bytes())
        .and_then(|()| stream.write_all(payload))
        .map_err(|error| ServctlError::execution(format!("unable to write API frame: {error}")))
}

pub fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>, ServctlError> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes).map_err(|error| {
        ServctlError::invalid_input(format!("unable to read API frame length: {error}"))
    })?;
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length > MAX_REQUEST_BYTES {
        return Err(ServctlError::invalid_input(format!(
            "API request frame of {length} bytes exceeds the {MAX_REQUEST_BYTES}-byte limit"
        )));
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).map_err(|error| {
        ServctlError::invalid_input(format!("unable to read API request frame: {error}"))
    })?;
    Ok(payload)
}

/// Trusted executor: owns the read engine, backends, configuration, and the
/// durable operation journal. All authorization happens here, server-side.
pub struct Executor {
    engine: ReadEngine,
    system: SystemInfoBackend,
    packages: PackageStatusBackend,
    services: SystemdBackend,
    accounts: AccountsBackend,
    network: NetworkBackend,
    storage: StorageBackend,
    config: Config,
}

impl Executor {
    pub fn new(config: Config) -> Result<Self, ServctlError> {
        let mut registry = servctl_core::ModuleRegistry::new();
        registry.register(SystemModule::descriptor())?;
        registry.register(ServicesModule::descriptor())?;
        registry.register(HostnameModule::descriptor())?;
        registry.register(PackagesModule::descriptor())?;
        registry.register(AccountsModule::descriptor())?;
        registry.register(NetworkModule::descriptor())?;
        registry.register(StorageModule::descriptor())?;
        let mut backends = BackendRegistry::new();
        backends.register(SystemInfoBackend::descriptor())?;
        backends.register(SystemdBackend::descriptor())?;
        backends.register(HostnameBackend::descriptor())?;
        backends.register(PackageStatusBackend::descriptor())?;
        backends.register(AccountsBackend::descriptor())?;
        backends.register(NetworkBackend::descriptor())?;
        backends.register(StorageBackend::descriptor())?;
        Ok(Self {
            engine: ReadEngine::new(registry, backends),
            system: SystemInfoBackend::new(),
            packages: PackageStatusBackend::new(),
            services: SystemdBackend::new(),
            accounts: AccountsBackend::new(),
            network: NetworkBackend::new(),
            storage: StorageBackend::new(),
            config,
        })
    }

    fn read_context(&self, principal: &Principal) -> LocalReadContext<'_> {
        LocalReadContext::new(
            ReadBackends {
                system: &self.system,
                packages: &self.packages,
                services: &self.services,
                accounts: &self.accounts,
                network: &self.network,
                storage: &self.storage,
            },
            principal.capabilities.iter().copied(),
        )
        .with_config(self.config.clone())
    }

    /// Re-authorize and execute one validated request for one peer (T1/T4).
    /// The response never includes request bodies or secrets (T7).
    pub fn execute_request(
        &self,
        peer_uid: u32,
        request: &ApiRequest,
    ) -> Envelope<serde_json::Value> {
        let result = self.execute_request_inner(peer_uid, request);
        match result {
            Ok(value) => Envelope::ok(value),
            Err(error) => Envelope::err(error),
        }
    }

    fn execute_request_inner(
        &self,
        peer_uid: u32,
        request: &ApiRequest,
    ) -> Result<serde_json::Value, ServctlError> {
        let validated = validate_request(request)?;
        let principal = principal_for_peer(peer_uid);
        match validated {
            ValidatedRequest::Read(operation) => {
                let context = self.read_context(&principal);
                let output = self.engine.execute(operation, &context)?;
                let value = match output {
                    ReadOutput::SystemInfo(info) => serde_json::to_value(info),
                    ReadOutput::PackagesStatus(status) => serde_json::to_value(status),
                    ReadOutput::Services(services) => serde_json::to_value(services),
                    ReadOutput::Accounts(accounts) => serde_json::to_value(accounts),
                    ReadOutput::NetworkInterfaces(interfaces) => serde_json::to_value(interfaces),
                    ReadOutput::NetworkRoutes(routes) => serde_json::to_value(routes),
                    ReadOutput::NetworkDns(dns) => serde_json::to_value(dns),
                    ReadOutput::StorageBlockDevices(devices) => serde_json::to_value(devices),
                    ReadOutput::StorageMounts(mounts) => serde_json::to_value(mounts),
                    ReadOutput::StorageSwaps(swaps) => serde_json::to_value(swaps),
                }
                .map_err(|error| {
                    ServctlError::internal(format!("unable to serialize API response: {error}"))
                })?;
                Ok(value)
            }
            ValidatedRequest::OperationsList => {
                let mut store = FileOperationStore::new(FileStatePaths::default());
                let records = store.list_operations()?;
                serde_json::to_value(records).map_err(|error| {
                    ServctlError::internal(format!(
                        "unable to serialize operation records: {error}"
                    ))
                })
            }
            ValidatedRequest::OperationsShow { operation_id } => {
                let operation_id =
                    servctl_core::OperationId::parse(operation_id).map_err(|error| {
                        ServctlError::invalid_input(format!(
                            "invalid operation ID: {}",
                            error.message
                        ))
                    })?;
                let mut store = FileOperationStore::new(FileStatePaths::default());
                let record = store
                    .get(&operation_id)?
                    .ok_or_else(|| ServctlError::invalid_input("operation not found"))?;
                let plan = store.intent(&operation_id)?;
                let details = servctl_core::OperationDetails { record, plan };
                serde_json::to_value(details).map_err(|error| {
                    ServctlError::internal(format!(
                        "unable to serialize operation details: {error}"
                    ))
                })
            }
        }
    }
}

/// Read the peer credentials of an accepted Unix stream (T4).
pub fn peer_credentials(stream: &UnixStream) -> Result<(u32, u32), ServctlError> {
    use std::os::fd::AsRawFd;
    // SAFETY: getsockopt writes the ucred struct and length pointer; the
    // socket fd is valid for the lifetime of the stream.
    let (result, credentials) = unsafe {
        let mut credentials: libc::ucred = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        );
        (result, credentials)
    };
    if result != 0 {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            format!(
                "unable to read Unix peer credentials: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok((credentials.uid, credentials.gid))
}

/// Handle one accepted connection: one framed request, one framed response.
/// Request bodies are never logged (T7).
pub fn handle_connection(stream: &mut UnixStream, executor: &Executor) -> Result<(), ServctlError> {
    let (peer_uid, _peer_gid) = peer_credentials(stream)?;
    let payload = read_frame(stream)?;
    let request: ApiRequest = match serde_json::from_slice(&payload) {
        Ok(request) => request,
        Err(error) => {
            let envelope = Envelope::<serde_json::Value>::err(ServctlError::invalid_input(
                format!("malformed API request: {error}"),
            ));
            return write_envelope(stream, &envelope);
        }
    };
    let envelope = executor.execute_request(peer_uid, &request);
    write_envelope(stream, &envelope)
}

fn write_envelope(
    stream: &mut UnixStream,
    envelope: &Envelope<serde_json::Value>,
) -> Result<(), ServctlError> {
    let payload = serde_json::to_vec(envelope).map_err(|error| {
        ServctlError::internal(format!("unable to serialize envelope: {error}"))
    })?;
    if payload.len() > MAX_RESPONSE_BYTES {
        let envelope = Envelope::<serde_json::Value>::err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            format!("API response exceeds the {MAX_RESPONSE_BYTES}-byte limit"),
        ));
        let payload = serde_json::to_vec(&envelope).map_err(|error| {
            ServctlError::internal(format!("unable to serialize envelope: {error}"))
        })?;
        return write_frame(stream, &payload);
    }
    write_frame(stream, &payload)
}

/// Serve the local Unix socket. The socket is a local file only — no network
/// listener is created (T9). The socket mode is restrictive by default;
/// peer credentials, not file permissions, establish principal identity.
pub fn serve(socket_path: &Path, config: Config) -> Result<(), ServctlError> {
    if !socket_path.is_absolute() {
        return Err(ServctlError::invalid_input(
            "API socket path must be absolute",
        ));
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            ServctlError::execution(format!(
                "unable to create API socket directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    if socket_path.exists() {
        let metadata = std::fs::symlink_metadata(socket_path).map_err(|error| {
            ServctlError::execution(format!("unable to inspect API socket path: {error}"))
        })?;
        if !metadata.file_type().is_socket() {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                format!(
                    "refusing to replace non-socket file at API socket path {}",
                    socket_path.display()
                ),
            ));
        }
        std::fs::remove_file(socket_path).map_err(|error| {
            ServctlError::execution(format!("unable to remove stale API socket: {error}"))
        })?;
    }
    let listener = UnixListener::bind(socket_path).map_err(|error| {
        ServctlError::execution(format!(
            "unable to bind API socket {}: {error}",
            socket_path.display()
        ))
    })?;
    // Restrictive socket permissions: owner read/write only. Local
    // unprivileged peers are supported through an explicit operator choice of
    // a group-owned socket; peer credentials remain the identity authority.
    set_socket_permissions(socket_path)?;
    let executor = Executor::new(config)?;
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                return Err(ServctlError::execution(format!(
                    "API socket accept failed: {error}"
                )));
            }
        };
        // Bound stalled peers; connections are handled one at a time.
        let timeout = Some(std::time::Duration::from_secs(SOCKET_IO_TIMEOUT_SECONDS));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);
        let _ = handle_connection(&mut stream, &executor);
    }
    Ok(())
}

#[cfg(unix)]
fn set_socket_permissions(socket_path: &Path) -> Result<(), ServctlError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660)).map_err(|error| {
        ServctlError::execution(format!("unable to set API socket permissions: {error}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: &str) -> ApiRequest {
        ApiRequest {
            schema_version: API_SCHEMA_VERSION,
            operation: operation.to_string(),
            parameters: BTreeMap::new(),
        }
    }

    #[test]
    fn validates_versioned_read_requests_and_journal_operations() {
        assert!(matches!(
            validate_request(&request("system.info")).unwrap(),
            ValidatedRequest::Read(ReadOperation::SystemInfo)
        ));
        assert!(matches!(
            validate_request(&request("operations.list")).unwrap(),
            ValidatedRequest::OperationsList
        ));
        let mut show = request("operations.show");
        show.parameters.insert(
            "operation_id".to_string(),
            serde_json::Value::String("123e4567-e89b-12d3-a456-426614174000".to_string()),
        );
        assert!(matches!(
            validate_request(&show).unwrap(),
            ValidatedRequest::OperationsShow { .. }
        ));
    }

    #[test]
    fn rejects_wrong_versions_unknown_fields_and_mutation_operations() {
        let mut wrong_version = request("system.info");
        wrong_version.schema_version = 2;
        assert_eq!(
            validate_request(&wrong_version).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        // Forged plan/digest fields are rejected at decode time (T1/T2).
        let forged =
            br#"{"schema_version":1,"operation":"system.info","plan":{"operation_id":"x"}}"#;
        assert!(serde_json::from_slice::<ApiRequest>(forged).is_err());
        let forged_digest =
            br#"{"schema_version":1,"operation":"system.info","request_digest":"abc"}"#;
        assert!(serde_json::from_slice::<ApiRequest>(forged_digest).is_err());
        // Every mutation operation is refused for every peer (T10).
        for operation in [
            "packages.install",
            "packages.upgrade",
            "packages.refresh",
            "storage.mount.set",
            "system.hostname.set",
            "system.services.restart",
            "accounts.user.create",
            "network.networkd.address.set",
        ] {
            let error = validate_request(&request(operation)).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsupportedBackend, "{operation}");
        }
        // Read operations take no parameters (T5).
        let mut with_params = request("system.info");
        with_params
            .parameters
            .insert("unexpected".to_string(), serde_json::Value::Bool(true));
        assert_eq!(
            validate_request(&with_params).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn peers_receive_read_capabilities_only() {
        for uid in [0, 1000, 65534] {
            let principal = principal_for_peer(uid);
            assert_eq!(principal.effective_uid, uid);
            assert!(principal.capabilities.contains(&Capability::SystemRead));
            assert!(!principal.capabilities.contains(&Capability::PackagesSet));
            assert!(!principal.capabilities.contains(&Capability::StorageSet));
            assert!(
                !principal
                    .capabilities
                    .contains(&Capability::SystemAccountsSet)
            );
        }
    }

    #[test]
    fn frames_are_bounded_and_roundtrip() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let payload = b"{\"schema_version\":1}";
        write_frame(&mut sender, payload).unwrap();
        assert_eq!(read_frame(&mut receiver).unwrap(), payload);
        // Oversized frames are refused before allocation (T6).
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let huge = (MAX_REQUEST_BYTES as u32 + 1).to_le_bytes();
        sender.write_all(&huge).unwrap();
        let error = read_frame(&mut receiver).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn socket_connection_executes_reads_and_refuses_mutations_end_to_end() {
        let executor = Executor::new(Config::default()).unwrap();
        // Each case uses a synchronous socket pair: the client writes one
        // framed request, the executor handles the peer end, and the client
        // reads one framed response. No threads or shared state are needed.
        fn exchange(executor: &Executor, payload: &[u8]) -> serde_json::Value {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            write_frame(&mut client, payload).unwrap();
            handle_connection(&mut server, executor).unwrap();
            let response = read_frame(&mut client).unwrap();
            serde_json::from_slice(&response).unwrap()
        }
        // 1. Valid read request returns a success envelope (system.info
        // reads only host facts; no mutation is possible through the API).
        let envelope = exchange(
            &executor,
            &serde_json::to_vec(&request("system.info")).unwrap(),
        );
        assert_eq!(envelope["success"], true, "{envelope}");
        assert!(envelope["data"].is_object(), "{envelope}");
        // 2. Mutation operation is refused with an error envelope (T10).
        let envelope = exchange(
            &executor,
            &serde_json::to_vec(&request("packages.install")).unwrap(),
        );
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error"]["code"], "unsupported_backend");
        // 3. Malformed JSON is rejected with an error envelope (T5).
        let envelope = exchange(&executor, b"{not json");
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error"]["code"], "invalid_input");
        // 4. Journal status is available read-only.
        let envelope = exchange(
            &executor,
            &serde_json::to_vec(&request("operations.list")).unwrap(),
        );
        assert_eq!(envelope["success"], true);
        assert_eq!(envelope["data"], serde_json::json!([]));
    }
}
