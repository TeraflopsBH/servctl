//! M6 increment 1: local Unix-socket API transport (ADR-0014).
//!
//! The API frontend is unprivileged; the trusted executor is the servctl
//! engine. Every request is re-authorized executor-side: clients submit an
//! operation type and parameters only — plans, digests, and authorization
//! assertions are never accepted as trusted input (threat model T1/T2).
//!
//! Client-facing Unix and HTTP frontends use Unix peer credentials and
//! protected IPC to a separate root-only `Executor`. The executor derives
//! mutation and journal policy from the frontend UID; the legacy in-process
//! socket handler remains read-only for compatibility and tests (T4/T10).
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
    AccountsBackend, HostnameBackend, NetworkBackend, PackageStatusBackend,
    PackagesMutationBackend, PackagesRepositoryBackend, PrincipalKind, QuotaLimits,
    SNAPSHOT_CREATE_OPERATION, SNAPSHOT_DELETE_OPERATION, SUBVOLUME_CREATE_OPERATION,
    SUBVOLUME_DELETE_OPERATION, StorageBackend, StorageFstabBackend, StorageMutationBackend,
    StoragePartitionBackend, StorageQuotaBackend, StorageSubvolumeBackend, SystemInfoBackend,
    SystemdBackend, SystemdMutationBackend,
};
use servctl_core::{
    BackendRegistry, Capability, Config, ConfirmationPolicy, ConfirmationToken, CorrelationId,
    Envelope, EnvelopeContext, ErrorCode, FileOperationStore, FileStatePaths, IdentityAttribution,
    LocalReadContext, MutationEngine, MutationFlavor, OperationOutcome, OperationPlan,
    OperationReport, OperationStore, Principal, ReadBackends, ReadEngine, ReadOperation,
    ReadOutput, ServctlError, authorize_mutation_request,
};
use servctl_modules::{
    AccountsModule, HostnameModule, NetworkModule, PackagesModule, ServicesModule, StorageModule,
    SystemModule,
};

pub mod executor;
pub mod http;

pub const API_SCHEMA_VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Brief scheduling window for a queued cancellation to arrive before the
/// executor starts the next durable planned operation. This is not
/// mid-native-command cancellation; the engine still rechecks the durable
/// phase under the operation lock immediately before apply.
pub const QUEUED_DEQUEUE_GRACE: std::time::Duration = std::time::Duration::from_millis(100);
/// Worst-case bounded wait for a sequential executor with one applying
/// operation and up to eight queued operations (native commands are bounded
/// at roughly 600 seconds each). Late outcomes use `outcome_unknown` rather
/// than inviting an automatic mutation retry.
pub const EXECUTOR_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6000);
/// IPC client wait includes the executor busy window plus peer I/O overhead.
pub const EXECUTOR_CLIENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6030);
/// Per-connection peer I/O bound; a trickling client cannot hold the executor
/// indefinitely because the deadline is absolute rather than per syscall.
pub const EXECUTOR_PEER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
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
    /// Operator confirmation for mutation requests: `"yes"` for standard
    /// plans and `"destructive-yes"` for destructive plans. The executor
    /// still issues and binds the confirmation token itself; clients never
    /// supply tokens, plans, or digests (T1/T2).
    #[serde(default)]
    pub confirmation: Option<String>,
}

/// Map a peer UID to its executor-side principal for the Unix-socket
/// transport. The socket is owner-only (0600) by default; the owner is
/// typically root. Socket peers receive read capabilities only — mutations
/// require the authenticated HTTP operator transport (T1/T4).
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
        "packages.repositories" => ReadOperation::PackagesRepositories,
        "system.services" => ReadOperation::SystemServices,
        "accounts.directory" => ReadOperation::Accounts,
        "network.interfaces" => ReadOperation::NetworkInterfaces,
        "network.routes" => ReadOperation::NetworkRoutes,
        "network.dns" => ReadOperation::NetworkDns,
        "storage.block_devices" => ReadOperation::StorageBlockDevices,
        "storage.mounts" => ReadOperation::StorageMounts,
        "storage.swaps" => ReadOperation::StorageSwaps,
        "storage.quotas" => ReadOperation::StorageQuotas,
        "storage.subvolumes" => ReadOperation::StorageSubvolumes,
        _ => return None,
    })
}

/// Validate a decoded request before any engine or native action (T5).
/// Returns the read operation to execute, or a journal operation marker.
/// The advertised mutation set for authenticated API transports. Each
/// variant carries strictly validated string parameters; plans are built
/// executor-side from these parameters only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationOperation {
    HostnameSet {
        hostname: String,
    },
    ServiceAction {
        action: String,
        unit: String,
    },
    PackagesRefresh,
    PackagesInstall {
        package: String,
    },
    PackagesUpgrade {
        package: String,
    },
    StorageMount {
        source: String,
        target: String,
    },
    StorageUnmount {
        target: String,
    },
    StorageFormat {
        source: String,
        filesystem: String,
    },
    StoragePartitionCreate {
        device: String,
        size_bytes: String,
        start_sector: Option<String>,
        partition_type: Option<String>,
    },
    StoragePartitionDelete {
        device: String,
        partition: String,
    },
    StorageQuotaSet {
        target: String,
        kind: PrincipalKind,
        name: String,
        block_soft: String,
        block_hard: String,
        inode_soft: String,
        inode_hard: String,
    },
    StorageSubvolumeCreate {
        target: String,
        name: String,
    },
    StorageSnapshotCreate {
        target: String,
        source: String,
        name: String,
    },
    StorageSubvolumeDelete {
        target: String,
        name: String,
    },
    StorageSnapshotDelete {
        target: String,
        source: String,
        name: String,
    },
    StorageFstabAdd {
        source: String,
        target: String,
    },
    StorageFstabRemove {
        target: String,
    },
    PackagesRepositoryAdd {
        name: String,
        uri: String,
        suite: String,
        components: String,
        keyring: String,
    },
    PackagesRepositoryRemove {
        name: String,
    },
}

#[derive(Debug)]
pub enum ValidatedRequest {
    Read(ReadOperation),
    OperationsList,
    OperationsShow { operation_id: String },
    OperationsCancel { operation_id: String },
    Mutation(MutationOperation),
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
            if !request.parameters.is_empty() || request.confirmation.is_some() {
                return Err(ServctlError::invalid_input(
                    "operations.list takes no parameters or confirmation",
                ));
            }
            Ok(ValidatedRequest::OperationsList)
        }
        "operations.show" => {
            if request.confirmation.is_some() {
                return Err(ServctlError::invalid_input(
                    "operations.show does not accept confirmation",
                ));
            }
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
        "operations.cancel" => {
            if request.confirmation.is_some() {
                return Err(ServctlError::invalid_input(
                    "operations.cancel does not accept confirmation",
                ));
            }
            if request.parameters.len() != 1 {
                return Err(ServctlError::invalid_input(
                    "operations.cancel requires exactly one operation_id parameter",
                ));
            }
            let operation_id = request
                .parameters
                .get("operation_id")
                .and_then(|value| value.as_str())
                .ok_or_else(|| {
                    ServctlError::invalid_input("operations.cancel operation_id must be a string")
                })?
                .to_string();
            Ok(ValidatedRequest::OperationsCancel { operation_id })
        }
        id => {
            if let Some(mutation) = parse_mutation_operation(id, &request.parameters)? {
                return Ok(ValidatedRequest::Mutation(mutation));
            }
            let operation = read_operation_by_id(id).ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::UnsupportedBackend,
                    format!(
                        "operation {id} is not exposed by this API; only the advertised operation set is available"
                    ),
                )
            })?;
            if !request.parameters.is_empty() || request.confirmation.is_some() {
                return Err(ServctlError::invalid_input(format!(
                    "read operation {id} takes no parameters or confirmation"
                )));
            }
            Ok(ValidatedRequest::Read(operation))
        }
    }
}

fn expect_parameter_keys(
    parameters: &BTreeMap<String, serde_json::Value>,
    keys: &[&str],
) -> Result<(), ServctlError> {
    if parameters.len() != keys.len() || keys.iter().any(|key| !parameters.contains_key(*key)) {
        return Err(ServctlError::invalid_input(format!(
            "expected exactly these parameters: {}",
            keys.join(", ")
        )));
    }
    Ok(())
}

fn string_parameter(
    parameters: &BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<String, ServctlError> {
    match parameters.get(key) {
        Some(serde_json::Value::String(value)) => Ok(value.clone()),
        _ => Err(ServctlError::invalid_input(format!(
            "parameter {key} must be a string"
        ))),
    }
}

fn optional_string_parameter(
    parameters: &BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, ServctlError> {
    match parameters.get(key) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(ServctlError::invalid_input(format!(
            "parameter {key} must be a string"
        ))),
    }
}

/// Parse the advertised mutation set with strict per-operation parameters.
/// Returns `Ok(None)` for non-mutation operation IDs.
fn parse_mutation_operation(
    id: &str,
    parameters: &BTreeMap<String, serde_json::Value>,
) -> Result<Option<MutationOperation>, ServctlError> {
    let mutation = match id {
        "system.hostname.set" => {
            expect_parameter_keys(parameters, &["hostname"])?;
            MutationOperation::HostnameSet {
                hostname: string_parameter(parameters, "hostname")?,
            }
        }
        "system.services.start"
        | "system.services.stop"
        | "system.services.restart"
        | "system.services.enable"
        | "system.services.disable" => {
            expect_parameter_keys(parameters, &["unit"])?;
            MutationOperation::ServiceAction {
                action: id.trim_start_matches("system.services.").to_string(),
                unit: string_parameter(parameters, "unit")?,
            }
        }
        "packages.refresh" => {
            expect_parameter_keys(parameters, &[])?;
            MutationOperation::PackagesRefresh
        }
        "packages.install" => {
            expect_parameter_keys(parameters, &["package"])?;
            MutationOperation::PackagesInstall {
                package: string_parameter(parameters, "package")?,
            }
        }
        "packages.upgrade" => {
            expect_parameter_keys(parameters, &["package"])?;
            MutationOperation::PackagesUpgrade {
                package: string_parameter(parameters, "package")?,
            }
        }
        "storage.mount.set" => {
            expect_parameter_keys(parameters, &["source", "target"])?;
            MutationOperation::StorageMount {
                source: string_parameter(parameters, "source")?,
                target: string_parameter(parameters, "target")?,
            }
        }
        "storage.unmount.set" => {
            expect_parameter_keys(parameters, &["target"])?;
            MutationOperation::StorageUnmount {
                target: string_parameter(parameters, "target")?,
            }
        }
        "storage.format.set" => {
            expect_parameter_keys(parameters, &["source", "filesystem"])?;
            MutationOperation::StorageFormat {
                source: string_parameter(parameters, "source")?,
                filesystem: string_parameter(parameters, "filesystem")?,
            }
        }
        "storage.partition.create" => {
            let allowed = ["device", "size_bytes", "start_sector", "type"];
            if parameters
                .keys()
                .any(|key| !allowed.contains(&key.as_str()))
                || !parameters.contains_key("device")
                || !parameters.contains_key("size_bytes")
            {
                return Err(ServctlError::invalid_input(
                    "expected parameters: device, size_bytes, and optional start_sector, type",
                ));
            }
            MutationOperation::StoragePartitionCreate {
                device: string_parameter(parameters, "device")?,
                size_bytes: string_parameter(parameters, "size_bytes")?,
                start_sector: optional_string_parameter(parameters, "start_sector")?,
                partition_type: optional_string_parameter(parameters, "type")?,
            }
        }
        "storage.partition.delete" => {
            expect_parameter_keys(parameters, &["device", "partition"])?;
            MutationOperation::StoragePartitionDelete {
                device: string_parameter(parameters, "device")?,
                partition: string_parameter(parameters, "partition")?,
            }
        }
        "storage.quota.set" => {
            // Strict parameters: the fixed keys plus exactly one of the
            // user or group principal keys (M4-S5 increment 3).
            let fixed = [
                "target",
                "block_soft",
                "block_hard",
                "inode_soft",
                "inode_hard",
            ];
            let principals = ["user", "group"];
            let present: Vec<&&str> = principals
                .iter()
                .filter(|key| parameters.contains_key(**key))
                .collect();
            if present.len() != 1
                || parameters.len() != fixed.len() + 1
                || fixed.iter().any(|key| !parameters.contains_key(*key))
            {
                return Err(ServctlError::invalid_input(
                    "expected exactly these parameters: target, block_soft, block_hard, inode_soft, inode_hard, and exactly one of user or group",
                ));
            }
            let (kind, name) = if *present[0] == "user" {
                (PrincipalKind::User, string_parameter(parameters, "user")?)
            } else {
                (PrincipalKind::Group, string_parameter(parameters, "group")?)
            };
            MutationOperation::StorageQuotaSet {
                target: string_parameter(parameters, "target")?,
                kind,
                name,
                block_soft: string_parameter(parameters, "block_soft")?,
                block_hard: string_parameter(parameters, "block_hard")?,
                inode_soft: string_parameter(parameters, "inode_soft")?,
                inode_hard: string_parameter(parameters, "inode_hard")?,
            }
        }
        "storage.subvolume.create" => {
            expect_parameter_keys(parameters, &["target", "name"])?;
            MutationOperation::StorageSubvolumeCreate {
                target: string_parameter(parameters, "target")?,
                name: string_parameter(parameters, "name")?,
            }
        }
        "storage.snapshot.create" => {
            expect_parameter_keys(parameters, &["target", "source", "name"])?;
            MutationOperation::StorageSnapshotCreate {
                target: string_parameter(parameters, "target")?,
                source: string_parameter(parameters, "source")?,
                name: string_parameter(parameters, "name")?,
            }
        }
        "storage.subvolume.delete" => {
            expect_parameter_keys(parameters, &["target", "name"])?;
            MutationOperation::StorageSubvolumeDelete {
                target: string_parameter(parameters, "target")?,
                name: string_parameter(parameters, "name")?,
            }
        }
        "storage.snapshot.delete" => {
            expect_parameter_keys(parameters, &["target", "source", "name"])?;
            MutationOperation::StorageSnapshotDelete {
                target: string_parameter(parameters, "target")?,
                source: string_parameter(parameters, "source")?,
                name: string_parameter(parameters, "name")?,
            }
        }
        "storage.fstab.add" => {
            expect_parameter_keys(parameters, &["source", "target"])?;
            MutationOperation::StorageFstabAdd {
                source: string_parameter(parameters, "source")?,
                target: string_parameter(parameters, "target")?,
            }
        }
        "storage.fstab.remove" => {
            expect_parameter_keys(parameters, &["target"])?;
            MutationOperation::StorageFstabRemove {
                target: string_parameter(parameters, "target")?,
            }
        }
        "packages.repository.add" => {
            expect_parameter_keys(
                parameters,
                &["name", "uri", "suite", "components", "keyring"],
            )?;
            MutationOperation::PackagesRepositoryAdd {
                name: string_parameter(parameters, "name")?,
                uri: string_parameter(parameters, "uri")?,
                suite: string_parameter(parameters, "suite")?,
                components: string_parameter(parameters, "components")?,
                keyring: string_parameter(parameters, "keyring")?,
            }
        }
        "packages.repository.remove" => {
            expect_parameter_keys(parameters, &["name"])?;
            MutationOperation::PackagesRepositoryRemove {
                name: string_parameter(parameters, "name")?,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(mutation))
}

/// Length-prefixed frame: 4-byte little-endian length + JSON payload.
pub fn write_frame<W: Write>(stream: &mut W, payload: &[u8]) -> Result<(), ServctlError> {
    let length = u32::try_from(payload.len()).map_err(|_| {
        ServctlError::internal("API response frame exceeds the maximum frame length")
    })?;
    stream
        .write_all(&length.to_le_bytes())
        .and_then(|()| stream.write_all(payload))
        .map_err(|error| ServctlError::execution(format!("unable to write API frame: {error}")))
}

pub fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>, ServctlError> {
    read_frame_bounded(stream, MAX_REQUEST_BYTES)
}

/// Read one length-prefixed frame with an explicit allocation bound. The
/// executor IPC response uses the larger response limit, while the public
/// socket transport retains the smaller request limit through `read_frame`.
pub fn read_frame_bounded<R: Read>(
    stream: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, ServctlError> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes).map_err(|error| {
        ServctlError::invalid_input(format!("unable to read API frame length: {error}"))
    })?;
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length > max_bytes {
        return Err(ServctlError::invalid_input(format!(
            "API frame of {length} bytes exceeds the {max_bytes}-byte limit"
        )));
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).map_err(|error| {
        ServctlError::invalid_input(format!("unable to read API frame: {error}"))
    })?;
    Ok(payload)
}

/// Maximum number of durable queued mutations retained by one executor.
pub const MAX_PENDING_MUTATIONS: usize = 8;

struct PendingMutation {
    plan: OperationPlan,
    principal: Principal,
    confirmation: Option<String>,
    flavor: MutationFlavor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationMode {
    Execute,
    Queue,
}

struct ExecutionMetadata {
    correlation_id: CorrelationId,
    now: u64,
}

enum MutationExecution {
    Completed(Envelope<serde_json::Value>),
    Queued {
        plan: OperationPlan,
        principal: Principal,
        confirmation: Option<String>,
        flavor: MutationFlavor,
    },
}

/// Result of one executor request, including whether HTTP should return 202.
pub struct AsyncExecution {
    pub envelope: Envelope<serde_json::Value>,
    pub queued: bool,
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
    state_paths: FileStatePaths,
    hostname_engine: MutationEngine<FileOperationStore, HostnameBackend>,
    services_engine: MutationEngine<FileOperationStore, SystemdMutationBackend>,
    packages_engine: MutationEngine<FileOperationStore, PackagesMutationBackend>,
    storage_engine: MutationEngine<FileOperationStore, StorageMutationBackend>,
    fstab_engine: MutationEngine<FileOperationStore, StorageFstabBackend>,
    partition_engine: MutationEngine<FileOperationStore, StoragePartitionBackend>,
    quota_engine: MutationEngine<FileOperationStore, StorageQuotaBackend>,
    subvolume_engine: MutationEngine<FileOperationStore, StorageSubvolumeBackend>,
    repository_engine: MutationEngine<FileOperationStore, PackagesRepositoryBackend>,
    pending: BTreeMap<servctl_core::OperationId, PendingMutation>,
}

impl Executor {
    pub fn new(config: Config) -> Result<Self, ServctlError> {
        Self::new_with_state_paths(config, FileStatePaths::default())
    }

    #[cfg(test)]
    pub fn new_for_testing(
        config: Config,
        state_paths: FileStatePaths,
    ) -> Result<Self, ServctlError> {
        Self::new_with_state_paths(config, state_paths)
    }

    fn new_with_state_paths(
        config: Config,
        state_paths: FileStatePaths,
    ) -> Result<Self, ServctlError> {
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
            config: config.clone(),
            state_paths: state_paths.clone(),
            hostname_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                HostnameBackend::new(),
            ),
            services_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                SystemdMutationBackend::new(),
            ),
            packages_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                PackagesMutationBackend::new(),
            ),
            storage_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                StorageMutationBackend::new(),
            ),
            fstab_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                StorageFstabBackend::new(),
            ),
            partition_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                StoragePartitionBackend::new(),
            ),
            quota_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                StorageQuotaBackend::new(),
            ),
            subvolume_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                StorageSubvolumeBackend::new(),
            ),
            repository_engine: MutationEngine::new(
                FileOperationStore::new(state_paths.clone()),
                PackagesRepositoryBackend::new(),
            ),
            pending: BTreeMap::new(),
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

    /// Re-authorize and execute one request for one principal (T1/T4). The
    /// caller supplies the principal: Unix-socket peers map through
    /// [`principal_for_peer`], authenticated HTTP peers through
    /// [`operator_principal`], so reads and mutations are attributed
    /// consistently per transport. Mutation operations execute only when
    /// `allow_mutations` is set (authenticated HTTP operator transport); the
    /// Unix-socket transport passes `false`.
    pub fn execute_request(
        &mut self,
        principal: &Principal,
        request: &ApiRequest,
        allow_mutations: bool,
    ) -> Envelope<serde_json::Value> {
        let result =
            self.execute_request_inner(principal, request, allow_mutations, MutationMode::Execute);
        if result.queued {
            Envelope::err(ServctlError::internal(
                "synchronous request unexpectedly entered the mutation queue",
            ))
        } else {
            result.envelope
        }
    }

    /// Execute or queue one request for the HTTP transport. Queue mode returns
    /// a durable operation ID immediately; execution happens later on this
    /// same executor thread.
    pub fn execute_request_async(
        &mut self,
        principal: &Principal,
        request: &ApiRequest,
        allow_mutations: bool,
    ) -> AsyncExecution {
        self.execute_request_inner(principal, request, allow_mutations, MutationMode::Queue)
    }

    fn execute_request_inner(
        &mut self,
        principal: &Principal,
        request: &ApiRequest,
        allow_mutations: bool,
        mode: MutationMode,
    ) -> AsyncExecution {
        let validated = match validate_request(request) {
            Ok(validated) => validated,
            Err(error) => {
                return AsyncExecution {
                    envelope: Envelope::err(error),
                    queued: false,
                };
            }
        };
        let envelope = match validated {
            ValidatedRequest::Mutation(operation) => {
                if !allow_mutations {
                    Envelope::err(ServctlError::new(
                        ErrorCode::UnsupportedBackend,
                        "mutation operations are not exposed by this transport",
                    ))
                } else if mode == MutationMode::Queue {
                    return self.queue_mutation(
                        principal,
                        operation,
                        request.confirmation.as_deref(),
                    );
                } else {
                    self.execute_mutation(
                        principal,
                        operation,
                        request.confirmation.as_deref(),
                        mode,
                    )
                }
            }
            ValidatedRequest::OperationsCancel { operation_id } => {
                self.cancel_operation(&operation_id, allow_mutations)
            }
            other => match self.execute_validated(principal, other) {
                Ok(value) => Envelope::ok(value),
                Err(error) => Envelope::err(error),
            },
        };
        AsyncExecution {
            envelope,
            queued: false,
        }
    }

    fn execute_validated(
        &self,
        principal: &Principal,
        validated: ValidatedRequest,
    ) -> Result<serde_json::Value, ServctlError> {
        match validated {
            ValidatedRequest::Read(operation) => {
                let context = self.read_context(principal);
                let output = self.engine.execute(operation, &context)?;
                let value = match output {
                    ReadOutput::SystemInfo(info) => serde_json::to_value(info),
                    ReadOutput::PackagesStatus(status) => serde_json::to_value(status),
                    ReadOutput::PackagesRepositories(entries) => serde_json::to_value(entries),
                    ReadOutput::Services(services) => serde_json::to_value(services),
                    ReadOutput::Accounts(accounts) => serde_json::to_value(accounts),
                    ReadOutput::NetworkInterfaces(interfaces) => serde_json::to_value(interfaces),
                    ReadOutput::NetworkRoutes(routes) => serde_json::to_value(routes),
                    ReadOutput::NetworkDns(dns) => serde_json::to_value(dns),
                    ReadOutput::NetworkFirewall(tables) => serde_json::to_value(tables),
                    ReadOutput::NetworkVirtualDevices(devices) => serde_json::to_value(devices),
                    ReadOutput::StorageBlockDevices(devices) => serde_json::to_value(devices),
                    ReadOutput::StorageMounts(mounts) => serde_json::to_value(mounts),
                    ReadOutput::StorageSwaps(swaps) => serde_json::to_value(swaps),
                    ReadOutput::StorageQuotas(entries) => serde_json::to_value(entries),
                    ReadOutput::StorageSubvolumes(entries) => serde_json::to_value(entries),
                }
                .map_err(|error| {
                    ServctlError::internal(format!("unable to serialize API response: {error}"))
                })?;
                Ok(value)
            }
            ValidatedRequest::OperationsList => {
                let mut store = FileOperationStore::new(self.state_paths.clone());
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
                let mut store = FileOperationStore::new(self.state_paths.clone());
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
            ValidatedRequest::OperationsCancel { .. } => {
                unreachable!("operation cancellation is handled separately")
            }
            ValidatedRequest::Mutation(_) => unreachable!("mutations are handled separately"),
        }
    }

    /// Execute one advertised mutation with an executor-issued confirmation
    /// token. The client supplies only the operation, its strict parameters,
    /// and the explicit confirmation word; plans and tokens are always
    /// constructed and bound here (T1/T2).
    fn execute_mutation(
        &mut self,
        principal: &Principal,
        operation: MutationOperation,
        confirmation: Option<&str>,
        mode: MutationMode,
    ) -> Envelope<serde_json::Value> {
        match self.execute_mutation_inner(principal, operation, confirmation, mode) {
            Ok(MutationExecution::Completed(envelope)) => envelope,
            Ok(MutationExecution::Queued { .. }) => Envelope::err(ServctlError::internal(
                "synchronous mutation unexpectedly entered the queue",
            )),
            Err(error) => Envelope::err(error),
        }
    }

    fn queue_mutation(
        &mut self,
        principal: &Principal,
        operation: MutationOperation,
        confirmation: Option<&str>,
    ) -> AsyncExecution {
        if self.pending.len() >= MAX_PENDING_MUTATIONS {
            return AsyncExecution {
                envelope: Envelope::err(ServctlError::new(
                    ErrorCode::LockBusy,
                    "too many queued mutations; retry later",
                )),
                queued: false,
            };
        }
        if matches!(
            &operation,
            MutationOperation::StorageSubvolumeDelete { .. }
                | MutationOperation::StorageSnapshotDelete { .. }
        ) {
            return AsyncExecution {
                envelope: Envelope::err(ServctlError::new(
                    ErrorCode::UnsupportedBackend,
                    "asynchronous queueing is not supported for subvolume or snapshot deletion; use the CLI",
                )),
                queued: false,
            };
        }
        match self.execute_mutation_inner(principal, operation, confirmation, MutationMode::Queue) {
            Ok(MutationExecution::Queued {
                plan,
                principal,
                confirmation,
                flavor,
            }) => {
                let operation_id = plan.operation_id.clone();
                let plan_digest = plan.plan_digest.clone();
                let recovery_of = plan.recovery_of.clone();
                self.pending.insert(
                    operation_id.clone(),
                    PendingMutation {
                        plan,
                        principal,
                        confirmation,
                        flavor,
                    },
                );
                let value = serde_json::json!({"status": "queued"});
                AsyncExecution {
                    envelope: Envelope::ok_with_context(
                        value,
                        EnvelopeContext {
                            operation_id: Some(operation_id),
                            correlation_id: None,
                            plan_digest: Some(plan_digest),
                            outcome: None,
                            recovery_of,
                        },
                    ),
                    queued: true,
                }
            }
            Ok(MutationExecution::Completed(_)) => AsyncExecution {
                envelope: Envelope::err(ServctlError::internal(
                    "queue mode unexpectedly executed a mutation",
                )),
                queued: false,
            },
            Err(error) => AsyncExecution {
                envelope: Envelope::err(error),
                queued: false,
            },
        }
    }

    fn cancel_operation(
        &mut self,
        operation_id: &str,
        allow_mutations: bool,
    ) -> Envelope<serde_json::Value> {
        if !allow_mutations {
            return Envelope::err(ServctlError::new(
                ErrorCode::UnsupportedBackend,
                "operation cancellation is not exposed by this transport",
            ));
        }
        let operation_id = match servctl_core::OperationId::parse(operation_id.to_string()) {
            Ok(id) => id,
            Err(error) => {
                return Envelope::err(ServctlError::invalid_input(format!(
                    "invalid operation ID: {}",
                    error.message
                )));
            }
        };
        let mut store = FileOperationStore::new(self.state_paths.clone());
        match store.cancel_planned(&operation_id) {
            Ok(report) => {
                if report.outcome == OperationOutcome::Cancelled {
                    self.pending.remove(&operation_id);
                }
                let context = EnvelopeContext {
                    operation_id: Some(report.operation_id.clone()),
                    correlation_id: None,
                    plan_digest: None,
                    outcome: Some(report.outcome),
                    recovery_of: None,
                };
                let value = match serde_json::to_value(&report) {
                    Ok(value) => value,
                    Err(error) => {
                        return Envelope::err(ServctlError::internal(format!(
                            "unable to serialize cancellation report: {error}"
                        )));
                    }
                };
                if report.outcome == OperationOutcome::Cancelled {
                    Envelope::ok_with_context(value, context)
                } else {
                    Envelope::err_with_context(report_error(&report), context)
                }
            }
            Err(error) => Envelope::err(error),
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Start one queued mutation on the executor thread. The original HTTP
    /// response has already returned 202; the durable journal is the status
    /// channel for the final report.
    pub(crate) fn execute_next_queued(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        // Do not discard the in-memory queue entry if the clock cannot provide
        // a safe execution timestamp. The durable planned record remains
        // available for explicit operator review.
        let Ok(now) = now_unix() else {
            return;
        };
        let Some((_, pending)) = self.pending.pop_first() else {
            return;
        };
        let PendingMutation {
            plan,
            principal,
            confirmation,
            flavor,
        } = pending;
        let correlation_id = CorrelationId::new();
        let context = LocalReadContext::new(
            ReadBackends {
                system: &self.system,
                packages: &self.packages,
                services: &self.services,
                accounts: &self.accounts,
                network: &self.network,
                storage: &self.storage,
            },
            plan.capabilities.iter().copied(),
        )
        .with_config(self.config.clone());
        let result = match flavor {
            MutationFlavor::Hostname => execute_with_engine(
                &mut self.hostname_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::Services => execute_with_engine(
                &mut self.services_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::Packages => execute_with_engine(
                &mut self.packages_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::Storage => execute_with_engine(
                &mut self.storage_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::StorageFstab => execute_with_engine(
                &mut self.fstab_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::StoragePartition => execute_with_engine(
                &mut self.partition_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::StorageQuota => execute_with_engine(
                &mut self.quota_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::StorageSubvolume => execute_with_engine(
                &mut self.subvolume_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::PackagesRepository => execute_with_engine(
                &mut self.repository_engine,
                plan,
                confirmation.as_deref(),
                &principal,
                ExecutionMetadata {
                    correlation_id,
                    now,
                },
                &context,
                MutationMode::Execute,
            ),
            MutationFlavor::Accounts
            | MutationFlavor::Network
            | MutationFlavor::VirtualDevice
            | MutationFlavor::Firewall => Err(ServctlError::unsupported(
                "mutation flavor is not exposed by the API queue",
            )),
        };
        if let Err(error) = result {
            // The planned journal remains available for reconciliation. Do
            // not log request parameters or confirmation material.
            eprintln!(
                "queued mutation failed before execution: {}",
                error.code.as_str()
            );
        }
    }

    fn execute_mutation_inner(
        &mut self,
        principal: &Principal,
        operation: MutationOperation,
        confirmation: Option<&str>,
        mode: MutationMode,
    ) -> Result<MutationExecution, ServctlError> {
        let now = now_unix()?;
        let correlation_id = CorrelationId::new();
        match operation {
            MutationOperation::HostnameSet { hostname } => {
                let plan = self.hostname_engine.backend().plan_set(&hostname)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.hostname_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::ServiceAction { action, unit } => {
                let plan = self
                    .services_engine
                    .backend()
                    .plan_unit_action(&action, &unit)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.services_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::PackagesRefresh => {
                let plan = self.packages_engine.backend().plan_refresh()?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.packages_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::PackagesInstall { package } => {
                let plan = self.packages_engine.backend().plan_install(&package)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.packages_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::PackagesUpgrade { package } => {
                let plan = self.packages_engine.backend().plan_upgrade(&package)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.packages_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageUnmount { target } => {
                let plan = self.storage_engine.backend().plan_unmount(&target)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.storage_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageFormat { source, filesystem } => {
                let plan = self
                    .storage_engine
                    .backend()
                    .plan_format(&source, &filesystem)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.storage_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StoragePartitionCreate {
                device,
                size_bytes,
                start_sector,
                partition_type,
            } => {
                let size_bytes: u64 = size_bytes
                    .parse()
                    .map_err(|_| ServctlError::invalid_input("size_bytes must be an integer"))?;
                let start_sector = start_sector
                    .map(|value| {
                        value.parse::<u64>().map_err(|_| {
                            ServctlError::invalid_input("start_sector must be an integer")
                        })
                    })
                    .transpose()?;
                let plan = self.partition_engine.backend().plan_create(
                    &device,
                    size_bytes,
                    start_sector,
                    partition_type.as_deref(),
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.partition_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StoragePartitionDelete { device, partition } => {
                let partition: u32 = partition
                    .parse()
                    .map_err(|_| ServctlError::invalid_input("partition must be an integer"))?;
                let plan = self
                    .partition_engine
                    .backend()
                    .plan_delete(&device, partition)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.partition_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageQuotaSet {
                target,
                kind,
                name,
                block_soft,
                block_hard,
                inode_soft,
                inode_hard,
            } => {
                let parse_limit = |value: String, name: &str| {
                    value.parse::<u64>().map_err(|_| {
                        ServctlError::invalid_input(format!("{name} must be an integer"))
                    })
                };
                let plan = self.quota_engine.backend().plan_set(
                    &target,
                    kind,
                    &name,
                    QuotaLimits {
                        block_soft: parse_limit(block_soft, "block_soft")?,
                        block_hard: parse_limit(block_hard, "block_hard")?,
                        inode_soft: parse_limit(inode_soft, "inode_soft")?,
                        inode_hard: parse_limit(inode_hard, "inode_hard")?,
                    },
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.quota_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageSubvolumeCreate { target, name } => {
                let plan = self.subvolume_engine.backend().plan_create(
                    SUBVOLUME_CREATE_OPERATION,
                    &target,
                    &name,
                    None,
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.subvolume_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageSnapshotCreate {
                target,
                source,
                name,
            } => {
                let plan = self.subvolume_engine.backend().plan_create(
                    SNAPSHOT_CREATE_OPERATION,
                    &target,
                    &name,
                    Some(&source),
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.subvolume_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageSubvolumeDelete { target, name } => {
                let plan = self.subvolume_engine.backend().plan_delete(
                    SUBVOLUME_DELETE_OPERATION,
                    &target,
                    &name,
                    None,
                    true,
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.subvolume_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageSnapshotDelete {
                target,
                source,
                name,
            } => {
                let plan = self.subvolume_engine.backend().plan_delete(
                    SNAPSHOT_DELETE_OPERATION,
                    &target,
                    &name,
                    Some(&source),
                    true,
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.subvolume_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageMount { source, target } => {
                let plan = self.storage_engine.backend().plan_mount(&source, &target)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.storage_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageFstabAdd { source, target } => {
                let plan = self.fstab_engine.backend().plan_add(&source, &target)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.fstab_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::StorageFstabRemove { target } => {
                let plan = self.fstab_engine.backend().plan_remove(&target)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.fstab_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::PackagesRepositoryAdd {
                name,
                uri,
                suite,
                components,
                keyring,
            } => {
                let plan = self.repository_engine.backend().plan_add(
                    &name,
                    &uri,
                    &suite,
                    &components,
                    &keyring,
                )?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.repository_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
            MutationOperation::PackagesRepositoryRemove { name } => {
                let plan = self.repository_engine.backend().plan_remove(&name)?;
                let context = LocalReadContext::new(
                    ReadBackends {
                        system: &self.system,
                        packages: &self.packages,
                        services: &self.services,
                        accounts: &self.accounts,
                        network: &self.network,
                        storage: &self.storage,
                    },
                    plan.capabilities.iter().copied(),
                )
                .with_config(self.config.clone());
                execute_with_engine(
                    &mut self.repository_engine,
                    plan,
                    confirmation,
                    principal,
                    ExecutionMetadata {
                        correlation_id,
                        now,
                    },
                    &context,
                    mode,
                )
            }
        }
    }
}

/// The authenticated API operator principal: root identity with the full
/// capability set, re-authorized per operation by the engine. All
/// token-authenticated HTTP requests (reads and mutations) are attributed to
/// this single identity so journal records are consistent and auditable.
pub(crate) fn operator_principal() -> Principal {
    Principal::new(
        0,
        IdentityAttribution::Attributed("api-operator".to_string()),
        [
            Capability::SystemRead,
            Capability::PackagesRead,
            Capability::PackagesSet,
            Capability::SystemHostnameSet,
            Capability::SystemAccountsSet,
            Capability::SystemServicesSet,
            Capability::NetworkSet,
            Capability::StorageSet,
        ],
    )
}

/// Current wall-clock time in Unix seconds. Fails closed: a clock error is
/// an internal error rather than silently substituting 0, which would corrupt
/// operation timestamps and confirmation-token TTL windows.
fn now_unix() -> Result<u64, ServctlError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| {
            ServctlError::internal(format!("system clock is before the Unix epoch: {error}"))
        })
}

fn report_error(report: &OperationReport) -> ServctlError {
    if let Some(error) = report
        .recovery_error
        .as_ref()
        .or(report.original_error.as_ref())
    {
        return ServctlError::new(error.code, error.message.clone());
    }
    let code = match report.outcome {
        OperationOutcome::Cancelled => ErrorCode::Cancelled,
        OperationOutcome::Rejected => ErrorCode::AuthorizationDenied,
        _ => ErrorCode::PartialOrUncertain,
    };
    ServctlError::new(
        code,
        format!("operation ended with outcome {}", report.outcome.as_str()),
    )
}

/// Execute a bound plan with an executor-issued confirmation token. Standard
/// plans require the `"yes"` confirmation word; destructive plans require
/// `"destructive-yes"`. Anything else is refused with authorization_denied.
fn validate_api_confirmation(
    plan: &OperationPlan,
    confirmation: Option<&str>,
) -> Result<(), ServctlError> {
    match plan.confirmation {
        ConfirmationPolicy::Standard if confirmation == Some("yes") => Ok(()),
        ConfirmationPolicy::Standard => Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "standard mutation requires confirmation \"yes\"",
        )),
        ConfirmationPolicy::Destructive if confirmation == Some("destructive-yes") => Ok(()),
        ConfirmationPolicy::Destructive => Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "destructive mutation requires confirmation \"destructive-yes\"",
        )),
    }
}

fn execute_with_engine<B: servctl_core::MutationBackend>(
    engine: &mut MutationEngine<FileOperationStore, B>,
    plan: OperationPlan,
    confirmation: Option<&str>,
    principal: &Principal,
    metadata: ExecutionMetadata,
    context: &dyn servctl_core::ReadContext,
    mode: MutationMode,
) -> Result<MutationExecution, ServctlError> {
    let ExecutionMetadata {
        correlation_id,
        now,
    } = metadata;
    if mode == MutationMode::Queue {
        authorize_mutation_request(principal, &plan)?;
        validate_api_confirmation(&plan, confirmation)?;
        engine.store_mut().queue_planned(&plan)?;
        let flavor = MutationFlavor::from_operation_type(&plan.operation_type)?;
        return Ok(MutationExecution::Queued {
            plan,
            principal: principal.clone(),
            confirmation: confirmation.map(str::to_string),
            flavor,
        });
    }
    let requester = principal.requester()?;
    let mut token = match plan.confirmation {
        ConfirmationPolicy::Standard => match confirmation {
            Some("yes") => ConfirmationToken::issue(&plan, requester, now, 300)?,
            _ => {
                return Err(ServctlError::new(
                    ErrorCode::AuthorizationDenied,
                    "standard mutation requires confirmation \"yes\"",
                ));
            }
        },
        ConfirmationPolicy::Destructive => match confirmation {
            Some("destructive-yes") => {
                ConfirmationToken::issue_destructive(&plan, requester, now, 300, true)?
            }
            _ => {
                return Err(ServctlError::new(
                    ErrorCode::AuthorizationDenied,
                    "destructive mutation requires confirmation \"destructive-yes\"",
                ));
            }
        },
    };
    let report = engine.execute(
        plan.clone(),
        context,
        principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    let envelope_context = EnvelopeContext {
        operation_id: Some(report.operation_id.clone()),
        correlation_id: Some(correlation_id),
        plan_digest: Some(plan.plan_digest.clone()),
        outcome: Some(report.outcome),
        recovery_of: plan.recovery_of.clone(),
    };
    let value = serde_json::to_value(&report)
        .map_err(|error| ServctlError::internal(format!("unable to serialize report: {error}")))?;
    let envelope = if matches!(
        report.outcome,
        OperationOutcome::Succeeded | OperationOutcome::NoChange
    ) {
        Envelope::ok_with_context(value, envelope_context)
    } else {
        Envelope::err_with_context(report_error(&report), envelope_context)
    };
    Ok(MutationExecution::Completed(envelope))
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
pub fn handle_connection(
    stream: &mut UnixStream,
    executor: &mut Executor,
) -> Result<(), ServctlError> {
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
    let envelope = executor.execute_request(&principal_for_peer(peer_uid), &request, false);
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

/// Serve the local Unix socket as a read-only frontend proxy. The socket is
/// a local file only — no network listener is created (T9). Client peer
/// credentials are checked locally; the root executor applies the Unix
/// frontend UID's read-only IPC policy.
pub fn serve(socket_path: &Path, _config: Config) -> Result<(), ServctlError> {
    serve_with_executor(socket_path, Path::new(executor::DEFAULT_EXECUTOR_SOCKET))
}

/// Serve the client-facing Unix socket as a read-only proxy to the root
/// executor. The original peer is checked locally; executor authorization is
/// derived from the unprivileged Unix frontend UID at the IPC boundary.
pub fn serve_with_executor(socket_path: &Path, executor_socket: &Path) -> Result<(), ServctlError> {
    if !socket_path.is_absolute() {
        return Err(ServctlError::invalid_input(
            "API socket path must be absolute",
        ));
    }
    // systemd socket activation passes the client-facing listener as fd 3.
    // In that mode systemd, not this process, owns socket path permissions.
    if std::env::var("LISTEN_FDS").as_deref() == Ok("1") {
        executor::require_socket_activation_pid()?;
        use std::os::unix::io::FromRawFd;
        // SAFETY: systemd passed one Unix listener as fd 3 and transfers its
        // ownership to this process for the lifetime of the service.
        let listener = unsafe { UnixListener::from_raw_fd(3) };
        return serve_proxy_listener(listener, executor_socket);
    }
    if let Some(parent) = socket_path.parent() {
        let parent_existed = parent.exists();
        std::fs::create_dir_all(parent).map_err(|error| {
            ServctlError::execution(format!(
                "unable to create API socket directory {}: {error}",
                parent.display()
            ))
        })?;
        if !parent_existed {
            // Owner-only directory permissions instead of umask defaults, so
            // other local users cannot even enumerate the socket (T9).
            set_directory_permissions(parent)?;
        }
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
    let listener = executor::bind_private_unix_listener(socket_path).map_err(|error| {
        ServctlError::execution(format!(
            "unable to bind API socket {}: {error}",
            socket_path.display()
        ))
    })?;
    // Owner-only socket permissions (0600). The socket exposes the
    // operations journal including plan parameters, so group or other access
    // is refused by default; an operator who deliberately wants group access
    // must chmod the socket explicitly. Peer credentials, not file
    // permissions, establish principal identity for the connecting owner.
    set_socket_permissions(socket_path)?;
    serve_proxy_listener(listener, executor_socket)
}

fn serve_proxy_listener(
    listener: UnixListener,
    executor_socket: &Path,
) -> Result<(), ServctlError> {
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
        let _ = handle_proxy_connection(&mut stream, executor_socket);
    }
    Ok(())
}

fn handle_proxy_connection(
    stream: &mut UnixStream,
    executor_socket: &Path,
) -> Result<(), ServctlError> {
    // Preserve the client-facing peer credential check. The root executor
    // authorizes the Unix frontend UID, not an identity supplied in JSON.
    let _ = peer_credentials(stream)?;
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
    match executor::call_executor(executor_socket, &request) {
        Ok(reply) if !reply.queued => write_envelope(stream, &reply.envelope),
        Ok(_) => write_envelope(
            stream,
            &Envelope::err(ServctlError::internal(
                "read-only Unix proxy unexpectedly received a queued mutation",
            )),
        ),
        Err(error) => write_envelope(stream, &Envelope::err(error)),
    }
}

#[cfg(unix)]
fn set_socket_permissions(socket_path: &Path) -> Result<(), ServctlError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(|error| {
        ServctlError::execution(format!("unable to set API socket permissions: {error}"))
    })
}

#[cfg(unix)]
fn set_directory_permissions(path: &Path) -> Result<(), ServctlError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750)).map_err(|error| {
        ServctlError::execution(format!(
            "unable to set API socket directory permissions on {}: {error}",
            path.display()
        ))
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
            confirmation: None,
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
        // Known mutation operations parse into the advertised set with
        // strict parameters; unknown operations stay unsupported (T10).
        let mut install = request("packages.install");
        install.parameters.insert(
            "package".to_string(),
            serde_json::Value::String("demo".to_string()),
        );
        assert!(matches!(
            validate_request(&install).unwrap(),
            ValidatedRequest::Mutation(MutationOperation::PackagesInstall { .. })
        ));
        let bad_install = request("packages.install");
        assert_eq!(
            validate_request(&bad_install).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            validate_request(&request("totally.unknown"))
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedBackend
        );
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
    fn queued_mutation_is_durable_and_cancellable_before_apply() {
        let root = std::env::temp_dir().join(format!(
            "servctl-api-queue-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = FileStatePaths::for_testing(&root);
        let mut executor = Executor::new_for_testing(Config::default(), paths.clone()).unwrap();
        let mut install = request("packages.install");
        install.parameters.insert(
            "package".to_string(),
            serde_json::Value::String("servctl-queue-test-nonexistent".to_string()),
        );
        install.confirmation = Some("destructive-yes".to_string());

        let queued = executor.execute_request_async(&operator_principal(), &install, true);
        assert!(queued.queued, "{:?}", queued.envelope);
        let operation_id = queued.envelope.operation_id.clone().unwrap();
        let mut store = FileOperationStore::new(paths.clone());
        let record = store.get(&operation_id).unwrap().unwrap();
        assert_eq!(record.phase, servctl_core::OperationState::Planned);

        // A new executor has no in-memory pending entry and does not replay
        // the durable planned operation during construction or a journal read.
        let mut restarted = Executor::new_for_testing(Config::default(), paths.clone()).unwrap();
        assert!(!restarted.has_pending());
        let mut show = request("operations.show");
        show.parameters.insert(
            "operation_id".to_string(),
            serde_json::Value::String(operation_id.as_str().to_string()),
        );
        let shown = restarted.execute_request_async(&operator_principal(), &show, true);
        assert!(shown.envelope.success, "{:?}", shown.envelope);
        assert!(!restarted.has_pending());

        let mut cancel = request("operations.cancel");
        cancel.parameters.insert(
            "operation_id".to_string(),
            serde_json::Value::String(operation_id.as_str().to_string()),
        );
        let cancelled = executor.execute_request_async(&operator_principal(), &cancel, true);
        assert!(!cancelled.queued);
        assert!(cancelled.envelope.success, "{:?}", cancelled.envelope);
        assert_eq!(
            cancelled.envelope.outcome,
            Some(OperationOutcome::Cancelled)
        );
        let record = store.get(&operation_id).unwrap().unwrap();
        assert_eq!(record.phase, servctl_core::OperationState::Cancelled);
        assert!(!executor.has_pending());

        drop(store);
        drop(restarted);
        drop(executor);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn asynchronous_queue_refuses_recovery_stream_deletion() {
        let root = std::env::temp_dir().join(format!(
            "servctl-api-queue-delete-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = FileStatePaths::for_testing(&root);
        let mut executor = Executor::new_for_testing(Config::default(), paths.clone()).unwrap();
        let mut delete = request("storage.subvolume.delete");
        delete.parameters.insert(
            "target".to_string(),
            serde_json::Value::String("/tmp".to_string()),
        );
        delete.parameters.insert(
            "name".to_string(),
            serde_json::Value::String("demo".to_string()),
        );
        delete.confirmation = Some("destructive-yes".to_string());
        let refused = executor.execute_request_async(&operator_principal(), &delete, true);
        assert!(!refused.queued);
        assert_eq!(
            refused.envelope.error.unwrap().code,
            ErrorCode::UnsupportedBackend
        );
        let mut store = FileOperationStore::new(paths);
        assert!(store.list_operations().unwrap().is_empty());

        drop(store);
        drop(executor);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn queued_mutation_capacity_is_bounded() {
        let root = std::env::temp_dir().join(format!(
            "servctl-api-queue-capacity-test-{}",
            servctl_core::OperationId::new().as_str()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = FileStatePaths::for_testing(&root);
        let mut executor = Executor::new_for_testing(Config::default(), paths).unwrap();
        for index in 0..MAX_PENDING_MUTATIONS {
            let mut install = request("packages.install");
            install.parameters.insert(
                "package".to_string(),
                serde_json::Value::String(format!("servctl-queue-test-nonexistent-{index}")),
            );
            install.confirmation = Some("destructive-yes".to_string());
            let queued = executor.execute_request_async(&operator_principal(), &install, true);
            assert!(queued.queued, "{:?}", queued.envelope);
        }
        let mut overflow = request("packages.install");
        overflow.parameters.insert(
            "package".to_string(),
            serde_json::Value::String("servctl-queue-test-nonexistent-overflow".to_string()),
        );
        overflow.confirmation = Some("destructive-yes".to_string());
        let refused = executor.execute_request_async(&operator_principal(), &overflow, true);
        assert!(!refused.queued);
        assert_eq!(refused.envelope.error.unwrap().code, ErrorCode::LockBusy);
        assert_eq!(executor.pending.len(), MAX_PENDING_MUTATIONS);

        drop(executor);
        let _ = std::fs::remove_dir_all(&root);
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
        let mut executor = Executor::new(Config::default()).unwrap();
        // Each case uses a synchronous socket pair: the client writes one
        // framed request, the executor handles the peer end, and the client
        // reads one framed response. No threads or shared state are needed.
        fn exchange(executor: &mut Executor, payload: &[u8]) -> serde_json::Value {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            write_frame(&mut client, payload).unwrap();
            handle_connection(&mut server, executor).unwrap();
            let response = read_frame(&mut client).unwrap();
            serde_json::from_slice(&response).unwrap()
        }
        // 1. Valid read request returns a success envelope (system.info
        // reads only host facts; no mutation is possible through the API).
        let envelope = exchange(
            &mut executor,
            &serde_json::to_vec(&request("system.info")).unwrap(),
        );
        assert_eq!(envelope["success"], true, "{envelope}");
        assert!(envelope["data"].is_object(), "{envelope}");
        // 2. Mutation operation is refused with an error envelope (T10):
        // the socket transport never allows mutations.
        let mut install = request("packages.install");
        install.parameters.insert(
            "package".to_string(),
            serde_json::Value::String("demo".to_string()),
        );
        let envelope = exchange(&mut executor, &serde_json::to_vec(&install).unwrap());
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error"]["code"], "unsupported_backend");
        // Cancellation is a mutation too and is refused on the socket transport.
        let mut cancel = request("operations.cancel");
        cancel.parameters.insert(
            "operation_id".to_string(),
            serde_json::Value::String("not-a-uuid".to_string()),
        );
        let envelope = exchange(&mut executor, &serde_json::to_vec(&cancel).unwrap());
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error"]["code"], "unsupported_backend");
        // 3. Malformed JSON is rejected with an error envelope (T5).
        let envelope = exchange(&mut executor, b"{not json");
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error"]["code"], "invalid_input");
        // 4. Journal status is available read-only.
        let envelope = exchange(
            &mut executor,
            &serde_json::to_vec(&request("operations.list")).unwrap(),
        );
        assert_eq!(envelope["success"], true);
        assert_eq!(envelope["data"], serde_json::json!([]));
    }
}
