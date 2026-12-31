pub mod authorization;
pub mod backend;
pub mod capability;
pub mod config;
pub mod context;
pub mod engine;
pub mod error;
pub mod file_state;
pub mod model;
pub mod mutation;
pub mod operation;
pub mod outcome;
pub mod plan;
pub mod port;
pub mod registry;
pub mod state;
pub mod storage_policy;

pub use authorization::{
    ConfirmationToken, IdentityAttribution, Principal, authorize_execution,
    authorize_mutation_request,
};
pub use backend::{BackendDescriptor, BackendRegistry};
pub use capability::Capability;
pub use config::{
    CONFIG_SCHEMA_VERSION, Config, CoreConfig, DEFAULT_CONFIG_PATH, DiagnosticLogger,
    InterfaceConfig, LogLevel,
};
pub use context::{ExecutionContext, LocalReadContext, ReadBackends, ReadContext};
pub use engine::ReadEngine;
pub use error::{
    ApiError, ENVELOPE_SCHEMA_VERSION, Envelope, EnvelopeContext, ErrorCode, ErrorRecord,
    ServctlError, redact_sensitive_values,
};
pub use file_state::{FILE_STATE_SCHEMA_VERSION, FileOperationStore, FileStatePaths};
pub use model::{
    AccountsDirectory, BlockDevice, DnsConfig, DoctorCheck, DoctorReport, DoctorStatus,
    FirewallChain, FirewallRule, FirewallTable, GroupEntry, InterfaceManager, MountEntry,
    NetworkAddress, NetworkInterface, PackageStatus, QuotaEntry, RepositoryEntry, RouteEntry,
    ServiceUnitStatus, SubvolumeEntry, SwapEntry, SystemInfo, UserEntry, VirtualDevice,
};
pub use mutation::{
    ApplyOutcome, MutationBackend, MutationEngine, MutationFlavor, RecoveryMode, RecoveryOutcome,
    Verification, VerificationStatus,
};
pub use operation::{OperationDescriptor, ReadOperation, ReadOutput, RiskClass};
pub use outcome::{OperationOutcome, OperationState, can_transition, legal_transitions};
pub use plan::{
    ConfirmationPolicy, CorrelationId, OperationId, OperationPlan, PLAN_SCHEMA_VERSION,
    PlannedChange, PrivilegeLevel, RecoveryPolicy, StateFingerprint, VerificationPolicy,
    canonical_json, digest_json, is_sha256,
};
pub use port::{
    AccountsReader, NetworkReader, PackageStatusReader, ServicesReader, StorageReader,
    SystemInfoReader,
};
pub use registry::{ModuleDescriptor, ModuleRegistry};
pub use state::{
    AuditEvent, NativeStatus, OperationDetails, OperationRecord, OperationReport, OperationStore,
    RecoveryMaterial, RecoveryResource, STATE_SCHEMA_VERSION, StepEvent,
};
pub use storage_policy::{
    DeviceIdentity, StorageSafetySnapshot, TargetAssessment, assess_mount_target,
    binding_device_missing, binding_drift,
};
