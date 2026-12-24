pub mod backend;
pub mod capability;
pub mod context;
pub mod engine;
pub mod error;
pub mod model;
pub mod operation;
pub mod port;
pub mod registry;

pub use backend::{BackendDescriptor, BackendRegistry};
pub use capability::Capability;
pub use context::{ExecutionContext, LocalReadContext, ReadContext};
pub use engine::ReadEngine;
pub use error::{ApiError, Envelope, ErrorCode, ServctlError, redact_sensitive_values};
pub use model::{DoctorCheck, DoctorReport, DoctorStatus, PackageStatus, SystemInfo};
pub use operation::{OperationDescriptor, ReadOperation, ReadOutput, RiskClass};
pub use port::{PackageStatusReader, SystemInfoReader};
pub use registry::{ModuleDescriptor, ModuleRegistry};
