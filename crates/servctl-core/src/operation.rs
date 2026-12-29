use serde::{Deserialize, Serialize};

use crate::capability::Capability;
use crate::{AccountsDirectory, PackageStatus, ServiceUnitStatus, SystemInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    ReadOnly,
    Reversible,
    Recoverable,
    Irreversible,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationDescriptor {
    pub id: &'static str,
    pub operation_type: &'static str,
    pub request_schema: &'static str,
    pub plan_schema: &'static str,
    pub output_schema: &'static str,
    pub resources: Vec<&'static str>,
    pub risk: RiskClass,
    pub capabilities: Vec<Capability>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOperation {
    SystemInfo,
    PackagesStatus,
    SystemServices,
    Accounts,
}

impl ReadOperation {
    pub const fn id(self) -> &'static str {
        match self {
            Self::SystemInfo => "system.info",
            Self::PackagesStatus => "packages.status",
            Self::SystemServices => "system.services",
            Self::Accounts => "accounts.directory",
        }
    }

    pub const fn capability(self) -> Capability {
        match self {
            Self::SystemInfo => Capability::SystemRead,
            Self::PackagesStatus => Capability::PackagesRead,
            Self::SystemServices => Capability::SystemRead,
            Self::Accounts => Capability::SystemRead,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ReadOutput {
    SystemInfo(SystemInfo),
    PackagesStatus(PackageStatus),
    Services(Vec<ServiceUnitStatus>),
    Accounts(AccountsDirectory),
}
