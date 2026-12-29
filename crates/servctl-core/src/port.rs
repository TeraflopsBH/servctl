use crate::{AccountsDirectory, PackageStatus, ServctlError, ServiceUnitStatus, SystemInfo};

pub trait SystemInfoReader {
    fn read_system_info(&self) -> Result<SystemInfo, ServctlError>;
}

pub trait PackageStatusReader {
    fn read_package_status(&self) -> Result<PackageStatus, ServctlError>;
}

/// Read-only systemd service unit inspection.
pub trait ServicesReader {
    fn read_services(&self) -> Result<Vec<ServiceUnitStatus>, ServctlError>;
}

/// Read-only local account directory inspection (passwd and group files).
pub trait AccountsReader {
    fn read_accounts(&self) -> Result<AccountsDirectory, ServctlError>;
}

/// Read-only network discovery: interfaces, routes, and resolver configuration.
pub trait NetworkReader {
    fn read_interfaces(&self) -> Result<Vec<crate::NetworkInterface>, ServctlError>;
    fn read_routes(&self) -> Result<Vec<crate::RouteEntry>, ServctlError>;
    fn read_dns(&self) -> Result<crate::DnsConfig, ServctlError>;
}
