use crate::{PackageStatus, ServctlError, ServiceUnitStatus, SystemInfo};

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
