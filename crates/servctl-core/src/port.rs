use crate::{PackageStatus, ServctlError, SystemInfo};

pub trait SystemInfoReader {
    fn read_system_info(&self) -> Result<SystemInfo, ServctlError>;
}

pub trait PackageStatusReader {
    fn read_package_status(&self) -> Result<PackageStatus, ServctlError>;
}
