use crate::{AccountsDirectory, PackageStatus, ServctlError, ServiceUnitStatus, SystemInfo};

pub trait SystemInfoReader {
    fn read_system_info(&self) -> Result<SystemInfo, ServctlError>;
}

pub trait PackageStatusReader {
    fn read_package_status(&self) -> Result<PackageStatus, ServctlError>;

    /// Read-only APT repository source inspection (M3-04 increment 3).
    /// The default refuses; backends that can parse native APT source
    /// files override it.
    fn read_repositories(&self) -> Result<Vec<crate::RepositoryEntry>, ServctlError> {
        Err(ServctlError::unsupported(
            "repository source inspection is not available on this backend",
        ))
    }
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
    /// Nftables firewall ruleset (M4-N6 increment 1, read-only).
    fn read_firewall(&self) -> Result<Vec<crate::FirewallTable>, ServctlError>;
    /// Network virtual devices: bridges, VLANs, bonds (M4-N6 increment 1, read-only).
    fn read_virtual_devices(&self) -> Result<Vec<crate::VirtualDevice>, ServctlError>;
}

/// Read-only storage discovery: block devices, mounts, and swap areas.
pub trait StorageReader {
    fn read_block_devices(&self) -> Result<Vec<crate::BlockDevice>, ServctlError>;
    fn read_mounts(&self) -> Result<Vec<crate::MountEntry>, ServctlError>;
    fn read_swaps(&self) -> Result<Vec<crate::SwapEntry>, ServctlError>;
    /// Quota records for all filesystems with quotas enabled, from the
    /// native quota tools (M4-S5 increment 2, read-only).
    fn read_quotas(&self) -> Result<Vec<crate::QuotaEntry>, ServctlError>;
    /// Subvolumes and snapshots on Btrfs and ZFS mounts, from the native
    /// storage tools (M4-S5 increment 4a, read-only).
    fn read_subvolumes(&self) -> Result<Vec<crate::SubvolumeEntry>, ServctlError>;
}
