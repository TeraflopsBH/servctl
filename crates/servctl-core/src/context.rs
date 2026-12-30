use std::collections::BTreeSet;

use crate::{
    AccountsReader, Capability, Config, NetworkReader, PackageStatusReader, ServctlError,
    ServicesReader, StorageReader, SystemInfoReader,
};

pub trait ReadContext {
    fn config(&self) -> &Config;
    fn system_info(&self) -> &dyn SystemInfoReader;
    fn package_status(&self) -> &dyn PackageStatusReader;
    fn services(&self) -> &dyn ServicesReader;
    fn accounts(&self) -> &dyn AccountsReader;
    fn network(&self) -> &dyn NetworkReader;
    fn storage(&self) -> &dyn StorageReader;
    fn require(&self, capability: Capability) -> Result<(), ServctlError>;
}

/// Reader bundle supplied by the caller. New read-only domains are added here
/// so `LocalReadContext::new` keeps one stable constructor shape.
pub struct ReadBackends<'a> {
    pub system: &'a dyn SystemInfoReader,
    pub packages: &'a dyn PackageStatusReader,
    pub services: &'a dyn ServicesReader,
    pub accounts: &'a dyn AccountsReader,
    pub network: &'a dyn NetworkReader,
    pub storage: &'a dyn StorageReader,
}

pub struct LocalReadContext<'a> {
    backends: ReadBackends<'a>,
    capabilities: BTreeSet<Capability>,
    config: Config,
}

impl<'a> LocalReadContext<'a> {
    pub fn new(
        backends: ReadBackends<'a>,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Self {
        Self {
            backends,
            capabilities: capabilities.into_iter().collect(),
            config: Config::default(),
        }
    }

    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }
}

impl ReadContext for LocalReadContext<'_> {
    fn config(&self) -> &Config {
        &self.config
    }

    fn system_info(&self) -> &dyn SystemInfoReader {
        self.backends.system
    }

    fn package_status(&self) -> &dyn PackageStatusReader {
        self.backends.packages
    }

    fn services(&self) -> &dyn ServicesReader {
        self.backends.services
    }

    fn accounts(&self) -> &dyn AccountsReader {
        self.backends.accounts
    }

    fn network(&self) -> &dyn NetworkReader {
        self.backends.network
    }

    fn storage(&self) -> &dyn StorageReader {
        self.backends.storage
    }

    fn require(&self, capability: Capability) -> Result<(), ServctlError> {
        if self.capabilities.contains(&capability) {
            Ok(())
        } else {
            Err(ServctlError::new(
                crate::ErrorCode::AuthorizationDenied,
                format!("capability required: {}", capability.as_str()),
            ))
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionContext {
    principal: crate::Principal,
    plan_digest: String,
    capabilities: BTreeSet<Capability>,
}

impl ExecutionContext {
    /// Construct an execution context. The engine creates this for every
    /// apply/recovery; it is public so backend implementors can build test
    /// fixtures. It carries identity data only and grants nothing by itself:
    /// the engine still authorizes every operation before use.
    pub fn new(
        principal: crate::Principal,
        plan_digest: String,
        capabilities: BTreeSet<Capability>,
    ) -> Self {
        Self {
            principal,
            plan_digest,
            capabilities,
        }
    }

    pub fn require(&self, capability: Capability) -> Result<(), ServctlError> {
        if self.capabilities.contains(&capability) {
            Ok(())
        } else {
            Err(ServctlError::new(
                crate::ErrorCode::AuthorizationDenied,
                format!("capability required: {}", capability.as_str()),
            ))
        }
    }

    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    pub fn principal(&self) -> &crate::Principal {
        &self.principal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountsDirectory, PackageStatus, SystemInfo};

    struct FakeSystem;
    struct FakePackages;
    struct FakeServices;
    struct FakeAccounts;
    struct FakeNetwork;
    struct FakeStorage;

    impl StorageReader for FakeStorage {
        fn read_block_devices(&self) -> Result<Vec<crate::BlockDevice>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_mounts(&self) -> Result<Vec<crate::MountEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_swaps(&self) -> Result<Vec<crate::SwapEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_quotas(&self) -> Result<Vec<crate::QuotaEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_subvolumes(&self) -> Result<Vec<crate::SubvolumeEntry>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl NetworkReader for FakeNetwork {
        fn read_interfaces(&self) -> Result<Vec<crate::NetworkInterface>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_routes(&self) -> Result<Vec<crate::RouteEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_dns(&self) -> Result<crate::DnsConfig, ServctlError> {
            Ok(crate::DnsConfig {
                nameservers: Vec::new(),
            })
        }
        fn read_firewall(&self) -> Result<Vec<crate::FirewallTable>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_virtual_devices(&self) -> Result<Vec<crate::VirtualDevice>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl SystemInfoReader for FakeSystem {
        fn read_system_info(&self) -> Result<SystemInfo, ServctlError> {
            Ok(SystemInfo {
                hostname: "test".to_string(),
                os: "Debian".to_string(),
                os_id: "debian".to_string(),
                os_version: "13".to_string(),
                kernel: "6.12".to_string(),
                architecture: "amd64".to_string(),
            })
        }
    }

    impl PackageStatusReader for FakePackages {
        fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
            Ok(PackageStatus {
                total: 0,
                installed: 0,
                not_installed: 0,
                config_files: 0,
                other: 0,
            })
        }
    }

    impl ServicesReader for FakeServices {
        fn read_services(&self) -> Result<Vec<crate::ServiceUnitStatus>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl AccountsReader for FakeAccounts {
        fn read_accounts(&self) -> Result<AccountsDirectory, ServctlError> {
            Ok(AccountsDirectory {
                users: Vec::new(),
                groups: Vec::new(),
            })
        }
    }

    fn backends<'a>(
        system: &'a FakeSystem,
        packages: &'a FakePackages,
        services: &'a FakeServices,
        accounts: &'a FakeAccounts,
        network: &'a FakeNetwork,
        storage: &'a FakeStorage,
    ) -> ReadBackends<'a> {
        ReadBackends {
            system,
            packages,
            services,
            accounts,
            network,
            storage,
        }
    }

    #[test]
    fn read_context_enforces_capabilities() {
        let (system, packages, services, accounts, network, storage) = (
            FakeSystem,
            FakePackages,
            FakeServices,
            FakeAccounts,
            FakeNetwork,
            FakeStorage,
        );
        let context = LocalReadContext::new(
            backends(&system, &packages, &services, &accounts, &network, &storage),
            [Capability::SystemRead],
        );
        assert!(context.require(Capability::SystemRead).is_ok());
        let error = context.require(Capability::PackagesRead).unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::AuthorizationDenied);
    }

    #[test]
    fn read_context_carries_validated_configuration() {
        let (system, packages, services, accounts, network, storage) = (
            FakeSystem,
            FakePackages,
            FakeServices,
            FakeAccounts,
            FakeNetwork,
            FakeStorage,
        );
        let config =
            crate::Config::parse("schema_version = 1\n[core]\nlog_level = \"debug\"\n").unwrap();
        let context = LocalReadContext::new(
            backends(&system, &packages, &services, &accounts, &network, &storage),
            [Capability::SystemRead],
        )
        .with_config(config);
        assert_eq!(context.config().core.log_level, crate::LogLevel::Debug);
    }
}
