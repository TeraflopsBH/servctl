use crate::ServctlError;
use crate::backend::BackendRegistry;
use crate::context::ReadContext;
use crate::operation::{ReadOperation, ReadOutput, RiskClass};
use crate::registry::ModuleRegistry;

pub struct ReadEngine {
    registry: ModuleRegistry,
    backends: BackendRegistry,
}

impl ReadEngine {
    pub fn new(registry: ModuleRegistry, backends: BackendRegistry) -> Self {
        Self { registry, backends }
    }

    pub fn execute(
        &self,
        operation: ReadOperation,
        context: &dyn ReadContext,
    ) -> Result<ReadOutput, ServctlError> {
        let descriptor = self.registry.get_operation(operation.id()).ok_or_else(|| {
            ServctlError::unsupported(format!("operation not registered: {}", operation.id()))
        })?;
        if !self.backends.supports_operation(operation.id()) {
            return Err(ServctlError::unsupported(format!(
                "operation has no registered backend: {}",
                operation.id()
            )));
        }
        if descriptor.risk != RiskClass::ReadOnly {
            return Err(ServctlError::internal(format!(
                "read engine received non-read operation: {}",
                operation.id()
            )));
        }
        if !descriptor.capabilities.contains(&operation.capability()) {
            return Err(ServctlError::internal(format!(
                "operation capability mismatch: {}",
                operation.id()
            )));
        }
        context.require(operation.capability())?;

        match operation {
            ReadOperation::SystemInfo => context
                .system_info()
                .read_system_info()
                .map(ReadOutput::SystemInfo),
            ReadOperation::PackagesStatus => context
                .package_status()
                .read_package_status()
                .map(ReadOutput::PackagesStatus),
            ReadOperation::PackagesRepositories => context
                .package_status()
                .read_repositories()
                .map(ReadOutput::PackagesRepositories),
            ReadOperation::SystemServices => {
                context.services().read_services().map(ReadOutput::Services)
            }
            ReadOperation::Accounts => context.accounts().read_accounts().map(ReadOutput::Accounts),
            ReadOperation::NetworkInterfaces => context
                .network()
                .read_interfaces()
                .map(ReadOutput::NetworkInterfaces),
            ReadOperation::NetworkRoutes => context
                .network()
                .read_routes()
                .map(ReadOutput::NetworkRoutes),
            ReadOperation::NetworkDns => context.network().read_dns().map(ReadOutput::NetworkDns),
            ReadOperation::NetworkFirewall => context
                .network()
                .read_firewall()
                .map(ReadOutput::NetworkFirewall),
            ReadOperation::NetworkVirtualDevices => context
                .network()
                .read_virtual_devices()
                .map(ReadOutput::NetworkVirtualDevices),
            ReadOperation::StorageBlockDevices => context
                .storage()
                .read_block_devices()
                .map(ReadOutput::StorageBlockDevices),
            ReadOperation::StorageMounts => context
                .storage()
                .read_mounts()
                .map(ReadOutput::StorageMounts),
            ReadOperation::StorageSwaps => {
                context.storage().read_swaps().map(ReadOutput::StorageSwaps)
            }
            ReadOperation::StorageQuotas => context
                .storage()
                .read_quotas()
                .map(ReadOutput::StorageQuotas),
            ReadOperation::StorageSubvolumes => context
                .storage()
                .read_subvolumes()
                .map(ReadOutput::StorageSubvolumes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendDescriptor;
    use crate::context::LocalReadContext;
    use crate::context::ReadBackends;
    use crate::operation::OperationDescriptor;
    use crate::registry::ModuleDescriptor;
    use crate::{
        AccountsDirectory, AccountsReader, Capability, NetworkReader, PackageStatus,
        PackageStatusReader, ServiceUnitStatus, ServicesReader, StorageReader, SystemInfo,
        SystemInfoReader,
    };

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
            Ok(vec![crate::NetworkInterface {
                name: "eth0".to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                mtu: 1500,
                operstate: "up".to_string(),
                addresses: vec![crate::NetworkAddress {
                    family: "inet".to_string(),
                    local: "192.0.2.10".to_string(),
                    prefix_len: 24,
                    scope: "global".to_string(),
                }],
                manager: crate::InterfaceManager::Unknown,
            }])
        }
        fn read_routes(&self) -> Result<Vec<crate::RouteEntry>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_dns(&self) -> Result<crate::DnsConfig, ServctlError> {
            Ok(crate::DnsConfig {
                nameservers: vec!["192.0.2.1".to_string()],
            })
        }
        fn read_firewall(&self) -> Result<Vec<crate::FirewallTable>, ServctlError> {
            Ok(Vec::new())
        }
        fn read_virtual_devices(&self) -> Result<Vec<crate::VirtualDevice>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl AccountsReader for FakeAccounts {
        fn read_accounts(&self) -> Result<AccountsDirectory, ServctlError> {
            Ok(AccountsDirectory {
                users: vec![crate::UserEntry {
                    name: "alice".to_string(),
                    uid: 1000,
                    gid: 1000,
                    gecos: "Alice".to_string(),
                    home: "/home/alice".to_string(),
                    shell: "/bin/bash".to_string(),
                }],
                groups: vec![crate::GroupEntry {
                    name: "alice".to_string(),
                    gid: 1000,
                    members: vec!["alice".to_string()],
                }],
            })
        }
    }

    fn context(capabilities: impl IntoIterator<Item = Capability>) -> LocalReadContext<'static> {
        let backends = ReadBackends {
            system: &FakeSystem,
            packages: &FakePackages,
            services: &FakeServices,
            accounts: &FakeAccounts,
            network: &FakeNetwork,
            storage: &FakeStorage,
        };
        LocalReadContext::new(backends, capabilities)
    }

    impl ServicesReader for FakeServices {
        fn read_services(&self) -> Result<Vec<ServiceUnitStatus>, ServctlError> {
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
                total: 1,
                installed: 1,
                not_installed: 0,
                config_files: 0,
                other: 0,
            })
        }
    }

    fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "system",
            name: "System",
            description: "System read operations",
            version: "0.1.0",
            capabilities: vec![Capability::SystemRead],
            operations: vec![OperationDescriptor {
                id: "system.info",
                operation_type: "read",
                request_schema: "system.info.request.v1",
                plan_schema: "system.info.plan.v1",
                output_schema: "system.info.output.v1",
                resources: vec!["system"],
                risk: RiskClass::ReadOnly,
                capabilities: vec![Capability::SystemRead],
            }],
        }
    }

    fn backend_descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "native-read",
            version: "0.1.0",
            description: "Native read-only test backend",
            operations: vec!["system.info", "packages.status"],
            resource_ownership: vec!["system", "packages"],
            native_prerequisites: vec!["procfs", "dpkg-query"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "bounded-read",
        }
    }

    fn engine_with_modules(registry: ModuleRegistry) -> ReadEngine {
        let mut backends = BackendRegistry::new();
        backends.register(backend_descriptor()).unwrap();
        ReadEngine::new(registry, backends)
    }

    #[test]
    fn dispatches_a_registered_read_operation() {
        let mut registry = ModuleRegistry::new();
        registry.register(descriptor()).unwrap();
        let engine = engine_with_modules(registry);
        let context = context([Capability::SystemRead]);
        let output = engine.execute(ReadOperation::SystemInfo, &context).unwrap();
        assert!(matches!(output, ReadOutput::SystemInfo(_)));
    }

    #[test]
    fn rejects_an_unregistered_operation() {
        let engine = ReadEngine::new(ModuleRegistry::new(), BackendRegistry::new());
        let context = context([Capability::SystemRead]);
        let error = engine
            .execute(ReadOperation::SystemInfo, &context)
            .unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn rejects_an_operation_without_backend_support() {
        let mut registry = ModuleRegistry::new();
        registry.register(descriptor()).unwrap();
        let engine = ReadEngine::new(registry, BackendRegistry::new());
        let context = context([Capability::SystemRead]);
        let error = engine
            .execute(ReadOperation::SystemInfo, &context)
            .unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn dispatches_accounts_read_operation() {
        let mut registry = ModuleRegistry::new();
        registry
            .register(ModuleDescriptor {
                id: "accounts",
                name: "Accounts",
                description: "Accounts read operations",
                version: "0.1.0",
                capabilities: vec![Capability::SystemRead],
                operations: vec![OperationDescriptor {
                    id: "accounts.directory",
                    operation_type: "read",
                    request_schema: "accounts.directory.request.v1",
                    plan_schema: "accounts.directory.plan.v1",
                    output_schema: "accounts.directory.output.v1",
                    resources: vec!["accounts"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                }],
            })
            .unwrap();
        let mut backends = BackendRegistry::new();
        backends
            .register(BackendDescriptor {
                id: "native-accounts-read",
                version: "0.1.0",
                description: "Native accounts read-only test backend",
                operations: vec!["accounts.directory"],
                resource_ownership: vec!["accounts"],
                native_prerequisites: vec!["passwd", "group"],
                lock_scope: "none-read-only",
                recovery: "not-applicable",
                interrupt_policy: "bounded-read",
            })
            .unwrap();
        let engine = ReadEngine::new(registry, backends);
        let context = context([Capability::SystemRead]);
        let output = engine.execute(ReadOperation::Accounts, &context).unwrap();
        match output {
            ReadOutput::Accounts(directory) => {
                assert_eq!(directory.users.len(), 1);
                assert_eq!(directory.users[0].name, "alice");
                assert_eq!(directory.groups.len(), 1);
            }
            other => panic!("unexpected output: {other:?}"),
        }
    }

    #[test]
    fn enforces_context_capabilities_before_reading() {
        let mut registry = ModuleRegistry::new();
        registry.register(descriptor()).unwrap();
        let engine = engine_with_modules(registry);
        let context = context([]);
        let error = engine
            .execute(ReadOperation::SystemInfo, &context)
            .unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::AuthorizationDenied);
    }
}
