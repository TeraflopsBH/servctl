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
            ReadOperation::SystemServices => {
                context.services().read_services().map(ReadOutput::Services)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendDescriptor;
    use crate::context::LocalReadContext;
    use crate::operation::OperationDescriptor;
    use crate::registry::ModuleDescriptor;
    use crate::{
        Capability, PackageStatus, PackageStatusReader, ServiceUnitStatus, ServicesReader,
        SystemInfo, SystemInfoReader,
    };

    struct FakeSystem;
    struct FakePackages;
    struct FakeServices;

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
        let context = LocalReadContext::new(
            &FakeSystem,
            &FakePackages,
            &FakeServices,
            [Capability::SystemRead],
        );
        let output = engine.execute(ReadOperation::SystemInfo, &context).unwrap();
        assert!(matches!(output, ReadOutput::SystemInfo(_)));
    }

    #[test]
    fn rejects_an_unregistered_operation() {
        let engine = ReadEngine::new(ModuleRegistry::new(), BackendRegistry::new());
        let context = LocalReadContext::new(
            &FakeSystem,
            &FakePackages,
            &FakeServices,
            [Capability::SystemRead],
        );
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
        let context = LocalReadContext::new(
            &FakeSystem,
            &FakePackages,
            &FakeServices,
            [Capability::SystemRead],
        );
        let error = engine
            .execute(ReadOperation::SystemInfo, &context)
            .unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn enforces_context_capabilities_before_reading() {
        let mut registry = ModuleRegistry::new();
        registry.register(descriptor()).unwrap();
        let engine = engine_with_modules(registry);
        let context = LocalReadContext::new(&FakeSystem, &FakePackages, &FakeServices, []);
        let error = engine
            .execute(ReadOperation::SystemInfo, &context)
            .unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::AuthorizationDenied);
    }
}
