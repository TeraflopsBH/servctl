use servctl_core::{Capability, ModuleDescriptor, OperationDescriptor, RiskClass};

pub struct SystemModule;

impl SystemModule {
    pub fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "system",
            name: "System",
            description: "OS and hostname inspection",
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
}

pub struct PackagesModule;

impl PackagesModule {
    pub fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "packages",
            name: "Packages",
            description: "Read-only APT and dpkg status inspection",
            version: "0.1.0",
            capabilities: vec![Capability::PackagesRead],
            operations: vec![OperationDescriptor {
                id: "packages.status",
                operation_type: "read",
                request_schema: "packages.status.request.v1",
                plan_schema: "packages.status.plan.v1",
                output_schema: "packages.status.output.v1",
                resources: vec!["packages"],
                risk: RiskClass::ReadOnly,
                capabilities: vec![Capability::PackagesRead],
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_expose_stable_read_operations() {
        let system = SystemModule::descriptor();
        let packages = PackagesModule::descriptor();
        assert_eq!(system.id, "system");
        assert_eq!(system.operations[0].id, "system.info");
        assert_eq!(system.operations[0].risk, RiskClass::ReadOnly);
        assert_eq!(packages.id, "packages");
        assert_eq!(packages.operations[0].id, "packages.status");
        assert_eq!(packages.operations[0].risk, RiskClass::ReadOnly);
    }

    #[test]
    fn descriptors_include_capability_metadata() {
        let system = SystemModule::descriptor();
        assert_eq!(system.capabilities, vec![Capability::SystemRead]);
        assert_eq!(
            system.operations[0].capabilities,
            vec![Capability::SystemRead]
        );
    }
}
