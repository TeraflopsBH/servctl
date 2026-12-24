use std::collections::{BTreeMap, BTreeSet};

use crate::ServctlError;
use crate::operation::OperationDescriptor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub version: &'static str,
    pub capabilities: Vec<crate::Capability>,
    pub operations: Vec<OperationDescriptor>,
}

#[derive(Debug, Default)]
pub struct ModuleRegistry {
    modules: BTreeMap<&'static str, ModuleDescriptor>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, descriptor: ModuleDescriptor) -> Result<(), ServctlError> {
        if self.modules.contains_key(descriptor.id) {
            return Err(ServctlError::invalid_input(format!(
                "duplicate module id: {}",
                descriptor.id
            )));
        }

        let mut operation_ids = BTreeSet::new();
        for operation in &descriptor.operations {
            if !operation_ids.insert(operation.id) {
                return Err(ServctlError::invalid_input(format!(
                    "duplicate operation id in module {}: {}",
                    descriptor.id, operation.id
                )));
            }
            if self.modules.values().any(|module| {
                module
                    .operations
                    .iter()
                    .any(|existing| existing.id == operation.id)
            }) {
                return Err(ServctlError::invalid_input(format!(
                    "duplicate operation id: {}",
                    operation.id
                )));
            }
        }

        self.modules.insert(descriptor.id, descriptor);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&ModuleDescriptor> {
        self.modules.get(id)
    }

    pub fn get_operation(&self, id: &str) -> Option<&OperationDescriptor> {
        self.modules.values().find_map(|module| {
            module
                .operations
                .iter()
                .find(|operation| operation.id == id)
        })
    }

    pub fn len(&self) -> usize {
        self.modules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Capability;
    use crate::operation::RiskClass;

    fn descriptor(id: &'static str, operation_id: &'static str) -> ModuleDescriptor {
        ModuleDescriptor {
            id,
            name: "Test",
            description: "Test module",
            version: "0.1.0",
            capabilities: vec![Capability::SystemRead],
            operations: vec![OperationDescriptor {
                id: operation_id,
                operation_type: "read",
                request_schema: "test.request.v1",
                plan_schema: "test.plan.v1",
                output_schema: "test.output.v1",
                resources: vec!["test"],
                risk: RiskClass::ReadOnly,
                capabilities: vec![Capability::SystemRead],
            }],
        }
    }

    #[test]
    fn registry_rejects_duplicate_module_ids() {
        let mut registry = ModuleRegistry::new();
        registry
            .register(descriptor("system", "system.info"))
            .unwrap();
        assert!(
            registry
                .register(descriptor("system", "system.other"))
                .is_err()
        );
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registry_rejects_duplicate_operation_ids() {
        let mut registry = ModuleRegistry::new();
        registry
            .register(descriptor("system", "system.info"))
            .unwrap();
        assert!(
            registry
                .register(descriptor("other", "system.info"))
                .is_err()
        );
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn finds_registered_operations() {
        let mut registry = ModuleRegistry::new();
        registry
            .register(descriptor("system", "system.info"))
            .unwrap();
        assert!(registry.get_operation("system.info").is_some());
        assert!(registry.get_operation("missing").is_none());
    }
}
