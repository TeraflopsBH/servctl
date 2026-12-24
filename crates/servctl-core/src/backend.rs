use std::collections::BTreeMap;

use crate::ServctlError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDescriptor {
    pub id: &'static str,
    pub version: &'static str,
    pub description: &'static str,
    pub operations: Vec<&'static str>,
    pub resource_ownership: Vec<&'static str>,
    pub native_prerequisites: Vec<&'static str>,
    pub lock_scope: &'static str,
    pub recovery: &'static str,
    pub interrupt_policy: &'static str,
}

#[derive(Debug, Default)]
pub struct BackendRegistry {
    backends: BTreeMap<&'static str, BackendDescriptor>,
}

impl BackendRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, descriptor: BackendDescriptor) -> Result<(), ServctlError> {
        if self.backends.contains_key(descriptor.id) {
            return Err(ServctlError::invalid_input(format!(
                "duplicate backend id: {}",
                descriptor.id
            )));
        }
        self.backends.insert(descriptor.id, descriptor);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&BackendDescriptor> {
        self.backends.get(id)
    }

    pub fn supports_operation(&self, operation_id: &str) -> bool {
        self.backends
            .values()
            .any(|backend| backend.operations.contains(&operation_id))
    }

    pub fn len(&self) -> usize {
        self.backends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(id: &'static str) -> BackendDescriptor {
        BackendDescriptor {
            id,
            version: "0.1.0",
            description: "Test backend",
            operations: vec!["system.info"],
            resource_ownership: vec!["system"],
            native_prerequisites: vec!["procfs"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "read-only",
        }
    }

    #[test]
    fn rejects_duplicate_backend_ids() {
        let mut registry = BackendRegistry::new();
        registry.register(descriptor("system")).unwrap();
        assert!(registry.register(descriptor("system")).is_err());
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn reports_operation_support() {
        let mut registry = BackendRegistry::new();
        registry.register(descriptor("system")).unwrap();
        assert!(registry.supports_operation("system.info"));
        assert!(!registry.supports_operation("packages.status"));
    }
}
