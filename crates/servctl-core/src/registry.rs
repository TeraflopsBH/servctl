use std::collections::BTreeMap;

use crate::ServctlError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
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
        self.modules.insert(descriptor.id, descriptor);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&ModuleDescriptor> {
        self.modules.get(id)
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

    const SYSTEM: ModuleDescriptor = ModuleDescriptor {
        id: "system",
        name: "System",
        version: "0.1.0",
    };

    #[test]
    fn registry_rejects_duplicate_ids() {
        let mut registry = ModuleRegistry::new();
        registry.register(SYSTEM.clone()).unwrap();
        assert!(registry.register(SYSTEM).is_err());
        assert_eq!(registry.len(), 1);
    }
}
