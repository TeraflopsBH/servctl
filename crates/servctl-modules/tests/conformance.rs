//! Reusable module conformance suite (M3-07).
//!
//! Every built-in module and backend descriptor must satisfy these invariants.
//! New modules and backends only need their descriptors added to the lists
//! below; the tests then enforce the schema, capability, risk, and locking
//! contracts across all of them.

use std::collections::BTreeSet;

use servctl_backends::{
    AccountsBackend, AccountsMutationBackend, HostnameBackend, NetworkBackend,
    NetworkMutationBackend, PackageStatusBackend, PackagesMutationBackend, StorageBackend,
    StorageSubvolumeBackend, SystemInfoBackend, SystemdBackend, SystemdMutationBackend,
};
use servctl_core::{
    BackendDescriptor, Capability, ModuleDescriptor, ModuleRegistry, ReadOperation, RiskClass,
};
use servctl_modules::{
    AccountsModule, HostnameModule, NetworkModule, PackagesModule, ServicesModule, StorageModule,
    SystemModule,
};

fn module_descriptors() -> Vec<ModuleDescriptor> {
    vec![
        SystemModule::descriptor(),
        HostnameModule::descriptor(),
        PackagesModule::descriptor(),
        ServicesModule::descriptor(),
        AccountsModule::descriptor(),
        NetworkModule::descriptor(),
        StorageModule::descriptor(),
    ]
}

fn backend_descriptors() -> Vec<BackendDescriptor> {
    vec![
        SystemInfoBackend::descriptor(),
        HostnameBackend::descriptor(),
        PackageStatusBackend::descriptor(),
        PackagesMutationBackend::descriptor(),
        SystemdBackend::descriptor(),
        SystemdMutationBackend::descriptor(),
        AccountsBackend::descriptor(),
        AccountsMutationBackend::descriptor(),
        NetworkBackend::descriptor(),
        NetworkMutationBackend::descriptor(),
        StorageBackend::descriptor(),
        StorageSubvolumeBackend::descriptor(),
    ]
}

fn all_operations() -> Vec<(String, String, RiskClass, Vec<Capability>)> {
    module_descriptors()
        .into_iter()
        .flat_map(|module| {
            module
                .operations
                .into_iter()
                .map(|operation| {
                    (
                        operation.id.to_string(),
                        operation.operation_type.to_string(),
                        operation.risk,
                        operation.capabilities,
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn module_metadata_is_well_formed() {
    for module in module_descriptors() {
        assert!(!module.id.is_empty(), "module id must not be empty");
        assert!(!module.name.is_empty());
        assert!(!module.version.is_empty());
        assert!(
            !module.operations.is_empty(),
            "module {} has no operations",
            module.id
        );
        assert!(!module.capabilities.is_empty());
    }
}

#[test]
fn operation_ids_and_schemas_are_unique_and_stable() {
    let mut ids = BTreeSet::new();
    for module in module_descriptors() {
        for operation in &module.operations {
            assert!(
                ids.insert(operation.id),
                "duplicate operation id: {}",
                operation.id
            );
            assert_eq!(
                operation.request_schema,
                format!("{}.request.v1", operation.id),
                "operation {}",
                operation.id
            );
            assert_eq!(operation.plan_schema, format!("{}.plan.v1", operation.id));
            assert_eq!(
                operation.output_schema,
                format!("{}.output.v1", operation.id)
            );
            assert!(
                !operation.resources.is_empty(),
                "operation {} has no resources",
                operation.id
            );
            assert!(
                !operation.capabilities.is_empty(),
                "operation {} has no capabilities",
                operation.id
            );
            for capability in &operation.capabilities {
                assert!(
                    module.capabilities.contains(capability),
                    "operation {} capability {:?} is not declared by module {}",
                    operation.id,
                    capability,
                    module.id
                );
            }
            match operation.risk {
                RiskClass::ReadOnly => assert_eq!(
                    operation.operation_type, "read",
                    "read-only operation {} must have operation_type read",
                    operation.id
                ),
                _ => assert_eq!(
                    operation.operation_type, "mutation",
                    "mutating operation {} must have operation_type mutation",
                    operation.id
                ),
            }
        }
    }
}

#[test]
fn every_read_operation_is_registered_with_matching_capability() {
    let mut registry = ModuleRegistry::new();
    for descriptor in module_descriptors() {
        registry.register(descriptor).unwrap();
    }
    // Exhaustive on purpose: adding a ReadOperation variant requires adding it
    // here so the compiler forces a conformance review.
    let read_operations = [
        ReadOperation::SystemInfo,
        ReadOperation::PackagesStatus,
        ReadOperation::PackagesRepositories,
        ReadOperation::SystemServices,
        ReadOperation::Accounts,
        ReadOperation::NetworkInterfaces,
        ReadOperation::NetworkRoutes,
        ReadOperation::NetworkDns,
        ReadOperation::StorageBlockDevices,
        ReadOperation::StorageMounts,
        ReadOperation::StorageSwaps,
    ];
    for operation in read_operations {
        let descriptor = registry
            .get_operation(operation.id())
            .unwrap_or_else(|| panic!("read operation not registered: {}", operation.id()));
        assert_eq!(descriptor.operation_type, "read");
        assert_eq!(descriptor.risk, RiskClass::ReadOnly);
        assert!(
            descriptor.capabilities.contains(&operation.capability()),
            "operation {} capability mismatch",
            operation.id()
        );
    }
}

#[test]
fn backend_descriptors_reference_registered_operations_with_safe_locking() {
    let operations = all_operations();
    for backend in backend_descriptors() {
        assert!(!backend.id.is_empty());
        assert!(!backend.version.is_empty());
        assert!(!backend.operations.is_empty());
        assert!(!backend.resource_ownership.is_empty());
        assert!(!backend.lock_scope.is_empty());
        assert!(!backend.recovery.is_empty());
        assert!(!backend.interrupt_policy.is_empty());
        let mut all_read = true;
        for operation in &backend.operations {
            let matching: Vec<_> = operations
                .iter()
                .filter(|(id, _, _, _)| id.as_str() == *operation)
                .collect();
            assert_eq!(
                matching.len(),
                1,
                "backend {} must reference exactly one registered operation, got {}",
                backend.id,
                operation
            );
            if matching[0].2 != RiskClass::ReadOnly {
                all_read = false;
            }
        }
        if all_read {
            assert!(
                backend.lock_scope.contains("read-only"),
                "read-only backend {} must not take the mutation lock: {}",
                backend.id,
                backend.lock_scope
            );
            assert_eq!(backend.recovery, "not-applicable");
        } else {
            assert_eq!(
                backend.lock_scope, "host-wide-servctl-mutation",
                "mutation backend {} must use the host-wide mutation lock",
                backend.id
            );
        }
    }
}

#[test]
fn capability_names_are_stable_and_unique() {
    // Exhaustive on purpose: a new Capability variant requires a review of its
    // stable wire name here.
    let capabilities = [
        Capability::SystemRead,
        Capability::PackagesRead,
        Capability::PackagesSet,
        Capability::SystemHostnameSet,
        Capability::SystemAccountsSet,
        Capability::SystemServicesSet,
        Capability::NetworkSet,
    ];
    let mut names = BTreeSet::new();
    for capability in capabilities {
        assert!(
            names.insert(capability.as_str()),
            "duplicate capability wire name: {}",
            capability.as_str()
        );
    }
    assert_eq!(names.len(), capabilities.len());
}
