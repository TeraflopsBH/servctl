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

pub struct HostnameModule;

impl HostnameModule {
    pub fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "hostname",
            name: "Hostname",
            description: "Static and kernel hostname mutation with durable recovery",
            version: "0.1.0",
            capabilities: vec![Capability::SystemHostnameSet],
            operations: vec![OperationDescriptor {
                id: "system.hostname.set",
                operation_type: "mutation",
                request_schema: "system.hostname.set.request.v1",
                plan_schema: "system.hostname.set.plan.v1",
                output_schema: "system.hostname.set.output.v1",
                resources: vec!["etc/hostname", "proc/sys/kernel/hostname", "etc/hosts"],
                risk: RiskClass::Reversible,
                capabilities: vec![Capability::SystemHostnameSet],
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
            description: "APT and dpkg status inspection with gated package mutations",
            version: "0.1.0",
            capabilities: vec![Capability::PackagesRead, Capability::PackagesSet],
            operations: vec![
                OperationDescriptor {
                    id: "packages.status",
                    operation_type: "read",
                    request_schema: "packages.status.request.v1",
                    plan_schema: "packages.status.plan.v1",
                    output_schema: "packages.status.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::PackagesRead],
                },
                // M3-04 increment 3: read-only APT repository source
                // inspection (one-line .list and deb822 .sources files).
                OperationDescriptor {
                    id: "packages.repositories",
                    operation_type: "read",
                    request_schema: "packages.repositories.request.v1",
                    plan_schema: "packages.repositories.plan.v1",
                    output_schema: "packages.repositories.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::PackagesRead],
                },
                // M3-04 increment 1 (ADR-0013 no-automatic-rollback policy).
                OperationDescriptor {
                    id: "packages.refresh",
                    operation_type: "mutation",
                    request_schema: "packages.refresh.request.v1",
                    plan_schema: "packages.refresh.plan.v1",
                    output_schema: "packages.refresh.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::Reversible,
                    capabilities: vec![Capability::PackagesSet],
                },
                // M3-04 increment 2: destructive package mutations with
                // explicit confirmation and native-repair-only recovery.
                OperationDescriptor {
                    id: "packages.install",
                    operation_type: "mutation",
                    request_schema: "packages.install.request.v1",
                    plan_schema: "packages.install.plan.v1",
                    output_schema: "packages.install.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::Irreversible,
                    capabilities: vec![Capability::PackagesSet],
                },
                OperationDescriptor {
                    id: "packages.upgrade",
                    operation_type: "mutation",
                    request_schema: "packages.upgrade.request.v1",
                    plan_schema: "packages.upgrade.plan.v1",
                    output_schema: "packages.upgrade.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::Irreversible,
                    capabilities: vec![Capability::PackagesSet],
                },
                // M3-04 increment 3: repository configuration with
                // marker-owned files and exact file recovery (ADR note
                // refining ADR-0013 for repository configuration).
                OperationDescriptor {
                    id: "packages.repository.add",
                    operation_type: "mutation",
                    request_schema: "packages.repository.add.request.v1",
                    plan_schema: "packages.repository.add.plan.v1",
                    output_schema: "packages.repository.add.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::PackagesSet],
                },
                OperationDescriptor {
                    id: "packages.repository.remove",
                    operation_type: "mutation",
                    request_schema: "packages.repository.remove.request.v1",
                    plan_schema: "packages.repository.remove.plan.v1",
                    output_schema: "packages.repository.remove.output.v1",
                    resources: vec!["packages"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::PackagesSet],
                },
            ],
        }
    }
}

pub struct ServicesModule;

impl ServicesModule {
    pub fn descriptor() -> ModuleDescriptor {
        fn mutation(
            id: &'static str,
            request_schema: &'static str,
            plan_schema: &'static str,
            output_schema: &'static str,
        ) -> OperationDescriptor {
            OperationDescriptor {
                id,
                operation_type: "mutation",
                request_schema,
                plan_schema,
                output_schema,
                resources: vec!["systemd"],
                risk: RiskClass::Recoverable,
                capabilities: vec![Capability::SystemServicesSet],
            }
        }
        ModuleDescriptor {
            id: "services",
            name: "Services",
            description: "systemd service unit inspection and recover-by-inverse mutations",
            version: "0.1.0",
            capabilities: vec![Capability::SystemRead, Capability::SystemServicesSet],
            operations: vec![
                OperationDescriptor {
                    id: "system.services",
                    operation_type: "read",
                    request_schema: "system.services.request.v1",
                    plan_schema: "system.services.plan.v1",
                    output_schema: "system.services.output.v1",
                    resources: vec!["systemd"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                // M3-03 service mutations (ADR-0013 recover-by-inverse).
                mutation(
                    "system.services.start",
                    "system.services.start.request.v1",
                    "system.services.start.plan.v1",
                    "system.services.start.output.v1",
                ),
                mutation(
                    "system.services.stop",
                    "system.services.stop.request.v1",
                    "system.services.stop.plan.v1",
                    "system.services.stop.output.v1",
                ),
                mutation(
                    "system.services.restart",
                    "system.services.restart.request.v1",
                    "system.services.restart.plan.v1",
                    "system.services.restart.output.v1",
                ),
                mutation(
                    "system.services.enable",
                    "system.services.enable.request.v1",
                    "system.services.enable.plan.v1",
                    "system.services.enable.output.v1",
                ),
                mutation(
                    "system.services.disable",
                    "system.services.disable.request.v1",
                    "system.services.disable.plan.v1",
                    "system.services.disable.output.v1",
                ),
            ],
        }
    }
}

pub struct AccountsModule;

impl AccountsModule {
    pub fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "accounts",
            name: "Accounts",
            description: "Read-only passwd and group account directory inspection",
            version: "0.1.0",
            capabilities: vec![Capability::SystemRead, Capability::SystemAccountsSet],
            operations: vec![
                OperationDescriptor {
                    id: "accounts.directory",
                    operation_type: "read",
                    request_schema: "accounts.directory.request.v1",
                    plan_schema: "accounts.directory.plan.v1",
                    output_schema: "accounts.directory.output.v1",
                    resources: vec!["accounts"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "accounts.user.create",
                    operation_type: "mutation",
                    request_schema: "accounts.user.create.request.v1",
                    plan_schema: "accounts.user.create.plan.v1",
                    output_schema: "accounts.user.create.output.v1",
                    resources: vec!["etc/passwd", "etc/group"],
                    risk: RiskClass::Reversible,
                    capabilities: vec![Capability::SystemAccountsSet],
                },
                OperationDescriptor {
                    id: "accounts.user.modify",
                    operation_type: "mutation",
                    request_schema: "accounts.user.modify.request.v1",
                    plan_schema: "accounts.user.modify.plan.v1",
                    output_schema: "accounts.user.modify.output.v1",
                    resources: vec!["etc/passwd", "etc/group"],
                    risk: RiskClass::Reversible,
                    capabilities: vec![Capability::SystemAccountsSet],
                },
                OperationDescriptor {
                    id: "accounts.group.create",
                    operation_type: "mutation",
                    request_schema: "accounts.group.create.request.v1",
                    plan_schema: "accounts.group.create.plan.v1",
                    output_schema: "accounts.group.create.output.v1",
                    resources: vec!["etc/passwd", "etc/group"],
                    risk: RiskClass::Reversible,
                    capabilities: vec![Capability::SystemAccountsSet],
                },
                OperationDescriptor {
                    id: "accounts.user.delete",
                    operation_type: "mutation",
                    request_schema: "accounts.user.delete.request.v1",
                    plan_schema: "accounts.user.delete.plan.v1",
                    output_schema: "accounts.user.delete.output.v1",
                    resources: vec!["etc/passwd", "etc/group"],
                    risk: RiskClass::Irreversible,
                    capabilities: vec![Capability::SystemAccountsSet],
                },
                OperationDescriptor {
                    id: "accounts.group.delete",
                    operation_type: "mutation",
                    request_schema: "accounts.group.delete.request.v1",
                    plan_schema: "accounts.group.delete.plan.v1",
                    output_schema: "accounts.group.delete.output.v1",
                    resources: vec!["etc/passwd", "etc/group"],
                    risk: RiskClass::Irreversible,
                    capabilities: vec![Capability::SystemAccountsSet],
                },
            ],
        }
    }
}

pub struct NetworkModule;

impl NetworkModule {
    pub fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "network",
            name: "Network",
            description: "Network inspection and recovery-gated persistent networkd operations",
            version: "0.1.0",
            capabilities: vec![Capability::SystemRead, Capability::NetworkSet],
            operations: vec![
                OperationDescriptor {
                    id: "network.interfaces",
                    operation_type: "read",
                    request_schema: "network.interfaces.request.v1",
                    plan_schema: "network.interfaces.plan.v1",
                    output_schema: "network.interfaces.output.v1",
                    resources: vec!["network"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "network.routes",
                    operation_type: "read",
                    request_schema: "network.routes.request.v1",
                    plan_schema: "network.routes.plan.v1",
                    output_schema: "network.routes.output.v1",
                    resources: vec!["network"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "network.dns",
                    operation_type: "read",
                    request_schema: "network.dns.request.v1",
                    plan_schema: "network.dns.plan.v1",
                    output_schema: "network.dns.output.v1",
                    resources: vec!["network"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "network.firewall",
                    operation_type: "read",
                    request_schema: "network.firewall.request.v1",
                    plan_schema: "network.firewall.plan.v1",
                    output_schema: "network.firewall.output.v1",
                    resources: vec!["network"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "network.virtual_devices",
                    operation_type: "read",
                    request_schema: "network.virtual_devices.request.v1",
                    plan_schema: "network.virtual_devices.plan.v1",
                    output_schema: "network.virtual_devices.output.v1",
                    resources: vec!["network"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "network.networkd.address.set",
                    operation_type: "mutation",
                    request_schema: "network.networkd.address.set.request.v1",
                    plan_schema: "network.networkd.address.set.plan.v1",
                    output_schema: "network.networkd.address.set.output.v1",
                    resources: vec!["etc/systemd/network"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::NetworkSet],
                },
                OperationDescriptor {
                    id: "network.networkd.route.set",
                    operation_type: "mutation",
                    request_schema: "network.networkd.route.set.request.v1",
                    plan_schema: "network.networkd.route.set.plan.v1",
                    output_schema: "network.networkd.route.set.output.v1",
                    resources: vec!["etc/systemd/network"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::NetworkSet],
                },
                OperationDescriptor {
                    id: "network.networkd.dns.set",
                    operation_type: "mutation",
                    request_schema: "network.networkd.dns.set.request.v1",
                    plan_schema: "network.networkd.dns.set.plan.v1",
                    output_schema: "network.networkd.dns.set.output.v1",
                    resources: vec!["etc/systemd/network"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::NetworkSet],
                },
            ],
        }
    }
}

pub struct StorageModule;

impl StorageModule {
    pub fn descriptor() -> ModuleDescriptor {
        ModuleDescriptor {
            id: "storage",
            name: "Storage",
            description: "Block device, mount, and swap inspection with ADR-0011 protected storage mutations",
            version: "0.1.0",
            capabilities: vec![Capability::SystemRead, Capability::StorageSet],
            operations: vec![
                OperationDescriptor {
                    id: "storage.block_devices",
                    operation_type: "read",
                    request_schema: "storage.block_devices.request.v1",
                    plan_schema: "storage.block_devices.plan.v1",
                    output_schema: "storage.block_devices.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "storage.mounts",
                    operation_type: "read",
                    request_schema: "storage.mounts.request.v1",
                    plan_schema: "storage.mounts.plan.v1",
                    output_schema: "storage.mounts.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                OperationDescriptor {
                    id: "storage.swaps",
                    operation_type: "read",
                    request_schema: "storage.swaps.request.v1",
                    plan_schema: "storage.swaps.plan.v1",
                    output_schema: "storage.swaps.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                // M4-S5 increment 2 (read-only quota inspection through
                // the native quota tools).
                OperationDescriptor {
                    id: "storage.quotas",
                    operation_type: "read",
                    request_schema: "storage.quotas.request.v1",
                    plan_schema: "storage.quotas.plan.v1",
                    output_schema: "storage.quotas.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                // M4-S5 increment 4a (read-only subvolume and snapshot
                // inspection through the native storage tools).
                OperationDescriptor {
                    id: "storage.subvolumes",
                    operation_type: "read",
                    request_schema: "storage.subvolumes.request.v1",
                    plan_schema: "storage.subvolumes.plan.v1",
                    output_schema: "storage.subvolumes.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::ReadOnly,
                    capabilities: vec![Capability::SystemRead],
                },
                // M4-S2 increment 1 (ADR-0011 protected-target policy,
                // stable binding, destructive confirmation, inverse umount).
                OperationDescriptor {
                    id: "storage.mount.set",
                    operation_type: "mutation",
                    request_schema: "storage.mount.set.request.v1",
                    plan_schema: "storage.mount.set.plan.v1",
                    output_schema: "storage.mount.set.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                OperationDescriptor {
                    id: "storage.unmount.set",
                    operation_type: "mutation",
                    request_schema: "storage.unmount.set.request.v1",
                    plan_schema: "storage.unmount.set.plan.v1",
                    output_schema: "storage.unmount.set.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S4 increment 1 (ADR-0011 protected-target policy incl.
                // root-disk refusal; ADR-0016 irreversible format with
                // operator-driven recovery only).
                OperationDescriptor {
                    id: "storage.format.set",
                    operation_type: "mutation",
                    request_schema: "storage.format.set.request.v1",
                    plan_schema: "storage.format.set.plan.v1",
                    output_schema: "storage.format.set.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Irreversible,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S4 increment 2 (ADR-0011 protected-target policy;
                // ADR-0016 recoverable via canonical table file recovery).
                OperationDescriptor {
                    id: "storage.partition.create",
                    operation_type: "mutation",
                    request_schema: "storage.partition.create.request.v1",
                    plan_schema: "storage.partition.create.plan.v1",
                    output_schema: "storage.partition.create.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S4 increment 3 (same binding/confirmation/recovery
                // design as partition creation, applied to deletion).
                OperationDescriptor {
                    id: "storage.partition.delete",
                    operation_type: "mutation",
                    request_schema: "storage.partition.delete.request.v1",
                    plan_schema: "storage.partition.delete.plan.v1",
                    output_schema: "storage.partition.delete.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S5 increment 1 (ADR-0011 protected-target policy;
                // ADR-0017 previous-limits file recovery).
                OperationDescriptor {
                    id: "storage.quota.set",
                    operation_type: "mutation",
                    request_schema: "storage.quota.set.request.v1",
                    plan_schema: "storage.quota.set.plan.v1",
                    output_schema: "storage.quota.set.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S5 increment 4b (ADR-0018 recover-by-inverse).
                OperationDescriptor {
                    id: "storage.subvolume.create",
                    operation_type: "mutation",
                    request_schema: "storage.subvolume.create.request.v1",
                    plan_schema: "storage.subvolume.create.plan.v1",
                    output_schema: "storage.subvolume.create.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                OperationDescriptor {
                    id: "storage.snapshot.create",
                    operation_type: "mutation",
                    request_schema: "storage.snapshot.create.request.v1",
                    plan_schema: "storage.snapshot.create.plan.v1",
                    output_schema: "storage.snapshot.create.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S5 increment 4c (ADR-0018 delete with staged
                // send-stream recovery material).
                OperationDescriptor {
                    id: "storage.subvolume.delete",
                    operation_type: "mutation",
                    request_schema: "storage.subvolume.delete.request.v1",
                    plan_schema: "storage.subvolume.delete.plan.v1",
                    output_schema: "storage.subvolume.delete.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                OperationDescriptor {
                    id: "storage.snapshot.delete",
                    operation_type: "mutation",
                    request_schema: "storage.snapshot.delete.request.v1",
                    plan_schema: "storage.snapshot.delete.plan.v1",
                    output_schema: "storage.snapshot.delete.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                // M4-S2 increment 3 (ADR-0011 protected-target policy,
                // exact-previous-file recovery for fstab edits).
                OperationDescriptor {
                    id: "storage.fstab.add",
                    operation_type: "mutation",
                    request_schema: "storage.fstab.add.request.v1",
                    plan_schema: "storage.fstab.add.plan.v1",
                    output_schema: "storage.fstab.add.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
                OperationDescriptor {
                    id: "storage.fstab.remove",
                    operation_type: "mutation",
                    request_schema: "storage.fstab.remove.request.v1",
                    plan_schema: "storage.fstab.remove.plan.v1",
                    output_schema: "storage.fstab.remove.output.v1",
                    resources: vec!["storage"],
                    risk: RiskClass::Recoverable,
                    capabilities: vec![Capability::StorageSet],
                },
            ],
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
        let mutations: Vec<_> = packages
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "mutation")
            .collect();
        assert_eq!(mutations.len(), 5);
        assert_eq!(mutations[0].id, "packages.refresh");
        assert_eq!(mutations[0].risk, RiskClass::Reversible);
        assert_eq!(mutations[0].capabilities, vec![Capability::PackagesSet]);
        assert_eq!(mutations[1].id, "packages.install");
        assert_eq!(mutations[1].risk, RiskClass::Irreversible);
        assert_eq!(mutations[2].id, "packages.upgrade");
        assert_eq!(mutations[2].risk, RiskClass::Irreversible);
        assert_eq!(mutations[3].id, "packages.repository.add");
        assert_eq!(mutations[3].risk, RiskClass::Recoverable);
        assert_eq!(mutations[3].capabilities, vec![Capability::PackagesSet]);
        assert_eq!(mutations[4].id, "packages.repository.remove");
        assert_eq!(mutations[4].risk, RiskClass::Recoverable);
    }

    #[test]
    fn hostname_descriptor_is_reversible_and_scoped() {
        let hostname = HostnameModule::descriptor();
        assert_eq!(hostname.operations[0].id, "system.hostname.set");
        assert_eq!(hostname.operations[0].risk, RiskClass::Reversible);
        assert_eq!(
            hostname.operations[0].capabilities,
            vec![Capability::SystemHostnameSet]
        );
        assert!(hostname.operations[0].resources.contains(&"etc/hosts"));
    }

    #[test]
    fn services_descriptor_separates_reads_from_recoverable_mutations() {
        let services = ServicesModule::descriptor();
        assert_eq!(services.id, "services");
        assert_eq!(services.operations[0].id, "system.services");
        assert_eq!(services.operations[0].risk, RiskClass::ReadOnly);
        assert_eq!(
            services.operations[0].capabilities,
            vec![Capability::SystemRead]
        );
        let mutations: Vec<_> = services
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "mutation")
            .collect();
        assert_eq!(mutations.len(), 5);
        for operation in mutations {
            assert_eq!(operation.risk, RiskClass::Recoverable);
            assert_eq!(operation.capabilities, vec![Capability::SystemServicesSet]);
        }
    }

    #[test]
    fn accounts_descriptor_is_read_only() {
        let accounts = AccountsModule::descriptor();
        assert_eq!(accounts.id, "accounts");
        assert_eq!(accounts.operations[0].id, "accounts.directory");
        assert_eq!(accounts.operations[0].risk, RiskClass::ReadOnly);
        assert_eq!(
            accounts.operations[0].capabilities,
            vec![Capability::SystemRead]
        );
        assert_eq!(accounts.operations[0].resources, vec!["accounts"]);
        let mutations: Vec<_> = accounts
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "mutation")
            .collect();
        assert_eq!(mutations.len(), 5);
        let reversible: Vec<_> = mutations
            .iter()
            .filter(|op| op.risk == RiskClass::Reversible)
            .collect();
        assert_eq!(reversible.len(), 3);
        for operation in &reversible {
            assert_eq!(operation.capabilities, vec![Capability::SystemAccountsSet]);
        }
        let irreversible: Vec<_> = mutations
            .iter()
            .filter(|op| op.risk == RiskClass::Irreversible)
            .collect();
        assert_eq!(irreversible.len(), 2);
        for operation in &irreversible {
            assert_eq!(operation.capabilities, vec![Capability::SystemAccountsSet]);
        }
    }

    #[test]
    fn network_descriptor_separates_reads_from_recovery_gated_mutations() {
        let network = NetworkModule::descriptor();
        assert_eq!(network.id, "network");
        assert_eq!(network.operations.len(), 8);
        let reads: Vec<_> = network
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "read")
            .collect();
        assert_eq!(reads.len(), 5);
        for operation in reads {
            assert_eq!(operation.risk, RiskClass::ReadOnly);
            assert_eq!(operation.capabilities, vec![Capability::SystemRead]);
        }
        let mutations: Vec<_> = network
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "mutation")
            .collect();
        assert_eq!(mutations.len(), 3);
        for operation in mutations {
            assert_eq!(operation.risk, RiskClass::Recoverable);
            assert_eq!(operation.capabilities, vec![Capability::NetworkSet]);
        }
    }

    #[test]
    fn storage_descriptor_separates_reads_from_mutations() {
        let storage = StorageModule::descriptor();
        assert_eq!(storage.id, "storage");
        assert_eq!(storage.operations.len(), 17);
        let reads: Vec<_> = storage
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "read")
            .collect();
        assert_eq!(reads.len(), 5);
        assert_eq!(reads[3].id, "storage.quotas");
        assert_eq!(reads[4].id, "storage.subvolumes");
        for operation in &reads {
            assert_eq!(operation.risk, RiskClass::ReadOnly);
        }
        let mutations: Vec<_> = storage
            .operations
            .iter()
            .filter(|operation| operation.operation_type == "mutation")
            .collect();
        assert_eq!(mutations.len(), 12);
        assert_eq!(mutations[0].id, "storage.mount.set");
        assert_eq!(mutations[0].risk, RiskClass::Recoverable);
        assert_eq!(mutations[0].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[1].id, "storage.unmount.set");
        assert_eq!(mutations[1].risk, RiskClass::Recoverable);
        assert_eq!(mutations[2].id, "storage.format.set");
        assert_eq!(mutations[2].risk, RiskClass::Irreversible);
        assert_eq!(mutations[2].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[3].id, "storage.partition.create");
        assert_eq!(mutations[3].risk, RiskClass::Recoverable);
        assert_eq!(mutations[3].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[4].id, "storage.partition.delete");
        assert_eq!(mutations[4].risk, RiskClass::Recoverable);
        assert_eq!(mutations[4].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[5].id, "storage.quota.set");
        assert_eq!(mutations[5].risk, RiskClass::Recoverable);
        assert_eq!(mutations[5].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[6].id, "storage.subvolume.create");
        assert_eq!(mutations[6].risk, RiskClass::Recoverable);
        assert_eq!(mutations[6].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[7].id, "storage.snapshot.create");
        assert_eq!(mutations[7].risk, RiskClass::Recoverable);
        assert_eq!(mutations[7].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[8].id, "storage.subvolume.delete");
        assert_eq!(mutations[8].risk, RiskClass::Recoverable);
        assert_eq!(mutations[8].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[9].id, "storage.snapshot.delete");
        assert_eq!(mutations[9].risk, RiskClass::Recoverable);
        assert_eq!(mutations[9].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[10].id, "storage.fstab.add");
        assert_eq!(mutations[10].risk, RiskClass::Recoverable);
        assert_eq!(mutations[10].capabilities, vec![Capability::StorageSet]);
        assert_eq!(mutations[11].id, "storage.fstab.remove");
        assert_eq!(mutations[11].risk, RiskClass::Recoverable);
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
