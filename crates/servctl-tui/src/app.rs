//! Interactive TUI application state and rendering for servctl-tui.
//!
//! The TUI is a composition layer over the schema-1 core types: it renders the
//! same typed plans, errors, phases, and outcomes as the CLI. Hostname and
//! service mutations can be planned, confirmed, and applied through the same
//! mutation engines and digest-bound confirmation tokens as the CLI; every
//! apply still requires root/sudo and an explicit Enter confirmation on the
//! rendered plan.

use std::ffi::CStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
};
use servctl_backends::{
    AccountsBackend, AccountsMutationBackend, CreateGroupParams, CreateUserParams,
    DeleteGroupParams, DeleteUserParams, FirewallMutationBackend, FirewallRuleAddParams,
    FirewallRuleRemoveParams, HostnameBackend, ModifyUserParams, NetworkAddressParams,
    NetworkBackend, NetworkDnsParams, NetworkMutationBackend, NetworkRouteParams,
    PackageStatusBackend, PackagesMutationBackend, PackagesRepositoryBackend, PrincipalKind,
    QuotaLimits, SNAPSHOT_CREATE_OPERATION, SNAPSHOT_DELETE_OPERATION, SUBVOLUME_CREATE_OPERATION,
    SUBVOLUME_DELETE_OPERATION, StorageBackend, StorageFstabBackend, StorageMutationBackend,
    StoragePartitionBackend, StorageQuotaBackend, StorageSubvolumeBackend, SystemInfoBackend,
    SystemdBackend, SystemdMutationBackend, VirtualDeviceCreateParams, VirtualDeviceDeleteParams,
    VirtualDeviceMutationBackend,
};
use servctl_core::{
    Capability, ConfirmationPolicy, ConfirmationToken, CorrelationId, ErrorCode,
    FileOperationStore, FileStatePaths, IdentityAttribution, LocalReadContext, MutationBackend,
    MutationEngine, MutationFlavor, OperationDetails, OperationId, OperationPlan, OperationReport,
    OperationStore, Principal, ReadBackends, ReadContext, ReadEngine, ReadOperation, ReadOutput,
    ServctlError,
};
use servctl_modules::{
    AccountsModule, NetworkModule, PackagesModule, ServicesModule, StorageModule, SystemModule,
};

use crate::render::{
    details_lines, error_lines, format_read_output, plan_lines, record_lines, report_lines,
};

/// One operation entry shown in the TUI list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationItem {
    pub id: &'static str,
    pub summary: &'static str,
}

/// Operations mirrored from the CLI contract. Mutation entries plan, show the
/// typed plan for confirmation, and apply through the same engines as the CLI.
pub const OPERATIONS: &[OperationItem] = &[
    OperationItem {
        id: "system hostname",
        summary: "show current hostname (read-only)",
    },
    OperationItem {
        id: "system hostname set",
        summary: "typed plan, confirmation, and apply (root required)",
    },
    OperationItem {
        id: "system info",
        summary: "read-only system information",
    },
    OperationItem {
        id: "system services",
        summary: "read-only systemd service unit inspection",
    },
    OperationItem {
        id: "system services disable",
        summary: "apply (root required)",
    },
    OperationItem {
        id: "system services enable",
        summary: "apply (root required)",
    },
    OperationItem {
        id: "system services restart",
        summary: "apply (root required)",
    },
    OperationItem {
        id: "system services start",
        summary: "apply (root required)",
    },
    OperationItem {
        id: "system services stop",
        summary: "apply (root required)",
    },
    OperationItem {
        id: "network address set",
        summary: "set interface address (root required)",
    },
    OperationItem {
        id: "network bond create",
        summary: "create bond (root required)",
    },
    OperationItem {
        id: "network bond delete",
        summary: "delete bond (root required)",
    },
    OperationItem {
        id: "network bridge create",
        summary: "create bridge (root required)",
    },
    OperationItem {
        id: "network bridge delete",
        summary: "delete bridge (root required)",
    },
    OperationItem {
        id: "network dns",
        summary: "read-only resolver configuration inspection",
    },
    OperationItem {
        id: "network dns set",
        summary: "set interface DNS (root required)",
    },
    OperationItem {
        id: "network firewall",
        summary: "read-only nftables firewall inspection",
    },
    OperationItem {
        id: "network firewall rule add",
        summary: "add firewall rule (root required)",
    },
    OperationItem {
        id: "network firewall rule remove",
        summary: "remove firewall rule (root required)",
    },
    OperationItem {
        id: "network interfaces",
        summary: "read-only interface and address inspection",
    },
    OperationItem {
        id: "network recovery-disarm",
        summary: "disarm network recovery watchdog (root required)",
    },
    OperationItem {
        id: "network route set",
        summary: "set interface route (root required)",
    },
    OperationItem {
        id: "network routes",
        summary: "read-only routing table inspection",
    },
    OperationItem {
        id: "network virtual-devices",
        summary: "read-only bridge/VLAN/bond inspection",
    },
    OperationItem {
        id: "network vlan create",
        summary: "create VLAN (root required)",
    },
    OperationItem {
        id: "network vlan delete",
        summary: "delete VLAN (root required)",
    },
    OperationItem {
        id: "storage block devices",
        summary: "read-only block device and filesystem inspection",
    },
    OperationItem {
        id: "storage format",
        summary: "format a partition (root required, destructive confirmation)",
    },
    OperationItem {
        id: "storage fstab add",
        summary: "add persistent fstab entry (root required)",
    },
    OperationItem {
        id: "storage fstab remove",
        summary: "remove fstab entry (root required)",
    },
    OperationItem {
        id: "storage mount",
        summary: "mount a block device (root required)",
    },
    OperationItem {
        id: "storage mounts",
        summary: "read-only mount table inspection",
    },
    OperationItem {
        id: "storage partition create",
        summary: "create partition (root required)",
    },
    OperationItem {
        id: "storage partition delete",
        summary: "delete partition (root required, destructive confirmation)",
    },
    OperationItem {
        id: "storage quota set",
        summary: "set quota limits (root required, destructive confirmation)",
    },
    OperationItem {
        id: "storage quotas",
        summary: "read-only quota record inspection",
    },
    OperationItem {
        id: "storage snapshot create",
        summary: "create snapshot (root required)",
    },
    OperationItem {
        id: "storage snapshot delete",
        summary: "delete snapshot (root required)",
    },
    OperationItem {
        id: "storage subvolume create",
        summary: "create subvolume (root required)",
    },
    OperationItem {
        id: "storage subvolume delete",
        summary: "delete subvolume (root required)",
    },
    OperationItem {
        id: "storage subvolumes",
        summary: "read-only Btrfs/ZFS subvolume and snapshot inspection",
    },
    OperationItem {
        id: "storage swaps",
        summary: "read-only swap area inspection",
    },
    OperationItem {
        id: "storage unmount",
        summary: "unmount a target (root required)",
    },
    OperationItem {
        id: "packages install",
        summary: "install a package (root required)",
    },
    OperationItem {
        id: "packages refresh",
        summary: "refresh APT package lists (root required)",
    },
    OperationItem {
        id: "packages repositories",
        summary: "read-only APT repository source inspection",
    },
    OperationItem {
        id: "packages repository add",
        summary: "add APT repository (root required)",
    },
    OperationItem {
        id: "packages repository remove",
        summary: "remove APT repository (root required)",
    },
    OperationItem {
        id: "packages status",
        summary: "read-only package status",
    },
    OperationItem {
        id: "packages upgrade",
        summary: "upgrade a package (root required)",
    },
    OperationItem {
        id: "accounts directory",
        summary: "read-only passwd and group account inspection",
    },
    OperationItem {
        id: "accounts group create",
        summary: "apply with exact file recovery (root required)",
    },
    OperationItem {
        id: "accounts group delete",
        summary: "delete a group (root required)",
    },
    OperationItem {
        id: "accounts user modify",
        summary: "apply with exact file recovery (root required)",
    },
    OperationItem {
        id: "accounts user create",
        summary: "apply with exact file recovery (root required)",
    },
    OperationItem {
        id: "accounts user delete",
        summary: "delete a user (root required)",
    },
    OperationItem {
        id: "operations history",
        summary: "read-only durable operation records",
    },
    OperationItem {
        id: "operations reconcile",
        summary: "reconcile durable state without replaying writes",
    },
    OperationItem {
        id: "operations recover",
        summary: "create and apply a linked recovery plan",
    },
    OperationItem {
        id: "operations show",
        summary: "show durable operation and immutable intent",
    },
    OperationItem {
        id: "api serve",
        summary: "start Unix socket API (CLI/service manager)",
    },
    OperationItem {
        id: "api serve-http",
        summary: "start HTTP API (CLI/service manager)",
    },
    OperationItem {
        id: "api serve-https",
        summary: "start TLS API (CLI/service manager)",
    },
    OperationItem {
        id: "doctor",
        summary: "read-only diagnostics",
    },
];

/// Map a read-only operation ID to its shared read-engine operation.
/// Mutation and composition entries return `None` and keep their existing
/// preview/history/CLI-hint behavior.
fn read_operation_for_id(id: &str) -> Option<ReadOperation> {
    match id {
        "system info" => Some(ReadOperation::SystemInfo),
        "packages status" => Some(ReadOperation::PackagesStatus),
        "packages repositories" => Some(ReadOperation::PackagesRepositories),
        "system services" => Some(ReadOperation::SystemServices),
        "accounts directory" => Some(ReadOperation::Accounts),
        "network interfaces" => Some(ReadOperation::NetworkInterfaces),
        "network routes" => Some(ReadOperation::NetworkRoutes),
        "network dns" => Some(ReadOperation::NetworkDns),
        "network firewall" => Some(ReadOperation::NetworkFirewall),
        "network virtual-devices" => Some(ReadOperation::NetworkVirtualDevices),
        "storage block devices" => Some(ReadOperation::StorageBlockDevices),
        "storage mounts" => Some(ReadOperation::StorageMounts),
        "storage swaps" => Some(ReadOperation::StorageSwaps),
        "storage quotas" => Some(ReadOperation::StorageQuotas),
        "storage subvolumes" => Some(ReadOperation::StorageSubvolumes),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OperationCategory {
    System,
    Network,
    Storage,
    Packages,
    Accounts,
    Operations,
    Api,
    Diagnostics,
}

impl OperationCategory {
    fn title(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Network => "Network",
            Self::Storage => "Storage",
            Self::Packages => "Packages",
            Self::Accounts => "Accounts",
            Self::Operations => "Operations",
            Self::Api => "API",
            Self::Diagnostics => "Diagnostics",
        }
    }
}

fn category_for_id(id: &str) -> OperationCategory {
    match id.split(' ').next() {
        Some("system") => OperationCategory::System,
        Some("network") => OperationCategory::Network,
        Some("storage") => OperationCategory::Storage,
        Some("packages") => OperationCategory::Packages,
        Some("accounts") => OperationCategory::Accounts,
        Some("operations") => OperationCategory::Operations,
        Some("api") => OperationCategory::Api,
        _ => OperationCategory::Diagnostics,
    }
}

/// Group related read and mutation operations together while keeping their
/// display names unchanged.
fn operation_family(id: &str) -> &str {
    match id {
        "network route set" => "network routes",
        "storage format" | "storage partition create" | "storage partition delete" => {
            "storage block devices"
        }
        "storage mount" | "storage unmount" => "storage mounts",
        "storage quota set" => "storage quotas",
        "storage subvolume create"
        | "storage subvolume delete"
        | "storage snapshot create"
        | "storage snapshot delete" => "storage subvolumes",
        "packages repository add" | "packages repository remove" => "packages repositories",
        "operations history"
        | "operations reconcile"
        | "operations recover"
        | "operations show" => "operations",
        _ => {
            for suffix in [
                " serve-https",
                " serve-http",
                " restart",
                " disable",
                " enable",
                " create",
                " delete",
                " modify",
                " remove",
                " add",
                " start",
                " stop",
                " set",
                " install",
                " upgrade",
                " refresh",
                " recover",
                " reconcile",
                " show",
                " serve",
            ] {
                if let Some(family) = id.strip_suffix(suffix) {
                    return family;
                }
            }
            id
        }
    }
}

fn operation_read_rank(id: &str) -> u8 {
    if read_operation_for_id(id).is_some()
        || matches!(id, "system hostname" | "operations history" | "doctor")
    {
        0
    } else {
        1
    }
}

fn operation_sort_key(item: &OperationItem) -> (OperationCategory, &str, u8, &str) {
    (
        category_for_id(item.id),
        operation_family(item.id),
        operation_read_rank(item.id),
        item.id,
    )
}

/// Return a deterministic category → family → read-before-mutation ordering.
fn ordered_operations() -> Vec<OperationItem> {
    let mut operations = OPERATIONS.to_vec();
    operations.sort_by(|left, right| operation_sort_key(left).cmp(&operation_sort_key(right)));
    operations
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OperationListRow {
    Category(&'static str),
    Operation(String),
}

/// Build display rows and the mapping from sorted operation index to list row.
/// Category headers are not selectable operations.
fn operation_list_model() -> (Vec<OperationListRow>, Vec<usize>) {
    let operations = ordered_operations();
    let mut rows = Vec::new();
    let mut operation_rows = Vec::new();
    let mut current_category = None;
    for item in &operations {
        let category = category_for_id(item.id);
        if current_category != Some(category) {
            rows.push(OperationListRow::Category(category.title()));
            current_category = Some(category);
        }
        operation_rows.push(rows.len());
        rows.push(OperationListRow::Operation(format!(
            "{} — {}",
            item.id, item.summary
        )));
    }
    (rows, operation_rows)
}

/// Execute one read operation through the same module and backend registries
/// the CLI uses, with a local read context granting read capabilities.
fn execute_read(operation: ReadOperation) -> Result<ReadOutput, ServctlError> {
    let mut modules = servctl_core::ModuleRegistry::new();
    for descriptor in [
        SystemModule::descriptor(),
        PackagesModule::descriptor(),
        ServicesModule::descriptor(),
        AccountsModule::descriptor(),
        NetworkModule::descriptor(),
        StorageModule::descriptor(),
    ] {
        modules.register(descriptor)?;
    }
    let mut backends = servctl_core::BackendRegistry::new();
    for descriptor in [
        SystemInfoBackend::descriptor(),
        PackageStatusBackend::descriptor(),
        SystemdBackend::descriptor(),
        AccountsBackend::descriptor(),
        NetworkBackend::descriptor(),
        StorageBackend::descriptor(),
    ] {
        backends.register(descriptor)?;
    }
    let engine = ReadEngine::new(modules, backends);
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::SystemRead, Capability::PackagesRead],
    );
    engine.execute(operation, &context)
}

/// Which screen the application currently shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    List,
    Detail,
    Input,
    /// Rendered plan awaiting an explicit Enter confirmation to apply.
    Plan,
    /// Rendered destructive plan awaiting the literal destructive-yes phrase.
    DestructiveConfirm,
    /// Durable operation awaiting an explicit reconciliation confirmation.
    ReconcileConfirm,
    /// Network watchdog awaiting an explicit disarm confirmation.
    NetworkDisarmConfirm,
    /// Search/filter mode for detail view lines.
    Search,
}

/// The mutation a TUI input field collects a value for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    HostnameSet,
    ServiceAction(&'static str),
    CreateUser,
    CreateGroup,
    /// First modify step: collect the account name.
    ModifyUserStart,
    /// Second modify step: collect gecos, home, or shell.
    ModifyUserField,
    /// Third modify step: collect the new value for the chosen field.
    ModifyUserValue(&'static str),
    // Network mutations — parameters are space-separated in a single input.
    NetworkAddressSet,
    NetworkRouteSet,
    NetworkDnsSet,
    FirewallRuleAdd,
    FirewallRuleRemove,
    BridgeCreate,
    BridgeDelete,
    VlanCreate,
    VlanDelete,
    BondCreate,
    BondDelete,
    NetworkRecoveryDisarm,
    // Storage mutations
    StorageMount,
    StorageUnmount,
    StorageFstabAdd,
    StorageFstabRemove,
    // Storage mutations with typed parameters
    StorageFormat,
    StoragePartitionCreate,
    StoragePartitionDelete,
    StorageQuotaSet,
    StorageSubvolumeCreate,
    StorageSubvolumeDelete,
    StorageSnapshotCreate,
    StorageSnapshotDelete,
    // Package mutations
    PackagesRefresh,
    PackagesInstall,
    PackagesUpgrade,
    PackagesRepositoryRemove,
    // Repository add with typed parameters
    PackagesRepositoryAdd,
    // Account deletions
    AccountsUserDelete,
    AccountsGroupDelete,
    // Operations management — operate on existing durable records
    OperationsShow,
    OperationsRecover,
    OperationsReconcile,
    // API serve commands — CLI hint (start long-running servers)
    ApiServe,
    ApiServeHttp,
    ApiServeHttps,
}

impl MutationKind {
    fn title(self) -> String {
        match self {
            Self::HostnameSet => "system hostname set".to_string(),
            Self::ServiceAction(action) => format!("system services {action}"),
            Self::CreateUser => "accounts user create".to_string(),
            Self::CreateGroup => "accounts group create".to_string(),
            Self::ModifyUserStart | Self::ModifyUserField | Self::ModifyUserValue(_) => {
                "accounts user modify".to_string()
            }
            Self::NetworkAddressSet => "network address set".to_string(),
            Self::NetworkRouteSet => "network route set".to_string(),
            Self::NetworkDnsSet => "network dns set".to_string(),
            Self::FirewallRuleAdd => "network firewall rule add".to_string(),
            Self::FirewallRuleRemove => "network firewall rule remove".to_string(),
            Self::BridgeCreate => "network bridge create".to_string(),
            Self::BridgeDelete => "network bridge delete".to_string(),
            Self::VlanCreate => "network vlan create".to_string(),
            Self::VlanDelete => "network vlan delete".to_string(),
            Self::BondCreate => "network bond create".to_string(),
            Self::BondDelete => "network bond delete".to_string(),
            Self::NetworkRecoveryDisarm => "network recovery-disarm".to_string(),
            Self::StorageMount => "storage mount".to_string(),
            Self::StorageUnmount => "storage unmount".to_string(),
            Self::StorageFstabAdd => "storage fstab add".to_string(),
            Self::StorageFstabRemove => "storage fstab remove".to_string(),
            Self::StorageFormat => "storage format".to_string(),
            Self::StoragePartitionCreate => "storage partition create".to_string(),
            Self::StoragePartitionDelete => "storage partition delete".to_string(),
            Self::StorageQuotaSet => "storage quota set".to_string(),
            Self::StorageSubvolumeCreate => "storage subvolume create".to_string(),
            Self::StorageSubvolumeDelete => "storage subvolume delete".to_string(),
            Self::StorageSnapshotCreate => "storage snapshot create".to_string(),
            Self::StorageSnapshotDelete => "storage snapshot delete".to_string(),
            Self::PackagesRefresh => "packages refresh".to_string(),
            Self::PackagesInstall => "packages install".to_string(),
            Self::PackagesUpgrade => "packages upgrade".to_string(),
            Self::PackagesRepositoryRemove => "packages repository remove".to_string(),
            Self::PackagesRepositoryAdd => "packages repository add".to_string(),
            Self::AccountsUserDelete => "accounts user delete".to_string(),
            Self::AccountsGroupDelete => "accounts group delete".to_string(),
            Self::OperationsShow => "operations show".to_string(),
            Self::OperationsRecover => "operations recover".to_string(),
            Self::OperationsReconcile => "operations reconcile".to_string(),
            Self::ApiServe => "api serve".to_string(),
            Self::ApiServeHttp => "api serve-http".to_string(),
            Self::ApiServeHttps => "api serve-https".to_string(),
        }
    }

    fn capability(self) -> Capability {
        match self {
            Self::HostnameSet => Capability::SystemHostnameSet,
            Self::ServiceAction(_) => Capability::SystemServicesSet,
            Self::CreateUser
            | Self::CreateGroup
            | Self::ModifyUserStart
            | Self::ModifyUserField
            | Self::ModifyUserValue(_) => Capability::SystemAccountsSet,
            Self::NetworkAddressSet
            | Self::NetworkRouteSet
            | Self::NetworkDnsSet
            | Self::FirewallRuleAdd
            | Self::FirewallRuleRemove
            | Self::BridgeCreate
            | Self::BridgeDelete
            | Self::VlanCreate
            | Self::VlanDelete
            | Self::BondCreate
            | Self::BondDelete
            | Self::NetworkRecoveryDisarm => Capability::NetworkSet,
            Self::StorageMount
            | Self::StorageUnmount
            | Self::StorageFstabAdd
            | Self::StorageFstabRemove
            | Self::StorageFormat
            | Self::StoragePartitionCreate
            | Self::StoragePartitionDelete
            | Self::StorageQuotaSet
            | Self::StorageSubvolumeCreate
            | Self::StorageSubvolumeDelete
            | Self::StorageSnapshotCreate
            | Self::StorageSnapshotDelete => Capability::StorageSet,
            Self::PackagesRefresh
            | Self::PackagesInstall
            | Self::PackagesUpgrade
            | Self::PackagesRepositoryRemove
            | Self::PackagesRepositoryAdd => Capability::PackagesSet,
            Self::AccountsUserDelete | Self::AccountsGroupDelete => Capability::SystemAccountsSet,
            Self::OperationsShow | Self::OperationsRecover | Self::OperationsReconcile => {
                Capability::SystemRead
            }
            Self::ApiServe | Self::ApiServeHttp | Self::ApiServeHttps => Capability::SystemRead,
        }
    }

    /// Operation ID that opens the input for this mutation kind.
    fn from_id(id: &str) -> Option<Self> {
        match id {
            "system hostname set" => Some(Self::HostnameSet),
            "system services start" => Some(Self::ServiceAction("start")),
            "system services stop" => Some(Self::ServiceAction("stop")),
            "system services restart" => Some(Self::ServiceAction("restart")),
            "system services enable" => Some(Self::ServiceAction("enable")),
            "system services disable" => Some(Self::ServiceAction("disable")),
            "accounts user create" => Some(Self::CreateUser),
            "accounts group create" => Some(Self::CreateGroup),
            "accounts user modify" => Some(Self::ModifyUserStart),
            "network address set" => Some(Self::NetworkAddressSet),
            "network route set" => Some(Self::NetworkRouteSet),
            "network dns set" => Some(Self::NetworkDnsSet),
            "network firewall rule add" => Some(Self::FirewallRuleAdd),
            "network firewall rule remove" => Some(Self::FirewallRuleRemove),
            "network bridge create" => Some(Self::BridgeCreate),
            "network bridge delete" => Some(Self::BridgeDelete),
            "network vlan create" => Some(Self::VlanCreate),
            "network vlan delete" => Some(Self::VlanDelete),
            "network bond create" => Some(Self::BondCreate),
            "network bond delete" => Some(Self::BondDelete),
            "network recovery-disarm" => Some(Self::NetworkRecoveryDisarm),
            "storage mount" => Some(Self::StorageMount),
            "storage unmount" => Some(Self::StorageUnmount),
            "storage fstab add" => Some(Self::StorageFstabAdd),
            "storage fstab remove" => Some(Self::StorageFstabRemove),
            "storage format" => Some(Self::StorageFormat),
            "storage partition create" => Some(Self::StoragePartitionCreate),
            "storage partition delete" => Some(Self::StoragePartitionDelete),
            "storage quota set" => Some(Self::StorageQuotaSet),
            "storage subvolume create" => Some(Self::StorageSubvolumeCreate),
            "storage subvolume delete" => Some(Self::StorageSubvolumeDelete),
            "storage snapshot create" => Some(Self::StorageSnapshotCreate),
            "storage snapshot delete" => Some(Self::StorageSnapshotDelete),
            "packages refresh" => Some(Self::PackagesRefresh),
            "packages install" => Some(Self::PackagesInstall),
            "packages upgrade" => Some(Self::PackagesUpgrade),
            "packages repository remove" => Some(Self::PackagesRepositoryRemove),
            "packages repository add" => Some(Self::PackagesRepositoryAdd),
            "accounts user delete" => Some(Self::AccountsUserDelete),
            "accounts group delete" => Some(Self::AccountsGroupDelete),
            "operations show" => Some(Self::OperationsShow),
            "operations recover" => Some(Self::OperationsRecover),
            "operations reconcile" => Some(Self::OperationsReconcile),
            "api serve" => Some(Self::ApiServe),
            "api serve-http" => Some(Self::ApiServeHttp),
            "api serve-https" => Some(Self::ApiServeHttps),
            _ => None,
        }
    }
}

/// A rendered plan waiting for the user's explicit apply confirmation.
#[derive(Debug, Clone)]
pub struct PendingMutation {
    pub kind: MutationKind,
    pub plan: OperationPlan,
}

/// Turn a side-effect-free deletion preview into the executable plan only
/// after the user has confirmed it. The backend requires a staged send stream
/// for a real deletion; planning with `stage_material = false` keeps Esc and
/// incorrect confirmation input from creating recovery files.
fn prepare_confirmed_plan(
    kind: MutationKind,
    plan: OperationPlan,
) -> Result<OperationPlan, ServctlError> {
    let operation = match kind {
        MutationKind::StorageSubvolumeDelete => SUBVOLUME_DELETE_OPERATION,
        MutationKind::StorageSnapshotDelete => SNAPSHOT_DELETE_OPERATION,
        _ => return Ok(plan),
    };
    if plan.parameters.contains_key("recovery_stream_path") {
        return Ok(plan);
    }
    let parameter = |key: &str| {
        plan.parameters.get(key).cloned().ok_or_else(|| {
            ServctlError::invalid_input(format!("plan is missing the {key} parameter"))
        })
    };
    let target = parameter("target")?;
    let name = parameter("name")?;
    let source = plan.parameters.get("source").map(String::as_str);
    StorageSubvolumeBackend::new().plan_delete(operation, &target, &name, source, true)
}

/// Issue the same policy-bound token as the CLI without reading or changing
/// native host state. Keeping this small helper separate also makes the
/// destructive-confirmation behavior directly testable.
fn confirmation_token_for_plan(
    plan: &OperationPlan,
    requester: impl Into<String>,
    now: u64,
    destructive_confirmed: bool,
) -> Result<ConfirmationToken, ServctlError> {
    let requester = requester.into();
    match plan.confirmation {
        ConfirmationPolicy::Standard => ConfirmationToken::issue(plan, requester, now, 300),
        ConfirmationPolicy::Destructive => {
            ConfirmationToken::issue_destructive(plan, requester, now, 300, destructive_confirmed)
        }
    }
}

fn parse_operation_id(value: &str) -> Result<OperationId, ServctlError> {
    OperationId::parse(value.to_string()).map_err(|error| {
        ServctlError::invalid_input(format!("invalid operation ID: {}", error.message))
    })
}

fn operation_details(value: &str) -> Result<OperationDetails, ServctlError> {
    let id = parse_operation_id(value)?;
    let mut store = FileOperationStore::new(FileStatePaths::default());
    let record = store
        .get(&id)?
        .ok_or_else(|| ServctlError::invalid_input("operation not found"))?;
    let plan = store.intent(&id)?;
    Ok(OperationDetails { record, plan })
}

fn recovery_plan_with_backend<B: MutationBackend>(
    backend: B,
    id: &OperationId,
) -> Result<OperationPlan, ServctlError> {
    MutationEngine::new(FileOperationStore::new(FileStatePaths::default()), backend)
        .recovery_plan(id)
}

fn recovery_plan_for_operation(value: &str) -> Result<OperationPlan, ServctlError> {
    let details = operation_details(value)?;
    let id = details.record.operation_id;
    let original = details.plan.ok_or_else(|| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            "cannot recover an operation without durable intent",
        )
    })?;
    let flavor = MutationFlavor::from_operation_type(&original.operation_type)?;
    match flavor {
        MutationFlavor::Hostname => recovery_plan_with_backend(HostnameBackend::new(), &id),
        MutationFlavor::Accounts => recovery_plan_with_backend(AccountsMutationBackend::new(), &id),
        MutationFlavor::Network => recovery_plan_with_backend(NetworkMutationBackend::new(), &id),
        MutationFlavor::Services => recovery_plan_with_backend(SystemdMutationBackend::new(), &id),
        MutationFlavor::Packages => recovery_plan_with_backend(PackagesMutationBackend::new(), &id),
        MutationFlavor::Storage => recovery_plan_with_backend(StorageMutationBackend::new(), &id),
        MutationFlavor::StorageFstab => recovery_plan_with_backend(StorageFstabBackend::new(), &id),
        MutationFlavor::StoragePartition => {
            recovery_plan_with_backend(StoragePartitionBackend::new(), &id)
        }
        MutationFlavor::StorageQuota => recovery_plan_with_backend(StorageQuotaBackend::new(), &id),
        MutationFlavor::StorageSubvolume => {
            recovery_plan_with_backend(StorageSubvolumeBackend::new(), &id)
        }
        MutationFlavor::PackagesRepository => {
            recovery_plan_with_backend(PackagesRepositoryBackend::new(), &id)
        }
        MutationFlavor::VirtualDevice => {
            recovery_plan_with_backend(servctl_backends::VirtualDeviceMutationBackend::new(), &id)
        }
        MutationFlavor::Firewall => {
            recovery_plan_with_backend(servctl_backends::FirewallMutationBackend::new(), &id)
        }
    }
}

fn recover_with_backend<B: MutationBackend>(
    backend: B,
    plan: &OperationPlan,
    context: &dyn ReadContext,
    principal: &Principal,
    token: &mut ConfirmationToken,
    now: u64,
    correlation_id: CorrelationId,
) -> Result<OperationReport, ServctlError> {
    MutationEngine::new(FileOperationStore::new(FileStatePaths::default()), backend).recover(
        plan.clone(),
        context,
        principal,
        token,
        now.saturating_add(1),
        correlation_id,
    )
}

fn recover_operation(
    plan: &OperationPlan,
    context: &dyn ReadContext,
    principal: &Principal,
    token: &mut ConfirmationToken,
    now: u64,
    correlation_id: CorrelationId,
) -> Result<OperationReport, ServctlError> {
    let flavor = MutationFlavor::from_operation_type(&plan.operation_type)?;
    macro_rules! recover_with {
        ($backend:expr) => {
            recover_with_backend(
                $backend,
                plan,
                context,
                principal,
                &mut *token,
                now,
                correlation_id.clone(),
            )
        };
    }
    match flavor {
        MutationFlavor::Hostname => recover_with!(HostnameBackend::new()),
        MutationFlavor::Accounts => recover_with!(AccountsMutationBackend::new()),
        MutationFlavor::Network => recover_with!(NetworkMutationBackend::new()),
        MutationFlavor::Services => recover_with!(SystemdMutationBackend::new()),
        MutationFlavor::Packages => recover_with!(PackagesMutationBackend::new()),
        MutationFlavor::Storage => recover_with!(StorageMutationBackend::new()),
        MutationFlavor::StorageFstab => recover_with!(StorageFstabBackend::new()),
        MutationFlavor::StoragePartition => recover_with!(StoragePartitionBackend::new()),
        MutationFlavor::StorageQuota => recover_with!(StorageQuotaBackend::new()),
        MutationFlavor::StorageSubvolume => recover_with!(StorageSubvolumeBackend::new()),
        MutationFlavor::PackagesRepository => {
            recover_with!(PackagesRepositoryBackend::new())
        }
        MutationFlavor::VirtualDevice => {
            recover_with!(servctl_backends::VirtualDeviceMutationBackend::new())
        }
        MutationFlavor::Firewall => {
            recover_with!(servctl_backends::FirewallMutationBackend::new())
        }
    }
}

fn reconcile_with_backend<B: MutationBackend>(
    backend: B,
    id: &OperationId,
    context: &dyn ReadContext,
    correlation_id: CorrelationId,
) -> Result<OperationReport, ServctlError> {
    MutationEngine::new(FileOperationStore::new(FileStatePaths::default()), backend)
        .reconcile_with_correlation(id, context, correlation_id)
}

fn reconcile_operation(id: &OperationId) -> Result<OperationReport, ServctlError> {
    let principal = current_principal(std::iter::empty::<Capability>())?;
    if !principal.is_root() {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "operation reconciliation requires root or sudo",
        ));
    }
    let initial = operation_details(id.as_str())?;
    let flavor = if initial.record.phase.is_terminal() {
        // Terminal records need no backend verification and historically did
        // not require an intent or a known operation type.
        MutationFlavor::Hostname
    } else {
        let plan = initial.plan.as_ref().ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "cannot reconcile an operation without durable intent",
            )
        })?;
        MutationFlavor::from_operation_type(&plan.operation_type)?
    };
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [flavor.capability()],
    );
    let correlation_id = CorrelationId::new();
    macro_rules! reconcile_with {
        ($backend:expr) => {
            reconcile_with_backend($backend, id, &context, correlation_id.clone())
        };
    }
    match flavor {
        MutationFlavor::Hostname => reconcile_with!(HostnameBackend::new()),
        MutationFlavor::Accounts => reconcile_with!(AccountsMutationBackend::new()),
        MutationFlavor::Network => reconcile_with!(NetworkMutationBackend::new()),
        MutationFlavor::Services => reconcile_with!(SystemdMutationBackend::new()),
        MutationFlavor::Packages => reconcile_with!(PackagesMutationBackend::new()),
        MutationFlavor::Storage => reconcile_with!(StorageMutationBackend::new()),
        MutationFlavor::StorageFstab => reconcile_with!(StorageFstabBackend::new()),
        MutationFlavor::StoragePartition => reconcile_with!(StoragePartitionBackend::new()),
        MutationFlavor::StorageQuota => reconcile_with!(StorageQuotaBackend::new()),
        MutationFlavor::StorageSubvolume => reconcile_with!(StorageSubvolumeBackend::new()),
        MutationFlavor::PackagesRepository => {
            reconcile_with!(PackagesRepositoryBackend::new())
        }
        MutationFlavor::VirtualDevice => {
            reconcile_with!(servctl_backends::VirtualDeviceMutationBackend::new())
        }
        MutationFlavor::Firewall => {
            reconcile_with!(servctl_backends::FirewallMutationBackend::new())
        }
    }
}

fn network_disarm_details(value: &str) -> Result<OperationDetails, ServctlError> {
    let details = operation_details(value)?;
    let original = details.plan.as_ref().ok_or_else(|| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            "network recovery requires durable operation intent",
        )
    })?;
    let flavor = MutationFlavor::from_operation_type(&original.operation_type)?;
    if flavor != MutationFlavor::Network || !details.record.phase.is_terminal() {
        return Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            "network recovery-disarm requires a terminal network operation",
        ));
    }
    Ok(details)
}

fn network_recovery_disarm(id: &OperationId) -> Result<Vec<String>, ServctlError> {
    let principal = current_principal([Capability::NetworkSet])?;
    if !principal.is_root() {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "network recovery-disarm requires root or sudo",
        ));
    }
    let details = network_disarm_details(id.as_str())?;
    let mut engine = MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        NetworkMutationBackend::new(),
    );
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::NetworkSet],
    );
    engine
        .backend_mut()
        .disarm_operation_recovery_checked(&details, &context)?;
    Ok(vec![
        format!("operation: {}", id.as_str()),
        "outcome: disarmed".to_string(),
    ])
}

/// Normalized key actions for the list view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Quit,
    Next,
    Previous,
    Select,
    Other,
}

impl Key {
    /// Map a crossterm key event to a list-view action.
    pub fn from_crossterm(key: KeyEvent) -> Self {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Self::Quit,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Self::Quit,
            KeyCode::Down | KeyCode::Char('j') => Self::Next,
            KeyCode::Up | KeyCode::Char('k') => Self::Previous,
            KeyCode::Enter => Self::Select,
            _ => Self::Other,
        }
    }
}

/// Interactive application state.
#[derive(Debug)]
pub struct App {
    pub version: String,
    pub selected: usize,
    pub quit: bool,
    pub status: String,
    pub view: View,
    pub detail_title: String,
    pub detail_lines: Vec<String>,
    pub input: String,
    pub input_kind: Option<MutationKind>,
    pub pending: Option<PendingMutation>,
    pub pending_reconcile: Option<OperationId>,
    pub pending_network_disarm: Option<OperationId>,
    pub modify_name: String,
    /// Search query for filtering detail view lines.
    pub search_query: String,
    /// Original unfiltered detail lines (before search filtering).
    pub original_detail_lines: Vec<String>,
}

impl App {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            selected: 0,
            quit: false,
            status: String::new(),
            view: View::List,
            detail_title: String::new(),
            detail_lines: Vec::new(),
            input: String::new(),
            input_kind: None,
            pending: None,
            pending_reconcile: None,
            pending_network_disarm: None,
            modify_name: String::new(),
            search_query: String::new(),
            original_detail_lines: Vec::new(),
        }
    }

    pub fn next(&mut self) {
        if self.selected + 1 < ordered_operations().len() {
            self.selected += 1;
        }
    }

    pub fn previous(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// Handle one crossterm key event for the current view; returns true when
    /// the application should exit.
    pub fn handle_key_event(&mut self, key: KeyEvent) -> bool {
        match self.view {
            View::List => match Key::from_crossterm(key) {
                Key::Quit => self.quit = true,
                Key::Next => self.next(),
                Key::Previous => self.previous(),
                Key::Select => self.select(),
                Key::Other => {}
            },
            View::Detail => match key.code {
                KeyCode::Esc => self.view = View::List,
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.quit = true;
                }
                KeyCode::Char('/') => {
                    self.search_query.clear();
                    self.view = View::Search;
                }
                _ => {}
            },
            View::Search => match key.code {
                KeyCode::Esc => {
                    self.search_query.clear();
                    self.apply_search();
                    self.view = View::Detail;
                }
                KeyCode::Enter => {
                    self.apply_search();
                    self.view = View::Detail;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.apply_search();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                    self.apply_search();
                }
                _ => {}
            },
            View::Input => match key.code {
                KeyCode::Esc => {
                    self.input.clear();
                    self.input_kind = None;
                    self.view = View::List;
                }
                KeyCode::Enter => self.submit_input(),
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c) if c.is_ascii_graphic() || c == ' ' => {
                    self.input.push(c);
                }
                _ => {}
            },
            View::Plan => match key.code {
                KeyCode::Esc => {
                    self.pending = None;
                    self.view = View::List;
                }
                KeyCode::Enter => self.apply_mutation(false),
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.quit = true;
                }
                _ => {}
            },
            View::DestructiveConfirm => match key.code {
                KeyCode::Esc => {
                    self.pending = None;
                    self.input_kind = None;
                    self.input.clear();
                    self.view = View::List;
                }
                KeyCode::Enter => {
                    if self.input == "destructive-yes" {
                        self.apply_mutation(true);
                    } else {
                        // A wrong phrase must never execute the pending plan.
                        self.input.clear();
                        self.detail_title =
                            "destructive confirmation required — type 'destructive-yes' exactly"
                                .to_string();
                    }
                }
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.quit = true;
                }
                KeyCode::Char(c) if c.is_ascii_graphic() || c == ' ' => {
                    self.input.push(c);
                }
                _ => {}
            },
            View::ReconcileConfirm => match key.code {
                KeyCode::Esc => {
                    self.pending_reconcile = None;
                    self.view = View::List;
                }
                KeyCode::Enter => self.apply_reconcile(),
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.quit = true;
                }
                _ => {}
            },
            View::NetworkDisarmConfirm => match key.code {
                KeyCode::Esc => {
                    self.pending_network_disarm = None;
                    self.view = View::List;
                }
                KeyCode::Enter => self.apply_network_disarm(),
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.quit = true;
                }
                _ => {}
            },
        }
        self.quit
    }

    fn select(&mut self) {
        let operations = ordered_operations();
        let id = operations[self.selected].id;
        if let Some(kind) = MutationKind::from_id(id) {
            self.input.clear();
            self.pending_reconcile = None;
            self.pending_network_disarm = None;
            self.modify_name.clear();
            self.input_kind = Some(kind);
            self.view = View::Input;
            return;
        }
        if id == "operations history" {
            self.show_history();
            return;
        }
        if id == "system hostname" {
            self.show_hostname();
            return;
        }
        if let Some(operation) = read_operation_for_id(id) {
            self.run_read(operation);
        } else {
            let item = &operations[self.selected];
            self.status = format!("run '{}' with the servctl CLI for JSON output", item.id);
        }
    }

    /// Execute a read-only operation through the same read engine the CLI
    /// uses and render its typed output as JSON in the detail view. The TUI
    /// still never executes mutations itself.
    fn run_read(&mut self, operation: ReadOperation) {
        let lines = match execute_read(operation) {
            Ok(output) => format_read_output(&output),
            Err(error) => error_lines(&error),
        };
        self.set_detail(operation.id().to_string(), lines);
    }

    /// Set the detail view content, storing original lines for search filtering.
    fn set_detail(&mut self, title: String, lines: Vec<String>) {
        self.detail_title = title;
        self.original_detail_lines = lines.clone();
        self.detail_lines = lines;
        self.search_query.clear();
        self.view = View::Detail;
    }

    /// Apply the current search query to filter detail lines.
    fn apply_search(&mut self) {
        if self.search_query.is_empty() {
            self.detail_lines = self.original_detail_lines.clone();
        } else {
            let query = self.search_query.to_lowercase();
            self.detail_lines = self
                .original_detail_lines
                .iter()
                .filter(|line| line.to_lowercase().contains(&query))
                .cloned()
                .collect();
        }
    }

    /// Show current hostname using the lenient display read.
    fn show_hostname(&mut self) {
        let lines = match HostnameBackend::new().read_hostname_display() {
            Ok(state) => vec![
                format!("Static hostname: {}", state.static_hostname),
                format!("Kernel hostname: {}", state.kernel_hostname),
            ],
            Err(error) => error_lines(&error),
        };
        self.set_detail("system hostname".to_string(), lines);
    }

    /// Render the read-only durable operation history through the same core
    /// store the CLI uses, preserving its exact success/error split.
    fn show_history(&mut self) {
        let mut store = FileOperationStore::new(FileStatePaths::default());
        let lines = match store.list_operations() {
            Ok(records) if records.is_empty() => vec!["no operation records".to_string()],
            Ok(records) => records.iter().flat_map(record_lines).collect(),
            Err(error) => error_lines(&error),
        };
        self.set_detail("operations history".to_string(), lines);
    }

    /// Show one durable operation without reconciling or writing any state.
    fn show_operation(&mut self, value: &str) {
        match operation_details(value) {
            Ok(details) => {
                let title = format!("operations show {}", details.record.operation_id.as_str());
                self.set_detail(title, details_lines(&details));
            }
            Err(error) => {
                self.detail_title = "operations show".to_string();
                self.detail_lines = error_lines(&error);
                self.view = View::Detail;
            }
        }
    }

    /// Show the durable state that reconciliation will inspect, then require
    /// an explicit Enter before updating the operation journal.
    fn prepare_reconcile(&mut self, value: &str) {
        match operation_details(value) {
            Ok(details) => {
                let id = details.record.operation_id.clone();
                self.pending_reconcile = Some(id.clone());
                self.detail_title = format!("confirm: operations reconcile {}", id.as_str());
                self.detail_lines = details_lines(&details);
                self.view = View::ReconcileConfirm;
            }
            Err(error) => {
                self.pending_reconcile = None;
                self.detail_title = "operations reconcile".to_string();
                self.detail_lines = error_lines(&error);
                self.view = View::Detail;
            }
        }
    }

    fn apply_reconcile(&mut self) {
        let Some(id) = self.pending_reconcile.take() else {
            self.view = View::List;
            return;
        };
        self.detail_title = format!("result: operations reconcile {}", id.as_str());
        self.detail_lines = match reconcile_operation(&id) {
            Ok(report) => report_lines(&report),
            Err(error) => error_lines(&error),
        };
        self.view = View::Detail;
    }

    fn prepare_network_disarm(&mut self, value: &str) {
        match network_disarm_details(value) {
            Ok(details) => {
                let id = details.record.operation_id.clone();
                self.pending_network_disarm = Some(id.clone());
                self.detail_title = format!("confirm: network recovery-disarm {}", id.as_str());
                self.detail_lines = details_lines(&details);
                self.view = View::NetworkDisarmConfirm;
            }
            Err(error) => {
                self.pending_network_disarm = None;
                self.detail_title = "network recovery-disarm".to_string();
                self.detail_lines = error_lines(&error);
                self.view = View::Detail;
            }
        }
    }

    fn apply_network_disarm(&mut self) {
        let Some(id) = self.pending_network_disarm.take() else {
            self.view = View::List;
            return;
        };
        self.detail_title = format!("result: network recovery-disarm {}", id.as_str());
        self.detail_lines = match network_recovery_disarm(&id) {
            Ok(lines) => lines,
            Err(error) => error_lines(&error),
        };
        self.view = View::Detail;
    }

    /// Handle Enter in the input view. Account modify is a three-step form
    /// (username, field, value); every other mutation collects one value and
    /// proceeds directly to plan building.
    fn submit_input(&mut self) {
        match self.input_kind {
            Some(MutationKind::ModifyUserStart) => {
                self.modify_name = std::mem::take(&mut self.input);
                self.input_kind = Some(MutationKind::ModifyUserField);
            }
            Some(MutationKind::ModifyUserField) => {
                let field = std::mem::take(&mut self.input);
                let kind = match field.as_str() {
                    "gecos" => Some(MutationKind::ModifyUserValue("gecos")),
                    "home" => Some(MutationKind::ModifyUserValue("home")),
                    "shell" => Some(MutationKind::ModifyUserValue("shell")),
                    _ => None,
                };
                match kind {
                    Some(kind) => self.input_kind = Some(kind),
                    None => {
                        self.input_kind = None;
                        self.detail_title = "accounts user modify".to_string();
                        self.detail_lines = error_lines(&ServctlError::invalid_input(
                            "modify field must be gecos, home, or shell",
                        ));
                        self.view = View::Detail;
                    }
                }
            }
            _ => self.submit_plan(),
        }
    }

    /// Build a typed plan for the pending mutation through the same backend
    /// the CLI uses and render it for explicit confirmation. Planning errors
    /// render exactly like CLI error envelopes and never reach execution.
    fn submit_plan(&mut self) {
        let value = std::mem::take(&mut self.input);
        let Some(kind) = self.input_kind.take() else {
            self.view = View::List;
            return;
        };
        self.pending_reconcile = None;
        self.pending_network_disarm = None;
        let result = match kind {
            MutationKind::HostnameSet => HostnameBackend::new().plan_set(&value),
            MutationKind::ServiceAction(action) => {
                SystemdMutationBackend::new().plan_unit_action(action, &value)
            }
            MutationKind::CreateUser => {
                AccountsMutationBackend::new().plan_create_user(CreateUserParams {
                    name: value,
                    ..Default::default()
                })
            }
            MutationKind::CreateGroup => {
                AccountsMutationBackend::new().plan_create_group(CreateGroupParams {
                    name: value,
                    ..Default::default()
                })
            }
            MutationKind::ModifyUserValue(field) => {
                let mut params = ModifyUserParams {
                    name: self.modify_name.clone(),
                    ..Default::default()
                };
                match field {
                    "gecos" => params.gecos = Some(value),
                    "home" => params.home = Some(value),
                    _ => params.shell = Some(value),
                }
                AccountsMutationBackend::new().plan_modify_user(params)
            }
            MutationKind::ModifyUserStart | MutationKind::ModifyUserField => {
                self.detail_title = kind.title();
                self.detail_lines =
                    error_lines(&ServctlError::internal("modify form step was skipped"));
                self.view = View::Detail;
                return;
            }
            // Network mutations — parse space-separated parameters
            MutationKind::NetworkAddressSet => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <interface> <address> (e.g. ens3 192.0.2.10/24)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                NetworkMutationBackend::new().plan_address(NetworkAddressParams {
                    interface: parts[0].to_string(),
                    address: parts[1].to_string(),
                })
            }
            MutationKind::NetworkRouteSet => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <interface> <destination> <gateway> (e.g. ens3 default 192.0.2.1)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                NetworkMutationBackend::new().plan_route(NetworkRouteParams {
                    interface: parts[0].to_string(),
                    destination: parts[1].to_string(),
                    gateway: parts[2].to_string(),
                })
            }
            MutationKind::NetworkDnsSet => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <interface> <nameserver> (e.g. ens3 192.0.2.53)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                NetworkMutationBackend::new().plan_dns(NetworkDnsParams {
                    interface: parts[0].to_string(),
                    nameserver: parts[1].to_string(),
                })
            }
            MutationKind::FirewallRuleAdd => {
                let parts: Vec<&str> = value.splitn(3, ' ').collect();
                if parts.len() != 3 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <table> <chain> <rule> (e.g. inet filter 'ip dport 443 accept')",
                    ));
                    self.view = View::Detail;
                    return;
                }
                FirewallMutationBackend::new().plan_add(FirewallRuleAddParams {
                    table: parts[0].to_string(),
                    chain: parts[1].to_string(),
                    rule: parts[2].to_string(),
                })
            }
            MutationKind::FirewallRuleRemove => {
                let parts: Vec<&str> = value.splitn(3, ' ').collect();
                if parts.len() != 3 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <table> <chain> <rule>",
                    ));
                    self.view = View::Detail;
                    return;
                }
                FirewallMutationBackend::new().plan_remove(FirewallRuleRemoveParams {
                    table: parts[0].to_string(),
                    chain: parts[1].to_string(),
                    rule: parts[2].to_string(),
                })
            }
            MutationKind::BridgeCreate => {
                VirtualDeviceMutationBackend::new().plan_create(VirtualDeviceCreateParams {
                    kind: "bridge".to_string(),
                    name: value,
                    properties: Default::default(),
                })
            }
            MutationKind::BridgeDelete => {
                VirtualDeviceMutationBackend::new().plan_delete(VirtualDeviceDeleteParams {
                    kind: "bridge".to_string(),
                    name: value,
                })
            }
            MutationKind::VlanCreate => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <name> <vlan_id> (e.g. vlan10 10)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                let mut properties = std::collections::BTreeMap::new();
                properties.insert("vlan_id".to_string(), parts[1].to_string());
                VirtualDeviceMutationBackend::new().plan_create(VirtualDeviceCreateParams {
                    kind: "vlan".to_string(),
                    name: parts[0].to_string(),
                    properties,
                })
            }
            MutationKind::VlanDelete => {
                VirtualDeviceMutationBackend::new().plan_delete(VirtualDeviceDeleteParams {
                    kind: "vlan".to_string(),
                    name: value,
                })
            }
            MutationKind::BondCreate => {
                VirtualDeviceMutationBackend::new().plan_create(VirtualDeviceCreateParams {
                    kind: "bond".to_string(),
                    name: value,
                    properties: Default::default(),
                })
            }
            MutationKind::BondDelete => {
                VirtualDeviceMutationBackend::new().plan_delete(VirtualDeviceDeleteParams {
                    kind: "bond".to_string(),
                    name: value,
                })
            }
            MutationKind::NetworkRecoveryDisarm => {
                self.prepare_network_disarm(&value);
                return;
            }
            // Storage mutations — simple ones use space-separated parameters
            MutationKind::StorageMount => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <device> <mountpoint> (e.g. /dev/sdb1 /mnt/data)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                StorageMutationBackend::new().plan_mount(parts[0], parts[1])
            }
            MutationKind::StorageUnmount => StorageMutationBackend::new().plan_unmount(&value),
            MutationKind::StorageFstabAdd => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <device> <mountpoint> (e.g. /dev/sdb1 /mnt/data)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                StorageFstabBackend::new().plan_add(parts[0], parts[1])
            }
            MutationKind::StorageFstabRemove => StorageFstabBackend::new().plan_remove(&value),
            MutationKind::StorageFormat => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <device> <filesystem> (e.g. /dev/sdb1 ext4)",
                    ));
                    self.view = View::Detail;
                    return;
                }
                StorageMutationBackend::new().plan_format(parts[0], parts[1])
            }
            MutationKind::StoragePartitionCreate => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if !(2..=4).contains(&parts.len()) {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <device> <size_bytes> [start_sector] [partition_type]",
                    ));
                    self.view = View::Detail;
                    return;
                }
                let size_bytes = match parts[1].parse::<u64>() {
                    Ok(value) => value,
                    Err(_) => {
                        self.detail_title = kind.title();
                        self.detail_lines = error_lines(&ServctlError::invalid_input(
                            "size_bytes must be a positive integer",
                        ));
                        self.view = View::Detail;
                        return;
                    }
                };
                let start_sector = if parts.len() > 2 {
                    match parts[2].parse::<u64>() {
                        Ok(value) => Some(value),
                        Err(_) => {
                            self.detail_title = kind.title();
                            self.detail_lines = error_lines(&ServctlError::invalid_input(
                                "start_sector must be an integer",
                            ));
                            self.view = View::Detail;
                            return;
                        }
                    }
                } else {
                    None
                };
                let partition_type = parts.get(3).map(|value| value.to_string());
                StoragePartitionBackend::new().plan_create(
                    parts[0],
                    size_bytes,
                    start_sector,
                    partition_type.as_deref(),
                )
            }
            MutationKind::StoragePartitionDelete => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines =
                        error_lines(&ServctlError::invalid_input("usage: <device> <partition>"));
                    self.view = View::Detail;
                    return;
                }
                let partition = match parts[1].parse::<u32>() {
                    Ok(value) => value,
                    Err(_) => {
                        self.detail_title = kind.title();
                        self.detail_lines = error_lines(&ServctlError::invalid_input(
                            "partition must be an integer",
                        ));
                        self.view = View::Detail;
                        return;
                    }
                };
                StoragePartitionBackend::new().plan_delete(parts[0], partition)
            }
            MutationKind::StorageQuotaSet => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 7 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <target> <user|group> <name> <block_soft> <block_hard> <inode_soft> <inode_hard>",
                    ));
                    self.view = View::Detail;
                    return;
                }
                let principal_kind = match parts[1] {
                    "user" => PrincipalKind::User,
                    "group" => PrincipalKind::Group,
                    _ => {
                        self.detail_title = kind.title();
                        self.detail_lines = error_lines(&ServctlError::invalid_input(
                            "principal kind must be user or group",
                        ));
                        self.view = View::Detail;
                        return;
                    }
                };
                let (Ok(block_soft), Ok(block_hard), Ok(inode_soft), Ok(inode_hard)) = (
                    parts[3].parse::<u64>(),
                    parts[4].parse::<u64>(),
                    parts[5].parse::<u64>(),
                    parts[6].parse::<u64>(),
                ) else {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "quota limits must be integers",
                    ));
                    self.view = View::Detail;
                    return;
                };
                StorageQuotaBackend::new().plan_set(
                    parts[0],
                    principal_kind,
                    parts[2],
                    QuotaLimits {
                        block_soft,
                        block_hard,
                        inode_soft,
                        inode_hard,
                    },
                )
            }
            MutationKind::StorageSubvolumeCreate => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines =
                        error_lines(&ServctlError::invalid_input("usage: <target> <name>"));
                    self.view = View::Detail;
                    return;
                }
                StorageSubvolumeBackend::new().plan_create(
                    SUBVOLUME_CREATE_OPERATION,
                    parts[0],
                    parts[1],
                    None,
                )
            }
            MutationKind::StorageSubvolumeDelete => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 2 {
                    self.detail_title = kind.title();
                    self.detail_lines =
                        error_lines(&ServctlError::invalid_input("usage: <target> <name>"));
                    self.view = View::Detail;
                    return;
                }
                StorageSubvolumeBackend::new().plan_delete(
                    SUBVOLUME_DELETE_OPERATION,
                    parts[0],
                    parts[1],
                    None,
                    false,
                )
            }
            MutationKind::StorageSnapshotCreate => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <target> <source> <name>",
                    ));
                    self.view = View::Detail;
                    return;
                }
                StorageSubvolumeBackend::new().plan_create(
                    SNAPSHOT_CREATE_OPERATION,
                    parts[0],
                    parts[2],
                    Some(parts[1]),
                )
            }
            MutationKind::StorageSnapshotDelete => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <target> <source> <name>",
                    ));
                    self.view = View::Detail;
                    return;
                }
                StorageSubvolumeBackend::new().plan_delete(
                    SNAPSHOT_DELETE_OPERATION,
                    parts[0],
                    parts[2],
                    Some(parts[1]),
                    false,
                )
            }
            // Package mutations
            MutationKind::PackagesRefresh => PackagesMutationBackend::new().plan_refresh(),
            MutationKind::PackagesInstall => PackagesMutationBackend::new().plan_install(&value),
            MutationKind::PackagesUpgrade => PackagesMutationBackend::new().plan_upgrade(&value),
            MutationKind::PackagesRepositoryRemove => {
                PackagesRepositoryBackend::new().plan_remove(&value)
            }
            MutationKind::PackagesRepositoryAdd => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() < 5 {
                    self.detail_title = kind.title();
                    self.detail_lines = error_lines(&ServctlError::invalid_input(
                        "usage: <name> <uri> <suite> <keyring> <components...>",
                    ));
                    self.view = View::Detail;
                    return;
                }
                let components = parts[4..].join(" ");
                PackagesRepositoryBackend::new().plan_add(
                    parts[0],
                    parts[1],
                    parts[2],
                    &components,
                    parts[3],
                )
            }
            // Account deletions
            MutationKind::AccountsUserDelete => {
                AccountsMutationBackend::new().plan_delete_user(DeleteUserParams {
                    name: value,
                    remove_home: false,
                })
            }
            MutationKind::AccountsGroupDelete => {
                AccountsMutationBackend::new().plan_delete_group(DeleteGroupParams { name: value })
            }
            MutationKind::OperationsShow => {
                self.show_operation(&value);
                return;
            }
            MutationKind::OperationsRecover => recovery_plan_for_operation(&value),
            MutationKind::OperationsReconcile => {
                self.prepare_reconcile(&value);
                return;
            }
            // API servers are long-running processes and remain CLI-only for now.
            MutationKind::ApiServe | MutationKind::ApiServeHttp | MutationKind::ApiServeHttps => {
                self.detail_title = kind.title();
                self.detail_lines = error_lines(&ServctlError::unsupported(format!(
                    "{} is a long-running service; use the servctl CLI or a service manager",
                    kind.title()
                )));
                self.view = View::Detail;
                return;
            }
        };
        match result {
            Ok(plan) => {
                let destructive = plan.confirmation == ConfirmationPolicy::Destructive;
                let operation_type = plan.operation_type.clone();
                self.detail_lines = plan_lines(&plan);
                if matches!(
                    kind,
                    MutationKind::StorageSubvolumeDelete | MutationKind::StorageSnapshotDelete
                ) {
                    self.detail_lines
                        .push("Recovery material is staged only after confirmation.".to_string());
                }
                self.pending = Some(PendingMutation { kind, plan });
                self.input.clear();
                if destructive {
                    self.input_kind = Some(kind);
                    self.detail_title = format!(
                        "destructive confirmation: {operation_type} — type 'destructive-yes'"
                    );
                    self.view = View::DestructiveConfirm;
                } else {
                    self.detail_title =
                        format!("confirm: {operation_type} — Enter applies, Esc cancels");
                    self.view = View::Plan;
                }
            }
            Err(error) => {
                self.detail_title = format!("plan preview: {}", kind.title());
                self.detail_lines = error_lines(&error);
                self.view = View::Detail;
            }
        }
    }

    /// Apply the confirmed plan through the same mutation engine, principal
    /// capabilities, and digest-bound confirmation token as the CLI. Standard
    /// plans use Enter; destructive plans additionally require the literal
    /// destructive-yes phrase on their dedicated confirmation screen.
    fn apply_mutation(&mut self, destructive_confirmed: bool) {
        let Some(pending) = self.pending.clone() else {
            self.view = View::List;
            return;
        };
        if pending.plan.confirmation == ConfirmationPolicy::Destructive && !destructive_confirmed {
            self.input_kind = Some(pending.kind);
            self.detail_title = format!(
                "destructive confirmation: {} — type 'destructive-yes'",
                pending.plan.operation_type
            );
            self.view = View::DestructiveConfirm;
            return;
        }
        let pending = self.pending.take().expect("pending mutation checked above");
        self.input_kind = None;
        self.input.clear();
        let plan = match prepare_confirmed_plan(pending.kind, pending.plan) {
            Ok(plan) => plan,
            Err(error) => {
                self.detail_title = format!("plan preparation: {}", pending.kind.title());
                self.detail_lines = error_lines(&error);
                self.view = View::Detail;
                return;
            }
        };
        self.detail_title = format!("result: {}", plan.operation_type);
        let result = self.execute_pending(&pending.kind, &plan, destructive_confirmed);
        self.detail_lines = match result {
            Ok(report) => report_lines(&report),
            Err(error) => error_lines(&error),
        };
        self.view = View::Detail;
    }

    fn execute_pending(
        &self,
        kind: &MutationKind,
        plan: &OperationPlan,
        destructive_confirmed: bool,
    ) -> Result<OperationReport, ServctlError> {
        let capability = match kind {
            MutationKind::OperationsRecover => {
                MutationFlavor::from_operation_type(&plan.operation_type)?.capability()
            }
            _ => kind.capability(),
        };
        let principal = current_principal([capability])?;
        let requester = principal.requester()?;
        let now = now_unix();
        let mut token = confirmation_token_for_plan(plan, requester, now, destructive_confirmed)?;
        let system = SystemInfoBackend::new();
        let packages = PackageStatusBackend::new();
        let services = SystemdBackend::new();
        let accounts = AccountsBackend::new();
        let network = NetworkBackend::new();
        let storage = StorageBackend::new();
        let context = LocalReadContext::new(
            ReadBackends {
                system: &system,
                packages: &packages,
                services: &services,
                accounts: &accounts,
                network: &network,
                storage: &storage,
            },
            [capability],
        );
        let correlation_id = CorrelationId::new();
        match kind {
            MutationKind::HostnameSet => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    HostnameBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::ServiceAction(_) => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    SystemdMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::CreateUser
            | MutationKind::CreateGroup
            | MutationKind::ModifyUserStart
            | MutationKind::ModifyUserField
            | MutationKind::ModifyUserValue(_) => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    AccountsMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::NetworkAddressSet
            | MutationKind::NetworkRouteSet
            | MutationKind::NetworkDnsSet => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    NetworkMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::FirewallRuleAdd | MutationKind::FirewallRuleRemove => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    FirewallMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::BridgeCreate
            | MutationKind::BridgeDelete
            | MutationKind::VlanCreate
            | MutationKind::VlanDelete
            | MutationKind::BondCreate
            | MutationKind::BondDelete => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    VirtualDeviceMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::NetworkRecoveryDisarm => Err(ServctlError::internal(
                "network recovery-disarm requires its confirmation view",
            )),
            MutationKind::StorageMount | MutationKind::StorageUnmount => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    StorageMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::StorageFstabAdd | MutationKind::StorageFstabRemove => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    StorageFstabBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::StorageFormat => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    StorageMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::StoragePartitionCreate | MutationKind::StoragePartitionDelete => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    StoragePartitionBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::StorageQuotaSet => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    StorageQuotaBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::StorageSubvolumeCreate
            | MutationKind::StorageSubvolumeDelete
            | MutationKind::StorageSnapshotCreate
            | MutationKind::StorageSnapshotDelete => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    StorageSubvolumeBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::PackagesRefresh
            | MutationKind::PackagesInstall
            | MutationKind::PackagesUpgrade => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    PackagesMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::PackagesRepositoryRemove | MutationKind::PackagesRepositoryAdd => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    PackagesRepositoryBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::AccountsUserDelete | MutationKind::AccountsGroupDelete => {
                let mut engine = servctl_core::MutationEngine::new(
                    FileOperationStore::new(FileStatePaths::default()),
                    AccountsMutationBackend::new(),
                );
                engine.execute(
                    plan.clone(),
                    &context,
                    &principal,
                    &mut token,
                    now.saturating_add(1),
                    correlation_id,
                )
            }
            MutationKind::OperationsRecover => {
                recover_operation(plan, &context, &principal, &mut token, now, correlation_id)
            }
            MutationKind::OperationsShow | MutationKind::OperationsReconcile => Err(
                ServctlError::internal("operation management action was not confirmed"),
            ),
            MutationKind::ApiServe | MutationKind::ApiServeHttp | MutationKind::ApiServeHttps => {
                Err(ServctlError::internal(
                    "API servers are long-running processes and remain CLI-only",
                ))
            }
        }
    }

    pub fn render(&self, frame: &mut Frame, list_state: &mut ListState) {
        match self.view {
            View::List => self.render_list(frame, list_state),
            View::Detail
            | View::Plan
            | View::ReconcileConfirm
            | View::NetworkDisarmConfirm
            | View::Search => {
                let area = Layout::vertical([Constraint::Min(3), Constraint::Length(3)])
                    .split(frame.area());
                let detail = Paragraph::new(self.detail_lines.join("\n")).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(self.detail_title.clone()),
                );
                frame.render_widget(detail, area[0]);
                let footer_text = if self.view == View::Plan {
                    "Enter apply · Esc cancel"
                } else if self.view == View::ReconcileConfirm {
                    "Enter reconcile · Esc cancel"
                } else if self.view == View::NetworkDisarmConfirm {
                    "Enter disarm · Esc cancel"
                } else if self.view == View::Search {
                    "Type to filter · Enter apply · Esc clear"
                } else {
                    "Esc back · / search · q quit"
                };
                let footer = Paragraph::new(footer_text)
                    .block(Block::default().borders(Borders::ALL).title("help"));
                frame.render_widget(footer, area[1]);
                // Show search query in the detail title when searching
                if self.view == View::Search {
                    let search_title =
                        format!("{} [filter: {}]", self.detail_title, self.search_query);
                    let search_block = Paragraph::new(self.detail_lines.join("\n"))
                        .block(Block::default().borders(Borders::ALL).title(search_title));
                    frame.render_widget(search_block, area[0]);
                }
            }
            View::DestructiveConfirm => {
                let area = Layout::vertical([
                    Constraint::Min(3),
                    Constraint::Length(3),
                    Constraint::Length(3),
                ])
                .split(frame.area());
                let mut lines = self.detail_lines.clone();
                lines.push(String::new());
                lines.push(
                    "DESTRUCTIVE OPERATION — this change may not be automatically reversible."
                        .to_string(),
                );
                let detail = Paragraph::new(lines.join("\n")).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(self.detail_title.clone()),
                );
                frame.render_widget(detail, area[0]);
                let input = Paragraph::new(format!("destructive-yes: {}_", self.input))
                    .block(Block::default().borders(Borders::ALL).title("confirmation"));
                frame.render_widget(input, area[1]);
                let footer = Paragraph::new("Enter confirm · Esc cancel")
                    .block(Block::default().borders(Borders::ALL).title("help"));
                frame.render_widget(footer, area[2]);
            }
            View::Input => {
                let area = Layout::vertical([Constraint::Length(3), Constraint::Length(3)])
                    .split(frame.area());
                let (label, title) = match self.input_kind {
                    Some(MutationKind::HostnameSet) => (
                        "hostname",
                        "system hostname set — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::ServiceAction(action)) => (
                        "unit",
                        format!("system services {action} — Enter for plan · Esc cancel"),
                    ),
                    Some(MutationKind::CreateUser) => (
                        "username",
                        "accounts user create — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::CreateGroup) => (
                        "group",
                        "accounts group create — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::ModifyUserStart) => (
                        "username",
                        "accounts user modify — username, Enter for next · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::ModifyUserField) => (
                        "field",
                        "accounts user modify — gecos/home/shell, Enter for next · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::ModifyUserValue(field)) => (
                        field,
                        format!(
                            "accounts user modify — new {field} value, Enter for plan · Esc cancel"
                        ),
                    ),
                    Some(MutationKind::NetworkAddressSet) => (
                        "interface address",
                        "network address set — '<interface> <address>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::NetworkRouteSet) => (
                        "interface destination gateway",
                        "network route set — '<interface> <destination> <gateway>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::NetworkDnsSet) => (
                        "interface nameserver",
                        "network dns set — '<interface> <nameserver>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::FirewallRuleAdd) => (
                        "table chain rule",
                        "network firewall rule add — '<table> <chain> <rule>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::FirewallRuleRemove) => (
                        "table chain rule",
                        "network firewall rule remove — '<table> <chain> <rule>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::BridgeCreate) => (
                        "name",
                        "network bridge create — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::BridgeDelete) => (
                        "name",
                        "network bridge delete — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::VlanCreate) => (
                        "name vlan_id",
                        "network vlan create — '<name> <vlan_id>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::VlanDelete) => (
                        "name",
                        "network vlan delete — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::BondCreate) => (
                        "name",
                        "network bond create — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::BondDelete) => (
                        "name",
                        "network bond delete — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::NetworkRecoveryDisarm) => (
                        "operation-id",
                        "network recovery-disarm — Enter for confirmation · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::StorageMount) => (
                        "device mountpoint",
                        "storage mount — '<device> <mountpoint>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::StorageUnmount) => (
                        "mountpoint",
                        "storage unmount — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::StorageFstabAdd) => (
                        "device mountpoint",
                        "storage fstab add — '<device> <mountpoint>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::StorageFstabRemove) => (
                        "mountpoint",
                        "storage fstab remove — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::StorageFormat) => (
                        "device filesystem",
                        "storage format — '<device> <filesystem>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::StoragePartitionCreate) => (
                        "device size_bytes [start_sector] [partition_type]",
                        "storage partition create — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::StoragePartitionDelete) => (
                        "device partition",
                        "storage partition delete — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::StorageQuotaSet) => (
                        "target user|group name block_soft block_hard inode_soft inode_hard",
                        "storage quota set — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::StorageSubvolumeCreate)
                    | Some(MutationKind::StorageSubvolumeDelete) => (
                        "target name",
                        "storage subvolume — '<target> <name>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::StorageSnapshotCreate)
                    | Some(MutationKind::StorageSnapshotDelete) => (
                        "target source name",
                        "storage snapshot — '<target> <source> <name>', Enter for plan · Esc cancel"
                            .to_string(),
                    ),
                    Some(MutationKind::PackagesRefresh) => (
                        "value",
                        "packages refresh — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::PackagesInstall) => (
                        "package",
                        "packages install — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::PackagesUpgrade) => (
                        "package",
                        "packages upgrade — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::PackagesRepositoryRemove) => (
                        "name",
                        "packages repository remove — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::PackagesRepositoryAdd) => (
                        "name uri suite keyring components...",
                        "packages repository add — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::AccountsUserDelete) => (
                        "username",
                        "accounts user delete — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::AccountsGroupDelete) => (
                        "group",
                        "accounts group delete — Enter for plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::OperationsShow) => (
                        "operation-id",
                        "operations show — Enter for details · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::OperationsRecover) => (
                        "operation-id",
                        "operations recover — Enter for recovery plan · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::OperationsReconcile) => (
                        "operation-id",
                        "operations reconcile — Enter for confirmation · Esc cancel".to_string(),
                    ),
                    Some(MutationKind::ApiServe)
                    | Some(MutationKind::ApiServeHttp)
                    | Some(MutationKind::ApiServeHttps) => (
                        "value",
                        "use the servctl CLI for this long-running operation".to_string(),
                    ),
                    None => ("value", "input".to_string()),
                };
                let input = Paragraph::new(format!("{label}: {}_", self.input))
                    .block(Block::default().borders(Borders::ALL).title(title));
                frame.render_widget(input, area[0]);
                let footer_text = match self.input_kind {
                    Some(MutationKind::OperationsShow) => "Enter details · Esc cancel",
                    Some(MutationKind::OperationsReconcile) => "Enter reconcile · Esc cancel",
                    Some(MutationKind::NetworkRecoveryDisarm) => "Enter confirmation · Esc cancel",
                    _ => "Enter plan · Esc cancel",
                };
                let footer = Paragraph::new(footer_text)
                    .block(Block::default().borders(Borders::ALL).title("help"));
                frame.render_widget(footer, area[1]);
            }
        }
    }

    fn render_list(&self, frame: &mut Frame, list_state: &mut ListState) {
        let area = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(frame.area());
        let header = Paragraph::new(format!("servctl-tui {}", self.version))
            .style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
            .block(Block::default().borders(Borders::ALL).title("servctl"));
        frame.render_widget(header, area[0]);
        let (rows, operation_rows) = operation_list_model();
        let items: Vec<ListItem> = rows
            .into_iter()
            .map(|row| match row {
                OperationListRow::Category(title) => ListItem::new(title).style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                OperationListRow::Operation(text) => ListItem::new(text),
            })
            .collect();
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Operations"))
            .highlight_style(
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );
        let selected_row = operation_rows.get(self.selected).copied().unwrap_or(0);
        list_state.select(Some(selected_row));
        frame.render_stateful_widget(list, area[1], list_state);
        let footer_text = if self.status.is_empty() {
            "Up/Down move · Enter select · q/Esc quit".to_string()
        } else {
            self.status.clone()
        };
        let footer =
            Paragraph::new(footer_text).block(Block::default().borders(Borders::ALL).title("help"));
        frame.render_widget(footer, area[2]);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Build the TUI principal with per-command capabilities, mirroring the CLI.
/// The mutation engine still enforces the plan's required capability set and
/// root/sudo privilege level.
fn current_principal(
    capabilities: impl IntoIterator<Item = Capability>,
) -> Result<Principal, ServctlError> {
    let real_uid = unsafe { libc::getuid() };
    let effective_uid = unsafe { libc::geteuid() };
    let invoking = unsafe {
        let entry = libc::getpwuid(real_uid);
        if entry.is_null() || (*entry).pw_name.is_null() {
            IdentityAttribution::Unknown
        } else {
            IdentityAttribution::Attributed(
                CStr::from_ptr((*entry).pw_name)
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    };
    Ok(Principal::new(effective_uid, invoking, capabilities))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};
    use servctl_core::RiskClass;

    fn confirmation_test_plan(confirmation: ConfirmationPolicy, risk: RiskClass) -> OperationPlan {
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::parse("123e4567-e89b-12d3-a456-426614174000")
                .unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![servctl_core::PlannedChange {
                resource_key: "etc/hostname".to_string(),
                action: "set".to_string(),
                before_digest: "b".repeat(64),
                after_digest: "c".repeat(64),
                summary: "set hostname".to_string(),
            }],
            resource_keys: vec!["etc/hostname".to_string()],
            preconditions: vec![servctl_core::StateFingerprint {
                resource_key: "etc/hostname".to_string(),
                digest: "b".repeat(64),
            }],
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: servctl_core::PrivilegeLevel::RootOrSudo,
            risk,
            verification: servctl_core::VerificationPolicy::NativeReadback,
            recovery: servctl_core::RecoveryPolicy::RestorePreviousState,
            confirmation,
            summary: "set hostname".to_string(),
            plan_digest: String::new(),
        }
        .bind()
        .unwrap()
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn render_to_string_sized(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = ListState::default();
        terminal
            .draw(|frame| app.render(frame, &mut state))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content().iter().map(|cell| cell.symbol()).collect()
    }

    fn render_to_string(app: &App) -> String {
        render_to_string_sized(app, 70, 20)
    }

    #[test]
    fn renders_version_and_operations() {
        let app = App::new("0.1.0");
        let text = render_to_string(&app);
        assert!(
            text.contains("servctl-tui 0.1.0"),
            "missing version: {text}"
        );
        // Check that the operations list is rendered with expected entries
        // (only the first ~10 items are visible in the viewport)
        assert!(text.contains("system"), "missing system operations: {text}");
        assert!(
            text.contains("hostname"),
            "missing hostname operation: {text}"
        );
    }

    #[test]
    fn navigation_clamps_and_select_shows_cli_hint() {
        let mut app = App::new("0.1.0");
        app.previous();
        assert_eq!(app.selected, 0);
        for _ in 0..ordered_operations().len() {
            app.next();
        }
        assert_eq!(
            app.selected,
            ordered_operations().len() - 1,
            "selection must clamp"
        );
        // Doctor remains a composition entry without a read operation, so it
        // keeps the CLI hint instead of executing through the read engine.
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "doctor")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert!(app.status.contains("servctl CLI"), "missing CLI hint");
        assert!(app.status.contains("doctor"), "wrong operation selected");
    }

    #[test]
    fn read_operation_selection_executes_through_shared_engine() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "system info")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Detail);
        assert_eq!(app.detail_title, "system.info");
        let rendered = app.detail_lines.join("\n");
        assert!(rendered.contains("Hostname:"), "missing output: {rendered}");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
    }

    #[test]
    fn read_operation_mapping_covers_every_read_entry() {
        for (id, expected) in [
            ("system info", ReadOperation::SystemInfo),
            ("packages status", ReadOperation::PackagesStatus),
            ("packages repositories", ReadOperation::PackagesRepositories),
            ("system services", ReadOperation::SystemServices),
            ("accounts directory", ReadOperation::Accounts),
            ("network interfaces", ReadOperation::NetworkInterfaces),
            ("network routes", ReadOperation::NetworkRoutes),
            ("network dns", ReadOperation::NetworkDns),
            ("network firewall", ReadOperation::NetworkFirewall),
            (
                "network virtual-devices",
                ReadOperation::NetworkVirtualDevices,
            ),
            ("storage block devices", ReadOperation::StorageBlockDevices),
            ("storage mounts", ReadOperation::StorageMounts),
            ("storage swaps", ReadOperation::StorageSwaps),
            ("storage quotas", ReadOperation::StorageQuotas),
            ("storage subvolumes", ReadOperation::StorageSubvolumes),
        ] {
            assert_eq!(read_operation_for_id(id), Some(expected));
        }
        for id in [
            "system hostname set",
            "operations history",
            "system services start",
            "accounts user create",
            "nonexistent",
        ] {
            assert_eq!(read_operation_for_id(id), None);
        }
    }

    #[test]
    fn quit_keys_exit_the_application() {
        let mut app = App::new("0.1.0");
        assert!(app.handle_key_event(key(KeyCode::Char('q'))));
        assert!(app.quit);
        let mut app = App::new("0.1.0");
        assert!(app.handle_key_event(key(KeyCode::Esc)));
        assert!(app.quit);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let mut app = App::new("0.1.0");
        assert!(app.handle_key_event(ctrl_c));
        assert!(app.quit);
    }

    #[test]
    fn crossterm_keys_map_to_actions() {
        assert_eq!(Key::from_crossterm(key(KeyCode::Char('q'))), Key::Quit);
        assert_eq!(Key::from_crossterm(key(KeyCode::Esc)), Key::Quit);
        assert_eq!(Key::from_crossterm(key(KeyCode::Down)), Key::Next);
        assert_eq!(Key::from_crossterm(key(KeyCode::Char('k'))), Key::Previous);
        assert_eq!(Key::from_crossterm(key(KeyCode::Enter)), Key::Select);
        assert_eq!(Key::from_crossterm(key(KeyCode::F(1))), Key::Other);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(Key::from_crossterm(ctrl_c), Key::Quit);
    }

    #[test]
    fn hostname_set_opens_input_and_escape_cancels() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "system hostname set")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Input);
        app.handle_key_event(key(KeyCode::Char('a')));
        app.handle_key_event(key(KeyCode::Char('-')));
        app.handle_key_event(key(KeyCode::Char('1')));
        assert_eq!(app.input, "a-1");
        app.handle_key_event(key(KeyCode::Backspace));
        assert_eq!(app.input, "a-");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.input.is_empty());
    }

    #[test]
    fn plan_preview_renders_detail_and_escape_returns() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "system hostname set")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        for c in "servctl-test".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        // Planning is read-only: a valid plan reaches the confirmation view
        // with a pending plan; a host state error renders as a typed detail.
        // Either way Escape returns to the list without applying anything.
        match app.view {
            View::Plan => {
                assert!(app.pending.is_some());
                assert!(
                    app.detail_title.contains("confirm"),
                    "missing confirm title: {}",
                    app.detail_title
                );
                let text = render_to_string(&app);
                assert!(text.contains("confirm"), "missing detail title: {text}");
            }
            View::Detail => {
                assert!(app.pending.is_none());
                assert!(!app.detail_lines.is_empty());
            }
            other => panic!("unexpected view after planning: {other:?}"),
        }
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.pending.is_none());
    }

    #[test]
    fn mutation_kind_mapping_covers_hostname_and_service_entries() {
        assert_eq!(
            MutationKind::from_id("system hostname set"),
            Some(MutationKind::HostnameSet)
        );
        for (id, action) in [
            ("system services start", "start"),
            ("system services stop", "stop"),
            ("system services restart", "restart"),
            ("system services enable", "enable"),
            ("system services disable", "disable"),
        ] {
            assert_eq!(
                MutationKind::from_id(id),
                Some(MutationKind::ServiceAction(action))
            );
        }
        assert_eq!(
            MutationKind::from_id("accounts user create"),
            Some(MutationKind::CreateUser)
        );
        assert_eq!(
            MutationKind::from_id("accounts group create"),
            Some(MutationKind::CreateGroup)
        );
        assert_eq!(
            MutationKind::from_id("accounts user modify"),
            Some(MutationKind::ModifyUserStart)
        );
        for id in [
            "system info",
            "operations history",
            "storage block devices",
            "nonexistent",
        ] {
            assert_eq!(MutationKind::from_id(id), None);
        }
    }

    #[test]
    fn service_mutation_entry_opens_input_and_escape_cancels() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "system services start")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Input);
        assert_eq!(app.input_kind, Some(MutationKind::ServiceAction("start")));
        for c in "demo.service".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        assert_eq!(app.input, "demo.service");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.input.is_empty());
        assert!(app.input_kind.is_none());
    }

    #[test]
    fn account_create_entry_opens_input_and_escape_cancels() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "accounts user create")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Input);
        assert_eq!(app.input_kind, Some(MutationKind::CreateUser));
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.input_kind.is_none());
    }

    #[test]
    fn account_modify_walks_username_field_value_steps() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "accounts user modify")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Input);
        assert_eq!(app.input_kind, Some(MutationKind::ModifyUserStart));
        for c in "alice".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.modify_name, "alice");
        assert_eq!(app.input_kind, Some(MutationKind::ModifyUserField));
        for c in "gecos".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.input_kind, Some(MutationKind::ModifyUserValue("gecos")));
        // Spaces are accepted for gecos values.
        for c in "Alice Example".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        assert_eq!(app.input, "Alice Example");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.input_kind.is_none());
    }

    #[test]
    fn account_modify_rejects_unknown_field() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "accounts user modify")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        for c in "alice".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        for c in "bogus".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Detail);
        assert!(app.input_kind.is_none());
        let text = app.detail_lines.join("\n");
        assert!(text.contains("invalid_input"), "missing error: {text}");
    }

    #[test]
    fn plan_confirmation_view_cancels_without_applying() {
        let plan = servctl_core::OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::parse("123e4567-e89b-12d3-a456-426614174000")
                .unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![servctl_core::PlannedChange {
                resource_key: "etc/hostname".to_string(),
                action: "set".to_string(),
                before_digest: "b".repeat(64),
                after_digest: "c".repeat(64),
                summary: "set hostname".to_string(),
            }],
            resource_keys: vec!["etc/hostname".to_string()],
            preconditions: vec![servctl_core::StateFingerprint {
                resource_key: "etc/hostname".to_string(),
                digest: "b".repeat(64),
            }],
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: servctl_core::PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: servctl_core::VerificationPolicy::NativeReadback,
            recovery: servctl_core::RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: "set hostname".to_string(),
            plan_digest: String::new(),
        }
        .bind()
        .unwrap();
        let mut app = App::new("0.1.0");
        app.pending = Some(PendingMutation {
            kind: MutationKind::HostnameSet,
            plan,
        });
        app.view = View::Plan;
        app.detail_title = "confirm: system hostname set".to_string();
        app.detail_lines = vec!["operation: system.hostname.set".to_string()];
        let text = render_to_string(&app);
        assert!(text.contains("Enter apply"), "missing apply footer: {text}");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.pending.is_none());
    }

    #[test]
    fn destructive_confirmation_requires_exact_phrase_and_cannot_be_bypassed() {
        let plan = confirmation_test_plan(ConfirmationPolicy::Destructive, RiskClass::Irreversible);
        let mut app = App::new("0.1.0");
        app.pending = Some(PendingMutation {
            kind: MutationKind::HostnameSet,
            plan,
        });
        app.input_kind = Some(MutationKind::HostnameSet);
        app.view = View::DestructiveConfirm;
        app.detail_title = "destructive confirmation".to_string();
        app.detail_lines = vec!["operation: system.hostname.set".to_string()];

        let text = render_to_string_sized(&app, 120, 30);
        assert!(text.contains("destructive-yes"), "missing phrase: {text}");
        assert!(text.contains("DESTRUCTIVE"), "missing warning: {text}");

        for c in "yes".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::DestructiveConfirm);
        assert!(app.pending.is_some(), "wrong phrase executed the plan");
        assert!(app.input.is_empty());

        // Even a stale ordinary plan view cannot bypass the destructive policy.
        app.view = View::Plan;
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::DestructiveConfirm);
        assert!(app.pending.is_some());
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.pending.is_none());
        assert!(app.input_kind.is_none());
    }

    #[test]
    fn confirmation_tokens_follow_the_plan_policy() {
        let standard = confirmation_test_plan(ConfirmationPolicy::Standard, RiskClass::Reversible);
        let token = confirmation_token_for_plan(&standard, "alice", 100, false).unwrap();
        assert!(!token.destructive_confirmed);

        let destructive =
            confirmation_test_plan(ConfirmationPolicy::Destructive, RiskClass::Irreversible);
        let error = confirmation_token_for_plan(&destructive, "alice", 100, false).unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::AuthorizationDenied);
        let token = confirmation_token_for_plan(&destructive, "alice", 100, true).unwrap();
        assert!(token.destructive_confirmed);
    }

    #[test]
    fn mutation_input_accepts_printable_parameter_characters() {
        let mut app = App::new("0.1.0");
        app.view = View::Input;
        app.input_kind = Some(MutationKind::StorageFormat);
        for c in "/dev/sdb1 ext4".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        assert_eq!(app.input, "/dev/sdb1 ext4");
    }

    #[test]
    fn shared_mutation_flavor_mapping_covers_operation_families() {
        for (operation_type, expected) in [
            ("system.hostname.set", MutationFlavor::Hostname),
            ("accounts.user.delete", MutationFlavor::Accounts),
            ("network.networkd.dns.set", MutationFlavor::Network),
            ("system.services.restart", MutationFlavor::Services),
            ("packages.install", MutationFlavor::Packages),
            ("storage.format.set", MutationFlavor::Storage),
            ("storage.fstab.remove", MutationFlavor::StorageFstab),
            ("storage.partition.delete", MutationFlavor::StoragePartition),
            ("storage.quota.set", MutationFlavor::StorageQuota),
            ("storage.subvolume.delete", MutationFlavor::StorageSubvolume),
            ("storage.snapshot.create", MutationFlavor::StorageSubvolume),
            (
                "packages.repository.add",
                MutationFlavor::PackagesRepository,
            ),
            ("network.bridge.create", MutationFlavor::VirtualDevice),
            ("network.firewall.rule.remove", MutationFlavor::Firewall),
        ] {
            assert_eq!(
                MutationFlavor::from_operation_type(operation_type).unwrap(),
                expected,
                "wrong backend for {operation_type}"
            );
        }
        assert!(MutationFlavor::from_operation_type("unknown.operation").is_err());
    }

    #[test]
    fn reconcile_confirmation_can_be_cancelled_without_writing() {
        let id = OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap();
        let mut app = App::new("0.1.0");
        app.pending_reconcile = Some(id);
        app.view = View::ReconcileConfirm;
        app.detail_title = "confirm: operations reconcile".to_string();
        app.detail_lines = vec!["phase: recovery_required".to_string()];
        let text = render_to_string_sized(&app, 120, 30);
        assert!(text.contains("Enter reconcile"), "missing footer: {text}");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.pending_reconcile.is_none());
    }

    #[test]
    fn network_disarm_confirmation_can_be_cancelled_without_writing() {
        let id = OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap();
        let mut app = App::new("0.1.0");
        app.pending_network_disarm = Some(id);
        app.view = View::NetworkDisarmConfirm;
        app.detail_title = "confirm: network recovery-disarm".to_string();
        app.detail_lines = vec!["phase: succeeded".to_string()];
        let text = render_to_string_sized(&app, 120, 30);
        assert!(text.contains("Enter disarm"), "missing footer: {text}");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.pending_network_disarm.is_none());
    }

    #[test]
    fn history_opens_detail_view() {
        let mut app = App::new("0.1.0");
        app.selected = ordered_operations()
            .iter()
            .position(|item| item.id == "operations history")
            .unwrap();
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Detail);
        assert!(!app.detail_lines.is_empty());
        let text = render_to_string(&app);
        assert!(text.contains("operations history"), "missing title: {text}");
    }

    #[test]
    fn detail_view_renders_typed_lines() {
        let mut app = App::new("0.1.0");
        app.view = View::Detail;
        app.detail_title = "typed detail".to_string();
        app.detail_lines = vec!["phase: recovery_required".to_string()];
        let text = render_to_string(&app);
        assert!(text.contains("typed detail"), "missing title: {text}");
        assert!(
            text.contains("phase: recovery_required"),
            "missing line: {text}"
        );
    }

    #[test]
    fn operations_are_sorted_by_category_family_and_read_first() {
        let operations = ordered_operations();
        assert!(
            operations
                .windows(2)
                .all(|pair| { operation_sort_key(&pair[0]) <= operation_sort_key(&pair[1]) })
        );
        for (read, mutation) in [
            ("system hostname", "system hostname set"),
            ("system services", "system services disable"),
            ("network routes", "network route set"),
            ("storage mounts", "storage mount"),
            ("storage mounts", "storage unmount"),
            ("storage block devices", "storage format"),
            ("storage block devices", "storage partition create"),
            ("storage quotas", "storage quota set"),
            ("storage subvolumes", "storage subvolume delete"),
            ("storage subvolumes", "storage snapshot create"),
            ("storage subvolumes", "storage snapshot delete"),
            ("packages repositories", "packages repository add"),
        ] {
            let read_index = operations.iter().position(|item| item.id == read).unwrap();
            let mutation_index = operations
                .iter()
                .position(|item| item.id == mutation)
                .unwrap();
            assert!(
                read_index < mutation_index,
                "{read} should precede {mutation}"
            );
        }
    }

    #[test]
    fn list_model_has_category_headers_and_operation_row_mapping() {
        let (rows, operation_rows) = operation_list_model();
        let categories: Vec<_> = rows
            .iter()
            .filter_map(|row| match row {
                OperationListRow::Category(title) => Some(*title),
                OperationListRow::Operation(_) => None,
            })
            .collect();
        assert_eq!(
            categories,
            vec![
                "System",
                "Network",
                "Storage",
                "Packages",
                "Accounts",
                "Operations",
                "API",
                "Diagnostics",
            ]
        );
        assert_eq!(operation_rows.len(), ordered_operations().len());
        for row_index in operation_rows {
            assert!(matches!(&rows[row_index], OperationListRow::Operation(_)));
        }
    }

    #[test]
    fn rendered_list_contains_every_category_section() {
        let app = App::new("0.1.0");
        let text = render_to_string_sized(&app, 120, 80);
        for category in [
            "System",
            "Network",
            "Storage",
            "Packages",
            "Accounts",
            "Operations",
            "API",
            "Diagnostics",
        ] {
            assert!(
                text.contains(category),
                "missing category {category}: {text}"
            );
        }
    }
}
