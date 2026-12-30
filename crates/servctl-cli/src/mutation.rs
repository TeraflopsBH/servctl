use std::collections::BTreeMap;
use std::ffi::CStr;
use std::io::IsTerminal;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use serde::Serialize;
use servctl_backends::{
    AccountsBackend, AccountsMutationBackend, CreateGroupParams, CreateUserParams,
    DeleteGroupParams, DeleteUserParams, HostnameBackend, ModifyUserParams, NetworkAddressParams,
    NetworkBackend, NetworkDnsParams, NetworkMutationBackend, NetworkRouteParams,
    PackageStatusBackend, PackagesMutationBackend, PackagesRepositoryBackend, PrincipalKind,
    QuotaLimits, SNAPSHOT_CREATE_OPERATION, SNAPSHOT_DELETE_OPERATION, SUBVOLUME_CREATE_OPERATION,
    SUBVOLUME_DELETE_OPERATION, StorageBackend, StorageFstabBackend, StorageMutationBackend,
    StoragePartitionBackend, StorageQuotaBackend, StorageSubvolumeBackend, SystemInfoBackend,
    SystemdBackend, SystemdMutationBackend,
};
use servctl_core::{
    Capability, ConfirmationPolicy, ConfirmationToken, CorrelationId, Envelope, EnvelopeContext,
    ErrorCode, FileOperationStore, FileStatePaths, IdentityAttribution, LocalReadContext,
    MutationBackend, MutationEngine, OperationId, OperationOutcome, OperationPlan, OperationReport,
    Principal, ReadBackends, ReadContext, RiskClass, ServctlError, SystemInfoReader,
    VerificationStatus, redact_sensitive_values,
};

#[derive(Debug, Subcommand)]
pub enum HostnameCommands {
    /// Preview or apply a static and kernel hostname change.
    Set(HostnameSetArgs),
}

#[derive(Debug, Args)]
pub struct HostnameSetArgs {
    /// Desired lowercase hostname.
    hostname: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum NetworkAddressCommands {
    /// Plan a persistent networkd address change (live apply remains gated).
    Set(NetworkAddressArgs),
}

#[derive(Debug, Subcommand)]
pub enum NetworkRouteCommands {
    /// Plan a persistent networkd route change (live apply remains gated).
    Set(NetworkRouteArgs),
}

#[derive(Debug, Subcommand)]
pub enum NetworkDnsCommands {
    /// Plan a persistent networkd DNS change (live apply remains gated).
    Set(NetworkDnsArgs),
}

#[derive(Debug, Subcommand)]
pub enum VirtualDeviceCommands {
    /// Create a virtual device (.netdev file).
    Create(VirtualDeviceCreateArgs),
    /// Delete a virtual device (.netdev file).
    Delete(VirtualDeviceDeleteArgs),
}

#[derive(Debug, Subcommand)]
pub enum FirewallCommands {
    /// Manage firewall rules.
    #[command(subcommand)]
    Rule(FirewallRuleCommands),
}

#[derive(Debug, Subcommand)]
pub enum FirewallRuleCommands {
    /// Add a firewall rule to the nftables config.
    Add(FirewallRuleAddArgs),
    /// Remove a firewall rule from the nftables config.
    Remove(FirewallRuleRemoveArgs),
}

#[derive(Debug, Args)]
pub struct FirewallRuleAddArgs {
    /// Table name (e.g. "inet filter").
    #[arg(long)]
    table: String,
    /// Chain name within the table.
    #[arg(long)]
    chain: String,
    /// The nftables rule specification (e.g. "ip dport 443 accept").
    rule: String,
    /// Print the plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge a destructive plan (firewall changes can sever connectivity).
    #[arg(long = "destructive-yes")]
    destructive_yes: bool,
}

#[derive(Debug, Args)]
pub struct FirewallRuleRemoveArgs {
    /// Table name.
    #[arg(long)]
    table: String,
    /// Chain name.
    #[arg(long)]
    chain: String,
    /// The nftables rule specification to remove.
    rule: String,
    /// Print the plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge a destructive plan.
    #[arg(long = "destructive-yes")]
    destructive_yes: bool,
}

#[derive(Debug, Args)]
pub struct VirtualDeviceCreateArgs {
    /// Virtual device name (1-15 alphanumeric, '-', '_', '.').
    name: String,
    /// Kind-specific properties as key=value pairs (e.g. id=10 parent=eth0).
    #[arg(long, short = 'P')]
    property: Vec<String>,
    /// Print the plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge a reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct VirtualDeviceDeleteArgs {
    /// Virtual device name.
    name: String,
    /// Print the plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge a reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct NetworkAddressArgs {
    interface: String,
    address: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct NetworkRouteArgs {
    interface: String,
    destination: String,
    gateway: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct NetworkDnsArgs {
    interface: String,
    nameserver: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum OperationsCommands {
    /// List durable operation records without reconciling them.
    List,
    /// Show one operation and its immutable intent.
    Show(OperationArgs),
    /// Recover an unresolved operation through a new linked operation.
    Recover(RecoveryArgs),
    /// Reconcile an unresolved operation without replaying native writes.
    Reconcile(OperationArgs),
}

#[derive(Debug, Args)]
pub struct OperationArgs {
    operation_id: String,
}

#[derive(Debug, Args)]
pub struct RecoveryArgs {
    operation_id: String,
    /// Print the linked recovery plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible recovery plan.
    #[arg(long)]
    yes: bool,
    /// Explicitly confirm a destructive linked recovery plan.
    #[arg(long)]
    destructive_yes: bool,
}

type Engine = MutationEngine<FileOperationStore, HostnameBackend>;
type NetworkEngine = MutationEngine<FileOperationStore, NetworkMutationBackend>;
type ServicesEngine = MutationEngine<FileOperationStore, SystemdMutationBackend>;
type PackagesEngine = MutationEngine<FileOperationStore, PackagesMutationBackend>;
type StorageEngine = MutationEngine<FileOperationStore, StorageMutationBackend>;
type FstabEngine = MutationEngine<FileOperationStore, StorageFstabBackend>;
type PartitionEngine = MutationEngine<FileOperationStore, StoragePartitionBackend>;
type QuotaEngine = MutationEngine<FileOperationStore, StorageQuotaBackend>;
type VirtualDeviceEngine =
    MutationEngine<FileOperationStore, servctl_backends::VirtualDeviceMutationBackend>;
type FirewallEngine = MutationEngine<FileOperationStore, servctl_backends::FirewallMutationBackend>;
type SubvolumeEngine = MutationEngine<FileOperationStore, StorageSubvolumeBackend>;
type RepositoryEngine = MutationEngine<FileOperationStore, PackagesRepositoryBackend>;

#[derive(Debug, Args)]
pub struct PackagesRefreshArgs {
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

/// Plan or apply an APT package list refresh (M3-04 increment 1).
pub fn execute_packages_refresh(
    args: PackagesRefreshArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = PackagesMutationBackend::new().plan_refresh()?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::PackagesSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::PackagesSet])?;
    let now = now_unix()?;
    let mut token = confirmation_token(&plan, &principal, args.yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_packages_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct PackagesMutationArgs {
    /// Debian package name.
    package: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
    /// Explicitly confirm the destructive package mutation.
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M3-04 package mutation (install or upgrade). Both are
/// destructive plans: they require `--destructive-yes` (or an interactive
/// destructive confirmation) and have no automatic rollback.
pub fn execute_packages_mutation(
    action: &str,
    args: PackagesMutationArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let backend = PackagesMutationBackend::new();
    let plan = match action {
        "install" => backend.plan_install(&args.package)?,
        "upgrade" => backend.plan_upgrade(&args.package)?,
        _ => {
            return Err(ServctlError::invalid_input(
                "unknown package mutation action",
            ));
        }
    };
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::PackagesSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::PackagesSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, args.yes, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_packages_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct PackagesRepositoryAddArgs {
    /// Repository name; servctl manages the file
    /// /etc/apt/sources.list.d/servctl-NAME.list.
    name: String,
    /// Repository URI with an explicit scheme (http, https, ftp, or file).
    uri: String,
    /// Distribution suite (for example stable).
    suite: String,
    /// One or more components (for example main contrib).
    components: Vec<String>,
    /// Existing root-owned keyring referenced through signed-by=.
    #[arg(long)]
    keyring: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive repository mutation.
    #[arg(long)]
    destructive_yes: bool,
}

#[derive(Debug, Args)]
pub struct PackagesRepositoryRemoveArgs {
    /// Repository name of a servctl-managed source file.
    name: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive repository mutation.
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M3-04 repository source addition under exact file
/// recovery (the previous state is an absent file).
pub fn execute_packages_repository_add(
    args: PackagesRepositoryAddArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let components = args.components.join(" ");
    let plan = PackagesRepositoryBackend::new().plan_add(
        &args.name,
        &args.uri,
        &args.suite,
        &components,
        &args.keyring,
    )?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::PackagesSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::PackagesSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_repository_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

/// Plan or apply one M3-04 repository source removal under exact file
/// recovery (the previous bytes are restored).
pub fn execute_packages_repository_remove(
    args: PackagesRepositoryRemoveArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = PackagesRepositoryBackend::new().plan_remove(&args.name)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::PackagesSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::PackagesSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_repository_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StorageMountArgs {
    /// Device path below /dev (for example /dev/vdb1).
    source: String,
    /// Absolute mount target path.
    target: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive storage mutation (ADR-0011).
    #[arg(long)]
    destructive_yes: bool,
}

#[derive(Debug, Args)]
pub struct StorageUnmountArgs {
    /// Absolute mount target path to unmount.
    target: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive storage mutation (ADR-0011).
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M4-S2 storage unmount mutation under the ADR-0011
/// protected-target policy and stable binding. Recovery remounts the
/// previous source.
pub fn execute_storage_unmount(
    args: StorageUnmountArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageMutationBackend::new().plan_unmount(&args.target)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_storage_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

/// Plan or apply one M4-S2 storage mount mutation under the ADR-0011
/// protected-target policy and stable target binding. Apply is
/// default-closed to the disposable test VM with virtio/loop media.
pub fn execute_storage_mount(
    args: StorageMountArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageMutationBackend::new().plan_mount(&args.source, &args.target)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_storage_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StorageFormatArgs {
    /// Partition device path below /dev to format (never a whole disk).
    source: String,
    /// Filesystem type: ext4, xfs, btrfs, or vfat.
    #[arg(long)]
    filesystem: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the irreversible format (ADR-0016).
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M4-S4 filesystem format under the ADR-0011
/// protected-target policy and the ADR-0016 irreversible recovery policy.
/// Formatting never rolls back automatically; recovery is operator-driven
/// through a new linked operation with the recorded previous filesystem.
pub fn execute_storage_format(
    args: StorageFormatArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageMutationBackend::new().plan_format(&args.source, &args.filesystem)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_storage_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StoragePartitionCreateArgs {
    /// Whole disk device path below /dev to create the partition on.
    device: String,
    /// Partition size in bytes (a positive multiple of 512).
    #[arg(long)]
    size_bytes: u64,
    /// Start sector; defaults to the first free range that fits.
    #[arg(long)]
    start_sector: Option<u64>,
    /// Partition type identifier (default 83, Linux).
    #[arg(long)]
    partition_type: Option<String>,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive partition table mutation.
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M4-S4 partition creation under the ADR-0011
/// protected-target policy and the ADR-0016 sfdisk-dump recovery policy.
pub fn execute_storage_partition_create(
    args: StoragePartitionCreateArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StoragePartitionBackend::new().plan_create(
        &args.device,
        args.size_bytes,
        args.start_sector,
        args.partition_type.as_deref(),
    )?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_partition_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StoragePartitionDeleteArgs {
    /// Whole disk device path below /dev to delete the partition from.
    device: String,
    /// Partition number to delete (1-128).
    #[arg(long)]
    partition: u32,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive partition table mutation.
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M4-S4 partition deletion under the ADR-0011
/// protected-target policy and the ADR-0016 canonical table recovery
/// policy.
pub fn execute_storage_partition_delete(
    args: StoragePartitionDeleteArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StoragePartitionBackend::new().plan_delete(&args.device, args.partition)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_partition_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StorageQuotaSetArgs {
    /// Absolute mount target of the ext4/xfs filesystem.
    target: String,
    /// Local user name whose quota limits are set.
    #[arg(long, required_unless_present = "group", conflicts_with = "group")]
    user: Option<String>,
    /// Local group name whose quota limits are set (M4-S5 increment 3).
    #[arg(long, required_unless_present = "user", conflicts_with = "user")]
    group: Option<String>,
    /// Soft block limit in 1K-blocks (0 = unlimited).
    #[arg(long)]
    block_soft: u64,
    /// Hard block limit in 1K-blocks (0 = unlimited).
    #[arg(long)]
    block_hard: u64,
    /// Soft inode limit (0 = unlimited).
    #[arg(long)]
    inode_soft: u64,
    /// Hard inode limit (0 = unlimited).
    #[arg(long)]
    inode_hard: u64,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive quota mutation.
    #[arg(long)]
    destructive_yes: bool,
}

/// Plan or apply one M4-S5 user or group quota mutation under the
/// ADR-0011 protected-target policy and the ADR-0017 previous-limits
/// recovery policy. Block limits use the native 1K-block units.
pub fn execute_storage_quota_set(
    args: StorageQuotaSetArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let (kind, name) = match (args.user, args.group) {
        (Some(user), None) => (PrincipalKind::User, user),
        (None, Some(group)) => (PrincipalKind::Group, group),
        _ => {
            return Err(ServctlError::invalid_input(
                "exactly one of --user or --group is required",
            ));
        }
    };
    let plan = StorageQuotaBackend::new().plan_set(
        &args.target,
        kind,
        &name,
        QuotaLimits {
            block_soft: args.block_soft,
            block_hard: args.block_hard,
            inode_soft: args.inode_soft,
            inode_hard: args.inode_hard,
        },
    )?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_quota_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StorageSubvolumeCreateArgs {
    /// Absolute mount target of the btrfs/zfs filesystem.
    target: String,
    /// Name of the new subvolume (no path separators).
    #[arg(long)]
    name: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct StorageSnapshotCreateArgs {
    /// Absolute mount target of the btrfs/zfs filesystem.
    target: String,
    /// Source subvolume name (btrfs, relative to the target) or source
    /// dataset name (zfs, the bound parent or one of its descendants).
    #[arg(long)]
    source: String,
    /// Name of the new snapshot.
    #[arg(long)]
    name: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct StorageSubvolumeDeleteArgs {
    /// Absolute mount target of the btrfs/zfs filesystem.
    target: String,
    /// Name of the subvolume to delete.
    #[arg(long)]
    name: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct StorageSnapshotDeleteArgs {
    /// Absolute mount target of the btrfs/zfs filesystem.
    target: String,
    /// Source subvolume name (btrfs, relative to the target) or source
    /// dataset name (zfs, the bound parent or one of its descendants).
    #[arg(long)]
    source: String,
    /// Name of the snapshot to delete.
    #[arg(long)]
    name: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

/// Plan or apply one Btrfs/ZFS subvolume creation under the ADR-0011
/// protected-target policy and the ADR-0018 recover-by-inverse policy.
pub fn execute_storage_subvolume_create(
    args: StorageSubvolumeCreateArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageSubvolumeBackend::new().plan_create(
        SUBVOLUME_CREATE_OPERATION,
        &args.target,
        &args.name,
        None,
    )?;
    execute_subvolume_plan(plan, args.dry_run, args.yes, json, context)
}

/// Plan or apply one Btrfs/ZFS snapshot creation under the ADR-0011
/// protected-target policy and the ADR-0018 recover-by-inverse policy.
pub fn execute_storage_snapshot_create(
    args: StorageSnapshotCreateArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageSubvolumeBackend::new().plan_create(
        SNAPSHOT_CREATE_OPERATION,
        &args.target,
        &args.name,
        Some(&args.source),
    )?;
    execute_subvolume_plan(plan, args.dry_run, args.yes, json, context)
}

/// Plan or apply one Btrfs/ZFS subvolume deletion under the ADR-0011
/// protected-target policy and the ADR-0018 staged send-stream recovery
/// material policy. Dry-run plans skip stream staging for a fast preview.
pub fn execute_storage_subvolume_delete(
    args: StorageSubvolumeDeleteArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageSubvolumeBackend::new().plan_delete(
        SUBVOLUME_DELETE_OPERATION,
        &args.target,
        &args.name,
        None,
        !args.dry_run,
    )?;
    execute_subvolume_plan(plan, args.dry_run, args.yes, json, context)
}

/// Plan or apply one Btrfs/ZFS snapshot deletion under the ADR-0011
/// protected-target policy and the ADR-0018 staged send-stream recovery
/// material policy. Dry-run plans skip stream staging for a fast preview.
pub fn execute_storage_snapshot_delete(
    args: StorageSnapshotDeleteArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageSubvolumeBackend::new().plan_delete(
        SNAPSHOT_DELETE_OPERATION,
        &args.target,
        &args.name,
        Some(&args.source),
        !args.dry_run,
    )?;
    execute_subvolume_plan(plan, args.dry_run, args.yes, json, context)
}

fn execute_subvolume_plan(
    plan: servctl_core::OperationPlan,
    dry_run: bool,
    yes: bool,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    if dry_run {
        return emit_plan(&plan, json);
    }
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token = mutation_confirmation_token(&plan, &principal, yes, false, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_subvolume_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct StorageFstabAddArgs {
    /// Device path below /dev or UUID= identifier for the entry source.
    source: String,
    /// Absolute mount target path for the fstab entry.
    target: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive storage mutation (ADR-0011).
    #[arg(long)]
    destructive_yes: bool,
}

#[derive(Debug, Args)]
pub struct StorageFstabRemoveArgs {
    /// Absolute mount target path of the fstab entry to remove.
    target: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Explicitly confirm the destructive storage mutation (ADR-0011).
    #[arg(long)]
    destructive_yes: bool,
}

fn fstab_mutation_context<'a>(
    context: &'a dyn ReadContext,
    system: &'a SystemInfoBackend,
    packages: &'a PackageStatusBackend,
    services: &'a SystemdBackend,
    accounts: &'a AccountsBackend,
    network: &'a NetworkBackend,
    storage: &'a StorageBackend,
) -> LocalReadContext<'a> {
    LocalReadContext::new(
        ReadBackends {
            system,
            packages,
            services,
            accounts,
            network,
            storage,
        },
        [Capability::StorageSet],
    )
    .with_config(context.config().clone())
}

/// Plan or apply one M4-S2 fstab entry addition under the ADR-0011
/// protected-target policy. Recovery restores the exact previous fstab bytes.
pub fn execute_storage_fstab_add(
    args: StorageFstabAddArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageFstabBackend::new().plan_add(&args.source, &args.target)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = fstab_mutation_context(
        context, &system, &packages, &services, &accounts, &network, &storage,
    );
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_fstab_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

/// Plan or apply one M4-S2 fstab entry removal under the ADR-0011
/// protected-target policy. Recovery restores the exact previous fstab bytes.
pub fn execute_storage_fstab_remove(
    args: StorageFstabRemoveArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = StorageFstabBackend::new().plan_remove(&args.target)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = fstab_mutation_context(
        context, &system, &packages, &services, &accounts, &network, &storage,
    );
    let principal = current_principal_with_capabilities([Capability::StorageSet])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, false, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_fstab_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Args)]
pub struct ServiceMutationArgs {
    /// systemd service unit name (for example demo.service).
    unit: String,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed recoverable plan.
    #[arg(long)]
    yes: bool,
}

/// Plan or apply one M3-03 service mutation (ADR-0013 recover-by-inverse).
pub fn execute_service_mutation(
    action: &str,
    args: ServiceMutationArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = SystemdMutationBackend::new().plan_unit_action(action, &args.unit)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::SystemServicesSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::SystemServicesSet])?;
    let now = now_unix()?;
    let mut token = confirmation_token(&plan, &principal, args.yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_services_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationFlavor {
    Hostname,
    Accounts,
    Network,
    Services,
    Packages,
    Storage,
    StorageFstab,
    StoragePartition,
    StorageQuota,
    PackagesRepository,
    VirtualDevice,
    Firewall,
}

impl MutationFlavor {
    fn from_operation_type(operation_type: &str) -> Result<Self, ServctlError> {
        match operation_type {
            "system.hostname.set" => Ok(Self::Hostname),
            "accounts.user.create" | "accounts.user.modify" | "accounts.group.create" => {
                Ok(Self::Accounts)
            }
            "accounts.user.delete" | "accounts.group.delete" => Ok(Self::Accounts),
            "network.networkd.address.set"
            | "network.networkd.route.set"
            | "network.networkd.dns.set" => Ok(Self::Network),
            "system.services.start"
            | "system.services.stop"
            | "system.services.restart"
            | "system.services.enable"
            | "system.services.disable" => Ok(Self::Services),
            "packages.refresh" | "packages.install" | "packages.upgrade" => Ok(Self::Packages),
            "storage.mount.set" | "storage.unmount.set" | "storage.format.set" => Ok(Self::Storage),
            "storage.partition.create" | "storage.partition.delete" => Ok(Self::StoragePartition),
            "storage.quota.set" => Ok(Self::StorageQuota),
            "storage.fstab.add" | "storage.fstab.remove" => Ok(Self::StorageFstab),
            "packages.repository.add" | "packages.repository.remove" => {
                Ok(Self::PackagesRepository)
            }
            "network.bridge.create"
            | "network.bridge.delete"
            | "network.vlan.create"
            | "network.vlan.delete"
            | "network.bond.create"
            | "network.bond.delete" => Ok(Self::VirtualDevice),
            "network.firewall.rule.add" | "network.firewall.rule.remove" => Ok(Self::Firewall),
            _ => Err(ServctlError::unsupported(format!(
                "no mutation backend for operation type {operation_type}"
            ))),
        }
    }

    fn capability(self) -> Capability {
        match self {
            Self::Hostname => Capability::SystemHostnameSet,
            Self::Accounts => Capability::SystemAccountsSet,
            Self::Network => Capability::NetworkSet,
            Self::Services => Capability::SystemServicesSet,
            Self::Packages => Capability::PackagesSet,
            Self::Storage => Capability::StorageSet,
            Self::StorageFstab => Capability::StorageSet,
            Self::StoragePartition => Capability::StorageSet,
            Self::StorageQuota => Capability::StorageSet,
            Self::PackagesRepository => Capability::PackagesSet,
            Self::VirtualDevice => Capability::NetworkSet,
            Self::Firewall => Capability::NetworkSet,
        }
    }
}

const NETWORK_APPLY_TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";

/// Compile-time and runtime guards for the disposable M4-N5 VM only. The
/// normal release binary has no apply path exposed by this function.
fn network_apply_test_allowed(interface: &str) -> bool {
    if !cfg!(feature = "network-apply-test")
        || interface != "servctl0"
        || std::env::var("SERVCTL_NETWORK_APPLY_TEST").ok().as_deref() != Some("1")
    {
        return false;
    }
    std::fs::read_to_string("/sys/class/dmi/id/product_uuid")
        .is_ok_and(|uuid| uuid.trim() == NETWORK_APPLY_TEST_VM_UUID)
}

fn release_platform_allowed(os_id: &str, os_version: &str, architecture: &str) -> bool {
    os_id == "debian"
        && (os_version == "13" || os_version.starts_with("13."))
        && architecture == "amd64"
}

fn network_apply_release_allowed() -> bool {
    let Ok(info) = SystemInfoBackend::new().read_system_info() else {
        return false;
    };
    release_platform_allowed(&info.os_id, &info.os_version, &info.architecture)
}

fn network_apply_allowed(interface: &str) -> bool {
    // The disposable test gate takes precedence if both features are built.
    if cfg!(feature = "network-apply-test") {
        return network_apply_test_allowed(interface);
    }
    if cfg!(feature = "network-apply") {
        return network_apply_release_allowed();
    }
    false
}

pub fn execute_network_address(
    command: NetworkAddressCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let NetworkAddressCommands::Set(args) = command;
    if !args.dry_run && !network_apply_allowed(&args.interface) {
        return Err(ServctlError::unsupported(
            "network apply is refused in this build; the approved release feature and platform scope are required",
        ));
    }
    let backend = NetworkMutationBackend::new();
    let plan = backend.plan_address(NetworkAddressParams {
        interface: args.interface,
        address: args.address,
    })?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }
    execute_network_plan(plan, args.yes, json, context)
}

pub fn execute_network_route(
    command: NetworkRouteCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let NetworkRouteCommands::Set(args) = command;
    if !args.dry_run && !network_apply_allowed(&args.interface) {
        return Err(ServctlError::unsupported(
            "network apply is refused in this build; the approved release feature and platform scope are required",
        ));
    }
    let backend = NetworkMutationBackend::new();
    let plan = backend.plan_route(NetworkRouteParams {
        interface: args.interface,
        destination: args.destination,
        gateway: args.gateway,
    })?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }
    execute_network_plan(plan, args.yes, json, context)
}

pub fn execute_network_dns(
    command: NetworkDnsCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let NetworkDnsCommands::Set(args) = command;
    if !args.dry_run && !network_apply_allowed(&args.interface) {
        return Err(ServctlError::unsupported(
            "network apply is refused in this build; the approved release feature and platform scope are required",
        ));
    }
    let backend = NetworkMutationBackend::new();
    let plan = backend.plan_dns(NetworkDnsParams {
        interface: args.interface,
        nameserver: args.nameserver,
    })?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }
    execute_network_plan(plan, args.yes, json, context)
}

pub fn execute_virtual_device(
    kind: &str,
    command: VirtualDeviceCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let backend = servctl_backends::VirtualDeviceMutationBackend::new();
    match command {
        VirtualDeviceCommands::Create(args) => {
            let mut properties = BTreeMap::new();
            for prop in &args.property {
                if let Some((k, v)) = prop.split_once('=') {
                    properties.insert(k.to_string(), v.to_string());
                } else {
                    return Err(ServctlError::invalid_input(format!(
                        "invalid property format: {prop}; expected key=value"
                    )));
                }
            }
            let plan = backend.plan_create(servctl_backends::VirtualDeviceCreateParams {
                kind: kind.to_string(),
                name: args.name,
                properties,
            })?;
            if args.dry_run {
                return emit_plan(&plan, json);
            }
            execute_virtual_device_plan(plan, args.yes, json, context)
        }
        VirtualDeviceCommands::Delete(args) => {
            let plan = backend.plan_delete(servctl_backends::VirtualDeviceDeleteParams {
                kind: kind.to_string(),
                name: args.name,
            })?;
            if args.dry_run {
                return emit_plan(&plan, json);
            }
            execute_virtual_device_plan(plan, args.yes, json, context)
        }
    }
}

fn execute_virtual_device_plan(
    plan: OperationPlan,
    yes: bool,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::NetworkSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::NetworkSet])?;
    let now = now_unix()?;
    let mut token = confirmation_token(&plan, &principal, yes, now)?;
    let correlation_id = CorrelationId::new();
    let mut engine = new_virtual_device_engine();
    let report = engine.execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

pub fn execute_firewall(
    command: FirewallCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let FirewallCommands::Rule(rule_cmd) = command;
    let backend = servctl_backends::FirewallMutationBackend::new();
    match rule_cmd {
        FirewallRuleCommands::Add(args) => {
            let plan = backend.plan_add(servctl_backends::FirewallRuleAddParams {
                table: args.table,
                chain: args.chain,
                rule: args.rule,
            })?;
            if args.dry_run {
                return emit_plan(&plan, json);
            }
            execute_firewall_plan(plan, args.destructive_yes, json, context)
        }
        FirewallRuleCommands::Remove(args) => {
            let plan = backend.plan_remove(servctl_backends::FirewallRuleRemoveParams {
                table: args.table,
                chain: args.chain,
                rule: args.rule,
            })?;
            if args.dry_run {
                return emit_plan(&plan, json);
            }
            execute_firewall_plan(plan, args.destructive_yes, json, context)
        }
    }
}

fn execute_firewall_plan(
    plan: OperationPlan,
    destructive_yes: bool,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::NetworkSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::NetworkSet])?;
    let now = now_unix()?;
    let mut token = mutation_confirmation_token(&plan, &principal, false, destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let mut engine = new_firewall_engine();
    let report = engine.execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

fn execute_network_plan(
    plan: OperationPlan,
    yes: bool,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::NetworkSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::NetworkSet])?;
    let now = now_unix()?;
    let mut token = confirmation_token(&plan, &principal, yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_network_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

/// Run the persistent network recovery unit for one original operation.
/// This command never applies a new network mutation. It reconciles durable
/// intent first and only creates a linked recovery when recovery is required.
pub fn execute_network_recovery_run(
    operation_id: &str,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let operation_id = parse_operation_id(operation_id)?;
    let _root = require_root_principal()?;
    let mut engine = new_network_engine();
    let mut details = engine.show_operation(&operation_id)?;
    let original_plan = details.plan.clone().ok_or_else(|| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            "network recovery requires durable operation intent",
        )
    })?;
    if !matches!(
        MutationFlavor::from_operation_type(&original_plan.operation_type)?,
        MutationFlavor::Network
    ) {
        return Err(ServctlError::invalid_input(
            "network recovery received a non-network operation",
        ));
    }
    if !engine.backend().recovery_armed(&original_plan)? {
        return emit_network_recovery_result(&operation_id, "already_disarmed", json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::NetworkSet],
    )
    .with_config(context.config().clone());
    let principal = Principal::new(
        0,
        IdentityAttribution::Attributed("systemd-network-recovery".to_string()),
        [Capability::NetworkSet],
    );
    let correlation_id = CorrelationId::new();

    if !details.record.phase.is_terminal() {
        engine.reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        )?;
        details = engine.show_operation(&operation_id)?;
    }

    if details.record.phase.is_unresolved() {
        let recovery_plan = engine.recovery_plan(&operation_id)?;
        let now = now_unix()?;
        let mut token =
            ConfirmationToken::issue(&recovery_plan, "systemd-network-recovery", now, 300)?;
        engine.recover(
            recovery_plan,
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        )?;
        details = engine.show_operation(&operation_id)?;
    }

    if matches!(
        details.record.outcome,
        Some(OperationOutcome::Succeeded | OperationOutcome::NoChange)
    ) {
        let verification = engine
            .backend_mut()
            .verify(&original_plan, &mutation_context)?;
        if verification.status != VerificationStatus::Matches {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "refusing to disarm network recovery without desired runtime readback",
            ));
        }
    } else if !engine.backend().recovery_readback_matches(&original_plan)? {
        return Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            "network recovery remains unresolved; watchdog stays armed",
        ));
    }
    engine.backend().disarm_operation_recovery(&original_plan)?;
    let outcome = details
        .record
        .outcome
        .unwrap_or(OperationOutcome::Unknown)
        .as_str();
    emit_network_recovery_result(&operation_id, outcome, json)
}

/// Explicitly disarm a network watchdog after a clean terminal readback.
/// This never performs reconciliation or a native network write.
pub fn execute_network_recovery_disarm(
    operation_id: &str,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let operation_id = parse_operation_id(operation_id)?;
    let _root = require_root_principal()?;
    let mut engine = new_network_engine();
    let details = engine.show_operation(&operation_id)?;
    let original_plan = details.plan.clone().ok_or_else(|| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            "network recovery requires durable operation intent",
        )
    })?;
    if !matches!(
        MutationFlavor::from_operation_type(&original_plan.operation_type)?,
        MutationFlavor::Network
    ) || !details.record.phase.is_terminal()
    {
        return Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            "network recovery-disarm requires a terminal network operation",
        ));
    }
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::NetworkSet],
    )
    .with_config(context.config().clone());
    if matches!(
        details.record.outcome,
        Some(OperationOutcome::Succeeded | OperationOutcome::NoChange)
    ) {
        let verification = engine
            .backend_mut()
            .verify(&original_plan, &mutation_context)?;
        if verification.status != VerificationStatus::Matches {
            return Err(ServctlError::new(
                ErrorCode::PartialOrUncertain,
                "refusing to disarm network recovery without desired runtime readback",
            ));
        }
    } else if !engine.backend().recovery_readback_matches(&original_plan)? {
        return Err(ServctlError::new(
            ErrorCode::PartialOrUncertain,
            "refusing to disarm network recovery without previous runtime readback",
        ));
    }
    engine.backend().disarm_operation_recovery(&original_plan)?;
    emit_network_recovery_result(&operation_id, "disarmed", json)
}

fn emit_network_recovery_result(
    operation_id: &OperationId,
    outcome: &str,
    json: bool,
) -> Result<(), ServctlError> {
    let value = serde_json::json!({
        "operation_id": operation_id.as_str(),
        "outcome": outcome,
    });
    if json {
        write_json(&Envelope::ok(value))
    } else {
        println!("{}\t{}", operation_id.as_str(), outcome);
        Ok(())
    }
}

pub fn execute_hostname(
    command: HostnameCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    match command {
        HostnameCommands::Set(args) => execute_set(args, json, context),
    }
}

pub fn execute_operations(
    command: OperationsCommands,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    match command {
        OperationsCommands::List => {
            let records = new_engine().list_operations()?;
            if json {
                write_json(&Envelope::ok(records))?;
            } else {
                print_records(&records);
            }
            Ok(())
        }
        OperationsCommands::Show(args) => {
            let operation_id = parse_operation_id(&args.operation_id)?;
            let details = new_engine().show_operation(&operation_id)?;
            if json {
                write_json(&Envelope::ok(details))?;
            } else {
                print_details(&details);
            }
            Ok(())
        }
        OperationsCommands::Recover(args) => execute_recover(args, json, context),
        OperationsCommands::Reconcile(args) => execute_reconcile(args, json, context),
    }
}

fn execute_set(
    args: HostnameSetArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = HostnameBackend::new().plan_set(&args.hostname)?;
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::SystemHostnameSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::SystemHostnameSet])?;
    let now = now_unix()?;
    let mut token = confirmation_token(&plan, &principal, args.yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = new_engine().execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

fn execute_recover(
    args: RecoveryArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let operation_id = parse_operation_id(&args.operation_id)?;
    let details = new_engine().show_operation(&operation_id)?;
    let original_plan = details.plan.as_ref().ok_or_else(|| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            "cannot recover an operation without durable intent",
        )
    })?;
    let flavor = MutationFlavor::from_operation_type(&original_plan.operation_type)?;
    let plan = match flavor {
        MutationFlavor::Hostname => new_engine().recovery_plan(&operation_id)?,
        MutationFlavor::Accounts => new_accounts_engine().recovery_plan(&operation_id)?,
        MutationFlavor::Network => new_network_engine().recovery_plan(&operation_id)?,
        MutationFlavor::Services => new_services_engine().recovery_plan(&operation_id)?,
        MutationFlavor::Packages => new_packages_engine().recovery_plan(&operation_id)?,
        MutationFlavor::Storage => new_storage_engine().recovery_plan(&operation_id)?,
        MutationFlavor::StorageFstab => new_fstab_engine().recovery_plan(&operation_id)?,
        MutationFlavor::StoragePartition => new_partition_engine().recovery_plan(&operation_id)?,
        MutationFlavor::StorageQuota => new_quota_engine().recovery_plan(&operation_id)?,
        MutationFlavor::PackagesRepository => {
            new_repository_engine().recovery_plan(&operation_id)?
        }
        MutationFlavor::VirtualDevice => {
            new_virtual_device_engine().recovery_plan(&operation_id)?
        }
        MutationFlavor::Firewall => new_firewall_engine().recovery_plan(&operation_id)?,
    };
    if args.dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let capability = flavor.capability();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [capability],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([capability])?;
    let now = now_unix()?;
    let mut token =
        mutation_confirmation_token(&plan, &principal, args.yes, args.destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let report = match flavor {
        MutationFlavor::Hostname => new_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::Accounts => new_accounts_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::Network => new_network_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::Services => new_services_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::Packages => new_packages_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::Storage => new_storage_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::StorageFstab => new_fstab_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::StoragePartition => new_partition_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::StorageQuota => new_quota_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::PackagesRepository => new_repository_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::VirtualDevice => new_virtual_device_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
        MutationFlavor::Firewall => new_firewall_engine().recover(
            plan.clone(),
            &mutation_context,
            &principal,
            &mut token,
            now.saturating_add(1),
            correlation_id.clone(),
        ),
    }?;
    emit_recovery_report(report, &plan, correlation_id, json)
}

fn execute_reconcile(
    args: OperationArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let operation_id = parse_operation_id(&args.operation_id)?;
    let _principal = require_root_principal()?;
    let initial = new_engine().show_operation(&operation_id)?;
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
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [flavor.capability()],
    )
    .with_config(context.config().clone());
    let correlation_id = CorrelationId::new();
    let report = match flavor {
        MutationFlavor::Hostname => new_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::Accounts => new_accounts_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::Network => new_network_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::Services => new_services_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::Packages => new_packages_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::Storage => new_storage_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::StorageFstab => new_fstab_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::StoragePartition => new_partition_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::StorageQuota => new_quota_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::PackagesRepository => new_repository_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::VirtualDevice => new_virtual_device_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
        MutationFlavor::Firewall => new_firewall_engine().reconcile_with_correlation(
            &operation_id,
            &mutation_context,
            correlation_id.clone(),
        ),
    }?;
    let details = new_engine().show_operation(&operation_id)?;
    emit_reconcile_report(report, details.plan.as_ref(), correlation_id, json)
}

fn new_engine() -> Engine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        HostnameBackend::new(),
    )
}

fn new_network_engine() -> NetworkEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        NetworkMutationBackend::new(),
    )
}

fn new_virtual_device_engine() -> VirtualDeviceEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        servctl_backends::VirtualDeviceMutationBackend::new(),
    )
}

fn new_firewall_engine() -> FirewallEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        servctl_backends::FirewallMutationBackend::new(),
    )
}

fn new_services_engine() -> ServicesEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        SystemdMutationBackend::new(),
    )
}

fn new_packages_engine() -> PackagesEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        PackagesMutationBackend::new(),
    )
}

fn new_storage_engine() -> StorageEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        StorageMutationBackend::new(),
    )
}

fn new_fstab_engine() -> FstabEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        StorageFstabBackend::new(),
    )
}

fn new_partition_engine() -> PartitionEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        StoragePartitionBackend::new(),
    )
}

fn new_quota_engine() -> QuotaEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        StorageQuotaBackend::new(),
    )
}

fn new_subvolume_engine() -> SubvolumeEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        StorageSubvolumeBackend::new(),
    )
}

fn new_repository_engine() -> RepositoryEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        PackagesRepositoryBackend::new(),
    )
}

fn parse_operation_id(value: &str) -> Result<OperationId, ServctlError> {
    OperationId::parse(value.to_string()).map_err(|error| {
        ServctlError::invalid_input(format!("invalid operation ID: {}", error.message))
    })
}

/// Current wall-clock time in Unix seconds. Fails closed: a clock error is
/// an internal error rather than silently substituting 0, which would
/// corrupt operation timestamps and confirmation-token TTL windows.
fn now_unix() -> Result<u64, ServctlError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| {
            ServctlError::internal(format!("system clock is before the Unix epoch: {error}"))
        })
}

fn current_principal() -> Result<Principal, ServctlError> {
    current_principal_with_capabilities([])
}

fn current_principal_with_capabilities(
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
    // Capabilities are granted per command, not as a blanket root-only CLI
    // policy. The mutation engine still enforces the plan's required set.
    Ok(Principal::new(effective_uid, invoking, capabilities))
}

fn require_root_principal() -> Result<Principal, ServctlError> {
    let principal = current_principal()?;
    if !principal.is_root() {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "operation reconciliation requires root or sudo",
        ));
    }
    Ok(principal)
}

fn confirmation_description(plan: &OperationPlan) -> String {
    // plan.summary is deliberately not digest authority in schema 1. Use only
    // digest-bound operation/resource fields for the interactive authorization
    // prompt so display text cannot diverge from the approved operation.
    if plan.resource_keys.is_empty() {
        plan.operation_type.clone()
    } else {
        format!(
            "{} [{}]",
            plan.operation_type,
            plan.resource_keys.join(", ")
        )
    }
}

fn confirmation_token(
    plan: &OperationPlan,
    principal: &Principal,
    yes: bool,
    now: u64,
) -> Result<ConfirmationToken, ServctlError> {
    if plan.confirmation != ConfirmationPolicy::Standard
        || !matches!(plan.risk, RiskClass::Reversible | RiskClass::Recoverable)
    {
        return Err(ServctlError::new(
            ErrorCode::AuthorizationDenied,
            "this plan requires a separate destructive confirmation policy",
        ));
    }
    let requester = principal.requester()?;
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "non-interactive mutation requires --yes after reviewing the plan",
            ));
        }
        eprintln!(
            "Authorize operation {} ({})? [y/N] ",
            plan.operation_id.as_str(),
            confirmation_description(plan)
        );
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map_err(|error| {
            ServctlError::internal(format!("unable to read confirmation: {error}"))
        })?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(ServctlError::new(
                ErrorCode::Cancelled,
                "mutation was not confirmed",
            ));
        }
    }
    ConfirmationToken::issue(plan, requester, now, 300)
}

/// Confirmation entry point for any mutation plan: standard plans use the
/// ordinary `--yes` acknowledgement, destructive plans require the explicit
/// `--destructive-yes` flag (or an interactive destructive confirmation).
fn mutation_confirmation_token(
    plan: &OperationPlan,
    principal: &Principal,
    yes: bool,
    destructive_yes: bool,
    now: u64,
) -> Result<ConfirmationToken, ServctlError> {
    match plan.confirmation {
        ConfirmationPolicy::Standard => confirmation_token(plan, principal, yes, now),
        ConfirmationPolicy::Destructive => {
            destructive_confirmation_token(plan, principal, destructive_yes, now)
        }
    }
}

/// Issue a destructive confirmation token. Non-interactive use requires the
/// explicit `--destructive-yes` flag after reviewing the plan; interactive
/// use asks a separate destructive confirmation prompt.
fn destructive_confirmation_token(
    plan: &OperationPlan,
    principal: &Principal,
    destructive_yes: bool,
    now: u64,
) -> Result<ConfirmationToken, ServctlError> {
    if plan.confirmation != ConfirmationPolicy::Destructive {
        return Err(ServctlError::invalid_input(
            "destructive confirmation requested for a non-destructive plan",
        ));
    }
    let requester = principal.requester()?;
    let confirmed = if destructive_yes {
        true
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(ServctlError::new(
                ErrorCode::AuthorizationDenied,
                "non-interactive destructive mutation requires --destructive-yes after reviewing the plan",
            ));
        }
        eprintln!(
            "DESTRUCTIVE authorization for operation {} ({})? This change has no automatic rollback. Continue? [y/N] ",
            plan.operation_id.as_str(),
            confirmation_description(plan)
        );
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map_err(|error| {
            ServctlError::internal(format!("unable to read confirmation: {error}"))
        })?;
        matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    };
    ConfirmationToken::issue_destructive(plan, requester, now, 300, confirmed)
}

fn emit_plan(plan: &OperationPlan, json: bool) -> Result<(), ServctlError> {
    let mut output_plan = plan.clone();
    output_plan.redact_display_summaries();
    if json {
        let envelope = Envelope::ok_with_context(
            output_plan,
            EnvelopeContext {
                operation_id: Some(plan.operation_id.clone()),
                correlation_id: None,
                plan_digest: Some(plan.plan_digest.clone()),
                outcome: None,
                recovery_of: None,
            },
        );
        write_json(&envelope)?;
    } else {
        print_plan(&output_plan);
    }
    Ok(())
}

fn print_plan(plan: &OperationPlan) {
    println!("Operation ID: {}", plan.operation_id.as_str());
    println!("Operation: {}", plan.operation_type);
    println!("Summary: {}", plan.summary);
    if let Some(original) = &plan.recovery_of {
        println!("Recovery of: {}", original.as_str());
    }
    for change in &plan.changes {
        println!(
            "  {} {} ({} -> {})",
            change.resource_key, change.action, change.before_digest, change.after_digest
        );
    }
}

fn report_exit_code(report: &OperationReport) -> i32 {
    match report.outcome {
        OperationOutcome::Succeeded | OperationOutcome::NoChange => 0,
        OperationOutcome::Failed => report
            .original_error
            .as_ref()
            .map(|error| error.code.exit_code())
            .unwrap_or(6),
        OperationOutcome::Rejected => report
            .original_error
            .as_ref()
            .map(|error| error.code.exit_code())
            .unwrap_or(3),
        OperationOutcome::Cancelled => 8,
        _ => 7,
    }
}

fn recovery_exit_code(report: &OperationReport) -> i32 {
    if report.outcome == OperationOutcome::RolledBack {
        0
    } else {
        report_exit_code(report)
    }
}

fn reconcile_exit_code(report: &OperationReport) -> i32 {
    if report.outcome == OperationOutcome::RolledBack {
        0
    } else {
        report_exit_code(report)
    }
}

fn report_error(report: &OperationReport) -> ServctlError {
    if let Some(error) = report
        .recovery_error
        .as_ref()
        .or(report.original_error.as_ref())
    {
        return ServctlError::new(error.code, error.message.clone());
    }
    let code = match report.outcome {
        OperationOutcome::Cancelled => ErrorCode::Cancelled,
        OperationOutcome::Rejected => ErrorCode::AuthorizationDenied,
        _ => ErrorCode::PartialOrUncertain,
    };
    ServctlError::new(
        code,
        format!("operation ended with outcome {}", report.outcome.as_str()),
    )
}

fn emit_report(
    report: OperationReport,
    plan: &OperationPlan,
    correlation_id: CorrelationId,
    json: bool,
) -> Result<(), ServctlError> {
    let exit_code = report_exit_code(&report);
    if json {
        let context = EnvelopeContext {
            operation_id: Some(report.operation_id.clone()),
            correlation_id: Some(correlation_id),
            plan_digest: Some(plan.plan_digest.clone()),
            outcome: Some(report.outcome),
            recovery_of: None,
        };
        if matches!(
            report.outcome,
            OperationOutcome::Succeeded | OperationOutcome::NoChange
        ) {
            write_json(&Envelope::ok_with_context(report.clone(), context))?;
        } else {
            write_json(&Envelope::<OperationReport>::err_with_context(
                report_error(&report),
                context,
            ))?;
        }
    } else {
        print_report(&report);
    }
    if exit_code != 0 {
        process::exit(exit_code);
    }
    Ok(())
}

fn emit_recovery_report(
    report: OperationReport,
    plan: &OperationPlan,
    correlation_id: CorrelationId,
    json: bool,
) -> Result<(), ServctlError> {
    let exit_code = recovery_exit_code(&report);
    let recovery_of = plan
        .recovery_of
        .clone()
        .ok_or_else(|| ServctlError::internal("recovery report has no original reference"))?;
    if json {
        let context = EnvelopeContext {
            operation_id: Some(report.operation_id.clone()),
            correlation_id: Some(correlation_id),
            plan_digest: Some(plan.plan_digest.clone()),
            outcome: Some(report.outcome),
            recovery_of: Some(recovery_of.clone()),
        };
        if matches!(
            report.outcome,
            OperationOutcome::Succeeded | OperationOutcome::NoChange | OperationOutcome::RolledBack
        ) {
            write_json(&Envelope::ok_with_context(report.clone(), context))?;
        } else {
            write_json(&Envelope::<OperationReport>::err_with_context(
                report_error(&report),
                context,
            ))?;
        }
    } else {
        println!("Recovery of: {}", recovery_of.as_str());
        print_report(&report);
    }
    if exit_code != 0 {
        process::exit(exit_code);
    }
    Ok(())
}

fn emit_reconcile_report(
    report: OperationReport,
    plan: Option<&OperationPlan>,
    correlation_id: CorrelationId,
    json: bool,
) -> Result<(), ServctlError> {
    let exit_code = reconcile_exit_code(&report);
    if json {
        let context = EnvelopeContext {
            operation_id: Some(report.operation_id.clone()),
            correlation_id: Some(correlation_id),
            plan_digest: plan.map(|plan| plan.plan_digest.clone()),
            outcome: Some(report.outcome),
            recovery_of: plan.and_then(|plan| plan.recovery_of.clone()),
        };
        if matches!(
            report.outcome,
            OperationOutcome::Succeeded | OperationOutcome::NoChange | OperationOutcome::RolledBack
        ) {
            write_json(&Envelope::ok_with_context(report.clone(), context))?;
        } else {
            write_json(&Envelope::<OperationReport>::err_with_context(
                report_error(&report),
                context,
            ))?;
        }
    } else {
        println!("Reconciliation of: {}", report.operation_id.as_str());
        print_report(&report);
    }
    if exit_code != 0 {
        process::exit(exit_code);
    }
    Ok(())
}

fn print_report(report: &OperationReport) {
    println!("Operation ID: {}", report.operation_id.as_str());
    println!("Outcome: {}", report.outcome.as_str());
    if let Some(error) = &report.original_error {
        eprintln!(
            "Original error: {} [{}]",
            redact_sensitive_values(&error.message),
            error.code.as_str()
        );
    }
    if let Some(error) = &report.recovery_error {
        eprintln!(
            "Recovery error: {} [{}]",
            redact_sensitive_values(&error.message),
            error.code.as_str()
        );
    }
}

fn print_records(records: &[servctl_core::OperationRecord]) {
    if records.is_empty() {
        println!("No operations");
        return;
    }
    for record in records {
        println!(
            "{} {} {} quarantined={}",
            record.operation_id.as_str(),
            record.phase.as_str(),
            record
                .outcome
                .map(|outcome| outcome.as_str())
                .unwrap_or("pending"),
            record.quarantined
        );
    }
}

fn print_details(details: &servctl_core::OperationDetails) {
    let record = &details.record;
    println!("Operation ID: {}", record.operation_id.as_str());
    println!("Phase: {}", record.phase.as_str());
    println!(
        "Outcome: {}",
        record
            .outcome
            .map(|outcome| outcome.as_str())
            .unwrap_or("pending")
    );
    println!("Plan digest: {}", record.plan_digest);
    println!("Quarantined: {}", record.quarantined);
    if let Some(plan) = &details.plan {
        print_plan(plan);
    }
    if record.phase.is_unresolved() {
        let id = record.operation_id.as_str();
        println!(
            "Guidance: this operation is unresolved; inspect native state read-only, then run `servctl operations reconcile {id}` (it never replays native writes)."
        );
        println!(
            "If reconciliation still requires recovery, preview `servctl operations recover {id} --dry-run` and then `servctl operations recover {id} --yes`."
        );
    }
}

fn write_json<T: Serialize>(value: &T) -> Result<(), ServctlError> {
    let encoded = serde_json::to_string(value)
        .map_err(|error| ServctlError::internal(format!("unable to serialize JSON: {error}")))?;
    println!("{encoded}");
    Ok(())
}

#[derive(Debug, Args)]
pub struct AccountUserCreateArgs {
    /// Login name for the new user (Debian default name subset).
    name: String,
    /// Numeric UID; auto-assigns the first free normal ID when omitted.
    #[arg(long)]
    uid: Option<u32>,
    /// Primary group GID; auto-assigns when omitted. A new primary group with
    /// the same name is created together with the user.
    #[arg(long)]
    gid: Option<u32>,
    /// GECOS comment field.
    #[arg(long)]
    gecos: Option<String>,
    /// Home directory path recorded in passwd; the directory is not created.
    #[arg(long)]
    home: Option<String>,
    /// Login shell; defaults to /bin/bash when present, otherwise /bin/sh.
    #[arg(long)]
    shell: Option<String>,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct AccountUserModifyArgs {
    /// Existing login name to modify.
    name: String,
    /// Replace the GECOS comment field.
    #[arg(long)]
    gecos: Option<String>,
    /// Replace the home directory path (the directory is not created).
    #[arg(long)]
    home: Option<String>,
    /// Replace the login shell; must exist as a regular file.
    #[arg(long)]
    shell: Option<String>,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct AccountGroupCreateArgs {
    /// Name for the new group (Debian default name subset).
    name: String,
    /// Numeric GID; auto-assigns the first free normal ID when omitted.
    #[arg(long)]
    gid: Option<u32>,
    /// Print the plan without writing state or acquiring the mutation lock.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge an ordinary reviewed reversible plan.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct AccountUserDeleteArgs {
    /// Existing login name to delete.
    name: String,
    /// Also remove the user's home directory.
    #[arg(long)]
    remove_home: bool,
    /// Print the plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge a destructive plan.
    #[arg(long = "destructive-yes")]
    destructive_yes: bool,
}

#[derive(Debug, Args)]
pub struct AccountGroupDeleteArgs {
    /// Existing group name to delete.
    name: String,
    /// Print the plan without writing state.
    #[arg(long)]
    dry_run: bool,
    /// Acknowledge a destructive plan.
    #[arg(long = "destructive-yes")]
    destructive_yes: bool,
}

type AccountsEngine = MutationEngine<FileOperationStore, AccountsMutationBackend>;

pub fn execute_account_user_create(
    args: AccountUserCreateArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = AccountsMutationBackend::new().plan_create_user(CreateUserParams {
        name: args.name,
        uid: args.uid,
        gid: args.gid,
        gecos: args.gecos,
        home: args.home,
        shell: args.shell,
    })?;
    execute_account_mutation(plan, args.dry_run, args.yes, json, context)
}

pub fn execute_account_user_modify(
    args: AccountUserModifyArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = AccountsMutationBackend::new().plan_modify_user(ModifyUserParams {
        name: args.name,
        gecos: args.gecos,
        home: args.home,
        shell: args.shell,
    })?;
    execute_account_mutation(plan, args.dry_run, args.yes, json, context)
}

pub fn execute_account_group_create(
    args: AccountGroupCreateArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = AccountsMutationBackend::new().plan_create_group(CreateGroupParams {
        name: args.name,
        gid: args.gid,
    })?;
    execute_account_mutation(plan, args.dry_run, args.yes, json, context)
}

pub fn execute_account_user_delete(
    args: AccountUserDeleteArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan = AccountsMutationBackend::new().plan_delete_user(DeleteUserParams {
        name: args.name,
        remove_home: args.remove_home,
    })?;
    execute_account_delete(plan, args.dry_run, args.destructive_yes, json, context)
}

pub fn execute_account_group_delete(
    args: AccountGroupDeleteArgs,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    let plan =
        AccountsMutationBackend::new().plan_delete_group(DeleteGroupParams { name: args.name })?;
    execute_account_delete(plan, args.dry_run, args.destructive_yes, json, context)
}

fn execute_account_delete(
    plan: OperationPlan,
    dry_run: bool,
    destructive_yes: bool,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    if dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::SystemAccountsSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::SystemAccountsSet])?;
    let now = now_unix()?;
    let mut token = mutation_confirmation_token(&plan, &principal, false, destructive_yes, now)?;
    let correlation_id = CorrelationId::new();
    let mut engine = new_accounts_engine();
    let report = engine.execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

fn execute_account_mutation(
    plan: OperationPlan,
    dry_run: bool,
    yes: bool,
    json: bool,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    if dry_run {
        return emit_plan(&plan, json);
    }

    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let mutation_context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::SystemAccountsSet],
    )
    .with_config(context.config().clone());
    let principal = current_principal_with_capabilities([Capability::SystemAccountsSet])?;
    let now = now_unix()?;
    let mut token = confirmation_token(&plan, &principal, yes, now)?;
    let correlation_id = CorrelationId::new();
    let mut engine = new_accounts_engine();
    let report = engine.execute(
        plan.clone(),
        &mutation_context,
        &principal,
        &mut token,
        now.saturating_add(1),
        correlation_id.clone(),
    )?;
    emit_report(report, &plan, correlation_id, json)
}

fn new_accounts_engine() -> AccountsEngine {
    MutationEngine::new(
        FileOperationStore::new(FileStatePaths::default()),
        AccountsMutationBackend::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Commands, SystemCommands};
    use clap::Parser;

    #[test]
    fn network_release_scope_requires_debian_13_amd64() {
        assert!(release_platform_allowed("debian", "13", "amd64"));
        assert!(release_platform_allowed("debian", "13.8", "amd64"));
        assert!(!release_platform_allowed("debian", "12", "amd64"));
        assert!(!release_platform_allowed("debian", "13", "arm64"));
        assert!(!release_platform_allowed("zorin", "13", "amd64"));
    }

    #[test]
    fn parses_hostname_dry_run_and_confirmation_flags() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "system",
            "hostname",
            "set",
            "servctl-test",
            "--dry-run",
            "--yes",
            "--json",
        ])
        .unwrap();
        assert!(cli.json);
        match cli.command {
            Some(Commands::System(SystemCommands::Hostname(HostnameCommands::Set(args)))) => {
                assert_eq!(args.hostname, "servctl-test");
                assert!(args.dry_run);
                assert!(args.yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_network_mutation_dry_run_commands() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "network",
            "address",
            "set",
            "ens3",
            "192.0.2.20/24",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Network(crate::NetworkCommands::Address(
                NetworkAddressCommands::Set(args),
            ))) => {
                assert_eq!(args.interface, "ens3");
                assert_eq!(args.address, "192.0.2.20/24");
                assert!(args.dry_run);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_operation_history_and_linked_recovery() {
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "operations",
            "recover",
            id,
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Operations(OperationsCommands::Recover(args))) => {
                assert_eq!(args.operation_id, id);
                assert!(args.dry_run);
                assert!(!args.yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = crate::Cli::try_parse_from(["servctl", "operations", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Operations(OperationsCommands::List))
        ));
    }

    #[test]
    fn parses_operation_reconciliation() {
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let cli = crate::Cli::try_parse_from(["servctl", "operations", "reconcile", id, "--json"])
            .unwrap();
        match cli.command {
            Some(Commands::Operations(OperationsCommands::Reconcile(args))) => {
                assert_eq!(args.operation_id, id);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn report_outcomes_have_truthful_exit_codes_and_errors() {
        let report = |outcome| OperationReport {
            operation_id: OperationId::new(),
            outcome,
            original_error: None,
            recovery_error: None,
        };
        assert_eq!(report_exit_code(&report(OperationOutcome::Succeeded)), 0);
        assert_eq!(report_exit_code(&report(OperationOutcome::NoChange)), 0);
        assert_eq!(report_exit_code(&report(OperationOutcome::Failed)), 6);
        assert_eq!(report_exit_code(&report(OperationOutcome::RolledBack)), 7);
        assert_eq!(recovery_exit_code(&report(OperationOutcome::RolledBack)), 0);
        assert_eq!(
            reconcile_exit_code(&report(OperationOutcome::RolledBack)),
            0
        );
        assert_eq!(
            reconcile_exit_code(&report(OperationOutcome::RecoveryRequired)),
            7
        );
        assert_eq!(
            report_exit_code(&report(OperationOutcome::RecoveryRequired)),
            7
        );
        assert_eq!(report_exit_code(&report(OperationOutcome::Cancelled)), 8);
        assert_eq!(
            report_error(&report(OperationOutcome::RecoveryRequired)).code,
            ErrorCode::PartialOrUncertain
        );
    }

    #[test]
    fn recovery_envelope_retains_original_reference_on_error() {
        let original = OperationId::new();
        let context = EnvelopeContext {
            operation_id: Some(OperationId::new()),
            correlation_id: None,
            plan_digest: None,
            outcome: Some(OperationOutcome::RecoveryRequired),
            recovery_of: Some(original.clone()),
        };
        let envelope = Envelope::<()>::err_with_context(
            ServctlError::new(ErrorCode::RecoveryFailed, "recovery failed"),
            context,
        );
        let encoded = serde_json::to_value(envelope).unwrap();
        assert_eq!(encoded["success"], false);
        assert_eq!(encoded["recovery_of"], original.as_str());
        assert_eq!(encoded["outcome"], "recovery_required");
    }
    #[test]
    fn parses_accounts_list_create_and_modify_commands() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "accounts",
            "users",
            "create",
            "vmtest",
            "--uid",
            "1005",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Accounts(crate::AccountsCommands::Users(
                crate::UserCommands::Create(args),
            ))) => {
                assert_eq!(args.name, "vmtest");
                assert_eq!(args.uid, Some(1005));
                assert!(args.dry_run);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = crate::Cli::try_parse_from([
            "servctl", "accounts", "users", "modify", "vmtest", "--gecos", "VM Test", "--yes",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Accounts(crate::AccountsCommands::Users(
                crate::UserCommands::Modify(_)
            )))
        ));
        let cli = crate::Cli::try_parse_from(["servctl", "accounts", "groups", "create", "staff"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Accounts(crate::AccountsCommands::Groups(
                crate::GroupCommands::Create(_)
            )))
        ));
        let cli =
            crate::Cli::try_parse_from(["servctl", "accounts", "users", "list", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Some(Commands::Accounts(crate::AccountsCommands::Users(
                crate::UserCommands::List
            )))
        ));
    }

    #[test]
    fn operation_history_dispatches_to_the_matching_mutation_backend() {
        assert_eq!(
            MutationFlavor::from_operation_type("system.hostname.set").unwrap(),
            MutationFlavor::Hostname
        );
        for operation in [
            "accounts.user.create",
            "accounts.user.modify",
            "accounts.group.create",
        ] {
            let flavor = MutationFlavor::from_operation_type(operation).unwrap();
            assert_eq!(flavor, MutationFlavor::Accounts);
            assert_eq!(flavor.capability(), Capability::SystemAccountsSet);
        }
        assert_eq!(
            MutationFlavor::Hostname.capability(),
            Capability::SystemHostnameSet
        );
        assert!(MutationFlavor::from_operation_type("unknown.operation").is_err());
    }

    #[test]
    fn current_principal_grants_only_explicit_command_capabilities() {
        let principal = current_principal().unwrap();
        assert!(principal.capabilities.is_empty());
        let hostname =
            current_principal_with_capabilities([Capability::SystemHostnameSet]).unwrap();
        assert!(
            hostname
                .capabilities
                .contains(&Capability::SystemHostnameSet)
        );
        assert!(
            !hostname
                .capabilities
                .contains(&Capability::SystemAccountsSet)
        );
        let accounts =
            current_principal_with_capabilities([Capability::SystemAccountsSet]).unwrap();
        assert!(
            accounts
                .capabilities
                .contains(&Capability::SystemAccountsSet)
        );
        assert!(
            !accounts
                .capabilities
                .contains(&Capability::SystemHostnameSet)
        );
    }

    #[test]
    fn confirmation_prompt_uses_digest_bound_fields_not_summary() {
        let mut plan = OperationPlan {
            schema_version: 1,
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![],
            resource_keys: vec!["hostname".to_string()],
            preconditions: vec![],
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: servctl_core::PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: servctl_core::VerificationPolicy::NativeReadback,
            recovery: servctl_core::RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: "first display text".to_string(),
            plan_digest: "b".repeat(64),
        };
        let first = confirmation_description(&plan);
        plan.summary = "tampered display text".to_string();
        assert_eq!(confirmation_description(&plan), first);
        assert!(!first.contains("first display text"));
        assert!(first.contains("system.hostname.set"));
        assert!(first.contains("hostname"));
    }

    fn report_with_outcome(outcome: OperationOutcome) -> OperationReport {
        OperationReport {
            operation_id: OperationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            outcome,
            original_error: None,
            recovery_error: None,
        }
    }

    #[test]
    fn outcome_exit_codes_match_the_documented_contract() {
        assert_eq!(
            report_exit_code(&report_with_outcome(OperationOutcome::Succeeded)),
            0
        );
        assert_eq!(
            report_exit_code(&report_with_outcome(OperationOutcome::NoChange)),
            0
        );
        assert_eq!(
            report_exit_code(&report_with_outcome(OperationOutcome::Cancelled)),
            8
        );
        for outcome in [
            OperationOutcome::RolledBack,
            OperationOutcome::PartiallyApplied,
            OperationOutcome::RollbackFailed,
            OperationOutcome::RecoveryRequired,
            OperationOutcome::Interrupted,
            OperationOutcome::Unknown,
        ] {
            assert_eq!(
                report_exit_code(&report_with_outcome(outcome)),
                7,
                "{outcome:?}"
            );
        }
        // Failed and Rejected use the original error code, defaulting to 6/3.
        let mut failed = report_with_outcome(OperationOutcome::Failed);
        assert_eq!(report_exit_code(&failed), 6);
        failed.original_error = Some(servctl_core::ErrorRecord {
            code: ErrorCode::InvalidInput,
            message: "bad input".to_string(),
            retryable: false,
            recovery_required: false,
        });
        assert_eq!(report_exit_code(&failed), 2);
        // Linked recovery and reconciliation report success for a verified rollback.
        assert_eq!(
            recovery_exit_code(&report_with_outcome(OperationOutcome::RolledBack)),
            0
        );
        assert_eq!(
            reconcile_exit_code(&report_with_outcome(OperationOutcome::RolledBack)),
            0
        );
        assert_eq!(
            recovery_exit_code(&report_with_outcome(OperationOutcome::RecoveryRequired)),
            7
        );
    }

    #[test]
    fn error_codes_have_documented_exit_codes() {
        let cases = [
            (ErrorCode::InvalidInput, 2),
            (ErrorCode::AuthorizationDenied, 3),
            (ErrorCode::UnsupportedBackend, 4),
            (ErrorCode::StalePlan, 5),
            (ErrorCode::LockBusy, 5),
            (ErrorCode::StateUnavailable, 6),
            (ErrorCode::InternalError, 6),
            (ErrorCode::StateCorrupt, 7),
            (ErrorCode::PartialOrUncertain, 7),
            (ErrorCode::RecoveryFailed, 7),
            (ErrorCode::Cancelled, 8),
        ];
        for (code, expected) in cases {
            assert_eq!(code.exit_code(), expected, "{code:?}");
        }
    }

    #[test]
    fn parses_packages_install_and_upgrade_destructive_flags() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "packages",
            "install",
            "m3-04-demo",
            "--dry-run",
            "--destructive-yes",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Packages(crate::PackagesCommands::Install(args))) => {
                assert_eq!(args.package, "m3-04-demo");
                assert!(args.dry_run);
                assert!(args.destructive_yes);
                assert!(!args.yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "packages",
            "upgrade",
            "m3-04-demo",
            "--destructive-yes",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Packages(crate::PackagesCommands::Upgrade(_)))
        ));
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "operations",
            "recover",
            id,
            "--destructive-yes",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Operations(OperationsCommands::Recover(args))) => {
                assert!(args.destructive_yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn destructive_confirmation_requires_destructive_plan_and_explicit_flag() {
        let principal = Principal::new(
            0,
            IdentityAttribution::Attributed("alice".to_string()),
            [Capability::PackagesSet],
        );
        let standard = OperationPlan {
            schema_version: 1,
            operation_id: OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            operation_type: "system.hostname.set".to_string(),
            request_digest: "a".repeat(64),
            parameters: Default::default(),
            recovery_of: None,
            changes: vec![],
            resource_keys: vec!["hostname".to_string()],
            preconditions: vec![],
            capabilities: vec![Capability::SystemHostnameSet],
            required_privileges: servctl_core::PrivilegeLevel::RootOrSudo,
            risk: RiskClass::Reversible,
            verification: servctl_core::VerificationPolicy::NativeReadback,
            recovery: servctl_core::RecoveryPolicy::RestorePreviousState,
            confirmation: ConfirmationPolicy::Standard,
            summary: "standard plan".to_string(),
            plan_digest: "b".repeat(64),
        };
        let error = destructive_confirmation_token(&standard, &principal, true, 100).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);

        let destructive = OperationPlan {
            confirmation: ConfirmationPolicy::Destructive,
            risk: RiskClass::Irreversible,
            ..standard
        };
        // Non-interactive test stdin is not a terminal: without the explicit
        // flag the destructive confirmation must be refused.
        let error =
            destructive_confirmation_token(&destructive, &principal, false, 100).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorizationDenied);
    }

    #[test]
    fn parses_storage_mount_and_flavor_dispatch() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "storage",
            "mount",
            "/dev/vdb1",
            "/mnt/test",
            "--dry-run",
            "--destructive-yes",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Storage(crate::StorageCommands::Mount(args))) => {
                assert_eq!(args.source, "/dev/vdb1");
                assert_eq!(args.target, "/mnt/test");
                assert!(args.dry_run);
                assert!(args.destructive_yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert_eq!(
            MutationFlavor::from_operation_type("storage.mount.set").unwrap(),
            MutationFlavor::Storage
        );
        assert_eq!(MutationFlavor::Storage.capability(), Capability::StorageSet);
    }

    #[test]
    fn parses_storage_format_command() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "storage",
            "format",
            "/dev/vdb1",
            "--filesystem",
            "ext4",
            "--dry-run",
            "--destructive-yes",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Storage(crate::StorageCommands::Format(args))) => {
                assert_eq!(args.source, "/dev/vdb1");
                assert_eq!(args.filesystem, "ext4");
                assert!(args.dry_run);
                assert!(args.destructive_yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert_eq!(
            MutationFlavor::from_operation_type("storage.format.set").unwrap(),
            MutationFlavor::Storage
        );
    }

    #[test]
    fn parses_storage_partition_create_command() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "storage",
            "partition",
            "create",
            "/dev/vdb",
            "--size-bytes",
            "104857600",
            "--start-sector",
            "102048",
            "--partition-type",
            "83",
            "--dry-run",
            "--destructive-yes",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Storage(crate::StorageCommands::Partition(
                crate::PartitionCommands::Create(args),
            ))) => {
                assert_eq!(args.device, "/dev/vdb");
                assert_eq!(args.size_bytes, 104_857_600);
                assert_eq!(args.start_sector, Some(102048));
                assert_eq!(args.partition_type.as_deref(), Some("83"));
                assert!(args.dry_run);
                assert!(args.destructive_yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert_eq!(
            MutationFlavor::from_operation_type("storage.partition.create").unwrap(),
            MutationFlavor::StoragePartition
        );
        assert_eq!(
            MutationFlavor::from_operation_type("storage.partition.delete").unwrap(),
            MutationFlavor::StoragePartition
        );
        assert_eq!(
            MutationFlavor::StoragePartition.capability(),
            Capability::StorageSet
        );
    }

    #[test]
    fn parses_storage_partition_delete_command() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "storage",
            "partition",
            "delete",
            "/dev/vdb",
            "--partition",
            "2",
            "--dry-run",
            "--destructive-yes",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Storage(crate::StorageCommands::Partition(
                crate::PartitionCommands::Delete(args),
            ))) => {
                assert_eq!(args.device, "/dev/vdb");
                assert_eq!(args.partition, 2);
                assert!(args.dry_run);
                assert!(args.destructive_yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_storage_unmount_command() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "storage",
            "unmount",
            "/mnt/test",
            "--dry-run",
            "--destructive-yes",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Storage(crate::StorageCommands::Unmount(args))) => {
                assert_eq!(args.target, "/mnt/test");
                assert!(args.dry_run);
                assert!(args.destructive_yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert_eq!(
            MutationFlavor::from_operation_type("storage.unmount.set").unwrap(),
            MutationFlavor::Storage
        );
    }

    #[test]
    fn parses_api_serve_command() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "api",
            "serve",
            "--socket",
            "/run/servctl/api.sock",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Api(crate::ApiCommands::Serve(_)))
        ));
    }

    #[test]
    fn parses_api_serve_http_command() {
        let cli = crate::Cli::try_parse_from([
            "servctl",
            "api",
            "serve-http",
            "--listen",
            "127.0.0.1:8089",
            "--token-file",
            "/run/servctl/api.token",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Api(crate::ApiCommands::ServeHttp(_)))
        ));
    }

    #[test]
    fn envelopes_follow_the_schema1_success_error_split() {
        let context = EnvelopeContext {
            operation_id: Some(OperationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap()),
            correlation_id: Some(
                CorrelationId::parse("223e4567-e89b-12d3-a456-426614174001").unwrap(),
            ),
            plan_digest: Some("a".repeat(64)),
            outcome: Some(OperationOutcome::Succeeded),
            recovery_of: None,
        };
        let ok = serde_json::to_value(Envelope::ok_with_context(1, context.clone())).unwrap();
        assert_eq!(ok["schema_version"], 1);
        assert_eq!(ok["success"], true);
        assert_eq!(ok["data"], 1);
        assert_eq!(ok["operation_id"], "223e4567-e89b-12d3-a456-426614174000");
        assert_eq!(ok["outcome"], "succeeded");
        let err = serde_json::to_value(Envelope::<()>::err_with_context(
            ServctlError::invalid_input("bad input"),
            context,
        ))
        .unwrap();
        assert_eq!(err["schema_version"], 1);
        assert_eq!(err["success"], false);
        assert_eq!(err["error"]["code"], "invalid_input");
        assert!(err.get("data").is_none());
    }
}
