mod mutation;

use std::path::{Path, PathBuf};
use std::process;

use clap::{CommandFactory, Parser, Subcommand};
use serde::Serialize;
use servctl_backends::{
    AccountsBackend, AccountsMutationBackend, HostnameBackend, NetworkBackend,
    NetworkMutationBackend, PackageStatusBackend, PackagesMutationBackend, StorageBackend,
    StorageMutationBackend, SystemInfoBackend, SystemdBackend, SystemdMutationBackend,
};
use servctl_core::{
    AccountsDirectory, BackendRegistry, Capability, Config, DiagnosticLogger, DoctorCheck,
    DoctorReport, DoctorStatus, Envelope, ErrorCode, FileOperationStore, FileStatePaths,
    LocalReadContext, LogLevel, ModuleRegistry, OperationStore, PackageStatus, ReadBackends,
    ReadContext, ReadEngine, ReadOperation, ReadOutput, ServctlError, SystemInfo,
    redact_sensitive_values,
};
use servctl_modules::{
    AccountsModule, HostnameModule, NetworkModule, PackagesModule, ServicesModule, StorageModule,
    SystemModule,
};

#[derive(Debug, Parser)]
#[command(
    name = "servctl",
    version,
    about = "Debian-native server administration"
)]
struct Cli {
    /// Emit a JSON result envelope on stdout.
    #[arg(long, global = true)]
    json: bool,

    /// Read configuration from PATH instead of /etc/servctl/servctl.toml.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Launch the interactive TUI.
    #[arg(long, global = true)]
    tui: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect system information.
    #[command(subcommand)]
    System(SystemCommands),
    /// Inspect package status without refreshing APT or changing dpkg state.
    #[command(subcommand)]
    Packages(PackagesCommands),
    /// Read-only local user and group account inspection and account mutation.
    #[command(subcommand)]
    Accounts(AccountsCommands),
    /// Network inspection and recovery-gated persistent networkd operations.
    #[command(subcommand)]
    Network(NetworkCommands),
    /// Read-only block device, mount, and swap inspection.
    #[command(subcommand)]
    Storage(StorageCommands),
    /// Inspect and recover durable operations.
    #[command(subcommand)]
    Operations(mutation::OperationsCommands),
    /// Optional local API transport.
    #[command(subcommand)]
    Api(ApiCommands),
    /// Run read-only diagnostics.
    Doctor,
    /// Describe an operation: show its risk, parameters, recovery policy, and a dry-run plan.
    Describe(DescribeArgs),
    /// Generate shell completions for bash, zsh, fish, or elvish.
    Completions(CompletionsArgs),
}

#[derive(Debug, clap::Args)]
pub struct DescribeArgs {
    /// Operation ID to describe (e.g. "system.hostname.set", "network.dns.set").
    operation_id: String,
}

#[derive(Debug, clap::Args)]
pub struct CompletionsArgs {
    /// Shell to generate completions for.
    #[arg(value_enum)]
    shell: clap_complete::Shell,
}

#[derive(Debug, Subcommand)]
enum ApiCommands {
    /// Serve the local Unix-socket API as a read-only frontend proxy.
    Serve(ApiServeArgs),
    /// Serve authenticated loopback HTTP through the root executor IPC.
    ServeHttp(ApiServeHttpArgs),
    /// Serve the API over TLS on a remote address. Requires an
    /// explicit `remote_tls` opt-in in the configuration with a bind
    /// address and TLS certificate. TLS 1.3 minimum; mTLS when a client
    /// CA is configured, bearer token fallback otherwise.
    ServeHttps(ApiServeHttpsArgs),
    /// Run the root-only executor IPC service (for the packaged systemd unit).
    Executor(ApiExecutorArgs),
    /// Manage API socket activation units (enable/disable/status).
    #[command(subcommand)]
    Socket(ApiSocketCommands),
}

#[derive(Debug, Subcommand)]
enum ApiSocketCommands {
    /// Enable and start an API socket unit (http or unix).
    Enable(ApiSocketArgs),
    /// Disable and stop an API socket unit (http or unix).
    Disable(ApiSocketArgs),
    /// Show status of API socket units.
    Status,
}

#[derive(Debug, clap::Args)]
struct ApiSocketArgs {
    /// Socket unit to manage: "http" or "unix".
    socket: String,
}

#[derive(Debug, clap::Args)]
struct ApiServeArgs {
    /// Absolute path of the Unix socket to bind.
    #[arg(long)]
    socket: PathBuf,
    /// Root executor IPC socket.
    #[arg(long, default_value = "/run/servctl-executor/executor.sock")]
    executor_socket: PathBuf,
}

#[derive(Debug, clap::Args)]
struct ApiServeHttpArgs {
    /// Loopback listen address (for example 127.0.0.1:8089).
    #[arg(long)]
    listen: String,
    /// Root-only file (mode 0600) containing the bearer token.
    #[arg(long)]
    token_file: PathBuf,
    /// Root executor IPC socket.
    #[arg(long, default_value = "/run/servctl-executor/executor.sock")]
    executor_socket: PathBuf,
}

#[derive(Debug, clap::Args)]
struct ApiServeHttpsArgs {
    /// Root-only file (mode 0600) containing the bearer token (fallback
    /// authentication when no client CA is configured).
    #[arg(long)]
    token_file: PathBuf,
    /// Root executor IPC socket.
    #[arg(long, default_value = "/run/servctl-executor/executor.sock")]
    executor_socket: PathBuf,
    /// Optional certificate override, typically a systemd credential path.
    #[arg(long)]
    tls_certificate: Option<PathBuf>,
    /// Optional private-key override, typically a systemd credential path.
    #[arg(long)]
    tls_private_key: Option<PathBuf>,
    /// Optional client-CA override for mTLS.
    #[arg(long)]
    tls_client_ca: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct ApiExecutorArgs {
    /// Root-owned executor IPC socket path.
    #[arg(long, default_value = "/run/servctl-executor/executor.sock")]
    socket: PathBuf,
    /// Group allowed to connect to the executor IPC socket.
    #[arg(long, default_value = "servctl-api")]
    socket_group: String,
    /// Unprivileged local HTTP frontend identity.
    #[arg(long, default_value = "servctl-api-local")]
    local_user: String,
    /// Unprivileged Unix frontend identity (read-only).
    #[arg(long, default_value = "servctl-api-unix")]
    unix_user: String,
    /// Unprivileged remote TLS frontend identity (read-only).
    #[arg(long, default_value = "servctl-api-remote")]
    remote_user: String,
}

#[derive(Debug, Subcommand)]
enum SystemCommands {
    /// Show OS, kernel, hostname, and architecture information.
    Info,
    /// Inspect or mutate the system hostname. Without a subcommand, shows the current hostname.
    Hostname {
        #[command(subcommand)]
        action: Option<mutation::HostnameCommands>,
    },
    /// Read-only systemd service inspection.
    #[command(subcommand)]
    Services(ServicesCommands),
}

#[derive(Debug, Subcommand)]
enum ServicesCommands {
    /// List systemd service units without changing them.
    List {
        /// Only show the unit with this name (e.g. ssh.service).
        #[arg(long)]
        unit: Option<String>,
    },
    /// Show one systemd service unit by name.
    Status { name: String },
    /// Start a service unit with journaled inverse recovery.
    Start(mutation::ServiceMutationArgs),
    /// Stop a service unit with journaled inverse recovery.
    Stop(mutation::ServiceMutationArgs),
    /// Restart a service unit with journaled inverse recovery.
    Restart(mutation::ServiceMutationArgs),
    /// Enable a service unit at boot with journaled inverse recovery.
    Enable(mutation::ServiceMutationArgs),
    /// Disable a service unit at boot with journaled inverse recovery.
    Disable(mutation::ServiceMutationArgs),
}

#[derive(Debug, Subcommand)]
enum AccountsCommands {
    /// Inspect or create local user accounts.
    #[command(subcommand)]
    Users(UserCommands),
    /// Inspect or create local groups.
    #[command(subcommand)]
    Groups(GroupCommands),
}

#[derive(Debug, Subcommand)]
enum UserCommands {
    /// List local user accounts from passwd without changing them.
    List {
        /// Only show the user with this name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Create a local user and primary group with durable recovery.
    Create(mutation::AccountUserCreateArgs),
    /// Modify gecos, home, or shell of an existing user with durable recovery.
    Modify(mutation::AccountUserModifyArgs),
    /// Delete a local user with destructive confirmation.
    Delete(mutation::AccountUserDeleteArgs),
}

#[derive(Debug, Subcommand)]
enum GroupCommands {
    /// List local groups from group without changing them.
    List,
    /// Create a local group with durable recovery.
    Create(mutation::AccountGroupCreateArgs),
    /// Delete a local group with destructive confirmation.
    Delete(mutation::AccountGroupDeleteArgs),
}

#[derive(Debug, Subcommand)]
enum NetworkCommands {
    /// List network interfaces and their addresses without changing them.
    Interfaces {
        /// Only show the interface with this name.
        #[arg(long)]
        ifname: Option<String>,
    },
    /// List routing table entries without changing them.
    Routes {
        /// Only show routes matching this destination.
        #[arg(long)]
        destination: Option<String>,
    },
    /// Show resolver nameservers from resolv.conf, or plan a persistent DNS change.
    Dns {
        /// Only show the systemd-resolved stub nameserver (127.0.0.53).
        #[arg(long)]
        stub: bool,
        /// Only show upstream nameservers (exclude the stub).
        #[arg(long)]
        upstream: bool,
        #[command(subcommand)]
        action: Option<mutation::NetworkDnsCommands>,
    },
    /// List nftables firewall tables, chains, and rules (read-only), or manage rules.
    Firewall {
        #[command(subcommand)]
        action: Option<mutation::FirewallCommands>,
    },
    /// List network virtual devices: bridges, VLANs, bonds (read-only).
    VirtualDevices,
    /// Run the persistent recovery unit for an original operation (internal).
    #[command(hide = true)]
    RecoveryRun { operation_id: String },
    /// Disarm recovery after a clean terminal readback.
    RecoveryDisarm { operation_id: String },
    /// Plan a persistent networkd address change (live apply remains gated).
    #[command(subcommand)]
    Address(mutation::NetworkAddressCommands),
    /// Plan a persistent networkd route change (live apply remains gated).
    #[command(subcommand)]
    Route(mutation::NetworkRouteCommands),
    /// Manage bridge virtual devices (create/delete.netdev files).
    #[command(subcommand)]
    Bridge(mutation::VirtualDeviceCommands),
    /// Manage VLAN virtual devices (create/delete.netdev files).
    #[command(subcommand)]
    Vlan(mutation::VirtualDeviceCommands),
    /// Manage bond virtual devices (create/delete.netdev files).
    #[command(subcommand)]
    Bond(mutation::VirtualDeviceCommands),
}

#[derive(Debug, Subcommand)]
enum StorageCommands {
    /// List block devices with filesystem, mount, and holder information.
    BlockDevices {
        /// Only show the device with this name (e.g. sda, nvme0n1).
        #[arg(long)]
        device: Option<String>,
    },
    /// List mount entries from procfs without changing them.
    Mounts {
        /// Only show mounts at this target path.
        #[arg(long)]
        target: Option<String>,
    },
    /// List swap areas from procfs without changing them.
    Swaps,
    /// Mount a block device at a target with destructive confirmation.
    Mount(mutation::StorageMountArgs),
    /// Unmount a target with destructive confirmation.
    Unmount(mutation::StorageUnmountArgs),
    /// Format a partition with a supported filesystem
    ///.
    Format(mutation::StorageFormatArgs),
    /// Manage partition tables on disposable disks.
    #[command(subcommand)]
    Partition(PartitionCommands),
    /// Manage filesystem quota limits.
    #[command(subcommand)]
    Quota(QuotaCommands),
    /// Inspect Btrfs/ZFS subvolumes and snapshots.
    #[command(subcommand)]
    Subvolumes(SubvolumeCommands),
    /// Manage Btrfs/ZFS subvolume creation.
    #[command(subcommand)]
    Subvolume(SubvolumeMutationCommands),
    /// Manage Btrfs/ZFS snapshot creation.
    #[command(subcommand)]
    Snapshot(SnapshotMutationCommands),
    /// Manage persistent fstab entries with destructive confirmation.
    #[command(subcommand)]
    Fstab(FstabCommands),
}

#[derive(Debug, Subcommand)]
enum PartitionCommands {
    /// Create a partition in free space on a disk
    ///.
    Create(mutation::StoragePartitionCreateArgs),
    /// Delete a partition from a disk
    ///.
    Delete(mutation::StoragePartitionDeleteArgs),
}

#[derive(Debug, Subcommand)]
enum QuotaCommands {
    /// Set user quota limits on a mounted ext4/xfs filesystem
    ///.
    Set(mutation::StorageQuotaSetArgs),
    /// List quota records for all filesystems with quotas enabled
    ///.
    List(QuotaListArgs),
    /// Show one quota record by mount target and principal
    ///.
    Get(QuotaGetArgs),
}

#[derive(Debug, clap::Args)]
struct QuotaListArgs {
    /// Only records for this mount target.
    #[arg(long)]
    target: Option<String>,
}

#[derive(Debug, clap::Args)]
struct QuotaGetArgs {
    /// Mount target of the filesystem.
    target: String,
    /// User principal name.
    #[arg(long, required_unless_present = "group", conflicts_with = "group")]
    user: Option<String>,
    /// Group principal name.
    #[arg(long, required_unless_present = "user", conflicts_with = "user")]
    group: Option<String>,
}

#[derive(Debug, Subcommand)]
enum SubvolumeCommands {
    /// List subvolumes and snapshots on Btrfs/ZFS mounts
    ///.
    List(SubvolumeListArgs),
}

#[derive(Debug, Subcommand)]
enum SubvolumeMutationCommands {
    /// Create a Btrfs/ZFS subvolume.
    Create(mutation::StorageSubvolumeCreateArgs),
    /// Delete a Btrfs/ZFS subvolume
    ///.
    Delete(mutation::StorageSubvolumeDeleteArgs),
}

#[derive(Debug, Subcommand)]
enum SnapshotMutationCommands {
    /// Create a Btrfs/ZFS snapshot.
    Create(mutation::StorageSnapshotCreateArgs),
    /// Delete a Btrfs/ZFS snapshot
    ///.
    Delete(mutation::StorageSnapshotDeleteArgs),
}

#[derive(Debug, clap::Args)]
struct SubvolumeListArgs {
    /// Only entries for this mount target.
    #[arg(long)]
    target: Option<String>,
}

#[derive(Debug, Subcommand)]
enum FstabCommands {
    /// Add a persistent fstab entry with destructive confirmation.
    Add(mutation::StorageFstabAddArgs),
    /// Remove a persistent fstab entry with destructive confirmation.
    Remove(mutation::StorageFstabRemoveArgs),
}

#[derive(Debug, Subcommand)]
enum PackagesCommands {
    /// Summarize the local dpkg status database.
    Status,
    /// Refresh APT package lists from the configured sources.
    Refresh(mutation::PackagesRefreshArgs),
    /// Install a package with explicit destructive confirmation.
    Install(mutation::PackagesMutationArgs),
    /// Upgrade an installed package with explicit destructive confirmation.
    Upgrade(mutation::PackagesMutationArgs),
    /// List configured APT repository sources (read-only).
    Repositories,
    /// Manage servctl-managed APT repository sources.
    #[command(subcommand)]
    Repository(RepositoryCommands),
}

#[derive(Debug, Subcommand)]
enum RepositoryCommands {
    /// Add a servctl-managed repository source with destructive confirmation.
    Add(mutation::PackagesRepositoryAddArgs),
    /// Remove a servctl-managed repository source with destructive confirmation.
    Remove(mutation::PackagesRepositoryRemoveArgs),
}

fn main() {
    let cli = Cli::parse();
    let json = cli.json;

    // --tui flag: launch the interactive TUI
    if cli.tui {
        let exit_code = servctl_tui::run();
        process::exit(exit_code as i32);
    }

    if cli.command.is_none() {
        if json {
            exit_with_error(
                ServctlError::invalid_input(
                    "specify a subcommand, use --tui for interactive mode, or --help",
                ),
                true,
            );
        }

        let mut command = Cli::command();
        if let Err(error) = command.print_help() {
            exit_with_error(
                ServctlError::internal(format!("unable to display help: {error}")),
                false,
            );
        }
        println!();
        eprintln!("Tip: use --tui for interactive mode, or --help for usage.");
        process::exit(ErrorCode::InvalidInput.exit_code());
    }

    if let Err(error) = execute(cli) {
        exit_with_error(error, json);
    }
}

fn execute(cli: Cli) -> Result<(), ServctlError> {
    let config = match cli.config.as_deref() {
        Some(path) => Config::load(path)?,
        None => Config::load_default()?,
    };
    let logger = DiagnosticLogger::new(config.core.log_level);
    let engine = ReadEngine::new(built_in_registry()?, built_in_backend_registry()?);
    let system_backend = SystemInfoBackend::new();
    let package_backend = PackageStatusBackend::new();
    let services_backend = SystemdBackend::new();
    let accounts_backend = AccountsBackend::new();
    let network_backend = NetworkBackend::new();
    let storage_backend = StorageBackend::new();
    let context = LocalReadContext::new(
        ReadBackends {
            system: &system_backend,
            packages: &package_backend,
            services: &services_backend,
            accounts: &accounts_backend,
            network: &network_backend,
            storage: &storage_backend,
        },
        [Capability::SystemRead, Capability::PackagesRead],
    )
    .with_config(config.clone());
    logger.log(LogLevel::Debug, "read engine initialized")?;

    match cli.command {
        Some(Commands::System(SystemCommands::Info)) => {
            let info = read_system_info(&engine, &context)?;
            if cli.json {
                print_json(&Envelope::ok(info))?;
            } else {
                print_system_info(&info);
            }
        }
        Some(Commands::System(SystemCommands::Hostname { action })) => {
            match action {
                Some(command) => {
                    mutation::execute_hostname(command, cli.json, &context)?;
                }
                None => {
                    // No subcommand: show current hostname (lenient read)
                    let backend = HostnameBackend::new();
                    let state = backend.read_hostname_display()?;
                    if cli.json {
                        print_json(&Envelope::ok(state))?;
                    } else {
                        println!("Static hostname:  {}", state.static_hostname);
                        println!("Kernel hostname:  {}", state.kernel_hostname);
                    }
                }
            }
        }
        Some(Commands::System(SystemCommands::Services(command))) => {
            execute_services(command, cli.json, &engine, &context)?;
        }
        Some(Commands::Accounts(command)) => {
            execute_accounts(command, cli.json, &engine, &context)?;
        }
        Some(Commands::Network(command)) => {
            execute_network(command, cli.json, &engine, &context)?;
        }
        Some(Commands::Storage(command)) => {
            execute_storage(command, cli.json, &engine, &context)?;
        }
        Some(Commands::Packages(PackagesCommands::Status)) => {
            let status = read_package_status(&engine, &context)?;
            if cli.json {
                print_json(&Envelope::ok(status))?;
            } else {
                print_package_status(&status);
            }
        }
        Some(Commands::Packages(PackagesCommands::Refresh(args))) => {
            mutation::execute_packages_refresh(args, cli.json, &context)?;
        }
        Some(Commands::Packages(PackagesCommands::Install(args))) => {
            mutation::execute_packages_mutation("install", args, cli.json, &context)?;
        }
        Some(Commands::Packages(PackagesCommands::Upgrade(args))) => {
            mutation::execute_packages_mutation("upgrade", args, cli.json, &context)?;
        }
        Some(Commands::Packages(PackagesCommands::Repositories)) => {
            let entries = read_repositories(&engine, &context)?;
            if cli.json {
                print_json(&Envelope::ok(entries))?;
            } else {
                for entry in &entries {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        entry.source_file,
                        entry.location,
                        entry.types.join(","),
                        entry.uris.join(","),
                        entry.suites.join(","),
                        entry.signed_by.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        Some(Commands::Packages(PackagesCommands::Repository(RepositoryCommands::Add(args)))) => {
            mutation::execute_packages_repository_add(args, cli.json, &context)?;
        }
        Some(Commands::Packages(PackagesCommands::Repository(RepositoryCommands::Remove(
            args,
        )))) => {
            mutation::execute_packages_repository_remove(args, cli.json, &context)?;
        }
        Some(Commands::Operations(command)) => {
            mutation::execute_operations(command, cli.json, &context)?;
        }
        Some(Commands::Api(ApiCommands::Serve(args))) => {
            servctl_api::serve_with_executor(&args.socket, &args.executor_socket)?;
        }
        Some(Commands::Api(ApiCommands::ServeHttp(args))) => {
            servctl_api::http::serve_http_with_executor(
                &args.listen,
                &args.token_file,
                config,
                &args.executor_socket,
            )?;
        }
        Some(Commands::Api(ApiCommands::ServeHttps(args))) => {
            servctl_api::http::serve_https_with_executor_and_tls(
                "",
                &args.token_file,
                config,
                &args.executor_socket,
                servctl_api::http::TlsOverride {
                    certificate_path: args.tls_certificate,
                    private_key_path: args.tls_private_key,
                    client_ca_path: args.tls_client_ca,
                },
            )?;
        }
        Some(Commands::Api(ApiCommands::Executor(args))) => {
            servctl_api::executor::serve_executor(
                config,
                servctl_api::executor::ExecutorOptions {
                    socket_path: args.socket,
                    socket_group: args.socket_group,
                    local_user: args.local_user,
                    unix_user: args.unix_user,
                    remote_user: args.remote_user,
                },
            )?;
        }
        Some(Commands::Api(ApiCommands::Socket(command))) => {
            execute_api_socket(command, cli.json)?;
        }
        Some(Commands::Doctor) => {
            let report = doctor(&engine, &context);
            if cli.json {
                print_json(&Envelope::ok(report))?;
            } else {
                print_doctor_report(&report);
            }
        }
        Some(Commands::Describe(args)) => {
            execute_describe(&args, cli.json, &engine, &context)?;
        }
        Some(Commands::Completions(args)) => {
            let mut cmd = Cli::command();
            let bin_name = cmd.get_name().to_string();
            clap_complete::generate(args.shell, &mut cmd, bin_name, &mut std::io::stdout());
        }
        None => {
            return Err(ServctlError::invalid_input(
                "a subcommand is required; use --help for usage",
            ));
        }
    }

    Ok(())
}

fn built_in_registry() -> Result<ModuleRegistry, ServctlError> {
    let mut registry = ModuleRegistry::new();
    registry.register(SystemModule::descriptor())?;
    registry.register(ServicesModule::descriptor())?;
    registry.register(HostnameModule::descriptor())?;
    registry.register(PackagesModule::descriptor())?;
    registry.register(AccountsModule::descriptor())?;
    registry.register(NetworkModule::descriptor())?;
    registry.register(StorageModule::descriptor())?;
    Ok(registry)
}

fn built_in_backend_registry() -> Result<BackendRegistry, ServctlError> {
    let mut registry = BackendRegistry::new();
    registry.register(SystemInfoBackend::descriptor())?;
    registry.register(SystemdBackend::descriptor())?;
    registry.register(SystemdMutationBackend::descriptor())?;
    registry.register(HostnameBackend::descriptor())?;
    registry.register(PackageStatusBackend::descriptor())?;
    registry.register(PackagesMutationBackend::descriptor())?;
    registry.register(AccountsBackend::descriptor())?;
    registry.register(AccountsMutationBackend::descriptor())?;
    registry.register(NetworkBackend::descriptor())?;
    registry.register(NetworkMutationBackend::descriptor())?;
    registry.register(StorageBackend::descriptor())?;
    registry.register(StorageMutationBackend::descriptor())?;
    Ok(registry)
}

fn read_system_info(
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<SystemInfo, ServctlError> {
    match engine.execute(ReadOperation::SystemInfo, context)? {
        ReadOutput::SystemInfo(info) => Ok(info),
        _ => Err(ServctlError::internal(
            "read engine returned the wrong system-info output type",
        )),
    }
}

fn read_package_status(
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<PackageStatus, ServctlError> {
    match engine.execute(ReadOperation::PackagesStatus, context)? {
        ReadOutput::PackagesStatus(status) => Ok(status),
        _ => Err(ServctlError::internal(
            "read engine returned the wrong package-status output type",
        )),
    }
}

fn read_repositories(
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<Vec<servctl_core::RepositoryEntry>, ServctlError> {
    match engine.execute(ReadOperation::PackagesRepositories, context)? {
        ReadOutput::PackagesRepositories(entries) => Ok(entries),
        _ => Err(ServctlError::internal(
            "read engine returned the wrong repositories output type",
        )),
    }
}

fn read_services(
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<Vec<servctl_core::ServiceUnitStatus>, ServctlError> {
    match engine.execute(ReadOperation::SystemServices, context)? {
        ReadOutput::Services(units) => Ok(units),
        _ => Err(ServctlError::internal(
            "read engine returned the wrong services output type",
        )),
    }
}

fn read_accounts(
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<AccountsDirectory, ServctlError> {
    match engine.execute(ReadOperation::Accounts, context)? {
        ReadOutput::Accounts(directory) => Ok(directory),
        _ => Err(ServctlError::internal(
            "read engine returned the wrong accounts output type",
        )),
    }
}

fn execute_network(
    command: NetworkCommands,
    json: bool,
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    match command {
        NetworkCommands::RecoveryRun { operation_id } => {
            return mutation::execute_network_recovery_run(&operation_id, json, context);
        }
        NetworkCommands::RecoveryDisarm { operation_id } => {
            return mutation::execute_network_recovery_disarm(&operation_id, json, context);
        }
        NetworkCommands::Address(command) => {
            return mutation::execute_network_address(command, json, context);
        }
        NetworkCommands::Route(command) => {
            return mutation::execute_network_route(command, json, context);
        }
        NetworkCommands::Bridge(command) => {
            return mutation::execute_virtual_device("bridge", command, json, context);
        }
        NetworkCommands::Vlan(command) => {
            return mutation::execute_virtual_device("vlan", command, json, context);
        }
        NetworkCommands::Bond(command) => {
            return mutation::execute_virtual_device("bond", command, json, context);
        }
        NetworkCommands::Dns {
            stub,
            upstream,
            action,
        } => {
            if let Some(inner) = action {
                return mutation::execute_network_dns(inner, json, context);
            }
            // No subcommand: list DNS (read-only).
            let dns = match engine.execute(ReadOperation::NetworkDns, context)? {
                ReadOutput::NetworkDns(dns) => dns,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong network DNS output type",
                    ));
                }
            };
            // Apply filters
            let nameservers: Vec<String> = if stub {
                dns.nameservers
                    .into_iter()
                    .filter(|ns| ns == "127.0.0.53")
                    .collect()
            } else if upstream {
                dns.nameservers
                    .into_iter()
                    .filter(|ns| ns != "127.0.0.53")
                    .collect()
            } else {
                dns.nameservers
            };
            if json {
                let filtered = servctl_core::DnsConfig { nameservers };
                print_json(&Envelope::ok(filtered))?;
            } else {
                for nameserver in &nameservers {
                    println!("nameserver {nameserver}");
                }
            }
            return Ok(());
        }
        NetworkCommands::Interfaces { ifname } => {
            let interfaces = match engine.execute(ReadOperation::NetworkInterfaces, context)? {
                ReadOutput::NetworkInterfaces(interfaces) => interfaces,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong network interfaces output type",
                    ));
                }
            };
            let interfaces: Vec<_> = if let Some(name) = ifname {
                interfaces.into_iter().filter(|i| i.name == name).collect()
            } else {
                interfaces
            };
            if json {
                print_json(&Envelope::ok(interfaces))?;
            } else {
                for interface in &interfaces {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        interface.name,
                        interface.mtu,
                        interface.operstate,
                        interface.mac,
                        serde_json::to_string(&interface.manager)
                            .map(|manager| manager.trim_matches('"').to_string())
                            .unwrap_or_else(|_| "unknown".to_string())
                    );
                    for address in &interface.addresses {
                        println!(
                            "  {:}\t{:}\t{:}",
                            address.family, address.local, address.prefix_len
                        );
                    }
                }
            }
        }
        NetworkCommands::Routes { destination } => {
            let routes = match engine.execute(ReadOperation::NetworkRoutes, context)? {
                ReadOutput::NetworkRoutes(routes) => routes,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong network routes output type",
                    ));
                }
            };
            let routes: Vec<_> = if let Some(dest) = destination {
                routes
                    .into_iter()
                    .filter(|r| r.destination == dest)
                    .collect()
            } else {
                routes
            };
            if json {
                print_json(&Envelope::ok(routes))?;
            } else {
                for route in &routes {
                    println!(
                        "{}\t{}\t{}",
                        route.destination,
                        route.gateway.as_deref().unwrap_or("-"),
                        route.interface.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        NetworkCommands::Firewall { action } => {
            if let Some(inner) = action {
                return mutation::execute_firewall(inner, json, context);
            }
            // No subcommand: list firewall (read-only).
            let tables = match engine.execute(ReadOperation::NetworkFirewall, context)? {
                ReadOutput::NetworkFirewall(tables) => tables,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong network firewall output type",
                    ));
                }
            };
            if json {
                print_json(&Envelope::ok(tables))?;
            } else {
                for table in &tables {
                    println!("table {} {}", table.family, table.name);
                    for chain in &table.chains {
                        let hook = chain.hook.as_deref().unwrap_or("-");
                        let policy = chain.policy.as_deref().unwrap_or("-");
                        println!(
                            "  chain {}\thook={}\tpolicy={}\trules={}",
                            chain.name,
                            hook,
                            policy,
                            chain.rules.len()
                        );
                        for rule in &chain.rules {
                            println!("    {}", rule.description);
                        }
                    }
                }
            }
            return Ok(());
        }
        NetworkCommands::VirtualDevices => {
            let devices = match engine.execute(ReadOperation::NetworkVirtualDevices, context)? {
                ReadOutput::NetworkVirtualDevices(devices) => devices,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong network virtual devices output type",
                    ));
                }
            };
            if json {
                print_json(&Envelope::ok(devices))?;
            } else {
                for device in &devices {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        device.name, device.kind, device.operstate, device.mtu, device.mac
                    );
                    for (key, value) in &device.properties {
                        println!("  {key}={value}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn execute_storage(
    command: StorageCommands,
    json: bool,
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    match command {
        StorageCommands::BlockDevices { device } => {
            let devices = match engine.execute(ReadOperation::StorageBlockDevices, context)? {
                ReadOutput::StorageBlockDevices(devices) => devices,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong storage block devices output type",
                    ));
                }
            };
            let devices: Vec<_> = if let Some(name) = device {
                devices.into_iter().filter(|d| d.name == name).collect()
            } else {
                devices
            };
            if json {
                print_json(&Envelope::ok(devices))?;
            } else {
                for device in &devices {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        device.name,
                        device.size_bytes,
                        device.kind,
                        device.filesystem.as_deref().unwrap_or("-"),
                        device.mount_points.join(",")
                    );
                }
            }
        }
        StorageCommands::Mounts { target } => {
            let mounts = match engine.execute(ReadOperation::StorageMounts, context)? {
                ReadOutput::StorageMounts(mounts) => mounts,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong storage mounts output type",
                    ));
                }
            };
            let mounts: Vec<_> = if let Some(tgt) = target {
                mounts.into_iter().filter(|m| m.target == tgt).collect()
            } else {
                mounts
            };
            if json {
                print_json(&Envelope::ok(mounts))?;
            } else {
                for mount in &mounts {
                    println!("{}\t{}\t{}", mount.source, mount.target, mount.fstype);
                }
            }
        }
        StorageCommands::Swaps => {
            let swaps = match engine.execute(ReadOperation::StorageSwaps, context)? {
                ReadOutput::StorageSwaps(swaps) => swaps,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong storage swaps output type",
                    ));
                }
            };
            if json {
                print_json(&Envelope::ok(swaps))?;
            } else {
                for swap in &swaps {
                    println!(
                        "{}\t{}\t{}\t{}",
                        swap.path, swap.size_bytes, swap.used_bytes, swap.priority
                    );
                }
            }
        }
        StorageCommands::Mount(args) => mutation::execute_storage_mount(args, json, context)?,
        StorageCommands::Unmount(args) => mutation::execute_storage_unmount(args, json, context)?,
        StorageCommands::Format(args) => mutation::execute_storage_format(args, json, context)?,
        StorageCommands::Partition(PartitionCommands::Create(args)) => {
            mutation::execute_storage_partition_create(args, json, context)?
        }
        StorageCommands::Partition(PartitionCommands::Delete(args)) => {
            mutation::execute_storage_partition_delete(args, json, context)?
        }
        StorageCommands::Quota(QuotaCommands::Set(args)) => {
            mutation::execute_storage_quota_set(args, json, context)?
        }
        StorageCommands::Quota(QuotaCommands::List(args)) => {
            let entries = read_quota_entries(engine, context)?;
            let entries: Vec<_> = entries
                .into_iter()
                .filter(|entry| {
                    args.target
                        .as_ref()
                        .is_none_or(|target| &entry.target == target)
                })
                .collect();
            if json {
                print_json(&Envelope::ok(entries))?;
            } else {
                for entry in &entries {
                    print_quota_entry(entry);
                }
            }
        }
        StorageCommands::Quota(QuotaCommands::Get(args)) => {
            let (kind, name) = match (args.user, args.group) {
                (Some(user), None) => ("user", user),
                (None, Some(group)) => ("group", group),
                _ => {
                    return Err(ServctlError::invalid_input(
                        "exactly one of --user or --group is required",
                    ));
                }
            };
            let entry = read_quota_entries(engine, context)?
                .into_iter()
                .find(|entry| {
                    entry.target == args.target
                        && entry.principal_kind == kind
                        && entry.name == name
                })
                .ok_or_else(|| {
                    ServctlError::invalid_input(format!(
                        "quota record not found: {kind} {name} on {}",
                        args.target
                    ))
                })?;
            if json {
                print_json(&Envelope::ok(entry))?;
            } else {
                print_quota_entry(&entry);
            }
        }
        StorageCommands::Subvolumes(SubvolumeCommands::List(args)) => {
            let entries = match engine.execute(ReadOperation::StorageSubvolumes, context)? {
                ReadOutput::StorageSubvolumes(entries) => entries,
                _ => {
                    return Err(ServctlError::internal(
                        "read engine returned the wrong storage subvolumes output type",
                    ));
                }
            };
            let entries: Vec<_> = entries
                .into_iter()
                .filter(|entry| {
                    args.target
                        .as_ref()
                        .is_none_or(|target| &entry.target == target)
                })
                .collect();
            if json {
                print_json(&Envelope::ok(entries))?;
            } else {
                for entry in &entries {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        entry.target,
                        entry.filesystem,
                        entry.id.as_deref().unwrap_or("-"),
                        entry.path,
                        if entry.snapshot {
                            "snapshot"
                        } else {
                            "subvolume"
                        }
                    );
                }
            }
        }
        StorageCommands::Subvolume(SubvolumeMutationCommands::Create(args)) => {
            mutation::execute_storage_subvolume_create(args, json, context)?
        }
        StorageCommands::Subvolume(SubvolumeMutationCommands::Delete(args)) => {
            mutation::execute_storage_subvolume_delete(args, json, context)?
        }
        StorageCommands::Snapshot(SnapshotMutationCommands::Create(args)) => {
            mutation::execute_storage_snapshot_create(args, json, context)?
        }
        StorageCommands::Snapshot(SnapshotMutationCommands::Delete(args)) => {
            mutation::execute_storage_snapshot_delete(args, json, context)?
        }
        StorageCommands::Fstab(FstabCommands::Add(args)) => {
            mutation::execute_storage_fstab_add(args, json, context)?
        }
        StorageCommands::Fstab(FstabCommands::Remove(args)) => {
            mutation::execute_storage_fstab_remove(args, json, context)?
        }
    }
    Ok(())
}

fn execute_accounts(
    command: AccountsCommands,
    json: bool,
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    match command {
        AccountsCommands::Users(UserCommands::List { name }) => {
            let directory = read_accounts(engine, context)?;
            let users: Vec<_> = if let Some(n) = name {
                directory
                    .users
                    .into_iter()
                    .filter(|u| u.name == n)
                    .collect()
            } else {
                directory.users
            };
            if json {
                print_json(&Envelope::ok(users))?;
            } else {
                for user in &users {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        user.name, user.uid, user.gid, user.home, user.shell
                    );
                }
            }
            Ok(())
        }
        AccountsCommands::Groups(GroupCommands::List) => {
            let directory = read_accounts(engine, context)?;
            if json {
                print_json(&Envelope::ok(directory.groups))?;
            } else {
                for group in &directory.groups {
                    println!("{}\t{}\t{}", group.name, group.gid, group.members.join(","));
                }
            }
            Ok(())
        }
        AccountsCommands::Users(UserCommands::Create(args)) => {
            mutation::execute_account_user_create(args, json, context)
        }
        AccountsCommands::Users(UserCommands::Modify(args)) => {
            mutation::execute_account_user_modify(args, json, context)
        }
        AccountsCommands::Groups(GroupCommands::Create(args)) => {
            mutation::execute_account_group_create(args, json, context)
        }
        AccountsCommands::Users(UserCommands::Delete(args)) => {
            mutation::execute_account_user_delete(args, json, context)
        }
        AccountsCommands::Groups(GroupCommands::Delete(args)) => {
            mutation::execute_account_group_delete(args, json, context)
        }
    }
}

fn execute_services(
    command: ServicesCommands,
    json: bool,
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    match command {
        ServicesCommands::Start(args) => {
            return mutation::execute_service_mutation("start", args, json, context);
        }
        ServicesCommands::Stop(args) => {
            return mutation::execute_service_mutation("stop", args, json, context);
        }
        ServicesCommands::Restart(args) => {
            return mutation::execute_service_mutation("restart", args, json, context);
        }
        ServicesCommands::Enable(args) => {
            return mutation::execute_service_mutation("enable", args, json, context);
        }
        ServicesCommands::Disable(args) => {
            return mutation::execute_service_mutation("disable", args, json, context);
        }
        _ => {}
    }
    let units = read_services(engine, context)?;
    match command {
        ServicesCommands::List { unit } => {
            let units: Vec<_> = if let Some(name) = unit {
                units.into_iter().filter(|u| u.name == name).collect()
            } else {
                units
            };
            if json {
                print_json(&Envelope::ok(units))?;
            } else {
                print_services(&units);
            }
        }
        ServicesCommands::Status { name } => {
            let unit = units
                .into_iter()
                .find(|unit| unit.name == name)
                .ok_or_else(|| ServctlError::invalid_input(format!("service not found: {name}")))?;
            if json {
                print_json(&Envelope::ok(unit))?;
            } else {
                print_service(&unit);
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn print_services(units: &[servctl_core::ServiceUnitStatus]) {
    for unit in units {
        print_service(unit);
    }
}

fn print_service(unit: &servctl_core::ServiceUnitStatus) {
    println!(
        "{}\t{}\t{}\t{}\t{}",
        unit.name, unit.load, unit.active, unit.sub, unit.description
    );
}

fn read_quota_entries(
    engine: &ReadEngine,
    context: &dyn ReadContext,
) -> Result<Vec<servctl_core::QuotaEntry>, ServctlError> {
    match engine.execute(ReadOperation::StorageQuotas, context)? {
        ReadOutput::StorageQuotas(entries) => Ok(entries),
        _ => Err(ServctlError::internal(
            "read engine returned the wrong storage quotas output type",
        )),
    }
}

fn print_quota_entry(entry: &servctl_core::QuotaEntry) {
    println!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        entry.target,
        entry.principal_kind,
        entry.name,
        entry.flags,
        entry.block_used,
        entry.block_soft,
        entry.block_hard,
        entry.inode_used,
        entry.inode_soft,
        entry.inode_hard
    );
}

fn execute_api_socket(command: ApiSocketCommands, json: bool) -> Result<(), ServctlError> {
    use std::process::Command;

    let run_systemctl = |args: &[&str]| -> Result<String, ServctlError> {
        let output = Command::new("/usr/bin/systemctl")
            .args(args)
            .output()
            .map_err(|e| ServctlError::execution(format!("failed to run systemctl: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() {
            return Err(ServctlError::execution(format!(
                "systemctl {} failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(stdout)
    };

    match command {
        ApiSocketCommands::Enable(args) => {
            let unit = match args.socket.as_str() {
                "http" => "servctl-api-http.socket",
                "unix" => "servctl-api-unix.socket",
                other => {
                    return Err(ServctlError::invalid_input(format!(
                        "unknown socket: {other}. Use 'http' or 'unix'."
                    )));
                }
            };
            let output = run_systemctl(&["enable", "--now", unit])?;
            if json {
                print_json(&Envelope::ok(serde_json::json!({
                    "action": "enable",
                    "unit": unit,
                    "output": output,
                })))?;
            } else {
                println!("Enabled and started {unit}");
            }
        }
        ApiSocketCommands::Disable(args) => {
            let unit = match args.socket.as_str() {
                "http" => "servctl-api-http.socket",
                "unix" => "servctl-api-unix.socket",
                other => {
                    return Err(ServctlError::invalid_input(format!(
                        "unknown socket: {other}. Use 'http' or 'unix'."
                    )));
                }
            };
            let output = run_systemctl(&["disable", "--now", unit])?;
            if json {
                print_json(&Envelope::ok(serde_json::json!({
                    "action": "disable",
                    "unit": unit,
                    "output": output,
                })))?;
            } else {
                println!("Disabled and stopped {unit}");
            }
        }
        ApiSocketCommands::Status => {
            let http = run_systemctl(&["status", "servctl-api-http.socket", "--no-pager"])
                .unwrap_or_else(|e| e.to_string());
            let unix = run_systemctl(&["status", "servctl-api-unix.socket", "--no-pager"])
                .unwrap_or_else(|e| e.to_string());
            if json {
                print_json(&Envelope::ok(serde_json::json!({
                    "http": http,
                    "unix": unix,
                })))?;
            } else {
                println!("=== servctl-api-http.socket ===");
                println!("{http}");
                println!();
                println!("=== servctl-api-unix.socket ===");
                println!("{unix}");
            }
        }
    }
    Ok(())
}

fn execute_describe(
    args: &DescribeArgs,
    json: bool,
    _engine: &ReadEngine,
    _context: &dyn ReadContext,
) -> Result<(), ServctlError> {
    // Look up the operation in the module registry
    let mut modules = ModuleRegistry::new();
    for descriptor in [
        SystemModule::descriptor(),
        HostnameModule::descriptor(),
        PackagesModule::descriptor(),
        ServicesModule::descriptor(),
        AccountsModule::descriptor(),
        NetworkModule::descriptor(),
        StorageModule::descriptor(),
    ] {
        modules.register(descriptor)?;
    }

    let operation = modules.get_operation(&args.operation_id).ok_or_else(|| {
        ServctlError::invalid_input(format!(
            "unknown operation: {}. Check --help for available operations.",
            args.operation_id
        ))
    })?;

    if json {
        let description = serde_json::json!({
            "id": operation.id,
            "operation_type": operation.operation_type,
            "risk": format!("{:?}", operation.risk),
            "capabilities": operation.capabilities.iter().map(|c| format!("{:?}", c)).collect::<Vec<_>>(),
            "resources": operation.resources,
        });
        print_json(&Envelope::ok(description))?;
    } else {
        println!("Operation:     {}", operation.id);
        println!("Type:          {}", operation.operation_type);
        println!("Risk:          {:?}", operation.risk);
        println!("Capabilities:  {:?}", operation.capabilities);
        println!("Resources:     {:?}", operation.resources);
        println!();
        println!("Use 'servctl <command> --dry-run' to preview the plan before applying.");
    }
    Ok(())
}

fn doctor(engine: &ReadEngine, context: &dyn ReadContext) -> DoctorReport {
    let mut checks = Vec::new();

    match read_system_info(engine, context) {
        Ok(info) => {
            let supported = info.os_id == "debian" && info.os_version == "13";
            checks.push(DoctorCheck {
                name: "platform".to_string(),
                status: if supported {
                    DoctorStatus::Ok
                } else {
                    DoctorStatus::Warning
                },
                message: if supported {
                    "Debian 13 detected".to_string()
                } else {
                    format!(
                        "{} {} detected; read-only diagnostics only until Debian 13 mutation support is validated",
                        info.os_id, info.os_version
                    )
                },
            });
            checks.push(DoctorCheck {
                name: "system-info".to_string(),
                status: DoctorStatus::Ok,
                message: "system information is readable".to_string(),
            });
        }
        Err(error) => checks.push(DoctorCheck {
            name: "system-info".to_string(),
            status: DoctorStatus::Error,
            message: error.message,
        }),
    }

    match read_package_status(engine, context) {
        Ok(status) => checks.push(DoctorCheck {
            name: "package-status".to_string(),
            status: DoctorStatus::Ok,
            message: format!("dpkg status is readable ({} packages)", status.total),
        }),
        Err(error) => checks.push(DoctorCheck {
            name: "package-status".to_string(),
            status: DoctorStatus::Error,
            message: error.message,
        }),
    }

    match read_services(engine, context) {
        Ok(units) => checks.push(DoctorCheck {
            name: "services".to_string(),
            status: DoctorStatus::Ok,
            message: format!("{} systemd service units are readable", units.len()),
        }),
        Err(error) => checks.push(DoctorCheck {
            name: "services".to_string(),
            status: DoctorStatus::Error,
            message: error.message,
        }),
    }

    match read_accounts(engine, context) {
        Ok(directory) => checks.push(DoctorCheck {
            name: "accounts".to_string(),
            status: DoctorStatus::Ok,
            message: format!(
                "{} users and {} groups are readable",
                directory.users.len(),
                directory.groups.len()
            ),
        }),
        Err(error) => checks.push(DoctorCheck {
            name: "accounts".to_string(),
            status: DoctorStatus::Error,
            message: error.message,
        }),
    }

    checks.push(operations_health_check());
    checks.push(state_directory_check());
    DoctorReport { checks }
}

/// Read-only operation-history health: unresolved records need operator
/// reconciliation or linked recovery; nothing is reconciled or written here.
fn operations_health_check() -> DoctorCheck {
    if !Path::new("/var/lib/servctl/operations").exists() {
        return DoctorCheck {
            name: "operations".to_string(),
            status: DoctorStatus::Ok,
            message: "operation history is not initialized; no writes performed".to_string(),
        };
    }
    let mut store = FileOperationStore::new(FileStatePaths::default());
    match store.list_operations() {
        Ok(records) => {
            let unresolved = records
                .iter()
                .filter(|record| record.phase.is_unresolved())
                .count();
            if unresolved == 0 {
                DoctorCheck {
                    name: "operations".to_string(),
                    status: DoctorStatus::Ok,
                    message: format!("{} operation records; none unresolved", records.len()),
                }
            } else {
                DoctorCheck {
                    name: "operations".to_string(),
                    status: DoctorStatus::Warning,
                    message: format!(
                        "{} of {} operation records are unresolved; run `servctl operations list` and reconcile or recover them",
                        unresolved,
                        records.len()
                    ),
                }
            }
        }
        Err(error) => DoctorCheck {
            name: "operations".to_string(),
            status: DoctorStatus::Warning,
            message: format!("operation history is not readable: {error}"),
        },
    }
}

fn state_directory_check() -> DoctorCheck {
    let path = Path::new("/var/lib/servctl");
    match std::fs::metadata(path) {
        Ok(_) => match std::fs::read_dir(path) {
            Ok(_) => DoctorCheck {
                name: "state-directory".to_string(),
                status: DoctorStatus::Ok,
                message: "state directory is readable; no writes performed".to_string(),
            },
            Err(error) => DoctorCheck {
                name: "state-directory".to_string(),
                status: DoctorStatus::Warning,
                message: format!("state directory is not readable: {error}"),
            },
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DoctorCheck {
            name: "state-directory".to_string(),
            status: DoctorStatus::Ok,
            message: "state directory is not initialized; no writes performed".to_string(),
        },
        Err(error) => DoctorCheck {
            name: "state-directory".to_string(),
            status: DoctorStatus::Warning,
            message: format!("unable to inspect state directory: {error}"),
        },
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), ServctlError> {
    let encoded = serde_json::to_string(value)
        .map_err(|error| ServctlError::internal(format!("unable to serialize JSON: {error}")))?;
    println!("{encoded}");
    Ok(())
}

fn print_system_info(info: &SystemInfo) {
    println!("Hostname: {}", info.hostname);
    println!("OS: {}", info.os);
    println!("OS ID: {}", info.os_id);
    println!("OS version: {}", info.os_version);
    println!("Kernel: {}", info.kernel);
    println!("Architecture: {}", info.architecture);
}

fn print_package_status(status: &PackageStatus) {
    println!("Total packages: {}", status.total);
    println!("Installed: {}", status.installed);
    println!("Not installed: {}", status.not_installed);
    println!("Config files remaining: {}", status.config_files);
    println!("Other states: {}", status.other);
}

fn print_doctor_report(report: &DoctorReport) {
    for check in &report.checks {
        println!(
            "[{}] {}: {}",
            status_name(check.status),
            check.name,
            check.message
        );
    }
}

fn status_name(status: DoctorStatus) -> &'static str {
    match status {
        DoctorStatus::Ok => "ok",
        DoctorStatus::Warning => "warning",
        DoctorStatus::Error => "error",
    }
}

fn exit_with_error(error: ServctlError, json: bool) -> ! {
    if json {
        let envelope = Envelope::<serde_json::Value>::err(error.clone());
        match serde_json::to_string(&envelope) {
            Ok(encoded) => println!("{encoded}"),
            Err(serialization_error) => {
                eprintln!("unable to serialize error envelope: {serialization_error}");
                process::exit(ErrorCode::InternalError.exit_code());
            }
        }
    } else {
        eprintln!(
            "error: {} [{}]",
            redact_sensitive_values(&error.message),
            error.code.as_str()
        );
    }
    process::exit(error.exit_code());
}
