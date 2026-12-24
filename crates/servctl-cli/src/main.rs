use std::path::Path;
use std::process;

use clap::{CommandFactory, Parser, Subcommand};
use serde::Serialize;
use servctl_backends::{PackageStatusBackend, SystemInfoBackend};
use servctl_core::{
    DoctorCheck, DoctorReport, DoctorStatus, Envelope, ErrorCode, ModuleRegistry, PackageStatus,
    PackageStatusReader, ServctlError, SystemInfo, SystemInfoReader,
};
use servctl_modules::{PackagesModule, SystemModule};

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
    /// Run read-only diagnostics.
    Doctor,
}

#[derive(Debug, Subcommand)]
enum SystemCommands {
    /// Show OS, kernel, hostname, and architecture information.
    Info,
}

#[derive(Debug, Subcommand)]
enum PackagesCommands {
    /// Summarize the local dpkg status database.
    Status,
}

fn main() {
    let cli = Cli::parse();
    let json = cli.json;

    if cli.command.is_none() {
        if json {
            exit_with_error(
                ServctlError::invalid_input(
                    "interactive TUI is not implemented; specify a read-only subcommand or --help",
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
        eprintln!("Interactive TUI is not implemented yet; use --help or a read-only subcommand.");
        process::exit(ErrorCode::InvalidInput.exit_code());
    }

    if let Err(error) = execute(cli) {
        exit_with_error(error, json);
    }
}

fn execute(cli: Cli) -> Result<(), ServctlError> {
    let registry = built_in_registry()?;
    if registry.get("system").is_none() || registry.get("packages").is_none() {
        return Err(ServctlError::internal(
            "built-in module registry is incomplete",
        ));
    }

    let system_backend = SystemInfoBackend::new();
    let package_backend = PackageStatusBackend::new();
    let system_module = SystemModule;
    let packages_module = PackagesModule;

    match cli.command {
        Some(Commands::System(SystemCommands::Info)) => {
            let info = system_module.info(&system_backend)?;
            if cli.json {
                print_json(&Envelope::ok(info))?;
            } else {
                print_system_info(&info);
            }
        }
        Some(Commands::Packages(PackagesCommands::Status)) => {
            let status = packages_module.status(&package_backend)?;
            if cli.json {
                print_json(&Envelope::ok(status))?;
            } else {
                print_package_status(&status);
            }
        }
        Some(Commands::Doctor) => {
            let report = doctor(
                &system_module,
                &packages_module,
                &system_backend,
                &package_backend,
            );
            if cli.json {
                print_json(&Envelope::ok(report))?;
            } else {
                print_doctor_report(&report);
            }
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
    registry.register(SystemModule::DESCRIPTOR)?;
    registry.register(PackagesModule::DESCRIPTOR)?;
    Ok(registry)
}

fn doctor(
    system_module: &SystemModule,
    packages_module: &PackagesModule,
    system: &dyn SystemInfoReader,
    packages: &dyn PackageStatusReader,
) -> DoctorReport {
    let mut checks = Vec::new();

    match system_module.info(system) {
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

    match packages_module.status(packages) {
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

    checks.push(state_directory_check());
    DoctorReport { checks }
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
                process::exit(ErrorCode::Internal.exit_code());
            }
        }
    } else {
        eprintln!("error: {} [{}]", error.message, error.code.as_str());
    }
    process::exit(error.exit_code());
}
