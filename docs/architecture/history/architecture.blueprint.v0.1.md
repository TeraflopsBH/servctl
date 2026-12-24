servctl — Architecture Blueprint

Version: 0.1
Date: 12 December 2026
Status: Initial architectural baseline
Platform: Debian GNU/Linux
Primary language: Rust

1. Project Overview

servctl is a modular, Rust-based server administration platform designed to simplify the management of Debian-based servers.

Its purpose is to provide a unified administration environment through a command-line interface (CLI), an interactive terminal interface (TUI), and eventually an optional HTTP API and independent web interface.

The project takes inspiration from DietPi's convenient administration experience while retaining conventional Debian architecture, filesystem conventions and native system tools.

Guiding principle
servctl should make Debian easier to administer without making Debian dependent on servctl.
Primary objectives
Simplify administration of Debian servers.
Provide a consistent CLI and TUI experience.
Minimize resource consumption.
Support optional remote management through an API.
Allow future web interfaces and third-party extensions.
Preserve native Debian configuration and compatibility.
Provide safe, auditable and recoverable system operations.
2. Project Philosophy

The following principles guide the entire project:

Debian-native: Use existing Linux mechanisms and utilities wherever possible.
Modular: Separate functionality into independent components.
Lightweight: Avoid unnecessary background services and infrastructure.
Transparent: Make configuration changes understandable and inspectable.
Recoverable: Make changes reversible whenever technically possible.
Extensible: Allow new functionality without modifying the core.
Interface-independent: CLI, TUI and API must share the same management logic.
Security-conscious: Privileged operations must be explicit and controlled.

servctl must never become a replacement for Debian's native administration mechanisms.

3. Overall Architecture

The architecture consists of four principal layers.

Layer 1 — User Interfaces
CLI
TUI (primary interface)
Future independent web interface
Layer 2 — API and Application Interface
Optional HTTP API.
Authentication and authorization.
Request validation.
API versioning.
Operation management.

The API is disabled by default.

Layer 3 — servctl Core
Module registry.
Configuration management.
Capability management.
Operation execution.
Error handling.
Logging and auditing.
Configuration backup and restoration.
Layer 4 — System Integration

Interaction with native Debian components:

systemd
APT/dpkg
Samba
Linux networking
nftables
Filesystems and mount utilities
Linux users and groups
Kernel interfaces
Standard Debian utilities

The core must not require a permanently running daemon.

4. Technology Stack
Component	Proposed technology
Programming language	Rust
CLI	clap
TUI	ratatui
Interactive prompts	dialoguer
Async runtime	Tokio, where needed
HTTP API	Axum
Serialization	Serde
Configuration	TOML
Logging	tracing
Error handling	thiserror / anyhow
API documentation	OpenAPI
Database	SQLite, when justified
Testing	Rust tests and Debian VMs

Prefer synchronous execution where sufficient. Asynchronous complexity should only be introduced when it provides a practical benefit.

5. Core Modules

The initial release should contain the following built-in modules.

Module	Responsibilities	Priority
system	Hostname, timezone, updates, OS information	P1
services	systemd service management	P1
network	Interfaces, IP, DNS, routes, firewall	P1
storage	Disks, partitions, filesystems, mounts	P1
users	Users, groups, permissions, quotas	P1
sharing	Samba and NFS	P2
packages	APT and repositories	P1
backup	Backup jobs, retention, restoration	P2
monitoring	CPU, RAM, temperatures, disk health	P2
security	SSH, firewall, security auditing	P2

P1 indicates foundational functionality. P2 indicates subsequent implementation.

Each module must be independently testable and expose a consistent interface to the core.

6. Core Engine and Module Architecture

The core is responsible for:

Module discovery and registration.
Configuration loading and validation.
Operation execution.
Capability checking.
Error handling.
Logging and auditing.
Configuration backup and restoration.
System state inspection.
Conceptual module interface
rust
pub trait Module {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;

    fn capabilities(&self) -> Vec<Capability>;

    fn initialize(
        &mut self,
        context: &ModuleContext,
    ) -> Result<(), ModuleError>;
}


This is an initial illustration, not a finalized Rust API.

Modules should expose typed operations rather than arbitrary shell command execution.

Examples:

text
storage.list_disks()
storage.get_filesystem()
storage.mount()
storage.unmount()

services.list()
services.status()
services.restart()

users.list()
users.create()
users.modify()


All interfaces must invoke the same underlying operations.

7. Plugin Architecture

The initial implementation will use built-in modules compiled into the application.

However, the architecture should anticipate third-party extensions.

Proposed evolution
Stage	Implementation
Initial	Built-in Rust modules
Intermediate	Separately installable official modules
Advanced	Third-party plugin support
Future	Versioned plugin API and isolated execution
Potential plugin technologies

Investigate WebAssembly/WASI as the preferred approach for third-party plugins.

Advantages include:

Isolation.
Portability.
Explicit host capabilities.
Reduced dependency on native shared libraries.

Plugins must declare:

Identity and version.
Supported servctl API version.
Required capabilities.
Configuration schema.
Available operations.
Dependencies.

Third-party plugins must never automatically inherit root privileges.

8. Privilege and Security Model

The intended administrative experience is root-oriented, similar to DietPi.

The administrator can log in as root using a password and operate the local CLI and TUI without repeated authentication.

Internal permissions must nevertheless be carefully separated.

Distinguish between:

Administrator identity.
Module capabilities.
API authentication.
Plugin permissions.
Service execution privileges.
Capability model

Initial capability examples:

text
storage.read
storage.mount
storage.format

network.read
network.configure
network.firewall

users.read
users.create
users.delete

services.read
services.restart
services.configure


Modules and plugins should receive only the capabilities necessary for their functionality.

API security requirements
Disabled by default.
Localhost binding by default.
Authentication required when enabled.
Role-based authorization.
Explicit permission for destructive operations.
Audit trail for administrative changes.
TLS support for remote access.

The API must never expose unrestricted shell execution.

9. Configuration Management

Proposed configuration location:

text
/etc/servctl/
├── servctl.toml
├── modules/
│   ├── network.toml
│   ├── storage.toml
│   └── backup.toml
└── plugins/


Example:

toml
[core]
log_level = "info"
audit_enabled = true

[interface]
default = "tui"
color = true

[api]
enabled = false
listen = "127.0.0.1:8765"

[modules]
system = true
network = true
storage = true
users = true
sharing = true
backup = true
monitoring = true


The schema will evolve as implementation progresses.

servctl configuration should describe servctl behavior, not duplicate every native Debian configuration file.

Native system configuration remains authoritative.

10. Change Management and Transactions

Potentially disruptive operations should follow a predictable lifecycle:

Receive operation request.
Validate parameters.
Check authorization and capabilities.
Read current system state.
Prepare proposed configuration changes.
Create configuration backup where applicable.
Present proposed changes.
Obtain administrator confirmation when required.
Apply changes.
Verify resulting system state.
Record the result.
Attempt rollback if appropriate and verification fails.

Not all operations are reversible.

Operations should be classified as:

Reversible.
Recoverable.
Irreversible.

Destructive operations, particularly storage formatting and partitioning, require additional safeguards.

Network configuration changes should support automatic rollback where possible to avoid locking out remote administrators.

11. API Architecture

The API will be an optional component based on Axum.

Initial endpoint conventions:

text
/api/v1/system
/api/v1/network
/api/v1/storage
/api/v1/users
/api/v1/services
/api/v1/sharing
/api/v1/backups
/api/v1/monitoring


Requirements:

JSON requests and responses.
Consistent error formats.
API versioning.
Authentication and authorization.
Operation status reporting.
Audit records.
OpenAPI documentation.

Long-running operations should return an operation identifier rather than holding an HTTP connection indefinitely.

The future web interface will consume this API without requiring separate backend functionality.

12. CLI and TUI

The CLI supports direct commands:

bash
servctl
servctl system info
servctl system update
servctl network status
servctl storage list
servctl users list
servctl services list
servctl services restart smbd
servctl backup status


Running servctl without arguments launches the interactive TUI.

The TUI should provide:

Main navigation.
Module-specific menus.
Context-sensitive help.
Confirmation dialogs.
Progress indicators.
Operation results.
Error explanations.

The interface must work over ordinary SSH terminal sessions without requiring special terminal capabilities.

13. Filesystem and Installation Layout

Proposed installation:

text
/usr/bin/servctl

/etc/servctl/
    servctl.toml

/var/lib/servctl/
    state/
    operations/

/var/log/servctl/
    servctl.log
    audit.log

/usr/share/doc/servctl/


Requirements:

No mandatory daemon.
No mandatory database.
No mandatory Docker installation.
No forced user-data directory.
No changes to native Debian conventions.
Application data remains in administrator-selected locations.
14. Testing and Quality Assurance

Testing is a fundamental part of the architecture.

Test type	Purpose
Unit tests	Core logic and individual modules
Integration tests	Interaction with Debian utilities
Configuration tests	Parsing, validation and migration
API tests	Authentication, authorization and operations
VM tests	Actual Debian system behavior
Recovery tests	Rollback and failure handling

Maintain disposable Debian virtual machines for testing.

Storage formatting, partitioning, firewall changes and network configuration must be tested in isolated environments before production deployment.

15. Packaging and Deployment

Initially distribute servctl as a Debian .deb package.

The package should:

- Install the compiled executable and documentation.
- Install default configuration without modifying existing servctl configuration.
- Preserve package and configuration ownership according to Debian conffile conventions.
- Use an apt repository for normal installation and updates, while also publishing signed standalone .deb files.
- Register optional systemd units only when explicitly needed or enabled.
- Avoid changing SSH, networking, firewall or native service configuration during installation.
- Support clean install, reinstall, upgrade, downgrade and removal.
- Use a cryptographically signed package or package repository and document the repository setup.
- Provide a bootstrap installer for fresh Debian systems and direct existing installations to the apt/package path.
- Keep the bootstrap script thin: validate the Debian architecture and release, install signing keys/repository metadata, install the package, and verify the result.
- Never execute arbitrary remote content or request elevated privileges outside the installer step.

Future support should include multiple Debian releases and architectures, initially amd64 and ARM64.

Installation testing must cover fresh systems, existing systems, upgrades, removals and reinstalls in disposable Debian virtual machines. Installation must be reversible and must not require a daemon or the optional HTTP API.

16. Development Roadmap
Milestone 1 — Foundation and Packaging
Rust workspace.
Core engine.
Configuration management.
Logging and error handling.
Module interface.
Basic CLI.
Debian packaging and signed repository setup.
Fresh-system bootstrap installer.
VM tests for install, upgrade and removal.
Milestone 2 — Interactive Administration
Ratatui interface.
System information.
Package management.
systemd service management.
Milestone 3 — Network and Storage
Network configuration.
Disk discovery.
Filesystem management.
Mount management.
Configuration backup and rollback.
Milestone 4 — Users and Sharing
Linux user management.
Groups and permissions.
Samba configuration.
Personal and shared storage.
Milestone 5 — Server Management
Backup management.
Monitoring.
Security management.
Diagnostics.
Milestone 6 — API
Axum server.
Authentication.
Authorization.
OpenAPI documentation.
Remote operation management.
Milestone 7 — Extensibility
Optional module installation.
Plugin manifest specification.
WASM/WASI execution research.
Plugin capability sandbox.
Milestone 8 — Web Interface
Independent frontend.
API integration.
Dashboard.
Remote administration.
17. Initial Repository Structure

Proposed Rust workspace:

text
servctl/
│
├── Cargo.toml
├── Cargo.lock
├── README.md
├── LICENSE
│
├── crates/
│   ├── servctl-core/
│   ├── servctl-cli/
│   ├── servctl-tui/
│   │
│   ├── servctl-system/
│   ├── servctl-network/
│   ├── servctl-storage/
│   ├── servctl-users/
│   ├── servctl-sharing/
│   ├── servctl-services/
│   ├── servctl-packages/
│   ├── servctl-backup/
│   ├── servctl-monitoring/
│   └── servctl-security/
│
├── docs/
│   ├── architecture/
│   │   ├── overview.md
│   │   ├── core.md
│   │   ├── modules.md
│   │   ├── security.md
│   │   └── plugins.md
│   │
│   ├── api/
│   └── development/
│
├── packaging/
│   └── debian/
│
└── tests/
    ├── integration/
    └── fixtures/


This is a proposed starting structure. Crates should be introduced as their implementation becomes justified.

18. Outstanding Architectural Decisions

The following subjects remain open:

Subject	Decision required
Debian support	Which Debian releases are officially supported?
Distribution channel	apt repository, standalone signed .deb files, or both?
Bootstrap installer	Which single command or package repository mechanism should be documented?
Network backend	NetworkManager, systemd-networkd, ifupdown, or automatic detection?
Firewall	Direct nftables integration or higher-level abstraction?
Storage	Scope of ZFS and Btrfs-specific functionality
Database	When SQLite becomes worthwhile
Plugin runtime	WASM/WASI or another isolation mechanism
Licensing	MIT, Apache-2.0, GPL-3.0 or another license
Web frontend	Technology selection when reaching that milestone

The network implementation should detect and support the configuration actually present rather than force a particular network manager.

19. Established Project Decisions

The following decisions form the initial architectural baseline:

Rust implementation.
Debian-native approach.
Root-oriented administration.
CLI and TUI as primary interfaces.
Signed Debian packages and an apt repository for normal installation and updates.
Optional thin bootstrap installer for fresh Debian installations.
Optional API, disabled by default.
Future independent web interface.
Built-in modules initially.
Formal third-party plugin architecture as a future capability.
No mandatory daemon or database.
Native Debian configuration remains authoritative.
Transaction-aware operations and audit logging.
Modular and independently testable architecture.

These decisions can be revisited explicitly as the project evolves.

20. Immediate Next Step: Core Architecture

The next development discussion should focus on four core areas before functional system-management implementation begins:

Module trait and lifecycle: How modules are registered, initialized and invoked.
ModuleContext: Shared services, configuration, logging and capability access.
Operation execution model: Validation, authorization, execution, verification and rollback.
Interface integration: How CLI and TUI invoke identical core operations without duplicating logic.

In parallel, establish the Debian packaging and bootstrap installer, because installation behavior and package layout are foundational to testing and deployment.

The goal is to establish a stable core architecture before implementing individual management modules.

Closing Statement

servctl is intended to become a lightweight, modular, Rust-powered administration platform that makes Debian servers easier to manage while preserving the underlying system's conventional structure and independence.

A solid core with a few exceptionally reliable modules is preferable to a large collection of incomplete features.

Project motto:

Powerful administration. Native Debian. No unnecessary complexity.