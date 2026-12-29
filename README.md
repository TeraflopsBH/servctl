# servctl

servctl is a Debian-native, terminal-first server administration tool under development. The v0.2 architecture blueprint (adopted as bootstrap baseline on 2026-12-24) and development plan are the current specifications; earlier documents are retained as history.

## Bootstrap status

This checkout contains the Rust workspace, read-only diagnostics and TUI read parity, a durable operation engine with typed plans and file-backed journal/lock/audit/recovery primitives, native hostname changes, local account create/modify mutations with exact-file recovery, and a networkd recovery backend behind a closed live-apply CLI gate. It does **not** implement service, package, or storage mutations, an enabled live network apply, an HTTP API, a database, plugins, or a web UI. Native mutation and package lifecycle development evidence is recorded in [the bootstrap status](docs/development/bootstrap-status.md); production release and publication gates remain open. See the [M0 remediation record](docs/development/m0-remediation.md) for the original review history.

The project is licensed under the **MIT license**; see the `LICENSE` file. The repository is a local owner-controlled repository; owner review is required for changes, and publication is blocked until repository ownership is specified. See [owner decisions](docs/development/owner-decisions.md) for the full decision record.

Debian 13 with amd64/arm64 is the initial development/validation target, with Debian 12 amd64 as a compatibility candidate. Debian VM evidence is required before any support claim. The bootstrap MSRV is Rust 1.85; the development toolchain is pinned to Rust 1.101.0. Final release MSRV and support matrix remain owner decisions.

ADR-0001 through ADR-0006 and ADR-0009 are accepted for bootstrap scope with limits (owner decision 2026-12-24). Local tests, disposable Debian 13 QEMU mutation checks, and package lifecycle checks provide development evidence for the declared configuration; they are not a universal support claim or production release approval.

## Development

Install Rust through rustup; the repository pins Rust 1.101.0 with rustfmt and Clippy. Then run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
cargo run --locked -p servctl-cli -- --help
```

The CLI binary is named `servctl`. The owner-approved local debhelper development
package workflow is available through `make package`; it builds unsigned artifacts
under `target/packaging/artifacts/` without installing them. See the [packaging
workflow](packaging/README.md) for prerequisites and verification limits. Run its
contract tests with `make package-test`.

Read-only commands are available through:

```sh
servctl system info --json
servctl packages status --json
servctl system services list --json
servctl system services status ssh.service --json
servctl accounts users list --json
servctl accounts groups list --json
servctl network interfaces --json
servctl network routes --json
servctl network dns --json
servctl storage block-devices --json
servctl storage mounts --json
servctl storage swaps --json
servctl doctor --json
```

The `system services` commands are read-only systemd inspection through the
shared read engine; they never start, stop, or enable units. The `accounts`
list commands are read-only passwd/group inspection; password fields are never
returned. The `network interfaces`, `network routes`, and `network dns` commands
are read-only interface, route, and resolver inspection through `ip -json`,
`nmcli`, and native configuration files; they never change network configuration. Interface output includes the detected
manager (`network_manager`, `systemd_networkd`, `ifupdown`, `conflict`, or
`unknown`). The `storage` commands are read-only block device, mount, and
swap inspection through `lsblk --json`, procfs, and sysfs; they never change
storage configuration.

Networkd address, route, and DNS changes provide **dry-run plans** and the
M4-N4 recovery backend; normal builds and packages keep live apply disabled:

```sh
servctl network mutate address ens3 192.0.2.20/24 --dry-run
servctl network mutate route ens3 default 192.0.2.2 --dry-run
servctl network mutate dns ens3 192.0.2.54 --dry-run
```

The target must be an existing strict servctl-owned persistent snippet with
active networkd binding. Non-dry-run network mutation commands are refused in
normal builds. A separate `network-apply-test` build passed the M4-N5 disposable
Debian 13.8 QEMU matrices at `ac2b823`; this is development evidence for one
guarded VM configuration, not production use or support authorization. See the
[networkd adapter contract](docs/architecture/networkd-adapter.md).

Account mutations go through the same durable operation engine as hostname
changes, with exact-file recovery material for `etc/passwd` and `etc/group`:

```sh
servctl accounts users create alice --dry-run
servctl accounts users create alice --yes
servctl accounts users modify alice --gecos "Alice Example" --yes
servctl accounts groups create staff --yes
```

User creation also creates a primary group with the same name and assigns the
first free normal UID/GID when none is given. New users get a locked password
field; home directories are recorded but not created. User/group deletion and
UID/GID changes on existing users are not implemented. Never run mutation
commands on a production or development host outside a validated disposable
VM.

## Configuration

Configuration is read from `/etc/servctl/servctl.toml` when present; missing files use safe defaults without writes. Use `--config PATH` to select another read-only file. Diagnostics go to stderr, and sensitive values are redacted. See the [configuration contract](docs/architecture/configuration-contract.md).

```sh
servctl --config /path/to/servctl.toml system info --json
```

## Test isolation

Run the complete local checks with `make check`. The provider-neutral VM manifest validator and its safety tests are available through `make vm-test` and `make vm-validate MANIFEST=tests/vm/example-manifest.json`; see the [VM test foundation](tests/vm/README.md). Packaging contract tests are available through `make package-test`. The optional Docker-based container lifecycle matrix is available through `make lifecycle-test`; it is container-only evidence, not VM or release acceptance. Disposable Debian 13 QEMU mutation and package lifecycle runs are recorded in [the bootstrap status](docs/development/bootstrap-status.md); broader CI, architecture, and production release acceptance remain open.

The [user guide](docs/user-guide.md) covers installation, privileges, dry-runs, auditing, recovery, and uninstall. A [draft release-notes document](docs/release-notes-draft.md) records the current operation scope, known limitations, recovery guidance, and release gates. The JSON envelope and exit-code contract is documented in the
[CLI contract](docs/architecture/cli-contract.md). To inspect or recover
durable operations: `servctl operations list`, `servctl operations show ID`,
`servctl operations reconcile ID`, and `servctl operations recover ID
--dry-run|--yes`; `servctl doctor` reports unresolved operation records.

No destructive or privileged integration tests should be run on the development host. Use the disposable QEMU VM for mutation and package lifecycle testing; production Debian, architecture, signing, and publication acceptance gates remain pending in `docs/development/plan.md`.

## Change history

See [change history](docs/development/change-history.md) for the record of documentation and decision changes.
