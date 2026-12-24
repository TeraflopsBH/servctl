# servctl

servctl is a Debian-native, terminal-first server administration tool under development. The v0.2 architecture blueprint and development plan are the current specifications; earlier documents are retained as history.

## Bootstrap status

This checkout currently contains the minimal Rust workspace and read-only diagnostics. It does **not** implement privileged mutations, network/storage writes, an HTTP API, a database, plugins, or a web UI. See [the bootstrap status](docs/development/bootstrap-status.md) and [M0 remediation record](docs/development/m0-remediation.md) for verified checks and open gates.

The project license is intentionally undecided; see `docs/adr/0008-license-deferred.md`. Debian 13 with stable Rust is the initial development target, with amd64 and arm64 VM validation required before support claims. The development toolchain is pinned to Rust 1.101.0; final MSRV and release support remain owner decisions.

## Development

Install Rust through rustup; the repository pins Rust 1.101.0 with rustfmt and Clippy. Then run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
cargo run --locked -p servctl-cli -- --help
```

The CLI binary is named `servctl`. Read-only commands are available through:

```sh
servctl system info --json
servctl packages status --json
servctl doctor --json
```

## Configuration

Configuration is read from `/etc/servctl/servctl.toml` when present; missing files use safe defaults without writes. Use `--config PATH` to select another read-only file. Diagnostics go to stderr, and sensitive values are redacted. See the [configuration contract](docs/architecture/configuration-contract.md).

```sh
servctl --config /path/to/servctl.toml system info --json
```

## Test isolation

Run the complete local checks with `make check`. The provider-neutral VM manifest validator and its safety tests are available through `make vm-test` and `make vm-validate MANIFEST=tests/vm/example-manifest.json`; see the [VM test foundation](tests/vm/README.md). Actual VM/CI execution remains pending.

No destructive or privileged integration tests should be run on the development host. Debian VM and packaging gates remain pending; see `docs/development/plan.md`.
