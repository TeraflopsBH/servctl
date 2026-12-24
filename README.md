# servctl

servctl is a Debian-native, terminal-first server administration tool under development. The v0.2 architecture blueprint and development plan are the current specifications; earlier documents are retained as history.

## Bootstrap status

This checkout currently contains the minimal Rust workspace and read-only diagnostics. It does **not** implement privileged mutations, network/storage writes, an HTTP API, a database, plugins, or a web UI. See [the bootstrap status](docs/development/bootstrap-status.md) for verified checks and open gates.

The project license is intentionally undecided; see `docs/adr/0008-license-deferred.md`. Debian 13 with stable Rust is the initial development target, with amd64 and arm64 VM validation required before support claims.

## Development

Install a stable Rust toolchain with rustfmt and Clippy, then run:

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

No destructive or privileged integration tests should be run on the development host. Debian VM and packaging gates remain pending; see `docs/development/plan.md`.
