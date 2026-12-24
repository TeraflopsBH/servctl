# Disposable VM test foundation

This directory contains a provider-neutral manifest validator and safety tests. It does **not** start a VM, execute a test command, select a hypervisor, or select a CI provider.

## Commands

```sh
make check
make vm-test
make vm-validate MANIFEST=tests/vm/example-manifest.json
```

`make check` runs the Rust formatting, Clippy, locked test/build checks and the Python manifest tests. It uses `$(HOME)/.cargo/bin/cargo` by default; override with `make CARGO=/path/to/cargo check` if needed. `make vm-validate` validates a manifest and exits with status 2 if any required safety property is missing or invalid.

## Manifest safety contract

A valid manifest records a canonical VM/run UUID, hypervisor, clean snapshot, Debian release/architecture, backend, clean source revision, test case, expected result, UTC creation time, positive external timeout, and relative evidence paths. It must explicitly declare:

- `disposable: true`
- `physical_disks: false`
- `isolated_network: true`
- `independent_control_channel: true` and a real control-channel identifier
- `target_verified: true`
- `credentials_present: false`
- `production_endpoints: false`
- `dirty: false`

The validator rejects absolute/traversing evidence paths, missing target verification, unsafe flags, invalid timestamps/revisions, and missing timeouts. A dirty-source run requires a separately reviewed process; this validator does not provide an override.

The actual disposable VM runner, snapshot orchestration, independent control channel, CI provider, and native VM evidence remain later implementation work under ADR-0009. No destructive or privileged test is run by these tools.
