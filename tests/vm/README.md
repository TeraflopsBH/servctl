# Disposable VM test foundation

This directory contains a provider-neutral manifest validator, a fail-closed VM
run harness with fake-adapter safety tests, and an explicitly configured QEMU/KVM
adapter. Tests do **not** start a VM, execute a test command, select a hypervisor,
or select a CI provider. The default runner still refuses execution without a
trusted adapter.

## Provider registry and generic runner

`provider_registry.py` maps hypervisor IDs to trusted adapter classes. Only
`qemu-kvm` is registered today; adding another hypervisor means adding an
adapter module that implements the `VmAdapter` protocol above plus one
reviewed registry entry. `provider_runner.py` is the generic entry point:

```sh
python3 tests/vm/provider_runner.py MANIFEST --config PROVIDER_CONFIG.json
python3 tests/vm/provider_runner.py MANIFEST --config PROVIDER_CONFIG.json --provider qemu-kvm
```

The provider is taken from the manifest hypervisor (or an explicit `--provider`
that must match it); unknown providers and provider/manifest mismatches are
refused with exit 2 before any execution. `qemu_runner.py` remains as a
backward-compatible wrapper pinned to `qemu-kvm` and delegates to
`provider_runner.py`. Registry and runner behavior is covered by
`test_provider_runner.py` with a registered fake provider.

## Commands

```sh
make check
make vm-test
make vm-validate MANIFEST=tests/vm/example-manifest.json
```

`make check` runs the Rust formatting, Clippy, locked test/build checks and the
Python VM tests. It uses `$(HOME)/.cargo/bin/cargo` by default; override with
`make CARGO=/path/to/cargo check` if needed. `make vm-validate` validates a
manifest and exits with status 2 if any required safety property is missing or
invalid. `make vm-test` discovers both manifest and runner tests.

## Manifest safety contract

A valid manifest records a canonical VM/run UUID, hypervisor, clean snapshot,
Debian release/architecture, backend, clean source revision, test case, expected
result, UTC creation time, positive external timeout, and relative evidence paths.
It must explicitly declare:

- `disposable: true`
- `physical_disks: false`
- `isolated_network: true`
- `independent_control_channel: true` and a real control-channel identifier
- `target_verified: true`
- `credentials_present: false`
- `production_endpoints: false`
- `dirty: false`

The validator rejects absolute/traversing evidence paths, missing target
verification, unsafe flags, invalid timestamps/revisions, and missing timeouts. A
dirty-source run requires a separately reviewed process; this validator does not
provide an override.

## Runner harness and adapter boundary

`vm_runner.py` provides `VmRunner.run(manifest_path, adapter)`. The caller must
supply a trusted, picklable `VmAdapter` implementing:

```text
verify_target(manifest) -> dict
run_test(manifest, timeout_seconds, evidence_dir: Path) -> dict
```

Before `run_test` is called, the runner validates the manifest and requires the
adapter to confirm the exact VM name/UUID, snapshot, source revision, Debian
release, and architecture, plus a clean disposable target with no physical disks,
isolated networking, an independent control channel, and verified identity. Any
mismatch refuses the run before adapter execution.

The adapter runs in a separate spawned process and session. The runner enforces
the manifest's external timeout, terminates the adapter process group with
SIGTERM followed by SIGKILL, and records a timeout as an uncertain/timeout
outcome—never as clean success. Adapter output is size-bounded, evidence paths
must be unique safe relative files below `evidence_dir`, and `result.json` is
created with exclusive no-follow semantics and mode `0600`; existing evidence is
refused during preflight, before target verification or adapter execution, and is
never overwritten. Recorded target metadata is restricted to known identity and
safety fields.

The default `vm_runner.py` command-line entry point intentionally has no adapter
configuration and refuses execution with status 2. Its tests use only picklable
fake adapters; no real hypervisor, VM, snapshot, network, or host mutation is
configured by those tests.

## Trusted QEMU/KVM adapter

`qemu_adapter.py` implements the same `VmAdapter` protocol for an explicitly
trusted QEMU/KVM target. Invoke it only with a caller-supplied configuration and
manifest:

```sh
python3 tests/vm/qemu_runner.py MANIFEST.json --config QEMU_CONFIG.json
```

The configuration is a JSON object containing absolute paths to a golden QCOW2
overlay, read-only NoCloud seed, SSH private key, known-hosts file, and trusted
guest test script; a writable work directory; SSH port and expected OpenSSH
SHA256 host-key fingerprint; and matching `vm_name`, `vm_uuid`, `snapshot_id`, and
`source_revision` fields. An optional `guest_files` list maps trusted host files
to canonical destinations below `/tmp` (for example, the tested CLI binary); each
source is size-bounded and uploaded with the verified SSH control channel before
the test script runs. It may optionally set `qemu_binary` and `shutdown`
(`acpi` or `quit`). An optional `reboot` object supports a host-controlled
interruption case with a canonical `/tmp` `marker`, an absolute trusted
`post_script`, and a bounded `stable_seconds` stability window. After the first
script exits 0, the adapter waits for that marker, reads the old boot ID and
uptime over a separate SSH connection, requests `reboot`, and waits for a stable
new boot ID. It re-uploads `guest_files` because `/tmp` is cleared, then runs the
post-reboot script and records `reboot.json` plus post-reboot output. A dropped
SSH connection during `reboot` is not itself success: a new stable boot must be
observed. The configuration contains no private-key material, passwords, tokens,
or production endpoints. The test script is trusted caller input, never a command
selected by the manifest, and must exit 0 only when all its assertions pass.

The adapter refuses relative/unsafe paths, insecure key permissions, missing
clean snapshots, identity mismatches, and host-key mismatches. It creates a new
per-run overlay, uses only virtual IDE disks and a read-only CD-ROM seed, fixes
KVM/virtio networking with `restrict=on` and a loopback-only SSH forward, and
uses an external timeout. Before executing the script it repeats cloud-init,
hostname, DMI UUID, Debian release, architecture, KVM, and cloud-init checks in
the guest. QEMU and guest output are bounded in evidence; private keys and disk
images are not evidence. Cleanup requests ACPI poweroff (or explicit `quit` for a
power-interruption test) and treats forced termination or unexpected exit as a
failure, not clean success.

`verify_target` validates the provisioned assets and identity metadata;
`run_test` repeats the actual guest identity check immediately before execution.
This adapter is development evidence for the named configuration, not selection
of a CI provider, generic snapshot orchestration for every hypervisor, or release
acceptance. Those broader gates remain under ADR-0009.
