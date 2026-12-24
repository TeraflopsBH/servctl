#!/usr/bin/env python3
"""Provider-neutral VM test harness with fail-closed preflight and evidence handling.

No hypervisor is selected by this module. A caller must supply a trusted VmAdapter;
the command-line entry point deliberately refuses to execute without one.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from datetime import datetime, timezone
from multiprocessing import get_context
from pathlib import Path, PurePosixPath
from typing import Protocol

from vm_manifest import ManifestError, load_manifest, validate_manifest

RUN_SCHEMA_VERSION = 1
MAX_OBSERVED_RESULT_CHARS = 4096
MAX_ERROR_CHARS = 1024


class VmRunError(RuntimeError):
    """Raised when a VM run cannot be executed or evidenced safely."""


class VmAdapter(Protocol):
    """Trusted provider adapter supplied by the caller, never by a manifest."""

    def verify_target(self, manifest: dict) -> dict:
        """Return the currently observed target identity and safety properties."""

    def run_test(
        self, manifest: dict, timeout_seconds: int, evidence_dir: Path
    ) -> dict:
        """Run one test and return a bounded result/evidence description."""


def _relative_path(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and value != "." and ".." not in path.parts


def _adapter_entry(
    adapter: VmAdapter,
    manifest: dict,
    timeout_seconds: int,
    evidence_dir: Path,
    connection,
) -> None:
    """Run an adapter in a separate session so the parent can stop its group."""
    try:
        os.setsid()
        result = adapter.run_test(manifest, timeout_seconds, evidence_dir)
        connection.send({"ok": True, "result": result})
    except Exception as error:  # pragma: no cover - exercised by adapter failures
        try:
            connection.send(
                {"ok": False, "error": f"{type(error).__name__}: {error}"}
            )
        except Exception:
            pass
    finally:
        connection.close()


def _signal_group(pid: int, sig: signal.Signals) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


def _stop_process(process) -> None:
    _signal_group(process.pid, signal.SIGTERM)
    process.join(2)
    # Kill the group even if the leader exited: a descendant may still be alive.
    _signal_group(process.pid, signal.SIGKILL)
    process.join(2)
    if process.is_alive():
        raise VmRunError("unable to stop the timed-out VM adapter process group")


def _execute_with_timeout(
    adapter: VmAdapter,
    manifest: dict,
    timeout_seconds: int,
    evidence_dir: Path,
) -> tuple[dict, bool]:
    """Execute an adapter out-of-process and enforce the runner's timeout."""
    if type(timeout_seconds) is not int or timeout_seconds <= 0:
        raise VmRunError("external timeout must be a positive integer")
    try:
        context = get_context("spawn")
    except ValueError as error:  # pragma: no cover - platform-specific
        raise VmRunError(f"process isolation is unavailable: {error}") from error

    parent_connection, child_connection = context.Pipe(duplex=False)
    process = context.Process(
        target=_adapter_entry,
        args=(adapter, manifest, timeout_seconds, evidence_dir, child_connection),
    )
    try:
        process.start()
    except Exception as error:
        parent_connection.close()
        child_connection.close()
        raise VmRunError(f"unable to start isolated VM adapter: {error}") from error
    child_connection.close()

    try:
        process.join(timeout_seconds)
        if process.is_alive():
            _stop_process(process)
            return (
                {
                    "observed_result": "external timeout; native outcome is unknown",
                    "error": f"VM test exceeded external timeout of {timeout_seconds} seconds",
                    "evidence_locations": [],
                },
                True,
            )
        if process.exitcode != 0:
            return (
                {
                    "observed_result": "VM adapter process failed",
                    "error": f"VM adapter exited with status {process.exitcode}",
                    "evidence_locations": [],
                },
                False,
            )
        if not parent_connection.poll(1):
            return (
                {
                    "observed_result": "VM adapter returned no result",
                    "error": "VM adapter exited without a result message",
                    "evidence_locations": [],
                },
                False,
            )
        message = parent_connection.recv()
        if not isinstance(message, dict) or not isinstance(message.get("result"), dict):
            if isinstance(message, dict) and message.get("error"):
                return (
                    {
                        "observed_result": "VM adapter failed",
                        "error": str(message["error"]),
                        "evidence_locations": [],
                    },
                    False,
                )
            raise VmRunError("VM adapter returned a malformed result message")
        if not message.get("ok"):
            return (
                {
                    "observed_result": "VM adapter failed",
                    "error": str(message.get("error", "unknown adapter error")),
                    "evidence_locations": [],
                },
                False,
            )
        return message["result"], False
    finally:
        parent_connection.close()
        if process.is_alive():
            _stop_process(process)


def _evidence_dir(manifest_path: Path, manifest: dict) -> Path:
    root = manifest_path.parent.resolve()
    relative = manifest["evidence_dir"]
    if not _relative_path(relative):
        raise VmRunError("evidence_dir must be a safe relative path")
    current = root
    for component in PurePosixPath(relative).parts:
        current = current / component
        if current.is_symlink():
            raise VmRunError("evidence_dir must not contain symlinks")
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as error:
        raise VmRunError("evidence_dir escapes the manifest directory") from error
    return candidate


def _ensure_result_absent(evidence_dir: Path) -> None:
    result_path = evidence_dir / "result.json"
    try:
        os.lstat(result_path)
    except FileNotFoundError:
        return
    except OSError as error:
        raise VmRunError(f"unable to inspect existing evidence: {result_path}") from error
    raise VmRunError(f"refusing to execute with existing evidence: {result_path}")


def _validate_identity(manifest: dict, identity: object) -> dict:
    if not isinstance(identity, dict):
        raise VmRunError("target verification must return an object")
    for field in (
        "vm_name",
        "vm_uuid",
        "snapshot_id",
        "source_revision",
        "debian_release",
        "architecture",
    ):
        if identity.get(field) != manifest.get(field):
            raise VmRunError(f"target verification mismatch for {field}")
    expected = {
        "dirty": False,
        "disposable": True,
        "physical_disks": False,
        "isolated_network": True,
        "independent_control_channel": True,
        "target_verified": True,
    }
    for field, value in expected.items():
        if identity.get(field) is not value:
            raise VmRunError(f"target verification failed for {field}")
    # Record only known identity/safety fields, never arbitrary adapter data.
    recorded_fields = (
        "vm_name",
        "vm_uuid",
        "snapshot_id",
        "source_revision",
        "debian_release",
        "architecture",
        "dirty",
        "disposable",
        "physical_disks",
        "isolated_network",
        "independent_control_channel",
        "target_verified",
    )
    return {field: identity[field] for field in recorded_fields}


def _validate_evidence_location(evidence_dir: Path, location: object) -> str:
    if not _relative_path(location):
        raise VmRunError("adapter evidence locations must be safe relative paths")
    raw = evidence_dir / location
    current = evidence_dir
    for component in PurePosixPath(location).parts:
        current = current / component
        if current.is_symlink():
            raise VmRunError("adapter evidence must not contain symlinks")
    resolved = raw.resolve()
    try:
        resolved.relative_to(evidence_dir)
    except ValueError as error:
        raise VmRunError("adapter evidence escapes evidence_dir") from error
    if not resolved.is_file():
        raise VmRunError(f"adapter evidence file does not exist: {location}")
    return location


def _validate_adapter_result(result: object, evidence_dir: Path) -> dict:
    if not isinstance(result, dict):
        raise VmRunError("adapter result must be an object")
    observed = result.get("observed_result")
    if not isinstance(observed, str) or not observed.strip():
        raise VmRunError("adapter observed_result must be a non-empty string")
    if len(observed) > MAX_OBSERVED_RESULT_CHARS:
        raise VmRunError("adapter observed_result exceeds the safe size limit")
    error = result.get("error")
    if error is not None and (
        not isinstance(error, str) or not error.strip() or len(error) > MAX_ERROR_CHARS
    ):
        raise VmRunError("adapter error must be a bounded non-empty string or null")
    exit_code = result.get("exit_code")
    if exit_code is not None and type(exit_code) is not int:
        raise VmRunError("adapter exit_code must be an integer or null")
    if result.get("timed_out", False) is not False:
        raise VmRunError("adapter cannot claim its own external timeout")
    locations = result.get("evidence_locations", [])
    if not isinstance(locations, list):
        raise VmRunError("adapter evidence_locations must be a list")
    validated = [_validate_evidence_location(evidence_dir, location) for location in locations]
    if len(set(validated)) != len(validated):
        raise VmRunError("adapter evidence locations must be unique")
    return {
        "observed_result": observed,
        "error": error,
        "exit_code": exit_code,
        "evidence_locations": validated,
    }


def _write_result(
    evidence_dir: Path,
    manifest: dict,
    identity: dict,
    result: dict,
    timed_out: bool,
) -> tuple[dict, Path]:
    failed = result["error"] is not None or (
        result["exit_code"] is not None and result["exit_code"] != 0
    )
    outcome = "timeout" if timed_out else ("failed" if failed else "passed")
    result_path = evidence_dir / "result.json"
    record = {
        "schema_version": RUN_SCHEMA_VERSION,
        "run_id": manifest["run_id"],
        "outcome": outcome,
        "observed_result": result["observed_result"],
        "error": result["error"],
        "exit_code": result["exit_code"],
        "timed_out": timed_out,
        "target": identity,
        "evidence_locations": ["result.json", *result["evidence_locations"]],
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    evidence_dir.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(result_path, flags, 0o600)
    except FileExistsError as error:
        raise VmRunError(f"refusing to overwrite existing evidence: {result_path}") from error
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(record, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    record["result_path"] = str(result_path)
    return record, result_path


class VmRunner:
    """Run one manifest through a caller-supplied trusted adapter."""

    def run(self, manifest_path: Path, adapter: VmAdapter) -> dict:
        manifest_path = manifest_path.resolve()
        try:
            manifest = load_manifest(manifest_path)
        except ManifestError as error:
            raise VmRunError(str(error)) from error
        errors = validate_manifest(manifest)
        if errors:
            raise VmRunError("invalid VM manifest: " + "; ".join(errors))
        evidence_dir = _evidence_dir(manifest_path, manifest)
        _ensure_result_absent(evidence_dir)
        identity = _validate_identity(manifest, adapter.verify_target(manifest))
        result, timed_out = _execute_with_timeout(
            adapter,
            manifest,
            manifest["external_timeout_seconds"],
            evidence_dir,
        )
        result = _validate_adapter_result(result, evidence_dir)
        record, _ = _write_result(evidence_dir, manifest, identity, result, timed_out)
        return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="path to a VM run manifest JSON file")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        errors = validate_manifest(manifest)
    except ManifestError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 2
    print("VM manifest is valid; no adapter is configured; refusing execution", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
