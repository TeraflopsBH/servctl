#!/usr/bin/env python3
"""Validate a servctl VM run manifest without executing any VM or test command."""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path, PurePosixPath

SCHEMA_VERSION = 1


class ManifestError(ValueError):
    """Raised when a manifest cannot be read as JSON."""


def _require_string(manifest: dict, field: str, errors: list[str]) -> None:
    value = manifest.get(field)
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field} must be a non-empty string")


def _require_uuid(manifest: dict, field: str, errors: list[str]) -> None:
    value = manifest.get(field)
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        errors.append(f"{field} must be a canonical UUID string")


def _relative_path(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and value != "." and ".." not in path.parts


def validate_manifest(manifest: object) -> list[str]:
    """Return all validation errors; an empty list means the manifest is acceptable."""
    if not isinstance(manifest, dict):
        return ["manifest must be a JSON object"]

    errors: list[str] = []
    if type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")

    for field in (
        "vm_name",
        "hypervisor",
        "snapshot_id",
        "debian_release",
        "backend",
        "test_case",
        "expected_result",
        "control_channel",
    ):
        _require_string(manifest, field, errors)

    _require_uuid(manifest, "vm_uuid", errors)
    _require_uuid(manifest, "run_id", errors)

    revision = manifest.get("source_revision")
    if not isinstance(revision, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
        errors.append("source_revision must be a lowercase 40- or 64-character hexadecimal Git revision")

    if manifest.get("architecture") not in {"amd64", "arm64"}:
        errors.append("architecture must be amd64 or arm64")

    if type(manifest.get("dirty")) is not bool or manifest.get("dirty") is not False:
        errors.append("dirty must be false; dirty-source VM runs require a separate reviewed process")

    created = manifest.get("created_at_utc")
    if not isinstance(created, str):
        errors.append("created_at_utc must be an RFC 3339 timestamp with a timezone")
    else:
        try:
            parsed = datetime.fromisoformat(created.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError
        except ValueError:
            errors.append("created_at_utc must be an RFC 3339 timestamp with a timezone")

    timeout = manifest.get("external_timeout_seconds")
    if type(timeout) is not int or timeout <= 0:
        errors.append("external_timeout_seconds must be a positive integer")

    for field, expected in {
        "disposable": True,
        "physical_disks": False,
        "isolated_network": True,
        "independent_control_channel": True,
        "target_verified": True,
        "credentials_present": False,
        "production_endpoints": False,
    }.items():
        if manifest.get(field) is not expected:
            errors.append(f"{field} must be {str(expected).lower()}")

    control_channel = manifest.get("control_channel")
    if not isinstance(control_channel, str) or control_channel.strip().lower() in {"", "none", "null"}:
        errors.append("control_channel must identify an independent control channel")

    if not _relative_path(manifest.get("evidence_dir")):
        errors.append("evidence_dir must be a relative path without traversal")

    evidence_locations = manifest.get("evidence_locations")
    if not isinstance(evidence_locations, list):
        errors.append("evidence_locations must be a list of relative paths")
    else:
        for index, location in enumerate(evidence_locations):
            if not _relative_path(location):
                errors.append(f"evidence_locations[{index}] must be a relative path without traversal")

    observed = manifest.get("observed_result")
    if observed is not None and not isinstance(observed, str):
        errors.append("observed_result must be a string or null")

    failpoint = manifest.get("failpoint")
    if failpoint is not None and (not isinstance(failpoint, str) or not failpoint.strip()):
        errors.append("failpoint must be a non-empty string or null")

    return errors


def load_manifest(path: Path) -> object:
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, json.JSONDecodeError) as error:
        raise ManifestError(f"unable to read manifest {path}: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="path to a VM run manifest JSON file")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    errors = validate_manifest(manifest)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 2

    print(f"valid VM manifest: {manifest['vm_name']} ({manifest['vm_uuid']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
