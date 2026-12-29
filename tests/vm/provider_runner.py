#!/usr/bin/env python3
"""Run a VM manifest through a registered trusted provider adapter.

The provider is selected by the manifest hypervisor (or an explicit --provider
that must match it) and resolved only through the reviewed provider registry.
Unknown providers are refused before any execution.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from provider_registry import (
    ProviderRegistryError,
    load_provider,
)
from vm_runner import VmRunError, VmRunner


def _manifest_hypervisor(manifest_path: Path) -> str:
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProviderRegistryError(f"unable to read manifest: {error}") from error
    if not isinstance(data, dict):
        raise ProviderRegistryError("manifest must be a JSON object")
    hypervisor = data.get("hypervisor")
    if not isinstance(hypervisor, str) or not hypervisor:
        raise ProviderRegistryError("manifest must contain a hypervisor string")
    return hypervisor


def main(argv: list[str] | None = None, *, default_provider: str | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="path to a VM run manifest JSON file")
    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="trusted provider adapter JSON configuration (paths and identity only)",
    )
    parser.add_argument(
        "--provider",
        help="explicit provider id; must match the manifest hypervisor",
    )
    args = parser.parse_args(argv)
    try:
        hypervisor = _manifest_hypervisor(args.manifest)
        if default_provider is not None and hypervisor != default_provider:
            raise ProviderRegistryError(
                f"manifest hypervisor {hypervisor!r} does not match pinned provider "
                f"{default_provider!r}"
            )
        if args.provider is not None and args.provider != hypervisor:
            raise ProviderRegistryError(
                "--provider must match the manifest hypervisor; manifests never "
                "override provider selection"
            )
        selected = args.provider or hypervisor
        adapter_class, error_class = load_provider(selected)
    except (OSError, json.JSONDecodeError, ProviderRegistryError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    try:
        config = json.loads(args.config.read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise ProviderRegistryError("provider configuration must be a JSON object")
        adapter = adapter_class(config)
        record = VmRunner().run(args.manifest, adapter)
    except (OSError, json.JSONDecodeError, ProviderRegistryError, VmRunError, error_class) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(record, sort_keys=True))
    return 0 if record.get("outcome") == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
