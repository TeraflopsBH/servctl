#!/usr/bin/env python3
"""Run a VM manifest through the explicitly configured trusted QEMU adapter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qemu_adapter import QemuAdapter, QemuAdapterError
from vm_runner import VmRunError, VmRunner


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="path to a VM run manifest JSON file")
    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="trusted QEMU adapter JSON configuration (paths and identity only)",
    )
    args = parser.parse_args(argv)
    try:
        config = json.loads(args.config.read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise QemuAdapterError("QEMU adapter configuration must be a JSON object")
        record = VmRunner().run(args.manifest, QemuAdapter(config))
    except (OSError, json.JSONDecodeError, QemuAdapterError, VmRunError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(record, sort_keys=True))
    return 0 if record.get("outcome") == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
