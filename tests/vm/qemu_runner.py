#!/usr/bin/env python3
"""Backward-compatible QEMU-only entry point.

Delegates to the provider-neutral provider_runner pinned to qemu-kvm. New
providers use provider_runner.py with their registered hypervisor id.
"""

from __future__ import annotations

from provider_runner import main as _provider_main


def main(argv: list[str] | None = None) -> int:
    return _provider_main(argv, default_provider="qemu-kvm")


if __name__ == "__main__":
    raise SystemExit(main())
