#!/usr/bin/env python3
"""Registry of trusted provider adapters for the provider-neutral VM runner.

A hypervisor is executed only through an explicitly registered adapter. The
registry is reviewed source code: adding a provider means adding an adapter
module that implements the VmAdapter protocol from vm_runner.py plus one
registry entry. Manifests never select adapter code by themselves.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any


class ProviderRegistryError(RuntimeError):
    """Raised when no trusted provider adapter can be selected or built."""


@dataclass(frozen=True)
class ProviderSpec:
    """Import locations for one provider adapter and its error type."""

    module: str
    adapter_class: str
    error_class: str


PROVIDERS: dict[str, ProviderSpec] = {
    "qemu-kvm": ProviderSpec("qemu_adapter", "QemuAdapter", "QemuAdapterError"),
}


def load_provider(hypervisor: str) -> tuple[type, type]:
    """Return (adapter_class, error_class) for a registered hypervisor."""
    spec = PROVIDERS.get(hypervisor)
    if spec is None:
        raise ProviderRegistryError(
            f"no trusted provider adapter is registered for hypervisor {hypervisor!r}"
        )
    try:
        module = importlib.import_module(spec.module)
        adapter_class = getattr(module, spec.adapter_class)
        error_class = getattr(module, spec.error_class)
    except (ImportError, AttributeError) as error:
        raise ProviderRegistryError(
            f"registered provider {hypervisor!r} is not importable: {error}"
        ) from error
    return adapter_class, error_class


def build_adapter(hypervisor: str, config: Any):
    """Build a provider adapter from a trusted configuration object."""
    if not isinstance(config, dict):
        raise ProviderRegistryError("provider configuration must be a JSON object")
    adapter_class, _ = load_provider(hypervisor)
    return adapter_class(config)
