import json
import tempfile
import unittest
from pathlib import Path

import provider_registry
from provider_registry import ProviderRegistryError, ProviderSpec, build_adapter, load_provider
from test_vm_manifest import valid_manifest


class FakeProviderError(RuntimeError):
    pass


class FakeProviderAdapter:
    """Picklable registered-provider test double; never touches a hypervisor."""

    def __init__(self, config):
        if not isinstance(config, dict):
            raise FakeProviderError("fake provider config must be a dict")
        self.config = config

    def verify_target(self, manifest):
        return dict(manifest)

    def run_test(self, manifest, timeout_seconds, evidence_dir):
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / "fake-provider.txt").write_text(
            "fake provider observed result\n", encoding="utf-8"
        )
        return {
            "observed_result": "fake provider completed",
            "error": None,
            "exit_code": 0,
            "evidence_locations": ["fake-provider.txt"],
        }


class ProviderRegistryTests(unittest.TestCase):
    def test_qemu_provider_is_registered(self):
        adapter_class, error_class = load_provider("qemu-kvm")
        from qemu_adapter import QemuAdapter, QemuAdapterError

        self.assertIs(adapter_class, QemuAdapter)
        self.assertIs(error_class, QemuAdapterError)

    def test_unknown_provider_is_refused(self):
        with self.assertRaises(ProviderRegistryError):
            load_provider("unknown-provider")

    def test_non_dict_config_is_refused(self):
        with self.assertRaises(ProviderRegistryError):
            build_adapter("qemu-kvm", ["not", "a", "dict"])

    def test_unimportable_registered_provider_is_refused(self):
        provider_registry.PROVIDERS["broken-provider"] = ProviderSpec(
            "module_that_does_not_exist", "Adapter", "Error"
        )
        try:
            with self.assertRaises(ProviderRegistryError):
                load_provider("broken-provider")
        finally:
            del provider_registry.PROVIDERS["broken-provider"]


class ProviderRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.manifest = valid_manifest()
        self.manifest["hypervisor"] = "fake-provider"
        self.manifest["external_timeout_seconds"] = 2
        self.manifest_path = self.root / "manifest.json"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        self.config_path = self.root / "config.json"
        self.config_path.write_text("{}", encoding="utf-8")
        provider_registry.PROVIDERS["fake-provider"] = ProviderSpec(
            "test_provider_runner", "FakeProviderAdapter", "FakeProviderError"
        )

    def tearDown(self):
        provider_registry.PROVIDERS.pop("fake-provider", None)
        self.tempdir.cleanup()

    def test_registered_fake_provider_runs_through_vm_runner(self):
        from provider_runner import main

        result = main([str(self.manifest_path), "--config", str(self.config_path)])
        self.assertEqual(result, 0)
        evidence = self.root / self.manifest["evidence_dir"]
        self.assertTrue((evidence / "result.json").is_file())
        self.assertTrue((evidence / "fake-provider.txt").is_file())

    def test_unknown_manifest_provider_is_refused(self):
        from provider_runner import main

        self.manifest["hypervisor"] = "unknown-provider"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        result = main([str(self.manifest_path), "--config", str(self.config_path)])
        self.assertEqual(result, 2)

    def test_provider_flag_must_match_manifest(self):
        from provider_runner import main

        result = main(
            [
                str(self.manifest_path),
                "--config",
                str(self.config_path),
                "--provider",
                "qemu-kvm",
            ]
        )
        self.assertEqual(result, 2)

    def test_non_dict_config_is_refused(self):
        from provider_runner import main

        self.config_path.write_text("[1, 2]", encoding="utf-8")
        result = main([str(self.manifest_path), "--config", str(self.config_path)])
        self.assertEqual(result, 2)

    def test_qemu_wrapper_rejects_other_hypervisor(self):
        from qemu_runner import main

        result = main([str(self.manifest_path), "--config", str(self.config_path)])
        self.assertEqual(result, 2)

    def test_qemu_wrapper_reaches_qemu_adapter_validation(self):
        from qemu_runner import main

        self.manifest["hypervisor"] = "qemu-kvm"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        # Empty config reaches QemuAdapter validation and fails closed there.
        result = main([str(self.manifest_path), "--config", str(self.config_path)])
        self.assertEqual(result, 2)


if __name__ == "__main__":
    unittest.main()
