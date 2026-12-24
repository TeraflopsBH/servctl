import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "servctl_lifecycle_test", ROOT / "packaging" / "lifecycle_test.py"
)
LIFECYCLE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(LIFECYCLE)

VM_UUID = "123e4567-e89b-12d3-a456-426614174000"


class FakePath:
    def __init__(self, value):
        self.value = value

    def exists(self):
        return False

    def is_file(self):
        return self.value == "/sys/class/dmi/id/product_uuid"

    def read_text(self, encoding="utf-8"):
        if self.value == "/etc/os-release":
            return "ID=debian\nVERSION_ID=13\n"
        if self.value == "/sys/class/dmi/id/product_uuid":
            return VM_UUID + "\n"
        raise AssertionError(self.value)


def fake_run(command, **kwargs):
    output = {
        "hostname": "servctl-test\n",
        "systemd-detect-virt": "kvm\n",
    }[command[0]]
    return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")


class LifecycleEnvironmentTests(unittest.TestCase):
    def test_vm_mode_requires_explicit_opt_in(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(LIFECYCLE.LifecycleError):
                LIFECYCLE.require_vm_debian("servctl-test", VM_UUID, "kvm")

    def test_container_mode_still_refuses_a_non_container(self):
        with mock.patch.dict(os.environ, {"SERVCTL_ALLOW_CONTAINER_LIFECYCLE": "1"}):
            with mock.patch.object(LIFECYCLE, "Path", FakePath):
                with self.assertRaises(LIFECYCLE.LifecycleError):
                    LIFECYCLE.require_docker_debian()

    def test_vm_identity_is_verified(self):
        with mock.patch.dict(os.environ, {"SERVCTL_ALLOW_VM_LIFECYCLE": "1"}):
            with mock.patch.object(LIFECYCLE, "Path", FakePath):
                with mock.patch.object(LIFECYCLE, "run", side_effect=fake_run):
                    identity = LIFECYCLE.require_vm_debian(
                        "servctl-test", VM_UUID, "kvm"
                    )
        self.assertEqual(identity["vm_name"], "servctl-test")
        self.assertEqual(identity["vm_uuid"], VM_UUID)
        self.assertEqual(identity["virtualization"], "kvm")

    def test_vm_identity_mismatch_is_refused(self):
        with mock.patch.dict(os.environ, {"SERVCTL_ALLOW_VM_LIFECYCLE": "1"}):
            with mock.patch.object(LIFECYCLE, "Path", FakePath):
                with mock.patch.object(LIFECYCLE, "run", side_effect=fake_run):
                    with self.assertRaises(LIFECYCLE.LifecycleError):
                        LIFECYCLE.require_vm_debian("other-vm", VM_UUID, "kvm")

    def test_failed_vm_preflight_does_not_claim_vm_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with mock.patch.object(
                LIFECYCLE,
                "require_vm_debian",
                side_effect=LIFECYCLE.LifecycleError("identity mismatch"),
            ):
                status = LIFECYCLE.main(
                    [
                        "--environment",
                        "vm",
                        "--vm-name",
                        "servctl-test",
                        "--vm-uuid",
                        VM_UUID,
                        "--virtualization",
                        "kvm",
                        "--artifacts",
                        str(output),
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(status, 1)
            result_path = next(output.glob("results-*.json"))
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertEqual(result["status"], "failed")
            self.assertFalse(result["container_only"])
            self.assertFalse(result["vm_evidence"])


if __name__ == "__main__":
    unittest.main()
