import json
import tempfile
import time
import unittest
from pathlib import Path

from test_vm_manifest import valid_manifest
from vm_runner import VmRunError, VmRunner, main


class FakeAdapter:
    """Picklable test double; it never invokes a hypervisor or host mutation."""

    def __init__(
        self,
        identity_overrides=None,
        sleep_seconds=0,
        evidence_location="observed.txt",
        error=None,
        exit_code=0,
    ):
        self.identity_overrides = identity_overrides or {}
        self.sleep_seconds = sleep_seconds
        self.evidence_location = evidence_location
        self.error = error
        self.exit_code = exit_code
        self.verify_calls = 0
        self.run_calls = 0

    def verify_target(self, manifest):
        self.verify_calls += 1
        identity = dict(manifest)
        identity.update(self.identity_overrides)
        return identity

    def run_test(self, manifest, timeout_seconds, evidence_dir):
        self.run_calls += 1
        if self.sleep_seconds:
            time.sleep(self.sleep_seconds)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        if self.evidence_location == "observed.txt":
            (evidence_dir / "observed.txt").write_text(
                "fake adapter observed result\n", encoding="utf-8"
            )
        return {
            "observed_result": "fake adapter completed",
            "error": self.error,
            "exit_code": self.exit_code,
            "evidence_locations": [self.evidence_location],
        }


class SelfTimeoutAdapter(FakeAdapter):
    def run_test(self, manifest, timeout_seconds, evidence_dir):
        result = super().run_test(manifest, timeout_seconds, evidence_dir)
        result["timed_out"] = True
        return result


class VmRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.manifest = valid_manifest()
        self.manifest["external_timeout_seconds"] = 2
        self.manifest_path = self.root / "manifest.json"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        self.evidence_dir = self.root / self.manifest["evidence_dir"]

    def tearDown(self):
        self.tempdir.cleanup()

    def test_verified_fake_target_produces_passed_evidence(self):
        adapter = FakeAdapter()
        record = VmRunner().run(self.manifest_path, adapter)
        self.assertEqual(record["outcome"], "passed")
        self.assertFalse(record["timed_out"])
        self.assertEqual(record["target"]["vm_uuid"], self.manifest["vm_uuid"])
        self.assertTrue((self.evidence_dir / "observed.txt").is_file())
        result_path = self.evidence_dir / "result.json"
        self.assertTrue(result_path.is_file())
        saved = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["outcome"], "passed")
        self.assertEqual(saved["schema_version"], 1)

    def test_existing_result_refuses_before_target_verification(self):
        self.evidence_dir.mkdir(parents=True)
        (self.evidence_dir / "result.json").write_text("{}\n", encoding="utf-8")
        adapter = FakeAdapter()
        with self.assertRaises(VmRunError):
            VmRunner().run(self.manifest_path, adapter)
        self.assertEqual(adapter.verify_calls, 0)
        self.assertEqual(adapter.run_calls, 0)

    def test_identity_mismatch_refuses_before_adapter_run(self):
        adapter = FakeAdapter(identity_overrides={"snapshot_id": "different-snapshot"})
        with self.assertRaises(VmRunError):
            VmRunner().run(self.manifest_path, adapter)
        self.assertEqual(adapter.verify_calls, 1)
        self.assertEqual(adapter.run_calls, 0)
        self.assertFalse(self.evidence_dir.exists())

    def test_unverified_target_is_refused(self):
        adapter = FakeAdapter(identity_overrides={"target_verified": False})
        with self.assertRaises(VmRunError):
            VmRunner().run(self.manifest_path, adapter)
        self.assertEqual(adapter.run_calls, 0)

    def test_external_timeout_is_not_clean_success(self):
        adapter = FakeAdapter(sleep_seconds=10)
        started = time.monotonic()
        record = VmRunner().run(self.manifest_path, adapter)
        elapsed = time.monotonic() - started
        self.assertEqual(record["outcome"], "timeout")
        self.assertTrue(record["timed_out"])
        self.assertIsNotNone(record["error"])
        self.assertLess(elapsed, 8)
        saved = json.loads(
            (self.evidence_dir / "result.json").read_text(encoding="utf-8")
        )
        self.assertEqual(saved["outcome"], "timeout")
        self.assertTrue(saved["timed_out"])

    def test_adapter_cannot_claim_its_own_timeout(self):
        with self.assertRaises(VmRunError):
            VmRunner().run(self.manifest_path, SelfTimeoutAdapter())

    def test_unsafe_adapter_evidence_path_is_refused(self):
        adapter = FakeAdapter(evidence_location="../outside.txt")
        with self.assertRaises(VmRunError):
            VmRunner().run(self.manifest_path, adapter)
        self.assertFalse((self.root / "outside.txt").exists())
        self.assertFalse((self.evidence_dir / "result.json").exists())

    def test_adapter_failure_is_recorded_as_failed(self):
        adapter = FakeAdapter(error="injected fake failure", exit_code=1)
        record = VmRunner().run(self.manifest_path, adapter)
        self.assertEqual(record["outcome"], "failed")
        self.assertEqual(record["error"], "injected fake failure")

    def test_cli_refuses_execution_without_an_adapter(self):
        self.assertEqual(main([str(self.manifest_path)]), 2)


if __name__ == "__main__":
    unittest.main()
