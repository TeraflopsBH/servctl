import unittest
from pathlib import Path

from vm_manifest import ManifestError, load_manifest, validate_manifest


def valid_manifest():
    return {
        "schema_version": 1,
        "vm_name": "servctl-test-vm",
        "vm_uuid": "123e4567-e89b-12d3-a456-426614174000",
        "run_id": "123e4567-e89b-12d3-a456-426614174001",
        "hypervisor": "example-hypervisor",
        "snapshot_id": "clean-snapshot",
        "debian_release": "13",
        "architecture": "amd64",
        "backend": "hostname",
        "source_revision": "0123456789abcdef0123456789abcdef01234567",
        "dirty": False,
        "test_case": "hostname-recovery",
        "expected_result": "verified recovery",
        "observed_result": None,
        "created_at_utc": "2026-12-24T20:00:00Z",
        "external_timeout_seconds": 300,
        "disposable": True,
        "physical_disks": False,
        "isolated_network": True,
        "independent_control_channel": True,
        "target_verified": True,
        "credentials_present": False,
        "production_endpoints": False,
        "control_channel": "independent-test-control",
        "evidence_dir": "evidence/hostname-recovery",
        "evidence_locations": ["evidence/hostname-recovery/result.json"],
        "failpoint": None,
    }


class ManifestTests(unittest.TestCase):
    def test_valid_manifest(self):
        self.assertEqual(validate_manifest(valid_manifest()), [])

    def test_rejects_unsafe_target_flags(self):
        for field, value in (
            ("disposable", False),
            ("physical_disks", True),
            ("isolated_network", False),
            ("independent_control_channel", False),
            ("target_verified", False),
            ("credentials_present", True),
            ("production_endpoints", True),
        ):
            with self.subTest(field=field):
                manifest = valid_manifest()
                manifest[field] = value
                self.assertTrue(any(field in error for error in validate_manifest(manifest)))

    def test_rejects_invalid_identity_and_dirty_source(self):
        manifest = valid_manifest()
        manifest["vm_uuid"] = "not-a-uuid"
        manifest["source_revision"] = "not-a-revision"
        manifest["dirty"] = True
        errors = validate_manifest(manifest)
        self.assertTrue(any("vm_uuid" in error for error in errors))
        self.assertTrue(any("source_revision" in error for error in errors))
        self.assertTrue(any("dirty" in error for error in errors))

    def test_rejects_unsafe_paths_timeout_and_control(self):
        manifest = valid_manifest()
        manifest["evidence_dir"] = "../outside"
        manifest["evidence_locations"] = ["/absolute/path"]
        manifest["external_timeout_seconds"] = 0
        manifest["control_channel"] = "none"
        errors = validate_manifest(manifest)
        self.assertTrue(any("evidence_dir" in error for error in errors))
        self.assertTrue(any("evidence_locations" in error for error in errors))
        self.assertTrue(any("external_timeout_seconds" in error for error in errors))
        self.assertTrue(any("control_channel" in error for error in errors))

    def test_rejects_non_object_and_invalid_timestamp(self):
        self.assertEqual(validate_manifest([]), ["manifest must be a JSON object"])
        manifest = valid_manifest()
        manifest["created_at_utc"] = "2026-12-24T20:00:00"
        self.assertTrue(any("created_at_utc" in error for error in validate_manifest(manifest)))

    def test_load_rejects_invalid_json(self):
        path = Path(__file__).with_name("invalid-json.tmp")
        path.write_text("{not json", encoding="utf-8")
        try:
            with self.assertRaises(ManifestError):
                load_manifest(path)
        finally:
            path.unlink()


if __name__ == "__main__":
    unittest.main()
