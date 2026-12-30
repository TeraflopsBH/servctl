import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from qemu_adapter import QemuAdapter, QemuAdapterError
from test_vm_manifest import valid_manifest


class QemuAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.golden = self.root / "golden.qcow2"
        self.seed = self.root / "seed.iso"
        self.private_key = self.root / "id_ed25519"
        self.known_hosts = self.root / "known_hosts"
        self.script = self.root / "guest-test.sh"
        self.work_dir = self.root / "work"
        for path in (self.golden, self.seed, self.private_key, self.known_hosts, self.script):
            path.write_text("test fixture\n", encoding="utf-8")
        self.private_key.chmod(0o600)
        self.work_dir.mkdir()
        self.manifest = valid_manifest()
        self.manifest.update(
            {
                "hypervisor": "qemu-kvm",
                "execution_environment": "vm",
                "vm_name": "servctl-test-vm",
                "snapshot_id": "clean-test",
                "debian_release": "13.8",
            }
        )
        self.config = {
            "golden_image": str(self.golden),
            "seed_iso": str(self.seed),
            "ssh_private_key": str(self.private_key),
            "known_hosts": str(self.known_hosts),
            "test_script": str(self.script),
            "work_dir": str(self.work_dir),
            "ssh_port": 2223,
            "ssh_host_key_sha256": "SHA256:test",
            "vm_name": self.manifest["vm_name"],
            "vm_uuid": self.manifest["vm_uuid"],
            "snapshot_id": self.manifest["snapshot_id"],
            "source_revision": self.manifest["source_revision"],
        }

    def tearDown(self):
        self.tempdir.cleanup()

    def fake_run(self, args, *, timeout, input_bytes=None):
        del timeout, input_bytes
        if Path(args[0]).name == "qemu-img":
            return subprocess.CompletedProcess(
                args, 0, stdout=b"1 clean-test 0 B 2026-01-01 00:00:00\n", stderr=b""
            )
        if Path(args[0]).name == "ssh-keygen":
            return subprocess.CompletedProcess(
                args, 0, stdout=b"256 SHA256:test fixture (ED25519)\n", stderr=b""
            )
        raise AssertionError(f"unexpected command: {args}")

    def adapter(self):
        return QemuAdapter(self.config)

    def test_verify_target_accepts_matching_provisioned_assets(self):
        with patch("qemu_adapter._run", side_effect=self.fake_run):
            identity = self.adapter().verify_target(self.manifest)
        self.assertEqual(identity["vm_uuid"], self.manifest["vm_uuid"])
        self.assertTrue(identity["target_verified"])
        self.assertTrue(identity["isolated_network"])
        self.assertFalse(identity["physical_disks"])

    def test_identity_mismatch_is_refused_before_execution(self):
        self.manifest["vm_uuid"] = "123e4567-e89b-12d3-a456-426614174999"
        with patch("qemu_adapter._run", side_effect=self.fake_run):
            with self.assertRaises(QemuAdapterError):
                self.adapter().verify_target(self.manifest)

    def test_missing_clean_snapshot_is_refused(self):
        def missing_snapshot(args, *, timeout, input_bytes=None):
            if Path(args[0]).name == "qemu-img":
                return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
            return self.fake_run(args, timeout=timeout, input_bytes=input_bytes)

        with patch("qemu_adapter._run", side_effect=missing_snapshot):
            with self.assertRaises(QemuAdapterError):
                self.adapter().verify_target(self.manifest)

    def test_unsafe_private_key_permissions_are_refused(self):
        self.private_key.chmod(0o644)
        with self.assertRaises(QemuAdapterError):
            self.adapter().verify_target(self.manifest)

    def test_guest_files_are_restricted_to_tmp(self):
        self.config["guest_files"] = [
            {"source": str(self.script), "destination": "/etc/hostname"}
        ]
        with self.assertRaises(QemuAdapterError):
            self.adapter().verify_target(self.manifest)

    def test_tmp_guest_file_upload_is_accepted(self):
        self.config["guest_files"] = [
            {"source": str(self.script), "destination": "/tmp/servctl-test"}
        ]
        with patch("qemu_adapter._run", side_effect=self.fake_run):
            identity = self.adapter().verify_target(self.manifest)
        self.assertTrue(identity["target_verified"])

    def test_monitor_waits_for_command_prompt_before_closing(self):
        class FakeConnection:
            def __init__(self):
                self.responses = [
                    b"QEMU monitor\\n",
                    b"(qemu) ",
                    b"system_powerdown\\r\\n(qemu) ",
                ]
                self.sent = []

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _timeout):
                pass

            def connect(self, _path):
                pass

            def recv(self, _size):
                return self.responses.pop(0) if self.responses else b""

            def sendall(self, data):
                self.sent.append(data)

        connection = FakeConnection()
        adapter = self.adapter()
        with patch("qemu_adapter.socket.socket", return_value=connection):
            adapter._monitor("/tmp/test-monitor", "system_powerdown")
        self.assertEqual(connection.sent, [b"system_powerdown\n"])
        self.assertTrue(adapter._shutdown_requested)
        self.assertEqual(connection.responses, [])

    def test_cleanup_allows_bounded_guest_shutdown_grace_period(self):
        adapter = self.adapter()
        process = Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        process.returncode = 0
        adapter._qemu = process
        adapter._monitor = Mock()
        with patch("qemu_adapter.os.unlink"):
            self.assertIsNone(adapter._cleanup("/tmp/test-monitor", "acpi"))
        process.wait.assert_called_once_with(timeout=120)

    def test_extra_virtio_disks_must_be_bounded_sizes(self):
        for invalid in ("256", [0], [8192], [256.5], [256] * 5):
            self.config["extra_virtio_disks"] = invalid
            with self.assertRaises(QemuAdapterError):
                self.adapter().verify_target(self.manifest)

    def test_extra_virtio_disks_are_accepted_when_valid(self):
        self.config["extra_virtio_disks"] = [256, 512]
        with patch("qemu_adapter._run", side_effect=self.fake_run):
            identity = self.adapter().verify_target(self.manifest)
        self.assertTrue(identity["target_verified"])

    def test_reboot_marker_must_be_below_tmp(self):
        self.config["reboot"] = {
            "marker": "/etc/servctl-reboot-marker",
            "post_script": str(self.script),
        }
        with self.assertRaises(QemuAdapterError):
            self.adapter().verify_target(self.manifest)

    def test_reboot_waits_for_a_stable_new_boot_id(self):
        adapter = self.adapter()
        before = {"boot_id": "11111111-1111-1111-1111-111111111111", "uptime_seconds": 100.0}
        after = {"boot_id": "22222222-2222-2222-2222-222222222222", "uptime_seconds": 10.0}
        adapter._read_boot_state = Mock(
            side_effect=[after, {**after, "uptime_seconds": 11.0}]
        )
        with patch("qemu_adapter.time.sleep"):
            observed = adapter._wait_for_new_boot(
                {}, before, time.monotonic() + 10, 0
            )
        self.assertEqual(observed["boot_id"], after["boot_id"])
        self.assertEqual(observed["uptime_seconds"], 11.0)

    def test_reboot_reuploads_files_even_when_ssh_drops(self):
        adapter = self.adapter()
        before = {"boot_id": "11111111-1111-1111-1111-111111111111", "uptime_seconds": 100.0}
        after = {"boot_id": "22222222-2222-2222-2222-222222222222", "uptime_seconds": 10.0}
        adapter._wait_for_marker = Mock()
        adapter._read_boot_state = Mock(return_value=before)
        adapter._ssh_command = Mock(
            return_value=subprocess.CompletedProcess(["ssh"], 255, stdout=b"", stderr=b"")
        )
        adapter._wait_for_new_boot = Mock(return_value=after)
        adapter._upload_files = Mock()
        paths = {
            "reboot": {"marker": "/tmp/servctl-reboot", "stable_seconds": 2},
            "uploads": [(self.script, "/tmp/servctl")],
        }
        record = adapter._reboot(paths, time.monotonic() + 10)
        self.assertEqual(record["reboot_command_returncode"], 255)
        self.assertEqual(record["after"], after)
        self.assertEqual(record["guest_files_reuploaded"], ["/tmp/servctl"])
        adapter._upload_files.assert_called_once()

    def test_relative_configuration_paths_are_refused(self):
        self.config["golden_image"] = "relative.qcow2"
        with self.assertRaises(QemuAdapterError):
            self.adapter().verify_target(self.manifest)


if __name__ == "__main__":
    unittest.main()
