import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "servctl_build_dev_package", ROOT / "packaging" / "build_dev_package.py"
)
BUILD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(BUILD)


class PackagingContractTests(unittest.TestCase):
    def test_debian_metadata_declares_local_development_package(self):
        control = (ROOT / "packaging/debian/control").read_text(encoding="utf-8")
        changelog = (ROOT / "packaging/debian/changelog").read_text(encoding="utf-8")
        self.assertIn("Source: servctl", control)
        self.assertIn("Package: servctl", control)
        self.assertIn("debhelper-compat (= 13)", control)
        self.assertIn("Rules-Requires-Root: no", control)
        self.assertTrue(changelog.startswith("servctl (0.1.0)"))
        self.assertEqual(
            (ROOT / "packaging/debian/source/format").read_text(encoding="utf-8").strip(),
            "3.0 (native)",
        )

    def test_rules_use_locked_release_cargo_and_declared_payload(self):
        rules = (ROOT / "packaging/debian/rules").read_text(encoding="utf-8")
        self.assertIn("$(CARGO) build --workspace --release --locked", rules)
        self.assertIn("CARGO_TARGET_DIR ?= target", rules)
        self.assertIn('"$(CARGO_TARGET_DIR)/release/servctl"', rules)
        self.assertIn("debian/servctl/usr/bin/servctl", rules)
        self.assertIn("debian/servctl/etc/servctl/servctl.toml", rules)
        self.assertIn("servctl-network-recovery@.service", rules)
        self.assertIn("servctl-network-recovery@.timer", rules)
        self.assertIn("servctl-api-http.service", rules)
        self.assertIn("servctl-api-unix.service", rules)
        self.assertIn("dh $@", rules)
        for forbidden in ("systemctl", "apt-get", "hostname", "postinst", "prerm", "postrm"):
            self.assertNotIn(forbidden, rules)

    def test_default_config_and_debhelper_payload_contract(self):
        debian = ROOT / "packaging/debian"
        config = (debian / "servctl.toml").read_text(encoding="utf-8")
        self.assertIn("schema_version = 1", config)
        self.assertIn('log_level = "info"', config)
        self.assertIn("color = true", config)
        # Compat 13 generates conffiles from installed /etc payload files;
        # a second legacy conffiles list would duplicate the entry.
        self.assertFalse((debian / "conffiles").exists())
        self.assertEqual(
            (debian / "servctl.docs").read_text(encoding="utf-8"),
            "README.md\nLICENSE\n",
        )

    def test_api_units_are_packaged_but_never_enabled_by_default(self):
        debian = ROOT / "packaging/debian"
        for name in ("servctl-api-http.service", "servctl-api-unix.service"):
            unit = (debian / name).read_text(encoding="utf-8")
            self.assertIn("[Service]", unit)
            self.assertIn("/usr/bin/servctl api", unit)
            # No [Install] section means systemctl enable cannot activate the
            # unit; packaging supplies no maintainer script that could start
            # or enable it either.
            self.assertNotIn("[Install]", unit, name)
        for name in ("preinst", "postinst", "prerm", "postrm"):
            self.assertFalse((debian / name).exists(), name)

    def test_only_inactive_recovery_templates_are_supplied(self):
        debian = ROOT / "packaging/debian"
        for name in ("preinst", "postinst", "prerm", "postrm", "servctl.service", "servctl.init"):
            self.assertFalse((debian / name).exists(), name)
        self.assertEqual(
            {path.name for path in debian.glob("*.service")},
            {
                "servctl-network-recovery@.service",
                "servctl-api-http.service",
                "servctl-api-unix.service",
            },
        )
        self.assertEqual(
            {path.name for path in debian.glob("*.timer")},
            {"servctl-network-recovery@.timer"},
        )
        service = (debian / "servctl-network-recovery@.service").read_text(encoding="utf-8")
        timer = (debian / "servctl-network-recovery@.timer").read_text(encoding="utf-8")
        self.assertIn("ExecStart=/usr/bin/servctl network recovery-run %i --json", service)
        self.assertIn("OnBootSec=60s", timer)
        self.assertIn("Persistent=true", timer)
        self.assertTrue((debian / "copyright").is_file())
        self.assertTrue((ROOT / "README.md").is_file())

    def test_source_staging_is_isolated_and_ignores_generated_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "source"
            BUILD.stage_source(destination)
            self.assertTrue((destination / "Cargo.toml").is_file())
            self.assertTrue((destination / "debian/control").is_file())
            self.assertTrue((destination / "packaging/build_dev_package.py").is_file())
            self.assertFalse((destination / "target").exists())
            self.assertFalse((destination / ".vibe").exists())

    def test_find_cargo_preserves_rustup_proxy_executable_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rustup = root / "rustup"
            rustup.write_text("test proxy", encoding="utf-8")
            rustup.chmod(0o755)
            cargo = root / "cargo"
            cargo.symlink_to(rustup)
            previous = os.environ.get("CARGO")
            os.environ["CARGO"] = str(cargo)
            try:
                self.assertEqual(BUILD.find_cargo(), cargo)
            finally:
                if previous is None:
                    os.environ.pop("CARGO", None)
                else:
                    os.environ["CARGO"] = previous

    def test_artifact_copy_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.deb"
            destination = root / "destination.deb"
            source.write_text("new", encoding="utf-8")
            destination.write_text("old", encoding="utf-8")
            with self.assertRaises(BUILD.PackageBuildError):
                BUILD._copy_artifact(source, destination)
            self.assertEqual(destination.read_text(encoding="utf-8"), "old")


if __name__ == "__main__":
    unittest.main()
