import importlib.util
import os
import tempfile
import tomllib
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
        with (ROOT / "Cargo.toml").open("rb") as stream:
            version = tomllib.load(stream)["workspace"]["package"]["version"]
        self.assertTrue(changelog.startswith(f"servctl ({version})"))
        self.assertEqual(
            (ROOT / "packaging/debian/source/format").read_text(encoding="utf-8").strip(),
            "3.0 (native)",
        )

    def test_release_ships_installer_and_lifecycle_targets_are_version_independent(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("release-artifacts/servctl-install.sh", workflow)
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("make lifecycle-test installer-test", ci)
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("PACKAGE_DEB ?=", makefile)
        self.assertNotIn("servctl_0.1.0_amd64.deb", makefile)
        for script in ("packaging/lifecycle_test.py", "packaging/installer_test.py"):
            self.assertNotIn('"0.1.0"', (ROOT / script).read_text(encoding="utf-8"))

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
        self.assertIn("servctl-api-https.service", rules)
        self.assertIn("servctl-executor.service", rules)
        self.assertIn("servctl.sysusers", rules)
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
        for name in (
            "servctl-api-http.service",
            "servctl-api-unix.service",
            "servctl-api-https.service",
            "servctl-executor.service",
        ):
            unit = (debian / name).read_text(encoding="utf-8")
            self.assertIn("[Service]", unit)
            self.assertIn("/usr/bin/servctl", unit)
            self.assertIn("api", unit)
            # No [Install] section means systemctl enable cannot activate the
            # unit; packaging supplies no maintainer script that could start
            # or enable it either.
            self.assertNotIn("[Install]", unit, name)
        for name in ("preinst", "postinst", "prerm", "postrm"):
            self.assertFalse((debian / name).exists(), name)

    def test_api_frontend_identities_and_executor_boundary(self):
        debian = ROOT / "packaging/debian"
        executor = (debian / "servctl-executor.service").read_text(encoding="utf-8")
        self.assertIn("User=root", executor)
        self.assertIn("Requires=systemd-sysusers.service", executor)
        self.assertIn("/usr/bin/servctl api executor", executor)
        for name, user in (
            ("servctl-api-http.service", "servctl-api-local"),
            ("servctl-api-unix.service", "servctl-api-unix"),
            ("servctl-api-https.service", "servctl-api-remote"),
        ):
            unit = (debian / name).read_text(encoding="utf-8")
            self.assertIn(f"User={user}", unit)
            self.assertIn("SupplementaryGroups=servctl-api", unit)
            self.assertIn("Requires=servctl-executor.service", unit)
        sysusers = (debian / "servctl.sysusers").read_text(encoding="utf-8")
        for identity in ("servctl-api-local", "servctl-api-unix", "servctl-api-remote"):
            self.assertIn(identity, sysusers)
        self.assertIn("g servctl-api -", sysusers)
        https = (debian / "servctl-api-https.service").read_text(encoding="utf-8")
        self.assertIn("LoadCredential=tls_private_key:", https)
        self.assertIn("--tls-private-key", https)
        for socket_name in ("servctl-api-http.socket", "servctl-api-unix.socket"):
            socket_unit = (debian / socket_name).read_text(encoding="utf-8")
            self.assertIn("[Install]", socket_unit)
            self.assertIn("WantedBy=sockets.target", socket_unit)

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
                "servctl-api-https.service",
                "servctl-executor.service",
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
            self.assertTrue((destination / ".github/workflows/release.yml").is_file())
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


import shutil
import subprocess

RELEASE = ROOT / "packaging" / "release"


def _repo_tools_available() -> bool:
    return all(shutil.which(tool) for tool in ("gpg", "apt-ftparchive", "dpkg-deb"))


@unittest.skipUnless(
    _repo_tools_available(), "gnupg, apt-utils, and dpkg-dev are required"
)
class RepoSigningTests(unittest.TestCase):
    """Functional build/sign/verify roundtrip with an ephemeral test key.

    The production release key never enters these tests; an ephemeral
    ed25519 key in a temporary GnuPG home stands in for it.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="servctl-repo-test-"))
        self.gnupghome = self.tmp / "gnupg"
        self.gnupghome.mkdir(mode=0o700)
        self.gpg_env = {**os.environ, "GNUPGHOME": str(self.gnupghome)}
        subprocess.run(
            [
                "gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-generate-key",
                "servctl repo test <repo-test@example.invalid>",
                "ed25519", "sign", "never",
            ],
            env=self.gpg_env, check=True, capture_output=True,
        )
        listing = subprocess.run(
            ["gpg", "--batch", "--with-colons", "--list-secret-keys"],
            env=self.gpg_env, check=True, capture_output=True, text=True,
        ).stdout
        self.fpr = next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr")
        )
        public = subprocess.run(
            ["gpg", "--batch", "--export", "--armor", self.fpr],
            env=self.gpg_env, check=True, capture_output=True,
        ).stdout
        self.test_public_key = self.tmp / "test-public-key.asc"
        self.test_public_key.write_bytes(public)
        # A trivial architecture-all package to place in the repository.
        pkg = self.tmp / "pkg"
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "usr/share/doc/repo-test").mkdir(parents=True)
        (pkg / "DEBIAN/control").write_text(
            "Package: repo-test\n"
            "Version: 1.0\n"
            "Architecture: all\n"
            "Maintainer: Repo Test <repo-test@example.invalid>\n"
            "Description: repository signing test package\n",
            encoding="utf-8",
        )
        (pkg / "usr/share/doc/repo-test/readme").write_text(
            "test\n", encoding="utf-8"
        )
        self.deb = self.tmp / "repo-test_1.0_all.deb"
        subprocess.run(
            ["dpkg-deb", "--build", str(pkg), str(self.deb)],
            check=True, capture_output=True,
        )
        self.repo = self.tmp / "repo"
        self.sign_env = {
            **self.gpg_env,
            "SERCTL_RELEASE_KEY_ID": self.fpr,
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, script, *args, env=None, check=True):
        # The agent environment may inject an LD_LIBRARY_PATH that shadows
        # the system libstdc++; native packaging tools need the system one.
        clean_env = {
            key: value
            for key, value in (env or os.environ).items()
            if key != "LD_LIBRARY_PATH"
        }
        return subprocess.run(
            ["bash", str(RELEASE / script), str(self.repo), "stable", *args]
            if script != "build_repo.sh"
            else ["bash", str(RELEASE / script), str(self.repo), "stable", str(self.deb), *args],
            env=clean_env, check=check, capture_output=True,
        )

    def _build_sign(self):
        self._run("build_repo.sh")
        self._run("sign_repo.sh", env=self.sign_env)

    def test_build_sign_verify_roundtrip(self):
        self._build_sign()
        release = self.repo / "dists/stable/Release"
        self.assertTrue(release.is_file())
        self.assertTrue((self.repo / "dists/stable/Release.gpg").is_file())
        self.assertTrue((self.repo / "dists/stable/InRelease").is_file())
        packages = self.repo / "dists/stable/main/binary-amd64/Packages"
        self.assertIn("Package: repo-test", packages.read_text(encoding="utf-8"))
        self._run("verify_repo.sh", str(self.test_public_key))

    def test_tampered_release_fails_verification(self):
        self._build_sign()
        release = self.repo / "dists/stable/Release"
        with release.open("a", encoding="utf-8") as handle:
            handle.write("tampered\n")
        result = self._run(
            "verify_repo.sh", str(self.test_public_key), check=False
        )
        self.assertNotEqual(result.returncode, 0)

    def test_release_has_no_self_hash_entry(self):
        # Regression: redirecting apt-ftparchive output into
        # dists/SUITE/Release made it hash its own partially-written file.
        self._run("build_repo.sh")
        release = (self.repo / "dists/stable/Release").read_text(encoding="utf-8")
        for line in release.splitlines():
            self.assertFalse(
                line.rstrip().endswith(" Release"),
                f"Release must not hash itself: {line!r}",
            )
        # Rebuild must be idempotent: no stale signature files hashed in.
        self._run("build_repo.sh")
        self._run("sign_repo.sh", env=self.sign_env)
        self._run("build_repo.sh")
        release = (self.repo / "dists/stable/Release").read_text(encoding="utf-8")
        self.assertNotIn("Release.gpg", release)
        self.assertNotIn("InRelease", release)
        # The rebuild regenerated Release; re-sign before verifying.
        self._run("sign_repo.sh", env=self.sign_env)
        self._run("verify_repo.sh", str(self.test_public_key))

    def test_multi_arch_repository(self):
        # A second package with an explicit foreign architecture, built with
        # the standard name_version_arch.deb filename (dpkg-scanpackages
        # --arch selects by filename pattern).
        pkg = self.tmp / "pkg-arm"
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN/control").write_text(
            "Package: repo-test-arm\n"
            "Version: 1.0\n"
            "Architecture: arm64\n"
            "Maintainer: Repo Test <repo-test@example.invalid>\n"
            "Description: foreign-architecture test package\n",
            encoding="utf-8",
        )
        arm_deb = self.tmp / "repo-test-arm_1.0_arm64.deb"
        subprocess.run(
            ["dpkg-deb", "--build", str(pkg), str(arm_deb)],
            check=True, capture_output=True,
        )
        multi_env = {**os.environ, "SERCTL_REPO_ARCH": "amd64 arm64"}
        self._run("build_repo.sh", str(arm_deb), env=multi_env)
        amd64_index = (
            self.repo / "dists/stable/main/binary-amd64/Packages"
        ).read_text(encoding="utf-8")
        arm64_index = (
            self.repo / "dists/stable/main/binary-arm64/Packages"
        ).read_text(encoding="utf-8")
        # Each index carries its own architecture plus Architecture: all.
        self.assertIn("Package: repo-test-arm", arm64_index)
        self.assertNotIn("Package: repo-test-arm", amd64_index)
        self.assertIn("Package: repo-test", amd64_index)
        self.assertIn("Package: repo-test", arm64_index)
        release = (self.repo / "dists/stable/Release").read_text(encoding="utf-8")
        self.assertIn("Architectures: amd64 arm64", release)
        self.assertIn("main/binary-amd64/Packages", release)
        self.assertIn("main/binary-arm64/Packages", release)
        for line in release.splitlines():
            self.assertFalse(line.rstrip().endswith(" Release"))
        self._run("sign_repo.sh", env=self.sign_env)
        self._run("verify_repo.sh", str(self.test_public_key))

    def test_committed_key_does_not_verify_test_repo(self):
        self._build_sign()
        # Default key is the committed production public key; the test
        # repository is signed with an ephemeral key and must not verify.
        result = self._run("verify_repo.sh", check=False)
        self.assertNotEqual(result.returncode, 0)
