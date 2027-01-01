#!/usr/bin/env python3
"""Container-only tests for the thin servctl installer (M1-10).

Runs inside a disposable Debian container with the development package
artifacts and install.sh mounted read-only. Covers instruction output,
unsupported-platform refusal, local package installation idempotency,
idempotent signed-repository installation, and wrong-key rejection.

These are container-only development results, not ADR-0009 VM evidence or
release acceptance. Test keys and repositories exist only in the container.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run(command: list[str], check: bool = True, **kwargs) -> subprocess.CompletedProcess:
    result = subprocess.run(command, capture_output=True, text=True, **kwargs)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result


def record(steps: list[dict], name: str, details: dict | None = None) -> None:
    steps.append({"name": name, "status": "passed", "details": details or {}})
    print(f"PASS {name}", flush=True)


def installed_version() -> str:
    result = run(["dpkg-query", "-W", "-f=${Version}", "servctl"], check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def build_signed_repo(package: Path, work: Path) -> tuple[Path, Path, Path]:
    """Build a minimal signed file:// repository and return (repo, keyring)."""
    repo = work / "repository"
    pool = repo / "pool" / "main"
    binary_dir = repo / "dists" / "stable" / "main" / "binary-amd64"
    pool.mkdir(parents=True)
    binary_dir.mkdir(parents=True)
    shutil.copy2(package, pool / package.name)
    packages = run(["dpkg-scanpackages", "--arch", "amd64", "pool/main"], cwd=repo).stdout
    (binary_dir / "Packages").write_text(packages, encoding="utf-8")
    with gzip.open(binary_dir / "Packages.gz", "wb") as stream:
        stream.write(packages.encode("utf-8"))
    release = run(["apt-ftparchive", "release", "dists/stable"], cwd=repo).stdout
    release_path = repo / "dists" / "stable" / "Release"
    release_path.write_text(f"Suite: stable\nCodename: stable\n{release}", encoding="utf-8")

    def make_key(name: str) -> tuple[object, Path]:
        gnupg_home = work / f"gnupg-{name}"
        gnupg_home.mkdir(mode=0o700)
        environment = os.environ.copy()
        environment["GNUPGHOME"] = str(gnupg_home)
        run(
            [
                "gpg", "--batch", "--yes", "--no-tty", "--pinentry-mode", "loopback",
                "--passphrase", "", "--quick-generate-key",
                f"servctl Installer Test {name} <servctl-test@localhost>",
                "rsa2048", "sign", "never",
            ],
            env=environment,
            timeout=120,
        )
        ascii_key = work / f"{name}.asc"
        ascii_key.write_text(
            run(["gpg", "--batch", "--yes", "--export", "--armor"], env=environment).stdout,
            encoding="utf-8",
        )
        keyring = work / f"{name}.gpg"
        run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(keyring), str(ascii_key)], env=environment)
        return environment, ascii_key

    environment, ascii_key = make_key("good")
    run(
        ["gpg", "--batch", "--yes", "--armor", "--detach-sign",
         "--output", str(repo / "dists" / "stable" / "Release.gpg"), str(release_path)],
        env=environment,
    )
    run(
        ["gpg", "--batch", "--yes", "--clearsign",
         "--output", str(repo / "dists" / "stable" / "InRelease"), str(release_path)],
        env=environment,
    )
    _, wrong_ascii = make_key("wrong")
    return repo, ascii_key, wrong_ascii


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--installer", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    require(Path("/etc/os-release").is_file(), "missing /etc/os-release")
    candidates = [
        path for path in args.artifacts.glob("servctl_*_amd64.deb")
        if not path.name.startswith("servctl-dbgsym_")
    ]
    require(len(candidates) == 1, f"expected one amd64 servctl package, found {len(candidates)}")
    package = candidates[0]
    expected_version = run(["dpkg-deb", "-f", str(package), "Version"]).stdout.strip()
    installer = args.installer
    require(installer.is_file(), f"missing installer: {installer}")

    steps: list[dict] = []
    # /tmp is world-readable so apt's _apt user can read the file:// repository
    # and keys (a /root work directory would cause permission denied).
    work = Path("/tmp/installer-test-work")
    work.mkdir(parents=True, exist_ok=True)

    # Instructions mode: no changes, useful output, package not installed.
    result = run(["sh", str(installer)], check=False)
    require(result.returncode == 0, f"instructions mode failed: {result.stderr}")
    require("apt-get install servctl" in result.stdout, "instructions lack APT install guidance")
    require(installed_version() == "", "servctl unexpectedly installed after instructions mode")
    record(steps, "instructions_mode_no_changes")

    # Unsupported platform: explicit refusal before any installation.
    os_release = Path("/etc/os-release")
    original_os_release = os_release.read_text(encoding="utf-8")
    try:
        os_release.write_text('ID=zorin\nPRETTY_NAME="Zorin Test"\n', encoding="utf-8")
        result = run(["sh", str(installer), "--install-local", str(package)], check=False)
        require(result.returncode == 2, f"unsupported platform returned {result.returncode}")
        require("unsupported platform" in result.stderr, f"unexpected stderr: {result.stderr}")
        require(installed_version() == "", "servctl installed on unsupported platform")
        record(steps, "unsupported_platform_rejected", {"returncode": result.returncode})
    finally:
        os_release.write_text(original_os_release, encoding="utf-8")

    # Local package installation and idempotent repeat.
    result = run(["sh", str(installer), "--install-local", str(package)], check=False)
    require(result.returncode == 0, f"local install failed: {result.stderr}")
    require(installed_version() == expected_version, f"unexpected installed version: {installed_version()}")
    version = run(["servctl", "--version"], check=False)
    require(version.returncode == 0 and "servctl" in version.stdout, "installed binary does not run")
    record(steps, "local_install_succeeded")
    result = run(["sh", str(installer), "--install-local", str(package)], check=False)
    require(result.returncode == 0, f"local repeat failed: {result.stderr}")
    require("already installed" in result.stdout, f"repeat was not idempotent: {result.stdout}")
    record(steps, "local_install_idempotent")

    # Isolate APT from default network sources; the repository is file:// only.
    apt_backup = work / "apt-sources-backup"
    apt_backup.mkdir(exist_ok=True)
    if Path("/etc/apt/sources.list").exists():
        shutil.move("/etc/apt/sources.list", apt_backup / "sources.list")
    if Path("/etc/apt/sources.list.d").exists():
        shutil.move("/etc/apt/sources.list.d", apt_backup / "sources.list.d")
    Path("/etc/apt/sources.list.d").mkdir(parents=True, exist_ok=True)

    # Purge the local install so repository installation starts fresh.
    run(["dpkg", "--purge", "servctl"])
    require(installed_version() == "", "servctl still installed after purge")

    repo, good_key, wrong_key = build_signed_repo(package, work)
    result = run(
        ["sh", str(installer), "--install-repo", repo.as_uri(), good_key.as_uri()],
        check=False,
    )
    require(result.returncode == 0, f"repository install failed: {result.stdout}\n{result.stderr}")
    require(installed_version() == expected_version, "servctl not installed from repository")
    record(steps, "repository_install_succeeded")

    keyring = Path("/usr/share/keyrings/servctl-archive-keyring.gpg")
    source_list = Path("/etc/apt/sources.list.d/servctl.list")
    before = (keyring.read_bytes(), keyring.stat().st_mtime_ns,
              source_list.read_bytes(), source_list.stat().st_mtime_ns)
    result = run(
        ["sh", str(installer), "--install-repo", repo.as_uri(), good_key.as_uri()],
        check=False,
    )
    require(result.returncode == 0, f"repository repeat failed: {result.stderr}")
    require("already installed" in result.stdout, f"repository repeat not idempotent: {result.stdout}")
    after = (keyring.read_bytes(), keyring.stat().st_mtime_ns,
             source_list.read_bytes(), source_list.stat().st_mtime_ns)
    require(before == after, "keyring or source list changed on idempotent repeat")
    record(steps, "repository_install_idempotent")

    # A wrong signing key must fail closed during apt-get update. Clear the
    # cached lists first so apt re-verifies instead of reusing valid entries.
    run(["dpkg", "--purge", "servctl"])
    shutil.rmtree("/var/lib/apt/lists", ignore_errors=True)
    Path("/var/lib/apt/lists/partial").mkdir(parents=True, exist_ok=True)
    result = run(
        ["sh", str(installer), "--install-repo", repo.as_uri(), wrong_key.as_uri()],
        check=False,
    )
    require(result.returncode != 0, "wrong repository key was accepted")
    require(installed_version() == "", "servctl installed with wrong repository key")
    record(steps, "wrong_repository_key_rejected", {"returncode": result.returncode})

    results = {
        "schema_version": 1,
        "run_id": str(uuid.uuid4()),
        "case": "thin_installer_container",
        "container_only": True,
        "vm_evidence": False,
        "status": "passed",
        "steps": steps,
        "limitations": "Container-only installer development results; not ADR-0009 VM evidence or release acceptance.",
    }
    args.output.mkdir(parents=True, exist_ok=True)
    destination = args.output / f"results-{results['run_id']}.json"
    destination.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(destination)
    return 0


if __name__ == "__main__":
    sys.exit(main())
