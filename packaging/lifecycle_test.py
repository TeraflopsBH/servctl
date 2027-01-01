#!/usr/bin/env python3
"""Run the M1-11 package lifecycle matrix in a disposable Debian environment.

Container and VM execution are separate, explicitly opted-in modes. VM mode
verifies the guest identity before mutation and produces VM evidence; it does
not by itself establish release acceptance.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
MAX_OUTPUT_CHARS = 4000
MAX_ERROR_CHARS = 1024


class LifecycleError(RuntimeError):
    """Raised when the lifecycle matrix cannot be run safely or truthfully."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise LifecycleError(message)


def output_text(result: subprocess.CompletedProcess) -> str:
    output = (result.stdout or "") + (result.stderr or "")
    return output[-MAX_OUTPUT_CHARS:]


def run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 90,
) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise LifecycleError(f"command timed out: {' '.join(command)}") from error
    if check and result.returncode != 0:
        raise LifecycleError(
            f"command failed ({result.returncode}): {' '.join(command)}\n{output_text(result)}"
        )
    return result


def record(steps: list[dict], name: str, details: dict | None = None) -> None:
    steps.append({"name": name, "status": "passed", "details": details or {}})


def package_field(package: Path, field: str) -> str:
    return run(["dpkg-deb", "-f", str(package), field]).stdout.strip()


def installed_version() -> str:
    return run(["dpkg-query", "-W", "-f=${Version}", "servctl"]).stdout.strip()


def install(package: Path, *options: str) -> None:
    environment = os.environ.copy()
    environment["DEBIAN_FRONTEND"] = "noninteractive"
    run(["dpkg", *options, "-i", str(package)], env=environment)


def make_variant(original: Path, version: str, work: Path) -> Path:
    architecture = package_field(original, "Architecture")
    data = work / f"data-{version}"
    control = work / f"control-{version}"
    staging = work / f"staging-{version}"
    run(["dpkg-deb", "-x", str(original), str(data)])
    run(["dpkg-deb", "-e", str(original), str(control)])
    shutil.copytree(data, staging)
    shutil.copytree(control, staging / "DEBIAN")
    control_file = staging / "DEBIAN" / "control"
    contents = control_file.read_text(encoding="utf-8")
    updated, count = re.subn(r"(?m)^Version: .*$", f"Version: {version}", contents)
    require(count == 1, f"unable to set synthetic package version {version}")
    control_file.write_text(updated, encoding="utf-8")
    destination = work / f"servctl_{version}_{architecture}.deb"
    run(["dpkg-deb", "--build", str(staging), str(destination)])
    return destination


def require_debian() -> None:
    os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    require(re.search(r"(?m)^ID=debian$", os_release) is not None, "lifecycle tests require Debian")


def require_docker_debian() -> None:
    require(Path("/.dockerenv").exists(), "refusing to run outside a Docker container")
    require(
        os.environ.get("SERVCTL_ALLOW_CONTAINER_LIFECYCLE") == "1",
        "container lifecycle testing requires SERVCTL_ALLOW_CONTAINER_LIFECYCLE=1",
    )
    require_debian()


def require_vm_debian(name: str, vm_uuid: str, virtualization: str) -> dict[str, str]:
    require(
        os.environ.get("SERVCTL_ALLOW_VM_LIFECYCLE") == "1",
        "VM lifecycle testing requires SERVCTL_ALLOW_VM_LIFECYCLE=1",
    )
    require(not Path("/.dockerenv").exists(), "VM lifecycle testing must not run in a container")
    require_debian()
    require(all((name, vm_uuid, virtualization)), "VM identity and virtualization are required")

    actual_name = run(["hostname"]).stdout.strip()
    require(actual_name == name, f"VM hostname mismatch: expected {name}, observed {actual_name}")
    uuid_path = Path("/sys/class/dmi/id/product_uuid")
    require(uuid_path.is_file(), "VM UUID is not exposed through DMI")
    actual_uuid = uuid_path.read_text(encoding="utf-8").strip().lower()
    require(actual_uuid == vm_uuid.lower(), f"VM UUID mismatch: expected {vm_uuid}, observed {actual_uuid}")
    actual_virtualization = run(["systemd-detect-virt"]).stdout.strip()
    require(
        actual_virtualization == virtualization,
        f"virtualization mismatch: expected {virtualization}, observed {actual_virtualization}",
    )
    return {
        "vm_name": actual_name,
        "vm_uuid": actual_uuid,
        "virtualization": actual_virtualization,
    }


def lifecycle_matrix(original: Path, variant: Path, steps: list[dict]) -> None:
    original_version = package_field(original, "Version")
    variant_version = package_field(variant, "Version")
    binary_version = original_version.split(":", 1)[-1].split("-", 1)[0]
    binary = Path("/usr/bin/servctl")
    config = Path("/etc/servctl/servctl.toml")
    sentinel_id = uuid.uuid4().hex
    sentinel = Path(f"/etc/servctl-lifecycle-native-sentinel-{sentinel_id}")
    sentinel.write_text("native state must remain unchanged\n", encoding="utf-8")
    native_paths = [Path("/etc/hostname"), Path("/etc/hosts"), Path("/etc/passwd"), sentinel]
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in native_paths}
    hostname_before = run(["hostname"]).stdout.strip()

    # Package removal and purge must not erase the durable operation contract.
    # Use unique records so a repeated test never overwrites existing history.
    operation_dir = Path(f"/var/lib/servctl/operations/lifecycle-purge-{sentinel_id}")
    recovery_dir = operation_dir / "recovery" / "material"
    recovery_dir.mkdir(parents=True, exist_ok=True)
    operation_intent = operation_dir / "intent.json"
    recovery_material = recovery_dir / "0000.bin"
    operation_intent.write_text(
        '{"schema_version":1,"lifecycle_sentinel":true}\n', encoding="utf-8"
    )
    recovery_material.write_bytes(b"preserve unresolved recovery material\x00")
    quarantine = Path(f"/var/lib/servctl/state/quarantine/lifecycle-purge-{sentinel_id}.json")
    quarantine.parent.mkdir(parents=True, exist_ok=True)
    quarantine.write_text('{"lifecycle_sentinel":true}\n', encoding="utf-8")
    audit = Path("/var/log/servctl/audit.log")
    audit.parent.mkdir(parents=True, exist_ok=True)
    audit_sentinel = f'{{"schema_version":1,"event":"lifecycle_purge_{sentinel_id}"}}\n'.encode()
    with audit.open("ab") as stream:
        stream.write(audit_sentinel)
    preserved = {
        str(path): path.read_bytes()
        for path in (operation_intent, recovery_material, quarantine, audit)
    }

    def require_preserved() -> None:
        for name, expected in preserved.items():
            path = Path(name)
            require(path.is_file() and path.read_bytes() == expected, f"package lifecycle changed {name}")

    install(original)
    require(installed_version() == original_version, f"fresh install did not select {original_version}")
    require(binary.is_file() and config.is_file(), "fresh install omitted binary or conffile")
    for template in (
        Path("/usr/lib/systemd/system/servctl-network-recovery@.service"),
        Path("/usr/lib/systemd/system/servctl-network-recovery@.timer"),
    ):
        require(template.is_file(), f"fresh install omitted recovery template: {template}")
    require(run([str(binary), "--version"]).stdout.strip() == f"servctl {binary_version}", "packaged binary version mismatch")
    record(steps, "fresh_install", {"version": original_version})

    config.write_text(config.read_text(encoding="utf-8") + "\n# lifecycle-modified\n", encoding="utf-8")
    modified = config.read_bytes()
    install(variant, "--force-confold")
    require(installed_version() == variant_version, f"upgrade did not select {variant_version}")
    require(config.read_bytes() == modified, "upgrade overwrote the modified conffile")
    record(steps, "upgrade_preserves_modified_conffile", {"version": variant_version})

    refused = run(["dpkg", "--refuse-downgrade", "-i", str(original)], check=False)
    refusal_output = output_text(refused)
    skipped = refused.returncode != 0 or "will not downgrade" in refusal_output.lower()
    require(skipped, "downgrade was not refused")
    require(installed_version() == variant_version, f"refused downgrade changed the installed version from {variant_version}")
    record(
        steps,
        "downgrade_refusal",
        {
            "returncode": refused.returncode,
            "skipped": skipped,
            "diagnostic": refusal_output[-MAX_ERROR_CHARS:],
        },
    )

    install(original, "--force-downgrade", "--force-confold")
    require(installed_version() == original_version, f"explicit downgrade did not select {original_version}")
    require(config.read_bytes() == modified, "downgrade overwrote the modified conffile")
    record(steps, "explicit_downgrade_preserves_conffile", {"version": original_version})

    install(variant, "--force-confold")
    install(variant, "--force-confold")
    require(installed_version() == variant_version, f"reinstall did not retain {variant_version}")
    require(config.read_bytes() == modified, "reinstall overwrote the modified conffile")
    record(steps, "reinstall_preserves_modified_conffile", {"version": variant_version})

    run(["dpkg", "-r", "servctl"])
    require(not binary.exists(), "removal left the servctl binary")
    require(config.is_file() and config.read_bytes() == modified, "removal did not preserve the conffile")
    require_preserved()
    record(
        steps,
        "removal_preserves_conffile",
        {"operation_state_and_audit_preserved": True},
    )

    install(original, "--force-confold")
    require(installed_version() == original_version, f"reinstall after removal did not select {original_version}")
    require(config.read_bytes() == modified, "reinstall after removal lost the conffile")
    record(steps, "reinstall_after_removal")

    run(["dpkg", "-P", "servctl"])
    require(not binary.exists() and not config.exists(), "purge left package payload or conffile")
    require_preserved()
    record(
        steps,
        "purge_removes_package_and_conffile",
        {"operation_state_recovery_material_and_audit_preserved": True},
    )

    install(original)
    require(installed_version() == original_version, f"clean install after purge did not select {original_version}")
    require(b"lifecycle-modified" not in config.read_bytes(), "purge did not remove the old conffile")
    record(steps, "clean_install_after_purge")
    run(["dpkg", "-P", "servctl"])

    after = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in native_paths}
    require(before == after, "native hostname, sentinel, hosts, or passwd changed during lifecycle tests")
    require(run(["hostname"]).stdout.strip() == hostname_before, "package lifecycle changed the kernel hostname")
    require_preserved()
    for service in (
        Path("/etc/init.d/servctl"),
        Path("/lib/systemd/system/servctl.service"),
        Path("/usr/lib/systemd/system/servctl.service"),
        Path("/usr/lib/systemd/system/servctl-network-recovery@.service"),
        Path("/usr/lib/systemd/system/servctl-network-recovery@.timer"),
    ):
        require(not service.exists(), f"unexpected servctl service file: {service}")
    record(
        steps,
        "native_files_and_service_absence_preserved",
        {"hostname_operation_state_and_audit_preserved": True},
    )


def apt_command(source_list: Path, lists: Path, cache: Path, *args: str) -> list[str]:
    lists.mkdir(parents=True, exist_ok=True)
    (cache / "archives" / "partial").mkdir(parents=True, exist_ok=True)
    (lists / "partial").mkdir(parents=True, exist_ok=True)
    return [
        "apt-get",
        "-o",
        f"Dir::Etc::sourcelist={source_list}",
        "-o",
        "Dir::Etc::sourceparts=-",
        "-o",
        f"Dir::State::lists={lists}",
        "-o",
        f"Dir::Cache={cache}",
        "-o",
        "Acquire::Retries=0",
        *args,
    ]


def signature_matrix(original: Path, variant: Path, work: Path, steps: list[dict]) -> None:
    repo = work / "repository"
    pool = repo / "pool" / "main"
    binary_dir = repo / "dists" / "stable" / "main" / "binary-amd64"
    pool.mkdir(parents=True)
    binary_dir.mkdir(parents=True)
    shutil.copy2(original, pool / original.name)
    shutil.copy2(variant, pool / variant.name)
    packages = run(["dpkg-scanpackages", "--arch", "amd64", "pool/main"], cwd=repo).stdout
    (binary_dir / "Packages").write_text(packages, encoding="utf-8")
    with gzip.open(binary_dir / "Packages.gz", "wb") as stream:
        stream.write(packages.encode("utf-8"))
    release = run(["apt-ftparchive", "release", "dists/stable"], cwd=repo).stdout
    release_path = repo / "dists" / "stable" / "Release"
    release_path.write_text(release, encoding="utf-8")

    gnupg_home = work / "gnupg"
    gnupg_home.mkdir(mode=0o700)
    environment = os.environ.copy()
    environment["GNUPGHOME"] = str(gnupg_home)
    run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "servctl Lifecycle Test <servctl-test@localhost>",
            "rsa2048",
            "sign",
            "never",
        ],
        env=environment,
        timeout=120,
    )
    ascii_key = work / "test-key.asc"
    ascii_key.write_text(
        run(["gpg", "--batch", "--yes", "--export", "--armor"], env=environment).stdout,
        encoding="utf-8",
    )
    keyring = work / "test-key.gpg"
    run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(keyring), str(ascii_key)], env=environment)
    run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--armor",
            "--detach-sign",
            "--output",
            str(repo / "dists" / "stable" / "Release.gpg"),
            str(release_path),
        ],
        env=environment,
    )
    in_release = repo / "dists" / "stable" / "InRelease"
    run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--clearsign",
            "--output",
            str(in_release),
            str(release_path),
        ],
        env=environment,
    )
    source_list = work / "sources.list"
    source_list.write_text(
        f"deb [signed-by={keyring}] {repo.as_uri()} stable main\n", encoding="utf-8"
    )
    valid_lists = work / "lists-valid"
    valid_cache = work / "cache-valid"
    run([*apt_command(source_list, valid_lists, valid_cache), "update"])
    record(steps, "signed_repository_accepted")
    run(
        [
            *apt_command(source_list, valid_lists, valid_cache),
            "install",
            "--download-only",
            "-y",
            "servctl",
        ]
    )
    record(steps, "signed_repository_download_verified")

    release_path.write_text(release_path.read_text(encoding="utf-8") + "\nTampered: true\n", encoding="utf-8")
    in_release.write_text(in_release.read_text(encoding="utf-8") + "\ninvalid signature\n", encoding="utf-8")
    rejected = run(
        [*apt_command(source_list, work / "lists-rejected", work / "cache-rejected"), "update"],
        check=False,
    )
    require(rejected.returncode != 0, "tampered repository signature was accepted")
    record(steps, "tampered_repository_signature_rejected", {"returncode": rejected.returncode})


def write_results(output: Path, results: dict) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    destination = output / f"results-{results['run_id']}.json"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(destination, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(results, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, default=Path("/artifacts"))
    parser.add_argument("--output", type=Path, default=Path("/out"))
    parser.add_argument("--environment", choices=("container", "vm"), default="container")
    parser.add_argument("--run-id", type=uuid.UUID)
    parser.add_argument("--vm-name")
    parser.add_argument("--vm-uuid")
    parser.add_argument("--virtualization")
    args = parser.parse_args(argv)
    run_id = str(args.run_id) if args.run_id is not None else str(uuid.uuid4())
    results = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "status": "running",
        "execution_environment": args.environment,
        "container_only": args.environment == "container",
        "vm_evidence": False,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "steps": [],
    }
    try:
        if args.environment == "container":
            require_docker_debian()
        else:
            require(
                all((args.vm_name, args.vm_uuid, args.virtualization)),
                "VM mode requires --vm-name, --vm-uuid, and --virtualization",
            )
            results["target"] = require_vm_debian(
                args.vm_name, args.vm_uuid, args.virtualization
            )
            results["vm_evidence"] = True
        candidates = [
            path
            for path in args.artifacts.glob("servctl_*.deb")
            if not path.name.startswith("servctl-dbgsym_")
        ]
        require(len(candidates) == 1, f"expected one main servctl package, found {len(candidates)}")
        original = candidates[0]
        original_version = package_field(original, "Version")
        with tempfile.TemporaryDirectory(prefix="servctl-lifecycle-") as temporary:
            work = Path(temporary)
            variant = make_variant(original, f"{original_version}.1", work)
            lifecycle_matrix(original, variant, results["steps"])
            signature_matrix(original, variant, work, results["steps"])
            results["original_sha256"] = hashlib.sha256(original.read_bytes()).hexdigest()
            results["synthetic_variant"] = variant.name
        results["status"] = "passed"
    except Exception as error:
        results["status"] = "failed"
        results["error"] = str(error)[-MAX_ERROR_CHARS:]
        try:
            destination = write_results(args.output, results)
            print(f"lifecycle results: {destination}", file=sys.stderr)
        except Exception as write_error:
            print(f"unable to write lifecycle results: {write_error}", file=sys.stderr)
        print(f"error: {error}", file=sys.stderr)
        return 1
    destination = write_results(args.output, results)
    print(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
