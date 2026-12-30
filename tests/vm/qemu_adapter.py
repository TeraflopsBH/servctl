#!/usr/bin/env python3
"""Trusted QEMU/KVM adapter for the provider-neutral VM runner.

The adapter never selects a target from a manifest. A caller supplies a trusted
configuration containing local image/control paths and the guest test script.
The manifest is used only for identity and safety metadata. Every boot repeats
cloud-init, hostname, UUID, OS, architecture, virtualization, snapshot, and SSH
host-key checks before the test script is executed.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import signal
import socket
import subprocess
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

MAX_SCRIPT_BYTES = 1024 * 1024
MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_BYTES = 1024 * 1024
MAX_ERROR_CHARS = 900


class QemuAdapterError(RuntimeError):
    """Raised when a QEMU target or adapter operation fails closed."""


def _bounded(value: object, limit: int = MAX_ERROR_CHARS) -> str:
    text = str(value).replace("\x00", "")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _run(
    args: list[str], *, timeout: int, input_bytes: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        args,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _regular_file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise QemuAdapterError(f"required regular file is missing or unsafe: {path}")
    return path


def _directory(path: Path, *, must_exist: bool = True) -> Path:
    if path.is_symlink():
        raise QemuAdapterError(f"directory must not be a symlink: {path}")
    if must_exist and not path.is_dir():
        raise QemuAdapterError(f"required directory is missing: {path}")
    return path


def _write_private(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _copy_bounded(source: Path, destination: Path, limit: int = MAX_EVIDENCE_BYTES) -> None:
    if source.is_symlink() or not source.is_file():
        return
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(source, flags)
    with os.fdopen(descriptor, "rb") as stream:
        data = stream.read(limit)
    _write_private(destination, data)


def _fingerprint(path: Path) -> str:
    result = _run(["ssh-keygen", "-lf", str(path)], timeout=10)
    if result.returncode != 0:
        raise QemuAdapterError(f"unable to read SSH key fingerprint: {path}")
    lines = [line for line in result.stdout.decode(errors="replace").splitlines() if line.strip()]
    if len(lines) != 1:
        raise QemuAdapterError(f"expected exactly one SSH host key in {path}")
    fields = lines[0].split()
    if len(fields) < 2 or not fields[1].startswith("SHA256:"):
        raise QemuAdapterError(f"invalid SSH host key fingerprint in {path}")
    return fields[1]


class QemuAdapter:
    """A fixed, fail-closed QEMU adapter; configuration is caller-trusted."""

    def __init__(self, config: dict[str, Any]):
        self.config = dict(config)
        self._qemu: subprocess.Popen[bytes] | None = None
        self._old_handlers: dict[signal.Signals, Any] = {}
        self._shutdown_requested = False

    def _path(self, name: str, *, directory: bool = False) -> Path:
        value = self.config.get(name)
        if not isinstance(value, str) or not value:
            raise QemuAdapterError(f"configuration field {name} must be a non-empty path")
        path = Path(value)
        if not path.is_absolute():
            raise QemuAdapterError(f"configuration field {name} must be absolute")
        if directory:
            return _directory(path)
        return _regular_file(path)

    def _validate(self, manifest: dict) -> dict[str, Any]:
        if manifest.get("hypervisor") != "qemu-kvm":
            raise QemuAdapterError("QEMU adapter requires hypervisor qemu-kvm")
        if manifest.get("execution_environment", "vm") != "vm":
            raise QemuAdapterError("QEMU adapter requires VM execution evidence")
        for field in ("vm_name", "vm_uuid", "snapshot_id", "source_revision"):
            if self.config.get(field) != manifest.get(field):
                raise QemuAdapterError(f"configuration/manifest mismatch for {field}")
        port = self.config.get("ssh_port")
        if type(port) is not int or not 1024 <= port <= 65535:
            raise QemuAdapterError("ssh_port must be an unprivileged TCP port")
        expected_fingerprint = self.config.get("ssh_host_key_sha256")
        if not isinstance(expected_fingerprint, str) or not expected_fingerprint.startswith(
            "SHA256:"
        ):
            raise QemuAdapterError("ssh_host_key_sha256 must be an OpenSSH SHA256 fingerprint")
        shutdown = self.config.get("shutdown", "acpi")
        if shutdown not in {"acpi", "quit"}:
            raise QemuAdapterError("shutdown must be acpi or quit")
        reboot = self.config.get("reboot")
        if reboot is not None:
            if not isinstance(reboot, dict) or not set(reboot).issubset(
                {"marker", "post_script", "stable_seconds"}
            ):
                raise QemuAdapterError(
                    "reboot must contain only marker, post_script, and stable_seconds"
                )
            marker = reboot.get("marker")
            if not isinstance(marker, str) or "\\" in marker or "\x00" in marker:
                raise QemuAdapterError("reboot marker must be a canonical /tmp path")
            marker_path = PurePosixPath(marker)
            try:
                marker_relative = marker_path.relative_to("/tmp")
            except ValueError as error:
                raise QemuAdapterError("reboot marker must be below /tmp") from error
            if (
                not marker_path.is_absolute()
                or str(marker_path) != marker
                or ".." in marker_path.parts
                or str(marker_relative) in {"", "."}
            ):
                raise QemuAdapterError("reboot marker must be a canonical /tmp path")
            post_script_value = reboot.get("post_script")
            if not isinstance(post_script_value, str) or not post_script_value:
                raise QemuAdapterError("reboot post_script must be an absolute path")
            post_script = Path(post_script_value)
            if not post_script.is_absolute():
                raise QemuAdapterError("reboot post_script must be an absolute path")
            _regular_file(post_script)
            if post_script.stat().st_size > MAX_SCRIPT_BYTES:
                raise QemuAdapterError("reboot post-script exceeds the safe size limit")
            stable_seconds = reboot.get("stable_seconds", 2)
            if type(stable_seconds) is not int or not 1 <= stable_seconds <= 30:
                raise QemuAdapterError("reboot stable_seconds must be an integer from 1 to 30")
            reboot = {
                "marker": marker,
                "post_script": post_script,
                "stable_seconds": stable_seconds,
            }
        golden = self._path("golden_image")
        seed = self._path("seed_iso")
        private_key = self._path("ssh_private_key")
        known_hosts = self._path("known_hosts")
        script = self._path("test_script")
        work_dir = self._path("work_dir", directory=True)
        # Optional dedicated disposable virtio test disks (M4-S4): blank
        # qcow2 files created per run and attached as virtio drives so the
        # guest sees real vd* block devices, never the VM root disk.
        extra_disks = self.config.get("extra_virtio_disks", [])
        if not isinstance(extra_disks, list) or len(extra_disks) > 4:
            raise QemuAdapterError(
                "extra_virtio_disks must be a list of at most 4 disk sizes"
            )
        for size in extra_disks:
            if type(size) is not int or not 16 <= size <= 4096:
                raise QemuAdapterError(
                    "extra_virtio_disks entries must be integers from 16 to 4096 MiB"
                )
        if private_key.stat().st_mode & 0o077:
            raise QemuAdapterError("SSH private key must not be group/other accessible")
        if script.stat().st_size > MAX_SCRIPT_BYTES:
            raise QemuAdapterError("test script exceeds the safe size limit")
        uploads = []
        raw_uploads = self.config.get("guest_files", [])
        if not isinstance(raw_uploads, list):
            raise QemuAdapterError("guest_files must be a list")
        for index, item in enumerate(raw_uploads):
            if not isinstance(item, dict):
                raise QemuAdapterError(f"guest_files[{index}] must be an object")
            source_value = item.get("source")
            destination_value = item.get("destination")
            if not isinstance(source_value, str) or not isinstance(destination_value, str):
                raise QemuAdapterError(f"guest_files[{index}] requires source and destination")
            source = Path(source_value)
            if not source.is_absolute():
                raise QemuAdapterError("guest file sources must be absolute")
            _regular_file(source)
            if source.stat().st_size > MAX_UPLOAD_BYTES:
                raise QemuAdapterError("guest file exceeds the safe upload size limit")
            destination = PurePosixPath(destination_value)
            if (
                not destination.is_absolute()
                or str(destination) != destination_value
                or ".." in destination.parts
            ):
                raise QemuAdapterError("guest file destinations must be canonical absolute paths")
            try:
                relative = destination.relative_to("/tmp")
            except ValueError as error:
                raise QemuAdapterError("guest files may only be uploaded below /tmp") from error
            if str(relative) in {"", "."}:
                raise QemuAdapterError("guest file destination must name a file below /tmp")
            uploads.append((source, str(destination)))
        if _fingerprint(known_hosts) != expected_fingerprint:
            raise QemuAdapterError("configured SSH host key does not match known_hosts")
        qemu_img = self._executable("qemu-img")
        snapshot = _run(
            [qemu_img, "snapshot", "-l", str(golden)], timeout=30
        )
        if snapshot.returncode != 0:
            raise QemuAdapterError("unable to inspect golden QCOW2 snapshots")
        snapshot_text = snapshot.stdout.decode(errors="replace")
        if not re.search(rf"(?m)^\s*\d+\s+{re.escape(manifest['snapshot_id'])}\s+", snapshot_text):
            raise QemuAdapterError("golden image does not contain the required clean snapshot")
        return {
            "golden": golden,
            "seed": seed,
            "private_key": private_key,
            "known_hosts": known_hosts,
            "script": script,
            "uploads": uploads,
            "work_dir": work_dir,
            "port": port,
            "shutdown": shutdown,
            "reboot": reboot,
            "expected_fingerprint": expected_fingerprint,
            "qemu_img": qemu_img,
            "qemu": self._executable(self.config.get("qemu_binary", "qemu-system-x86_64")),
            "extra_disks": extra_disks,
            "ssh": self._executable("ssh"),
            "scp": self._executable("scp"),
            "ssh_keyscan": self._executable("ssh-keyscan"),
            "timeout": self._executable("timeout"),
        }

    @staticmethod
    def _executable(name: str) -> str:
        import shutil

        value = shutil.which(name)
        if not value:
            raise QemuAdapterError(f"required executable is unavailable: {name}")
        return value

    def verify_target(self, manifest: dict) -> dict:
        """Verify provisioned assets; run_test repeats identity in the guest."""
        self._validate(manifest)
        return {
            "vm_name": manifest["vm_name"],
            "vm_uuid": manifest["vm_uuid"],
            "snapshot_id": manifest["snapshot_id"],
            "source_revision": manifest["source_revision"],
            "debian_release": manifest["debian_release"],
            "architecture": manifest["architecture"],
            "dirty": False,
            "disposable": True,
            "physical_disks": False,
            "isolated_network": True,
            "independent_control_channel": True,
            "target_verified": True,
        }

    @staticmethod
    def _receive_until(connection: socket.socket, marker: bytes, timeout: float = 5) -> bytes:
        data = bytearray()
        deadline = time.monotonic() + timeout
        while marker not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("timed out waiting for QEMU monitor prompt")
            connection.settimeout(remaining)
            chunk = connection.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)

    def _monitor(self, monitor: str, command: str) -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            connection.connect(monitor)
            self._receive_until(connection, b"(qemu) ")
            connection.sendall((command + "\n").encode("ascii"))
            self._receive_until(connection, b"(qemu) ")
        self._shutdown_requested = True

    def _kill_qemu_group(self) -> None:
        process = self._qemu
        if process is None:
            return
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                return
            try:
                process.wait(timeout=2)
                return
            except subprocess.TimeoutExpired:
                continue

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        self._kill_qemu_group()
        raise QemuAdapterError(f"adapter received signal {signum}; native outcome is unknown")

    def _install_handlers(self) -> None:
        for sig in (signal.SIGTERM, signal.SIGINT):
            self._old_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, self._handle_signal)

    def _restore_handlers(self) -> None:
        for sig, handler in self._old_handlers.items():
            signal.signal(sig, handler)
        self._old_handlers.clear()

    def _launch(self, manifest: dict, paths: dict[str, Any], run_dir: Path, timeout: int):
        overlay = run_dir / "disk.qcow2"
        created = _run(
            [
                paths["qemu_img"],
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(paths["golden"]),
                str(overlay),
            ],
            timeout=30,
        )
        if created.returncode != 0:
            raise QemuAdapterError("unable to create disposable QCOW2 overlay")
        # Dedicated disposable virtio test disks (M4-S4 test-disk policy):
        # blank per-run qcow2 files attached as virtio drives; the guest
        # sees them as /dev/vd* and the VM root disk is never a test disk.
        extra_drive_args = []
        for index, size_mib in enumerate(paths.get("extra_disks", [])):
            disk_path = run_dir / f"test-disk-{index}.qcow2"
            created_disk = _run(
                [
                    paths["qemu_img"],
                    "create",
                    "-f",
                    "qcow2",
                    str(disk_path),
                    f"{size_mib}M",
                ],
                timeout=60,
            )
            if created_disk.returncode != 0:
                raise QemuAdapterError("unable to create disposable virtio test disk")
            extra_drive_args.extend(
                ["-drive", f"file={disk_path},format=qcow2,if=virtio"]
            )
        monitor = f"/tmp/servctl-vm-{manifest['run_id'][:8]}.sock"
        try:
            os.unlink(monitor)
        except FileNotFoundError:
            pass
        log_path = run_dir / "qemu.log"
        log = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(log, "wb") as stream:
            process = subprocess.Popen(
                [
                    paths["timeout"],
                    str(timeout),
                    paths["qemu"],
                    "-name",
                    f"servctl-{manifest['run_id'][:8]}",
                    "-machine",
                    "pc,accel=kvm",
                    "-cpu",
                    "host",
                    "-m",
                    "2048",
                    "-smp",
                    "2",
                    "-uuid",
                    manifest["vm_uuid"],
                    "-smbios",
                    f"type=1,uuid={manifest['vm_uuid']}",
                    "-drive",
                    f"file={overlay},format=qcow2,if=ide,index=0",
                    "-drive",
                    f"file={paths['seed']},format=raw,if=ide,index=1,media=cdrom,readonly=on",
                    *extra_drive_args,
                    "-netdev",
                    f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{paths['port']}-:22",
                    "-device",
                    "virtio-net-pci,netdev=net0",
                    "-display",
                    "none",
                    "-serial",
                    f"file:{run_dir / 'serial.log'}",
                    "-monitor",
                    f"unix:{monitor},server=on,wait=off",
                    "-pidfile",
                    str(run_dir / "qemu.pid"),
                ],
                stdout=stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        self._qemu = process
        return process, monitor

    def _wait_for_host_key(
        self, manifest: dict, paths: dict[str, Any], run_dir: Path, deadline: float
    ) -> None:
        del manifest  # The host key is independent of the QEMU monitor channel.
        scan_path = run_dir / "known_hosts.scan"
        while time.monotonic() < deadline:
            if self._qemu is not None and self._qemu.poll() is not None:
                raise QemuAdapterError("QEMU exited before SSH became available")
            try:
                result = _run(
                    [
                        paths["ssh_keyscan"],
                        "-t",
                        "ed25519",
                        "-p",
                        str(paths["port"]),
                        "127.0.0.1",
                    ],
                    timeout=5,
                )
            except subprocess.TimeoutExpired:
                result = None
            if result is not None and result.returncode == 0 and result.stdout.strip():
                _write_private(scan_path, result.stdout)
                actual = _fingerprint(scan_path)
                if actual != paths["expected_fingerprint"]:
                    raise QemuAdapterError("scanned SSH host key does not match the trusted fingerprint")
                return
            time.sleep(1)
        raise QemuAdapterError("timed out waiting for a verified SSH host key")

    def _ssh_script(
        self,
        manifest: dict,
        paths: dict[str, Any],
        script: bytes,
        timeout: int,
        stdout_path: Path,
        stderr_path: Path,
    ) -> int:
        del manifest  # All connection values come from the trusted configuration.
        command = [
            paths["ssh"],
            "-p",
            str(paths["port"]),
            "-i",
            str(paths["private_key"]),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={paths['known_hosts']}",
            "root@127.0.0.1",
            f"timeout --signal=TERM --kill-after=5s {max(1, int(timeout))} bash -s",
        ]
        out_descriptor = os.open(
            stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        try:
            err_descriptor = os.open(
                stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
        except Exception:
            os.close(out_descriptor)
            raise
        with os.fdopen(out_descriptor, "wb") as out, os.fdopen(err_descriptor, "wb") as err:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=out,
                stderr=err,
            )
            try:
                process.communicate(script, timeout=timeout + 5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                return 124
            return process.returncode

    def _ssh_command(
        self, paths: dict[str, Any], command: str, timeout: int
    ) -> subprocess.CompletedProcess[bytes]:
        """Run a fixed host-controlled command over the independent SSH channel."""
        args = [
            paths["ssh"],
            "-p",
            str(paths["port"]),
            "-i",
            str(paths["private_key"]),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={paths['known_hosts']}",
            "root@127.0.0.1",
            f"timeout --signal=TERM --kill-after=5s {max(1, int(timeout))} {command}",
        ]
        return _run(args, timeout=max(1, int(timeout)))

    def _read_boot_state(
        self, paths: dict[str, Any], timeout: int
    ) -> dict[str, Any] | None:
        try:
            result = self._ssh_command(
                paths,
                "cat /proc/sys/kernel/random/boot_id; awk '{print $1}' /proc/uptime",
                timeout,
            )
        except subprocess.TimeoutExpired:
            return None
        if result.returncode != 0:
            return None
        lines = result.stdout.decode(errors="replace").splitlines()
        if len(lines) != 2:
            raise QemuAdapterError("guest returned an invalid boot-state response")
        try:
            boot_id = str(uuid.UUID(lines[0]))
            uptime = float(lines[1])
        except ValueError as error:
            raise QemuAdapterError("guest returned an invalid boot ID or uptime") from error
        if boot_id != lines[0].lower() or uptime < 0:
            raise QemuAdapterError("guest returned a non-canonical boot state")
        return {"boot_id": boot_id, "uptime_seconds": uptime}

    def _wait_for_marker(
        self, paths: dict[str, Any], marker: str, deadline: float
    ) -> None:
        command = f"test -f {shlex.quote(marker)}"
        while time.monotonic() < deadline:
            if self._qemu is not None and self._qemu.poll() is not None:
                raise QemuAdapterError("QEMU exited before the reboot marker appeared")
            remaining = max(1, int(deadline - time.monotonic()))
            try:
                result = self._ssh_command(paths, command, min(5, remaining))
            except subprocess.TimeoutExpired:
                result = None
            if result is not None and result.returncode == 0:
                return
            time.sleep(1)
        raise QemuAdapterError("timed out waiting for the guest reboot marker")

    def _wait_for_new_boot(
        self,
        paths: dict[str, Any],
        before: dict[str, Any],
        deadline: float,
        stable_seconds: int,
    ) -> dict[str, Any]:
        candidate = None
        candidate_since = 0.0
        while time.monotonic() < deadline:
            if self._qemu is not None and self._qemu.poll() is not None:
                raise QemuAdapterError("QEMU exited during the requested reboot")
            remaining = max(1, int(deadline - time.monotonic()))
            current = self._read_boot_state(paths, min(5, remaining))
            if current is not None and current["boot_id"] != before["boot_id"]:
                if (
                    candidate is None
                    or candidate["boot_id"] != current["boot_id"]
                    or current["uptime_seconds"] < candidate["uptime_seconds"]
                ):
                    candidate = current
                    candidate_since = time.monotonic()
                elif time.monotonic() - candidate_since >= stable_seconds:
                    return current
            else:
                candidate = None
            time.sleep(1)
        raise QemuAdapterError("timed out waiting for a stable new guest boot ID")

    def _reboot(
        self, paths: dict[str, Any], deadline: float
    ) -> dict[str, Any]:
        reboot = paths["reboot"]
        self._wait_for_marker(paths, reboot["marker"], deadline)
        remaining = max(1, int(deadline - time.monotonic()))
        before = self._read_boot_state(paths, min(5, remaining))
        if before is None:
            raise QemuAdapterError("unable to read the pre-reboot guest boot state")
        try:
            reboot_result = self._ssh_command(
                paths, "reboot", min(10, max(1, int(deadline - time.monotonic())))
            )
            reboot_returncode: int | None = reboot_result.returncode
        except subprocess.TimeoutExpired:
            reboot_returncode = None
        after = self._wait_for_new_boot(
            paths, before, deadline, reboot["stable_seconds"]
        )
        self._upload_files(paths, deadline)
        return {
            "marker_observed": True,
            "before": before,
            "after": after,
            "reboot_command_returncode": reboot_returncode,
            "guest_files_reuploaded": [
                destination for _, destination in paths["uploads"]
            ],
        }

    def _upload_files(self, paths: dict[str, Any], deadline: float) -> None:
        for source, destination in paths["uploads"]:
            remaining = max(1, int(deadline - time.monotonic()))
            command = [
                paths["scp"],
                "-P",
                str(paths["port"]),
                "-i",
                str(paths["private_key"]),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                f"UserKnownHostsFile={paths['known_hosts']}",
                str(source),
                f"root@127.0.0.1:{destination}",
            ]
            try:
                result = _run(command, timeout=remaining)
            except subprocess.TimeoutExpired as error:
                raise QemuAdapterError(f"timed out uploading {destination}") from error
            if result.returncode != 0:
                raise QemuAdapterError(f"unable to upload trusted file to {destination}")

    def _cleanup(self, monitor: str | None, shutdown: str) -> str | None:
        process = self._qemu
        if process is None:
            return None
        error = None
        if process.poll() is None:
            if monitor is None:
                error = "QEMU monitor is unavailable during cleanup"
            else:
                try:
                    self._monitor(monitor, "quit" if shutdown == "quit" else "system_powerdown")
                except (OSError, socket.timeout) as exc:
                    error = f"unable to request QEMU shutdown: {exc}"
            try:
                process.wait(timeout=120)
            except subprocess.TimeoutExpired:
                self._kill_qemu_group()
                error = "QEMU did not power off cleanly; forced termination was required"
        elif not self._shutdown_requested:
            error = "QEMU exited before the adapter requested shutdown"
        if process.returncode not in (0, None) and error is None:
            error = f"QEMU exited with status {process.returncode}"
        if monitor:
            try:
                os.unlink(monitor)
            except FileNotFoundError:
                pass
        self._qemu = None
        return _bounded(error) if error else None

    def run_test(self, manifest: dict, timeout_seconds: int, evidence_dir: Path) -> dict:
        if type(timeout_seconds) is not int or timeout_seconds <= 0:
            raise QemuAdapterError("external timeout must be a positive integer")
        paths = self._validate(manifest)
        _directory(evidence_dir, must_exist=False)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        run_dir = paths["work_dir"] / manifest["run_id"]
        if run_dir.exists() or run_dir.is_symlink():
            raise QemuAdapterError("refusing to reuse an existing VM run directory")
        run_dir.mkdir(parents=True, mode=0o700)
        deadline = time.monotonic() + timeout_seconds
        monitor = None
        error = None
        observed = "VM adapter did not complete; native outcome is unknown"
        exit_code = 1
        locations: list[str] = []
        try:
            remaining = max(1, int(deadline - time.monotonic()))
            _, monitor = self._launch(manifest, paths, run_dir, remaining)
            self._install_handlers()
            self._wait_for_host_key(manifest, paths, run_dir, deadline)
            preflight_script = b"""cloud-init status --wait >/dev/null || exit 20
printf 'SERVCTL_HOSTNAME=%s\\n' \"$(hostname)\"
printf 'SERVCTL_UUID=%s\\n' \"$(cat /sys/class/dmi/id/product_uuid)\"
printf 'SERVCTL_OS_ID=%s\\n' \"$(. /etc/os-release; echo \"$ID\")\"
printf 'SERVCTL_OS_VERSION=%s\\n' \"$(. /etc/os-release; echo \"$VERSION_ID\")\"
printf 'SERVCTL_ARCH=%s\\n' \"$(uname -m)\"
printf 'SERVCTL_VIRT=%s\\n' \"$(systemd-detect-virt)\"
printf 'SERVCTL_CLOUD_INIT=%s\\n' \"$(cloud-init status)\"
"""
            remaining = max(1, int(deadline - time.monotonic()))
            preflight_out = run_dir / "preflight.stdout"
            preflight_err = run_dir / "preflight.stderr"
            preflight_rc = self._ssh_script(
                manifest, paths, preflight_script, remaining, preflight_out, preflight_err
            )
            if preflight_rc != 0:
                raise QemuAdapterError(f"guest preflight failed with status {preflight_rc}")
            values = {}
            for line in preflight_out.read_text(errors="replace").splitlines():
                if line.startswith("SERVCTL_") and "=" in line:
                    key, value = line.split("=", 1)
                    values[key] = value
            expected = {
                "SERVCTL_HOSTNAME": manifest["vm_name"],
                "SERVCTL_UUID": manifest["vm_uuid"],
                "SERVCTL_OS_ID": "debian",
                "SERVCTL_OS_VERSION": manifest["debian_release"].split(".")[0],
                "SERVCTL_ARCH": {"amd64": "x86_64", "arm64": "aarch64"}[manifest["architecture"]],
                "SERVCTL_VIRT": "kvm",
                "SERVCTL_CLOUD_INIT": "status: done",
            }
            if values != expected:
                raise QemuAdapterError(f"guest identity mismatch: {values}")
            _write_private(
                evidence_dir / "preflight.json",
                (json.dumps({"identity": values, "ssh_host_key": paths["expected_fingerprint"]}, sort_keys=True) + "\n").encode(),
            )
            locations.append("preflight.json")
            self._upload_files(paths, deadline)
            if paths["uploads"]:
                _write_private(
                    evidence_dir / "guest-files.json",
                    (json.dumps({"destinations": [destination for _, destination in paths["uploads"]]}, sort_keys=True) + "\n").encode(),
                )
                locations.append("guest-files.json")
            remaining = max(1, int(deadline - time.monotonic()))
            guest_out = run_dir / "guest.stdout"
            guest_err = run_dir / "guest.stderr"
            guest_rc = self._ssh_script(
                manifest, paths, paths["script"].read_bytes(), remaining, guest_out, guest_err
            )
            _copy_bounded(guest_out, evidence_dir / "guest.stdout")
            _copy_bounded(guest_err, evidence_dir / "guest.stderr")
            _write_private(evidence_dir / "guest.exit-code", f"{guest_rc}\n".encode())
            locations.extend(["guest.stdout", "guest.stderr", "guest.exit-code"])
            if guest_rc != 0:
                raise QemuAdapterError(f"guest test script failed with status {guest_rc}")
            if paths["reboot"] is not None:
                reboot_record = self._reboot(paths, deadline)
                _write_private(
                    evidence_dir / "reboot.json",
                    (json.dumps(reboot_record, sort_keys=True) + "\n").encode(),
                )
                locations.append("reboot.json")
                remaining = max(1, int(deadline - time.monotonic()))
                post_out = run_dir / "post-guest.stdout"
                post_err = run_dir / "post-guest.stderr"
                post_rc = self._ssh_script(
                    manifest,
                    paths,
                    paths["reboot"]["post_script"].read_bytes(),
                    remaining,
                    post_out,
                    post_err,
                )
                _copy_bounded(post_out, evidence_dir / "post-guest.stdout")
                _copy_bounded(post_err, evidence_dir / "post-guest.stderr")
                _write_private(evidence_dir / "post-guest.exit-code", f"{post_rc}\n".encode())
                locations.extend(
                    ["post-guest.stdout", "post-guest.stderr", "post-guest.exit-code"]
                )
                if post_rc != 0:
                    raise QemuAdapterError(
                        f"post-reboot guest script failed with status {post_rc}"
                    )
                observed = (
                    "guest identity verified; host-controlled reboot, stable new boot, "
                    "and post-reboot script completed with exit 0"
                )
            else:
                observed = "guest identity verified; trusted test script completed with exit 0"
            exit_code = 0
        except Exception as exc:  # The runner records a failed/uncertain result.
            error = _bounded(f"{type(exc).__name__}: {exc}")
            exit_code = 124 if isinstance(exc, subprocess.TimeoutExpired) else 1
        finally:
            try:
                cleanup_error = self._cleanup(monitor, paths["shutdown"])
            except Exception as exc:
                cleanup_error = _bounded(f"cleanup failed: {exc}")
            self._restore_handlers()
            if cleanup_error and error is None:
                error = cleanup_error
                exit_code = 1
            if error and exit_code == 0:
                exit_code = 1
            for source_name, evidence_name in (
                ("qemu.log", "qemu.log"),
                ("serial.log", "qemu-serial.log"),
            ):
                source = run_dir / source_name
                try:
                    if source.exists():
                        _copy_bounded(source, evidence_dir / evidence_name)
                        locations.append(evidence_name)
                except Exception as exc:
                    if error is None:
                        error = _bounded(f"unable to retain {evidence_name}: {exc}")
                        exit_code = 1
            if error:
                try:
                    _write_private(evidence_dir / "adapter-error.txt", (error + "\n").encode())
                    locations.append("adapter-error.txt")
                except Exception:
                    # The runner still records the adapter error if evidence cannot be written.
                    pass
        if error:
            return {
                "observed_result": _bounded(observed),
                "error": error,
                "exit_code": exit_code,
                "evidence_locations": list(dict.fromkeys(locations)),
            }
        return {
            "observed_result": _bounded(observed),
            "error": None,
            "exit_code": 0,
            "evidence_locations": list(dict.fromkeys(locations)),
        }
