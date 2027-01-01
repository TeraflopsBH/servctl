#!/usr/bin/env python3
"""Build an unsigned local development Debian package without installing it.

The source is copied into an isolated directory below target/ before dpkg runs.
No host package installation, maintainer script, service, or native mutation is
performed by this driver.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGING_DIR = ROOT / "packaging" / "debian"
DEFAULT_WORK_DIR = ROOT / "target" / "packaging" / "work"
DEFAULT_OUTPUT_DIR = ROOT / "target" / "packaging" / "artifacts"
UPSTREAM_FILES = (
    ".gitignore",
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "Makefile",
    "README.md",
    "rust-toolchain.toml",
)
UPSTREAM_DIRS = (".github", "crates", "docs", "packaging", "tests")
IGNORE_PATTERNS = shutil.ignore_patterns("target", "__pycache__", "*.pyc")


class PackageBuildError(RuntimeError):
    """Raised when a safe local package build cannot be started or completed."""


def _executable(path: str) -> Path | None:
    resolved = shutil.which(path)
    if resolved is None:
        candidate = Path(path).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            # Preserve the executable name. In particular, rustup's cargo is
            # a symlink to rustup and must be invoked as `cargo`, not as
            # `rustup build` after resolving the symlink.
            return Path(os.path.abspath(candidate))
        return None
    return Path(os.path.abspath(resolved))


def find_cargo() -> Path:
    configured = os.environ.get("CARGO")
    if configured:
        cargo = _executable(configured)
        if cargo is None:
            raise PackageBuildError(f"configured CARGO is not executable: {configured}")
        return cargo
    for candidate in (str(Path.home() / ".cargo" / "bin" / "cargo"), "cargo"):
        cargo = _executable(candidate)
        if cargo is not None:
            return cargo
    raise PackageBuildError("cargo was not found; set CARGO to an executable Rust toolchain")


def preflight() -> None:
    missing = [tool for tool in ("dpkg-buildpackage", "dpkg-deb", "dh") if _executable(tool) is None]
    if missing:
        raise PackageBuildError(
            "missing Debian build tools: " + ", ".join(missing)
            + "; install debhelper and dpkg-dev in the build environment (do not auto-install)"
        )
    find_cargo()


def workspace_version() -> str:
    with (ROOT / "Cargo.toml").open("rb") as stream:
        workspace = tomllib.load(stream)
    version = workspace["workspace"]["package"]["version"]
    if not isinstance(version, str) or not version:
        raise PackageBuildError("workspace package version is missing")
    return version


def stage_source(destination: Path) -> None:
    """Copy only upstream inputs and debhelper metadata into destination."""
    destination.mkdir(parents=True)
    for name in UPSTREAM_FILES:
        source = ROOT / name
        if not source.is_file():
            raise PackageBuildError(f"required upstream file is missing: {source}")
        shutil.copy2(source, destination / name)
    for name in UPSTREAM_DIRS:
        source = ROOT / name
        if not source.is_dir():
            raise PackageBuildError(f"required upstream directory is missing: {source}")
        shutil.copytree(source, destination / name, ignore=IGNORE_PATTERNS)
    shutil.copytree(PACKAGING_DIR, destination / "debian")


def _is_artifact(path: Path) -> bool:
    return path.is_file() and (
        path.suffix in {".deb", ".dsc", ".changes", ".buildinfo"}
        or ".tar." in path.name
    )


def _copy_artifact(source: Path, destination: Path) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(destination, flags, 0o600)
    except FileExistsError as error:
        raise PackageBuildError(f"refusing to overwrite package artifact: {destination}") from error
    try:
        with os.fdopen(descriptor, "wb") as output_stream:
            with source.open("rb") as input_stream:
                shutil.copyfileobj(input_stream, output_stream)
            output_stream.flush()
            os.fsync(output_stream.fileno())
        shutil.copystat(source, destination)
    except Exception:
        try:
            destination.unlink()
        except OSError:
            pass
        raise


def build(output_dir: Path, work_dir: Path, skip_builddeps: bool = False) -> list[Path]:
    preflight()
    cargo = find_cargo()
    version = workspace_version()
    work_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="servctl-package-", dir=work_dir) as temporary:
        staging = Path(temporary)
        source_dir = staging / f"servctl-{version}"
        stage_source(source_dir)
        # Sync Debian changelog version with workspace version so the .deb
        # filename matches the release tag.
        changelog = source_dir / "debian" / "changelog"
        if changelog.is_file():
            content = changelog.read_text()
            lines = content.splitlines(keepends=True)
            if lines and lines[0].startswith("servctl ("):
                # Replace the version in the first line: servctl (OLD) unstable...
                parts = lines[0].split(" ", 2)
                if len(parts) >= 3 and parts[0] == "servctl" and parts[1].startswith("("):
                    lines[0] = f"servctl ({version}) {parts[2]}"
                    changelog.write_text("".join(lines))
        environment = os.environ.copy()
        environment["CARGO"] = str(cargo)
        # Keep Cargo output outside the source directory so native source
        # archives cannot accidentally contain generated build artifacts.
        cargo_target = staging / "cargo-target"
        environment["CARGO_TARGET_DIR"] = str(cargo_target)
        # Rust release binaries contain source locations in panic strings.
        # Remap both the random source staging directory and Cargo target
        # directory to stable names so independent builds are comparable.
        remap_flags = (
            f"--remap-path-prefix={source_dir}=/usr/src/servctl "
            f"--remap-path-prefix={cargo_target}=/usr/src/servctl/target"
        )
        environment["RUSTFLAGS"] = (
            f"{environment.get('RUSTFLAGS', '')} {remap_flags}".strip()
        )
        command = ["dpkg-buildpackage", "--no-sign", "--build=full"]
        if skip_builddeps:
            command.append("--no-check-builddeps")
        try:
            subprocess.run(command, cwd=source_dir, env=environment, check=True)
        except subprocess.CalledProcessError as error:
            raise PackageBuildError(f"dpkg-buildpackage failed with status {error.returncode}") from error

        artifacts = sorted(path for path in staging.iterdir() if _is_artifact(path))
        if not any(path.suffix == ".deb" for path in artifacts):
            raise PackageBuildError("dpkg-buildpackage completed without a .deb artifact")
        copied = []
        for artifact in artifacts:
            destination = output_dir / artifact.name
            _copy_artifact(artifact, destination)
            copied.append(destination)
        return copied


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR)
    parser.add_argument(
        "--skip-builddeps",
        action="store_true",
        help="skip dpkg build-dependency checks when using a verified user-local Rust toolchain",
    )
    args = parser.parse_args(argv)
    try:
        artifacts = build(args.output_dir.resolve(), args.work_dir.resolve(), args.skip_builddeps)
    except (PackageBuildError, OSError, KeyError, tomllib.TOMLDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for artifact in artifacts:
        print(artifact)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
