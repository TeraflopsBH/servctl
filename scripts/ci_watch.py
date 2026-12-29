#!/usr/bin/env python3
"""Bounded GitHub Actions watcher for the servctl repository.

Read-only: queries workflow run status via the GitHub API using the `gh`
CLI's stored authentication. No credentials appear in output, and no git
or repository mutations are performed.

Watches whole workflow runs (by explicit run IDs, or discovered by commit
SHA / branch). Exits when every watched run reaches a terminal state:
exit 0 when all succeeded, exit 1 on any failure, timeout, or monitor
error. Writes an atomic JSON receipt and optionally sends a desktop
notification.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

GH_CANDIDATES = (
    "gh",
    "/home/nedim/.local/opt/gh_2.104.0_linux_amd64/bin/gh",
)
DEFAULT_REPO = "TeraflopsBH/servctl"


def find_gh() -> str | None:
    for candidate in GH_CANDIDATES:
        if "/" in candidate:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        elif shutil.which(candidate):
            return candidate
    return None


def github_api(gh: str, repo: str, path: str) -> dict:
    full = path if path.startswith("repos/") else f"repos/{repo}/{path}"
    proc = subprocess.run(
        [gh, "api", full], capture_output=True, text=True, timeout=40
    )
    if proc.returncode:
        raise RuntimeError(f"GitHub API query failed: {proc.stderr.strip()[:200]}")
    return json.loads(proc.stdout)


def discover_runs(gh: str, repo: str, sha: str | None, branch: str | None) -> list[dict]:
    params = "per_page=30"
    if sha:
        params += f"&head_sha={sha}"
    elif branch:
        params += f"&branch={branch}"
    data = github_api(gh, repo, f"actions/runs?{params}")
    runs = [r for r in data.get("workflow_runs", []) if r["event"] == "push"]
    # Newest first; keep the most recent run per workflow name.
    latest: dict[str, dict] = {}
    for run in runs:
        name = run["name"]
        if name not in latest or run["id"] > latest[name]["id"]:
            latest[name] = run
    return list(latest.values())


def fetch_runs(gh: str, repo: str, run_ids: list[int]) -> list[dict]:
    runs = []
    for run_id in run_ids:
        data = github_api(gh, repo, f"actions/runs/{run_id}")
        runs.append(data)
    return runs


def overall_state(runs: list[dict]) -> str | None:
    if not runs:
        return None
    if any(r["status"] == "completed" and r.get("conclusion") != "success" for r in runs):
        return "failure"
    if all(r["status"] == "completed" and r.get("conclusion") == "success" for r in runs):
        return "success"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument("--runs", help="Comma-separated workflow run IDs to watch")
    parser.add_argument("--sha", help="Watch the latest CI run for this commit SHA")
    parser.add_argument("--branch", help="Watch the latest CI run for this branch")
    parser.add_argument("--interval", type=int, default=10,
                        help="Seconds between status checks (default 10; minimum 5. GitHub allows 5,000 requests/hour; 5s polling uses ~720/hour)")
    parser.add_argument("--timeout", type=int, default=14400,
                        help="Overall timeout in seconds (default 14400)")
    parser.add_argument("--output", type=Path, default=Path("ci-watch-receipt.json"))
    parser.add_argument("--notify", action="store_true",
                        help="Send a desktop notification on terminal state")
    args = parser.parse_args()

    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repo):
        parser.error("Invalid repository (expected OWNER/REPO)")
    if args.interval < 5 or args.timeout < 1:
        parser.error("Invalid interval/timeout")
    if bool(args.runs) == bool(args.sha or args.branch):
        parser.error("Choose exactly one of --runs, --sha, or --branch")
    if args.sha and not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("Use the full commit SHA")

    gh = find_gh()
    if gh is None:
        print("error: gh CLI not found", file=sys.stderr)
        return 2

    start = time.monotonic()
    errors = 0
    last_error: str | None = None
    runs: list[dict] = []
    run_ids: list[int] | None = (
        [int(part) for part in args.runs.split(",")] if args.runs else None
    )

    result = "running"
    while True:
        if time.monotonic() - start >= args.timeout:
            result = "timeout"
            break
        try:
            if run_ids is not None:
                runs = fetch_runs(gh, args.repo, run_ids)
            else:
                runs = discover_runs(gh, args.repo, args.sha, args.branch)
                if not runs:
                    raise RuntimeError("no matching workflow runs found yet")
                run_ids = [r["id"] for r in runs]
            errors = 0
            result = overall_state(runs)
            if result:
                break
        except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired, OSError) as error:
            errors += 1
            last_error = type(error).__name__
            if errors >= 5:
                result = "monitor_error"
                break
        if time.monotonic() - start >= args.timeout:
            result = "timeout"
            break
        time.sleep(min(args.interval, max(0, args.timeout - (time.monotonic() - start))))

    receipt = {
        "repository": args.repo,
        "state": result,
        "observedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "checks": [
            {
                "id": r["id"],
                "name": r["name"],
                "status": r["status"],
                "conclusion": r.get("conclusion"),
                "url": r["html_url"],
            }
            for r in runs
        ],
        "monitorError": last_error if result == "monitor_error" else None,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.output.with_suffix(".tmp")
    with tmp.open("w") as handle:
        json.dump(receipt, handle, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, args.output)
    directory_fd = os.open(args.output.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)

    if args.notify and shutil.which("notify-send"):
        try:
            subprocess.run(
                ["notify-send", "--app-name=servctl CI",
                 f"servctl CI: {result}",
                 f"{args.repo} — see {args.output}"],
                timeout=5, check=False,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    print(json.dumps(receipt), flush=True)
    return 0 if result == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
