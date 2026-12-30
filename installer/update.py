"""Install the project's newest release, or put everything back if it doesn't work.

The dashboard runs in a container and can't touch the host. It leaves a one-word request in a shared folder;
matrix-control.path notices and runs `python3 -m installer.update --requested`, which only knows the words
below. Progress goes back through status.json in the same folder.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from .backup import BackupError, backup, restore, verify
from .config import Paths, Stack
from .notify import container_problems
from .render import REPO_DIR

RELEASES = "https://api.github.com/repos/largelanguagemeowing/matrix-installer/releases/latest"
VERSION = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
HEALTHY_WITHIN = 2400  # seconds; a homeserver upgrade may rewrite its database first
HEALTHY_FOR = 60


class UpdateError(RuntimeError):
    pass


def run(*cmd: str, cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd or REPO_DIR, capture_output=True, text=True)
    if proc.returncode != 0:
        raise UpdateError(f"{' '.join(cmd[:4])}… failed: {(proc.stderr or proc.stdout).strip()[-600:]}")
    return proc.stdout.strip()


def parse(version: str) -> tuple[int, ...] | None:
    m = VERSION.fullmatch(version)
    return tuple(map(int, m.groups())) if m else None


def current() -> str:
    """The release this checkout is on, or a commit when it isn't one."""
    return run("git", "describe", "--tags", "--always", "--match", "v*")


def newest() -> dict | None:
    """The latest published release; drafts and pre-releases don't count. None before the first one."""
    req = urllib.request.Request(RELEASES, headers={"User-Agent": "matrix-installer", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            release = json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    return {"version": release["tag_name"], "notes": release.get("body") or "", "url": release["html_url"]}


def is_newer(candidate: str, installed: str) -> bool:
    new, old = parse(candidate), parse(installed.split("-")[0])
    return new is not None and (old is None or new > old)


# ---- what the dashboard sees --------------------------------------------------------------


def read_status(paths: Paths) -> dict:
    try:
        return json.loads((paths.control_dir / "status.json").read_text())
    except (OSError, ValueError):
        return {}


def report(paths: Paths, **changes: object) -> None:
    paths.control_dir.mkdir(parents=True, exist_ok=True)
    temporary = paths.control_dir / "status.tmp"
    temporary.write_text(json.dumps({**read_status(paths), **changes}))
    temporary.replace(paths.control_dir / "status.json")
    if changes.get("step"):
        print(changes["step"], flush=True)


def check(paths: Paths) -> str | None:
    """Look for a newer release. Returns its version."""
    installed, release = current(), newest()
    available = release if release and is_newer(release["version"], installed) else None
    report(paths, current=installed, available=available, checked=int(time.time()), error="")
    return available["version"] if available else None


# ---- installing ---------------------------------------------------------------------------


def systemctl(*args: str) -> None:
    run("systemctl", "--user", *args)


def switch(commit: str) -> None:
    """Make this checkout and everything rendered from it `commit`. A new process, so the new code runs."""
    run("git", "checkout", "--quiet", "--detach", commit)
    run(sys.executable, "-m", "installer.wizard", "--render-only")
    systemctl("daemon-reload")


def prepare(version: str, staging: Path) -> None:
    """Download and compile everything first, while the old version keeps running."""
    shutil.rmtree(staging, ignore_errors=True)
    run("git", "worktree", "prune")
    run("git", "worktree", "add", "--quiet", "--detach", str(staging), version)
    names = run(sys.executable, "-c", "from installer.images import load; print(*load().values())", cwd=staging)
    for image in names.split():
        run("podman", "pull", "--quiet", image)
    run("podman", "build", "--quiet", "--tag", "localhost/matrix-dashboard:next", str(staging / "dashboard"))


def start() -> None:
    # Asked of the new code: a release may add or drop services.
    names = run(sys.executable, "-m", "installer.info", "services").split()
    units = run(sys.executable, "-m", "installer.info", "units").split()
    systemctl("start", "matrix-tuwunel")
    systemctl("enable", "--now", *units)
    systemctl("start", "--no-block", *names)


def wait_healthy(paths: Paths) -> None:
    """Everything has to run for a minute without a complaint."""
    deadline, good_since = time.monotonic() + HEALTHY_WITHIN, None
    while True:
        problems = container_problems(Stack.load(paths))
        now = time.monotonic()
        good_since = (good_since or now) if not problems else None
        if good_since and now - good_since >= HEALTHY_FOR:
            return
        if now > deadline:
            raise UpdateError("not healthy: " + "; ".join(problems))
        time.sleep(min(5, HEALTHY_FOR))


def install(paths: Paths) -> str:
    version = check(paths)
    if version is None:
        return f"{current()} is the newest version."
    if run("git", "status", "--porcelain", "--untracked-files=no"):
        raise UpdateError(f"files in {REPO_DIR} were changed by hand; undo that first (git status)")
    before = run("git", "rev-parse", "HEAD")
    staging = paths.home / ".local" / "share" / "matrix-stack" / "next-version"
    try:
        report(paths, step=f"Downloading {version}. The chat keeps running.")
        run("git", "fetch", "--quiet", "--tags", "origin")
        prepare(version, staging)
        report(paths, step="Making a backup. The chat is offline from here, usually for a few minutes.")
        # Nobody can write from now on, so going back loses nothing. (The socket would start Caddy again.)
        systemctl("stop", "matrix-caddy.socket", "matrix-caddy")
        try:
            saved = backup(paths)
            verify(saved)
        except BaseException:
            systemctl("start", "matrix-caddy.socket", "matrix-caddy")
            raise
        report(paths, step=f"Installing {version}")
        try:
            systemctl("stop", *run(sys.executable, "-m", "installer.info", "services").split())
            switch(version)
            start()
            wait_healthy(paths)
        except (UpdateError, BackupError) as problem:
            report(paths, step=f"{version} doesn't work here. Going back to the previous version.")
            switch_back(paths, before, saved)
            raise UpdateError(f"{version} was undone, nothing was lost. {problem}") from problem
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        subprocess.run(["git", "worktree", "prune"], cwd=REPO_DIR)
    subprocess.run(["podman", "image", "prune", "--force"], capture_output=True)  # the old version's
    report(paths, current=version, available=None)
    return f"Updated to {version}."


def switch_back(paths: Paths, commit: str, saved: Path) -> None:
    # The new version may have converted the database or added settings, so both come from the backup.
    run("git", "checkout", "--quiet", "--detach", commit)
    restore(paths, saved, restore_config=True)


def handle(paths: Paths, word: str) -> int:
    """Do what was asked and leave the outcome where the dashboard finds it."""
    paths.control_dir.mkdir(parents=True, exist_ok=True)
    with (paths.state_dir / "update.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("an update is already running", file=sys.stderr)
            return 1
        try:
            if word == "check":
                check(paths)
                return 0
            report(paths, running=True, error="", result="")
            result = install(paths)
            report(paths, running=False, step="", result=result)
            print(result)
            return 0
        except (UpdateError, BackupError, OSError) as e:
            report(paths, running=False, step="", error=str(e))
            print(e, file=sys.stderr)
            return 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="only look for a new release")
    g.add_argument("--requested", action="store_true", help="do what the dashboard asked for")
    args = p.parse_args(argv)
    paths = Paths()
    word = "check" if args.check else "update"
    if args.requested:
        request = paths.control_dir / "request"
        word = request.read_text(errors="replace")[:20].strip() if request.exists() else ""
        request.unlink(missing_ok=True)
        if word not in ("check", "update"):
            return 0
    return handle(paths, word)


if __name__ == "__main__":
    sys.exit(main())
