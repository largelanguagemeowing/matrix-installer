"""Backup and verified restore.

A backup is a directory holding a consistent copy of Tuwunel's database (taken while it runs; it includes
the server's signing key), the uploaded media, the dashboard's data, the stack config (which holds
every secret) and a manifest with checksums. `verify` proves a backup is restorable by restoring it with a
throwaway Tuwunel; it is what the daily timer runs after each backup.

Backups contain secrets and your server's signing key: encrypt them before they leave this host.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import offsite
from .config import Paths, Stack
from .render import IMAGES, render_all
from .services import services

SERVER = "matrix-tuwunel"
DATA_VOLUME = "matrix-tuwunel-data"
BACKUP_VOLUME = "matrix-tuwunel-backup"
DASHBOARD = "matrix-dashboard"
DASHBOARD_VOLUME = "matrix-dashboard-data"
KEEP_DEFAULT = 7


class BackupError(RuntimeError):
    pass


def run(*cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise BackupError(f"{' '.join(cmd[:4])}… failed: {proc.stderr.strip()}")
    return proc


def systemctl(*args: str, check: bool = True) -> bool:
    return run("systemctl", "--user", *args, check=check).returncode == 0


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def volume_path(name: str) -> str:
    return run("podman", "volume", "inspect", "-f", "{{.Mountpoint}}", name).stdout.strip()


# ---- backup -----------------------------------------------------------------------------


def backup(paths: Paths) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = paths.backup_dir / stamp
    dest.mkdir(parents=True)
    paths.backup_dir.chmod(0o700)
    dest.chmod(0o700)
    try:
        _write_backup(paths, dest, stamp)
    except BaseException:
        shutil.rmtree(dest)  # a half-written backup must never look like a backup
        raise
    return dest


def database_backups() -> set[int]:
    """IDs of the finished backups in RocksDB's backup repository (it writes meta/<id> last)."""
    listing = run("podman", "unshare", "ls", volume_path(BACKUP_VOLUME) + "/meta", check=False).stdout.split()
    return {int(n) for n in listing if n.isdigit()}


def snapshot_database(timeout: float = 1800) -> None:
    before = max(database_backups(), default=0)
    run("podman", "kill", "--signal", "USR2", SERVER)  # tuwunel.toml: signal_execute
    deadline = time.monotonic() + timeout
    while max(database_backups(), default=0) <= before:
        if time.monotonic() > deadline:
            raise BackupError("Tuwunel did not finish its database backup; see `just logs tuwunel`")
        time.sleep(1)


def _write_backup(paths: Paths, dest: Path, stamp: str) -> None:
    snapshot_database()
    run("podman", "volume", "export", BACKUP_VOLUME, "--output", str(dest / "database.tar"))
    data = volume_path(DATA_VOLUME)
    # Media files are never modified once written, so copying them while the server runs is safe.
    run("podman", "unshare", "sh", "-c", 'mkdir -p "$1/media" && tar -cf "$2" -C "$1" media', "sh", data, str(dest / "media.tar"))
    running = systemctl("is-active", "--quiet", DASHBOARD, check=False)
    systemctl("stop", DASHBOARD, check=False)  # an import resumes where it stopped
    try:
        run("podman", "volume", "create", "--ignore", DASHBOARD_VOLUME)
        run("podman", "volume", "export", DASHBOARD_VOLUME, "--output", str(dest / "dashboard.tar"))
    finally:
        if running:
            systemctl("start", "--no-block", DASHBOARD)
    shutil.copy2(paths.stack_file, dest / "stack.json")
    manifest = {
        "created": stamp,
        "tuwunel": IMAGES["tuwunel_image"],
        "files": {p.name: sha256(p) for p in sorted(dest.iterdir())},
    }
    (dest / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    for p in dest.iterdir():
        p.chmod(0o600)


def prune(paths: Paths, keep: int) -> list[Path]:
    old = sorted(p for p in paths.backup_dir.iterdir() if p.is_dir())[:-keep]
    for p in old:
        shutil.rmtree(p)
    return old


def latest(paths: Paths) -> Path:
    dirs = sorted(p for p in paths.backup_dir.glob("*") if (p / "MANIFEST.json").exists())
    if not dirs:
        raise BackupError(f"no backups in {paths.backup_dir}")
    return dirs[-1]


# ---- verify and restore -----------------------------------------------------------------


def check_files(backup_dir: Path) -> dict:
    manifest = json.loads((backup_dir / "MANIFEST.json").read_text())
    for name in ("database.tar", "media.tar", "dashboard.tar", "stack.json"):
        if name not in manifest["files"]:
            raise BackupError(f"{backup_dir} has no {name}")
    for name, digest in manifest["files"].items():
        if sha256(backup_dir / name) != digest:
            raise BackupError(f"{name} does not match its checksum; the backup is corrupt")
    return manifest


def restore_command(*commands: str) -> list[str]:
    """Restore the newest database backup, run admin commands without serving anyone, and exit."""
    executes = [a for c in (*commands, "server shutdown") for a in ("--execute", c)]
    return ["--restore-backup", "--maintenance", *executes]


def restore_database(image: str, server_name: str, data: str, repository: str, *commands: str) -> None:
    # Without a network there is no /etc/resolv.conf, and Tuwunel doesn't start without one.
    with tempfile.NamedTemporaryFile("w", prefix="matrix-resolv-") as resolv:
        resolv.write("nameserver 127.0.0.1\n")
        resolv.flush()
        run("podman", "run", "--rm", "--network", "none", "--pids-limit", "16384",
            "-e", f"TUWUNEL_SERVER_NAME={server_name}", "-e", "TUWUNEL_DATABASE_PATH=/var/lib/tuwunel",
            "-e", "TUWUNEL_DATABASE__BACKUP__PATH=/backup", "-v", f"{resolv.name}:/etc/resolv.conf:ro,Z",
            "-v", f"{data}:/var/lib/tuwunel", "-v", f"{repository}:/backup", image, *restore_command(*commands))


def load_volume(name: str, tar: Path) -> None:
    run("podman", "volume", "rm", "-f", name, check=False)
    run("podman", "volume", "create", name)
    run("podman", "volume", "import", name, str(tar))


def verify(backup_dir: Path) -> None:
    """Restore into throwaway volumes and make Tuwunel open the result and find the admin account."""
    manifest = check_files(backup_dir)
    stack = json.loads((backup_dir / "stack.json").read_text())
    data, repository = "matrix-verify-data", "matrix-verify-backup"
    try:
        load_volume(repository, backup_dir / "database.tar")
        run("podman", "volume", "rm", "-f", data, check=False)
        restore_database(manifest["tuwunel"], stack["server_name"], data, repository,
                         f"users list-joined-rooms {stack['admin_user']}")
        run("podman", "unshare", "tar", "-tf", str(backup_dir / "media.tar"))
    finally:
        for volume in (data, repository):
            run("podman", "volume", "rm", "-f", volume, check=False)


def restore(paths: Paths, backup_dir: Path, restore_config: bool) -> None:
    verify(backup_dir)  # never wipe live data for a backup we haven't proven loads
    if restore_config:
        paths.config_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup_dir / "stack.json", paths.stack_file)
        paths.stack_file.chmod(0o600)
        render_all(Stack.load(paths), paths)
        systemctl("daemon-reload")
    stack = Stack.load(paths)
    systemctl("stop", *services(stack), check=False)
    load_volume(BACKUP_VOLUME, backup_dir / "database.tar")
    run("podman", "volume", "rm", "-f", DATA_VOLUME, check=False)
    # Keys handed out since the backup must not be handed out twice (Tuwunel's backup guide).
    restore_database(json.loads((backup_dir / "MANIFEST.json").read_text())["tuwunel"], stack.server_name,
                     DATA_VOLUME, BACKUP_VOLUME, "users clear-one-time-keys")
    run("podman", "unshare", "tar", "-xf", str(backup_dir / "media.tar"), "-C", volume_path(DATA_VOLUME))
    load_volume(DASHBOARD_VOLUME, backup_dir / "dashboard.tar")
    systemctl("start", "--no-block", *services(stack))


# ---- cli ---------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup", help="take a backup, verify it, prune old ones")
    b.add_argument("--keep", type=int, default=KEEP_DEFAULT)
    v = sub.add_parser("verify", help="prove a backup restores (default: the latest)")
    v.add_argument("path", nargs="?", type=Path)
    r = sub.add_parser("restore", help="replace the live data with a backup")
    r.add_argument("path", nargs="?", type=Path)
    r.add_argument("--config", action="store_true", help="also restore stack.json (new machine)")
    r.add_argument("--yes", action="store_true")
    args = p.parse_args(argv)

    paths = Paths()
    try:
        if args.cmd == "backup":
            dest = backup(paths)
            verify(dest)
            gone = prune(paths, args.keep)
            print(f"backup {dest} verified; pruned {len(gone)} old")
            stack = Stack.load(paths)
            if stack.offsite_repository:
                offsite.push(paths, stack, dest)
                print("encrypted copy stored off-site")
            return 0
        target = args.path or latest(paths)
        if args.cmd == "verify":
            verify(target)
            print(f"{target} restores cleanly")
        else:
            if not args.yes and input(f"Replace the live data with {target}? [y/N] ").lower() != "y":
                return 1
            restore(paths, target, args.config)
            print("restored")
    except (BackupError, offsite.OffsiteError) as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
