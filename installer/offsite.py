"""Encrypted copies of the backups on another machine, with restic.

Everything is encrypted here before it leaves; whoever runs the storage sees neither names nor contents.
That also means nobody can help if the backup password is lost, hence the recovery sheet.
"""

from __future__ import annotations

import argparse
import dataclasses
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .config import Paths, Stack

KEEP = ["--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "6"]


class OffsiteError(RuntimeError):
    pass


def ssh_dir(paths: Paths) -> Path:
    return paths.config_dir / "offsite-ssh"


def restic(paths: Paths, stack: Stack, *args: str, mount: tuple[Path, str] | None = None) -> str:
    """Run restic in its container. Secrets travel in a private file, not on the command line."""
    from .render import IMAGES
    env = {"RESTIC_REPOSITORY": stack.offsite_repository, "RESTIC_PASSWORD": stack.offsite_password,
           "AWS_ACCESS_KEY_ID": stack.offsite_key_id, "AWS_SECRET_ACCESS_KEY": stack.offsite_key_secret}
    cmd = ["podman", "run", "--rm", "--network", "matrix", "-v", "matrix-restic-cache:/root/.cache/restic"]
    options = []
    if stack.offsite_repository.startswith("sftp:"):
        cmd += ["-v", f"{ssh_dir(paths)}:/ssh:ro,z"]
        options = ["-o", "sftp.args=-i /ssh/key -o UserKnownHostsFile=/ssh/known_hosts -o StrictHostKeyChecking=yes"]
    if mount:
        cmd += ["-v", f"{mount[0]}:{mount[1]}:z"]
    with tempfile.NamedTemporaryFile("w", dir=paths.config_dir) as f:
        f.write("".join(f"{k}={v}\n" for k, v in env.items() if v))
        f.flush()
        proc = subprocess.run([*cmd, "--env-file", f.name, IMAGES["restic_image"], *options, *args],
                              capture_output=True, text=True)
    if proc.returncode != 0:
        raise OffsiteError(f"restic {args[0]} failed: {proc.stderr.strip()[-600:]}")
    return proc.stdout


def push(paths: Paths, stack: Stack, backup_dir: Path) -> None:
    """Copy one finished backup, drop old copies, and check that the storage still holds what it should."""
    # Always the same host and path, so restic recognises unchanged data and groups the copies.
    restic(paths, stack, "backup", "--quiet", "--host", "matrix", "/backup", mount=(backup_dir, "/backup"))
    restic(paths, stack, "forget", "--quiet", "--host", "matrix", *KEEP, "--prune")
    restic(paths, stack, "check", "--quiet", "--read-data-subset=2%")


def fetch(paths: Paths, stack: Stack, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    restic(paths, stack, "restore", "latest", "--quiet", "--host", "matrix", "--target", "/restore", mount=(dest, "/restore"))


def recovery_sheet(stack: Stack) -> str:
    lines = [f"Recovery sheet for {stack.server_name}", "",
             f"  Storage:          {stack.offsite_repository}",
             f"  Backup password:  {stack.offsite_password}"]
    if stack.offsite_key_id:
        lines += [f"  Access key:       {stack.offsite_key_id}", f"  Secret key:       {stack.offsite_key_secret}"]
    return "\n".join([*lines, "",
                      "To bring everything back on a new server:  bash install.sh --restore"])


# ---- questions ----------------------------------------------------------------------------


def ask(prompt: str, pattern: str = r".+", default: str = "") -> str:
    while True:
        answer = input(f"  {prompt}{f' [{default}]' if default else ''}: ").strip() or default
        if re.fullmatch(pattern, answer):
            return answer
        print("  That doesn't look right, please try again.")


def ask_storage(paths: Paths, stack_password: str) -> dict[str, str]:
    """Where the copies live. Returns the Stack fields for it."""
    kind = ask("Type 1 for a server or storage box with SSH, 2 for S3 storage", "[12]")
    if kind == "2":
        endpoint = ask("Endpoint, like s3.eu-central-003.backblazeb2.com", r"(https://)?[\w.:-]+").removeprefix("https://")
        bucket = ask("Bucket", r"[\w.-]+")
        return {"offsite_repository": f"s3:https://{endpoint}/{bucket}", "offsite_password": stack_password,
                "offsite_key_id": ask("Access key"), "offsite_key_secret": ask("Secret key")}
    host = ask("Address of that machine", r"[A-Za-z0-9][\w.:-]*")
    port = ask("SSH port (Hetzner Storage Boxes use 23)", r"\d{1,5}", "22")
    user = ask("User name on it", r"[A-Za-z0-9_][\w.-]*")
    prepare_ssh(paths, host, port)
    name = f"[{host}]" if ":" in host else host
    # One slash: a folder in that user's home directory.
    return {"offsite_repository": f"sftp://{user}@{name}:{port}/matrix-backup", "offsite_password": stack_password,
            "offsite_key_id": "", "offsite_key_secret": ""}


def prepare_ssh(paths: Paths, host: str, port: str) -> None:
    folder = ssh_dir(paths)
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    if not (folder / "key").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "matrix-backup", "-f", str(folder / "key")], check=True)
    seen = subprocess.run(["ssh-keyscan", "-p", port, host], capture_output=True, text=True).stdout
    if not seen:
        raise OffsiteError(f"no SSH server answers at {host} port {port}")
    (folder / "known_hosts").write_text(seen)
    prints = subprocess.run(["ssh-keygen", "-lf", str(folder / "known_hosts")], capture_output=True, text=True).stdout
    print(f"\n  That machine identifies itself with:\n{prints}  If your provider lists fingerprints, compare them.\n"
          "\n  Now allow this server in: add this line to ~/.ssh/authorized_keys over there (storage boxes have a page for SSH keys):\n"
          f"\n{(folder / 'key.pub').read_text()}")
    input("  Press Enter when done. ")


def connect(paths: Paths, stack: Stack) -> None:
    """Create the encrypted storage, or open it if we did so before."""
    try:
        restic(paths, stack, "cat", "config")
    except OffsiteError:
        restic(paths, stack, "init")


def setup(paths: Paths) -> None:
    import secrets
    from .render import render_all
    stack = Stack.load(paths)
    print("\nBackups on another machine\n  Everything is encrypted before it leaves this server. Use a different provider than this server's\n"
          "  if you can. A Hetzner Storage Box or any S3 storage works.\n")
    while True:
        try:
            fields = ask_storage(paths, stack.offsite_password or secrets.token_urlsafe(24))
            stack = dataclasses.replace(stack, **fields)
            print("\n  Connecting…")
            connect(paths, stack)
            break
        except OffsiteError as e:
            print(f"\n  That didn't work: {e}\n  Let's go through it again.\n")
    stack.save(paths)
    render_all(stack, paths)
    rule = "=" * 78
    print(f"\n{rule}\n{recovery_sheet(stack)}\n{rule}\n\n"
          "Save this somewhere that is NOT this server, like your password manager. Without the backup password\n"
          "the copies are useless, and without them a dead server means your domain's identity on Matrix is gone.\n")
    while input("Type saved when you have done that: ").strip().lower() != "saved":
        pass


def recover(paths: Paths) -> None:
    """On a new machine: fetch the newest copy and turn this into the old server."""
    from . import backup
    if paths.stack_file.exists():
        raise OffsiteError("this server is already set up; to go back to a backup use: just restore")
    paths.config_dir.mkdir(parents=True, exist_ok=True)
    paths.config_dir.chmod(0o700)
    print("\nHave your recovery sheet ready.\n")
    fields = ask_storage(paths, ask("Backup password"))
    stack = Stack.blank(**fields)
    # The usual containment isn't up yet on a new machine, so make the network it would run in.
    subprocess.run(["podman", "network", "create", "--ignore", "matrix"], check=True, capture_output=True)
    dest = paths.backup_dir.parent / "from-offsite"
    print("\n  Fetching the newest copy…")
    fetch(paths, stack, dest)
    subprocess.run(["podman", "network", "rm", "matrix"], capture_output=True)
    print("  Restoring…")
    backup.restore(paths, dest / "backup", restore_config=True)
    print("  Restored. If this server has a new address, change your DNS records (`just dns` shows them).")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cmd", choices=["setup", "recover", "sheet"])
    args = p.parse_args(argv)
    paths = Paths()
    try:
        if args.cmd == "setup":
            setup(paths)
        elif args.cmd == "recover":
            recover(paths)
        else:
            stack = Stack.load(paths)
            print(recovery_sheet(stack) if stack.offsite_repository else "No off-site backups yet. Run: just offsite")
    except OffsiteError as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
