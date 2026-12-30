"""Create accounts with Tuwunel's shared-secret registration (public registration stays off)."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

from .config import BOT_USER, Paths, Stack
from .render import REPO_DIR, TUWUNEL_IP


def wait_for_tuwunel(timeout: float = 300) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        health = subprocess.run(
            ["podman", "inspect", "-f", "{{.State.Health.Status}}", "matrix-tuwunel"], capture_output=True, text=True
        ).stdout.strip()
        if health == "healthy":
            return
        time.sleep(3)
    sys.exit("Tuwunel did not become healthy; see `just logs tuwunel`")


def _register_here() -> None:
    """Runs inside the containers' network namespace: the homeserver has no port on the host."""
    req = json.load(sys.stdin)
    url = f"http://{TUWUNEL_IP}:8008/_synapse/admin/v1/register"
    # A password-capable server insists on knowing the client's address, which Caddy normally supplies.
    headers = {"Content-Type": "application/json", "X-Forwarded-For": "127.0.0.1"}

    def call(body: dict | None) -> dict:
        data = json.dumps(body).encode() if body else None
        with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=30) as resp:
            return json.load(resp)

    nonce = call(None)["nonce"]
    fields = [nonce, req["username"], req["password"], "admin" if req["admin"] else "notadmin"]
    mac = hmac.new(req.pop("secret").encode(), "\0".join(fields).encode(), hashlib.sha1).hexdigest()
    try:
        call({**req, "nonce": nonce, "mac": mac, "inhibit_login": True})
    except urllib.error.HTTPError as e:
        sys.exit(e.read().decode())


def register(stack: Stack, username: str, password: str, admin: bool) -> bool:
    """True if created, False if the user already existed."""
    # Through stdin, so neither the password nor the secret shows up in the process list.
    request = {"username": username, "password": password, "admin": admin, "secret": stack.secrets.registration_secret}
    proc = subprocess.run(
        ["podman", "unshare", "--rootless-netns", sys.executable, "-m", "installer.provision", "--register-here"],
        input=json.dumps(request), text=True, capture_output=True, cwd=REPO_DIR,
    )
    if proc.returncode == 0:
        return True
    if "M_USER_IN_USE" in proc.stderr:
        return False
    sys.exit(f"registering {username} failed:\n{proc.stdout}{proc.stderr}")


MIN_PASSWORD = 12


def read_password_file(path: str) -> str:
    """First line of `path` ("-" for stdin), for scripted installs. Keeps the password out of argv and the env."""
    try:
        text = sys.stdin.read() if path == "-" else open(path).read()
    except OSError as e:
        sys.exit(f"cannot read password file {path}: {e.strerror}")
    pw = text.splitlines()[0] if text else ""
    if len(pw) < MIN_PASSWORD:
        sys.exit(f"password in {path} must be at least {MIN_PASSWORD} characters")
    return pw


def prompt_password(user: str) -> str:
    while True:
        pw = getpass.getpass(f"Password for {user}: ")
        if len(pw) >= MIN_PASSWORD and pw == getpass.getpass("Repeat: "):
            return pw
        print("Passwords must match and be at least 12 characters.")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--user", help="create this extra (non-admin) user instead of the first admin + bot")
    p.add_argument("--password-file", metavar="PATH",
                   help='read the password from the first line of PATH ("-" = stdin) instead of prompting; '
                        "for the admin it defaults to $ADMIN_PASSWORD_FILE")
    p.add_argument("--register-here", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    if args.register_here:
        _register_here()
        return 0
    path = args.password_file or (None if args.user else os.environ.get("ADMIN_PASSWORD_FILE"))
    password = (lambda user: read_password_file(path)) if path else prompt_password

    stack = Stack.load(Paths())
    wait_for_tuwunel()

    if args.user:
        created = register(stack, args.user, password(args.user), admin=False)
        print(f"{'Created' if created else 'Already exists:'} @{args.user}:{stack.server_name}")
        return 0

    created = register(stack, stack.admin_user, password(stack.admin_user), admin=True)
    print(f"{'Created' if created else 'Already exists:'} admin {stack.admin_mxid}")
    created = register(stack, BOT_USER, stack.secrets.bot_password, admin=False)
    print(f"{'Created' if created else 'Already exists:'} notifier bot {stack.bot_mxid}")
    print(f"\nLog in at https://{stack.chat_host} as {stack.admin_mxid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
