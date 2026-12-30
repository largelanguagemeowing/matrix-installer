"""Stack configuration: the one authoritative description of an install."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path

BOT_USER = "notifier"


@dataclass(frozen=True)
class Paths:
    # MATRIX_STACK_HOME relocates only our files (tests); $HOME also moves Podman's own storage.
    home: Path = field(default_factory=lambda: Path(os.environ.get("MATRIX_STACK_HOME") or Path.home()))

    @property
    def config_dir(self) -> Path:
        return self.home / ".config" / "matrix-stack"

    @property
    def conf_dir(self) -> Path:
        """Rendered config files mounted into containers."""
        return self.config_dir / "conf"

    @property
    def stack_file(self) -> Path:
        return self.config_dir / "stack.json"

    @property
    def quadlet_dir(self) -> Path:
        return self.home / ".config" / "containers" / "systemd" / "matrix-stack"

    @property
    def systemd_dir(self) -> Path:
        return self.home / ".config" / "systemd" / "user"

    @property
    def caddy_data_dir(self) -> Path:
        """Bind-mounted (not a named volume) so LiveKit can read Caddy's certificates and a path unit can watch them."""
        return self.home / ".local" / "share" / "matrix-stack" / "caddy-data"

    @property
    def backup_dir(self) -> Path:
        return self.home / ".local" / "share" / "matrix-stack" / "backups"

    @property
    def control_dir(self) -> Path:
        """Shared with the dashboard container: its requests, and what became of them."""
        return self.state_dir / "control"

    @property
    def state_dir(self) -> Path:
        return self.home / ".local" / "state" / "matrix-stack"


@dataclass(frozen=True)
class Secrets:
    registration_secret: str
    livekit_key: str
    livekit_secret: str
    bot_password: str
    as_token: str  # lk-jwt-service application service
    hs_token: str
    discord_as_token: str  # Discord import application service
    discord_hs_token: str
    dashboard_password: str

    @classmethod
    def generate(cls) -> Secrets:
        token = lambda: secrets.token_urlsafe(32)  # noqa: E731
        return cls(
            registration_secret=token(),
            livekit_key="API" + secrets.token_hex(6),
            livekit_secret=token(),
            bot_password=token(),
            as_token=token(),
            hs_token=token(),
            discord_as_token=token(),
            discord_hs_token=token(),
            dashboard_password=secrets.token_urlsafe(18),
        )


@dataclass(frozen=True)
class Stack:
    server_name: str  # the domain in user IDs: @alice:server_name
    matrix_host: str  # where Tuwunel (and the JWT service) is served
    chat_host: str  # where Pinniped is served
    rtc_host: str  # where LiveKit signalling is served
    acme_email: str
    admin_user: str
    serve_apex_wellknown: bool  # Caddy answers /.well-known on server_name itself
    secrets: Secrets
    public_ipv4: str = ""  # advertised to call clients as LiveKit's media addresses
    public_ipv6: str = ""
    own_dns: bool = False  # run the domain's nameserver here
    dns_mirror: bool = False  # ...with Hurricane Electric's free secondaries copying it
    discord_server: str = ""  # numeric ID; empty = no Discord import
    discord_token: str = ""  # the bot's
    discord_client_id: str = ""
    discord_client_secret: str = ""
    offsite_repository: str = ""  # restic's address of the encrypted copies; empty = none
    offsite_password: str = ""
    offsite_key_id: str = ""  # S3 only
    offsite_key_secret: str = ""

    @property
    def bot_mxid(self) -> str:
        return f"@{BOT_USER}:{self.server_name}"

    @property
    def admin_mxid(self) -> str:
        return f"@{self.admin_user}:{self.server_name}"

    @property
    def discord_redirect(self) -> str:
        """Where Discord sends people back to while they create their account."""
        return f"{self.join_url}callback"

    @property
    def join_url(self) -> str:
        return f"https://{self.chat_host}/join/"

    @property
    def dashboard_url(self) -> str:
        return f"https://{self.matrix_host}/admin/"

    @property
    def hosts(self) -> tuple[str, ...]:
        """Every public DNS name the stack needs."""
        names = [self.matrix_host, self.chat_host, self.rtc_host]
        if self.serve_apex_wellknown:
            names.append(self.server_name)
        return tuple(dict.fromkeys(names))

    def save(self, paths: Paths) -> None:
        paths.config_dir.mkdir(parents=True, exist_ok=True)
        paths.config_dir.chmod(0o700)
        paths.stack_file.write_text(json.dumps(asdict(self), indent=2) + "\n")
        paths.stack_file.chmod(0o600)

    @classmethod
    def load(cls, paths: Paths) -> Stack:
        data = json.loads(paths.stack_file.read_text())
        if "postgres_password" in data["secrets"]:
            raise SystemExit(
                f"{paths.stack_file} belongs to a Synapse install. Its accounts and messages can't be carried over to\n"
                "Tuwunel by this installer, so nothing was changed. Keep using the old version for that server, or install\n"
                "this one on a fresh machine or under a different user.")
        secrets = {**asdict(Secrets.generate()), **data["secrets"]}
        added = secrets.keys() - data["secrets"].keys()
        stack = cls(**{**data, "secrets": Secrets(**secrets)})
        if added:  # a newer release needs secrets this install doesn't have yet
            stack.save(paths)
        return stack

    @classmethod
    def blank(cls, **fields: str) -> Stack:
        """Just enough to reach the off-site backups before the real settings are back."""
        return cls(server_name="", matrix_host="", chat_host="", rtc_host="", acme_email="", admin_user="",
                   serve_apex_wellknown=False, secrets=Secrets.generate(), **fields)
