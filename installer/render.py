"""Render templates/ into the Quadlet, config and systemd directories."""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path
from string import Template

from .config import Paths, Stack

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
REPO_DIR = TEMPLATES.parent

# Single source of truth for every image in the stack (also used by the scanner).
IMAGES = {
    "tuwunel_image": "ghcr.io/matrix-construct/tuwunel:v2.1.0",  # pinned: read the release notes before raising it
    "dns_image": "docker.io/coredns/coredns:latest",
    "caddy_image": "docker.io/library/caddy:2-alpine",
    "livekit_image": "docker.io/livekit/livekit-server:latest",
    "jwt_image": "ghcr.io/element-hq/lk-jwt-service:latest",
    "pinniped_image": "ghcr.io/largelanguagemeowing/pinniped:latest",  # linux/amd64 only
    "trivy_image": "ghcr.io/aquasecurity/trivy:latest",
}


# Tuwunel listens only on this address of the `matrix` network, so the JWT service (which shares
# a network with it for the application-service proxy) cannot reach its port, and nobody on the
# host can either: that port accepts X-Forwarded-For from whoever connects, so only Caddy may.
MATRIX_SUBNET = "10.89.201.0/24"
MATRIX_GATEWAY = "10.89.201.1"
TUWUNEL_IP = "10.89.201.10"


def livekit_ip_config(stack: Stack) -> str:
    """One address per family, as `v4,v6`. STUN discovery can't be used: it fails while the media port is published."""
    ips = [ip for ip in (stack.public_ipv4, stack.public_ipv6) if ip]
    if not ips:
        return "use_external_ip: true"
    # Quoted: an IPv6 address can end in "::", which YAML would read as a mapping key.
    return "use_external_ip: false\n  node_ip: " + json.dumps(",".join(ips))


def wanted(name: str, stack: Stack) -> bool:
    """Files that belong to an optional part of the stack are only written when it is on."""
    if name.startswith(("matrix-migrate.", "migrate.")):
        return bool(stack.discord_server)
    if name.startswith("matrix-dns.") or name in ("Corefile", "zone.db"):
        return stack.own_dns
    return True


def discord_config(stack: Stack) -> str:
    """The import service's registration. It covers every account here, because imported people keep their
    usernames, so its token is as powerful as the homeserver's own files."""
    if not stack.discord_server:
        return ""
    s, q = stack.secrets, json.dumps  # JSON strings are valid TOML strings
    return f"""
[global.appservice.discord-import]
url = "http://matrix-migrate:8080"
as_token = {q(s.discord_as_token)}
hs_token = {q(s.discord_hs_token)}
sender_localpart = "discord-import"

[[global.appservice.discord-import.users]]
exclusive = false
regex = {q("^@.*:" + stack.server_name.replace(".", "[.]") + "$")}
"""


def discord_route(stack: Stack, path: str) -> str:
    return f"\thandle {path} {{\n\t\treverse_proxy matrix-migrate:8080\n\t}}\n" if stack.discord_server else ""


def local_address(family: socket.AddressFamily, probe: str) -> str | None:
    """This host's own address on the route to the internet (no packet is sent)."""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((probe, 53))
            return s.getsockname()[0]
    except OSError:
        return None


def dns_ports(stack: Stack) -> str:
    addrs = []
    if ip := local_address(socket.AF_INET, "192.0.2.1"):
        addrs.append(ip)
    if stack.public_ipv6 and (ip := local_address(socket.AF_INET6, "2001:db8::1")):
        addrs.append(f"[{ip}]")
    return "\n".join(f"PublishPort={a}:53:53/{proto}" for a in addrs for proto in ("udp", "tcp"))


def nameservers(stack: Stack) -> list[str]:
    """What the domain's registrar must be told: our own server, plus Hurricane Electric's free mirrors of it."""
    mirrors = [f"ns{n}.he.net" for n in range(2, 6)] if stack.dns_mirror else []
    return [f"ns1.{stack.server_name}", *mirrors]


def dns_records(stack: Stack) -> str:
    names = ["ns1", *(h.removesuffix(f".{stack.server_name}") for h in stack.hosts if h != stack.server_name)]
    if stack.serve_apex_wellknown:
        names.append("@")
    lines = [f"{n}\tIN {kind} {ip}" for n in names
             for kind, ip in (("A", stack.public_ipv4), ("AAAA", stack.public_ipv6)) if ip]
    return "\n".join([f"@\tIN NS {ns}." for ns in nameservers(stack)] + lines)


def client_wellknown(stack: Stack) -> dict:
    return {
        "m.homeserver": {"base_url": f"https://{stack.matrix_host}"},
        "org.matrix.msc4143.rtc_foci": [
            {
                "type": "livekit",
                "livekit_service_url": f"https://{stack.matrix_host}/livekit/jwt",
            }
        ],
    }


def server_wellknown(stack: Stack) -> dict:
    return {"m.server": f"{stack.matrix_host}:443"}


def _wellknown_handlers(stack: Stack) -> str:
    def handler(name: str, body: dict) -> str:
        return (
            f"\thandle /.well-known/matrix/{name} {{\n"
            "\t\theader Access-Control-Allow-Origin *\n"
            "\t\theader Content-Type application/json\n"
            f"\t\trespond `{json.dumps(body)}` 200\n"
            "\t}"
        )

    return "\n".join(
        [handler("client", client_wellknown(stack)), handler("server", server_wellknown(stack))]
    )


def _apex_block(stack: Stack) -> str:
    if not stack.serve_apex_wellknown:
        return ""
    return (
        f"{stack.server_name} {{\n\timport listen\n{_wellknown_handlers(stack)}\n"
        "\thandle {\n\t\trespond 404\n\t}\n}\n"
    )


def template_values(stack: Stack, paths: Paths) -> dict[str, str]:
    return {
        **IMAGES,
        **{k: str(v) for k, v in vars(stack.secrets).items()},
        "server_name": stack.server_name,
        "matrix_host": stack.matrix_host,
        "chat_host": stack.chat_host,
        "rtc_host": stack.rtc_host,
        "acme_email": stack.acme_email,
        "conf_dir": str(paths.conf_dir),
        "caddy_data_dir": str(paths.caddy_data_dir),
        "rtc_ip_config": livekit_ip_config(stack),
        "matrix_subnet": MATRIX_SUBNET,
        "matrix_gateway": MATRIX_GATEWAY,
        "tuwunel_ip": TUWUNEL_IP,
        "repo_dir": str(REPO_DIR),
        "jwt_aliases": ",".join(f"alias={h}" for h in stack.hosts if h != stack.chat_host),
        "wellknown": _wellknown_handlers(stack),
        "apex_block": _apex_block(stack),
        "admin_user": stack.admin_user,
        "discord_server": stack.discord_server,
        "discord_token": stack.discord_token,
        "discord_config": discord_config(stack),
        "discord_client_id": stack.discord_client_id,
        "discord_client_secret": stack.discord_client_secret,
        "discord_redirect": stack.discord_redirect,
        "dashboard_route": discord_route(stack, "/discord/*"),
        "join_route": discord_route(stack, "/join/*"),
        "dns_ports": dns_ports(stack),
        "dns_records": dns_records(stack),
        "dns_serial": str(int(time.time())),
    }


def _destination(src: Path, paths: Paths) -> Path:
    kind = src.relative_to(TEMPLATES).parts[0]
    root = {"quadlet": paths.quadlet_dir, "conf": paths.conf_dir, "systemd": paths.systemd_dir}[kind]
    return root / src.name


def is_secret(dest: Path) -> bool:
    return dest.suffix == ".env" or dest.name == "tuwunel.toml"


def render_all(stack: Stack, paths: Paths) -> list[Path]:
    """Write every template; unresolved ${vars} raise KeyError rather than ship broken config."""
    values = template_values(stack, paths)
    paths.caddy_data_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for src in sorted(p for p in TEMPLATES.rglob("*") if p.is_file()):
        dest = _destination(src, paths)
        if not wanted(src.name, stack):
            dest.unlink(missing_ok=True)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(Template(src.read_text()).substitute(values))
        dest.chmod(0o600 if is_secret(dest) else 0o644)
        written.append(dest)
    paths.conf_dir.chmod(0o700)  # secrets live in here; keep other local users out
    return written
