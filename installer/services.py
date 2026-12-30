"""The stack's units, in one place for the Justfile (via info.py), backups and the scanner."""

from __future__ import annotations

from .config import Stack

CORE = ["matrix-tuwunel"]


def edge(stack: Stack) -> list[str]:
    """Everything started right after the homeserver. LiveKit is separate: it waits for a certificate."""
    dns = ["matrix-dns"] if stack.own_dns else []
    # The import service is built from source the first time, so it goes last.
    discord = ["matrix-migrate"] if stack.discord_server else []
    return dns + ["matrix-jwt", "matrix-pinniped", "matrix-caddy"] + discord


def services(stack: Stack) -> list[str]:
    return CORE + edge(stack) + ["matrix-livekit"]


def containers(stack: Stack) -> list[str]:
    return services(stack) + ["matrix-netns"]


# Sockets, timers and the certificate watcher, enabled after the services start.
BACKGROUND_UNITS = ["matrix-caddy.socket", "matrix-scan.timer", "matrix-health.timer", "matrix-backup.timer",
                    "matrix-egress-refresh.timer", "matrix-livekit-cert.path"]
