"""The stack's units, in one place for the Justfile (via info.py), backups and the scanner."""

from __future__ import annotations

from .config import Stack

CORE = ["matrix-tuwunel"]


def edge(stack: Stack) -> list[str]:
    """Everything started right after the homeserver. LiveKit is separate: it waits for a certificate."""
    dns = ["matrix-dns"] if stack.own_dns else []
    return dns + ["matrix-jwt", "matrix-pinniped", "matrix-caddy", "matrix-dashboard"]  # the last one is compiled the first time


def services(stack: Stack) -> list[str]:
    return CORE + edge(stack) + ["matrix-livekit"]


def containers(stack: Stack) -> list[str]:
    return services(stack) + ["matrix-netns"]


# Sockets, timers and the certificate watcher, enabled after the services start.
BACKGROUND_UNITS = ["matrix-caddy.socket", "matrix-scan.timer", "matrix-health.timer", "matrix-backup.timer",
                    "matrix-egress-refresh.timer", "matrix-livekit-cert.path", "matrix-update-check.timer",
                    "matrix-control.path"]
