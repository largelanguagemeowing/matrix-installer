"""Tiny read-only queries for the Justfile, so service lists live in one place (services.py)."""

from __future__ import annotations

import sys

from . import services
from .config import Paths, Stack


def answer(query: str) -> str:
    if query == "units":
        return " ".join(services.BACKGROUND_UNITS)
    stack = Stack.load(Paths())
    if query == "edge":
        return " ".join(services.edge(stack))
    if query == "services":
        return " ".join(services.services(stack))
    if query == "journal-args":
        return " + ".join(f"CONTAINER_NAME={c}" for c in services.services(stack))
    if query == "dashboard":
        lines = [f"Your chat:       https://{stack.chat_host}", f"Your dashboard:  {stack.dashboard_url}",
                 f"                 user admin, password {stack.secrets.dashboard_password}"]
        if stack.discord_server:
            lines += ["", f"Send your Discord friends this link to create their account: {stack.join_url}",
                      "When everyone who wants to has joined, open the dashboard and press Bridge."]
        else:
            lines.append("Create invite links for your friends there. To bring over a Discord server: just discord")
        if not stack.offsite_repository:
            lines += ["", "Your backups are only on this server. To keep encrypted copies elsewhere: just offsite"]
        return "\n".join(lines)
    raise SystemExit(f"unknown query {query}")


if __name__ == "__main__":
    print(answer(sys.argv[1]))
