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
    if query == "discord":
        if not stack.discord_server:
            return "Discord import is not set up. Run: just discord"
        return (f"Discord import: {stack.dashboard_url}\n  user: admin\n  password: {stack.secrets.dashboard_password}\n"
                f"Send your friends this link to create their account: {stack.join_url}\n"
                "When everyone who wants to has joined, open the dashboard and press Bridge.")
    raise SystemExit(f"unknown query {query}")


if __name__ == "__main__":
    print(answer(sys.argv[1]))
