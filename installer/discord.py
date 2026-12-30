"""Walk the admin through creating their Discord bot, checking each step as they go."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
import urllib.error
import urllib.request

from .config import Paths, Stack

API = "https://discord.com/api/v10"
PORTAL = "https://discord.com/developers/applications"
MEMBERS_INTENT = (1 << 14) | (1 << 15)
CONTENT_INTENT = (1 << 18) | (1 << 19)


def get(path: str, token: str) -> dict | list | None:
    """None when Discord refuses the token."""
    req = urllib.request.Request(API + path, headers={
        "Authorization": f"Bot {token}",
        "User-Agent": "DiscordBot (https://github.com/largelanguagemeowing/matrix-installer, 1)"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return None
        raise


def missing_intents(app: dict) -> list[str]:
    flags = app.get("flags", 0)
    return [name for bits, name in ((MEMBERS_INTENT, "Server Members Intent"), (CONTENT_INTENT, "Message Content Intent"))
            if not flags & bits]


def invite_link(client_id: str) -> str:
    # Administrator, because a bot otherwise can't see private channels. It only ever reads.
    return f"https://discord.com/oauth2/authorize?client_id={client_id}&scope=bot&permissions=8"


def again(message: str) -> None:
    input(f"  {message} Press Enter to check again. ")


def walk_through(stack: Stack) -> Stack:
    print(f"""
Bringing over a Discord server
You need to own that server, or be allowed to add bots to it. Keep Discord open in a browser.

Step 1 of 4: open {PORTAL}
  Click "New Application", give it any name, and create it.
  Then click "Bot" on the left, "Reset Token", and copy the token.""")
    while True:
        token = input("  Paste the token here: ").strip()
        app = get("/applications/@me", token) if token else None
        if app:
            break
        print("  Discord doesn't accept that token. Copy it again (or click \"Reset Token\" for a new one).")

    print("""
Step 2 of 4: on the same "Bot" page, scroll down to "Privileged Gateway Intents"
  Switch on "Server Members Intent" and "Message Content Intent", then "Save Changes".""")
    input("  Press Enter when done. ")
    while missing := missing_intents(app):
        again(f"Still off: {', '.join(missing)}.")
        app = get("/applications/@me", token) or app

    client_id = app["id"]
    stack = dataclasses.replace(stack, discord_token=token, discord_client_id=client_id)
    print(f"""
Step 3 of 4: click "OAuth2" on the left. Your friends prove once, with Discord, which account is theirs;
  after that they log in with their own password and Discord is not involved.
  Under "Redirects", click "Add Redirect" and paste this, then "Save Changes":
    {stack.discord_redirect}
  Then click "Reset Secret" and copy the secret.""")
    secret = ""
    while not secret:
        secret = input("  Paste the secret here: ").strip()
    while stack.discord_redirect not in (app := get("/applications/@me", token) or app).get("redirect_uris", []):
        again("That redirect isn't saved in Discord yet.")

    print(f"""
Step 4 of 4: open this link and add the bot to your server
    {invite_link(client_id)}""")
    input("  Press Enter when done. ")
    while not (servers := get("/users/@me/guilds", token)):
        again("The bot isn't in any server yet.")
    chosen = servers[0]
    if len(servers) > 1:
        for i, s in enumerate(servers, 1):
            print(f"    {i}. {s['name']}")
        while not (n := input("  Which one? ").strip()).isdigit() or not 1 <= int(n) <= len(servers):
            pass
        chosen = servers[int(n) - 1]
    print(f"\n  Found your server: {chosen['name']}")
    return dataclasses.replace(stack, discord_client_secret=secret, discord_server=chosen["id"])


def main(argv: list[str] | None = None) -> int:
    """`just discord`: add the import to a running stack."""
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    from .render import render_all
    paths = Paths()
    stack = walk_through(Stack.load(paths))
    stack.save(paths)
    render_all(stack, paths)
    return 0


if __name__ == "__main__":
    sys.exit(main())
