"""End-to-end test: a full import from a fake Discord into a real Tuwunel, using the rendered config.

    TUWUNEL=/path/to/tuwunel python3 -m tests.e2e.run

Needs the Tuwunel binary (GitHub releases) and `cargo build` in dashboard/. Uses ports 8008, 8090 and 9000.
"""

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from installer import provision, render
from installer.backup import restore_command
from installer.config import Paths, Secrets, Stack

from . import fake_discord as fake

REPO = Path(__file__).resolve().parents[2]
TUWUNEL = os.environ["TUWUNEL"]
JOIN = "http://127.0.0.1:8090/join/"
HS, DASH = "http://127.0.0.1:8008", "http://127.0.0.1:8090/admin/"
render.TUWUNEL_IP = provision.TUWUNEL_IP = "127.0.0.1"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


opener = urllib.request.build_opener(NoRedirect)


def http(method, url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data, {"X-Forwarded-For": "203.0.113.5", "Content-Type": "application/json", **(headers or {})}, method=method)
    try:
        r = opener.open(req, timeout=30)
    except urllib.error.HTTPError as e:
        r = e
    text = r.read().decode()
    try:
        return r.status, json.loads(text), r.headers
    except ValueError:
        return r.status, text, r.headers


def eventually(check, what, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if result := check():
                return result
        except (OSError, KeyError):
            pass
        time.sleep(0.3)
    raise AssertionError(f"timed out: {what}")


def ok(what, condition, detail=""):
    print(("ok    " if condition else "FAIL  ") + what + (f": {detail}" if not condition else ""))
    results.append(bool(condition))


results: list[bool] = []


def main(tmp: Path) -> None:
    paths = Paths(home=tmp)
    stack = Stack("example.org", "matrix.example.org", "chat.example.org", "rtc.example.org", "a@example.org", "alice", True,
                  Secrets.generate(), discord_server="1000", discord_token="bottoken", discord_client_id="4242", discord_client_secret="s")
    stack.save(paths)
    render.render_all(stack, paths)
    for d in ("data", "backup", "appservices"):
        (tmp / d).mkdir()
    (tmp / "appservices/jwt.yaml").write_text((paths.conf_dir / "lk-jwt-registration.yaml").read_text())
    conf = (paths.conf_dir / "tuwunel.toml").read_text()
    for a, b in (("/var/lib/tuwunel", f"{tmp}/data"), ("/config/appservices", f"{tmp}/appservices"), ('"/backup"', f'"{tmp}/backup"'),
                 ("http://matrix-dashboard:8080", "http://127.0.0.1:8090")):
        assert a in conf, a
        conf = conf.replace(a, b)
    (tmp / "tuwunel.toml").write_text(conf)

    log = (tmp / "log").open("w")
    procs = []

    def start(*cmd, **env):
        procs.append(subprocess.Popen(cmd, env={**os.environ, **env}, stdout=log, stderr=log, cwd=REPO))
        return procs[-1]

    env = dict(line.split("=", 1) for line in (paths.conf_dir / "dashboard.env").read_text().splitlines() if line)
    env |= {"DATABASE": f"{tmp}/dashboard.db", "BIND": "127.0.0.1:8090", "DISCORD_API": fake.BASE + "/api",
            "DISCORD_AUTHORIZE": fake.BASE + "/authorize", "JOIN_URL": JOIN, "CONTROL": str(paths.control_dir), "DISCORD_CDN": fake.BASE + "/cdn", "DISCORD_MEDIA": fake.BASE + "/cdn"}
    dashboard = str(REPO / "dashboard/target/debug/matrix-dashboard")
    auth = {"Authorization": "Basic " + base64.b64encode(f"admin:{stack.secrets.dashboard_password}".encode()).decode(), "X-Dashboard": "1"}

    def register(name, password, admin):
        req = {"username": name, "password": password, "admin": admin, "secret": stack.secrets.registration_secret}
        subprocess.run([sys.executable, "-c", "from installer import provision as p; p.TUWUNEL_IP='127.0.0.1'; p._register_here()"],
                       input=json.dumps(req), text=True, check=True, cwd=REPO)

    def status():
        return http("GET", DASH + "status", headers=auth)[1]

    def join_page(who):
        """What a browser does after "Continue with Discord": the page people land on."""
        http("POST", fake.BASE + "/test/login", who)
        _, _, headers = http("GET", JOIN + "discord")
        cookie = headers["Set-Cookie"].split(";")[0]
        back = http("GET", headers["Location"])[2]["Location"]
        return http("GET", back, headers={"Cookie": cookie})[1], back

    def choose_password(page, password, again=None):
        ticket = re.search(r'name="ticket" value="(\w+)"', page)[1]
        form = urllib.parse.urlencode({"ticket": ticket, "password": password, "again": again or password}).encode()
        req = urllib.request.Request(JOIN, form, {"X-Forwarded-For": "198.51.100.7"})
        return urllib.request.urlopen(req, timeout=30).read().decode()

    def use_invite(code, username, password="a password of mine"):
        form = urllib.parse.urlencode({"invite": code, "username": username, "password": password, "again": password}).encode()
        return urllib.request.urlopen(urllib.request.Request(JOIN, form), timeout=30).read().decode()

    def log_in(name, password):
        return http("POST", HS + "/_matrix/client/v3/login", {"type": "m.login.password", "identifier": {"type": "m.id.user", "user": name}, "password": password})[1]

    try:
        start(sys.executable, "-m", "tests.e2e.fake_discord")
        server = start(TUWUNEL, "-c", str(tmp / "tuwunel.toml"))
        eventually(lambda: http("GET", HS + "/_matrix/client/versions")[0] == 200, "Tuwunel start")
        register("alice", "correct horse battery", True)
        service = start(dashboard, **env)

        # ---- before the button
        eventually(lambda: status()["step"].startswith("Ready"), "accounts prepared")
        ok("dashboard needs the password", http("GET", DASH)[0] == 401)
        ok("changes need the dashboard's own header", http("POST", DASH + "bridge", {}, {"Authorization": auth["Authorization"]})[0] == 403)
        ok("transactions need the homeserver's token", http("PUT", "http://127.0.0.1:8090/_matrix/app/v1/transactions/1", {"events": []})[0] == 403)
        page, back = join_page(fake.CAROL)
        ok("Carol is offered her Discord username", "@carol:example.org" in page, page[-900:])
        ok("Discord's access is thrown away at once", http("GET", fake.BASE + "/test/revoked")[1] is True)
        ok("a stolen callback link is useless", "ticket" not in http("GET", back)[1])
        ok("short and mistyped passwords are caught", "at least 12" in choose_password(page, "short") and "different" in choose_password(page, "long enough pass", "something else"))
        ok("she chooses a password", "account is ready" in choose_password(page, "carols own password"))
        ok("a ticket works once", "too long" in choose_password(page, "someone elses password"))
        carol = log_in("carol", "carols own password")
        ok("and logs in with it, without Discord", carol.get("user_id") == "@carol:example.org", carol)
        flows = [f["type"] for f in http("GET", HS + "/_matrix/client/v3/login")[1]["flows"]]
        ok("Discord isn't a way to log in", "m.login.sso" not in flows, flows)
        again, _ = join_page(fake.CAROL)
        ok("proving it again can't change her password", "already have an account" in again and "ticket" not in again)
        stranger, _ = join_page(fake.user(999, "Mallory"))
        ok("a Discord account from elsewhere gets nothing", "isn't a member" in stranger and "ticket" not in stranger)
        ok("the dashboard shows who joined", status()["joined"] == ["Carol"], status()["joined"])

        # ---- the import, interrupted by a crash
        http("POST", DASH + "bridge", {"mode": "ghosts"}, auth)
        eventually(lambda: status()["copied"] > 60, "messages flowing")
        service.kill()
        service.wait()
        service = start(dashboard, **env)
        s = eventually(lambda: (x := status())["phase"] == "done" and x, "import finished", 240)
        ok("no errors", not s["error"], s["error"])

        login = {"type": "m.login.password", "identifier": {"type": "m.id.user", "user": "alice"}, "password": "correct horse battery"}
        alice = http("POST", HS + "/_matrix/client/v3/login", login)[1]["access_token"]

        def api(method, path, body=None, token=None):
            return http(method, HS + "/_matrix/client/v3" + path, body, {"Authorization": f"Bearer {token or alice}"})

        import sqlite3
        kv = dict(sqlite3.connect(f"file:{tmp}/dashboard.db?mode=ro", uri=True).execute("select k, v from kv").fetchall())
        bot = stack.secrets.discord_as_token
        q = urllib.parse.quote
        room = {n: kv["room:" + i] for n, i in dict(cat=fake.CAT, general=fake.GENERAL, news=fake.NEWS, secret=fake.SECRET, help=fake.FORUM, lounge=fake.VOICE, hidden=fake.HIDDEN).items()}

        def history(name):
            events, frm = [], ""
            while True:
                page = api("GET", f"/rooms/{q(room[name])}/messages?dir=f&limit=100{frm}", token=bot)[1]
                events += [e for e in page["chunk"] if e["type"] == "m.room.message"]
                if "end" not in page or not page["chunk"]:
                    return events
                frm = "&from=" + q(page["end"])

        def state(name):
            return {(e["type"], e["state_key"]): e["content"] for e in api("GET", f"/rooms/{q(room[name])}/state", token=bot)[1]}

        def joined(name):
            return {k for (t, k), c in state(name).items() if t == "m.room.member" and c["membership"] == "join"} - {"@dashboard-bot:example.org"}

        g = history("general")
        bodies = [e["content"]["body"] for e in g]
        ok("every message arrives once, in order, despite the crash", bodies[:250] == [f"message {i}" for i in range(250)], bodies[:5])
        ok("messages come from their authors", [e["sender"] for e in g[:3]] == ["@ann:example.org", "@bob:example.org", "@carol:example.org"])
        ok("with the original time", g[5]["origin_server_ts"] == fake.START + 1005 * 60000, g[5]["origin_server_ts"])
        rich = next(e for e in g if e["content"]["body"].startswith("**hi**"))["content"]
        ok("formatting, mentions, channels, emoji", all(x in rich["formatted_body"] for x in (
            "<strong>hi</strong>", 'matrix.to/#/@bob:example.org">Bobby</a>', room["news"], "data-mx-emoticon", "&lt;script&gt;")), rich)
        reply = next(e for e in g if e["content"]["body"] == "a reply")["content"]
        ok("replies point at the original", reply["m.relates_to"]["m.in_reply_to"]["event_id"] == g[0]["event_id"])
        threaded = next(e for e in g if e["content"]["body"] == "in the thread")["content"]
        ok("threads hang off their message", threaded["m.relates_to"]["event_id"] == g[1]["event_id"], threaded)
        ok("images", any(e["content"].get("url", "").startswith("mxc://") and e["content"]["msgtype"] == "m.image" for e in g))
        ok("webhook embeds", "**Build**\npassed" in bodies, bodies[-8:])
        ok("too large files leave a note", any("huge.zip could not" in b for b in bodies))
        h = history("help")
        ok("forum posts become threads", h[0]["content"]["body"] == "**Need help**\nHow do I?" and h[1]["content"]["m.relates_to"]["event_id"] == h[0]["event_id"], h)
        ok("private threads stay out", not any("private thread" in e["content"]["body"] for e in h))

        members = {"@ann:example.org", "@bob:example.org", "@carol:example.org", "@alice-4:example.org"}
        ok("open channels have every member, and nobody who left", joined("general") == members, joined("general"))
        ok("private channel: only VIP and owner", joined("secret") == {"@ann:example.org", "@carol:example.org"}, joined("secret"))
        ok("private channel is invite only", state("secret")[("m.room.join_rules", "")]["join_rule"] == "invite")
        ok("open channels can be joined from the space", state("general")[("m.room.join_rules", "")]["join_rule"] == "restricted")
        pl = lambda n: state(n)[("m.room.power_levels", "")]
        ok("roles become power levels", pl("general")["users"] == {"@ann:example.org": 100, "@bob:example.org": 50, "@alice:example.org": 100}, pl("general"))
        ok("read-only channel", (pl("news")["users_default"], pl("news")["events_default"]) == (0, 1))
        ok("topic restored", state("general")[("m.room.topic", "")]["topic"] == "About general", state("general")[("m.room.topic", "")])
        ok("channels sit in their category", ("m.space.child", room["general"]) in state("cat"))
        room["space"] = kv["space"]
        ok("emoji pack", "cat" in state("space")[("im.ponies.room_emotes", "discord0")]["images"])
        ok("bot without access is reported", next(c for c in s["channels"] if c["name"] == "hidden")["state"] == "bot has no access")

        ct = carol["access_token"]
        say = lambda n, who, i: api("PUT", f"/rooms/{q(room[n])}/send/m.room.message/{i}", {"msgtype": "m.text", "body": "hello"}, who)[0]
        ok("Carol can talk in #general", say("general", ct, "a") == 200)
        ok("Carol can't talk in #news", say("news", ct, "b") == 403)
        sync = api("GET", "/sync?timeout=0", token=ct)[1]
        unread = sum(r["unread_notifications"].get("notification_count", 0) for r in sync["rooms"]["join"].values())
        ok("Carol isn't greeted by old unread messages", unread == 0, unread)
        choose_password(join_page(fake.BOB)[0], "bobs own password")
        bob = log_in("bob", "bobs own password")
        ok("Bob joins later and gets the account with his history", bob.get("user_id") == "@bob:example.org", bob)
        ok("a Discord user can't take over a name that is in use", kv["user:4"] == "@alice-4:example.org", kv["user:4"])
        http("POST", fake.BASE + "/test/member", fake.user(5, "Eve"))
        ok("someone new on Discord can still join", "account is ready" in choose_password(join_page(fake.user(5, "Eve"))[0], "eves own password"))
        ok("and is let into the channels their roles allow", eventually(lambda: "@eve:example.org" in joined("secret") & joined("general"), "eve"))

        # ---- roles keep working on Matrix
        code = http("POST", DASH + "roles", {"user": "@carol:example.org", "roles": []}, auth)[0]
        ok("taking VIP away closes #secret", code == 204 and eventually(lambda: "@carol:example.org" not in joined("secret"), "kick"))
        http("POST", DASH + "roles", {"user": "@alice-4:example.org", "roles": ["1003", "1002"]}, auth)
        ok("giving it opens it", eventually(lambda: "@alice-4:example.org" in joined("secret"), "join"))
        ok("and Mod gives moderator power", eventually(lambda: pl("general")["users"].get("@alice-4:example.org") == 50, "power"))
        ok("Bob can't hand out roles", api("PUT", f"/rooms/{q(room['space'])}/state/chat.discord.member/bob:example.org", {"roles": ["1001"]}, bob["access_token"])[0] == 403)

        # ---- pressing the button again only adds what is new
        before = len(history("general"))
        http("POST", fake.BASE + "/test/message", {"n": 5000, "content": "late"})
        http("POST", DASH + "bridge", {"mode": "ghosts"}, auth)
        eventually(lambda: status()["phase"] == "done" and history("general")[-1]["content"]["body"] == "late", "second run")
        ok("a second run copies only new messages", len(history("general")) == before + 1)
        ok("and keeps role changes made on Matrix", "@alice-4:example.org" in joined("secret") and "@carol:example.org" not in joined("secret"))

        # ---- invite links and closing the door to Discord
        def invite(**k):
            return http("POST", DASH + "invites", k, auth)[1]["code"]

        ok("inviting needs the password", http("POST", DASH + "invites", {}, {"X-Dashboard": "1"})[0] == 401)
        code = invite(note="Frank", uses=1, days=7)
        ok("an invite link shows a sign-up form", "Pick a username" in http("GET", f"{JOIN}?invite={code}")[1])
        ok("bad names are refused", all("A username is" in use_invite(code, n) for n in ("x", "12345", "a b", "<b>")))
        ok("taken names are refused", "taken" in use_invite(code, "carol") and "taken" in use_invite(code, "Alice"))
        ok("Frank gets his account", "account is ready" in use_invite(code, "Frank"))
        ok("and logs in", log_in("frank", "a password of mine").get("user_id") == "@frank:example.org")
        ok("he sees the open channels, not the private one", eventually(lambda: "@frank:example.org" in joined("general"), "frank") and "@frank:example.org" not in joined("secret"))
        ok("the link worked once", "already used" in use_invite(code, "greta") and "already used" in http("GET", f"{JOIN}?invite={code}")[1])
        ok("expired links don't work", "already used" in use_invite(invite(days=0), "greta"))
        code = invite()
        http("POST", DASH + "invites/revoke", {"code": code}, auth)
        ok("deleted links don't work", "already used" in use_invite(code, "greta"))
        ok("made-up links don't work", "already used" in use_invite("0" * 32, "greta"))

        page, _ = join_page(fake.ANN)
        http("POST", DASH + "discord-join", {"open": False}, auth)
        ok("closed: no more joining through Discord", "need an invite" in http("GET", JOIN)[1] and "need an invite" in http("GET", JOIN + "discord")[1])
        ok("not even with a form that is already open", "account is ready" not in choose_password(page, "anns own password"))
        ok("invite links still work", "account is ready" in use_invite(invite(uses=5), "greta"))
        http("POST", DASH + "discord-join", {"open": True}, auth)
        ok("reopened, Ann can still come", "account is ready" in choose_password(page, "anns own password"))

        # ---- the update panel only leaves a request for the host
        request = paths.control_dir / "request"
        ok("only known requests", http("POST", DASH + "update", {"do": "rm"}, auth)[0] == 400 and not request.exists())
        ok("asking for an update", http("POST", DASH + "update", {"do": "update"}, auth)[0] == 204 and request.read_text() == "update")
        (paths.control_dir / "status.json").write_text(json.dumps({"current": "v1.0.0", "available": {"version": "v1.1.0"}}))
        ok("the dashboard shows the new version", status()["update"]["available"]["version"] == "v1.1.0")

        # ---- without the bot, and without ever having had Discord
        http("POST", DASH + "discord-join", {"open": False}, auth)
        service.kill()
        service.wait()
        service = start(dashboard, **{**env, "DISCORD_TOKEN": "revoked"})
        s = eventually(lambda: (x := status())["step"] == "Done" and x, "restart")
        time.sleep(2)
        ok("closed and done, it runs without the bot", status()["error"] == "" and status()["server"] == "Friends", s)
        http("POST", DASH + "roles", {"user": "@frank:example.org", "roles": ["1003"]}, auth)
        ok("and roles still work", eventually(lambda: "@frank:example.org" in joined("secret"), "role"))
        service.kill()
        service.wait()
        service = start(dashboard, **{k: v for k, v in env.items() if k not in ("DISCORD_SERVER", "DISCORD_TOKEN", "DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET")}
                        | {"DATABASE": f"{tmp}/plain.db", "DISCORD_SERVER": ""})
        s = eventually(status, "plain start")
        ok("without Discord there is no Discord section", (s["discord"], s["discord_open"], s["server"]) == (False, False, "example.org"), s)
        ok("and the import can't be started", http("POST", DASH + "bridge", {"mode": "ghosts"}, auth)[0] == 400)
        ok("inviting works", "account is ready" in use_invite(invite(uses=1), "henry"))

        # ---- backup, as `just backup` does it
        server.send_signal(12)
        eventually(lambda: any(p.name.isdigit() for p in (tmp / "backup/meta").glob("*")), "database backup")
        ok("online database backup", True)
        env2 = {"TUWUNEL_SERVER_NAME": "example.org", "TUWUNEL_DATABASE_PATH": f"{tmp}/restored", "TUWUNEL_DATABASE__BACKUP__PATH": f"{tmp}/backup"}
        for user_name, good in (("alice", True), ("nobody", False)):
            p = subprocess.run([TUWUNEL, *restore_command(f"users list-joined-rooms {user_name}")], env={**os.environ, **env2}, capture_output=True, text=True, timeout=120)
            ok(f"restore check {'passes for the admin' if good else 'fails for a missing user'}", (p.returncode == 0) == good, (p.stdout + p.stderr)[-600:])
    finally:
        for p in procs:
            p.kill()
        print(f"log: {tmp}/log")


if __name__ == "__main__":
    main(Path(tempfile.mkdtemp(prefix="matrix-e2e-")))
    print(f"{sum(results)}/{len(results)} passed")
    sys.exit(0 if results and all(results) else 1)
