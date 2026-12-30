"""A small Discord look-alike for the end-to-end test: REST API, CDN and OAuth."""

import json
import re
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EPOCH = 1420070400000
VIEW, SEND, ADMIN, MANAGE_MESSAGES = 1 << 10, 1 << 11, 1 << 3, 1 << 13
START = 1600000000000  # September 2020


def snow(n):
    """The ID of something created n minutes after START."""
    return str((START + n * 60000 - EPOCH) << 22)


def user(i, name, **k):
    return {"id": str(i), "username": name.lower(), "global_name": name, "avatar": "abc" if i == 1 else None, **k}


ANN, BOB, CAROL, DAVE = (user(i, n) for i, n in ((1, "Ann"), (2, "Bob"), (3, "Carol"), (4, "Dave")))
DAVE["username"] = "alice"  # the homeserver admin already has that name
GONE, HOOK, BOT = user(50, "Gone"), user(60, "Hook", bot=True), user(70, "Importer", bot=True)
ROLES = [("1000", "@everyone", VIEW | SEND), ("1001", "Admin", ADMIN), ("1002", "Mod", MANAGE_MESSAGES), ("1003", "VIP", 0)]
MEMBERS = [(ANN, []), (BOB, ["1002"]), (CAROL, ["1003"]), (DAVE, []), (BOT, ["1001"])]


def over(i, allow=0, deny=0):
    return {"id": i, "type": 0, "allow": str(allow), "deny": str(deny)}


def channel(i, kind, name, pos, parent=None, overwrites=(), last=None):
    return {"id": i, "type": kind, "name": name, "position": pos, "parent_id": parent, "topic": f"About {name}",
            "permission_overwrites": list(overwrites), "last_message_id": last}


CAT, GENERAL, NEWS, SECRET, FORUM, VOICE, HIDDEN = (snow(i) for i in range(1, 8))
CHANNELS = [
    channel(CAT, 4, "Main", 0), channel(GENERAL, 0, "general", 1, CAT, last=snow(1300)),
    channel(NEWS, 5, "news", 2, CAT, [over("1000", deny=SEND)], snow(2000)),
    channel(SECRET, 0, "secret", 3, None, [over("1000", deny=VIEW), over("1003", allow=VIEW)], snow(3000)),
    channel(FORUM, 15, "help", 4), channel(VOICE, 2, "Lounge", 0), channel(HIDDEN, 0, "hidden", 9),
]


def msg(n, author, content="", **k):
    return {"id": snow(n), "type": 0, "author": author, "content": content, "attachments": [], "embeds": [], "mentions": [], **k}


BASE = "http://127.0.0.1:9000"
THREAD, POST, LOCKED = snow(1001), snow(4000), snow(4100)
MESSAGES = {
    GENERAL: [msg(1000 + i, [ANN, BOB, CAROL][i % 3], f"message {i}") for i in range(250)] + [
        msg(1250, ANN, f"**hi** <@2> see <#{NEWS}> <:cat:777> <script>x</script>", mentions=[{**BOB, "member": {}}]),
        msg(1251, BOB, "a reply", type=19, message_reference={"message_id": snow(1000)}),
        msg(1252, GONE, "I left this server"),
        msg(1253, HOOK, "", embeds=[{"type": "rich", "title": "Build", "description": "passed"}]),
        msg(1254, CAROL, "", attachments=[{"filename": "cat.png", "url": BASE + "/cdn/file.png", "size": 8, "content_type": "image/png", "width": 1, "height": 1}]),
        msg(1255, DAVE, "", type=7),
        msg(1256, ANN, "", attachments=[{"filename": "huge.zip", "url": BASE + "/cdn/file.png", "size": 1 << 40}]),
    ],
    NEWS: [msg(2000, DAVE, "written before the channel was read-only")],
    SECRET: [msg(3000, GONE, "secret from someone who left"), msg(3001, CAROL, "secret from a VIP")],
    VOICE: [],
    THREAD: [msg(1001, BOB, "", type=21), msg(1300, CAROL, "in the thread")],
    POST: [msg(4000, DAVE, "How do I?"), msg(4001, ANN, "Like this")],
    LOCKED: [msg(4100, ANN, "private thread")],
}


def thread(i, name, parent, kind=11):
    return {"id": i, "name": name, "parent_id": parent, "type": kind, "last_message_id": i,
            "thread_metadata": {"archive_timestamp": "2020-10-01T00:00:00+00:00"}}


def member_list():
    return [{"user": u, "nick": "Bobby" if u is BOB else None, "roles": r} for u, r in MEMBERS]


state = {"limited": False, "login": ANN, "requests": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, body, status=200, headers=(), kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for k, v in (("Content-Type", kind), ("Content-Length", str(len(data))), *headers):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/test/login":
            state["login"] = json.loads(body)
            return self.reply({})
        if self.path == "/test/message":
            MESSAGES[GENERAL].append(msg(**json.loads(body), author=DAVE))
            return self.reply({})
        if self.path == "/test/member":
            MEMBERS.append((json.loads(body), ["1003"]))
            return self.reply({})
        state["revoked"] = self.path.endswith("/revoke")
        self.reply({"access_token": "t", "token_type": "Bearer", "expires_in": 600, "scope": "identify"})

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        path = url.path
        if path == "/authorize":
            back = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": "c", "state": q["state"]})
            return self.reply({}, 302, [("Location", back)])
        if path == "/test/revoked":
            return self.reply(state.get("revoked"))
        if path.startswith("/cdn/"):
            return self.reply(b"\x89PNG\r\n\x1a\n", kind="image/png")
        if path == "/api/users/@me" and self.headers["Authorization"] == "Bearer t":
            return self.reply(state["login"])
        if self.headers["Authorization"] != "Bot bottoken":
            return self.reply({}, 401)
        path = path.removeprefix("/api")
        if m := re.fullmatch(r"/channels/(\d+)/messages", path):
            if not state["limited"]:
                state["limited"] = True
                return self.reply({}, 429, [("Retry-After", "0.2")])
            if m[1] not in MESSAGES:
                return self.reply({}, 403)
            page = [x for x in MESSAGES[m[1]] if int(x["id"]) > int(q["after"])][: int(q["limit"])]
            return self.reply(page[::-1])  # newest first, like Discord
        if m := re.fullmatch(r"/guilds/1000/members/(\d+)", path):
            found = [x for x in member_list() if x["user"]["id"] == m[1]]
            return self.reply(found[0]) if found else self.reply({}, 404)
        if m := re.fullmatch(r"/channels/(\d+)/threads/archived/public", path):
            found = [t for t in (thread(THREAD, "side talk", GENERAL),) if t["parent_id"] == m[1]]
            return self.reply({"threads": found, "has_more": False})
        self.reply({
            "/applications/@me": {"id": "4242", "flags": (1 << 15) | (1 << 19)},
            "/guilds/1000": {"id": "1000", "name": "Friends", "owner_id": "1", "icon": "ico", "description": None,
                             "roles": [{"id": i, "name": n, "color": 0, "position": p, "permissions": str(b)}
                                       for p, (i, n, b) in enumerate(ROLES)],
                             "emojis": [{"id": "777", "name": "cat", "animated": False}]},
            "/guilds/1000/members": member_list(),
            "/guilds/1000/channels": CHANNELS,
            "/guilds/1000/threads/active": {"threads": [thread(POST, "Need help", FORUM), thread(LOCKED, "psst", FORUM, 12)]},
        }[path])


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9000), Handler).serve_forever()
