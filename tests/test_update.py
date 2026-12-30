"""Updating for real: a git repository with two releases, and stand-ins for podman and systemctl."""

import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from installer import images, offsite, update
from installer.config import Paths, Stack
from installer.render import REPO_DIR, render_all

from .test_stack import make_stack

# Every container is healthy, except that Tuwunel is broken while the file "broken" exists and v1.1.0 is checked out.
PODMAN = """#!/bin/sh
echo "podman $*" >> "$LOG"
if [ "$1" = inspect ]; then
    if [ -e "$BROKEN" ] && [ "$(git -C "$CHECKOUT" describe --tags)" = v1.1.0 ]; then echo "exited|"; else echo "running|healthy"; fi
fi
"""
SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$LOG"
"""


class UpdateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        origin, self.checkout = self.tmp / "origin", self.tmp / "checkout"
        origin.mkdir()
        subprocess.run(["cp", "-r", *(str(REPO_DIR / d) for d in ("installer", "templates")), str(origin)], check=True)
        self.git(origin, "init", "-q", "-b", "main")
        (origin / ".gitignore").write_text("__pycache__/\n")
        self.release(origin, "v1.0.0")
        self.git(self.tmp, "clone", "-q", str(origin), str(self.checkout))
        # The new release adds a unit.
        (origin / "templates/systemd/matrix-new.timer").write_text("[Timer]\nOnBootSec=1\n")
        self.release(origin, "v1.1.0")

        fakes = self.tmp / "bin"
        fakes.mkdir()
        for name, script in (("podman", PODMAN), ("systemctl", SYSTEMCTL)):
            (fakes / name).write_text(script)
            (fakes / name).chmod(0o755)
        self.log, self.broken = self.tmp / "log", self.tmp / "broken"
        self.log.touch()
        env = {"PATH": f"{fakes}:{os.environ['PATH']}", "LOG": str(self.log), "BROKEN": str(self.broken),
               "CHECKOUT": str(self.checkout), "MATRIX_STACK_HOME": str(self.tmp / "home")}
        self.paths = Paths(home=self.tmp / "home")
        make_stack().save(self.paths)
        render_all(make_stack(), self.paths)
        self.release_info = {"version": "v1.1.0", "notes": "Better", "url": "https://x"}
        self.restored = []
        for patch in (mock.patch.dict(os.environ, env), mock.patch.object(update, "REPO_DIR", self.checkout),
                      mock.patch.object(update, "newest", lambda: self.release_info), mock.patch.object(update, "HEALTHY_FOR", 0.05),
                      mock.patch.object(update, "HEALTHY_WITHIN", 1), mock.patch.object(update, "backup", self.fake_backup),
                      mock.patch.object(update, "verify", lambda d: None), mock.patch("builtins.print"),
                      mock.patch.object(update, "restore", lambda p, d, restore_config: self.restored.append((self.version(), restore_config)))):
            patch.start()
            self.addCleanup(patch.stop)

    def git(self, cwd, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()

    def release(self, repo, version):
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", version)
        self.git(repo, "tag", "-am", version, version)

    def fake_backup(self, paths):
        with self.log.open("a") as f:
            f.write("BACKUP\n")
        return self.tmp / "saved"

    def version(self):
        return self.git(self.checkout, "describe", "--tags")

    def order(self, *marks):
        text = self.log.read_text()
        places = [text.index(m) for m in marks]
        self.assertEqual(places, sorted(places), text)

    def test_a_good_release_is_installed(self):
        self.assertEqual(update.handle(self.paths, "update"), 0, update.read_status(self.paths))
        self.assertEqual(self.version(), "v1.1.0")
        self.assertTrue((self.paths.systemd_dir / "matrix-new.timer").exists())
        self.assertEqual(self.restored, [])
        # Everything is downloaded before the chat goes offline, and saved before anything is switched.
        self.order("podman pull", "podman build", "stop matrix-caddy.socket", "BACKUP", "daemon-reload", "start matrix-tuwunel")
        s = update.read_status(self.paths)
        self.assertEqual((s["running"], s["error"], s["current"], s["available"], s["result"]), (False, "", "v1.1.0", None, "Updated to v1.1.0."))

    def test_a_broken_release_is_undone(self):
        self.broken.touch()
        self.assertEqual(update.handle(self.paths, "update"), 1)
        self.assertEqual(self.version(), "v1.0.0")
        self.assertEqual(self.restored, [("v1.0.0", True)])  # by the old code, with the old settings
        s = update.read_status(self.paths)
        self.assertFalse(s["running"])
        self.assertIn("v1.1.0 was undone, nothing was lost", s["error"])
        self.assertEqual(s["available"]["version"], "v1.1.0")

    def test_a_failed_backup_stops_the_update_and_the_chat_comes_back(self):
        with mock.patch.object(update, "backup", side_effect=update.BackupError("disk full")):
            self.assertEqual(update.handle(self.paths, "update"), 1)
        self.assertEqual(self.version(), "v1.0.0")
        self.order("stop matrix-caddy.socket", "start matrix-caddy.socket")
        self.assertIn("disk full", update.read_status(self.paths)["error"])

    def test_nothing_happens_when_up_to_date_or_changed_by_hand(self):
        (self.checkout / "installer/render.py").write_text("# hacked")
        self.assertEqual(update.handle(self.paths, "update"), 1)
        self.assertIn("changed by hand", update.read_status(self.paths)["error"])
        self.git(self.checkout, "checkout", "-q", ".")
        self.release_info = {"version": "v1.0.0", "notes": "", "url": ""}
        self.assertEqual(update.handle(self.paths, "update"), 0)
        self.assertNotIn("BACKUP", self.log.read_text())

    def test_the_dashboard_can_only_ask_for_known_things(self):
        for word, called in (("check", ["check"]), ("update", ["update"]), ("update; rm -rf /", []), ("", [])):
            (self.paths.control_dir / "request").write_text(word)
            with mock.patch.object(update, "handle", side_effect=lambda p, w: 0) as handle:
                update.main(["--requested"])
            self.assertEqual([c.args[1] for c in handle.call_args_list], called)
            self.assertFalse((self.paths.control_dir / "request").exists())  # or systemd would start us forever

    def test_versions(self):
        for new, old, newer in (("v1.10.0", "v1.9.9", True), ("v1.2.0", "v1.2.0", False), ("v1.1.0", "v1.2.0", False),
                                ("v1.2.0", "v1.2.0-3-gabc", False), ("v1.0.0", "d988677", True), ("nightly", "v1.0.0", False)):
            self.assertEqual(update.is_newer(new, old), newer, (new, old))


class ImagesTest(unittest.TestCase):
    def test_pinned_images_are_used_by_digest(self):
        entry = {"tag": "ghcr.io/a/b:v1", "digest": ""}
        self.assertEqual(images.reference(entry), "ghcr.io/a/b:v1")
        self.assertEqual(images.reference({**entry, "digest": "sha256:0"}), "ghcr.io/a/b@sha256:0")

    def test_digest_lookup_with_an_anonymous_token(self):
        class Registry(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_HEAD(self):
                ok = self.headers["Authorization"] == "Bearer tok" and self.path == "/v2/a/b/manifests/v1"
                self.send_response(200 if ok else 401)
                if ok:
                    self.send_header("Docker-Content-Digest", "sha256:" + "ab" * 32)
                else:
                    self.send_header("WWW-Authenticate", f'Bearer realm="http://{self.headers["Host"]}/token",service="s"')
                self.end_headers()
            def do_GET(self):
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"token": "tok"} if "repository%3Aa%2Fb%3Apull" in self.path else {}).encode())
        server = HTTPServer(("127.0.0.1", 0), Registry)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.assertEqual(images.digest(f"127.0.0.1:{server.server_port}/a/b:v1", "http"), "sha256:" + "ab" * 32)


# Runs restic itself where podman would run its image, translating the mounted folders.
RESTIC = """#!/usr/bin/env python3
import os, subprocess, sys
args, mounts, env = sys.argv[1:], [], dict(os.environ)
while args and not args[0].endswith("restic/restic:latest") and "restic/restic@" not in args[0]:
    word = args.pop(0)
    if word == "-v": mounts.append(args.pop(0).split(":")[:2])
    if word == "--env-file": env |= dict(l.rstrip("\\n").split("=", 1) for l in open(args.pop(0)))
args.pop(0)
for host, inside in mounts:
    if inside == "/backup":  # restic must see the fixed path, so link it
        if os.path.islink("/backup"): os.unlink("/backup")
        os.symlink(host, "/backup"); args = [a if a != "/backup" else "/backup/" for a in args]
    elif host.startswith("/"): args = [a.replace(inside, host) for a in args]
sys.exit(subprocess.run([os.environ["RESTIC"], *args], env=env).returncode)
"""


@unittest.skipUnless(os.environ.get("RESTIC") and os.environ.get("OFFSITE_REPO"), "set RESTIC and OFFSITE_REPO to test off-site copies")
class OffsiteTest(unittest.TestCase):
    def test_copies_are_encrypted_and_come_back(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / "bin").mkdir()
            (tmp / "bin/podman").write_text(RESTIC)
            (tmp / "bin/podman").chmod(0o755)
            paths = Paths(home=tmp / "home")
            stack = make_stack(offsite_repository=os.environ["OFFSITE_REPO"], offsite_password="pw")
            stack.save(paths)
            if key := os.environ.get("OFFSITE_SSH"):
                subprocess.run(["cp", "-r", key, str(offsite.ssh_dir(paths))], check=True)
            saved = tmp / "20260101T000000Z"
            saved.mkdir()
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}/bin:{os.environ['PATH']}"}):
                offsite.connect(paths, stack)
                for content in ("one", "two"):
                    (saved / "stack.json").write_text(content)
                    offsite.push(paths, stack, saved)
                offsite.connect(paths, stack)  # a second time must not wipe it
                offsite.fetch(paths, stack, tmp / "back")
                with self.assertRaises(offsite.OffsiteError):
                    offsite.fetch(paths, make_stack(offsite_repository=stack.offsite_repository, offsite_password="wrong"), tmp / "no")
            self.assertEqual((tmp / "back/backup/stack.json").read_text(), "two")


class RecoverySheetTest(unittest.TestCase):
    def test_it_has_everything_needed(self):
        sheet = offsite.recovery_sheet(make_stack(offsite_repository="s3:https://e/b", offsite_password="PW", offsite_key_id="ID", offsite_key_secret="SEC"))
        for part in ("s3:https://e/b", "PW", "ID", "SEC", "--restore"):
            self.assertIn(part, sheet)

    def test_blank_settings_can_reach_the_storage(self):
        self.assertEqual(Stack.blank(offsite_repository="r", offsite_password="p").offsite_repository, "r")
