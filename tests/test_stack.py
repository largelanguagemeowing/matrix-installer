import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from installer.checks import Status, check_dns, check_journal, reachable_per_family, check_unprivileged_ports
from installer.config import Paths, Secrets, Stack
from installer.backup import prune
from installer.notify import backup_problem, parse_inspect, format_health
from installer.publicip import sync
from installer.render import livekit_ip_config
from installer.waitcert import cert_dir
from installer.notify import Finding, fingerprint, format_report, parse_trivy, plan_message
from installer import discord, services
from installer.dns import instructions
from installer.provision import read_password_file
from installer.wizard import ask
from installer.egress import ruleset
from installer.render import render_all

GENERATOR = Path("/usr/lib/systemd/system-generators/podman-system-generator")


def make_stack(**over) -> Stack:
    base = dict(
        server_name="example.com", matrix_host="matrix.example.com", chat_host="chat.example.com",
        rtc_host="rtc.example.com", acme_email="a@example.com", admin_user="alice",
        serve_apex_wellknown=True, secrets=Secrets.generate(),
    )
    return Stack(**{**base, **over})


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = Paths(home=Path(self.tmp.name))

    def test_renders_everything_without_leftover_placeholders(self):
        files = render_all(make_stack(), self.paths)
        self.assertGreaterEqual(len(files), 25)
        for f in files:
            self.assertNotIn("${", f.read_text(), f.name)

    def test_secret_files_are_private(self):
        render_all(make_stack(), self.paths)
        self.assertEqual((self.paths.conf_dir / "tuwunel.toml").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.paths.conf_dir.stat().st_mode & 0o777, 0o700)

    def test_apex_block_only_when_requested(self):
        render_all(make_stack(serve_apex_wellknown=False), self.paths)
        caddy = (self.paths.conf_dir / "Caddyfile").read_text()
        self.assertNotIn("example.com {", caddy.replace("matrix.example.com {", "").replace("chat.example.com {", "").replace("rtc.example.com {", ""))

    def test_admin_api_not_proxied_and_wellknown_advertises_livekit(self):
        render_all(make_stack(), self.paths)
        caddy = (self.paths.conf_dir / "Caddyfile").read_text()
        self.assertIn("handle /_matrix/* {", caddy)
        self.assertIn("handle /admin/* {", caddy)
        self.assertIn("https://matrix.example.com/livekit/jwt", caddy)
        self.assertIn('"m.server": "matrix.example.com:443"', caddy)

    def test_ssrf_containment(self):
        render_all(make_stack(), self.paths)
        q = self.paths.quadlet_dir
        net = lambda name: [l for l in (q / name).read_text().splitlines() if l.startswith("Network=")]
        self.assertEqual(net("matrix-jwt.container"), ["Network=matrix-jwt.network"])
        self.assertIn("alias=matrix.example.com,alias=rtc.example.com", " ".join(net("matrix-caddy.container")))
        # Tuwunel refuses private addresses by default; nothing may switch that off
        self.assertNotIn("ip_range_denylist", (self.paths.conf_dir / "tuwunel.toml").read_text())

    def test_jwt_can_resolve_every_name_it_validates_tokens_against(self):
        for apex in (True, False):
            with tempfile.TemporaryDirectory() as d:
                paths = Paths(home=Path(d))
                render_all(make_stack(serve_apex_wellknown=apex), paths)
                caddy = (paths.quadlet_dir / "matrix-caddy.container").read_text()
                jwt_net = [l for l in caddy.splitlines() if l.startswith("Network=matrix-jwt.network")][0]
                self.assertIn("alias=matrix.example.com", jwt_net)
                self.assertIn("alias=rtc.example.com", jwt_net)
                self.assertEqual("alias=example.com" in jwt_net, apex)
                # LiveKit's webhook URL must resolve on the network LiveKit is on
                self.assertIn("Network=matrix.network:alias=matrix.example.com", caddy)
                lk = (paths.conf_dir / "livekit.yaml").read_text()
                self.assertIn("https://matrix.example.com/livekit/jwt/sfu_webhook", lk)

    def test_pinniped_config_is_valid_json(self):
        render_all(make_stack(), self.paths)
        cfg = json.loads((self.paths.conf_dir / "pinniped-config.json").read_text())
        self.assertEqual(cfg["homeserverList"], ["example.com"])

    def test_stack_roundtrip_keeps_secrets(self):
        stack = make_stack()
        stack.save(self.paths)
        self.assertEqual(Stack.load(self.paths), stack)

    @unittest.skipUnless(GENERATOR.exists(), "podman quadlet generator not installed")
    def test_quadlets_pass_podman_generator(self):
        stack = make_stack(own_dns=True, public_ipv4="203.0.113.7")
        render_all(stack, self.paths)
        env = {**os.environ, "HOME": self.tmp.name, "XDG_CONFIG_HOME": f"{self.tmp.name}/.config"}
        proc = subprocess.run([str(GENERATOR), "--user", "--dryrun"], env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("unsupported", proc.stderr.lower())
        for unit in ("matrix-tuwunel", "matrix-pinniped", "matrix-caddy"):
            self.assertIn(f"{unit}.service", proc.stdout)


class OperationsTest(unittest.TestCase):
    def test_container_health_parsing(self):
        self.assertIsNone(parse_inspect("c", "running|healthy"))
        self.assertIsNone(parse_inspect("c", "running|"))  # no health check defined
        self.assertEqual(parse_inspect("c", "running|unhealthy"), "c is unhealthy")
        self.assertEqual(parse_inspect("c", "exited|"), "c is exited")
        self.assertEqual(parse_inspect("c", "|"), "c is missing")

    def test_backup_freshness(self):
        self.assertIn("no backup", backup_problem(None, 1000))
        self.assertIsNone(backup_problem(1000, 1000 + 35 * 3600))
        self.assertIn("37h old", backup_problem(1000, 1000 + 37 * 3600))

    def test_recovery_message_when_no_problems(self):
        self.assertIn("recovered", format_health([]))
        self.assertIn("• x", format_health(["x"]))

    def test_prune_keeps_the_newest(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            for name in ("20260101T000000Z", "20260102T000000Z", "20260103T000000Z"):
                (paths.backup_dir / name).mkdir(parents=True)
            self.assertEqual([p.name for p in prune(paths, 2)], ["20260101T000000Z"])
            self.assertEqual(sorted(p.name for p in paths.backup_dir.iterdir()), ["20260102T000000Z", "20260103T000000Z"])

    def test_livekit_reads_the_certificate_caddy_writes(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            render_all(make_stack(), paths)
            lk = (paths.quadlet_dir / "matrix-livekit.container").read_text()
            host_dir = cert_dir(paths.caddy_data_dir, "rtc.example.com")
            self.assertIn(f"Volume={host_dir}:/certs:ro", lk)  # same path waitcert and the mount agree on
            self.assertIn("PathChanged=" + str(host_dir / "rtc.example.com.crt"),
                          (paths.systemd_dir / "matrix-livekit-cert.path").read_text())
            self.assertIn("acme_ca https://acme-v02.api.letsencrypt.org/directory", (paths.conf_dir / "Caddyfile").read_text())
            for port in ("3478:3478/udp", "5349:5349/tcp"):
                self.assertIn(port, lk)

    def test_jwt_homeserver_override_is_a_full_url(self):
        # found on a real host: a bare hostname here makes every membership check fail, so calls never start
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d)); render_all(make_stack(), paths)
            env = (paths.conf_dir / "jwt.env").read_text()
            self.assertIn("LIVEKIT_CS_API_URL_OVERRIDES=example.com=https://matrix.example.com\n", env)

    def test_jwt_runs_as_application_service(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            render_all(make_stack(), paths)
            env = (paths.conf_dir / "jwt.env").read_text()
            self.assertIn("LIVEKIT_AS_REGISTRATION_FILE=", env)
            reg = (paths.conf_dir / "lk-jwt-registration.yaml").read_text()
            self.assertIn("proxy_url: \"http://matrix-jwt:8080\"", reg)
            self.assertIn(":/config/appservices/lk-jwt.yaml:ro", (paths.quadlet_dir / "matrix-tuwunel.container").read_text())


class UnitListTest(unittest.TestCase):
    def test_only_existing_units_are_enabled(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d)); render_all(make_stack(), paths)
            for unit in services.BACKGROUND_UNITS:
                self.assertTrue((paths.systemd_dir / unit).exists(), f"{unit} would be enabled but was not rendered")
            for name in services.services(make_stack()):
                self.assertTrue((paths.quadlet_dir / f"{name}.container").exists(), name)

    def test_a_tuwunel_install_is_refused_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d)); make_stack().save(paths)
            data = json.loads(paths.stack_file.read_text())
            data["secrets"]["postgres_password"] = "x"
            paths.stack_file.write_text(json.dumps(data))
            with self.assertRaises(SystemExit):
                Stack.load(paths)


DISCORD = dict(discord_server="1000", discord_token="t", discord_client_id="42", discord_client_secret="s")


class OptionalPartsTest(unittest.TestCase):
    def render(self, d, **over):
        paths = Paths(home=Path(d))
        render_all(make_stack(public_ipv4="203.0.113.7", public_ipv6="2001:db8::7", **over), paths)
        return paths

    def test_parts_appear_and_disappear_with_their_setting(self):
        with tempfile.TemporaryDirectory() as d:
            for on in (False, True, False):
                over = {**DISCORD, "own_dns": True} if on else {}
                paths = self.render(d, **over)
                self.assertEqual((paths.quadlet_dir / "matrix-dns.container").exists(), on)
                self.assertEqual("matrix-dns" in services.services(make_stack(**over)), on)
                self.assertEqual("DISCORD_SERVER=1000" in (paths.conf_dir / "dashboard.env").read_text(), on)

    def test_units_dropped_by_a_release_disappear_but_foreign_ones_stay(self):
        with tempfile.TemporaryDirectory() as d:
            paths = self.render(d)
            old, foreign = paths.systemd_dir / "matrix-old.timer", paths.systemd_dir / "syncthing.service"
            old.write_text(""), foreign.write_text("")
            self.render(d)
            self.assertEqual((old.exists(), foreign.exists()), (False, True))

    def test_new_secrets_of_a_release_are_added_and_kept(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d)); make_stack().save(paths)
            data = json.loads(paths.stack_file.read_text())
            del data["secrets"]["dashboard_password"]
            paths.stack_file.write_text(json.dumps(data))
            added = Stack.load(paths).secrets.dashboard_password
            self.assertTrue(added)
            self.assertEqual(Stack.load(paths).secrets.dashboard_password, added)

    def test_new_users_dont_get_a_fucking_heart_in_their_name(self):
        with tempfile.TemporaryDirectory() as d:
            conf = tomllib.loads((self.render(d).conf_dir / "tuwunel.toml").read_text())["global"]
            self.assertEqual(conf["registration"]["displayname_suffix"], "")

    def test_discord_is_never_a_way_to_log_in(self):
        with tempfile.TemporaryDirectory() as d:
            conf = tomllib.loads((self.render(d, **DISCORD).conf_dir / "tuwunel.toml").read_text())["global"]
            self.assertNotIn("identity_provider", conf)
            self.assertNotIn("enable", conf["registration"])
            self.assertNotRegex("@alice:exampleXcom", conf["appservice"]["dashboard-bot"]["users"][0]["regex"])

    def test_zone_is_dual_stack_and_mirrored(self):
        with tempfile.TemporaryDirectory() as d:
            zone = (self.render(d, own_dns=True, dns_mirror=True).conf_dir / "zone.db").read_text()
            for line in ("ns1\tIN A 203.0.113.7", "matrix\tIN AAAA 2001:db8::7", "@\tIN A 203.0.113.7", "@\tIN NS ns5.he.net."):
                self.assertIn(line, zone)
        text = instructions(make_stack(own_dns=True, dns_mirror=True, public_ipv4="203.0.113.7", public_ipv6="2001:db8::7"))
        self.assertIn("ns1.example.com  with  203.0.113.7 and 2001:db8::7", text)

    def test_discord_steps_recover_from_mistakes(self):
        app = {"id": "42", "flags": 0, "redirect_uris": []}
        def get(path, token):
            if token != "good":
                return None
            return dict(app) if path == "/applications/@me" else app.get("guilds", [])
        def answer(prompt):
            if "token" in prompt:
                return next(tokens)
            if "Still off" in prompt:
                app["flags"] = (1 << 15) | (1 << 19)
            if "redirect" in prompt:
                app["redirect_uris"] = ["https://chat.example.com/join/callback"]
            if "isn't in any" in prompt:
                app["guilds"] = [{"id": "7", "name": "A"}, {"id": "8", "name": "B"}]
            return "2" if "Which" in prompt else "secret"
        tokens = iter(["bad", "good"])
        with mock.patch.object(discord, "get", get), mock.patch("builtins.input", answer), mock.patch("builtins.print"):
            stack = discord.walk_through(make_stack())
        self.assertEqual((stack.discord_server, stack.discord_token, stack.discord_client_secret), ("8", "good", "secret"))


class IntegrationRegressionTest(unittest.TestCase):
    """Bugs only a real run of the generated containers revealed."""

    def test_jwt_health_check_uses_exec_form_because_the_image_has_no_shell(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d)); render_all(make_stack(), paths)
            self.assertIn("HealthCmd=CMD /lk-jwt-service-healthcheck", (paths.quadlet_dir / "matrix-jwt.container").read_text())


class ClientIpTest(unittest.TestCase):
    def render(self, d):
        paths = Paths(home=Path(d))
        render_all(make_stack(), paths)
        return paths

    def test_tuwunel_is_only_reachable_by_caddy(self):
        with tempfile.TemporaryDirectory() as d:
            paths = self.render(d)
            unit = (paths.quadlet_dir / "matrix-tuwunel.container").read_text()
            self.assertNotIn("PublishPort", unit)  # nothing on the host can spoof X-Forwarded-For
            self.assertIn("Network=matrix.network:ip=10.89.201.10", unit)
            hs = (paths.conf_dir / "tuwunel.toml").read_text()
            self.assertIn('address = ["10.89.201.10"]', hs)
            self.assertIn('ip_source = "rightmost_x_forwarded_for"', hs)
            self.assertIn("reverse_proxy 10.89.201.10:8008", (paths.conf_dir / "Caddyfile").read_text())
            self.assertIn("Subnet=10.89.201.0/24", (paths.quadlet_dir / "matrix.network").read_text())

    def test_per_ip_login_limits_stay_default(self):
        with tempfile.TemporaryDirectory() as d:
            hs = (self.render(d).conf_dir / "tuwunel.toml").read_text()
            self.assertNotIn("rate_limiting", hs)  # Caddy sees real addresses, so no shared-IP relaxation

    def test_bundled_caddy_is_socket_activated(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d)); render_all(make_stack(serve_apex_wellknown=True), paths)
            caddy = (paths.quadlet_dir / "matrix-caddy.container").read_text()
            self.assertNotIn("PublishPort=", caddy)  # the forwarder would hide client addresses
            self.assertIn("matrix-caddy.socket", caddy)
            sock = (paths.systemd_dir / "matrix-caddy.socket").read_text()
            self.assertEqual(["ListenStream=80", "ListenStream=443", "ListenDatagram=443"],
                             [l for l in sock.splitlines() if l.startswith("Listen")])  # fd/3, fd/4, fdgram/5
            self.assertEqual(4, (paths.conf_dir / "Caddyfile").read_text().count("\timport listen"))  # matrix, chat, rtc, apex
            self.assertIn("matrix-caddy.socket", services.BACKGROUND_UNITS)


class LoggingTest(unittest.TestCase):
    def test_every_container_logs_to_journald_explicitly(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            render_all(make_stack(), paths)
            units = sorted(paths.quadlet_dir.glob("*.container"))
            self.assertEqual(len(units), 7)
            for unit in units:
                self.assertIn("LogDriver=journald", unit.read_text(), unit.name)

    def test_volatile_journal_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(check_journal(Path(d)).status, Status.OK)
            self.assertEqual(check_journal(Path(d) / "missing").status, Status.WARN)


class Ipv6Test(unittest.TestCase):
    def test_livekit_advertises_one_address_per_family(self):
        both = make_stack(public_ipv4="203.0.113.7", public_ipv6="2001:db8::7")
        self.assertEqual(livekit_ip_config(both), "use_external_ip: false\n  node_ip: \"203.0.113.7,2001:db8::7\"")
        self.assertIn("node_ip: \"203.0.113.7\"\n", livekit_ip_config(make_stack(public_ipv4="203.0.113.7")) + "\n")
        self.assertNotIn("2001", livekit_ip_config(make_stack(public_ipv4="203.0.113.7")))
        # found on a real host: an address ending in "::" unquoted is a YAML mapping key, and LiveKit won't start
        self.assertTrue(livekit_ip_config(make_stack(public_ipv6="2001:db8:2:3::")).endswith('node_ip: "2001:db8:2:3::"'))
        self.assertEqual(livekit_ip_config(make_stack()), "use_external_ip: true")  # nothing detected: fall back

    def test_rendered_livekit_config_carries_both_addresses(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            render_all(make_stack(public_ipv4="203.0.113.7", public_ipv6="2001:db8::7"), paths)
            text = (paths.conf_dir / "livekit.yaml").read_text()
            self.assertIn("  use_external_ip: false\n  node_ip: \"203.0.113.7,2001:db8::7\"\n", text)

    def test_container_networks_are_ipv6_enabled(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            render_all(make_stack(own_dns=True), paths)
            for net in ("matrix.network", "matrix-jwt.network", "matrix-dns.network"):
                self.assertIn("IPv6=true", (paths.quadlet_dir / net).read_text(), net)

    def test_sync_rewrites_and_reports_only_real_changes(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            stack = make_stack(public_ipv4="203.0.113.7", public_ipv6="2001:db8::7")
            stack.save(paths)
            render_all(stack, paths)
            self.assertFalse(sync(paths, "203.0.113.7", "2001:db8::7"))
            self.assertFalse(sync(paths, None, None))  # failed lookups never wipe a known address
            self.assertEqual(Stack.load(paths).public_ipv6, "2001:db8::7")
            self.assertTrue(sync(paths, "198.51.100.9", None))
            self.assertIn("node_ip: \"198.51.100.9,2001:db8::7\"", (paths.conf_dir / "livekit.yaml").read_text())


class EgressTest(unittest.TestCase):
    HOST = ["192.168.1.5", "2001:db8::5"]

    def test_ruleset_blocks_private_space_and_the_host(self):
        text = ruleset(self.HOST)
        for needle in ("192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7",
                       "192.168.1.5", "2001:db8::5", "hook forward"):
            self.assertIn(needle, text)

    def test_established_replies_accepted_before_any_block(self):
        text = ruleset(self.HOST)
        self.assertLess(text.index("established,related"), text.index("admin-prohibited"))

    @unittest.skipUnless(shutil.which("nft") and shutil.which("unshare"), "nft/unshare missing")
    def test_ruleset_is_valid_nft_syntax(self):
        with tempfile.NamedTemporaryFile("w", suffix=".nft") as f:
            f.write(ruleset(self.HOST)); f.flush()
            proc = subprocess.run(["unshare", "-Urn", "nft", "-c", "-f", f.name], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_every_routable_container_waits_for_the_filter(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(home=Path(d))
            render_all(make_stack(), paths)
            for name in ("tuwunel", "jwt", "livekit", "pinniped", "caddy"):
                unit = (paths.quadlet_dir / f"matrix-{name}.container").read_text()
                self.assertIn("Requires=matrix-egress.service", unit, name)
                self.assertIn("After=matrix-egress.service", unit, name)


TRIVY = {"Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL"},
    {"VulnerabilityID": "CVE-2", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "HIGH"},  # no fix
    {"VulnerabilityID": "CVE-3", "PkgName": "curl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "LOW"},
]}]}


class NotifyTest(unittest.TestCase):
    def test_no_message_when_nothing_changed(self):
        f = parse_trivy("img", TRIVY)
        self.assertIsNone(plan_message(f, [], fingerprint(f, [])))
        self.assertIsNone(plan_message([], [], ""))

    def test_all_clear_only_after_previous_problems(self):
        f = parse_trivy("img", TRIVY)
        self.assertIn("up to date", plan_message([], [], fingerprint(f, [])))
        self.assertIn("press Update", plan_message(f, ["v1.2.0"], ""))

    def test_no_update_advice_when_no_newer_image_exists(self):
        # found on a real host: fresh images still had fixable CVEs, and the DM said to run a no-op update
        text = plan_message(parse_trivy("img", TRIVY), [], "")
        self.assertNotIn("press Update", text)
        self.assertIn("nothing to update", text)

    def test_failed_scans_are_never_reported_as_clean(self):
        import subprocess as sp
        from unittest import mock
        from installer import notify
        with mock.patch.object(notify.subprocess, "run", return_value=sp.CompletedProcess([], 1, "", "boom")):
            with self.assertRaises(RuntimeError):
                notify.scan_image("img")

    def test_only_fixable_high_critical_are_kept(self):
        self.assertEqual([f.cve for f in parse_trivy("img", TRIVY)], ["CVE-1"])

    def test_clean_report_has_no_results_key(self):
        self.assertEqual(parse_trivy("img", {}), [])

    def test_fingerprint_stable_and_empty_when_clean(self):
        f = parse_trivy("img", TRIVY)
        self.assertEqual(fingerprint(f, []), fingerprint(list(reversed(f)), []))
        self.assertEqual(fingerprint([], []), "")
        self.assertNotEqual(fingerprint(f, []), fingerprint(f, ["new"]))

    def test_report_mentions_update_command_and_truncates(self):
        many = [Finding("img", f"CVE-{i}", "p", "1", "2", "HIGH") for i in range(40)]
        text = format_report(many, ["img"])
        self.assertIn("press Update", text)
        self.assertIn("and 25 more", text)


class ScriptedInstallTest(unittest.TestCase):
    def test_password_file_takes_the_first_line_only(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
            f.write("correct horse battery\nignored\n"); f.flush()
            self.assertEqual(read_password_file(f.name), "correct horse battery")

    def test_short_or_missing_password_file_is_refused(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("short\n"); f.flush()
            with self.assertRaises(SystemExit):
                read_password_file(f.name)
        with self.assertRaises(SystemExit):
            read_password_file("/nonexistent/pw.txt")

    def test_yes_without_a_required_value_exits_instead_of_prompting(self):
        with self.assertRaises(SystemExit) as cm:
            ask("Email for Let's Encrypt expiry notices", None, assume_yes=True)
        self.assertIn("pass it as a flag", str(cm.exception))
        self.assertEqual(ask("Hostname", "matrix.example.com", assume_yes=True), "matrix.example.com")


class ChecksTest(unittest.TestCase):
    def _dns(self, records, ip4, ip6):
        import socket
        orig = socket.getaddrinfo
        socket.getaddrinfo = lambda *a, **k: [
            (socket.AF_INET6 if ":" in r else socket.AF_INET, 0, 0, "", (r, 0)) for r in records
        ]
        try:
            return check_dns("h", ip4, ip6)
        finally:
            socket.getaddrinfo = orig

    def test_dns_a_record_must_match(self):
        self.assertEqual(self._dns(["203.0.113.9"], "198.51.100.1", None).status, Status.FAIL)
        self.assertEqual(self._dns(["203.0.113.9"], "203.0.113.9", None).status, Status.OK)

    def test_dns_aaaa_must_match_or_be_absent(self):
        both = ["203.0.113.9", "2001:db8::1"]
        self.assertEqual(self._dns(both, "203.0.113.9", "2001:db8::1").status, Status.OK)
        self.assertEqual(self._dns(both, "203.0.113.9", "2001:db8::2").status, Status.FAIL)  # stale AAAA
        self.assertEqual(self._dns(both, "203.0.113.9", None).status, Status.FAIL)  # AAAA but no IPv6 here

    def test_cloudflare_proxy_is_named_as_the_problem(self):
        check = self._dns(["104.21.5.5"], "203.0.113.9", None)
        self.assertEqual(check.status, Status.FAIL)
        self.assertIn("Cloudflare", check.detail)

    def test_dns_suggests_aaaa_when_host_has_ipv6(self):
        check = self._dns(["203.0.113.9"], "203.0.113.9", "2001:db8::1")
        self.assertEqual(check.status, Status.OK)
        self.assertIn("add AAAA", check.detail)

    def test_reachable_per_family_handles_ipv6_sockaddr(self):
        import socket
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0)); srv.listen()
            results = reachable_per_family("localhost", srv.getsockname()[1])
        by_name = {c.name.rsplit(" ", 1)[1]: c for c in results}
        self.assertEqual(by_name["IPv4"].status, Status.OK)
        if "IPv6" in by_name:  # localhost also resolves to ::1, where nothing listens
            self.assertEqual(by_name["IPv6"].status, Status.FAIL)

    def test_unprivileged_port_sysctl(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("1024\n"); f.flush()
            self.assertEqual(check_unprivileged_ports(sysctl=Path(f.name)).status, Status.FAIL)
            Path(f.name).write_text("80\n")
            self.assertEqual(check_unprivileged_ports(sysctl=Path(f.name)).status, Status.OK)


if __name__ == "__main__":
    unittest.main()
