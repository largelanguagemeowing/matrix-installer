"""Config wizard: ask about the domain, check DNS/ports, write config, render Quadlets."""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import json
import sys

from . import checks
from .checks import Check, Status
from .config import Paths, Secrets, Stack
from .discord import walk_through
from .dns import instructions, manual_records
from .render import render_all, server_wellknown


TCP_PORTS = [80, 443, 7881, 5349]


def public_ports() -> str:
    lines = ["Ports to open in your firewall / router (nothing else is published):",
             "  80/tcp    HTTP (ACME challenges, redirect to HTTPS)",
             "  443/tcp   HTTPS: Pinniped, client API, federation, LiveKit signalling",
             "  443/udp   HTTPS over HTTP/3",
             "  53/udp and 53/tcp   only if this server is its own nameserver",
             "  7881/tcp  LiveKit media over TCP (fallback for UDP-hostile networks)",
             "  7882/udp  LiveKit media over UDP",
             "  3478/udp  TURN (calls from networks that block direct media)",
             "  5349/tcp  TURN over TLS"]
    lines += ["(IPv6: allow the same ports for IPv6 too; firewalld's default zone covers both families.)",
              "firewalld example:",
              f"  sudo firewall-cmd --permanent --add-port={{{','.join(map(str, TCP_PORTS))}}}/tcp --add-port={{443,7882,3478}}/udp && sudo firewall-cmd --reload"]
    return "\n".join(lines) + "\n"


def ask(prompt: str, default: str | None, assume_yes: bool) -> str:
    if assume_yes:
        if default is None:
            sys.exit(f"--yes: no default for {prompt!r}; pass it as a flag (see --help)")
        return default
    suffix = f" [{default}]" if default else ""
    while True:
        answer = input(f"{prompt}{suffix}: ").strip() or (default or "")
        if answer:
            return answer


def ask_bool(prompt: str, default: bool, assume_yes: bool) -> bool:
    if assume_yes:
        return default
    answer = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not answer else answer.startswith("y")


def gather(args: argparse.Namespace, previous: Stack | None, ip4: str | None, ip6: str | None) -> Stack:
    yes = args.yes
    prev = previous

    def pick(flag: str | None, prompt: str, default: str | None) -> str:
        return flag or ask(prompt, default, yes)

    if not yes and not prev:
        print("You need a domain of your own (about 10 a year from any registrar), like example.org.\n"
              "Press Enter to accept a suggestion shown in [brackets].\n")
    server_name = pick(args.server_name, "Your domain (it becomes part of every username: @you:example.org)",
                       prev.server_name if prev else None).lower()
    matrix_host = pick(args.matrix_host, "Address of the server itself", prev.matrix_host if prev else f"matrix.{server_name}")
    chat_host = pick(args.chat_host, "Address where people open the chat", prev.chat_host if prev else f"chat.{server_name}")
    rtc_host = pick(args.rtc_host, "Address for voice and video calls", prev.rtc_host if prev else f"rtc.{server_name}")
    email = pick(args.email, "Your email (for Let's Encrypt, which issues the HTTPS certificates)", prev.acme_email if prev else None)
    admin = pick(args.admin, "Username for your own (admin) account", prev.admin_user if prev else None)

    own_dns = args.own_dns if args.own_dns is not None else ask_bool(
        f"\nShould this server also be the nameserver for {server_name}? Then no DNS company is involved.\n"
        "Say no if the domain already has a website or email, because their records would be lost.",
        prev.own_dns if prev else False, yes)
    mirror = own_dns and (args.dns_mirror if args.dns_mirror is not None else ask_bool(
        "Let Hurricane Electric keep a free copy of your DNS? Recommended: the domain then keeps working\n"
        "when this server is down. They can't see any traffic, only the public DNS records.",
        prev.dns_mirror if prev else True, yes))

    serve_apex = own_dns  # then the bare domain points here too
    if server_name != matrix_host and not own_dns:
        if args.serve_apex is not None:
            serve_apex = args.serve_apex
        else:
            serve_apex = ask_bool(
                f"\nWill {server_name} itself point at this server? Say no only if there is a website on it already.",
                prev.serve_apex_wellknown if prev else True,
                yes,
            )
    fields = dict(
        server_name=server_name,
        matrix_host=matrix_host,
        chat_host=chat_host,
        rtc_host=rtc_host,
        acme_email=email,
        admin_user=admin,
        serve_apex_wellknown=serve_apex,
        secrets=prev.secrets if prev else Secrets.generate(),  # reruns must keep existing secrets
        public_ipv4=args.public_ipv4 or ip4 or (prev.public_ipv4 if prev else ""),
        public_ipv6=args.public_ipv6 or ip6 or (prev.public_ipv6 if prev else ""),
        own_dns=own_dns,
        dns_mirror=mirror,
    )
    return dataclasses.replace(prev, **fields) if prev else Stack(**fields)  # keep the Discord settings


def preflight(stack: Stack, ip4: str | None, ip6: str | None) -> list[Check]:
    results = [checks.check_podman(), checks.check_architecture(), checks.check_unprivileged_ports(53 if stack.own_dns else 80)]
    results.append(checks.check_dual_stack(ip4, ip6))
    results += [checks.check_dns(h, ip4, ip6) for h in stack.hosts]
    if stack.own_dns:  # it can only resolve once our nameserver runs
        results = [dataclasses.replace(c, status=Status.WARN) if c.name.startswith("DNS") and c.status is Status.FAIL else c
                   for c in results]
    results += [checks.check_port_free(p) for p in TCP_PORTS] + [checks.check_port_free(p, "udp") for p in (7882, 3478)]
    results.append(checks.check_linger(getpass.getuser()))
    results.append(checks.check_journal())
    if stack.server_name != stack.matrix_host and not stack.serve_apex_wellknown:
        results.append(checks.check_wellknown_server(stack.server_name, stack.matrix_host))
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server-name")
    p.add_argument("--matrix-host")
    p.add_argument("--chat-host")
    p.add_argument("--rtc-host")
    p.add_argument("--email")
    p.add_argument("--admin")
    p.add_argument("--serve-apex", action=argparse.BooleanOptionalAction, default=None)
    p.add_argument("--own-dns", action=argparse.BooleanOptionalAction, default=None, help="be the domain's nameserver")
    p.add_argument("--dns-mirror", action=argparse.BooleanOptionalAction, default=None, help="let dns.he.net mirror it")
    p.add_argument("--public-ipv4", help="media address to advertise (default: detected)")
    p.add_argument("--public-ipv6")
    p.add_argument("--yes", action="store_true", help="accept defaults instead of prompting")
    p.add_argument("--skip-checks", action="store_true")
    p.add_argument("--render-only", action="store_true", help="re-render from the saved stack.json")
    args = p.parse_args(argv)

    paths = Paths()
    previous = Stack.load(paths) if paths.stack_file.exists() else None
    if args.render_only:
        if previous is None:
            sys.exit("no saved config; run `just setup` first")
        stack = previous
    else:
        ip4, ip6 = checks.public_ipv4(), checks.public_ipv6()
        stack = gather(args, previous, args.public_ipv4 or ip4, args.public_ipv6 or ip6)
        print("\n" + (instructions(stack) if stack.own_dns else manual_records(stack)))
        if not args.yes and not stack.own_dns:
            print("\nPlease don't put Cloudflare's proxy (the orange cloud) in front: it decrypts everything that passes\n"
                  "through, so Cloudflare could read your chats and passwords, and calls would not work.")
            input("\nPress Enter when the records exist (new ones can take a few minutes). ")
        while not args.skip_checks:
            results = preflight(stack, stack.public_ipv4 or None, stack.public_ipv6 or None)
            print(*results, sep="\n")
            if not checks.has_failures(results):
                break
            if args.yes:
                return 1
            answer = input("\nSomething above says FAIL. Fix it and press Enter to check again, or type skip to go on anyway: ")
            if answer.strip().lower() == "skip":
                break
        if not args.yes and not stack.discord_server and ask_bool("\nDo you want to bring over a Discord server?", True, False):
            stack = walk_through(stack)
        stack.save(paths)

    written = render_all(stack, paths)
    print(f"\nRendered {len(written)} files under {paths.config_dir} and {paths.quadlet_dir}")
    if stack.server_name != stack.matrix_host and not stack.serve_apex_wellknown:
        print(f"\nHost this at https://{stack.server_name}/.well-known/matrix/server:\n{json.dumps(server_wellknown(stack))}")
    if args.render_only:
        return 0
    print("\n" + public_ports())
    return 0


if __name__ == "__main__":
    sys.exit(main())
