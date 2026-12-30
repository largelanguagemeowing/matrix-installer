"""`just dns`: what to enter at the domain's registrar when this server is its own nameserver."""

from __future__ import annotations

from .config import Paths, Stack
from .render import nameservers

MIRROR = "https://dns.he.net"


def instructions(stack: Stack) -> str:
    addresses = " and ".join(ip for ip in (stack.public_ipv4, stack.public_ipv6) if ip)
    servers = nameservers(stack)
    lines = [f"Your server answers for {stack.server_name} itself. Once, at the company where you bought the domain:",
             f'  1. Find "glue records" (also called "host names" or "child nameservers") and add  {servers[0]}  with  {addresses}',
             '  2. Set the domain\'s nameservers to exactly:', *(f"       {s}" for s in servers)]
    if stack.dns_mirror:
        lines += [f"  3. Make a free account at {MIRROR}, click \"Add a new slave\" and enter",
                  f"       domain {stack.server_name}, master {stack.public_ipv4}",
                  "     Hurricane Electric then keeps a copy, so your domain still resolves while your server is down."]
    else:
        lines.append("Some registrars insist on two nameservers. If yours does, run `just setup` and say yes to the free mirror.")
    return "\n".join([*lines, "It can take up to a day until the change is visible everywhere; usually it is minutes."])


def manual_records(stack: Stack) -> str:
    """For people who keep DNS where it is: the records to create."""
    rows = [f"  {kind:<4}  {host:<32}  {ip}" for host in stack.hosts
            for kind, ip in (("A", stack.public_ipv4), ("AAAA", stack.public_ipv6)) if ip]
    return "Create these DNS records where you bought the domain:\n" + "\n".join(rows)


if __name__ == "__main__":
    s = Stack.load(Paths())
    print(instructions(s) if s.own_dns else manual_records(s))
