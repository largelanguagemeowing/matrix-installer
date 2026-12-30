# matrix-installer

Your own chat server on a rented machine: text, voice and video calls, a web app, automatic HTTPS, daily verified backups.
It can bring over your Discord server, with its channels, roles, emojis and history.

## What you need

- **A fresh server that does nothing else.** Any provider; Debian 13, x86_64, 2 GB of memory or more, with IPv4 and IPv6.
- **A domain**, from any registrar.

## Install

Log in to the server as root and run:

    curl -fsSL https://raw.githubusercontent.com/largelanguagemeowing/matrix-installer/main/install.sh -o install.sh
    bash install.sh

It prepares the machine, asks a few questions, checks your answers, and tells you what to do at each step. If something goes
wrong, fix what it says and run it again.

## Your domain

The installer offers two ways:

1. **Keep DNS at your registrar.** It shows the records to create.
2. **Be your own nameserver.** Your server answers for the domain itself, so no DNS company is involved. You enter its address at
   the registrar once (`just dns` shows what). Optionally Hurricane Electric mirrors the records for free, so the domain keeps
   working while your server is down. Only for a domain without an existing website or email.

### Don't use Cloudflare

We strongly advise against putting Cloudflare in front of this server. Its proxy (the orange cloud) ends the encryption at
Cloudflare: it sees passwords, access tokens and every message that isn't end-to-end encrypted, in plain text. That is a man in
the middle, and it defeats the point of hosting your own server. Calls don't work through it either. The installer stops and
tells you if it finds your domain behind that proxy.

## Bringing over a Discord server

The installer asks about this and walks you through creating a Discord bot. To do it later, run `just discord`. Then:

1. **Send your friends the join link** it prints. They show once, with Discord, that they are a member, and choose a password.
   From then on they log in with their username and that password. Discord is never asked again.
2. **Open the dashboard** (address and password are printed too) and press **Bridge**. You choose what happens with people who
   haven't joined yet: copy their messages under the account they will get when they join, leave their messages out, or copy no
   history at all.
3. **Wait until it says Done** before chatting: Matrix can't sort messages in afterwards. The dashboard shows each channel's
   progress and everything that could not be copied. You can pause, and it survives restarts.

Pressing the button again later copies only what is new. When you are done, remove the bot from Discord and delete its application.

**Copied:** categories, text, voice, announcement and forum channels, public threads, messages with their author and time,
replies, formatting, files up to 100 MB, stickers, custom emojis, names, avatars, roles and channel permissions.

**Not copied:** direct messages and private threads (a bot can't or shouldn't read them), reactions, pins and edit history.

Everyone's messages are copied, not only your own, and Discord's developer policy restricts what bots may do with them. Tell your
members before you press the button.

### Roles

Matrix has no roles, only a number per person and room. The import service keeps your roles in the space and turns them into who
can see a channel (not invited otherwise), who can write (1), moderate (50) or administer (100). Give and take roles in the
dashboard; rooms follow within seconds. It has to keep running for that. Finer Discord permissions, like "may add reactions",
have no equivalent.

## Day to day

Log in as the `matrix` user (`machinectl shell matrix@`), then in `~/matrix-installer`:

`just check` · `just health` · `just backup` · `just restore` · `just update` · `just user bob` · `just logs migrate`

The server sends you a chat message when a service is down, a backup is missing or an update is available.
Backups are in `~/.local/share/matrix-stack/backups/`. **Copy them to another machine, encrypted**: they contain all secrets.

## Under the hood

Rootless Podman Quadlets for [Tuwunel](https://github.com/matrix-construct/tuwunel) 2.1.1 (homeserver), LiveKit with TURN and
lk-jwt-service (calls), the Pinniped web client, Caddy, optionally CoreDNS (nameserver) and `migrate/` (the Discord import, Rust
with SQLite). It needs podman >= 5.2, just, and python3 >= 3.11.

- Scripted install as an existing user:
  `ADMIN_PASSWORD_FILE=pw.txt just install --yes --server-name example.org --email you@example.org --admin alice`
- Ports: 80/tcp, 443/tcp+udp, 7881/tcp, 7882/udp, 3478/udp, 5349/tcp, and 53/tcp+udp as a nameserver. Tuwunel publishes nothing.
- Containers can't reach your LAN, loopback or this host (nftables in Podman's network namespace; `installer/egress.py`).
- Dual stack: Caddy gets its sockets from systemd and sees real IPv4 and IPv6 addresses. LiveKit advertises both; a timer
  follows address changes.
- Tuwunel's version is pinned in `installer/render.py`. Read its release notes before raising it. Other images follow `:latest`.
- **An existing Synapse install of this project can't be upgraded**; the installer refuses to touch it.
- The import service's token can act as any local user. It is in `~/.config/matrix-stack/` (0700), like all secrets.
- Tests: `just test`, and `just e2e /path/to/tuwunel` imports a fake Discord server into a real Tuwunel.
