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
wrong, fix what it says and run it again. At the end it prints the address and password of your **dashboard**.

## Letting people in

Create an **invite link** in the dashboard and send it. Whoever opens it picks a username and password and is in. You decide how
many people can use a link and for how long, and can delete it at any time. Nobody can sign up without one (except members of a
Discord server you bring over, see below).

People who already use Matrix elsewhere can be invited to your rooms with their own account.

## Updates

The dashboard shows when a new version is out and what changed, and the server sends you a message. Press **Update**. It downloads
everything while the chat keeps running, goes offline for a few minutes, makes a backup, and installs. If the new version doesn't
run properly, the old one comes back by itself with nothing lost. Nothing is ever updated without you pressing the button.

## Backups

The server backs itself up every night and proves that the backup can be restored. Those backups are on the same machine, so
**also keep copies elsewhere**:

    just offsite

It asks for a machine with SSH (such as a Hetzner Storage Box) or S3 storage, preferably at another provider. Everything is
encrypted before it leaves; the provider can't read it. At the end you get a **recovery sheet**. Keep it in your password manager:
without its backup password the copies are useless. `just recovery-sheet` shows it again while the server lives.

If the server is ever lost, take a fresh one and run `bash install.sh --restore`. It asks for what is on the sheet and brings back
everything, including the key that makes your server yours. Copies are kept for 7 days, 4 weeks and 6 months.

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

Pressing the button again later copies only what is new. When everyone has moved, switch off joining through Discord in the
dashboard. After that the bot isn't needed any more: remove it and delete its application. Invite links keep working.

**Copied:** categories, text, voice, announcement and forum channels, public threads, messages with their author and time,
replies, formatting, files up to 100 MB, stickers, custom emojis, names, avatars, roles and channel permissions.

**Not copied:** direct messages and private threads (a bot can't or shouldn't read them), reactions, pins and edit history.

Everyone's messages are copied, not only your own, and Discord's developer policy restricts what bots may do with them. Tell your
members before you press the button.

### Roles

Matrix has no roles, only a number per person and room. The dashboard service keeps your roles in the space and turns them into who
can see a channel (not invited otherwise), who can write (1), moderate (50) or administer (100). Give and take roles in the
dashboard; rooms follow within seconds. It has to keep running for that. Finer Discord permissions, like "may add reactions",
have no equivalent.

## Day to day

Log in as the `matrix` user (`machinectl shell matrix@`), then in `~/matrix-installer`:

`just check` · `just health` · `just backup` · `just restore` · `just update` · `just logs dashboard`

The server sends you a chat message when a service is down, a backup failed or an update is available.

## Under the hood

Rootless Podman Quadlets for [Tuwunel](https://github.com/matrix-construct/tuwunel) 2.1.1 (homeserver), LiveKit with TURN and
lk-jwt-service (calls), the Pinniped web client, Caddy, optionally CoreDNS (nameserver), restic (off-site copies) and `dashboard/` (dashboard,
join page and Discord import; Rust with SQLite). It needs podman >= 5.2, just, and python3 >= 3.11.

- Scripted install as an existing user:
  `ADMIN_PASSWORD_FILE=pw.txt just install --yes --server-name example.org --email you@example.org --admin alice`
- Ports: 80/tcp, 443/tcp+udp, 7881/tcp, 7882/udp, 3478/udp, 5349/tcp, and 53/tcp+udp as a nameserver. Tuwunel publishes nothing.
- Containers can't reach your LAN, loopback or this host (nftables in Podman's network namespace; `installer/egress.py`).
- Dual stack: Caddy gets its sockets from systemd and sees real IPv4 and IPv6 addresses. LiveKit advertises both; a timer
  follows address changes.
- Updates: the dashboard can only leave the word `update` in a shared folder; the host decides what that installs, which is the
  latest published release of this repository (`installer/update.py`).
- Off-site copies can't go to a machine in your own LAN, because containers can't reach it.
- **An existing Synapse install of this project can't be upgraded**; the installer refuses to touch it.
- The dashboard service's token can act as any local user. It is in `~/.config/matrix-stack/` (0700), like all secrets.
- Tests: `just test`, and `just e2e /path/to/tuwunel` imports a fake Discord server into a real Tuwunel.

### Publishing a release

On `main`, with everything committed: `just release v1.2.0 "What changed"`. It looks up the exact version (digest) of every
container image, runs the tests, tags, pushes and publishes. Every server then offers that version, and runs exactly those images
until the next one. Try the images on a server of your own first (`just render && just up`): what you release is what everyone
gets. Raise Tuwunel's version in `installer/images.json` after reading its release notes; other images follow the tag named there.
Whoever can publish releases here can run code on every server that updates, so protect that GitHub account.
