# Matrix stack: Tuwunel + MatrixRTC (LiveKit) + Pinniped, as rootless Podman Quadlets.
set shell := ["bash", "-euo", "pipefail", "-c"]

# Which services exist depends on the answers given; installer/services.py knows.
edge := "$(python3 -m installer.info edge)"
services := "$(python3 -m installer.info services)"

default:
    @just --list

# Scripted: ADMIN_PASSWORD_FILE=pw.txt just install --yes --server-name example.org --email a@example.org --admin alice
# One command: wizard (all questions up front) -> start -> create your account -> verify -> first scan.
install *args: (setup args) _prepare _start-core provision _start-rest
    just backup
    python3 -m installer.update --check || true
    just check --wait 300 || echo 'Some checks failed (see above). New DNS records can take a while; try again later with: just check'
    just scan --force || echo 'The first security scan did not finish; it runs again by itself every day.'
    @echo && python3 -m installer.info dashboard

# Ask about your domain, check DNS/ports, write config. Flags pass through (see --help).
setup *args:
    python3 -m installer.wizard {{args}}

# Bring over a Discord server: walks you through it, then prints the dashboard's address.
discord:
    python3 -m installer.discord
    just up
    @echo && python3 -m installer.info dashboard

# What to enter at your domain's registrar.
dns:
    python3 -m installer.dns

# Re-render Quadlets/config from the saved answers (after editing templates).
render:
    python3 -m installer.wizard --render-only

# Validate the generated Quadlet units with podman's own generator.
lint:
    /usr/lib/systemd/system-generators/podman-system-generator --user --dryrun >/dev/null

# Start the stack, or restart it to pick up re-rendered config (`just render && just up`).
up: _prepare _start-core _start-rest

_prepare: lint
    loginctl enable-linger "$USER"
    systemctl --user daemon-reload

# Homeserver first, so `provision` can run before the slow parts.
_start-core:
    systemctl --user restart matrix-tuwunel

_start-rest:
    @echo 'Starting the rest. The first time this takes several minutes, because the dashboard gets compiled.'
    systemctl --user restart {{edge}}
    # Waits for its HTTPS certificate, which can take as long as your DNS does; it keeps trying by itself.
    systemctl --user restart --no-block matrix-livekit
    systemctl --user enable --now $(python3 -m installer.info units)

down:
    systemctl --user stop {{services}}

status:
    systemctl --user --no-pager status {{services}} matrix-scan.timer | grep -E '^(●|○|×)|Active:'

# Follow application logs: `just logs` (all) or `just logs tuwunel`. (Container output is in the
# journal under CONTAINER_NAME; `journalctl -u` would only show Podman's lifecycle events.)
logs name="":
    journalctl --user -f $( [ -z "{{name}}" ] && python3 -m installer.info journal-args || echo "CONTAINER_NAME=matrix-{{name}}" )

# Create the admin account and the notifier bot.
provision:
    python3 -m installer.provision

# Add another (non-admin) user.
user name *args:
    python3 -m installer.provision --user {{name}} {{args}}

# Probe the running stack from outside: TLS, well-known, calls, federation, admin API closed.
check *args:
    python3 -m installer.verify {{args}}

# Scan now; DMs you if something changed. `just scan --print` only prints.
scan *args:
    python3 -m installer.notify {{args}}

# Take a backup and prove it restores (also runs daily). Copy backups off this machine, encrypted.
backup:
    python3 -m installer.backup backup

# Re-prove that the newest (or a given) backup restores into a throwaway server.
backup-verify *path:
    python3 -m installer.backup verify {{path}}

# Replace the live data with a backup (newest by default). Add --config on a brand-new machine.
restore *args:
    python3 -m installer.backup restore {{args}}

# Print current problems (what the 5-minute health timer would DM you).
health:
    python3 -m installer.notify --health --print

# Install the newest release: downloads first, backs up, and goes back by itself if the new version doesn't work.
update:
    python3 -m installer.update

# Keep encrypted copies of the backups on another machine.
offsite:
    python3 -m installer.offsite setup
    just backup

# Show the recovery sheet again: what you need to bring everything back on a new server.
recovery-sheet:
    @python3 -m installer.offsite sheet

# On a new server: fetch the newest off-site copy and become the old server again.
recover: && _start-rest
    python3 -m installer.offsite recover

# Prove containment: a stack container must be refused the LAN, the host and the metadata address.
egress-test:
    podman run --rm --network matrix docker.io/library/alpine:3 sh -c \
        'for t in 169.254.169.254:80 host.containers.internal:22 192.168.0.1:53; do \
           nc -w3 -z ${t%:*} ${t#*:} && echo "FAIL reachable: $t" || echo "ok blocked: $t"; done; \
         nc -w5 -z 1.1.1.1 443 && echo "ok internet reachable" || echo "FAIL internet unreachable"'
    python3 -m installer.egress --counters | grep counter

test:
    python3 -m unittest discover -s tests -t . -v
    cd dashboard && cargo test

# For the project's maintainer: freeze the image versions, test, tag and publish. `just release v1.2.0 "What changed"`
release version notes:
    @[[ "{{version}}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Versions look like v1.2.0'; exit 1; }
    @[ "$(git branch --show-current)" = main ] && [ -z "$(git status --porcelain)" ] || { echo 'Commit everything on main first'; exit 1; }
    python3 -m installer.images
    just test
    git commit -am "Release {{version}}" --allow-empty
    git tag -a "{{version}}" -m "{{version}}"
    git push --atomic origin main "{{version}}"
    gh release create "{{version}}" --title "{{version}}" --notes {{quote(notes)}}

# Import a fake Discord server into a real Tuwunel: `just e2e /path/to/tuwunel`.
e2e tuwunel:
    cd dashboard && cargo build
    TUWUNEL={{tuwunel}} python3 -m tests.e2e.run
