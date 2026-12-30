#!/bin/bash
# Turns a fresh server into your own chat server. Run it as root on a new VM that does nothing else:
#
#   curl -fsSL https://raw.githubusercontent.com/largelanguagemeowing/matrix-installer/main/install.sh -o install.sh && bash install.sh
#
# `bash install.sh --restore` instead brings back a server from its off-site backup.
# Safe to run again. Everything runs as the unprivileged user "matrix".
set -euo pipefail

REPO=${REPO:-https://github.com/largelanguagemeowing/matrix-installer}
recipe=install
[ "${1:-}" != --restore ] || recipe=recover
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\n%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "Please run this as root:  sudo bash install.sh"
[ "$(uname -m)" = x86_64 ] || die "This needs an x86_64 (Intel/AMD) server. When renting one, don't pick ARM."
[ -d /run/systemd/system ] || die "This needs a normal virtual machine with systemd, not a container."

say "Installing what the server needs (a few minutes)"
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -yq podman passt uidmap openssh-client nftables iproute2 python3 git just curl ca-certificates systemd-container dbus-user-session
elif command -v dnf >/dev/null; then
    dnf install -yq podman passt shadow-utils openssh-clients nftables iproute python3 git just curl systemd-container
else
    die "Unsupported system. Please pick Debian 13 or a current Fedora when creating the server."
fi
version=$(podman --version | grep -oE '[0-9]+\.[0-9]+' | head -1)
[ "$(printf '5.2\n%s\n' "$version" | sort -V | head -1)" = 5.2 ] ||
    die "This system's Podman ($version) is too old; 5.2 is needed. Please create the server with Debian 13 or a current Fedora."

say "Preparing the system"
id matrix >/dev/null 2>&1 || useradd --create-home --shell /bin/bash matrix
grep -q '^matrix:' /etc/subuid || usermod --add-subuids 200000-265535 --add-subgids 200000-265535 matrix
loginctl enable-linger matrix
# Let that user open the web ports (80, 443) and the nameserver port (53).
echo 'net.ipv4.ip_unprivileged_port_start=53' > /etc/sysctl.d/99-matrix.conf
sysctl -q -p /etc/sysctl.d/99-matrix.conf
mkdir -p /var/log/journal && systemctl restart systemd-journald
# Building the import service needs about 2 GB of memory; small servers get swap.
if [ "$(awk '/MemTotal|SwapTotal/ {s += $2} END {print int(s / 1024)}' /proc/meminfo)" -lt 3500 ] && [ ! -e /swapfile ]; then
    dd if=/dev/zero of=/swapfile bs=1M count=3072 status=none && chmod 600 /swapfile && mkswap -q /swapfile
    swapon /swapfile && echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
tcp=(53 80 443 5349 7881) udp=(53 443 3478 7882)
if systemctl is-active -q firewalld; then
    for p in "${tcp[@]}"; do firewall-cmd -q --permanent --add-port="$p/tcp"; done
    for p in "${udp[@]}"; do firewall-cmd -q --permanent --add-port="$p/udp"; done
    firewall-cmd -q --reload
elif command -v ufw >/dev/null && [[ $(ufw status) == *'Status: active'* ]]; then
    for p in "${tcp[@]}"; do ufw allow "$p/tcp" >/dev/null; done
    for p in "${udp[@]}"; do ufw allow "$p/udp" >/dev/null; done
fi

as_matrix() { machinectl -q shell matrix@.host /bin/bash -c "$1"; }
if [ ! -d /home/matrix/matrix-installer ]; then
    runuser -u matrix -- git clone -q "$REPO" /home/matrix/matrix-installer
    # The newest release; before the first one, whatever is on the main branch.
    release=$(runuser -u matrix -- git -C /home/matrix/matrix-installer tag --list 'v*' --sort=-v:refname | head -1)
    [ -z "$release" ] || runuser -u matrix -- git -C /home/matrix/matrix-installer checkout -q --detach "$release"
fi

say "Now a few questions"
# machinectl gives a real login session (systemd --user needs one) but always exits 0, hence the marker.
rm -f /home/matrix/.matrix-installed
as_matrix 'cd ~/matrix-installer && just '"$recipe"' && touch ~/.matrix-installed'
[ -e /home/matrix/.matrix-installed ] || die "Not finished. Fix what is shown above, then run:  bash install.sh"
rm -f /home/matrix/.matrix-installed
