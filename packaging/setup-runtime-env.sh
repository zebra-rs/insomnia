#!/usr/bin/env bash
#
# setup-runtime-env.sh — install the third-party programs insomnia drives.
#
# insomnia filters, encrypts, elects and leases nothing itself: it renders
# configuration for nftables, strongSwan, keepalived and Kea, and they do
# the work. The insomnia .deb pulls them in through its Depends and
# Recommends (`[package.metadata.deb]` in Cargo.toml; a package added there
# belongs here too). This script is for a host with no such package to do
# it: one that runs insomnia from the source tree (`make insomnia`), or the BDD
# suite.
#
# What it installs, by backend:
#   firewall   nftables
#   IPsec      strongswan-swanctl, charon-systemd, and both libstrongswan
#              plugin packages, so that every algorithm the schema offers
#              can be negotiated
#   VRRP       keepalived
#   DHCP       kea-dhcp4-server, kea-dhcp6-server (the relay agent is
#              insomnia's own program)
#   always     iproute2 (`ip xfrm`, `ip route`), and libnss-myhostname, so
#              the host name zebra-rs sets with `--feature insomnia`
#              resolves
#   --bdd      dhcpcd-base, which plays the DHCP clients of the BDD suite
#
# It also enables and starts strongswan.service: insomnia does not manage
# charon's lifecycle and expects it running. keepalived and Kea need
# nothing enabled. insomnia starts instances of its own
# (insomnia-keepalived@, insomnia-kea-dhcp{4,6}@) and leaves the
# distribution's services and their files under /etc alone.
#
# It does not install insomnia, its systemd units or zebra-rs, and not the
# build tools: setup-build-env.sh does those.
#
# Usage:
#   packaging/setup-runtime-env.sh [options]
#
# Options:
#   --no-ipsec     Skip strongSwan.
#   --no-vrrp      Skip keepalived.
#   --no-dhcp      Skip Kea.
#   --bdd          Also install what only the BDD suite needs.
#   -n, --dry-run  Print the commands instead of running them.
#   -h, --help     Show this help and exit.
#
# The script is idempotent: re-running it skips work that is already done.

set -euo pipefail

# ---- configuration -----------------------------------------------------------

INSTALL_IPSEC=1
INSTALL_VRRP=1
INSTALL_DHCP=1
INSTALL_BDD=0
DRY_RUN=0

# nftables is the package's one hard dependency: the firewall backend applies
# its rulesets with `nft -f -`. iproute2 is on every installed system, but not
# in a minimal container.
BASE_PACKAGES=(
    nftables
    iproute2
    libnss-myhostname
)

# charon-systemd is the IKE daemon and swanctl loads its configuration. The
# two plugin packages decide which algorithms charon has, as `swanctl
# --list-algs` shows on strongSwan 5.9.13:
# - standard: the gcm and openssl plugins. AES-GCM, AES-CCM, AES-CTR,
#   ChaCha20-Poly1305 and the elliptic-curve DH groups need it. libstrongswan
#   only recommends it.
# - extra: Camellia-CCM, Serpent, Twofish, AES-CMAC and SHA-256 truncated to
#   96 bits, 18 of the algorithm names in zebra-rs's ipsec.yang. No package
#   recommends it, the insomnia package included.
# With both, swanctl has every plugin of its load list and stops printing a
# "failed to load" line for each missing one on every run.
IPSEC_PACKAGES=(
    strongswan-swanctl
    charon-systemd
    libstrongswan-standard-plugins
    libstrongswan-extra-plugins
)

VRRP_PACKAGES=(
    keepalived
)

# insomnia is tested with Kea 2.4.1, the version in Ubuntu 24.04.
DHCP_PACKAGES=(
    kea-dhcp4-server
    kea-dhcp6-server
)

BDD_PACKAGES=(
    dhcpcd-base
)

# ---- helpers -----------------------------------------------------------------

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '\033[1;33m warning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m error:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"
}

# sudo wrapper: use sudo only when not already root.
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    SUDO="sudo"
fi

need_cmd() { command -v "$1" >/dev/null 2>&1; }

# Run a command as root, or only print it with --dry-run.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        info "would run: ${SUDO:+$SUDO }$*"
    else
        $SUDO "$@"
    fi
}

installed() {
    [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = "installed" ]
}

# systemd is running this host. It is not in a container or a chroot, where
# there is no service to enable.
have_systemd() { [ -d /run/systemd/system ] && need_cmd systemctl; }

unit_state() {
    printf 'enabled: %s, active: %s' \
        "$(systemctl is-enabled "$1" 2>/dev/null | head -n1 || true)" \
        "$(systemctl is-active "$1" 2>/dev/null | head -n1 || true)"
}

# ---- argument parsing --------------------------------------------------------

while [ $# -gt 0 ]; do
    case "$1" in
        --no-ipsec)    INSTALL_IPSEC=0 ;;
        --no-vrrp)     INSTALL_VRRP=0 ;;
        --no-dhcp)     INSTALL_DHCP=0 ;;
        --bdd)         INSTALL_BDD=1 ;;
        -n|--dry-run)  DRY_RUN=1 ;;
        -h|--help)     usage; exit 0 ;;
        *)             die "unknown option: $1 (try --help)" ;;
    esac
    shift
done

# ---- preflight ---------------------------------------------------------------

if ! need_cmd apt-get; then
    die "this script targets Ubuntu/Debian (apt-get not found)."
fi

if [ -n "$SUDO" ] && [ "$DRY_RUN" -eq 0 ] && ! need_cmd sudo; then
    die "not running as root and 'sudo' is not installed; re-run as root or install sudo."
fi

ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
log "Preparing insomnia runtime environment (arch: ${ARCH})"

# ---- 1. packages -------------------------------------------------------------

PACKAGES=("${BASE_PACKAGES[@]}")
[ "$INSTALL_IPSEC" -eq 1 ] && PACKAGES+=("${IPSEC_PACKAGES[@]}")
[ "$INSTALL_VRRP" -eq 1 ] && PACKAGES+=("${VRRP_PACKAGES[@]}")
[ "$INSTALL_DHCP" -eq 1 ] && PACKAGES+=("${DHCP_PACKAGES[@]}")
[ "$INSTALL_BDD" -eq 1 ] && PACKAGES+=("${BDD_PACKAGES[@]}")

MISSING=()
for pkg in "${PACKAGES[@]}"; do
    installed "$pkg" || MISSING+=("$pkg")
done

if [ "${#MISSING[@]}" -eq 0 ]; then
    log "All ${#PACKAGES[@]} packages already installed; skipping apt"
else
    log "Installing ${#MISSING[@]} of ${#PACKAGES[@]} packages via apt: ${MISSING[*]}"
    run apt-get update
    # noninteractive: a package must not stop for a debconf question when
    # this runs from a provisioning script.
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y "${MISSING[@]}"
fi

# ---- 2. strongSwan must be running -------------------------------------------

if [ "$INSTALL_IPSEC" -eq 1 ]; then
    if ! have_systemd; then
        info "systemd is not running here; start charon by hand for IPsec (charon-systemd)."
    elif systemctl is-active --quiet strongswan.service \
        && systemctl is-enabled --quiet strongswan.service; then
        log "strongswan.service already enabled and running; skipping"
    else
        log "Enabling and starting strongswan.service"
        run systemctl enable --now strongswan.service
    fi
fi

# ---- done --------------------------------------------------------------------

if [ "$DRY_RUN" -eq 1 ]; then
    log "Dry run: nothing was changed."
else
    log "Runtime environment ready."
fi
echo
if have_systemd; then
    if [ "$INSTALL_VRRP" -eq 1 ] || [ "$INSTALL_DHCP" -eq 1 ]; then
        info "The distribution's own services, which insomnia does not use:"
        if [ "$INSTALL_VRRP" -eq 1 ]; then
            info "  keepalived.service        $(unit_state keepalived.service)"
        fi
        if [ "$INSTALL_DHCP" -eq 1 ]; then
            info "  kea-dhcp4-server.service  $(unit_state kea-dhcp4-server.service)"
            info "  kea-dhcp6-server.service  $(unit_state kea-dhcp6-server.service)"
        fi
        info "They do not collide with insomnia's instances. If nothing else on"
        info "this host needs them:  sudo systemctl disable --now <service>"
        echo
    fi
fi
info "Next steps:"
info "  zebra-rs --feature insomnia    # the configuration owner, with insomnia's trees"
info "  make insomnia                  # here: build insomnia, run it against that zebra-rs"
if [ "$INSTALL_BDD" -eq 1 ]; then
    info "  make -C bdd run                # the BDD suite"
fi
