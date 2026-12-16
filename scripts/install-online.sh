#!/bin/sh
# Kinko Gate installer (https://raijinhub.com/kinko-gate/). Run as root:
#
#   curl -fsSL https://raijinhub.com/kinko-gate/install.sh | sudo sh -s -- \
#     --host gate.example.com --admin npub1... [--reach local|public] [--web auto|caddy|nginx|none]
#
# It downloads the release for this machine from GitHub, checks the PGP signature of
# SHA256SUMS against the RaijinHub release key built into this script (gpgv or gpg) and
# the SHA-256 sum of the archive, installs it and runs `kinko-gate init` with the same
# flags (see `kinko-gate init -h`). A tampered release on GitHub alone is not enough.
# Without --host/--admin it asks, if there is a terminal. On a host that already has a
# config it only updates the files and restarts the service.
#
#   --version 0.1.0   install this release instead of the latest
#   --no-init         only install or update the files
#   --insecure-no-signature   install without gpgv/gpg (only the SHA-256 sum is checked)
#   --web auto        (default) Caddy or nginx if installed, else it installs Caddy
#
# Everything else (--reach, --theme, --name, --admin-name, --json, --force) goes to
# `kinko-gate init`.
set -eu

REPO=gitraijin/Kinko-Gate
BASE=${KINKO_GATE_BASE_URL:-https://github.com/$REPO/releases}
VERSION=latest
HOST=
ADMIN=
REACH=
WEB=auto
INIT=1
JSON=0
NOSIG=0

# RaijinHub Releases <raijinhub@proton.me>, Ed25519, also at
# https://raijinhub.com/assets/raijinhub-release-key.asc
KEY_FPR=774A9E0791652C79EB27EC20CF80DE653E9A3C20
KEY_B64="mDMEawX83RYJKwYBBAHaRw8BAQdAzfEwpUuglClMh+fvLu/LW2UaYfeGnm5W4PFuegMUmHq0KFJh
aWppbkh1YiBSZWxlYXNlcyA8cmFpamluaHViQHByb3Rvbi5tZT6ImQQTFgoAQRYhBHdKngeRZSx5
6yfsIM+A3mU+mjwgBQJrBfzdAhsDBQkJZgGABQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJ
EM+A3mU+mjwgYdUA/1A4gBVvFsa11Y7cjyb/UjQNFlMs//v6NajlzDwxcpOaAQCBGpQDkuyNHjJq
wd3WmUvLmD36fQzXRVs47r4ll2h0Dg=="
PASS=

say() { [ "$JSON" = 1 ] && echo "$*" >&2 || echo "$*"; }
die() { echo "kinko-gate install: $*" >&2; exit 1; }
quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

while [ $# -gt 0 ]; do
  case $1 in
    --version) VERSION=${2#v}; shift 2 ;;
    --host) HOST=$2; shift 2 ;;
    --admin) ADMIN=$2; shift 2 ;;
    --reach) REACH=$2; shift 2 ;;
    --web) WEB=$2; shift 2 ;;
    --no-init) INIT=0; shift ;;
    --insecure-no-signature) NOSIG=1; shift ;;
    --json) JSON=1; PASS="$PASS --json"; shift ;;
    --force) PASS="$PASS --force"; shift ;;
    --theme|--name|--admin-name|--admin-access) PASS="$PASS $1 $(quote "$2")"; shift 2 ;;
    --host=*|--admin=*|--reach=*|--web=*|--version=*)
      k=${1%%=*}; v=${1#*=}; shift; set -- "$k" "$v" "$@" ;;
    -h|--help) sed -n '2,20p' "$0" 2>/dev/null || true; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root (sudo sh -s -- ...)"
[ "$(uname -s)" = Linux ] || die "the gate runs on Linux; for the SSH client on other systems see https://github.com/$REPO/releases"
command -v systemctl >/dev/null || die "systemd is needed"
case $(uname -m) in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "no release for $(uname -m)" ;;
esac
command -v curl >/dev/null || die "curl is needed"
command -v sha256sum >/dev/null || die "sha256sum is needed"

UPDATE=0
if [ -e /etc/kinko-gate/config.json ] && [ -z "$HOST" ]; then
  UPDATE=1
  INIT=0
fi

# Ask what is missing, on the terminal (stdin is this script when piped from curl).
if [ "$INIT" = 1 ] && { [ -z "$HOST" ] || [ -z "$ADMIN" ]; }; then
  { true </dev/tty; } 2>/dev/null || die "give --host and --admin (no terminal to ask on)"
  echo "Kinko Gate: log in to your servers with a Nostr signer app."
  [ -n "$HOST" ] || { printf "Host name of the gate (e.g. gate.example.com): "; read -r HOST </dev/tty; }
  [ -n "$ADMIN" ] || { printf "npub of the first admin: "; read -r ADMIN </dev/tty; }
  if [ -z "$REACH" ]; then
    printf "Who may reach it: local (private networks + tailnet) or public? [local]: "
    read -r REACH </dev/tty
  fi
fi
REACH=${REACH:-local}

# --------------------------------------------------------------- download + check
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
FILE=kinko-gate-linux-$ARCH.tar.gz
if [ "$VERSION" = latest ]; then URL=$BASE/latest/download; else URL=$BASE/download/v$VERSION; fi
say "downloading $FILE ($VERSION) ..."
curl -fsSL --proto '=https,http' -o "$TMP/$FILE" "$URL/$FILE" || die "download failed: $URL/$FILE"
curl -fsSL -o "$TMP/SHA256SUMS" "$URL/SHA256SUMS" || die "download failed: $URL/SHA256SUMS"
if command -v gpgv >/dev/null || command -v gpg >/dev/null; then
  curl -fsSL -o "$TMP/SHA256SUMS.asc" "$URL/SHA256SUMS.asc" || die "download failed: $URL/SHA256SUMS.asc"
  printf '%s' "$KEY_B64" | base64 -d > "$TMP/release-key.gpg"
  if command -v gpgv >/dev/null; then
    gpgv --keyring "$TMP/release-key.gpg" --status-fd 1 "$TMP/SHA256SUMS.asc" "$TMP/SHA256SUMS" 2>/dev/null > "$TMP/sig.status" || true
  else
    mkdir -m 700 "$TMP/gnupg"
    gpg --homedir "$TMP/gnupg" --batch --quiet --import "$TMP/release-key.gpg" 2>/dev/null
    gpg --homedir "$TMP/gnupg" --batch --status-fd 1 --verify "$TMP/SHA256SUMS.asc" "$TMP/SHA256SUMS" 2>/dev/null > "$TMP/sig.status" || true
  fi
  grep -q "^\[GNUPG:\] VALIDSIG $KEY_FPR " "$TMP/sig.status" || die "the signature of SHA256SUMS is not valid: not installed"
  say "signature ok (RaijinHub release key)"
elif [ "$NOSIG" = 1 ]; then
  say "warning: no gpgv or gpg, the signature is NOT checked (--insecure-no-signature)"
else
  die "gpgv or gpg is needed to check the signature (apt install gpgv / dnf install gnupg2), or pass --insecure-no-signature"
fi
(cd "$TMP" && grep " $FILE\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch for $FILE: not installed"
say "checksum ok"
mkdir "$TMP/x"
tar -xzf "$TMP/$FILE" -C "$TMP/x"
D=$(find "$TMP/x" -mindepth 1 -maxdepth 1 -type d | head -1)
[ -x "$D/kinko-gate" ] || die "the archive has no kinko-gate binary"

# --------------------------------------------------------------- web server
if [ "$INIT" = 1 ] && [ "$WEB" = auto ]; then
  if command -v caddy >/dev/null; then WEB=caddy
  elif command -v nginx >/dev/null; then WEB=nginx
  else WEB=caddy
  fi
fi
if [ "$INIT" = 1 ] && [ "$WEB" = caddy ] && ! command -v caddy >/dev/null; then
  say "installing Caddy ..."
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq gpg debian-keyring debian-archive-keyring apt-transport-https >/dev/null
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt > /etc/apt/sources.list.d/caddy-stable.list
    chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq
    apt-get install -y -qq caddy >/dev/null
  elif command -v dnf >/dev/null; then
    dnf install -y -q caddy || { dnf install -y -q 'dnf-command(copr)' && dnf copr enable -y @caddy/caddy && dnf install -y -q caddy; }
  elif command -v pacman >/dev/null; then
    pacman -S --noconfirm --needed caddy
  else
    die "install Caddy yourself (https://caddyserver.com/docs/install), then run this again"
  fi
  command -v caddy >/dev/null || die "Caddy could not be installed"
fi

# --------------------------------------------------------------- install
export KINKO_GATE_INSTALLER=1
if [ "$JSON" = 1 ]; then sh "$D/deploy/install.sh" "$D/kinko-gate" >&2; else sh "$D/deploy/install.sh" "$D/kinko-gate"; fi
mkdir -p /usr/local/share/kinko-gate
rm -rf /usr/local/share/kinko-gate/deploy
cp -r "$D/deploy" /usr/local/share/kinko-gate/

if [ "$UPDATE" = 1 ]; then
  say "updated to $(/usr/local/bin/kinko-gate version)"
  exit 0
fi
[ "$INIT" = 1 ] || exit 0

# Public gates need ports 80 and 443 (Caddy gets the certificate on port 80).
if [ "$REACH" = public ]; then
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 80/tcp >/dev/null && ufw allow 443/tcp >/dev/null && say "ufw: opened ports 80 and 443"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --add-service=http --add-service=https && firewall-cmd -q --reload && say "firewalld: opened http and https"
  fi
fi

eval "set -- $PASS"
exec /usr/local/bin/kinko-gate init --host "$HOST" --admin "$ADMIN" --reach "$REACH" --web "$WEB" "$@"
