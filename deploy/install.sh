#!/bin/sh
# Install or update the Kinko Gate files on the gate host. Run as root next to the binary:
#   install.sh [path/to/kinko-gate]
# Creates the service user, /etc/kinko-gate, the SSH CA key (once) and the systemd unit.
# A new host then needs `kinko-gate init --host ... --admin npub1...` (writes the config,
# sets up the web server, starts the service). An existing config is checked and the
# service restarted, so this is also the update.
# KINKO_GATE_NFT=1 installs the nftables drop-in that refills the set of "kinko-gate net".
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-$HERE/kinko-gate}
[ -x "$BIN" ] || BIN=$HERE/../kinko-gate
id kinko-gate >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin kinko-gate
install -m 0755 "$BIN" /usr/local/bin/kinko-gate
install -d -m 0750 -o root -g kinko-gate /etc/kinko-gate
for f in networks.json ssh-keys.json; do
  [ -e /etc/kinko-gate/$f ] || { echo '[]' > /etc/kinko-gate/$f; chown root:kinko-gate /etc/kinko-gate/$f; chmod 0640 /etc/kinko-gate/$f; }
done
if [ ! -e /etc/kinko-gate/ssh_ca ]; then
  ssh-keygen -q -t ed25519 -N '' -C "kinko-gate CA $(hostname)" -f /etc/kinko-gate/ssh_ca
  chown root:kinko-gate /etc/kinko-gate/ssh_ca /etc/kinko-gate/ssh_ca.pub
  chmod 0640 /etc/kinko-gate/ssh_ca; chmod 0644 /etc/kinko-gate/ssh_ca.pub
  echo "new SSH CA: $(cat /etc/kinko-gate/ssh_ca.pub)"
fi
install -m 0644 "$HERE/kinko-gate.service" /etc/systemd/system/kinko-gate.service
if [ "${KINKO_GATE_NFT:-0}" = 1 ] || [ -e /etc/systemd/system/nftables.service.d/kinko-gate.conf ]; then
  install -d /etc/systemd/system/nftables.service.d
  install -m 0644 "$HERE/nftables-kinko-gate.conf" /etc/systemd/system/nftables.service.d/kinko-gate.conf
fi
systemctl daemon-reload
if [ -e /etc/kinko-gate/config.json ]; then
  /usr/local/bin/kinko-gate check -c /etc/kinko-gate/config.json
  systemctl enable kinko-gate
  systemctl restart kinko-gate
  sleep 1
  systemctl --no-pager --lines=5 status kinko-gate
elif [ -z "${KINKO_GATE_INSTALLER:-}" ]; then
  echo "installed $(/usr/local/bin/kinko-gate version); next: kinko-gate init --host <name> --admin <npub>"
fi
