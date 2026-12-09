#!/bin/sh
# Install or update Kinko Gate on the gate host. Run as root next to the binary:
#   install.sh [path/to/kinko-gate]
# Creates the service user, /etc/kinko-gate (config root:kinko-gate 0640), the SSH CA key
# (once), the systemd unit and the nftables drop-in. The config itself is yours.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-$HERE/kinko-gate}
id kinko-gate >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin kinko-gate
install -m 0755 "$BIN" /usr/local/bin/kinko-gate
install -d -m 0750 -o root -g kinko-gate /etc/kinko-gate
[ -e /etc/kinko-gate/config.json ] || install -m 0640 -o root -g kinko-gate "$HERE/config.example.json" /etc/kinko-gate/config.json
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
install -d /etc/systemd/system/nftables.service.d
install -m 0644 "$HERE/nftables-kinko-gate.conf" /etc/systemd/system/nftables.service.d/kinko-gate.conf
systemctl daemon-reload
/usr/local/bin/kinko-gate check -c /etc/kinko-gate/config.json
systemctl enable kinko-gate
systemctl restart kinko-gate
sleep 1
systemctl --no-pager --lines=5 status kinko-gate
