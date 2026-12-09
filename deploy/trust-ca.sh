#!/bin/sh
# Make this host accept Kinko Gate SSH certificates. Run as root:
#   trust-ca.sh <host name in the gate config> <ca public key file> <login> [login...]
# Certificates carry the principal "<login>@<host name>"; only those are accepted here.
# Existing authorized_keys keep working (they are the break-glass access).
set -eu
[ $# -ge 3 ] || { echo "usage: $0 <host-name> <ca.pub> <login> [login...]" >&2; exit 2; }
NAME=$1; CA=$2; shift 2
install -m 0644 "$CA" /etc/ssh/kinko-gate-ca.pub
install -d -m 0755 /etc/ssh/auth_principals
for login in "$@"; do
  id "$login" >/dev/null
  printf '%s@%s\n' "$login" "$NAME" > "/etc/ssh/auth_principals/$login"
  chmod 0644 "/etc/ssh/auth_principals/$login"
done
cat > /etc/ssh/sshd_config.d/30-kinko-gate.conf <<X
# Kinko Gate: short-lived user certificates from the gate's CA.
TrustedUserCAKeys /etc/ssh/kinko-gate-ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
X
sshd -t
systemctl reload ssh
echo "ok: $NAME trusts the Kinko Gate CA for: $*"
