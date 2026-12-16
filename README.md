# Kinko Gate

Log in to your own servers with a Nostr signer app: web services behind nginx or Caddy, and SSH.
Every login is a request on your phone that you approve.

- **Built-in private relay**: carries only NIP-46 messages (kind 24133) and stores nothing.
  Every connection has to authenticate with NIP-42 as a configured user, so nothing leaves
  your network and strangers cannot even subscribe.
- **Web login**: nginx `auth_request` or Caddy `forward_auth` asks the gate; the login page pairs a signer once
  (nostrconnect QR code) and later sends a push request to it. A NIP-07 browser extension
  works too. Sessions are bound to one host.
- **Sessions follow the signer app**: if the signer appends an `expires` tag to the approval
  (Kinko does when you allow for 15 min, 1 h, ...), the browser session ends then, at most
  after `session_hours`. Open pages check with the signer every two minutes: extended there
  means longer here, ended there means logged out here. A session bar shows who is logged in,
  the time left and a logout link.
- **SSH certificates**: `kinko-gate ssh <host>` sends the device's public key; after approval,
  the gate's CA signs a certificate valid for minutes, with the single principal
  `<login>@<host>`. Hosts trust the CA and list principals per account. Device keys can be
  registered per user (`kinko-gate key`), so a login needs the registered device and the phone.
- **Web admin** (`/_gate/admin`, for the `admin` group): add and remove users (name + npub),
  put them into groups, and choose which services and SSH hosts each group may use. Every
  change is approved in the admin's signer app; you cannot remove the last admin or your
  own admin rights. Removed users lose their sessions and signer pairing. The admin writes
  `<state_dir>/access.json`; from then on its users and groups replace those of the config
  file (services and SSH hosts stay there).
- **Allowed networks**: the tailnet by config, plus private networks you add and remove with
  `kinko-gate net` (kept in step with an nftables set).
- **Audit log**: every login, denial, pairing and certificate, with the ID of the signed
  approval event.

Approvals use their own event kind (default 21027), not NIP-98's 27235: signers often sign
27235 without asking, and an approval that nobody sees is not an approval.

It works with any NIP-46 signer (Kinko, Amber, nsec.app, ...). The full
protocol (event format, answer rules, session semantics) is documented in
[PROTOCOL.md](PROTOCOL.md).

## Commands

```text
kinko-gate init --host <name> --admin <npub> [--reach local|public] [--web auto|caddy|nginx|none] [--json]
kinko-gate service list | add <host> [--name N] [--groups g1,g2] [--upstream addr] | rm <host>
kinko-gate user list | add <name> <npub> [--groups g1,g2] | groups <name> <g1,g2> | rm <name|npub>
kinko-gate admin-access [off|local|all]
kinko-gate serve [-c /etc/kinko-gate/config.json]
kinko-gate ssh [-l login] <host> [ssh args...]     # client, config in ~/.config/kinko-gate/client.json
kinko-gate net list | add <cidr> [name] | rm <cidr> | sync
kinko-gate key list [user] | add <user> <pubkey|file> [name] | rm <user> <fingerprint|name>
kinko-gate check | unpair <npub> | version
```

## Install

On the server that will run the gate (Linux with systemd, as root):

```sh
curl -fsSL https://raijinhub.com/kinko-gate/install.sh | sudo sh -s -- \
  --host gate.example.com --admin npub1... --reach local
```

- `--reach local`: only private networks and the tailnet reach the login (home lab, VPN).
  `--reach public`: everyone reaches the login page; logins still need the signer approval.
- `--web auto` (default) uses Caddy or nginx if one is installed, otherwise it installs Caddy.
  Caddy is set up completely (certificates included); nginx gets snippets that you include
  in a server block with your certificate.
- The script downloads the release for this machine, checks the PGP signature of
  `SHA256SUMS` with the RaijinHub release key built into it (needs `gpgv` or `gpg`) and the
  SHA-256 sum of the archive, installs it and
  runs `kinko-gate init`, which writes `/etc/kinko-gate/config.json`, sets up the web server
  and starts the service. `--json` prints the result for scripts.
- Then open `https://gate.example.com/_gate/login`, pair your signer app with the QR code,
  and manage users, groups and the design at `/_gate/admin`.
- Running the command again without `--host` updates the files and keeps the config.

Tell your agent: *Install Kinko Gate on this server following
https://raijinhub.com/kinko-gate/agent.md*. That guide is [AGENTS.md](AGENTS.md).

Protect another site behind the gate (Caddy setup):

```sh
sudo kinko-gate service add grafana.example.com --upstream 127.0.0.1:3000 --name Grafana
```

From source:

```sh
CGO_ENABLED=0 go build -trimpath -o kinko-gate .
sudo deploy/install.sh ./kinko-gate              # user, /etc/kinko-gate, SSH CA, systemd unit
sudo kinko-gate init --host gate.example.com --admin npub1...
```

Releases: `scripts/release.sh <version>` builds `dist/` (Linux and macOS archives,
`SHA256SUMS`, signed with `SIGN_KEY`).

### Web admin and lost keys

The web admin (`/_gate/admin`) answers only from loopback, private networks and the tailnet
(`"admin_access": "local"`, the default; `"admin_networks"` adds more). On a gate that faces
the internet, reach the server over your tailnet or LAN for admin work, or open it with
`kinko-gate admin-access all` (every change is still approved in the signer app).
`kinko-gate admin-access off` turns it off.

The same users can be managed from the shell, for scripts and for the day a key is lost:

```sh
kinko-gate user list
kinko-gate user add alice2 npub1... --groups admin
kinko-gate user rm alice
```

Keep a backup of every admin key (recovery words or nsec). With it, restore the key in a
signer app and pair again on the login page; nothing changes on the gate. Without it, an
admin with root on the server adds the new key as above.

### Design

The login page, the web admin and the session bar come in eight designs: `kinko` (gold,
default), `raijin`, `light`, `read`, `fujin`, `sakura`, `ocean` and `cyber` (the themes of
RaijinNews). Admins pick one in the Design tab of `/_gate/admin`; it is saved like every
admin change, after the approval in the signer app. Without the web admin, set `"theme"` in
config.json.

### Manual web server setup

nginx: `deploy/nginx/gate-http.conf` (http context), `gate-host.conf` (server of the gate
host), `protect.conf` (where a login is required), `remote-host.conf` (other hosts that
proxy `/_gate/` to the gate host).

Caddy (v2.7+): `deploy/caddy/gate-host.caddy` and `remote-host.caddy` hold snippets
(`kinko_gate`, `kinko_gate_protect`); import the file at the very top of the Caddyfile,
because it carries a global options block. Caddy calls `/_gate/auth?redirect=1`:
without a session the gate answers 302 to its login page and returns to `X-Forwarded-Uri`
afterwards. The protected service gets `X-Gate-User`, `X-Gate-Roles` and `X-Gate-Pubkey`.

Session bar: add `<script src="/_gate/static/bar.js" defer></script>` to protected pages
(an element with `data-kinko-gate` holds it, else it floats in a corner). For pages you do
not write yourself, `deploy/nginx/bar.conf` adds it with `sub_filter`. When the time is up
or the session was ended in the signer app, the bar sends the page to the login.

SSH hosts: `deploy/trust-ca.sh <name> ssh_ca.pub <login...>`. Existing `authorized_keys`
keep working; keep one as break-glass access.

Client (`~/.config/kinko-gate/client.json`):

```json
{"url": "https://gate.example.com", "npub": "npub1...", "connect": "10.0.0.5:443"}
```

`connect` is optional: dial that address while keeping the TLS name of `url`.

## Security

See [SECURITY.md](SECURITY.md) for what the gate protects against and how to report a
vulnerability privately.

## Tests

`go test ./...` runs the whole flow against a fake signer (pairing, push, rejection, host
binding, networks, SSH certificates, registered keys). `tools/testsigner` plays a signer
against a real gate.

## License

AGPL-3.0-or-later
