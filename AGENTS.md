# Installing Kinko Gate: guide for AI agents

You are asked to install **Kinko Gate** on a Linux server. Kinko Gate puts a login in
front of web services and SSH: every login is a request that the user approves in a Nostr
signer app on their phone (Kinko, Amber, ...). Source:
https://github.com/gitraijin/Kinko-Gate (AGPL-3.0).

Follow these steps in order. Do not invent other ways; if a step fails, report the error
output to the user.

## 1. Ask the user (unless they already told you)

1. **Host name** of the gate, e.g. `gate.example.com`. It must be a DNS name (not an IP) that
   points to this server, or a tailnet name like `server.tailnet-name.ts.net`.
2. **npub** of the first admin (`npub1...`, 63 characters). This is the user's Nostr public
   key from their signer app. Never ask for an nsec, and refuse to handle one.
3. **Reach**: `local` (only private networks and the tailnet can reach the login; the default,
   good for home labs) or `public` (anyone on the internet can reach the login page; logins
   still need an approval in the admin's signer app).
4. **Web server**, only if the server already runs one: Caddy is set up completely. With nginx,
   Kinko Gate installs snippets and the user (or you) still adds a server block with a TLS
   certificate. Without a web server, Caddy is installed.

## 2. Check the server

- Linux with systemd, x86_64 or arm64, root access (`sudo`), `curl`, and `gpgv` or `gpg`
  (the installer checks the release signature; `apt install gpgv` or `dnf install gnupg2`).
  Never pass `--insecure-no-signature` unless the user asks for it.
- `public`: DNS of the host name points to this server; ports 80 and 443 are reachable from the
  internet (the installer opens them in ufw or firewalld when one is active; cloud firewalls
  you have to open yourself, or ask the user to).
- `local` with a `*.ts.net` name: Tailscale runs, HTTPS certificates are enabled for the
  tailnet (admin console → DNS → HTTPS Certificates), and Caddy may fetch them:
  `TS_PERMIT_CERT_UID=caddy` in `/etc/default/tailscaled`, then `systemctl restart tailscaled`.
  Warn the user first if your own SSH connection runs over Tailscale: it drops for a moment.

## 3. Install

```sh
curl -fsSL https://raijinhub.com/kinko-gate/install.sh | sudo sh -s -- \
  --host gate.example.com --admin npub1... --reach local --json
```

Add `--web nginx` or `--web none` when the user wants that; the default `auto` takes Caddy or
nginx if installed, otherwise it installs Caddy.

The installer downloads the release for this machine from GitHub, checks the PGP signature
and the SHA-256 sum,
installs `/usr/local/bin/kinko-gate`, creates `/etc/kinko-gate` and the service, then runs
`kinko-gate init`. With `--json` the last output is a JSON object:

```json
{"ok": true, "login_url": "https://gate.example.com/_gate/login", "admin_url": "...",
 "service": "running", "reached_over_https": true, "warnings": [], "next": ["..."]}
```

- `ok: false` or a non-zero exit: show the warnings to the user and stop.
- `reached_over_https: false`: the gate runs, but the host name does not answer over HTTPS yet
  (DNS, ports, certificate). Check `journalctl -u caddy -n 50` and tell the user what you find.

## 4. Hand over to the user

Tell the user, in their language:

1. Open the `login_url` on a computer, choose **Pair a signer app**, and scan the QR code with
   the signer app on the phone that holds the admin's key. Approve the connection and the
   login request in the app.
2. The `admin_url` then manages users (name + npub), groups and the design of the pages.
   Every change is approved in the signer app again. By default it answers only from private
   networks and the tailnet; with `--reach public` the user reaches it over the tailnet/LAN,
   or allows it from everywhere with `sudo kinko-gate admin-access all` (their decision).
3. **Back up the admin key**: the recovery words in the signer app (Kinko shows them) or the
   nsec, stored offline. Without a backup, a lost phone means `sudo kinko-gate user add` on
   the server.

You cannot do this step for them: the approval on their phone is the point.

## 5. Optional: protect other sites

For a web app on this server (Caddy setup only):

```sh
sudo kinko-gate service add grafana.example.com --upstream 127.0.0.1:3000 --name Grafana --groups admin
```

This adds the service to the gate and a Caddy site that requires a gate login, and reloads both.
The app gets the user in the headers `X-Gate-User`, `X-Gate-Roles` and `X-Gate-Pubkey`.
`sudo kinko-gate service list` shows them, `service rm <host>` removes one.

For SSH logins with short-lived certificates, see the README (`deploy/trust-ca.sh`,
`kinko-gate ssh`). Do not change the SSH configuration unless the user asks for it, and
always keep their existing key working as break-glass access.

## Files and commands

| What | Where |
| --- | --- |
| Config | `/etc/kinko-gate/config.json` (users there are replaced once the web admin saves) |
| Users and groups from the web admin | `/var/lib/kinko-gate/access.json` |
| Audit log | `/var/lib/kinko-gate/audit.log` |
| Caddy site | `/etc/caddy/kinko-gate.caddy` (generated, imported in `/etc/caddy/Caddyfile`) |
| Service | `systemctl status kinko-gate`, `journalctl -u kinko-gate` |
| Check config | `sudo kinko-gate check` |
| Users from the shell | `sudo kinko-gate user list` / `add <name> <npub> --groups admin` / `rm <name>` |
| Web admin reach | `sudo kinko-gate admin-access [local|all|off]` |
| Update | run the install command again without `--host`: it keeps the config |
