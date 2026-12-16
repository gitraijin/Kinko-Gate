# Security

Kinko Gate decides who gets into servers, so security reports are welcome and handled first.

## Reporting a vulnerability

Please do not open a public issue. Report privately, either

- with GitHub's private vulnerability reporting: the **Security** tab of
  https://github.com/gitraijin/Kinko-Gate → *Report a vulnerability*, or
- as an encrypted Nostr direct message (NIP-17) to RaijinHub:
  `npub1vu0cdglzl5l40gcyg5wlfgup4c5zfgp39kaydmzjs5vmrwpz6m3sucjhpf`.

Say what you found, how to reproduce it and which version you tested. You get an answer
within a few days; a fix is released as soon as it is ready, and you are credited in the
release notes unless you prefer otherwise.

Only the latest release gets security fixes.

## What the gate protects against

- **Logins need the signer app.** Every web login, SSH certificate and admin change is a
  signed approval from the user's own signer (a dedicated event kind that signers never sign
  without asking). The gate never sees a secret key.
- **A stolen cookie is not enough to change anything.** Admin changes need a fresh approval;
  sessions are bound to one host and can follow the time chosen in the signer app.
- **Strangers cannot use the relay.** It accepts only NIP-46 messages from configured users
  after NIP-42 authentication, stores nothing, and drops connections that do not authenticate
  within a minute.
- **No push floods.** Login and SSH requests are limited per address and per account, and an
  account never has more than two requests waiting in its signer app.
- **The web admin stays inside** by default (`admin_access: local`: loopback, private networks,
  the tailnet). `kinko-gate admin-access all` opens it to every address the gate answers.
- **Pages** are served with a strict Content-Security-Policy, no framing, no referrer.
- **The service** runs as its own user with systemd sandboxing (no new privileges, read-only
  system, no capabilities, syscall filter).
- **Releases** are built from this repository; `SHA256SUMS` is signed with the RaijinHub
  release key (`774A 9E07 9165 2C79 EB27  EC20 CF80 DE65 3E9A 3C20`), and the install script
  checks that signature with the key built into it.

## What it does not protect against

- A compromised phone or signer app: whoever controls the signer can approve logins.
- A compromised gate host (root): it holds the SSH CA key and the sessions.
- Lost keys without a backup: keep the recovery words or the nsec. Without them, an admin
  on the server adds a new key with `kinko-gate user add`.
