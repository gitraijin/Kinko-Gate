# Kinko Gate Approval Protocol

How a Kinko Gate instance and a NIP-46 signer app agree that a human
approved a login. The gate sends an *approval event* to the phone over the
NIP-46 channel, the user confirms it in the signer app, the signer returns
the signed event, and the gate verifies it before opening a session.

The protocol is plain NIP-46 (kind 24133) plus one dedicated event kind for
approvals (default **21027**, configurable). It deliberately does not use
NIP-98's kind 27235: most signers sign 27235 silently as a "basic action",
and an approval that nobody looked at is not an approval.

## Transport

- **Relay.** The gate runs a private relay (`relay_urls` in the config, e.g.
  `wss://mgmt.raijinhub.com/_gate/relay`). It carries only NIP-46 messages
  (kind 24133, NIP-44-encrypted RPC), stores nothing, and replays events of
  the last 2 minutes to signers that just reconnected. Every connection
  authenticates with NIP-42 using the pubkey of a **configured user**; only
  configured pubkeys may read and write, each published event must carry a
  `p` tag addressed to the gate's client key, and up to 8 subscriptions are
  allowed per connection. Strangers cannot even subscribe.
- **NIP-46 RPC.** Requests are `{"id", "method", "params"}` and answers
  `{"id", "result", "error"}`, NIP-44-encrypted between the gate's client key
  and the signer. Methods used: `get_public_key` (pairing) and `sign_event`
  (approvals).
- **Pairing.** The gate's login page offers a `nostrconnect://` URI (QR
  code):

  ```text
  nostrconnect://<gate-client-pubkey>?relay=<url>&secret=<32 hex>&name=<gate name>&perms=sign_event:<approval_kind>
  ```

  The signer echoes the `secret`, then the gate calls `get_public_key`
  (2-minute timeout) and stores the link: user pubkey, signer pubkey, client
  key. Only configured Nostr accounts may pair.
- **NIP-07 alternative.** A NIP-07 browser extension can sign the approval
  itself. `POST /_gate/api` with `{"mode": "nip07"}` returns
  `{"attempt", "template"}` (the unsigned event); the extension signs it and
  posts `{"attempt", "event"}` to `POST /_gate/api/nip07`. The event is
  verified exactly like a NIP-46 answer, and each template is good for one
  attempt.
- **Timeouts.** A push approval (login, SSH, admin change) waits up to
  170 seconds for the phone; a session check (renew) waits 25 seconds. While
  the phone is offline the request stays buffered on the relay for 2
  minutes, then the gate gives up.

## The approval event

The gate builds an unsigned event and sends it as a NIP-46 `sign_event`
request; the request body is the event JSON with `pubkey` set to the user's
configured key. The signer app **shows the event to the user** and, when
approved, signs it unchanged and returns the signed event.

- **Kind:** `approval_kind` (config, default `21027`).
- **Base tags, in this order, all required:**

  | tag | value |
  |---|---|
  | `action` | `login`, `ssh`, `renew` or `admin` |
  | `target` | the web host; `login@host` for SSH; `admin@host` for admin changes |
  | `from` | client IP address |
  | `gate` | the gate's `name` (config) |
  | `challenge` | 32 hex characters, fresh per request (replay protection) |

- **Action-specific extra tags** (appended after the base tags):

  | action | extra tags | content line (example) |
  |---|---|---|
  | `login` | `service`, `machine` (only when configured for the host) | `Grafana – monitor.example.com (monitor01) – login from 100.64.0.5` |
  | `ssh` | `machine`, `login`, `key` (SHA-256 fingerprint, `SHA256:…` format; shown as `"name" SHA256:…` for registered keys) | `SSH raider@mgmt01 – login from 10.0.100.5 – key SHA256:…` |
  | `renew` | same as `login` for the session's host | `Grafana – monitor.example.com (monitor01) – session check from 100.64.0.5` |
  | `admin` | `service` = `<gate name> admin` | `Kinko Gate admin – mgmt.example.com – add user bob (team) – from 100.64.0.5` |

The `content` line is a single human-readable sentence ("what is logged in
to, from where") that reads well in the signer app and in the audit log.

## The answer

The signer returns the signed event as the NIP-46 `sign_event` result. The
gate accepts it only when:

- it is signed by the user's configured pubkey (valid id and signature),
- kind and content are unchanged,
- the tags are unchanged in the same order — with exactly one exception:
  the signer may **append** a single `["expires", "<unix seconds>"]` tag at
  the end,
- `created_at` differs from the request's by at most 300 seconds.

Anything else is refused. A denial in the signer app is a NIP-46 error
(`unauthorized`, `reject` or `denied`).

## Session semantics

- **`expires` present** — the session follows the signer app and ends at
  that time. The value comes from the time limit the user chose in the app
  (for example "15 min" or "1 h"). Open pages poll `POST /_gate/api/renew`
  every 2 minutes; the gate then asks the signer for an approval with
  `action: "renew"` (at most once a minute per session). The signer answers
  **without asking the user**: while the chosen time runs it signs again
  (with the current end); once it ran out or was ended in the app it
  rejects. Extended there → longer here; ended there → logged out here
  (401).
- **`expires` absent** — a fixed session of `session_hours` (config,
  default 12), ending on its own.
- **Phone offline** — a renew without an answer changes nothing; the
  session lives until its end.

Of the four actions, `renew` is the only one a signer app may (must) answer
without a user prompt.

## Signer app requirements (summary)

A NIP-46 client works with the gate when it:

1. pairs with the `nostrconnect://` URI (NIP-46 over the given relays),
2. asks the user for every `sign_event` of the approval kind (never a
   silent "basic action"),
3. shows what is logged in to: `action`, `target`, `service`, `machine`,
   `login`, `key`, `from` (Kinko renders this as "Grafana · monitor01" /
   "SSH raider@mgmt01"),
4. may offer time-limited approval: append `["expires", <unix seconds>]` as
   the last tag,
5. answers `renew` requests automatically: sign with the current end while
   the limit runs, reject once it is over or was ended.

Kinko specifics (not required by the protocol, since Kinko 0.4.0):
approvals are remembered per target (`ssh:<host>:<login>`,
`login:<host>`), so an hour for one service does not open another; running
approvals appear under "Aktive Sitzungen" with a countdown and can be
extended or ended.

## Compatibility

- **Kinko < 0.4.0** sends no `expires` tag; the gate then uses
  `session_hours` for every session.
- The approval kind is a per-instance setting (`approval_kind`); the tags,
  the answer rules and the session semantics above are the protocol.

## Configuration

| key | default | meaning |
|---|---|---|
| `approval_kind` | `21027` | kind of the approval event |
| `session_hours` | `12` | session length when there is no `expires` |
| `relay_urls` | – | public URL(s) of the built-in relay |
| `name` | `Kinko Gate` | gate name, used in the `gate` tag and content lines |
| `listen` | `127.0.0.1:8091` | HTTP listener (behind nginx/Caddy) |
