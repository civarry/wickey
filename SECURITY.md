# Security

## Reporting a vulnerability

Please report privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: on the repository page open the **Security** tab and
choose **Report a vulnerability** (Security Advisories). Include what you did, what you expected,
what happened, your OS and Node version, and a proof of concept if you have one. Do not include
a real provider key.

This is a small project maintained in spare time, so replies may take a while.

## Threat model

wickey defends against a **local program running as the same user, without the passphrase**:
an AI agent, a script, a dependency's install hook, or a web page in the user's browser. It aims
to keep that program from reading the real provider keys and from minting new proxy keys.

It is not a defense against someone who already has the passphrase, an attacker with root or a
kernel-level foothold, or a compromised provider.

## What is protected

- Real provider keys are only in `vault.json`, encrypted with AES-256-GCM under a data key that
  is wrapped with a scrypt-derived key (N=2^17 by default). They are decrypted only in the
  running proxy's memory, and only the proxy's outgoing request carries one.
- Proxy keys are short-lived and work only against the local proxy.
- Proxy keys are **shown once**, in the response to issue or rotate, and never stored. The database
  keeps SHA-256(key) (the row signature covers it) and the last 5 characters for display. No API
  route, CLI command or file can show a key again; a lost key means rotating. A local program with
  key A therefore cannot read key B from the database, the API or `wickey show`.
- Every `/api` route needs a **session**, except the sign-in status, setup, unlock, sign-in and
  lock routes (lock only ends the grace period and clears sessions, so anyone may do it; if it
  ever also locks the vault or stops proxy traffic it must require a session again). A session exists only after the passphrase was typed (setup, unlock, or sign-in), is a
  256-bit random id kept in the proxy's memory (a restart signs everyone out), travels in an
  `HttpOnly; SameSite=Strict; Path=/` cookie, expires after 12 hours idle, and is cleared for
  everyone by Lock. Without one, a local program gets 401 `session_required` for everything,
  including the proxy list.
- **First-time setup needs the person who started Wickey.** Before a vault exists, no session can
  exist, so `POST /api/setup` would otherwise let any local program set the first passphrase
  before the user does, and know it after the user adds real keys. Setup over HTTP therefore needs
  a one-time token. `wickey start` without a terminal prints it as a link
  (`http://127.0.0.1:<port>/#setup=…`): a URL fragment, which the browser never sends in requests,
  and which the dashboard removes from the address bar on load. The token is 256 bits, kept only in
  the proxy's memory, compared in constant time, cleared by any successful setup (dashboard or
  terminal), and gone when the process stops. A typo'd passphrase doesn't burn it. Without it,
  setup is 403 and no vault is created. Setup in a terminal (`wickey start`, `wickey setup`) is
  unchanged: the server starts listening only after the prompt is answered. The start-on-login
  service never prints a link, because its output goes to a log that any program running as you can
  read; set the passphrase in a terminal before installing it. Not covered: a program that runs
  `wickey start` itself sees its own link and can set up the vault of the instance it started. You
  would notice when Wickey asks you to unlock with a passphrase you never set; run `wickey reset`.
- `env` cleanup marks a name's expired proxies `cleaned_at` instead of deleting them, so their
  activity log survives and an agent cannot erase its trail by rerunning `env`. A cleaned-up proxy
  never authenticates and renew/rotate refuse it. `cleaned_at` is deliberately outside the row
  signature, so it is never trusted on its own: a row is hidden only when `cleaned_at` is set AND its
  signed expiry has passed. A DB edit that marks an ACTIVE key cleaned up therefore can't hide a
  working key: the dashboard and `list` show it with a "Tampered: marked cleaned up while active"
  warning, the proxy refuses it (fail closed, like a failed integrity check), and rotate clears the
  mark and gives a working key back. Log retention (per-key row caps, 30 days) bounds the size.
- Minting a key, or editing a credential so a real key could be sent elsewhere, needs the passphrase
  (or, inside a session, a running grace period). Expire, delete and remove do not need the
  passphrase, only a session, since they only remove access.
- The CLI asks for the passphrase for every command that changes something, signs in for that
  one command and signs out at the end. The session id is never written to disk. With no terminal
  to ask in (cron, CI, an agent's subprocess) it refuses.
- Database rows are HMAC-signed with a key from the vault, so rows written or edited directly in
  the SQLite file are refused.
- The management API only answers loopback Host/Origin requests that carry a custom header. These
  checks stay on top of the session: browsers treat every port on 127.0.0.1 as one site, so another
  local web page would be sent the cookie, and only the Origin and header checks stop it.
- Per-key limits (allowed models, requests per minute, a token cap, optional auto-renew) bound what
  a hijacked or runaway agent can do with a valid key. They are checked before a request is
  forwarded. Tightening a limit needs no passphrase; loosening or removing one, or turning on or
  extending auto-renew, does.
- Allowed models: Selected and None are enforced from the signed row. All means "the models the
  provider lists", checked against a cached list in `credential_models`. That cache is **not signed**:
  in All mode the provider would serve any model it lists anyway, so a forged list can only change
  which names are pre-filtered, never reach a model the key was not meant to have. A same-user
  attacker who can edit the file could mark a credential `unavailable`, which makes All keys pass
  models through (the pre-existing All behavior), or set `fetched_at` to cause extra upstream
  `/models` calls; use Selected for a hard restriction. Refreshes are single-flight and limited to
  one per 60 s per credential (the dashboard's forced refresh: one per 10 s), so unknown model names
  cannot make the proxy hammer the provider. Only HTTP 404/405/501 makes a list `unavailable`; a 200
  that is not a readable list refuses All keys. Fetch errors never include the API key.
- Limits, auto-renew settings, the lifetime, a row version and the usage totals are HMAC-signed with
  a key derived from the vault's data key. On disk that key exists only encrypted under the
  passphrase; in memory only in the running proxy. While running, the proxy remembers the latest row
  version and usage totals per key and refuses ("Needs review") a key whose stored data went
  backwards.
- The activity log holds metadata only (time, model, status, token counts, duration, refusal
  reason). Prompts and responses are never stored.
- Limited keys forward only a UTF-8 JSON body the proxy parsed and re-serialized, so the provider
  sees what was checked.

Limits do not stop a process that holds a valid key from using it within those limits until the key
expires or hits one.

## Where a key may be sent

A credential holds a real key and a base URL, so a bad URL is a way to leak the key or reach
internal services through the proxy. `src/netguard.ts` enforces this when a URL is saved and again
when the proxy connects.

- **Always refused:** cloud metadata and link-local destinations (169.254.0.0/16, fe80::/10,
  fd00:ec2::254, 100.100.100.200, their IPv4-mapped forms, `metadata`, `metadata.google.internal`,
  `metadata.goog`, `instance-data`, `instance-data.ec2.internal`), and unspecified addresses
  (0.0.0.0/8, `::`). These hand out cloud credentials to anything that can send a request.
- **The proxy itself:** a loopback URL on Wickey's own port is refused, since it would loop.
- **Transport:** only http and https, no `user:pass@`, and plain http only to loopback or private
  hosts. A public host needs https.
- **Connect time:** a public name that resolves to a refused address (DNS rebinding) is refused
  too. The request connects to the addresses that were checked, so they cannot change in between.
  Rows saved before these rules are judged on every use and answered with a 403 that says to edit
  the credential.
- **Deliberately allowed:** loopback and private ranges (10/8, 172.16/12, 192.168/16, 100.64/10,
  fc00::/7, `*.local`, `*.internal`, single-label names). Ollama, LM Studio and corporate gateways
  live there, and a user who can add a credential can already point it anywhere they choose. The
  API reports `baseUrlScope` (`public`, `private`, `loopback`) so the dashboard can flag them.
- **Not covered:** a hostname on a private network that the user controls can still point at any
  private service; this is a guard against accidents and metadata theft, not a network sandbox.

## What Wickey connects to and runs

Supply-chain scanners flag network, shell and filesystem access, and URL strings in the package.
Wickey needs each of them. This is the complete list, so you can check it against the code.

**Network.** No telemetry, no update check, no account.

- Outbound only to the base URL of a credential **you** added: forwarding a proxied request
  (`src/proxy.ts`) and fetching that provider's model list (`src/models.ts`). The built-in presets
  are `https://api.openai.com/v1`, `https://api.anthropic.com` and `https://openrouter.ai/api/v1`;
  they are contacted only once you add a credential for them.
- A DNS lookup of that base URL before connecting, to refuse cloud-metadata, link-local and
  unspecified addresses (`src/netguard.ts`). That is why `169.254.0.0` and `0.0.0.0` appear in
  the code: they are on the blocklist, never contacted.
- Everything else is `127.0.0.1` on your machine: the proxy, the dashboard, and the CLI talking to
  the running proxy.
- Other URL-looking strings are not contacted: the plist header in the macOS start-on-login file
  (`http://www.apple.com/DTDs/...`) and placeholder bases used to parse URLs (`http://x`).

**Programs it runs.** Always with `execFile` and an argument array (never through a shell), with a
timeout, and only for the feature named:

| Program | When | Why |
| --- | --- | --- |
| `/usr/bin/security` | macOS, after each signed event | Store the event log's anchor in the Keychain (no access-control prompt) |
| `/usr/bin/osascript` | macOS, on a notifying event | Show a desktop notification; the text is passed as arguments, never as script |
| `notify-send` | Linux, on a notifying event, if installed | Show a desktop notification |
| `launchctl` / `systemctl --user` / `schtasks` | `wickey service install`, `uninstall`, `status` | Start-on-login service |
| `xcrun swiftc`, `codesign -s -` | `wickey presence enable` / `repair` | Compile and ad-hoc sign the presence helper from `native/presence.swift` |
| `~/.wickey/bin/wickey-presence` | Presence mode on: unlock, passphrase change, turning an alert off | Ask the Secure Enclave for the presence approval; its SHA-256 is checked before every run |

**Files.** Only its data directory (`~/.wickey`, or `WICKEY_HOME`), the service definition when you
install the service (`~/Library/LaunchAgents/dev.wickey.proxy.plist` or
`~/.config/systemd/user/wickey.service`), and a `.env` file you explicitly import.

**Releases.** Published from GitHub Actions with npm provenance (`.github/workflows/release.yml`):
a version is staged by CI from a tagged commit, signed as built from this repository, and goes
public only after a maintainer approves it with 2FA. Actions are pinned to commit SHAs. Versions
up to 0.2.0 were published by hand without provenance.

## Red-team results (2026-10-23)

A red-team pass played a local attacker against the current code.

### Held

- Forging or editing database rows (HMAC signatures).
- Vault tampering, including weakened KDF parameters.
- API tricks with headers, Host, Origin, paths and request bodies.
- Request smuggling and header injection through the proxy.
- Upstream redirects (they are not followed by the proxy).
- Dashboard XSS (values are rendered as text).
- Minting from the CLI without a terminal.

### Key B from key A (2026-10-23, added with hashed keys and sessions)

A program that holds one proxy key (A) and no passphrase tried to get another (B). Checklist, each
with an automated test in `test/token-security.test.ts`:

- `/api/state`, `/api/requests`, per-proxy logs, with and without the `x-wickey` header and with
  key A as a bearer, API key or cookie: 401 or 403, and no response ever contains a full key.
- `POST /api/env`, rotate and issue without a session: 401, even with the right passphrase in the body.
- The database and its write-ahead log: no table holds a key; a database from before this change
  is scrubbed on open and its keys keep working.
- Editing `token_hash` in the file to a key the attacker knows: the row signature fails.
- `wickey show`, `list`, `env`, `issue`, `rotate` with no terminal: they print the masked key or
  refuse. None prints a key.
- A restart or Lock makes every old cookie useless.

Still possible: reading the proxy's memory with a debugger, or watching the user type the passphrase.

### Broken (accepted, documented)

- **Database rollback.** Restoring an older copy of the database revives a rotated or expired
  proxy key until its original expiry. The attacker must stop the proxy, and the user must unlock
  again afterwards. There is no same-user, cross-platform fix: any "latest state" record is also a
  file the attacker can restore. Mitigations: use short lifetimes, and rotate the real provider key
  after a real leak.

### Partial

- **Wrong-passphrase throttle.** It is held in memory, so restarting the proxy resets it. Offline
  guessing against a copied `vault.json` is the bigger threat anyway. Measured on an Apple-silicon
  Mac at scrypt N=2^17: about 172 ms per guess, roughly 6 guesses per second per core. Passphrase
  length is what protects you. Use a long one.
- **Debugger attach.** A program running as the same user could attach a debugger to the running
  proxy (this worked without root on macOS). Extracting keys from memory is likely feasible with
  effort; it was not demonstrated.

## Red-team results: per-key limits (2026-10-23)

A second round targeted the limits, playing a local attacker holding a valid limited key or write
access to the database file. Findings A to H were all fixed:

- **A.** A client-sent `stream_options` could poison the credential's usage flags, uncounting
  streams for every key on it. Now the client's `stream_options` are replaced, and only an error
  about our own option can set a flag.
- **B.** Bodies the proxy could not parse but a lenient provider accepts (UTF-16, a BOM,
  `"stream":1`) skipped metering. Capped keys now forward only the re-serialized UTF-8 JSON the
  proxy parsed, and any truthy `stream` counts as streaming.
- **C.** A model named in the URL path (Azure-style deployments) bypassed the allowlist. Such paths
  are refused on keys with an allowlist.
- **D.** Parallel requests could overshoot a cap without bound. Requests in flight now reserve
  tokens, and a capped key allows at most 8 at once.
- **E.** Restoring an older signed `proxies` row while running revived loosened limits or an
  expired key. Rows carry a signed version, and the proxy refuses one that went backwards.
- **F.** `ttl_seconds` was not signed, so editing it let one renewal jump to the maximum. It is
  signed now.
- **G.** A 502 for an unreachable provider renewed the key. Only a response from the provider counts.
- **H.** An unknown `Content-Encoding` left usage uncounted. Capped keys now ask the provider only
  for encodings the proxy can read.

Also fixed: refused requests could push forwarded entries out of the activity log. The two are
retained separately.

The passphrase gate held: no way was found to loosen a limit, enable auto-renew or mint a key
without the passphrase.

What remains:

- **Rollback across a restart.** The high-water checks live in the running proxy. Restoring an
  older database while it is stopped, then unlocking, is not detected, and restarting accepts older
  data. For a flagged key, rotate or delete it; don't restart.
- **Memory reading.** A same-user program that reads the proxy's memory could extract the signing
  key and forge rows.
- **Mock providers.** The results come from tests against mock providers. Real providers may report
  usage in ways not covered.
- **Overshoot.** Caps stop new requests. In-flight requests can exceed a cap by their reservations,
  and a response to a client that hung up can cost tokens nobody reads.
- **Uncounted usage.** If you allow it on a capped key, a provider that reports no usage runs
  uncounted.

## Red-team results: model lists and .env import (2026-10-23)

A third pass reviewed All/None/Selected model modes, the base URL guard and the .env import.

Held:

- Import and dry run return 401 without the passphrase, refuse more than 50 entries, and put no
  key in any response or log.
- Metadata, link-local and the proxy's own port are refused on add, edit and import across about
  40 encodings. An upstream 302 is not followed.
- None refuses every method. Loosening a model setting needs the passphrase.
- Duplicate JSON `"model"` keys forward the model that was checked. Parallel unknown models cause
  no extra fetches. Bodies stay intact after a slow list lookup. An 11 MB body gets a 413.

Fixed:

- **Forced refresh was unthrottled.** Any local process could make unlimited `/models` calls with
  the real key. Now single-flight and once per 10 s per credential.
- **A 200 that was not a model list passed everything.** A captive portal or gateway page made All
  keys pass any model for an hour. Now only 404/405/501 means "no list"; anything else unreadable refuses.
- **Models named in the path.** `/engines/<id>/...` and Bedrock-style `/model/<id>/invoke` slipped
  past the URL check. Now refused on keys with an allowlist.
- **Names such as `..`, `--help` and `-x`** passed validation and could act as options in pasted
  commands. Names must now start with a letter or digit. Existing names are not migrated.
- **A proxy key (`sk-wick-...`) could be stored as a provider key.** Refused on add, edit and import.

Accepted:

- The model-list cache is unsigned. A same-user process that can write the SQLite file can set
  `unavailable` to make All keys pass models through, or change `fetched_at` to cause extra
  upstream `/models` calls. Same class as the other same-user database-write gaps; use Selected
  for a hard restriction.
- One passphrase entered in the dashboard can authorize two dashboard actions that asked at the
  same moment, because the dialog is shared. This is within the same grace-period trust as
  everything else.

## Start-on-login service and logs

- The service always starts **locked**. The passphrase is never written to the plist, unit, task,
  environment or any file, so a restart or reboot leaves the proxy refusing key requests until you
  unlock it once. A reboot therefore cannot be used to get an unlocked proxy.
- The service definition holds only the node path, the script path and, if you set them at install
  time, `WICKEY_HOME` and `WICKEY_PORT`. OS commands run through `execFile` with argument
  arrays, never a shell string; paths are XML-escaped (plist) and quoted (systemd).
- Logs never contain secrets. Audit of every `console.*` and error path in `src/`: the only
  runtime messages are startup lines, the database error text from `logQuietly`, and the usage
  rollback notice (proxy id only). Upstream errors, request headers, bodies, keys and tokens are
  never logged, and the final uncaught-error handler logs the message only (no stack). As a second
  layer, the log writer redacts `sk-` shaped keys, `Bearer` values and `Authorization` / `x-api-key`
  values. That filter is a backstop for unknown key formats, not a guarantee. A test sends a real
  looking key through a service-mode proxy against an erroring upstream and checks the log.
- Permissions: data and logs directories `700`; vault, database (and its WAL files) and logs `600`,
  tightened on every start. Skipped on Windows.
- Logs are size-capped in-process (1 MB x 3 files). Under systemd the service's own stdout is
  discarded rather than sent to journald, so journald's limits do not apply.
- Windows start-on-login is experimental and unverified.

## Security event log (`events.log`)

An append-only, hash-chained file of security events with an HMAC (under a key derived from the
vault's data key) on entries written while unlocked. It exists so a same-user program without the
passphrase cannot quietly edit, delete, reorder or forge events: those break the chain or the MACs,
and `verifyLog` reports the first bad entry. Honest limits:

- **The anchor.** The newest entry that has a MAC is also recorded outside the log: in
  `events.anchor` (with a MAC, so it cannot be forged without the passphrase) and, on macOS, as a
  Keychain item (service `dev.wickey.events`, plain value so it survives a reset). Both are
  rewritten after every signed append and checked, once the vault is unlocked, before anything is
  appended or checkpointed. This catches: cutting entries off the end (`truncated`), rewriting the
  log, including as a self-consistent chain of unsigned entries that the next checkpoint would
  have signed (`mismatch`), deleting the anchor file (`missing`), and rolling back the file and the
  log but not the Keychain item (`rolled_back`). A reset followed by cutting the old entries is
  caught through the Keychain copy. Each detection appends a signed `tamper_detected` entry that
  stays in the log, prints one line to stderr, and makes `verifyLog` report `ok: false` until the
  record is written (afterwards the anchor follows the new head and the notes count detections).
- **Not detected: rolling back `events.log`, `events.anchor` AND the Keychain item together to an
  older genuine state.** The Keychain item has no access control, so any same-user program can
  rewrite it with `security`. Elsewhere than macOS there is only the file copy, so rolling back the
  log and the file together goes unnoticed. If the Keychain is unavailable (not macOS, a locked
  keychain, a 2 s timeout, `WICKEY_KEYCHAIN=0`, or under `node --test`) the check quietly relies
  on the file alone.
- **Entries written while locked (failed unlocks) carry no MAC.** A local program could add such
  entries. They are shown as "recorded while locked" and only become part of the authenticated
  chain when the next unlock appends a checkpoint; they are never presented as verified. The anchor
  is checked before that checkpoint, so a wholesale rewrite is flagged instead of signed in, but
  unsigned entries appended after the anchor are still folded in by the checkpoint.
- **Entries from before a `wickey reset` cannot have their MACs checked** (the key is gone). They
  are labelled "before reset, integrity not verifiable". The Keychain copy still ties them to the
  genuine log on macOS; without it, a program that rewrites the whole file with no MACs and a fake
  `reset` at the end is not detectable after a real reset.
- The file is readable by any same-user program; `data` is limited to ids, names and limits, never
  keys, tokens or passphrases. While the vault is locked only hashes and links are checked.
- Logging is a record, not a gate: if the file cannot be written, unlock, sign-in and lock still
  work (silently) and minting or credential changes go ahead with one line on stderr. The `via`
  field is a label the caller sends; a local program can fake it.

## Presence mode (macOS)

Opt-in. With it on, unlocking needs the passphrase **and** a human approving a system prompt (Touch
ID, login password or Apple Watch) backed by a Secure Enclave key. The point: a copied `vault.json`
cannot be guessed offline on another machine, because the data key is wrapped under
`HKDF(scrypt(passphrase) || secret)` and `secret` is produced only by the Secure Enclave of the Mac
it was made on (an ECDH result hashed to 32 bytes; the private key never leaves the chip). The
passphrase-only wrap is removed from the file when it is turned on, so the passphrase alone opens
nothing. There is no on-disk passphrase verifier either: it would let someone with the file guess
the passphrase offline without the chip.

What changes in the threat model:

- **Offline guessing of a copied vault.** Without the Secure Enclave secret (or the recovery code)
  the passphrase cannot even be tested. This is the main benefit.
- **A same-user program can still raise a genuine prompt.** The approval proves a human approved a
  system prompt, not that Wickey asked. A program that asks the same key for an approval, with its own
  wording, gets the same secret if you say yes. The rule Wickey teaches: only approve a Wickey
  prompt right after you clicked Unlock or ran a `wickey` command. Every request is logged and
  notified (`presence_used`, with `approved`, `cancelled`, `failed` or `not available`), so a stray
  prompt is visible afterwards. Presence also does not stop a program that already reads the
  passphrase from your keystrokes and waits for you to approve something.
- **Helper integrity.** The helper is compiled and ad-hoc signed under `~/.wickey/bin/`. Its SHA-256
  is recorded in `vault.json` and checked before **every** use; a mismatch refuses, logs
  `presence_helper_mismatch` and notifies. The hash is also part of the additional authenticated
  data of the presence wrap, so editing `helperSha256` in `vault.json` to match a swapped helper
  makes the unwrap fail. What this does and does not stop: a program that swaps the helper **and**
  edits the recorded hash gets a prompt like any program could (it can phrase the prompt as it
  likes), but the vault will not open for it, and because the recorded hash no longer matches the
  one in the `presence_enabled` / `presence_repaired` event of the hash-chained event log, the failed unwrap is logged as
  `presence_helper_mismatch` with `stage: unwrap`. A wrong passphrase and an edited hash fail the
  same way cryptographically (GCM cannot tell them apart); the event log is what tells them apart.
- **Throttle.** Order on unlock: scrypt, then the prompt, then the unwrap. A cancelled or failed
  approval counts as nothing; an unwrap that fails after an approval counts as a wrong
  passphrase. Only one approval can be open at a time.
- **Sign-in while unlocked** does not prompt: the proxy keeps an HMAC of the scrypt output under a
  random per-process key and checks sign-ins against it (memory only, gone on restart or lock).
  Minting stays on the grace period.
- **Which actions need an approval:** unlock, passphrase change, turning an alert off,
  `presence disable`, `presence repair`.
- **Recovery code.** 160 random bits, shown once at `enable` and `repair`, never stored, logged
  or notified. It wraps the data key through scrypt, independently of the Secure Enclave key, so it
  opens the vault alone (`wickey unlock --recovery`, terminal only, logged and notified as
  `recovery_used`). Whoever holds it can open the vault without the passphrase or this Mac.
- **Bound to this Mac.** The key cannot be exported or restored on another machine. A Mac that
  loses it (logic board replacement, erase) needs the recovery code, then `wickey presence repair`.
- **Enable, disable and repair run in the CLI process** against `vault.json`, like `reset`, not
  through the proxy: a proxy that is writing a credential at the same instant could overwrite the
  change (a window of milliseconds). Run them while nothing else is editing credentials.
- **Known and accepted:** the approval is only as trustworthy as the person approving it; a
  same-user debugger can still read the unlocked vault from the proxy's memory; offline guessing
  of the recovery code is not practical (160 bits) but it is a second way in, kept offline.
- Windows and Linux: not available. Where it isn't, `enable` refuses and nothing changes.

## Desktop notifications

Some events also raise a desktop notification, so a person sees at once that something
security-relevant happened (possibly done by an AI agent or another local program) and what to do
if it was not them. The event log stays the record; notifications are the alert. Nothing leaves the
computer.

- **What notifies:** a passphrase set for the first time, an unlock, a passphrase change, a reset,
  repeated wrong passphrases (once per throttle window), a key issued with no limits or for all
  models, looser limits on a key, auto-renew turned on, `tamper_detected`, and any change to these
  settings. Everything else (sign-ins, locks, tighter limits, credential edits) does not.
  Repeats of the same event about the same key within a minute are folded into one message plus
  an "N more" summary.
- **Turning one off needs the passphrase,** even during the grace period, and wrong ones count toward
  the throttle. Turning one on needs only a session. `tamper_detected` and `notifications_changed`
  cannot be turned off; every change is logged and itself notifies. The switches live in a signed
  database row; if the row fails its signature, everything is treated as on and `tamper_detected`
  is logged (once per process start).
- **Delivery is best effort.** Focus / Do Not Disturb hides them, Linux needs `notify-send`
  installed, Windows is not supported yet, and a failure to show one never affects the action or
  the log entry. Check `wickey notifications test`.
- **Not protected:** a same-user program can change the operating system's notification settings
  for the sending app (on macOS that is Script Editor, which `osascript` is shown as), or suppress
  them with Focus, without touching Wickey. Wickey's own switches cannot be flipped without the
  passphrase, but the OS-level ones are outside its reach. The event log still records everything.
- Text is passed to the OS helper as arguments, never inside a script, so a key label cannot inject
  code. Notifications carry ids and labels only, never a key or passphrase.

## Agent grants

Agent grants let a human delegate limited key-minting to an autonomous agent without sharing the
passphrase or real provider keys.

- **Bearer secret in the agent's environment:** A grant token (`wg-...`) is a bearer secret,
  typically passed via `WICKEY_GRANT`. Any program running in that environment can read it and mint
  short-lived proxy keys within the grant's limits until the grant expires or is revoked. Keep
  grant lifetimes short, set a key count, a per-key lifetime cap, and a shared token budget.
- **Human-gated creation:** `POST /api/grants` (and `wickey grant create`) always requires the
  passphrase even during the grace period, and triggers a Secure Enclave approval when presence
  mode is on. Revoking a grant needs only a session (or `wickey grant revoke <name>`), and stops
  both the grant and every key it created immediately.
- **Strict boundary isolation:** Agent self-service endpoints live under `/g/*` (separate from
  `/api/*` and `/p/*`), accept only `Authorization: Bearer wg-...` on loopback, ignore cookies, and
  reject requests carrying an `Origin` header (blocking browser CSRF). Grant tokens are never
  accepted as proxy keys (`sk-wick-`), proxy keys are never accepted on `/g/*`, and a grant can
  only list, renew, or expire keys it created itself (foreign keys answer 404). Grants cannot
  create other grants (no chaining), touch credentials, loosen limits, or change security settings.
- **Signed records, shared budget, and rollback:** `grants` and `grant_usage` are HMAC-signed with
  the vault MAC key, and every child proxy row binds `grant_id` inside its HMAC signature so
  stripping `grant_id` in SQLite invalidates the key. Concurrent requests across multiple keys of
  the same grant share in-memory reservations (`grantReservations`, capped at 8 in flight) and
  update `proxy_usage` and `grant_usage` in a single `BEGIN IMMEDIATE` transaction. While running,
  in-memory version and usage high-water marks catch snapshot rollbacks (`403 usage_rollback`).
- **Stored hashed, shown once:** Like proxy keys, grant tokens are 256-bit random values shown once
  at creation and stored only as SHA-256 + the last 5 characters. `events.ts` refuses `wg-` values
  and `logfile.ts` redacts them.
- **Audit and notifications:** Grant actions are recorded in the signed event log. Desktop
  notifications fire on creation, first use, 80% budget reached, limit hits (coalesced), revocation,
  and expiry (not on routine individual key mints, which stay in the event log).

## Other known limits

- A key you put in your shell environment (`wickey env`, or one you exported yourself) is
  readable by programs that run in that shell. `env` mints a fresh short-lived key per terminal, so
  one terminal's key is not another's, but a program inside that terminal has its own.
- Proxy keys are no longer readable from the database (this was an accepted gap before: they sat in
  a `token` column in plain text). Opening an older database hashes nothing new (the hash was
  already there), keeps the last 5 characters, drops the column and vacuums the file so the old text
  is gone from free pages and the write-ahead log.
- A same-user debugger or memory reader can still read the unlocked vault, the signing key and live
  session ids from the proxy, and a program that watches the keyboard or the terminal while you type
  the passphrase gets the passphrase. Sessions do not defend against either.
- Changing the passphrase re-wraps the same data key, so an old copy of `vault.json` (a backup,
  Time Machine, a migration copy) still opens with the passphrase it had when copied. Delete old
  copies if the old passphrase was exposed. Rotating the data key is not implemented.
- Changing the passphrase always requires the current one, even during the grace period (otherwise
  any local program could take over the vault in that window); wrong guesses count toward the
  throttle, and a success ends the grace period.
- There is no recovery for a forgotten passphrase, by design. `wickey reset` deletes the vault
  and database (CLI only, never an API endpoint). It cannot reveal keys, so it is not treated as
  protected: any local process can also just delete the files, and the terminal and typed
  confirmation only guard against accidents. It does not revoke provider keys, which stay valid at
  the provider.
- During the grace period (default 5 minutes after the passphrase is entered), a **session** can
  mint keys without the passphrase. Programs without a session cannot, so this is no longer open to
  anything on the computer; it is open to the dashboard tab you signed in with. The CLI also sends
  the passphrase it typed, so `WICKEY_GRACE=0` still works. Lower `WICKEY_GRACE` or use
  Lock / `wickey lock` to shorten the window; it signs every session out.
- Rolling back `vault.json` is not detected either.
- A local process holding a valid key can use it until it expires or reaches a limit. With
  auto-renew, the maximum lifetime is the real lifetime you approved.
- Request rate is counted in memory and resets when the proxy restarts.
- With presence mode on, a forgotten passphrase still has no recovery (the code replaces only the Secure Enclave key), and the recovery code is a second way into the vault: protect it like the passphrase.
- Windows paths (`CONIN$` prompt, PowerShell output) are not yet verified.

If you find something that contradicts this page, that is worth reporting.
