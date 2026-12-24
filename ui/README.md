# tsapprove-ui — the M3 tailnet approval UI

`tsapprove-ui` embeds a [tsnet](https://tailscale.com/kb/1247/tsnet) server
(tagged `tag:tsapprove-web` from config), terminates TLS on `:443` with the
node's own `*.ts.net` certificate, and is a **thin renderer over the daemon's
unix socket** (`SPEC.md` §2, §6). It has no root, no cookies, no sessions, no
storage of its own, and it cannot execute anything.

## What this process is (and is not)

**The UI is a renderer, not an authority.** Per `SPEC.md` §1:

- The **passkey registry** in `tsapproved` (root-owned storage) is the only
  thing that can authorise execution. The UI never holds credentials, never
  verifies WebAuthn, and never decides.
- **Compromise of `tsapprove-ui` is denial of service plus UI deception** —
  an attacker who takes over the UI process can show the operator a command
  other than the one in the statement (`SPEC.md` §10 risk 1) and can lie about
  `WhoIs` results, but cannot produce a signature from a registered
  authenticator over a challenge it did not receive from `tsapproved`.
- Tailnet identity is a **reachability filter**; the passkey is the authority.

## What IS verified (tests in `ui/app`)

- **Admission** (`admit.go`, `admit_test.go`, table-driven): `WhoIs` failure,
  self-connection (peer answers with this node's own StableID), routed traffic
  (source address not among the peer node's own `Addresses` — subnet router /
  exit node), missing app capability, wrong capability role, unknown peer, and
  the positive cases (identity, tag, device allowlist) all behave per
  `SPEC.md` §2. Denial is the default: an empty policy admits nobody.
- **The decision itself is not reimplemented**: normalized peers go through
  `tsapprove/policy.Authorize` → `daemon/internal/core.Authorize` → the
  Dafny-verified kernel (`core/Policy.dfy`, property P3). The UI-side checks
  (self/routed/capability-role extraction) only *normalize*; the verdict is
  the kernel's. The daemon re-checks admission on every `approve_begin`,
  `approve` and `deny` independently.
- **HTTP surface** (`server_test.go`, stub unix-socket daemon built on the
  daemon's own strict decoder via `tsapprove/protocol.DecodeRequest`): hostile
  argv (script tags, event handlers, attribute-breakout payloads) renders
  inert — the page keeps exactly one raw `<script>` tag (its own external
  asset); unknown/malformed/closed ids 404; `/enroll` is a 404 for every
  method (enrollment is deferred this milestone — see below); oversize
  bodies are 413'd before a byte reaches the daemon; CSP, nosniff, no-store,
  no-referrer, no cookies on every response; admission gates *everything*,
  including static assets.
- **Verbatim passthrough**: WebAuthn options come from the daemon byte-for-byte
  (`/a/<id>/begin` proxies `approve_begin`), the assertion is POSTed to the
  daemon unchanged (`/a/<id>/assert` proxies `approve`), and the daemon-issued
  challenge is passed through untouched — the UI never re-derives or re-hashes
  it. The admitted peer's `LoginName` is the identity the daemon sees, and the
  daemon re-checks it against its own policy.

## What is NOT verified / not built yet

- **No live tailnet test.** `tsnet` is constructed and compiled (including the
  binary in `cmd/tsapprove-ui`) but is never *started* in tests — starting it
  enrolls a node. Nothing here proves: certificate issuance on a real
  `*.ts.net` name, ACL enforcement by the tailnet packet filter, or `WhoIs`
  behaviour on the real control plane. That is the first live run. The
  `--setup` registration flow (`app/setup.go`) is likewise verified only
  against fakes of the local API; the real interactive login (sign-in link on
  the operator's phone, possible admin-console device approval) has not been
  exercised end-to-end yet.
- **No enrollment.** Deferred by the operator: `/enroll` always 404s and no
  ceremony is built in the UI. When turned on, `SPEC.md` §4 keeps it
  console-only with a fragment token and a daemon-driven window.
- **No real passkey ceremony in the UI tests.** The stub daemon answers
  `approve_begin` with canned options; browser-side `navigator.credentials`
  behaviour is not testable in CI. The daemon's own tests cover the full
  ceremony with a software authenticator.
- **The stub daemon is a fake.** It parses lines with the real decoder and
  speaks the real wire types (aliased, not copied, via `tsapprove/protocol`),
  but it does not run the verified kernel or WebAuthn. The types being aliases
  means a protocol change on the daemon side is a compile error here, which is
  the compatibility guarantee; the semantic guarantee lives in the daemon's
  tests.
- **UI deception is not fixed by any of this.** The challenge binding stops
  substitution *after* the fact, not a lie *on screen* (`SPEC.md` §10). The
  statement hash is shown on the page and in the caller's terminal; the real
  fix (a native phone app rendering the statement) is out of scope for v1.

## Layout

```
ui/
  go.mod                  module tsapprove/ui; requires tsapprove (../daemon)
  cmd/tsapprove-ui/       the binary; tsnet wiring, the only enrollment point
  app/config.go           UI config; rp_id/origin derived from the FQDN
  app/admit.go            WhoIs → PeerIdentity normalization + admission
  app/setup.go            --setup: SSH-interactive node registration then bootstrap handoff
  app/client.go           unix-socket client (protocol.Request/Response)
  app/server.go           routes, admission middleware, CSP, renderer
  app/templates, app/static   embedded HTML/CSS/JS (no CDN, no external fetch)
  app/*_test.go           the tests described above
```

`tsapprove/policy` and `tsapprove/protocol` are thin re-export packages in the
daemon module so this module can share the daemon's wire types and the
verified admission decision without copying either. Building `ui` therefore
requires the daemon's generated kernel to exist: run `bash daemon/run.sh`
once first (it produces `daemon/internal/coregen/`, which is git-ignored).

## Running

```sh
# build & test (no tailnet contact)
go vet ./... && go test -race -count=1 ./...
```

### The documented install path: `tsapprove setup <name> --apply` (root)

One deliberate root command installs both services (see SPEC.md §4 and
`packaging/README.md`):

- The positional NAME is the host's **short** tsnet `Hostname` (e.g.
  `sudo tsapprove setup auth-node --apply`); everything else is derived
  from the login. `--login` runs first: the tsnet node is registered
  interactively (sign-in link printed once, opened by the operator on their
  own phone; admin-console device approval handled inline; 10-minute attempt
  timeout; retry reuses the node identity). The observed DNS name
  (`Status.Self.DNSName`, trailing dot stripped) becomes `rp_id`/`origin` —
  derived, never assumed; the registration runs through
  `app.RegisterInteractiveDerive`, which waits for the DNS name instead of
  verifying a preset one (the explicit `--fqdn` path still uses
  `app.RegisterInteractive` to verify). The node's stable ID (`Self.ID`,
  64 hex) is captured into the generated config — the daemon binds that ID
  into every statement and refuses to be trusted with the zeroed value — and
  the authenticated sign-in user (`Status.User[Self.UserID].LoginName`,
  guaranteed present even for tagged nodes; `lc.UserProfile` is the fallback)
  becomes `policy.identities`, the first approver. When no human identity can
  be attributed, setup **fails closed** rather than writing an empty policy.
- `--apply` runs after: it creates the `tsapprove` group and the dedicated
  `tsapprove-ui` service account (shell `/usr/bin/false`, never GUI-logged-in),
  hands the UI state dir (0700) to that account **after** the root-run login
  has written its tsnet state, and registers both services — the daemon as a
  root LaunchDaemon/system unit, the UI as a LaunchDaemon with
  `UserName=tsapprove-ui`/`GroupName=tsapprove` (macOS) or a system unit with
  `User=`/`Group=` (Linux; not a user unit — the service account has no login
  session). Each registration is gated: the daemon only once a real
  `host_stable_id` exists, the UI only once node state exists in its state
  dir — a UI started without node state would begin an invisible interactive
  login under the service manager, with no terminal to print its link.
- Last, setup opens the first-approver bootstrap window itself — the same
  `bootstrap_begin` path as `bootstrap enroll` (one implementation,
  `cli.bootstrapWindow`) — and prints the five-minute URL to the same
  terminal, so a separate `bootstrap enroll` call is not needed. A
  not-yet-up daemon socket is waited for briefly; an already-sealed
  bootstrap is an idempotent message, not an error. A login timeout is
  recoverable: re-running the same command resumes the saved node identity.

### Manual fallback (no system changes by setup)

`tsapprove ui --setup` still works as an ordinary, GUI-logged-in user over
SSH — interactive node registration, then serve and print the bootstrap
handoff, into a state dir under that user's home:

```sh
tsapprove ui --setup \
  --socket <daemon-control-socket> \
  --fqdn auth-node.<tailnet>.ts.net \
  --state-dir ~/.local/share/tsapprove-ui \
  --policy-identities approver@example.org

# then, in a second SSH window on the same host, as root (printed by --setup):
sudo tsapprove bootstrap enroll --config <config.toml>
```

Do **not** point the manual `--state-dir` at the dedicated account's
`/var/lib/tsapprove-ui`: an ordinary user cannot write it, and the
registration then leaves files the UI service account cannot read or replace.
If the UI is meant to run as the dedicated account (the checked-in
`dev.tsapprove.ui.plist` topology), the node registration itself must be done
as root via `tsapprove setup --login` into that dir, and the dir handed to
the account afterwards (setup does the re-chown; `--apply` does it too).

Flags are `--kebab-case` (the legacy single-dash spellings stay accepted;
the common `--socket` also has the short alias `-s`): `--setup`
(SSH-interactive node registration, then serve and print the bootstrap
handoff), `--socket` (daemon control socket), `--fqdn` (full
`*.ts.net` name; the WebAuthn `rp_id` is exactly this and `origin` is
`https://<fqdn>`), `--tag` (default `tag:tsapprove-web`), `--state-dir` (tsnet
state, 0700; persistent and dedicated — re-running `--setup` resumes this node
instead of enrolling a new one), `--listen` (default `:443`, tailnet interface
only), `--cap` (default `example.com/cap/tsapprove`), `--required-role`
(default `approver`), `--policy-identities`/`--policy-tags`/`--policy-devices` (the
local admission policy; it must agree with the tailnet grant and with the
daemon's own policy — the daemon remains the last word on every approval).

## HTTP surface (SPEC.md §6, as implemented)

| Route | Behaviour |
| --- | --- |
| `GET /a/<id>` | page rendering the daemon's `Render(statement)` verbatim (html/template-escaped), statement hash, expiry, deny button |
| `POST /a/<id>/begin` | proxies `approve_begin`; daemon's WebAuthn options forwarded byte-for-byte |
| `POST /a/<id>/assert` | proxies `approve`; assertion body forwarded unchanged, size-capped |
| `POST /a/<id>/deny` | proxies `deny`; carries the admitted identity |
| `GET/POST /enroll…` | always 404 (enrollment deferred) |
| `GET /static/*` | embedded assets only |
| anything else | 404 |

Every response carries `Content-Security-Policy: default-src 'self'; script-src
'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self';
object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action
'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
`X-Frame-Options: DENY`, `Cache-Control: no-store`. No cookies, no sessions.
