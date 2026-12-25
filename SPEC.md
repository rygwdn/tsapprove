# tsapprove — design spec

One host, one binary (`tsapprove`, plus the deprecated `tsapproved`/
`tsapprove-ui` shims — §6), no hub.

A host-local privilege-approval gate: an unprivileged process asks to run a command
as root; the request surfaces on the operator's phone over the tailnet; the operator
approves with a passkey (WebAuthn, user verification required); only then does the
root component execute that exact argv.

Modelled on `douglasjordan2/sudo-approve`, with three deliberate departures:

1. **No hub, one passkey per host.** Every host is self-contained: its own passkey
   registry, its own `*.ts.net` RP ID, its own policy, its own audit log. A stolen
   passkey or compromised UI on one host grants no access to any other host.
2. **Tailscale is the front door and the identity source.** The set of humans and
   devices allowed to *reach* the approval page is expressed in the tailnet policy
   file and enforced by WireGuard peers, not by our code. Tailscale is embedded via
   `tsnet` (no system daemon, no `tailscale serve`).
3. **A verified security kernel.** The decision logic is written in **Dafny** and
   compiled to a Go package (`dafny build --target:go`) imported directly by the
   daemon — one Go binary, zero FFI. The protocol state machine is modelled in
   **Quint** and checked with **Apalache** in CI, with implementation traces
   validated against the model.

---

## 1. Trust model

### Components

| Component | Privilege | Network | Trusted for |
| --- | --- | --- | --- |
| `tsapprove-core` (Dafny → Go) | library, no I/O | — | the decision itself (Dafny/Z3-verified) |
| `tsapproved` | root | unix socket only | credentials, state, exec, audit |
| `tsapprove-ui` | unprivileged | embedded `tsnet` node, TLS :443 | reachability filtering, page rendering |
| `tsapprove` | caller's uid | unix socket | nothing |

`tsapproved` has **no network listener**. `tsapprove-ui` has **no root** and cannot
execute anything. They speak over a unix socket (`/run/tsapprove/control.sock`,
`root:tsapprove` 0660, peer credentials checked) carrying JSON.

### What each gate is worth

Two gates, deliberately unequal:

- **Tailnet ACL** decides who can open a TCP connection to the approval page at all.
  Enforced by the tailnet's packet filter on the *client* side, so a peer not named in
  the grant cannot connect — our code never sees the packet.
- **Passkey registry** decides who can approve. This is the authority. It lives in
  `tsapproved`, in root-owned storage, and is the only thing that can authorise
  execution.

Consequence, stated plainly: **compromise of `tsapprove-ui` is denial of service plus
UI deception, not execution.** An attacker who takes over the UI process can show the
operator a command other than the one in the statement (see §11), and can lie about
`WhoIs` results — but cannot produce a signature from a registered authenticator over
a challenge it did not receive from `tsapproved`. Tailscale identity is a reachability
filter; the passkey is the authority. That is the honest division.

### Trusted computing base (assumed, not proven)

- the kernel, `execve`, Go runtime, and the Dafny-to-Go compiler backend;
- cryptographic primitives (`crypto/sha256`, `crypto/ecdsa`, `crypto/ed25519`) and
  WebAuthn assertion parsing (`go-webauthn/webauthn`, or the small COSE verifier);
- the WebAuthn authenticator and the phone OS behind it (Face ID, secure enclave);
- Tailscale's answer to `LocalClient().WhoIs()` (control plane signs the netmap);
- Dafny/Z3 and Quint/Apalache/TLC soundness.

Everything in this list is named in the spec so that "formally verified" never gets to
mean more than it does.

---

## 2. Identity and admission (Tailscale)

### Embedded node

`tsapprove-ui` embeds a `tsnet.Server` (tagged, e.g. `tag:tsapprove-web`), terminates
TLS on `:443` using the node's `*.ts.net` certificate (`ListenTLS`), and answers only
on the tailnet interface. `rp_id` and `origin` are derived from that host's `*.ts.net`
FQDN, so each host's passkeys are bound strictly to that host.

### The grant

Admission lives in the tailnet policy file. A grant names who may connect, on which
port, and hands the app a capability it can read:

```jsonc
"grants": [
  {
    "src": ["group:approvers", "tag:operator-laptop"],
    "dst": ["tag:tsapprove-web"],
    "ip": ["tcp:443"],
    "app": {
      "example.com/cap/tsapprove": [{ "role": "approver" }]
    }
  }
]
```

- `src` is where "specific users, devices, or devices with a tag" is expressed —
  `user@example.com`, `group:…`, `tag:…`. Tags are the right tool for machines, not
  people: a tagged device has no user identity, so anything running on it inherits the
  tag's access. Human approvers should be named as users or via a group.
- `ip: ["tcp:443"]` means peers outside `src` cannot open the connection at all.
- `app` gives `tsapprove-ui` something to read back per-connection: `WhoIs()` returns
  `CapMap`, and the app requires `example.com/cap/tsapprove` with `role: approver`.
  This is how a *role* (approver vs. observer) reaches the app without a second config
  file, and it is the Tailscale-native way to express "these principals may approve".

### Per-connection identity

On each accepted connection: `LocalClient().WhoIs(ctx, r.RemoteAddr)` →
`{ LoginName, Node.StableID, Node.Tags, CapMap, Node.Addresses }`, normalised into a
`PeerIdentity` struct. Rules:

- `WhoIs` fails → 403, log.
- **self-connection rejected**: a local process dialling the node's *own* tailnet IP
  arrives with the node's own address as the source, and `WhoIs` answers "you". That
  would make any local user look like the node's owner. Reject when the peer node is
  self.
- **routed traffic rejected**: if the source address is not in the peer node's own
  `Addresses` (i.e. it arrived through a subnet router or exit node), the identity is
  the router's, not the human's. Reject.
- per-device allowlisting (a specific machine, not a tag) is a local config list of
  `Node.StableID`s, because the policy file cannot name an individual device.

### What Tailscale does not do for us

It does not decide whether a command may run, and it is not in the audit chain. It
answers "who is on the other end" and "may they reach this port".

---

## 3. The approval statement

The unit of approval is a byte string, not a sentence. It is built from argv, never
from a shell string, and it is what the signature commits to.

```
statement :=
    "tsapprove/v1\0"          // 13-byte domain separator
    host_stable_id             // 32 bytes, this host's tailnet node stable ID
    approval_id                // 16 bytes, random
    nonce                      // 16 bytes, random, single use
    issued_at                  // u64, unix seconds, big-endian
    expires_at                 // u64
    requester_uid              // u32
    argv_count                 // u32, then argv_count × (u32 len || bytes)
    cwd                        // u32 len || bytes
    env_count                  // u32, then env_count × (u32 klen || k || u32 vlen || v)
    reason                     // u32 len || bytes
```

Fixed-width fields first, then length-prefixed sequences, big-endian throughout, no
optional fields, no trailing bytes permitted. This is chosen so that **encode is
injective** — no two distinct statements produce the same bytes — which is a Dafny
lemma obligation (§7, P1), not an assertion. `Decode(Encode(s)) == Some(s)` and
`Decode(bytes) == None` on anything malformed or non-canonical.

Environment is explicit: the caller does not inherit an environment. The daemon
supplies a fixed base (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C`) plus whatever
the statement names. Nothing ambient leaks into a root execution.

### The challenge

```
challenge = SHA-256("tsapprove/challenge/v1\0" || statement)
```

The WebAuthn challenge is derived from the statement (`webauthn.WithChallenge(challenge)`
in `go-webauthn/webauthn`), so the authenticator's signature is over the command itself.
Two consequences worth having:

- **No signing key.** The hub design needed an Ed25519 key to tell the executor "the
  hub approved this". Here the approval *is* a signature over the statement, made by a
  key that never leaves the authenticator. There is no host-side approval key to steal.
- **Offline-verifiable audit.** An auditor holding the log can recompute the challenge
  from the logged statement and check the stored assertion against it, with no access
  to the machine's state.

`tsapproved` still stores the pending statement by id and re-checks the hash at
verification time, so a race that mutates the pending record is caught.

### Display

`Render(statement)` is a pure Dafny-verified function producing the text the operator
reads (`core/Statement.dfy`, `Render`): host stable id, approval id, requester uid,
issued-at, expires-at, cwd, then the argv one per line with control bytes escaped
unambiguously (backslash-escaped, not quoted), any statement-named environment, and
the reason. It does **not** contain a `statement_hash`. The audit log's
`statement_hash` is the full challenge (`SHA-256("tsapprove/challenge/v1\0" ||
statement)`, hex — `daemon/internal/daemon/store.go`), and the caller's terminal
(`tsapprove submit`) prints the approval `id`, expiry, and this same rendered text.
The page shows exactly `Render(statement)` — the same function the daemon uses when
logging, so "what you saw" is a testable equality.

#### The executable is a file, not a string (TSA-02)

The statement binds argv bytes; the executable itself is pinned separately. At
submission the daemon requires an **absolute `argv[0]`** (no bare or relative
names, so `exec.Command` never consults the daemon's `PATH`), resolves
symlinks, and captures the file identity — device, inode, parent-directory
identity, size, mtime, mode, owner — of the file that path names. The approval
page shows that resolved path, its owner and mode, and a prominent warning
when the executable or any directory on its resolved path is writable by a
non-root user ("executable not writable by root only").

Immediately before dispatch the daemon re-inspects the executable and **fails
closed** if the identity changed — a replaced file, a retargeted symlink, a
swapped directory, or edited content all refuse to run and are recorded in the
audit log as `exec-failed`. This catches the swap after the approval page was
shown; it cannot see inside interpreters, packages, or config files the
executable reads, which is exactly why the root-only-writable warning exists
and why the operator is expected to read the command before approving.

---

## 4. Ceremony

### Enrollment (once per host, root at the console)

1. `tsapproved enroll` opens a 5-minute window and prints a URL + QR for
   `https://<fqdn>/enroll#<token>`. The token is single-use, lives in the fragment so
   it is never logged or sent in a Referer, and dies with the window.
2. The page runs `navigator.credentials.create` with `rp_id = <fqdn>`,
   `userVerification: "required"`, `residentKey: "required"`, `attestation: "none"`.
3. `tsapproved` verifies the registration response via `go-webauthn/webauthn`, stores
   `{ credential_id, public_key, sign_count, aaguid, transports, label, bound_identity,
   bound_device, created_at }`. `bound_identity` is the `WhoIs` identity of the peer
   that performed enrollment and `bound_device` its stable node ID: the credential is
   bound to the **(identity, device) pair**, and approvals must present both halves
   (no broad OR grants).
4. Each authenticator is enrolled separately per host.

As implemented, this console ceremony is exposed only as daemon socket methods
(`enroll_begin` / `enroll_finish`, root-only — §6): **the UI deliberately serves no
`/enroll` page** (`ui/app/server.go` registers `/enroll` as 404), so there is no
browser flow for it and no CLI verb that calls `enroll_begin`. The reachable
enrollment paths today are the first-approver bootstrap below and, for any later
credential, the same root-socket methods driven by a local caller. Enrollment is
only reachable while a window is open, and only from the console. A closed window
is a 404.

Provisioning (config, groups, the unprivileged UI service account, the launchd/
systemd service definitions) is `tsapprove setup` (§6): idempotent, root-only
outside `--dev --prefix` staging. A root system install **applies by default**
(`--apply` is accepted and implied; `--dry-run`/`--check` is the read-only
preview), while `--dev --prefix` staging needs an explicit `--apply` (§6,
`daemon/internal/cli/setup.go`). The
root-install shape passes the host's **short** tsnet `Hostname` only —
`sudo tsapprove setup auth-node --apply` — and everything else is derived
from the login: the FQDN is the node's observed DNS name (`Status.Self.DNSName`,
trailing dot stripped; the tsnet Hostname is the short name), the node's stable
ID (`Self.ID`) is captured into `host_stable_id`, and the authenticated sign-in
user (`Status.User[Self.UserID].LoginName`, present even for tagged nodes;
`UserProfile` over the Local API is the fallback) becomes `policy.identities` —
the first approver. If no human identity can be attributed (no login ran, the
login reports none, and neither the override nor an existing config supplies
one), setup **fails closed**: it refuses to write a config with an empty
`policy.identities` and says to pass `--policy-identities <tailnet login>`.
Explicit overrides `--fqdn`, `--host-stable-id` and `--policy-identities` still
work for pinned values; `--dev` staging cannot do a live login, so it must pass
`--fqdn` (and `--policy-identities`) explicitly. Provisioning runs **before**
the login (TSA-01 privilege separation): `--apply` creates or reuses the
dedicated UI service account and hands it the persistent state dir (0700,
directory only — the privileged setup process never recursively traverses
UI-owned state), and the interactive tailnet registration then runs in a
same-binary child process holding only the UI account's uid, primary gid and
socket group, so the login writes tsnet state files as the account that will
own them. A `--login`-only re-run performs no privileged ownership operation
at all. One legacy case is migrated explicitly: a setup interrupted under the
old root-login flow can leave root-owned files inside the state dir, which the
unprivileged UI account can neither read nor replace. Setup detects them on
every run (a walk that refuses symlinks and never chowns through one), hands
exactly those entries to the UI account on an applying run, and on a read-only
run reports them and the `--apply` command that fixes them.
The login captures the node's stable ID (`ipnstate` Status `Self.ID`, an
opaque string such as `nEWB6iTQK611CNTRL`) and writes its SHA-256 (64 hex)
into the generated config as `host_stable_id` (the daemon binds
this ID into every statement; the daemon service is only registered once a
valid, non-zeroed ID exists — plan flag, captured by `--login`, or read back
from the existing config). Resuming the saved node identity on re-runs; no
auth key is handled; the node still has to be approved in the tailnet admin
console if it is pending. No secret is passed in argv or logged: the sign-in
link is printed once on the operator's terminal.

Service topology (both platforms): the daemon runs as root (LaunchDaemon /
system system unit); the UI runs as the dedicated `tsapprove-ui` service
account via a **LaunchDaemon with `UserName=`/`GroupName=`** on macOS — not a
per-user LaunchAgent, because the service account is never GUI-logged-in and a
`gui/<uid>` session domain does not exist for it — or a **system unit with
`User=`/`Group=`** on Linux (not a user unit: same reason, plus no login
session). Both services are registered by `--apply`, each gated: the daemon
only once a valid `host_stable_id` exists (registering it with the zeroed ID
would run it with that ID bound into every statement), the UI only once the
tailnet node's persistent state exists in its state dir — a UI started without
node state would begin an interactive Tailscale login invisibly, under the
service manager, with no terminal to print the sign-in link (and, for the
dedicated account, no session to complete it in). A skipped registration is
stated in the output with the exact completing step.

### Linux service profiles (execution context, TSA-16)

The generated Linux definitions (systemd units, and the NixOS module below)
run inside an execution-context sandbox chosen per host. There are exactly
two profiles, rendered by one function (`linuxSandboxBlock`) so the units
and the module cannot drift apart; each generated definition carries the
profile comment in its own header.

**SAFE — the default (no flag).** Every axis is set:

| Axis | daemon | UI |
| --- | --- | --- |
| `ProtectSystem` | `strict` | `strict` |
| `PrivateTmp` | `yes` | `yes` |
| `RestrictAddressFamilies` | `AF_UNIX AF_LOCAL` (unix only) | `AF_UNIX AF_INET AF_INET6` (tsnet needs the network) |
| `ReadOnlyPaths` | binary dir, `/etc/tsapprove` | binary dir |
| `ReadWritePaths` | `StateDirectory`/`RuntimeDirectory` + `/var/lib/tsapprove`, `/var/run/tsapprove`, `/var/log` (carve-outs nothing writes to today; kept identical across daemon/UI/module as the one hardening story to audit) | UI state dir (`/var/lib/tsapprove-ui`) |

plus, in both: `UMask=0027`, `ProtectHome`, namespace/tunables/realtime
restrictions, `NoNewPrivileges` (yes for the UI; **no for the daemon** —
it is root by design and executes approved commands as root, so the
sandbox bounds everything *else*), and the mode-pinned directories
(`RuntimeDirectoryMode=0750`, `StateDirectoryMode=0700`). The socket dir
mode is security-load-bearing (§1): it must never be `0755`.

**RELAXED — explicit opt-out (`tsapprove setup --relaxed-units`).** For
hosts where the strict sandbox genuinely breaks the services (old systemd,
unusual mounts): the four axes above are OFF, each stated explicitly
(`ProtectSystem=no`, `PrivateTmp=no`, `RestrictAddressFamilies=` empty,
no path carve-outs), so the decision is a visible line, not an absence.
**Trade-off, stated in every generated definition and here:** a compromise
of the (root) daemon then gets full filesystem write and unfiltered socket
families; what remains is privilege separation, `UMask`, the directory
modes and `NoNewPrivileges`. The relaxed profile is never the default and
never selected implicitly; `setup --dry-run` names it when it is in force.

Both profiles are pinned byte-for-byte by golden-file tests
(`daemon/internal/setup/testdata/*-unit-{safe,relaxed}.service`) and
structurally validated (section/key=value parse, no duplicate directives)
on the staged output. These are **generation-side** checks: no systemd
runs in the test environment, so generated units are valid by construction
and pinned. The semantic check — `systemd-analyze verify` on the generated
units, the goldens, and the packaging copies — runs in CI's `root-e2e` job
(§7), the one place a Linux systemd binary exists.

### NixOS provisioning (TSA-16)

NixOS owns `/etc/systemd/system`, `/etc/passwd` and `/etc/group`
declaratively: activation regenerates them from the configuration on every
`nixos-rebuild switch`, so anything setup wrote there imperatively —
`groupadd`/`useradd`/`usermod`, unit files copied into
`/etc/systemd/system`, `systemctl enable` — would be clobbered by the next
rebuild or silently unrecorded. On a NixOS host setup therefore performs
**no imperative provisioning at all**; it emits a NixOS module instead.

Detection is narrow and total: Linux plus `/etc/os-release` with
`ID=nixos` (quoted or not; `ID_LIKE` alone does not count), never in a
`-dev` staging run, never on Darwin. `--dry-run` says so before any real
run would.

The flow is two-phase, mirroring the module's own header:

1. **Phase 1** (declarative group/account do not exist yet): setup emits
   the module to `<share>/nixos/tsapprove.nix` and stops — no config, no
   login, no system mutation. The operator imports it
   (`imports = [ ./tsapprove.nix ];`), runs `sudo nixos-rebuild switch`,
   and the group (`users.groups.tsapprove`), the dedicated system account
   (`users.users.tsapprove-ui`, `isSystemUser = true`) and both services
   (`systemd.services.tsapprove-daemon` / `-ui`, with the §4 safe/relaxed
   sandbox translated into `serviceConfig`) now exist declaratively.
2. **Phase 2** (accounts exist): setup takes the normal path minus every
   imperative system operation — it writes the config with the resolved
   numeric gid/uid, hands the state dir to the UI account (the one piece
   of imperative filesystem work activation does not own), runs the login
   as that account, and re-emits the module with the derived FQDN/
   identities baked in. The bootstrap window is **not** opened by setup
   (the Nix-managed daemon is not restarted yet); after the rebuild and a
   service restart the operator runs `bootstrap enroll` as usual.

A checked-in, option-shaped copy of the module ships at
`packaging/nixos/tsapprove.nix` for manual installs; the security-relevant
shape (0750 runtime dir, 0700 state dirs, `isSystemUser`, both sandbox
axes) is pinned by the same tests as the generated module. The daemon
config is never Nix-generated: it holds this host's resolved numeric
identities and stays setup-written (0600, root) at
`/etc/tsapprove/config.toml`.

### First-approver bootstrap (once per host, over SSH)

The console-enrollment ceremony of the previous section assumes someone is standing
at the host. On a headless host the first approver instead bootstraps over SSH:

1. An operator with OS-root access on the host runs
   `sudo tsapproved bootstrap enroll` **inside their own SSH session** (with
   the current single binary: `sudo tsapprove bootstrap enroll`) — or, in the
   common case, no separate call is needed: a `tsapprove setup <short-name>
   --apply` run that registered the daemon opens the same window itself as its
   last step and prints the URL to the same terminal. The CLI calls
   `bootstrap_begin` over the daemon's unix socket (root-only method) and prints the
   URL **only to the invoking terminal's tty** — it is never written to a file or the
   log. The URL is `https://<fqdn>/bootstrap#key=<raw-key>`; the raw key is 32 bytes
   from `crypto/rand`, and the daemon stores only its SHA-256, never the key itself.
   A socket that is not up yet (the service manager is still starting the daemon
   setup just registered) is waited for briefly; an already-sealed bootstrap is
   reported idempotently, as a message rather than an error.
2. The window is **disabled by default** (there is nothing to enroll into until it is
   explicitly opened), lasts **5 minutes**, and is **disabled for good after the first
   successful enrollment**: completion writes a durable `bootstrap.sealed` marker in
   the state dir, and `bootstrap_begin` is refused once a credential exists or the
   seal is present — across restarts. Concurrency is safe: of parallel finishes,
   exactly one registers durably; the losers are rejected.
3. The operator opens the URL on the phone (over the tailnet — see the reachability
   note below). The page's JS **erases the `#key=` fragment from the address bar
   immediately** (`history.replaceState`); the key then lives only in the page's
   memory, is never rendered, logged, or stored, and dies with the tab.
4. The page posts the key to the UI, which relays `bootstrap_claim` to the daemon
   over the local socket. The daemon proves the key against the stored hash and
   **locks the window to the claiming connection's (WhoIs identity, stable device
   ID) pair**; identity and device come from the tailnet peer, never from the body.
   The daemon returns the WebAuthn registration options verbatim: exact per-host
   `rp.id = <fqdn>`, `userVerification: "required"`.
5. The phone creates the passkey; the page posts the attestation to the UI, which
   relays `bootstrap_finish`. The daemon — not the UI — verifies the attestation
   (`go-webauthn`, UV required), registers `{credential_id, public_key, sign_count,
   aaguid, transports, label, bound_identity, bound_device, created_at}` bound to the
   locked pair, seals the registry, and returns the verdict.

**What the bootstrap key is and is not.** The key only *opens the window*; it is not
an authentication factor and confers nothing after the ceremony. The enrolled
credential is bound to the tailnet peer's identity and device pair exactly as console
enrollment is — the admission gate of §2, the tailnet ACLs, and the pair check of S9
all still apply. There is **no public fallback and no tailnet ACL bypass**: a phone
that cannot reach the UI over the tailnet (denied peer, missing capability) cannot
claim anything, key or not.

**Who is trusted here.** Distinguish two actors: the *SSH operator* — whoever holds
root on the host and can run `tsapproved bootstrap enroll` — and the *OS root
daemon*, which holds the key hash and the state dir. The SSH operator is inside the
trusted computing base by construction (root on the host can do anything anyway);
the bootstrap flow gives them no additional power beyond choosing *who* becomes the
first approver, which root could trivially obtain by other means. The guarantee the
flow adds is for everyone *else*: without root, the window cannot be opened at all,
the key cannot be learned from the daemon (only its hash is held), and the enrollment
still binds to a verified tailnet pair rather than to whoever presents the URL.

**Minimum reachability vs tsnet enrollment.** The bootstrap page is served by the
UI's tsnet node at `<fqdn>:443` inside the tailnet; the only network requirement is
that the operator's phone is an admitted tailnet node that can reach the UI host
(this is the same reachability the approval pages need). This is distinct from
*tsnet enrollment* — joining a new machine to the tailnet, which needs a Tailscale
auth key or console approval and is out of scope here: no tailnet node is enrolled
by this flow, no auth key is handled, and existing tailnet ACLs are neither read nor
modified.

**Evidence, as implemented.** The bootstrap flow is verified offline: synthetic
registrations (virtual authenticator) through the real socket routes
(`bootstrap_begin` → `bootstrap_claim` → `bootstrap_finish`), expiry, reuse after
success, concurrent finishes, wrong keys, device-mismatch approvals, and the durable
seal across restarts, all in `daemon/internal/daemon/bootstrap_test.go` and
`daemon/internal/daemon/daemon_test.go`; the UI side (fragment-erasing page, pair
forwarding, admission gate) in `ui/app/bootstrap_test.go`. **Not yet exercised live**:
no real tailnet passkey ceremony has been run (no sudo, no live tailnet in this
environment), and deployment changes are deferred until the build has been reviewed.

### Approval

1. Caller: `tsapprove sudo --reason "monthly patching" -- /usr/bin/apt-get upgrade -y` (shorthand: `tsapprove sudo -r "monthly patching" -- /usr/bin/apt-get upgrade -y`).
   It sends argv, cwd, reason to `tsapproved` over the unix socket and blocks for the
   result. The daemon rejects oversized requests, empty argv, NUL bytes, and a
   relative or bare `argv[0]` (the executable must be an absolute path; §3).
2. `tsapproved` creates a pending record: `id`, `statement`, `challenge`,
   `deadline = now + TTL` (default 300 s), and returns `id` and `statement_hash`.
3. `tsapprove-ui` reads the pending list, renders `Render(statement)` at `/a/<id>`,
   and (optionally) pushes a notification.
4. Operator opens the page on the phone over the tailnet. The UI runs the admission
   check of §2. The page fetches WebAuthn options for `id` (`allowCredentials` = the
   credentials bound to that identity, with `challenge = SHA-256("tsapprove/challenge/v1\0" || statement)`),
   and the phone prompts for Face ID.
5. The UI posts the assertion to `tsapproved`. One assertion runs as a single
   critical section **per credential** (TSA-11): the credential id the assertion
   claims takes a per-credential lock held across the WebAuthn verification, the
   signature-counter update and the consume below, so two assertions for the same
   passkey can never interleave. `go-webauthn` verifies the WebAuthn
   cryptographic envelope (`clientDataJSON`, `origin`, `rpIdHash`, `UP`/`UV` flags,
   signature); the signature counter is then compared by the daemon under that
   lock (see "Signature counters and cloned authenticators"); and
   `tsapprove-core` (Dafny) decides the state
   transition, enforcing in order:
   - the pending record exists and is not expired, consumed, or denied;
   - the credential id is registered, its `bound_identity` matches the identity
     presented for this request, **and its `bound_device` matches the device the
     approval was presented from** (`DeviceMismatch` otherwise);
   - the verified assertion's challenge equals `SHA-256("tsapprove/challenge/v1\0" || statement)`;
   - `now <= expires_at`.
6. Atomically: mark consumed, append the audit entry, re-check the captured
   executable identity (§3, TSA-02) — refuse and record `exec-failed` if the
   file changed after approval — then `exec.Command` (`execve(argv[0], argv, env)`) with
   `cwd`, output captured with size caps, process group killed on timeout, exit code
   and truncated output recorded.
7. Caller receives `{status, exit_code, stdout, stderr}`.

Deny is a button on the same page: pending → denied, caller returns denied.

#### Signature counters and cloned authenticators (TSA-11)

`sign_count` is checked, but it is **not** a rejection criterion. The policy is
monotonic, warning-only, and lives in the daemon (`Store.AdvanceCredentialSignCount`);
the Quint model and the Dafny kernel do not model it (`spec/README.md`,
"WebAuthn cryptography, `sign_count` ... is not modelled"), and the `clone_warning`
trace line replays as a no-op.

- **The stored counter only moves up.** The update is a compare-and-swap under
  the store mutex, inside the per-credential section of step 5, so a lower
  incoming counter can never overwrite a higher stored one whatever order
  concurrent assertions land in. The `approve` entry records the presented
  counter, the stored counter and whether the stored counter changed.
- **Zero is legitimate and is never a clone signal.** Synced passkeys (platform
  authenticators and passkeys restored from cloud sync) never increment and
  report `0` forever. A presented `0` is accepted, never recorded as a
  `CloneWarning`, and never lowers a nonzero stored counter — so a legitimate
  zero assertion is never rejected, including when a counting authenticator had
  already advanced the same credential's counter to `N > 0`.
- **A non-advancing nonzero counter (`0 < presented <= stored`) warns, it does
  not reject.** The assertion's signature, origin, RP id, challenge and UV checks
  are unchanged and remain the only rejection criteria. The daemon appends a
  `CloneWarning` audit event (credential, presented/stored counts,
  `sign_count_changed: false`), emits `clone_warning` on the diagnostic trace,
  leaves the stored counter alone, and the approval proceeds.
- **Evidence, not silence.** Every `approve` entry carries `sign_count`,
  `prev_sign_count`, `sign_count_changed` and `clone_warning`. Those four fields
  are pointers with `omitempty` on purpose: an audit entry written before TSA-11
  re-encodes byte-identically, so `audit verify` still re-hashes an existing log
  and still re-verifies its stored assertions offline.

**Unresolved policy (deliberately not implemented):** a clone signal is advisory
only, so a deployment that wants `CloneWarning` to fail closed has no switch
today; likewise there is no way to escalate "presented 0 while stored > 0" for a
credential the operator *knows* is a counting authenticator. Both are single-site
changes in `Store.AdvanceCredentialSignCount` (add a `clone_policy` config knob);
they are not implemented because rejecting on a counter alone would break
out-of-order approvals and synced passkeys, which is the larger failure.

### Timeouts and defaults

Every path is fail-closed: unparseable assertion, missing credential, `WhoIs` error,
expired record, full pending table, socket error — all reject, all log. A pending
record that reaches its deadline becomes expired and can never execute; the daemon
sweeps them on a timer so the state does not accumulate.

---

## 5. State machine

The model, written in **Quint** (`spec/tsapprove.qnt`) and checked with **Apalache**:

```
state: pending  : id -> Pending | Denied | Consumed | Expired
       consumed : Set[id]
       now      : int
       creds    : Set[credId]
       policy   : Set[identity]
       boundIdentity : credId -> identity
       boundDevice   : credId -> device
       bootstrapOpen : bool
       sealed        : bool
```

Actions (as named in `spec/tsapprove.qnt`): `submit(id, h, exe)`,
`authorize(identity)`, `enroll(cred, identity, device, origin)`,
`openEnrollWindow` / `closeEnrollWindow`, `bootstrapBegin`, `bootstrapRevoke`,
`bootstrapClaim`, `bootstrapEnroll(cred, identity, device)`,
`verifyAssertion(id, cred, h, device)` (pins the live verification),
`approve(id)` (consumes that verification), `deny`, `expire`,
`execute(id, exe, by)`, and `tick`. There is no `finish` action: collecting a
result changes nothing safety-relevant (see `spec/README.md`). The model also
carries TSA-07 shadow state beyond the list above (`execRefOf`, `liveVerify`,
`verifiedBy`/`verifiedDevice`, `spawnDeadlineOf`, `spawnedBy`/`spawnedRef`,
`audited`, and the bootstrap-claim fields) — `spec/README.md` is the variable
inventory.

Safety invariants to check:

- **S1** No execution without approval: `execute(id, _)` implies the record for `id`
  was consumed by a valid `approve` for that `id`.
- **S2** Binding: a challenge maps to exactly one statement; an approval for
  challenge `c` cannot authorise a statement `s'` with `challenge(s') != c`.
- **S3** Single use: `consumed` is a set; a given `id` is added once and never removed.
- **S4** Expiry: no `execute` at `now > expires_at`.
- **S5** Authority: `approve` only with a credential in `creds` whose bound identity
  is admitted by `policy`.
- **S6** Monotonicity: `consumed` only grows; the audit log only appends.
- **S7** Enrollment: `enroll` only while a window is open and only from the console;
  or via `bootstrapEnroll` only while the one-time bootstrap window is open.
- **S8** Pair grant: every registered credential is bound to BOTH a legitimate
  identity AND a legitimate device; no half-bound credential can exist.
- **S9** Pair required: every successful approval was presented from exactly the
  device the credential was enrolled from.
- **S10** One-shot bootstrap: sealing implies a credential was registered, and the
  bootstrap window can only exist while nothing is sealed — there is no path back to
  an open bootstrap window after the first enrollment.
- **L1** Liveness (under weak fairness on `expire`): every pending record eventually
  leaves `pending`.

Checked both via Quint's randomized/symbolic simulator and compiled to TLA+ for
Apalache symbolic checking on bounded parameters (CI's `quint verify` step; no TLC
run is wired in the repo).

---

## 6. Surfaces

**Unix socket** (`/run/tsapprove/control.sock` on Linux, `/var/run/tsapprove/control.sock`
on macOS — where setup writes the Darwin config), newline-delimited JSON:

| Method | Body | Returns |
| --- | --- | --- |
| `submit` | `{argv, cwd, reason}` | `{id, statement_hash, expires_at}` |
| `submit_stream` | `{argv, cwd, reason}` | initial submission response, then serialized `{frame:"chunk", stream, data}` frames and one `{frame:"terminal", status, exit_code}` frame on the same connection; output sink is bound before the pending record is published |
| `result` | `{id}` | `{status, exit_code, stdout, stderr}` |
| `pending` | `{}` | `{pending: [PendingInfo]}` — each entry carries `id`, base64 `statement`, hex `challenge`, `rendered`, `issued_at`, `expires_at` (not `deadline`), `requester_uid`, `argv`, `cwd`, `env`, `reason`, `status`, and the captured `executable` identity |
| `approve_begin` | `{id, identity, device}` | `{ok, id, public_key: <assertion options>, expires_at}` (UI uid or root) |
| `approve` | `{id, assertion, identity, device}` | `{ok}` / `{error}` |
| `deny` | `{id, identity, device}` | `{ok, id, status}` |
| `enroll_begin` | `{identity, label}` | `{ok, public_key: <registration options>, token, url, expires_at}` (root only, console only; no UI page — see §4) |
| `enroll_finish` | `{token, identity, device, label, credential}` | `{ok, cred_id}` / `{error}` (root only; single-use token) |
| `cred_list` | `{}` | `{ok, credentials: [CredentialInfo]}` (UI uid or root) |
| `cred_revoke` | `{id}` | `{ok, cred_id, status: "revoked"}` (root only — §9) |
| `watch` | `{}` | long-lived connection receiving change notifications (UI uid or root) |
| `ping` | `{}` | `{ok}` |
| `bootstrap_begin` | `{}` | `{url, expires_at}` (root only; refused once sealed or a credential exists) |
| `bootstrap_claim` | `{key, identity, device}` | `{public_key: <registration options>}` |
| `bootstrap_finish` | `{key, identity, device, credential}` | `{ok, cred_id}` / `{error}` |

**HTTP** (`tsnet` tailnet only, TLS :443): `GET /` (pending list), `GET /a/<id>`,
`POST /a/<id>/begin`, `POST /a/<id>/assert`, `POST /a/<id>/deny`, `GET /bootstrap`,
`POST /bootstrap/claim`, `POST /bootstrap/finish`, `GET /push/key`,
`POST /push/subscribe`, `POST /push/unsubscribe`, `GET /events` (live watch),
`GET /sw.js`, `GET /manifest.webmanifest`, and `GET /static/` assets
(`ui/app/server.go`). `/enroll` is deliberately 404 — there is no enrollment page
(§4). No cookies, no sessions: the challenge in the statement is the only state
that matters.

**CLI** — one binary, `tsapprove`, privilege-separated by subcommand
(SPEC.md §1, §6; implemented in `daemon/internal/cli`, `daemon/internal/setup`,
`ui/app/serve.go`). Long options are documented and used in their
`--kebab-case` spelling; the common ones carry a consistent single-dash
one-letter short alias (`-c` `--config`, `-s` `--socket`, `-r` `--reason`,
`-i` `--id`, `-w` `--wait`, `-d` `--cwd`). Every legacy single-dash long
spelling (`-config`, `-socket`, …) stays accepted unchanged — existing
scripts and service definitions keep working — and `--` still terminates
flag parsing so the command argv reaches the executor verbatim:

| Subcommand | Privilege | What it does |
| --- | --- | --- |
| `tsapprove daemon --config <file> [--service] [--dev]` | **root only** (real uid AND effective uid 0; a setuid-style half elevation is refused) | the approval daemon; `--service` additionally refuses to start unless launchd/systemd launched it, so a root shell copy cannot pose as the system service; `--dev` is the unprivileged staging seam for tests |
| `tsapprove setup [--prefix <dir>] ... [--apply] [--login]` (root-install shape: `tsapprove setup <short-name> [--apply]` — positional NAME or `--name`, short only; a root system install applies by default, `--dry-run`/`--check` is the read-only preview, `--dev --prefix` staging needs an explicit `--apply`) | **root only** (except `--dev --prefix`, which stages into the prefix with no system changes) | idempotent provisioning: config.toml, socket/approver group, dedicated unprivileged UI service account, launchd/systemd service definitions; a short NAME derives everything from the Tailscale login (FQDN from the observed DNS name, stable ID into `host_stable_id`, first approver from the sign-in user; fail-closed on an unattributable identity — explicit `--fqdn`/`--host-stable-id`/`--policy-identities` remain overrides); `--login` (implicit with a short NAME) runs **after** provisioning (interactive Tailscale node registration in a same-binary child holding only the UI account's uid/gid — §4 TSA-01 — into the persistent UI state dir, preserving node identity, and capturing the node's stable ID into the config's `host_stable_id`); the system operations run through the platform adapter on an applying run (a root system install by default), which also re-hands the state dir to the UI account; both service registrations are gated (daemon: valid non-zeroed `host_stable_id`; UI: node state present); on Linux the generated units carry the §4 execution-context profile (SAFE by default; `--relaxed-units` drops the sandbox axes with the trade-off stated in each unit), and on NixOS (detected via `/etc/os-release` `ID=nixos`) setup emits a declarative NixOS module instead of imperatively provisioning anything activation would clobber (§4 "NixOS provisioning"); after an applying system run that registered the daemon, setup opens the first-approver bootstrap window itself and prints the five-minute URL (same `bootstrap_begin` path as `bootstrap enroll`; a not-yet-up socket is waited for briefly, an already-sealed window is an idempotent message); service definitions are generated inside the binary — no loose operator-writable payloads |
| `tsapprove sudo --reason <text> [-r] -- <argv...>` | **non-root only** (refused with uid 0) | uses `submit_stream` on one authenticated socket connection, writes live command output to the matching stream without status chatter, and returns the command's exit status. stdin and TTY are not forwarded; `result --wait` remains the independent captured-output interface. |
| `tsapprove ui (tsapprove-ui flags)` | **non-root only** (refused with uid 0) | the tailnet approval page (same wiring as the deprecated `tsapprove-ui`); `--setup` runs the SSH-interactive node registration first |
| `tsapprove submit / result / pending / ping / audit / bootstrap / config` | client verbs | the old `tsapproved` client verbs unchanged (now also with the short aliases: `-s` socket, `-r` reason, `-i` id, `-w` wait, `-d` cwd, `-c` config); `pending` and the approve verbs stay approver-gated at the socket (§6 table above) |
| `tsapprove version [-buildinfo]` (also `tsapprove ui -buildinfo`, `tsapprove-ui -buildinfo`) | any (read-only) | release provenance: version/commit one-liner, or the full parseable block (commit, dirty, date, build host, Go version, GOOS/GOARCH, binary SHA-256) — see "Release provenance" below |

The daemon never executes anything on its own authority; `sudo` is the
submission interface and cannot write files as root — it only talks to the
socket, and every capability it gets is an approval statement.

The deprecated binaries `tsapproved` (daemon + client verbs) and
`tsapprove-ui` (UI) remain as thin shims over the same shared
`internal/cli` / `ui/app` code so existing service definitions keep working;
they will be removed once the installed service definitions point at the
single binary.

### Release provenance (TSA-17)

Every release binary carries provenance stamped at link time (`-ldflags -X`
into `tsapprove/internal/buildinfo`, shared by both Go modules) and reports it
through one user-facing surface:

| Command | Output |
| --- | --- |
| `tsapprove version` / `tsapproved version` | one line: program, version, commit |
| `tsapprove version -buildinfo` (also `-buildinfo`/`--buildinfo` at top level, `--version`) | the full block below |
| `tsapprove ui -buildinfo` / `tsapprove-ui -buildinfo` | the same block for the UI binary (`-version` for the one-liner) |

The `-buildinfo` block is one `key: value` line per field, in this order —
machine-parseable (duplicate or malformed lines are an error to the parser in
`internal/buildinfo`):

| Field | Meaning |
| --- | --- |
| `version` | release tag / version the binary was built as (`dev` when unstamped) |
| `commit` | full 40-hex git commit (`unknown` when unstamped) |
| `dirty` | `true`/`false` — whether the tree differed from `commit` at build time (`unknown` when unstamped) |
| `date` | build date, UTC RFC 3339 (`SOURCE_DATE_EPOCH` when set, else the commit time) |
| `build_host` | hostname of the builder |
| `go_version`, `goos`, `goarch` | toolchain and target of the build |
| `sha256` | SHA-256 of the running executable file itself, computed at query time |

**Verifying a release.** Download the archive and `SHA256SUMS`, then:

1. `sha256sum -c SHA256SUMS` (or `shasum -a 256 -c`) *before* extracting —
   this covers each archive; after `tar -xzf`, the archive-prefixed binary
   lines in the same file verify against the extracted executables.
2. Run `<archive-dir>/tsapprove version -buildinfo` (and likewise for
   `tsapprove-ui`): `commit` must equal the tagged commit
   (`git rev-parse <tag>^{commit}`), `version` must equal the tag, `dirty`
   must be `false`, and the `sha256` field must equal the checksum of the
   file on disk (recompute it — the field is self-reported, the file is
   ground truth).

**CI stamping.** The `release-build` job stamps the same fields from the tag
build itself: `version` = tag name, `commit` = `GITHUB_SHA`, `dirty` from
`git status --porcelain`, `date` from the commit timestamp, `build_host` =
the runner hostname, all with `-trimpath`. It also emits per-binary checksum
lines (`<archive>.bin.sums`, archive-prefixed paths) beside the per-archive
`.sha256` files; `publish-release` extracts every archive, verifies both
sets, and publishes a single `SHA256SUMS` covering archives *and* binaries.
The publishing action is pinned to an immutable commit SHA
(`softprops/action-gh-release@3bb12739…`, the v2.6.2 commit at pin time), not
a moving tag. `scripts/build-release.sh` reproduces the CI layout locally
(same archive naming, `-trimpath`, `-X` stamps, per-archive and per-binary
checksum files; `SOURCE_DATE_EPOCH` honoured), and
`scripts/verify-integration.sh` exercises the whole local path.

**Limits, stated plainly.** Provenance here is *self-asserted by the
builder*: checksums and `-buildinfo` prove the file you have is the file the
builder produced and committed to — they do not prove who the builder was.
Tags are not yet signed and there are no attestations yet, so the commit
binding is only as trustworthy as the channel that delivered `SHA256SUMS`.
Planned hardening, in order: signed tags (and signature verification in the
release docs), SLSA-style provenance attestations for the release workflow
(actions/attest-build-provenance or goreleaser), and a reproducible-build CI
check that rebuilds a tag on a second runner and diffs the checksums.

---

## 7. Verification obligations

Each property names the tool that discharges it and the artifact that holds it.

| # | Property | Tool | Artifact |
| --- | --- | --- | --- |
| P1 | `Encode` is injective; `Decode(Encode(s)) == Some(s)`; `Decode` rejects malformed and non-canonical input | Dafny | `core/Statement.dfy` |
| P2 | `Decide` returns `Execute` only when the approval is valid, unexpired, unused, bound to this statement, and from an admitted credential presenting its enrolled (identity, device) pair | Dafny | `core/State.dfy` |
| P3 | `Authorize(peer, policy)` is a total function of its inputs; denial is the default | Dafny | `core/Policy.dfy` |
| P4 | `consumed` is monotone; `Consume` is idempotent on already-consumed ids | Dafny | `core/State.dfy` |
| P5 | Protocol invariants S1–S10 and liveness L1 | Quint + Apalache | `spec/tsapprove.qnt` |
| P6 | Implementation traces are behaviours of the model | Apalache trace validation | daemon NDJSON trace log replayed by `daemon/internal/tracecheck` (there is no `spec/trace/` tree) |
| P7 | Concurrency & race freedom in the Go pending store and sockets, and the per-credential verify → counter-update → consume section | `go test -race` + fuzzing (`go test -fuzz`) | `daemon/internal/**/*_test.go` |

Notes on the split:

- **Dafny → Go for P1–P4** because these are pure, synchronous, unbounded-input
  functions over algebraic datatypes and byte sequences with no I/O — Dafny's sweet
  spot, and compiling to Go (`dafny build --target:go`) means **zero FFI** and a
  single Go workspace.
- **Quint + Apalache for P5–P6** because the interesting failures are protocol
  failures (two assertions racing, an expiry crossing a spawn, a mutation between
  challenge issue and verification), and Quint is readable enough to review before any
  Go code is written. Trace validation (Apalache) keeps the Go daemon honest against
  the Quint model.
- **Go fuzzing (`go test -fuzz`) + `-race`** for P7, covering the JSON unix-socket
  parser, statement decoder boundary, and concurrent pending-store access.

The proofs live in the repo, run in CI (`dafny verify`, `quint verify` / `apalache`,
`go test -race`), and fail the build. A proof that is not in CI is a comment.

#### The root CI job (`root-e2e`, informational)

Some obligations are about *being* root, which no unprivileged runner can
discharge: config/state/socket ownership checks (TSA-13) are vacuous or
skipped when the test process is not uid 0, and a daemon that has never
run as root has never executed an approved command as root. The `root-e2e`
CI job (`scripts/root-e2e.sh` in a `golang` container, running as real
root) covers that ground offline, with no tailnet: real-root `setup`
prefix staging (root-owned `0600` config, real group/UI-user resolution,
idempotent rerun); the TSA-13 refusal cases (non-root-owned or
group-readable or symlinked config, non-root-owned state dir, symlinked
socket dir); a real root daemon on a `root:<group>` `0660` socket
exercising enroll → approve → real execution and deny through the socket
with a synthetic passkey; the TSA-02 warning and replaced-executable
refusal; `audit verify`; and `systemd-analyze verify` on the generated,
golden, and packaging units (closing the TSA-16 follow-up in §4). It does
not cover a system install (`setup --apply` registering services needs
systemd as PID 1), the interactive Tailscale login or UI, or `-service`
launch verification. The job is informational (`continue-on-error`, in no
job's `needs`) until it has a stable track record; it must not gate a
release.

---

## 8. Storage

| Path | Mode | Contents |
| --- | --- | --- |
| `/etc/tsapprove/config.toml` | 0600 root | fqdn, rp_id, origin, policy, TTL, limits, device allowlist |
| `/var/lib/tsapprove/creds.json` | 0600 root | credential registry |
| `/var/lib/tsapprove/audit.log` | 0600 root | hash-chained NDJSON |
| `/run/tsapprove/control.sock` | 0660 root:tsapprove | the socket |
| UI state dir | 0700 `tsapprove-ui` service account | `tsnet` node state, cert cache |

Audit entries: `{ts, event, id, statement_hash, argv, cwd, reason, identity, device,
identity_source, cred_id, decision, reject_reason, exit_code, prev_hash, hash}` plus the TSA-11 counter fields
`{sign_count, prev_sign_count, sign_count_changed, clone_warning}` (all absent on
entries written before TSA-11) and the statement/challenge/assertion evidence of
§3, with
`hash = SHA-256(prev_hash || canonical_json(entry))`. `tsapproved audit verify`
recomputes the chain and re-verifies every stored assertion against the recomputed
challenge — the offline check from §3, runnable on the machine itself. A
`CloneWarning` event carries the same counter fields with its reason.

TSA-10 evidence: enroll entries (both the admin and bootstrap paths) and
executed-approval entries also carry `cred_key`, the credential's public
record (never any secret), and statement-bearing entries carry
`argv_digest`/`cwd_digest` (SHA-256 of the NUL-joined argv and of the cwd
string) binding the entry to the executed command. Executed entries add
`output_truncated`, `timed_out` and `duration_ms`. All TSA-10 fields are
omitted on entries written before TSA-10, which therefore re-encode
byte-identically and keep verifying. `audit verify` is offline by default:
it rebuilds the (identity, device) credential registry from the log's own
enroll/revoke entries, so historical approvals stay verifiable after a
credential is revoked, re-checks every entry's statement/challenge/argv/cwd
consistency, the signing credential's binding, the recorded sign count, and
that each statement executed at most once — in addition to the hash chain,
which catches modified, deleted or reordered lines with the first bad line
number. `audit verify <logfile>` (or `-logfile`, `--offline`) verifies a
*copied* log plus its rotated siblings against the host binding in the
config; `--live` restores the pre-TSA-10 behaviour of verifying against the
live registry. A legacy log written before the hash chain existed is
reported as `no hash chain` rather than failing per-field.

---

## 9. Policy composition and credential lifecycle (TSA-05)

Normal approval-page admission is conjunctive: every request must pass the
configured `policy` (including `required_role`) and match a currently enrolled
credential's exact `(bound_identity, bound_device)` pair. Enrollment never
creates an exception to the configured policy. The UI reads the daemon's
registry for every request as an optimization; the daemon repeats the configured
identity-policy and credential-pair checks on `approve_begin`, `approve`, and
`deny`. Denial requires the same identity/device pair as approval. There is no
observer role in v1.

Credential administration is root-only over the local control socket. The
`cred_revoke` operation removes a credential by ID from the root-owned registry
using a durable atomic file replacement. New assertions, pending ceremonies,
and subsequent requests fail against the in-memory registry immediately after
the operation; in-flight verification must re-check registry membership before
state consumption. Revocation invalidates outstanding enrollment and bootstrap
sessions. Re-enrollment uses the existing root enrollment ceremony and creates
a new credential ID; rotation is revoke followed by re-enrollment. Revocation
is audit logged without key material. The one-passkey-per-host scope is a
policy preference; multiple credentials can currently be registered, so root
must revoke the old credential during rotation.

The daemon authenticates its socket caller with kernel peer credentials and
requires the configured UI service UID for UI methods. The tailnet identity,
capability, and stable device in those methods are supplied by the UI process;
the daemon cannot independently call `WhoIs` in this split-process design. It
therefore independently enforces policy fields derivable from the claimed
identity and the registered credential's exact device binding, while the UI
must independently normalize `WhoIs`, reject self/routed peers, and require the
capability role. The audit labels UI-forwarded peer identity as a socket claim,
not an independently verified daemon fact. A compromised UI can still lie
about an uncredentialed tailnet peer's identity; preventing that requires a
verifier channel from the daemon to Tailscale or a daemon-owned tailnet node.
The trust boundary of those UI-supplied facts is admission and labeling, never
execution authority: whatever identity the UI claims, no request becomes
executable without a verified passkey assertion — issued under the statement's
challenge by a registered credential whose (identity, device) binding the
daemon itself rechecks — so a lying UI gains at most denial of service plus
UI deception, not an approval (TSA-04/05).

WebAuthn signature counters are clone-detection signals, not proof of physical
device binding. Synced passkeys can legitimately report zero counters or share
credentials across devices. This version relies on the explicit tailnet stable
device binding captured at enrollment and checks it on each decision; it does
not claim that zero counters establish hardware-backed, non-synced, or physical
binding. Counter behavior is recorded and interpreted according to the
WebAuthn library's verification rules.

## 10. Defaults

- No registered credentials → nothing can be approved; enrollment is root-only over the local socket (first approver via the §4 bootstrap; there is no `/enroll` UI page).
- One passkey scope per host (`rp_id = <host>.<tailnet>.ts.net`).
- TTL 300 s, pending table capped (e.g. 32), output capped (e.g. 64 KiB each stream),
  execution timeout 300 s, process group killed on timeout.
- A statement names argv, never a shell. If shell semantics are wanted the caller asks
  for `/bin/sh -c <script>` explicitly, and the operator sees exactly that.
- Unknown fields in the unix-socket JSON are rejected (`DisallowUnknownFields`), not
  ignored.

---

## 11. Residual risks, named

1. **UI deception.** The authenticator shows the RP ID and the origin, not the
   command. A compromised `tsapprove-ui` can display a benign command while the
   statement says something else; the operator's Face ID approves the real statement.
   The challenge binding stops substitution *after* the fact, not a lie *on screen*.
   Mitigations: the page is a thin renderer of daemon-supplied bytes; the statement
   hash is shown on both the page and the caller's terminal; a native phone app that
   renders the statement is the real fix and is out of scope for v1.
2. **Trusted hardware and compiler.** No proof says anything about the CPU, the
   kernel, the Go runtime, or the Dafny-to-Go code generator. Dafny proves the `.dfy`
   source; compilation to Go is in the TCB.
3. **Tailscale as an oracle.** We trust `WhoIs`. If the control plane lies about a
   node's identity, the reachability filter is wrong — the passkey registry still is
   not.
4. **The operator's judgement.** Verification says the approved command is the
   executed command. It says nothing about whether the command was a good idea.
5. **Clone detection is advisory (TSA-11).** A non-advancing signature counter is
   recorded and surfaced (`CloneWarning`), never rejected, and a `0` counter from a
   synced passkey is accepted unconditionally. A cloned authenticator whose counter
   happens to keep advancing, or an operator who never reads the audit log, is
   therefore not stopped by the counter — only by the binding of credential to
   (identity, device) and by the challenge. See §4, "Signature counters and cloned
   authenticators".
6. **Approved-command containment is deferred (TSA-14).** An approved command
   runs as root, by design — the whole point is privileged execution — via a
   direct `execve` of the statement's exact argv (no shell, fixed base
   environment, own process group, killed on timeout, bounded concurrency and
   output). But it runs in the daemon's process context: no cgroup, namespace,
   or seccomp isolation, and inherited umask and file descriptors short of the
   ones it needs. Execution is therefore exactly as trustworthy as the
   statement the operator approved — no more, no less. Stronger per-execution
   containment (a dedicated cgroup or sandbox per run) is a possible future
   improvement, deliberately deferred from this pass.
