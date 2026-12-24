# tsapprove packaging (M4)

Staging layout, service definitions and the install script. **Nothing here
registers a service or enrolls anything by itself** — enrollment stays deferred
and service registration is a deliberate, operator-run step that needs sudo.

## Layout

```
packaging/
  install.sh                        stage into --prefix, validate, no elevation needed
  launchd/dev.tsapprove.daemon.plist  root daemon (LaunchDaemons; register manually)
  launchd/dev.tsapprove.ui.plist      UI LaunchDaemon (UserName=tsapprove-ui, GroupName=tsapprove)
  systemd/tsapproved.service          root daemon (hardened unit)
  systemd/tsapprove-ui.service        UI system unit (User=tsapprove-ui, Group=tsapprove)
examples/config.example.toml         commented daemon config template
```

## Staging (no elevation, no system changes)

```sh
bash packaging/install.sh --prefix /tmp/tsapprove-stage \
     --ui-fqdn approve.<tailnet>.ts.net
```

The script builds both binaries, copies them plus the docs and the service
definitions into the prefix, renders the example config with the prefix and
FQDN substituted, and validates it with `tsapproved config check` (the
daemon's own strict parser — unknown keys, missing values, bad host IDs and
over-permissive files all fail here, not at first boot).

Observed (macOS, staged prefix): `config check` OK; `plutil -lint` OK on both
plists; the staged `tsapproved run` served `ping`/`submit`/`pending` over
`<prefix>/var/run/tsapprove/control.sock` (mode 0660) with the audit log at
0600 inside a 0700 state dir.

## Going live (deliberate, needs sudo — not done by install.sh)

The root-install shape is one command with a short name only; setup derives
everything else from the Tailscale login and then opens the first-approver
bootstrap window itself in the same terminal:

    sudo tsapprove setup auth-node --apply

What that does, in order (each service registration gated — see SPEC.md §4):

1. Registers the tailnet node interactively as root: the short name is the
   tsnet `Hostname`, the sign-in link is printed once, and the node's
   observed DNS name (`Status.Self.DNSName`, e.g.
   `auth-node.<tailnet>.ts.net`) becomes `rp_id`/`origin` — it is derived,
   never assumed. The node's stable ID (`Status.Self.ID`) is captured into
   `host_stable_id`, and the authenticated sign-in user
   (`Status.User[Self.UserID].LoginName`) becomes `policy.identities` — the
   first approver. If the identity cannot be determined (no override, no
   existing config), setup **fails closed**: it refuses to write an empty or
   permissive policy and says to pass `--policy-identities <tailnet login>`.
   Explicit overrides `--fqdn`, `--host-stable-id` and `--policy-identities`
   still work when you must pin a value.
2. Performs the system operations through `--apply`: the socket/approver
   group, the dedicated `tsapprove-ui` service account (the post-login state
   dir is handed over in one chown), and both service registrations —
   daemon gated on a valid non-zeroed `host_stable_id`, UI gated on node
   state existing in its state dir.
3. Opens the first-approver bootstrap window itself (the same
   `bootstrap_begin` path `bootstrap enroll` uses) and prints the 5-minute
   URL to the same terminal: enroll the first passkey from your phone before
   the window closes. A re-run where the window is already sealed reports it
   idempotently; if the daemon socket is not up yet, setup waits briefly and
   says how to re-run.

Manual equivalents (what `--apply` automates) remain:

- Copy the staged service definitions and register them: daemon plist to
  `/Library/LaunchDaemons/` + `sudo launchctl bootstrap system <plist>`
  (macOS) or `tsapproved.service` to `/etc/systemd/system/` +
  `systemctl daemon-reload && systemctl enable --now tsapproved` (Linux);
  same for the UI definitions (`dev.tsapprove.ui.plist` with
  `UserName=tsapprove-ui` / `tsapprove-ui.service` with `User=tsapprove-ui`).
- Without the short name you must pass `--fqdn`, `--host-stable-id` and
  `--policy-identities` explicitly; a run with none of them is refused.
- Enrollment of further passkeys: `tsapprove bootstrap enroll` re-opens the
  window only while no first credential exists (it is sealed for good after
  the first enrollment).

## Trust notes for packagers

- The daemon is root by design (it executes approved commands). The systemd
  unit keeps root but bounds everything else (`ProtectSystem=strict`,
  `RestrictAddressFamilies=AF_UNIX`, …). The launchd daemon runs as root with
  a 0027 umask.
- The socket directory must stay private (the daemon enforces 0700, owned by
  its uid, no symlinks — enforced by the daemon's socket directory checks. Do not point `daemon.socket` at
  a shared directory such as `/tmp`.
- Config and credential registry must be 0600 root; the daemon refuses more
  permissive files when running as root.
