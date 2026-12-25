package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// runtimeGOOS is pinned as a var so tests can exercise both service-definition
// generators on any host.
var runtimeGOOS = runtime.GOOS

// Log files the generated services write to. launchd opens StandardOutPath
// as the service's UserName, so the UI log must exist and be writable by the
// UI service account before the service is registered (otherwise launchd
// fails with EX_CONFIG and the UI crash-loops forever).
const (
	DaemonLogPath = "/var/log/tsapproved.log"
	UILogPath     = "/var/log/tsapprove-ui.log"
)

// ensureLogFile creates path if missing and hands it to uid/gid.  It refuses
// to write through a symlink (TSA-13): a root setup that chmods/chowns
// through a planted link would retarget an arbitrary file.
func ensureLogFile(path string, uid, gid uint32) error {
	var prev os.FileInfo
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|flagNoFollow, 0o640)
	if err != nil {
		return err
	}
	prev, err = f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if prev.Mode()&os.ModeSymlink != 0 || !prev.Mode().IsRegular() {
		return fmt.Errorf("refusing %s: not a regular file (%s)", path, prev.Mode().Type())
	}
	if err := os.Chown(path, int(uid), int(gid)); err != nil {
		return err
	}
	return nil
}

// ensureDirMode strips group/other bits from a directory's mode down to
// want, and never loosens a mode that is already more restrictive.  It
// refuses a symlinked final component before touching anything: chmod
// through a root-run symlink would rewrite the target's mode.  An existing
// file (not a directory) is refused — it is not a place to plant entries.
func ensureDirMode(dir string, want os.FileMode) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing directory %s: it is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("refusing directory %s: not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&^want != 0 {
		return os.Chmod(dir, perm&want)
	}
	return nil
}

// HostStableID docs live on the Plan field in setup.go.

// applySystem performs the Ops-backed system provisioning. It runs only with
// --apply in a system install (Run refuses the combination with -dev, and a
// prefix run with --apply would still be an owner decision, so it is allowed
// here but every call is through Ops, which the -dev adapter refuses).
//
// hostID is this host's effective stable ID (plan flag, captured by --login,
// or read back from the existing config); statePresent reports whether the
// UI state dir holds tsnet node state. Each service registration is gated:
//
//   - the daemon service is registered ONLY once a valid host_stable_id
//     exists — the ID is bound into every approval statement, and a daemon
//     started with the zeroed value would sign statements with it;
//   - the UI service is registered ONLY once node state exists — a UI
//     started without it would begin an interactive Tailscale login
//     invisibly, under the service manager, with no terminal to print the
//     sign-in link (and as a service account with no way to complete it).
func applySystem(p Plan, ops Ops, uiUser string, t targets, group, hostID string, statePresent bool, res *Result) error {
	if p.onNixOS() {
		// TSA-16: on NixOS every effect below (groupadd/useradd/usermod,
		// installSelf, writing units to /etc/systemd/system, systemctl
		// enable) is owned by activation from the declarative module.
		// Performing any of it imperatively would be clobbered or left
		// unrecorded, so the whole phase is a stated no-op.
		res.System = append(res.System, "NixOS: skipping imperative provisioning (groupadd/useradd/usermod, binary install, unit registration) — accounts and services are declarative via the emitted module; run nixos-rebuild switch and restart tsapprove-daemon/tsapprove-ui to activate")
		return nil
	}
	// group (idempotent: create only when missing)
	if gid, ok, err := ops.LookupGroup(group); err != nil {
		return fmt.Errorf("setup: lookup group %s: %w", group, err)
	} else if !ok {
		gid, err := ops.CreateGroup(group, p.GroupGID)
		if err != nil {
			return fmt.Errorf("setup: create group %s: %w", group, err)
		}
		res.System = append(res.System, fmt.Sprintf("created group %s (gid %d)", group, gid))
	} else {
		res.System = append(res.System, fmt.Sprintf("group %s exists (gid %d)", group, gid))
	}

	// The socket directory must be traversable by the socket group (the UI
	// service account and any operator who may use `tsapprove sudo`):
	// root:group 0750, never group-writable. The daemon re-applies this on
	// start; doing it here too means a fresh install is right immediately.
	if gid, ok, err := ops.LookupGroup(group); err == nil && ok && os.Geteuid() == 0 {
		if err := os.Chown(t.runDir, 0, int(gid)); err != nil {
			return fmt.Errorf("setup: chown %s: %w", t.runDir, err)
		}
		if err := os.Chmod(t.runDir, 0o750); err != nil {
			return fmt.Errorf("setup: chmod %s: %w", t.runDir, err)
		}
		res.System = append(res.System, fmt.Sprintf("%s is root:%s 0750", t.runDir, group))
	}

	// The operator who ran setup (SUDO_USER) needs the socket/approver group
	// to submit commands with `tsapprove sudo` (socket 0660, dir 0750).
	if p.Operator != "" && p.Operator != uiUser {
		if err := ops.AddUserToGroup(p.Operator, group); err != nil {
			return fmt.Errorf("setup: adding operator %s to %s: %w", p.Operator, group, err)
		}
		res.System = append(res.System, fmt.Sprintf("operator %s is a member of %s (takes effect in a new login session)", p.Operator, group))
	}

	// Install this binary where the service definitions expect it, so a
	// single `setup <name> --apply` run from a fresh build leaves that build
	// running rather than whatever was previously in /usr/local/bin.
	realOps := ops.GOOS() == "darwin" || ops.GOOS() == "linux"
	if p.Prefix == "" && realOps {
		if err := installSelf(t.bin); err != nil {
			return fmt.Errorf("setup: installing %s: %w", t.bin, err)
		}
		res.System = append(res.System, "installed "+t.bin)
	}

	// dedicated unprivileged UI service account
	if uiUser != "" {
		uid, ugid, ok, err := ops.LookupUser(uiUser)
		switch {
		case err != nil:
			return fmt.Errorf("setup: lookup user %s: %w", uiUser, err)
		case ok:
			res.System = append(res.System, fmt.Sprintf("user %s exists (uid %d)", uiUser, uid))
		default:
			uid, ugid, err = ops.CreateUser(uiUser, filepath.Dir(t.uiStateDir))
			if err != nil {
				return fmt.Errorf("setup: create user %s: %w", uiUser, err)
			}
			res.System = append(res.System, fmt.Sprintf("created user %s (uid %d)", uiUser, uid))
		}
		res.System = append(res.System, fmt.Sprintf("%s is a member of %s", uiUser, group))
		// ensureUIAccount established account membership and state ownership
		// before any login; this privileged phase only registers services.
		// Only the real system adapters touch /var/log; fake and noop ops
		// (tests, -dev staging) must not.
		if goos := ops.GOOS(); goos == "darwin" || goos == "linux" {
			if err := ensureLogFile(UILogPath, uid, ugid); err != nil {
				return fmt.Errorf("setup: preparing %s for %s: %w", UILogPath, uiUser, err)
			}
			res.System = append(res.System, UILogPath+" writable by "+uiUser)
		}
	}
	if ops.GOOS() == "darwin" {
		if err := ensureLogFile(DaemonLogPath, 0, 0); err != nil {
			return fmt.Errorf("setup: preparing %s: %w", DaemonLogPath, err)
		}
	}

	// Binary fingerprint: if the installed binary changed since the last
	// --apply, running services must be restarted to pick it up.
	binHash := ""
	if realOps {
		if h, err := sha256File(t.bin); err == nil {
			binHash = h
		}
	}
	binChanged := false
	markerPath := filepath.Join(t.stateDir, "installed-bin.sha256")
	if binHash != "" {
		old, err := os.ReadFile(markerPath)
		// An untracked installation may still have an older process running.
		binChanged = err != nil || strings.TrimSpace(string(old)) != binHash
	}

	register := func(label, path string) error {
		changed := binChanged
		for _, w := range res.Written {
			if w == relTo(t, path) {
				changed = true
			}
		}
		wasRunning, runningErr := ops.ServiceRunning(runtimeGOOS, label)
		if runningErr != nil {
			return fmt.Errorf("checking service %s before registration: %w", label, runningErr)
		}
		stale := false
		if wasRunning {
			var staleErr error
			stale, staleErr = ops.RunningBinaryStale(runtimeGOOS, label, t.bin)
			if staleErr != nil {
				return fmt.Errorf("checking running binary for %s: %w", label, staleErr)
			}
		}
		if err := ops.RegisterService(runtimeGOOS, label, path); err != nil {
			return err
		}
		if (changed || stale) && wasRunning {
			if err := ops.RestartService(runtimeGOOS, label, path); err != nil {
				return err
			}
			if !waitServiceRunning(ops, runtimeGOOS, label, 15*time.Second) {
				return fmt.Errorf("setup: service %s did not become running after restart", label)
			}
			stillStale, err := ops.RunningBinaryStale(runtimeGOOS, label, t.bin)
			if err != nil {
				return fmt.Errorf("setup: verifying running binary for %s after restart: %w", label, err)
			}
			if stillStale {
				return fmt.Errorf("setup: service %s is still running a stale executable after restart", label)
			}
			res.System = append(res.System, "restarted "+label+" (definition or running binary changed)")
		} else {
			res.System = append(res.System, "registered service from "+path)
		}
		return nil
	}

	// service registration, each deliberately gated (see the doc comment):
	// the root daemon only with a valid host_stable_id, the UI service only
	// once the tailnet node's persistent state exists.
	daemonRegisteredNow := false
	uiRegisteredNow := false
	if validStableID(hostID) {
		var daemonPath string
		switch runtimeGOOS {
		case "darwin":
			daemonPath = filepath.Join(LaunchDaemonsDir, DaemonLabel+".plist")
		case "linux":
			daemonPath = filepath.Join(SystemdUnitDir, SystemdDaemonUnit)
		default:
			return fmt.Errorf("setup: no service registration for %s", runtimeGOOS)
		}
		if err := register(DaemonLabel, daemonPath); err != nil {
			return fmt.Errorf("setup: registering %s: %w", DaemonLabel, err)
		}
		daemonRegisteredNow = true
	} else {
		res.System = append(res.System,
			"daemon service NOT registered: host_stable_id is zeroed — it is bound into every statement; complete the login and re-run with --apply")
	}

	if statePresent {
		var uiPath string
		switch runtimeGOOS {
		case "darwin":
			uiPath = filepath.Join(LaunchDaemonsDir, UIDaemonLabel+".plist")
		case "linux":
			uiPath = filepath.Join(SystemdUnitDir, UIDaemonLabel+".service")
		default:
			return fmt.Errorf("setup: no service registration for %s", runtimeGOOS)
		}
		if err := register(UIDaemonLabel, uiPath); err != nil {
			return fmt.Errorf("setup: registering %s: %w", UIDaemonLabel, err)
		}
		uiRegisteredNow = true
	} else {
		res.System = append(res.System,
			"UI service NOT registered: no tailnet node state in "+t.uiStateDir+" — run setup --login first (a UI started without node state would begin an invisible interactive login)")
	}
	// Post-apply doctor checks against the real services: the daemon must
	// answer on its socket, and both registered services must be loaded.
	if realOps && ops.GOOS() == runtimeGOOS {
		if daemonRegisteredNow {
			sock := filepath.Join(t.runDir, DefaultSocketName)
			if err := waitSocketPing(sock, 20*time.Second); err != nil {
				return fmt.Errorf("setup: daemon registered but not answering on %s: %w", sock, err)
			}
			res.System = append(res.System, "verified: daemon answers ping on "+sock)
		}
		if daemonRegisteredNow && !waitServiceRunning(ops, runtimeGOOS, DaemonLabel, 15*time.Second) {
			return fmt.Errorf("setup: service %s is not running", DaemonLabel)
		}
		if uiRegisteredNow && !waitServiceRunning(ops, runtimeGOOS, UIDaemonLabel, 15*time.Second) {
			res.System = append(res.System, "warning: service "+UIDaemonLabel+" is not loaded yet (it will start with the next launchd/systemd cycle)")
		} else if uiRegisteredNow {
			res.System = append(res.System, "verified: service "+UIDaemonLabel+" is loaded")
		}
	}
	if binHash != "" && (daemonRegisteredNow || uiRegisteredNow) {
		if err := os.WriteFile(markerPath, []byte(binHash+"\n"), 0o600); err != nil {
			return fmt.Errorf("setup: recording installed binary fingerprint: %w", err)
		}
	}
	return nil
}

// ------------------------------------------------------------- service defs

// The service definitions are generated, not shipped as loose payload files:
// the only thing the service runs is this binary with fixed arguments, and
// the UI's templates/assets are embedded in the binary (no user-writable
// service payload anywhere).

func daemonPlist(t targets) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<!--
  ` + DaemonLabel + ` — the root approval daemon (launchd), generated by tsapprove setup.

  Registered for real (deliberate, operator run, requires sudo — setup does
  this only with --apply):

    sudo cp ` + t.shareDir + `/launchd/` + DaemonLabel + `.plist ` + LaunchDaemonsDir + `
    sudo launchctl bootstrap system ` + LaunchDaemonsDir + `/` + DaemonLabel + `.plist

  It runs tsapprove daemon -service (root, unix socket only, no network
  listener; -service refuses anything launchd did not start).
-->
<dict>
  <key>Label</key>
  <string>` + DaemonLabel + `</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + t.bin + `</string>
    <string>daemon</string>
    <string>-service</string>
    <string>-config</string>
    <string>` + t.configPath + `</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Umask</key>
  <integer>23</integer><!-- 0027 -->
  <key>StandardOutPath</key>
  <string>` + DaemonLogPath + `</string>
  <key>StandardErrorPath</key>
  <string>` + DaemonLogPath + `</string>
</dict>
</plist>
`
}

// linuxSandboxBlock renders the whole sandbox block of a generated Linux
// definition (systemd unit or NixOS serviceConfig), profile-aware
// (TSA-16, SPEC §4). It is the ONLY place these axes are written, so the
// daemon unit, the UI unit and the NixOS module cannot drift apart.
//
// SAFE (default): every documented axis is set — ProtectSystem=strict makes
// the filesystem read-only outside ReadOnlyPaths/ReadWritePaths + the
// StateDirectory/RuntimeDirectory, PrivateTmp=yes removes shared-/tmp
// trust, RestrictAddressFamilies bounds the sockets the process may open
// (daemon: unix only; UI: unix + the network tsnet needs).
//
// RELAXED (--relaxed-units): the four axes are OFF — each stated explicitly
// (=no) so the active line is the visible decision, not an absence — and
// the carve-out lists disappear with the read-only root. What remains is
// privilege, UMask, directory modes, NoNewPrivileges and the tuning/seccomp
// axes. The trade-off is stated in the block comment and in SPEC §4: a
// compromise of the (root) service then gets full filesystem write and
// unfiltered socket families. Never the default.
func linuxSandboxBlock(p Plan, daemon bool, readOnlyPaths, readWritePaths string) string {
	if p.RelaxedUnits {
		return `# RELAXED Linux service profile (--relaxed-units, TSA-16): the sandbox axes
# ProtectSystem/ReadWritePaths/PrivateTmp/RestrictAddressFamilies are OFF
# because the strict profile genuinely breaks the service on this host.
# TRADE-OFF: a compromise of this (root) service then gets full
# filesystem write and unfiltered socket families. What remains is
# privilege, UMask, the directory modes and NoNewPrivileges.
# See SPEC §4 ("Linux service profiles").
ProtectSystem=no
PrivateTmp=no
RestrictAddressFamilies=
`
	}
	families := "AF_UNIX AF_INET AF_INET6"
	net := "unix + network (the tsnet node needs AF_INET/AF_INET6)"
	if daemon {
		families = "AF_UNIX AF_LOCAL"
		net = "unix only"
	}
	b := `# Execution-context profile: SAFE (default; TSA-16, SPEC §4).
# ProtectSystem=strict makes the filesystem read-only outside the
# read-only/read-write carve-outs below and the state/runtime dirs,
# PrivateTmp=yes gives this service a private /tmp namespace, and
# RestrictAddressFamilies=` + net + ` bounds the sockets it may open.
ProtectSystem=strict
PrivateTmp=yes
RestrictAddressFamilies=` + families + `
`
	if readOnlyPaths != "" {
		b += "ReadOnlyPaths=" + readOnlyPaths + "\n"
	}
	if readWritePaths != "" {
		b += "ReadWritePaths=" + readWritePaths + "\n"
	}
	return b
}

func daemonUnit(t targets, p Plan) string {
	return `# ` + SystemdDaemonUnit + ` — the root approval daemon (systemd), generated by tsapprove setup.
#
# Registered for real (deliberate, operator run, requires sudo — setup does
# this only with --apply):
#
#   sudo cp ` + t.shareDir + `/systemd/` + SystemdDaemonUnit + ` ` + SystemdUnitDir + `/
#   sudo systemctl daemon-reload
#   sudo systemctl enable --now ` + SystemdDaemonUnit + `
#
# Root, unix socket only, no network listener (SPEC §1); -service refuses
# anything systemd did not start.

[Unit]
Description=tsapprove approval daemon
Documentation=file:///usr/local/share/doc/tsapprove/SPEC.md
After=local-fs.target

[Service]
Type=simple
ExecStart=` + t.bin + ` daemon -service -config ` + t.configPath + `
Restart=on-failure
RestartSec=5s

# The daemon is root by design (it executes approved commands as root); these
# lines bound the rest of the exposure instead of dropping privileges.
` + linuxSandboxBlock(p, true, "/usr/local/bin /etc/tsapprove", "/var/lib/tsapprove /var/run/tsapprove /var/log") + `# Note: /run/tsapprove is made 0750 root:<group> by setup (and the daemon
# enforces it itself on start); it must never be world-traversable.
NoNewPrivileges=no
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
UMask=0027

[Install]
WantedBy=multi-user.target
`
}

func uiPlist(t targets, p Plan) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<!--
  ` + UIDaemonLabel + ` — the unprivileged tailnet approval UI (launchd
  LaunchDaemon in ` + LaunchDaemonsDir + `), generated by tsapprove setup. Same
  binary as the daemon; launchd drops to UserName/GroupName before exec, so the
  ` + "`ui`" + ` subcommand runs unprivileged and renders the daemon's socket; it
  cannot execute anything. A per-user LaunchAgent would never work here: the
  dedicated service account (` + uiUserFor(p) + `, shell /usr/bin/false) is never
  GUI-logged-in, so a gui/&lt;uid&gt; session domain does not exist for it.

  Registered for real by ` + "`tsapprove setup --apply`" + ` (root) — but ONLY once
  the tailnet node's persistent state exists in ` + t.uiStateDir + ` (` + "`tsapprove setup --login`" + ` first): a UI started
  without node state would begin an interactive Tailscale login invisibly,
  under launchd, with no terminal to print its sign-in link — which is why
  the registration step is gated, not RunAtLoad itself.

    sudo cp ` + t.shareDir + `/launchd/` + UIDaemonLabel + `.plist ` + LaunchDaemonsDir + `
    sudo launchctl bootstrap system ` + LaunchDaemonsDir + `/` + UIDaemonLabel + `.plist
-->
<dict>
  <key>Label</key>
  <string>` + UIDaemonLabel + `</string>
  <key>UserName</key>
  <string>` + xmlEscape(uiUserFor(p)) + `</string>
  <key>GroupName</key>
  <string>` + xmlEscape(uiGroupFor(p)) + `</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + t.bin + `</string>
    <string>ui</string>
    <string>-socket</string>
    <string>` + t.runDir + `/` + DefaultSocketName + `</string>
    <string>-fqdn</string>
    <string>` + p.FQDN + `</string>
    <string>-state-dir</string>
    <string>` + t.uiStateDir + `</string>
    <string>-policy-identities</string>
    <string>` + joinComma(p.PolicyIdentities) + `</string>
  </array>
  <key>RunAtLoad</key>
  <true/><!-- registered only after node state exists (setup --login first) -->
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Umask</key>
  <integer>23</integer><!-- 0027 -->
  <key>StandardOutPath</key>
  <string>` + UILogPath + `</string>
  <key>StandardErrorPath</key>
  <string>` + UILogPath + `</string>
</dict>
</plist>
`
}

func uiUnit(t targets, p Plan) string {
	return `# tsapprove-ui.service — the unprivileged tailnet approval UI (systemd system
# unit), generated by tsapprove setup. Same binary as the daemon; systemd
# drops to User=/Group= before exec, so the ui subcommand runs as the
# dedicated service account and renders the daemon's socket. It is a system
# unit (not a user unit) to match the macOS topology: one ` + "`tsapprove setup --apply`" + `
# provisions and registers both services on both platforms.
#
# Registered for real by ` + "`tsapprove setup --apply`" + ` (root) — but ONLY once
# the tailnet node's persistent state exists in ` + t.uiStateDir + ` (` + "`tsapprove setup --login`" + `
# first): a UI started without node state would begin an interactive
# Tailscale login invisibly, under systemd, with no terminal to print its
# sign-in link.
#
#   sudo cp ` + t.shareDir + `/systemd/` + UIDaemonLabel + `.service ` + SystemdUnitDir + `/
#   sudo systemctl daemon-reload
#   sudo systemctl enable --now ` + UIDaemonLabel + `.service

[Unit]
Description=tsapprove approval UI (tailnet renderer)
After=network.target

[Service]
Type=simple
User=` + uiUserFor(p) + `
Group=` + uiGroupFor(p) + `
ExecStart=` + t.bin + ` ui -socket ` + t.runDir + `/` + DefaultSocketName + ` -fqdn ` + p.FQDN + ` -state-dir ` + t.uiStateDir + ` -policy-identities ` + joinComma(p.PolicyIdentities) + `
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
` + linuxSandboxBlock(p, false, "/usr/local/bin", t.uiStateDir) + `ProtectHome=read-only
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
UMask=0027

[Install]
WantedBy=multi-user.target
`
}

func uiUserFor(p Plan) string {
	if p.UIUser != "" {
		return p.UIUser
	}
	if p.Dev {
		return "<ui-user>"
	}
	return DefaultUIUserName
}

// xmlEscape escapes the characters XML forbids inside element text. The
// generated plists interpolate names and paths that are validated elsewhere,
// but the -dev staging placeholders (<ui-user>, <group>) contain angle
// brackets — without this the staged plist is not even well-formed XML
// (plutil/launchd would reject it).
func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// uiGroupFor is the group the generated UI definitions name (the
// socket/approver group the UI service account was made a member of).
func uiGroupFor(p Plan) string {
	if p.Dev {
		return "<group>"
	}
	if p.Group != "" {
		return p.Group
	}
	return DefaultGroupName
}

func joinComma(xs []string) string {
	if len(xs) == 0 {
		return "you@example.com"
	}
	out := xs[0]
	for _, x := range xs[1:] {
		out += "," + x
	}
	return out
}

// ------------------------------------------------------------- next steps

// nextSteps is the honest handoff: every remaining step is deliberate and
// operator-run. Nothing here is executed by setup except through
// --apply/--login, and the gating results are stated outright: which service
// was skipped (zeroed host ID / missing node state) and what completes it.
func nextSteps(p Plan, t targets, hostID string, statePresent, loginRan, bootstrapAttempted bool) []string {
	var next []string
	if p.onNixOS() {
		// TSA-16: no cp-to-/etc/systemd/system register steps on NixOS —
		// activation owns those paths. The module is the registration.
		next = append(next,
			"register declaratively (NixOS): import "+filepath.Join(t.shareDir, NixOSModuleRelPath)+" into your configuration and run: sudo nixos-rebuild switch")
		next = append(next,
			"activate the new config/services: sudo systemctl restart tsapprove-daemon tsapprove-ui (or reboot into the rebuilt generation)")
	}
	if !p.ApplySystem {
		next = append(next,
			"review the staged config: "+t.configPath+" — host_stable_id and policy.identities must be this host's real values")
		switch runtimeGOOS {
		case "darwin":
			next = append(next,
				"register the daemon (sudo, only once host_stable_id is set): sudo cp "+t.shareDir+"/launchd/"+DaemonLabel+".plist "+LaunchDaemonsDir+" && sudo launchctl bootstrap system "+LaunchDaemonsDir+"/"+DaemonLabel+".plist")
			next = append(next,
				"register the UI (sudo, only once node state exists in "+t.uiStateDir+"): sudo cp "+t.shareDir+"/launchd/"+UIDaemonLabel+".plist "+LaunchDaemonsDir+" && sudo launchctl bootstrap system "+LaunchDaemonsDir+"/"+UIDaemonLabel+".plist")
		case "linux":
			if !p.onNixOS() {
				next = append(next,
					"register the daemon (sudo, only once host_stable_id is set): sudo cp "+t.shareDir+"/systemd/"+SystemdDaemonUnit+" "+SystemdUnitDir+"/ && sudo systemctl daemon-reload && sudo systemctl enable --now "+SystemdDaemonUnit)
				next = append(next,
					"register the UI (sudo, only once node state exists in "+t.uiStateDir+"): sudo cp "+t.shareDir+"/systemd/"+UIDaemonLabel+".service "+SystemdUnitDir+"/ && sudo systemctl daemon-reload && sudo systemctl enable --now "+UIDaemonLabel+".service")
			}
		}
	}
	if !loginRan {
		if p.FQDN == "" && p.Name != "" {
			next = append(next,
				"register the tailnet node: tsapprove setup "+p.Name+" (interactive; sign-in link printed once; re-runs reuse the node identity and re-derive the FQDN)")
		} else {
			next = append(next,
				"register the tailnet node: tsapprove setup --login --fqdn "+p.FQDN+" (interactive; sign-in link printed once; re-runs reuse the node identity)")
		}
	}
	if p.ApplySystem && !validStableID(hostID) {
		if p.Name != "" {
			next = append(next,
				"daemon service was NOT registered: host_stable_id is zeroed and it is bound into every statement — re-run `tsapprove setup --login --apply "+p.Name+"` to capture this node's stable ID, or pass -host-stable-id <64 hex> (SHA-256 of the node stable ID), then re-run with --apply")
		} else {
			next = append(next,
				"daemon service was NOT registered: host_stable_id is zeroed and it is bound into every statement — re-run `tsapprove setup --login --apply --fqdn "+p.FQDN+"` to capture this node's stable ID, or pass -host-stable-id <64 hex> (SHA-256 of the node stable ID), then re-run with --apply")
		}
	}
	if p.ApplySystem && !statePresent {
		next = append(next,
			"UI service was NOT registered: no tailnet node state exists in "+t.uiStateDir+" — run `tsapprove setup --login ...` first (the UI must never start into an invisible interactive login), then re-run with --apply")
	}
	if !bootstrapAttempted {
		next = append(next,
			"first-approver bootstrap (once the daemon and UI are serving): sudo "+t.bin+" bootstrap enroll -config "+t.configPath)
	}
	if len(p.PolicyIdentities) == 0 {
		next = append(next,
			"no-identity fresh setup: grant the intended first approver the app capability for this node's tag (entry {\"role\": \""+DefaultPolicyRole+"\"}) in the tailnet admin console — with an empty policy.identities, the capability-gated bootstrap window is the only enrollment path, and the sealed registry it creates becomes the durable allowlist")
	}
	return next
}
