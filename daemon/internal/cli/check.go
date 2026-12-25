package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tsapprove/internal/daemon"
	"tsapprove/internal/setup"
)

// checkSetup is the --dry-run/--check implementation: a truly read-only
// preview of the setup run. It validates the plan's inputs with the same
// rules the real run enforces, resolves the same fixed targets, and reports
// what exists and what a real (applying) run would do. The only operations
// it performs are reads: file stat/read, the Ops adapter's read-only
// lookups (LookupGroup/LookupUser/ServiceRunning/RunningBinaryStale), and — when the daemon
// socket answers — the read-only ping and the root-only cred_list status
// call. It writes no file, creates no group, user or service, and opens no
// bootstrap window.
//
// The plan-validation helpers below mirror the unexported gates of
// internal/setup (validShortName, shortNameOf, validStableID, Plan.resolve):
// this package owns the CLI seam and cannot reach them, so the mirrors are
// kept small and pinned by tests against representative cases; a real run
// re-validates everything authoritatively inside setup.Run.
func checkSetup(st Streams, p setup.Plan, ops setup.Ops) error {
	if err := checkPlan(p); err != nil {
		return err
	}
	t, err := resolveCheckTargets(p)
	if err != nil {
		return err
	}
	out := st.Out
	satisfied, missing := 0, 0
	ok := func(name, line string) {
		satisfied++
		fmt.Fprintf(out, "  ok    %s: %s\n", name, line)
	}
	miss := func(name, line string) {
		missing++
		fmt.Fprintf(out, "  miss  %s: %s\n", name, line)
	}
	info := func(name, line string) {
		fmt.Fprintf(out, "  --    %s: %s\n", name, line)
	}

	fmt.Fprintf(out, "%s setup --dry-run: read-only check — nothing is written and no system operations are performed\n", st.Prog)
	if t.prefix == "" {
		fmt.Fprintln(out, "mode: root system install — a real run applies the system operations by default (--apply is implied)")
	} else {
		fmt.Fprintf(out, "mode: prefix staging into %s — a real run stages files only (system operations stay behind an explicit --apply)\n", t.prefix)
	}
	if p.FQDN == "" {
		fmt.Fprintf(out, "plan: short name %q — the interactive Tailscale login would run first (sign-in link printed once)\n", p.Name)
	} else {
		fmt.Fprintf(out, "plan: FQDN %s (short name %s)\n", p.FQDN, checkShortNameOf(p.FQDN))
	}
	if p.DoLogin && p.FQDN != "" {
		fmt.Fprintln(out, "plan: --login given — the interactive Tailscale login would run first")
	}
	if len(p.PolicyIdentities) > 0 {
		fmt.Fprintf(out, "plan: explicit policy identities: %s\n", strings.Join(p.PolicyIdentities, ", "))
	}

	group := p.Group
	if group == "" {
		group = setup.DefaultGroupName
	}
	// TSA-16: on NixOS a real run creates nothing imperatively — it emits
	// a NixOS module (activation owns users/groups/units). The dry-run
	// must say so instead of promising groupadd/useradd/systemctl.
	nixOS := ops.GOOS() == "linux" && setup.IsNixOSHost()
	if nixOS {
		info("NixOS host", "detected via /etc/os-release (ID=nixos) — a real run would emit "+filepath.Join(t.shareDir, setup.NixOSModuleRelPath)+" and perform no imperative provisioning; accounts/services are declarative (import the module, nixos-rebuild switch, re-run)")
	}
	createVerdict := "a real run would create it"
	if nixOS {
		createVerdict = "a real run would NOT create it — it is declarative in the emitted NixOS module (import, nixos-rebuild switch, re-run)"
	}

	// ---- group
	if p.GroupGID != 0 {
		info("group "+group, fmt.Sprintf("gid pinned to %d by --group-gid (not looked up)", p.GroupGID))
	} else if gid, exists, err := ops.LookupGroup(group); err != nil {
		miss("group "+group, "lookup failed: "+err.Error())
	} else if exists {
		ok("group "+group, fmt.Sprintf("exists (gid %d)", gid))
	} else {
		miss("group "+group, "does not exist — "+createVerdict)
	}

	// ---- dedicated UI service account
	uiUser := p.UIUser
	if uiUser == "" && !p.Dev {
		uiUser = setup.DefaultUIUserName
	}
	if uiUser == "" {
		info("UI service account", "disabled (--ui-user '')")
	} else if uid, _, exists, err := ops.LookupUser(uiUser); err != nil {
		miss("UI service account "+uiUser, "lookup failed: "+err.Error())
	} else if exists {
		ok("UI service account "+uiUser, fmt.Sprintf("exists (uid %d)", uid))
	} else {
		miss("UI service account "+uiUser, "does not exist — "+createVerdict)
	}

	// ---- config (read + load only; loading is the daemon's own validator)
	var cfg *daemon.Config
	if _, err := os.Stat(t.configPath); err != nil {
		miss("config "+relCheckTo(t, t.configPath), "missing — a real run would write it (0600)")
	} else if c, err := daemon.LoadConfig(t.configPath); err != nil {
		miss("config "+relCheckTo(t, t.configPath), "exists but does not load: "+err.Error())
	} else {
		cfg = &c
		ok("config "+relCheckTo(t, t.configPath), fmt.Sprintf("exists and loads (socket %s, rp_id %s, %d polic%s)",
			c.SocketPath, c.RPID, len(c.Policy.Identities), plural(len(c.Policy.Identities), "y identity", "y identities")))
		if allZeroBytes(c.HostStableID) {
			fmt.Fprintln(out, "        warning: host_stable_id is zeroed — a real run registers the daemon service only once the login (or --host-stable-id) supplies it")
		}
		if len(c.Policy.Identities) == 0 {
			fmt.Fprintln(out, "        note: no policy identities are recorded in the config yet")
		}
	}

	// ---- tailnet node state
	if dirHasRegularFile(t.uiStateDir) {
		ok("tailnet node state", "present in "+t.uiStateDir)
	} else {
		miss("tailnet node state", "none in "+t.uiStateDir+" — the login would create it; the UI service would not be registered yet")
	}

	// ---- service definitions
	goos := ops.GOOS()
	if goos == "linux" {
		profile := "safe (default)"
		if p.RelaxedUnits {
			profile = "RELAXED (--relaxed-units) — drops the sandbox axes SPEC §4 documents; trade-off stated there and in each generated unit"
		}
		info("Linux service profile", profile)
	}
	var staged, systemDirDefs []string
	switch goos {
	case "darwin":
		staged = []string{
			filepath.Join(t.shareDir, "launchd", setup.DaemonLabel+".plist"),
			filepath.Join(t.shareDir, "launchd", setup.UIDaemonLabel+".plist"),
		}
		if t.prefix == "" {
			systemDirDefs = []string{
				filepath.Join(setup.LaunchDaemonsDir, setup.DaemonLabel+".plist"),
				filepath.Join(setup.LaunchDaemonsDir, setup.UIDaemonLabel+".plist"),
			}
		}
	case "linux":
		if nixOS {
			// TSA-16: NixOS activation owns /etc/systemd/system — the run
			// stages the declarative module, not unit files it would clobber.
			staged = []string{filepath.Join(t.shareDir, setup.NixOSModuleRelPath)}
		} else {
			staged = []string{
				filepath.Join(t.shareDir, "systemd", setup.SystemdDaemonUnit),
				filepath.Join(t.shareDir, "systemd", "tsapprove-ui.service"),
			}
			if t.prefix == "" {
				systemDirDefs = []string{
					filepath.Join(setup.SystemdUnitDir, setup.SystemdDaemonUnit),
					filepath.Join(setup.SystemdUnitDir, setup.UIDaemonLabel+".service"),
				}
			}
		}
	default:
		info("service definitions", "no generators for GOOS "+goos)
	}
	for _, d := range staged {
		if _, err := os.Stat(d); err == nil {
			ok("staged definition "+relCheckTo(t, d), "exists")
		} else {
			miss("staged definition "+relCheckTo(t, d), "missing — a real run would generate it")
		}
	}
	for _, d := range systemDirDefs {
		if _, err := os.Stat(d); err == nil {
			ok("installed definition "+d, "exists")
		} else {
			miss("installed definition "+d, "missing — a real run (applying) would install it")
		}
	}

	// ---- services (read-only ServiceRunning queries)
	regNote := "a real run would register it"
	if t.prefix != "" {
		regNote = "prefix staging never registers services"
	}
	if nixOS {
		regNote = "a real run registers nothing imperatively on NixOS — import the emitted module and run nixos-rebuild switch"
	}
	for _, label := range []string{setup.DaemonLabel, setup.UIDaemonLabel} {
		if running, err := ops.ServiceRunning(goos, label); err != nil {
			info("service "+label, "cannot query: "+err.Error())
		} else if running {
			detail := "loaded"
			if t.prefix == "" {
				if stale, staleErr := ops.RunningBinaryStale(goos, label, t.bin); staleErr != nil {
					info("service "+label, "loaded; executable age cannot be checked: "+staleErr.Error())
					continue
				} else if stale {
					detail = "loaded with stale executable — an applying run will restart it"
				}
			}
			ok("service "+label, detail)
		} else {
			miss("service "+label, "not loaded — "+regNote)
		}
	}

	// ---- daemon socket + enrollment state (ping is read-only and open to
	// any local peer; cred_list is root-only — a --dry-run run is root-only)
	socket := filepath.Join(t.runDir, setup.DefaultSocketName)
	if cfg != nil {
		socket = cfg.SocketPath
	}
	if c, err := dial(socket); err != nil {
		miss("daemon socket "+socket, "not answering — a real run that registers the daemon waits for its ping")
	} else if resp, err := c.call(daemon.Request{Method: daemon.MethodPing}); err != nil || !resp.OK {
		miss("daemon socket "+socket, "does not answer ping")
	} else {
		ok("daemon socket "+socket, "answers ping")
		if creds, err := listCredentials(socket); err != nil {
			info("first approver", "cannot list credentials: "+err.Error())
		} else if len(creds) > 0 {
			info("first approver", fmt.Sprintf("already enrolled (%d credential%s) — the bootstrap window is sealed", len(creds), plural(len(creds), "", "s")))
		} else {
			info("first approver", "not enrolled yet — a real run that registers the daemon opens the one-time window and waits for the enrollment")
		}
	}

	// ---- operator
	if p.Operator == "" {
		info("operator", "SUDO_USER is unset — no operator would be added to the "+group+" group")
	} else {
		info("operator "+p.Operator, "a real run would ensure membership of "+group)
	}

	fmt.Fprintf(out, "check complete: %d satisfied, %d missing — nothing was changed\n", satisfied, missing)
	if missing > 0 && t.prefix == "" {
		fmt.Fprintln(out, "a real `tsapprove setup` run (as root) applies by default and would complete the missing items")
	}
	return nil
}

// checkPlan validates the plan's inputs with the same rules setup.Run
// enforces (mirrored here; see the package comment), so a --dry-run verdict
// means the same thing a real run would mean.
func checkPlan(p setup.Plan) error {
	if p.FQDN == "" && p.Name == "" {
		return errors.New("setup: a short name (positional NAME or --name) or an explicit --fqdn is required; a short name derives the FQDN from the Tailscale login")
	}
	if p.Name != "" && !checkShortName(p.Name) {
		return fmt.Errorf("setup: %q is not a valid short name (lowercase letters, digits and inner hyphens, 1-63 characters; for a full *.ts.net name pass --fqdn)", p.Name)
	}
	if p.FQDN != "" && p.Name != "" && checkShortNameOf(p.FQDN) != p.Name {
		return fmt.Errorf("setup: the short name %q does not match the FQDN %q (its short name is %q)", p.Name, p.FQDN, checkShortNameOf(p.FQDN))
	}
	if p.FQDN == "" && p.Dev {
		return errors.New("setup: --dev staging cannot derive the FQDN from a live Tailscale login; pass an explicit --fqdn (and --policy-identities) for staging runs")
	}
	if p.HostStableID != "" && !checkStableID(p.HostStableID) {
		return fmt.Errorf("setup: --host-stable-id must be exactly 64 hex characters (got %q)", p.HostStableID)
	}
	_, err := resolveCheckTargets(p)
	return err
}

// checkTargets is the check's mirror of setup's resolved targets: the same
// fixed install constants (or the staging prefix), so the report names the
// exact paths a real run would touch.
type checkTargets struct {
	prefix     string // "" for system install
	etcDir     string
	stateDir   string
	runDir     string
	uiStateDir string
	bin        string
	shareDir   string
	configPath string
}

// resolveCheckTargets mirrors setup.Plan.resolve using the exported install
// constants. It performs no I/O.
func resolveCheckTargets(p setup.Plan) (checkTargets, error) {
	t := checkTargets{prefix: p.Prefix}
	if p.Prefix == "" {
		t.etcDir, t.stateDir, t.runDir = setup.SystemEtcDir, setup.SystemStateDir, setup.SystemRunDir
		t.bin, t.shareDir = setup.SystemBin, setup.SystemShareDir
		t.uiStateDir = setup.SystemUIStateDir
	} else {
		if !filepath.IsAbs(p.Prefix) {
			return t, errors.New("setup: --prefix must be an absolute path")
		}
		t.etcDir = filepath.Join(p.Prefix, "etc/tsapprove")
		t.stateDir = filepath.Join(p.Prefix, "var/lib/tsapprove")
		t.runDir = filepath.Join(p.Prefix, "var/run/tsapprove")
		t.bin = filepath.Join(p.Prefix, "bin/tsapprove")
		t.shareDir = filepath.Join(p.Prefix, "share/tsapprove")
		t.uiStateDir = filepath.Join(p.Prefix, "var/lib/tsapprove-ui")
	}
	if p.UIStateDir != "" {
		if !filepath.IsAbs(p.UIStateDir) {
			return t, errors.New("setup: --ui-state-dir must be absolute")
		}
		t.uiStateDir = p.UIStateDir
	}
	if p.BinPath != "" {
		if !filepath.IsAbs(p.BinPath) {
			return t, errors.New("setup: --bin must be absolute")
		}
		t.bin = p.BinPath
	}
	t.configPath = filepath.Join(t.etcDir, "config.toml")
	return t, nil
}

// relCheckTo renders a path relative to the staging prefix when possible
// (mirrors setup.relTo), absolute for a system install.
func relCheckTo(t checkTargets, path string) string {
	if t.prefix == "" {
		return path
	}
	if rel, err := filepath.Rel(t.prefix, path); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

// checkShortName mirrors setup.validShortName: a plausible single DNS label
// for a tsnet Hostname.
func checkShortName(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	sawAlnum := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			sawAlnum = true
		case c == '-':
		default:
			return false
		}
	}
	return sawAlnum
}

// checkShortNameOf mirrors setup.shortNameOf: the tsnet Hostname of a
// *.ts.net FQDN ("approve.tail.ts.net" -> "approve").
func checkShortNameOf(fqdn string) string {
	name := strings.TrimSuffix(strings.TrimSuffix(fqdn, "."), ".ts.net")
	if i := strings.IndexByte(name, '.'); i > 0 {
		name = name[:i]
	}
	return name
}

// checkStableID mirrors setup.validStableID: exactly 64 hex characters.
func checkStableID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// dirHasRegularFile reports whether dir holds any regular file (mirrors
// setup.nodeStatePresent; used read-only to detect tailnet node state).
func dirHasRegularFile(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			return true
		}
	}
	return false
}

func allZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
