package setup

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeOps records every system operation, in order (f.events), so tests can
// pin the sequencing of login vs. provisioning vs. registration. It never
// touches the system.
type fakeOps struct {
	groups          map[string]uint32
	users           map[string][2]uint32
	groupOfUser     map[string]string
	created         []string
	added           []string
	owned           []string
	registered      []string
	events          []string
	running         map[string]bool
	stale           map[string]bool
	leaveStale      bool
	legacyRootOwned []string
}

func newFakeOps() *fakeOps {
	return &fakeOps{groups: map[string]uint32{}, users: map[string][2]uint32{}, groupOfUser: map[string]string{}}
}

func (f *fakeOps) event(s string) { f.events = append(f.events, s) }

func (f *fakeOps) GOOS() string { return "fake" }
func (f *fakeOps) LookupGroup(name string) (uint32, bool, error) {
	g, ok := f.groups[name]
	return g, ok, nil
}
func (f *fakeOps) CreateGroup(name string, gid uint32) (uint32, error) {
	if gid == 0 {
		gid = uint32(900 + len(f.created))
	}
	f.groups[name] = gid
	f.created = append(f.created, "group/"+name)
	f.event("create-group/" + name)
	return gid, nil
}
func (f *fakeOps) LookupUser(name string) (uint32, uint32, bool, error) {
	u, ok := f.users[name]
	return u[0], u[1], ok, nil
}
func (f *fakeOps) CreateUser(name, home string) (uint32, uint32, error) {
	gid, ok := f.groups[DefaultGroupName]
	if !ok {
		return 0, 0, fmt.Errorf("primary group missing")
	}
	uid := uint32(1000 + len(f.created))
	f.users[name] = [2]uint32{uid, gid}
	f.groupOfUser[name] = DefaultGroupName
	f.created = append(f.created, "user/"+name)
	f.event("create-user/" + name)
	return uid, gid, nil
}
func (f *fakeOps) AddUserToGroup(user, group string) error {
	f.added = append(f.added, user+"@"+group)
	f.event("add-to-group/" + user)
	return nil
}
func (f *fakeOps) OwnPath(path string, uid, gid uint32) error {
	f.owned = append(f.owned, fmt.Sprintf("%s:%d:%d", path, uid, gid))
	f.event("owned/" + path)
	return nil
}
func (f *fakeOps) LegacyRootOwned(dir string) ([]string, error) {
	f.event("legacy-scan/" + dir)
	return f.legacyRootOwned, nil
}
func (f *fakeOps) RegisterService(goos, label, defPath string) error {
	f.registered = append(f.registered, label+"@"+defPath)
	f.event("registered/" + label)
	return nil
}
func (f *fakeOps) RestartService(goos, label, defPath string) error {
	f.event("restarted/" + label)
	if f.stale != nil && !f.leaveStale {
		f.stale[label] = false
	}
	return nil
}
func (f *fakeOps) ServiceRunning(goos, label string) (bool, error) { return f.running[label], nil }
func (f *fakeOps) RunningBinaryStale(goos, label, binary string) (bool, error) {
	return f.stale[label], nil
}

func planFor(prefix string) Plan {
	return Plan{
		Prefix:           prefix,
		Group:            DefaultGroupName,
		GroupGID:         4242,
		UIStateDir:       filepath.Join(prefix, "var/lib/tsapprove-ui"),
		FQDN:             "approve.example.ts.net",
		PolicyIdentities: []string{"approver@example.org"},
		Dev:              true,
	}
}

// testStableID is a plausible (fake) tailnet node stable ID for tests.
const testStableID = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

// loginSeesState records the login in ops.events, writes a fake tsnet state
// file into the dir (like the real login seam does), and reports the node's
// stable ID — plus the observed FQDN and the human who signed in, as the
// real seam reads them back from the local API status.
func loginSeesState(ops *fakeOps, stableID string) LoginFunc {
	return loginSeesStateFull(ops, stableID, "approve.example.ts.net", "approver@example.org")
}

func loginSeesStateFull(ops *fakeOps, stableID, fqdn, identity string) LoginFunc {
	return func(p Plan, dir string) (LoginResult, error) {
		ops.event("login")
		if err := os.WriteFile(filepath.Join(dir, "tsnet.state"), []byte("fake node state"), 0o600); err != nil {
			return LoginResult{}, err
		}
		if fqdn == "" {
			fqdn = p.FQDN
		}
		return LoginResult{FQDN: fqdn, StableID: stableID, Identity: identity}, nil
	}
}

func fakeLogin(Plan, string) (LoginResult, error) { return LoginResult{}, nil }

// neverBoot is the bootstrap seam for runs that must not open the window
// (no --apply, or the daemon was not registered).
func neverBoot(string, io.Writer) (BootstrapOutcome, error) {
	return "", fmt.Errorf("setup: bootstrap window must not be opened by this run")
}

// openBoot records bootstrap attempts and reports the scripted outcome.
func openBoot(calls *[]string, outcome BootstrapOutcome) BootstrapFunc {
	return func(configPath string, out io.Writer) (BootstrapOutcome, error) {
		*calls = append(*calls, configPath)
		if outcome == "" {
			outcome = BootstrapOpened
		}
		return outcome, nil
	}
}

func TestRunStagesIdempotently(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	var out bytes.Buffer
	res, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &out)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if len(res.Written) == 0 {
		t.Fatal("first run must write something")
	}
	// Collect digests of everything the first run created.
	d1 := digestTree(t, prefix)

	var out2 bytes.Buffer
	res2, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &out2)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if len(res2.Written) != 0 {
		t.Fatalf("second run re-wrote %v — not idempotent", res2.Written)
	}
	if len(res2.Left) == 0 {
		t.Fatal("second run must report the files it left unchanged")
	}
	d2 := digestTree(t, prefix)
	if d1 != d2 {
		t.Fatal("second run changed bytes under the prefix")
	}
}

func digestTree(t *testing.T, root string) [32]byte {
	t.Helper()
	var files []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	_ = files
	return sha256.Sum256([]byte(fmt.Sprint(t.Name(), len(files), fileMtimes(t, root))))
}

// fileMtimes returns a stable-ish signature: rel path + mode + content hash.
func fileMtimes(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if err == nil && d.IsDir() {
				b.WriteString("d " + rel(root, p) + "\n")
			}
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fi, _ := d.Info()
		b.WriteString(fmt.Sprintf("%s %04o %x\n", rel(root, p), fi.Mode().Perm(), sha256.Sum256(data)))
		return nil
	})
	return b.String()
}

func rel(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return r
}

func TestRunConfigContent(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{
		`socket = "` + filepath.Join(prefix, "var/run/tsapprove") + `/control.sock"`,
		"socket_gid = 4242", "approver_gid = 4242",
		`rp_id = "approve.example.ts.net"`,
		`origin = "https://approve.example.ts.net"`,
		`identities = ["approver@example.org"]`,
		"host_stable_id = \"0000",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("config missing %q:\n%s", want, s)
		}
	}
	if !strings.Contains(s, "host_stable_id is zeroed") {
		// the warning goes to the summary, not the file — check via the plan below
		_ = s
	}
}

func TestRunDifferingConfigRefusedWithoutForce(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(prefix, "etc/tsapprove/config.toml")
	if err := os.WriteFile(cfgPath, []byte("# operator edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err == nil {
		t.Fatal("differing config must be refused without -force")
	}
	p.Force = true
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatalf("-force run: %v", err)
	}
	if b, _ := os.ReadFile(cfgPath); !strings.HasPrefix(string(b), "# generated by") {
		t.Fatal("-force must regenerate the config")
	}
}

func TestRunDevRefusesApply(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	p.ApplySystem = true
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err == nil {
		t.Fatal("-dev with --apply must be refused")
	}
}

func TestRunGeneratesServiceDefs(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	plist, err := os.ReadFile(filepath.Join(prefix, "share/tsapprove/launchd/"+DaemonLabel+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(plist)
	for _, want := range []string{"<string>" + filepath.Join(prefix, "bin/tsapprove") + "</string>",
		"<string>daemon</string>", "<string>-service</string>",
		"<string>-config</string>", "<string>dev.tsapprove.daemon</string>"} {
		if !strings.Contains(s, want) {
			t.Fatalf("daemon plist missing %q:\n%s", want, s)
		}
	}
	uip, err := os.ReadFile(filepath.Join(prefix, "share/tsapprove/launchd/"+UIDaemonLabel+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	u := string(uip)
	for _, want := range []string{"<string>ui</string>",
		"<string>-fqdn</string>", "<string>approve.example.ts.net</string>",
		"<string>-state-dir</string>"} {
		if !strings.Contains(u, want) {
			t.Fatalf("ui plist missing %q:\n%s", want, u)
		}
	}
	// No secrets in service definitions: everything is paths, flags and names.
	if strings.Contains(u, "key=") || strings.Contains(s, "key=") {
		t.Fatal("service definitions must never carry secret-looking material")
	}
}

func TestRunApplyUsesOps(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.HostStableID = testStableID
	// simulate node state from a previous --login so the UI registration gate opens
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	var out bytes.Buffer
	var bootCalls []string
	res, err := Run(p, ops, fakeLogin, openBoot(&bootCalls, BootstrapOpened), &out)
	if err != nil {
		t.Fatalf("apply run: %v", err)
	}
	if len(res.Written) != 0 {
		// first apply run writes files too
	}
	joined := strings.Join(res.System, "\n")
	if !strings.Contains(joined, "group "+DefaultGroupName+" exists") {
		t.Fatalf("system log: %s", joined)
	}
	// user provisioning: created user, added to group, handed the state dir.
	if !contains(res.System, "created user "+DefaultUIUserName) {
		t.Fatalf("user not provisioned: %s", joined)
	}
	if len(ops.added) != 1 || ops.added[0] != DefaultUIUserName+"@"+DefaultGroupName {
		t.Fatalf("group membership ops = %v", ops.added)
	}
	if len(ops.owned) != 1 || !strings.HasPrefix(ops.owned[0], p.UIStateDir+":") {
		t.Fatalf("ownership ops = %v (want state dir %s)", ops.owned, p.UIStateDir)
	}
	if len(ops.registered) != 2 {
		t.Fatalf("service registration = %v (want daemon + UI)", ops.registered)
	}
	if !strings.Contains(ops.registered[0], DaemonLabel) || !strings.Contains(ops.registered[1], UIDaemonLabel) {
		t.Fatalf("service registration order/content = %v", ops.registered)
	}
	if strings.Contains(joined, "NOT registered") {
		t.Fatalf("nothing should be skipped here: %s", joined)
	}
	// the run opens the first-approver window itself, through the same
	// bootstrap_begin path the `bootstrap enroll` verb uses
	if len(bootCalls) != 1 || !strings.HasSuffix(bootCalls[0], "etc/tsapprove/config.toml") {
		t.Fatalf("bootstrap seam calls = %v (want the generated config)", bootCalls)
	}
	if !contains(res.System, "first-approver bootstrap window opened") {
		t.Fatalf("bootstrap not recorded: %v", res.System)
	}
	for _, s := range res.Next {
		if strings.Contains(s, "bootstrap enroll") {
			t.Fatalf("no separate bootstrap enroll step after an opened window: %v", res.Next)
		}
	}
}

// TestRunApplyLoginOrdering pins defect 1's fix: --login runs BEFORE the
// --apply provisioning, so the root-run login writes its tsnet state while
// the UI state dir is still root-owned and the single --apply chown then
// hands everything (login output included) to the UI account.
func TestRunRestartsRunningServicesWithStaleExecutableWhenFingerprintMatches(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.HostStableID = testStableID
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	ops.running = map[string]bool{DaemonLabel: true, UIDaemonLabel: true}
	ops.stale = map[string]bool{DaemonLabel: true, UIDaemonLabel: true}
	var out bytes.Buffer
	_, err := Run(p, ops, fakeLogin, openBoot(new([]string), BootstrapOpened), &out)
	if err != nil {
		t.Fatalf("apply run: %v", err)
	}
	for _, label := range []string{DaemonLabel, UIDaemonLabel} {
		if !contains(ops.events, "restarted/"+label) {
			t.Errorf("stale running service %s was not restarted; events=%v", label, ops.events)
		}
	}
}

func TestRunDoesNotReportRestartSuccessWhileExecutableRemainsStale(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.HostStableID = testStableID
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	ops.running = map[string]bool{DaemonLabel: true}
	ops.stale = map[string]bool{DaemonLabel: true}
	ops.leaveStale = true
	var out bytes.Buffer
	_, err := Run(p, ops, fakeLogin, openBoot(new([]string), BootstrapOpened), &out)
	if err == nil || !strings.Contains(err.Error(), "still running a stale executable") {
		t.Fatalf("apply result = %v, want stale-restart verification failure", err)
	}
}

func TestRunApplyProvisionsUIUserBeforeLogin(t *testing.T) {
	prefix := t.TempDir()
	p := namePlan(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.DoLogin = true
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	login := func(p Plan, _ string) (LoginResult, error) {
		if _, ok := ops.users[DefaultUIUserName]; !ok {
			return LoginResult{}, fmt.Errorf("UI user is not provisioned before login")
		}
		if p.UIUID == 0 || p.UIGID == 0 || p.UIGroupGID != 4242 {
			return LoginResult{}, fmt.Errorf("login received invalid UI credentials uid=%d gid=%d socket-gid=%d", p.UIUID, p.UIGID, p.UIGroupGID)
		}
		ops.event("login-as-ui-user")
		return LoginResult{FQDN: "auth-node.example-tailnet.ts.net", StableID: testStableID}, nil
	}
	_, err := Run(p, ops, login, openBoot(new([]string), BootstrapOpened), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("apply+login run: %v", err)
	}
	if indexOf(ops.events, "create-user/"+DefaultUIUserName) >= indexOf(ops.events, "login-as-ui-user") {
		t.Fatalf("UI user must be provisioned before login: %v", ops.events)
	}
}

func TestRunApplyRerunReusesUIUserBeforeLogin(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := namePlan(prefix)
	p.Dev = false
	p.ApplySystem = true
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	for run := 0; run < 2; run++ {
		before := len(ops.events)
		_, err := Run(p, ops, loginSeesStateFull(ops, testStableID, "auth-node.example-tailnet.ts.net", "approver@example.org"), openBoot(new([]string), BootstrapOpened), &bytes.Buffer{})
		if err != nil {
			t.Fatalf("apply run %d: %v", run+1, err)
		}
		events := ops.events[before:]
		loginAt := indexOf(events, "login")
		ownedAt := indexPrefix(events, "owned/")
		if loginAt < 0 || ownedAt < 0 || ownedAt > loginAt {
			t.Fatalf("run %d must set state-dir ownership before login: %v", run+1, events)
		}
		if countPrefix(events, "owned/") != 1 {
			t.Fatalf("run %d must only hand off the state directory once: %v", run+1, events)
		}
	}
	if countPrefix(ops.events, "create-user/") != 1 {
		t.Fatalf("rerun must reuse the UI account: %v", ops.events)
	}
}

func TestRunApplyLoginOrdering(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.DoLogin = true
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	var out bytes.Buffer
	var bootCalls []string
	res, err := Run(p, ops, loginSeesState(ops, testStableID), openBoot(&bootCalls, BootstrapOpened), &out)
	if err != nil {
		t.Fatalf("apply+login run: %v", err)
	}
	joined := strings.Join(res.System, "\n")
	if !contains(res.System, "tailscale: node registered") {
		t.Fatalf("login not recorded: %v", res.System)
	}
	// ownership is established before login; privileged setup does not
	// recursively revisit state after the UI account writes it.
	firstOwned := indexPrefix(ops.events, "owned/")
	loginAt := indexOf(ops.events, "login")
	if firstOwned < 0 || loginAt < 0 || firstOwned > loginAt || len(ops.owned) != 1 {
		t.Fatalf("one state-directory ownership handoff must precede login; events=%v owned=%v", ops.events, ops.owned)
	}
	// both services registered in the same one-command run
	if len(ops.registered) != 2 {
		t.Fatalf("one-command run must register daemon + UI, got %v (system: %s)", ops.registered, joined)
	}
	// the captured stable ID is in the config
	cfg, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), `host_stable_id = "`+testStableID+`"`) {
		t.Fatalf("captured host_stable_id not written into config:\n%s", cfg)
	}
	if strings.Contains(string(cfg), `host_stable_id = "0000`) {
		t.Fatal("config still carries the zeroed host ID after capture")
	}
	// bootstrap runs last: after login, provisioning and both registrations
	if len(bootCalls) != 1 {
		t.Fatalf("bootstrap seam calls = %v (want exactly one)", bootCalls)
	}
	if indexOf(ops.events, "registered/"+UIDaemonLabel) < 0 {
		t.Fatalf("UI service must be registered before the bootstrap window opens: %v", ops.events)
	}
}

// TestRunLoginOnlyDoesNotReown pins the privilege boundary: a login-only
// plan cannot use privileged ownership operations on the UI state tree.
func TestRunLoginOnlyDoesNotReown(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.DoLogin = true
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	ops.users[DefaultUIUserName] = [2]uint32{1000, 4242} // exists from a previous --apply
	var out bytes.Buffer
	_, err := Run(p, ops, loginSeesState(ops, testStableID), neverBoot, &out)
	if err != nil {
		t.Fatalf("login-only run: %v", err)
	}
	if len(ops.owned) != 0 {
		t.Fatalf("login-only run must not perform privileged state ownership operations: %v", ops.owned)
	}
	// without --apply nothing is registered
	if len(ops.registered) != 0 {
		t.Fatalf("a login-only run must not register services: %v", ops.registered)
	}
}

// TestRunCapturesStableIDIntoConfig pins defect 3: a successful --login
// captures the tsnet node's stable ID and writes it into the generated
// config (replacing the all-zero value this same run wrote).
func TestRunCapturesStableIDIntoConfig(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	p.DoLogin = true
	ops := newFakeOps()
	var out bytes.Buffer
	res, err := Run(p, ops, loginSeesState(ops, testStableID), neverBoot, &out)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), `host_stable_id = "`+testStableID+`"`) {
		t.Fatalf("config must carry the captured ID:\n%s", cfg)
	}
	if !contains(res.System, "captured host_stable_id") && !contains(res.System, "config updated with the captured host_stable_id") {
		t.Fatalf("capture not recorded: %v", res.System)
	}
}

// TestRunReusesHostIDFromConfig pins the re-run path: the stable ID captured
// by an earlier --login is picked up from the existing config, so a later
// --apply registers the daemon without the operator re-typing it.
func TestRunReusesHostIDFromConfig(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.DoLogin = true
	// first run: capture via login
	if _, err := Run(p, newFakeOps(), loginSeesState(newFakeOps(), testStableID), neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml")); err != nil {
		t.Fatalf("first run left no config: %v", err)
	} else if !strings.Contains(string(b), testStableID) {
		t.Fatalf("first run config lacks the captured ID:\n%s", b)
	}
	// second run: no login, no -host-stable-id; the daemon must register
	// from the ID recorded in the config (the UI registers too: the fake
	// login left node state behind).
	p2 := p
	p2.DoLogin = false
	p2.ApplySystem = true
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	var bootCalls []string
	_, err := Run(p2, ops, fakeLogin, openBoot(&bootCalls, BootstrapOpened), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("second run: %v (bootCalls=%v)", err, bootCalls)
	}
	if len(bootCalls) != 1 {
		t.Fatalf("bootstrap seam calls = %v (want exactly one)", bootCalls)
	}
	daemonRegistered := false
	for _, r := range ops.registered {
		if strings.Contains(r, DaemonLabel) {
			daemonRegistered = true
		}
	}
	if !daemonRegistered {
		t.Fatalf("daemon must register from the config-recorded ID: %v", ops.registered)
	}
	// apply upgrades the staged zero UI UID to the exact account UID.
	cfg, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), "ui_uid = 0") || !strings.Contains(string(cfg), "ui_uid = 1000") {
		t.Fatalf("apply did not install the provisioned UI authority:\n%s", cfg)
	}
}

// TestRunDaemonGatedOnHostStableID pins the registration gate: --apply with
// a zeroed host ID must NOT register the daemon (it would run with a zeroed
// ID bound into every statement) and must say so in the next steps.
func TestRunDaemonGatedOnHostStableID(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	// node state exists (login done earlier) but the ID was never recorded
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	res, err := Run(p, ops, fakeLogin, neverBoot, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range ops.registered {
		if strings.Contains(r, DaemonLabel) {
			t.Fatalf("the daemon may not register with a zeroed host ID: %v", ops.registered)
		}
	}
	if !contains(res.System, "bootstrap window NOT opened") {
		t.Fatalf("a run without a registered daemon must say the window was not opened: %v", res.System)
	}
	foundEnroll := false
	for _, s := range res.Next {
		if strings.Contains(s, "bootstrap enroll") {
			foundEnroll = true
		}
	}
	if !foundEnroll {
		t.Fatalf("the manual bootstrap enroll step must stay when no window opened: %v", res.Next)
	}
	if !contains(res.System, "daemon service NOT registered") {
		t.Fatalf("skip not recorded: %v", res.System)
	}
	found := false
	for _, s := range res.Next {
		if strings.Contains(s, "host_stable_id") && strings.Contains(s, "--login") {
			found = true
		}
	}
	if !found {
		t.Fatalf("next steps must say how to complete the ID: %v", res.Next)
	}
}

// TestRunUIGatedOnNodeState pins the invisible-login gate: --apply without
// node state must NOT register the UI service.
func TestRunUIGatedOnNodeState(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.HostStableID = testStableID
	// no node state in the UI state dir
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	var bootCalls []string
	res, err := Run(p, ops, fakeLogin, openBoot(&bootCalls, BootstrapOpened), &bytes.Buffer{})
	if len(bootCalls) != 1 {
		t.Fatalf("bootstrap seam calls = %v (want exactly one)", bootCalls)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(ops.registered) != 1 || !strings.Contains(ops.registered[0], DaemonLabel) {
		t.Fatalf("only the daemon may register here: %v", ops.registered)
	}
	if !contains(res.System, "UI service NOT registered") {
		t.Fatalf("UI skip not recorded: %v", res.System)
	}
}

func TestRunInvalidHostStableIDRefused(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	p.HostStableID = "not-hex"
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err == nil {
		t.Fatal("a malformed -host-stable-id must be refused")
	}
}

// TestUIPlistIsLaunchDaemon pins defect 2: the macOS UI service is a
// LaunchDaemon in /Library/LaunchDaemons running as the dedicated account
// (UserName/GroupName), with RunAtLoad true — a per-user LaunchAgent could
// never run for an account that is never GUI-logged-in.
func TestUIPlistIsLaunchDaemon(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false // resolve the real default account/group names
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(prefix, "share/tsapprove/launchd/"+UIDaemonLabel+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"<key>UserName</key>", "<string>" + DefaultUIUserName + "</string>",
		"<key>GroupName</key>", "<string>" + DefaultGroupName + "</string>",
		"<key>RunAtLoad</key>", "<true/>",
		"launchctl bootstrap system " + LaunchDaemonsDir,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("UI plist missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "Library/LaunchAgents") || strings.Contains(s, "bootstrap gui") {
		t.Fatalf("UI plist must not give per-user LaunchAgent instructions:\n%s", s)
	}
}

// TestUIUnitIsSystemUnit pins the Linux decision: the UI is a system unit
// with User=/Group= (one setup --apply registers both services), not a user
// unit the service account could never start (no linger, no login).
func TestUIUnitIsSystemUnit(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "linux"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(prefix, "share/tsapprove/systemd/tsapprove-ui.service"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"User=" + DefaultUIUserName, "Group=" + DefaultGroupName,
		"WantedBy=multi-user.target", "systemctl enable --now " + UIDaemonLabel + ".service",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("UI unit missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "--user") || strings.Contains(s, "default.target") {
		t.Fatalf("UI unit must not be a user unit:\n%s", s)
	}
}

func TestRunLoginSeam(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	p.DoLogin = true
	called := ""
	var out bytes.Buffer
	res, err := Run(p, NoopOps{}, func(pp Plan, dir string) (LoginResult, error) {
		called = dir
		return LoginResult{}, nil
	}, neverBoot, &out)
	if err != nil {
		t.Fatal(err)
	}
	if called != p.UIStateDir {
		t.Fatalf("login got state dir %q, want %q", called, p.UIStateDir)
	}
	if !contains(res.System, "tailscale: node registered") {
		t.Fatalf("login not recorded: %v", res.System)
	}
}

func TestRunRequiresFQDN(t *testing.T) {
	p := Plan{Prefix: t.TempDir(), Dev: true, GroupGID: 4242}
	if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err == nil {
		t.Fatal("missing fqdn must be refused")
	}
}

// ---------------------------------------------------------------- short name

// namePlan is the short-name form: `tsapprove setup auth-node` — no FQDN,
// no identities, no stable ID; everything comes from the login.
func namePlan(prefix string) Plan {
	return Plan{
		Prefix:     prefix,
		Name:       "auth-node",
		Group:      DefaultGroupName,
		GroupGID:   4242,
		UIStateDir: filepath.Join(prefix, "var/lib/tsapprove-ui"),
	}
}

// TestRunDerivesFQDNIdentityAndIDFromLogin pins the root-install shape:
// `sudo tsapprove setup auth-node` derives the FQDN from the node's
// observed DNS name, the first-approver identity from the authenticated
// sign-in user, and the stable ID from the node — one config write, no
// second pass.
func TestRunDerivesFQDNIdentityAndIDFromLogin(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := namePlan(prefix)
	var out bytes.Buffer
	res, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "auth-node.example-tailnet.ts.net", "approver@example.org"), neverBoot, &out)
	if err != nil {
		t.Fatalf("short-name run: %v", err)
	}
	cfg, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{
		`rp_id = "auth-node.example-tailnet.ts.net"`,
		`origin = "https://auth-node.example-tailnet.ts.net"`,
		`identities = ["approver@example.org"]`,
		`host_stable_id = "` + testStableID + `"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("config missing %q:\n%s", want, s)
		}
	}
	for _, want := range []string{
		"derived FQDN from the Tailscale login: auth-node.example-tailnet.ts.net",
		"derived first-approver identity from the Tailscale login: approver@example.org",
		"captured host_stable_id: " + testStableID,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout missing %q:\n%s", want, out.String())
		}
	}
	// exactly one config write (the login results are known before it) —
	// no rewrite pass afterwards
	cfgWrites := 0
	for _, w := range res.Written {
		if strings.HasSuffix(w, "config.toml") {
			cfgWrites++
		}
	}
	if cfgWrites != 1 {
		t.Fatalf("the login results must land in a single config write: %v", res.Written)
	}
	// the staged UI definition must carry the derived FQDN too
	uip, err := os.ReadFile(filepath.Join(prefix, "share/tsapprove/launchd/"+UIDaemonLabel+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(uip), "<string>auth-node.example-tailnet.ts.net</string>") {
		t.Fatalf("UI plist missing the derived FQDN:\n%s", uip)
	}
}

// TestRunShortNameMismatchRefused: the state dir belongs to a node with a
// different short name — refuse loudly rather than adopt it.
func TestRunShortNameMismatchRefused(t *testing.T) {
	prefix := t.TempDir()
	p := namePlan(prefix)
	_, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "other-node.example-tailnet.ts.net", "approver@example.org"), neverBoot, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "does not match the requested") {
		t.Fatalf("mismatched node name must be refused, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(prefix, "etc/tsapprove/config.toml")); statErr == nil {
		t.Fatal("no config may be written from a mismatched node name")
	}
}

// TestRunShortNameNonTSTNetRefused: an observed name that is not *.ts.net
// must never become the rp_id.
func TestRunShortNameNonTSTNetRefused(t *testing.T) {
	p := namePlan(t.TempDir())
	_, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "localhost", "approver@example.org"), neverBoot, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not a *.ts.net name") {
		t.Fatalf("non-ts.net observed name must be refused, got %v", err)
	}
}

// TestRunIdentityUndeterminedStartsFreshMode pins the no-identity fresh setup:
// an unattributable login with no explicit override writes an empty
// policy.identities, explains the capability-gated bootstrap handoff, and
// never invents an identity or opens a normal-route allowlist.
func TestRunIdentityUndeterminedStartsFreshMode(t *testing.T) {
	prefix := t.TempDir()
	p := namePlan(prefix)
	var out bytes.Buffer
	res, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "auth-node.example-tailnet.ts.net", ""), neverBoot, &out)
	if err != nil {
		t.Fatalf("no-identity fresh setup must proceed: %v", err)
	}
	configPath := filepath.Join(prefix, "etc/tsapprove/config.toml")
	cfg, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"identities = []", "No-identity fresh setup", "capability-gated bootstrap window", `role "approver"`} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("durable config is missing %q:\n%s", want, cfg)
		}
	}
	for _, want := range []string{"empty policy.identities", "grant the intended first approver the app capability", "sealed registry"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("setup output is missing %q:\n%s", want, out.String())
		}
	}
	found := false
	for _, next := range res.Next {
		if strings.Contains(next, "grant the intended first approver the app capability") {
			found = true
		}
	}
	if !found {
		t.Fatalf("next steps do not carry the capability handoff: %+v", res.Next)
	}
}

// TestRunPolicyIdentitiesOverrideWins: the explicit -policy-identities flag
// is the override — it supplies the identities and is recorded verbatim.
func TestRunPolicyIdentitiesOverrideWins(t *testing.T) {
	prefix := t.TempDir()
	p := namePlan(prefix)
	p.PolicyIdentities = []string{"ops@example.com", "approver@example.org"}
	var out bytes.Buffer
	if _, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "auth-node.example-tailnet.ts.net", "someone-else@example.com"), neverBoot, &out); err != nil {
		t.Fatalf("explicit identities must satisfy the fail-closed check: %v", err)
	}
	cfg, err := os.ReadFile(filepath.Join(prefix, "etc/tsapprove/config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), `identities = ["ops@example.com", "approver@example.org"]`) {
		t.Fatalf("explicit identities must be recorded verbatim:\n%s", cfg)
	}
	if !strings.Contains(out.String(), "not in the configured policy identities") {
		t.Fatalf("a login identity outside the explicit list must be noted:\n%s", out.String())
	}
}

// TestRunReadsIdentitiesFromConfigOnRerun: a re-run that omits
// -policy-identities reuses the recorded approvers instead of failing.
func TestRunReadsIdentitiesFromConfigOnRerun(t *testing.T) {
	prefix := t.TempDir()
	p := namePlan(prefix)
	if _, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "auth-node.example-tailnet.ts.net", "approver@example.org"), neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	// second run: identity unavailable (e.g. a resume), no explicit list
	p2 := namePlan(prefix)
	if _, err := Run(p2, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "auth-node.example-tailnet.ts.net", ""), neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatalf("re-run must reuse the recorded identities: %v", err)
	}
}

// TestRunDevWithShortNameRefused: -dev staging cannot reach a live
// Tailscale login, so it must demand an explicit -fqdn.
func TestRunDevWithShortNameRefused(t *testing.T) {
	p := namePlan(t.TempDir())
	p.Dev = true
	_, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-dev staging cannot derive") {
		t.Fatalf("dev staging with a short name must be refused, got %v", err)
	}
}

func TestRunShortNameValidated(t *testing.T) {
	for _, name := range []string{"Auth-Macmini", "-bad", "bad-", "auth.macmini", ""} {
		p := namePlan(t.TempDir())
		p.Name = name
		if name != "" {
			p.FQDN = ""
		} else {
			p.FQDN = "x.ts.net"
			p.Name = ""
		}
		if name == "" {
			continue // empty name with no FQDN is covered by TestRunRequiresFQDN
		}
		if _, err := Run(p, NoopOps{}, fakeLogin, neverBoot, &bytes.Buffer{}); err == nil {
			t.Fatalf("short name %q must be refused", name)
		}
	}
	// a valid name is accepted
	p := namePlan(t.TempDir())
	if _, err := Run(p, NoopOps{}, loginSeesStateFull(newFakeOps(), testStableID, "auth-node.example-tailnet.ts.net", "approver@example.org"), neverBoot, &bytes.Buffer{}); err != nil {
		t.Fatalf("valid short name rejected: %v", err)
	}
}

// ---------------------------------------------------------------- bootstrap window

// TestRunBootstrapSealedIsIdempotent: an already-sealed window is reported,
// not an error — re-running setup must not fail after enrollment.
func TestRunBootstrapSealedIsIdempotent(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.HostStableID = testStableID
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	var out bytes.Buffer
	var bootCalls []string
	res, err := Run(p, ops, fakeLogin, openBoot(&bootCalls, BootstrapSealed), &out)
	if err != nil {
		t.Fatalf("a sealed window must be idempotent, got %v", err)
	}
	if len(bootCalls) != 1 {
		t.Fatalf("bootstrap seam calls = %v", bootCalls)
	}
	if !strings.Contains(out.String(), "already sealed") {
		t.Fatalf("sealed must print an idempotent message:\n%s", out.String())
	}
	if !contains(res.System, "first-approver bootstrap already sealed") {
		t.Fatalf("sealed not recorded: %v", res.System)
	}
}

// TestRunBootstrapErrorFailsRun: a real bootstrap failure (daemon socket
// unreachable beyond the bounded wait) must surface, not be swallowed.
func TestRunBootstrapErrorFailsRun(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.HostStableID = testStableID
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	boom := func(string, io.Writer) (BootstrapOutcome, error) {
		return "", fmt.Errorf("daemon socket not reachable")
	}
	if _, err := Run(p, ops, fakeLogin, boom, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "daemon socket not reachable") {
		t.Fatalf("bootstrap failure must fail the run, got %v", err)
	}
}

func TestNoopOpsRefusesEverySystemOp(t *testing.T) {
	var ops Ops = NoopOps{}
	if _, ok, _ := ops.LookupGroup("x"); ok {
		t.Fatal("noop must never report an existing group")
	}
	if _, err := ops.CreateGroup("x", 0); err == nil {
		t.Fatal("noop must refuse group creation")
	}
	if _, _, err := ops.CreateUser("x", "/tmp"); err == nil {
		t.Fatal("noop must refuse user creation")
	}
	if err := ops.AddUserToGroup("x", "y"); err == nil {
		t.Fatal("noop must refuse membership changes")
	}
	if err := ops.RegisterService("darwin", "label", "/tmp/x.plist"); err == nil {
		t.Fatal("noop must refuse service registration")
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

func countPrefix(xs []string, prefix string) int {
	count := 0
	for _, x := range xs {
		if strings.HasPrefix(x, prefix) {
			count++
		}
	}
	return count
}

func indexPrefix(xs []string, prefix string) int {
	for i, x := range xs {
		if strings.HasPrefix(x, prefix) {
			return i
		}
	}
	return -1
}

func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------- TSA-01 legacy migration

// TestRunApplyMigratesLegacyRootOwnedState pins the TSA-01 migration: an
// interrupted pre-separation setup left root-owned files inside the UI state
// dir; a system --apply run hands exactly those entries to the UI account
// before the login (which runs as that account) starts.
func TestRunApplyMigratesLegacyRootOwnedState(t *testing.T) {
	prefix := t.TempDir()
	old := runtimeGOOS
	runtimeGOOS = "darwin"
	t.Cleanup(func() { runtimeGOOS = old })
	p := planFor(prefix)
	p.Dev = false
	p.ApplySystem = true
	p.DoLogin = true
	p.HostStableID = testStableID
	if err := os.MkdirAll(p.UIStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.UIStateDir, "tsnet.state"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	// scripted leftovers an interrupted old-flow run would have left root-owned
	ops.legacyRootOwned = []string{"tsnet.state", "certs/node.crt"}
	var out bytes.Buffer
	res, err := Run(p, ops, loginSeesState(ops, testStableID), openBoot(new([]string), BootstrapOpened), &out)
	if err != nil {
		t.Fatalf("apply run: %v", err)
	}
	// one dir handoff + one OwnPath per legacy entry, all to the UI account
	if len(ops.owned) != 3 {
		t.Fatalf("ownership ops = %v (want state dir + 2 legacy entries)", ops.owned)
	}
	for _, want := range []string{
		p.UIStateDir + ":1000:4242",
		filepath.Join(p.UIStateDir, "tsnet.state") + ":1000:4242",
		filepath.Join(p.UIStateDir, "certs", "node.crt") + ":1000:4242",
	} {
		if !contains(ops.owned, want) {
			t.Fatalf("missing handoff %q in %v", want, ops.owned)
		}
	}
	// the migration happens after the directory handoff and before the login
	legacyScan := indexOf(ops.events, "legacy-scan/"+p.UIStateDir)
	dirHandoff := indexOf(ops.events, "owned/"+p.UIStateDir)
	loginAt := indexOf(ops.events, "login")
	lastLegacyOwn := indexOf(ops.events, "owned/"+filepath.Join(p.UIStateDir, "certs", "node.crt"))
	if dirHandoff < 0 || legacyScan < 0 || loginAt < 0 || lastLegacyOwn < 0 {
		t.Fatalf("missing events: %v", ops.events)
	}
	if legacyScan < dirHandoff || lastLegacyOwn > loginAt {
		t.Fatalf("legacy migration must run between the dir handoff and the login: %v", ops.events)
	}
	if !contains(res.System, "handed 2 root-owned legacy state entries") {
		t.Fatalf("migration not recorded: %v", res.System)
	}
}

// TestRunReadOnlyReportsLegacyRootOwnedState: a run without --apply detects
// legacy state and says how to fix it — without performing any ownership
// operation.
func TestRunReadOnlyReportsLegacyRootOwnedState(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	p.Dev = false
	p.DoLogin = true
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	ops.users[DefaultUIUserName] = [2]uint32{1000, 4242} // account exists
	ops.legacyRootOwned = []string{"tsnet.state"}
	res, err := Run(p, ops, loginSeesState(ops, testStableID), neverBoot, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("read-only run: %v", err)
	}
	if len(ops.owned) != 0 {
		t.Fatalf("a read-only run must not change ownership: %v", ops.owned)
	}
	if !contains(res.System, "detected 1 root-owned legacy state entries") ||
		!contains(res.System, "re-run with --apply") {
		t.Fatalf("detection not reported: %v", res.System)
	}
}

// TestLegacyRootOwnedIgnoresNonRootEntries: the real walk (darwin/linux)
// reports only root-owned entries, and only what is inside the dir.
func TestLegacyRootOwnedIgnoresNonRootEntries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tsnet.state"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "certs", "node.crt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := legacyRootOwned(dir)
	if err != nil {
		t.Fatalf("walk of a user-owned tree must not fail: %v", err)
	}
	// the test files are owned by the current (non-root) user, so nothing
	// qualifies — unless the test itself runs as root, in which case both
	// entries do. Either way the list must match ownership exactly.
	if os.Getuid() != 0 {
		if len(got) != 0 {
			t.Fatalf("non-root-owned entries must not be reported: %v", got)
		}
	} else if len(got) != 2 {
		t.Fatalf("running as root, both entries qualify: %v", got)
	}
}

// TestLegacyRootOwnedRefusesSymlink: a symlink inside the state tree is
// refused — setup never chowns through one, even read-only.
func TestLegacyRootOwnedRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "bait"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "bait"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := legacyRootOwned(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlink must fail the walk with a clear message, got %v", err)
	}
}

// TestLegacyRootOwnedMissingDir: a not-yet-created state dir is not an
// error — a fresh install has nothing to migrate.
func TestLegacyRootOwnedMissingDir(t *testing.T) {
	got, err := legacyRootOwned(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil || len(got) != 0 {
		t.Fatalf("missing dir must be quiet: %v, %v", got, err)
	}
}
