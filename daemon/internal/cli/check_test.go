package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"tsapprove/internal/setup"
)

// streamsBuf gives the mode tests named buffers to assert against (Streams'
// fields are io.Writer, so the buffers must outlive the struct value).
type streamsBuf struct {
	out bytes.Buffer
	err bytes.Buffer
}

func (s *streamsBuf) streams() Streams { return Streams{Out: &s.out, Err: &s.err, Prog: "tsapprove"} }

// fakeCheckOps is a recording Ops adapter for the --dry-run and mode tests:
// the read-only lookups answer from fields, and every mutating method records
// itself (prefixed MUTATE:) so a test can prove a check never performs a
// system operation and never shells out to the platform.
type fakeCheckOps struct {
	mu       sync.Mutex
	groupGID uint32
	groupOK  bool
	userUID  uint32
	userGID  uint32
	userOK   bool
	running  map[string]bool
	stale    map[string]bool
	calls    []string
}

func (f *fakeCheckOps) record(call string) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
}

func (f *fakeCheckOps) lookupCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeCheckOps) LookupGroup(name string) (uint32, bool, error) {
	f.record("LookupGroup:" + name)
	return f.groupGID, f.groupOK, nil
}

func (f *fakeCheckOps) CreateGroup(string, uint32) (uint32, error) {
	f.record("MUTATE:CreateGroup")
	return 0, errors.New("no system changes in a check")
}

func (f *fakeCheckOps) LookupUser(name string) (uint32, uint32, bool, error) {
	f.record("LookupUser:" + name)
	return f.userUID, f.userGID, f.userOK, nil
}

func (f *fakeCheckOps) CreateUser(string, string) (uint32, uint32, error) {
	f.record("MUTATE:CreateUser")
	return 0, 0, errors.New("no system changes in a check")
}

func (f *fakeCheckOps) AddUserToGroup(user, group string) error {
	f.record("MUTATE:AddUserToGroup:" + user + ":" + group)
	return errors.New("no system changes in a check")
}

func (f *fakeCheckOps) OwnPath(string, uint32, uint32) error {
	f.record("MUTATE:OwnPath")
	return errors.New("no system changes in a check")
}

func (f *fakeCheckOps) LegacyRootOwned(string) ([]string, error) {
	f.record("MUTATE:LegacyRootOwned")
	return nil, errors.New("no system changes in a check")
}

func (f *fakeCheckOps) RegisterService(goos, label, path string) error {
	f.record("MUTATE:RegisterService:" + label)
	return errors.New("no system changes in a check")
}

func (f *fakeCheckOps) RestartService(goos, label, path string) error {
	f.record("MUTATE:RestartService:" + label)
	return errors.New("no system changes in a check")
}

func (f *fakeCheckOps) ServiceRunning(goos, label string) (bool, error) {
	f.record("ServiceRunning:" + label)
	if f.running == nil {
		return false, nil
	}
	return f.running[label], nil
}

func (f *fakeCheckOps) RunningBinaryStale(_, label, _ string) (bool, error) {
	f.record("RunningBinaryStale:" + label)
	return f.stale[label], nil
}

func (f *fakeCheckOps) GOOS() string { return "darwin" }

// stubSetupSeams replaces runSetup with a plan-capturing fake and setupOps
// with the given adapter, restoring both on cleanup. The returned pointers
// expose the captured plan and whether the provisioning run was invoked.
func stubSetupSeams(t *testing.T, ops setup.Ops) (*setup.Plan, *bool) {
	t.Helper()
	var got setup.Plan
	called := false
	oldRun, oldOps := runSetup, setupOps
	runSetup = func(p setup.Plan, _ setup.Ops, _ setup.LoginFunc, _ setup.BootstrapFunc, _ io.Writer) (*setup.Result, error) {
		got = p
		called = true
		return &setup.Result{}, nil
	}
	setupOps = func() setup.Ops { return ops }
	t.Cleanup(func() { runSetup, setupOps = oldRun, oldOps })
	return &got, &called
}

// TestSetupSystemRunAppliesByDefault pins the new contract: a root system
// install (no -prefix, no -dev) performs the system operations without
// requiring --apply, and says so when the flag was left off.
func TestSetupSystemRunAppliesByDefault(t *testing.T) {
	withUIDs(t, 0, 0)
	got, called := stubSetupSeams(t, &fakeCheckOps{})
	var sb streamsBuf
	st := sb.streams()
	err := Setup(st, []string{"-fqdn", "approve.example.ts.net", "-policy-identities", "approver@example.org"})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !*called {
		t.Fatal("the provisioning run must have been invoked")
	}
	if !got.ApplySystem {
		t.Fatal("a root system run must apply the system operations by default")
	}
	if !strings.Contains(sb.err.String(), "applies the system operations by default") {
		t.Fatalf("the default-apply note is missing from stderr:\n%s", sb.err.String())
	}
}

// TestSetupExplicitApplyIsQuiet: an explicit --apply behaves exactly like the
// default (no duplicate note, still applying).
func TestSetupExplicitApplyIsQuiet(t *testing.T) {
	withUIDs(t, 0, 0)
	got, _ := stubSetupSeams(t, &fakeCheckOps{})
	var sb streamsBuf
	st := sb.streams()
	if err := Setup(st, []string{"-fqdn", "approve.example.ts.net", "-policy-identities", "r@e.com", "--apply"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !got.ApplySystem {
		t.Fatal("--apply must apply")
	}
	if strings.Contains(sb.err.String(), "note:") {
		t.Fatalf("an explicit --apply needs no default note:\n%s", sb.err.String())
	}
}

// TestSetupPrefixRunKeepsExplicitApply preserves the staging contract: a
// -prefix run (even as root) does not apply system operations unless
// --apply is passed explicitly.
func TestSetupPrefixRunKeepsExplicitApply(t *testing.T) {
	withUIDs(t, 0, 0)
	got, called := stubSetupSeams(t, &fakeCheckOps{})
	var sb streamsBuf
	st := sb.streams()
	if err := Setup(st, []string{"-prefix", t.TempDir(), "-fqdn", "approve.example.ts.net", "-group-gid", "20"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !*called {
		t.Fatal("the staging run must have been invoked")
	}
	if got.ApplySystem {
		t.Fatal("a prefix run without --apply must not apply system operations")
	}
	if strings.Contains(sb.err.String(), "note:") {
		t.Fatalf("prefix staging must not print the system-apply note:\n%s", sb.err.String())
	}
}

// TestSetupPrefixRunWithApplyApplies: the explicit escape hatch still works
// in a prefix run.
func TestSetupPrefixRunWithApplyApplies(t *testing.T) {
	withUIDs(t, 0, 0)
	got, _ := stubSetupSeams(t, &fakeCheckOps{})
	var sb streamsBuf
	st := sb.streams()
	if err := Setup(st, []string{"-prefix", t.TempDir(), "-fqdn", "approve.example.ts.net", "-group-gid", "20", "--apply"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !got.ApplySystem {
		t.Fatal("--apply must apply in a prefix run")
	}
}

// TestSetupDryRunRefusesApply: --dry-run and --apply are contradictory; the
// refusal happens before anything else.
func TestSetupDryRunRefusesApply(t *testing.T) {
	withUIDs(t, 0, 0)
	_, called := stubSetupSeams(t, &fakeCheckOps{})
	var sb streamsBuf
	st := sb.streams()
	err := Setup(st, []string{"-fqdn", "approve.example.ts.net", "--dry-run", "--apply"})
	if err == nil || !strings.Contains(err.Error(), "read-only check") {
		t.Fatalf("want the dry-run/apply refusal, got %v", err)
	}
	if *called {
		t.Fatal("the refusal must happen before any run")
	}
}

// TestSetupDryRunIsRootGated: the check reads root-only state (the config,
// cred_list), so it keeps setup's root gate.
func TestSetupDryRunIsRootGated(t *testing.T) {
	withUIDs(t, 501, 501)
	_, called := stubSetupSeams(t, &fakeCheckOps{})
	var sb streamsBuf
	st := sb.streams()
	err := Setup(st, []string{"--dry-run", "-prefix", t.TempDir(), "-fqdn", "approve.example.ts.net"})
	if err == nil || !strings.Contains(err.Error(), "requires root") {
		t.Fatalf("want the root gate, got %v", err)
	}
	if *called {
		t.Fatal("the gate must refuse before any run")
	}
}

// TestSetupDryRunWritesNothing: the check must not invoke the provisioning
// implementation, must not perform any mutating Ops call, and must not
// create a single entry under the staging prefix.
func TestSetupDryRunWritesNothing(t *testing.T) {
	withUIDs(t, 0, 0)
	prefix := t.TempDir()
	ops := &fakeCheckOps{}
	_, called := stubSetupSeams(t, ops)
	var sb streamsBuf
	st := sb.streams()
	err := Setup(st, []string{"-prefix", prefix, "--dry-run", "-fqdn", "approve.example.ts.net", "-group-gid", "20"})
	if err != nil {
		t.Fatalf("Setup --dry-run: %v", err)
	}
	if *called {
		t.Fatal("--dry-run must not invoke the provisioning implementation")
	}
	for _, c := range ops.lookupCalls() {
		if strings.Contains(c, "MUTATE") {
			t.Fatalf("a dry-run performed a system operation: %s", c)
		}
	}
	entries, err := os.ReadDir(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dry-run created %d entries under the prefix", len(entries))
	}
	s := sb.out.String()
	if !strings.Contains(s, "read-only check") || !strings.Contains(s, "check complete") {
		t.Fatalf("missing the check report:\n%s", s)
	}
	if !strings.Contains(s, "nothing was changed") {
		t.Fatalf("the report must state that nothing changed:\n%s", s)
	}
}

func TestSetupDryRunReportsStaleRunningExecutable(t *testing.T) {
	withUIDs(t, 0, 0)
	ops := &fakeCheckOps{
		running: map[string]bool{setup.DaemonLabel: true},
		stale:   map[string]bool{setup.DaemonLabel: true},
	}
	_, called := stubSetupSeams(t, ops)
	var sb streamsBuf
	if err := Setup(sb.streams(), []string{"--dry-run", "-fqdn", "approve.example.ts.net"}); err != nil {
		t.Fatalf("Setup --dry-run: %v", err)
	}
	if *called {
		t.Fatal("--dry-run invoked setup")
	}
	if !strings.Contains(sb.out.String(), "loaded with stale executable") {
		t.Fatalf("stale running executable missing from read-only report:\n%s", sb.out.String())
	}
}

// TestSetupCheckAlias: --check is the same read-only mode as --dry-run.
func TestSetupCheckAlias(t *testing.T) {
	withUIDs(t, 0, 0)
	prefix := t.TempDir()
	ops := &fakeCheckOps{groupOK: true, groupGID: 55}
	_, called := stubSetupSeams(t, ops)
	var sb streamsBuf
	st := sb.streams()
	if err := Setup(st, []string{"-prefix", prefix, "--check", "-fqdn", "approve.example.ts.net"}); err != nil {
		t.Fatalf("Setup --check: %v", err)
	}
	if *called {
		t.Fatal("--check must not invoke the provisioning implementation")
	}
	if !strings.Contains(sb.out.String(), "exists (gid 55)") {
		t.Fatalf("the check must report the looked-up group:\n%s", sb.out.String())
	}
}

// TestSetupDryRunReports: the report names what exists and what a real run
// would do.
func TestSetupDryRunReports(t *testing.T) {
	withUIDs(t, 0, 0)
	prefix := t.TempDir()
	ops := &fakeCheckOps{groupOK: true, groupGID: 55, userOK: true, userUID: 301, userGID: 55, running: map[string]bool{setup.DaemonLabel: true}}
	_, _ = stubSetupSeams(t, ops)
	var sb streamsBuf
	st := sb.streams()
	if err := Setup(st, []string{"-prefix", prefix, "--dry-run", "-fqdn", "approve.example.ts.net", "-policy-identities", "approver@example.org"}); err != nil {
		t.Fatalf("Setup --dry-run: %v", err)
	}
	s := sb.out.String()
	for _, want := range []string{
		"exists (gid 55)",           // group looked up
		"exists (uid 301)",          // UI account looked up
		"a real run would write it", // missing config
		"loaded",                    // daemon service reported running
		"approver@example.org",      // explicit identities echoed
		"prefix staging into",       // mode line
		"check complete",            // summary
	} {
		if !strings.Contains(s, want) {
			t.Errorf("report missing %q:\n%s", want, s)
		}
	}
}

// TestSetupDryRunInvalidInputs: the check enforces the same input gates the
// real run does (mirrors), so its verdict is meaningful.
func TestSetupDryRunInvalidInputs(t *testing.T) {
	withUIDs(t, 0, 0)
	_, called := stubSetupSeams(t, &fakeCheckOps{})
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no name or fqdn", []string{"--dry-run", "-prefix", t.TempDir()}, "or an explicit --fqdn is required"},
		{"bad short name", []string{"--dry-run", "-prefix", t.TempDir(), "Bad_Name!"}, "not a valid short name"},
		{"dev with short name", []string{"--dry-run", "-dev", "-prefix", t.TempDir(), "auth-node"}, "-dev staging cannot derive"},
		{"bad stable id", []string{"--dry-run", "-prefix", t.TempDir(), "-fqdn", "a.ts.net", "-host-stable-id", "xyz"}, "64 hex"},
		{"relative prefix", []string{"--dry-run", "-prefix", "relative/dir", "-fqdn", "a.ts.net"}, "-prefix must be an absolute path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sb streamsBuf
			st := sb.streams()
			err := Setup(st, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
	if *called {
		t.Fatal("invalid inputs must be refused before any run")
	}
}

// TestCheckMirrorsMatchSetupRules pins the mirrored validation helpers
// against representative cases of internal/setup's rules (validShortName,
// shortNameOf, validStableID); the real run re-validates authoritatively.
func TestCheckMirrorsMatchSetupRules(t *testing.T) {
	for s, want := range map[string]bool{
		"auth-node":             true,
		"a":                     true,
		"a-b":                   true,
		"a1":                    true,
		"":                      false,
		"-a":                    false,
		"a-":                    false,
		"A":                     false,
		"a.b":                   false,
		"a_b":                   false,
		"a b":                   false,
		strings.Repeat("a", 63): true,
		strings.Repeat("a", 64): false,
	} {
		if got := checkShortName(s); got != want {
			t.Errorf("checkShortName(%q) = %v, want %v", s, got, want)
		}
	}
	for fqdn, want := range map[string]string{
		"approve.tail.ts.net":  "approve",
		"approve.ts.net":       "approve",
		"a.b.tail.ts.net":      "a",
		"approve.tail.ts.net.": "approve",
		"host":                 "host",
	} {
		if got := checkShortNameOf(fqdn); got != want {
			t.Errorf("checkShortNameOf(%q) = %q, want %q", fqdn, got, want)
		}
	}
	id := strings.Repeat("ab", 32) // 64 hex
	if !checkStableID(id) || !checkStableID(strings.ToUpper(id)) {
		t.Error("64 hex characters (either case) must be a valid stable ID")
	}
	for _, bad := range []string{"", "xyz", id + "a", id[:63], strings.ReplaceAll(id, "a", "g")} {
		if checkStableID(bad) {
			t.Errorf("checkStableID(%q) must be false", bad)
		}
	}
}
