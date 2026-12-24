package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"tsapprove/internal/privs"
)

func withUIDs(t *testing.T, ruid, euid int) {
	t.Helper()
	old := privs.CurrentUIDs
	privs.CurrentUIDs = func() (int, int) { return ruid, euid }
	t.Cleanup(func() { privs.CurrentUIDs = old })
}

// TestDaemonGates pins the single-binary privilege contract: root (both uids)
// required without -dev; a setuid half-elevation refused; -dev lets an
// unprivileged caller through the gate (then fails on the missing config, so
// the gate is the only thing under test); -service performs the launch check
// after the uid gate.
func TestDaemonGates(t *testing.T) {
	launchCalled := false
	oldLaunch := LaunchCheck
	LaunchCheck = func() error { launchCalled = true; return nil }
	t.Cleanup(func() { LaunchCheck = oldLaunch })

	cases := []struct {
		name    string
		ruid    int
		euid    int
		args    []string
		wantErr string // "" = expected success of the gate (fails later on config load)
	}{
		{"non-root refused", 501, 501, []string{"-config", "/nonexistent.toml"}, "requires root"},
		{"setuid half-elevation refused", 501, 0, []string{"-config", "/nonexistent.toml"}, "setuid-style launch refused"},
		{"full root passes the gate", 0, 0, []string{"-config", "/nonexistent.toml"}, ""},
		{"dev unprivileged passes the gate", 501, 501, []string{"-config", "/nonexistent.toml", "-dev"}, ""},
		{"service flag keeps the gate", 501, 501, []string{"-config", "/nonexistent.toml", "-service"}, "requires root"},
		{"missing config refused", 0, 0, []string{}, "-config is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withUIDs(t, tc.ruid, tc.euid)
			var errBuf bytes.Buffer
			st := Streams{Out: &bytes.Buffer{}, Err: &errBuf, Prog: "tsapprove"}
			err := Daemon(st, tc.args)
			if tc.wantErr == "" {
				// The gate must have passed; the run may still fail later
				// (e.g. missing config) but not with a gate error.
				if err != nil && (strings.Contains(err.Error(), "requires root") ||
					strings.Contains(err.Error(), "setuid-style launch refused")) {
					t.Fatalf("gate refused unexpectedly: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
	// -service with root and the launch check failing must refuse before
	// touching the config.
	withUIDs(t, 0, 0)
	LaunchCheck = func() error { return errors.New("not launched by launchd") }
	var errBuf bytes.Buffer
	st := Streams{Out: &bytes.Buffer{}, Err: &errBuf, Prog: "tsapprove"}
	err := Daemon(st, []string{"-config", "/nonexistent.toml", "-service"})
	if err == nil || !strings.Contains(err.Error(), "not launched by launchd") {
		t.Fatalf("-service must surface the launch check: %v", err)
	}
	_ = launchCalled
}

// TestSudoGates pins the non-root requirement on sudo.
func TestSubmitRequiresNonblankReasonBeforeDial(t *testing.T) {
	for _, reason := range []string{"", " ", "\t\n"} {
		var sb streamsBuf
		err := Submit(sb.streams(), []string{"-socket", "/no/such/socket", "-reason", reason, "--", "/bin/echo", "hello"})
		if err == nil || !strings.Contains(err.Error(), "reason is required") {
			t.Errorf("reason %q: got %v, want required-reason error before dialing", reason, err)
		}
	}
}

func TestSudoGates(t *testing.T) {
	cases := []struct {
		name        string
		ruid        int
		euid        int
		wantRefused bool
	}{
		{"plain user passes the gate", 501, 501, false},
		{"root refused", 0, 0, true},
		{"setuid half-elevation refused", 501, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withUIDs(t, tc.ruid, tc.euid)
			st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
			_, err := Sudo(st, []string{"-socket", t.TempDir() + "/missing.sock", "-reason", "testing", "--", "/bin/echo", "hi"})
			if tc.wantRefused && err == nil {
				t.Fatal("sudo must refuse root-ish launches")
			}
			if !tc.wantRefused && err != nil && strings.Contains(err.Error(), "must not run as root") {
				t.Fatalf("plain user refused at the gate: %v", err)
			}
		})
	}
}
