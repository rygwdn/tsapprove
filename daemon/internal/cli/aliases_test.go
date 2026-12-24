package cli

// Flag-spelling convention tests: the canonical long options are
// --kebab-case, common flags carry a single-dash one-letter short alias
// (-c config, -s socket, -r reason, -i id, -w wait, -d cwd), and every
// legacy single-dash long spelling (-config, -socket, …) keeps working.
// `--` still terminates flag parsing, so the command argv after it is
// passed through untouched.

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"tsapprove/internal/daemon"
)

// okResp is a daemon response that satisfies both a submit and a result
// call, so the fake socket answers the whole combined flow with one value.
func okResp() daemon.Response {
	code := 0
	return daemon.Response{
		OK:            true,
		ID:            "id1",
		ExpiresAt:     time.Now().Add(time.Minute).Unix(),
		Rendered:      "rendered statement",
		StatementHash: "abc123",
		Status:        "consumed",
		ExitCode:      &code,
	}
}

// TestSubmitShortAliasesAndArgSeparator: `submit -s <sock> -r <why> -- argv…`
// is accepted, the reason reaches the daemon, and the argv after `--` is
// passed through verbatim.
func TestSubmitShortAliasesAndArgSeparator(t *testing.T) {
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: okResp()}
	fd.serveT(t, socket)

	var sb streamsBuf
	if err := Submit(sb.streams(), []string{"-s", socket, "-r", "why", "--", "/bin/echo", "hi"}); err != nil {
		t.Fatalf("Submit with short aliases: %v", err)
	}
	if !strings.Contains(sb.out.String(), "id: id1") {
		t.Fatalf("submit must print the id:\n%s", sb.out.String())
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if len(fd.reqs) != 1 {
		t.Fatalf("daemon got %d requests, want 1", len(fd.reqs))
	}
	req := fd.reqs[0]
	if req.Reason != "why" {
		t.Errorf("Reason = %q, want %q", req.Reason, "why")
	}
	if len(req.Argv) != 2 || req.Argv[0] != "/bin/echo" || req.Argv[1] != "hi" {
		t.Errorf("Argv = %v, want [/bin/echo hi] (after --, verbatim)", req.Argv)
	}
	if req.Cwd == "" || !strings.HasPrefix(req.Cwd, "/") {
		t.Errorf("Cwd = %q, want an absolute default working directory", req.Cwd)
	}
}

// TestSubmitDoubleDashLongAndLegacySpellings: --kebab-case (canonical) and
// the legacy single-dash long spellings are all accepted and identical.
func TestSubmitDoubleDashLongAndLegacySpellings(t *testing.T) {
	for _, tc := range []struct {
		name string
		args func(string) []string
	}{
		{"legacy single-dash long", func(s string) []string {
			return []string{"-socket", s, "-reason", "why", "--", "/bin/echo", "hi"}
		}},
		{"canonical double-dash", func(s string) []string {
			return []string{"--socket", s, "--reason", "why", "--", "/bin/echo", "hi"}
		}},
		{"canonical with short cwd", func(s string) []string {
			dir := t.TempDir()
			return []string{"--socket", s, "--reason", "why", "-d", dir, "--", "/bin/echo", "hi"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := shortSocket(t)
			fd := &fakeBootstrapDaemon{resp: okResp()}
			fd.serveT(t, socket)

			var sb streamsBuf
			if err := Submit(sb.streams(), tc.args(socket)); err != nil {
				t.Fatalf("Submit: %v", err)
			}
			if !strings.Contains(sb.out.String(), "id: id1") {
				t.Fatalf("submit must succeed:\n%s", sb.out.String())
			}
		})
	}
}

// TestSubmitCanonicalErrorSpelling: usage errors name the flags in the
// canonical --kebab-case spelling.
func TestSubmitCanonicalErrorSpelling(t *testing.T) {
	var sb streamsBuf
	err := Submit(sb.streams(), []string{"-s", "/no/such/socket", "-r", " ", "--", "/bin/echo", "hi"})
	if err == nil || !strings.Contains(err.Error(), "--reason is required") {
		t.Fatalf("want the canonical --reason spelling in the error, got %v", err)
	}
	err = Submit(sb.streams(), []string{"--reason", "why", "--", "/bin/echo", "hi"})
	if err == nil || !strings.Contains(err.Error(), "--socket") {
		t.Fatalf("want the canonical --socket spelling in the error, got %v", err)
	}
}

// TestResultShortAliases: `result -s <sock> -i <id> -w <dur>` works.
func TestResultShortAliases(t *testing.T) {
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: okResp()}
	fd.serveT(t, socket)

	var sb streamsBuf
	if err := Result(sb.streams(), []string{"-s", socket, "-i", "id1", "-w", "1s"}); err != nil {
		t.Fatalf("Result with short aliases: %v", err)
	}
	if !strings.Contains(sb.out.String(), "status: consumed") {
		t.Fatalf("result must print the status:\n%s", sb.out.String())
	}
}

// TestPendingAndPingShortSocket: the read-only status verbs accept -s.
func TestPendingAndPingShortSocket(t *testing.T) {
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true}}
	fd.serveT(t, socket)

	var sb streamsBuf
	if err := Pending(sb.streams(), []string{"-s", socket}); err != nil {
		t.Fatalf("Pending with -s: %v", err)
	}
	if err := Ping(sb.streams(), []string{"-s", socket}); err != nil {
		t.Fatalf("Ping with -s: %v", err)
	}
	if !strings.Contains(sb.out.String(), "ok") {
		t.Fatalf("ping must print ok:\n%s", sb.out.String())
	}
}

// TestSudoShortAliases: `sudo -s <sock> -r <why> -- argv…` runs the
// combined submit+wait flow; the independent result command owns --wait.
func TestSudoShortAliases(t *testing.T) {
	withUIDs(t, 501, 501)
	socket := shortSocket(t)
	codeZero := 0
	fd := newFakeDaemon(t, okResp(), daemon.Response{OK: true, Status: "consumed", ExitCode: &codeZero})
	socket = fd.socket

	var sb streamsBuf
	code, err := Sudo(sb.streams(), []string{"-s", socket, "-r", "why", "--", "/bin/echo", "hi"})
	if err != nil {
		t.Fatalf("Sudo with short aliases: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (consumed, exit 0)", code)
	}
	if fd.subCount() != 1 {
		t.Fatalf("daemon got %d stream submissions, want 1", fd.subCount())
	}
	if fd.gotSub.Reason != "why" {
		t.Errorf("Reason = %q, want %q", fd.gotSub.Reason, "why")
	}
}

// TestDaemonConfigShortAlias: `daemon -c <file>` parses the config path (the
// error is the config load, never the missing-config usage error).
func TestDaemonConfigShortAlias(t *testing.T) {
	withUIDs(t, 0, 0)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Daemon(st, []string{"-c", "/nonexistent.toml"})
	// Root passes the gate; the daemon body then fails on the missing
	// config file. The --config-required usage error must be gone, proving
	// -c was parsed as the config path.
	if err == nil || !strings.Contains(err.Error(), "run exited with status 1") {
		t.Fatalf("-c must parse as --config (want the daemon run failure), got %v", err)
	}
}

// TestClientVerbsConfigShortAlias: config check, audit verify and bootstrap
// enroll accept -c for --config.
func TestClientVerbsConfigShortAlias(t *testing.T) {
	var sb streamsBuf
	if err := ConfigCheck(sb.streams(), []string{"check", "-c", "/nonexistent.toml"}); err == nil ||
		!strings.Contains(err.Error(), "/nonexistent.toml") {
		t.Fatalf("config check -c must parse as --config, got %v", err)
	}
	if err := Audit(sb.streams(), []string{"verify", "-c", "/nonexistent.toml"}); err == nil ||
		!strings.Contains(err.Error(), "/nonexistent.toml") {
		t.Fatalf("audit verify -c must parse as --config, got %v", err)
	}
	if err := BootstrapEnroll(sb.streams(), []string{"enroll", "-c", "/nonexistent.toml"}); err == nil ||
		!strings.Contains(err.Error(), "/nonexistent.toml") {
		t.Fatalf("bootstrap enroll -c must parse as --config, got %v", err)
	}
}

// TestLegacySpellingsStillWork: the preserved-compatible contract — every
// pre-existing single-dash long invocation keeps its exact behaviour. A
// missing flag value still fails the same way it always did.
func TestLegacySpellingsStillWork(t *testing.T) {
	var sb streamsBuf
	if err := ConfigCheck(sb.streams(), []string{"check", "-config", "/nonexistent.toml"}); err == nil ||
		!strings.Contains(err.Error(), "/nonexistent.toml") {
		t.Fatalf("legacy -config must keep working, got %v", err)
	}
	err := Pending(sb.streams(), []string{"--socket", "/no/such/thing.sock"})
	// --socket parses (canonical or legacy); the failure is the dial, not a
	// usage error.
	if err == nil || strings.Contains(err.Error(), "required") {
		t.Fatalf("--socket must parse and reach the dial, got %v", err)
	}
}
