package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tsapprove/internal/daemon"
	"tsapprove/internal/setup"
)

// fakeBootstrapDaemon answers one bootstrap_begin on a unix socket, the way the real
// daemon's socket loop does (one JSON request line, one JSON response line).
// A cred_list request is answered with an empty credential list — or, when
// credEnrollAfter is set, with one enrolled credential from that call onward,
// standing in for the daemon's registry filling at enrollment time.
type bootstrapTestTerminal struct{ io.Writer }

func (bootstrapTestTerminal) Close() error { return nil }

func withBootstrapTerminal(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := openBootstrapTerminal
	openBootstrapTerminal = func() (io.WriteCloser, error) { return bootstrapTestTerminal{&buf}, nil }
	t.Cleanup(func() { openBootstrapTerminal = old })
	return &buf
}

type fakeBootstrapDaemon struct {
	resp daemon.Response
	// delay, when > 0, delays the listener's accept — used to prove the
	// bounded retry actually waits for a socket that appears late.
	delay time.Duration
	mu    sync.Mutex
	reqs  []daemon.Request
	// credEnrollAfter: cred_list calls before this index answer empty; from
	// this call on, one credential is reported (0 = always empty).
	credEnrollAfter int
	credCalls       int
}

// serve starts answering bootstrap_begin on socket. It returns an error
// instead of calling t.Fatal so it can be started from a goroutine (the
// late-socket test).
func (f *fakeBootstrapDaemon) serve(socket string) (stop func(), err error) {
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if f.delay > 0 {
				time.Sleep(f.delay)
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req daemon.Request
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				f.mu.Lock()
				f.reqs = append(f.reqs, req)
				resp := f.resp
				if req.Method == daemon.MethodCredList {
					f.credCalls++
					if f.credEnrollAfter > 0 && f.credCalls >= f.credEnrollAfter {
						resp = daemon.Response{OK: true, Credentials: []daemon.CredentialInfo{{
							ID: "cred1", Label: "phone",
							BoundIdentity: "approver@example.org", BoundDevice: "nodeABC",
						}}}
					} else {
						resp = daemon.Response{OK: true}
					}
				}
				f.mu.Unlock()
				b, _ := json.Marshal(resp)
				c.Write(append(b, '\n'))
			}(c)
		}
	}()
	return func() { close(done); ln.Close() }, nil
}

// serveT is the test-goroutine variant.
func (f *fakeBootstrapDaemon) serveT(t *testing.T, socket string) {
	t.Helper()
	stop, err := f.serve(socket)
	if err != nil {
		t.Fatalf("fake daemon listen: %v", err)
	}
	t.Cleanup(stop)
}

// shortSocket gives bootstrapWindow a short absolute socket path (macOS
// caps unix socket paths at ~104 characters, which t.TempDir() busts).
func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tsa-sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "d.sock")
}

// TestBootstrapWindowOpensAndPrintsURL: the shared bootstrap_begin client
// path opens the window and prints the URL exactly once.
func TestBootstrapWindowOpensAndPrintsURL(t *testing.T) {
	terminal := withBootstrapTerminal(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true, URL: "https://login.tailscale.com/a/abc#key=SECRET", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}}
	fd.serveT(t, socket)

	var out bytes.Buffer
	outcome, err := bootstrapWindow(&daemon.Config{SocketPath: socket}, &out)
	if err != nil {
		t.Fatalf("bootstrapWindow: %v", err)
	}
	if outcome != setup.BootstrapOpened {
		t.Fatalf("outcome = %q, want BootstrapOpened", outcome)
	}
	if got := strings.Count(terminal.String(), "https://login.tailscale.com/a/abc"); got != 1 {
		t.Fatalf("URL must be printed exactly once to terminal, got %d:\n%s", got, terminal.String())
	}
	if strings.Contains(out.String(), "https://login.tailscale.com") {
		t.Fatalf("URL leaked to normal output:\n%s", out.String())
	}
	if !strings.Contains(terminal.String(), "First-approver bootstrap window opened") {
		t.Fatalf("missing the opening message:\n%s", out.String())
	}
	if len(fd.reqs) != 1 || fd.reqs[0].Method != daemon.MethodBootstrapBegin {
		t.Fatalf("daemon got %d requests, want one %s", len(fd.reqs), daemon.MethodBootstrapBegin)
	}
}

// TestBootstrapWindowSealedIsIdempotent: an already-sealed bootstrap (the
// first approver enrolled) is BootstrapSealed with no error and no URL —
// the message is the caller's to print.
func TestBootstrapWindowSealedIsIdempotent(t *testing.T) {
	withBootstrapTerminal(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: false, Error: "bootstrap is sealed (first approver already enrolled)"}}
	fd.serveT(t, socket)

	var out bytes.Buffer
	outcome, err := bootstrapWindow(&daemon.Config{SocketPath: socket}, &out)
	if err != nil {
		t.Fatalf("a sealed window must not error, got %v", err)
	}
	if outcome != setup.BootstrapSealed {
		t.Fatalf("outcome = %q, want BootstrapSealed", outcome)
	}
	if out.Len() != 0 {
		t.Fatalf("no URL may be printed for a sealed window:\n%s", out.String())
	}
}

// TestBootstrapWindowAlreadyRegisteredSealed: the daemon's other sealed
// message ("a credential is already registered") is treated the same way.
func TestBootstrapWindowAlreadyRegisteredSealed(t *testing.T) {
	withBootstrapTerminal(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: false, Error: "bootstrap: a credential is already registered"}}
	fd.serveT(t, socket)

	outcome, err := bootstrapWindow(&daemon.Config{SocketPath: socket}, &bytes.Buffer{})
	if err != nil || outcome != setup.BootstrapSealed {
		t.Fatalf("outcome=%q err=%v, want BootstrapSealed with no error", outcome, err)
	}
}

// TestBootstrapWindowDaemonErrorSurfaces: a non-sealed daemon error fails
// the run (never silently swallowed).
func TestBootstrapWindowDaemonErrorSurfaces(t *testing.T) {
	withBootstrapTerminal(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: false, Error: "something is broken"}}
	fd.serveT(t, socket)

	if _, err := bootstrapWindow(&daemon.Config{SocketPath: socket}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "something is broken") {
		t.Fatalf("daemon error must surface, got %v", err)
	}
}

// TestBootstrapWindowWaitsForLateSocket: the socket does not exist yet
// (launchd is still starting the daemon); the bounded retry waits for it
// and then opens the window instead of failing the whole setup run.
func TestBootstrapWindowWaitsForLateSocket(t *testing.T) {
	terminal := withBootstrapTerminal(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true, URL: "https://login.tailscale.com/a/late#key=K", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}}
	// start the listener slightly late
	go func() {
		time.Sleep(300 * time.Millisecond)
		stop, err := fd.serve(socket)
		if err == nil {
			t.Cleanup(stop)
		}
	}()

	var out bytes.Buffer
	outcome, err := bootstrapWindow(&daemon.Config{SocketPath: socket}, &out)
	if err != nil {
		t.Fatalf("a late socket must be waited for, got %v", err)
	}
	if outcome != setup.BootstrapOpened || !strings.Contains(terminal.String(), "https://login.tailscale.com/a/late") {
		t.Fatalf("outcome=%q out=%s", outcome, out.String())
	}
}

// TestBootstrapWindowBoundedWait: a socket that never appears fails within
// the bounded window with a clear, actionable message (no infinite hang).
func TestBootstrapWindowBoundedWait(t *testing.T) {
	withBootstrapTerminal(t)
	oldWait := bootstrapSocketWait
	bootstrapSocketWait = 300 * time.Millisecond
	t.Cleanup(func() { bootstrapSocketWait = oldWait })

	socket := shortSocket(t)
	start := time.Now()
	_, err := bootstrapWindow(&daemon.Config{SocketPath: socket}, &bytes.Buffer{})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "not reachable yet") {
		t.Fatalf("want a bounded-wait error, got %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("bounded wait took %v, must fail fast", elapsed)
	}
}

// TestSetupPositionalNameAccepted pins the root-install shape:
// `tsapprove setup auth-node` passes the short name through to the plan
// (the gate fails first for a non-root caller, so the gate error is the
// success signal that parsing reached it).
func TestSetupPositionalNameAccepted(t *testing.T) {
	withUIDs(t, 501, 501)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Setup(st, []string{"-dev", "-prefix", t.TempDir(), "auth-node"})
	// unprivileged + -dev is allowed past the gate; it then fails on the
	// short-name/-dev conflict (derive mode needs a live login) — never on
	// parsing the name.
	if err != nil {
		if strings.Contains(err.Error(), "positional NAME") || strings.Contains(err.Error(), "-name") {
			t.Fatalf("positional NAME must parse: %v", err)
		}
		if !strings.Contains(err.Error(), "-dev staging cannot derive") {
			t.Fatalf("unexpected error (name parsed but flow wrong): %v", err)
		}
	}
}

// TestSetupNameFlagAndPositionalDisagree: both given and different is a
// usage error, not a silent preference.
func TestSetupNameFlagAndPositionalDisagree(t *testing.T) {
	withUIDs(t, 501, 501)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Setup(st, []string{"-name", "a", "-dev", "-prefix", t.TempDir(), "b"})
	if err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("want a disagreement error, got %v", err)
	}
}

// TestSetupFullNameRejected: a dotted positional name is a full FQDN —
// direct it to -fqdn instead of silently deriving a wrong name.
func TestSetupFullNameRejected(t *testing.T) {
	withUIDs(t, 501, 501)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Setup(st, []string{"-dev", "-prefix", t.TempDir(), "auth-node.tail.ts.net"})
	if err == nil || !strings.Contains(err.Error(), "looks like a full name") {
		t.Fatalf("want a full-name error, got %v", err)
	}
}

// TestSetupTwoPositionalsRejected: two positional names are a usage error.
func TestSetupTwoPositionalsRejected(t *testing.T) {
	withUIDs(t, 501, 501)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Setup(st, []string{"-dev", "-prefix", t.TempDir(), "a", "b"})
	if err == nil || !strings.Contains(err.Error(), "at most one positional NAME") {
		t.Fatalf("want an arity error, got %v", err)
	}
}

// TestSetupRequiresNameOrFQDN: with neither a short name nor -fqdn, setup
// refuses before doing anything (the 013ae3e contract, restated for the
// derive mode).
func TestSetupRequiresNameOrFQDN(t *testing.T) {
	withUIDs(t, 501, 501)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Setup(st, []string{"-dev", "-prefix", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "or an explicit --fqdn is required") {
		t.Fatalf("want the name-or-fqdn requirement, got %v", err)
	}
}

// TestPlausibleIdentity pins the identity filter: human tailnet logins
// pass, tagged/device identities do not (they are not approvers).
func TestPlausibleIdentity(t *testing.T) {
	cases := map[string]bool{
		"approver@example.org":   true,
		"a@b.co":                 true,
		"":                       false,
		"tagged-devices":         false,
		"tagged-devices@x":       false,
		"tag:tsapprove-web":      false,
		"no-at-sign":             false,
		"@example.com":           false,
		"name@":                  false,
		"  approver@example.org": true,
	}
	for in, want := range cases {
		if got := plausibleIdentity(in); got != want {
			t.Errorf("plausibleIdentity(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestSetupFlagsAfterPositional: `setup auth-node --apply` (flags after
// the NAME) must parse the same as flags-first; an operator types it that way.
func TestSetupFlagsAfterPositional(t *testing.T) {
	withUIDs(t, 501, 501)
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err := Setup(st, []string{"-dev", "-prefix", t.TempDir(), "auth-node", "--apply"})
	if err == nil || !strings.Contains(err.Error(), "refuses --apply") {
		t.Fatalf("want the -dev --apply refusal (proves --apply parsed after NAME), got %v", err)
	}
	st2 := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	err = Setup(st2, []string{"-dev", "-prefix", t.TempDir(), "auth-node", "--apply"})
	if err == nil || strings.Contains(err.Error(), "positional NAME") {
		t.Fatalf("NAME with trailing flag must parse: %v", err)
	}
}

func TestHostStableIDIsSHA256OfNodeID(t *testing.T) {
	got := hostStableID("nEWB6iTQK611CNTRL")
	if len(got) != 64 || strings.Trim(got, "0123456789abcdef") != "" {
		t.Fatalf("hostStableID = %q, want 64 hex chars", got)
	}
	if got != hostStableID("nEWB6iTQK611CNTRL") {
		t.Fatal("hostStableID must be deterministic")
	}
	if got == hostStableID("nDIFFERENTNODEID1") {
		t.Fatal("different node IDs must map to different host IDs")
	}
}

// ----------------------------------------------------- waiting for enrollment

// writeTestConfig produces the minimal config a bootstrapImpl test needs
// (the daemon's own strict parser loads it; every other value is defaulted).
func writeTestConfig(t *testing.T, socket string) string {
	t.Helper()
	// The test process acts as the UI account, exactly like a -dev staged
	// config: the current kernel uid is the named authority.
	uiUID := uint32(os.Getuid())
	if uiUID == 0 {
		uiUID = 1
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	text := `[daemon]
socket = "` + socket + `"
state_dir = "` + t.TempDir() + `"
host_stable_id = "` + strings.Repeat("1", 64) + `"
ui_uid = ` + strconv.FormatUint(uint64(uiUID), 10) + `

[webauthn]
rp_id = "approve.example.ts.net"
origin = "https://approve.example.ts.net"

[policy]
required_role = "approver"
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// shrinkWaitKnobs shrinks the enrollment-wait knobs so the wait tests stay
// fast without changing what they prove.
func shrinkWaitKnobs(t *testing.T) {
	t.Helper()
	oldPoll, oldGrace := enrollPollInterval, enrollWaitGrace
	enrollPollInterval, enrollWaitGrace = 5*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { enrollPollInterval, enrollWaitGrace = oldPoll, oldGrace })
}

// TestBootstrapImplWaitsForEnrollment: the setup bootstrap seam — unlike the
// `bootstrap enroll` verb — stays in the terminal and polls the daemon's
// root-only cred_list until the first credential appears, then reports it.
func TestBootstrapImplWaitsForEnrollment(t *testing.T) {
	terminal := withBootstrapTerminal(t)
	shrinkWaitKnobs(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{
		resp:            daemon.Response{OK: true, URL: "https://login.tailscale.com/a/abc#key=SECRET", ExpiresAt: time.Now().Add(time.Minute).Unix()},
		credEnrollAfter: 2,
	}
	fd.serveT(t, socket)
	cfgPath := writeTestConfig(t, socket)

	var out bytes.Buffer
	outcome, err := bootstrapImpl(cfgPath, &out)
	if err != nil {
		t.Fatalf("bootstrapImpl: %v", err)
	}
	if outcome != setup.BootstrapOpened {
		t.Fatalf("outcome = %q, want BootstrapOpened", outcome)
	}
	s := out.String()
	if strings.Count(terminal.String(), "https://login.tailscale.com/a/abc") != 1 {
		t.Fatalf("URL must be printed exactly once:\n%s", terminal.String())
	}
	if strings.Contains(s, "https://login.tailscale.com") {
		t.Fatalf("URL leaked to setup output:\n%s", s)
	}
	if !strings.Contains(s, "first approver enrolled") || !strings.Contains(s, "approver@example.org") {
		t.Fatalf("the enrollment must be reported in the same terminal:\n%s", s)
	}
	fd.mu.Lock()
	n := fd.credCalls
	fd.mu.Unlock()
	if n < 2 {
		t.Fatalf("cred_list must be polled until the credential appears, saw %d calls", n)
	}
}

// TestBootstrapImplWaitExpiresQuietly: a window that expires without an
// enrollment does not fail the (already successful) provisioning run — it is
// reported with the exact reopen command, and bounded.
func TestBootstrapImplWaitExpiresQuietly(t *testing.T) {
	withBootstrapTerminal(t)
	shrinkWaitKnobs(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true, URL: "https://login.tailscale.com/a/exp#key=K", ExpiresAt: time.Now().Add(25 * time.Millisecond).Unix()}}
	fd.serveT(t, socket)
	cfgPath := writeTestConfig(t, socket)

	var out bytes.Buffer
	start := time.Now()
	outcome, err := bootstrapImpl(cfgPath, &out)
	if err != nil {
		t.Fatalf("an expired window without enrollment must not fail the run: %v", err)
	}
	if outcome != setup.BootstrapOpened {
		t.Fatalf("outcome = %q, want BootstrapOpened", outcome)
	}
	s := out.String()
	if !strings.Contains(s, "expired without an enrollment") || !strings.Contains(s, "bootstrap enroll --config") {
		t.Fatalf("expiry must be reported with the reopen hint:\n%s", s)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the wait must be bounded, took %v", elapsed)
	}
}

// TestWaitForEnrollmentInterruptStopsQuietly: setup wires SIGINT/SIGTERM into
// the wait's context — a canceled context stops the wait promptly with the
// stopped message (the window itself stays open on the daemon).
func TestWaitForEnrollmentInterruptStopsQuietly(t *testing.T) {
	shrinkWaitKnobs(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() {
		waitForEnrollment(ctx, &daemon.Config{SocketPath: "/nonexistent.sock"},
			time.Now().Add(time.Minute).Unix(), "/tmp/config.toml", &out)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a canceled context must stop the wait promptly")
	}
	if !strings.Contains(out.String(), "stopped waiting") {
		t.Fatalf("the interrupt must be reported:\n%s", out.String())
	}
}

// TestBootstrapEnrollWithoutControllingTerminalDoesNotExposeURL checks the
// verb refuses before opening a bootstrap window when no controlling tty exists.
func TestBootstrapEnrollWithoutControllingTerminalDoesNotExposeURL(t *testing.T) {
	old := openBootstrapTerminal
	openBootstrapTerminal = func() (io.WriteCloser, error) {
		return nil, errors.New("bootstrap: a controlling terminal is required")
	}
	t.Cleanup(func() { openBootstrapTerminal = old })
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true, URL: "https://login.tailscale.com/a/secret#key=DO_NOT_PRINT", ExpiresAt: time.Now().Add(time.Minute).Unix()}}
	fd.serveT(t, socket)
	cfgPath := writeTestConfig(t, socket)

	var out, errOut bytes.Buffer
	err := BootstrapEnroll(Streams{Out: &out, Err: &errOut, Prog: "tsapprove"}, []string{"enroll", "-config", cfgPath})
	if err == nil || !strings.Contains(err.Error(), "controlling terminal") {
		t.Fatalf("want a clear controlling-terminal error, got %v", err)
	}
	for name, text := range map[string]string{"stdout": out.String(), "stderr": errOut.String(), "error": err.Error()} {
		if strings.Contains(text, "DO_NOT_PRINT") || strings.Contains(text, "/a/secret") {
			t.Fatalf("bootstrap URL leaked to %s: %q", name, text)
		}
	}
	if len(fd.reqs) != 0 {
		t.Fatalf("bootstrap window must not open without a controlling terminal; got %d daemon requests", len(fd.reqs))
	}
}

func TestSetupBootstrapWithoutControllingTerminalDoesNotExposeURL(t *testing.T) {
	withUIDs(t, 501, 501)
	oldTerminal := openBootstrapTerminal
	openBootstrapTerminal = func() (io.WriteCloser, error) {
		return nil, errors.New("bootstrap: a controlling terminal is required")
	}
	t.Cleanup(func() { openBootstrapTerminal = oldTerminal })

	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true, URL: "https://login.tailscale.com/a/setup#key=DO_NOT_PRINT", ExpiresAt: time.Now().Add(time.Minute).Unix()}}
	fd.serveT(t, socket)
	cfgPath := writeTestConfig(t, socket)
	oldRunSetup := runSetup
	runSetup = func(_ setup.Plan, _ setup.Ops, _ setup.LoginFunc, boot setup.BootstrapFunc, out io.Writer) (*setup.Result, error) {
		_, err := boot(cfgPath, out)
		return nil, err
	}
	t.Cleanup(func() { runSetup = oldRunSetup })

	var out, errOut bytes.Buffer
	err := Setup(Streams{Out: &out, Err: &errOut, Prog: "tsapprove"}, []string{"-dev", "-prefix", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "controlling terminal") {
		t.Fatalf("want a clear controlling-terminal error, got %v", err)
	}
	for name, text := range map[string]string{"stdout": out.String(), "stderr": errOut.String(), "error": err.Error()} {
		if strings.Contains(text, "DO_NOT_PRINT") || strings.Contains(text, "/a/setup") {
			t.Fatalf("bootstrap URL leaked to %s: %q", name, text)
		}
	}
	if len(fd.reqs) != 0 {
		t.Fatalf("bootstrap window must not open without a controlling terminal; got %d daemon requests", len(fd.reqs))
	}
}

// TestBootstrapEnrollVerbDoesNotWait: only setup waits; the verb emits the URL
// to the controlling terminal once and returns.
func TestBootstrapEnrollVerbDoesNotWait(t *testing.T) {
	terminal := withBootstrapTerminal(t)
	shrinkWaitKnobs(t)
	socket := shortSocket(t)
	fd := &fakeBootstrapDaemon{resp: daemon.Response{OK: true, URL: "https://login.tailscale.com/a/verb#key=K", ExpiresAt: time.Now().Add(time.Minute).Unix()}}
	fd.serveT(t, socket)
	cfgPath := writeTestConfig(t, socket)

	var out bytes.Buffer
	st := Streams{Out: &out, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	start := time.Now()
	if err := BootstrapEnroll(st, []string{"enroll", "-config", cfgPath}); err != nil {
		t.Fatalf("BootstrapEnroll: %v", err)
	}
	if strings.Contains(out.String(), "waiting for the first enrollment") {
		t.Fatalf("the verb prints the URL and exits; only the setup flow waits:\n%s", out.String())
	}
	if !strings.Contains(terminal.String(), "https://login.tailscale.com/a/verb") || strings.Contains(out.String(), "https://login.tailscale.com") {
		t.Fatalf("the URL must still be printed:\n%s", out.String())
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the verb must not wait, took %v", elapsed)
	}
}
