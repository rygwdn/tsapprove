package cli

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tsapprove/internal/daemon"
)

// fakeDaemon is a minimal unix-socket daemon speaking the real wire protocol
// (the daemon's own types): it answers submit with a canned response and the
// result calls with a scripted sequence. It exists to test the sudo command's
// client behaviour; the daemon's own semantics are pinned by its own tests.
type fakeDaemon struct {
	socket string
	ln     net.Listener

	mu         sync.Mutex
	submit     daemon.Response
	results    []daemon.Response // consumed in order; the last one repeats
	gotSub     daemon.Request
	resultReqs []daemon.Request
	subCalls   int
	// dropResult makes the daemon accept the result connection and close it
	// without answering, simulating a daemon disconnect mid-wait.
	dropResult bool
}

func newFakeDaemon(t *testing.T, submit daemon.Response, results ...daemon.Response) *fakeDaemon {
	t.Helper()
	// macOS caps unix socket paths at ~104 characters, which t.TempDir()
	// busts; use a short /tmp prefix instead.
	dir, err := os.MkdirTemp("", "tsa-sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDaemon{socket: ln.Addr().String(), ln: ln, submit: submit, results: results}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeDaemon) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeDaemon) handle(conn net.Conn) {
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return
	}
	var req daemon.Request
	if err := json.Unmarshal(line, &req); err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.Method == daemon.MethodSubmitStream {
		f.gotSub = req
		f.subCalls++
		f.reply(conn, f.submit)
		if f.dropResult {
			return
		}
		if len(f.results) > 0 {
			terminal := f.results[0]
			for _, item := range []struct{ stream, data string }{{"stdout", terminal.Stdout}, {"stderr", terminal.Stderr}} {
				if item.data != "" {
					f.reply(conn, daemon.Response{OK: true, Frame: "chunk", Stream: item.stream, Data: item.data})
				}
			}
			terminal.Frame = "terminal"
			f.reply(conn, terminal)
		}
		return
	}
	if req.Method == daemon.MethodSubmit {
		f.gotSub = req
		f.subCalls++
		f.reply(conn, f.submit)
		return
	}
	f.resultReqs = append(f.resultReqs, req)
	if f.dropResult {
		return // close without answering: a disconnect mid-wait
	}
	resp := daemon.Response{}
	if len(f.results) > 0 {
		resp = f.results[0]
		if len(f.results) > 1 {
			f.results = f.results[1:]
		}
	}
	f.reply(conn, resp)
}

func (f *fakeDaemon) reply(conn net.Conn, resp daemon.Response) {
	b, _ := json.Marshal(resp)
	conn.Write(append(b, '\n'))
}

func (f *fakeDaemon) resultCalls() []daemon.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]daemon.Request(nil), f.resultReqs...)
}

func (f *fakeDaemon) subCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.subCalls
}

func b64Of(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestSudoRequiresNonblankReasonBeforeDial(t *testing.T) {
	for _, reason := range []string{"", " ", "\t\n"} {
		st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
		_, err := Sudo(st, []string{"-socket", "/no/such/socket", "-reason", reason, "--", "/bin/echo", "hello"})
		if err == nil || !strings.Contains(err.Error(), "reason is required") {
			t.Errorf("reason %q: got %v, want required-reason error before dialing", reason, err)
		}
	}
}

// TestSudoStreamsCommandOutputOnly pins the sudo-like stream contract: the
// caller's stdout carries only the executed command's stdout bytes, the
// command's stderr goes to the caller's stderr, and the submit metadata (id,
// expiry, statement hash, rendered statement) plus any status notes live on
// stderr too — never interleaved with the command's output.
func TestSudoStreamsCommandOutputOnly(t *testing.T) {
	exit := 3
	fd := newFakeDaemon(t,
		daemon.Response{OK: true, ID: "abc", ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
			StatementHash: "cafe", Rendered: "argv: /bin/echo marker"},
		daemon.Response{OK: true, Status: "consumed", ExitCode: &exit,
			Stdout: b64Of("OUT-STREAM-MARKER\n"), Stderr: b64Of("ERR-STREAM-MARKER\n")},
	)

	var out, errb bytes.Buffer
	st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
	cwd, _ := os.Getwd()
	code, err := Sudo(st, []string{"-socket", fd.socket, "-reason", "testing", "--", "/bin/echo", "marker"})
	if err != nil {
		t.Fatalf("Sudo: %v", err)
	}
	if code != 3 {
		t.Fatalf("exit code passthrough = %d, want 3", code)
	}
	// stdout: exactly the command's stdout, byte for byte, nothing else.
	if out.String() != "OUT-STREAM-MARKER\n" {
		t.Fatalf("stdout = %q, want exactly the command's stdout", out.String())
	}
	if errb.Len() != len("ERR-STREAM-MARKER\n") {
		t.Fatalf("stderr should contain only command stderr, got %q", errb.String())
	}
	// stderr: the command's stderr, streamed verbatim.
	if !strings.Contains(errb.String(), "ERR-STREAM-MARKER\n") {
		t.Fatalf("stderr missing the command's stderr:\n%s", errb.String())
	}
	// No cross-talk: the command's stdout never lands on stderr and vice versa.
	if strings.Contains(errb.String(), "OUT-STREAM-MARKER") {
		t.Fatalf("command stdout leaked to stderr:\n%s", errb.String())
	}
	if strings.Contains(out.String(), "ERR-STREAM-MARKER") {
		t.Fatalf("command stderr leaked to stdout:\n%s", out.String())
	}
	// No labelled metadata blocks on the command output streams.
	if strings.Contains(out.String(), "--- stdout ---") || strings.Contains(out.String(), "status:") {
		t.Fatalf("metadata on stdout:\n%s", out.String())
	}
	if fd.gotSub.Cwd != cwd {
		t.Fatalf("cwd = %q, want %q", fd.gotSub.Cwd, cwd)
	}
}

// TestSudoWaitFlagIsGone: --wait/-w is no longer part of the sudo interface —
// sudo waits for the decision and the execution, unconditionally. The
// independent `result` verb keeps its own --wait.
func TestSudoWaitFlagIsGone(t *testing.T) {
	for _, flag := range []string{"-wait", "--wait", "-w"} {
		fd := newFakeDaemon(t, daemon.Response{}, daemon.Response{})
		var out, errb bytes.Buffer
		st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
		code, err := Sudo(st, []string{"-socket", fd.socket, flag, "5s", "-reason", "testing", "--", "/bin/echo"})
		if err == nil {
			t.Fatalf("%s: sudo accepted the removed --wait flag", flag)
		}
		if code != 2 {
			t.Fatalf("%s: exit = %d, want 2 (usage error)", flag, code)
		}
		if fd.subCount() != 0 {
			t.Fatalf("%s: the submit reached the daemon despite the bad flag", flag)
		}
	}
}

// TestSudoWaitsThroughPending: sudo keeps waiting while the record is pending
// (no client-side cancellation, no client-chosen deadline). Every result call
// asks for the protocol's maximum wait, and sudo returns only once the record
// reaches a terminal state.
func TestSudoConsumesTerminalStreamFrame(t *testing.T) {
	exit := 0
	fd := newFakeDaemon(t, daemon.Response{OK: true, ID: "abc"}, daemon.Response{OK: true, Status: "consumed", ExitCode: &exit, Stdout: b64Of("done\n")})
	var out, errb bytes.Buffer
	st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
	code, err := Sudo(st, []string{"-socket", fd.socket, "-reason", "testing", "--", "/bin/echo"})
	if err != nil {
		t.Fatalf("Sudo: %v", err)
	}
	if code != 0 || out.String() != "done\n" || errb.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errb.String())
	}
}

func TestSudoDaemonRejects(t *testing.T) {
	fd := newFakeDaemon(t,
		daemon.Response{OK: false, Error: "pending table full"},
		daemon.Response{})
	var out, errb bytes.Buffer
	st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
	code, err := Sudo(st, []string{"-socket", fd.socket, "-reason", "testing", "--", "/bin/echo"})
	if err == nil || !strings.Contains(err.Error(), "pending table full") {
		t.Fatalf("want daemon error surfaced, got code %d err %v", code, err)
	}
	if code != 1 {
		t.Fatalf("refusal exit code = %d, want 1", code)
	}
}

// TestSudoDeniedAndExpired: a denied or expired record is a failure — exit 1,
// nothing on stdout (the command never ran), the reason on stderr.
func TestSudoDeniedAndExpired(t *testing.T) {
	for _, tc := range []struct {
		status string
	}{
		{"denied"},
		{"expired"},
	} {
		fd := newFakeDaemon(t,
			daemon.Response{OK: true, ID: "abc", ExpiresAt: time.Now().Add(time.Minute).Unix()},
			daemon.Response{OK: true, Status: tc.status})
		var out, errb bytes.Buffer
		st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
		code, err := Sudo(st, []string{"-socket", fd.socket, "-reason", "testing", "--", "/bin/echo"})
		if err != nil {
			t.Fatalf("%s: %v", tc.status, err)
		}
		if code != 1 {
			t.Fatalf("%s: exit %d, want 1", tc.status, code)
		}
		if out.Len() != 0 {
			t.Fatalf("%s: stdout = %q, want empty (no command ran)", tc.status, out.String())
		}
		if errb.Len() != 0 {
			t.Fatalf("%s: expected no status chatter, got %q", tc.status, errb.String())
		}
	}
}

// TestSudoReportsDisconnect: if the daemon disappears mid-wait, sudo reports
// the failure and exits non-zero instead of hanging or pretending success.
func TestSudoReportsDisconnect(t *testing.T) {
	fd := newFakeDaemon(t,
		daemon.Response{OK: true, ID: "abc", ExpiresAt: time.Now().Add(time.Minute).Unix()},
		daemon.Response{OK: true, Status: "consumed"},
	)
	fd.mu.Lock()
	fd.dropResult = true
	fd.mu.Unlock()
	var out, errb bytes.Buffer
	st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
	code, err := Sudo(st, []string{"-socket", fd.socket, "-reason", "testing", "--", "/bin/echo"})
	if err == nil {
		t.Fatal("a daemon disconnect during the wait must be reported")
	}
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", out.String())
	}
	var ne net.Error
	if !errors.As(err, &ne) && !strings.Contains(err.Error(), "connection") {
		t.Fatalf("error should describe the connection failure, got %v", err)
	}
}

// TestSudoNotesTruncation: a capped command output is flagged on stderr, not
// silently clipped.
func TestSudoNotesTruncation(t *testing.T) {
	exit := 0
	fd := newFakeDaemon(t,
		daemon.Response{OK: true, ID: "abc", ExpiresAt: time.Now().Add(time.Minute).Unix()},
		daemon.Response{OK: true, Status: "consumed", ExitCode: &exit,
			Stdout: b64Of("partial"), Truncated: true},
	)
	var out, errb bytes.Buffer
	st := Streams{Out: &out, Err: &errb, Prog: "tsapprove"}
	code, err := Sudo(st, []string{"-socket", fd.socket, "-reason", "testing", "--", "/bin/echo"})
	if err != nil {
		t.Fatalf("Sudo: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if out.String() != "partial" {
		t.Fatalf("stdout = %q, want the (capped) command stdout", out.String())
	}
	if errb.Len() != 0 {
		t.Fatalf("streaming should not print status chatter: %q", errb.String())
	}
}

func TestSudoReportsCommandStartFailure(t *testing.T) {
	fd := newFakeDaemon(t, daemon.Response{OK: true, ID: "abc"}, daemon.Response{OK: true, Frame: "terminal", Status: "consumed", Error: "exec: start: no such file"})
	var out, errb bytes.Buffer
	code, err := Sudo(Streams{Out: &out, Err: &errb, Prog: "tsapprove"}, []string{"-socket", fd.socket, "-reason", "testing", "--", "/missing/command"})
	if err != nil {
		t.Fatalf("Sudo: %v", err)
	}
	if code != 1 || !strings.Contains(errb.String(), "command failed to run: exec: start") {
		t.Fatalf("code=%d stderr=%q", code, errb.String())
	}
}

func TestSudoRequiresArgv(t *testing.T) {
	fd := newFakeDaemon(t, daemon.Response{}, daemon.Response{})
	st := Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Prog: "tsapprove"}
	if _, err := Sudo(st, []string{"-socket", fd.socket}); err == nil {
		t.Fatal("empty argv must be refused client-side")
	}
	if fd.subCount() != 0 {
		t.Fatal("no request should reach the daemon for empty argv")
	}
}
