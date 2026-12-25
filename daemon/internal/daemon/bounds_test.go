package daemon

// Focused TSA-06 bounds tests: admission (global / per-UID / reserved
// capacity), concurrency caps, socket deadlines, retention and history
// bounds, and audit quota / rotation / rollback. Small deterministic limits
// only — no load generation. All tests run under -race via run.sh.

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- helpers

func dialEnv(t *testing.T, e *testEnv) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", e.cfg.SocketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return c
}

func waitConns(t *testing.T, e *testEnv, want int, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(e.srv.conns) == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s: served conns = %d, want %d", what, len(e.srv.conns), want)
}

func waitCond(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// ping writes one ping request and asserts an ok response arrives.
func ping(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(`{"method":"ping"}` + "\n")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read ping response: %v", err)
	}
	if !strings.Contains(line, `"ok":true`) {
		t.Fatalf("ping response = %s, want ok", line)
	}
}

// submitFrom submits through the handler with an arbitrary kernel uid
// (submissions are open to every peer on the socket; only the UI methods are
// uid-gated).
func submitFrom(e *testEnv, uid uint32) Response {
	return e.srv.handle(PeerCred{UID: uid, GID: 9, Groups: []uint32{9}},
		Request{Method: MethodSubmit, Argv: []string{"/bin/echo", "x"}, Cwd: e.cfg.StateDir, Reason: "bounds test"})
}

func denyRecord(t *testing.T, e *testEnv, id string) Response {
	t.Helper()
	return e.srv.handle(userPeer(), Request{Method: MethodDeny, ID: id, Identity: "alice", Device: e.device})
}

func recordBytes(t *testing.T, id string) []byte {
	t.Helper()
	b, err := hex.DecodeString(id)
	if err != nil {
		t.Fatalf("decode id: %v", err)
	}
	return b
}

// ------------------------------------------------------------- admission

// A flooding uid is capped by its own slice, the last slots are reserved for
// requesters that hold nothing, and rejections never touch the audit log.
func TestAdmissionPerUIDAndReservedCapacity(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.MaxPending = 4
		c.MaxPendingPerUID = 2
		c.PendingReserve = 1
		c.MaxRecords = 32
	})
	stBefore, err := os.Stat(e.cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	sizeBefore := stBefore.Size()
	// auditSize snapshots the log; rejections must never grow it (a flooder
	// cannot use rejections to fill the quota). Successful submits do audit.
	auditSize := func() int64 {
		t.Helper()
		st, err := os.Stat(e.cfg.AuditPath)
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}

	if resp := submitFrom(e, 1001); !resp.OK {
		t.Fatalf("uid A first: %s", resp.Error)
	}
	if resp := submitFrom(e, 1001); !resp.OK {
		t.Fatalf("uid A second: %s", resp.Error)
	}
	grew := auditSize()
	if resp := submitFrom(e, 1001); resp.OK || !strings.Contains(resp.Error, "requester limit reached") {
		t.Fatalf("uid A third: ok=%v err=%q, want per-UID rejection", resp.OK, resp.Error)
	}
	if s := auditSize(); s != grew {
		t.Fatalf("audit grew %d -> %d on per-UID rejection", grew, s)
	}
	// Table at 2 of 4; a fresh uid is admitted (reserve not yet engaged).
	if resp := submitFrom(e, 1002); !resp.OK {
		t.Fatalf("uid B first: %s", resp.Error)
	}
	// Table at 3 = MaxPending-Reserve: the reserve engages for holders only.
	grew = auditSize()
	if resp := submitFrom(e, 1002); resp.OK || !strings.Contains(resp.Error, "reserved for first-time requesters") {
		t.Fatalf("uid B second: ok=%v err=%q, want reserve rejection", resp.OK, resp.Error)
	}
	if s := auditSize(); s != grew {
		t.Fatalf("audit grew %d -> %d on reserve rejection", grew, s)
	}
	// A first-timer still gets the reserved slot.
	if resp := submitFrom(e, 1003); !resp.OK {
		t.Fatalf("uid C first (reserve): %s", resp.Error)
	}
	// Table at 4: now the global cap rejects everyone.
	grew = auditSize()
	if resp := submitFrom(e, 1004); resp.OK || !strings.Contains(resp.Error, "pending table is full") {
		t.Fatalf("uid D: ok=%v err=%q, want global rejection", resp.OK, resp.Error)
	}
	if s := auditSize(); s != grew {
		t.Fatalf("audit grew %d -> %d on global rejection", grew, s)
	}
	if auditSize() <= sizeBefore {
		t.Fatal("expected submit events in the audit log")
	}
}

// ------------------------------------------------------- execution bound

// blockingRunner parks inside Run until released, signalling entry.
type blockingRunner struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingRunner) Run(argv [][]byte, cwd string, env [][2]string, timeout time.Duration, outputCap int) (ExecResult, error) {
	b.entered <- struct{}{}
	<-b.release
	return ExecResult{ExitCode: 0}, nil
}

// Exactly MaxConcurrentExec commands run at once; the next approval is
// rejected before consuming its record, and the slot returns exactly once
// when the running command finishes.
func TestExecConcurrencyBoundRejectsAndReleases(t *testing.T) {
	run := &blockingRunner{entered: make(chan struct{}, 4), release: make(chan struct{})}
	e := newTestEnvRunner(t, func(c *Config) { c.MaxConcurrentExec = 1 }, run)
	en := e.enroll(t, "alice")

	s1 := e.submit(t, []string{"/bin/echo", "one"})
	if !s1.OK {
		t.Fatalf("submit 1: %s", s1.Error)
	}
	a1 := e.assertion(t, s1.ID, en, "alice")
	resp1 := e.approve(t, s1.ID, en, "alice", a1)
	if !resp1.OK {
		t.Fatalf("approve 1: %s", resp1.Error)
	}
	<-run.entered // the only slot is now held by command 1

	s2 := e.submit(t, []string{"/bin/echo", "two"})
	if !s2.OK {
		t.Fatalf("submit 2: %s", s2.Error)
	}
	a2 := e.assertion(t, s2.ID, en, "alice")
	resp2 := e.approve(t, s2.ID, en, "alice", a2)
	if resp2.OK || !strings.Contains(resp2.Error, "concurrent execution limit") {
		t.Fatalf("approve 2: ok=%v err=%q, want concurrency rejection", resp2.OK, resp2.Error)
	}
	// The rejected record was never consumed: it is still pending.
	if snap, ok := e.store.Result(recordBytes(t, s2.ID), 0); !ok || snap.Status.String() != "pending" {
		t.Fatalf("record 2 after rejection: ok=%v status=%v, want pending", ok, snap.Status)
	}

	close(run.release) // command 1 finishes; its slot must come back
	waitCond(t, "exec slot release", 3*time.Second, func() bool { return len(e.srv.execSem) == 0 })

	// The same record approves cleanly once the slot is free.
	a2b := e.assertion(t, s2.ID, en, "alice")
	if resp := e.approve(t, s2.ID, en, "alice", a2b); !resp.OK {
		t.Fatalf("approve 2 retry: %s", resp.Error)
	}
	// Let the retried execution finish before teardown so the env's auditor
	// is not closed underneath a live record execution.
	waitCond(t, "retried execution", 3*time.Second, func() bool { return len(e.srv.execSem) == 0 })
}

// -------------------------------------------------------- socket bounds

// The connection cap refuses the N+1st dial with an error frame, releases on
// disconnect, and a burst of dial-close cycles leaves neither slots nor
// goroutines behind.
func TestConnCapRejectsAndReleases(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.MaxConns = 2
		c.IdleTimeout = 10 * time.Second
	})
	e.start(t)
	base := runtime.NumGoroutine()

	hold1 := dialEnv(t, e)
	defer hold1.Close()
	hold2 := dialEnv(t, e)
	defer hold2.Close()
	waitConns(t, e, 2, "both held conns served")

	// N+1 is refused, not queued and not hung.
	c3 := dialEnv(t, e)
	_ = c3.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(c3).ReadString('\n')
	if err != nil || !strings.Contains(line, "too many concurrent connections") {
		t.Fatalf("over-cap response = %q, err=%v", line, err)
	}
	c3.Close()

	// An abrupt disconnect releases the slot for the next client.
	hold1.Close()
	waitConns(t, e, 1, "slot released after abrupt disconnect")
	c4 := dialEnv(t, e)
	ping(t, c4)
	c4.Close()
	waitConns(t, e, 1, "c4 closed, hold2 still served")
	hold2.Close()
	waitConns(t, e, 0, "hold2 closed")

	// Burst dial-close: no leaked slots, no leaked handlers.
	for i := 0; i < 200; i++ {
		c, err := net.Dial("unix", e.cfg.SocketPath)
		if err != nil {
			t.Fatalf("burst dial %d: %v", i, err)
		}
		c.Close()
	}
	waitConns(t, e, 0, "burst drained")
	waitCond(t, "goroutine baseline", 3*time.Second, func() bool {
		return runtime.NumGoroutine() <= base+5
	})
	if n := runtime.NumGoroutine(); n > base+5 {
		t.Fatalf("goroutines = %d, baseline %d (leak)", n, base)
	}
}

// A client that never sends a byte is disconnected by the read deadline.
func TestIdleClientClosesOnReadDeadline(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.IdleTimeout = 150 * time.Millisecond })
	e.start(t)

	c := dialEnv(t, e)
	defer c.Close()
	waitConns(t, e, 1, "idle conn served")

	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the daemon to close the idle connection")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("idle close took %v, want < 1.5s", d)
	}
	waitConns(t, e, 0, "idle handler exited")
}

// A write deadline is reset per response, not set once per connection: a
// connection idle for longer than WriteTimeout still answers.
func TestWriteDeadlineResetPerResponse(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.WriteTimeout = 200 * time.Millisecond })
	e.start(t)

	c := dialEnv(t, e)
	defer c.Close()
	ping(t, c)
	// Sleep well past WriteTimeout; a connection-scoped deadline would now
	// be expired and every later write would fail.
	time.Sleep(700 * time.Millisecond)
	ping(t, c)
	ping(t, c)
}

// A reader that never drains the socket must hit the write deadline and get
// closed instead of pinning the handler forever.
func TestStalledReaderHitsWriteDeadline(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.WriteTimeout = 150 * time.Millisecond })
	e.start(t)

	c := dialEnv(t, e)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second)) // safety net
	start := time.Now()
	var werr error
	for i := 0; i < 400000; i++ {
		if _, werr = c.Write([]byte(`{"method":"ping"}` + "\n")); werr != nil {
			break
		}
	}
	waitConns(t, e, 0, "stalled reader handler exit")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stalled handler took %v to die, want < 5s", d)
	}
	// Drain whatever the server had queued, then the socket must be closed
	// (EOF), not merely idle.
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		_, rerr := c.Read(make([]byte, 4096))
		if rerr != nil {
			if errors.Is(rerr, os.ErrDeadlineExceeded) {
				t.Fatal("server socket still open after write deadline")
			}
			break // EOF or reset: the handler closed the connection
		}
	}
}

// A panic inside a handler releases exactly one connection slot and leaves
// the daemon serving.
func TestHandlerPanicReleasesConnSlot(t *testing.T) {
	e := newTestEnv(t, nil)
	var boom atomic.Bool
	orig := e.srv.peer
	e.srv.peer = func(c *net.UnixConn) (PeerCred, error) {
		if boom.Load() {
			panic("injected peer panic")
		}
		return orig(c)
	}
	e.start(t)

	boom.Store(true)
	c := dialEnv(t, e)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Read(make([]byte, 1)) // daemon closes the panicking conn
	c.Close()
	waitConns(t, e, 0, "panicking handler released its slot")

	boom.Store(false)
	c2 := dialEnv(t, e)
	defer c2.Close()
	ping(t, c2) // still healthy
}

// Shutdown with connections held at the cap must close the listener, unblock
// every handler, and return promptly — no deadlock on slots or deadlines.
func TestShutdownAtCapDoesNotDeadlock(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.MaxConns = 2
		c.IdleTimeout = 30 * time.Second // would stall Close if conns were not closed
	})
	e.start(t)
	h1 := dialEnv(t, e)
	h2 := dialEnv(t, e)
	waitConns(t, e, 2, "cap reached before shutdown")

	done := make(chan error, 1)
	go func() { done <- e.srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close deadlocked with conns at the cap")
	}
	waitConns(t, e, 0, "all slots released after Close")
	// The held clients see EOF promptly.
	for i, c := range []net.Conn{h1, h2} {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatalf("held conn %d still open after Close", i)
		}
		c.Close()
	}
	if _, err := os.Stat(e.cfg.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after Close (stat err=%v)", err)
	}
}

// Transient accept errors back off and retry instead of spinning or dying.
func TestAcceptErrorsBackOffAndRecover(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.srv.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	e.srv.ln = &flakyListener{Listener: e.srv.ln, fail: 2}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go func() { _ = e.srv.Serve(ctx) }()

	// Two injected failures, then the loop must be serving again.
	waitCond(t, "serve after transient accept errors", 3*time.Second, func() bool {
		c, err := net.Dial("unix", e.cfg.SocketPath)
		if err != nil {
			return false
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte(`{"method":"ping"}` + "\n")); err != nil {
			return false
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		return err == nil && strings.Contains(line, `"ok":true`)
	})
}

// flakyListener fails its first few Accepts with a non-fatal error.
type flakyListener struct {
	net.Listener
	fail int
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if f.fail > 0 {
		f.fail--
		return nil, errors.New("injected transient accept failure")
	}
	return f.Listener.Accept()
}

// ------------------------------------------------------------ watch bound

// Subscriptions are capped; closing one frees it for the next watcher.
func TestWatchSubscriptionCapAndRelease(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.MaxWatchers = 2 })
	_, cancel1, ok := e.store.SubscribeChanges()
	if !ok {
		t.Fatal("watcher 1 refused")
	}
	_, cancel2, ok := e.store.SubscribeChanges()
	if !ok {
		t.Fatal("watcher 2 refused")
	}
	if _, _, ok := e.store.SubscribeChanges(); ok {
		t.Fatal("watcher 3 admitted past MaxWatchers")
	}
	cancel1()
	_, cancel3, ok := e.store.SubscribeChanges()
	if !ok {
		t.Fatal("watcher refused after a cancel")
	}
	cancel2()
	cancel3()
}

// Over the socket, the third watch gets an error frame instead of an
// unbounded registration.
func TestWatchCapOverSocket(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.MaxWatchers = 1
		c.IdleTimeout = 10 * time.Second
	})
	e.start(t)
	watchRead := func(c net.Conn, wantOK bool) string {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			t.Fatalf("watch read: %v", err)
		}
		if wantOK && !strings.Contains(line, `"ok":true`) {
			t.Fatalf("watch response = %s, want ok", line)
		}
		return line
	}
	w1 := dialEnv(t, e)
	defer w1.Close()
	if _, err := w1.Write([]byte(`{"method":"watch"}` + "\n")); err != nil {
		t.Fatalf("write watch 1: %v", err)
	}
	watchRead(w1, true)

	w2 := dialEnv(t, e)
	defer w2.Close()
	if _, err := w2.Write([]byte(`{"method":"watch"}` + "\n")); err != nil {
		t.Fatalf("write watch 2: %v", err)
	}
	line := watchRead(w2, false)
	if !strings.Contains(line, "too many watch subscriptions") {
		t.Fatalf("watch 2 response = %s, want cap error", line)
	}

	// Releasing the first watcher frees the slot.
	w1.Close()
	waitCond(t, "watch slot release", 3*time.Second, func() bool { return len(e.srv.conns) == 0 })
	w3 := dialEnv(t, e)
	defer w3.Close()
	if _, err := w3.Write([]byte(`{"method":"watch"}` + "\n")); err != nil {
		t.Fatalf("write watch 3: %v", err)
	}
	watchRead(w3, true)
}

// ------------------------------------------------------- retention bounds

// Finished records are evicted ResultTTL after completion; pending records
// are never evicted.
func TestResultTTLEvictsFinishedOnly(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.ResultTTL = 10 * time.Second })
	e.enroll(t, "alice")
	done := e.submit(t, []string{"/bin/echo", "done"})
	if resp := denyRecord(t, e, done.ID); !resp.OK {
		t.Fatalf("deny: %s", resp.Error)
	}
	pending := e.submit(t, []string{"/bin/echo", "pending"})

	e.store.ExpireSweep()
	if _, ok := e.store.Result(recordBytes(t, done.ID), 0); !ok {
		t.Fatal("finished record evicted before its TTL")
	}
	e.clock.Advance(11 * time.Second)
	e.store.ExpireSweep()
	if _, ok := e.store.Result(recordBytes(t, done.ID), 0); ok {
		t.Fatal("finished record outlived ResultTTL")
	}
	if _, ok := e.store.Result(recordBytes(t, pending.ID), 0); !ok {
		t.Fatal("pending record was evicted by retention")
	}
}

// The hard cap evicts the oldest finished records, never pending ones, and
// keeps the store within MaxRecords even as new records arrive.
func TestMaxRecordsCapEvictsOldestFinished(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.MaxPending = 2
		c.MaxPendingPerUID = 2
		c.MaxRecords = 4
	})
	e.enroll(t, "alice")
	var ids []string
	for i := 0; i < 4; i++ {
		e.clock.Advance(time.Second)
		sub := e.submit(t, []string{"/bin/echo", fmt.Sprintf("r%d", i)})
		if !sub.OK {
			t.Fatalf("submit %d: %s", i, sub.Error)
		}
		if resp := denyRecord(t, e, sub.ID); !resp.OK {
			t.Fatalf("deny %d: %s", i, resp.Error)
		}
		ids = append(ids, sub.ID)
	}
	// A new arrival pushes the store past the cap: oldest finished goes.
	e.clock.Advance(time.Second)
	fresh := e.submit(t, []string{"/bin/echo", "fresh"})
	if !fresh.OK {
		t.Fatalf("submit fresh: %s", fresh.Error)
	}
	e.store.mu.Lock()
	n := len(e.store.records)
	e.store.mu.Unlock()
	if n > 4 {
		t.Fatalf("records = %d, want <= MaxRecords (4)", n)
	}
	if _, ok := e.store.Result(recordBytes(t, ids[0]), 0); ok {
		t.Fatal("oldest finished record survived the cap")
	}
	for _, id := range ids[1:] {
		if _, ok := e.store.Result(recordBytes(t, id), 0); !ok {
			t.Fatalf("newer finished record %s evicted too early", id)
		}
	}
	if _, ok := e.store.Result(recordBytes(t, fresh.ID), 0); !ok {
		t.Fatal("the record just submitted is missing")
	}
}

// PendingList carries every live record plus at most MaxHistory finished
// ones — the newest.
func TestPendingListHistoryBound(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.MaxHistory = 3 })
	e.enroll(t, "alice")
	var finished []string
	for i := 0; i < 6; i++ {
		e.clock.Advance(time.Second)
		sub := e.submit(t, []string{"/bin/echo", fmt.Sprintf("f%d", i)})
		if resp := denyRecord(t, e, sub.ID); !resp.OK {
			t.Fatalf("deny %d: %s", i, resp.Error)
		}
		finished = append(finished, sub.ID)
	}
	live := e.submit(t, []string{"/bin/echo", "live"})

	list := e.store.PendingList()
	var pendingN, finishedN int
	seen := map[string]bool{}
	for _, s := range list {
		seen[hex.EncodeToString(s.ID)] = true
		if s.Status.String() == "pending" {
			pendingN++
		} else {
			finishedN++
		}
	}
	if pendingN != 1 || !seen[recordHex(t, live.ID)] {
		t.Fatalf("pending records in list: %d (live present=%v)", pendingN, seen[recordHex(t, live.ID)])
	}
	if finishedN > 3 {
		t.Fatalf("finished records in list = %d, want <= MaxHistory (3)", finishedN)
	}
	// The survivors are the newest three.
	for _, id := range finished[3:] {
		if !seen[recordHex(t, id)] {
			t.Fatalf("newest finished record %s missing from history", id)
		}
	}
	for _, id := range finished[:3] {
		if seen[recordHex(t, id)] {
			t.Fatalf("oldest finished record %s still in bounded history", id)
		}
	}
}

func recordHex(t *testing.T, id string) string {
	t.Helper()
	_ = recordBytes(t, id) // validates the hex id
	return id
}

// ------------------------------------------------------- audit durability

// A failed write rolls the file back to the last good offset; once the
// rollback itself fails the auditor refuses further appends (fail closed).
func TestAuditWriteFailureRollsBackThenFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, err := OpenAuditor(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer a.Close()
	entry := func(tag string) AuditEntry {
		return AuditEntry{TS: time.Now().UTC().Format(time.RFC3339Nano), Event: "test", ID: tag}
	}
	if _, err := a.Append(entry("one")); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	good := st.Size()

	// Partial write then failure: the file must be rolled back to `good`.
	a.writeHook = func(b []byte) (int, error) {
		_, _ = a.f.Write(b[:min(10, len(b))])
		return 10, errors.New("injected disk failure")
	}
	if _, err := a.Append(entry("two")); err == nil {
		t.Fatal("append succeeded despite injected failure")
	}
	st, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != good {
		t.Fatalf("file size after rollback = %d, want %d", st.Size(), good)
	}
	// The chain still verifies and a later append chains onto it.
	a.writeHook = nil
	if _, err := a.Append(entry("three")); err != nil {
		t.Fatalf("append after recovery: %v", err)
	}
	if _, _, _, err := verifyChain(path, nil, nil); err != nil {
		t.Fatalf("chain after rollback: %v", err)
	}

	// Now make the rollback itself impossible (file closed): the auditor
	// must go permanently unusable rather than write past the damage.
	_ = a.f.Close()
	if _, err := a.Append(entry("four")); err == nil {
		t.Fatal("append after broken rollback succeeded")
	}
	if _, err := a.Append(entry("five")); err == nil || !strings.Contains(err.Error(), "unusable") {
		t.Fatalf("post-break append err=%v, want unusable", err)
	}
}

// Rotation keeps the file count at keep+1, continues the hash chain across
// files, and the quota auditor reopens cleanly afterwards.
func TestAuditRotationBoundsFilesAndKeepsChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	const quota, keep = 4096, 2
	a, err := OpenAuditorQuota(path, quota, keep)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const n = 200
	for i := 0; i < n; i++ {
		if _, err := a.Append(AuditEntry{TS: time.Now().UTC().Format(time.RFC3339Nano), Event: "test", ID: fmt.Sprintf("e%d", i)}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > keep+1 {
		t.Fatalf("audit files = %d, want <= %d", len(entries), keep+1)
	}
	if len(entries) < 2 {
		t.Fatalf("audit files = %d, rotation never happened", len(entries))
	}
	// The retained history is verifiable across file boundaries.
	rep, err := VerifyAudit(path, nil)
	if err != nil {
		t.Fatalf("verify across rotation: %v", err)
	}
	if rep.Entries == 0 || rep.Entries >= n {
		t.Fatalf("verified entries = %d of %d, want a bounded retained subset", rep.Entries, n)
	}
	// Reopen: the chain check on open passes against the rotated files.
	if err := a.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	a2, err := OpenAuditorQuota(path, quota, keep)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer a2.Close()
	if _, err := a2.Append(AuditEntry{TS: time.Now().UTC().Format(time.RFC3339Nano), Event: "test", ID: "after-reopen"}); err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
	if _, err := VerifyAudit(path, nil); err != nil {
		t.Fatalf("verify after reopen: %v", err)
	}
}
