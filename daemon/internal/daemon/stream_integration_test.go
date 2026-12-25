package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func streamSubmit(t *testing.T, e *testEnv, argv []string) (net.Conn, *bufio.Reader, Response) {
	t.Helper()
	conn, err := net.Dial("unix", e.cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Request{Method: MethodSubmitStream, Argv: argv, Cwd: e.cfg.StateDir, Reason: "stream test"})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	line, err := readLine(r, e.cfg.MaxRequestBytes)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK {
		t.Fatalf("stream submit: %s", resp.Error)
	}
	return conn, r, resp
}

func readStreamFrame(t *testing.T, r *bufio.Reader) Response {
	t.Helper()
	line, err := readLine(r, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var frame Response
	if err := json.Unmarshal(line, &frame); err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestSubmitStreamDeliversOutputBeforeTerminal(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	en := e.enroll(t, "alice")
	conn, r, sub := streamSubmit(t, e, []string{"/bin/sh", "-c", "printf live-marker; sleep 0.4"})
	defer conn.Close()
	if got := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice")); !got.OK {
		t.Fatalf("approve: %s", got.Error)
	}
	frame := readStreamFrame(t, r)
	if frame.Frame != "chunk" || frame.Stream != "stdout" {
		t.Fatalf("first frame = %+v", frame)
	}
	if frame.Data != "bGl2ZS1tYXJrZXI=" {
		t.Fatalf("chunk data = %q", frame.Data)
	}
	e.store.mu.Lock()
	pending := e.store.records[sub.ID]
	e.store.mu.Unlock()
	select {
	case <-pending.done:
		t.Fatal("execution completed before the live chunk was observed")
	default:
	}
	terminal := make(chan Response, 1)
	go func() { terminal <- readStreamFrame(t, r) }()
	select {
	case got := <-terminal:
		if got.Frame != "terminal" || got.ExitCode == nil || *got.ExitCode != 0 {
			t.Fatalf("terminal = %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("terminal frame not received")
	}
}

// expectNoStreamFrame asserts that nothing arrives on the stream within the
// window.  It clears the read deadline afterwards so later reads work.
func expectNoStreamFrame(t *testing.T, conn net.Conn, r *bufio.Reader, window time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(window))
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("an unexpected stream frame arrived")
	}
	_ = conn.SetReadDeadline(time.Time{})
}

// TestSubmitStreamConsumedIsNotTerminalUntilResult pins the streaming
// semantics: consuming a record (approve) is not a terminal frame on its
// own — the execution result must exist first.  The record here is consumed
// with no execution, so no terminal frame may ever be fabricated, and a
// listener shutdown must neither hang on the open stream nor synthesize a
// result: the client sees the connection end and nothing else.
func TestSubmitStreamConsumedIsNotTerminalUntilResult(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	en := e.enroll(t, "alice")
	conn, r, sub := streamSubmit(t, e, []string{"/bin/echo", "never-dispatched"})
	defer conn.Close()
	id, _ := parseHexID(sub.ID, 16)
	assertion := e.assertion(t, sub.ID, en, "alice")
	_, verdict, err := e.store.Approve(id, "alice", e.device, en.id, []byte(assertion), nil)
	if err != nil || !verdict.Execute {
		t.Fatalf("store approve: verdict=%+v err=%v", verdict, err)
	}
	expectNoStreamFrame(t, conn, r, 300*time.Millisecond)
	closed := make(chan struct{})
	go func() { _ = e.srv.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung on a streaming connection with no result")
	}
	expectNoStreamFrame(t, conn, r, time.Second)
	snap, ok := e.store.Result(id, 0)
	if !ok || snap.Status.String() != "consumed" || snap.ExitCode != nil {
		t.Fatalf("record after shutdown = %+v ok=%v, want consumed with no result", snap, ok)
	}
}

// TestSubmitStreamShutdownDeliversCompletedResult covers the shutdown drain:
// when the result was recorded before the shutdown is observed, the terminal
// frame is still delivered to the streaming client — completed results are
// not lost to a listener shutdown.
func TestSubmitStreamShutdownDeliversCompletedResult(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	en := e.enroll(t, "alice")
	runner := &dispatchTestRunner{started: make(chan struct{}), release: make(chan struct{})}
	e.store.runner = runner
	conn, r, sub := streamSubmit(t, e, []string{"/bin/echo", "finish"})
	defer conn.Close()
	if got := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice")); !got.OK {
		t.Fatalf("approve: %s", got.Error)
	}
	select {
	case <-runner.started:
	case <-time.After(time.Second):
		t.Fatal("runner did not start")
	}
	close(runner.release)
	id, _ := parseHexID(sub.ID, 16)
	snap, ok := e.store.Result(id, 5*time.Second)
	if !ok || snap.ExitCode == nil || *snap.ExitCode != 0 {
		t.Fatalf("execution was not recorded: %+v ok=%v", snap, ok)
	}
	if err := e.srv.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	frame := readStreamFrame(t, r)
	if frame.Frame != "terminal" || frame.Status != "consumed" || frame.ExitCode == nil || *frame.ExitCode != 0 {
		t.Fatalf("terminal frame after shutdown = %+v, want completed result", frame)
	}
}

// TestSubmitStreamShutdownWaitsForInFlightExecution covers an execution that
// is still running when shutdown begins: Close must wait for it (the result
// must be recorded, not lost), and must return once it finishes.
func TestSubmitStreamShutdownWaitsForInFlightExecution(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	en := e.enroll(t, "alice")
	runner := &dispatchTestRunner{started: make(chan struct{}), release: make(chan struct{})}
	e.store.runner = runner
	conn, _, sub := streamSubmit(t, e, []string{"/bin/echo", "in-flight"})
	defer conn.Close()
	if got := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice")); !got.OK {
		t.Fatalf("approve: %s", got.Error)
	}
	select {
	case <-runner.started:
	case <-time.After(time.Second):
		t.Fatal("runner did not start")
	}
	closed := make(chan struct{})
	go func() { _ = e.srv.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while an approved execution was still running")
	case <-time.After(250 * time.Millisecond):
	}
	close(runner.release)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after the execution finished")
	}
	id, _ := parseHexID(sub.ID, 16)
	snap, ok := e.store.Result(id, 0)
	if !ok || snap.ExitCode == nil || *snap.ExitCode != 0 {
		t.Fatalf("completed result was lost at shutdown: %+v ok=%v", snap, ok)
	}
}

// TestServeStopsAcceptingOnContextCancel pins the cancellation contract used
// by `tsapprove daemon`/`tsapproved run`: the signal context's cancellation
// must end Serve (previously only the sweep loop stopped and the accept loop
// kept running, so Close was never reached and shutdown hung).  An idle
// streaming connection must not hold that up.
func TestServeStopsAcceptingOnContextCancel(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- e.srv.Serve(ctx) }()
	conn, _, _ := streamSubmit(t, e, []string{"/bin/echo", "idle"})
	defer conn.Close()
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve returned %v on cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve kept accepting after the context was cancelled")
	}
	if err := e.srv.Close(); err != nil {
		t.Fatalf("close after cancellation: %v", err)
	}
}

func TestSubmitStreamDisconnectDoesNotCancelExecution(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	en := e.enroll(t, "alice")
	conn, _, sub := streamSubmit(t, e, []string{"/bin/sh", "-c", "printf disconnected-output; sleep 0.1"})
	_ = conn.Close()
	if got := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice")); !got.OK {
		t.Fatalf("approve: %s", got.Error)
	}
	id, _ := parseHexID(sub.ID, 16)
	snap, ok := e.store.Result(id, 3*time.Second)
	if !ok || snap.ExitCode == nil || *snap.ExitCode != 0 {
		t.Fatalf("execution after disconnect = %+v, ok=%v", snap, ok)
	}
	if string(snap.Stdout) != "disconnected-output" {
		t.Fatalf("captured output = %q", snap.Stdout)
	}
}
