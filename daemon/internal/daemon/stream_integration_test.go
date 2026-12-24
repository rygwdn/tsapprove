package daemon

import (
	"bufio"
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
