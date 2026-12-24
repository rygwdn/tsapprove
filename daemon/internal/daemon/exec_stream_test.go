package daemon

import (
	"bytes"
	"testing"
	"time"
)

type signalWriter struct {
	bytes.Buffer
	wrote chan struct{}
}

func (w *signalWriter) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	select {
	case w.wrote <- struct{}{}:
	default:
	}
	return n, err
}

type boundedWriter struct {
	max   int
	total int
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		w.max = len(p)
	}
	w.total += len(p)
	return len(p), nil
}

func TestExecRunnerStreamsOutputBeforeCommandExits(t *testing.T) {
	w := &signalWriter{wrote: make(chan struct{}, 1)}
	done := make(chan ExecResult, 1)
	go func() {
		res, _ := (ExecRunner{}).RunStreaming([][]byte{[]byte("/bin/sh"), []byte("-c"), []byte("printf early-stream; sleep 0.3")}, "/tmp", nil, 2*time.Second, 1024, w, nil)
		done <- res
	}()
	select {
	case <-w.wrote:
	case <-time.After(time.Second):
		t.Fatal("no live output arrived")
	}
	select {
	case <-done:
		t.Fatal("command exited before the stream was observed")
	case <-time.After(100 * time.Millisecond):
	}
	res := <-done
	if got := w.String(); got != "early-stream" {
		t.Fatalf("stream = %q", got)
	}
	if res.ExitCode != 0 || string(res.Stdout) != "early-stream" {
		t.Fatalf("result = %#v", res)
	}
}

func TestExecRunnerBoundsLiveChunksAndHistoricalOutput(t *testing.T) {
	live := &boundedWriter{}
	res, err := (ExecRunner{}).RunStreaming([][]byte{[]byte("/usr/bin/head"), []byte("-c"), []byte("40000"), []byte("/dev/zero")}, "/tmp", nil, 2*time.Second, 32, live, nil)
	if err != nil {
		t.Fatal(err)
	}
	if live.total != 40000 || live.max > 16<<10 {
		t.Fatalf("live bytes=%d largest chunk=%d", live.total, live.max)
	}
	if len(res.Stdout) != 32 || !res.Truncated {
		t.Fatalf("historical bytes=%d truncated=%v", len(res.Stdout), res.Truncated)
	}
}
