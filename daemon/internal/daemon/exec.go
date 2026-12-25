package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// BaseEnv is the fixed environment every executed command starts from
// (SPEC.md §3).  The caller cannot inherit anything ambient.
var BaseEnv = [][2]string{
	{"PATH", "/usr/sbin:/usr/bin:/sbin:/bin"},
	{"LANG", "C"},
}

// ExecResult is what a finished (or killed) command produced.
type ExecResult struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
	TimedOut  bool
	// Duration is the wall-clock time the command ran (start to reap),
	// recorded as execution evidence in the audit log (TSA-10).
	Duration time.Duration
}

// Runner executes a validated argv.  It is an interface so tests can observe
// the one-shot ordering without running anything.
type Runner interface {
	Run(argv [][]byte, cwd string, env [][2]string, timeout time.Duration, outputCap int) (ExecResult, error)
}

// ExecRunner runs argv with execve semantics: no shell, no ambient env, its own
// process group that is killed on timeout, and capped output.
type ExecRunner struct{}

func (r ExecRunner) Run(argv [][]byte, cwd string, env [][2]string, timeout time.Duration, outputCap int) (ExecResult, error) {
	return r.RunStreaming(argv, cwd, env, timeout, outputCap, nil, nil)
}

// RunStreaming captures bounded history and forwards bounded chunks while the
// command runs. A failed stream writer is detached without affecting execution.
func (ExecRunner) RunStreaming(argv [][]byte, cwd string, env [][2]string, timeout time.Duration, outputCap int, stdout, stderr io.Writer) (ExecResult, error) {
	var res ExecResult
	if len(argv) == 0 || len(argv[0]) == 0 {
		return res, errors.New("exec: empty argv")
	}
	for i, a := range argv {
		if hasNULBytes(a) {
			return res, fmt.Errorf("exec: argv[%d] contains NUL", i)
		}
	}
	if !filepath.IsAbs(cwd) {
		return res, errors.New("exec: cwd must be absolute")
	}
	merged, err := mergeEnv(BaseEnv, env)
	if err != nil {
		return res, err
	}

	cmd := exec.Command(string(argv[0]), bytesToStrings(argv[1:])...)
	cmd.Dir = cwd
	cmd.Env = merged
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	out := &cappedBuffer{cap: outputCap}
	errb := &cappedBuffer{cap: outputCap}
	cmd.Stdout = &teeCapture{capture: out, live: stdout}
	cmd.Stderr = &teeCapture{capture: errb, live: stderr}

	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("exec: start: %w", err)
	}
	startedAt := time.Now()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		res.TimedOut = true
		// Kill the whole group, not just the direct child.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		select {
		case waitErr = <-done:
		case <-time.After(5 * time.Second):
			return res, errors.New("exec: process did not die after SIGKILL")
		}
	}

	res.Stdout = out.buf.Bytes()
	res.Stderr = errb.buf.Bytes()
	res.Truncated = out.truncated || errb.truncated
	res.Duration = time.Since(startedAt)
	switch {
	case waitErr == nil:
		res.ExitCode = 0
	case res.TimedOut:
		res.ExitCode = -1
	default:
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			return res, fmt.Errorf("exec: wait: %w", waitErr)
		}
	}
	return res, nil
}

func bytesToStrings(bs [][]byte) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = string(b)
	}
	return out
}

// mergeEnv combines the fixed base with statement-named variables.  Statement
// values override the base, duplicates collapse, and the result is sorted for
// determinism.
func mergeEnv(base, extra [][2]string) ([]string, error) {
	m := map[string]string{}
	for _, kv := range base {
		m[kv[0]] = kv[1]
	}
	for _, kv := range extra {
		k, v := kv[0], kv[1]
		if k == "" || strings.ContainsAny(k, "=\x00") || hasNUL(v) {
			return nil, fmt.Errorf("exec: invalid environment variable %q", k)
		}
		m[k] = v
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m[k])
	}
	return out, nil
}

// teeCapture stores bounded historical output while sending bounded live chunks.
type teeCapture struct {
	capture *cappedBuffer
	live    io.Writer
}

func (w *teeCapture) Write(p []byte) (int, error) {
	original := len(p)
	_, _ = w.capture.Write(p)
	if w.live != nil {
		for len(p) > 0 {
			n := len(p)
			if n > 16<<10 {
				n = 16 << 10
			}
			if _, err := w.live.Write(p[:n]); err != nil {
				w.live = nil
				break
			}
			p = p[n:]
		}
	}
	return original, nil
}

// cappedBuffer keeps at most cap bytes and records that it dropped some.
type cappedBuffer struct {
	buf       bytes.Buffer
	cap       int
	truncated bool
}

func (w *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	room := w.cap - w.buf.Len()
	if room > 0 {
		take := n
		if take > room {
			take = room
		}
		_, _ = w.buf.Write(p[:take])
		if take < n {
			w.truncated = true
		}
	} else if n > 0 {
		w.truncated = true
	}
	return n, nil
}
