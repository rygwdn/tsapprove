package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Trace emits the daemon's NDJSON event log.  It is diagnostic evidence, not
// the audit log: it records what happened at the protocol level so the model
// checker can replay an abstracted run (see tracecheck).  Events carry the
// daemon's logical clock readings, not just wall time, so replay is
// deterministic.
type Trace struct {
	mu   sync.Mutex
	f    *os.File
	seq  int
	now  func() time.Time
	last error
}

func OpenTrace(path string, now func() time.Time) (*Trace, error) {
	if path == "" {
		return nil, nil
	}
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := openTrustedFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	// On a root run the trace must be a root-owned 0600 regular file,
	// checked on the handle we opened; non-root runs only tighten the mode.
	if err := checkOpenedPrivateFile(path, f, os.Geteuid()); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Trace{f: f, now: now}, nil
}

// Event appends one event.  The first keys are fixed: seq, event, ts.  The
// remaining fields are caller-supplied and JSON-encoded deterministically
// (map keys are sorted by encoding/json).
func (t *Trace) Event(name string, fields map[string]any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := map[string]any{
		"seq":   t.seq,
		"event": name,
		"ts":    t.now().UTC().Format(time.RFC3339Nano),
		"now":   t.now().Unix(),
	}
	for k, v := range fields {
		rec[k] = v
	}
	line, err := json.Marshal(rec)
	if err != nil {
		t.last = err
		return
	}
	if _, err := t.f.Write(append(line, '\n')); err != nil {
		t.last = err
		return
	}
	t.seq++
}

func (t *Trace) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.f.Close()
}
