package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tsapprove/internal/daemon"
)

// TSA-10: `audit verify` is offline by default (the log's own evidence),
// accepts an explicit copied logfile, and rejects conflicting mode flags.

func writeTestAuditLog(t *testing.T) (string, daemon.Config) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a, err := daemon.OpenAuditor(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []daemon.AuditEntry{
		{Event: "submit", ID: "aa", Decision: "pending"},
		{Event: "execute", ID: "aa", Decision: "executed"},
	} {
		if _, err := a.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := daemon.DefaultConfig()
	cfg.AuditPath = path
	cfg.HostStableID = bytes.Repeat([]byte{7}, 32)
	cfg.RPID = "approve.example.ts.net"
	cfg.Origin = "https://approve.example.ts.net"
	return path, cfg
}

func TestAuditVerifyOfflineAcceptsCopiedLog(t *testing.T) {
	path, cfg := writeTestAuditLog(t)
	rep, err := auditVerify(cfg, path, false)
	if err != nil {
		t.Fatalf("offline auditVerify: %v", err)
	}
	if rep.Entries != 2 {
		t.Fatalf("entries = %d, want 2", rep.Entries)
	}
}

func TestAuditVerifyOfflineRejectsTamperedLogfile(t *testing.T) {
	path, cfg := writeTestAuditLog(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines[1] = strings.Replace(lines[1], `"executed"`, `"tampered"`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auditVerify(cfg, path, false); err == nil {
		t.Fatal("offline auditVerify accepted a tampered logfile")
	}
}

func TestAuditConflictingModeFlagsRejected(t *testing.T) {
	var out, errb bytes.Buffer
	err := Audit(Streams{Out: &out, Err: &errb, Prog: "tsapprove"}, []string{"verify", "-config", "/nonexistent.toml", "--offline", "--live"})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("conflicting --offline/--live should be rejected, got: %v", err)
	}
}
