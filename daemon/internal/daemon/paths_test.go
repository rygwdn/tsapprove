package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TSA-13: trusted storage and socket paths must fail closed on symlinks,
// loose pre-existing directories, relative paths, and (when running as
// root) files not owned by root.

func TestValidateTrustedPaths(t *testing.T) {
	base := func() Config {
		cfg := DefaultConfig()
		dir := t.TempDir()
		cfg.SocketPath = filepath.Join(dir, "control.sock")
		cfg.StateDir = dir
		cfg.AuditPath = filepath.Join(dir, "audit.log")
		cfg.CredsPath = filepath.Join(dir, "creds.json")
		cfg.HostStableID = bytes.Repeat([]byte{7}, 32)
		cfg.UIUID = 59999
		cfg.RPID = "approve.example.ts.net"
		cfg.Origin = "https://approve.example.ts.net"
		cfg.Policy.RequiredRole = "approver"
		return cfg
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("base config rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"audit empty", func(c *Config) { c.AuditPath = "" }, "daemon.audit_log is required"},
		{"audit relative", func(c *Config) { c.AuditPath = "audit.log" }, "daemon.audit_log must be absolute"},
		{"creds relative", func(c *Config) { c.CredsPath = "creds.json" }, "daemon.creds_file must be absolute"},
		{"trace relative", func(c *Config) { c.TracePath = "trace.ndjson" }, "daemon.trace_file must be absolute"},
	}
	for _, tc := range cases {
		cfg := base()
		tc.mutate(&cfg)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate() = %v, want error containing %q", tc.name, err, tc.want)
		}
	}
	// Empty creds/trace remain legitimate explicit opt-outs.
	cfg := base()
	cfg.CredsPath = ""
	cfg.TracePath = ""
	if err := cfg.Validate(); err != nil {
		t.Errorf("empty creds/trace rejected: %v", err)
	}
}

func TestOpenAuditorRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sentinel.txt")
	if err := os.WriteFile(target, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if a, err := OpenAuditorQuota(link, 0, 1); err == nil {
		a.Close()
		t.Fatal("OpenAuditorQuota accepted a symlinked audit log")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep me\n" {
		t.Errorf("symlink target was modified: %q", got)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Errorf("symlink target mode = %04o, want 0644 (untouched)", fi.Mode().Perm())
	}
}

func TestOpenTraceRefusesSymlinkAndTightensMode(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sentinel.txt")
	if err := os.WriteFile(target, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "trace.ndjson")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if tr, err := OpenTrace(link, nil); err == nil {
		tr.Close()
		t.Fatal("OpenTrace accepted a symlinked trace file")
	}
	// A pre-existing loose trace file opened by the daemon is tightened.
	loose := filepath.Join(dir, "loose.ndjson")
	if err := os.WriteFile(loose, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	tr, err := OpenTrace(loose, nil)
	if err != nil {
		t.Fatalf("OpenTrace regular file: %v", err)
	}
	tr.Close()
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o600 {
		t.Errorf("trace mode after open = %04o, want 0600", fi.Mode().Perm())
	}
}

func TestEnsurePrivateDir(t *testing.T) {
	base := t.TempDir()

	// A pre-existing group/other-accessible directory is refused, not used.
	loose := filepath.Join(base, "loose")
	if err := os.Mkdir(loose, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o777); err != nil { // defeat umask: really 0777
		t.Fatal(err)
	}
	if err := ensurePrivateDir(loose); err == nil {
		t.Fatal("ensurePrivateDir accepted a 0777 directory")
	}

	// A symlinked final component is refused.
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(link); err == nil {
		t.Fatal("ensurePrivateDir accepted a symlinked directory")
	}

	// A missing path is created 0700 and accepted on a second call.
	fresh := filepath.Join(base, "fresh", "state")
	if err := ensurePrivateDir(fresh); err != nil {
		t.Fatalf("ensurePrivateDir create: %v", err)
	}
	if fi, _ := os.Stat(fresh); fi.Mode().Perm() != 0o700 {
		t.Errorf("created dir mode = %04o, want 0700", fi.Mode().Perm())
	}
	if err := ensurePrivateDir(fresh); err != nil {
		t.Fatalf("ensurePrivateDir existing 0700: %v", err)
	}
}

func TestCheckPrivateFileRejectsNonRootOwnerForRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("test process is root; the file really is root-owned")
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateFile(path, fi, 0); err == nil {
		t.Fatal("root accepted a 0600 file owned by a non-root uid")
	}
}

func TestLoadCredentialsRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-creds.json")
	if err := os.WriteFile(target, []byte(`{"version":1,"credentials":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "creds.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.StateDir = dir
	cfg.CredsPath = link
	if _, err := NewStore(cfg, nil, nil, nil, nil); err == nil {
		t.Fatal("NewStore accepted a symlinked credentials file")
	}
}

func TestLoadConfigRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	host := strings.Repeat("ab", 32)
	body := fmt.Sprintf(`
[daemon]
socket = %q
state_dir = %q
audit_log = %q
creds_file = %q
host_stable_id = %q
ui_uid = 31

[webauthn]
rp_id = "approve.example.ts.net"
origin = "https://approve.example.ts.net"

[policy]
required_role = "approver"
`, filepath.Join(dir, "s.sock"), dir, filepath.Join(dir, "audit.log"), filepath.Join(dir, "creds.json"), host)
	real := filepath.Join(dir, "real.toml")
	if err := os.WriteFile(real, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.toml")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil {
		t.Fatal("LoadConfig accepted a symlinked config file")
	}
}

func TestDirectoryInPlaceOfFileRejected(t *testing.T) {
	dir := t.TempDir()
	// A directory where the audit log / trace / creds file should be.
	if a, err := OpenAuditorQuota(dir, 0, 1); err == nil {
		a.Close()
		t.Fatal("OpenAuditorQuota accepted a directory as the audit log")
	}
	if tr, err := OpenTrace(dir, nil); err == nil {
		tr.Close()
		t.Fatal("OpenTrace accepted a directory as the trace file")
	}
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.CredsPath = dir
	if _, err := NewStore(cfg, nil, nil, nil, nil); err == nil {
		t.Fatal("NewStore accepted a directory as the credentials file")
	}
}

func TestHostileWritableParentRejected(t *testing.T) {
	base := t.TempDir()
	hostile := filepath.Join(base, "hostile")
	if err := os.Mkdir(hostile, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hostile, 0o777); err != nil { // defeat umask: really 0777
		t.Fatal(err)
	}
	// The audit log's parent is group/world-writable: any local user could
	// swap the root-owned log underneath the daemon.
	if a, err := OpenAuditorQuota(filepath.Join(hostile, "audit.log"), 0, 1); err == nil {
		a.Close()
		t.Fatal("OpenAuditorQuota accepted a log under a 0777 parent")
	}
	if tr, err := OpenTrace(filepath.Join(hostile, "trace.ndjson"), nil); err == nil {
		tr.Close()
		t.Fatal("OpenTrace accepted a file under a 0777 parent")
	}
	cfg := DefaultConfig()
	cfg.StateDir = hostile
	cfg.CredsPath = filepath.Join(hostile, "creds.json")
	if err := writeFileAtomic(cfg.CredsPath, []byte("{}"), 0o600); err == nil {
		t.Fatal("writeFileAtomic wrote into a 0777 parent")
	}
}

func TestSocketInWrongOwnershipDirRejected(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root Listen re-owns its socket directory; wrong-access modes are covered by TestCheckSocketDirModes")
	}
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o755); err != nil { // accessible by other
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.SocketPath = filepath.Join(dir, "control.sock")
	cfg.SocketGID = uint32(os.Getgid())
	s := NewServer(cfg, nil, nil, nil, nil, nil)
	if err := s.Listen(); err == nil {
		t.Fatal("Listen bound a socket in a world-accessible directory")
	}
}

func TestWriteFileAtomicFsyncFailureLeavesDestinationIntact(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "creds.json")
	if err := writeFileAtomic(dest, []byte("original"), 0o600); err != nil {
		t.Fatalf("seed write: %v", err)
	}
	errBoom := errors.New("boom: fsync failed")
	fsyncFailureHook = func() error { return errBoom }
	defer func() { fsyncFailureHook = nil }()
	if err := writeFileAtomic(dest, []byte("replacement"), 0o600); !errors.Is(err, errBoom) {
		t.Fatalf("writeFileAtomic = %v, want fsync failure", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Errorf("destination after fsync failure = %q, want untouched %q", got, "original")
	}
	// No temp leftovers either.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}
