package setup

import (
	"os"
	"path/filepath"
	"testing"
)

// TSA-13 (setup side): root setup must never write through a symlink.

func TestWriteIdempotentRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sentinel.toml")
	if err := os.WriteFile(target, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := writeIdempotent(link, "replaced", true, 0o600); err == nil {
		t.Fatal("writeIdempotent wrote through a symlink")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep me" {
		t.Errorf("symlink target modified: %q", got)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Errorf("symlink target mode = %04o, want untouched 0644", fi.Mode().Perm())
	}
}

func TestWriteIdempotentCreatesWithExactMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	wrote, err := writeIdempotent(path, "body", false, 0o600)
	if err != nil || !wrote {
		t.Fatalf("writeIdempotent = %v, %v", wrote, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o, want 0600 regardless of umask", fi.Mode().Perm())
	}
}

func TestEnsureLogFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sentinel.log")
	if err := os.WriteFile(target, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "tsapprove-ui.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureLogFile(link, uint32(os.Getuid()), uint32(os.Getgid())); err == nil {
		t.Fatal("ensureLogFile accepted a symlinked log path")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep me\n" {
		t.Errorf("symlink target modified: %q", got)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Errorf("symlink target mode = %04o, want untouched 0644", fi.Mode().Perm())
	}
}

func TestEnsureDirModeStripsExcessBits(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := ensureDirMode(dir, 0o700); err != nil {
		t.Fatalf("ensureDirMode: %v", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("mode = %04o, want 0700", fi.Mode().Perm())
	}
	// A more restrictive existing mode is left alone (never loosened).
	restrictive := filepath.Join(base, "etc")
	if err := os.Mkdir(restrictive, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureDirMode(restrictive, 0o755); err != nil {
		t.Fatalf("ensureDirMode restrictive: %v", err)
	}
	if fi, _ := os.Stat(restrictive); fi.Mode().Perm() != 0o700 {
		t.Errorf("mode = %04o, want untouched 0700", fi.Mode().Perm())
	}
	// A symlinked final component is refused before any chmod.
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o777); err != nil { // defeat umask: really 0777
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureDirMode(link, 0o700); err == nil {
		t.Fatal("ensureDirMode accepted a symlinked directory")
	}
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o777 {
		t.Errorf("symlink target mode = %04o, want untouched 0777", fi.Mode().Perm())
	}
}
