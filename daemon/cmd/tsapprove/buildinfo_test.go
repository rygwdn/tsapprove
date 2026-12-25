package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"tsapprove/internal/buildinfo"
)

// TestTopLevelVersionVerbs: `tsapprove version`, `--version` and
// `-buildinfo` all reach the buildinfo surface and exit 0.
func TestTopLevelVersionVerbs(t *testing.T) {
	old := []string{buildinfo.Version, buildinfo.Commit, buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost}
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit, buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost = old[0], old[1], old[2], old[3], old[4]
	})
	buildinfo.Version, buildinfo.Commit = "v2.0.0", "cafef00d1234"
	buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost = "false", "2026-01-02T03:04:05Z", "testhost"

	for _, args := range [][]string{
		{"version", "-buildinfo"},
		{"version", "--buildinfo"},
		{"-buildinfo"},
		{"--buildinfo"},
	} {
		out, code := captureStdout(t, args)
		if code != 0 {
			t.Errorf("%v: exit = %d, want 0 (out=%q)", args, code, out)
			continue
		}
		if !strings.Contains(out, "commit: cafef00d1234") || !strings.Contains(out, "sha256: ") {
			t.Errorf("%v: buildinfo missing stamped commit/sha256:\n%s", args, out)
		}
	}
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		out, code := captureStdout(t, args)
		if code != 0 || !strings.Contains(out, "v2.0.0") {
			t.Errorf("%v: exit=%d out=%q, want 0 and the version", args, code, out)
		}
	}
}

func captureStdout(t *testing.T, args []string) (string, int) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := run(args)
	os.Stdout = old
	w.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return buf.String(), code
}
