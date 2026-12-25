package app

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"tsapprove/internal/buildinfo"
)

// TestServeBuildinfoFlags: the shared UI entry point answers -buildinfo
// (full provenance) and -version (one line) without starting tsnet.
func TestServeBuildinfoFlags(t *testing.T) {
	old := []string{buildinfo.Version, buildinfo.Commit, buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost}
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit, buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost = old[0], old[1], old[2], old[3], old[4]
	})
	buildinfo.Version, buildinfo.Commit = "v3.1.4", "0123abcd4567"
	buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost = "false", "2026-01-02T03:04:05Z", "testhost"

	capture := func(args ...string) string {
		t.Helper()
		oldOut := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		serveErr := Serve(args)
		os.Stdout = oldOut
		w.Close()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(r); err != nil {
			t.Fatal(err)
		}
		if serveErr != nil {
			t.Fatalf("Serve(%v): %v", args, serveErr)
		}
		return buf.String()
	}

	out := capture("-buildinfo")
	fields, err := buildinfo.Parse(out)
	if err != nil {
		t.Fatalf("-buildinfo output must parse (%v):\n%s", err, out)
	}
	if fields["commit"] != "0123abcd4567" || fields["version"] != "v3.1.4" || fields["sha256"] == "" {
		t.Errorf("bad buildinfo fields: %v", fields)
	}
	if out := capture("--version"); !strings.Contains(out, "v3.1.4") {
		t.Errorf("--version must name the version, got %q", out)
	}
}
