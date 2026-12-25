package cli

import (
	"bytes"
	"strings"
	"testing"

	"tsapprove/internal/buildinfo"
)

// stampBuildinfo pins the ldflags-stamped vars for one test.
func stampBuildinfo(t *testing.T) map[string]string {
	t.Helper()
	old := []string{buildinfo.Version, buildinfo.Commit, buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost}
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit, buildinfo.Dirty, buildinfo.Date, buildinfo.BuildHost = old[0], old[1], old[2], old[3], old[4]
	})
	buildinfo.Version = "v1.2.3"
	buildinfo.Commit = "deadbeefcafe"
	buildinfo.Dirty = "true"
	buildinfo.Date = "2026-01-02T03:04:05Z"
	buildinfo.BuildHost = "ci-runner-7"
	return map[string]string{
		"version":    "v1.2.3",
		"commit":     "deadbeefcafe",
		"dirty":      "true",
		"date":       "2026-01-02T03:04:05Z",
		"build_host": "ci-runner-7",
	}
}

func runVersion(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	st := Streams{Out: &out, Err: &errBuf, Prog: "tsapprove"}
	err := Version(st, args)
	return out.String(), err
}

// TestVersionBuildinfoSurface: `version -buildinfo` prints one parseable
// key: value line per provenance field, commit included.
func TestVersionBuildinfoSurface(t *testing.T) {
	want := stampBuildinfo(t)
	out, err := runVersion(t, "-buildinfo")
	if err != nil {
		t.Fatalf("version -buildinfo: %v", err)
	}
	fields, err := buildinfo.Parse(out)
	if err != nil {
		t.Fatalf("buildinfo output must be parseable (%v):\n%s", err, out)
	}
	for k, v := range want {
		if fields[k] != v {
			t.Errorf("field %q = %q, want %q\nfull output:\n%s", k, fields[k], v, out)
		}
	}
	for _, k := range []string{"go_version", "goos", "goarch", "sha256"} {
		if fields[k] == "" || fields[k] == "unknown" {
			t.Errorf("field %q missing (%q)", k, fields[k])
		}
	}
	// The --buildinfo spelling is the same flag.
	out2, err := runVersion(t, "--buildinfo")
	if err != nil || out2 != out {
		t.Errorf("--buildinfo must match -buildinfo (err=%v)", err)
	}
}

// TestVersionShortAndErrors: plain `version` is a one-liner naming the
// version and commit; stray arguments and unknown flags are errors.
func TestVersionShortAndErrors(t *testing.T) {
	stampBuildinfo(t)
	out, err := runVersion(t)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(out, "v1.2.3") || !strings.Contains(out, "deadbeefcafe") {
		t.Errorf("short version must name version and commit, got %q", out)
	}
	if strings.Count(strings.TrimSpace(out), "\n") != 0 {
		t.Errorf("short version must be one line, got %q", out)
	}
	if _, err := runVersion(t, "extra"); err == nil {
		t.Error("version with a positional argument must fail")
	}
	if _, err := runVersion(t, "-nope"); err == nil {
		t.Error("version with an unknown flag must fail")
	}
}

// TestRunVersionVerb: the legacy dispatcher reaches the same surface.
func TestRunVersionVerb(t *testing.T) {
	stampBuildinfo(t)
	var out bytes.Buffer
	st := Streams{Out: &out, Err: &bytes.Buffer{}, Prog: "tsapproved"}
	if code := Run(st, []string{"version", "-buildinfo"}); code != 0 {
		t.Fatalf("Run(version -buildinfo) exit = %d, want 0 (out=%q)", code, out.String())
	}
	if !strings.Contains(out.String(), "commit: deadbeefcafe") {
		t.Errorf("missing stamped commit in:\n%s", out.String())
	}
}
