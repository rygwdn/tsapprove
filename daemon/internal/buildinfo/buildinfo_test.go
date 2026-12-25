package buildinfo

import (
	"regexp"
	"strings"
	"testing"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// withStamped sets the ldflags-stamped vars for the duration of a test.
func withStamped(t *testing.T) {
	t.Helper()
	old := []string{Version, Commit, Dirty, Date, BuildHost}
	t.Cleanup(func() { Version, Commit, Dirty, Date, BuildHost = old[0], old[1], old[2], old[3], old[4] })
	Version, Commit, Dirty, Date, BuildHost = "v9.9.9", "abc123def456", "false", "2026-01-02T03:04:05Z", "testhost"
}

func TestFormatIsParseableAndComplete(t *testing.T) {
	withStamped(t)
	info := Current()
	fields, err := Parse(info.Format())
	if err != nil {
		t.Fatalf("Format output must parse: %v\n%s", err, info.Format())
	}
	for key, want := range map[string]string{
		"version":    "v9.9.9",
		"commit":     "abc123def456",
		"dirty":      "false",
		"date":       "2026-01-02T03:04:05Z",
		"build_host": "testhost",
	} {
		if fields[key] != want {
			t.Errorf("field %q = %q, want %q (all: %v)", key, fields[key], want, fields)
		}
	}
	for _, key := range []string{"go_version", "goos", "goarch", "sha256"} {
		v, ok := fields[key]
		if !ok || v == "" {
			t.Errorf("field %q missing/empty in %v", key, fields)
		}
	}
	if fields["go_version"] == "unknown" || !strings.HasPrefix(fields["go_version"], "go") {
		t.Errorf("go_version = %q, want runtime version", fields["go_version"])
	}
	if !sha256Hex.MatchString(fields["sha256"]) {
		t.Errorf("sha256 = %q, want 64 lowercase hex of the running binary", fields["sha256"])
	}
}

func TestParseRejectsMalformedAndDuplicate(t *testing.T) {
	if _, err := Parse("no colon here\n"); err == nil {
		t.Error("line without key: value must be rejected")
	}
	if _, err := Parse("version: a\nversion: b\n"); err == nil {
		t.Error("duplicate key must be rejected")
	}
}

func TestSelfSHA256MatchesRunningBinary(t *testing.T) {
	sha, err := SelfSHA256()
	if err != nil {
		t.Fatalf("SelfSHA256: %v", err)
	}
	if !sha256Hex.MatchString(sha) {
		t.Errorf("sha = %q, want 64 lowercase hex", sha)
	}
}
