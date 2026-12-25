// Package buildinfo carries release provenance stamped at link time with
// -ldflags -X (SPEC.md §6 "Release provenance", TSA-17):
//
//	go build -trimpath -ldflags \
//	  "-X tsapprove/internal/buildinfo.Version=v1.2.3 \
//	   -X tsapprove/internal/buildinfo.Commit=<40-hex> \
//	   -X tsapprove/internal/buildinfo.Dirty=false \
//	   -X tsapprove/internal/buildinfo.Date=2026-01-02T03:04:05Z \
//	   -X tsapprove/internal/buildinfo.BuildHost=<host>"
//
// Both Go modules stamp this one package: the daemon module binaries
// (tsapprove, tsapproved) and the UI module binary (tsapprove-ui, whose
// import path tsapprove/ui/cmd/tsapprove-ui sits under the tsapprove tree
// the internal rule allows). Unstamped development builds keep the
// "dev"/"unknown" defaults below, so provenance is never fabricated.
package buildinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

// Link-time stamped provenance. Dirty is the string "true"/"false" (or
// "unknown" when unstamped) rather than a bool so an unstamped build says
// so instead of claiming a clean tree it never checked.
var (
	Version   = "dev"
	Commit    = "unknown"
	Dirty     = "unknown"
	Date      = "unknown"
	BuildHost = "unknown"
)

// Info is one binary's provenance: the stamped fields plus facts about the
// toolchain and platform that built it and the running binary itself.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Dirty     string `json:"dirty"`
	Date      string `json:"date"` // RFC 3339 UTC build timestamp
	BuildHost string `json:"build_host"`
	GoVersion string `json:"go_version"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	SHA256    string `json:"sha256"` // hex SHA-256 of the running executable
}

// Current snapshots the stamped values and fills in the runtime facts. The
// SHA-256 is computed over the running executable; on any read failure it
// degrades to "unknown" rather than aborting a version query.
func Current() Info {
	info := Info{
		Version:   orUnknown(Version),
		Commit:    orUnknown(Commit),
		Dirty:     orUnknown(Dirty),
		Date:      orUnknown(Date),
		BuildHost: orUnknown(BuildHost),
		GoVersion: runtime.Version(),
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		SHA256:    "unknown",
	}
	if sha, err := SelfSHA256(); err == nil {
		info.SHA256 = sha
	}
	return info
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

// SelfSHA256 hashes the running executable file.
func SelfSHA256() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Format renders the provenance as one `key: value` line per field, in a
// fixed order — the stable, parseable surface `version -buildinfo` prints
// (the inverse is Parse).
func (info Info) Format() string {
	lines := []string{
		"version: " + info.Version,
		"commit: " + info.Commit,
		"dirty: " + info.Dirty,
		"date: " + info.Date,
		"build_host: " + info.BuildHost,
		"go_version: " + info.GoVersion,
		"goos: " + info.GOOS,
		"goarch: " + info.GOARCH,
		"sha256: " + info.SHA256,
	}
	return strings.Join(lines, "\n") + "\n"
}

// Parse reads Format output back into fields. Blank lines are skipped;
// any other malformed or duplicate line is an error, so a truncated or
// edited dump fails loudly instead of parsing partially.
func Parse(s string) (map[string]string, error) {
	fields := make(map[string]string)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ": ")
		if !ok || key == "" {
			return nil, fmt.Errorf("buildinfo: malformed line %q (want 'key: value')", line)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("buildinfo: duplicate key %q", key)
		}
		fields[key] = value
	}
	return fields, nil
}
