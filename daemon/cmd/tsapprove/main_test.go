package main

// The dispatcher's help documents the flag convention: canonical long
// options are --kebab-case, common flags have single-dash one-letter short
// aliases, and the legacy single-dash long spellings stay accepted.

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func captureUsage(t *testing.T, args []string) (string, int) {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	code := run(args)
	os.Stderr = old
	w.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return buf.String(), code
}

// TestUsageDocumentsCanonicalFlagSpellings: help shows the --kebab-case long
// options, the one-letter short aliases for the common flags, and notes that
// the legacy single-dash long spellings remain accepted.
func TestUsageDocumentsCanonicalFlagSpellings(t *testing.T) {
	out, code := captureUsage(t, []string{})
	if code != 2 {
		t.Fatalf("no args: exit = %d, want 2", code)
	}
	for _, want := range []string{
		"--config <file> [--service] [--dev]",
		"--reason <text> -- <argv...>",
		"ui       --socket <path> --fqdn <name>",
		"submit   --socket <path> --cwd <dir> --reason <text>",
		"result   --socket <path> --id <hex> [--wait 30s]",
		"pending  --socket <path>",
		"audit verify --config <file>",
		"bootstrap enroll --config <file>",
		"config check --config <file>",
		"-c --config", // documented alias pair
		"-s --socket",
		"-r --reason",
		"-i --id",
		"-w --wait",
		"-d --cwd",
		"single-dash", // legacy compatibility note
	} {
		if !strings.Contains(out, want) {
			t.Errorf("usage must document %q:\n%s", want, out)
		}
	}
}

// TestHelpSubcommandStillWorks: `tsapprove help` keeps printing the usage
// and exits 0.
func TestHelpSubcommandStillWorks(t *testing.T) {
	out, code := captureUsage(t, []string{"help"})
	if code != 0 {
		t.Fatalf("help: exit = %d, want 0", code)
	}
	if !strings.Contains(out, "usage: tsapprove") {
		t.Fatalf("help must print the usage, got:\n%s", out)
	}
}
