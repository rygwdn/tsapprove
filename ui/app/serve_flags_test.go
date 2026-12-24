package app

// Flag-spelling convention for the UI subcommand: the canonical long options
// are --kebab-case, the common daemon-socket flag carries the -s short
// alias, and every legacy single-dash long spelling keeps working.

import (
	"strings"
	"testing"
)

// serveValidationError runs Serve just far enough to prove the flags parsed:
// with a socket but no FQDN the run must fail in config validation (before
// any tsnet contact), never with a flag-parse error.
func serveValidationError(t *testing.T, args ...string) error {
	t.Helper()
	err := Serve(args)
	if err == nil {
		t.Fatalf("Serve(%v): want a validation error, got nil", args)
	}
	return err
}

// TestServeSocketShortAlias: `tsapprove ui -s <path>` parses like --socket.
func TestServeSocketShortAlias(t *testing.T) {
	err := serveValidationError(t, "-s", "/run/tsapprove/control.sock")
	if !strings.Contains(err.Error(), "fqdn is required") {
		t.Fatalf("-s must parse as --socket (want the fqdn validation error), got %v", err)
	}
}

// TestServeDoubleDashLongAndLegacySpellings: --kebab-case (canonical) and
// the legacy single-dash long spelling are both accepted.
func TestServeDoubleDashLongAndLegacySpellings(t *testing.T) {
	for _, flag := range []string{"--socket", "-socket"} {
		err := serveValidationError(t, flag, "/run/tsapprove/control.sock")
		if !strings.Contains(err.Error(), "fqdn is required") {
			t.Fatalf("%s must reach config validation, got %v", flag, err)
		}
	}
}
