package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/descope/virtualwebauthn"
)

// TestStateRoundTrip: the persisted synthetic credential must survive the
// save/load cycle enroll -> approve across helper invocations, private key
// included. This is the locally runnable part of the helper; the full
// socket round trip needs a root peer (scripts/root-e2e.sh in CI) or the
// daemon tests' in-process synthetic-root harness.
func TestStateRoundTrip(t *testing.T) {
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	path := filepath.Join(t.TempDir(), "helper-state.json")
	if err := saveState(path, helperState{Authenticator: auth, Credential: cred}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %v, %v; want 0600", fi.Mode(), err)
	}
	got, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Credential.ID, cred.ID) {
		t.Error("credential ID did not round-trip")
	}
	if !bytes.Equal(got.Credential.Key.Data, cred.Key.Data) {
		t.Error("credential key data did not round-trip")
	}
	// A reloaded key must still sign (ensureSigningKey re-imports from Data).
	sig, err := got.Credential.Key.Sign([]byte("root-e2e round trip"))
	if err != nil || len(sig) == 0 {
		t.Fatalf("reloaded key cannot sign: sig=%d bytes, err=%v", len(sig), err)
	}
	if len(got.Authenticator.Aaguid) != 16 {
		t.Error("authenticator did not round-trip")
	}
}

func TestLoadStateRejectsKeylessCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"credential":{"id":"AA=="}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(path); err == nil {
		t.Fatal("loadState accepted a state file without a credential key")
	}
}
