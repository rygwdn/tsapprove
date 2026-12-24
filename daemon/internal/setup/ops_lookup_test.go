//go:build darwin

package setup

import "testing"

// TestDarwinLookupUnknownIsNotAnError: os/user's not-found sentinels are
// string types, so the old errors.Is(err, UnknownGroupError("")) never
// matched and setup failed with "unknown group" instead of creating it.
func TestDarwinLookupUnknownIsNotAnError(t *testing.T) {
	const name = "tsapprove-test-nonexistent-zz"
	if _, ok, err := (DarwinOps{}).LookupGroup(name); err != nil || ok {
		t.Fatalf("LookupGroup(%q) = ok %v, err %v; want ok=false, err=nil", name, ok, err)
	}
	if _, _, ok, err := (DarwinOps{}).LookupUser(name); err != nil || ok {
		t.Fatalf("LookupUser(%q) = ok %v, err %v; want ok=false, err=nil", name, ok, err)
	}
}
