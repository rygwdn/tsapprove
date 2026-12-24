package privs

import (
	"errors"
	"testing"
)

// withUIDs swaps the uid source for the duration of the test.
func withUIDs(t *testing.T, ruid, euid int) {
	t.Helper()
	old := CurrentUIDs
	CurrentUIDs = func() (int, int) { return ruid, euid }
	t.Cleanup(func() { CurrentUIDs = old })
}

func TestRequireRoot(t *testing.T) {
	cases := []struct {
		name       string
		ruid, euid int
		wantErr    bool
		wantSetuid bool
	}{
		{"full root passes", 0, 0, false, false},
		{"plain user refused", 501, 501, true, false},
		{"setuid half-elevation refused", 501, 0, true, true},
		{"real root with odd euid impossible but refused anyway", 0, 501, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withUIDs(t, tc.ruid, tc.euid)
			err := RequireRoot("daemon")
			if (err != nil) != tc.wantErr {
				t.Fatalf("RequireRoot err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantSetuid != errors.Is(err, ErrSetuid) {
				t.Fatalf("ErrSetuid mismatch: err = %v", err)
			}
			if tc.wantSetuid {
				if err == nil || !contains(err.Error(), "setuid-style launch refused") {
					t.Fatalf("expected setuid wording, got %v", err)
				}
			}
		})
	}
}

func TestRequireNonRoot(t *testing.T) {
	cases := []struct {
		name       string
		ruid, euid int
		wantErr    bool
		wantSetuid bool
	}{
		{"plain user passes", 501, 501, false, false},
		{"root refused", 0, 0, true, false},
		{"setuid half-elevation refused", 501, 0, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withUIDs(t, tc.ruid, tc.euid)
			err := RequireNonRoot("sudo")
			if (err != nil) != tc.wantErr {
				t.Fatalf("RequireNonRoot err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantSetuid != errors.Is(err, ErrSetuid) {
				t.Fatalf("ErrSetuid mismatch: err = %v", err)
			}
		})
	}
}

func TestIsRoot(t *testing.T) {
	withUIDs(t, 0, 0)
	if !IsRoot() {
		t.Fatal("IsRoot() = false for full root")
	}
	withUIDs(t, 501, 0)
	if IsRoot() {
		t.Fatal("IsRoot() = true for setuid half-elevation")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
