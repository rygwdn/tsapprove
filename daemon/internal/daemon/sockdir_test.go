package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckSocketDirModes(t *testing.T) {
	cases := []struct {
		perm os.FileMode
		ok   bool
	}{
		{0o700, true},
		{0o750, true}, // group may traverse to the 0660 socket, not write
		{0o770, false},
		{0o720, false},
		{0o701, false},
		{0o755, false},
	}
	for _, tc := range cases {
		dir := filepath.Join(t.TempDir(), "sock")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, tc.perm); err != nil {
			t.Fatal(err)
		}
		err := checkSocketDir(dir)
		if tc.ok && err != nil {
			t.Errorf("perm %04o: %v, want accepted", tc.perm, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("perm %04o: accepted, want rejected", tc.perm)
		}
	}
}
