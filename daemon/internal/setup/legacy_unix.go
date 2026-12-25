//go:build darwin || linux

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// legacyRootOwned walks dir without following symlinks and returns the
// relative paths of entries still owned by root. Those are the leftovers of an
// interrupted setup from before the UI account owned the state tree: the old
// flow ran the tsnet login as root and then chowned the directory recursively,
// so a run interrupted in between leaves root-owned files the unprivileged UI
// account can neither read nor replace.
//
// A symlink anywhere in the tree is refused rather than traversed: setup will
// not chown through one, and its presence means the directory is not a plain
// tsnet state tree.
func legacyRootOwned(dir string) ([]string, error) {
	if _, err := os.Lstat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		fi, err := d.Info() // lstat: WalkDir never follows symlinks
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("setup: %s contains a symlink (%s); refusing to examine state through it — inspect the directory", dir, p)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("setup: cannot read ownership of %s", p)
		}
		if st.Uid == 0 {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
