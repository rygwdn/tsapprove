// Package privs holds the single-binary CLI's privilege gates.
//
// The three requested surfaces have deliberately unequal requirements
// (SPEC.md §1, §6): `daemon` and `setup` require root, `sudo` requires a
// non-root user. Every gate checks BOTH the real and the effective uid:
// a launch where euid==0 but ruid!=0 is a setuid-style half elevation and is
// refused. tsapprove ships no setuid bits and never relies on them — root
// arrival is trusted only from the platform service manager (see the launch
// package) or a direct root shell.
//
// The uid reads go through CurrentUIDs so tests can exercise every branch
// without actually becoming root.
package privs

import (
	"errors"
	"fmt"
	"os"
)

// CurrentUIDs returns (real uid, effective uid). A package var so tests can
// swap it; production code must not reassign it.
var CurrentUIDs = func() (ruid, euid int) { return os.Getuid(), os.Geteuid() }

// ErrSetuid is returned for a half-elevated launch (elevated effective uid
// over a non-root real uid). Callers may compare with errors.Is.
var ErrSetuid = errors.New("setuid-style launch refused")

// RequireRoot is the gate for `tsapprove daemon` and `tsapprove setup`.
// It passes only when the process really runs as root: real uid 0 AND
// effective uid 0.
func RequireRoot(name string) error {
	ruid, euid := CurrentUIDs()
	switch {
	case ruid != 0 && euid == 0:
		return fmt.Errorf("%s: running as effective uid 0 but real uid %d — %w: run this command as root (via the platform service manager or a root shell), not through a setuid-style elevation", name, ruid, ErrSetuid)
	case euid != 0:
		return fmt.Errorf("%s: requires root (current euid %d, uid %d)", name, euid, ruid)
	default:
		return nil
	}
}

// RequireNonRoot is the gate for `tsapprove sudo`. It refuses every root-ish
// launch: root has nothing to approve, and a setuid-style elevation is not a
// non-root caller.
func RequireNonRoot(name string) error {
	ruid, euid := CurrentUIDs()
	switch {
	case ruid == 0 && euid == 0:
		return fmt.Errorf("%s: must not run as root — there is nothing to approve; run it as an unprivileged user", name)
	case ruid == 0 || euid == 0:
		return fmt.Errorf("%s: half-elevated launch (uid %d, euid %d) — %w", name, ruid, euid, ErrSetuid)
	default:
		return nil
	}
}

// IsRoot reports whether the process is fully root (both uids 0). Used for
// behaviour that forks on privilege without gating it (e.g. the daemon's
// socket ownership, which already checks this itself).
func IsRoot() bool {
	ruid, euid := CurrentUIDs()
	return ruid == 0 && euid == 0
}
