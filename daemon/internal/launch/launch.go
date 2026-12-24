// Package launch verifies that a process was started by the platform's
// service manager, not by an arbitrary user shell.
//
// The `tsapprove daemon -service` mode is the one the staged launchd plist and
// systemd unit use. Before binding its socket it verifies the launch context:
// the root daemon's authority comes from the platform init (launchd on Darwin,
// systemd on Linux), so a copy of the binary run from an interactive shell
// should not silently act as the system service. This is defence in depth —
// the privilege gate (privs.RequireRoot) still has to pass first — and it is
// deliberately conservative: on any platform other than Darwin or Linux, or
// when the service-manager signature cannot be observed, the check fails
// closed.
//
// The check has no production override; tests inject the three inputs
// (GOOS, environment, parent pid) directly.
package launch

import (
	"fmt"
	"runtime"
)

// Verify is the pure predicate. goos selects the platform signature:
//
//   - darwin: launchd (pid 1) is the direct parent of every LaunchDaemon it
//     spawns; anything else was not started by launchd.
//   - linux: systemd sets INVOCATION_ID in the service's environment, and
//     services are parented by systemd (pid 1 on a normal host, or a systemd
//     user manager under --user). Either signature is accepted.
//
// Any other goos, or a missing signature, is an error.
func Verify(goos string, getenv func(string) string, ppid int) error {
	switch goos {
	case "darwin":
		if ppid != 1 {
			return fmt.Errorf("not launched by launchd (parent pid %d); use -service only from the launchd plist, or run the foreground mode without -service", ppid)
		}
		return nil
	case "linux":
		if getenv("INVOCATION_ID") != "" {
			return nil
		}
		if ppid != 1 {
			return fmt.Errorf("not launched by systemd (no INVOCATION_ID, parent pid %d); use -service only from the systemd unit, or run the foreground mode without -service", ppid)
		}
		return nil
	default:
		return fmt.Errorf("no platform service-manager check for %s; refusing -service", goos)
	}
}

// SelfGOOS, SelfGetenv and SelfPPID are the live inputs VerifySelf reads.
// Package vars so tests can pin them.
var (
	SelfGOOS   = runtime.GOOS
	SelfGetenv = func(k string) string { return envGetenv(k) }
	SelfPPID   = func() int { return ppidOfSelf() }
)

// VerifySelf runs Verify against this process's real launch context. It is
// the gate `daemon -service` calls before listening.
func VerifySelf() error {
	return Verify(SelfGOOS, SelfGetenv, SelfPPID())
}
