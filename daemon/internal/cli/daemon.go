package cli

import (
	"errors"
	"flag"
	"fmt"

	"tsapprove/internal/launch"
	"tsapprove/internal/privs"
)

// cli.Run lives in this package.

// LaunchCheck is the platform-init verification `daemon -service` performs
// before binding its socket. A package var so tests can pin it; production
// code must not reassign it.
var LaunchCheck = launch.VerifySelf

// Daemon is the single binary's `tsapprove daemon` subcommand: the same root
// approval daemon as `tsapproved run`, behind the single-binary privilege
// gates (SPEC.md §1, §6):
//
//   - root is required: real uid AND effective uid must be 0 (a setuid-style
//     half elevation is refused — see the privs package);
//   - `-dev` is the unprivileged staging seam for tests and local exercise;
//     it never performs root-only behaviour and says so loudly;
//   - `-service` additionally verifies the process was launched by the
//     platform service manager (launchd on Darwin, systemd on Linux) before
//     it touches the socket, so a root shell copy of the binary cannot pose
//     as the system service.
//
// The gates come before any config load or file access: a non-root `tsapprove
// daemon` without -dev is refused before it learns anything from the config.
func Daemon(st Streams, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	configPath := strFlag(fs, "config", "c", "", "config.toml path")
	service := fs.Bool("service", false, "service-manager launch (launchd/systemd): verify the launch context before listening")
	dev := fs.Bool("dev", false, "unprivileged staging seam: allow running without root for local tests and prefix staging")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("daemon: --config is required")
	}
	if !*dev {
		if err := privs.RequireRoot(st.Prog + " daemon"); err != nil {
			return fmt.Errorf("%w (for unprivileged staging or tests, use --dev)", err)
		}
	} else if !privs.IsRoot() {
		fmt.Fprintln(st.Err, st.Prog+": warning: -dev unprivileged daemon — staging/test seam only; it cannot approve anything and owns nothing but its own prefix")
	}
	if *service {
		if err := LaunchCheck(); err != nil {
			return fmt.Errorf("daemon: -service: %w", err)
		}
	}
	// Translate to the shared run implementation exactly as the legacy
	// `tsapproved run` did (same flags, same daemon); the -dev and -service
	// gates above have already been enforced and are not re-parsed by it.
	// Run returns the process exit code; a nonzero one is reported as an
	// error here so the dispatcher's exit path stays simple.
	runArgs := []string{"run", "-config", *configPath}
	if code := Run(st, runArgs); code != 0 {
		return fmt.Errorf("daemon: run exited with status %d", code)
	}
	return nil
}
