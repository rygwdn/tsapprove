package cli

import (
	"errors"
	"flag"
	"fmt"

	"tsapprove/internal/buildinfo"
)

// Version implements `version [-buildinfo]` (TSA-17 release provenance):
// the short form names the version and commit on one line; -buildinfo
// prints the full parseable provenance block (version, commit, dirty,
// date, build host, Go version, GOOS/GOARCH and the running binary's own
// SHA-256) from internal/buildinfo. Available on the single tsapprove
// binary, the deprecated tsapproved shim (via Run) and, through
// ui/app.Serve's flags, the UI.
func Version(st Streams, args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	full := fs.Bool("buildinfo", false, "print full build provenance (commit, dirty, date, build host, Go version, GOOS/GOARCH, binary SHA-256)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("version: unexpected argument " + fs.Arg(0))
	}
	info := buildinfo.Current()
	if *full {
		fmt.Fprint(st.Out, info.Format())
		return nil
	}
	fmt.Fprintf(st.Out, "%s %s (commit %s)\n", st.Prog, info.Version, info.Commit)
	return nil
}
