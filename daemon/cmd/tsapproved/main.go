// Command tsapproved is the M2 daemon and its local client — deprecated.
//
// The single tsapprove binary now carries the same daemon as
// `tsapprove daemon` (plus the root and platform-service gates) and the same
// client verbs. This binary remains as a compatibility shim with unchanged
// behaviour for existing service definitions and scripts; its
// implementations are the shared internal/cli package, so there is no second
// copy of any logic.
//
//	tsapproved run -config /usr/local/etc/tsapprove/config.toml
//	tsapproved submit -socket ... -cwd /srv -reason "why" -- /usr/bin/apt-get upgrade -y
//	tsapproved result -socket ... -id <hex> -wait 30s
//	tsapproved pending -socket ...
//	tsapproved audit verify -config ...
//
// Enrollment is driven by the web UI (a WebAuthn ceremony needs a browser).
package main

import (
	"fmt"
	"os"

	"tsapprove/internal/cli"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] != "config" && os.Args[1] != "audit" {
		fmt.Fprintln(os.Stderr, "tsapproved: deprecated — the same daemon is `tsapprove daemon`, the same client verbs are on the single tsapprove binary (this shim keeps the old behaviour unchanged)")
	}
	os.Exit(cli.Run(cli.Streams{Out: os.Stdout, Err: os.Stderr, Prog: "tsapproved"}, os.Args[1:]))
}
