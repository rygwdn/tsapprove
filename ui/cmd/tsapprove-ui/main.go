// Command tsapprove-ui is deprecated: the single tsapprove binary ships the
// same UI as its `ui` subcommand (see ui/app/serve.go). This wrapper keeps
// the old binary working unchanged for existing service definitions while
// the migration to `tsapprove ui` happens.
package main

import (
	"fmt"
	"os"

	"tsapprove/ui/app"
)

func main() {
	fmt.Fprintln(os.Stderr, "tsapprove-ui: deprecated — use `tsapprove ui` (same binary ships both; identical flags)")
	if err := app.Serve(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tsapprove-ui:", err)
		os.Exit(1)
	}
}
