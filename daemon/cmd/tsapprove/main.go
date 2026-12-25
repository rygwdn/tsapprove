// Command tsapprove is the single root-aware tsapprove CLI (SPEC.md §6): one
// binary, privilege-separated subcommands.
//
//	tsapprove daemon  --config <file> [--service] [--dev]   root: the approval daemon
//	tsapprove setup   [--prefix <dir>] ...                   root: idempotent provisioning
//	tsapprove sudo    --reason <text> -- <argv...>           non-root: submit + wait
//	tsapprove ui      (tsapprove-ui flags)                   unprivileged: tailnet renderer
//	tsapprove submit|result|pending|ping|audit|bootstrap|config   the client verbs
//	tsapprove version [-buildinfo]                                release provenance
//
// Long options are spelled --kebab-case; the common ones carry a single-dash
// one-letter short alias (-c --config, -s --socket, -r --reason, -i --id,
// -w --wait, -d --cwd), and every legacy single-dash long spelling
// (-config, -socket, …) keeps working unchanged.
//
// privilege gates live in internal/privs (both real and effective uid) and
// internal/launch (platform service-manager launch context for
// `daemon -service`). The setup login helper uses a child-only credential
// drop; the executable itself is never setuid.
//
// Every subcommand's implementation lives in internal/cli (and internal/setup,
// ui/app); the deprecated tsapproved/tsapprove-ui binaries share the exact
// same code — there is no second copy of any protocol, policy or verification
// logic in this repo.
package main

import (
	"fmt"
	"os"

	"tsapprove/internal/cli"
	"tsapprove/ui/app"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) < 1 {
		usage()
		return 2
	}
	if args[0] == "__setup-login" {
		if err := cli.SetupLoginChild(); err != nil {
			fmt.Fprintln(os.Stderr, "tsapprove setup login helper:", err)
			return 1
		}
		return 0
	}
	st := cli.Streams{Out: os.Stdout, Err: os.Stderr, Prog: "tsapprove"}
	var exit int
	switch args[0] {
	case "daemon":
		exit = exitOf(st, cli.Daemon(st, args[1:]))
	case "setup":
		exit = exitOf(st, cli.Setup(st, args[1:]))
	case "sudo":
		code, err := cli.Sudo(st, args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "tsapprove sudo:", err)
		}
		exit = code
	case "ui":
		exit = uiServe(args[1:])
	case "run":
		// Compatibility alias for `daemon`, without the new gates' -dev
		// seam: `tsapprove run` keeps the legacy `tsapproved run`
		// behaviour and says so.
		fmt.Fprintln(os.Stderr, "tsapprove: `run` is the legacy alias; prefer `tsapprove daemon` (same daemon, plus the root and service gates)")
		exit = cli.Run(st, append([]string{"run"}, args[1:]...))
	case "submit", "result", "pending", "ping", "audit", "bootstrap", "config":
		exit = cli.Run(st, args)
	case "version":
		exit = exitOf(st, cli.Version(st, args[1:]))
	case "-version", "--version":
		exit = exitOf(st, cli.Version(st, args[1:]))
	case "-buildinfo", "--buildinfo":
		exit = exitOf(st, cli.Version(st, append([]string{"-buildinfo"}, args[1:]...)))
	case "help", "-h", "-help", "--help":
		usage()
	default:
		usage()
		return 2
	}
	return exit
}

// uiServe runs the tailnet UI subcommand. The UI is deliberately
// unprivileged (SPEC.md §1): tsnet is userspace, so nothing here needs root,
// and the root daemon keeps its no-network-listener property. The privilege
// claim is enforced negatively — refuse when the process is root, because a
// root-owned approval UI would concentrate the network renderer inside the
// executor's privilege.
func uiServe(args []string) int {
	uid, euid := os.Getuid(), os.Geteuid()
	if uid == 0 || euid == 0 {
		fmt.Fprintln(os.Stderr, "tsapprove ui: must not run as root (uid 0) — the approval UI is an unprivileged renderer over the daemon socket (SPEC.md §1); run it as the dedicated UI service account")
		return 1
	}
	if err := app.Serve(args); err != nil {
		fmt.Fprintln(os.Stderr, "tsapprove ui:", err)
		return 1
	}
	return 0
}

func exitOf(st cli.Streams, err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, st.Prog+":", err)
		return 1
	}
	return 0
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: tsapprove <daemon|setup|sudo|ui|submit|result|pending|ping|audit|bootstrap|config|version> [flags]

Long options are --kebab-case and common ones have short aliases:
  -c --config, -s --socket, -r --reason, -i --id, -w --wait, -d --cwd.
The legacy single-dash long spellings (-config, -socket, …) are still
accepted, so existing scripts and service definitions keep working.

  daemon   --config <file> [--service] [--dev]   root: run the approval daemon
  setup    [--prefix <dir>] [flags]               root: idempotent config/group/user/service provisioning
  sudo     --reason <text> -- <argv...>           non-root: submit the command and wait for the decision
  ui       --socket <path> --fqdn <name> ...       unprivileged: the tailnet approval page
  submit   --socket <path> --cwd <dir> --reason <text> -- <argv...>
  result   --socket <path> --id <hex> [--wait 30s]
  pending  --socket <path>
  ping     --socket <path>
  audit verify --config <file>
  bootstrap enroll --config <file>                open the one-time first-approver window
  config check --config <file>                    validate a config file and exit
  version [-buildinfo]                            print version; -buildinfo adds commit/dirty/date/host/Go/GOOS/GOARCH/binary SHA-256
`)
}
