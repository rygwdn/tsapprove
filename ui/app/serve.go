// Serve runs the tailnet approval UI: it is the old tsapprove-ui main body,
// moved into package app so the single `tsapprove` binary (`ui` subcommand)
// and the deprecated `tsapprove-ui` binary share the exact same wiring with
// no duplicated tsnet/flag code.
//
// It embeds a tsnet.Server tagged from config (tag:tsapprove-web), terminates
// TLS on :443 with the node's *.ts.net certificate, and is a thin renderer
// over the daemon's unix socket: admission per connection via WhoIs, then
// pages whose every decision is the daemon's. It has no root, no cookies, no
// sessions, and cannot execute anything.
//
// tsnet is constructed and compiled here and in the tests, but never STARTED
// against a live tailnet in tests — starting it enrolls a node and needs an
// auth key (do it deliberately, from a terminal, when the operator is ready).
//
//	tsapprove ui --socket /run/tsapprove/control.sock \\
//	  --fqdn approve.<tailnet>.ts.net --state-dir /var/lib/tsapprove-ui \\
//	  --policy-identities approver@example.org
//
// --setup runs the SSH-interactive first-time setup over the same process and
// the same persistent node state dir: it registers this host on the tailnet
// (the operator opens the Tailscale sign-in link on their own phone, and
// approves the device in the admin console if it is pending), verifies the
// observed DNS name equals --fqdn exactly, then serves as usual and prints
// the exact next command — the existing root-only, tty-only
// `tsapprove bootstrap enroll` — for the operator to run in a second SSH
// window. That command owns the one-time bootstrap window and its
// print-once URL; this flow never reimplements its secret handling.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tailscale.com/tsnet"

	"tsapprove/internal/buildinfo"
)

// Serve parses args (the flags the staged service definition passes) and
// runs until the process is signalled or the listener fails. Long options
// are --kebab-case (the legacy single-dash spellings stay accepted); the
// common daemon-socket flag carries the -s short alias.
func Serve(args []string) error {
	fs := flag.NewFlagSet("tsapprove-ui", flag.ContinueOnError)
	socket := fs.String("socket", DefaultDaemonSocket, "daemon control socket (absolute path)")
	fs.StringVar(socket, "s", DefaultDaemonSocket, "daemon control socket (short: -s)")
	fqdn := fs.String("fqdn", "", "this host's full *.ts.net name (rp_id and origin are derived from it)")
	tag := fs.String("tag", DefaultTag, "tsnet node tag")
	stateDir := fs.String("state-dir", "", "tsnet state dir (0700)")
	listen := fs.String("listen", DefaultAddr, "TLS listen address on the tailnet interface")
	capName := fs.String("cap", DefaultCapName, "app capability the grant hands out")
	role := fs.String("required-role", DefaultRequiredRole, "capability role required to act")
	identities := fs.String("policy-identities", "", "comma-separated identities admitted by policy (empty = no-identity fresh setup: nobody is admitted by policy and the first approver enrolls through the one-time capability-gated bootstrap window)")
	tags := fs.String("policy-tags", "", "comma-separated tags admitted by policy")
	devices := fs.String("policy-devices", "", "comma-separated node stable IDs admitted by policy")
	setup := fs.Bool("setup", false, "first-time SSH-interactive setup: register this node on the tailnet (sign-in link on the operator's phone), verify the FQDN, then serve and print the bootstrap handoff")
	buildinfoFlag := fs.Bool("buildinfo", false, "print full build provenance (version, commit, dirty, date, build host, Go version, GOOS/GOARCH, binary SHA-256) and exit")
	versionFlag := fs.Bool("version", false, "print the version and build commit and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *buildinfoFlag {
		fmt.Fprint(os.Stdout, buildinfo.Current().Format())
		return nil
	}
	if *versionFlag {
		info := buildinfo.Current()
		fmt.Fprintf(os.Stdout, "tsapprove-ui %s (commit %s)\n", info.Version, info.Commit)
		return nil
	}

	cfg := Config{
		SocketPath: *socket,
		FQDN:       *fqdn,
		Tag:        *tag,
		StateDir:   *stateDir,
		Addr:       *listen,
		CapName:    *capName,
		Policy: Policy{
			RequiredRole: *role,
			Identities:   splitList(*identities),
			Tags:         splitList(*tags),
			Devices:      splitList(*devices),
		},
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	// tsnet node: tagged, TLS from the node's own *.ts.net certificate.
	srv := &tsnet.Server{
		Hostname:      ShortName(cfg.FQDN),
		Dir:           cfg.StateDir,
		AdvertiseTags: []string{cfg.Tag},
		UserLogf:      logfUser,
	}
	defer srv.Close()

	// --setup: SSH-interactive node registration on the SAME process and the
	// SAME persistent state dir the serving process will use, so the URL the
	// operator is about to open stays usable and a retry reuses the node
	// identity instead of enrolling a new one. Uses the official tsnet
	// local API only (StartLoginInteractive + IPN-bus watch).
	if *setup {
		setupCtx, setupCancel := context.WithTimeout(context.Background(), SetupTimeoutDefault)
		lc0, err := srv.LocalClient() // starts the node; NeedsLogin triggers the login machinery
		if err != nil {
			setupCancel()
			return fmt.Errorf("LocalClient: %w", err)
		}
		if err := RegisterInteractive(setupCtx, NewRegistrationClient(lc0), cfg.FQDN, os.Stdout, logfUser); err != nil {
			setupCancel()
			return err
		}
		setupCancel()
	}

	// ListenTLS starts the node: from here on this process IS a tailnet node.
	// This is the one deliberate, operator-initiated enrollment point.
	ln, err := srv.ListenTLS("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("ListenTLS: %w", err)
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	lc, err := srv.LocalClient()
	if err != nil {
		return fmt.Errorf("LocalClient: %w", err)
	}
	// Admission fails closed without this node's own StableID (the
	// self-connection rule of SPEC.md §2).
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	selfID := ""
	if st.Self != nil {
		// PeerStatus.ID is the node's StableNodeID (tailcfg).
		selfID = string(st.Self.ID)
	}
	if selfID == "" {
		return errors.New("the local node has no stable ID; refusing to serve")
	}

	handler, err := NewHandler(cfg, NewClient(cfg.SocketPath), lc, selfID, nil)
	if err != nil {
		return err
	}

	go handler.NotifyLoop(ctx)

	logfUser("serving https://%s%s (rp_id %s, origin %s)", cfg.FQDN, cfg.Addr, cfg.RPID(), cfg.Origin())

	if *setup {
		fmt.Printf(`Node %s is registered and serving.

Next: the first-approver bootstrap. In a SECOND SSH window on this host,
as root, run:

  %s

That command opens the one-time bootstrap window and prints its URL
exactly once, on that terminal. This window keeps serving; do not close
it until the bootstrap is done.
`, cfg.FQDN, BootstrapHandoff)
	}

	s := &http.Server{
		Handler:           handler.Mux(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errC := make(chan error, 1)
	go func() { errC <- s.Serve(ln) }()
	select {
	case err := <-errC:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
		return nil
	}
}

// ShortName turns "approve.tail1234.ts.net" into the tsnet Hostname
// "approve" (the tailnet suffix is added by control). Exported because the
// single binary's setup flow constructs the same node the same way.
func ShortName(fqdn string) string {
	name := strings.TrimSuffix(fqdn, ".ts.net")
	if i := strings.IndexByte(name, '.'); i > 0 {
		name = name[:i]
	}
	return name
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func logfUser(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "tsapprove-ui: "+format+"\n", args...)
}
