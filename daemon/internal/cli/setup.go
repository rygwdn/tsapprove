package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"

	"tsapprove/internal/daemon"
	"tsapprove/internal/privs"
	"tsapprove/internal/setup"
	"tsapprove/ui/app"
)

// Setup is the single binary's `tsapprove setup` subcommand: the explicit,
// idempotent first-time provisioning flow (SPEC.md §4.2). It is root-only,
// except for the --dev staging seam, which stages into a --prefix with the
// NoopOps adapter (no system changes) and refuses --apply.
//
// Modes:
//
//   - A root system install (no -prefix) APPLIES BY DEFAULT: the system
//     operations (group, UI service account, service registration) happen
//     without requiring --apply, which remains accepted as the explicit
//     spelling of the default. The old "write the files but change nothing
//     else" middle mode is gone — it left a host that looked configured but
//     had no group, no account and no running daemon.
//   - --dry-run (alias --check) is the truly read-only preview: it validates
//     the plan, reports what exists and what a real run would do, and writes
//     nothing — no files, no group, no user, no service registration.
//   - -prefix staging (with or without -dev) never performs system
//     operations unless --apply is passed explicitly, exactly as before.
//
// The paths setup writes are its own fixed install constants (or the staging
// prefix), never an arbitrary operator-chosen target: --bin and
// --ui-state-dir only select among the absolute, reviewed locations recorded
// in the generated service definitions.
func Setup(st Streams, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	prefix := fs.String("prefix", "", "stage everything under this absolute prefix instead of the system paths (temp-prefix staging; no system changes)")
	bin := fs.String("bin", "", "absolute path of the installed tsapprove binary recorded in the generated files (default: the install constant)")
	group := fs.String("group", setup.DefaultGroupName, "socket/approver group")
	groupGID := fs.Uint64("group-gid", 0, "pin the numeric gid recorded in the config (staging seam; 0 = resolve or create the group)")
	uiUser := fs.String("ui-user", "", "dedicated unprivileged UI service account (default "+setup.DefaultUIUserName+", '' disables user provisioning)")
	uiStateDir := fs.String("ui-state-dir", "", "absolute tsnet node state dir (default: the install constant; persistent — preserves the node identity)")
	fqdn := fs.String("fqdn", "", "explicit override: this host's full *.ts.net name (default: derived from the Tailscale login when a short NAME is given)")
	name := fs.String("name", "", "the host's short tsnet Hostname (default: the positional NAME)")
	hostID := fs.String("host-stable-id", "", "explicit override: this host's tailnet node stable ID, 64 hex characters (default: captured from the login)")
	identities := fs.String("policy-identities", "", "explicit override: comma-separated tailnet identities admitted as approvers (default: the login's authenticated user)")
	apply := fs.Bool("apply", false, "perform the system operations (group, UI service account, service registration) — the default for a root system install; never in a staging run")
	login := fs.Bool("login", false, "force interactive Tailscale registration now; setup runs tsnet under the dedicated UI account")
	force := fs.Bool("force", false, "overwrite existing files whose content differs")
	dev := fs.Bool("dev", false, "unprivileged staging seam: stage into -prefix with no system changes")
	relaxed := fs.Bool("relaxed-units", false, "generate the RELAXED Linux service profile: drops ProtectSystem/ReadWritePaths/PrivateTmp/RestrictAddressFamilies (trade-off documented in SPEC §4) so the services load on hosts where the strict sandbox breaks them")
	var dryRun bool
	fs.BoolVar(&dryRun, "dry-run", false, "truly read-only check: validate the plan and report what a run would do; no files are written and no system operations are performed")
	fs.BoolVar(&dryRun, "check", false, "alias for -dry-run")
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	shortName := *name
	if rest := fs.Args(); len(rest) > 0 {
		if len(rest) > 1 {
			return errors.New("setup: expected at most one positional NAME (the short tsnet Hostname)")
		}
		if shortName != "" && rest[0] != shortName {
			return fmt.Errorf("setup: positional NAME %q and --name %q disagree", rest[0], shortName)
		}
		shortName = rest[0]
	}
	if shortName != "" && strings.Contains(shortName, ".") {
		return fmt.Errorf("setup: %q looks like a full name; pass it with --fqdn, or the short name only", shortName)
	}
	if dryRun && *apply {
		return errors.New("setup: --dry-run/--check is a read-only check; drop --apply (a real root system run applies by default)")
	}
	if !*dev {
		if err := privs.RequireRoot(st.Prog + " setup"); err != nil {
			return fmt.Errorf("%w (for unprivileged prefix staging, use -dev -prefix <dir>; for a read-only check, run as root with --dry-run)", err)
		}
	} else if !privs.IsRoot() {
		if *prefix == "" {
			return errors.New("setup --dev: an unprivileged run must stage into an explicit --prefix")
		}
		fmt.Fprintln(st.Err, st.Prog+": warning: -dev staging run — no system changes will be made")
	}
	// A root system install applies by default: --apply is the explicit
	// spelling, not an extra step. Prefix staging (and -dev) keeps the old
	// explicit --apply contract — a prefix run registering real services
	// would be a surprising default.
	applySystem := *apply
	if !*dev && *prefix == "" && !dryRun {
		if !applySystem {
			fmt.Fprintln(st.Err, st.Prog+": note: a root system install applies the system operations by default (--apply is implied) — this run will change the system; pass --dry-run for a read-only check")
		}
		applySystem = true
	}
	plan := setup.Plan{
		Prefix:           *prefix,
		BinPath:          *bin,
		Group:            *group,
		GroupGID:         uint32(*groupGID),
		UIUser:           *uiUser,
		UIStateDir:       *uiStateDir,
		FQDN:             *fqdn,
		Name:             shortName,
		HostStableID:     *hostID,
		PolicyIdentities: splitList(*identities),
		ApplySystem:      applySystem,
		Operator:         os.Getenv("SUDO_USER"),
		DoLogin:          *login,
		Force:            *force,
		Dev:              *dev,
		RelaxedUnits:     *relaxed,
	}
	if dryRun {
		return checkSetup(st, plan, setupOps())
	}
	var ops setup.Ops = setupOps()
	if *dev {
		ops = setup.NoopOps{}
	}
	res, err := runSetup(plan, ops, loginImpl, bootstrapImpl, st.Out)
	if err != nil {
		return err
	}
	if len(res.Written) > 0 {
		fmt.Fprintln(st.Out, "wrote:")
		for _, w := range res.Written {
			fmt.Fprintln(st.Out, "  "+w)
		}
	}
	if len(res.Left) > 0 {
		fmt.Fprintln(st.Out, "left unchanged (idempotent):")
		for _, l := range res.Left {
			fmt.Fprintln(st.Out, "  "+l)
		}
	}
	if len(res.System) > 0 {
		fmt.Fprintln(st.Out, "system changes (--apply):")
		for _, s := range res.System {
			fmt.Fprintln(st.Out, "  "+s)
		}
	}
	return nil
}

// runSetup is the seam the real provisioning run goes through (setup.Run); a
// package var so tests can capture the plan and exercise Setup's flag/mode
// handling without touching the system. Production code must not reassign it.
var runSetup = setup.Run

// setupOps supplies the platform Ops adapter for both the applying run and
// the --dry-run check; a package var so tests substitute a recording fake
// (no system contact). Production code must not reassign it.
var setupOps = realOps

// splitList parses a comma-separated flag value.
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

// loginImpl is the real Tailscale registration: it constructs the tsnet
// server exactly as the `ui` subcommand does (same hostname derivation, same
// tag, same persistent state dir), drives app.RegisterInteractive /
// app.RegisterInteractiveDerive, and reads the node's identity back from the
// local API status:
//
//   - FQDN: the node's observed DNS name (Status.Self.DNSName, trailing dot
//     stripped) — control assigns "<host>.<tailnet>.ts.net" from the tsnet
//     Hostname, so in short-name mode it is observed, never assumed;
//   - StableID: Status.Self.ID (64 hex), the same field the UI's admission
//     uses as the self-connection ID — recorded in the generated config, the
//     daemon binds it into every statement and must never run with the
//     zeroed value;
//   - Identity: the tailnet login name of the human who performed the
//     sign-in. Self.UserID on a tagged node can be 0/unset, but
//     StatusWithoutPeers always includes the self user's profile in
//     Status.User (tailscale/tailscale#19894), whose LoginName is the node
//     owner's login; lc.UserProfile is the LocalAPI fallback. When nothing
//     reliable comes back, Identity stays "" and setup fails closed — it
//     never writes an empty policy, and -policy-identities is the explicit
//     override.
//
// Re-running resumes the saved node identity; a mismatched state dir is
// refused loudly (both the UI seam and setup's own FQDN check).
//
// The sign-in link is printed once by the registration seam to stdout; no
// secret is passed in argv, logged, or stored. Root setup starts a child under
// the dedicated UI account; all tsnet state access happens in that child.
func loginImpl(p setup.Plan, uiStateDir string) (setup.LoginResult, error) {
	if p.UIUID == 0 || p.UIGID == 0 {
		return setup.LoginResult{}, errors.New("setup: UI account must be provisioned before tsnet login")
	}
	return runLoginAsUIUser(p, uiStateDir)
}

func loginImplCore(p setup.Plan, uiStateDir string) (setup.LoginResult, error) {
	hostname := p.Name
	if hostname == "" {
		hostname = app.ShortName(p.FQDN)
	}
	var lastLog string
	srv := &tsnet.Server{
		Hostname:      hostname,
		Dir:           uiStateDir,
		AdvertiseTags: []string{app.DefaultTag},
		UserLogf: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			if strings.Contains(msg, "To start this tsnet server") {
				return // the sign-in link is printed once by RegisterInteractive
			}
			if msg == lastLog {
				return // tsnet repeats the same status line every second
			}
			lastLog = msg
			fmt.Fprintf(os.Stderr, "tsapprove setup: %s\n", msg)
		},
	}
	defer srv.Close()
	lc, err := srv.LocalClient() // starts the node; NeedsLogin triggers the login machinery
	if err != nil {
		return setup.LoginResult{}, fmt.Errorf("setup: LocalClient: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, app.SetupTimeoutDefault)
	defer cancel()
	rc := app.NewRegistrationClient(lc)
	observed := p.FQDN
	if observed == "" {
		// Short-name mode: the FQDN is unknown until control assigns it;
		// the registration must run through the derive seam, which returns
		// the observed name instead of verifying a preset one.
		observed, err = app.RegisterInteractiveDerive(ctx, rc, os.Stdout, nil)
		if err != nil {
			return setup.LoginResult{}, err
		}
	} else if err := app.RegisterInteractive(ctx, rc, observed, os.Stdout, nil); err != nil {
		return setup.LoginResult{}, err
	}
	// The node is Running with a DNS name; read back its stable ID and the
	// authenticated user from the local API status.
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return setup.LoginResult{}, fmt.Errorf("setup: status after login: %w", err)
	}
	if st.Self == nil || st.Self.ID == "" {
		return setup.LoginResult{}, errors.New("setup: node has no stable ID after a successful login")
	}
	res := setup.LoginResult{
		FQDN:     observed,
		StableID: hostStableID(string(st.Self.ID)),
		Identity: approverIdentity(lc, st),
	}
	if p.FQDN == "" && p.Name != "" {
		// Cross-check the observed name against the requested short name
		// (setup re-checks, but a clear local message is worth it).
		if app.ShortName(res.FQDN) != p.Name {
			return setup.LoginResult{}, fmt.Errorf("setup: the node registered as %q, whose short name %q does not match the requested %q", res.FQDN, app.ShortName(res.FQDN), p.Name)
		}
	}
	return res, nil
}

// hostStableID maps Tailscale's StableNodeID (an opaque short string such as
// "nEWB6iTQK611CNTRL") to the 32-byte hex host_stable_id the daemon binds
// into every statement: SHA-256 of the stable node ID string.
func hostStableID(nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return hex.EncodeToString(sum[:])
}

// approverIdentity resolves the human who performed the sign-in:
// StatusWithoutPeers guarantees the self user's profile in Status.User
// (tailscale#19894) — the netmap UserProfiles entry for the node's owner
// (tailcfg.Node.User stays the creating user even for tagged nodes). The
// LocalAPI UserProfile endpoint is the fallback. Unreliable cases — UserID 0
// (tagged node), missing profile, or a non-human login name — return "" and
// the caller fails closed.
func approverIdentity(lc *local.Client, st *ipnstate.Status) string {
	if st.Self == nil || st.Self.UserID == tailcfg.UserID(0) {
		return ""
	}
	uid := st.Self.UserID
	if up, ok := st.User[uid]; ok && plausibleIdentity(up.LoginName) {
		return up.LoginName
	}
	if up, err := lc.UserProfile(context.Background(), uid); err == nil && up != nil && plausibleIdentity(up.LoginName) {
		return up.LoginName
	}
	return ""
}

// plausibleIdentity reports whether s looks like a human tailnet login
// name (user@example.com). Tagged nodes report login names like
// "tagged-devices" or "tag:…"; those are device identities, not approvers.
func plausibleIdentity(s string) bool {
	s = strings.TrimSpace(s)
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || !strings.Contains(domain, ".") {
		return false
	}
	return !strings.HasPrefix(strings.ToLower(local), "tagged") && !strings.HasPrefix(local, "tag:")
}

// bootstrapImpl opens the one-time first-approver window through the daemon
// this same run just registered: it loads the generated config for the
// daemon socket and shares the `bootstrap enroll` verb's protocol handling
// (bootstrapOpen), so there is exactly one implementation of
// bootstrap_begin — the URL printing, retries and sealed detection included.
//
// Unlike the verb, the setup flow then WAITS for the operator to finish the
// enrollment in the same terminal: it polls the daemon's root-only,
// read-only cred_list until the first credential appears, the window
// expires, or the operator interrupts (Ctrl-C stops the wait, never the
// window). The wait is best-effort confirmation — the authoritative state is
// the daemon's credential registry — so its outcomes are reported as
// messages on out instead of failing the provisioning run, which has
// already succeeded by the time the window opens.
func bootstrapImpl(configPath string, out io.Writer) (setup.BootstrapOutcome, error) {
	cfg, err := daemon.LoadConfig(configPath)
	if err != nil {
		return "", fmt.Errorf("setup: reading the generated config for the daemon socket: %w", err)
	}
	terminal, err := openBootstrapTerminal()
	if err != nil {
		return "", err
	}
	defer terminal.Close()
	outcome, expiresAt, err := bootstrapOpen(&cfg, out, terminal)
	if err != nil {
		return "", err
	}
	if outcome == setup.BootstrapOpened {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		waitForEnrollment(ctx, &cfg, expiresAt, configPath, out)
	}
	return outcome, nil
}

// parseInterspersed lets flags follow the positional NAME (e.g.
// `setup auth-node --apply`) instead of requiring every flag first, which
// is what an operator naturally types. Go's flag package stops at the first
// non-flag token; this permutes flags (with their values) ahead of the
// positionals and then parses normally, so error messages stay the flag
// package's own.
func parseInterspersed(fs *flag.FlagSet, args []string) error {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				continue // let fs.Parse report the unknown flag
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return fs.Parse(append(flags, pos...))
}
