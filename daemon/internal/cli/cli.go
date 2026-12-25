// Package cli holds the tsapprove command implementations, shared by the
// single-binary CLI (`tsapprove`, daemon/cmd/tsapprove) and the deprecated
// compatibility binaries (`tsapproved`, daemon/cmd/tsapproved). Every subcommand
// lives here exactly once: there is no second copy of any protocol, policy or
// verification logic anywhere in the repo.
//
// The code is a direct move of the old daemon/cmd/tsapproved/main.go bodies,
// parameterised on Streams instead of process stdout/stderr, so the deprecated
// binaries keep byte-identical behaviour and the new dispatcher can layer the
// single-binary privilege gates (privs, launch) on top.
package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"tsapprove/internal/daemon"
	"tsapprove/internal/setup"
)

// Streams carries the command's output surfaces. Prog is the program name
// used in messages ("tsapprove" or "tsapproved").
type Streams struct {
	Out  io.Writer // stdout
	Err  io.Writer // stderr
	Prog string
}

// Run implements the legacy tsapproved dispatch (run|submit|result|pending|
// ping|audit|bootstrap|config) with the legacy behaviour — no new privilege
// gates — so the deprecated compatibility binary stays exactly what it was.
// The new `tsapprove` dispatcher wraps the same command functions with the
// root/non-root gates instead of going through Run.
func Run(st Streams, args []string) int {
	if len(args) < 1 {
		fmt.Fprint(st.Err, legacyUsage(st.Prog))
		return 2
	}
	var err error
	switch args[0] {
	case "run":
		err = runDaemon(st, args[1:])
	case "submit":
		err = Submit(st, args[1:])
	case "result":
		err = Result(st, args[1:])
	case "pending":
		err = Pending(st, args[1:])
	case "ping":
		err = Ping(st, args[1:])
	case "audit":
		err = Audit(st, args[1:])
	case "bootstrap":
		err = BootstrapEnroll(st, args[1:])
	case "config":
		err = ConfigCheck(st, args[1:])
	case "version":
		err = Version(st, args[1:])
	default:
		fmt.Fprint(st.Err, legacyUsage(st.Prog))
		return 2
	}
	if err != nil {
		fmt.Fprintln(st.Err, st.Prog+":", err)
		return 1
	}
	return 0
}

func legacyUsage(prog string) string {
	return fmt.Sprintf(`usage: %s <run|submit|result|pending|ping|audit|bootstrap|config|version> [flags]
  run      -config <file>                    run the daemon
  submit   -socket <path> -cwd <dir> -reason <text> -- <argv...>
  result   -socket <path> -id <hex> [-wait 30s]
  pending  -socket <path>
  ping     -socket <path>
  audit verify -config <file> [-logfile <file> | <logfile>] [--offline | --live]
  bootstrap enroll -config <file>            open the one-time first-approver window
  config check -config <file>               validate a config file and exit
  version [-buildinfo]                       print version (and full build provenance with -buildinfo)
`, prog)
}

// ---------------------------------------------------------------- daemon run

// runDaemon is the daemon body shared by `tsapproved run` (legacy, no gates)
// and `tsapprove daemon` (which applies the root and service gates first).
func runDaemon(st Streams, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	configPath := strFlag(fs, "config", "c", "", "config.toml path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("run: --config is required")
	}
	cfg, err := daemon.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	audit, err := daemon.OpenAuditorQuota(cfg.AuditPath, cfg.AuditMaxBytes, cfg.AuditKeepFiles)
	if err != nil {
		return err
	}
	defer audit.Close()
	trace, err := daemon.OpenTrace(cfg.TracePath, time.Now)
	if err != nil {
		return err
	}
	defer trace.Close()
	store, err := daemon.NewStore(cfg, audit, trace, time.Now, daemon.ExecRunner{})
	if err != nil {
		return err
	}
	wa, err := daemon.NewWebAuthn(cfg, store)
	if err != nil {
		return err
	}
	srv := daemon.NewServer(cfg, store, wa, audit, trace, time.Now)
	if err := srv.Listen(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(st.Err, "%s: listening on %s\n", st.Prog, cfg.SocketPath)
	err = srv.Serve(ctx)
	_ = srv.Close()
	return err
}

// ---------------------------------------------------------------- the client

type client struct {
	conn net.Conn
	r    *bufio.Reader
}

func dial(socket string) (*client, error) {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return nil, err
	}
	return &client{conn: c, r: bufio.NewReader(c)}, nil
}

func (c *client) call(req daemon.Request) (daemon.Response, error) {
	defer c.conn.Close()
	b, err := json.Marshal(req)
	if err != nil {
		return daemon.Response{}, err
	}
	if _, err := c.conn.Write(append(b, '\n')); err != nil {
		return daemon.Response{}, err
	}
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return daemon.Response{}, err
	}
	var resp daemon.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return resp, fmt.Errorf("bad daemon response: %w", err)
	}
	return resp, nil
}

// Submit sends one approval request and prints its id, expiry and rendered
// statement. It does not wait for the decision (Result does that, or Sudo
// for the combined flow).
func Submit(st Streams, args []string) error {
	fs := flag.NewFlagSet("submit", flag.ContinueOnError)
	socket := strFlag(fs, "socket", "s", "", "daemon socket")
	cwd := strFlag(fs, "cwd", "d", "", "working directory (default: current)")
	reason := strFlag(fs, "reason", "r", "", "why this command needs approval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	argv := fs.Args()
	if *socket == "" || len(argv) == 0 {
		return errors.New("submit: --socket and argv are required")
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("submit: --reason is required and must not be blank")
	}
	if *cwd == "" {
		var err error
		*cwd, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	if !filepath.IsAbs(*cwd) {
		return errors.New("submit: --cwd must be absolute")
	}
	c, err := dial(*socket)
	if err != nil {
		return err
	}
	resp, err := c.call(daemon.Request{Method: daemon.MethodSubmit, Argv: argv, Cwd: *cwd, Reason: *reason})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	fmt.Fprintf(st.Out, "id: %s\nexpires: %s\n\n%s\n", resp.ID, time.Unix(resp.ExpiresAt, 0).Format(time.RFC3339), resp.Rendered)
	return nil
}

// Result polls one approval to completion and prints the outcome.
func Result(st Streams, args []string) error {
	resp, id, err := resultCall(args)
	if err != nil {
		return err
	}
	printResult(st.Out, resp)
	_ = id
	return nil
}

func resultCall(args []string) (daemon.Response, string, error) {
	fs := flag.NewFlagSet("result", flag.ContinueOnError)
	socket := strFlag(fs, "socket", "s", "", "daemon socket")
	id := strFlag(fs, "id", "i", "", "approval id")
	wait := durFlag(fs, "wait", "w", 30*time.Second, "how long to wait for a decision")
	if err := fs.Parse(args); err != nil {
		return daemon.Response{}, "", err
	}
	if *socket == "" || *id == "" {
		return daemon.Response{}, "", errors.New("result: --socket and --id are required")
	}
	c, err := dial(*socket)
	if err != nil {
		return daemon.Response{}, "", err
	}
	resp, err := c.call(daemon.Request{Method: daemon.MethodResult, ID: *id, WaitMS: int(wait.Milliseconds())})
	if err != nil {
		return daemon.Response{}, "", err
	}
	if !resp.OK {
		return daemon.Response{}, "", errors.New(resp.Error)
	}
	return resp, *id, nil
}

func printResult(out io.Writer, resp daemon.Response) {
	outBytes, _ := base64.StdEncoding.DecodeString(resp.Stdout)
	errOut, _ := base64.StdEncoding.DecodeString(resp.Stderr)
	fmt.Fprintf(out, "status: %s\n", resp.Status)
	if resp.ExitCode != nil {
		fmt.Fprintf(out, "exit: %d\n", *resp.ExitCode)
	}
	if len(outBytes) > 0 {
		fmt.Fprintf(out, "--- stdout ---\n%s", outBytes)
	}
	if len(errOut) > 0 {
		fmt.Fprintf(out, "--- stderr ---\n%s", errOut)
	}
	if resp.Truncated {
		fmt.Fprintln(out, "(output truncated)")
	}
	if resp.TimedOut {
		fmt.Fprintln(out, "(timed out)")
	}
}

func Pending(st Streams, args []string) error {
	fs := flag.NewFlagSet("pending", flag.ContinueOnError)
	socket := strFlag(fs, "socket", "s", "", "daemon socket")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *socket == "" {
		return errors.New("pending: --socket is required")
	}
	c, err := dial(*socket)
	if err != nil {
		return err
	}
	resp, err := c.call(daemon.Request{Method: daemon.MethodPending})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	for _, p := range resp.Pending {
		fmt.Fprintf(st.Out, "%s  %-8s  expires %s\n%s\n\n", p.ID, p.Status,
			time.Unix(p.ExpiresAt, 0).Format(time.RFC3339), p.Rendered)
	}
	return nil
}

func Ping(st Streams, args []string) error {
	fs := flag.NewFlagSet("ping", flag.ContinueOnError)
	socket := strFlag(fs, "socket", "s", "", "daemon socket")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *socket == "" {
		return errors.New("ping: --socket is required")
	}
	c, err := dial(*socket)
	if err != nil {
		return err
	}
	resp, err := c.call(daemon.Request{Method: daemon.MethodPing})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	fmt.Fprintln(st.Out, "ok")
	return nil
}

// BootstrapEnroll opens the one-time first-approver window. It must run as
// root over SSH on the host: the daemon only accepts bootstrap_begin from
// uid 0 on the local socket. The bearer URL is written only through /dev/tty
// after verifying that it is a terminal; it never goes through stdout or logs.
//
// This is the passkey-registry bootstrap, not tailnet node enrollment: the
// tsapprove UI must already be running as an enrolled tailnet node serving
// the origin URL, so the phone can reach it.  Node enrollment itself is the
// separate, operator-initiated tsnet step (SPEC.md §4).
func BootstrapEnroll(st Streams, args []string) error {
	if len(args) == 0 || args[0] != "enroll" {
		return errors.New("bootstrap: expected 'enroll'")
	}
	fs := flag.NewFlagSet("bootstrap enroll", flag.ContinueOnError)
	configPath := strFlag(fs, "config", "c", "", "config.toml path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("bootstrap enroll: --config is required")
	}
	cfg, err := daemon.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	outcome, err := bootstrapWindow(&cfg, st.Out)
	if err != nil {
		return err
	}
	if outcome == setup.BootstrapSealed {
		fmt.Fprintln(st.Out, "First-approver bootstrap is already sealed (the first approver is enrolled) — nothing to do.")
	}
	return nil
}

// bootstrapOpen is the single implementation of the bootstrap_begin client
// call, shared by the `bootstrap enroll` verb (bootstrapWindow) and by the
// setup flow (bootstrapImpl): one protocol handling, URL printing, retries
// and sealed detection. It writes the bearer URL only to terminal, prints
// non-secret status to out, and returns the window expiry for optional
// enrollment waiting (0 for every non-opened outcome).
//
// The daemon socket may not be up yet right after setup registers the
// service (launchd/systemd is still starting it), so a refused connection is
// retried with a bounded wait instead of failing the whole setup run. A
// sealed bootstrap — the first approver already enrolled — is not an error:
// BootstrapSealed tells the caller to print an idempotent no-op message.
func bootstrapOpen(cfg *daemon.Config, out, terminal io.Writer) (setup.BootstrapOutcome, int64, error) {
	deadline := time.Now().Add(bootstrapSocketWait)
	var lastErr error
	for {
		c, err := dial(cfg.SocketPath)
		if err == nil {
			resp, err := c.call(daemon.Request{Method: daemon.MethodBootstrapBegin})
			if err != nil {
				return "", 0, fmt.Errorf("bootstrap: calling the daemon at %s: %w", cfg.SocketPath, err)
			}
			if !resp.OK {
				if strings.Contains(resp.Error, "sealed") || strings.Contains(resp.Error, "already registered") {
					return setup.BootstrapSealed, 0, nil
				}
				return "", 0, errors.New(resp.Error)
			}
			if _, err := fmt.Fprintf(terminal, `First-approver bootstrap window opened (expires %s).

Open this URL on your phone — on the tailnet, from an admitted device:

  %s

The #key= fragment is erased by the page the moment it loads.  This URL and
its key are shown once, only here, and are never logged by the daemon.
Register a passkey when prompted; the credential will be bound to the
device and identity you are signed in with.  The window closes after the
first successful enrollment, after %d minutes, or on any failed ceremony.
`, time.Unix(resp.ExpiresAt, 0).Format(time.RFC3339), resp.URL,
				int(time.Until(time.Unix(resp.ExpiresAt, 0)).Minutes())); err != nil {
				return "", 0, errors.New("bootstrap: failed to write the bearer URL to the controlling terminal")
			}
			return setup.BootstrapOpened, resp.ExpiresAt, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return "", 0, fmt.Errorf("bootstrap: daemon socket %s is not reachable yet (%v); the daemon is starting or not running — re-run once it is up (the window is one-time and stays unsealed)", cfg.SocketPath, lastErr)
		}
		time.Sleep(bootstrapSocketRetry)
	}
}

// bootstrapWindow is the `bootstrap enroll` verb's entry point: open the
// window, print the URL once, return without waiting. The setup flow uses
// bootstrapOpen directly and additionally waits for the enrollment
// (waitForEnrollment).
func bootstrapWindow(cfg *daemon.Config, out io.Writer) (setup.BootstrapOutcome, error) {
	terminal, err := openBootstrapTerminal()
	if err != nil {
		return "", err
	}
	defer terminal.Close()
	outcome, _, err := bootstrapOpen(cfg, out, terminal)
	return outcome, err
}

// openBootstrapTerminal opens /dev/tty (the process's controlling terminal),
// then verifies the descriptor is a terminal before it can receive a bearer URL.
var openBootstrapTerminal = func() (io.WriteCloser, error) {
	f, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return nil, errors.New("bootstrap: a controlling terminal is required to display the bearer URL")
	}
	if !term.IsTerminal(int(f.Fd())) {
		_ = f.Close()
		return nil, errors.New("bootstrap: a controlling terminal is required to display the bearer URL")
	}
	return f, nil
}

// waitForEnrollment polls the daemon's credential list — cred_list, the
// existing root-only, read-only status method — until the first approver
// completes the enrollment, the bootstrap window expires, or ctx is done
// (setup wires SIGINT/SIGTERM: Ctrl-C stops the wait, never the window).
// It never returns an error: by the time it runs, provisioning has already
// succeeded, and the authoritative enrollment state is the daemon's
// registry; the outcome is reported to out so the operator sees it in the
// same terminal that printed the URL.
//
// A small grace extends the wait past the window's own expiry so a ceremony
// that lands on the deadline is still observed.
func waitForEnrollment(ctx context.Context, cfg *daemon.Config, expiresAt int64, configPath string, out io.Writer) {
	deadline := time.Unix(expiresAt, 0).Add(enrollWaitGrace)
	fmt.Fprintf(out, "waiting for the first enrollment — polling the daemon's credential list until the window expires at %s (Ctrl-C stops the wait; the window itself stays open)\n",
		time.Unix(expiresAt, 0).Format(time.RFC3339))
	tick := time.NewTicker(enrollPollInterval)
	defer tick.Stop()
	var lastErr error
	for {
		if creds, err := listCredentials(cfg.SocketPath); err != nil {
			lastErr = err
		} else {
			lastErr = nil
			if len(creds) > 0 {
				c := creds[0]
				fmt.Fprintf(out, "first approver enrolled: identity %s (device %s, label %q, credential %s) — the bootstrap window is sealed\n",
					c.BoundIdentity, c.BoundDevice, c.Label, c.ID)
				return
			}
		}
		if !time.Now().Before(deadline) {
			if lastErr != nil {
				fmt.Fprintf(out, "stopped waiting for the enrollment: the window expired and the daemon last answered %v — re-run `tsapprove bootstrap enroll --config %s` as root once it answers to check or reopen the window\n", lastErr, configPath)
			} else {
				fmt.Fprintf(out, "the bootstrap window expired without an enrollment — re-run `tsapprove bootstrap enroll --config %s` as root to open a new one\n", configPath)
			}
			return
		}
		select {
		case <-ctx.Done():
			fmt.Fprintf(out, "stopped waiting for the enrollment (interrupted) — the bootstrap window stays open until it expires; complete the enrollment on the phone, then re-run `tsapprove bootstrap enroll --config %s` to verify (a sealed window is an idempotent no-op)\n", configPath)
			return
		case <-tick.C:
		}
	}
}

// listCredentials asks the daemon for its enrolled credentials: cred_list,
// the root-only read-only status method on the local control socket.
func listCredentials(socket string) ([]daemon.CredentialInfo, error) {
	c, err := dial(socket)
	if err != nil {
		return nil, err
	}
	resp, err := c.call(daemon.Request{Method: daemon.MethodCredList})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return resp.Credentials, nil
}

// Enrollment-wait knobs, variables (like bootstrapSocketWait) so tests can
// shrink them: a cred_list poll over a unix socket is cheap, so one second
// gives the operator near-immediate confirmation; the grace catches a
// ceremony that lands right on the window's expiry.
var (
	enrollPollInterval = time.Second
	enrollWaitGrace    = 3 * time.Second
)

// bootstrapSocketWait is how long bootstrapWindow waits for a
// just-registered daemon's socket to appear (launchd/systemd start-up), and
// bootstrapSocketRetry the interval between dial attempts. Bounded: a run
// that cannot reach the daemon says so and stops. Variables (not constants)
// so tests can shrink the wait.
var (
	bootstrapSocketWait  = 15 * time.Second
	bootstrapSocketRetry = 250 * time.Millisecond
)

// ConfigCheck validates a config file without touching the socket, state or
// audit log.  The install script runs it against the staged example so a
// packaging typo fails at install time, not at first daemon start.
func ConfigCheck(st Streams, args []string) error {
	if len(args) == 0 || args[0] != "check" {
		return errors.New("config: expected 'check'")
	}
	fs := flag.NewFlagSet("config check", flag.ContinueOnError)
	configPath := strFlag(fs, "config", "c", "", "config.toml path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("config check: --config is required")
	}
	cfg, err := daemon.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(st.Out, "config ok: socket=%s state_dir=%s rp_id=%s origin=%s max_pending=%d ttl=%s\n",
		cfg.SocketPath, cfg.StateDir, cfg.RPID, cfg.Origin, cfg.MaxPending, cfg.TTL)
	return nil
}

// Audit implements `audit verify`: walk the log's hash chain and re-verify
// every stored approval assertion offline, from the log's own evidence
// (enroll records carry the credential public keys and (identity, device)
// bindings, so revoked credentials still verify).  Two shapes:
//
//	audit verify -config <file>            live log, read from the config
//	audit verify -config <file> <logfile>  offline: verify a copied logfile
//	                                       plus its rotated siblings
//
// --offline forces the second shape's semantics on an explicit -logfile
// flag; --live restores the pre-TSA-10 behaviour (verify against the live
// registry in the config's creds.json).
func Audit(st Streams, args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("audit: expected 'verify'")
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	configPath := strFlag(fs, "config", "c", "", "config.toml path")
	logfile := fs.String("logfile", "", "audit log file to verify (default: the log named in the config)")
	offline := fs.Bool("offline", false, "verify purely from the log's own evidence, ignoring the live credential registry")
	live := fs.Bool("live", false, "verify assertions against the live credential registry (pre-TSA-10 behaviour; revoked credentials cannot be re-verified this way)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("audit verify: --config is required")
	}
	if *offline && *live {
		return errors.New("audit verify: --offline and --live are mutually exclusive")
	}
	cfg, err := daemon.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	path := cfg.AuditPath
	if *logfile != "" {
		path = *logfile
	}
	if fs.NArg() == 1 {
		path = fs.Arg(0)
	} else if fs.NArg() > 1 {
		return errors.New("audit verify: at most one logfile argument")
	}
	rep, err := auditVerify(cfg, path, *live)
	if err != nil {
		return err
	}
	fmt.Fprintf(st.Out, "audit ok: %d entries, %d approvals, last hash %s\n", rep.Entries, rep.Approvals, rep.LastHash)
	return nil
}

// auditVerify runs the offline (or legacy live) verification over path.  It
// lives behind one function so the mode selection is testable without the
// flag plumbing.
func auditVerify(cfg daemon.Config, path string, live bool) (daemon.VerifyReport, error) {
	if !live {
		wa, err := daemon.NewOfflineWebAuthn(cfg)
		if err != nil {
			return daemon.VerifyReport{}, err
		}
		return daemon.VerifyAuditOffline(path, wa, cfg.HostStableID)
	}
	store, err := daemon.NewStore(cfg, nil, nil, time.Now, daemon.ExecRunner{})
	if err != nil {
		return daemon.VerifyReport{}, err
	}
	wa, err := daemon.NewWebAuthn(cfg, store)
	if err != nil {
		return daemon.VerifyReport{}, err
	}
	return daemon.VerifyAudit(path, func(entry daemon.AuditEntry) error {
		if entry.Statement == nil || entry.Assertion == nil || entry.Identity == nil {
			return errors.New("approval entry is missing stored evidence")
		}
		stmt, err := base64.StdEncoding.DecodeString(*entry.Statement)
		if err != nil {
			return err
		}
		if entry.Challenge != nil {
			want, err := hex.DecodeString(*entry.Challenge)
			if err != nil {
				return err
			}
			got, err := daemon.ChallengeOf(stmt)
			if err != nil {
				return err
			}
			if !strings.EqualFold(hex.EncodeToString(got), hex.EncodeToString(want)) {
				return errors.New("stored challenge does not match the statement")
			}
		}
		return wa.VerifyStoredAssertion(*entry.Identity, stmt, []byte(*entry.Assertion))
	})
}
