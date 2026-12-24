package app

// setup.go implements the SSH-interactive first-time setup entry point
// (SPEC.md §4): register this host as a tailnet node named after the
// configured FQDN (auth-<host> convention), then hand off to the existing
// tty-only first-approver bootstrap command.
//
// Registration uses the official tsnet/local API only: StartLoginInteractive
// plus an IPN-bus watch. The node's state dir is persistent and dedicated, so
// a retry resumes the same node identity instead of enrolling a new one. The
// operator opens the Tailscale sign-in link on their own phone; if the device
// must be approved in the admin console (ipn.NeedsMachineAuth), the flow
// says so and keeps waiting. On timeout the flow exits with retry
// instructions — nothing is cancelled server-side, the cached auth URL stays
// valid (<7d), and re-running the command continues where it left off.
//
// The sign-in link is printed exactly once, to this process's stdout (the
// invoking SSH session's tty). It is the standard Tailscale login URL, not a
// secret credential, but it is still never logged by this flow and never
// echoed in an error.
//
// After the node is Running and the observed DNS name matches the configured
// FQDN exactly, the caller proceeds to serve. The bootstrap handoff is a
// printed instruction to run the existing root-only command
// (`tsapproved bootstrap enroll`) in a second SSH window: that command owns
// the one-time bootstrap window and its print-once URL, and this flow must
// not fork its secret handling.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

// SetupTimeoutDefault bounds one interactive registration attempt. Long
// enough for a phone unlock, Tailscale sign-in, and a possible admin-console
// device approval; short enough that a lost SSH session doesn't hold the
// process open for hours. On expiry the operator re-runs the command and the
// persistent node state resumes the login.
const SetupTimeoutDefault = 10 * time.Minute

// IPNWatch is the subset of *local.IPNBusWatcher the setup flow uses. The
// production client satisfies it directly; tests fake it.
type IPNWatch interface {
	Next() (ipn.Notify, error)
	Close() error
}

// RegistrationClient is the subset of *local.Client the setup flow uses. In
// production it is the tsnet server's LocalClient(), wrapped by
// NewRegistrationClient (verified pinned API: StartLoginInteractive POSTs
// /localapi/v0/login-interactive; WatchIPNBus streams ipn.Notify;
// StatusWithoutPeers reads BackendState/Self/AuthURL). Tests fake it.
type RegistrationClient interface {
	StartLoginInteractive(ctx context.Context) error
	WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (IPNWatch, error)
	StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error)
}

// NewRegistrationClient adapts the tsnet server's local API client to
// RegistrationClient.
func NewRegistrationClient(lc *local.Client) RegistrationClient {
	return localClient{lc}
}

type localClient struct{ lc *local.Client }

func (c localClient) StartLoginInteractive(ctx context.Context) error {
	return c.lc.StartLoginInteractive(ctx)
}

func (c localClient) WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (IPNWatch, error) {
	return c.lc.WatchIPNBus(ctx, mask)
}

func (c localClient) StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error) {
	return c.lc.StatusWithoutPeers(ctx)
}

// RegisterInteractive drives one registration attempt until the node is
// Running with the expected DNS name, ctx ends, or the operator's browser
// half fails. It returns nil only when Status.Self.DNSName (trailing dot
// stripped) equals expectedFQDN. expectedFQDN is required here: to register
// when only the tsnet Hostname (a short name) is known — control assigns the
// full "<host>.<tailnet>.ts.net" — use RegisterInteractiveDerive.
func RegisterInteractive(ctx context.Context, rc RegistrationClient, expectedFQDN string, out io.Writer, logf func(string, ...any)) error {
	if expectedFQDN == "" {
		return errors.New("setup: expected FQDN is required")
	}
	st, err := registerCore(ctx, rc, expectedFQDN, out, logf)
	if err != nil {
		return err
	}
	return checkFQDN(st, expectedFQDN)
}

// RegisterInteractiveDerive registers the node when only its short tsnet
// Hostname is known: control assigns "<host>.<tailnet>.ts.net", so the FQDN
// is observed, not expected. It returns the observed FQDN (trailing dot
// stripped) once the node is Running with a DNS name. Callers still validate
// the observed name against their own expectations.
func RegisterInteractiveDerive(ctx context.Context, rc RegistrationClient, out io.Writer, logf func(string, ...any)) (string, error) {
	st, err := registerCore(ctx, rc, "", out, logf)
	if err != nil {
		return "", err
	}
	if st.Self == nil || st.Self.DNSName == "" {
		return "", errors.New("setup: node has no DNS name yet")
	}
	fqdn := strings.TrimSuffix(st.Self.DNSName, ".")
	if strings.ContainsAny(fqdn, " /\\") || strings.Contains(fqdn, "..") {
		return "", fmt.Errorf("setup: observed node DNS name %q is not a plausible host name", fqdn)
	}
	return fqdn, nil
}

// registerCore is the shared registration loop: StartLoginInteractive plus an
// IPN-bus watch, printing the sign-in link once, until the node is Running
// with a DNS name. expectedFQDN is display-only inside the loop ("this node
// (<fqdn>) is not registered yet"); name verification is the caller's
// (checkFQDN for the known-FQDN flow, structural validation for the derive
// flow). The returned status has BackendState Running and Self.DNSName set.
func registerCore(ctx context.Context, rc RegistrationClient, expectedFQDN string, out io.Writer, logf func(string, ...any)) (*ipnstate.Status, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}

	st, err := rc.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, fmt.Errorf("setup: status: %w", err)
	}
	if st.BackendState == ipn.Running.String() {
		if st.Self == nil || st.Self.DNSName == "" {
			// Control has marked the node Running but MagicDNS has not
			// published the name yet; that usually lands within seconds.
			st, err = awaitDNSName(ctx, rc, st)
			if err != nil {
				return nil, err
			}
		}
		fmt.Fprintf(out, "Node is already registered as %s — nothing to do.\n", strings.TrimSuffix(st.Self.DNSName, "."))
		return st, nil
	}

	// A node with saved auth starts in Starting (or briefly NoState) while
	// tailscaled brings the netmap up. Calling StartLoginInteractive in that
	// window forces a fresh interactive login and a new sign-in link, so wait
	// for the backend to settle first: Running means the saved identity is
	// being reused; NeedsLogin means this node really has never logged in.
	if st.BackendState == ipn.Starting.String() || st.BackendState == ipn.NoState.String() || st.BackendState == "" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("setup: %w while waiting for the tailscale backend to come up; re-run the command", ctx.Err())
			case <-time.After(250 * time.Millisecond):
			}
			st, err = rc.StatusWithoutPeers(ctx)
			if err != nil {
				return nil, fmt.Errorf("setup: status: %w", err)
			}
			if st.BackendState == ipn.Running.String() {
				st, err = awaitDNSName(ctx, rc, st)
				if err != nil {
					return nil, err
				}
				fmt.Fprintf(out, "Node is already registered as %s — reusing the saved login.\n", strings.TrimSuffix(st.Self.DNSName, "."))
				return st, nil
			}
			if st.BackendState != ipn.Starting.String() && st.BackendState != ipn.NoState.String() && st.BackendState != "" {
				break
			}
		}
		if st.BackendState == ipn.Starting.String() || st.BackendState == ipn.NoState.String() || st.BackendState == "" {
			return nil, fmt.Errorf("setup: the tailscale backend did not come up (state %q); re-run the command", st.BackendState)
		}
	}

	if st.BackendState != ipn.NeedsMachineAuth.String() {
		if err := rc.StartLoginInteractive(ctx); err != nil {
			// 403 wraps local.AccessDeniedError: the local API refused a write
			// from this process (not the node's own tsnet server).
			return nil, fmt.Errorf("setup: login could not be started: %w", err)
		}
	}

	watch, err := rc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return nil, fmt.Errorf("setup: IPN bus watch: %w", err)
	}
	defer watch.Close()

	urlPrinted := false
	notifyC := make(chan ipn.Notify, 8)
	errC := make(chan error, 1)
	go func() {
		for {
			n, err := watch.Next()
			if err != nil {
				if ctx.Err() != nil {
					errC <- ctx.Err()
				} else {
					errC <- err
				}
				return
			}
			notifyC <- n
		}
	}()

	for {
		select {
		case n := <-notifyC:
			if n.ErrMessage != nil && *n.ErrMessage != "" {
				logf("tailscale: %s", *n.ErrMessage)
			}
			if n.BrowseToURL != nil && !urlPrinted {
				urlPrinted = true
				nodeLabel := expectedFQDN
				if nodeLabel == "" {
					nodeLabel = "this host"
				}
				fmt.Fprintf(out, `This node (%s) is not registered yet. Open this Tailscale
sign-in link on your phone — the browser you are signed in to Tailscale
with as the owner:

  %s

If the device shows as pending, approve it in the Tailscale admin
console. The link is shown once, here only; it is not a secret, but
this flow never logs it.
`, nodeLabel, *n.BrowseToURL)
			}
			if n.State != nil {
				switch *n.State {
				case ipn.NeedsMachineAuth:
					logf("device approval pending: approve the new node in the Tailscale admin console (typically on your phone); this flow keeps waiting")
				case ipn.Running:
					st, err := rc.StatusWithoutPeers(ctx)
					if err != nil {
						return nil, fmt.Errorf("setup: final status: %w", err)
					}
					return awaitDNSName(ctx, rc, st)
				}
			}
			if n.LoginFinished != nil {
				st, err := rc.StatusWithoutPeers(ctx)
				if err != nil {
					return nil, fmt.Errorf("setup: final status: %w", err)
				}
				return awaitDNSName(ctx, rc, st)
			}
		case <-ctx.Done():
			if urlPrinted {
				return nil, fmt.Errorf("setup: %w; re-run the command — the node's saved state resumes the login with the same identity (no new device is enrolled)", ctx.Err())
			}
			return nil, fmt.Errorf("setup: %w before a sign-in link arrived; re-run the command", ctx.Err())
		case err := <-errC:
			return nil, fmt.Errorf("setup: IPN bus: %w", err)
		}
	}
}

// awaitDNSName waits, bounded by ctx, for the control plane to publish the
// node's MagicDNS name. A node often reports Running for a few seconds before
// Self.DNSName is filled in; that is normal, not a failure, so poll the local
// status rather than exiting.
func awaitDNSName(ctx context.Context, rc RegistrationClient, st *ipnstate.Status) (*ipnstate.Status, error) {
	const interval = 250 * time.Millisecond
	for {
		if st != nil && st.Self != nil && st.Self.DNSName != "" {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("setup: node is Running but its DNS name did not arrive before the timeout (%w); re-run the command", ctx.Err())
		case <-time.After(interval):
		}
		next, err := rc.StatusWithoutPeers(ctx)
		if err != nil {
			return nil, fmt.Errorf("setup: status while waiting for the DNS name: %w", err)
		}
		st = next
	}
}

// checkFQDN verifies the node's observed DNS name matches the configured
// FQDN exactly (PeerStatus.DNSName carries a trailing dot). A mismatch means
// the state dir belongs to a different node — refuse loudly rather than
// serve under the wrong name.
func checkFQDN(st *ipnstate.Status, expectedFQDN string) error {
	if st == nil {
		return errors.New("setup: empty status")
	}
	if st.BackendState != ipn.Running.String() {
		return fmt.Errorf("setup: node state is %s, not Running", st.BackendState)
	}
	if st.Self == nil || st.Self.DNSName == "" {
		return errors.New("setup: node has no DNS name yet")
	}
	got := strings.TrimSuffix(st.Self.DNSName, ".")
	if got != expectedFQDN {
		return fmt.Errorf("setup: node DNS name is %s, expected %s — the state dir belongs to a different node; refusing to serve under the wrong name", got, expectedFQDN)
	}
	return nil
}

// BootstrapHandoff is the exact command the operator runs next, in a second
// SSH window, once the node is serving. The window/key handling is entirely
// inside that root-only command; this flow only points at it. (The
// deprecated tsapprove-ui binary keeps working; the single tsapprove binary
// carries the same subcommand.)
const BootstrapHandoff = "sudo tsapprove bootstrap enroll --config <config.toml>"
