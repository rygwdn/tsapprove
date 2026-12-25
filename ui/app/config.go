package app

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"tsapprove/policy"
)

// Policy is the admission policy type fed to the daemon's verified decision.
type Policy = policy.Policy

// Config is the UI's own configuration. The daemon's config file is root-owned
// (0600) and not readable by the unprivileged UI process, so the operator
// passes the UI's view of the policy on the command line. Both sides must
// agree on the policy and the WebAuthn RP: a mismatch does not weaken the
// daemon (it re-checks every approve/deny itself) but the UI will refuse to
// render pages to peers the daemon would then reject.
type Config struct {
	// SocketPath is the daemon's control socket (SPEC.md §6).
	SocketPath string
	// FQDN is this host's full *.ts.net name. rp_id and origin are derived
	// from it (SPEC.md §2), so each host's passkeys stay bound to this host.
	FQDN string
	// Tag is the tsnet node tag, e.g. "tag:tsapprove-web".
	Tag string
	// StateDir holds the tsnet node state and cert cache (0700, SPEC.md §8).
	StateDir string
	// Addr is the TLS listen address, ":443" in production.
	Addr string

	// CapName is the app capability the tailnet grant hands to the UI
	// (SPEC.md §2); the connection must carry it with Role to be admitted.
	CapName string
	// Policy is the admission policy fed, together with the normalized peer,
	// into the daemon's verified decision (policy.Authorize).
	Policy policy.Policy

	// MaxBodyBytes caps request bodies (assertions) before they reach the
	// daemon, which applies its own (smaller) bounds.
	MaxBodyBytes int64

	// MaxHandlers caps concurrently in-flight HTTP handlers (TSA-06):
	// beyond it the server answers 503 without spawning more work, so a
	// flood of long-lived requests (SSE, slow clients) cannot grow
	// goroutines without bound.
	MaxHandlers int
}

// Defaults for the security-critical knobs.
const (
	DefaultCapName      = "example.com/cap/tsapprove"
	DefaultRequiredRole = "approver"
	DefaultTag          = "tag:tsapprove-web"
	DefaultAddr         = ":443"
	DefaultMaxBodyBytes = 1 << 17
	DefaultMaxHandlers  = 64
	DefaultDaemonSocket = "/run/tsapprove/control.sock"
)

// RPID is the WebAuthn RP ID: the host's FQDN.
func (c Config) RPID() string { return c.FQDN }

// Origin is the WebAuthn origin: https:// plus the host's FQDN.
func (c Config) Origin() string { return "https://" + c.FQDN }

func (c *Config) setDefaults() {
	if c.SocketPath == "" {
		c.SocketPath = DefaultDaemonSocket
	}
	if c.Tag == "" {
		c.Tag = DefaultTag
	}
	if c.Addr == "" {
		c.Addr = DefaultAddr
	}
	if c.CapName == "" {
		c.CapName = DefaultCapName
	}
	if c.Policy.RequiredRole == "" {
		c.Policy.RequiredRole = DefaultRequiredRole
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.MaxHandlers == 0 {
		c.MaxHandlers = DefaultMaxHandlers
	}
}

// Validate fails closed: every security-relevant field must be explicit.
func (c *Config) Validate() error {
	c.setDefaults()
	if !filepath.IsAbs(c.SocketPath) {
		return errors.New("config: socket path must be absolute")
	}
	if c.FQDN == "" {
		return errors.New("config: fqdn is required (this host's *.ts.net name)")
	}
	if strings.ContainsAny(c.FQDN, "/\\ \t") || strings.HasPrefix(c.FQDN, ".") ||
		strings.HasSuffix(c.FQDN, ".") || strings.Contains(c.FQDN, "..") {
		return fmt.Errorf("config: fqdn %q is not a plausible host name", c.FQDN)
	}
	if !strings.HasSuffix(c.FQDN, ".ts.net") {
		return errors.New("config: fqdn must be a *.ts.net name")
	}
	if !strings.HasPrefix(c.Tag, "tag:") {
		return errors.New("config: tag must be a tsnet tag (tag:…)")
	}
	if !strings.HasPrefix(c.Addr, ":") && c.Addr != "127.0.0.1:443" {
		return errors.New("config: the UI serves on the tailnet interface (:443)")
	}
	if c.StateDir == "" {
		return errors.New("config: state dir is required")
	}
	if !filepath.IsAbs(c.StateDir) {
		return errors.New("config: state dir must be absolute")
	}
	if c.CapName == "" || c.Policy.RequiredRole == "" {
		return errors.New("config: cap and required role must not be empty")
	}
	if c.MaxBodyBytes <= 0 || c.MaxBodyBytes > 1<<20 {
		return errors.New("config: max body bytes must be between 1 and 1 MiB")
	}
	if c.MaxHandlers <= 0 || c.MaxHandlers > 4096 {
		return errors.New("config: max handlers must be between 1 and 4096")
	}
	return nil
}
