package daemon

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tsapprove/internal/core"
)

// Config is the daemon's local policy and limits (SPEC.md §8, §9).  It is
// loaded from a strict TOML subset (see LoadConfig): unknown keys are errors,
// not silently ignored.
type Config struct {
	SocketPath   string
	StateDir     string
	AuditPath    string
	CredsPath    string
	TracePath    string
	HostStableID []byte // 32 bytes, this host's tailnet node stable id

	TTL             time.Duration
	MaxPending      int
	MaxRequestBytes int
	MaxOutputBytes  int
	ExecTimeout     time.Duration
	SweepInterval   time.Duration

	// --- TSA-06 admission and resource bounds (all validated in Validate;
	// applyBoundDefaults fills them for configs built in code, e.g. tests).

	// MaxPendingPerUID caps pending records per requester uid, so one
	// flooding process can never take the whole table.
	MaxPendingPerUID int
	// PendingReserve is the number of global slots held back for requesters
	// that currently hold no pending record: once the table reaches
	// MaxPending-PendingReserve, only a fresh requester may take a slot.
	PendingReserve int
	// MaxConcurrentExec bounds commands running at once; approvals are
	// refused (not queued) while the capacity is taken.
	MaxConcurrentExec int
	// MaxConns bounds concurrently served unix-socket connections.
	MaxConns int
	// MaxWatchers bounds live `watch` subscriptions.
	MaxWatchers int
	// IdleTimeout is the per-request read deadline on the unix socket: a
	// silent client's handler exits within this.
	IdleTimeout time.Duration
	// WriteTimeout is the per-response write deadline, reset on every write
	// (never once per connection): a stalled reader cannot pin a handler.
	WriteTimeout time.Duration
	// ResultTTL is how long a finished (non-pending) record stays readable
	// after it completed. Must be >= ExecTimeout.
	ResultTTL time.Duration
	// MaxRecords is the hard cap on in-memory records (pending + finished).
	MaxRecords int
	// MaxHistory bounds how many finished records the pending/history query
	// returns; older history lives only in the audit log.
	MaxHistory int
	// AuditMaxBytes rotates the audit log at this size (0 = never rotate).
	AuditMaxBytes int64
	// AuditKeepFiles is how many rotated audit files are retained.
	AuditKeepFiles int

	SocketGID   uint32 // group that owns the socket (root:tsapprove 0660)
	ApproverGID uint32 // accepted for compatibility; grants nothing — UI methods are gated on UIUID, never a group
	UIUID       uint32 // exact kernel-authenticated UI service uid; zero is invalid

	RPID          string
	Origin        string
	RPDisplayName string

	Policy core.Policy
}

// DefaultConfig fills the non-security-critical defaults of SPEC.md §9 and
// the TSA-06 defensive bounds.
func DefaultConfig() Config {
	return Config{
		TTL:               300 * time.Second,
		MaxPending:        32,
		MaxRequestBytes:   1 << 20,
		MaxOutputBytes:    64 << 10,
		ExecTimeout:       300 * time.Second,
		SweepInterval:     time.Second,
		MaxPendingPerUID:  8,
		PendingReserve:    4,
		MaxConcurrentExec: 4,
		MaxConns:          64,
		MaxWatchers:       32,
		IdleTimeout:       30 * time.Second,
		WriteTimeout:      10 * time.Second,
		ResultTTL:         600 * time.Second,
		MaxRecords:        256,
		MaxHistory:        64,
		AuditMaxBytes:     64 << 20,
		AuditKeepFiles:    4,
		RPDisplayName:     "tsapprove",
	}
}

// boundDefaults is the fallback used by applyBoundDefaults for a Config built
// in code (tests, embedders) that never went through LoadConfig.
func boundDefaults() Config { return DefaultConfig() }

// applyBoundDefaults fills any TSA-06 bound left at its zero value on a
// code-built Config, so a raw struct literal cannot accidentally disable the
// bounds (LoadConfig paths are covered by DefaultConfig + Validate instead).
func (c *Config) applyBoundDefaults() {
	d := boundDefaults()
	if c.MaxPendingPerUID <= 0 {
		c.MaxPendingPerUID = d.MaxPendingPerUID
	}
	if c.PendingReserve < 0 {
		c.PendingReserve = d.PendingReserve
	}
	if c.MaxConcurrentExec <= 0 {
		c.MaxConcurrentExec = d.MaxConcurrentExec
	}
	if c.MaxConns <= 0 {
		c.MaxConns = d.MaxConns
	}
	if c.MaxWatchers <= 0 {
		c.MaxWatchers = d.MaxWatchers
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = d.IdleTimeout
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = d.WriteTimeout
	}
	if c.ResultTTL <= 0 {
		c.ResultTTL = d.ResultTTL
	}
	if c.MaxRecords <= 0 {
		c.MaxRecords = d.MaxRecords
	}
	if c.MaxHistory <= 0 {
		c.MaxHistory = d.MaxHistory
	}
	if c.AuditMaxBytes < 0 {
		c.AuditMaxBytes = d.AuditMaxBytes
	}
	if c.AuditKeepFiles <= 0 {
		c.AuditKeepFiles = d.AuditKeepFiles
	}
}

// LoadConfig reads the TOML subset described in the README.  Every key must be
// known; a typo is a startup error, never a silently-ignored setting.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	// Open once, without following a symlinked final component, and check
	// the handle we actually read (no stat-then-open race).  The config
	// names the admission policy and trusted uids/gids, so on a root run
	// it must be a root-owned 0600 regular file (checkPrivateFile).
	configFile, err := openTrustedFile(path, os.O_RDONLY)
	if err != nil {
		return cfg, err
	}
	defer configFile.Close()
	if err := checkOpenedPrivateFile(path, configFile, os.Geteuid()); err != nil {
		return cfg, err
	}
	kv, err := parseTOML(configFile, path)
	if err != nil {
		return cfg, err
	}

	str := func(key string, dst *string) error {
		v, ok := kv[key]
		if !ok {
			return nil
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("config: %s must be a string", key)
		}
		*dst = s
		delete(kv, key)
		return nil
	}
	integer := func(key string, dst *int) error {
		v, ok := kv[key]
		if !ok {
			return nil
		}
		n, ok := v.(int64)
		if !ok {
			return fmt.Errorf("config: %s must be an integer", key)
		}
		*dst = int(n)
		delete(kv, key)
		return nil
	}
	u32 := func(key string, dst *uint32) error {
		v, ok := kv[key]
		if !ok {
			return nil
		}
		n, ok := v.(int64)
		if !ok || n < 0 || n > 0xffffffff {
			return fmt.Errorf("config: %s must be a uint32", key)
		}
		*dst = uint32(n)
		delete(kv, key)
		return nil
	}
	seconds := func(key string, dst *time.Duration) error {
		v, ok := kv[key]
		if !ok {
			return nil
		}
		n, ok := v.(int64)
		if !ok || n <= 0 {
			return fmt.Errorf("config: %s must be a positive integer of seconds", key)
		}
		*dst = time.Duration(n) * time.Second
		delete(kv, key)
		return nil
	}
	list := func(key string, dst *[]string) error {
		v, ok := kv[key]
		if !ok {
			return nil
		}
		xs, ok := v.([]string)
		if !ok {
			return fmt.Errorf("config: %s must be an array of strings", key)
		}
		*dst = xs
		delete(kv, key)
		return nil
	}

	for _, f := range []struct {
		key string
		dst *string
	}{
		{"daemon.socket", &cfg.SocketPath},
		{"daemon.state_dir", &cfg.StateDir},
		{"daemon.audit_log", &cfg.AuditPath},
		{"daemon.creds_file", &cfg.CredsPath},
		{"daemon.trace_file", &cfg.TracePath},
		{"webauthn.rp_id", &cfg.RPID},
		{"webauthn.origin", &cfg.Origin},
		{"webauthn.rp_display_name", &cfg.RPDisplayName},
		{"policy.required_role", &cfg.Policy.RequiredRole},
	} {
		if err := str(f.key, f.dst); err != nil {
			return cfg, err
		}
	}
	for _, f := range []struct {
		key string
		dst *int
	}{
		{"daemon.max_pending", &cfg.MaxPending},
		{"daemon.max_request_bytes", &cfg.MaxRequestBytes},
		{"daemon.max_output_bytes", &cfg.MaxOutputBytes},
		{"daemon.max_pending_per_uid", &cfg.MaxPendingPerUID},
		{"daemon.pending_reserve", &cfg.PendingReserve},
		{"daemon.max_concurrent_exec", &cfg.MaxConcurrentExec},
		{"daemon.max_conns", &cfg.MaxConns},
		{"daemon.max_watchers", &cfg.MaxWatchers},
		{"daemon.max_records", &cfg.MaxRecords},
		{"daemon.max_history", &cfg.MaxHistory},
		{"daemon.audit_keep_files", &cfg.AuditKeepFiles},
	} {
		if err := integer(f.key, f.dst); err != nil {
			return cfg, err
		}
	}
	// The audit quota is byte-sized, so it gets its own int64 reader.
	if v, ok := kv["daemon.audit_max_bytes"]; ok {
		n, ok := v.(int64)
		if !ok || n <= 0 {
			return cfg, errors.New("config: daemon.audit_max_bytes must be a positive integer of bytes")
		}
		cfg.AuditMaxBytes = n
		delete(kv, "daemon.audit_max_bytes")
	}
	for _, f := range []struct {
		key string
		dst *uint32
	}{
		{"daemon.socket_gid", &cfg.SocketGID},
		{"daemon.approver_gid", &cfg.ApproverGID},
		{"daemon.ui_uid", &cfg.UIUID},
	} {
		if err := u32(f.key, f.dst); err != nil {
			return cfg, err
		}
	}
	for _, f := range []struct {
		key string
		dst *time.Duration
	}{
		{"daemon.ttl_seconds", &cfg.TTL},
		{"daemon.exec_timeout_seconds", &cfg.ExecTimeout},
		{"daemon.sweep_interval_seconds", &cfg.SweepInterval},
		{"daemon.idle_timeout_seconds", &cfg.IdleTimeout},
		{"daemon.write_timeout_seconds", &cfg.WriteTimeout},
		{"daemon.result_ttl_seconds", &cfg.ResultTTL},
	} {
		if err := seconds(f.key, f.dst); err != nil {
			return cfg, err
		}
	}
	for _, f := range []struct {
		key string
		dst *[]string
	}{
		{"policy.identities", &cfg.Policy.Identities},
		{"policy.tags", &cfg.Policy.Tags},
		{"policy.devices", &cfg.Policy.Devices},
	} {
		if err := list(f.key, f.dst); err != nil {
			return cfg, err
		}
	}

	if v, ok := kv["daemon.host_stable_id"]; ok {
		s, ok := v.(string)
		if !ok {
			return cfg, errors.New("config: daemon.host_stable_id must be a hex string")
		}
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return cfg, errors.New("config: daemon.host_stable_id must be 64 hex characters (32 bytes)")
		}
		cfg.HostStableID = b
		delete(kv, "daemon.host_stable_id")
	}

	if len(kv) > 0 {
		var unknown []string
		for k := range kv {
			unknown = append(unknown, k)
		}
		return cfg, fmt.Errorf("config: unknown keys: %s", strings.Join(sorted(unknown), ", "))
	}
	// Back-compat: configs written before audit_log existed get the
	// state-dir default; an explicitly relative audit_log still fails
	// Validate.  (Validate itself requires a non-empty absolute path, so
	// a code-built Config cannot silently lose its audit trail.)
	if cfg.AuditPath == "" && filepath.IsAbs(cfg.StateDir) {
		cfg.AuditPath = filepath.Join(cfg.StateDir, "audit.log")
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// checkPrivateFile refuses a policy or secret file that group or other can
// read when the daemon runs as root.  The config names the RP, the admission
// policy and the socket's trusted GIDs; the credential registry holds public
// keys and the identities they are bound to.  Both are 0600 root by SPEC §8.
// The check is skipped for unprivileged runs (tests, developer tools), where
// the file cannot protect a root execution anyway.
func checkPrivateFile(path string, fi os.FileInfo, euid int) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing %s: not a regular file (%s)", path, fi.Mode().Type())
	}
	if euid != 0 {
		return nil
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("refusing %s: accessible by group/other (%04o); want 0600", path, perm)
	}
	// A 0600 file owned by a non-root uid is still attacker-writable: its
	// owner can rewrite the policy (or the credential registry) at will.
	// A root daemon must only trust root-owned trusted files.
	if uid, ok := fileOwnerUID(fi); ok && uid != 0 {
		return fmt.Errorf("refusing %s: owned by uid %d, not root; want root-owned 0600", path, uid)
	}
	return nil
}

// Validate checks the invariants the daemon relies on.
func (c Config) Validate() error {
	if c.SocketPath == "" {
		return errors.New("config: daemon.socket is required")
	}
	if !filepath.IsAbs(c.SocketPath) {
		return errors.New("config: daemon.socket must be absolute")
	}
	if c.StateDir == "" {
		return errors.New("config: daemon.state_dir is required")
	}
	if !filepath.IsAbs(c.StateDir) {
		return errors.New("config: daemon.state_dir must be absolute")
	}
	// TSA-13: every trusted storage path must be absolute.  A relative
	// path would silently resolve against the daemon's working directory
	// (a service manager's cwd, not a trusted storage location), and an
	// empty audit path would fail late and obscurely at open time.
	if c.AuditPath == "" {
		return errors.New("config: daemon.audit_log is required")
	}
	if !filepath.IsAbs(c.AuditPath) {
		return errors.New("config: daemon.audit_log must be absolute")
	}
	if c.CredsPath != "" && !filepath.IsAbs(c.CredsPath) {
		return errors.New("config: daemon.creds_file must be absolute")
	}
	if c.TracePath != "" && !filepath.IsAbs(c.TracePath) {
		return errors.New("config: daemon.trace_file must be absolute")
	}
	if len(c.HostStableID) != 32 {
		return errors.New("config: daemon.host_stable_id is required (32 bytes)")
	}
	if c.UIUID == 0 {
		return errors.New("config: daemon.ui_uid is required and must be nonzero (the UI authority is kernel-authenticated)")
	}
	if c.RPID == "" || c.Origin == "" {
		return errors.New("config: webauthn.rp_id and webauthn.origin are required")
	}
	if c.Policy.RequiredRole == "" {
		return errors.New("config: policy.required_role is required")
	}
	if c.TTL <= 0 || c.ExecTimeout <= 0 || c.SweepInterval <= 0 {
		return errors.New("config: ttl, exec timeout and sweep interval must be positive")
	}
	if c.MaxPending <= 0 || c.MaxRequestBytes < 1024 || c.MaxOutputBytes <= 0 {
		return errors.New("config: limits must be positive")
	}
	// TSA-06 bounds: each must be a coherent, positive capacity.
	if c.MaxPendingPerUID <= 0 || c.MaxPendingPerUID > c.MaxPending {
		return errors.New("config: daemon.max_pending_per_uid must be in [1, max_pending]")
	}
	if c.PendingReserve < 0 || c.PendingReserve >= c.MaxPending {
		return errors.New("config: daemon.pending_reserve must be in [0, max_pending)")
	}
	if c.MaxConcurrentExec <= 0 {
		return errors.New("config: daemon.max_concurrent_exec must be positive")
	}
	if c.MaxConns <= 0 || c.MaxWatchers <= 0 {
		return errors.New("config: daemon.max_conns and daemon.max_watchers must be positive")
	}
	if c.IdleTimeout <= 0 || c.WriteTimeout <= 0 {
		return errors.New("config: daemon idle/write timeouts must be positive")
	}
	if c.ResultTTL < c.ExecTimeout {
		return errors.New("config: daemon.result_ttl_seconds must be at least exec_timeout_seconds (a result must outlive its execution)")
	}
	if c.MaxRecords < c.MaxPending {
		return errors.New("config: daemon.max_records must be at least max_pending")
	}
	if c.MaxHistory <= 0 {
		return errors.New("config: daemon.max_history must be positive")
	}
	if c.AuditMaxBytes < 0 || c.AuditMaxBytes > 1<<40 {
		return errors.New("config: daemon.audit_max_bytes must be between 0 (never rotate) and 1 TiB")
	}
	if c.AuditMaxBytes > 0 && c.AuditMaxBytes < 4096 {
		return errors.New("config: daemon.audit_max_bytes must be 0 (never rotate) or at least 4096")
	}
	if c.AuditKeepFiles < 1 {
		return errors.New("config: daemon.audit_keep_files must be at least 1")
	}
	return nil
}

// ---------------------------------------------------------------- TOML subset

// parseTOML parses the small TOML subset the config uses from an already
// opened (and, for LoadConfig, already checked) handle: sections,
// `key = value` with strings, integers, booleans and arrays of strings, `#`
// comments.  Anything else is an error.  name labels errors with the path.
func parseTOML(r io.Reader, name string) (map[string]any, error) {
	out := map[string]any{}
	section := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(stripComment(sc.Text()))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") || strings.Contains(line, "=") {
				return nil, fmt.Errorf("%s:%d: malformed section header", name, lineNo)
			}
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section == "" || strings.ContainsAny(section, "[]") {
				return nil, fmt.Errorf("%s:%d: malformed section name", name, lineNo)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("%s:%d: expected key = value", name, lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		if key == "" || strings.ContainsAny(key, " .[]\"") {
			return nil, fmt.Errorf("%s:%d: malformed key %q", name, lineNo, key)
		}
		v, err := parseTOMLValue(strings.TrimSpace(line[eq+1:]))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", name, lineNo, err)
		}
		full := key
		if section != "" {
			full = section + "." + key
		}
		if _, dup := out[full]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate key %q", name, lineNo, full)
		}
		out[full] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func stripComment(s string) string {
	inStr := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
		} else if c == '#' {
			return s[:i]
		}
	}
	return s
}

func parseTOMLValue(s string) (any, error) {
	switch {
	case s == "true":
		return true, nil
	case s == "false":
		return false, nil
	case strings.HasPrefix(s, "\""):
		return parseTOMLString(s)
	case strings.HasPrefix(s, "["):
		if !strings.HasSuffix(s, "]") {
			return nil, errors.New("unterminated array")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []string{}, nil
		}
		var out []string
		for _, part := range splitTopLevel(inner) {
			v, err := parseTOMLString(strings.TrimSpace(part))
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	default:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unsupported TOML value %q", s)
		}
		return n, nil
	}
}

// splitTopLevel splits an array body on commas outside string literals.
func splitTopLevel(s string) []string {
	var parts []string
	inStr, esc, start := false, false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case ',':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseTOMLString(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("expected a quoted string, got %q", s)
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s)-1 {
			return "", errors.New("dangling escape in string")
		}
		switch s[i] {
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		default:
			return "", fmt.Errorf("unsupported escape \\%c", s[i])
		}
	}
	return b.String(), nil
}

func sorted(xs []string) []string {
	out := append([]string(nil), xs...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
