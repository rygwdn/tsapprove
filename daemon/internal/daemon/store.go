package daemon

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"tsapprove/internal/core"
)

// Credential is one enrolled authenticator (SPEC.md §4 enrollment step 3).
// BoundIdentity and BoundDevice are granted as a pair and required as a pair:
// the kernel rejects an approval that presents only one half.
type Credential struct {
	ID            []byte              `json:"id"`
	Key           webauthn.Credential `json:"key"`
	BoundIdentity string              `json:"bound_identity"`
	BoundDevice   string              `json:"bound_device"`
	Label         string              `json:"label"`
	CreatedAt     time.Time           `json:"created_at"`
}

type credentialFile struct {
	Version     int          `json:"version"`
	Credentials []Credential `json:"credentials"`
}

// Pending is one submitted approval request.
type Pending struct {
	ID           []byte
	Statement    []byte
	Challenge    []byte
	Rendered     string
	ExpiresAt    int64 // unix seconds
	RequesterUID uint32
	Argv         [][]byte
	Cwd          string
	Reason       string
	Env          [][2]string
	Status       core.Status
	CreatedAt    int64

	ExitCode  *int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
	TimedOut  bool
	RunError  string

	done chan struct{}
	sink OutputSink
}

// Snapshot is a copy safe to hand outside the store lock.
type Snapshot struct {
	ID           []byte
	Statement    []byte
	Challenge    []byte
	Rendered     string
	ExpiresAt    int64
	RequesterUID uint32
	Status       core.Status
	CreatedAt    int64
	Argv         [][]byte
	Cwd          string
	Reason       string
	Env          [][2]string
	ExitCode     *int
	Stdout       []byte
	Stderr       []byte
	Truncated    bool
	TimedOut     bool
	RunError     string
}

func (p *Pending) snapshot() Snapshot {
	s := Snapshot{
		ID: p.ID, Statement: p.Statement, Challenge: p.Challenge,
		Rendered: p.Rendered, ExpiresAt: p.ExpiresAt, RequesterUID: p.RequesterUID,
		Status: p.Status, CreatedAt: p.CreatedAt, Argv: p.Argv, Cwd: p.Cwd, Reason: p.Reason, Env: p.Env,
		Stdout: p.Stdout, Stderr: p.Stderr,
		Truncated: p.Truncated, TimedOut: p.TimedOut, RunError: p.RunError,
	}
	if p.ExitCode != nil {
		v := *p.ExitCode
		s.ExitCode = &v
	}
	return s
}

// Store is the daemon's state: the pending table, the credential registry and
// the audit log.  Every decision that can lead to execution is made (and the
// record consumed) under one mutex, using the verified kernel.
type Store struct {
	mu       sync.Mutex
	cfg      Config
	audit    *Auditor
	trace    *Trace
	clock    func() time.Time
	runner   Runner
	records  map[string]*Pending
	creds    map[string]Credential
	watchers map[chan struct{}]struct{}
}

func NewStore(cfg Config, audit *Auditor, trace *Trace, clock func() time.Time, runner Runner) (*Store, error) {
	if clock == nil {
		clock = time.Now
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	s := &Store{
		cfg: cfg, audit: audit, trace: trace, clock: clock, runner: runner,
		records: map[string]*Pending{}, creds: map[string]Credential{}, watchers: map[chan struct{}]struct{}{},
	}
	if cfg.CredsPath != "" {
		if err := s.loadCredentials(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// SubscribeChanges returns a coalescing blocking watch channel and an
// idempotent unsubscribe function. Each listener gets its own channel, so one
// browser or push worker cannot consume another listener's invalidation.
func (s *Store) SubscribeChanges() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.watchers[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.watchers, ch)
			close(ch)
			s.mu.Unlock()
		})
	}
	return ch, cancel
}

func (s *Store) signalChangeLocked() {
	for ch := range s.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// ---------------------------------------------------------------- credentials

func (s *Store) loadCredentials() error {
	if fi, err := os.Stat(s.cfg.CredsPath); err == nil {
		if err := checkPrivateFile(s.cfg.CredsPath, fi, os.Geteuid()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := os.ReadFile(s.cfg.CredsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var cf credentialFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return fmt.Errorf("credentials: %w", err)
	}
	if cf.Version != 1 {
		return fmt.Errorf("credentials: unsupported version %d", cf.Version)
	}
	for _, c := range cf.Credentials {
		if len(c.ID) == 0 || c.BoundIdentity == "" || c.BoundDevice == "" {
			return errors.New("credentials: malformed entry (must bind identity and device)")
		}
		s.creds[hex.EncodeToString(c.ID)] = c
	}
	return nil
}

// sealPath is the durable marker that first-approver bootstrap has completed.
// Its existence closes the bootstrap window across restarts, even before any
// credential could be removed.
func (s *Store) sealPath() string {
	return filepath.Join(s.cfg.StateDir, "bootstrap.sealed")
}

// BootstrapSealed reports whether the one-time first-approver registration
// has already been durably recorded.
func (s *Store) BootstrapSealed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sealedLocked()
}

func (s *Store) sealedLocked() bool {
	_, err := os.Stat(s.sealPath())
	return err == nil
}

// BootstrapAvailable reports whether a bootstrap window may be opened: only
// while the registry is empty and the seal does not exist.
func (s *Store) BootstrapAvailable() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sealedLocked() {
		return false, "bootstrap is sealed (first approver already enrolled)"
	}
	if len(s.creds) != 0 {
		return false, "a credential is already registered"
	}
	return true, ""
}

func (s *Store) persistCredentialsLocked() error {
	if s.cfg.CredsPath == "" {
		return nil
	}
	cf := credentialFile{Version: 1}
	for _, c := range s.creds {
		cf.Credentials = append(cf.Credentials, c)
	}
	// Stable order for reproducibility.
	for i := 1; i < len(cf.Credentials); i++ {
		for j := i; j > 0 && hex.EncodeToString(cf.Credentials[j].ID) < hex.EncodeToString(cf.Credentials[j-1].ID); j-- {
			cf.Credentials[j], cf.Credentials[j-1] = cf.Credentials[j-1], cf.Credentials[j]
		}
	}
	data, err := json.MarshalIndent(cf, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.cfg.CredsPath, data, 0o600)
}

// CredentialsFor returns the stored WebAuthn credentials bound to identity.
func (s *Store) CredentialsFor(identity string) []webauthn.Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []webauthn.Credential
	for _, c := range s.creds {
		if c.BoundIdentity == identity {
			out = append(out, c.Key)
		}
	}
	return out
}

// CredentialByID returns the credential bound to a raw credential id.
func (s *Store) CredentialByID(id []byte) (Credential, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[hex.EncodeToString(id)]
	return c, ok
}

// AddCredential enrolls a credential and persists the registry durably.
// Requires the full (identity, device) pair; used by the admin enrollment
// path. The one-time first-approver path uses BootstrapComplete.
func (s *Store) AddCredential(c Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.BoundIdentity == "" || c.BoundDevice == "" {
		return errors.New("credential must bind both identity and device")
	}
	key := hex.EncodeToString(c.ID)
	if _, exists := s.creds[key]; exists {
		return errors.New("credential is already enrolled")
	}
	s.creds[key] = c
	if err := s.persistCredentialsLocked(); err != nil {
		delete(s.creds, key)
		return err
	}
	if err := s.auditAppend(AuditEntry{
		Event: "enroll", CredID: strPtr(hex.EncodeToString(c.ID)),
		Identity: strPtr(c.BoundIdentity), Device: strPtr(c.BoundDevice),
		Decision: "enrolled",
	}); err != nil {
		delete(s.creds, key)
		_ = s.persistCredentialsLocked()
		return err
	}
	s.traceEvent("enroll", map[string]any{
		"cred": hex.EncodeToString(c.ID), "identity": c.BoundIdentity,
		"device": c.BoundDevice,
	})
	s.signalChangeLocked()
	return nil
}

// BootstrapComplete registers the first credential and seals bootstrap, atomically
// under the store lock: exactly one caller can succeed. The registry must be
// empty and unsealed; the credential is persisted, then the seal is written.
// If persisting succeeds but the seal write fails, the registry is non-empty
// anyway, so bootstrap stays closed — the safe state never depends on the
// seal alone.
func (s *Store) BootstrapComplete(c Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sealedLocked() {
		return errors.New("bootstrap is sealed (first approver already enrolled)")
	}
	if len(s.creds) != 0 {
		return errors.New("bootstrap: a credential is already registered")
	}
	if c.BoundIdentity == "" || c.BoundDevice == "" {
		return errors.New("bootstrap: credential must bind both identity and device")
	}
	key := hex.EncodeToString(c.ID)
	s.creds[key] = c
	if err := s.persistCredentialsLocked(); err != nil {
		delete(s.creds, key)
		return err
	}
	// Durable seal: a single marker file, written atomically, checked on
	// every subsequent bootstrap_begin.
	if err := writeFileAtomic(s.sealPath(),
		[]byte("tsapprove first-approver bootstrap sealed at "+s.clock().UTC().Format(time.RFC3339)+"\n"),
		0o600); err != nil {
		delete(s.creds, key)
		_ = s.persistCredentialsLocked()
		return fmt.Errorf("bootstrap seal: %w", err)
	}
	if err := s.auditAppend(AuditEntry{
		Event: "enroll", CredID: strPtr(hex.EncodeToString(c.ID)),
		Identity: strPtr(c.BoundIdentity), Device: strPtr(c.BoundDevice),
		Decision: "bootstrap-enrolled",
	}); err != nil {
		delete(s.creds, key)
		_ = s.persistCredentialsLocked()
		_ = os.Remove(s.sealPath())
		return err
	}
	s.traceEvent("bootstrap_finish", map[string]any{
		"cred": hex.EncodeToString(c.ID), "identity": c.BoundIdentity,
		"device": c.BoundDevice,
	})
	s.signalChangeLocked()
	return nil
}

// SignCountDecision is the TSA-11 clone-counter outcome of one verified
// assertion.  Presented is the counter the assertion's authenticator data
// carried, Stored the counter held before it, Changed whether the stored
// counter advanced to Presented, and CloneWarning whether a non-advancing
// nonzero counter was recorded (never a rejection).
type SignCountDecision struct {
	Presented    uint32
	Stored       uint32
	Changed      bool
	CloneWarning bool
}

// AdvanceCredentialSignCount applies the clone-counter policy to the counter
// one assertion presented.  The policy is monotonic and warning-only (TSA-11):
//
//   - presented == 0: a synced passkey (or any non-counting authenticator)
//     legitimately reports zero forever.  Zero is accepted, never recorded as
//     a clone signal, and never lowers a nonzero stored counter.
//   - presented > stored: the counter advanced — store it (the only case that
//     writes).
//   - 0 < presented <= stored: the authenticator did not advance — record a
//     CloneWarning audit event and keep the higher stored value.  The
//     assertion itself is not rejected: the signature, origin, RP id,
//     challenge and UV checks already passed, and a legitimate assertion that
//     merely arrived out of order must not fail an approval.
//
// The comparison is done under the store mutex, so it is a compare-and-swap
// against the current value: a concurrent assertion can never lower the
// counter, whatever order the updates land in.  The caller additionally holds
// the per-credential lock across verification, this call and the consume, so
// the common path is fully serialised per credential.
func (s *Store) AdvanceCredentialSignCount(id []byte, presented uint32) (SignCountDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := hex.EncodeToString(id)
	c, ok := s.creds[key]
	if !ok {
		return SignCountDecision{}, errors.New("credential is not registered")
	}
	prev := c.Key.Authenticator.SignCount
	out := SignCountDecision{Presented: presented, Stored: prev}
	switch {
	case presented == 0:
		// Legitimate zero: nothing to store, nothing to warn about.
	case presented > prev:
		out.Changed = true
	default:
		out.CloneWarning = true
	}
	if out.Changed {
		c.Key.Authenticator.SignCount = presented
		s.creds[key] = c
		if err := s.persistCredentialsLocked(); err != nil {
			// The durable file is the authority: roll the in-memory value
			// back so the registry never claims a counter it does not hold.
			c.Key.Authenticator.SignCount = prev
			s.creds[key] = c
			return out, err
		}
	}
	if out.CloneWarning {
		if err := s.auditAppend(AuditEntry{
			Event:         "CloneWarning",
			CredID:        strPtr(key),
			Identity:      strPtr(c.BoundIdentity),
			Device:        strPtr(c.BoundDevice),
			Decision:      "clone-warning",
			Reason:        fmt.Sprintf("sign count did not advance: presented %d <= stored %d", presented, prev),
			SignCount:     uint32Ptr(presented),
			PrevSignCount: uint32Ptr(prev),
			// The stored counter is deliberately left alone.
			SignCountChanged: boolPtr(false),
			CloneWarning:     boolPtr(true),
		}); err != nil {
			return out, err
		}
		s.traceEvent("clone_warning", map[string]any{
			"cred": key, "identity": c.BoundIdentity,
			"presented": presented, "stored": prev,
		})
	}
	return out, nil
}

// ListCredentials returns registry metadata (never key material).
func (s *Store) ListCredentials() []CredentialInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CredentialInfo, 0, len(s.creds))
	for _, c := range s.creds {
		out = append(out, CredentialInfo{
			ID: hex.EncodeToString(c.ID), Label: c.Label,
			BoundIdentity: c.BoundIdentity,
			BoundDevice:   c.BoundDevice,
			CreatedAt:     c.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// credentialsForCoreLocked is the kernel's creds map: credential id -> the
// (identity, device) pair bound at enrollment.
func (s *Store) credentialsForCoreLocked() map[string]core.Principal {
	out := make(map[string]core.Principal, len(s.creds))
	for _, c := range s.creds {
		out[string(c.ID)] = core.Principal{
			User:   []byte(c.BoundIdentity),
			Device: []byte(c.BoundDevice),
		}
	}
	return out
}

// ---------------------------------------------------------------- submissions

// Submit creates a pending approval.  requesterUID comes from the kernel peer
// credentials, never from the request body.
type OutputSink interface {
	WriteOutput(stream string, chunk []byte) error
}

func (s *Store) Submit(argv [][]byte, cwd, reason string, requesterUID uint32) (Snapshot, error) {
	return s.SubmitStreaming(argv, cwd, reason, requesterUID, nil)
}

// SubmitStreaming attaches the connection-owned sink before the pending record
// is made visible to approvers.
func (s *Store) SubmitStreaming(argv [][]byte, cwd, reason string, requesterUID uint32, sink OutputSink) (Snapshot, error) {
	// Sampled under the mutex like Approve's decision time: the issued
	// statement's timestamps must match the sweep the same call performs.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	s.expireLocked(now)

	pending := 0
	for _, p := range s.records {
		if p.Status == core.Pending {
			pending++
		}
	}
	if pending >= s.cfg.MaxPending {
		return Snapshot{}, errors.New("pending table is full")
	}

	id := make([]byte, 16)
	nonce := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return Snapshot{}, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return Snapshot{}, err
	}
	expires := now.Add(s.cfg.TTL)
	stmt, err := core.NewStatement(core.StatementSpec{
		HostStableID: s.cfg.HostStableID,
		ApprovalID:   id,
		Nonce:        nonce,
		IssuedAt:     now.Unix(),
		ExpiresAt:    expires.Unix(),
		RequesterUID: requesterUID,
		Argv:         argv,
		Cwd:          []byte(cwd),
		Env:          envBytes(BaseEnv),
		Reason:       []byte(reason),
	})
	if err != nil {
		return Snapshot{}, err
	}
	p := &Pending{
		ID: id, Statement: core.Encode(stmt), Challenge: core.Challenge(stmt),
		Rendered: core.Render(stmt), ExpiresAt: expires.Unix(),
		RequesterUID: requesterUID, Argv: argv, Cwd: cwd, Reason: reason,
		Env: BaseEnv, Status: core.Pending, CreatedAt: now.Unix(),
		done: make(chan struct{}), sink: sink,
	}
	s.records[hex.EncodeToString(id)] = p
	if err := s.auditAppend(AuditEntry{
		Event: "submit", ID: hex.EncodeToString(id),
		StatementHash: hex.EncodeToString(p.Challenge),
		Argv:          stringsOf(argv), Cwd: cwd, Reason: reason,
		Decision:  "pending",
		Statement: strPtr(b64(p.Statement)), Challenge: strPtr(hex.EncodeToString(p.Challenge)),
	}); err != nil {
		delete(s.records, hex.EncodeToString(id))
		return Snapshot{}, err
	}
	s.traceEvent("submit", map[string]any{
		"id": hex.EncodeToString(id), "challenge": hex.EncodeToString(p.Challenge),
		"expires": p.ExpiresAt, "now": now.Unix(),
	})
	s.signalChangeLocked()
	return p.snapshot(), nil
}

func (s *Store) detachStreamSink(id []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.records[hex.EncodeToString(id)]; p != nil {
		p.sink = nil
	}
}

func (s *Store) streamSink(id []byte) OutputSink {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.records[hex.EncodeToString(id)]; p != nil {
		return p.sink
	}
	return nil
}

// ---------------------------------------------------------------- decisions

// Approve runs the verified decision and, on Execute, consumes the record
// before returning.  The caller may spawn the command only after this returns
// Execute; the record can never be approved twice.  device is the stable
// device ID the approval is presented from (a UI claim); the kernel requires
// the enrolled (identity, device) pair.  sc carries the TSA-11 clone-counter
// evidence of the assertion that authorized this approval (nil when the
// caller has no ceremony evidence, e.g. a synthetic approval in a test) and
// is recorded on the audit entry so the log shows whether the counter
// advanced or warned.
func (s *Store) Approve(id []byte, identity, device string, credID, assertionJSON []byte, sc *SignCountDecision) (Snapshot, core.Verdict, error) {
	// The decision time is sampled under the mutex so the expiry sweep, the
	// kernel decision and the audit entry all see the same instant even if
	// the clock moves concurrently.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	s.expireLocked(now)
	signCount, prevSignCount, signCountChanged, cloneWarning := counterFields(sc)

	key := hex.EncodeToString(id)
	p, ok := s.records[key]
	if !ok {
		return Snapshot{}, core.Verdict{Reason: "NoSuchPending"}, nil
	}
	st := core.NewStore(s.recordsForCoreLocked(), s.credentialsForCoreLocked())
	v := st.Decide(id, credID, []byte(identity), []byte(device), p.Challenge, now.Unix())
	if !v.Execute {
		_ = s.auditAppend(AuditEntry{
			Event: "approve", ID: key, StatementHash: hex.EncodeToString(p.Challenge),
			Argv: stringsOf(p.Argv), Cwd: p.Cwd, Reason: p.Reason,
			Identity: strPtr(identity), Device: strPtr(device),
			IdentitySource: IdentitySourceSocketClaim,
			CredID:         strPtr(hex.EncodeToString(credID)),
			Decision:       "reject", RejectReason: v.Reason,
			SignCount: signCount, PrevSignCount: prevSignCount,
			SignCountChanged: signCountChanged, CloneWarning: cloneWarning,
		})
		s.traceEvent("approve_rejected", map[string]any{"id": key, "reason": v.Reason})
		return p.snapshot(), v, nil
	}

	after := st.Consume(id)
	for _, r := range after {
		if hex.EncodeToString(r.ID) == key {
			p.Status = r.Status
		}
	}
	if p.Status != core.Consumed {
		return p.snapshot(), core.Verdict{Reason: "ConsumeFailed"}, errors.New("kernel did not consume the approved record")
	}
	if err := s.auditAppend(AuditEntry{
		Event: "approve", ID: key, StatementHash: hex.EncodeToString(p.Challenge),
		Argv: stringsOf(p.Argv), Cwd: p.Cwd, Reason: p.Reason,
		Identity: strPtr(identity), Device: strPtr(device),
		IdentitySource: IdentitySourceSocketClaim,
		CredID:         strPtr(hex.EncodeToString(credID)),
		Decision:       "execute",
		SignCount:      signCount, PrevSignCount: prevSignCount,
		SignCountChanged: signCountChanged, CloneWarning: cloneWarning,
		Statement: strPtr(b64(p.Statement)), Challenge: strPtr(hex.EncodeToString(p.Challenge)),
		Assertion: strPtr(string(assertionJSON)),
	}); err != nil {
		s.signalChangeLocked()
		return p.snapshot(), core.Verdict{Reason: "AuditFailed"}, err
	}
	s.traceEvent("approve", map[string]any{
		"id": key, "cred": hex.EncodeToString(credID), "identity": identity,
		"device":    device,
		"challenge": hex.EncodeToString(p.Challenge), "now": now.Unix(),
	})
	s.signalChangeLocked()
	return p.snapshot(), v, nil
}

// Deny moves a pending record to denied and wakes any waiter.
func (s *Store) Deny(id []byte, identity, device string) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := hex.EncodeToString(id)
	p, ok := s.records[key]
	if !ok {
		return Snapshot{}, errors.New("no such pending approval")
	}
	if p.Status != core.Pending {
		return p.snapshot(), fmt.Errorf("approval is %s", p.Status)
	}
	if err := s.auditAppend(AuditEntry{
		Event: "deny", ID: key, StatementHash: hex.EncodeToString(p.Challenge),
		Argv: stringsOf(p.Argv), Cwd: p.Cwd, Reason: p.Reason,
		Identity: strPtr(identity), Device: strPtr(device),
		IdentitySource: IdentitySourceSocketClaim,
		Decision:       "denied",
	}); err != nil {
		return p.snapshot(), err
	}
	p.Status = core.Denied
	close(p.done)
	s.traceEvent("deny", map[string]any{"id": key, "identity": identity})
	s.signalChangeLocked()
	return p.snapshot(), nil
}

// DispatchAllowed checks the consumed approval deadline immediately before a
// command is handed to the runner. Approval can be valid when consumed but
// expire before its asynchronous dispatch begins.
func (s *Store) DispatchAllowed(id []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.records[hex.EncodeToString(id)]
	return p != nil && p.Status == core.Consumed && s.clock().Unix() <= p.ExpiresAt
}

// WaitDone returns the record's completion signal.  The channel closes once
// the record has a final outcome: denied, expired, or an execution result
// recorded by RecordExecution.  Approving (consuming) a record does not close
// it — the execution result is still pending then.
func (s *Store) WaitDone(id []byte) (<-chan struct{}, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.records[hex.EncodeToString(id)]
	if !ok {
		return nil, false
	}
	return p.done, true
}

// RecordExecution stores the command outcome and appends the exec audit entry.
func (s *Store) RecordExecution(id []byte, res ExecResult, runErr error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := hex.EncodeToString(id)
	p, ok := s.records[key]
	if !ok {
		return errors.New("no such record")
	}
	code := res.ExitCode
	p.ExitCode = &code
	if runErr != nil {
		p.RunError = runErr.Error()
	}
	p.Stdout, p.Stderr = res.Stdout, res.Stderr
	p.Truncated, p.TimedOut = res.Truncated, res.TimedOut
	decision := "executed"
	if runErr != nil {
		decision = "exec-failed"
	} else if res.TimedOut {
		decision = "timed-out"
	}
	if err := s.auditAppend(AuditEntry{
		Event: "execute", ID: key, StatementHash: hex.EncodeToString(p.Challenge),
		Argv: stringsOf(p.Argv), Cwd: p.Cwd, Reason: p.Reason,
		Decision: decision, ExitCode: &code,
	}); err != nil {
		s.signalChangeLocked()
		close(p.done)
		return err
	}
	close(p.done)
	s.traceEvent("execute", map[string]any{"id": key, "exit": code, "timed_out": res.TimedOut})
	s.signalChangeLocked()
	return nil
}

// ExpireSweep expires every pending record past its deadline.
func (s *Store) ExpireSweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.clock())
}

func (s *Store) expireLocked(now time.Time) {
	for key, p := range s.records {
		if p.Status != core.Pending || now.Unix() <= p.ExpiresAt {
			continue
		}
		if err := s.auditAppend(AuditEntry{
			Event: "expire", ID: key, StatementHash: hex.EncodeToString(p.Challenge),
			Argv: stringsOf(p.Argv), Cwd: p.Cwd, Reason: p.Reason,
			Decision: "expired",
		}); err != nil {
			// Still expire: Decide independently refuses now > expires_at, so
			// the safe state does not depend on the audit write succeeding.
			fmt.Fprintf(os.Stderr, "tsapproved: audit expire %s: %v\n", key, err)
		}
		p.Status = core.Expired
		close(p.done)
		s.traceEvent("expire", map[string]any{"id": key, "now": now.Unix()})
		s.signalChangeLocked()
	}
}

// ---------------------------------------------------------------- queries

// Result returns a record, optionally waiting for it to finish.
func (s *Store) Result(id []byte, wait time.Duration) (Snapshot, bool) {
	key := hex.EncodeToString(id)
	s.mu.Lock()
	p, ok := s.records[key]
	if !ok {
		s.mu.Unlock()
		return Snapshot{}, false
	}
	s.mu.Unlock()

	if wait > 0 {
		select {
		case <-p.done:
		case <-time.After(wait):
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.snapshot(), true
}

// PendingList returns every record, newest state first.
func (s *Store) PendingList() []Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Snapshot, 0, len(s.records))
	for _, p := range s.records {
		out = append(out, p.snapshot())
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && string(out[j].ID) > string(out[j-1].ID); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (s *Store) recordsForCoreLocked() []core.Record {
	out := make([]core.Record, 0, len(s.records))
	for _, p := range s.records {
		out = append(out, core.Record{
			ID: p.ID, Challenge: p.Challenge,
			ExpiresAt: p.ExpiresAt, Status: p.Status,
		})
	}
	return out
}

// ---------------------------------------------------------------- helpers

func (s *Store) auditAppend(e AuditEntry) error {
	if s.audit == nil {
		return nil
	}
	_, err := s.audit.Append(e)
	return err
}

// Audit appends a caller-built entry to the hash chain (used by the server
// for events that touch no store state, e.g. the bootstrap window markers).
func (s *Store) Audit(e AuditEntry) error {
	return s.auditAppend(e)
}

func (s *Store) traceEvent(name string, fields map[string]any) {
	if s.trace != nil {
		s.trace.Event(name, fields)
	}
}

func stringsOf(bs [][]byte) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = string(b)
	}
	return out
}

func envBytes(env [][2]string) [][2][]byte {
	out := make([][2][]byte, len(env))
	for i, kv := range env {
		out[i] = [2][]byte{[]byte(kv[0]), []byte(kv[1])}
	}
	return out
}

func strPtr(s string) *string { return &s }

func uint32Ptr(v uint32) *uint32 { return &v }

func boolPtr(v bool) *bool { return &v }

// counterFields spreads a clone-counter decision into the four audit fields.
// A nil decision means "no ceremony evidence": every field stays unset, so a
// synthetic approval writes exactly the entry shape it wrote before TSA-11.
func counterFields(sc *SignCountDecision) (signCount, prevSignCount *uint32, changed, warned *bool) {
	if sc == nil {
		return nil, nil, nil, nil
	}
	return uint32Ptr(sc.Presented), uint32Ptr(sc.Stored), boolPtr(sc.Changed), boolPtr(sc.CloneWarning)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
