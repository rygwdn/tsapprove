package daemon

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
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

	// Exec is the file identity of argv[0] captured at submission (TSA-02).
	Exec ExecIdentity

	ExitCode  *int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
	TimedOut  bool
	RunError  string

	// finished is the unix-nano time done was closed (0 = still running).
	// Retention evicts finished records ResultTTL after this instant.
	finished int64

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
	Exec         ExecIdentity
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
		Exec:   p.Exec,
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
	cfg.applyBoundDefaults()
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
// The bool is false when the store is at its watcher bound (MaxWatchers):
// the caller must reject the subscription instead of taking unbounded
// memory for it.
func (s *Store) SubscribeChanges() (<-chan struct{}, func(), bool) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if len(s.watchers) >= s.cfg.MaxWatchers {
		s.mu.Unlock()
		return nil, func() {}, false
	}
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
	return ch, cancel, true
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
	// Open once without following a symlinked final component and check
	// the handle we read: the registry binds identities to credential
	// keys, so on a root run it must be a root-owned 0600 regular file.
	f, err := openTrustedFile(s.cfg.CredsPath, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := checkOpenedPrivateFile(s.cfg.CredsPath, f, os.Geteuid()); err != nil {
		return err
	}
	data, err := io.ReadAll(f)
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
		// TSA-10: the credential's public record, so the log itself carries
		// everything `audit verify` needs after this credential is revoked.
		CredKey: &c.Key,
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
		// TSA-10: credential evidence, as on the admin enroll path above.
		CredKey: &c.Key,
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

// RevokeCredential removes a credential from the authoritative registry in one
// durable atomic replacement. A successful return means subsequent daemon
// operations cannot use it, including assertions already in flight.
func (s *Store) RevokeCredential(idHex string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := hex.DecodeString(idHex)
	if err != nil || len(id) == 0 {
		return errors.New("credential id is malformed")
	}
	key := hex.EncodeToString(id)
	c, ok := s.creds[key]
	if !ok {
		return errors.New("credential is not registered")
	}
	delete(s.creds, key)
	if err := s.persistCredentialsLocked(); err != nil {
		s.creds[key] = c
		return err
	}
	if err := s.auditAppend(AuditEntry{Event: "revoke", CredID: strPtr(key), Identity: strPtr(c.BoundIdentity), Device: strPtr(c.BoundDevice), Decision: "revoked"}); err != nil {
		return fmt.Errorf("credential revoked but audit append failed: %w", err)
	}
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
//
// Admission is bounded on three axes (TSA-06), all checked under the lock
// after expiry and retention have run:
//
//   - the global table (MaxPending) — unchanged from SPEC.md §9;
//   - the requester's own share (MaxPendingPerUID) — one uid can never take
//     more than its slice, however fast it submits;
//   - the reserved human capacity (PendingReserve) — the last PendingReserve
//     slots only go to a requester that holds NO pending record, so an
//     existing flood can never consume the final free slots and a person
//     submitting their first request still gets in.
//
// Rejections are deliberate: they return an error without touching the audit
// log, so a flooding client cannot use the rejection path to fill the audit
// quota.
func (s *Store) SubmitStreaming(argv [][]byte, cwd, reason string, requesterUID uint32, sink OutputSink) (Snapshot, error) {
	// Sampled under the mutex like Approve's decision time: the issued
	// statement's timestamps must match the sweep the same call performs.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	s.expireLocked(now)
	s.trimLocked(now, s.cfg.MaxRecords-1)

	pending, perUID := 0, 0
	for _, p := range s.records {
		if p.Status != core.Pending {
			continue
		}
		pending++
		if p.RequesterUID == requesterUID {
			perUID++
		}
	}
	if pending >= s.cfg.MaxPending {
		return Snapshot{}, errors.New("pending table is full")
	}
	if perUID >= s.cfg.MaxPendingPerUID {
		return Snapshot{}, fmt.Errorf("requester limit reached: at most %d pending approvals per user", s.cfg.MaxPendingPerUID)
	}
	if s.cfg.PendingReserve > 0 && pending >= s.cfg.MaxPending-s.cfg.PendingReserve && perUID > 0 {
		return Snapshot{}, fmt.Errorf("pending table is full: the last %d slots are reserved for first-time requesters", s.cfg.PendingReserve)
	}
	if len(s.records) >= s.cfg.MaxRecords {
		return Snapshot{}, errors.New("record store is full (retention is behind; retry after the sweep)")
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
	// TSA-02: capture the executable's file identity now, so the approval
	// page can warn about a non-root-writable executable and dispatch can
	// refuse if the file changed after the operator approved it.
	execID, err := InspectExecutable(string(argv[0]))
	if err != nil {
		return Snapshot{}, fmt.Errorf("executable: %v", err)
	}
	p := &Pending{
		ID: id, Statement: core.Encode(stmt), Challenge: core.Challenge(stmt),
		Rendered: core.Render(stmt), ExpiresAt: expires.Unix(),
		RequesterUID: requesterUID, Argv: argv, Cwd: cwd, Reason: reason,
		Env: BaseEnv, Status: core.Pending, CreatedAt: now.Unix(),
		Exec: execID,
		done: make(chan struct{}), sink: sink,
	}
	s.records[hex.EncodeToString(id)] = p
	if err := s.auditAppend(AuditEntry{
		Event: "submit", ID: hex.EncodeToString(id),
		StatementHash: hex.EncodeToString(p.Challenge),
		Argv:          stringsOf(argv), Cwd: cwd, Reason: reason,
		Decision:   "pending",
		ArgvDigest: argvDigest(stringsOf(argv)), CwdDigest: digestHex([]byte(cwd)),
		Statement: strPtr(b64(p.Statement)), Challenge: strPtr(hex.EncodeToString(p.Challenge)),
	}); err != nil {
		delete(s.records, hex.EncodeToString(id))
		return Snapshot{}, err
	}
	s.traceEvent("submit", map[string]any{
		"id": hex.EncodeToString(id), "challenge": hex.EncodeToString(p.Challenge),
		"expires": p.ExpiresAt, "now": now.Unix(), "executable": string(argv[0]),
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
	// TSA-10: the credential record the assertion verified against.  Decide
	// just proved this (identity, device) pair is enrolled for this credID,
	// so the record necessarily exists; copy it out before the audit write.
	// (Read the map directly: Approve holds s.mu and CredentialByID would
	// deadlock.)
	credRecord := s.creds[hex.EncodeToString(credID)]
	credKeyCopy := credRecord.Key
	if err := s.auditAppend(AuditEntry{
		Event: "approve", ID: key, StatementHash: hex.EncodeToString(p.Challenge),
		Argv: stringsOf(p.Argv), Cwd: p.Cwd, Reason: p.Reason,
		Identity: strPtr(identity), Device: strPtr(device),
		IdentitySource: IdentitySourceSocketClaim,
		CredID:         strPtr(hex.EncodeToString(credID)),
		Decision:       "execute",
		// TSA-10 evidence: the credential record the assertion verified
		// against (for offline re-verification after revocation) and the
		// argv/cwd digests binding this entry to the executed command.
		CredKey:    &credKeyCopy,
		ArgvDigest: argvDigest(stringsOf(p.Argv)), CwdDigest: digestHex([]byte(p.Cwd)),
		SignCount: signCount, PrevSignCount: prevSignCount,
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
	finishLocked(p, s.clock())
	s.traceEvent("deny", map[string]any{"id": key, "identity": identity})
	s.signalChangeLocked()
	return p.snapshot(), nil
}

// VerifyExecutable re-inspects the executable recorded at submission and
// fails closed when it is no longer the same file (TSA-02): a replaced inode,
// a retargeted symlink, a swapped directory, or an edited file all change the
// captured identity.  Called immediately before dispatch; the approved
// command never runs a file other than the one shown for approval.
func (s *Store) VerifyExecutable(id []byte) error {
	s.mu.Lock()
	p := s.records[hex.EncodeToString(id)]
	var want ExecIdentity
	var path string
	if p != nil {
		want = p.Exec
		if len(p.Argv) > 0 {
			path = string(p.Argv[0])
		}
	}
	s.mu.Unlock()
	if p == nil {
		return errors.New("no such record")
	}
	got, err := InspectExecutable(path)
	if err != nil {
		return fmt.Errorf("executable changed after approval: %v", err)
	}
	if !want.Same(got) {
		return fmt.Errorf("executable changed after approval: approved %s, now %s", want.describe(), got.describe())
	}
	return nil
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
		// TSA-10 execution evidence: argv/cwd digests, the output-truncation
		// and timeout flags, and how long the command ran.
		ArgvDigest: argvDigest(stringsOf(p.Argv)), CwdDigest: digestHex([]byte(p.Cwd)),
		OutputTruncated: boolPtr(res.Truncated), TimedOut: boolPtr(res.TimedOut),
		DurationMS: durationPtr(res.Duration),
	}); err != nil {
		s.signalChangeLocked()
		finishLocked(p, s.clock())
		return err
	}
	finishLocked(p, s.clock())
	s.traceEvent("execute", map[string]any{"id": key, "exit": code, "timed_out": res.TimedOut, "executable": string(p.Argv[0]), "principal": "root"})
	s.signalChangeLocked()
	return nil
}

// ExpireSweep expires every pending record past its deadline, then runs the
// bounded retention trim. It is the daemon's periodic maintenance tick
// (server sweepLoop), deliberately the only scheduled memory reclaim: no
// unbounded in-process history accumulates between ticks.
func (s *Store) ExpireSweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	s.expireLocked(now)
	s.trimLocked(now, s.cfg.MaxRecords)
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
		finishLocked(p, now)
		s.traceEvent("expire", map[string]any{"id": key, "now": now.Unix()})
		s.signalChangeLocked()
	}
}

// finishLocked records the instant a record leaves the pending state: it
// closes done (exactly once, idempotently) and stamps the retention clock
// trimLocked evicts on. Callers hold s.mu.
func finishLocked(p *Pending, now time.Time) {
	select {
	case <-p.done:
		return // already finished
	default:
		p.finished = now.UnixNano()
		close(p.done)
	}
}

// trimLocked bounds memory: a finished record is evicted ResultTTL after it
// completed, and the hard cap `max` evicts the oldest finished records
// first.  Pending and still-executing records are never evicted — a record is
// only removable once done is closed, so a running command can never lose its
// result.  History beyond this lives in the durable audit log, not in RAM.
//
// Work is bounded by MaxRecords, so it is safe to run from the periodic
// sweep and from submit without ever becoming unbounded maintenance.  The
// sweep trims to MaxRecords; submit trims to MaxRecords-1 so the record it
// is about to add keeps the store within the cap.
func (s *Store) trimLocked(now time.Time, max int) {
	if s.cfg.ResultTTL > 0 {
		cutoff := now.Add(-s.cfg.ResultTTL).UnixNano()
		for key, p := range s.records {
			if p.Status == core.Pending || p.finished == 0 || p.finished > cutoff {
				continue
			}
			delete(s.records, key)
		}
	}
	if max <= 0 || len(s.records) <= max {
		return
	}
	type cand struct {
		key      string
		finished int64
	}
	var done []cand
	for key, p := range s.records {
		if p.Status == core.Pending || p.finished == 0 {
			continue
		}
		done = append(done, cand{key: key, finished: p.finished})
	}
	sort.Slice(done, func(i, j int) bool { return done[i].finished < done[j].finished })
	overflow := len(s.records) - max
	for _, c := range done {
		if overflow <= 0 {
			return
		}
		delete(s.records, c.key)
		overflow--
	}
}

// ---------------------------------------------------------------- queries

// DoneCh returns the channel that is closed when the record leaves the
// pending state (execute, deny or expire), letting a caller wait without
// polling. The bool is false when no such record exists.
func (s *Store) DoneCh(id []byte) (<-chan struct{}, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.records[hex.EncodeToString(id)]
	if !ok {
		return nil, false
	}
	return p.done, true
}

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

// PendingList returns every pending record plus the newest MaxHistory
// finished records (TSA-06 history bound), ordered by id descending — the
// historical order the UI already re-sorts per section. Older finished
// records are evicted from memory by trimLocked and live only in the audit
// log, so this query can never grow without bound.
func (s *Store) PendingList() []Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	var live []*Pending
	var finished []*Pending
	for _, p := range s.records {
		if p.Status == core.Pending {
			live = append(live, p)
		} else {
			finished = append(finished, p)
		}
	}
	sort.Slice(finished, func(i, j int) bool {
		if finished[i].finished != finished[j].finished {
			return finished[i].finished > finished[j].finished
		}
		return finished[i].CreatedAt > finished[j].CreatedAt
	})
	if len(finished) > s.cfg.MaxHistory {
		finished = finished[:s.cfg.MaxHistory]
	}
	out := make([]Snapshot, 0, len(live)+len(finished))
	for _, p := range live {
		out = append(out, p.snapshot())
	}
	for _, p := range finished {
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

// durationPtr records an execution duration in whole milliseconds for the
// TSA-10 audit evidence; a negative or zero duration (an injected runner in
// tests that never ran anything) still records as 0.
func durationPtr(d time.Duration) *int64 {
	ms := d.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return &ms
}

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

// fsyncFailureHook is a test seam (TSA-13): when set, every fsync in
// writeFileAtomic fails with the hook's error.  Production durability
// checks always run the real sync — fsync errors are failures, never
// silently ignored, because a write whose data never reached the disk may
// vanish (or, worse, resurrect stale content) across a crash.
var fsyncFailureHook func() error

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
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
	if err := syncDurability(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("fsync %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	// The rename must be durable too: fsync the parent directory, and
	// treat an error as a failure rather than best-effort.
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open %s for fsync: %w", dir, err)
	}
	if err := syncDurability(d); err != nil {
		d.Close()
		return fmt.Errorf("fsync %s: %w", dir, err)
	}
	return d.Close()
}

// syncDurability fsyncs f through the (nil in production) failure hook.
func syncDurability(f *os.File) error {
	if fsyncFailureHook != nil {
		return fsyncFailureHook()
	}
	return f.Sync()
}
