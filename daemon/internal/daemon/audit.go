package daemon

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry is one hash-chained NDJSON record (SPEC.md §8).  All fields are
// always emitted (nil optionals as JSON null) so the canonical form used for
// hashing is unambiguous.
type AuditEntry struct {
	TS            string   `json:"ts"`
	Event         string   `json:"event"`
	ID            string   `json:"id"`
	StatementHash string   `json:"statement_hash"`
	Argv          []string `json:"argv"`
	Cwd           string   `json:"cwd"`
	Reason        string   `json:"reason"`
	Identity      *string  `json:"identity"`
	// Device is the stable device ID (tailnet node StableID) the approving
	// connection was presented from, as claimed by the UI over the socket.
	// Like Identity it is a claim, not an independent verification; the
	// verified credential is bound to the (identity, device) pair and the
	// kernel rejects either half alone.
	Device *string `json:"device"`
	// IdentitySource records how the identity above was established.  Over the
	// unix socket the daemon only has the peer's kernel uid/gid, so an
	// approve/deny identity is a claim forwarded by the UI process, not an
	// independently verified tailnet identity.  The passkey assertion, not
	// this string, is the authority; the field keeps the audit honest.
	IdentitySource string  `json:"identity_source,omitempty"`
	CredID        *string  `json:"cred_id"`
	Decision      string   `json:"decision"`
	RejectReason  string   `json:"reject_reason"`
	ExitCode      *int     `json:"exit_code"`
	PrevHash      string   `json:"prev_hash"`
	Hash          string   `json:"hash"`

	// Evidence kept so `audit verify` can re-derive the challenge from the
	// statement and re-verify the stored assertion offline (SPEC.md §3, §8).
	Statement *string `json:"statement"` // base64 statement bytes
	Challenge *string `json:"challenge"` // hex SHA-256 challenge
	Assertion *string `json:"assertion"` // raw WebAuthn assertion JSON

	// TSA-11 clone-counter evidence.  SignCount is the counter the assertion's
	// authenticator data presented, PrevSignCount the counter stored before it,
	// SignCountChanged whether the stored counter advanced, and CloneWarning
	// whether that assertion raised a CloneWarning (also appended as its own
	// audit event).  A nil pointer means "not recorded" — the assertion never
	// reached the counter policy (a synthetic or rejected-before-verification
	// request).  All four are pointers with omitempty on purpose: entries
	// written before TSA-11 must re-encode byte-identically, or re-hashing an
	// existing log during `audit verify` would break the chain.
	SignCount        *uint32 `json:"sign_count,omitempty"`
	PrevSignCount    *uint32 `json:"prev_sign_count,omitempty"`
	SignCountChanged *bool   `json:"sign_count_changed,omitempty"`
	CloneWarning     *bool   `json:"clone_warning,omitempty"`
}

// canonical returns the bytes hashed for this entry: the entry with Hash
// cleared, marshalled by encoding/json (struct field order is fixed, no maps).
func (e AuditEntry) canonical() ([]byte, error) {
	e.Hash = ""
	return json.Marshal(e)
}

// Auditor appends entries durably (write + fsync) to a hash-chained log.
type Auditor struct {
	mu   sync.Mutex
	f    *os.File
	path string
	prev []byte
	now  func() time.Time
}

var zeroHash = make([]byte, sha256.Size)

// IdentitySourceSocketClaim marks an identity the daemon received as a string
// over the local unix socket.  The socket authenticates a uid/gid, never a
// tailnet login: the UI process supplies this value.  Approval authority is the
// verified WebAuthn assertion against a credential bound to that identity.
const IdentitySourceSocketClaim = "unix-socket-claim"

// OpenAuditor opens (creating if needed) the audit log, verifies the existing
// chain, and resumes from its last hash.  A broken chain is a startup error.
func OpenAuditor(path string) (*Auditor, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if created {
		// Make the directory entry durable too.
		if d, err := os.Open(filepath.Dir(path)); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	a := &Auditor{f: f, path: path, prev: zeroHash, now: time.Now}
	last, err := verifyChain(path, nil)
	if err != nil {
		f.Close()
		return nil, err
	}
	if last != "" {
		h, err := hex.DecodeString(last)
		if err != nil || len(h) != sha256.Size {
			f.Close()
			return nil, errors.New("audit: last hash is malformed")
		}
		a.prev = h
	}
	return a, nil
}

func (a *Auditor) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}

// Append chains, writes and fsyncs one entry.  It returns only after the entry
// is durable, so a caller can spawn a process after Append and know the
// approval is on disk first.
func (a *Auditor) Append(e AuditEntry) (AuditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e.TS == "" {
		e.TS = a.now().UTC().Format(time.RFC3339Nano)
	}
	e.PrevHash = hex.EncodeToString(a.prev)
	canon, err := e.canonical()
	if err != nil {
		return e, err
	}
	h := sha256.New()
	h.Write(a.prev)
	h.Write(canon)
	digest := h.Sum(nil)
	e.Hash = hex.EncodeToString(digest)

	line, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	line = append(line, '\n')
	if _, err := a.f.Write(line); err != nil {
		return e, err
	}
	if err := a.f.Sync(); err != nil {
		return e, err
	}
	a.prev = digest
	return e, nil
}

// VerifyReport summarises a verified audit log.
type VerifyReport struct {
	Entries   int
	Approvals int
	LastHash  string
}

// VerifyAudit re-walks the hash chain and, for every approval entry, calls the
// hook with enough stored evidence to re-derive the challenge and re-verify the
// assertion.  A nil hook checks the chain only.
func VerifyAudit(path string, hook func(AuditEntry) error) (VerifyReport, error) {
	last, err := verifyChain(path, hook)
	if err != nil {
		return VerifyReport{}, err
	}
	rep := VerifyReport{LastHash: last}
	// Count entries for the report.
	f, err := os.Open(path)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			rep.Entries++
			if e.Event == "approve" && e.Assertion != nil {
				rep.Approvals++
			}
		}
	}
	return rep, sc.Err()
}

// verifyChain is the shared chain walk.  It returns the final hash.
func verifyChain(path string, hook func(AuditEntry) error) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	prev := zeroHash
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return "", fmt.Errorf("audit: line %d: %w", line, err)
		}
		gotPrev, err := hex.DecodeString(e.PrevHash)
		if err != nil || len(gotPrev) != sha256.Size {
			return "", fmt.Errorf("audit: line %d: malformed prev_hash", line)
		}
		if !equalBytes(gotPrev, prev) {
			return "", fmt.Errorf("audit: line %d: prev_hash does not match the chain", line)
		}
		canon, err := e.canonical()
		if err != nil {
			return "", err
		}
		h := sha256.New()
		h.Write(prev)
		h.Write(canon)
		want := h.Sum(nil)
		got, err := hex.DecodeString(e.Hash)
		if err != nil || !equalBytes(got, want) {
			return "", fmt.Errorf("audit: line %d: hash does not match the entry", line)
		}
		if hook != nil && e.Event == "approve" {
			if err := hook(e); err != nil {
				return "", fmt.Errorf("audit: line %d: %w", line, err)
			}
		}
		prev = want
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(prev), nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
