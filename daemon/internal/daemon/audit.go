package daemon

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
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
	CredID         *string `json:"cred_id"`
	Decision       string  `json:"decision"`
	RejectReason   string  `json:"reject_reason"`
	ExitCode       *int    `json:"exit_code"`
	PrevHash       string  `json:"prev_hash"`
	Hash           string  `json:"hash"`

	// Evidence kept so `audit verify` can re-derive the challenge from the
	// statement and re-verify the stored assertion offline (SPEC.md §3, §8).
	Statement *string `json:"statement"` // base64 statement bytes
	Challenge *string `json:"challenge"` // hex SHA-256 challenge
	Assertion *string `json:"assertion"` // raw WebAuthn assertion JSON

	// CredKey is the enrolled credential's public record (ID + public key,
	// never any secret) as evidence on enroll and executed-approval
	// entries (TSA-10).  It lets `audit verify` re-verify a historical
	// assertion after the credential has been revoked and removed from
	// the live registry, and lets it check the entry's cred_id /
	// identity / device claims against the credential that signed.
	// Pointer with omitempty so entries written before TSA-10 re-encode
	// byte-identically.
	CredKey *webauthn.Credential `json:"cred_key,omitempty"`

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

	// TSA-10 execution evidence.  ArgvDigest and CwdDigest bind the entry's
	// argv and cwd to their SHA-256 digests — an independent integrity check
	// that works even on entries that carry no statement bytes.  On `execute`
	// entries OutputTruncated/TimedOut/DurationMS record the execution
	// outcome: whether the capped output buffers dropped bytes, whether the
	// command was killed at the timeout, and the wall-clock time the command
	// ran.  All are omitted on entries written before TSA-10, which therefore
	// re-encode byte-identically and keep verifying.
	ArgvDigest      string `json:"argv_digest,omitempty"`
	CwdDigest       string `json:"cwd_digest,omitempty"`
	OutputTruncated *bool  `json:"output_truncated,omitempty"`
	TimedOut        *bool  `json:"timed_out,omitempty"`
	DurationMS      *int64 `json:"duration_ms,omitempty"`
}

// argvDigest binds a recorded argv: SHA-256 over the arguments joined with
// NUL.  The runner rejects argv elements containing NUL (exec.go), so the
// join is injective and the digest pins the exact arguments.
func argvDigest(argv []string) string {
	h := sha256.New()
	for i, a := range argv {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(a))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// digestHex is SHA-256 over raw bytes, hex encoded: the cwd digest shape.
func digestHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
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

	// off is the byte size of the current file as last known good; a failed
	// append rolls the file back to it so a torn line can never poison the
	// chain.  entries counts appends in the current file so rotation cannot
	// loop on a quota smaller than two entries.
	off     int64
	entries int
	// maxBytes rotates the log at this size (0 = never); keep is how many
	// rotated files survive.  Total audit files stay bounded at keep+1, so
	// disk usage is capped instead of growing forever.
	maxBytes int64
	keep     int
	// broken is sticky: once a rollback itself fails the file is no longer
	// trustworthy and every further append refuses (fail closed) rather
	// than writing into a possibly corrupt log.
	broken error
	// writeHook lets tests simulate a disk failure on demand.
	writeHook func([]byte) (int, error)
}

var zeroHash = make([]byte, sha256.Size)

// IdentitySourceSocketClaim marks an identity the daemon received as a string
// over the local unix socket.  The socket authenticates a uid/gid, never a
// tailnet login: the UI process supplies this value.  Approval authority is the
// verified WebAuthn assertion against a credential bound to that identity.
const IdentitySourceSocketClaim = "unix-socket-claim"

// openAuditFile opens (creating if needed) the audit log without following
// a symlinked final component, verifies the handle is a regular file, and
// forces 0600.  Every audit open — initial, rotation, and rollback — goes
// through here so a planted symlink can never redirect root appends (and
// the chmod) to an arbitrary target.
func openAuditFile(path string) (*os.File, error) {
	f, err := openTrustedFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	// The audit log carries the signed approval history: on a root run it
	// must be a root-owned 0600 regular file, checked on the handle we
	// opened (never a path stat, which races the open).
	if err := checkOpenedPrivateFile(path, f, os.Geteuid()); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// OpenAuditor opens (creating if needed) an audit log without rotation and
// resumes from its chain.
func OpenAuditor(path string) (*Auditor, error) {
	return OpenAuditorQuota(path, 0, 1)
}

// OpenAuditorQuota opens (creating if needed) the audit log, verifies the
// existing chain, and resumes from its last hash.  A broken chain is a
// startup error.  maxBytes > 0 enables rotation with keep rotated files
// retained (disk usage bounded at roughly (keep+1) * maxBytes).
func OpenAuditorQuota(path string, maxBytes int64, keep int) (*Auditor, error) {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	f, err := openAuditFile(path)
	if err != nil {
		return nil, err
	}
	if created {
		// Make the directory entry durable too.
		if d, err := os.Open(filepath.Dir(path)); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	a := &Auditor{f: f, path: path, prev: zeroHash, now: time.Now, maxBytes: maxBytes, keep: keep}
	if st, err := f.Stat(); err == nil {
		a.off = st.Size()
	}
	last, _, _, err := verifyChain(path, nil, nil)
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
// approval is on disk first.  A write or sync failure rolls the file back to
// the last good offset so no torn line survives to break the chain on the
// next open.
func (a *Auditor) Append(e AuditEntry) (AuditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.appendLocked(e)
}

func (a *Auditor) appendLocked(e AuditEntry) (AuditEntry, error) {
	if a.broken != nil {
		return e, fmt.Errorf("audit log is unusable: %w", a.broken)
	}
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
	n, werr := a.write(line)
	if werr == nil && n != len(line) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		a.rollbackLocked()
		return e, werr
	}
	if err := a.f.Sync(); err != nil {
		a.rollbackLocked()
		return e, err
	}
	a.prev = digest
	a.off += int64(len(line))
	a.entries++
	if a.maxBytes > 0 && a.off >= a.maxBytes && a.entries > 1 {
		if err := a.rotateLocked(); err != nil {
			// The entry above is already durable; a rotation problem must
			// not fail the append.  Disable rotation rather than retrying
			// (and failing) on every subsequent write.
			fmt.Fprintf(os.Stderr, "tsapproved: audit rotation disabled after failure: %v\n", err)
			a.maxBytes = 0
		}
	}
	return e, nil
}

// write funnels every append through one seam so tests can inject a disk
// failure.
func (a *Auditor) write(line []byte) (int, error) {
	if a.writeHook != nil {
		return a.writeHook(line)
	}
	return a.f.Write(line)
}

// rollbackLocked truncates a failed append back to the last known-good
// offset.  If the truncation itself fails the file is untrustworthy: mark it
// broken so every later append refuses instead of writing past damage.
func (a *Auditor) rollbackLocked() {
	if err := a.f.Truncate(a.off); err != nil {
		a.broken = fmt.Errorf("audit rollback failed (%v); refusing further appends", err)
		fmt.Fprintf(os.Stderr, "tsapproved: audit log %s is corrupt after a failed append: %v\n", a.path, err)
		return
	}
	_ = a.f.Sync()
}

// rotateLocked bounds audit disk usage: the current file becomes path.1,
// everything older shifts one step, and the file beyond the keep quota is
// dropped.  A fresh file then starts with a "rotate" entry carrying the old
// tip, so the chain continues unbroken across files and a later
// audit verify can prove it (the head rule accepts a rotate-marked head, or
// cross-file verification pins it to the previous file's tip).
func (a *Auditor) rotateLocked() error {
	keep := a.keep
	if keep < 1 {
		keep = 1
	}
	oldTip := hex.EncodeToString(a.prev)
	if err := a.f.Close(); err != nil {
		a.broken = fmt.Errorf("audit close before rotation failed: %w", err)
		return err
	}
	for i := keep; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", a.path, i)
		if i == keep {
			if err := os.Remove(src); err != nil && !errors.Is(err, os.ErrNotExist) {
				return a.failRotate(fmt.Errorf("drop %s: %w", src, err))
			}
			continue
		}
		dst := fmt.Sprintf("%s.%d", a.path, i+1)
		if err := os.Rename(src, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return a.failRotate(fmt.Errorf("rename %s: %w", src, err))
		}
	}
	if err := os.Rename(a.path, a.path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return a.failRotate(fmt.Errorf("rotate %s: %w", a.path, err))
	}
	f, err := openAuditFile(a.path)
	if err != nil {
		return a.failRotate(err)
	}
	if d, err := os.Open(filepath.Dir(a.path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	a.f = f
	a.off = 0
	a.entries = 0
	if _, merr := a.appendLocked(AuditEntry{
		Event:  "rotate",
		Reason: fmt.Sprintf("rotated to %s; previous_last_hash=%s; retained=%d", filepath.Base(a.path)+".1", oldTip, keep),
	}); merr != nil {
		// The fresh file could not be seeded (disk trouble): undo the
		// rotation entirely so the log stays one intact, verifiable file
		// instead of an empty head the cross-file check would reject.
		a.maxBytes = 0
		a.restoreAfterRotateLocked()
		return merr
	}
	return nil
}

// restoreAfterRotateLocked undoes a rotation whose marker never landed: the
// fresh file is empty, so drop it and rename the rotated file back.  If even
// that fails the log is marked broken and appends refuse (fail closed) rather
// than continuing a chain that no longer verifies.
func (a *Auditor) restoreAfterRotateLocked() {
	_ = a.f.Close()
	_ = os.Remove(a.path)
	if err := os.Rename(a.path+".1", a.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.broken = fmt.Errorf("audit rotation rollback failed (%w); the log needs manual repair", err)
		fmt.Fprintf(os.Stderr, "tsapproved: audit log %s needs manual repair: %v\n", a.path, err)
		return
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		a.broken = fmt.Errorf("audit reopen after rotation rollback failed: %w", err)
		return
	}
	_ = f.Chmod(0o600)
	a.f = f
	if st, err := f.Stat(); err == nil {
		a.off = st.Size()
	}
	a.entries = 1
}

// failRotate restores a usable log file after a rotation step failed.  The
// rename may already have happened, so the recovery reopens whatever is at
// path (creating it if the rename succeeded) and, when that leaves an empty
// file in front of a non-zero chain tip, seeds it with a rotate entry so the
// next startup still verifies.  Rotation is switched off either way.
func (a *Auditor) failRotate(err error) error {
	a.maxBytes = 0
	f, oerr := os.OpenFile(a.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if oerr != nil {
		a.broken = fmt.Errorf("audit rotation failed (%v) and reopen failed: %w", err, oerr)
		return err
	}
	_ = f.Chmod(0o600)
	a.f = f
	st, serr := f.Stat()
	if serr != nil {
		a.broken = fmt.Errorf("audit reopen stat failed: %w", serr)
		f.Close()
		return err
	}
	a.off = st.Size()
	if st.Size() == 0 && !equalBytes(a.prev, zeroHash) {
		if _, merr := a.appendLocked(AuditEntry{
			Event:  "rotate",
			Reason: fmt.Sprintf("rotated to %s; previous_last_hash=%s", filepath.Base(a.path)+".1", hex.EncodeToString(a.prev)),
		}); merr != nil {
			// The rename may already have happened; undo it so the log
			// remains a single intact file.  restoreAfterRotateLocked
			// marks the log broken only if even the undo fails.
			a.restoreAfterRotateLocked()
		}
	}
	return err
}

// VerifyReport summarises a verified audit log.
type VerifyReport struct {
	Entries   int
	Approvals int
	LastHash  string
}

// VerifyAudit re-walks the full chain: every retained rotated file, oldest
// to newest, plus the current log, checking that each file's head links to
// the previous file's tip.  For every entry (in log order) it calls the hook
// — semantic evidence checks need enroll/submit context seen earlier in the
// log, not just approve entries.  A nil hook checks the chain only.
// Approvals counts executed approvals (approve entries with decision
// "execute"); rejected approvals carry no assertion and are not counted.
func VerifyAudit(path string, hook func(AuditEntry) error) (VerifyReport, error) {
	files, err := auditFilesOldestFirst(path)
	if err != nil {
		return VerifyReport{}, err
	}
	rep := VerifyReport{}
	var expected []byte // nil only for the oldest file
	for _, fp := range files {
		last, entries, approvals, err := verifyChain(fp, hook, expected)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("%s: %w", filepath.Base(fp), err)
		}
		rep.Entries += entries
		rep.Approvals += approvals
		if last != "" {
			h, err := hex.DecodeString(last)
			if err != nil || len(h) != sha256.Size {
				return VerifyReport{}, errors.New("audit: last hash is malformed")
			}
			expected = h
			rep.LastHash = last
		}
	}
	return rep, nil
}

// auditFilesOldestFirst lists path (newest) after its rotated files from the
// oldest survivor (highest suffix) down.  Probing stops at the first gap, so
// the list is bounded by however many rotated files actually exist.
func auditFilesOldestFirst(path string) ([]string, error) {
	var rotated []string
	for i := 1; ; i++ {
		p := fmt.Sprintf("%s.%d", path, i)
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return nil, err
		}
		rotated = append(rotated, p)
		if i >= 10000 {
			return nil, errors.New("audit: too many rotated files")
		}
	}
	// rotated is newest-first (path.1 first); reverse to oldest-first.
	for i, j := 0, len(rotated)-1; i < j; i, j = i+1, j-1 {
		rotated[i], rotated[j] = rotated[j], rotated[i]
	}
	return append(rotated, path), nil
}

// verifyChain is the shared chain walk over ONE file.  It returns the final
// hash and the entry/approval counts for the report.  expectedPrev, when
// non-nil, must equal the head entry's prev_hash (cross-file continuity,
// used by VerifyAudit).  When nil the head may be either the original
// genesis (prev = zero hash) or a rotation marker, whose prev_hash is the
// previous file's tip — anything else is a broken chain.  A blank line is
// corruption, not padding: the writer never emits one.
func verifyChain(path string, hook func(AuditEntry) error, expectedPrev []byte) (string, int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, 0, nil
		}
		return "", 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	prev := zeroHash
	line := 0
	entries, approvals := 0, 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			return "", 0, 0, fmt.Errorf("audit: line %d: blank line", line)
		}
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return "", 0, 0, fmt.Errorf("audit: line %d: %w", line, err)
		}
		if e.PrevHash == "" && e.Hash == "" {
			// A pre-chain log (entries written before the hash chain
			// existed) is still evidence, but it proves nothing: report
			// that instead of a confusing per-field failure.
			return "", 0, 0, fmt.Errorf("audit: line %d: no hash chain: entry has neither prev_hash nor hash (legacy un-chained log)", line)
		}
		gotPrev, err := hex.DecodeString(e.PrevHash)
		if err != nil || len(gotPrev) != sha256.Size {
			return "", 0, 0, fmt.Errorf("audit: line %d: malformed prev_hash", line)
		}
		switch {
		case entries == 0 && expectedPrev != nil:
			if !equalBytes(gotPrev, expectedPrev) {
				return "", 0, 0, fmt.Errorf("audit: line %d: prev_hash does not match the previous log file", line)
			}
			prev = gotPrev
		case entries == 0:
			if !equalBytes(gotPrev, zeroHash) && e.Event != "rotate" {
				return "", 0, 0, fmt.Errorf("audit: line %d: prev_hash is neither the genesis zero hash nor a rotate marker", line)
			}
			prev = gotPrev
		default:
			if !equalBytes(gotPrev, prev) {
				return "", 0, 0, fmt.Errorf("audit: line %d: prev_hash does not match the chain", line)
			}
		}
		canon, err := e.canonical()
		if err != nil {
			return "", 0, 0, err
		}
		h := sha256.New()
		h.Write(prev)
		h.Write(canon)
		want := h.Sum(nil)
		got, err := hex.DecodeString(e.Hash)
		if err != nil || !equalBytes(got, want) {
			return "", 0, 0, fmt.Errorf("audit: line %d: hash does not match the entry", line)
		}
		if hook != nil {
			if err := hook(e); err != nil {
				return "", 0, 0, fmt.Errorf("audit: line %d: %w", line, err)
			}
		}
		entries++
		if e.Event == "approve" && e.Decision == "execute" {
			approvals++
		}
		prev = want
	}
	if err := sc.Err(); err != nil {
		return "", 0, 0, err
	}
	if entries == 0 {
		return "", 0, 0, nil
	}
	return hex.EncodeToString(prev), entries, approvals, nil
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
