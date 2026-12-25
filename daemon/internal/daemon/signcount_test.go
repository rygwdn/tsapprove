package daemon

// TSA-11 clone-counter concurrency and warning policy.
//
// The counter is monotonic and warning-only: a synced passkey's legitimate
// zero is never a clone signal and never lowers a stored counter, a
// non-advancing nonzero counter is recorded as a CloneWarning without
// rejecting the approval, and verification → counter update → consume runs
// as one critical section per credential so concurrent assertions for the
// same passkey cannot lose an update.

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/descope/virtualwebauthn"
)

func storedSignCount(t *testing.T, e *testEnv, id []byte) uint32 {
	t.Helper()
	c, ok := e.store.CredentialByID(id)
	if !ok {
		t.Fatal("credential is not registered")
	}
	return c.Key.Authenticator.SignCount
}

// assertionWithCounter builds an assertion for the pending record whose
// authenticator data carries the given signature counter — the fixture for a
// counting authenticator, a synced passkey (0) or a replayed clone signal.
func (e *testEnv) assertionWithCounter(t *testing.T, id string, en enrolled, identity string, counter uint32) string {
	t.Helper()
	begin := e.srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: id, Identity: identity, Device: e.device})
	if !begin.OK {
		t.Fatalf("approve_begin: %s", begin.Error)
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	cred := en.cred
	cred.Counter = counter
	return virtualwebauthn.CreateAssertionResponse(e.rp(), en.auth, cred, *assertOpts)
}

func cloneWarnings(t *testing.T, e *testEnv) []AuditEntry {
	t.Helper()
	var out []AuditEntry
	for _, entry := range readAudit(t, e.cfg.AuditPath) {
		if entry.Event == "CloneWarning" {
			out = append(out, entry)
		}
	}
	return out
}

// ---------------------------------------------------------------- policy

func TestSignCountPolicyIsMonotonicAndWarnsOnlyOnNonAdvance(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")

	// Seed a stored counter, as if a counting authenticator had been used.
	if _, err := e.store.AdvanceCredentialSignCount(en.id, 10); err != nil {
		t.Fatalf("seed counter: %v", err)
	}

	cases := []struct {
		name        string
		presented   uint32
		wantStored  uint32
		wantChanged bool
		wantWarn    bool
	}{
		{"synced passkey zero keeps the higher counter", 0, 10, false, false},
		{"equal counter warns and keeps the stored value", 10, 10, false, true},
		{"lower counter warns and never overwrites", 3, 10, false, true},
		{"higher counter advances", 11, 11, true, false},
		{"zero after zero is a no-op", 0, 11, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := e.store.AdvanceCredentialSignCount(en.id, tc.presented)
			if err != nil {
				t.Fatalf("advance: %v", err)
			}
			if d.Presented != tc.presented || d.Changed != tc.wantChanged || d.CloneWarning != tc.wantWarn {
				t.Fatalf("decision = %+v, want presented=%d changed=%v warn=%v", d, tc.presented, tc.wantChanged, tc.wantWarn)
			}
			if got := storedSignCount(t, e, en.id); got != tc.wantStored {
				t.Fatalf("stored counter = %d, want %d", got, tc.wantStored)
			}
		})
	}

	// Exactly the two non-advancing nonzero cases warned, and each warning
	// carries evidence that is internally consistent (never an advance).
	warnings := cloneWarnings(t, e)
	if len(warnings) != 2 {
		t.Fatalf("%d CloneWarning entries, want 2", len(warnings))
	}
	for _, w := range warnings {
		if w.SignCount == nil || w.PrevSignCount == nil || w.SignCountChanged == nil || w.CloneWarning == nil {
			t.Fatalf("CloneWarning is missing counter evidence: %+v", w)
		}
		if *w.SignCount > *w.PrevSignCount {
			t.Fatalf("CloneWarning presented %d > stored %d", *w.SignCount, *w.PrevSignCount)
		}
		if *w.SignCountChanged || !*w.CloneWarning {
			t.Fatalf("CloneWarning flags = changed:%v warned:%v", *w.SignCountChanged, *w.CloneWarning)
		}
		if w.CredID == nil || *w.CredID != hex.EncodeToString(en.id) {
			t.Fatalf("CloneWarning cred_id = %v, want %s", w.CredID, hex.EncodeToString(en.id))
		}
	}
}

// ---------------------------------------------------------------- ceremonies

func TestSyncedPasskeyZeroCounterApprovesWithoutWarning(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")

	// First approval: a synced passkey presenting zero against a zero counter.
	sub1 := e.submit(t, []string{"/bin/echo", "zero"})
	if !sub1.OK {
		t.Fatalf("submit: %s", sub1.Error)
	}
	if resp := e.approve(t, sub1.ID, en, "alice", e.assertionWithCounter(t, sub1.ID, en, "alice", 0)); !resp.OK {
		t.Fatalf("zero-counter approve: %s (%s)", resp.Error, resp.Reason)
	}
	e.wait(t, sub1.ID)
	if got := storedSignCount(t, e, en.id); got != 0 {
		t.Fatalf("stored counter = %d after a zero assertion, want 0", got)
	}

	// Advance the registry the way a counting authenticator would.
	if _, err := e.store.AdvanceCredentialSignCount(en.id, 7); err != nil {
		t.Fatalf("seed counter: %v", err)
	}

	// The same credential presenting zero again — a legitimate synced-passkey
	// assertion — must approve, must not warn and must not lower 7.
	sub2 := e.submit(t, []string{"/bin/echo", "zero-again"})
	if !sub2.OK {
		t.Fatalf("submit: %s", sub2.Error)
	}
	if resp := e.approve(t, sub2.ID, en, "alice", e.assertionWithCounter(t, sub2.ID, en, "alice", 0)); !resp.OK {
		t.Fatalf("zero-vs-nonzero approve: %s (%s)", resp.Error, resp.Reason)
	}
	e.wait(t, sub2.ID)
	if got := storedSignCount(t, e, en.id); got != 7 {
		t.Fatalf("stored counter = %d after a zero assertion, want 7 (zero must never lower)", got)
	}
	if w := cloneWarnings(t, e); len(w) != 0 {
		t.Fatalf("%d CloneWarnings for legitimate zeros: %+v", len(w), w)
	}

	// The approve entries record the counter evidence: the first approval
	// saw 0/0, the second 0 against a stored 7 — changed in neither case.
	var executed []AuditEntry
	for _, entry := range readAudit(t, e.cfg.AuditPath) {
		if entry.Event == "approve" && entry.Decision == "execute" {
			executed = append(executed, entry)
		}
	}
	if len(executed) != 2 {
		t.Fatalf("%d approve/execute entries, want 2", len(executed))
	}
	for i, want := range []struct{ presented, prev uint32 }{{0, 0}, {0, 7}} {
		entry := executed[i]
		if entry.SignCount == nil || entry.PrevSignCount == nil || entry.SignCountChanged == nil || entry.CloneWarning == nil {
			t.Fatalf("approve entry %d has no counter evidence: %+v", i, entry)
		}
		if *entry.SignCount != want.presented || *entry.PrevSignCount != want.prev ||
			*entry.SignCountChanged || *entry.CloneWarning {
			t.Fatalf("approve entry %d counters = presented %d / stored %d / changed %v / warned %v, want %d / %d / false / false",
				i, *entry.SignCount, *entry.PrevSignCount, *entry.SignCountChanged, *entry.CloneWarning,
				want.presented, want.prev)
		}
	}
	e.verifyAudit(t)
}

func TestCloneWarningIsRecordedWithoutRejectingTheApproval(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	if _, err := e.store.AdvanceCredentialSignCount(en.id, 5); err != nil {
		t.Fatalf("seed counter: %v", err)
	}

	// An assertion replaying the stored counter is the clone signal.  The
	// approval must still succeed: only the signature/origin/challenge/UV
	// checks are allowed to reject, and they pass here.
	sub := e.submit(t, []string{"/bin/echo", "clone"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	resp := e.approve(t, sub.ID, en, "alice", e.assertionWithCounter(t, sub.ID, en, "alice", 5))
	if !resp.OK {
		t.Fatalf("stale-counter assertion was rejected: %s (%s)", resp.Error, resp.Reason)
	}
	e.wait(t, sub.ID)
	if got := storedSignCount(t, e, en.id); got != 5 {
		t.Fatalf("stored counter = %d, want 5 (never overwrite higher with lower)", got)
	}

	warnings := cloneWarnings(t, e)
	if len(warnings) != 1 {
		t.Fatalf("%d CloneWarning entries, want 1", len(warnings))
	}
	if *warnings[0].SignCount != 5 || *warnings[0].PrevSignCount != 5 {
		t.Fatalf("CloneWarning counts = presented %d / stored %d, want 5 / 5",
			*warnings[0].SignCount, *warnings[0].PrevSignCount)
	}
	if warnings[0].Identity == nil || *warnings[0].Identity != "alice" {
		t.Fatalf("CloneWarning identity = %v, want alice", warnings[0].Identity)
	}
	if !strings.Contains(warnings[0].Reason, "sign count did not advance") {
		t.Fatalf("CloneWarning reason = %q", warnings[0].Reason)
	}

	// The approve entry for the same assertion is flagged too.
	var flagged bool
	for _, entry := range readAudit(t, e.cfg.AuditPath) {
		if entry.Event == "approve" && entry.Decision == "execute" {
			if entry.CloneWarning == nil || !*entry.CloneWarning || entry.SignCountChanged == nil || *entry.SignCountChanged {
				t.Fatalf("approve entry flags = %+v", entry)
			}
			flagged = true
		}
	}
	if !flagged {
		t.Fatal("no approve entry carries the clone_warning flag")
	}
	// The chain, including the offline assertion re-verification, still holds.
	e.verifyAudit(t)
}

func TestSequentialAdvancingAssertionsDoNotWarn(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	for i := uint32(1); i <= 3; i++ {
		sub := e.submit(t, []string{"/bin/echo", fmt.Sprintf("step-%d", i)})
		if !sub.OK {
			t.Fatalf("submit %d: %s", i, sub.Error)
		}
		if resp := e.approve(t, sub.ID, en, "alice", e.assertionWithCounter(t, sub.ID, en, "alice", i)); !resp.OK {
			t.Fatalf("approve %d: %s (%s)", i, resp.Error, resp.Reason)
		}
		e.wait(t, sub.ID)
		if got := storedSignCount(t, e, en.id); got != i {
			t.Fatalf("stored counter = %d after assertion %d, want %d", got, i, i)
		}
	}
	if w := cloneWarnings(t, e); len(w) != 0 {
		t.Fatalf("%d CloneWarnings for strictly advancing assertions: %+v", len(w), w)
	}
	e.verifyAudit(t)
}

func TestFailedAssertionReleasesTheCredentialLock(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	good := e.submit(t, []string{"/bin/echo", "after-failure"})
	other := e.submit(t, []string{"/bin/echo", "wrong-challenge"})

	// Well-formed assertion for the same credential but another record's
	// challenge: it fails inside the critical section, after the lock is held.
	stale := e.assertion(t, other.ID, en, "alice")
	if resp := e.approve(t, good.ID, en, "alice", stale); resp.OK {
		t.Fatal("assertion for another record's challenge was accepted")
	}

	// The lock must have been released: the real assertion still approves.
	if resp := e.approve(t, good.ID, en, "alice", e.assertion(t, good.ID, en, "alice")); !resp.OK {
		t.Fatalf("approve after a failed assertion: %s (%s)", resp.Error, resp.Reason)
	}
	e.wait(t, good.ID)
}

// ---------------------------------------------------------------- concurrency

// TestConcurrentApprovalsForOneCredentialKeepTheCounterMonotonic drives N
// approvals for the same passkey at once, each fixture presenting the counter
// the browser would have created for it.  Every approval must succeed (no
// false rejection), the stored counter must end at the maximum presented —
// never at a lower value because two updates landed out of order — and any
// warning that fires must be a true non-advance.  Run under -race.
func TestConcurrentApprovalsForOneCredentialKeepTheCounterMonotonic(t *testing.T) {
	const n = 16
	e := newTestEnv(t, func(cfg *Config) { cfg.MaxPending, cfg.MaxPendingPerUID = 32, 32 })
	en := e.enroll(t, "alice")

	ids := make([]string, n)
	assertions := make([]string, n)
	for i := 0; i < n; i++ {
		sub := e.submit(t, []string{"/bin/echo", fmt.Sprintf("race-%d", i)})
		if !sub.OK {
			t.Fatalf("submit %d: %s", i, sub.Error)
		}
		ids[i] = sub.ID
		assertions[i] = e.assertionWithCounter(t, sub.ID, en, "alice", uint32(i+1))
	}

	start := make(chan struct{})
	failures := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if resp := e.approve(t, ids[i], en, "alice", assertions[i]); !resp.OK {
				failures[i] = fmt.Sprintf("%s (%s)", resp.Error, resp.Reason)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, msg := range failures {
		if msg != "" {
			t.Errorf("approval %d was rejected: %s", i, msg)
		}
	}
	if got := storedSignCount(t, e, en.id); got != n {
		t.Fatalf("stored counter = %d, want %d (the maximum presented, never a lost update)", got, n)
	}

	executed := 0
	for _, entry := range readAudit(t, e.cfg.AuditPath) {
		switch entry.Event {
		case "approve":
			if entry.Decision == "execute" {
				executed++
			}
			if entry.SignCount == nil {
				t.Errorf("approve entry has no counter evidence: %+v", entry)
			}
		case "CloneWarning":
			if *entry.SignCount > *entry.PrevSignCount {
				t.Errorf("CloneWarning presented %d > stored %d", *entry.SignCount, *entry.PrevSignCount)
			}
		}
	}
	if executed != n {
		t.Fatalf("%d approvals executed, want %d", executed, n)
	}
	for i := 0; i < n; i++ {
		e.wait(t, ids[i])
	}
	e.verifyAudit(t)
}

// TestConcurrentSyncedPasskeyAssertionsAllSucceed covers the same race for a
// non-counting authenticator: every fixture presents zero, so every approval
// must succeed, nothing may be recorded as a clone signal and the counter
// must stay zero.
func TestConcurrentSyncedPasskeyAssertionsAllSucceed(t *testing.T) {
	const n = 12
	e := newTestEnv(t, func(cfg *Config) { cfg.MaxPending, cfg.MaxPendingPerUID = 32, 32 })
	en := e.enroll(t, "alice")

	ids := make([]string, n)
	assertions := make([]string, n)
	for i := 0; i < n; i++ {
		sub := e.submit(t, []string{"/bin/echo", fmt.Sprintf("sync-%d", i)})
		if !sub.OK {
			t.Fatalf("submit %d: %s", i, sub.Error)
		}
		ids[i] = sub.ID
		assertions[i] = e.assertionWithCounter(t, sub.ID, en, "alice", 0)
	}

	start := make(chan struct{})
	failures := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if resp := e.approve(t, ids[i], en, "alice", assertions[i]); !resp.OK {
				failures[i] = fmt.Sprintf("%s (%s)", resp.Error, resp.Reason)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, msg := range failures {
		if msg != "" {
			t.Errorf("synced-passkey approval %d was rejected: %s", i, msg)
		}
	}
	if got := storedSignCount(t, e, en.id); got != 0 {
		t.Fatalf("stored counter = %d, want 0", got)
	}
	if w := cloneWarnings(t, e); len(w) != 0 {
		t.Fatalf("%d CloneWarnings for legitimate zeros: %+v", len(w), w)
	}
	for i := 0; i < n; i++ {
		e.wait(t, ids[i])
	}
	e.verifyAudit(t)
}

// ---------------------------------------------------------------- audit compat

// TestAuditChainSurvivesEntriesFromBeforeTheCounterFields pins the reason the
// new audit fields are pointers with omitempty: an entry written before
// TSA-11 must re-encode byte-identically when the chain is re-walked, or
// `audit verify` would break every existing log.
func TestAuditChainSurvivesEntriesFromBeforeTheCounterFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, err := OpenAuditor(path)
	if err != nil {
		t.Fatalf("open auditor: %v", err)
	}
	legacy := AuditEntry{
		Event: "approve", ID: "00", StatementHash: "ab", Decision: "execute",
		Identity: strPtr("alice"), CredID: strPtr("cafe"), IdentitySource: IdentitySourceSocketClaim,
	}
	if _, err := a.Append(legacy); err != nil {
		t.Fatalf("append legacy: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	if strings.Contains(line, "sign_count") || strings.Contains(line, "clone_warning") {
		t.Fatalf("a pre-TSA-11 entry grew counter fields: %s", line)
	}

	// Reopening re-walks and re-hashes every entry: a legacy line that
	// re-encoded differently would fail here.
	reopened, err := OpenAuditor(path)
	if err != nil {
		t.Fatalf("chain broke on a legacy entry: %v", err)
	}
	if _, err := reopened.Append(AuditEntry{
		Event: "CloneWarning", Decision: "clone-warning", CredID: strPtr("cafe"),
		SignCount: uint32Ptr(3), PrevSignCount: uint32Ptr(10),
		SignCountChanged: boolPtr(false), CloneWarning: boolPtr(true),
	}); err != nil {
		t.Fatalf("append post-TSA-11 entry: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(path, nil); err != nil {
		t.Fatalf("chain verify mixing old and new entries: %v", err)
	}
}

// ---------------------------------------------------------------- end of file
