package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TSA-10: offline audit evidence verification. These tests drive the real
// ceremony, then tamper with the log AND recompute the hash chain, so only
// the semantic evidence checks (statement <-> entry fields <-> assertion
// <-> enrolled credential) can catch the tampering.

// rewriteAuditChain decodes every line, applies mutate, then recomputes
// prev_hash/hash for the whole file from genesis — exactly what an attacker
// with write access to the log (but no credential) could do.
func rewriteAuditChain(t *testing.T, path string, mutate func(entries []AuditEntry) []AuditEntry) []AuditEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entries []AuditEntry
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("decode audit line: %v", err)
		}
		entries = append(entries, e)
	}
	entries = mutate(entries)
	prev := zeroHash
	var buf bytes.Buffer
	for i := range entries {
		entries[i].PrevHash = hex.EncodeToString(prev)
		canon, err := entries[i].canonical()
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		h.Write(prev)
		h.Write(canon)
		digest := h.Sum(nil)
		entries[i].Hash = hex.EncodeToString(digest)
		prev = digest
		line, err := json.Marshal(entries[i])
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return entries
}

func findEntry(entries []AuditEntry, event, decision string) *AuditEntry {
	for i := range entries {
		if entries[i].Event == event && (decision == "" || entries[i].Decision == decision) {
			return &entries[i]
		}
	}
	return nil
}

// approvedEnv returns an env with one executed approval in its audit log.
func approvedEnv(t *testing.T) (*testEnv, enrolled, Response) {
	t.Helper()
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "evidence"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	if resp := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice")); !resp.OK {
		t.Fatalf("approve: %s (%s)", resp.Error, resp.Reason)
	}
	e.wait(t, sub.ID)
	return e, en, sub
}

func TestAuditVerifyAcceptsRejectedApprovalEntry(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "nope"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	// The kernel rejects (DeviceMismatch): the store writes a reject entry
	// carrying no assertion evidence.  Drive it through the store directly:
	// the server pre-checks the (identity, device) pair before Store.Approve,
	// so this kernel-level reject is reachable only here (and by races).
	id, _ := hex.DecodeString(sub.ID)
	_, verdict, err := e.store.Approve(id, "alice", "wrong-device", en.id, nil, nil)
	if err != nil {
		t.Fatalf("store approve: %v", err)
	}
	if verdict.Execute || verdict.Reason != "DeviceMismatch" {
		t.Fatalf("wrong-device approval: verdict %+v, want DeviceMismatch", verdict)
	}
	entries := readAudit(t, e.cfg.AuditPath)
	if findEntry(entries, "approve", "reject") == nil {
		t.Fatalf("no reject entry written: %+v", entries)
	}
	// The whole log — reject entry included — must still verify, offline
	// (no live registry) as well as through the chain walk.
	if _, err := VerifyAudit(e.cfg.AuditPath, nil); err != nil {
		t.Fatalf("chain verify with reject entry: %v", err)
	}
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err != nil {
		t.Fatalf("offline verify with reject entry: %v", err)
	}
	e.verifyAudit(t)
}

func TestAuditVerifyAfterCredentialRevoked(t *testing.T) {
	e, en, _ := approvedEnv(t)
	idHex := hex.EncodeToString(en.id)
	if err := e.store.RevokeCredential(idHex); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	// Historical approvals must remain verifiable after revocation: the
	// evidence needed (enrolled public key + pair binding) lives in the log
	// itself, not only in the live registry.
	e.verifyAudit(t)
}

func TestAuditEnrollAndApproveEntriesCarryCredentialEvidence(t *testing.T) {
	e, en, _ := approvedEnv(t)
	entries := readAudit(t, e.cfg.AuditPath)
	enroll := findEntry(entries, "enroll", "")
	if enroll == nil || enroll.CredKey == nil {
		t.Fatalf("enroll entry carries no credential evidence: %+v", enroll)
	}
	if got := hex.EncodeToString(enroll.CredKey.ID); got != hex.EncodeToString(en.id) {
		t.Fatalf("enroll evidence cred id = %s, want %x", got, en.id)
	}
	ap := findEntry(entries, "approve", "execute")
	if ap == nil || ap.CredKey == nil {
		t.Fatalf("approve entry carries no credential evidence: %+v", ap)
	}
	if got := hex.EncodeToString(ap.CredKey.ID); got != hex.EncodeToString(en.id) {
		t.Fatalf("approve evidence cred id = %s, want %x", got, en.id)
	}
	// And the log as written verifies through the offline path.
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err != nil {
		t.Fatalf("offline verify: %v", err)
	}
}

func TestAuditVerifyRejectsTamperedSignCount(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil {
			t.Fatal("no execute approval entry")
		}
		if ap.SignCount == nil {
			t.Fatal("execute entry has no sign_count to tamper")
		}
		*ap.SignCount = *ap.SignCount + 100
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted a sign_count that disagrees with the signed assertion")
	}
}

func TestAuditVerifyRejectsTamperedChallenge(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil || ap.Challenge == nil {
			t.Fatal("no execute approval entry with challenge")
		}
		*ap.Challenge = strings.Repeat("00", 32)
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted a stored challenge that disagrees with the statement")
	}
}

func TestAuditVerifyRejectsWrongHost(t *testing.T) {
	e, _, _ := approvedEnv(t)
	other := bytes.Repeat([]byte{9}, 32)
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, other); err == nil {
		t.Fatal("audit verify accepted statements bound to a different host")
	}
}

func TestAuditVerifyRejectsBlankLine(t *testing.T) {
	e, _, _ := approvedEnv(t)
	raw, err := os.ReadFile(e.cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfg.AuditPath, append([]byte("\n"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(e.cfg.AuditPath, nil); err == nil {
		t.Fatal("audit verify accepted a log with a blank line")
	}
}

func TestAuditVerifyRejectsTamperedArgv(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil {
			t.Fatal("no execute approval entry")
		}
		ap.Argv = []string{"/bin/echo", "tampered"}
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted an approve entry whose argv disagrees with the signed statement")
	}
}

func TestAuditVerifyRejectsTamperedSubmitArgv(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		sub := findEntry(entries, "submit", "")
		if sub == nil {
			t.Fatal("no submit entry")
		}
		sub.Argv = []string{"/usr/bin/id"}
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted a submit entry whose argv disagrees with its statement")
	}
}

func TestAuditVerifyRejectsWrongCredID(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil {
			t.Fatal("no execute approval entry")
		}
		ap.CredID = strPtr(strings.Repeat("ab", 32))
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted an approval naming a credential that did not sign")
	}
}

func TestAuditVerifyRejectsWrongDevice(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil {
			t.Fatal("no execute approval entry")
		}
		ap.Device = strPtr("attacker-device")
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted an approval from a device the credential is not bound to")
	}
}

func TestAuditVerifyRejectsWrongIdentity(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil {
			t.Fatal("no execute approval entry")
		}
		ap.Identity = strPtr("mallory")
		return entries
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted an approval naming an identity the credential is not bound to")
	}
}

func TestAuditVerifyRejectsDuplicateExecution(t *testing.T) {
	e, _, _ := approvedEnv(t)
	rewriteAuditChain(t, e.cfg.AuditPath, func(entries []AuditEntry) []AuditEntry {
		ap := findEntry(entries, "approve", "execute")
		if ap == nil {
			t.Fatal("no execute approval entry")
		}
		dup := *ap
		return append(entries, dup)
	})
	if _, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID); err == nil {
		t.Fatal("audit verify accepted a second executed approval for the same statement (replay)")
	}
}

// ---------------------------------------------------------------------------
// TSA-10 chain tampering: modified, deleted, and reordered lines are caught
// by the hash chain with a precise line/reason, and a legacy un-chained log
// reports "no chain" instead of failing cryptically.

func readAuditLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

func writeAuditLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAuditChainRejectsModifiedLine(t *testing.T) {
	e, _, _ := approvedEnv(t)
	lines := readAuditLines(t, e.cfg.AuditPath)
	// Rewrite the submit line's reason without touching its hash.
	var sub AuditEntry
	if err := json.Unmarshal([]byte(lines[1]), &sub); err != nil {
		t.Fatal(err)
	}
	sub.Reason = "tampered reason"
	b, err := json.Marshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	lines[1] = string(b)
	writeAuditLines(t, e.cfg.AuditPath, lines)

	_, err = VerifyAudit(e.cfg.AuditPath, nil)
	if err == nil {
		t.Fatal("audit verify accepted a modified line")
	}
	if !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "hash does not match") {
		t.Fatalf("error should name line 2 and the hash mismatch, got: %v", err)
	}
}

func TestAuditChainRejectsDeletedLine(t *testing.T) {
	e, _, _ := approvedEnv(t)
	lines := readAuditLines(t, e.cfg.AuditPath)
	if len(lines) < 3 {
		t.Fatalf("want at least 3 audit lines, got %d", len(lines))
	}
	lines = append(lines[:1], lines[2:]...)
	writeAuditLines(t, e.cfg.AuditPath, lines)

	_, err := VerifyAudit(e.cfg.AuditPath, nil)
	if err == nil {
		t.Fatal("audit verify accepted a log with a deleted line")
	}
	if !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "prev_hash does not match the chain") {
		t.Fatalf("error should name line 2 and the chain break, got: %v", err)
	}
}

func TestAuditChainRejectsReorderedPair(t *testing.T) {
	e, _, _ := approvedEnv(t)
	lines := readAuditLines(t, e.cfg.AuditPath)
	if len(lines) < 3 {
		t.Fatalf("want at least 3 audit lines, got %d", len(lines))
	}
	lines[1], lines[2] = lines[2], lines[1]
	writeAuditLines(t, e.cfg.AuditPath, lines)

	_, err := VerifyAudit(e.cfg.AuditPath, nil)
	if err == nil {
		t.Fatal("audit verify accepted a reordered log")
	}
	if !strings.Contains(err.Error(), "prev_hash does not match the chain") {
		t.Fatalf("error should report the chain break, got: %v", err)
	}
}

func TestAuditVerifyLegacyLogReportsNoChain(t *testing.T) {
	e, _, _ := approvedEnv(t)
	// Strip the chain fields from every line: the shape of a log written
	// before the hash chain existed.
	path := filepath.Join(t.TempDir(), "legacy.log")
	lines := readAuditLines(t, e.cfg.AuditPath)
	for i, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "prev_hash")
		delete(m, "hash")
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		lines[i] = string(b)
	}
	writeAuditLines(t, path, lines)

	_, err := VerifyAudit(path, nil)
	if err == nil {
		t.Fatal("audit verify accepted a legacy un-chained log as chained")
	}
	if !strings.Contains(err.Error(), "no hash chain") {
		t.Fatalf("error should report 'no hash chain', got: %v", err)
	}
	if _, err := VerifyAuditOffline(path, e.wa, e.cfg.HostStableID); err == nil || !strings.Contains(err.Error(), "no hash chain") {
		t.Fatalf("offline verify should also report 'no hash chain', got: %v", err)
	}
}

func TestAuditExecuteEntryCarriesExecutionEvidence(t *testing.T) {
	e, _, _ := approvedEnv(t)
	entries := readAudit(t, e.cfg.AuditPath)
	ap := findEntry(entries, "approve", "execute")
	if ap == nil {
		t.Fatal("no execute approval entry")
	}
	if ap.StatementHash == "" {
		t.Fatal("approve entry carries no statement digest")
	}
	if ap.ArgvDigest != argvDigest(ap.Argv) {
		t.Fatalf("approve entry argv digest %q does not bind its argv %v", ap.ArgvDigest, ap.Argv)
	}
	if ap.CwdDigest != digestHex([]byte(ap.Cwd)) {
		t.Fatalf("approve entry cwd digest %q does not bind its cwd %q", ap.CwdDigest, ap.Cwd)
	}
	ex := findEntry(entries, "execute", "")
	if ex == nil {
		t.Fatal("no execute entry")
	}
	if ex.ExitCode == nil || *ex.ExitCode != 0 {
		t.Fatalf("execute entry exit code = %v, want 0", ex.ExitCode)
	}
	if ex.OutputTruncated == nil || ex.TimedOut == nil || ex.DurationMS == nil {
		t.Fatalf("execute entry missing truncation/timeout/duration evidence: %+v", ex)
	}
	if ex.ArgvDigest != argvDigest(ex.Argv) || ex.CwdDigest != digestHex([]byte(ex.Cwd)) {
		t.Fatal("execute entry digests do not bind its argv/cwd")
	}
}
