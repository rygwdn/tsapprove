package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/webauthn"
	"tsapprove/internal/core"
)

// ChallengeOf re-derives the statement challenge from canonical statement
// bytes.  It is the same derivation the daemon used when the approval was
// submitted, so an audit entry can be checked offline.
func ChallengeOf(statement []byte) ([]byte, error) {
	s, err := core.CheckStatement(statement)
	if err != nil {
		return nil, err
	}
	return core.Challenge(s), nil
}

// offlineCred is one credential's evidence as read back from the log's own
// enroll entries: the public key record plus the (identity, device) pair the
// credential was bound to at enrollment.  This is what lets historical
// approvals stay verifiable after the credential is revoked and removed from
// the live registry.
type offlineCred struct {
	key      *webauthn.Credential
	identity string
	device   string
}

// VerifyAuditOffline walks the log's hash chain and re-checks every entry's
// semantic evidence against the log itself (SPEC.md §3 offline check, §8
// `audit verify`):
//
//   - statement-bearing entries: the statement must be canonical, bound to
//     this host, and consistent with the entry's challenge, statement hash,
//     argv and cwd;
//   - enroll entries carry the credential's public record, rebuild the
//     (identity, device) registry the verifier checks approvals against, and
//     revoke entries remove from it — so verification follows the log's own
//     lifecycle, not the live registry;
//   - assertion-bearing approvals: the stored assertion must verify against
//     the credential the log says signed, the entry's identity/device/cred_id
//     claims must match that credential's binding, the recorded sign count
//     must agree with the assertion, and a statement may execute only once;
//   - recorded argv/cwd digests must match the entry's argv/cwd.
//
// The chain integrity itself (deletion, reordering, in-place tampering) is
// checked by VerifyAudit's walk, which this function drives.  wa may hold a
// live registry (the CLI builds one) as a fallback for entries written
// before enroll evidence existed; hostStableID is this host's configured
// binding (empty disables the host check).
func VerifyAuditOffline(path string, wa *WebAuthn, hostStableID []byte) (VerifyReport, error) {
	creds := map[string]offlineCred{}
	executed := map[string]bool{} // statement hashes already executed

	hook := func(e AuditEntry) error {
		// Statement evidence: every entry that stores statement bytes must
		// agree with them.
		if e.Statement != nil {
			stmt, err := base64.StdEncoding.DecodeString(*e.Statement)
			if err != nil {
				return fmt.Errorf("statement evidence: %w", err)
			}
			d, ok := core.DecodeDisplayData(stmt)
			if !ok {
				return errors.New("statement evidence is not a canonical statement")
			}
			if len(hostStableID) > 0 && !bytes.Equal(d.HostStableID, hostStableID) {
				return errors.New("statement is bound to a different host")
			}
			ch, err := ChallengeOf(stmt)
			if err != nil {
				return fmt.Errorf("statement evidence: %w", err)
			}
			chHex := hex.EncodeToString(ch)
			if e.Challenge != nil && *e.Challenge != chHex {
				return errors.New("stored challenge does not match the statement")
			}
			if e.StatementHash != chHex {
				return errors.New("statement_hash does not match the statement")
			}
			if !equalStrings(e.Argv, d.Argv) {
				return errors.New("entry argv does not match the statement")
			}
			if e.Cwd != d.Cwd {
				return errors.New("entry cwd does not match the statement")
			}
		}
		// Recorded digests must match the entry's own argv/cwd.
		if e.ArgvDigest != "" && e.ArgvDigest != argvDigest(e.Argv) {
			return errors.New("argv digest does not match the recorded argv")
		}
		if e.CwdDigest != "" && e.CwdDigest != digestHex([]byte(e.Cwd)) {
			return errors.New("cwd digest does not match the recorded cwd")
		}
		// Credential lifecycle from the log's own evidence.
		switch e.Event {
		case "enroll":
			if e.CredKey == nil {
				// Pre-TSA-10 enroll entry: nothing to register; assertions
				// naming this credential fall back to the live registry.
				return nil
			}
			if e.CredID == nil {
				return errors.New("enroll entry carries no credential id")
			}
			if got := hex.EncodeToString(e.CredKey.ID); got != *e.CredID {
				return fmt.Errorf("enroll evidence cred id %s does not match the entry's cred_id", got)
			}
			if e.Identity == nil || e.Device == nil {
				return errors.New("enroll entry carries no (identity, device) binding")
			}
			creds[*e.CredID] = offlineCred{key: e.CredKey, identity: *e.Identity, device: *e.Device}
		case "revoke":
			if e.CredID != nil {
				delete(creds, *e.CredID)
			}
		}
		// Assertion evidence: the entry claims a WebAuthn assertion authorised
		// this approval; re-verify it offline.
		if e.Assertion != nil {
			if e.Identity == nil {
				return errors.New("approval entry carries no identity claim")
			}
			stmt := []byte(nil)
			if e.Statement != nil {
				var err error
				stmt, err = base64.StdEncoding.DecodeString(*e.Statement)
				if err != nil {
					return fmt.Errorf("statement evidence: %w", err)
				}
			}
			var verified []byte
			var counter uint32
			if c, ok := creds[derefOr(e.CredID, "")]; ok && c.key != nil {
				// The entry must present the exact pair the credential was
				// enrolled with — the same kernel rule the live approval
				// path enforces, re-checked against the log's own record.
				if *e.Identity != c.identity {
					return fmt.Errorf("approval names identity %q but the credential is bound to %q", *e.Identity, c.identity)
				}
				if e.Device == nil || *e.Device != c.device {
					return fmt.Errorf("approval names device %q but the credential is bound to %q", derefOr(e.Device, ""), c.device)
				}
				var err2 error
				verified, counter, err2 = wa.VerifyStoredAssertionDetailed(*e.Identity, []webauthn.Credential{*c.key}, stmt, []byte(*e.Assertion))
				if err2 != nil {
					return fmt.Errorf("stored assertion does not verify against the enrolled credential: %w", err2)
				}
			} else {
				// No log evidence for this credential (pre-TSA-10 log): fall
				// back to the live registry, as the original audit verify
				// did.
				var err error
				verified, counter, err = wa.VerifyStoredAssertionDetailed(*e.Identity, nil, stmt, []byte(*e.Assertion))
				if err != nil {
					return fmt.Errorf("stored assertion does not verify: %w", err)
				}
			}
			if e.CredID != nil && *e.CredID != hex.EncodeToString(verified) {
				return errors.New("the credential that verified the assertion is not the one the entry names")
			}
			if e.SignCount != nil && counter != *e.SignCount {
				return fmt.Errorf("recorded sign_count %d disagrees with the assertion's counter %d", *e.SignCount, counter)
			}
			// Replay: an executed statement is consumed exactly once; a
			// second executed approval for the same statement hash is a
			// forged or duplicated entry.
			if e.Event == "approve" && e.Decision == "execute" {
				if executed[e.StatementHash] {
					return errors.New("statement was already executed: duplicated or replayed approval entry")
				}
				executed[e.StatementHash] = true
			}
		}
		return nil
	}
	return VerifyAudit(path, hook)
}

func derefOr(p *string, def string) string {
	if p == nil {
		return def
	}
	return *p
}

func equalStrings(a, b []string) bool {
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
