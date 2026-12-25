package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"tsapprove/internal/core"
)

// WebAuthn is the daemon's WebAuthn boundary.  All signature, origin, RP id,
// challenge, user-presence/verification and sign-count checking is done by
// go-webauthn; the daemon only supplies the statement-derived challenge and
// the identity-scoped credential set (SPEC.md §10 treats this as a library
// boundary, not verified by the Dafny kernel).
type WebAuthn struct {
	wa    *webauthn.WebAuthn
	cfg   Config
	store *Store
	locks credLocks
}

func NewWebAuthn(cfg Config, store *Store) (*WebAuthn, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RPDisplayName,
		RPID:          cfg.RPID,
		RPOrigins:     []string{cfg.Origin},
	})
	if err != nil {
		return nil, err
	}
	return &WebAuthn{wa: wa, cfg: cfg, store: store}, nil
}

// NewOfflineWebAuthn builds a WebAuthn verifier with no live credential
// registry, for offline audit verification of a copied log: every credential
// must come from the log's own enroll evidence via
// VerifyStoredAssertionDetailed's explicit credential set.
func NewOfflineWebAuthn(cfg Config) (*WebAuthn, error) {
	return NewWebAuthn(cfg, nil)
}

// waUser is one identity's view of the credential registry.
type waUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return u.id }
func (u waUser) WebAuthnName() string                       { return u.name }
func (u waUser) WebAuthnDisplayName() string                { return u.name }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (w *WebAuthn) user(identity string) waUser {
	h := sha256.Sum256([]byte("tsapprove/user/v1\x00" + identity))
	return waUser{id: h[:16], name: identity, creds: w.store.CredentialsFor(identity)}
}

// BeginRegistration starts enrollment for an identity.
func (w *WebAuthn) BeginRegistration(identity string) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	return w.wa.BeginRegistration(w.user(identity),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		}))
}

// FinishRegistration verifies the attestation and returns the new credential.
func (w *WebAuthn) FinishRegistration(identity string, session *webauthn.SessionData, body io.Reader) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBody(body)
	if err != nil {
		return nil, fmt.Errorf("registration response: %w", err)
	}
	return w.wa.CreateCredential(w.user(identity), *session, parsed)
}

// BeginLogin builds assertion options whose challenge is exactly the
// statement-derived challenge.
func (w *WebAuthn) BeginLogin(identity string, challenge []byte) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	u := w.user(identity)
	if len(u.creds) == 0 {
		return nil, nil, errors.New("identity has no enrolled credential")
	}
	return w.wa.BeginLogin(u,
		webauthn.WithChallenge(challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired))
}

// FinishLogin re-derives the same options (the challenge is deterministic),
// verifies the assertion and applies the clone-counter policy.  The caller
// must hold this credential's lock (LockCredential) across this call and the
// consume that follows, so verification → counter update → consume is one
// serialised critical section per credential (TSA-11).
//
// Every WebAuthn check — signature, origin, RP id, challenge, UP/UV — is
// still go-webauthn's; it also computes its own Authenticator.CloneWarning
// for a non-advancing counter without ever rejecting the assertion.  The
// daemon's policy lives in Store.AdvanceCredentialSignCount and is fed with
// the counter the assertion's authenticator data carried, not with the
// library's post-update value (which is max(stored, presented) and would
// hide a non-advancing counter).
func (w *WebAuthn) FinishLogin(identity string, challenge []byte, body io.Reader) (*webauthn.Credential, SignCountDecision, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBody(body)
	if err != nil {
		return nil, SignCountDecision{}, fmt.Errorf("assertion response: %w", err)
	}
	_, session, err := w.BeginLogin(identity, challenge)
	if err != nil {
		return nil, SignCountDecision{}, err
	}
	cred, err := w.wa.ValidateLogin(w.user(identity), *session, parsed)
	if err != nil {
		return nil, SignCountDecision{}, err
	}
	decision, err := w.store.AdvanceCredentialSignCount(cred.ID, parsed.Response.AuthenticatorData.Counter)
	if err != nil {
		return nil, SignCountDecision{}, err
	}
	return cred, decision, nil
}

// AssertionCredentialID returns the credential id an assertion claims, parsed
// from the raw body without verifying anything.  It exists so the caller can
// take the per-credential lock before verification (TSA-11).  The id is only
// a claim at this point: go-webauthn matches it against the identity's
// enrolled registry during validation and returns that same credential, so a
// lock taken on a bogus id is released again when validation fails, before
// any state is touched.
func AssertionCredentialID(body []byte) ([]byte, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("assertion response: %w", err)
	}
	return parsed.RawID, nil
}

// credLocks is the TSA-11 per-credential critical section.  Entries are
// reference counted, so the map cannot grow without bound on assertions that
// name credentials nobody enrolled.
type credLocks struct {
	mu sync.Mutex
	m  map[string]*credLock
}

type credLock struct {
	mu   sync.Mutex
	refs int
}

// lock blocks until the credential's critical section is free and returns its
// release function.  Every lock must be paired with exactly one unlock.
func (l *credLocks) lock(id []byte) (unlock func()) {
	key := string(id)
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*credLock{}
	}
	e := l.m[key]
	if e == nil {
		e = &credLock{}
		l.m[key] = e
	}
	e.refs++
	l.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(l.m, key)
		}
		l.mu.Unlock()
	}
}

// LockCredential takes the per-credential lock for the critical section
// "verify assertion → advance counter → consume record".  The id is the one
// the assertion claims (AssertionCredentialID); unlock must be called on every
// path out of the section.
func (w *WebAuthn) LockCredential(id []byte) (unlock func()) {
	return w.locks.lock(id)
}

// VerifyStoredAssertion re-checks an approval's stored assertion offline: the
// challenge must be re-derivable from the stored statement and the assertion
// must verify against the enrolled credential.  Used by `audit verify`.
func (w *WebAuthn) VerifyStoredAssertion(identity string, statement []byte, assertionJSON []byte) error {
	_, _, err := w.VerifyStoredAssertionDetailed(identity, nil, statement, assertionJSON)
	return err
}

// VerifyStoredAssertionDetailed is VerifyStoredAssertion against an explicit
// credential set (nil = the live registry credentials bound to identity).
// `audit verify` passes the single credential the entry claims signed, so
// it can check the signing credential is the named one and read back the
// counter the assertion's authenticator data presented.  It returns the
// credential id that verified and that presented counter.
func (w *WebAuthn) VerifyStoredAssertionDetailed(identity string, creds []webauthn.Credential, statement []byte, assertionJSON []byte) ([]byte, uint32, error) {
	stmt, err := core.CheckStatement(statement)
	if err != nil {
		return nil, 0, err
	}
	challenge := core.Challenge(stmt)
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(assertionJSON))
	if err != nil {
		return nil, 0, fmt.Errorf("stored assertion: %w", err)
	}
	if creds == nil {
		if w.store == nil {
			return nil, 0, errors.New("identity has no enrolled credential (offline verifier: the log carries no enroll evidence for this credential)")
		}
		creds = w.store.CredentialsFor(identity)
	}
	if len(creds) == 0 {
		return nil, 0, errors.New("identity has no enrolled credential")
	}
	// Copy: an archived assertion is verified for authenticity, not replay —
	// the registry counter has already advanced past it, and the stored
	// records must not be mutated by verification.
	ucreds := make([]webauthn.Credential, len(creds))
	copy(ucreds, creds)
	for i := range ucreds {
		ucreds[i].Authenticator.SignCount = 0
	}
	u := w.userWithCreds(identity, ucreds)
	_, session, err := w.wa.BeginLogin(u,
		webauthn.WithChallenge(challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, 0, err
	}
	cred, err := w.wa.ValidateLogin(u, *session, parsed)
	if err != nil {
		return nil, 0, err
	}
	return cred.ID, parsed.Response.AuthenticatorData.Counter, nil
}

func (w *WebAuthn) userWithCreds(identity string, creds []webauthn.Credential) waUser {
	h := sha256.Sum256([]byte("tsapprove/user/v1\x00" + identity))
	return waUser{id: h[:16], name: identity, creds: creds}
}
