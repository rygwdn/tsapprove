package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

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
// verifies the assertion, and persists the new sign count.
func (w *WebAuthn) FinishLogin(identity string, challenge []byte, body io.Reader) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBody(body)
	if err != nil {
		return nil, fmt.Errorf("assertion response: %w", err)
	}
	_, session, err := w.BeginLogin(identity, challenge)
	if err != nil {
		return nil, err
	}
	cred, err := w.wa.ValidateLogin(w.user(identity), *session, parsed)
	if err != nil {
		return nil, err
	}
	if err := w.store.UpdateCredentialSignCount(cred.ID, cred.Authenticator.SignCount); err != nil {
		return nil, err
	}
	return cred, nil
}

// VerifyStoredAssertion re-checks an approval's stored assertion offline: the
// challenge must be re-derivable from the stored statement and the assertion
// must verify against the enrolled credential.  Used by `audit verify`.
func (w *WebAuthn) VerifyStoredAssertion(identity string, statement []byte, assertionJSON []byte) error {
	stmt, err := core.CheckStatement(statement)
	if err != nil {
		return err
	}
	challenge := core.Challenge(stmt)
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(assertionJSON))
	if err != nil {
		return fmt.Errorf("stored assertion: %w", err)
	}
	_, session, err := w.BeginLogin(identity, challenge)
	if err != nil {
		return err
	}
	u := w.user(identity)
	// An archived assertion is verified for authenticity, not replay: the
	// live registry counter has already advanced past it.
	for i := range u.creds {
		u.creds[i].Authenticator.SignCount = 0
	}
	if _, err := w.wa.ValidateLogin(u, *session, parsed); err != nil {
		return err
	}
	return nil
}
