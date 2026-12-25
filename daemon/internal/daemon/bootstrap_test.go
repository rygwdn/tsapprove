package daemon

// First-approver bootstrap (SPEC.md §4.1): URL-with-key over SSH, claim and
// passkey registration from an admitted browser, (identity, device) pair
// binding, durable one-shot seal.  All tests run offline with the synthetic
// virtualwebauthn authenticator through the real server handlers and, where
// noted, the real unix socket.

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
)

// beginBootstrap opens the window as root (tests are not root, so the root
// gate is exercised through the handler, like enroll; claim and finish go
// through the real socket below).
func beginBootstrap(t *testing.T, e *testEnv) (key, url string) {
	t.Helper()
	resp := e.srv.handle(rootPeer(), Request{Method: MethodBootstrapBegin})
	if !resp.OK {
		t.Fatalf("bootstrap_begin: %s", resp.Error)
	}
	prefix := e.cfg.Origin + "/bootstrap#key="
	if !strings.HasPrefix(resp.URL, prefix) {
		t.Fatalf("bootstrap url %q does not carry a #key= fragment on the origin", resp.URL)
	}
	return strings.TrimPrefix(resp.URL, prefix), resp.URL
}

// registerWithClaim runs claim + attestation + finish against the real unix
// socket for the given identity/device pair.  It returns the finish response
// plus the synthetic authenticator and credential for later assertions.
func registerWithClaim(t *testing.T, e *testEnv, key, identity, device string) (Response, virtualwebauthn.Authenticator, virtualwebauthn.Credential) {
	t.Helper()
	c := dialClient(t, e.cfg.SocketPath)
	claim := c.call(t, Request{Method: MethodBootstrapClaim, Key: key, Identity: identity, Device: device})
	if !claim.OK {
		return claim, virtualwebauthn.Authenticator{}, virtualwebauthn.Credential{}
	}
	attOpts, err := virtualwebauthn.ParseAttestationOptions(string(claim.PublicKey))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attResp := virtualwebauthn.CreateAttestationResponse(e.rp(), auth, cred, *attOpts)
	fin := c.call(t, Request{
		Method: MethodBootstrapFin, Key: key, Identity: identity,
		Device: device, Credential: attResp,
	})
	return fin, auth, cred
}

func TestBootstrapFirstApproverOverSocket(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	key, _ := beginBootstrap(t, e)

	fin, auth, cred := registerWithClaim(t, e, key, "alice", "phone-1")
	if !fin.OK {
		t.Fatalf("bootstrap_finish: %s", fin.Error)
	}

	// The registry carries the bound pair, and only one credential.
	list := e.srv.handle(rootPeer(), Request{Method: MethodCredList})
	if !list.OK || len(list.Credentials) != 1 {
		t.Fatalf("cred_list after bootstrap: %+v", list)
	}
	if got := list.Credentials[0]; got.BoundIdentity != "alice" || got.BoundDevice != "phone-1" {
		t.Fatalf("credential bound to (%q, %q), want (alice, phone-1)", got.BoundIdentity, got.BoundDevice)
	}

	// The window is closed for good: sealed durably, refused again.
	if !e.store.BootstrapSealed() {
		t.Fatal("bootstrap is not sealed after the first enrollment")
	}
	if again := e.srv.handle(rootPeer(), Request{Method: MethodBootstrapBegin}); again.OK {
		t.Fatal("bootstrap_begin succeeded after the first enrollment")
	}

	// The key cannot be reused: the window was consumed.
	if reuse := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: key, Identity: "alice", Device: "phone-1"}); reuse.OK {
		t.Fatal("the bootstrap key was accepted again after enrollment")
	}

	// The enrolled pair can approve, over the statement-derived challenge.
	sub := e.submit(t, []string{"/bin/echo", "bootstrapped"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	begin := e.srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: sub.ID, Identity: "alice"})
	if !begin.OK {
		t.Fatalf("approve_begin: %s", begin.Error)
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	// The bootstrap-enrolled credential must be offered to the authenticator.
	if len(assertOpts.AllowCredentials) == 0 {
		t.Fatal("allowCredentials does not include the bootstrap-enrolled credential")
	}
	assertion := virtualwebauthn.CreateAssertionResponse(e.rp(), auth, cred, *assertOpts)
	app := e.srv.handle(userPeer(), Request{
		Method: MethodApprove, ID: sub.ID, Identity: "alice", Device: "phone-1", Assertion: assertion,
	})
	if !app.OK {
		t.Fatalf("approve with the enrolled pair: %s (%s)", app.Error, app.Reason)
	}
	snap := e.wait(t, sub.ID)
	if snap.Status.String() != "consumed" {
		t.Fatalf("status = %s, want consumed", snap.Status)
	}
	rep := e.verifyAudit(t)
	if rep.Approvals != 1 {
		t.Fatalf("verified %d approvals, want 1", rep.Approvals)
	}
}

func TestBootstrapDisabledByDefaultAndPersistence(t *testing.T) {
	e := newTestEnv(t, nil)
	// Disabled while a credential exists (admin path came first).
	e.enroll(t, "alice")
	if resp := e.srv.handle(rootPeer(), Request{Method: MethodBootstrapBegin}); resp.OK {
		t.Fatal("bootstrap_begin succeeded with an existing credential")
	}
	if ok, why := e.store.BootstrapAvailable(); ok || why == "" {
		t.Fatalf("BootstrapAvailable = %v (%s) with a registered credential", ok, why)
	}
}

func TestBootstrapSealSurvivesRestart(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	key, _ := beginBootstrap(t, e)
	fin, auth, cred := registerWithClaim(t, e, key, "alice", "phone-1")
	if !fin.OK {
		t.Fatalf("bootstrap_finish: %s", fin.Error)
	}
	seal := filepath.Join(e.cfg.StateDir, "bootstrap.sealed")
	if _, err := os.Stat(seal); err != nil {
		t.Fatalf("seal file missing: %v", err)
	}

	// A restarted daemon re-loads the registry and the seal from disk and
	// stays closed.
	store, err := NewStore(e.cfg, e.audit, e.trace, e.clock.Now, ExecRunner{})
	if err != nil {
		t.Fatalf("restart store: %v", err)
	}
	wa, err := NewWebAuthn(e.cfg, store)
	if err != nil {
		t.Fatalf("restart webauthn: %v", err)
	}
	srv := NewServer(e.cfg, store, wa, e.audit, e.trace, e.clock.Now)
	if resp := srv.handle(rootPeer(), Request{Method: MethodBootstrapBegin}); resp.OK {
		t.Fatal("bootstrap_begin succeeded after restart")
	}
	if ok, _ := store.BootstrapAvailable(); ok {
		t.Fatal("bootstrap is available after restart despite the seal")
	}
	// The persisted credential still approves, pair intact: submit and
	// approve both go through the restarted server.
	sub := srv.handle(userPeer(), Request{
		Method: MethodSubmit, Argv: []string{"/bin/echo", "after-restart"},
		Cwd: e.cfg.StateDir, Reason: "persistence",
	})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	begin := srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: sub.ID, Identity: "alice"})
	if !begin.OK {
		t.Fatalf("approve_begin after restart: %s", begin.Error)
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(e.rp(), auth, cred, *assertOpts)
	app := srv.handle(userPeer(), Request{
		Method: MethodApprove, ID: sub.ID, Identity: "alice", Device: "phone-1", Assertion: assertion,
	})
	if !app.OK {
		t.Fatalf("approve after restart: %s (%s)", app.Error, app.Reason)
	}
}

func TestBootstrapWindowExpiryAndBadKeys(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	key, _ := beginBootstrap(t, e)

	// Malformed keys are refused before any state is touched.
	for _, bad := range []string{"", "not-a-key", base64.RawURLEncoding.EncodeToString(make([]byte, 8))} {
		if resp := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: bad, Identity: "alice", Device: "phone-1"}); resp.OK {
			t.Errorf("claim accepted malformed key %q", bad)
		}
	}
	// A wrong but well-formed key is refused.
	other := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if resp := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: other, Identity: "alice", Device: "phone-1"}); resp.OK {
		t.Error("claim accepted an unknown key")
	}

	// A second begin revokes the first window.
	key2, _ := beginBootstrap(t, e)
	if resp := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: key, Identity: "alice", Device: "phone-1"}); resp.OK {
		t.Error("a revoked window was still claimable")
	}

	// Expiry: past the window, the claim is refused and the window cleared.
	e.clock.Advance(bootstrapWindow + time.Second)
	if resp := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: key2, Identity: "alice", Device: "phone-1"}); resp.OK {
		t.Error("an expired window was claimable")
	}
	// ...and nothing was registered.
	if len(e.store.ListCredentials()) != 0 {
		t.Fatal("expired bootstrap enrolled a credential")
	}
	// The daemon can start over with a fresh window.
	key3, _ := beginBootstrap(t, e)
	if fin, _, _ := registerWithClaim(t, e, key3, "alice", "phone-1"); !fin.OK {
		t.Fatalf("fresh window after expiry: %s", fin.Error)
	}
}

func TestBootstrapClaimIsSingleUse(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	key, _ := beginBootstrap(t, e)

	c1 := dialClient(t, e.cfg.SocketPath)
	claim := c1.call(t, Request{Method: MethodBootstrapClaim, Key: key, Identity: "alice", Device: "phone-1"})
	if !claim.OK {
		t.Fatalf("first claim: %s", claim.Error)
	}
	// A different connection (or pair) cannot claim the same window.
	for _, tc := range []struct{ identity, device string }{
		{"alice", "phone-2"},
		{"bob", "phone-1"},
	} {
		cc := dialClient(t, e.cfg.SocketPath)
		if resp := cc.call(t, Request{Method: MethodBootstrapClaim, Key: key, Identity: tc.identity, Device: tc.device}); resp.OK {
			t.Errorf("window re-claimed as (%s, %s)", tc.identity, tc.device)
		}
	}
	// Finish is locked to the claiming pair: a mismatched pair is refused
	// even with the attestation from the claiming connection.
	attOpts, err := virtualwebauthn.ParseAttestationOptions(string(claim.PublicKey))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attResp := virtualwebauthn.CreateAttestationResponse(e.rp(), auth, cred, *attOpts)
	if resp := e.srv.handle(userPeer(), Request{
		Method: MethodBootstrapFin, Key: key, Identity: "alice", Device: "phone-2", Credential: attResp,
	}); resp.OK {
		t.Fatal("finish succeeded for a device other than the claiming one")
	}
	// The real claiming pair completes; a failed attempt above must not have
	// consumed the window.
	fin := e.srv.handle(userPeer(), Request{
		Method: MethodBootstrapFin, Key: key, Identity: "alice", Device: "phone-1", Credential: attResp,
	})
	if !fin.OK {
		t.Fatalf("finish for the claiming pair: %s", fin.Error)
	}
	if len(e.store.ListCredentials()) != 1 {
		t.Fatalf("registry has %d credentials, want 1", len(e.store.ListCredentials()))
	}
}

func TestBootstrapConcurrencySingleRegistration(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	key, _ := beginBootstrap(t, e)

	// Racing claims: exactly one connection claims the window.
	const racers = 8
	var claimed int32
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp := e.srv.handle(userPeer(), Request{
				Method: MethodBootstrapClaim, Key: key, Identity: "alice", Device: "phone-1",
			}); resp.OK {
				atomic.AddInt32(&claimed, 1)
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&claimed); got != 1 {
		t.Fatalf("%d concurrent claims succeeded, want 1", got)
	}

	// The claiming connection's options; every racer builds its own
	// authenticator and attestation over them, but the window is consumed
	// before verification, so exactly one finish can register.
	claim := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: key, Identity: "alice", Device: "phone-1"})
	if claim.OK {
		t.Fatal("the window was re-claimable after being claimed")
	}
	// Re-open a fresh window for the finish race (the claim above was a
	// negative probe; the original window's options were captured by the
	// winning racer, so use a clean window with known options).
	key2, _ := beginBootstrap(t, e)
	claim2 := e.srv.handle(userPeer(), Request{Method: MethodBootstrapClaim, Key: key2, Identity: "alice", Device: "phone-1"})
	if !claim2.OK {
		t.Fatalf("clean claim: %s", claim2.Error)
	}
	attOpts, err := virtualwebauthn.ParseAttestationOptions(string(claim2.PublicKey))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	var ok int32
	results := make([]Response, racers)
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			auth := virtualwebauthn.NewAuthenticator()
			cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
			attResp := virtualwebauthn.CreateAttestationResponse(e.rp(), auth, cred, *attOpts)
			resp := e.srv.handle(userPeer(), Request{
				Method: MethodBootstrapFin, Key: key2, Identity: "alice", Device: "phone-1", Credential: attResp,
			})
			results[n] = resp
			if resp.OK {
				atomic.AddInt32(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if got := atomic.LoadInt32(&ok); got != 1 {
		t.Fatalf("%d concurrent finishes registered, want 1", got)
	}
	creds := e.store.ListCredentials()
	if len(creds) != 1 {
		t.Fatalf("registry has %d credentials, want 1", len(creds))
	}
	if !e.store.BootstrapSealed() {
		t.Fatal("bootstrap is not sealed after the concurrent registration")
	}
	if resp := e.srv.handle(rootPeer(), Request{Method: MethodBootstrapBegin}); resp.OK {
		t.Fatal("a new window opened after the concurrent registration")
	}
}

func TestBootstrapDevicePairEnforced(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	key, _ := beginBootstrap(t, e)
	fin, auth, enrolledCred := registerWithClaim(t, e, key, "alice", "phone-1")
	if !fin.OK {
		t.Fatalf("bootstrap_finish: %s", fin.Error)
	}

	sub := e.submit(t, []string{"/bin/echo", "wrong-device"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	begin := e.srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: sub.ID, Identity: "alice"})
	if !begin.OK {
		t.Fatalf("approve_begin: %s", begin.Error)
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(e.rp(), auth, enrolledCred, *assertOpts)
	// Same identity, different device: the kernel must refuse the pair.
	app := e.srv.handle(userPeer(), Request{
		Method: MethodApprove, ID: sub.ID, Identity: "alice", Device: "phone-9", Assertion: assertion,
	})
	if app.OK {
		t.Fatal("approval succeeded from a device the credential is not bound to")
	}
	if app.Reason != "DeviceMismatch" {
		t.Fatalf("rejection reason = %q, want DeviceMismatch", app.Reason)
	}
	snap, ok := e.store.Result(mustHex(t, sub.ID), 0)
	if !ok || snap.Status.String() != "pending" {
		t.Fatalf("record after device mismatch: ok=%v status=%s, want pending", ok, snap.Status)
	}
	entries := readAudit(t, e.cfg.AuditPath)
	found := false
	for _, en := range entries {
		if en.Event == "approve" && en.Decision == "reject" && en.RejectReason == "DeviceMismatch" {
			found = true
			if en.Device == nil || *en.Device != "phone-9" {
				t.Errorf("audit device = %v, want phone-9", en.Device)
			}
		}
	}
	if !found {
		t.Fatal("no DeviceMismatch audit entry")
	}
}

func TestBootstrapNoSecretsInLogs(t *testing.T) {
	dir := t.TempDir()
	e := newTestEnv(t, func(c *Config) {
		c.TracePath = filepath.Join(dir, "trace.ndjson")
	})
	e.start(t)
	key, url := beginBootstrap(t, e)
	if fin, _, _ := registerWithClaim(t, e, key, "alice", "phone-1"); !fin.OK {
		t.Fatalf("bootstrap_finish: %s", fin.Error)
	}
	for _, path := range []string{e.cfg.AuditPath, e.cfg.TracePath} {
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			t.Fatal(err)
		}
		if strings.Contains(string(data), key) || strings.Contains(string(data), url) {
			t.Fatalf("%s contains the bootstrap key or URL", path)
		}
	}
	// The audit does record that a window was opened (evidence, no secrets).
	entries := readAudit(t, e.cfg.AuditPath)
	found := false
	for _, en := range entries {
		if en.Event == "bootstrap" && en.Decision == "opened" {
			found = true
		}
	}
	if !found {
		t.Fatal("no bootstrap window audit entry")
	}
}

// TestNoIdentityBootstrapIsCapabilityGated verifies the daemon half of the
// no-identity fresh setup: the one-shot root window may be claimed by the
// capability-admitted peer even though policy.identities is empty; enrollment
// then becomes the durable authority, while an identity with no credential
// remains unable to complete approval.
func TestNoIdentityBootstrapIsCapabilityGated(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.Policy.Identities = nil })
	e.start(t)
	key, _ := beginBootstrap(t, e)
	fin, auth, cred := registerWithClaim(t, e, key, "first-approver", "phone-first")
	if !fin.OK {
		t.Fatalf("no-identity bootstrap finish: %s", fin.Error)
	}

	// The registered identity is admitted by the durable enrollment even
	// though no policy principal exists.
	sub := e.submit(t, []string{"/bin/echo", "enrolled identity"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	begin := e.srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: sub.ID, Identity: "first-approver"})
	if !begin.OK {
		t.Fatalf("enrolled approve_begin: %s", begin.Error)
	}
	opts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(e.rp(), auth, cred, *opts)
	approved := e.srv.handle(userPeer(), Request{Method: MethodApprove, ID: sub.ID, Identity: "first-approver", Device: "phone-first", Assertion: assertion})
	if !approved.OK {
		t.Fatalf("enrolled passkey approval failed: %s (%s)", approved.Error, approved.Reason)
	}

	// Policy has no identity entries: an unenrolled identity cannot even
	// begin the ceremony. An enrolled identity with no assertion also cannot
	// approve (FinishLogin rejects the empty/invalid assertion).
	pending := e.submit(t, []string{"/bin/echo", "must remain pending"})
	if !pending.OK {
		t.Fatalf("submit: %s", pending.Error)
	}
	if got := e.srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: pending.ID, Identity: "not-enrolled"}); got.OK {
		t.Fatal("unenrolled identity entered the approval ceremony")
	}
	if got := e.srv.handle(userPeer(), Request{Method: MethodApprove, ID: pending.ID, Identity: "first-approver", Device: "phone-first", Assertion: `{}`}); got.OK {
		t.Fatal("approval succeeded without a verified passkey assertion")
	}
	id, _ := hex.DecodeString(pending.ID)
	if snap, ok := e.store.Result(id, 0); !ok || snap.Status.String() != "pending" {
		t.Fatalf("record after failed assertion: ok=%v status=%v", ok, snap.Status)
	}
}

// TestCredListRequiresExactUIUID pins the UI-only registry reader and keeps
// requester and root-only management gates independent.
func TestCredListRequiresExactUIUID(t *testing.T) {
	e := newTestEnv(t, func(cfg *Config) { cfg.UIUID = 4242 })
	ui := PeerCred{UID: 4242, GID: 999999}
	groupPeer := PeerCred{UID: 4243, GID: e.cfg.SocketGID, Groups: []uint32{e.cfg.SocketGID}}
	other := PeerCred{UID: uint32(os.Getuid()), GID: 999999}
	if !e.srv.authorizePeer(ui, MethodCredList) {
		t.Fatal("configured UI UID cannot read the registry needed for UI narrowing")
	}
	if e.srv.authorizePeer(groupPeer, MethodCredList) {
		t.Fatal("socket-group member other than the UI can read the registry")
	}
	if e.srv.authorizePeer(other, MethodCredList) {
		t.Fatal("unrelated peer can read the credential registry")
	}
	if !e.srv.authorizePeer(groupPeer, MethodSubmit) || !e.srv.authorizePeer(groupPeer, MethodResult) {
		t.Fatal("requester methods no longer retain their existing access")
	}
	if !e.srv.authorizePeer(rootPeer(), MethodEnrollBegin) || !e.srv.authorizePeer(rootPeer(), MethodBootstrapBegin) {
		t.Fatal("root-only management methods no longer admit root")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
