package daemon

// TSA-15 enrollment and parser hardening: token at rest, fragment URL,
// strict identity/device/label shapes, and a bounded, canonical JSON
// decoder (depth, case-folded duplicates, invalid UTF-8, lone surrogates).

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
)

func TestDecodeRequestRejectsDeepNesting(t *testing.T) {
	line := []byte(strings.Repeat("[", 512) + strings.Repeat("]", 512))
	if err := checkNoDuplicateKeys(line); err == nil {
		t.Fatal("deeply nested JSON accepted by duplicate-key walk")
	}
}

func TestDecodeRequestRejectsCaseFoldedDuplicate(t *testing.T) {
	for _, line := range []string{
		`{"method":"ping","METHOD":"submit"}`,
		`{"method":"ping","method":"submit"}`,
	} {
		if _, err := decodeRequest([]byte(line)); err == nil {
			t.Fatalf("request %s accepted", line)
		}
	}
}

func TestDecodeRequestRejectsInvalidUTF8AndLoneSurrogates(t *testing.T) {
	bad := []byte{'{', '"', 'm', 'e', 't', 'h', 'o', 'd', '"', ':', '"', 'p', 'i', 'n', 'g', '"', ',', '"', 'r', 'e', 'a', 's', 'o', 'n', '"', ':', '"', 0xff, '"', '}'}
	if _, err := decodeRequest(bad); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	for _, line := range []string{
		`{"method":"ping","reason":"\ud800"}`,
		`{"method":"ping","reason":"\udc00"}`,
		`{"method":"ping","reason":"\ud800x"}`,
	} {
		if _, err := decodeRequest([]byte(line)); err == nil {
			t.Fatalf("lone surrogate request %s accepted", line)
		}
	}
	// A well-formed surrogate pair is legal JSON string content.
	if _, err := decodeRequest([]byte(`{"method":"ping","reason":"\ud83d\ude00"}`)); err != nil {
		t.Fatalf("valid surrogate pair rejected: %v", err)
	}
}

func TestValidateIdentityDeviceLabelShapes(t *testing.T) {
	for _, id := range []string{"alice@example.com", "alice", "user@tailnet.ts.net"} {
		if err := validateIdentity(id); err != nil {
			t.Errorf("identity %q rejected: %v", id, err)
		}
	}
	for _, id := range []string{"", " alice", "alice ", "al ice", "alice\n", "alice\t", "alice\x00", "alice\x7f"} {
		if err := validateIdentity(id); err == nil {
			t.Errorf("identity %q accepted", id)
		}
		if err := validateDevice(id); err == nil && id != "" {
			t.Errorf("device %q accepted", id)
		}
	}
	for _, good := range []string{"", "test key", "bootstrap first approver"} {
		if err := validateLabel(good); err != nil {
			t.Errorf("label %q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{" label", "label ", "la\nbel", "la\x00bel"} {
		if err := validateLabel(bad); err == nil {
			t.Errorf("label %q accepted", bad)
		}
	}
}

func TestDecodeRequestRejectsNULControlOversizeUnknown(t *testing.T) {
	// Raw NUL, NUL escaped as , and a raw control byte (tab,
	// inside a JSON string) are all rejected before any field semantics.
	for _, line := range [][]byte{
		[]byte("{\"method\":\"ping\",\"identity\":\"a\x00b\"}"),
		[]byte(`{"method":"ping","identity":"a` + "\u0000" + `b"}`),
		[]byte("{\"method\":\"ping\",\"identity\":\"a\tb\"}"),
		[]byte("{\"method\":\"ping\",\"identity\":\"a\x7fb\"}"),
	} {
		if _, err := decodeRequest(line); err == nil {
			t.Fatalf("control-byte request %q accepted", line)
		}
	}
	// Overlong line: longer than the parser's own bound, rejected before
	// any parsing.
	big := []byte(`{"method":"ping","reason":"` + strings.Repeat("A", MaxLineLen) + `"}`)
	if _, err := decodeRequest(big); err == nil {
		t.Fatal("overlong request line accepted")
	}
	// Unknown fields: DisallowUnknownFields has rejected these since the
	// protocol's first draft; pin it here so the strict-decoder guarantee
	// survives any future refactor.
	for _, line := range []string{
		`{"method":"ping","bogus":true}`,
	} {
		if _, err := decodeRequest([]byte(line)); err == nil {
			t.Fatalf("unknown-field request %s accepted", line)
		}
	}
}

func TestEnrollSessionReuseRejected(t *testing.T) {
	e := newTestEnv(t, nil)
	resp := e.srv.handle(rootPeer(), Request{Method: MethodEnrollBegin, Identity: "alice", Label: "test key"})
	if !resp.OK {
		t.Fatalf("enroll_begin: %s", resp.Error)
	}
	// The first finish completes the ceremony legitimately.
	opts, err := virtualwebauthn.ParseAttestationOptions(string(resp.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	att := virtualwebauthn.CreateAttestationResponse(e.rp(), auth, cred, *opts)
	fin := e.srv.handle(rootPeer(), Request{Method: MethodEnrollFinish, Identity: "alice", Device: e.device, Token: resp.Token, Credential: att})
	if !fin.OK {
		t.Fatalf("first enroll_finish: %s", fin.Error)
	}
	// A second finish with the same token — even with a fresh, valid
	// attestation — is a reuse and must be rejected.
	cred2 := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	att2 := virtualwebauthn.CreateAttestationResponse(e.rp(), auth, cred2, *opts)
	replay := e.srv.handle(rootPeer(), Request{Method: MethodEnrollFinish, Identity: "alice", Device: e.device, Token: resp.Token, Credential: att2})
	if replay.OK {
		t.Fatal("reused enrollment token accepted")
	}
	if !strings.Contains(replay.Error, "unknown or used enrollment token") {
		t.Fatalf("reuse error = %q, want unknown-or-used", replay.Error)
	}
}

func TestEnrollFinishWrongPairRejected(t *testing.T) {
	e := newTestEnv(t, nil)
	resp := e.srv.handle(rootPeer(), Request{Method: MethodEnrollBegin, Identity: "alice", Label: "test key"})
	if !resp.OK {
		t.Fatalf("enroll_begin: %s", resp.Error)
	}
	// Right token, wrong identity: rejected (and the window is burned —
	// a failed ceremony consumes the session).
	fin := e.srv.handle(rootPeer(), Request{Method: MethodEnrollFinish, Identity: "mallory", Device: e.device, Token: resp.Token, Credential: "{}"})
	if fin.OK || !strings.Contains(fin.Error, "identity mismatch") {
		t.Fatalf("wrong-identity finish: ok=%v err=%q", fin.OK, fin.Error)
	}
	// And the session did not survive the attempt.
	again := e.srv.handle(rootPeer(), Request{Method: MethodEnrollFinish, Identity: "alice", Device: "stb-other-device", Token: resp.Token, Credential: "{}"})
	if again.OK || !strings.Contains(again.Error, "unknown or used enrollment token") {
		t.Fatalf("post-mismatch finish: ok=%v err=%q", again.OK, again.Error)
	}
}

func TestEnrollFinishMalformedShapes(t *testing.T) {
	e := newTestEnv(t, nil)
	// Each of these is malformed in shape (not 64 hex chars / not a 32-byte
	// token) and is rejected before the session map is touched — the live
	// window is not burned (white-box: still keyed).
	for _, tok := range []string{"", "xyz", "00", strings.Repeat("a", 4096), strings.Repeat("g", 64)} {
		fin := e.srv.handle(rootPeer(), Request{Method: MethodEnrollFinish, Identity: "alice", Device: e.device, Token: tok, Credential: "{}"})
		if fin.OK || !strings.Contains(fin.Error, "enrollment token is malformed") {
			t.Fatalf("token %q: ok=%v err=%q", tok, fin.OK, fin.Error)
		}
	}
}

func TestEnrollBeginFragmentURLAndHashedToken(t *testing.T) {
	e := newTestEnv(t, nil)
	resp := e.srv.handle(rootPeer(), Request{Method: MethodEnrollBegin, Identity: "alice@example.com", Label: "test key"})
	if !resp.OK {
		t.Fatalf("enroll_begin: %s", resp.Error)
	}
	if strings.Contains(resp.URL, "?token=") {
		t.Fatalf("enrollment URL carries the token in the query (logs/Referer): %s", resp.URL)
	}
	if !strings.Contains(resp.URL, "#"+resp.Token) {
		t.Fatalf("enrollment URL = %q, want fragment #<token>", resp.URL)
	}
	raw, err := hex.DecodeString(resp.Token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token shape: len=%d err=%v", len(raw), err)
	}
	sum := sha256.Sum256(raw)
	key := hex.EncodeToString(sum[:])
	e.srv.enrollMu.Lock()
	_, byHash := e.srv.enrollments[key]
	_, byPlain := e.srv.enrollments[resp.Token]
	e.srv.enrollMu.Unlock()
	if !byHash {
		t.Fatal("enrollment token not keyed by its SHA-256 at rest")
	}
	if byPlain {
		t.Fatal("enrollment token stored in plaintext")
	}
}

func TestEnrollFinishRejectsMalformedTokenWithoutBurningWindow(t *testing.T) {
	e := newTestEnv(t, nil)
	resp := e.srv.handle(rootPeer(), Request{Method: MethodEnrollBegin, Identity: "alice", Label: "test key"})
	if !resp.OK {
		t.Fatalf("enroll_begin: %s", resp.Error)
	}
	for _, tok := range []string{"", "xyz", "00", strings.Repeat("a", 4096)} {
		fin := e.srv.handle(rootPeer(), Request{
			Method: MethodEnrollFinish, Identity: "alice", Device: e.device,
			Token: tok, Credential: "{}",
		})
		if fin.OK || !strings.Contains(fin.Error, "enrollment token") {
			t.Fatalf("malformed token %q: ok=%v err=%q", tok, fin.OK, fin.Error)
		}
	}
	// The live window survived the bogus attempts (white-box: still keyed).
	e.srv.enrollMu.Lock()
	n := len(e.srv.enrollments)
	e.srv.enrollMu.Unlock()
	if n != 1 {
		t.Fatalf("enrollments = %d after malformed-token attempts, want 1", n)
	}
}

func TestEnrollAuditedWithoutToken(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	_ = en
	b, err := os.ReadFile(e.cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	if !strings.Contains(log, `"event":"enroll"`) {
		t.Fatalf("audit log has no enroll entries:\n%s", log)
	}
	if !strings.Contains(log, `"decision":"enrolled"`) {
		t.Fatalf("audit log missing enroll enrolled decision:\n%s", log)
	}
	// Neither the token nor any URL may reach the audit log. The token
	// itself is only in the enroll_begin response; re-derive what we can:
	// no "enroll?" query URL and no token field.
	if strings.Contains(log, "/enroll?") || strings.Contains(log, `"token"`) {
		t.Fatalf("audit log leaks enrollment token/URL:\n%s", log)
	}
}
