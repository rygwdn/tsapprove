package app

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"syscall"

	"tsapprove/protocol"
)

// testPushKeys mints syntactically real push keys: a 16-byte auth secret and
// a 65-byte uncompressed P-256 point, base64url-encoded as browsers send.
func testPushKeys(t *testing.T) (auth, p256dh string) {
	t.Helper()
	priv, x, y, err := elliptic.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = priv
	authBytes := make([]byte, 16)
	if _, err := rand.Read(authBytes); err != nil {
		t.Fatal(err)
	}
	pub := elliptic.Marshal(elliptic.P256(), x, y)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(authBytes), enc.EncodeToString(pub)
}

func validPushSub(t *testing.T, endpoint, identity string) pushSubscription {
	t.Helper()
	auth, p256dh := testPushKeys(t)
	return pushSubscription{
		Endpoint:  endpoint,
		Keys:      pushKeys{Auth: auth, P256dh: p256dh},
		Identity:  identity,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

func pushSubJSON(t *testing.T, sub pushSubscription) string {
	t.Helper()
	b, err := json.Marshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestPushSubscribeRejectsEgressEndpoints (TSA-12): registration must refuse
// endpoints the UI could later POST to on the tailnet, on loopback, on link-
// local/metadata addresses, anywhere non-public — and malformed copies of
// otherwise public endpoints. Only public https services on 443 pass.
func TestPushSubscribeRejectsEgressEndpoints(t *testing.T) {
	_, ts := newTestUI(t, func(_ *stubDaemon, c *Config) { c.StateDir = t.TempDir() })
	auth, p256dh := testPushKeys(t)
	bad := []string{
		"https://127.0.0.1/abc",
		"https://[::1]/abc",
		"https://[::ffff:127.0.0.1]/abc",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.5/abc",
		"https://172.16.0.5/abc",
		"https://192.168.1.1/abc",
		"https://100.64.0.1/abc", // CGNAT / Tailscale range
		"https://[fd7a:115c:a1e0::1]/abc",
		"https://[2606:4700:4700::1111]/abc", // any IP literal, public or not
		"https://localhost/abc",
		"https://foo.localhost/abc",
		"https://nas.local/abc",
		"https://node.host.ts.net/abc", // tailnet name
		"https://singlelabel/abc",
		"https://push.example:8443/abc", // non-443 port
		"https://user:pass@push.example/abc",
		"https://push.example/abc#frag",
		"https://push.example/a b",
		"https://push..example/abc",
		"http://push.example/abc",
		"https:///abc",
		"//push.example/abc",
		"https://push.example\\@127.0.0.1/abc",
	}
	for _, ep := range bad {
		body := fmt.Sprintf(`{"endpoint":%q,"keys":{"auth":%q,"p256dh":%q}}`, ep, auth, p256dh)
		resp, err := http.Post(ts.URL+"/push/subscribe", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST %q: %v", ep, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("endpoint %q: got %d, want 400", ep, resp.StatusCode)
		}
	}
	// Malformed keys are refused at registration, not failed forever at send.
	badKeys := [][2]string{
		{"YXV0aA", p256dh}, // auth too short (3 bytes)
		{auth, "cDI1NmRo"}, // p256dh too short
		{auth, base64.RawURLEncoding.EncodeToString(make([]byte, 65))}, // zero point, not on curve
		{"!!!not-base64!!!", p256dh},
	}
	for _, k := range badKeys {
		body := fmt.Sprintf(`{"endpoint":"https://push.example/abc","keys":{"auth":%q,"p256dh":%q}}`, k[0], k[1])
		resp, err := http.Post(ts.URL+"/push/subscribe", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("keys auth=%q p256dh=%q prefix: got %d, want 400", k[0], k[1][:min(8, len(k[1]))], resp.StatusCode)
		}
	}
	// Public https push services on 443 are accepted.
	for _, ep := range []string{
		"https://push.example/abc",
		"https://fcm.googleapis.com/fcm/send/xyz",
		"https://web.push.apple.com/wr/abc",
		"https://updates.push.services.mozilla.com/wpush/v2/abc",
		"https://push.example:443/abc",
	} {
		body := fmt.Sprintf(`{"endpoint":%q,"keys":{"auth":%q,"p256dh":%q}}`, ep, auth, p256dh)
		resp, err := http.Post(ts.URL+"/push/subscribe", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("good endpoint %q: got %d, want 200", ep, resp.StatusCode)
		}
	}
}

// TestPushDialControlRejectsNonPublic (TSA-12): the dial-time check sees the
// resolved IP, so DNS rebinding to a private address is refused at connect
// time even for a hostname that passed registration.
func TestPushDialControlRejectsNonPublic(t *testing.T) {
	blocked := []string{
		"127.0.0.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443",
		"10.1.2.3:443", "172.16.5.5:443", "192.168.0.9:443",
		"169.254.169.254:443", "100.64.1.1:443", "100.127.9.9:443",
		"0.0.0.0:443", "[::]:443", "[fd7a:115c:a1e0::1]:443",
		"[fe80::1]:443", "[64:ff9b::a9fe:a9fe]:443", // NAT64 to 169.254.169.254
		"8.8.8.8:8443", "8.8.8.8:80", // wrong port
	}
	for _, addr := range blocked {
		if err := pushDialControl(context.Background(), "tcp", addr, nil); err == nil {
			t.Errorf("dial control accepted %s", addr)
		}
	}
	allowed := []string{
		"8.8.8.8:443", "1.1.1.1:443", "[2606:4700:4700::1111]:443",
	}
	for _, addr := range allowed {
		if err := pushDialControl(context.Background(), "tcp", addr, nil); err != nil {
			t.Errorf("dial control refused %s: %v", addr, err)
		}
	}
	_ = syscall.RawConn(nil)
}

// TestPushHTTPClientPolicy (TSA-12): the production push client must not use
// a proxy, must not follow redirects (a public endpoint must never bounce
// the UI's POST into the tailnet), and must bound the whole exchange.
func TestPushHTTPClientPolicy(t *testing.T) {
	c := newPushHTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", c.Transport)
	}
	if tr.Proxy != nil {
		t.Error("push transport must not use a proxy (dial check would be bypassed)")
	}
	if tr.DialContext == nil {
		t.Error("push transport must set a guarded DialContext")
	}
	if c.CheckRedirect == nil {
		t.Fatal("push client must set CheckRedirect")
	}
	req, _ := http.NewRequest("POST", "https://fcm.googleapis.com/x", nil)
	if err := c.CheckRedirect(req, []*http.Request{req}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect = %v, want ErrUseLastResponse", err)
	}
	if c.Timeout <= 0 {
		t.Error("push client must have a timeout")
	}
}

// TestPushStoreOwnershipConflict (TSA-12): one admitted identity must not be
// able to overwrite another's subscription by re-registering its endpoint.
func TestPushStoreOwnershipConflict(t *testing.T) {
	p := newPushStore(t.TempDir())
	ep := "https://push.example/shared"
	alice := validPushSub(t, ep, "alice@example.com")
	if err := p.add(alice); err != nil {
		t.Fatal(err)
	}
	bob := validPushSub(t, ep, "bob@example.com")
	if err := p.add(bob); !errors.Is(err, errPushConflict) {
		t.Fatalf("bob overwriting alice's endpoint: err=%v, want errPushConflict", err)
	}
	subs := p.subs()
	if len(subs) != 1 || subs[0].Identity != "alice@example.com" || subs[0].Keys != alice.Keys {
		t.Fatalf("stored subs after conflict = %+v", subs)
	}
	// Same identity re-registering (key rotation / browser refresh) replaces.
	alice2 := validPushSub(t, ep, "alice@example.com")
	if err := p.add(alice2); err != nil {
		t.Fatalf("same-identity re-register: %v", err)
	}
	if got := p.subs(); len(got) != 1 || got[0].Keys != alice2.Keys {
		t.Fatalf("after rotation = %+v", got)
	}
	// A legacy subscription recorded before identities were stored (empty
	// identity, empty CreatedAt) is adopted by its first re-register.
	p2 := newPushStore(t.TempDir())
	legacy := validPushSub(t, "https://push.example/legacy", "")
	legacy.CreatedAt = ""
	seedPushSubs(t, p2, []pushSubscription{legacy})
	bob2 := validPushSub(t, "https://push.example/legacy", "bob@example.com")
	if err := p2.add(bob2); err != nil {
		t.Fatalf("legacy adoption: %v", err)
	}
	if got := p2.subs(); len(got) != 1 || got[0].Identity != "bob@example.com" {
		t.Fatalf("after adoption = %+v", got)
	}
}

// seedPushSubs writes subs directly into a store, bypassing registration
// validation — the state a legacy or planted push.json presents at load.
func seedPushSubs(t *testing.T, p *pushStore, subs []pushSubscription) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		t.Fatal(err)
	}
	p.st.Subs = subs
	if err := p.saveLocked(); err != nil {
		t.Fatal(err)
	}
}

// TestPushStorePrunesExpiredSubs (TSA-12): subscriptions older than the
// maximum lifetime are dropped at load so dead endpoints cannot occupy the
// bounded store forever; legacy subs without a timestamp get a fresh stamp
// (one grace period) instead of instant deletion.
func TestPushStorePrunesExpiredSubs(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	fresh := validPushSub(t, "https://push.example/fresh", "alice@example.com")
	fresh.CreatedAt = now.Add(-24 * time.Hour).Format(time.RFC3339)
	stale := validPushSub(t, "https://push.example/stale", "alice@example.com")
	stale.CreatedAt = now.Add(-MaxPushSubAge - 24*time.Hour).Format(time.RFC3339)
	legacy := validPushSub(t, "https://push.example/legacy", "")
	legacy.CreatedAt = ""
	st := pushState{Subs: []pushSubscription{fresh, stale, legacy}}
	b, _ := json.Marshal(st)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "push.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	p := newPushStore(dir)
	p.now = func() time.Time { return now }
	if _, _, err := p.keys(); err != nil { // forces load (+prune+save)
		t.Fatal(err)
	}
	subs := p.subs()
	var eps []string
	for _, s := range subs {
		eps = append(eps, s.Endpoint)
	}
	if len(subs) != 2 || !containsStr(eps, fresh.Endpoint) || !containsStr(eps, legacy.Endpoint) {
		t.Fatalf("after prune = %v, want fresh+legacy stamped", eps)
	}
	for _, s := range subs {
		if s.Endpoint == legacy.Endpoint && s.CreatedAt != now.Format(time.RFC3339) {
			t.Fatalf("legacy CreatedAt = %q, want grace stamp %q", s.CreatedAt, now.Format(time.RFC3339))
		}
	}
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// TestPushUnsubscribeScopedToOwner (TSA-12): an identity can deregister its
// own subscription but never another identity's.
func TestPushUnsubscribeScopedToOwner(t *testing.T) {
	p := newPushStore(t.TempDir())
	ep := "https://push.example/mine"
	if err := p.add(validPushSub(t, ep, "alice@example.com")); err != nil {
		t.Fatal(err)
	}
	if p.removeForIdentity(ep, "bob@example.com") {
		t.Fatal("bob removed alice's subscription")
	}
	if len(p.subs()) != 1 {
		t.Fatalf("subs after foreign unsubscribe = %d, want 1", len(p.subs()))
	}
	if !p.removeForIdentity(ep, "alice@example.com") {
		t.Fatal("alice could not remove her own subscription")
	}
	if len(p.subs()) != 0 {
		t.Fatalf("subs after own unsubscribe = %d, want 0", len(p.subs()))
	}
	if p.removeForIdentity(ep, "alice@example.com") {
		t.Fatal("second unsubscribe reported removal")
	}
}

// TestPushUnsubscribeRoute: POST /push/unsubscribe is peer-gated like
// subscribe, idempotent, and requires a well-formed endpoint.
func TestPushUnsubscribeRoute(t *testing.T) {
	_, ts := newTestUI(t, func(_ *stubDaemon, c *Config) { c.StateDir = t.TempDir() })
	resp, err := http.Post(ts.URL+"/push/unsubscribe", "application/json",
		strings.NewReader(`{"endpoint":"https://push.example/gone"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unsubscribe absent endpoint = %d, want 200", resp.StatusCode)
	}
	resp, err = http.Post(ts.URL+"/push/unsubscribe", "application/json", strings.NewReader(`{`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed unsubscribe = %d, want 400", resp.StatusCode)
	}
}

// pushHandlerForSend builds a Handler whose send path talks to srv, bypassing
// the production dial guard (httptest is loopback) while keeping the
// production redirect policy.
func pushHandlerForSend(t *testing.T, srv *httptest.Server, subs []pushSubscription) *Handler {
	t.Helper()
	p := newPushStore(t.TempDir())
	seedPushSubs(t, p, subs)
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg := testConfig("")
	h := &Handler{cfg: cfg, push: p, pushClient: c, pushTimeout: 10 * time.Second, logf: func(string, ...any) {}}
	return h
}

func seedAndSend(t *testing.T, status int, subs ...pushSubscription) (*Handler, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return pushHandlerForSend(t, srv, subs), srv
}

func sendOne(t *testing.T, h *Handler) {
	t.Helper()
	h.sendPush(context.Background(), h.push.subs(), protocol.PendingInfo{ID: "req-1", Status: "pending", Rendered: "root command"})
}

// TestPushSendPrunesDeadSubscriptions (TSA-12): 404/410 (gone), 400/401/403
// (permanently invalid for this endpoint) and 3xx (not a push service
// answer; redirects are never followed) prune the subscription; transient
// failures (5xx) keep it for the next notification.
func TestPushSendPrunesDeadSubscriptions(t *testing.T) {
	for _, tc := range []struct {
		status  int
		removed bool
	}{
		{404, true}, {410, true}, {400, true}, {401, true}, {403, true},
		{301, true}, {307, true},
		{500, false}, {502, false}, {429, false}, {201, false}, {200, false},
	} {
		sub := validPushSub(t, "https://push.example/ep", "alice@example.com")
		h, srv := seedAndSend(t, tc.status, sub)
		sub.Endpoint = srv.URL + "/push/abc"
		seedPushSubs(t, h.push, []pushSubscription{sub})
		sendOne(t, h)
		got := len(h.push.subs())
		want := 1
		if tc.removed {
			want = 0
		}
		if got != want {
			t.Errorf("status %d: subs left = %d, want %d", tc.status, got, want)
		}
	}
}

// TestPushSendPrunesMalformedLegacyKeys: a stored subscription whose keys no
// longer decode (planted/legacy) is removed at send instead of failing — and
// being retried — forever.
func TestPushSendPrunesMalformedLegacyKeys(t *testing.T) {
	sub := validPushSub(t, "https://push.example/ep", "alice@example.com")
	sub.Keys = pushKeys{Auth: "!!!", P256dh: "!!!"}
	h, srv := seedAndSend(t, 201, sub)
	sub.Endpoint = srv.URL + "/push/abc"
	seedPushSubs(t, h.push, []pushSubscription{sub})
	sendOne(t, h)
	if len(h.push.subs()) != 0 {
		t.Fatalf("malformed-key sub survived send, subs=%d", len(h.push.subs()))
	}
}

// TestPushSendDoesNotFollowRedirectIntoInternal: with the production client
// policy, a 302 to a second (internal-looking) server must not deliver the
// push POST there.
func TestPushSendDoesNotFollowRedirectIntoInternal(t *testing.T) {
	var internalHits atomic.Int32
	internal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		w.WriteHeader(201)
	}))
	defer internal.Close()
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/stolen", http.StatusFound)
	}))
	defer edge.Close()
	sub := validPushSub(t, "https://push.example/ep", "alice@example.com")
	sub.Endpoint = edge.URL + "/push/abc"
	h := pushHandlerForSend(t, edge, []pushSubscription{sub})
	sendOne(t, h)
	if n := internalHits.Load(); n != 0 {
		t.Fatalf("redirect was followed into internal server %d times", n)
	}
}

// TestPushSendTimeoutBoundsHangingEndpoint (TSA-12): one hanging push
// service must not stall notifyOnce indefinitely.
func TestPushSendTimeoutBoundsHangingEndpoint(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release) // LIFO: release runs before srv.Close waits
	sub := validPushSub(t, "https://push.example/ep", "alice@example.com")
	sub.Endpoint = srv.URL + "/push/abc"
	h := pushHandlerForSend(t, srv, []pushSubscription{sub})
	h.pushTimeout = 150 * time.Millisecond
	start := time.Now()
	sendOne(t, h)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("sendPush against hanging endpoint took %v", elapsed)
	}
	if len(h.push.subs()) != 1 {
		t.Fatalf("timeout must keep the subscription for a later retry, subs=%d", len(h.push.subs()))
	}
}

// TestPushPayloadCarriesNoStatementContent (TSA-12 item 5): the encrypted
// payload delivered to the push service is the fixed generic body plus the
// deep-link — never argv, cwd, or reason from the statement's rendered text.
func TestPushPayloadCarriesNoStatementContent(t *testing.T) {
	var gotBody []byte
	var gotPath string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotPath = r.URL.Path
		w.WriteHeader(201)
	}))
	defer srv.Close()
	sub := validPushSub(t, "https://push.example/ep", "alice@example.com")
	sub.Endpoint = srv.URL + "/push/abc"
	h := pushHandlerForSend(t, srv, []pushSubscription{sub})

	const argv = "rm -rf /very-secret-dir"
	const cwd = "/home/alice/private-project"
	const reason = "deploying the SECRET-TOKEN-xyz"
	rendered := argv + "\n" + cwd + "\nreason: " + reason
	rec := protocol.PendingInfo{ID: "req-1", Status: "pending", Rendered: rendered}
	h.sendPush(context.Background(), h.push.subs(), rec)

	if len(gotBody) == 0 {
		t.Fatal("push service received no body")
	}
	// The wire body is encrypted (aes128gcm), so the plaintext contract is
	// asserted on buildPushPayload — the single construction point sendPush
	// used above.
	plain, err := h.buildPushPayload(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{argv, cwd, reason, "SECRET-TOKEN-xyz", "very-secret-dir", "private-project"} {
		if strings.Contains(string(plain), secret) {
			t.Fatalf("payload plaintext contains statement content %q", secret)
		}
		if strings.Contains(string(gotBody), secret) {
			t.Fatalf("delivered body contains statement content %q", secret)
		}
	}
	var p pushPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		t.Fatal(err)
	}
	if p.Body != "approval requested" || p.URL != h.cfg.Origin()+"/a/req-1" {
		t.Fatalf("payload = %+v, want fixed body + deep-link", p)
	}
	_ = gotPath
}

// TestPushStorePrunesRevokedDevice (TSA-12 item 4): after cred_revoke, the
// revoked device's subscriptions are pruned by PruneOnCredentials; other
// enrolled pairs and legacy (unbound) subscriptions survive.
func TestPushStorePrunesRevokedDevice(t *testing.T) {
	p := newPushStore(t.TempDir())
	alice := validPushSub(t, "https://push.example/alice", "alice@example.com")
	alice.Device = "stb-alice"
	bob := validPushSub(t, "https://push.example/bob", "bob@example.com")
	bob.Device = "stb-bob"
	legacy := validPushSub(t, "https://push.example/legacy", "")
	seedPushSubs(t, p, []pushSubscription{alice, bob, legacy})

	p.PruneOnCredentials([]protocol.CredentialInfo{
		{BoundIdentity: "bob@example.com", BoundDevice: "stb-bob"},
	})
	subs := p.subs()
	var eps []string
	for _, s := range subs {
		eps = append(eps, s.Endpoint)
	}
	if len(subs) != 2 || containsStr(eps, alice.Endpoint) || !containsStr(eps, bob.Endpoint) || !containsStr(eps, legacy.Endpoint) {
		t.Fatalf("after revoke-prune = %v, want bob+legacy only", eps)
	}
	// Empty registry (everyone revoked) prunes every bound subscription.
	p.PruneOnCredentials(nil)
	if got := p.subs(); len(got) != 1 || got[0].Endpoint != legacy.Endpoint {
		t.Fatalf("after full revoke = %+v, want legacy only", got)
	}
}

// TestPushStoreCaps (TSA-12 item 3): per-identity and global caps refuse new
// endpoints beyond the bound; replacing an existing endpoint never counts.
func TestPushStoreCaps(t *testing.T) {
	p := newPushStore(t.TempDir())
	for i := 0; i < MaxPushSubsPerIdentity; i++ {
		s := validPushSub(t, "https://push.example/alice-"+string(rune('a'+i)), "alice@example.com")
		if err := p.add(s); err != nil {
			t.Fatalf("add #%d within identity cap: %v", i, err)
		}
	}
	over := validPushSub(t, "https://push.example/alice-over", "alice@example.com")
	if err := p.add(over); !errors.Is(err, errPushLimit) {
		t.Fatalf("identity-cap overflow: err=%v, want errPushLimit", err)
	}
	// A different identity is unaffected by alice's cap.
	bob := validPushSub(t, "https://push.example/bob-1", "bob@example.com")
	if err := p.add(bob); err != nil {
		t.Fatalf("bob add while alice capped: %v", err)
	}
	// Re-registering (replacing) an existing endpoint does not count.
	repl := validPushSub(t, bob.Endpoint, "bob@example.com")
	if err := p.add(repl); err != nil {
		t.Fatalf("bob replace at cap: %v", err)
	}
	// Global cap: fill a fresh store to the bound, then one more refuses.
	p2 := newPushStore(t.TempDir())
	for i := 0; i < MaxPushSubs; i++ {
		s := validPushSub(t, "https://push.example/g"+string(rune('a'+i%26))+string(rune('0'+i/26)), fmt.Sprintf("user%d@example.com", i))
		if err := p2.add(s); err != nil {
			t.Fatalf("global fill #%d: %v", i, err)
		}
	}
	extra := validPushSub(t, "https://push.example/extra", "carol@example.com")
	if err := p2.add(extra); !errors.Is(err, errPushLimit) {
		t.Fatalf("global-cap overflow: err=%v, want errPushLimit", err)
	}
}
