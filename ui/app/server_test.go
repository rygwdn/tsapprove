package app

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"

	"tsapprove/protocol"
)

// ---------------------------------------------------------------- stub daemon
//
// The stub speaks the daemon's unix-socket protocol over a real unix socket,
// parsing every incoming line with the daemon's own strict decoder
// (protocol.DecodeRequest). It is a fake — it does not run the WebAuthn
// ceremony or the verified kernel — but the wire types and the decoder are
// the daemon's own, aliased through tsapprove/protocol.

type stubDaemon struct {
	t  *testing.T
	ln net.Listener

	mu       sync.Mutex
	pending  []protocol.PendingInfo
	beginErr string
	beginPK  json.RawMessage
	approve  func(req protocol.Request) protocol.Response
	denyErr  string
	calls    []protocol.Request

	claimErr    string
	claimPK     json.RawMessage
	bootsFinish func(req protocol.Request) protocol.Response

	creds    []protocol.CredentialInfo
	credsErr string

	dialErr bool // simulate an unreachable daemon socket
}

func newStubDaemon(t *testing.T) *stubDaemon {
	t.Helper()
	// Keep the socket path short (macOS ~104-byte sun_path limit).
	dir, err := os.MkdirTemp("/tmp", "tsa-ui-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &stubDaemon{t: t, ln: ln}
	s.beginPK = json.RawMessage(`{"publicKey":{"challenge":"ZGFlbW9uLWNoYWxsZW5nZQ","rpId":"approve.example.ts.net"}}`)
	s.claimPK = json.RawMessage(`{"publicKey":{"challenge":"Ym9vdHN0cmFwLWNoYWxsZW5nZQ","rp":{"id":"approve.example.ts.net","name":"tsapprove"},"user":{"id":"dXNlci1pZA","name":"alice@example.com"},"authenticatorSelection":{"userVerification":"required"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}`)
	s.bootsFinish = func(req protocol.Request) protocol.Response {
		return protocol.Response{OK: true, Status: "registered"}
	}
	s.approve = func(req protocol.Request) protocol.Response {
		return protocol.Response{OK: true, ID: req.ID, Status: "consumed"}
	}
	go s.serve()
	return s
}

func (s *stubDaemon) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *stubDaemon) handle(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		req, derr := protocol.DecodeRequest([]byte(line))
		if derr != nil {
			// Same behaviour as the daemon: a malformed frame ends the
			// session (one error reply first).
			s.reply(conn, protocol.Response{OK: false, Error: derr.Error()})
			return
		}
		s.mu.Lock()
		s.calls = append(s.calls, req)
		s.mu.Unlock()
		s.reply(conn, s.dispatch(req))
	}
}

func (s *stubDaemon) reply(conn net.Conn, resp protocol.Response) {
	b, _ := json.Marshal(resp)
	fmt.Fprintf(conn, "%s\n", b)
}

func (s *stubDaemon) dispatch(req protocol.Request) protocol.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Method {
	case protocol.MethodPing:
		return protocol.Response{OK: true}
	case protocol.MethodPending:
		return protocol.Response{OK: true, Pending: s.pending}
	case protocol.MethodWatch:
		return protocol.Response{OK: true, Changed: true}
	case protocol.MethodApproveBegin:
		if s.beginErr != "" {
			return protocol.Response{OK: false, Error: s.beginErr}
		}
		return protocol.Response{OK: true, ID: req.ID, PublicKey: s.beginPK}
	case protocol.MethodApprove:
		return s.approve(req)
	case protocol.MethodDeny:
		if s.denyErr != "" {
			return protocol.Response{OK: false, Error: s.denyErr}
		}
		return protocol.Response{OK: true, ID: req.ID, Status: "denied"}
	case protocol.MethodBootstrapClaim:
		if s.claimErr != "" {
			return protocol.Response{OK: false, Error: s.claimErr}
		}
		return protocol.Response{OK: true, PublicKey: s.claimPK}
	case protocol.MethodBootstrapFin:
		return s.bootsFinish(req)
	case protocol.MethodCredList:
		if s.credsErr != "" {
			return protocol.Response{OK: false, Error: s.credsErr}
		}
		return protocol.Response{OK: true, Credentials: s.creds}
	default:
		return protocol.Response{OK: false, Error: "stub: unexpected method " + req.Method}
	}
}

func (s *stubDaemon) setPending(list []protocol.PendingInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = list
}

// setCreds arms the stub's cred_list answer: the durable registry the UI
// reads on every normal-route request. Empty means fresh mode (nobody
// enrolled); non-empty means managed mode.
func (s *stubDaemon) setCreds(list []protocol.CredentialInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds = list
}

func (s *stubDaemon) recordedCalls() []protocol.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]protocol.Request(nil), s.calls...)
}

func mustID(t *testing.T, seed byte) string {
	t.Helper()
	return hex.EncodeToString([]byte{seed, seed, seed, seed, seed, seed, seed, seed, seed, seed, seed, seed, seed, seed, seed, seed})
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// ---------------------------------------------------------------- HTTP harness

type addrWhois func(addr string) (*apitype.WhoIsResponse, error)

func (f addrWhois) WhoIs(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	return f(remoteAddr)
}

func testConfig(socket string) Config {
	return Config{
		SocketPath:   socket,
		FQDN:         "approve.example.ts.net",
		Tag:          "tag:tsapprove-web",
		StateDir:     "/var/lib/tsapprove-ui",
		Addr:         ":443",
		CapName:      testCap,
		Policy:       testPolicy,
		MaxBodyBytes: 8192,
	}
}

// newTestUI wires handler + httptest server against the stub socket. The
// HTTP listener is a plain httptest listener: no tsnet node is ever started.
func newTestUI(t *testing.T, mutate func(*stubDaemon, *Config)) (*stubDaemon, *httptest.Server) {
	t.Helper()
	s := newStubDaemon(t)
	// Normal route tests model the enrolled identity/device pair. Tests for
	// empty or revoked registries replace this fixture explicitly.
	s.setCreds([]protocol.CredentialInfo{{ID: "fixture-cred", BoundIdentity: "alice@example.com", BoundDevice: "stb-alice"}})
	cfg := testConfig(s.ln.Addr().String())
	if mutate != nil {
		mutate(s, &cfg)
	}
	whois := addrWhois(func(addr string) (*apitype.WhoIsResponse, error) {
		// The httptest client connects from 127.0.0.1; make the peer own it
		// unless a test overrides the whole whois client.
		ip := peerIP
		if strings.HasPrefix(addr, "127.0.0.1:") {
			ip = netip.MustParseAddr("127.0.0.1")
		}
		return whoisPeer("alice@example.com", "stb-alice", ip, nil, capWithRole("approver")), nil
	})
	h, err := NewHandler(cfg, NewClient(cfg.SocketPath), whois, testSelfID, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h.Mux())
	t.Cleanup(ts.Close)
	return s, ts
}

func httptestWhois(resp *apitype.WhoIsResponse, err error) WhoIsClient {
	return fakeWhois{resp: resp, err: err}
}

// ---------------------------------------------------------------- tests

// TestPageRendersHostileArgvInert proves a hostile argv cannot inject markup:
// the page is a thin renderer of daemon-supplied bytes, escaped by
// html/template.
func TestPageRendersHostileArgvInert(t *testing.T) {
	hostile := strings.Join([]string{
		`<script>alert('pwned')</script>`,
		`<img src=x onerror="fetch('/a/evil')">`,
		`--><svg onload=alert(1)>`,
		`"; rm -rf / #`,
		`<a href="javascript:alert(1)">click</a>`,
	}, "\n")
	id := mustID(t, 1)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Statement: b64("stmt"), Challenge: hex.EncodeToString([]byte("0123456789abcdef")),
			Rendered: hostile, ExpiresAt: 1900000000, RequesterUID: 501, Status: "pending",
		}})
	})
	_ = s

	resp, err := http.Get(ts.URL + "/a/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body := readAll2(t, resp)
	resp.Body.Close()
	// Only the page's external scripts survive; no hostile markup becomes a
	// real element or attribute.
	if got := strings.Count(body, "<script"); got != 2 {
		t.Errorf("page has %d raw <script tags, want the app and handoff scripts", got)
	}
	if !strings.Contains(body, `<script src="/static/app.js"`) || !strings.Contains(body, `<script src="/static/handoff.js"`) {
		t.Error("app or handoff script tag is missing")
	}
	for _, needle := range []string{"<img", "<svg", "<a ", `onerror="`, `href="javascript`, `src="x"`} {
		if strings.Contains(body, needle) {
			t.Errorf("page contains executable markup %q", needle)
		}
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("escaped script tag is not present; the page did not render the statement")
	}
	// Quotes inside the statement are entity-encoded, so a payload like
	// onerror="fetch(...)" can never become a live attribute.
	for _, enc := range []string{"&#34;", "&#39;"} {
		if !strings.Contains(body, enc) {
			t.Errorf("attribute-quote encoding %s missing from escaped output", enc)
		}
	}
	if !strings.Contains(body, "rm -rf /") {
		t.Error("rendered statement text lost content (escaping must not rewrite the text)")
	}
	// Headers: CSP present, no cookie ever set.
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	for _, c := range resp.Header.Values("Set-Cookie") {
		t.Errorf("page set a cookie: %q", c)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
}

func readAll2(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// TestUnknownID404: unknown and malformed ids must not leak anything.
func TestUnknownID404(t *testing.T) {
	s, ts := newTestUI(t, nil)
	s.setPending([]protocol.PendingInfo{})

	for _, path := range []string{
		"/a/" + mustID(t, 2),             // unknown 32-hex id
		"/a/not-hex",                     // not hex
		"/a/" + strings.Repeat("ab", 20), // wrong length
		"/a/..%2f..%2fetc",               // path games
		"/a/" + mustID(t, 2) + "/extra",  // no such route
	} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}
	// A record that exists but is no longer pending is closed: 404.
	closed := mustID(t, 3)
	s.setPending([]protocol.PendingInfo{{
		ID: closed, Rendered: "whatever", Status: "consumed",
	}})
	resp, err := http.Get(ts.URL + "/a/" + closed)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("closed record GET = %d, want 404", resp.StatusCode)
	}
}

// TestEnrollAlways404: enrollment is deferred this milestone — /enroll is a
// 404 for every method, for every peer, with or without a fragment token
// (SPEC.md §4: a closed window is a 404).
func TestEnrollAlways404(t *testing.T) {
	_, ts := newTestUI(t, nil)
	for _, path := range []string{"/enroll", "/enroll#token", "/enroll/", "/enroll/anything"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}
	resp, err := http.Post(ts.URL+"/enroll", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST /enroll = %d, want 404", resp.StatusCode)
	}
}

// TestOversizeRequestRejected: bodies over the cap are rejected with 413 and
// never reach the daemon.
func TestOversizeRequestRejected(t *testing.T) {
	id := mustID(t, 4)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{ID: id, Rendered: "x", Status: "pending"}})
	})
	big := strings.Repeat("A", 64*1024) // > MaxBodyBytes (8 KiB in tests)
	resp := csrfPost(t, ts.URL+"/a/"+id+"/assert", "application/json", strings.NewReader(big))
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize assert = %d, want 413", resp.StatusCode)
	}
	for _, c := range s.recordedCalls() {
		if c.Method == protocol.MethodApprove {
			t.Fatal("oversize body reached the daemon")
		}
	}
	// And the same for deny.
	resp = csrfPost(t, ts.URL+"/a/"+id+"/deny", "application/json", strings.NewReader(big))
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize deny = %d, want 413", resp.StatusCode)
	}
}

// TestDenyFlow: the deny button posts through to the daemon, carrying the
// admitted identity; the daemon's response drives the page.
func TestDenyFlow(t *testing.T) {
	id := mustID(t, 5)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{ID: id, Rendered: "x", Status: "pending"}})
	})
	// The no-JS deny form: a browser form POST carries Origin and
	// Sec-Fetch-Site: same-origin but no custom header (TSA-15's form path).
	denyResp := postWith(t, ts.URL+"/a/"+id+"/deny", "", map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Origin":         "https://approve.example.ts.net",
		"Sec-Fetch-Site": "same-origin",
	})
	resp := denyResp
	body := readAll2(t, resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deny = %d (%s)", resp.StatusCode, body)
	}
	if !strings.Contains(body, "denied") {
		t.Error("deny confirmation page missing")
	}
	calls := s.recordedCalls()
	var found bool
	for _, c := range calls {
		if c.Method == protocol.MethodDeny {
			found = true
			if c.ID != id {
				t.Errorf("deny id = %q, want %q", c.ID, id)
			}
			if c.Identity != "alice@example.com" {
				t.Errorf("deny identity = %q — the admitted peer must be forwarded", c.Identity)
			}
			if c.Device != "stb-alice" {
				t.Errorf("deny device = %q — the admitted peer's stable ID must be forwarded", c.Device)
			}
		}
	}
	if !found {
		t.Fatal("no deny call reached the daemon")
	}
}

// TestBeginAndAssertProxyVerbatim: the WebAuthn options come from the daemon
// byte-for-byte (challenge untouched — no second hash, no re-derivation), and
// the assertion body reaches the daemon unchanged.
func TestBeginAndAssertProxyVerbatim(t *testing.T) {
	id := mustID(t, 6)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{ID: id, Rendered: "x", Status: "pending"}})
	})

	beginResp := csrfPost(t, ts.URL+"/a/"+id+"/begin", "application/json", nil)
	opts := readAll2(t, beginResp)
	beginResp.Body.Close()
	if beginResp.StatusCode != http.StatusOK {
		t.Fatalf("begin = %d", beginResp.StatusCode)
	}
	s.mu.Lock()
	wantPK := string(s.beginPK)
	s.mu.Unlock()
	if opts != wantPK {
		t.Fatalf("options were not passed through verbatim:\n got %s\nwant %s", opts, wantPK)
	}
	var beginCall *protocol.Request
	for _, c := range s.recordedCalls() {
		if c.Method == protocol.MethodApproveBegin {
			call := c
			beginCall = &call
			break
		}
	}
	if beginCall == nil {
		t.Fatal("no approve_begin call reached the daemon")
	}
	if beginCall.Identity != "alice@example.com" || beginCall.Device != "stb-alice" {
		t.Errorf("approve_begin principal = %q/%q, want admitted peer identity/device", beginCall.Identity, beginCall.Device)
	}
	if !strings.Contains(opts, "ZGFlbW9uLWNoYWxsZW5nZQ") {
		t.Fatal("daemon challenge is missing from the forwarded options")
	}

	assertion := `{"id":"cred-1","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"c2ln","userHandle":null}}`
	assertResp := csrfPost(t, ts.URL+"/a/"+id+"/assert", "application/json", strings.NewReader(assertion))
	assertBody := readAll2(t, assertResp)
	assertResp.Body.Close()
	if assertResp.StatusCode != http.StatusOK {
		t.Fatalf("assert = %d (%s)", assertResp.StatusCode, assertBody)
	}
	var daemonResp protocol.Response
	if err := json.Unmarshal([]byte(assertBody), &daemonResp); err != nil {
		t.Fatalf("assert reply not protocol JSON: %v", err)
	}
	if !daemonResp.OK || daemonResp.Status != "consumed" {
		t.Fatalf("daemon reply = %+v", daemonResp)
	}
	found := false
	for _, c := range s.recordedCalls() {
		if c.Method == protocol.MethodApprove {
			found = true
			if c.Assertion != assertion {
				t.Errorf("assertion mutated in transit:\n got %q\nwant %q", c.Assertion, assertion)
			}
			if c.Identity != "alice@example.com" {
				t.Errorf("assert identity = %q", c.Identity)
			}
			if c.Device != "stb-alice" {
				t.Errorf("assert device = %q, want admitted peer's stable ID", c.Device)
			}
		}
	}
	if !found {
		t.Fatal("no approve call reached the daemon")
	}
}

// TestDaemonDownFailsClosedOnNormalRoutes: with the daemon unreachable the
// UI cannot prove the enrollment state, and the managed-mode narrowing fails
// closed — normal routes stay 403 rather than open on an assumption.  The
// bootstrap page still serves (it offers nothing without the root-held
// one-time key, and the daemon re-gates the claim itself), so the operator
// holding a fresh link is never locked out by a daemon restart.
func TestDaemonDownFailsClosedOnNormalRoutes(t *testing.T) {
	s := newStubDaemon(t)
	cfg := testConfig(s.ln.Addr().String())
	s.ln.Close() // nothing is listening now

	whois := fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("approver"))}
	h, err := NewHandler(cfg, NewClient(cfg.SocketPath), whois, testSelfID, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h.Mux())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/a/" + mustID(t, 7))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("daemon down = %d, want 403 (enrollment state unreadable, fail closed)", resp.StatusCode)
	}

	page, err := http.Get(ts.URL + "/bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	page.Body.Close()
	if page.StatusCode != http.StatusOK {
		t.Fatalf("GET /bootstrap with the daemon down = %d, want 200 (the page is capability-gated, not daemon-gated)", page.StatusCode)
	}
}

// TestAdmissionAtHTTPLevel: the gate is in front of EVERYTHING, including
// static assets, and every denial is 403.
func TestAdmissionAtHTTPLevel(t *testing.T) {
	s := newStubDaemon(t)
	cfg := testConfig(s.ln.Addr().String())
	s.setPending([]protocol.PendingInfo{{ID: mustID(t, 8), Rendered: "x", Status: "pending"}})

	cases := []struct {
		name  string
		whois WhoIsClient
	}{
		{"whois error", httptestWhois(nil, fmt.Errorf("whois down"))},
		{"routed peer", httptestWhois(whoisPeer("alice@example.com", "stb-alice", peerIP, nil, capWithRole("approver")), nil)},
		{"no capability", httptestWhois(whoisPeer("alice@example.com", "stb-alice", netip.MustParseAddr("127.0.0.1"), nil, tailcfg.PeerCapMap{}), nil)},
		{"wrong role", httptestWhois(whoisPeer("alice@example.com", "stb-alice", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("observer")), nil)},
		{"unknown peer", httptestWhois(whoisPeer("mallory@example.com", "stb-mallory", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("approver")), nil)},
		{"self-connection", httptestWhois(whoisPeer("alice@example.com", testSelfID, netip.MustParseAddr("127.0.0.1"), nil, capWithRole("approver")), nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := NewHandler(cfg, NewClient(cfg.SocketPath), tc.whois, testSelfID, nil)
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(h.Mux())
			defer ts.Close()
			for _, path := range []string{"/a/" + mustID(t, 8), "/", "/events"} {
				resp, err := http.Get(ts.URL + path)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("GET %s = %d, want 403", path, resp.StatusCode)
				}
			}
			// Static assets are capability-gated so the bootstrap page can
			// load its own JS/CSS even when policy identities is empty.
			if tc.name != "unknown peer" {
				resp, err := http.Get(ts.URL + "/static/style.css")
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("GET /static/style.css = %d, want 403", resp.StatusCode)
				}
			}
		})
	}
}

// TestApprovalPageShowsCanonicalRender checks that the UI displays the daemon's
// full canonical statement without reconstructing selected fields.
func TestApprovalPageShowsCanonicalRender(t *testing.T) {
	id := mustID(t, 10)
	canonical := "host: 0123456789abcdef\napproval: " + id + "\nrequester-uid: 501\nissued-at: 1700000000\nexpires-at: 1700000300\ncwd: /tmp/work\nargv: /bin/echo\nargv: hello\nenv: MODE=safe\nreason: operator request\n"
	_, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Rendered: canonical, Argv: []string{"different-command"},
			Cwd: "/different/path", Reason: "different reason", Status: "pending",
		}})
	})
	resp, err := http.Get(ts.URL + "/a/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !strings.Contains(body, `<pre class="rendered">`+canonical+`</pre>`) {
		t.Errorf("approval page did not preserve the daemon's canonical render and line breaks")
	}
	if strings.Contains(body, "different-command") || strings.Contains(body, "different reason") {
		t.Error("approval page reconstructed statement content from noncanonical fields")
	}
}

// TestAllowedPeerSeesPage: the positive case through the whole stack.
func TestAllowedPeerSeesPage(t *testing.T) {
	id := mustID(t, 9)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Statement: b64("stmt"), Challenge: "aa55",
			Rendered:  "host: 0011223344556677\napproval: " + id + "\nrequester-uid: 4294967295\nissued-at: 1700000000\nexpires-at: 1700000300\ncwd: /tmp/work dir\nargv: /bin/echo\nargv: hello world\nargv: x'y\nenv: SECRET=<hostile & value>\nreason: review this\n",
			IssuedAt:  time.Now().Add(-2 * time.Minute).Unix(),
			ExpiresAt: time.Now().Add(5 * time.Minute).Unix(), RequesterUID: ^uint32(0),
			Argv: []string{"/bin/echo", "hello world", "x'y"}, Cwd: "/tmp/work dir",
			Env:    []protocol.DisplayEnv{{Name: "SECRET", Value: "<hostile & value>"}},
			Reason: "review this", Status: "pending",
		}})
	})
	_ = s
	resp, err := http.Get(ts.URL + "/a/" + id)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll2(t, resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		"approve.example.ts.net", "UID 4294967295", "host: 0011223344556677", "argv: /bin/echo",
		"argv: hello world", "argv: x&#39;y", "cwd: /tmp/work dir", "env: SECRET=&lt;hostile &amp; value&gt;",
		"reason: review this", `datetime="`, "in about 5 minutes", "minutes ago",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("approval page missing %q", want)
		}
	}
	if !strings.Contains(body, "/static/app.js") {
		t.Error("app.js missing")
	}
}

// TestRootAndAssets: the root page lists requests; static assets are served
// from the embedded FS (no CDN, no external fetch).
func TestClientWatchCancellationClosesSocket(t *testing.T) {
	s := newStubDaemon(t)
	client := NewClient(s.ln.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	changes := make(chan struct{}, 1)
	watchDone := make(chan error, 1)
	go func() {
		watchDone <- client.Watch(ctx, func() { changes <- struct{}{} })
	}()
	select {
	case <-changes:
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not receive catch-up invalidation")
	}
	cancel()
	select {
	case err := <-watchDone:
		if err == nil {
			t.Fatal("watch returned nil after cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not close after cancellation")
	}
}

func TestEventsStreamsGenericCatchUpInvalidation(t *testing.T) {
	_, ts := newTestUI(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		resp.Body.Close()
		t.Fatalf("events response = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if line != "event: refresh\n" {
		t.Fatalf("first SSE line = %q, want generic refresh event", line)
	}
}

func TestRootRefreshUsesEventStream(t *testing.T) {
	b, err := fs.ReadFile(staticSub, "index.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	if !strings.Contains(script, "new EventSource") || !strings.Contains(script, "addEventListener") {
		t.Fatal("root script does not subscribe to refresh events")
	}
	if strings.Contains(script, "setTimeout(() => location.reload()") {
		t.Fatal("root script still uses periodic page reloads")
	}
}

func TestRootAndAssets(t *testing.T) {
	_, ts := newTestUI(t, nil)
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body0 := readAll2(t, resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(body0, "Root approvals") {
		t.Error("root page missing heading")
	}
	resp, err = http.Get(ts.URL + "/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /manifest.webmanifest = %d", resp.StatusCode)
	}
	resp, err = http.Get(ts.URL + "/static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll2(t, resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "--bg") {
		t.Errorf("static css = %d", resp.StatusCode)
	}
}

// TestNewHandlerFailsClosed: missing selfID, missing whois, bad config.
func TestNewHandlerFailsClosed(t *testing.T) {
	s := newStubDaemon(t)
	cfg := testConfig(s.ln.Addr().String())
	whois := fakeWhois{}
	if _, err := NewHandler(cfg, NewClient(cfg.SocketPath), whois, "", nil); err == nil {
		t.Fatal("empty selfID accepted")
	}
	bad := cfg
	bad.FQDN = "not-a-ts-name.example.com"
	if _, err := NewHandler(bad, NewClient(cfg.SocketPath), whois, testSelfID, nil); err == nil {
		t.Fatal("non-ts.net fqdn accepted")
	}
	bad2 := cfg
	bad2.SocketPath = "relative.sock"
	if _, err := NewHandler(bad2, NewClient(cfg.SocketPath), whois, testSelfID, nil); err == nil {
		t.Fatal("relative socket path accepted")
	}
}

// TestRootListsPendingAndCompleted: the root page shows pending requests with
// a review link and completed requests with their outcome, escaped inert.
func TestRootListsPendingAndCompleted(t *testing.T) {
	idP := mustID(t, 3)
	idD := mustID(t, 4)
	code := 0
	_, ts := newTestUI(t, func(s *stubDaemon, c *Config) {
		c.StateDir = t.TempDir()
		s.setPending([]protocol.PendingInfo{
			{ID: idP, Rendered: "RUN /usr/bin/id <script>x</script>", Status: "pending", ExpiresAt: 4102444800, CreatedAt: 1700000000},
			{ID: idD, Rendered: "RUN /bin/true", Status: "consumed", CreatedAt: 1700000100, ExitCode: &code},
		})
	})
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll2(t, resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d", resp.StatusCode)
	}
	for _, want := range []string{"Pending", "Completed", "/a/" + idP, "Review and approve", "RUN /bin/true", "consumed"} {
		if !strings.Contains(body, want) {
			t.Errorf("root page missing %q", want)
		}
	}
	if strings.Contains(body, "<script>x</script>") {
		t.Error("hostile rendered statement not escaped on root page")
	}
}

// TestNormalRoutesNarrowToEnrolledIdentities: once the daemon registry is
// non-empty, an identity that the explicit policy would admit but that has
// not enrolled receives no normal route at all — not even the root page.
func TestNormalRoutesNarrowToEnrolledIdentities(t *testing.T) {
	id := mustID(t, 31)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setCreds([]protocol.CredentialInfo{{ID: "credential-1", BoundIdentity: "alice@example.com", BoundDevice: "stb-alice"}})
		s.setPending([]protocol.PendingInfo{{ID: id, Rendered: "pending secret", Status: "pending"}})
	})
	_ = s

	// The default peer is Alice and is enrolled; she sees the record.
	resp, err := http.Get(ts.URL + "/a/" + id)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll2(t, resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "pending secret") {
		t.Fatalf("enrolled identity got status %d and body %q", resp.StatusCode, body)
	}

	// Enrollment never replaces the app capability: the same enrolled
	// identity with the wrong role is still denied on every normal route.
	cfgRole := testConfig(s.ln.Addr().String())
	wrongRole := fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("observer"))}
	hRole, err := NewHandler(cfgRole, NewClient(cfgRole.SocketPath), wrongRole, testSelfID, nil)
	if err != nil {
		t.Fatal(err)
	}
	tsRole := httptest.NewServer(hRole.Mux())
	defer tsRole.Close()
	resp, err = http.Get(tsRole.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("enrolled identity without approver capability got %d, want 403", resp.StatusCode)
	}

	// Another identity also satisfies the explicit policy through a node
	// allowlist in production; it is still narrowed out by enrollment.
	cfg := testConfig(s.ln.Addr().String())
	cfg.Policy.Devices = []string{"stb-unenrolled"}
	who := fakeWhois{resp: whoisPeer("other@example.com", "stb-unenrolled", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("approver"))}
	h, err := NewHandler(cfg, NewClient(cfg.SocketPath), who, testSelfID, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(h.Mux())
	defer ts2.Close()
	for _, path := range []string{"/", "/a/" + id, "/push/key"} {
		resp, err := http.Get(ts2.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body := readAll2(t, resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("unenrolled GET %s = %d, want 403", path, resp.StatusCode)
		}
		if strings.Contains(body, "pending secret") {
			t.Errorf("unenrolled GET %s exposed a pending record", path)
		}
	}
}

// TestBootstrapCapabilityIsNarrowerThanNormalPolicy proves that a valid
// capability can reach bootstrap even when principal policy denies the peer,
// but cannot reach a normal route until an enrolled credential exists.
func TestBootstrapCapabilityIsNarrowerThanNormalPolicy(t *testing.T) {
	s := newStubDaemon(t)
	cfg := testConfig(s.ln.Addr().String())
	cfg.Policy.Identities = nil
	cfg.Policy.Tags = nil
	cfg.Policy.Devices = nil
	who := fakeWhois{resp: whoisPeer("first@example.com", "stb-first", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("approver"))}
	h, err := NewHandler(cfg, NewClient(cfg.SocketPath), who, testSelfID, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h.Mux())
	defer ts.Close()
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/bootstrap", http.StatusOK},
		{"/", http.StatusForbidden},
		{"/static/style.css", http.StatusOK},
	} {
		resp, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("GET %s = %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}
}

// TestPushSubscribeStoresDevice: an admitted browser can fetch the VAPID key
// and register a push subscription; malformed ones are rejected.
func TestPushSubscribeStoresDevice(t *testing.T) {
	_, ts := newTestUI(t, func(_ *stubDaemon, c *Config) { c.StateDir = t.TempDir() })
	resp, err := http.Get(ts.URL + "/push/key")
	if err != nil {
		t.Fatal(err)
	}
	var keyResp struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&keyResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || keyResp.Key == "" {
		t.Fatalf("GET /push/key = %d key=%q", resp.StatusCode, keyResp.Key)
	}
	sub := `{"endpoint":"https://push.example/abc","keys":{"auth":"AAAAAAAAAAAAAAAAAAAAAA","p256dh":"BNuGlWTsc2FJ12MsX6UyCdd0hV0U5FS6nfIuv3u-J6VJwiNu_pDCS5gGjGL4QYtccpnbbKpxmHE533llm6qmJkw"}}`
	resp = csrfPost(t, ts.URL+"/push/subscribe", "application/json", strings.NewReader(sub))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /push/subscribe = %d", resp.StatusCode)
	}
	bad := `{"endpoint":"http://insecure.example/abc","keys":{"auth":"a","p256dh":"b"}}`
	resp = csrfPost(t, ts.URL+"/push/subscribe", "application/json", strings.NewReader(bad))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("insecure endpoint accepted: %d", resp.StatusCode)
	}
}
