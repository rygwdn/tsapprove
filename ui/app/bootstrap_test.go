package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"tsapprove/protocol"
)

// ---------------------------------------------------------------- bootstrap UI
//
// The first-approver page: the key lives only in the URL fragment, the UI
// never learns it server-side, and identity+device come from the admitted
// peer — never from the request body.

// TestBootstrapPageServed proves the page is admitted-only and renders the
// bootstrap script; the server never renders a key (it never has one).
func TestBootstrapPageServed(t *testing.T) {
	_, ts := newTestUI(t, nil)

	resp, err := http.Get(ts.URL + "/bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /bootstrap = %d", resp.StatusCode)
	}
	if !strings.Contains(body, `src="/static/bootstrap.js"`) {
		t.Error("bootstrap page does not load bootstrap.js")
	}
	// CSP and no-cookie posture must match the rest of the site.
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	for _, c := range resp.Header.Values("Set-Cookie") {
		t.Errorf("bootstrap page set a cookie: %q", c)
	}
}

// TestBootstrapClaimForwardsPair proves the claim goes to the daemon over the
// socket with the peer's identity and stable device ID, and the daemon's
// registration options reach the browser verbatim.
func TestBootstrapClaimForwardsPair(t *testing.T) {
	s, ts := newTestUI(t, nil)

	key := "k9Dx-real-key-bytes"
	resp, err := http.Post(ts.URL+"/bootstrap/claim", "application/json",
		strings.NewReader(`{"key":"`+key+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /bootstrap/claim = %d", resp.StatusCode)
	}
	body := readAll2(t, resp)

	var calls []protocol.Request
	for _, c := range s.recordedCalls() {
		if c.Method == protocol.MethodBootstrapClaim {
			calls = append(calls, c)
		}
	}
	if len(calls) != 1 {
		t.Fatalf("bootstrap_claim calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.Key != key {
		t.Errorf("daemon saw key %q, want the page's key", call.Key)
	}
	if call.Identity != "alice@example.com" {
		t.Errorf("daemon saw identity %q, want the admitted peer's login", call.Identity)
	}
	if call.Device != "stb-alice" {
		t.Errorf("daemon saw device %q, want the admitted peer's stable ID", call.Device)
	}
	// The daemon's options are forwarded byte-for-byte.
	var opts map[string]any
	if err := json.Unmarshal([]byte(body), &opts); err != nil {
		t.Fatalf("claim response is not the daemon's options JSON: %v\n%s", err, body)
	}
	pk, _ := opts["publicKey"].(map[string]any)
	if pk == nil {
		t.Fatalf("options lost daemon content: %s", body)
	}
	rp, _ := pk["rp"].(map[string]any)
	if rp == nil || rp["id"] != "approve.example.ts.net" {
		t.Errorf("options lost the per-host RP: %s", body)
	}
	av, _ := pk["authenticatorSelection"].(map[string]any)
	if av == nil || av["userVerification"] != "required" {
		t.Errorf("options do not require user verification: %s", body)
	}
}

// TestBootstrapFinishForwardsAttestation proves the attestation reaches the
// daemon unchanged and the daemon's verdict is relayed.
func TestBootstrapFinishForwardsAttestation(t *testing.T) {
	s, ts := newTestUI(t, nil)

	att := `{"id":"AAE","rawId":"AAE","response":{"clientDataJSON":"Y2Rq","attestationObject":"YXR0T2Jq"},"type":"public-key"}`
	resp, err := http.Post(ts.URL+"/bootstrap/finish", "application/json",
		strings.NewReader(`{"key":"k9","credential":`+att+`}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /bootstrap/finish = %d: %s", resp.StatusCode, body)
	}
	var out protocol.Response
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("bad response JSON: %v", err)
	}
	if !out.OK {
		t.Errorf("daemon verdict not relayed: %+v", out)
	}

	var calls []protocol.Request
	for _, c := range s.recordedCalls() {
		if c.Method == protocol.MethodBootstrapFin {
			calls = append(calls, c)
		}
	}
	if len(calls) != 1 {
		t.Fatalf("bootstrap_finish calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.Identity != "alice@example.com" || call.Device != "stb-alice" {
		t.Errorf("finish used %q/%q, want the peer pair", call.Identity, call.Device)
	}
	if !bytes.Contains([]byte(call.Credential), []byte("YXR0T2Jq")) {
		t.Errorf("attestation was altered in transit: %q", call.Credential)
	}
}

// TestBootstrapDaemonRefusalIsSurfaced: when the daemon refuses the claim,
// the UI surfaces the refusal without leaking details to logs or body.
func TestBootstrapDaemonRefusalIsSurfaced(t *testing.T) {
	s, ts := newTestUI(t, nil)
	s.mu.Lock()
	s.claimErr = "bootstrap window expired"
	s.mu.Unlock()

	resp, err := http.Post(ts.URL+"/bootstrap/claim", "application/json",
		strings.NewReader(`{"key":"expired"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("claim refusal = %d, want 200 with error payload", resp.StatusCode)
	}
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("bad JSON: %v (%s)", err, body)
	}
	if out.Error == "" {
		t.Error("refusal did not surface an error message")
	}
	if strings.Contains(body, "expired") || strings.Contains(body, "daemon") {
		t.Errorf("internal detail leaked to the browser: %s", body)
	}
}

// TestBootstrapUnadmittedIsForbidden: the bootstrap routes sit behind the
// same admission gate as everything else, with identity/device taken from
// the admitted peer only.
func TestBootstrapUnadmittedIsForbidden(t *testing.T) {
	s := newStubDaemon(t)
	cfg := testConfig(s.ln.Addr().String())
	cases := []struct {
		name  string
		whois WhoIsClient
	}{
		{"whois error", httptestWhois(nil, fmt.Errorf("whois down"))},
		{"unknown peer", httptestWhois(whoisPeer("mallory@example.com", "stb-mallory", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("approver")), nil)},
		{"observer role", httptestWhois(whoisPeer("alice@example.com", "stb-alice", netip.MustParseAddr("127.0.0.1"), nil, capWithRole("observer")), nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s.mu.Lock()
			s.calls = nil
			s.mu.Unlock()
			h, err := NewHandler(cfg, NewClient(cfg.SocketPath), tc.whois, testSelfID, nil)
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(h.Mux())
			defer ts.Close()

			page, err := http.Get(ts.URL + "/bootstrap")
			if err != nil {
				t.Fatal(err)
			}
			page.Body.Close()
			claim, err := http.Post(ts.URL+"/bootstrap/claim", "application/json", strings.NewReader(`{"key":"k"}`))
			if err != nil {
				t.Fatal(err)
			}
			claim.Body.Close()

			if tc.name == "unknown peer" {
				// A valid capability is enough to see the bootstrap page
				// in no-identity setup; it does not grant normal routes.
				if page.StatusCode != http.StatusOK {
					t.Errorf("GET /bootstrap = %d, want 200 for capability-gated unknown peer", page.StatusCode)
				}
				if claim.StatusCode != http.StatusOK {
					t.Errorf("POST /bootstrap/claim = %d, want daemon-mediated claim", claim.StatusCode)
				}
				return
			}
			if page.StatusCode != http.StatusForbidden {
				t.Errorf("GET /bootstrap = %d, want 403", page.StatusCode)
			}
			if claim.StatusCode != http.StatusForbidden {
				t.Errorf("POST /bootstrap/claim = %d, want 403", claim.StatusCode)
			}
			for _, c := range s.recordedCalls() {
				if c.Method == protocol.MethodBootstrapClaim || c.Method == protocol.MethodBootstrapFin {
					t.Errorf("unadmitted peer reached the daemon: %+v", c)
				}
			}
		})
	}
}

// TestBootstrapBodyTooLarge: the body cap applies to the bootstrap posts too.
func TestBootstrapBodyTooLarge(t *testing.T) {
	_, ts := newTestUI(t, nil)
	big := bytes.Repeat([]byte("a"), 9000) // MaxBodyBytes is 8192 in testConfig
	resp, err := http.Post(ts.URL+"/bootstrap/claim", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized claim = %d, want 413", resp.StatusCode)
	}
}

// TestBootstrapClaimRefusalIsActionable: a daemon-side refusal (expired or
// already-claimed window) tells the page the link is dead without leaking
// the daemon's internal reason.
func TestBootstrapClaimRefusalIsActionable(t *testing.T) {
	s, ts := newTestUI(t, nil)
	s.mu.Lock()
	s.claimErr = "bootstrap window expired"
	s.mu.Unlock()

	resp, err := http.Post(ts.URL+"/bootstrap/claim", "application/json",
		strings.NewReader(`{"key":"k9"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	var out map[string]string
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("bad response JSON: %v (%s)", err, body)
	}
	if !strings.Contains(out["error"], "no longer valid") {
		t.Fatalf("error = %q, want the actionable stale-link message", out["error"])
	}
	if strings.Contains(body, "expired") {
		t.Fatalf("daemon internal reason leaked: %s", body)
	}
}
