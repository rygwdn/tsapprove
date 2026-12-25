package app

// TSA-15 CSRF + strict-body tests. The UI's authority is ambient (the
// tailnet peer's source address, resolved by WhoIs) and there are no
// cookies, so a cross-site browser POST is the CSRF shape: every POST
// must carry the custom X-Tsapprove-Request header (which forces a CORS
// preflight this server never answers cross-origin), and a mismatched
// Origin / Sec-Fetch-Site is refused even then.

import (
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"

	"tsapprove/protocol"
)

// csrfPost is a POST carrying the CSRF header. Tests that predate TSA-15
// use it so their intent (routing, bodies, daemon forwarding) is not
// re-litigated per call site.
func csrfPost(t *testing.T, url, contentType string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set(csrfHeader, "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func postWith(t *testing.T, url, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func drainResp(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPostWithoutCSRFHeaderRejected(t *testing.T) {
	id := mustID(t, 7)
	s, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Statement: b64("stmt"), Challenge: hex.EncodeToString([]byte("0123456789abcdef")),
			Rendered: "x", ExpiresAt: 1900000000, RequesterUID: 501, Status: "pending",
		}})
	})
	// The classic drive-by: a cross-site HTML form POST to deny, empty
	// body, form content type — no custom header is possible without a
	// preflight, so this must never reach the daemon.
	resp := postWith(t, ts.URL+"/a/"+id+"/deny", "", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("form deny without CSRF header = %d, want 403", resp.StatusCode)
	}
	_ = drainResp(t, resp)
	for _, call := range s.recordedCalls() {
		if call.Method == protocol.MethodDeny {
			t.Fatal("daemon received a deny for a headerless POST")
		}
	}
	// The other POST routes are guarded too.
	for _, path := range []string{"/a/" + id + "/begin", "/a/" + id + "/assert", "/bootstrap/claim", "/push/subscribe"} {
		r := postWith(t, ts.URL+path, `{}`, map[string]string{"Content-Type": "application/json"})
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s without CSRF header = %d, want 403", path, r.StatusCode)
		}
		_ = drainResp(t, r)
	}
}

func TestPostWithForeignOriginOrFetchSiteRejected(t *testing.T) {
	id := mustID(t, 8)
	_, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Statement: b64("stmt"), Challenge: hex.EncodeToString([]byte("0123456789abcdef")),
			Rendered: "x", ExpiresAt: 1900000000, RequesterUID: 501, Status: "pending",
		}})
	})
	good := map[string]string{csrfHeader: "1", "Content-Type": "application/json"}
	foreignOrigin := map[string]string{csrfHeader: "1", "Content-Type": "application/json", "Origin": "https://evil.example"}
	if r := postWith(t, ts.URL+"/a/"+id+"/deny", "", foreignOrigin); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign-origin deny = %d, want 403", r.StatusCode)
	}
	crossSite := map[string]string{csrfHeader: "1", "Content-Type": "application/json",
		"Origin": "https://approve.example.ts.net", "Sec-Fetch-Site": "cross-site"}
	if r := postWith(t, ts.URL+"/a/"+id+"/deny", "", crossSite); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site deny = %d, want 403", r.StatusCode)
	}
	// Same-origin (our FQDN) with the custom header goes through.
	ok := map[string]string{csrfHeader: "1", "Content-Type": "application/json",
		"Origin": "https://approve.example.ts.net", "Sec-Fetch-Site": "same-origin"}
	r := postWith(t, ts.URL+"/a/"+id+"/deny", "", ok)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("same-origin deny = %d %q, want 200", r.StatusCode, drainResp(t, r))
	}
	_ = good
}

func TestStrictJSONBodies(t *testing.T) {
	_, ts := newTestUI(t, nil)
	cases := []struct{ path, body string }{
		{"/bootstrap/claim", `{"key":"a","key":"b"}`},                  // duplicate key
		{"/bootstrap/claim", `{"key":"a","identity":"mallory@x"}`},     // unknown field
		{"/bootstrap/claim", `{"KEY":"a","key":"b"}`},                  // case-folded duplicate
		{"/bootstrap/finish", `{"key":"a","credential":{},"extra":1}`}, // unknown field
		{"/push/subscribe", `{"endpoint":"https://push.example/x","keys":{"auth":"a","p256dh":"b"},"admin":true}`},
	}
	for _, tc := range cases {
		r := postWith(t, ts.URL+tc.path, tc.body, map[string]string{
			csrfHeader: "1", "Content-Type": "application/json", "Origin": "https://approve.example.ts.net",
		})
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("POST %s body %s = %d, want 400", tc.path, tc.body, r.StatusCode)
		}
		_ = drainResp(t, r)
	}
	// A well-formed claim still reaches the daemon layer (which may then
	// refuse the key — but with a 200 JSON error, not a 400 parse error).
	r := postWith(t, ts.URL+"/bootstrap/claim", `{"key":"a"}`,
		map[string]string{csrfHeader: "1", "Content-Type": "application/json", "Origin": "https://approve.example.ts.net"})
	if r.StatusCode == http.StatusBadRequest {
		t.Fatalf("well-formed claim rejected as malformed: %s", drainResp(t, r))
	}
	_ = drainResp(t, r)
}
