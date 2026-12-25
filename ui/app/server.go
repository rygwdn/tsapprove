package app

import (
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os/user"
	"strconv"
	"strings"
	"time"

	"tsapprove/policy"
	"tsapprove/protocol"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// staticSub is the embedded asset tree rooted at static/.
var staticSub = func() fs.FS {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // build-time constant; cannot fail
	}
	return sub
}()

// Handler is the approval UI. It is a renderer over the daemon's unix socket:
// every decision shown here was made by the daemon (SPEC.md §1 — compromise of
// this process is denial of service plus UI deception, never execution). No
// cookies, no sessions: the statement-derived challenge in the daemon's
// WebAuthn options is the only state that matters (SPEC.md §6).
type Handler struct {
	cfg    Config
	client *Client
	whois  WhoIsClient
	selfID string
	logf   func(format string, args ...any)

	tpl  *template.Template
	push *pushStore
	// pushClient/pushTimeout are the TSA-12 egress-guarded send path;
	// left nil/zero they fall back to newPushHTTPClient/the default timeout.
	pushClient  *http.Client
	pushTimeout time.Duration
	// sem bounds concurrently in-flight handlers (TSA-06): one slot per
	// request, released exactly once when the handler returns — including
	// on panic, where net/http's recovery still unwinds through it.
	sem chan struct{}
}

// NewHandler builds the UI handler. selfID is this UI node's own StableID; it
// must be non-empty (admission fails closed without it).
func NewHandler(cfg Config, client *Client, whois WhoIsClient, selfID string, logf func(string, ...any)) (*Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if selfID == "" {
		return nil, errors.New("config: the UI node's own stable ID is required (admission fails closed without it)")
	}
	if client == nil {
		return nil, errors.New("config: daemon client is required")
	}
	if whois == nil {
		return nil, errors.New("config: WhoIs client is required")
	}
	if logf == nil {
		logf = func(format string, args ...any) { log.Printf("tsapprove-ui: "+format, args...) }
	}
	tpl, err := template.ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Handler{cfg: cfg, client: client, whois: whois, selfID: selfID, logf: logf, tpl: tpl, push: newPushStore(cfg.StateDir), pushClient: newPushHTTPClient(), pushTimeout: 10 * time.Second, sem: make(chan struct{}, cfg.MaxHandlers)}, nil
}

// Mux returns the fully wired HTTP handler: security headers on every
// response, identity resolution in front of everything, then the routes —
// split into two admission classes:
//
//   - the bootstrap class (the first-approver page and its posts, plus the
//     static assets and PWA shell that page needs) is capability-gated
//     (gateBootstrap): a peer carrying the app capability with the required
//     role may load it even when no policy allowlist would admit it, because
//     the window exists to enroll exactly such a peer.  The page offers
//     nothing without the root-held one-time URL key, and the daemon re-gates
//     the claim itself.
//
//   - the normal class (index, approval pages, push) runs the full verified
//     policy AND, in managed mode, is narrowed to enrolled identities only
//     (gateNarrowed): once the daemon's durable registry holds a credential,
//     an unenrolled peer gets no normal routes at all — not even a page
//     shell that reveals what is pending.
//
// Both classes share the structural rules: a WhoIs failure, an unusable
// answer, a self-connection or routed traffic is denied everywhere
// (identify below).
func (h *Handler) Mux() http.Handler {
	mux := http.NewServeMux()

	// The admin/console enrollment ceremony (tsapproved enroll) is
	// daemon-side only; there is deliberately no /enroll route here.
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/enroll/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })

	// The first-approver bootstrap page (SPEC.md §4.1).  The URL's #key=
	// fragment is erased by bootstrap.js the moment it runs; the key is never
	// rendered server-side, never logged, and only forwarded to the daemon
	// over the local socket.  Without a fragment the page offers nothing.
	mux.Handle("GET /bootstrap", h.gateBootstrap(http.HandlerFunc(h.handleBootstrapPage)))
	mux.Handle("POST /bootstrap/claim", h.gateBootstrap(h.csrfCheck(http.HandlerFunc(h.handleBootstrapClaim))))
	mux.Handle("POST /bootstrap/finish", h.gateBootstrap(h.csrfCheck(http.HandlerFunc(h.handleBootstrapFinish))))

	// Static assets and the PWA shell serve both route classes; they carry
	// no record data, so the bootstrap class's capability gate is the
	// weaker, deliberate one here.
	mux.Handle("GET /sw.js", h.gateBootstrap(serveStaticFile("sw.js", "text/javascript; charset=utf-8", map[string]string{"Service-Worker-Allowed": "/"})))
	mux.Handle("GET /manifest.webmanifest", h.gateBootstrap(serveStaticFile("manifest.webmanifest", "application/manifest+json", nil)))

	mux.Handle("GET /{$}", h.gateNarrowed(http.HandlerFunc(h.handleIndex)))
	mux.Handle("GET /push/key", h.gateNarrowed(http.HandlerFunc(h.handlePushKey)))
	mux.Handle("POST /push/subscribe", h.gateNarrowed(h.csrfCheck(http.HandlerFunc(h.handlePushSubscribe))))
	mux.Handle("POST /push/unsubscribe", h.gateNarrowed(h.csrfCheck(http.HandlerFunc(h.handlePushUnsubscribe))))
	mux.Handle("GET /events", h.gateNarrowed(http.HandlerFunc(h.handleEvents)))

	mux.Handle("GET /a/{id}", h.gateNarrowed(http.HandlerFunc(h.handleApprovalPage)))
	mux.Handle("POST /a/{id}/begin", h.gateNarrowed(h.csrfCheck(http.HandlerFunc(h.handleBegin))))
	mux.Handle("POST /a/{id}/assert", h.gateNarrowed(h.csrfCheck(http.HandlerFunc(h.handleAssert))))
	mux.Handle("POST /a/{id}/deny", h.gateNarrowed(h.csrfCheck(http.HandlerFunc(h.handleDeny))))

	static := http.FileServer(http.FS(staticSub))
	mux.Handle("GET /static/", h.gateBootstrap(http.StripPrefix("/static/", cacheStatic(static))))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })

	return h.securityHeaders(h.limitConc(h.identify(mux)))
}

// csrfHeader is the custom header every state-changing UI request must
// carry (TSA-15). A cross-site HTML form or simple fetch cannot set a
// custom header without triggering a CORS preflight, and this server
// never answers a preflight cross-origin — so its presence proves the
// request was scripted by our own origin. The value is irrelevant beyond
// presence; "1" is what the pages send.
const csrfHeader = "X-Tsapprove-Request"

// csrfCheck is CSRF protection for every state-changing route (TSA-15).
// The UI's authority is ambient (the tailnet peer's source address) and
// there are no cookies, so the classic drive-by is a cross-site browser
// POST from a page the admitted operator happens to visit. Defenses, all
// fail-closed:
//
//  1. the custom X-Tsapprove-Request header must be present — a
//     cross-site form/simple request cannot set it without a preflight
//     this server never grants; OR, for the no-JS deny form (a plain
//     <form method=post> cannot set headers), BOTH Sec-Fetch-Site:
//     same-origin AND an Origin exactly equal to this host's origin;
//  2. whenever an Origin header is present it must equal this host's
//     origin exactly (cfg.Origin()) — a mismatched Origin is refused
//     even with the custom header;
//  3. whenever Sec-Fetch-Site is present it must be "same-origin".
//
// Safe methods are never wrapped by this in Mux, but the check also
// passes them through untouched so a future route cannot forget.
func (h *Handler) csrfCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		fetchSite := r.Header.Get("Sec-Fetch-Site")
		if origin != "" && origin != h.cfg.Origin() {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if fetchSite != "" && fetchSite != "same-origin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		hasHeader := r.Header.Get(csrfHeader) != ""
		sameOriginForm := fetchSite == "same-origin" && origin == h.cfg.Origin()
		if !hasHeader && !sameOriginForm {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// decodeStrictJSONBody decodes one UI request body with the same strictness
// as the daemon's wire decoder (TSA-15): duplicate keys — exact or
// case-folded — and unknown fields are rejected with 400 before any field
// reaches a handler, and trailing data after the object is rejected too.
// It returns false when it has already written the error response.
func decodeStrictJSONBody(w http.ResponseWriter, body []byte, v any) bool {
	if err := protocol.CheckNoDuplicateKeys(body); err != nil {
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return false
	}
	return true
}

// limitConc admits at most MaxHandlers requests at once; beyond that it
// answers 503 immediately instead of queueing or spawning more work. The
// slot is released by defer on every exit path, panic included, so the
// capacity can never leak. Long-lived routes (the SSE /events stream) hold a
// slot for their lifetime, which is exactly what keeps a slow or stalled
// client from accumulating without bound.
func (h *Handler) limitConc(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case h.sem <- struct{}{}:
		default:
			http.Error(w, "too many concurrent requests", http.StatusServiceUnavailable)
			return
		}
		defer func() { <-h.sem }()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders applies the response policy to every reply, including
// errors. No cookies are ever set (SPEC.md §6).
func (h *Handler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; "+
				"img-src 'self'; connect-src 'self'; font-src 'self'; "+
				"object-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+
				"form-action 'self'")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// identify resolves the connection's identity once per request: WhoIs plus
// fail-closed normalization (SPEC.md §2).  It makes NO admission decision —
// the route classes' gates do — but a WhoIs failure, an unusable answer, a
// self-connection or routed traffic is structural and denies every route,
// bootstrap included.  The normalized peer is carried to the handlers and is
// what the daemon is told on approve_begin/approve/deny and bootstrap.
func (h *Handler) identify(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := h.whois.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil || who == nil {
			h.logf("admission denied %s: reason=whois", SanitizeLogName(r.RemoteAddr))
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		id, ok := NormalizePeer(who, r.RemoteAddr, h.selfID, h.cfg.CapName)
		if !ok {
			h.logf("admission denied %s: peer=%q identity=%q reason=unusable",
				SanitizeLogName(r.RemoteAddr), SanitizeLogName(id.StableID), SanitizeLogName(id.LoginName))
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(withPeer(r.Context(), id)))
	})
}

// gateBootstrap admits the bootstrap route class: capability-gated, with no
// principal match (see Mux and AdmitBootstrap).  The peer is already
// structurally admitted by identify; a missing peer context here means the
// wiring broke, so it fails closed.
func (h *Handler) gateBootstrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := peerFrom(r.Context())
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if admitted, reason := AuthorizeCapability(id, h.cfg.Policy.RequiredRole); !admitted {
			h.logf("bootstrap admission denied %s: peer=%q identity=%q reason=%s",
				SanitizeLogName(r.RemoteAddr), SanitizeLogName(id.StableID), SanitizeLogName(id.LoginName), reason)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// gateNarrowed admits the normal route class, in three fail-closed steps:
//
//  1. the app capability with the required role (AuthorizeCapability) —
//     enrollment never replaces the grant; a peer without the capability is
//     denied in every mode;
//  2. the daemon's durable credential registry, read fresh per request (no
//     cached view), decides the mode:
//     - managed mode (the registry holds at least one credential): ONLY
//     identities with an enrolled credential get normal routes.  This is
//     the durable enrollment-based narrowing — policy admission alone no
//     longer suffices, and an unenrolled peer never sees so much as a
//     page shell.  A no-identity fresh setup relies on this same rule in
//     the other direction: the bootstrapped approver is admitted by
//     enrollment even though the policy allowlist is empty.
//     - fresh mode (empty registry): the explicit policy governs,
//     unchanged (deny by default; an empty allowlist admits nobody).
//
// An unreadable registry proves nothing about enrollment, so it fails
// closed: normal routes stay shut until the daemon answers again.  That
// trades availability (a denied peer sees 403 where the old handler would
// have surfaced 502) for the invariant above — a compromise of this process
// or a hiccup in the daemon must not widen what peers can see.  Approval
// itself still requires an actual verified passkey assertion at the daemon.
func (h *Handler) gateNarrowed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := peerFrom(r.Context())
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		deny := func(reason string) {
			h.logf("normal-route admission denied %s: peer=%q identity=%q reason=%s",
				SanitizeLogName(r.RemoteAddr), SanitizeLogName(id.StableID), SanitizeLogName(id.LoginName), reason)
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		// The capability/role gate applies in BOTH fresh and managed modes;
		// enrollment narrows the principal set after it, never replaces the
		// grant that makes this node reachable for approval.
		if admitted, reason := AuthorizeCapability(id, h.cfg.Policy.RequiredRole); !admitted {
			deny(reason)
			return
		}
		creds, err := h.client.Credentials()
		if err != nil {
			deny("enrollment-unreadable")
			return
		}
		admitted, reason := policy.Authorize(policy.Peer{
			LoginName: id.LoginName,
			StableID:  id.StableID,
			Tags:      id.Tags,
			Role:      id.Role,
			IsSelf:    id.IsSelf,
			IsRouted:  id.IsRouted,
		}, h.cfg.Policy)
		if !admitted {
			deny(reason)
			return
		}
		// A configured policy and the enrolled identity/device pair are
		// conjunctive. Registry state is fetched for every request so removal
		// and revocation take effect on the next admission.
		if !identityDeviceEnrolled(creds, id.LoginName, id.StableID) {
			deny("unenrolled-device")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// identityEnrolled reports whether the registry binds a credential to the
// identity (the credential's device binding is re-checked by the daemon
// itself at approve time, against the assertion's credential).
func identityEnrolled(creds []protocol.CredentialInfo, identity string) bool {
	for _, c := range creds {
		if c.BoundIdentity == identity {
			return true
		}
	}
	return false
}

func identityDeviceEnrolled(creds []protocol.CredentialInfo, identity, device string) bool {
	for _, c := range creds {
		if c.BoundIdentity == identity && c.BoundDevice == device {
			return true
		}
	}
	return false
}

// validID enforces the daemon's id shape: 16 bytes, hex.
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// handleEvents streams generic invalidations. Browsers fetch the admitted page
// again to obtain current state; this stream never carries request details.
func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	controller := http.NewResponseController(w)
	changes := make(chan struct{}, 1)
	watchErr := make(chan error, 1)
	go func() {
		watchErr <- h.client.Watch(r.Context(), func() {
			select {
			case changes <- struct{}{}:
			default:
			}
		})
	}()
	write := func(data string) bool {
		_ = controller.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.WriteString(w, data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-watchErr:
			return
		case <-changes:
			if !write("event: refresh\ndata: refresh\n\n") {
				return
			}
		case <-heartbeat.C:
			if !write(": keep-alive\n\n") {
				return
			}
		}
	}
}

// handleApprovalPage renders Render(statement) exactly as the daemon
// supplied it (the same function the daemon logs, so "what you saw" is a
// testable equality — SPEC.md §3). html/template escapes it, so a hostile
// argv renders as inert text.
func (h *Handler) handleApprovalPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id) {
		http.NotFound(w, r)
		return
	}
	p, err := h.client.FindPending(id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logf("pending %s: %v", id, err)
		http.Error(w, "daemon unavailable", http.StatusBadGateway)
		return
	}
	data := approvalData{
		ID: p.ID, Rendered: p.Rendered, Challenge: p.Challenge,
		Hostname: h.cfg.FQDN, Requester: requesterName(p.RequesterUID),
		Issued:  formatMoment(p.IssuedAt, time.Now()),
		Expires: formatMoment(p.ExpiresAt, time.Now()),
	}
	if x := p.Executable; x != nil {
		data.Executable = &executableView{
			RequestedPath: x.RequestedPath,
			ResolvedPath:  x.ResolvedPath,
			Owner:         fmt.Sprintf("uid %d gid %d", x.UID, x.GID),
			Mode:          fmt.Sprintf("%04o", x.Mode&0o7777),
			RootOnly:      x.RootOnlyWritable,
		}
		data.ExecWarning = x.Warning
	}
	h.render(w, "approval.html", data)
}

// handleBegin proxies approve_begin: the WebAuthn options — including the
// statement-derived challenge — come from the daemon and are forwarded
// verbatim. The UI never constructs options itself.
func (h *Handler) handleBegin(w http.ResponseWriter, r *http.Request) {
	id, peer := h.target(w, r)
	if id == "" {
		return
	}
	opts, err := h.client.ApproveBegin(id, peer.LoginName, peer.StableID)
	if err != nil {
		h.logf("approve_begin %s: %v", id, err)
		http.Error(w, "daemon rejected the request", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(opts)
}

// handleAssert posts the browser's assertion to the daemon for verification.
// The body is capped, passed through unchanged, and never interpreted here:
// go-webauthn (in the daemon) checks the envelope and the kernel decides.
func (h *Handler) handleAssert(w http.ResponseWriter, r *http.Request) {
	id, peer := h.target(w, r)
	if id == "" {
		return
	}
	body := readCapped(w, r, h.cfg.MaxBodyBytes)
	if body == nil {
		return // response already written
	}
	resp, err := h.client.Approve(id, peer.LoginName, peer.StableID, body)
	if err != nil {
		h.logf("approve %s: %v", id, err)
		http.Error(w, "daemon unavailable", http.StatusBadGateway)
		return
	}
	writeJSON(w, resp)
}

// handleDeny proxies the deny button. The body carries nothing (the form is
// empty), but the size cap is still enforced before the daemon is contacted.
func (h *Handler) handleDeny(w http.ResponseWriter, r *http.Request) {
	if !checkBodyLimit(w, r, h.cfg.MaxBodyBytes) {
		return
	}
	id, peer := h.target(w, r)
	if id == "" {
		return
	}
	resp, err := h.client.Deny(id, peer.LoginName, peer.StableID)
	if err != nil {
		h.logf("deny %s: %v", id, err)
		http.Error(w, "daemon unavailable", http.StatusBadGateway)
		return
	}
	if !resp.OK {
		writeJSON(w, resp)
		return
	}
	h.render(w, "denied.html", deniedData{ID: id})
}

// handleBootstrapPage serves the passkey-setup page.  The key arrives only
// in the URL fragment, which never reaches the server (fragments are not
// sent in HTTP requests); the page's JS erases it from the address bar
// immediately and holds it in memory only.
func (h *Handler) handleBootstrapPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, "bootstrap.html", nil)
}

// bootstrapClaimBody is the JSON the page posts: just the key from the
// (now-erased) fragment.  Identity and device are taken from the admitted
// peer, never from the body.
type bootstrapClaimBody struct {
	Key string `json:"key"`
}

// handleBootstrapClaim proxies bootstrap_claim: the daemon proves the key,
// locks the window to this connection's (identity, device) pair, and
// supplies the registration options, which are forwarded verbatim.
func (h *Handler) handleBootstrapClaim(w http.ResponseWriter, r *http.Request) {
	peer, ok := h.peerOrForbidden(w, r)
	if !ok {
		return
	}
	body := readCapped(w, r, h.cfg.MaxBodyBytes)
	if body == nil {
		return
	}
	var req bootstrapClaimBody
	if !decodeStrictJSONBody(w, body, &req) {
		return
	}
	opts, err := h.client.BootstrapClaim(req.Key, peer.LoginName, peer.StableID)
	if err != nil {
		h.logf("bootstrap claim %s: %v", SanitizeLogName(peer.LoginName), err)
		// Any daemon-side refusal (expired, already claimed, malformed key)
		// means the same thing to the person holding the link: it is dead and
		// a fresh window is needed. Say that without relaying daemon internals.
		var de *DaemonError
		if errors.As(err, &de) {
			writeJSON(w, map[string]string{"error": "this setup link is no longer valid — ask the host administrator for a fresh one"})
			return
		}
		writeJSON(w, map[string]string{"error": "bootstrap refused"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(opts)
}

// handleBootstrapFinish proxies bootstrap_finish.  The body's attestation is
// passed through unchanged; the daemon verifies it against the claimed
// window and registers the credential bound to this connection's pair.
func (h *Handler) handleBootstrapFinish(w http.ResponseWriter, r *http.Request) {
	peer, ok := h.peerOrForbidden(w, r)
	if !ok {
		return
	}
	body := readCapped(w, r, h.cfg.MaxBodyBytes)
	if body == nil {
		return
	}
	var req struct {
		Key        string          `json:"key"`
		Credential json.RawMessage `json:"credential"`
	}
	if !decodeStrictJSONBody(w, body, &req) {
		return
	}
	resp, err := h.client.BootstrapFinish(req.Key, peer.LoginName, peer.StableID, req.Credential)
	if err != nil {
		h.logf("bootstrap finish %s: %v", SanitizeLogName(peer.LoginName), err)
		http.Error(w, "daemon unavailable", http.StatusBadGateway)
		return
	}
	writeJSON(w, resp)
}

// peerOrForbidden returns the admitted peer or writes 403.
func (h *Handler) peerOrForbidden(w http.ResponseWriter, r *http.Request) (PeerIdentity, bool) {
	peer, ok := peerFrom(r.Context())
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return PeerIdentity{}, false
	}
	return peer, true
}

// target validates the id, checks the method, and returns the admitted peer.
func (h *Handler) target(w http.ResponseWriter, r *http.Request) (string, PeerIdentity) {
	id := r.PathValue("id")
	if !validID(id) {
		http.NotFound(w, r)
		return "", PeerIdentity{}
	}
	peer, ok := peerFrom(r.Context())
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", PeerIdentity{}
	}
	return id, peer
}

// checkBodyLimit drains a body under the cap, rejecting oversize requests
// with 413 before a byte reaches the daemon. Used by handlers that do not
// need the body's content.
func checkBodyLimit(w http.ResponseWriter, r *http.Request, max int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "unreadable request body", http.StatusBadRequest)
		return false
	}
	return true
}

// readCapped reads a bounded body; oversize requests are rejected with 413
// before a byte reaches the daemon.
func readCapped(w http.ResponseWriter, r *http.Request, max int64) []byte {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return nil
		}
		http.Error(w, "unreadable request body", http.StatusBadRequest)
		return nil
	}
	if len(body) == 0 {
		http.Error(w, "empty request body", http.StatusBadRequest)
		return nil
	}
	return body
}

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// approvalData is the page model. Structured fields come from the daemon's
// decoded canonical statement; Rendered is retained only for legacy records.
type approvalData struct {
	ID          string
	Rendered    string
	Challenge   string
	Hostname    string
	Requester   string
	Issued      momentData
	Expires     momentData
	Executable  *executableView
	ExecWarning string
}

// executableView is the TSA-02 executable identity shown on the approval
// page: the resolved file the operator is approving, its owner and mode.
type executableView struct {
	RequestedPath string
	ResolvedPath  string
	Owner         string
	Mode          string
	RootOnly      bool
}

type momentData struct {
	Relative string
	Absolute string
	DateTime string
}

func requesterName(uid uint32) string {
	fallback := fmt.Sprintf("UID %d", uid)
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || strings.TrimSpace(u.Username) == "" {
		return fallback
	}
	return u.Username
}

func formatMoment(unix int64, now time.Time) momentData {
	if unix <= 0 {
		return momentData{Relative: "unknown", Absolute: "unknown", DateTime: ""}
	}
	t := time.Unix(unix, 0).UTC()
	delta := t.Sub(now)
	past := delta < 0
	if past {
		delta = -delta
	}
	minutes := int(delta.Round(time.Minute).Minutes())
	if minutes < 1 {
		minutes = 1
	}
	var relative string
	if minutes < 60 {
		if past {
			relative = fmt.Sprintf("%d minute%s ago", minutes, plural(minutes))
		} else {
			relative = fmt.Sprintf("in about %d minute%s", minutes, plural(minutes))
		}
	} else {
		hours := int(delta.Round(time.Hour).Hours())
		if hours < 24 {
			if past {
				relative = fmt.Sprintf("%d hour%s ago", hours, plural(hours))
			} else {
				relative = fmt.Sprintf("in about %d hour%s", hours, plural(hours))
			}
		} else {
			days := int(delta.Round(24*time.Hour).Hours() / 24)
			if past {
				relative = fmt.Sprintf("%d day%s ago", days, plural(days))
			} else {
				relative = fmt.Sprintf("in about %d day%s", days, plural(days))
			}
		}
	}
	return momentData{Relative: relative, Absolute: t.Format("Monday, 2 January 2006 15:04:05 UTC"), DateTime: t.Format(time.RFC3339)}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

type deniedData struct {
	ID string
}

func (h *Handler) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.tpl.ExecuteTemplate(w, name, data); err != nil {
		// Headers may already be written; nothing sensitive is lost.
		h.logf("render %s: %v", name, err)
	}
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=300")
		next.ServeHTTP(w, r)
	})
}
