package app

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"
	"tsapprove/protocol"
)

// pushKeys is the browser's PushSubscription keys object.
type pushKeys struct {
	Auth   string `json:"auth"`
	P256dh string `json:"p256dh"`
}

// pushSubscription is one registered browser push endpoint, bound to the
// admitted tailnet identity and device that registered it.
type pushSubscription struct {
	Endpoint  string   `json:"endpoint"`
	Keys      pushKeys `json:"keys"`
	Identity  string   `json:"identity,omitempty"`
	Device    string   `json:"device,omitempty"`
	CreatedAt string   `json:"created_at,omitempty"`
	// ExpirationTime is what PushSubscription.toJSON() emits; accepted so
	// strict decoding does not reject a real browser subscription, and
	// otherwise unused (the store keeps its own bookkeeping).
	ExpirationTime *int64 `json:"expirationTime,omitempty"`
}

type pushState struct {
	VAPIDPrivate string             `json:"vapid_private"`
	VAPIDPublic  string             `json:"vapid_public"`
	Subs         []pushSubscription `json:"subs"`
}

// pushStore persists the UI's VAPID keypair and registered subscriptions in
// the UI state dir (owned by the UI service account, 0600).
type pushStore struct {
	mu     sync.Mutex
	path   string
	st     pushState
	loaded bool
	// now stamps and ages subscriptions; overridable in tests.
	now func() time.Time
}

// PruneOnCredentials drops every stored subscription whose (identity, device)
// pair no longer has an enrolled credential (TSA-12). The UI calls this from
// its notify loop, which reads the daemon's credential registry fresh on every
// notification cycle: a credential revoked via cred_revoke (TSA-05) therefore
// also prunes that device's push subscriptions without waiting for a browser
// to connect, rotate, or answer 410. A nil error from the daemon means the
// registry was read successfully; on any read failure the store is left
// untouched (fail open by leaving state unchanged — the subscriptions stay
// until a later, successful pass can judge them).
func (p *pushStore) PruneOnCredentials(creds []protocol.CredentialInfo) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return
	}
	kept := p.st.Subs[:0]
	removedAny := false
	for _, s := range p.st.Subs {
		keep := true
		if s.Identity != "" {
			// Legacy subscriptions (empty identity) stay: they predate
			// identity binding and only the age prune ages them out.
			keep = identityDeviceEnrolled(creds, s.Identity, s.Device)
		}
		if keep {
			kept = append(kept, s)
		} else {
			removedAny = true
		}
	}
	for i := len(kept); i < len(p.st.Subs); i++ {
		p.st.Subs[i] = pushSubscription{}
	}
	p.st.Subs = kept
	if removedAny {
		_ = p.saveLocked()
	}
}

func newPushStore(stateDir string) *pushStore {
	return &pushStore{path: filepath.Join(stateDir, "push.json"), now: time.Now}
}

func (p *pushStore) nowTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *pushStore) loadLocked() error {
	if p.loaded {
		return nil
	}
	b, err := os.ReadFile(p.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &p.st); err != nil {
			return fmt.Errorf("push state %s: %w", p.path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		// first use
	default:
		return err
	}
	if p.st.VAPIDPrivate == "" || p.st.VAPIDPublic == "" {
		priv, pub, err := webpush.GenerateVAPIDKeys()
		if err != nil {
			return err
		}
		p.st.VAPIDPrivate, p.st.VAPIDPublic = priv, pub
	}
	p.pruneLocked(p.nowTime())
	p.loaded = true
	return p.saveLocked()
}

// MaxPushSubAge bounds a subscription's lifetime (TSA-12). Browser push
// subscriptions rotate or die silently; without an age bound a dead endpoint
// occupies one of the MaxPushSubs slots until a push service happens to
// answer 404/410.
const MaxPushSubAge = 90 * 24 * time.Hour

// pruneLocked drops subscriptions older than MaxPushSubAge. A subscription
// with a missing/unparseable timestamp (one recorded before CreatedAt was
// stored) is stamped with now — one grace period — rather than deleted
// under its owner.
func (p *pushStore) pruneLocked(now time.Time) {
	cutoff := now.Add(-MaxPushSubAge)
	kept := p.st.Subs[:0]
	for _, s := range p.st.Subs {
		ts, err := time.Parse(time.RFC3339, s.CreatedAt)
		if err != nil {
			s.CreatedAt = now.UTC().Format(time.RFC3339)
		} else if ts.Before(cutoff) {
			continue
		}
		kept = append(kept, s)
	}
	for i := len(kept); i < len(p.st.Subs); i++ {
		p.st.Subs[i] = pushSubscription{}
	}
	p.st.Subs = kept
}

func (p *pushStore) saveLocked() error {
	b, err := json.MarshalIndent(p.st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.path), ".push-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, p.path)
}

func (p *pushStore) publicKey() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return "", err
	}
	return p.st.VAPIDPublic, nil
}

func (p *pushStore) keys() (priv, pub string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return "", "", err
	}
	return p.st.VAPIDPrivate, p.st.VAPIDPublic, nil
}

// --- Push egress policy (TSA-12) -------------------------------------------
//
// A registered endpoint is a URL the UI will later POST to, unattended, from
// the UI host. Registration validation keeps out anything that is not a
// public https push service; the dial-time control in newPushHTTPClient
// re-checks the *resolved* IP at connect time, so a public hostname that
// resolves (or rebinds) to a tailnet, loopback, link-local or otherwise
// non-public address is refused before a byte is sent. Redirects are never
// followed: a public endpoint must not bounce the POST indoors.

// errPushBadEndpoint marks a subscription the egress policy refuses; the
// HTTP layer maps it to 400.
var errPushBadEndpoint = errors.New("push endpoint refused by egress policy")

// errPushConflict marks re-registration of an endpoint already bound to a
// different identity; the HTTP layer maps it to 409.
var errPushConflict = errors.New("push endpoint already registered to another identity")

// errPushBlockedDial marks a dial refused by pushDialControl.
var errPushBlockedDial = errors.New("push dial refused by egress policy")

func validatePushEndpoint(endpoint string) error {
	bad := func(why string) error { return fmt.Errorf("%w: %s", errPushBadEndpoint, why) }
	if len(endpoint) == 0 || len(endpoint) > 2048 {
		return bad("length out of range")
	}
	for _, r := range endpoint {
		if r <= ' ' || r == 0x7f || r == '\\' {
			return bad("contains whitespace, control or backslash")
		}
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return bad("unparseable")
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return bad("must be a plain https URL with no userinfo or fragment")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return bad("no host")
	}
	if port != "" && port != "443" {
		return bad("only port 443")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return bad("IP-literal hosts are not push services")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(host, ".") {
		return bad("host is not a public FQDN")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.Contains(label, "_") {
			return bad("malformed host label")
		}
	}
	for _, suf := range []string{".localhost", ".local", ".internal", ".lan", ".home", ".ts.net"} {
		if strings.HasSuffix(host, suf) {
			return bad("non-public host suffix")
		}
	}
	if host == "localhost" || host == "ts.net" {
		return bad("non-public host")
	}
	return nil
}

func decodePushKey(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// validatePushKeys requires the exact key shapes a browser hands out: a
// 16-byte auth secret and a 65-byte uncompressed P-256 public key. Anything
// else can never encrypt a payload and would fail (and be retried) forever.
func validatePushKeys(keys pushKeys) error {
	auth, err := decodePushKey(keys.Auth)
	if err != nil || len(auth) != 16 {
		return fmt.Errorf("%w: auth key must decode to 16 bytes", errPushBadEndpoint)
	}
	p256dh, err := decodePushKey(keys.P256dh)
	if err != nil || len(p256dh) != 65 {
		return fmt.Errorf("%w: p256dh key must decode to 65 bytes", errPushBadEndpoint)
	}
	if x, _ := elliptic.Unmarshal(elliptic.P256(), p256dh); x == nil {
		return fmt.Errorf("%w: p256dh is not a point on P-256", errPushBadEndpoint)
	}
	return nil
}

// pushBlockedPrefixes are non-public ranges netip's IsPrivate does not fully
// cover, plus documentation/benchmark ranges no push service lives in. The
// CGNAT block 100.64.0.0/10 matters most: it is the Tailscale address space.
var pushBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64: embeds an IPv4 target
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"), // Teredo: embeds an IPv4 target
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2002::/16"), // 6to4: embeds an IPv4 target
}

// pushDialControl is net.Dialer.Control: it runs with the resolved address
// immediately before connect, closing the DNS-rebinding gap between a
// registration-time hostname check and the actual dial.
func pushDialControl(_ context.Context, _, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", errPushBlockedDial, err)
	}
	if ap.Port() != 443 {
		return fmt.Errorf("%w: port %d", errPushBlockedDial, ap.Port())
	}
	ip := ap.Addr().Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: non-public address %s", errPushBlockedDial, ip)
	}
	for _, p := range pushBlockedPrefixes {
		if p.Contains(ip) {
			return fmt.Errorf("%w: non-public address %s", errPushBlockedDial, ip)
		}
	}
	return nil
}

// newPushHTTPClient is the only client sendPush may use in production: no
// proxy (which would become the dial target and skip pushDialControl), a
// guarded dialer, no redirects, and a whole-exchange timeout backstop.
func newPushHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, ControlContext: pushDialControl}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (h *Handler) pushHTTPClient() *http.Client {
	if h.pushClient != nil {
		return h.pushClient
	}
	return newPushHTTPClient()
}

func (h *Handler) pushSendTimeout() time.Duration {
	if h.pushTimeout > 0 {
		return h.pushTimeout
	}
	return 10 * time.Second
}

// Bound registration (TSA-06): one flooded device or identity can never make
// the store — and the notify fan-out — grow without limit. Replacing an
// endpoint already registered never counts against the caps (it does not
// grow the set); only genuinely new endpoints do. Legacy subscriptions
// recorded before identities were stored count only against the global cap.
const (
	MaxPushSubs            = 64
	MaxPushSubsPerIdentity = 8
)

// errPushLimit marks a cap rejection; the HTTP layer maps it to 429.
var errPushLimit = errors.New("push subscription limit reached")

func (p *pushStore) add(sub pushSubscription) error {
	if err := validatePushEndpoint(sub.Endpoint); err != nil {
		return err
	}
	if err := validatePushKeys(sub.Keys); err != nil {
		return err
	}
	if sub.CreatedAt == "" {
		sub.CreatedAt = p.nowTime().UTC().Format(time.RFC3339)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return err
	}
	for i := range p.st.Subs {
		if p.st.Subs[i].Endpoint == sub.Endpoint {
			// TSA-12: an endpoint bound to one identity cannot be taken
			// over by another merely by re-registering it. A legacy
			// subscription with no recorded identity is adopted by its
			// first re-register.
			if p.st.Subs[i].Identity != "" && p.st.Subs[i].Identity != sub.Identity {
				return errPushConflict
			}
			p.st.Subs[i] = sub
			return p.saveLocked()
		}
	}
	if len(p.st.Subs) >= MaxPushSubs {
		return errPushLimit
	}
	if sub.Identity != "" {
		n := 0
		for _, s := range p.st.Subs {
			if s.Identity == sub.Identity {
				n++
			}
		}
		if n >= MaxPushSubsPerIdentity {
			return errPushLimit
		}
	}
	p.st.Subs = append(p.st.Subs, sub)
	return p.saveLocked()
}

// removeMatching drops the stored subscription only while it is still
// exactly the one that was sent to — a re-registration that landed during a
// slow send (new keys for the same endpoint) must not be deleted by the
// in-flight send's failure handling (TSA-12).
func (p *pushStore) removeMatching(sub pushSubscription) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded {
		return
	}
	out := p.st.Subs[:0]
	for _, s := range p.st.Subs {
		if !(s.Endpoint == sub.Endpoint && s.Keys == sub.Keys) {
			out = append(out, s)
		}
	}
	p.st.Subs = out
	_ = p.saveLocked()
}

// removeForIdentity drops endpoint only when it is bound to identity, and
// reports whether anything was removed. It backs the unsubscribe route: a
// peer can deregister its own device, never another identity's (TSA-12).
func (p *pushStore) removeForIdentity(endpoint, identity string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return false
	}
	for i, s := range p.st.Subs {
		if s.Endpoint != endpoint {
			continue
		}
		if s.Identity != identity {
			return false
		}
		p.st.Subs = append(p.st.Subs[:i], p.st.Subs[i+1:]...)
		_ = p.saveLocked()
		return true
	}
	return false
}

func (p *pushStore) subs() []pushSubscription {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return nil
	}
	out := make([]pushSubscription, len(p.st.Subs))
	copy(out, p.st.Subs)
	return out
}

// pushPayload is the JSON the service worker turns into a notification. It
// deliberately carries nothing from the approval statement (TSA-12): the push
// path leaves the UI host for a third-party push service, so the body is the
// fixed generic text below and the only actionable datum is the deep-link to
// the approval page, which the user opens inside the tailnet to see it.
type pushPayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url"`
	Tag   string `json:"tag,omitempty"`
}

// pushBody is the fixed notification body. It must never be derived from the
// statement's rendered text: argv, cwd, and reason stay on the approval page.
const pushBody = "approval requested"

// NotifyLoop watches the daemon's records and sends a Web Push notification
// to every registered device when a new approval request appears. It is a
// best-effort convenience: the approval gate itself never depends on it.
func (h *Handler) NotifyLoop(ctx context.Context) {
	seen := map[string]bool{}
	backoff := time.Second
	for ctx.Err() == nil {
		events := make(chan struct{}, 1)
		watchErr := make(chan error, 1)
		go func() {
			watchErr <- h.client.Watch(ctx, func() {
				select {
				case events <- struct{}{}:
				default:
				}
			})
		}()
		connected := false
		watching := true
		for watching {
			select {
			case <-ctx.Done():
				return
			case <-events:
				connected = true
				backoff = time.Second
				h.notifyOnce(ctx, seen)
			case <-watchErr:
				watching = false
			}
		}
		if ctx.Err() != nil {
			return
		}
		if !connected {
			backoff = min(backoff*2, 30*time.Second)
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (h *Handler) notifyOnce(ctx context.Context, seen map[string]bool) {
	subs := h.push.subs()
	recs, err := h.client.Pending()
	if err != nil {
		return
	}
	// TSA-12/TSA-05: prune subscriptions whose credential was revoked. The
	// registry is read fresh here (the same source gateNarrowed uses), so a
	// revoke takes effect on the next notification cycle without waiting for
	// browsers to reconnect. A failed read leaves the store untouched.
	if creds, cerr := h.client.Credentials(); cerr == nil {
		h.push.PruneOnCredentials(creds)
		subs = h.push.subs()
	}
	now := time.Now().Unix()
	for _, r := range recs {
		if seen[r.ID] {
			continue
		}
		if r.Status != "pending" {
			seen[r.ID] = true
			continue
		}
		if r.ExpiresAt > 0 && r.ExpiresAt < now {
			seen[r.ID] = true
			continue
		}
		if len(subs) > 0 {
			h.sendPush(ctx, subs, r)
		}
		seen[r.ID] = true
	}
	// Bound the de-duplication set (TSA-06): once it grows past the cap,
	// keep only ids the daemon still reports. Ids absent from the snapshot
	// were evicted from the daemon's bounded history and can never reappear,
	// so dropping them cannot cause a re-notification — while a long-lived
	// UI process can no longer grow `seen` without limit.
	if len(seen) > maxSeenIDs {
		keep := make(map[string]bool, len(seen))
		for _, r := range recs {
			if seen[r.ID] {
				keep[r.ID] = true
			}
		}
		for id := range seen {
			delete(seen, id)
		}
		for id := range keep {
			seen[id] = true
		}
	}
}

// maxSeenIDs bounds NotifyLoop's de-duplication map between prunes.
const maxSeenIDs = 1024

// buildPushPayload marshals the notification for one pending record. It is
// the single construction point for push payloads, so the item-5 invariant
// (no statement content) can be tested on exactly what sendPush sends.
func (h *Handler) buildPushPayload(r protocol.PendingInfo) ([]byte, error) {
	return json.Marshal(pushPayload{
		Title: "Root approval requested",
		Body:  pushBody,
		URL:   h.cfg.Origin() + "/a/" + r.ID,
		Tag:   r.ID,
	})
}

func (h *Handler) sendPush(ctx context.Context, subs []pushSubscription, r protocol.PendingInfo) {
	priv, pub, err := h.push.keys()
	if err != nil {
		h.logf("push: keypair unavailable: %v", err)
		return
	}
	payload, err := h.buildPushPayload(r)
	if err != nil {
		return
	}
	// Bounded fan-out (TSA-12): sends run concurrently (a hanging endpoint
	// cannot serially stall the loop behind 63 others), each under its own
	// timeout, removal under the store mutex.
	const pushFanout = 8
	sem := make(chan struct{}, pushFanout)
	var wg sync.WaitGroup
	for _, s := range subs {
		wg.Add(1)
		sem <- struct{}{}
		go func(s pushSubscription) {
			defer wg.Done()
			defer func() { <-sem }()
			h.sendOnePush(ctx, payload, s, pub, priv)
		}(s)
	}
	wg.Wait()
}

// sendOnePush delivers to one subscription under the TSA-12 egress policy
// and prunes subscriptions the push service has permanently rejected:
// 404/410 (gone), 400/401/403 (invalid keys/VAPID for this endpoint), and
// 3xx (redirects are never followed, so a redirect is not a push service
// answering). Transient failures (5xx, 429, timeouts, network errors) keep
// the subscription; the age prune in the store bounds those retries.
func (h *Handler) sendOnePush(ctx context.Context, payload []byte, s pushSubscription, pub, priv string) {
	sub := &webpush.Subscription{
		Endpoint: s.Endpoint,
		Keys:     webpush.Keys{Auth: s.Keys.Auth, P256dh: s.Keys.P256dh},
	}
	sendCtx, cancel := context.WithTimeout(ctx, h.pushSendTimeout())
	defer cancel()
	resp, err := webpush.SendNotificationWithContext(sendCtx, payload, sub, &webpush.Options{
		HTTPClient:      h.pushHTTPClient(),
		Subscriber:      h.cfg.Origin(),
		VAPIDPublicKey:  pub,
		VAPIDPrivateKey: priv,
		TTL:             300,
		Urgency:         webpush.UrgencyHigh,
	})
	if err != nil {
		var urlErr *url.Error
		switch {
		case errors.Is(err, errPushBlockedDial):
			// Stored endpoint resolves indoors: refuse and drop it.
			h.push.removeMatching(s)
			h.logf("push: removed subscription refused by egress policy")
		case errors.As(err, &urlErr):
			// Network failure (incl. our per-send timeout): keep, retry
			// on the next notification.
			h.logf("push: send to registered device failed: %v", err)
		default:
			// Encoding failed before any request (e.g. malformed stored
			// keys): this subscription can never deliver.
			h.push.removeMatching(s)
			h.logf("push: removed subscription that cannot be encoded")
		}
		return
	}
	if resp == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403 ||
		resp.StatusCode == 404 || resp.StatusCode == 410 ||
		(resp.StatusCode >= 300 && resp.StatusCode < 400) {
		h.push.removeMatching(s)
		h.logf("push: removed rejected subscription (HTTP %d)", resp.StatusCode)
	}
}

// listItem is one row of the root page.
type listItem struct {
	ID       string
	Rendered string
	Status   string
	Created  string
	Expires  string
	ExitCode *int
}

type listData struct {
	FQDN    string
	Pending []listItem
	Done    []listItem
}

func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	recs, err := h.client.Pending()
	if err != nil {
		h.logf("index: pending: %v", err)
		http.Error(w, "daemon unavailable", http.StatusBadGateway)
		return
	}
	now := time.Now().Unix()
	data := listData{FQDN: h.cfg.FQDN}
	for _, r := range recs {
		it := listItem{ID: r.ID, Rendered: r.Rendered, Status: r.Status, ExitCode: r.ExitCode}
		if r.CreatedAt > 0 {
			it.Created = time.Unix(r.CreatedAt, 0).UTC().Format(time.RFC3339)
		}
		if r.ExpiresAt > 0 {
			it.Expires = time.Unix(r.ExpiresAt, 0).UTC().Format(time.RFC3339)
		}
		if r.Status == "pending" && (r.ExpiresAt == 0 || r.ExpiresAt > now) {
			data.Pending = append(data.Pending, it)
		} else {
			if r.Status == "pending" {
				it.Status = "expired"
			}
			data.Done = append(data.Done, it)
		}
	}
	sort.Slice(data.Done, func(i, j int) bool { return data.Done[i].Created > data.Done[j].Created })
	h.render(w, "list.html", data)
}

func (h *Handler) handlePushKey(w http.ResponseWriter, r *http.Request) {
	pub, err := h.push.publicKey()
	if err != nil {
		h.logf("push key: %v", err)
		http.Error(w, "push unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"key": pub})
}

func (h *Handler) handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	peer, ok := h.peerOrForbidden(w, r)
	if !ok {
		return
	}
	body := readCapped(w, r, h.cfg.MaxBodyBytes)
	if body == nil {
		return
	}
	var sub pushSubscription
	if !decodeStrictJSONBody(w, body, &sub) {
		return
	}
	sub.Identity = peer.LoginName
	sub.Device = peer.StableID
	sub.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	// Item (6): the subscription binds to exactly the enrolled
	// (identity, device) pair — the daemon's registry, read fresh, is the
	// authority. In fresh mode (empty registry) nobody is enrolled, so
	// registration is refused rather than stored unbound. This mirrors
	// gateNarrowed's check but re-reads here because the registry may have
	// changed since the gate ran (a revoke between gate and handler).
	creds, err := h.client.Credentials()
	if err != nil || !identityDeviceEnrolled(creds, peer.LoginName, peer.StableID) {
		http.Error(w, "device not enrolled", http.StatusForbidden)
		return
	}
	if err := h.push.add(sub); err != nil {
		switch {
		case errors.Is(err, errPushLimit):
			http.Error(w, "subscription limit reached", http.StatusTooManyRequests)
		case errors.Is(err, errPushBadEndpoint):
			http.Error(w, "invalid subscription", http.StatusBadRequest)
		case errors.Is(err, errPushConflict):
			http.Error(w, "endpoint already registered to another identity", http.StatusConflict)
		default:
			h.logf("push subscribe: %v", err)
			http.Error(w, "could not store subscription", http.StatusInternalServerError)
		}
		return
	}
	h.logf("push subscription registered for %s", SanitizeLogName(peer.LoginName))
	writeJSON(w, map[string]bool{"ok": true})
}

// handlePushUnsubscribe deregisters one of the caller's own subscriptions
// (TSA-12). It is idempotent and owner-scoped: an endpoint bound to another
// identity is left untouched and the response is the same either way.
func (h *Handler) handlePushUnsubscribe(w http.ResponseWriter, r *http.Request) {
	peer, ok := h.peerOrForbidden(w, r)
	if !ok {
		return
	}
	body := readCapped(w, r, h.cfg.MaxBodyBytes)
	if body == nil {
		return
	}
	var req struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Endpoint == "" {
		http.Error(w, "malformed unsubscribe", http.StatusBadRequest)
		return
	}
	if err := validatePushEndpoint(req.Endpoint); err != nil {
		http.Error(w, "invalid endpoint", http.StatusBadRequest)
		return
	}
	h.push.removeForIdentity(req.Endpoint, peer.LoginName)
	h.logf("push subscription unregistered for %s", SanitizeLogName(peer.LoginName))
	writeJSON(w, map[string]bool{"ok": true})
}

// serveStaticFile serves one embedded static file at a chosen root URL (the
// service worker and the web manifest must live at the origin root for the
// browser to accept them).
func serveStaticFile(name, contentType string, extra map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := staticSub.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer b.Close()
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		for k, v := range extra {
			w.Header().Set(k, v)
		}
		_, _ = io.Copy(w, b)
	}
}
