package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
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
}

func newPushStore(stateDir string) *pushStore {
	return &pushStore{path: filepath.Join(stateDir, "push.json")}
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
	p.loaded = true
	return p.saveLocked()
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
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.loadLocked(); err != nil {
		return err
	}
	for i := range p.st.Subs {
		if p.st.Subs[i].Endpoint == sub.Endpoint {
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

func (p *pushStore) remove(endpoint string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded {
		return
	}
	out := p.st.Subs[:0]
	for _, s := range p.st.Subs {
		if s.Endpoint != endpoint {
			out = append(out, s)
		}
	}
	p.st.Subs = out
	_ = p.saveLocked()
}

func (p *pushStore) subs() []pushSubscription {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded {
		return nil
	}
	out := make([]pushSubscription, len(p.st.Subs))
	copy(out, p.st.Subs)
	return out
}

// pushPayload is the JSON the service worker turns into a notification.
type pushPayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url"`
	Tag   string `json:"tag,omitempty"`
}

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

func (h *Handler) sendPush(ctx context.Context, subs []pushSubscription, r protocol.PendingInfo) {
	priv, pub, err := h.push.keys()
	if err != nil {
		h.logf("push: keypair unavailable: %v", err)
		return
	}
	body := firstLine(r.Rendered)
	if len(body) > 180 {
		body = body[:177] + "..."
	}
	payload, err := json.Marshal(pushPayload{
		Title: "Root approval requested",
		Body:  body,
		URL:   h.cfg.Origin() + "/a/" + r.ID,
		Tag:   r.ID,
	})
	if err != nil {
		return
	}
	for _, s := range subs {
		sub := &webpush.Subscription{
			Endpoint: s.Endpoint,
			Keys:     webpush.Keys{Auth: s.Keys.Auth, P256dh: s.Keys.P256dh},
		}
		resp, err := webpush.SendNotificationWithContext(ctx, payload, sub, &webpush.Options{
			Subscriber:      h.cfg.Origin(),
			VAPIDPublicKey:  pub,
			VAPIDPrivateKey: priv,
			TTL:             300,
			Urgency:         webpush.UrgencyHigh,
		})
		if err != nil {
			h.logf("push: send to registered device failed: %v", err)
			continue
		}
		if resp != nil {
			resp.Body.Close()
			if resp.StatusCode == 404 || resp.StatusCode == 410 {
				// The browser dropped this subscription.
				h.push.remove(s.Endpoint)
				h.logf("push: removed expired subscription (HTTP %d)", resp.StatusCode)
			}
		}
	}
}

func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return "An approval request is waiting."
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
	if !strings.HasPrefix(sub.Endpoint, "https://") || len(sub.Endpoint) > 2048 ||
		sub.Keys.Auth == "" || sub.Keys.P256dh == "" || len(sub.Keys.Auth) > 256 || len(sub.Keys.P256dh) > 256 {
		http.Error(w, "invalid subscription", http.StatusBadRequest)
		return
	}
	sub.Identity = peer.LoginName
	sub.Device = peer.StableID
	sub.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := h.push.add(sub); err != nil {
		if errors.Is(err, errPushLimit) {
			http.Error(w, "subscription limit reached", http.StatusTooManyRequests)
			return
		}
		h.logf("push subscribe: %v", err)
		http.Error(w, "could not store subscription", http.StatusInternalServerError)
		return
	}
	h.logf("push subscription registered for %s", SanitizeLogName(peer.LoginName))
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
