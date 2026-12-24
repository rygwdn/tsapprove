package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"tsapprove/policy"
)

// WhoIsClient is the slice of the tsnet LocalClient the admission check uses.
// In production it is *local.Client from tsnet.Server.LocalClient(); tests
// substitute a fake that still speaks the real tailscale types.
type WhoIsClient interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

// PeerIdentity is the normalized WhoIs answer (SPEC.md §2 "Per-connection
// identity"): LoginName, Node.StableID, Tags, CapMap-derived role, plus the
// two structural facts the verified policy rejects on (self-connection,
// routed traffic).
type PeerIdentity struct {
	LoginName string
	StableID  string
	Tags      []string
	Role      string
	IsSelf    bool
	IsRouted  bool

	// RemoteAddr is the connection source (host:port) the normalization
	// was based on; kept for audit logging only.
	RemoteAddr string
}

// NormalizePeer turns a WhoIs response into the policy's input shape.
// selfID is this UI node's own StableID; a peer answering with it is a local
// process dialling the node's own tailnet IP, which must never look like the
// node's owner (SPEC.md §2). A source address that is not one of the peer
// node's own addresses arrived through a subnet router or exit node: the
// identity would be the router's, not the human's (SPEC.md §2).
//
// ok is false when the answer is structurally unusable (nil Node or
// UserProfile). Callers must treat !ok as a denial, never a skip.
func NormalizePeer(who *apitype.WhoIsResponse, remoteAddr, selfID string, capName string) (PeerIdentity, bool) {
	if who == nil || who.Node == nil || who.UserProfile == nil {
		return PeerIdentity{RemoteAddr: remoteAddr}, false
	}
	addr, ok := hostAddr(remoteAddr)
	if !ok {
		return PeerIdentity{RemoteAddr: remoteAddr}, false
	}
	id := PeerIdentity{
		LoginName:  who.UserProfile.LoginName,
		StableID:   string(who.Node.StableID),
		Tags:       append([]string(nil), who.Node.Tags...),
		Role:       RoleFromCapMap(who.CapMap, capName),
		IsSelf:     selfID != "" && string(who.Node.StableID) == selfID,
		IsRouted:   !nodeOwnsAddr(who.Node, addr),
		RemoteAddr: remoteAddr,
	}
	return id, true
}

// Admit runs the full admission path for one connection: WhoIs, fail-closed
// normalization, then the daemon's verified policy. The returned reason is the
// kernel's rejection constructor name (or "whois" / "unusable" for the
// pre-policy failures) and is for logs only — it is never shown to the peer.
func Admit(ctx context.Context, whois WhoIsClient, remoteAddr string, selfID string, cfg Config) (PeerIdentity, bool, string) {
	who, err := whois.WhoIs(ctx, remoteAddr)
	if err != nil || who == nil {
		return PeerIdentity{RemoteAddr: remoteAddr}, false, "whois"
	}
	id, ok := NormalizePeer(who, remoteAddr, selfID, cfg.CapName)
	if !ok {
		return id, false, "unusable"
	}
	admitted, reason := policy.Authorize(policy.Peer{
		LoginName: id.LoginName,
		StableID:  id.StableID,
		Tags:      id.Tags,
		Role:      id.Role,
		IsSelf:    id.IsSelf,
		IsRouted:  id.IsRouted,
	}, cfg.Policy)
	if !admitted {
		return id, false, reason
	}
	return id, true, ""
}

// AuthorizeCapability is the bootstrap-window admission rule: the connection
// must carry the app capability's required role and be neither a
// self-connection nor routed traffic — but it deliberately does NOT require
// the policy's principal match (identity/tag/device allowlist).  The
// first-approver bootstrap exists precisely for a peer that is in no list
// yet; the rest of the window's authority is the root-held one-time URL key,
// the daemon's single claim and the durable seal (SPEC.md §4.1).  Rejection
// reasons mirror the kernel's constructor names, for logs only.
func AuthorizeCapability(id PeerIdentity, requiredRole string) (bool, string) {
	if id.IsSelf {
		return false, "SelfConnection"
	}
	if id.IsRouted {
		return false, "RoutedTraffic"
	}
	if id.Role == "" || id.Role != requiredRole {
		return false, "MissingCapability"
	}
	return true, ""
}

// AdmitBootstrap is the capability-gated admission used by the bootstrap
// routes: WhoIs, fail-closed normalization, then AuthorizeCapability.  It is
// the admission path of a no-identity fresh setup, where the policy's
// allowlist is empty and would otherwise lock out the very peer that is
// supposed to enroll.  Normal routes never use this — they run the full
// verified policy (plus the managed-mode narrowing in gateNarrowed).
func AdmitBootstrap(ctx context.Context, whois WhoIsClient, remoteAddr string, selfID string, cfg Config) (PeerIdentity, bool, string) {
	who, err := whois.WhoIs(ctx, remoteAddr)
	if err != nil || who == nil {
		return PeerIdentity{RemoteAddr: remoteAddr}, false, "whois"
	}
	id, ok := NormalizePeer(who, remoteAddr, selfID, cfg.CapName)
	if !ok {
		return id, false, "unusable"
	}
	if ok, reason := AuthorizeCapability(id, cfg.Policy.RequiredRole); !ok {
		return id, false, reason
	}
	return id, true, ""
}

// RoleFromCapMap extracts the app capability's role from the WhoIs CapMap.
// The grant (SPEC.md §2) hands the app "example.com/cap/tsapprove" entries
// like [{"role":"approver"}]; the first role found wins. No capability, or a
// capability without a role, yields "" — the verified policy then rejects the
// peer with MissingCapability.
func RoleFromCapMap(caps tailcfg.PeerCapMap, capName string) string {
	for _, raw := range caps[peercap.Cap(capName)] {
		var entry map[string]any
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			continue
		}
		if role, ok := entry["role"].(string); ok && role != "" {
			return role
		}
	}
	return ""
}

// nodeOwnsAddr reports whether addr is one of the node's own tailnet
// addresses. Node.Addresses are single-address prefixes.
func nodeOwnsAddr(node *tailcfg.Node, addr netip.Addr) bool {
	for _, p := range node.Addresses {
		if p.Contains(addr) || p.Addr() == addr {
			return true
		}
	}
	return false
}

// hostAddr extracts the IP from a "host:port" RemoteAddr. Bracketed IPv6 is
// handled by netip.AddrPort.
func hostAddr(remoteAddr string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		// Some transports hand over a bare address.
		if a, aerr := netip.ParseAddr(remoteAddr); aerr == nil {
			return a.Unmap(), true
		}
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// SanitizeLogName reduces an identity to something safe to put in a log line.
func SanitizeLogName(s string) string {
	r := strings.NewReplacer("\n", "", "\r", "", "\t", " ")
	return r.Replace(fmt.Sprintf("%.128s", s))
}
