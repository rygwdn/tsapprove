package app

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"tsapprove/policy"
)

// testPolicy is the admission policy the table tests run against.
var testPolicy = policy.Policy{
	RequiredRole: "approver",
	Identities:   []string{"alice@example.com"},
	Tags:         []string{"tag:operator-laptop"},
	Devices:      []string{"stb-allowed"},
}

const (
	testSelfID = "stb-self-node"
	testCap    = "example.com/cap/tsapprove"
)

// whoisPeer builds a real apitype.WhoIsResponse — the exact type
// local.Client.WhoIs returns — for a node that owns ip.
func whoisPeer(loginName, stableID string, ip netip.Addr, tags []string, caps tailcfg.PeerCapMap) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			StableID:  tailcfg.StableNodeID(stableID),
			Addresses: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())},
			Tags:      tags,
		},
		UserProfile: &tailcfg.UserProfile{LoginName: loginName},
		CapMap:      caps,
	}
}

func capWithRole(role string) tailcfg.PeerCapMap {
	return tailcfg.PeerCapMap{
		peercap.Cap(testCap): []tailcfg.RawMessage{tailcfg.RawMessage(`{"role":"` + role + `"}`)},
	}
}

var peerIP = netip.MustParseAddr("100.64.5.9")

type fakeWhois struct {
	resp *apitype.WhoIsResponse
	err  error
}

func (f fakeWhois) WhoIs(_ context.Context, _ string) (*apitype.WhoIsResponse, error) {
	return f.resp, f.err
}

func TestCapabilityBootstrapAdmission(t *testing.T) {
	cases := []struct {
		name string
		peer PeerIdentity
		want bool
		why  string
	}{
		{"capability peer outside principal policy", PeerIdentity{LoginName: "first@example.com", Role: "approver"}, true, ""},
		{"wrong role", PeerIdentity{LoginName: "first@example.com", Role: "observer"}, false, "MissingCapability"},
		{"missing capability", PeerIdentity{LoginName: "first@example.com"}, false, "MissingCapability"},
		{"self connection", PeerIdentity{LoginName: "owner@example.com", Role: "approver", IsSelf: true}, false, "SelfConnection"},
		{"routed traffic", PeerIdentity{LoginName: "first@example.com", Role: "approver", IsRouted: true}, false, "RoutedTraffic"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, why := AuthorizeCapability(tc.peer, "approver")
			if got != tc.want || why != tc.why {
				t.Fatalf("AuthorizeCapability = %v, %q; want %v, %q", got, why, tc.want, tc.why)
			}
		})
	}
}

func TestAdmitBootstrapIgnoresPrincipalAllowlistButChecksCapability(t *testing.T) {
	cfg := Config{FQDN: "approve.example.ts.net", CapName: testCap, Policy: testPolicy}
	cfg.setDefaults()
	who := fakeWhois{resp: whoisPeer("new@example.com", "stb-new", peerIP, nil, capWithRole("approver"))}
	id, ok, reason := AdmitBootstrap(context.Background(), who, peerIP.String()+":44312", testSelfID, cfg)
	if !ok || reason != "" || id.LoginName != "new@example.com" {
		t.Fatalf("valid capability outside principal allowlist denied: %+v, %v, %q", id, ok, reason)
	}
	who = fakeWhois{resp: whoisPeer("new@example.com", "stb-new", peerIP, nil, capWithRole("observer"))}
	if _, ok, reason := AdmitBootstrap(context.Background(), who, peerIP.String()+":44312", testSelfID, cfg); ok || reason != "MissingCapability" {
		t.Fatalf("wrong-role peer admitted to bootstrap: ok=%v reason=%q", ok, reason)
	}
}

// TestAdmissionTable walks the SPEC.md §2 rules through the same verified
// policy the daemon uses (policy.Authorize → core.Authorize → Policy.dfy).
func TestAdmissionTable(t *testing.T) {
	base := Config{FQDN: "approve.example.ts.net", CapName: testCap, Policy: testPolicy}
	base.setDefaults()

	cases := []struct {
		name    string
		whois   WhoIsClient
		policy  policy.Policy
		allowed bool
		reason  string
	}{
		{
			name:    "allowed peer",
			whois:   fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", peerIP, nil, capWithRole("approver"))},
			policy:  testPolicy,
			allowed: true,
		},
		{
			name:    "allowed peer via tag",
			whois:   fakeWhois{resp: whoisPeer("tagged-node", "stb-tagged", peerIP, []string{"tag:operator-laptop"}, capWithRole("approver"))},
			policy:  testPolicy,
			allowed: true,
		},
		{
			name:    "allowed peer via device allowlist",
			whois:   fakeWhois{resp: whoisPeer("device-owner", "stb-allowed", peerIP, nil, capWithRole("approver"))},
			policy:  testPolicy,
			allowed: true,
		},
		{
			name:    "self-connection rejected",
			whois:   fakeWhois{resp: whoisPeer("alice@example.com", testSelfID, peerIP, nil, capWithRole("approver"))},
			policy:  testPolicy,
			allowed: false,
			reason:  "SelfConnection",
		},
		{
			// The node owns 100.64.5.9 but the test's connection comes from a
			// different source address (see TestAdmitUsesRemoteAddr... for the
			// direct form; here the route check runs through Admit too).
			name:    "routed traffic rejected",
			whois:   fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", peerIP, nil, capWithRole("approver"))},
			policy:  testPolicy,
			allowed: false,
			reason:  "RoutedTraffic",
		},
		{
			name:    "no capability rejected",
			whois:   fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", peerIP, nil, tailcfg.PeerCapMap{})},
			policy:  testPolicy,
			allowed: false,
			reason:  "MissingCapability",
		},
		{
			name:    "wrong role rejected",
			whois:   fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", peerIP, nil, capWithRole("observer"))},
			policy:  testPolicy,
			allowed: false,
			reason:  "MissingCapability",
		},
		{
			name:    "unknown peer rejected",
			whois:   fakeWhois{resp: whoisPeer("mallory@example.com", "stb-mallory", peerIP, []string{"tag:stranger"}, capWithRole("approver"))},
			policy:  testPolicy,
			allowed: false,
			reason:  "NotAdmitted",
		},
		{
			// P3: denial is the default — an empty policy admits nobody.
			name:    "empty policy denies all",
			whois:   fakeWhois{resp: whoisPeer("alice@example.com", "stb-alice", peerIP, nil, capWithRole("approver"))},
			policy:  policy.Policy{RequiredRole: "approver"},
			allowed: false,
			reason:  "NotAdmitted",
		},
		{
			name:    "whois failure fails closed",
			whois:   fakeWhois{err: errors.New("whois unavailable")},
			policy:  testPolicy,
			allowed: false,
			reason:  "whois",
		},
		{
			name:    "unusable whois answer fails closed",
			whois:   fakeWhois{resp: &apitype.WhoIsResponse{}},
			policy:  testPolicy,
			allowed: false,
			reason:  "unusable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.Policy = tc.policy
			// "routed traffic rejected" case connects from the router's
			// address, everything else from the peer's own address.
			addr := peerIP.String() + ":44312"
			if tc.name == "routed traffic rejected" {
				addr = "100.100.1.1:5555"
			}
			id, ok, reason := Admit(context.Background(), tc.whois, addr, testSelfID, cfg)
			if ok != tc.allowed {
				t.Fatalf("allowed = %v (reason %q), want %v", ok, reason, tc.allowed)
			}
			if !tc.allowed && reason != tc.reason {
				t.Fatalf("reason = %q, want %q", reason, tc.reason)
			}
			if tc.allowed {
				if id.LoginName == "" {
					t.Fatal("admitted peer has no identity")
				}
				if id.IsSelf || id.IsRouted {
					t.Fatal("admitted peer flagged self/routed")
				}
			}
		})
	}
}

// TestAdmitUsesRemoteAddrNotNodeClaims pins the routed-traffic rule: the peer
// node claims 100.64.5.9, but the connection arrived from a subnet-router
// address; the identity would be the router's, not the human's.
func TestAdmitUsesRemoteAddrNotNodeClaims(t *testing.T) {
	cfg := Config{FQDN: "approve.example.ts.net", CapName: testCap, Policy: testPolicy}
	cfg.setDefaults()
	w := whoisPeer("alice@example.com", "stb-alice", peerIP, nil, capWithRole("approver"))
	_, ok, reason := Admit(context.Background(), fakeWhois{resp: w}, "100.100.1.1:5555", testSelfID, cfg)
	if ok || reason != "RoutedTraffic" {
		t.Fatalf("routed connection admitted (reason %q)", reason)
	}
}

// TestSelfConnectionRule pins the self-connection rule: a peer answering with
// this node's own StableID is a local process and must be denied whatever the
// policy says.
func TestSelfConnectionRule(t *testing.T) {
	cfg := Config{FQDN: "approve.example.ts.net", CapName: testCap, Policy: testPolicy}
	cfg.setDefaults()
	// Even a policy that names the node itself cannot admit it.
	pol := testPolicy
	pol.Devices = []string{testSelfID}
	cfg.Policy = pol
	w := whoisPeer("alice@example.com", testSelfID, peerIP, nil, capWithRole("approver"))
	_, ok, reason := Admit(context.Background(), fakeWhois{resp: w}, peerIP.String()+":44312", testSelfID, cfg)
	if ok || reason != "SelfConnection" {
		t.Fatalf("self-connection admitted (reason %q)", reason)
	}
}

func TestRoleFromCapMap(t *testing.T) {
	cases := []struct {
		name string
		caps tailcfg.PeerCapMap
		want string
	}{
		{"present", capWithRole("approver"), "approver"},
		{"other cap only", tailcfg.PeerCapMap{peercap.Cap("tailscale.com/cap/webui"): []tailcfg.RawMessage{tailcfg.RawMessage(`{"x":1}`)}}, ""},
		{"cap without role", tailcfg.PeerCapMap{peercap.Cap(testCap): []tailcfg.RawMessage{tailcfg.RawMessage(`{"something":true}`)}}, ""},
		{"malformed entry", tailcfg.PeerCapMap{peercap.Cap(testCap): []tailcfg.RawMessage{tailcfg.RawMessage(`not json`)}}, ""},
		{"multiple entries first role wins", tailcfg.PeerCapMap{
			peercap.Cap(testCap): []tailcfg.RawMessage{
				tailcfg.RawMessage(`{"note":"ignored"}`),
				tailcfg.RawMessage(`{"role":"approver"}`),
			},
		}, "approver"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RoleFromCapMap(tc.caps, testCap); got != tc.want {
				t.Fatalf("role = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNormalizePeer(t *testing.T) {
	w := whoisPeer("alice@example.com", "stb-alice", peerIP, []string{"tag:x"}, capWithRole("approver"))
	id, ok := NormalizePeer(w, peerIP.String()+":999", testSelfID, testCap)
	if !ok {
		t.Fatal("normalization failed")
	}
	if id.LoginName != "alice@example.com" || id.StableID != "stb-alice" || id.Role != "approver" {
		t.Fatalf("identity fields wrong: %+v", id)
	}
	if id.IsSelf || id.IsRouted {
		t.Fatalf("structural flags wrong: %+v", id)
	}
	if len(id.Tags) != 1 || id.Tags[0] != "tag:x" {
		t.Fatalf("tags wrong: %v", id.Tags)
	}

	// Nil pieces and garbage input fail closed.
	if _, ok := NormalizePeer(nil, "", testSelfID, testCap); ok {
		t.Fatal("nil response normalized")
	}
	if _, ok := NormalizePeer(&apitype.WhoIsResponse{Node: &tailcfg.Node{}}, "", testSelfID, testCap); ok {
		t.Fatal("response without user profile normalized")
	}
	if _, ok := NormalizePeer(w, "not-an-addr", testSelfID, testCap); ok {
		t.Fatal("garbage remote addr normalized")
	}
}
