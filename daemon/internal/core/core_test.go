package core

import (
	"bytes"
	"strings"
	"testing"
)

func sampleStatement(reason string) StatementSpec {
	return StatementSpec{
		HostStableID: bytes.Repeat([]byte{0x11}, 32),
		ApprovalID:   bytes.Repeat([]byte{0x22}, 16),
		Nonce:        bytes.Repeat([]byte{0x33}, 16),
		IssuedAt:     1700000000,
		ExpiresAt:    1700000300,
		RequesterUID: 1000,
		Argv:         [][]byte{[]byte("apt-get"), []byte("upgrade"), []byte("-y")},
		Cwd:          []byte("/srv/app"),
		Env: [][2][]byte{
			{[]byte("PATH"), []byte("/usr/sbin:/usr/bin:/sbin:/bin")},
			{[]byte("LANG"), []byte("C")},
		},
		Reason: []byte(reason),
	}
}

func TestStatementRoundTripAndChallenge(t *testing.T) {
	s, err := NewStatement(sampleStatement("monthly patching"))
	if err != nil {
		t.Fatalf("NewStatement: %v", err)
	}
	b := Encode(s)
	back, ok := Decode(b)
	if !ok {
		t.Fatal("Decode rejected the kernel's own encoding")
	}
	if !bytes.Equal(Encode(back), b) {
		t.Fatal("decode/encode is not the identity")
	}
	c1 := Challenge(s)
	c2 := Challenge(back)
	if !bytes.Equal(c1, c2) || len(c1) != 32 {
		t.Fatalf("challenge is not stable: %x vs %x", c1, c2)
	}
	if !strings.Contains(Render(s), "argv: apt-get") {
		t.Fatalf("Render missing argv: %q", Render(s))
	}
	// A one-bit change to the statement changes the challenge.
	sp := sampleStatement("monthly patching")
	sp.Reason = []byte("monthly patching!")
	s2, err := NewStatement(sp)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(Challenge(s), Challenge(s2)) {
		t.Fatal("distinct statements share a challenge")
	}
}

func TestStatementRejectsOversizeHostID(t *testing.T) {
	sp := sampleStatement("x")
	sp.HostStableID = []byte{1, 2, 3}
	if _, err := NewStatement(sp); err == nil {
		t.Fatal("NewStatement accepted a short host stable id")
	}
}

func TestDecideConsumeOneShot(t *testing.T) {
	id := []byte("approval-1")
	ch := []byte("challenge-1")
	creds := map[string]Principal{"cred-1": {User: []byte("alice"), Device: []byte("dev-1")}}
	st := NewStore([]Record{{ID: id, Challenge: ch, ExpiresAt: 100, Status: Pending}}, creds)

	if v := st.Decide(id, []byte("cred-1"), []byte("alice"), []byte("dev-1"), ch, 50); !v.Execute {
		t.Fatalf("valid approval rejected: %s", v.Reason)
	}
	after := st.Consume(id)
	if after[0].Status != Consumed {
		t.Fatalf("Consume left status %s", after[0].Status)
	}
	st = NewStore(after, creds)
	if v := st.Decide(id, []byte("cred-1"), []byte("alice"), []byte("dev-1"), ch, 50); v.Execute {
		t.Fatal("a consumed approval executed twice")
	} else if v.Reason != "AlreadyConsumed" {
		t.Fatalf("expected AlreadyConsumed, got %s", v.Reason)
	}
}

func TestDecideRejections(t *testing.T) {
	id := []byte("a")
	ch := []byte("h")
	creds := map[string]Principal{"c": {User: []byte("alice"), Device: []byte("dev-1")}}
	st := NewStore([]Record{{ID: id, Challenge: ch, ExpiresAt: 100, Status: Pending}}, creds)
	checks := []struct {
		name string
		v    Verdict
		want string
	}{
		{"expired", st.Decide(id, []byte("c"), []byte("alice"), []byte("dev-1"), ch, 101), "ExpiredRecord"},
		{"unknown cred", st.Decide(id, []byte("x"), []byte("alice"), []byte("dev-1"), ch, 50), "UnknownCredential"},
		{"identity", st.Decide(id, []byte("c"), []byte("bob"), []byte("dev-1"), ch, 50), "IdentityMismatch"},
		{"device", st.Decide(id, []byte("c"), []byte("alice"), []byte("dev-2"), ch, 50), "DeviceMismatch"},
		{"challenge", st.Decide(id, []byte("c"), []byte("alice"), []byte("dev-1"), []byte("other"), 50), "ChallengeMismatch"},
		{"missing id", st.Decide([]byte("nope"), []byte("c"), []byte("alice"), []byte("dev-1"), ch, 50), "NoSuchPending"},
	}
	for _, c := range checks {
		if c.v.Execute || c.v.Reason != c.want {
			t.Errorf("%s: got execute=%v reason=%s, want %s", c.name, c.v.Execute, c.v.Reason, c.want)
		}
	}
	// The pair is granted and required as a pair: a correct identity with a
	// foreign device must not borrow the credential, and vice versa.
	if v := st.Decide(id, []byte("c"), []byte("bob"), []byte("dev-1"), ch, 50); v.Execute {
		t.Error("wrong identity with the enrolled device executed")
	}
	if v := st.Decide(id, []byte("c"), []byte("alice"), []byte("dev-2"), ch, 50); v.Execute {
		t.Error("right identity from a foreign device executed")
	}
}

func TestAuthorize(t *testing.T) {
	pol := Policy{RequiredRole: "approver", Identities: []string{"alice"}, Tags: []string{"tag:laptop"}, Devices: []string{"node-9"}}
	yes := []Peer{
		{LoginName: "alice", Role: "approver"},
		{StableID: "node-9", Role: "approver"},
		{Tags: []string{"tag:laptop"}, Role: "approver"},
	}
	for _, p := range yes {
		if ok, why := Authorize(p, pol); !ok {
			t.Errorf("expected admit for %+v, got %s", p, why)
		}
	}
	no := []struct {
		p    Peer
		want string
	}{
		{Peer{LoginName: "alice", Role: "approver", IsSelf: true}, "SelfConnection"},
		{Peer{LoginName: "alice", Role: "approver", IsRouted: true}, "RoutedTraffic"},
		{Peer{LoginName: "alice", Role: "observer"}, "MissingCapability"},
		{Peer{LoginName: "mallory", Role: "approver"}, "NotAdmitted"},
	}
	for _, c := range no {
		if ok, why := Authorize(c.p, pol); ok || why != c.want {
			t.Errorf("%+v: got ok=%v why=%s, want %s", c.p, ok, why, c.want)
		}
	}
}
